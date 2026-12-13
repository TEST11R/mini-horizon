#![forbid(unsafe_code)]

//! Placement, leases, retries and idempotency.
//!
//! Central Horizon may suggest a worker. Execution still requires an explicit
//! destination permit. This crate does not replace the AMF workflow engine.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use mh_contracts::BoundedName;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct JobId(u64);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerId(BoundedName);

impl WorkerId {
    pub fn parse(value: impl Into<String>) -> Result<Self, mh_contracts::ContractError> {
        Ok(Self(BoundedName::parse(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobState {
    Blocked,
    Ready,
    Leased,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Job {
    pub id: JobId,
    pub priority: u8,
    pub deps: BTreeSet<JobId>,
    pub state: JobState,
    pub attempts: u32,
    pub max_attempts: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub job: JobId,
    pub generation: u64,
    pub until_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkError {
    Unknown,
    Blocked,
    Busy,
    StaleLease,
    AttemptsExhausted,
    IdempotencyConflict,
    Cancelled,
    DestinationDenied,
    InvalidLease,
    WorkerMismatch,
    RemoteUnqualified,
    Quota,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredResult {
    job: JobId,
    generation: u64,
    worker: String,
    output: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ActiveLease {
    lease: Lease,
    worker: String,
    issued_at_unix: u64,
}

/// Local scheduler report context. The embedding must supply a verified
/// worker identity and its own trusted receive time, not wire-supplied claims.
/// This is placement custody, not a destination authorization or transport.
#[derive(Clone, Copy, Debug)]
pub struct WorkerReport<'a> {
    pub worker: &'a str,
    pub job: JobId,
    pub generation: u64,
    pub now_unix: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Ranked {
    priority: u8,
    seq: u64,
    id: JobId,
}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.seq.cmp(&self.seq))
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Process-local reservation. Numeric job IDs can collide across schedulers.
#[derive(Debug)]
pub struct Reservation {
    job: JobId,
    token: std::sync::Arc<()>,
}

impl Reservation {
    pub fn job(&self) -> JobId {
        self.job
    }
}

#[derive(Debug)]
pub struct Scheduler {
    jobs: BTreeMap<JobId, Job>,
    queue: BinaryHeap<Ranked>,
    leases: BTreeMap<JobId, ActiveLease>,
    reservations: BTreeMap<JobId, std::sync::Arc<()>>,
    destinations: BTreeMap<JobId, WorkerId>,
    last_generation: BTreeMap<JobId, u64>,
    results: BTreeMap<String, StoredResult>,
    workers: BTreeMap<String, WorkerId>,
    next_id: u64,
    seq: u64,
    leased: u32,
    max_leased: u32,
}

impl Scheduler {
    pub fn new(max_leased: u32) -> Self {
        Self {
            jobs: BTreeMap::new(),
            queue: BinaryHeap::new(),
            leases: BTreeMap::new(),
            reservations: BTreeMap::new(),
            destinations: BTreeMap::new(),
            last_generation: BTreeMap::new(),
            results: BTreeMap::new(),
            workers: BTreeMap::new(),
            next_id: 1,
            seq: 0,
            leased: 0,
            max_leased,
        }
    }

    pub fn register_worker(&mut self, worker: WorkerId) {
        self.workers.insert(worker.as_str().to_owned(), worker);
    }

    pub fn submit(&mut self, priority: u8, deps: BTreeSet<JobId>, max_attempts: u32) -> JobId {
        let id = JobId(self.next_id);
        self.next_id += 1;
        let ready = deps.iter().all(|dep| self.is_succeeded(*dep));
        let impossible = deps.iter().any(|dep| {
            self.jobs
                .get(dep)
                .is_none_or(|parent| matches!(parent.state, JobState::Failed | JobState::Cancelled))
        });
        let state = if max_attempts == 0 {
            JobState::Failed
        } else if impossible {
            JobState::Cancelled
        } else if ready {
            JobState::Ready
        } else {
            JobState::Blocked
        };
        if state == JobState::Ready {
            self.enqueue(id, priority);
        }
        self.jobs.insert(
            id,
            Job {
                id,
                priority,
                deps,
                state,
                attempts: 0,
                max_attempts,
            },
        );
        id
    }

    /// Pin placement across dependency unblocking, expiry and retries.
    /// The embedding selects the destination from authorized inventory.
    pub fn submit_to(
        &mut self,
        destination: &str,
        priority: u8,
        deps: BTreeSet<JobId>,
        max_attempts: u32,
    ) -> Result<JobId, WorkError> {
        let worker = self
            .workers
            .get(destination)
            .ok_or(WorkError::Unknown)?
            .clone();
        let job = self.submit(priority, deps, max_attempts);
        self.destinations.insert(job, worker);
        Ok(job)
    }

    pub fn reserve_to(
        &mut self,
        worker: &str,
        priority: u8,
        deps: BTreeSet<JobId>,
        attempts: u32,
    ) -> Result<Reservation, WorkError> {
        let job = self.submit_to(worker, priority, deps, attempts)?;
        let token = std::sync::Arc::new(());
        self.reservations.insert(job, token.clone());
        Ok(Reservation { job, token })
    }

    fn check_reservation(&self, reservation: &Reservation) -> Result<(), WorkError> {
        if self
            .reservations
            .get(&reservation.job)
            .is_some_and(|t| std::sync::Arc::ptr_eq(t, &reservation.token))
        {
            Ok(())
        } else {
            Err(WorkError::DestinationDenied)
        }
    }

    /// Inspect only the current lease of this scheduler's exact reservation.
    /// Does not renew, claim, release, or confer execution authority.
    pub fn active_reserved(
        &self,
        reservation: &Reservation,
        report: WorkerReport<'_>,
    ) -> Result<Lease, WorkError> {
        self.check_reservation(reservation)?;
        if report.job != reservation.job {
            return Err(WorkError::DestinationDenied);
        }
        self.check_report(report)?;
        self.leases
            .get(&report.job)
            .map(|active| active.lease)
            .ok_or(WorkError::StaleLease)
    }

    pub fn renew_reserved(
        &mut self,
        reservation: &Reservation,
        report: WorkerReport<'_>,
        duration: u64,
        authorized_until: u64,
    ) -> Result<Lease, WorkError> {
        self.check_reservation(reservation)?;
        if report.job != reservation.job {
            return Err(WorkError::DestinationDenied);
        }
        self.renew_checked(report, duration, authorized_until)
    }

    /// Extend only a live lease. Both duration and current authority deadline
    /// come from the scheduler's trusted admission policy, never the worker.
    pub fn renew(
        &mut self,
        report: WorkerReport<'_>,
        duration: u64,
        authorized_until: u64,
    ) -> Result<Lease, WorkError> {
        if self.reservations.contains_key(&report.job) {
            return Err(WorkError::DestinationDenied);
        }
        self.renew_checked(report, duration, authorized_until)
    }

    fn renew_checked(
        &mut self,
        report: WorkerReport<'_>,
        duration: u64,
        authorized_until: u64,
    ) -> Result<Lease, WorkError> {
        self.check_report(report)?;
        let until = report
            .now_unix
            .checked_add(duration)
            .filter(|_| duration != 0)
            .ok_or(WorkError::InvalidLease)?;
        let active = self
            .leases
            .get_mut(&report.job)
            .ok_or(WorkError::StaleLease)?;
        if until > authorized_until {
            return Err(WorkError::DestinationDenied);
        }
        if until < active.lease.until_unix {
            return Err(WorkError::InvalidLease);
        }
        active.issued_at_unix = report.now_unix;
        active.lease.until_unix = until;
        Ok(active.lease)
    }

    pub fn claim(
        &mut self,
        worker: &str,
        generation: u64,
        now_unix: u64,
        lease_secs: u64,
    ) -> Result<Lease, WorkError> {
        self.claim_matching(worker, generation, now_unix, lease_secs, None)
    }

    pub fn claim_reserved(
        &mut self,
        reservation: &Reservation,
        worker: &str,
        generation: u64,
        now_unix: u64,
        lease_secs: u64,
    ) -> Result<Lease, WorkError> {
        self.check_reservation(reservation)?;
        self.claim_matching(
            worker,
            generation,
            now_unix,
            lease_secs,
            Some(reservation.job),
        )
    }

    fn claim_matching(
        &mut self,
        worker: &str,
        generation: u64,
        now_unix: u64,
        lease_secs: u64,
        reserved: Option<JobId>,
    ) -> Result<Lease, WorkError> {
        if !self.workers.contains_key(worker) {
            return Err(WorkError::Unknown);
        }
        let until_unix = now_unix
            .checked_add(lease_secs)
            .filter(|_| generation != 0 && now_unix != 0 && lease_secs != 0)
            .ok_or(WorkError::InvalidLease)?;
        self.release_expired(now_unix);
        if self.leased >= self.max_leased {
            return Err(WorkError::Quota);
        }
        let mut deferred = Vec::new();
        let mut stale = false;
        let ranked = loop {
            let Some(ranked) = self.queue.pop() else {
                break None;
            };
            if !self
                .jobs
                .get(&ranked.id)
                .is_some_and(|job| job.state == JobState::Ready)
            {
                continue;
            }
            if match reserved {
                Some(id) => id != ranked.id,
                None => self.reservations.contains_key(&ranked.id),
            } {
                deferred.push(ranked);
                continue;
            }
            if self
                .destinations
                .get(&ranked.id)
                .is_some_and(|target| target.as_str() != worker)
            {
                deferred.push(ranked);
                continue;
            }
            if self
                .last_generation
                .get(&ranked.id)
                .is_some_and(|last| generation <= *last)
            {
                stale = true;
                deferred.push(ranked);
                continue;
            }
            break Some(ranked);
        };
        let no_match = if !stale {
            WorkError::Unknown
        } else {
            WorkError::StaleLease
        };
        self.queue.extend(deferred);
        let ranked = ranked.ok_or(no_match)?;
        let job = self.jobs.get_mut(&ranked.id).ok_or(WorkError::Unknown)?;
        job.state = JobState::Leased;
        job.attempts = job.attempts.saturating_add(1);
        self.leased = self.leased.saturating_add(1);
        let lease = Lease {
            job: ranked.id,
            generation,
            until_unix,
        };
        self.last_generation.insert(ranked.id, generation);
        self.leases.insert(
            ranked.id,
            ActiveLease {
                lease,
                worker: worker.to_owned(),
                issued_at_unix: now_unix,
            },
        );
        Ok(lease)
    }

    pub fn complete(
        &mut self,
        report: WorkerReport<'_>,
        idempotency_key: &str,
        output: Vec<u8>,
        destination_permit: bool,
    ) -> Result<Vec<u8>, WorkError> {
        if self.reservations.contains_key(&report.job) {
            return Err(WorkError::DestinationDenied);
        }
        self.complete_checked(report, idempotency_key, output, destination_permit)
    }

    pub fn complete_reserved(
        &mut self,
        reservation: &Reservation,
        report: WorkerReport<'_>,
        idempotency_key: &str,
        output: Vec<u8>,
        destination_permit: bool,
    ) -> Result<Vec<u8>, WorkError> {
        self.check_reservation(reservation)?;
        if report.job != reservation.job {
            return Err(WorkError::DestinationDenied);
        }
        self.complete_checked(report, idempotency_key, output, destination_permit)
    }

    fn complete_checked(
        &mut self,
        report: WorkerReport<'_>,
        idempotency_key: &str,
        output: Vec<u8>,
        destination_permit: bool,
    ) -> Result<Vec<u8>, WorkError> {
        if !destination_permit {
            return Err(WorkError::DestinationDenied);
        }
        let WorkerReport {
            worker,
            job,
            generation,
            ..
        } = report;
        let record = self.jobs.get(&job).ok_or(WorkError::Unknown)?;
        if record.state == JobState::Cancelled {
            return Err(WorkError::Cancelled);
        }
        if let Some(prev) = self.results.get(idempotency_key) {
            if prev.job != job || prev.output != output {
                return Err(WorkError::IdempotencyConflict);
            }
            if prev.generation != generation {
                return Err(WorkError::StaleLease);
            }
            if prev.worker != worker {
                return Err(WorkError::WorkerMismatch);
            }
            return Ok(prev.output.clone());
        }
        self.check_report(report)?;
        let record = self.jobs.get_mut(&job).ok_or(WorkError::Unknown)?;
        if record.state == JobState::Cancelled {
            return Err(WorkError::Cancelled);
        }
        record.state = JobState::Succeeded;
        self.leases.remove(&job);
        self.leased = self.leased.saturating_sub(1);
        self.results.insert(
            idempotency_key.to_owned(),
            StoredResult {
                job,
                generation,
                worker: worker.to_owned(),
                output: output.clone(),
            },
        );
        self.unblock();
        Ok(output)
    }

    fn check_report(&self, report: WorkerReport<'_>) -> Result<(), WorkError> {
        let active = self.leases.get(&report.job).ok_or(WorkError::StaleLease)?;
        if active.lease.generation != report.generation {
            return Err(WorkError::StaleLease);
        }
        if active.worker != report.worker {
            return Err(WorkError::WorkerMismatch);
        }
        if report.now_unix < active.issued_at_unix || report.now_unix >= active.lease.until_unix {
            return Err(WorkError::StaleLease);
        }
        Ok(())
    }

    pub fn fail(&mut self, report: WorkerReport<'_>) -> Result<JobState, WorkError> {
        if self.reservations.contains_key(&report.job) {
            return Err(WorkError::DestinationDenied);
        }
        self.fail_checked(report)
    }

    pub fn fail_reserved(
        &mut self,
        reservation: &Reservation,
        report: WorkerReport<'_>,
    ) -> Result<JobState, WorkError> {
        self.check_reservation(reservation)?;
        if report.job != reservation.job {
            return Err(WorkError::DestinationDenied);
        }
        self.fail_checked(report)
    }

    fn fail_checked(&mut self, report: WorkerReport<'_>) -> Result<JobState, WorkError> {
        self.check_report(report)?;
        self.fail_lease(report.job)
    }

    // Internal expiry processing has no worker report and never publishes a result.
    fn fail_lease(&mut self, job: JobId) -> Result<JobState, WorkError> {
        self.leases.remove(&job);
        self.leased = self.leased.saturating_sub(1);
        let record = self.jobs.get_mut(&job).ok_or(WorkError::Unknown)?;
        if record.attempts >= record.max_attempts {
            record.state = JobState::Failed;
            self.cancel_unreachable();
            return Err(WorkError::AttemptsExhausted);
        }
        record.state = JobState::Ready;
        let priority = record.priority;
        self.enqueue(job, priority);
        Ok(JobState::Ready)
    }

    pub fn cancel(&mut self, job: JobId) -> Result<(), WorkError> {
        if !self.jobs.contains_key(&job) {
            return Err(WorkError::Unknown);
        }
        // A terminal outcome must remain immutable, including its
        // idempotent completion receipt and dependent placement decisions.
        if matches!(
            self.state(job),
            Some(JobState::Succeeded | JobState::Failed | JobState::Cancelled)
        ) {
            return Ok(());
        }
        self.mark_cancelled(job);
        self.cancel_unreachable();
        Ok(())
    }

    pub fn state(&self, job: JobId) -> Option<JobState> {
        self.jobs.get(&job).map(|job| job.state)
    }

    fn is_succeeded(&self, id: JobId) -> bool {
        self.jobs
            .get(&id)
            .is_some_and(|job| job.state == JobState::Succeeded)
    }

    fn enqueue(&mut self, id: JobId, priority: u8) {
        self.seq = self.seq.saturating_add(1);
        self.queue.push(Ranked {
            priority,
            seq: self.seq,
            id,
        });
    }

    fn unblock(&mut self) {
        let ready: Vec<JobId> = self
            .jobs
            .values()
            .filter(|job| {
                job.state == JobState::Blocked && job.deps.iter().all(|d| self.is_succeeded(*d))
            })
            .map(|job| job.id)
            .collect();
        for id in ready {
            if let Some(job) = self.jobs.get_mut(&id) {
                job.state = JobState::Ready;
                let priority = job.priority;
                self.enqueue(id, priority);
            }
        }
    }

    fn release_expired(&mut self, now_unix: u64) {
        let expired: Vec<Lease> = self
            .leases
            .values()
            .filter(|active| now_unix >= active.lease.until_unix)
            .map(|active| active.lease)
            .collect();
        for lease in expired {
            let _ = self.fail_lease(lease.job);
        }
    }

    fn mark_cancelled(&mut self, job: JobId) {
        if let Some(record) = self.jobs.get_mut(&job) {
            record.state = JobState::Cancelled;
        }
        if self.leases.remove(&job).is_some() {
            self.leased = self.leased.saturating_sub(1);
        }
    }

    /// A blocked job whose dependency has failed or been cancelled cannot run.
    fn cancel_unreachable(&mut self) {
        loop {
            let doomed: Vec<JobId> = self
                .jobs
                .values()
                .filter(|job| {
                    job.state == JobState::Blocked
                        && job.deps.iter().any(|dep| {
                            self.jobs.get(dep).is_some_and(|parent| {
                                matches!(parent.state, JobState::Cancelled | JobState::Failed)
                            })
                        })
                })
                .map(|job| job.id)
                .collect();
            if doomed.is_empty() {
                break;
            }
            for id in doomed {
                self.mark_cancelled(id);
            }
        }
    }
}

/// Placement budget. Reserving capacity does not grant execution authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceBudget {
    cpu_cap: u32,
    memory_cap: u32,
    cpu_millis: u32,
    memory_mib: u32,
}

impl ResourceBudget {
    pub const fn new(cpu_millis: u32, memory_mib: u32) -> Self {
        Self {
            cpu_cap: cpu_millis,
            memory_cap: memory_mib,
            cpu_millis,
            memory_mib,
        }
    }

    pub fn try_reserve(&mut self, cpu_millis: u32, memory_mib: u32) -> Result<(), WorkError> {
        if cpu_millis > self.cpu_millis || memory_mib > self.memory_mib {
            return Err(WorkError::Quota);
        }
        self.cpu_millis -= cpu_millis;
        self.memory_mib -= memory_mib;
        Ok(())
    }

    /// Return reserved units. Releasing more than is currently held fails
    /// and leaves the budget unchanged.
    pub fn release(&mut self, cpu_millis: u32, memory_mib: u32) -> Result<(), WorkError> {
        let held_cpu = self.cpu_cap.saturating_sub(self.cpu_millis);
        let held_memory = self.memory_cap.saturating_sub(self.memory_mib);
        if cpu_millis > held_cpu || memory_mib > held_memory {
            return Err(WorkError::Quota);
        }
        self.cpu_millis += cpu_millis;
        self.memory_mib += memory_mib;
        Ok(())
    }
}

impl Scheduler {
    /// Off-box work stays closed. A destination permit is not a network and
    /// not a ZERO executor.
    pub const fn dispatch_off_box(&self, _destination_permit: bool) -> Result<(), WorkError> {
        let _ = self;
        Err(WorkError::RemoteUnqualified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(job: JobId, generation: u64, now_unix: u64) -> WorkerReport<'static> {
        WorkerReport {
            worker: "worker-a",
            job,
            generation,
            now_unix,
        }
    }

    #[test]
    fn destination_survives_unblock_expiry_and_retry() {
        let mut s = Scheduler::new(2);
        s.register_worker(WorkerId::parse("worker-a").unwrap());
        s.register_worker(WorkerId::parse("worker-b").unwrap());
        assert_eq!(
            s.submit_to("missing", 1, BTreeSet::new(), 1),
            Err(WorkError::Unknown)
        );
        let parent = s.submit(1, BTreeSet::new(), 1);
        let pinned = s
            .submit_to("worker-a", 99, BTreeSet::from([parent]), 2)
            .unwrap();
        s.claim("worker-a", 1, 10, 5).unwrap();
        s.complete(report(parent, 1, 11), "parent", vec![], true)
            .unwrap();
        let other = s.submit(1, BTreeSet::new(), 1);
        assert_eq!(s.claim("worker-b", 1, 12, 5).unwrap().job, other);
        assert_eq!(s.claim("worker-a", 2, 12, 5).unwrap().job, pinned);
        assert_eq!(s.claim("worker-b", 3, 17, 5), Err(WorkError::Unknown));
        assert_eq!(s.claim("worker-a", 2, 17, 5), Err(WorkError::StaleLease));
        assert_eq!(s.claim("worker-a", 3, 17, 5).unwrap().job, pinned);
        s.complete(report(pinned, 3, 18), "done", vec![], true)
            .unwrap();
    }

    #[test]
    fn heartbeat_cannot_revive_or_steal_a_lease() {
        let mut s = Scheduler::new(1);
        s.register_worker(WorkerId::parse("worker-a").unwrap());
        let id = s.submit(1, BTreeSet::new(), 2);
        s.claim("worker-a", 1, 10, 5).unwrap();
        let r = report(id, 1, 14);
        assert_eq!(
            s.renew(
                WorkerReport {
                    worker: "worker-b",
                    ..r
                },
                6,
                20
            ),
            Err(WorkError::WorkerMismatch)
        );
        assert_eq!(s.renew(r, 7, 20), Err(WorkError::DestinationDenied));
        assert_eq!(s.renew(r, u64::MAX, 20), Err(WorkError::InvalidLease));
        assert_eq!(s.renew(r, 6, 20).unwrap().until_unix, 20);
        assert_eq!(
            s.renew(report(id, 1, 13), 8, 21),
            Err(WorkError::StaleLease)
        );
        assert_eq!(s.claim("worker-a", 2, 15, 5), Err(WorkError::Quota));
        assert_eq!(
            s.renew(report(id, 1, 20), 5, 25),
            Err(WorkError::StaleLease)
        );
        s.claim("worker-a", 2, 20, 5).unwrap();
        assert_eq!(
            s.renew(report(id, 1, 21), 5, 26),
            Err(WorkError::StaleLease)
        );
        s.cancel(id).unwrap();
        assert_eq!(
            s.renew(report(id, 2, 21), 5, 26),
            Err(WorkError::StaleLease)
        );
    }

    #[test]
    fn placement_without_destination_permit_fails_closed() {
        let mut sched = Scheduler::new(2);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let id = sched.submit(1, BTreeSet::new(), 2);
        let lease = sched.claim("worker-a", 7, 10, 5).unwrap();
        assert_eq!(
            sched.complete(
                report(id, lease.generation, 10),
                "k1",
                b"ok".to_vec(),
                false
            ),
            Err(WorkError::DestinationDenied)
        );
        assert_eq!(sched.state(id), Some(JobState::Leased));
        assert_eq!(
            sched.dispatch_off_box(true),
            Err(WorkError::RemoteUnqualified)
        );
    }

    #[test]
    fn completion_replay_is_bound_to_the_original_job_and_generation() {
        let mut sched = Scheduler::new(2);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let first = sched.submit(1, BTreeSet::new(), 1);
        let second = sched.submit(1, BTreeSet::new(), 1);
        assert_eq!(sched.claim("worker-a", 7, 10, 10).unwrap().job, first);
        assert_eq!(sched.claim("worker-a", 8, 10, 10).unwrap().job, second);
        let output = b"same result".to_vec();
        sched
            .complete(report(first, 7, 10), "request-a", output.clone(), true)
            .unwrap();
        assert_eq!(
            sched.complete(report(first, 9, 10), "request-a", output.clone(), true),
            Err(WorkError::StaleLease)
        );
        assert_eq!(
            sched.complete(report(second, 8, 10), "request-a", output.clone(), true),
            Err(WorkError::IdempotencyConflict)
        );
        assert_eq!(sched.state(second), Some(JobState::Leased));
        assert_eq!(
            sched.complete(report(first, 7, 10), "request-a", output.clone(), true),
            Ok(output.clone())
        );
        assert_eq!(
            sched.complete(report(second, 8, 10), "request-b", output.clone(), true),
            Ok(output)
        );
    }

    #[test]
    fn dependencies_priority_retry_and_idempotency() {
        let mut sched = Scheduler::new(4);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let first = sched.submit(1, BTreeSet::new(), 1);
        let second = sched.submit(9, BTreeSet::from([first]), 2);
        let lease = sched.claim("worker-a", 1, 1, 10).unwrap();
        assert_eq!(lease.job, first);
        assert_eq!(
            sched.claim("worker-a", 1, 1, 10).unwrap_err(),
            WorkError::Unknown
        );
        sched
            .complete(report(first, 1, 1), "same", b"one".to_vec(), true)
            .unwrap();
        assert_eq!(
            sched
                .complete(report(first, 1, 1), "same", b"one".to_vec(), true)
                .unwrap(),
            b"one"
        );
        assert_eq!(
            sched.complete(report(first, 1, 1), "same", b"other".to_vec(), true),
            Err(WorkError::IdempotencyConflict)
        );
        let next = sched.claim("worker-a", 2, 1, 10).unwrap();
        assert_eq!(next.job, second);
        assert_eq!(sched.fail(report(second, 1, 1)), Err(WorkError::StaleLease));
        sched.fail(report(second, 2, 1)).unwrap();
        let again = sched.claim("worker-a", 3, 1, 10).unwrap();
        assert_eq!(again.job, second);
        assert_eq!(
            sched.fail(report(second, 3, 1)),
            Err(WorkError::AttemptsExhausted)
        );
        assert_eq!(sched.state(second), Some(JobState::Failed));
    }

    #[test]
    fn higher_priority_is_claimed_first_and_cancel_blocks_completion() {
        let mut sched = Scheduler::new(2);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let low = sched.submit(1, BTreeSet::new(), 1);
        let high = sched.submit(5, BTreeSet::new(), 1);
        let lease = sched.claim("worker-a", 1, 1, 3).unwrap();
        assert_eq!(lease.job, high);
        sched.cancel(high).unwrap();
        assert_eq!(
            sched.complete(report(high, 1, 1), "c", b"x".to_vec(), true),
            Err(WorkError::Cancelled)
        );
        let _ = low;
    }

    #[test]
    fn expired_lease_can_be_reclaimed_under_a_new_generation() {
        let mut sched = Scheduler::new(1);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let id = sched.submit(1, BTreeSet::new(), 3);
        let first = sched.claim("worker-a", 1, 10, 5).unwrap();
        assert_eq!(first.job, id);
        assert_eq!(
            sched.claim("worker-a", 1, 16, 5),
            Err(WorkError::StaleLease)
        );
        assert_eq!(sched.state(id), Some(JobState::Ready));
        let second = sched.claim("worker-a", 2, 16, 5).unwrap();
        assert_eq!(second.generation, 2);
        assert_eq!(
            sched.complete(report(id, 1, 10), "late", b"no".to_vec(), true),
            Err(WorkError::StaleLease)
        );
    }

    #[test]
    fn stale_generation_for_one_job_does_not_block_unrelated_work() {
        let mut sched = Scheduler::new(1);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let retry = sched.submit(9, BTreeSet::new(), 2);
        let independent = sched.submit(1, BTreeSet::new(), 1);
        assert_eq!(sched.claim("worker-a", 5, 10, 5).unwrap().job, retry);
        assert_eq!(sched.claim("worker-a", 5, 16, 5).unwrap().job, independent);
        assert_eq!(sched.state(retry), Some(JobState::Ready));
        sched
            .complete(report(independent, 5, 16), "done", vec![], true)
            .unwrap();
        assert_eq!(sched.claim("worker-a", 6, 17, 5).unwrap().job, retry);
    }

    #[test]
    fn expiry_exhausts_attempts_and_cancels_blocked_dependents() {
        let mut sched = Scheduler::new(1);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let job = sched.submit(1, BTreeSet::new(), 1);
        let dependent = sched.submit(2, BTreeSet::from([job]), 1);
        assert_eq!(sched.claim("worker-a", 1, 10, 5).unwrap().job, job);
        assert_eq!(sched.claim("worker-a", 2, 16, 5), Err(WorkError::Unknown));
        assert_eq!(sched.state(job), Some(JobState::Failed));
        assert_eq!(sched.state(dependent), Some(JobState::Cancelled));
    }

    #[test]
    fn submission_refuses_impossible_dependencies_and_zero_attempts() {
        let mut sched = Scheduler::new(1);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let disabled = sched.submit(9, BTreeSet::new(), 0);
        let dependent = sched.submit(8, BTreeSet::from([disabled]), 1);
        let unknown = sched.submit(7, BTreeSet::from([JobId(999)]), 1);
        let runnable = sched.submit(1, BTreeSet::new(), 1);
        assert_eq!(sched.state(disabled), Some(JobState::Failed));
        assert_eq!(sched.state(dependent), Some(JobState::Cancelled));
        assert_eq!(sched.state(unknown), Some(JobState::Cancelled));
        assert_eq!(sched.claim("worker-a", 1, 10, 5).unwrap().job, runnable);
    }

    #[test]
    fn cancel_preserves_terminal_outcomes_and_replay() {
        let mut sched = Scheduler::new(1);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let job = sched.submit(1, BTreeSet::new(), 1);
        let lease = sched.claim("worker-a", 1, 10, 5).unwrap();
        let output = b"done".to_vec();
        sched
            .complete(
                report(job, lease.generation, 10),
                "key",
                output.clone(),
                true,
            )
            .unwrap();
        sched.cancel(job).unwrap();
        assert_eq!(sched.state(job), Some(JobState::Succeeded));
        assert_eq!(
            sched.complete(
                report(job, lease.generation, 10),
                "key",
                output.clone(),
                true
            ),
            Ok(output)
        );
        let dependent = sched.submit(1, BTreeSet::from([job]), 1);
        assert_eq!(sched.state(dependent), Some(JobState::Ready));
        let failed = sched.submit(9, BTreeSet::new(), 0);
        sched.cancel(failed).unwrap();
        assert_eq!(sched.state(failed), Some(JobState::Failed));
    }

    #[test]
    fn worker_custody_and_expiry_fence_results_and_failure() {
        let mut sched = Scheduler::new(1);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        sched.register_worker(WorkerId::parse("worker-b").unwrap());
        let job = sched.submit(1, BTreeSet::new(), 2);
        assert_eq!(
            sched.claim("worker-a", 0, 10, 5),
            Err(WorkError::InvalidLease)
        );
        assert_eq!(
            sched.claim("worker-a", 1, 10, 0),
            Err(WorkError::InvalidLease)
        );
        let lease = sched.claim("worker-a", 1, 10, 5).unwrap();
        let foreign = WorkerReport {
            worker: "worker-b",
            ..report(job, lease.generation, 11)
        };
        assert_eq!(
            sched.complete(foreign, "receipt", vec![], true),
            Err(WorkError::WorkerMismatch)
        );
        assert_eq!(sched.fail(foreign), Err(WorkError::WorkerMismatch));
        assert_eq!(
            sched.complete(report(job, 1, 9), "receipt", vec![], true),
            Err(WorkError::StaleLease)
        );
        assert_eq!(
            sched.complete(report(job, 1, 15), "receipt", vec![], true),
            Err(WorkError::StaleLease)
        );
        assert_eq!(sched.fail(report(job, 1, 15)), Err(WorkError::StaleLease));
        assert_eq!(sched.state(job), Some(JobState::Leased));
        let next = sched.claim("worker-b", 2, 15, 5).unwrap();
        let owner = WorkerReport {
            worker: "worker-b",
            ..report(job, next.generation, 16)
        };
        assert_eq!(sched.complete(owner, "receipt", vec![1], true), Ok(vec![1]));
        assert_eq!(
            sched.complete(report(job, 2, 16), "receipt", vec![1], true),
            Err(WorkError::WorkerMismatch)
        );
        assert_eq!(sched.complete(owner, "receipt", vec![1], true), Ok(vec![1]));
    }

    #[test]
    fn resource_budget_does_not_oversubscribe() {
        let mut budget = ResourceBudget::new(100, 64);
        budget.try_reserve(40, 16).unwrap();
        assert_eq!(budget.try_reserve(70, 1), Err(WorkError::Quota));
        budget.try_reserve(60, 48).unwrap();
        assert_eq!(budget.try_reserve(1, 1), Err(WorkError::Quota));
        assert_eq!(budget.release(101, 0), Err(WorkError::Quota));
        assert_eq!(budget.release(0, 65), Err(WorkError::Quota));
        budget.release(100, 64).unwrap();
        assert_eq!(budget.release(1, 0), Err(WorkError::Quota));
        budget.try_reserve(100, 64).unwrap();
    }

    #[test]
    fn cancelling_or_failing_a_dependency_cancels_blocked_work() {
        let mut sched = Scheduler::new(2);
        sched.register_worker(WorkerId::parse("worker-a").unwrap());
        let parent = sched.submit(1, BTreeSet::new(), 1);
        let child = sched.submit(1, BTreeSet::from([parent]), 1);
        let grandchild = sched.submit(1, BTreeSet::from([child]), 1);
        let other = sched.submit(3, BTreeSet::new(), 1);
        sched.cancel(parent).unwrap();
        assert_eq!(sched.state(parent), Some(JobState::Cancelled));
        assert_eq!(sched.state(child), Some(JobState::Cancelled));
        assert_eq!(sched.state(grandchild), Some(JobState::Cancelled));
        let lease = sched.claim("worker-a", 1, 1, 5).unwrap();
        assert_eq!(lease.job, other);
        assert_eq!(sched.cancel(JobId(99)), Err(WorkError::Unknown));

        let mut retry = Scheduler::new(2);
        retry.register_worker(WorkerId::parse("worker-a").unwrap());
        let once = retry.submit(1, BTreeSet::new(), 1);
        let waiting = retry.submit(1, BTreeSet::from([once]), 1);
        let held = retry.claim("worker-a", 4, 1, 5).unwrap();
        assert_eq!(
            retry.fail(report(once, held.generation, 1)),
            Err(WorkError::AttemptsExhausted)
        );
        assert_eq!(retry.state(once), Some(JobState::Failed));
        assert_eq!(retry.state(waiting), Some(JobState::Cancelled));
        assert_eq!(retry.claim("worker-a", 5, 1, 5), Err(WorkError::Unknown));
    }
}
