//! Scheduler placement only. The embedding supplies verified session identity,
//! trusted receive time and current authorization. No execution permit is issued.
pub mod workflow;
use crate::Runtime;
use amf_contracts::Identifier;
use amf_core::{
    workflow_dispatch::WorkflowClock,
    workflow_runtime::{authenticate_workflow_worker, WorkflowWorkerAuthenticator},
};
use mh_contracts::{BoundedName, IdentityKind};
use mh_session::HeartbeatClock;
use mh_ssdb::worker_generations::WorkerGenerations;
use mh_workload::{JobId, Lease, WorkError, WorkerId, WorkerReport};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug)]
pub struct WorkerSession<'a> {
    pub tenant: &'a str,
    pub agent: &'a str,
    pub credential: u64,
    /// Control epoch captured when the transport authenticated the agent.
    pub control_generation: u64,
    pub generation: u64,
    pub now: u64,
    pub authorized_until: u64,
    pub availability_window: u64,
}

/// One worker lifecycle call authenticated outside the scheduler lock.
pub struct AuthenticatedWorkerSession<'a> {
    session: WorkerSession<'a>,
    clock: &'a dyn WorkflowClock,
    generation_authority: GenerationAuthority,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GenerationAuthority {
    Unchecked,
    Claimed,
    Confirmed,
}

impl<'a> AuthenticatedWorkerSession<'a> {
    pub fn verify<A: WorkflowWorkerAuthenticator>(
        mut session: WorkerSession<'a>,
        authority: &A,
        credential: &[u8],
        clock: &'a dyn WorkflowClock,
    ) -> Result<Self, WorkError> {
        let tenant = Identifier::parse(session.tenant).map_err(|_| WorkError::DestinationDenied)?;
        let worker = Identifier::parse(session.agent).map_err(|_| WorkError::DestinationDenied)?;
        let now = clock.now_unix();
        if now < session.now {
            return Err(WorkError::DestinationDenied);
        }
        let proof = authenticate_workflow_worker(authority, &tenant, &worker, credential, now)
            .map_err(|_| WorkError::DestinationDenied)?;
        session.now = now;
        session.authorized_until = session.authorized_until.min(proof.expires_at_unix());
        Ok(Self {
            session,
            clock,
            generation_authority: GenerationAuthority::Unchecked,
        })
    }

    /// Authenticate and reserve this connection generation before acquiring
    /// the scheduler lock. A failed admission never frees the reservation.
    pub fn verify_and_claim_generation<A: WorkflowWorkerAuthenticator>(
        session: WorkerSession<'a>,
        authority: &A,
        credential: &[u8],
        clock: &'a dyn WorkflowClock,
        generations: &WorkerGenerations,
    ) -> Result<Self, WorkError> {
        let mut verified = Self::verify(session, authority, credential, clock)?;
        if verified.session.now >= verified.session.authorized_until {
            return Err(WorkError::DestinationDenied);
        }
        let tenant =
            BoundedName::parse(session.tenant).map_err(|_| WorkError::DestinationDenied)?;
        let worker = BoundedName::parse(session.agent).map_err(|_| WorkError::DestinationDenied)?;
        generations
            .claim(&tenant, &worker, session.generation)
            .map_err(|_| WorkError::DestinationDenied)?;
        verified.generation_authority = GenerationAuthority::Claimed;
        Ok(verified)
    }

    /// A destination runtime can admit a new transport after restart without
    /// guessing its previous counter. Authenticate first; allocate once from
    /// native storage; never retry a conflicted or uncertain claim here.
    pub fn verify_and_claim_next_generation<A: WorkflowWorkerAuthenticator>(
        session: WorkerSession<'a>,
        authority: &A,
        credential: &[u8],
        clock: &'a dyn WorkflowClock,
        generations: &WorkerGenerations,
    ) -> Result<Self, WorkError> {
        if session.generation != 0 {
            return Err(WorkError::DestinationDenied);
        }
        let mut verified = Self::verify(session, authority, credential, clock)?;
        if verified.session.now >= verified.session.authorized_until {
            return Err(WorkError::DestinationDenied);
        }
        let tenant =
            BoundedName::parse(session.tenant).map_err(|_| WorkError::DestinationDenied)?;
        let worker = BoundedName::parse(session.agent).map_err(|_| WorkError::DestinationDenied)?;
        verified.session.generation = generations
            .claim_next(&tenant, &worker)
            .map_err(|_| WorkError::DestinationDenied)?;
        verified.generation_authority = GenerationAuthority::Claimed;
        Ok(verified)
    }

    /// Check fresh identity and the stored generation outside the scheduler
    /// lock. This proof is for heartbeat refresh, not connection admission.
    pub fn verify_current_generation<A: WorkflowWorkerAuthenticator>(
        session: WorkerSession<'a>,
        authority: &A,
        credential: &[u8],
        clock: &'a dyn WorkflowClock,
        generations: &WorkerGenerations,
    ) -> Result<Self, WorkError> {
        let mut verified = Self::verify(session, authority, credential, clock)?;
        if verified.session.now >= verified.session.authorized_until {
            return Err(WorkError::DestinationDenied);
        }
        let tenant =
            BoundedName::parse(session.tenant).map_err(|_| WorkError::DestinationDenied)?;
        let worker = BoundedName::parse(session.agent).map_err(|_| WorkError::DestinationDenied)?;
        generations
            .require_current(&tenant, &worker, session.generation)
            .map_err(|_| WorkError::DestinationDenied)?;
        verified.generation_authority = GenerationAuthority::Confirmed;
        Ok(verified)
    }

    fn current(self) -> Result<WorkerSession<'a>, WorkError> {
        let now = self.clock.now_unix();
        if now < self.session.now || now >= self.session.authorized_until {
            return Err(WorkError::DestinationDenied);
        }
        Ok(WorkerSession {
            now,
            ..self.session
        })
    }
}

/// Owns the authenticated lifecycle of one existing worker transport.
/// Credentials are supplied per authentication; this handle never stores them.
/// A failed heartbeat or generation check retires the local link. Reconnection
/// requires a strictly newer durable claim, not resurrection of this handle.
#[must_use]
pub struct WorkerConnection<'a> {
    runtime: &'a std::sync::Mutex<Runtime>,
    generations: &'a WorkerGenerations,
    clock: &'a dyn WorkflowClock,
    session: Option<WorkerSession<'a>>,
}

impl<'a> WorkerConnection<'a> {
    pub fn admit<A: WorkflowWorkerAuthenticator>(
        runtime: &'a std::sync::Mutex<Runtime>,
        generations: &'a WorkerGenerations,
        clock: &'a dyn WorkflowClock,
        session: WorkerSession<'a>,
        authority: &A,
        credential: &[u8],
    ) -> Result<Self, WorkError> {
        let mut proof = AuthenticatedWorkerSession::verify(session, authority, credential, clock)?;
        if session.generation == 0 {
            return Err(WorkError::DestinationDenied);
        }
        Self::preflight(runtime, &proof)?;
        let tenant =
            BoundedName::parse(session.tenant).map_err(|_| WorkError::DestinationDenied)?;
        let worker = BoundedName::parse(session.agent).map_err(|_| WorkError::DestinationDenied)?;
        generations
            .claim(&tenant, &worker, session.generation)
            .map_err(|_| WorkError::DestinationDenied)?;
        proof.generation_authority = GenerationAuthority::Claimed;
        Self::admit_verified(runtime, generations, clock, proof)
    }

    /// For an independently authenticated new connection, let the durable
    /// application store allocate its generation. The input generation must
    /// be zero; returned sessions always contain a nonzero allocated value.
    pub fn admit_next<A: WorkflowWorkerAuthenticator>(
        runtime: &'a std::sync::Mutex<Runtime>,
        generations: &'a WorkerGenerations,
        clock: &'a dyn WorkflowClock,
        session: WorkerSession<'a>,
        authority: &A,
        credential: &[u8],
    ) -> Result<Self, WorkError> {
        if session.generation != 0 {
            return Err(WorkError::DestinationDenied);
        }
        let mut proof = AuthenticatedWorkerSession::verify(session, authority, credential, clock)?;
        Self::preflight(runtime, &proof)?;
        let tenant =
            BoundedName::parse(session.tenant).map_err(|_| WorkError::DestinationDenied)?;
        let worker = BoundedName::parse(session.agent).map_err(|_| WorkError::DestinationDenied)?;
        proof.session.generation = generations
            .claim_next(&tenant, &worker)
            .map_err(|_| WorkError::DestinationDenied)?;
        proof.generation_authority = GenerationAuthority::Claimed;
        Self::admit_verified(runtime, generations, clock, proof)
    }

    // The preliminary check must not change local state or hold the lock
    // over native storage. Admission rechecks after the durable reservation;
    // an intervening local revocation still burns, but never admits, that ID.
    fn preflight(
        runtime: &std::sync::Mutex<Runtime>,
        proof: &AuthenticatedWorkerSession<'_>,
    ) -> Result<(), WorkError> {
        let now = proof.clock.now_unix();
        if now < proof.session.now || now >= proof.session.authorized_until {
            return Err(WorkError::DestinationDenied);
        }
        runtime
            .lock()
            .map_err(|_| WorkError::DestinationDenied)?
            .check_connection_enrollment(WorkerSession {
                now,
                ..proof.session
            })
    }

    fn admit_verified(
        runtime: &'a std::sync::Mutex<Runtime>,
        generations: &'a WorkerGenerations,
        clock: &'a dyn WorkflowClock,
        proof: AuthenticatedWorkerSession<'a>,
    ) -> Result<Self, WorkError> {
        let admitted = proof.session;
        runtime
            .lock()
            .map_err(|_| WorkError::DestinationDenied)?
            .connect_authenticated_worker(proof)?;
        let mut connection = Self {
            runtime,
            generations,
            clock,
            session: Some(admitted),
        };
        connection.current_session()?;
        Ok(connection)
    }

    /// A transport heartbeat requires fresh independent authentication and
    /// checks the persistent fence outside the scheduler lock.
    pub fn heartbeat<A: WorkflowWorkerAuthenticator>(
        &mut self,
        authority: &A,
        credential: &[u8],
    ) -> Result<(), WorkError> {
        let result = (|| {
            let previous = self.session.ok_or(WorkError::DestinationDenied)?;
            let proof = AuthenticatedWorkerSession::verify_current_generation(
                previous,
                authority,
                credential,
                self.clock,
                self.generations,
            )?;
            let refreshed = proof.session;
            self.runtime
                .lock()
                .map_err(|_| WorkError::DestinationDenied)?
                .authenticated_worker_heartbeat(proof)?;
            self.session = Some(refreshed);
            Ok(())
        })();
        if result.is_err() {
            let _ = self.disconnect();
        }
        result
    }

    /// Current scheduler admission only, not a new execution grant. Call at
    /// operation boundaries, not in a tight polling loop. WorkerCustody and
    /// independent destination authorization remain mandatory for dispatch.
    pub fn current_session(&mut self) -> Result<WorkerSession<'a>, WorkError> {
        let result = (|| {
            let session = self.session.ok_or(WorkError::DestinationDenied)?;
            let now = self.clock.now_unix();
            if now < session.now || now >= session.authorized_until {
                return Err(WorkError::DestinationDenied);
            }
            let tenant =
                BoundedName::parse(session.tenant).map_err(|_| WorkError::DestinationDenied)?;
            let agent =
                BoundedName::parse(session.agent).map_err(|_| WorkError::DestinationDenied)?;
            self.generations
                .require_current(&tenant, &agent, session.generation)
                .map_err(|_| WorkError::DestinationDenied)?;
            let checked = self.clock.now_unix();
            if checked < now || checked >= session.authorized_until {
                return Err(WorkError::DestinationDenied);
            }
            let current = WorkerSession {
                now: checked,
                ..session
            };
            self.runtime
                .lock()
                .map_err(|_| WorkError::DestinationDenied)?
                .live_worker(current)?;
            self.session = Some(current);
            Ok(current)
        })();
        if result.is_err() {
            let _ = self.disconnect();
        }
        result
    }

    /// Explicit transport shutdown. Retain the durable generation: no stale
    /// callback can reuse it. A delayed shutdown never retires a newer link.
    pub fn disconnect(&mut self) -> Result<(), WorkError> {
        let Some(session) = self.session.take() else {
            return Ok(());
        };
        self.runtime
            .lock()
            .map_err(|_| WorkError::DestinationDenied)?
            .disconnect_worker(session)
    }
}

impl Drop for WorkerConnection<'_> {
    fn drop(&mut self) {
        // Explicit disconnect is required for deterministic shutdown. Avoid
        // deadlocking if unwinding while the embedding holds the scheduler
        // lock; in that case the existing heartbeat window bounds liveness.
        if let Some(session) = self.session.take() {
            if let Ok(mut runtime) = self.runtime.try_lock() {
                let _ = runtime.disconnect_worker(session);
            }
        }
    }
}

#[derive(Debug)]
pub struct Placement {
    reservation: mh_workload::Reservation,
    // Numeric job IDs may be reused by another scheduler or after a restart.
    placement_id: [u8; 32],
    tenant: String,
    agent: String,
    credential: u64,
    capability: String,
    deadline: u64,
}

/// Trusted invocation context from the embedding, separate from the
/// peer-supplied Open. No addresses or authorization keys come from the frame.
pub struct WorkerInvocation<'a> {
    pub caller: &'a str,
    pub service: &'a str,
    pub nonce: [u8; 16],
    pub policy_revision: u64,
    pub payload: &'a [u8],
}

impl Placement {
    pub fn job(&self) -> JobId {
        self.reservation.job()
    }
}

/// One entry per enrolled agent. Retain the last generation after disconnect
/// so a delayed transport callback cannot resurrect the old connection.
pub(super) struct WorkerLink {
    control: u64,
    tenant: String,
    credential: u64,
    generation: u64,
    deadline: u64,
    heartbeat: HeartbeatClock,
    connected: bool,
}

impl WorkerLink {
    fn matches(&self, s: WorkerSession<'_>, control: u64) -> bool {
        self.connected
            && self.control == s.control_generation
            && self.control == control
            && self.tenant == s.tenant
            && self.credential == s.credential
            && self.generation == s.generation
    }
}

impl Runtime {
    /// Admit a connection only after independent authentication and a durable
    /// generation claim. Checking an existing claim cannot admit a new connection.
    pub fn connect_authenticated_worker(
        &mut self,
        session: AuthenticatedWorkerSession<'_>,
    ) -> Result<(), WorkError> {
        if session.generation_authority != GenerationAuthority::Claimed {
            return Err(WorkError::DestinationDenied);
        }
        self.connect_worker(session.current()?)
    }

    /// Refresh liveness after fresh authentication and a current stored
    /// generation check. A claim used to admit a connection is not a heartbeat.
    pub fn authenticated_worker_heartbeat(
        &mut self,
        session: AuthenticatedWorkerSession<'_>,
    ) -> Result<(), WorkError> {
        if session.generation_authority != GenerationAuthority::Confirmed {
            return Err(WorkError::DestinationDenied);
        }
        self.worker_heartbeat(session.current()?)
    }

    /// Called after the embedding verifies the peer and its grant. A new
    /// connection is itself a liveness observation. Old lease generations
    /// are never transferred implicitly.
    fn check_connection_enrollment(&self, s: WorkerSession<'_>) -> Result<(), WorkError> {
        let control = self.sessions.current();
        if control == 0
            || s.control_generation != control
            || s.credential == 0
            || s.now == 0
            || s.now >= s.authorized_until
            || s.availability_window == 0
        {
            return Err(WorkError::DestinationDenied);
        }
        if self
            .worker_links
            .get(s.agent)
            .is_some_and(|old| s.generation != 0 && old.generation >= s.generation)
        {
            return Err(WorkError::StaleLease);
        }
        // A fresh verified connection may arrive after a long outage.
        // Check revocation, credential, budget and time before recording it.
        let agent = self
            .agents
            .present(s.agent, s.credential, s.now, s.authorized_until, u64::MAX)
            .map_err(|_| WorkError::DestinationDenied)?;
        if agent.tenant.as_str() != s.tenant || agent.kind != IdentityKind::Agent {
            return Err(WorkError::DestinationDenied);
        }
        Ok(())
    }

    pub fn connect_worker(&mut self, s: WorkerSession<'_>) -> Result<(), WorkError> {
        if s.generation == 0 {
            return Err(WorkError::DestinationDenied);
        }
        self.check_connection_enrollment(s)?;
        let control = self.sessions.current();
        self.agents
            .record_heartbeat(s.tenant, s.agent, s.credential, s.now)
            .map_err(|_| WorkError::DestinationDenied)?;
        let mut heartbeat = HeartbeatClock::new(s.availability_window);
        heartbeat.beat(s.now);
        self.worker_links.insert(
            s.agent.to_owned(),
            WorkerLink {
                control,
                tenant: s.tenant.into(),
                credential: s.credential,
                generation: s.generation,
                deadline: s.authorized_until,
                heartbeat,
                connected: true,
            },
        );
        Ok(())
    }

    fn live_worker(&self, s: WorkerSession<'_>) -> Result<(), WorkError> {
        let link = self
            .worker_links
            .get(s.agent)
            .ok_or(WorkError::DestinationDenied)?;
        if !link.matches(s, self.sessions.current())
            || s.now >= s.authorized_until
            || s.authorized_until > link.deadline
            || link.heartbeat.check(s.now).is_err()
        {
            return Err(WorkError::DestinationDenied);
        }
        Ok(())
    }

    /// A missed heartbeat window requires a fresh authenticated generation.
    pub fn worker_heartbeat(&mut self, s: WorkerSession<'_>) -> Result<(), WorkError> {
        self.live_worker(s)?;
        self.agents
            .record_heartbeat(s.tenant, s.agent, s.credential, s.now)
            .map_err(|_| WorkError::DestinationDenied)?;
        let link = self
            .worker_links
            .get_mut(s.agent)
            .ok_or(WorkError::DestinationDenied)?;
        link.deadline = link.deadline.min(s.authorized_until);
        link.heartbeat.beat(s.now);
        Ok(())
    }

    pub fn disconnect_worker(&mut self, s: WorkerSession<'_>) -> Result<(), WorkError> {
        let link = self
            .worker_links
            .get_mut(s.agent)
            .ok_or(WorkError::DestinationDenied)?;
        if !link.matches(s, self.sessions.current()) {
            return Err(WorkError::StaleLease);
        }
        link.connected = false;
        Ok(())
    }

    fn check_worker(&self, s: WorkerSession<'_>, capability: &str) -> Result<(), WorkError> {
        self.live_worker(s)?;
        if capability.is_empty() {
            return Err(WorkError::DestinationDenied);
        }
        let agent = self
            .agents
            .present(
                s.agent,
                s.credential,
                s.now,
                s.authorized_until,
                s.availability_window,
            )
            .map_err(|_| WorkError::DestinationDenied)?;
        if agent.kind != IdentityKind::Agent
            || agent.tenant.as_str() != s.tenant
            || agent.last_seen_unix == 0
            || !agent.capabilities.contains(capability)
        {
            return Err(WorkError::DestinationDenied);
        }
        Ok(())
    }

    pub fn place_worker_job(
        &mut self,
        s: WorkerSession<'_>,
        capability: &str,
        priority: u8,
        dependencies: BTreeSet<JobId>,
        attempts: u32,
    ) -> Result<Placement, WorkError> {
        self.check_worker(s, capability)?;
        let worker = WorkerId::parse(s.agent).map_err(|_| WorkError::DestinationDenied)?;
        let mut placement_id = [0; 32];
        getrandom::fill(&mut placement_id).map_err(|_| WorkError::DestinationDenied)?;
        self.scheduler.register_worker(worker);
        let reservation = self
            .scheduler
            .reserve_to(s.agent, priority, dependencies, attempts)?;
        Ok(Placement {
            placement_id,
            reservation,
            tenant: s.tenant.into(),
            agent: s.agent.into(),
            credential: s.credential,
            capability: capability.into(),
            deadline: s.authorized_until,
        })
    }

    fn worker_report<'a>(
        &self,
        p: &Placement,
        s: WorkerSession<'a>,
    ) -> Result<WorkerReport<'a>, WorkError> {
        if p.tenant != s.tenant || p.agent != s.agent || p.credential != s.credential {
            return Err(WorkError::WorkerMismatch);
        }
        self.check_worker(s, &p.capability)?;
        if s.now >= p.deadline {
            return Err(WorkError::DestinationDenied);
        }
        Ok(WorkerReport {
            worker: s.agent,
            job: p.job(),
            generation: s.generation,
            now_unix: s.now,
        })
    }

    /// Bind AMF's canonical argument digest to the exact ANP request, current
    /// connection generations and application bytes. The returned scope is
    /// only an input to Guard. It confers no destination or ZERO permit.
    pub fn worker_invocation_scope(
        &self,
        p: &Placement,
        s: WorkerSession<'_>,
        open: &mh_anp::routing::Frame,
        invocation: WorkerInvocation<'_>,
    ) -> Result<amf_contracts::InvocationScope, WorkError> {
        let report = self.worker_report(p, s)?;
        let lease = self.scheduler.active_reserved(&p.reservation, report)?;
        let route = open
            .open_route()
            .map_err(|_| WorkError::DestinationDenied)?;
        if route.service != invocation.service
            || route.operation != p.capability
            || route.destination != s.agent
        {
            return Err(WorkError::DestinationDenied);
        }
        let mut transcript = b"mh/anp/worker-invocation/v2\0".to_vec();
        transcript.extend(p.placement_id);
        for number in [
            s.control_generation,
            s.generation,
            s.credential,
            lease.until_unix,
        ] {
            transcript.extend(number.to_be_bytes());
        }
        // The Open has a canonical length prefix. Hash the application bytes
        // separately to keep the additional memory bounded.
        transcript.extend(open.as_bytes());
        transcript.extend(amf_contracts::sha256_digest(invocation.payload).as_bytes());
        let scope = mh_amf::invocation(
            s.tenant,
            invocation.caller,
            invocation.service,
            &p.capability,
            &transcript,
            p.deadline.min(s.authorized_until).min(lease.until_unix),
            invocation.nonce,
            invocation.policy_revision,
        )
        .map_err(|_| WorkError::DestinationDenied)?;
        scope.validate().map_err(|_| WorkError::DestinationDenied)?;
        Ok(scope)
    }

    /// Rebuild the scope from current custody at AMF admission. Never
    /// consume a caller-supplied cached scope after a disconnect or renewal.
    /// This consumes the grant only. ZERO and destination checks remain separate.
    pub fn consume_worker_grant(
        &self,
        guard: &mh_amf::LaboratoryGuard,
        placement: &Placement,
        session: WorkerSession<'_>,
        open: &mh_anp::routing::Frame,
        invocation: WorkerInvocation<'_>,
    ) -> Result<(), WorkError> {
        let scope = self.worker_invocation_scope(placement, session, open, invocation)?;
        guard
            .authorize(&scope, session.now)
            .map_err(|_| WorkError::DestinationDenied)
    }

    pub fn fail_worker_job(
        &mut self,
        p: &Placement,
        s: WorkerSession<'_>,
    ) -> Result<mh_workload::JobState, WorkError> {
        let report = self.worker_report(p, s)?;
        self.scheduler.fail_reserved(&p.reservation, report)
    }

    /// Receipt admission still requires independent destination approval.
    /// This method never starts an execution or grants a remote permit.
    pub fn record_worker_result(
        &mut self,
        p: &Placement,
        s: WorkerSession<'_>,
        key: &str,
        output: Vec<u8>,
        destination_permit: bool,
    ) -> Result<Vec<u8>, WorkError> {
        let report = self.worker_report(p, s)?;
        self.scheduler
            .complete_reserved(&p.reservation, report, key, output, destination_permit)
    }

    pub fn claim_worker_job(
        &mut self,
        p: &Placement,
        s: WorkerSession<'_>,
        duration: u64,
    ) -> Result<Lease, WorkError> {
        self.worker_report(p, s)?;
        if s.now
            .checked_add(duration)
            .is_none_or(|end| end > p.deadline.min(s.authorized_until))
        {
            return Err(WorkError::DestinationDenied);
        }
        self.scheduler
            .claim_reserved(&p.reservation, s.agent, s.generation, s.now, duration)
    }

    /// Heartbeats are recorded separately after transport verification.
    /// Renewal cannot refresh its own liveness or extend the original grant.
    pub fn renew_worker_job(
        &mut self,
        p: &Placement,
        s: WorkerSession<'_>,
        duration: u64,
    ) -> Result<Lease, WorkError> {
        let report = self.worker_report(p, s)?;
        self.scheduler.renew_reserved(
            &p.reservation,
            report,
            duration,
            p.deadline.min(s.authorized_until),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mh_agent::{Agent, AgentId};
    use mh_contracts::{BoundedName, DeploymentMode};
    fn fixture() -> (Runtime, WorkerSession<'static>) {
        let mut r = Runtime::laboratory(DeploymentMode::Embedded);
        r.sessions.admit(3).unwrap();
        r.agents
            .register(Agent {
                id: AgentId::parse("east").unwrap(),
                kind: IdentityKind::Agent,
                tenant: BoundedName::parse("ship").unwrap(),
                capabilities: BTreeSet::from(["read".into()]),
                credential_version: 1,
                revoked: false,
                budget_remaining: 1,
                last_seen_unix: 10,
            })
            .unwrap();
        let s = WorkerSession {
            tenant: "ship",
            agent: "east",
            credential: 1,
            control_generation: 3,
            generation: 3,
            now: 10,
            authorized_until: 20,
            availability_window: 2,
        };
        r.connect_worker(s).unwrap();
        (r, s)
    }

    #[test]
    fn authenticated_worker_lifecycle_checks_fresh_authority_and_generation() {
        use std::cell::Cell;

        struct Authority(Cell<bool>);
        impl WorkflowWorkerAuthenticator for Authority {
            fn authorize_worker(
                &self,
                tenant: &Identifier,
                worker: &Identifier,
                digest: &str,
                _: u64,
            ) -> Option<u64> {
                (self.0.get()
                    && tenant.as_str() == "ship"
                    && worker.as_str() == "east"
                    && digest == amf_contracts::sha256_digest(&[1; 16]))
                .then_some(15)
            }
        }
        struct Clock(Cell<u64>);
        impl WorkflowClock for Clock {
            fn now_unix(&self) -> u64 {
                self.0.get()
            }
        }

        let (mut runtime, session) = fixture();
        let authority = Authority(Cell::new(true));
        let clock = Clock(Cell::new(10));
        let next = WorkerSession {
            generation: 4,
            ..session
        };
        let auth = |s| AuthenticatedWorkerSession::verify(s, &authority, &[1; 16], &clock);
        let generations = WorkerGenerations::from_store(
            Box::new(amf_storage::MemoryKvStore::default()),
            BoundedName::parse("terminal").unwrap(),
        );
        let persistent_auth = |s, credential: &[u8]| {
            AuthenticatedWorkerSession::verify_and_claim_generation(
                s,
                &authority,
                credential,
                &clock,
                &generations,
            )
        };
        assert!(persistent_auth(next, &[0; 16]).is_err());
        assert!(matches!(
            runtime.connect_authenticated_worker(auth(next).unwrap()),
            Err(WorkError::DestinationDenied)
        ));
        runtime
            .connect_authenticated_worker(persistent_auth(next, &[1; 16]).unwrap())
            .unwrap();
        let heartbeat_auth = |s| {
            AuthenticatedWorkerSession::verify_current_generation(
                s,
                &authority,
                &[1; 16],
                &clock,
                &generations,
            )
        };
        assert!(heartbeat_auth(session).is_err());
        assert!(runtime
            .authenticated_worker_heartbeat(auth(next).unwrap())
            .is_err());
        clock.0.set(11);
        runtime
            .authenticated_worker_heartbeat(heartbeat_auth(next).unwrap())
            .unwrap();
        assert!(runtime
            .connect_authenticated_worker(heartbeat_auth(next).unwrap())
            .is_err());
        let (mut restarted, _) = fixture();
        assert!(persistent_auth(next, &[1; 16]).is_err());
        assert!(matches!(
            restarted.connect_authenticated_worker(auth(next).unwrap()),
            Err(WorkError::DestinationDenied)
        ));
        restarted
            .connect_authenticated_worker(
                persistent_auth(
                    WorkerSession {
                        generation: 5,
                        ..next
                    },
                    &[1; 16],
                )
                .unwrap(),
            )
            .unwrap();
        // A different runtime has now reserved and admitted generation 5.
        // Fresh identity alone no longer authorizes the old generation.
        assert!(auth(next).is_ok());
        assert!(heartbeat_auth(next).is_err());
        let newer = WorkerSession {
            generation: 5,
            ..next
        };
        authority.0.set(false);
        assert!(heartbeat_auth(newer).is_err());
        authority.0.set(true);
        let expired = heartbeat_auth(newer).unwrap();
        clock.0.set(15);
        assert!(restarted.authenticated_worker_heartbeat(expired).is_err());
    }

    #[test]
    fn worker_connection_retires_failed_heartbeat_and_superseded_links() {
        use std::{cell::Cell, sync::Mutex};

        struct Authority(Cell<bool>);
        impl WorkflowWorkerAuthenticator for Authority {
            fn authorize_worker(
                &self,
                _: &Identifier,
                _: &Identifier,
                digest: &str,
                _: u64,
            ) -> Option<u64> {
                (self.0.get() && digest == amf_contracts::sha256_digest(&[1; 16])).then_some(19)
            }
        }
        struct Clock(Cell<u64>);
        impl WorkflowClock for Clock {
            fn now_unix(&self) -> u64 {
                self.0.get()
            }
        }

        let (r, session) = fixture();
        let runtime = Mutex::new(r);
        let clock = Clock(Cell::new(10));
        let authority = Authority(Cell::new(true));
        let generations = WorkerGenerations::from_store(
            Box::new(amf_storage::MemoryKvStore::default()),
            BoundedName::parse("connection-test").unwrap(),
        );
        let mut first = WorkerConnection::admit(
            &runtime,
            &generations,
            &clock,
            WorkerSession {
                generation: 4,
                ..session
            },
            &authority,
            &[1; 16],
        )
        .unwrap();
        clock.0.set(11);
        first.heartbeat(&authority, &[1; 16]).unwrap();
        let old = first.current_session().unwrap();
        authority.0.set(false);
        assert!(first.heartbeat(&authority, &[1; 16]).is_err());
        assert!(runtime.lock().unwrap().live_worker(old).is_err());
        authority.0.set(true);
        assert!(WorkerConnection::admit(
            &runtime,
            &generations,
            &clock,
            WorkerSession {
                generation: 4,
                ..session
            },
            &authority,
            &[1; 16],
        )
        .is_err());
        let mut second = WorkerConnection::admit(
            &runtime,
            &generations,
            &clock,
            WorkerSession {
                generation: 5,
                ..session
            },
            &authority,
            &[1; 16],
        )
        .unwrap();
        let mut third = WorkerConnection::admit(
            &runtime,
            &generations,
            &clock,
            WorkerSession {
                generation: 6,
                ..session
            },
            &authority,
            &[1; 16],
        )
        .unwrap();
        assert!(second.current_session().is_err());
        let current = third.current_session().unwrap();
        // A locally stale credential/control epoch must not spend the next
        // durable generation, even when the external Auth check succeeds.
        for invalid in [
            WorkerSession {
                generation: 0,
                credential: session.credential + 1,
                ..session
            },
            WorkerSession {
                generation: 0,
                control_generation: 0,
                ..session
            },
            WorkerSession {
                generation: 0,
                tenant: "foreign",
                ..session
            },
        ] {
            assert!(WorkerConnection::admit_next(
                &runtime,
                &generations,
                &clock,
                invalid,
                &authority,
                &[1; 16],
            )
            .is_err());
        }
        assert!(WorkerConnection::admit(
            &runtime,
            &generations,
            &clock,
            WorkerSession {
                generation: 100,
                credential: session.credential + 1,
                ..session
            },
            &authority,
            &[1; 16],
        )
        .is_err());
        assert_eq!(third.current_session().unwrap().generation, 6);
        drop(second);
        assert!(runtime.lock().unwrap().live_worker(current).is_ok());
        third.disconnect().unwrap();
        assert!(runtime.lock().unwrap().live_worker(current).is_err());
        assert!(third.current_session().is_err());

        // A new process can re-admit without knowing the previous generation.
        let (restarted, _) = fixture();
        let restarted = Mutex::new(restarted);
        let request = WorkerSession {
            generation: 0,
            ..session
        };
        authority.0.set(false);
        assert!(WorkerConnection::admit_next(
            &restarted,
            &generations,
            &clock,
            request,
            &authority,
            &[1; 16],
        )
        .is_err());
        authority.0.set(true);
        let mut next = WorkerConnection::admit_next(
            &restarted,
            &generations,
            &clock,
            request,
            &authority,
            &[1; 16],
        )
        .unwrap();
        assert_eq!(next.current_session().unwrap().generation, 7);
        assert!(WorkerConnection::admit_next(
            &restarted,
            &generations,
            &clock,
            session,
            &authority,
            &[1; 16],
        )
        .is_err());
        next.disconnect().unwrap();
    }

    #[test]
    fn workflow_admission_requires_live_custody_and_both_grants() {
        use amf_contracts::{Identifier, InvocationScope};
        use amf_core::{
            dispatch::{DestinationGuard, DispatchError},
            workflow_dispatch::WorkflowClock,
            workflow_runtime::{authenticate_workflow_worker, WorkflowWorkerAuthenticator},
        };
        use std::sync::Mutex;
        struct Auth;
        impl WorkflowClock for Auth {
            fn now_unix(&self) -> u64 {
                10
            }
        }
        impl WorkflowWorkerAuthenticator for Auth {
            fn authorize_worker(
                &self,
                _: &Identifier,
                _: &Identifier,
                digest: &str,
                _: u64,
            ) -> Option<u64> {
                (digest == amf_contracts::sha256_digest(&[1; 16])).then_some(50)
            }
        }
        impl DestinationGuard for Auth {
            fn authorize(&self, _: &InvocationScope) -> Result<(), DispatchError> {
                Ok(())
            }
        }
        let (mut r, s) = fixture();
        let p = r
            .place_worker_job(s, "read", 0, BTreeSet::new(), 1)
            .unwrap();
        r.claim_worker_job(&p, s, 5).unwrap();
        let open = mh_anp::routing::OpenRoute {
            service: "inventory",
            operation: "read",
            destination: "east",
            capability: b"cap",
        }
        .frame(1)
        .unwrap();
        let invocation = || WorkerInvocation {
            caller: "operator",
            service: "inventory",
            nonce: [2; 16],
            policy_revision: 1,
            payload: b"args",
        };
        let bound = r
            .worker_invocation_scope(&p, s, &open, invocation())
            .unwrap();
        let grants = mh_amf::LaboratoryGuard::memory();
        grants.insert(&mh_amf::grant_for(bound.clone())).unwrap();
        let runtime = Mutex::new(r);
        let generations = WorkerGenerations::from_store(
            Box::new(amf_storage::MemoryKvStore::default()),
            BoundedName::parse("workflow-test").unwrap(),
        );
        let tenant = BoundedName::parse(s.tenant).unwrap();
        let agent = BoundedName::parse(s.agent).unwrap();
        generations.claim(&tenant, &agent, s.generation).unwrap();
        let custody = workflow::WorkerCustody {
            runtime: &runtime,
            placement: &p,
            session: s,
            clock: &Auth,
            generations: &generations,
        };
        let auth = workflow::WorkerAuthority {
            custody: &custody,
            authority: &Auth,
        };
        let worker = Identifier::parse("east").unwrap();
        let login = |credential: &[u8]| {
            authenticate_workflow_worker(&auth, &bound.tenant, &worker, credential, 10)
        };
        assert!(login(&[0; 16]).is_err());
        assert_eq!(login(&[1; 16]).unwrap().expires_at_unix(), 15);
        let guard = workflow::WorkerDestination {
            custody: &custody,
            destination: &Auth,
            grants: grants.as_durable(),
            open: &open,
            invocation: invocation(),
        };
        let mut scope = bound.clone();
        scope.argument_digest = amf_contracts::sha256_digest(b"wrong");
        assert!(guard.authorize(&scope).is_err());
        scope.argument_digest = amf_contracts::sha256_digest(b"args");
        guard.authorize(&scope).unwrap();
        assert!(guard.authorize(&scope).is_err());
        // Supersession on another runtime must deny even while the local
        // scheduler still holds the old live connection. Do not spend a grant.
        let other = WorkerGenerations::from_store(
            Box::new(amf_storage::MemoryKvStore::default()),
            BoundedName::parse("workflow-test").unwrap(),
        );
        other.claim(&tenant, &agent, s.generation).unwrap();
        let other_custody = workflow::WorkerCustody {
            runtime: &runtime,
            placement: &p,
            session: s,
            clock: &Auth,
            generations: &other,
        };
        struct Replace<'a> {
            generations: &'a WorkerGenerations,
            tenant: &'a BoundedName,
            agent: &'a BoundedName,
            next: u64,
        }
        impl DestinationGuard for Replace<'_> {
            fn authorize(&self, _: &InvocationScope) -> Result<(), DispatchError> {
                self.generations
                    .claim(self.tenant, self.agent, self.next)
                    .map_err(|_| DispatchError::GuardDenied)
            }
        }
        let unspent = mh_amf::LaboratoryGuard::memory();
        unspent.insert(&mh_amf::grant_for(bound.clone())).unwrap();
        let replaced = workflow::WorkerDestination {
            custody: &other_custody,
            destination: &Replace {
                generations: &other,
                tenant: &tenant,
                agent: &agent,
                next: s.generation + 1,
            },
            grants: unspent.as_durable(),
            open: &open,
            invocation: invocation(),
        };
        assert!(replaced.authorize(&scope).is_err());
        unspent.authorize(&bound, 10).unwrap();

        // Disconnect inside the independent guard. Custody must be checked
        // again before consuming the grant, without holding the runtime lock.
        struct Disconnect<'a>(&'a Mutex<Runtime>, WorkerSession<'a>);
        impl DestinationGuard for Disconnect<'_> {
            fn authorize(&self, _: &InvocationScope) -> Result<(), DispatchError> {
                self.0
                    .try_lock()
                    .unwrap()
                    .disconnect_worker(self.1)
                    .unwrap();
                Ok(())
            }
        }
        let fresh = mh_amf::LaboratoryGuard::memory();
        fresh.insert(&mh_amf::grant_for(bound.clone())).unwrap();
        let interrupted = workflow::WorkerDestination {
            custody: &custody,
            destination: &Disconnect(&runtime, s),
            grants: fresh.as_durable(),
            open: &open,
            invocation: invocation(),
        };
        assert!(interrupted.authorize(&scope).is_err());
        fresh.authorize(&bound, 10).unwrap();
        assert!(login(&[1; 16]).is_err());
    }

    #[test]
    fn canonical_open_scope_binds_route_payload_and_reconnect() {
        use mh_anp::routing::OpenRoute;
        let (mut r, s) = fixture();
        let p = r
            .place_worker_job(s, "read", 0, BTreeSet::new(), 2)
            .unwrap();
        let route = OpenRoute {
            service: "inventory",
            operation: "read",
            destination: "east",
            capability: b"cap-a",
        };
        let context = |payload| WorkerInvocation {
            caller: "operator",
            service: "inventory",
            nonce: [2; 16],
            policy_revision: 1,
            payload,
        };
        let open = route.frame(1).unwrap();
        assert!(matches!(
            r.worker_invocation_scope(&p, s, &open, context(b"args")),
            Err(WorkError::StaleLease)
        ));
        r.claim_worker_job(&p, s, 2).unwrap();
        for bad in [
            OpenRoute {
                destination: "west",
                ..route
            },
            OpenRoute {
                service: "other",
                ..route
            },
            OpenRoute {
                operation: "write",
                ..route
            },
        ] {
            assert!(r
                .worker_invocation_scope(&p, s, &bad.frame(1).unwrap(), context(b"args"))
                .is_err());
        }
        let scope = r
            .worker_invocation_scope(&p, s, &open, context(b"args"))
            .unwrap();
        assert_eq!(scope.expires_at_unix, 12);
        let sibling = r
            .place_worker_job(s, "read", 0, BTreeSet::new(), 1)
            .unwrap();
        r.claim_worker_job(&sibling, s, 2).unwrap();
        let sibling_scope = r
            .worker_invocation_scope(&sibling, s, &open, context(b"args"))
            .unwrap();
        assert_ne!(scope.argument_digest, sibling_scope.argument_digest);
        r.scheduler.cancel(sibling.job()).unwrap();
        assert!(r
            .worker_invocation_scope(&sibling, s, &open, context(b"args"))
            .is_err());
        let guard = mh_amf::LaboratoryGuard::memory();
        guard.insert(&mh_amf::grant_for(scope.clone())).unwrap();
        let changed = OpenRoute {
            capability: b"cap-b",
            ..route
        }
        .frame(1)
        .unwrap();
        for other in [
            r.worker_invocation_scope(&p, s, &changed, context(b"args"))
                .unwrap(),
            r.worker_invocation_scope(&p, s, &open, context(b"changed"))
                .unwrap(),
            r.worker_invocation_scope(&p, s, &route.frame(2).unwrap(), context(b"args"))
                .unwrap(),
        ] {
            assert_ne!(scope.argument_digest, other.argument_digest);
            assert!(guard.authorize(&other, 10).is_err());
        }
        r.consume_worker_grant(&guard, &p, s, &open, context(b"args"))
            .unwrap();
        assert!(r
            .consume_worker_grant(&guard, &p, s, &open, context(b"args"))
            .is_err());
        let next = WorkerSession { generation: 4, ..s };
        r.connect_worker(next).unwrap();
        assert!(r
            .worker_invocation_scope(&p, s, &open, context(b"args"))
            .is_err());
        assert!(r
            .worker_invocation_scope(&p, next, &open, context(b"args"))
            .is_err());
        let next = WorkerSession { now: 12, ..next };
        r.worker_heartbeat(WorkerSession { now: 11, ..next })
            .unwrap();
        r.claim_worker_job(&p, next, 2).unwrap();
        let replacement = r
            .worker_invocation_scope(&p, next, &open, context(b"args"))
            .unwrap();
        assert_ne!(scope.argument_digest, replacement.argument_digest);
        assert!(!r.local_execution_permit());
    }

    #[test]
    fn reconnect_is_per_agent_and_control_rollover_fences_both() {
        let (mut r, east) = fixture();
        r.agents
            .register(Agent {
                id: AgentId::parse("west").unwrap(),
                kind: IdentityKind::Agent,
                tenant: BoundedName::parse("ship").unwrap(),
                capabilities: BTreeSet::from(["read".into()]),
                credential_version: 1,
                revoked: false,
                budget_remaining: 1,
                last_seen_unix: 10,
            })
            .unwrap();
        let west = WorkerSession {
            agent: "west",
            generation: 1,
            ..east
        };
        r.connect_worker(west).unwrap();
        let job = r
            .place_worker_job(west, "read", 0, BTreeSet::new(), 1)
            .unwrap();
        r.claim_worker_job(&job, west, 4).unwrap();
        let next = WorkerSession {
            generation: 4,
            ..east
        };
        r.connect_worker(next).unwrap();
        assert!(r.disconnect_worker(east).is_err());
        assert!(r.worker_heartbeat(east).is_err());
        r.worker_heartbeat(next).unwrap();
        r.renew_worker_job(&job, west, 5).unwrap();
        r.sessions.admit(4).unwrap();
        assert!(r.worker_heartbeat(next).is_err());
        let delayed = WorkerSession {
            generation: 5,
            ..next
        };
        assert!(r.connect_worker(delayed).is_err());
        r.connect_worker(WorkerSession {
            control_generation: 4,
            ..delayed
        })
        .unwrap();
        assert!(r.disconnect_worker(delayed).is_err());
        assert!(r.renew_worker_job(&job, west, 6).is_err());
    }

    #[test]
    fn stale_transport_cannot_extend_liveness_or_reopen_after_disconnect() {
        let (mut r, s) = fixture();
        let late = WorkerSession {
            now: 13,
            availability_window: 100,
            ..s
        };
        assert!(r.worker_heartbeat(late).is_err());
        assert!(r
            .place_worker_job(late, "read", 0, BTreeSet::new(), 1)
            .is_err());
        assert!(r
            .connect_worker(WorkerSession {
                tenant: "other",
                generation: 4,
                ..late
            })
            .is_err());
        let fresh = WorkerSession {
            generation: 4,
            ..late
        };
        r.connect_worker(fresh).unwrap();
        r.worker_heartbeat(WorkerSession {
            authorized_until: 16,
            ..fresh
        })
        .unwrap();
        assert!(r.worker_heartbeat(fresh).is_err());
        r.disconnect_worker(fresh).unwrap();
        assert!(r.connect_worker(fresh).is_err());
        assert!(r
            .worker_heartbeat(WorkerSession {
                authorized_until: 16,
                ..fresh
            })
            .is_err());
        r.agents.revoke("east").unwrap();
        assert!(r
            .connect_worker(WorkerSession {
                generation: 5,
                ..fresh
            })
            .is_err());
    }
    #[test]
    fn placement_checks_scope_and_heartbeat() {
        let (mut r, mut s) = fixture();
        assert!(r
            .place_worker_job(s, "write", 0, BTreeSet::new(), 1)
            .is_err());
        assert!(r
            .place_worker_job(
                WorkerSession {
                    tenant: "other",
                    ..s
                },
                "read",
                0,
                BTreeSet::new(),
                1
            )
            .is_err());
        let p = r
            .place_worker_job(s, "read", 0, BTreeSet::new(), 1)
            .unwrap();
        assert_eq!(r.claim_worker_job(&p, s, 5).unwrap().job, p.job());
        s.now = 12;
        r.worker_heartbeat(s).unwrap();
        s.now = 14;
        s.authorized_until = 30;
        assert_eq!(
            r.renew_worker_job(&p, s, 6),
            Err(WorkError::DestinationDenied)
        );
        s.authorized_until = 20;
        r.worker_heartbeat(s).unwrap();
        assert_eq!(
            r.renew_worker_job(&p, s, 7),
            Err(WorkError::DestinationDenied)
        );
        assert_eq!(r.renew_worker_job(&p, s, 6).unwrap().until_unix, 20);
        r.connect_worker(WorkerSession { generation: 4, ..s })
            .unwrap();
        assert!(r.renew_worker_job(&p, s, 6).is_err());
        assert_eq!(
            r.renew_worker_job(&p, WorkerSession { generation: 4, ..s }, 6),
            Err(WorkError::StaleLease)
        );
    }
    #[test]
    fn reservation_is_local_and_cannot_be_claimed_as_generic_work() {
        let (mut r, s) = fixture();
        let (mut other, _) = fixture();
        let p = r
            .place_worker_job(s, "read", 1, BTreeSet::new(), 1)
            .unwrap();
        let q = other
            .place_worker_job(s, "read", 1, BTreeSet::new(), 1)
            .unwrap();
        assert_eq!(p.job(), q.job());
        assert_eq!(r.scheduler.claim("east", 3, 10, 5), Err(WorkError::Unknown));
        assert_eq!(
            r.claim_worker_job(&q, s, 5),
            Err(WorkError::DestinationDenied)
        );
        assert_eq!(
            r.claim_worker_job(&p, s, 11),
            Err(WorkError::DestinationDenied)
        );
        r.claim_worker_job(&p, s, 5).unwrap();
        assert!(r.renew_worker_job(&q, s, 6).is_err());
        assert!(r
            .scheduler
            .renew(
                WorkerReport {
                    worker: "east",
                    job: p.job(),
                    generation: 3,
                    now_unix: 10
                },
                6,
                20
            )
            .is_err());
    }
    #[test]
    fn reserved_reports_require_live_custody_and_permit() {
        let (mut r, mut s) = fixture();
        let p = r
            .place_worker_job(s, "read", 0, BTreeSet::new(), 2)
            .unwrap();
        r.claim_worker_job(&p, s, 5).unwrap();
        let report = r.worker_report(&p, s).unwrap();
        assert_eq!(r.scheduler.fail(report), Err(WorkError::DestinationDenied));
        assert_eq!(
            r.scheduler.complete(report, "key", vec![], true),
            Err(WorkError::DestinationDenied)
        );
        r.fail_worker_job(&p, s).unwrap();
        r.connect_worker(WorkerSession { generation: 4, ..s })
            .unwrap();
        s.generation = 4;
        r.claim_worker_job(&p, s, 5).unwrap();
        assert_eq!(
            r.record_worker_result(&p, s, "key", vec![1], false),
            Err(WorkError::DestinationDenied)
        );
        assert_eq!(
            r.record_worker_result(&p, s, "key", vec![1], true).unwrap(),
            vec![1]
        );
        r.agents.revoke("east").unwrap();
        assert!(r.record_worker_result(&p, s, "key", vec![1], true).is_err());
    }
    #[test]
    fn rotation_and_revocation_fence_renewals() {
        for rotate in [true, false] {
            let (mut r, s) = fixture();
            let p = r
                .place_worker_job(s, "read", 0, BTreeSet::new(), 1)
                .unwrap();
            r.claim_worker_job(&p, s, 5).unwrap();
            if rotate {
                r.agents.rotate("east").unwrap();
                assert_eq!(
                    r.renew_worker_job(&p, WorkerSession { credential: 2, ..s }, 6),
                    Err(WorkError::WorkerMismatch)
                );
            } else {
                r.agents.revoke("east").unwrap();
            }
            assert_eq!(
                r.renew_worker_job(&p, s, 6),
                Err(WorkError::DestinationDenied)
            );
        }
    }
}
