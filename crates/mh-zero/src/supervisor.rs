//! Bounded local conventional-VM job ownership.
//! Only operator-provisioned Guest values are accepted. No remote input,
//! automatic privilege elevation, concealment, or canonical ZERO permit.
use crate::conventional::{Guest, GuestReport};
use std::{
    collections::BTreeMap,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GuestJobId(u64);

struct Job {
    memory_mib: u16,
    cancel: Arc<AtomicBool>,
    worker: JoinHandle<io::Result<GuestReport>>,
}

/// Retains custody of every running or uncollected guest. Capacity is held
/// until its report is collected, so abandoned reports cannot grow unbounded.
pub struct GuestSupervisor {
    max_jobs: usize,
    max_memory_mib: u32,
    next_id: u64,
    jobs: BTreeMap<GuestJobId, Job>,
}

impl GuestSupervisor {
    pub fn new(max_jobs: usize, max_memory_mib: u32) -> io::Result<Self> {
        if !(1..=8).contains(&max_jobs) || !(64..=2048).contains(&max_memory_mib) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "guest pool limits",
            ));
        }
        Ok(Self {
            max_jobs,
            max_memory_mib,
            next_id: 1,
            jobs: BTreeMap::new(),
        })
    }

    pub fn retained_jobs(&self) -> usize {
        self.jobs.len()
    }

    pub fn reserved_memory_mib(&self) -> u32 {
        self.jobs
            .values()
            .map(|job| u32::from(job.memory_mib))
            .sum()
    }

    /// Locally provisioned immutable guest only. No paths, commands, image
    /// names, credentials, or other network-controlled fields cross here.
    pub fn start(&mut self, guest: Arc<Guest>) -> io::Result<GuestJobId> {
        let memory_mib = guest.memory_mib();
        if self.jobs.len() >= self.max_jobs
            || u32::from(memory_mib)
                > self
                    .max_memory_mib
                    .saturating_sub(self.reserved_memory_mib())
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "guest pool capacity",
            ));
        }
        let id = GuestJobId(self.next_id);
        let next = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("guest job ID exhausted"))?;
        let cancel = Arc::new(AtomicBool::new(false));
        let handle = cancel.clone();
        let worker = thread::Builder::new()
            .name(format!("visible-guest-{}", id.0))
            .spawn(move || guest.run_report(&handle))?;
        self.next_id = next;
        self.jobs.insert(
            id,
            Job {
                memory_mib,
                cancel,
                worker,
            },
        );
        Ok(id)
    }

    /// Cancellation remains visible to normal host administration.
    pub fn cancel(&self, id: GuestJobId) -> io::Result<()> {
        let job = self.jobs.get(&id).ok_or_else(missing)?;
        job.cancel.store(true, Ordering::Release);
        Ok(())
    }

    pub fn is_finished(&self, id: GuestJobId) -> io::Result<bool> {
        Ok(self.jobs.get(&id).ok_or_else(missing)?.worker.is_finished())
    }

    /// Nonblocking report collection. A running job remains owned.
    pub fn collect(&mut self, id: GuestJobId) -> io::Result<Option<GuestReport>> {
        if !self.is_finished(id)? {
            return Ok(None);
        }
        self.wait(id).map(Some)
    }

    /// Join and reap one exact job. Never retries execution after a failure.
    pub fn wait(&mut self, id: GuestJobId) -> io::Result<GuestReport> {
        let job = self.jobs.remove(&id).ok_or_else(missing)?;
        job.worker
            .join()
            .map_err(|_| io::Error::other("guest worker panicked"))?
    }

    /// Stop all owned guests before returning. Kernel/hypervisor failure is
    /// outside this user-space lifecycle guarantee.
    pub fn shutdown(&mut self) {
        for job in self.jobs.values() {
            job.cancel.store(true, Ordering::Release);
        }
        for (_, job) in std::mem::take(&mut self.jobs) {
            let _ = job.worker.join();
        }
    }
}

impl Drop for GuestSupervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn missing() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "unknown or already collected guest job",
    )
}
