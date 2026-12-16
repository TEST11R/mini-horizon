//! Operator-only scheduling of an already configured, visible guest.
use super::*;
use mh_zero::{
    conventional::{Guest, GuestExit},
    supervisor::GuestSupervisor,
};
use std::{sync::Arc, time::Duration};

impl<G: DestinationGuard> WorkerDestination<'_, G> {
    /// A local operator selects the immutable guest. Never mount this entry
    /// point as a peer-selected service or use it as a production ZERO permit.
    pub fn run_local_visible_guest(
        &self,
        pool: &mut GuestSupervisor,
        guest: Arc<Guest>,
    ) -> Result<Vec<u8>, mh_workload::WorkError> {
        use mh_workload::WorkError::{Cancelled, DestinationDenied as Denied};
        let c = self.custody;
        let mut last = c.clock.now_unix();
        let mut scope = self.bound(last).map_err(|_| Denied)?;
        if scope.service.as_str() != "visible-guest"
            || scope.operation.as_str() != "run"
            || !self.invocation.payload.is_empty()
        {
            return Err(Denied);
        }
        let key = scope.argument_digest.clone();
        scope.argument_digest = sha256_digest(&[]);
        self.authorize(&scope).map_err(|_| Denied)?;
        let valid = |r: &Runtime, now| {
            let session = WorkerSession { now, ..c.session };
            let report = r.worker_report(c.placement, session)?;
            r.scheduler
                .active_reserved(&c.placement.reservation, report)?;
            Ok::<_, mh_workload::WorkError>(session)
        };
        let id = {
            let now = c.current_generation(c.clock.now_unix()).ok_or(Denied)?;
            let mut r = c.runtime.lock().map_err(|_| Denied)?;
            if now < last || now >= scope.expires_at_unix {
                return Err(Denied);
            }
            last = now;
            valid(&r, now)?;
            r.agents
                .authorize_step(c.session.agent, "run", 1)
                .map_err(|_| Denied)?;
            pool.start(guest).map_err(|_| {
                let _ = r.fail_worker_job(c.placement, WorkerSession { now, ..c.session });
                Denied
            })?
        };
        loop {
            let now = c.clock.now_unix();
            if now < last
                || now >= scope.expires_at_unix
                || c.runtime
                    .lock()
                    .ok()
                    .and_then(|r| valid(&r, now).ok())
                    .is_none()
            {
                let _ = pool.cancel(id);
                let _ = pool.wait(id);
                return Err(Cancelled);
            }
            last = now;
            match pool.collect(id) {
                Ok(None) => std::thread::sleep(Duration::from_millis(40)),
                result => {
                    let checked = c.current_generation(c.clock.now_unix()).ok_or(Denied)?;
                    let mut r = c.runtime.lock().map_err(|_| Denied)?;
                    if checked < last || checked >= scope.expires_at_unix {
                        return Err(Denied);
                    }
                    let session = valid(&r, checked)?;
                    let output = result
                        .ok()
                        .flatten()
                        .filter(|v| matches!(v.exit, GuestExit::Exited { success: true, .. }))
                        .and_then(|v| v.encode().ok());
                    if let Some(bytes) = output {
                        return r.record_worker_result(c.placement, session, &key, bytes, true);
                    }
                    r.fail_worker_job(c.placement, session)?;
                    return Err(Denied);
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires the operator's protected KVM fixture and unprivileged VM account"]
fn visible_scheduler_kvm() {
    use amf_core::workflow_dispatch::SystemWorkflowClock;
    use mh_agent::{Agent, AgentId};
    use mh_contracts::{BoundedName, DeploymentMode, IdentityKind};
    use std::{collections::BTreeSet, path::PathBuf};
    struct Approval(InvocationScope);
    impl DestinationGuard for Approval {
        fn authorize(&self, s: &InvocationScope) -> Result<(), DispatchError> {
            if s == &self.0 {
                Ok(())
            } else {
                Err(DispatchError::GuardDenied)
            }
        }
    }
    let dir = PathBuf::from(std::env::var_os("MH_KVM_FIXTURE").unwrap());
    let guest = Arc::new(
        Guest::configure(
            &dir.join("bin/qemu-visible"),
            &dir.join("guest/kernel"),
            &dir.join("guest/initramfs.gz"),
            256,
            Duration::from_secs(28),
        )
        .unwrap(),
    );
    let mut pool = GuestSupervisor::new(1, 256).unwrap();
    let clock = SystemWorkflowClock;
    let now = clock.now_unix();
    let mut r = Runtime::laboratory(DeploymentMode::Embedded);
    r.sessions.admit(3).unwrap();
    r.agents
        .register(Agent {
            id: AgentId::parse("east").unwrap(),
            kind: IdentityKind::Agent,
            tenant: BoundedName::parse("ship").unwrap(),
            capabilities: BTreeSet::from(["run".into()]),
            credential_version: 1,
            revoked: false,
            budget_remaining: 2,
            last_seen_unix: now,
        })
        .unwrap();
    let s = WorkerSession {
        tenant: "ship",
        agent: "east",
        credential: 1,
        control_generation: 3,
        generation: 3,
        now,
        authorized_until: now + 60,
        availability_window: 50,
    };
    r.connect_worker(s).unwrap();
    let p = r.place_worker_job(s, "run", 0, BTreeSet::new(), 1).unwrap();
    r.claim_worker_job(&p, s, 45).unwrap();
    let open = mh_anp::routing::OpenRoute {
        service: "visible-guest",
        operation: "run",
        destination: "east",
        capability: &[3; 16],
    }
    .frame(1)
    .unwrap();
    let invocation = || WorkerInvocation {
        caller: "operator",
        service: "visible-guest",
        nonce: [4; 16],
        policy_revision: 1,
        payload: &[],
    };
    let mut scope = r
        .worker_invocation_scope(&p, s, &open, invocation())
        .unwrap();
    let grants = mh_amf::LaboratoryGuard::memory();
    grants.insert(&mh_amf::grant_for(scope.clone())).unwrap();
    scope.argument_digest = sha256_digest(&[]);
    let runtime = Mutex::new(r);
    // This operator-only visible guest fixture is not native SSDB qualification.
    let generations = WorkerGenerations::from_store(
        Box::new(amf_storage::MemoryKvStore::default()),
        BoundedName::parse("visible-guest-test").unwrap(),
    );
    generations
        .claim(
            &BoundedName::parse(s.tenant).unwrap(),
            &BoundedName::parse(s.agent).unwrap(),
            s.generation,
        )
        .unwrap();
    let custody = WorkerCustody {
        runtime: &runtime,
        placement: &p,
        session: s,
        clock: &clock,
        generations: &generations,
    };
    let d = WorkerDestination {
        custody: &custody,
        destination: &Approval(scope),
        grants: grants.as_durable(),
        open: &open,
        invocation: invocation(),
    };
    let bytes = d.run_local_visible_guest(&mut pool, guest.clone()).unwrap();
    mh_zero::conventional::GuestReport::validate_encoded(&bytes).unwrap();
    assert_eq!(
        runtime.lock().unwrap().scheduler.state(p.job()),
        Some(mh_workload::JobState::Succeeded)
    );
    assert!(d.run_local_visible_guest(&mut pool, guest).is_err());
    assert_eq!(pool.retained_jobs(), 0);
}
