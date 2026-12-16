//! Composable admission for a single AMF workflow attempt. The workflow
//! service still owns step leases, independent Auth, approvals and execution.
use super::{Placement, Runtime, WorkerInvocation, WorkerSession};
use amf_contracts::{sha256_digest, Identifier, InvocationScope};
use amf_core::{
    dispatch::{DestinationGuard, DispatchError},
    workflow_dispatch::WorkflowClock,
    workflow_runtime::WorkflowWorkerAuthenticator,
};
use mh_anp::routing::Frame;
use mh_contracts::BoundedName;
use mh_ssdb::worker_generations::WorkerGenerations;
use std::sync::Mutex;

/// Bind a durable worker cycle to one admitted connection and placement.
/// Never hold the scheduler lock across an external authentication or SSDB call.
pub struct WorkerCustody<'a> {
    pub runtime: &'a Mutex<Runtime>,
    pub placement: &'a Placement,
    pub session: WorkerSession<'a>,
    pub clock: &'a dyn WorkflowClock,
    /// Independently provisioned persistent fence for this application's workers.
    pub generations: &'a WorkerGenerations,
}

impl WorkerCustody<'_> {
    // Never hold the scheduler lock while reading native SSDB. A read failure,
    // missing generation or replacement on a different process denies custody.
    fn current_generation(&self, now: u64) -> Option<u64> {
        if now < self.session.now || now >= self.session.authorized_until {
            return None;
        }
        let tenant = BoundedName::parse(self.session.tenant).ok()?;
        let worker = BoundedName::parse(self.session.agent).ok()?;
        self.generations
            .require_current(&tenant, &worker, self.session.generation)
            .ok()?;
        let checked = self.clock.now_unix();
        (checked >= now && checked < self.session.authorized_until).then_some(checked)
    }

    fn deadline(&self, now: u64) -> Option<u64> {
        let now = self.current_generation(now)?;
        let runtime = self.runtime.lock().ok()?;
        let session = WorkerSession {
            now,
            ..self.session
        };
        let report = runtime.worker_report(self.placement, session).ok()?;
        let lease = runtime
            .scheduler
            .active_reserved(&self.placement.reservation, report)
            .ok()?;
        Some(
            lease
                .until_unix
                .min(session.authorized_until)
                .min(self.placement.deadline),
        )
    }
}

pub struct WorkerAuthority<'a, A> {
    pub custody: &'a WorkerCustody<'a>,
    pub authority: &'a A,
}

impl<A: WorkflowWorkerAuthenticator> WorkflowWorkerAuthenticator for WorkerAuthority<'_, A> {
    fn authorize_worker(
        &self,
        tenant: &Identifier,
        worker: &Identifier,
        digest: &str,
        now: u64,
    ) -> Option<u64> {
        let session = self.custody.session;
        if tenant.as_str() != session.tenant || worker.as_str() != session.agent {
            return None;
        }
        let limit = self.custody.deadline(now)?;
        let expires = self
            .authority
            .authorize_worker(tenant, worker, digest, now)?;
        if expires > now.saturating_add(300) {
            return None;
        }
        let checked = self.custody.clock.now_unix();
        if checked < now {
            return None;
        }
        let end = expires.min(limit).min(self.custody.deadline(checked)?);
        (end > checked).then_some(end)
    }
}

/// For AMF adapters with exact raw payload digests. The workflow scope and
/// the route-bound placement grant are distinct and both must be approved.
pub struct WorkerDestination<'a, G> {
    pub custody: &'a WorkerCustody<'a>,
    pub destination: &'a G,
    pub grants: &'a mh_amf::DurableGuard,
    pub open: &'a Frame,
    pub invocation: WorkerInvocation<'a>,
}

impl<G: DestinationGuard> WorkerDestination<'_, G> {
    fn bound(&self, now: u64) -> Result<InvocationScope, DispatchError> {
        let now = self
            .custody
            .current_generation(now)
            .ok_or(DispatchError::GuardDenied)?;
        let runtime = self
            .custody
            .runtime
            .lock()
            .map_err(|_| DispatchError::GuardDenied)?;
        let session = WorkerSession {
            now,
            ..self.custody.session
        };
        runtime
            .worker_invocation_scope(
                self.custody.placement,
                session,
                self.open,
                WorkerInvocation { ..self.invocation },
            )
            .map_err(|_| DispatchError::GuardDenied)
    }
}

impl<G: DestinationGuard> DestinationGuard for WorkerDestination<'_, G> {
    fn authorize(&self, scope: &InvocationScope) -> Result<(), DispatchError> {
        let clock = self.custody.clock;
        let start = clock.now_unix();
        let bound = self.bound(start)?;
        let mut expected = bound.clone();
        expected.argument_digest = sha256_digest(self.invocation.payload);
        if scope.expires_at_unix <= start || scope.expires_at_unix > bound.expires_at_unix {
            return Err(DispatchError::GuardDenied);
        }
        expected.expires_at_unix = scope.expires_at_unix;
        if *scope != expected {
            return Err(DispatchError::GuardDenied);
        }
        self.destination.authorize(scope)?;
        let now = clock.now_unix();
        if now < start || now >= scope.expires_at_unix || self.bound(now)? != bound {
            return Err(DispatchError::GuardDenied);
        }
        self.grants
            .authorize(&bound, now)
            .map_err(|_| DispatchError::GuardDenied)?;
        let end = clock.now_unix();
        if end < now || end >= scope.expires_at_unix || self.bound(end)? != bound {
            return Err(DispatchError::GuardDenied);
        }
        Ok(())
    }
}
pub mod application;

#[cfg(target_os = "linux")]
mod visible;
