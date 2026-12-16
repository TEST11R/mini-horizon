//! Durable, authenticated workflow admission and guarded AMF worker composition.
//! The embedding supplies independent authorities and a durable idempotent
//! adapter. This is not an ANP transport or a ZERO execution permit.

use std::path::Path;
use std::sync::atomic::AtomicBool;

use amf_contracts::{sha256_digest, Identifier};
use amf_core::services::ServiceRegistry;
use amf_core::workflow::WorkflowDefinition;
use amf_core::workflow_dispatch::WorkflowClock;
use amf_core::workflow_runtime::WorkflowWorkerAuthenticator;
use amf_core::workflow_runtime::{
    authenticate_workflow_admin, authenticate_workflow_origin, DurableWorkflowRunStore,
    WorkflowAdminAction, WorkflowAdminAuthenticator, WorkflowOriginAuthenticator, WorkflowRunError,
    WorkflowRunReceipt, WorkflowRunRequest,
};
use amf_core::workflow_worker::{
    WorkerDispatchServices, WorkflowDispatchBundle, WorkflowStepContextProvider,
    WorkflowWorkerConfig, WorkflowWorkerCycleReceipt, WorkflowWorkerError, WorkflowWorkerService,
};

/// Maximum trigger payload accepted by this local composition boundary.
/// Payloads are hashed here, not retained or copied into the run record.
pub const MAX_TRIGGER_BYTES: usize = 64 * 1024;

/// Trusted embedding input. The definition and service registry must come
/// from the application's current authorized configuration, not a wire grant.
pub struct Submission<'a> {
    pub definition: &'a WorkflowDefinition,
    pub run_id: Identifier,
    pub trigger_sequence: u64,
    pub trigger_payload: &'a [u8],
    pub caller_id: &'a Identifier,
    pub caller_credential: &'a [u8],
}

/// One canonical run store shared by submission, worker cycles and cancellation.
/// Only the SSDB constructor is exposed outside tests.
pub struct DurableWorkflowRuntime {
    store: DurableWorkflowRunStore,
}

impl DurableWorkflowRuntime {
    pub fn open_ssdb(
        connection_file: impl AsRef<Path>,
        table_name: &str,
    ) -> Result<Self, WorkflowRunError> {
        Ok(Self {
            store: DurableWorkflowRunStore::open_ssdb(connection_file, table_name)?,
        })
    }

    /// Fresh origin authentication is required even for a duplicate trigger.
    /// AMF owns planning, persistence, conflict detection and audit records.
    pub fn submit<A: WorkflowOriginAuthenticator>(
        &self,
        authority: &A,
        registry: &ServiceRegistry,
        clock: &dyn WorkflowClock,
        submission: Submission<'_>,
    ) -> Result<WorkflowRunReceipt, WorkflowRunError> {
        submit_authenticated(&self.store, authority, registry, clock, submission)
    }

    /// Cancellation requires an independent, current tenant admin credential.
    /// It does not assert that already dispatched external effects were undone.
    pub fn cancel<A: WorkflowAdminAuthenticator>(
        &self,
        authority: &A,
        tenant: &Identifier,
        run_id: &Identifier,
        admin_id: &Identifier,
        credential: &[u8],
        clock: &dyn WorkflowClock,
    ) -> Result<(), WorkflowRunError> {
        cancel_authenticated(
            &self.store,
            authority,
            tenant,
            run_id,
            admin_id,
            credential,
            clock,
        )
    }

    /// Compose the actual AMF worker against this same durable run store.
    /// Its service registry is exactly the registry used for guarded dispatch.
    /// The canonical worker authenticates the worker, obtains fresh caller
    /// material, claims a lease, dispatches through Guard, and records outcomes.
    /// Remote effects still require their independently authorized destination.
    pub fn worker<'a, A, C, D>(
        &'a self,
        worker_authority: &'a A,
        context_provider: &'a C,
        dispatch: &'a WorkerDispatchServices<'a, D>,
        config: WorkflowWorkerConfig,
    ) -> Result<WorkflowWorkerService<'a, A, C, D>, WorkflowWorkerError>
    where
        A: WorkflowWorkerAuthenticator,
        C: WorkflowStepContextProvider,
        D: WorkflowDispatchBundle,
    {
        config.validate()?;
        Ok(WorkflowWorkerService {
            store: &self.store,
            registry: dispatch.registry,
            worker_authority,
            context_provider,
            dispatch,
            config,
        })
    }
}

/// Authenticated local submission against an already opened canonical run store.
/// Both embedded runtime entry points use this path; no execution grant is minted.
pub fn submit_authenticated<A: WorkflowOriginAuthenticator>(
    store: &DurableWorkflowRunStore,
    authority: &A,
    registry: &ServiceRegistry,
    clock: &dyn WorkflowClock,
    submission: Submission<'_>,
) -> Result<WorkflowRunReceipt, WorkflowRunError> {
    if submission.trigger_sequence == 0 || submission.trigger_payload.len() > MAX_TRIGGER_BYTES {
        return Err(WorkflowRunError::InvalidRequest);
    }
    let now = clock.now_unix();
    let origin = authenticate_workflow_origin(
        authority,
        &submission.definition.tenant,
        &submission.definition.app_router,
        submission.caller_id,
        submission.caller_credential,
        now,
    )?;
    let admitted_at = clock.now_unix();
    if admitted_at < now || admitted_at >= origin.expires_at_unix() {
        return Err(WorkflowRunError::OriginAuthenticationDenied);
    }
    let request = WorkflowRunRequest {
        run_id: submission.run_id,
        trigger_sequence: submission.trigger_sequence,
        trigger_digest: sha256_digest(submission.trigger_payload),
        origin: Some(origin),
        created_at_unix: admitted_at,
    };
    store.create_run(submission.definition, registry, &request)
}

/// Authenticate the current tenant administrator before cancelling a durable run.
/// This does not undo effects or confer new execution permissions.
pub fn cancel_authenticated<A: WorkflowAdminAuthenticator>(
    store: &DurableWorkflowRunStore,
    authority: &A,
    tenant: &Identifier,
    run_id: &Identifier,
    admin_id: &Identifier,
    credential: &[u8],
    clock: &dyn WorkflowClock,
) -> Result<(), WorkflowRunError> {
    let now = clock.now_unix();
    let admin = authenticate_workflow_admin(
        authority,
        tenant,
        admin_id,
        WorkflowAdminAction::CancelRun,
        credential,
        now,
    )?;
    let admitted_at = clock.now_unix();
    if admitted_at < now || admitted_at >= admin.expires_at_unix() {
        return Err(WorkflowRunError::AdminAuthenticationDenied);
    }
    store.cancel_run(&admin, tenant, run_id, admitted_at)
}

/// One authenticated worker identity, with credentials borrowed from the
/// embedding. The supervisor never serializes or persists these credentials.
pub struct WorkerIdentity<'a> {
    pub tenant: &'a Identifier,
    pub worker_id: &'a Identifier,
    pub credential: &'a [u8],
}

/// Start the canonical supervisor with the same trusted clock used in dispatch.
/// The stop flag is honored at cycle boundaries; durable leases recover after
/// a process crash. The caller owns process lifetime and result disclosure.
pub fn supervise<A, C, D, F>(
    service: &WorkflowWorkerService<'_, A, C, D>,
    identity: WorkerIdentity<'_>,
    stop: &AtomicBool,
    on_cycle: F,
) -> Result<(), WorkflowWorkerError>
where
    A: WorkflowWorkerAuthenticator,
    C: WorkflowStepContextProvider,
    D: WorkflowDispatchBundle,
    F: FnMut(&WorkflowWorkerCycleReceipt),
{
    service.run_until_stopped(
        identity.tenant,
        identity.worker_id,
        identity.credential,
        service.dispatch.clock,
        stop,
        on_cycle,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_core::services::{ServiceKind, ServiceSpec};
    use amf_core::workflow::{ApprovalRequirement, StepEffect, WorkflowStep};
    use amf_core::workflow_runtime::WorkflowRunStatus;
    use amf_storage::MemoryKvStore;
    use std::sync::Arc;

    struct Clock;
    impl WorkflowClock for Clock {
        fn now_unix(&self) -> u64 {
            20
        }
    }

    struct Authority(bool);
    impl WorkflowOriginAuthenticator for Authority {
        fn authorize_origin(
            &self,
            tenant: &Identifier,
            app_router: &Identifier,
            caller_id: &Identifier,
            _digest: &str,
            now: u64,
        ) -> Option<u64> {
            (self.0
                && tenant.as_str() == "ship"
                && app_router.as_str() == "router"
                && caller_id.as_str() == "owner")
                .then_some(now + 30)
        }
    }

    impl WorkflowAdminAuthenticator for Authority {
        fn authorize_admin(
            &self,
            tenant: &Identifier,
            admin_id: &Identifier,
            action: WorkflowAdminAction,
            _digest: &str,
            now: u64,
        ) -> Option<u64> {
            (self.0
                && tenant.as_str() == "ship"
                && admin_id.as_str() == "owner"
                && action == WorkflowAdminAction::CancelRun)
                .then_some(now + 30)
        }
    }

    fn id(value: &str) -> Identifier {
        Identifier::parse(value).unwrap()
    }

    fn fixture() -> (DurableWorkflowRuntime, ServiceRegistry, WorkflowDefinition) {
        let runtime = DurableWorkflowRuntime {
            store: DurableWorkflowRunStore::from_store(Arc::new(MemoryKvStore::default())),
        };
        let mut registry = ServiceRegistry::default();
        registry
            .register(ServiceSpec {
                service_id: id("worker"),
                kind: ServiceKind::Custom,
                tenant_id: id("ship"),
                app_router_id: id("router"),
                operations: vec!["read".into()],
                write_operations: Vec::new(),
                max_payload_bytes: 4096,
                max_result_bytes: 4096,
            })
            .unwrap();
        let definition = WorkflowDefinition {
            tenant: id("ship"),
            app_router: id("router"),
            workflow_id: id("workflow"),
            revision: 1,
            trigger_event: id("tick"),
            steps: vec![WorkflowStep {
                step_id: id("once"),
                service_id: id("worker"),
                operation: id("read"),
                depends_on: Vec::new(),
                effect: StepEffect::Read,
                approval: ApprovalRequirement::None,
                max_attempts: 1,
                timeout_seconds: 30,
                max_input_bytes: 64,
                max_output_bytes: 64,
            }],
        };
        (runtime, registry, definition)
    }

    #[test]
    fn submission_requires_current_origin_and_reconciles_duplicate() {
        let (runtime, registry, definition) = fixture();
        let caller = id("owner");
        let submit = |authority: bool, run: &str, payload: &[u8]| {
            runtime.submit(
                &Authority(authority),
                &registry,
                &Clock,
                Submission {
                    definition: &definition,
                    run_id: id(run),
                    trigger_sequence: 1,
                    trigger_payload: payload,
                    caller_id: &caller,
                    caller_credential: b"test-caller-credential",
                },
            )
        };
        assert_eq!(
            submit(false, "one", b"event"),
            Err(WorkflowRunError::OriginAuthenticationDenied)
        );
        assert!(runtime
            .store
            .get_run(&definition.tenant, &id("one"))
            .unwrap()
            .is_none());
        let first = submit(true, "one", b"event").unwrap();
        assert!(!first.duplicate);
        assert_eq!(
            submit(false, "two", b"event"),
            Err(WorkflowRunError::OriginAuthenticationDenied)
        );
        let retry = submit(true, "two", b"event").unwrap();
        assert!(retry.duplicate);
        assert_eq!(retry.run_id, first.run_id);
        assert_eq!(
            submit(true, "three", b"changed"),
            Err(WorkflowRunError::IdempotencyConflict)
        );
        let run = runtime
            .store
            .get_run(&definition.tenant, &first.run_id)
            .unwrap()
            .unwrap();
        assert_eq!(run.origin_caller, Some(caller.clone()));
        assert_eq!(run.status, WorkflowRunStatus::Pending);
        assert_eq!(
            runtime.cancel(
                &Authority(false),
                &definition.tenant,
                &first.run_id,
                &caller,
                b"test-admin-credential",
                &Clock
            ),
            Err(WorkflowRunError::AdminAuthenticationDenied)
        );
        runtime
            .cancel(
                &Authority(true),
                &definition.tenant,
                &first.run_id,
                &caller,
                b"test-admin-credential",
                &Clock,
            )
            .unwrap();
        assert_eq!(
            runtime
                .store
                .get_run(&definition.tenant, &first.run_id)
                .unwrap()
                .unwrap()
                .status,
            WorkflowRunStatus::Cancelled
        );
    }

    #[test]
    fn missing_native_connection_is_refused() {
        assert!(DurableWorkflowRuntime::open_ssdb(
            "/nonexistent/mini-horizon-workflow/connection",
            "workflow"
        )
        .is_err());
    }
}
