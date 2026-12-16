use super::*;
use crate::worker::WorkerConnection;
use amf_core::{
    dispatch::{LocalAdapter, PrincipalClaims},
    services::{ServiceKind, ServiceRegistry, ServiceSpec},
    workflow::{ApprovalRequirement, StepEffect, WorkflowDefinition, WorkflowStep},
    workflow_dispatch::{SystemWorkflowClock, WorkflowClock},
    workflow_runtime::{
        authenticate_workflow_origin, WorkflowOriginAuthenticator, WorkflowRunRequest,
    },
};
use anp_core::local::{
    discovery::{Candidate, ConfiguredPeers, PeerDefinition, TransportKind},
    EndpointId, SCHEMA_VERSION,
};
use mh_agent::{Agent, AgentId};
use mh_anp::{
    pinned::{DraftIdentity, TlsCredentials},
    ApplicationClient, ApplicationServer,
};
use mh_contracts::{BoundedName, DeploymentMode, IdentityKind};
use std::{collections::BTreeSet, sync::Arc};
struct Read;
impl LocalAdapter for Read {
    fn kind(&self) -> ServiceKind {
        ServiceKind::Custom
    }
    fn invoke(&self, _: &str, _: &[u8], _: usize) -> Result<Vec<u8>, DispatchError> {
        Err(DispatchError::AdapterFailure)
    }
}
impl IdempotentWorkflowAdapter for Read {
    fn invoke_idempotent(
        &self,
        _: &str,
        op: &str,
        payload: &[u8],
        max: usize,
    ) -> Result<Vec<u8>, DispatchError> {
        if op != "read" || payload != b"item" || max < 9 {
            return Err(DispatchError::AdapterFailure);
        }
        Ok(b"inventory".to_vec())
    }
}

#[tokio::test]
#[ignore = "requires disposable SSDB and a pair of laboratory ANP identities"]
async fn native_application_cycle() {
    application_cycle(false, None).await;
}

#[tokio::test]
#[ignore = "requires disposable SSDB and paired laboratory ANP identities"]
async fn native_persistent_workflow_cycle() {
    application_cycle(true, None).await;
}

#[tokio::test]
#[ignore = "requires disposable SSDB and paired laboratory ANP identities"]
async fn native_persistent_caller_revocation_denies_completed_result() {
    application_cycle(true, Some(false)).await;
}

#[tokio::test]
#[ignore = "requires disposable SSDB and paired laboratory ANP identities"]
async fn native_persistent_worker_revocation_denies_completed_result() {
    application_cycle(true, Some(true)).await;
}

async fn application_cycle(persistent: bool, revocation: Option<bool>) {
    let diagnostic_start = std::time::Instant::now();
    let stage = |name: &str| {
        eprintln!(
            "native cycle stage={name} elapsed={:?}",
            diagnostic_start.elapsed()
        )
    };
    stage("identity-open");
    let revoked = std::sync::atomic::AtomicBool::new(false);
    let auth = CycleAuth {
        revoked: &revoked,
        worker_revocation: revocation == Some(true),
    };
    let dir = std::path::PathBuf::from(std::env::var_os("MH_ANP_FIXTURE").unwrap());
    let identity = |role: &str| {
        Arc::new(
            DraftIdentity::open_local(
                &dir.join(role),
                std::fs::File::open(dir.join(format!("{role}.pass"))).unwrap(),
            )
            .unwrap(),
        )
    };
    let tls =
        |role: &str| TlsCredentials::from_private_directory(&dir.join(role).join("tls")).unwrap();
    let client = identity("client");
    let server = identity("server");
    let cp = client.pin();
    let sp = server.pin();
    let bind = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let a = bind();
    let b = bind();
    let ca = a.local_addr().unwrap();
    let sa = b.local_addr().unwrap();
    let entry = |pin, address| PeerDefinition {
        endpoint: EndpointId::from_pinned_bytes(pin),
        candidates: vec![Candidate {
            priority: 1,
            transport: TransportKind::Quic,
            address,
        }],
    };
    let peers =
        ConfiguredPeers::from_local_config(SCHEMA_VERSION, vec![entry(cp, ca), entry(sp, sa)])
            .unwrap();
    drop((a, b));
    let server =
        ApplicationServer::bind_configured(&peers, sa, ca, tls("server"), server, cp).unwrap();
    let client = ApplicationClient::configured(
        &peers,
        ca,
        sa,
        "localhost".into(),
        tls("client"),
        client,
        sp,
    )
    .unwrap();
    let path = std::path::PathBuf::from(std::env::var_os("MH_SSDB_FIXTURE").unwrap());
    let (mut r, lab) =
        Runtime::laboratory_ssdb(DeploymentMode::Embedded, &path, "runs", "grants").unwrap();
    let registry = registry_read_only();
    let clock = SystemWorkflowClock;
    let now = clock.now_unix();
    let run = id(&format!("run-{now}"));
    lab.create_run(
        &definition("read", false),
        &registry,
        &WorkflowRunRequest {
            run_id: run.clone(),
            trigger_sequence: now,
            trigger_digest: sha256_digest(run.as_str().as_bytes()),
            origin: Some(authenticated_origin(now)),
            created_at_unix: now,
        },
    )
    .unwrap();

    // Native workflow setup can consume a substantial part of a short
    // worker grant. Finish both durable submissions before authenticating
    // the worker; never extend an existing grant to cover setup latency.
    let next_run = id(&format!("run-{now}-next"));
    if persistent {
        lab.create_run(
            &definition("read", false),
            &registry,
            &WorkflowRunRequest {
                run_id: next_run.clone(),
                trigger_sequence: now + 1,
                trigger_digest: sha256_digest(next_run.as_str().as_bytes()),
                origin: Some(authenticated_origin(now)),
                created_at_unix: now,
            },
        )
        .unwrap();
    }
    stage("run-created");
    let now = clock.now_unix();

    r.sessions.admit(3).unwrap();
    r.agents
        .register(Agent {
            id: AgentId::parse("workera").unwrap(),
            kind: IdentityKind::Agent,
            tenant: BoundedName::parse("tenantA").unwrap(),
            capabilities: BTreeSet::from(["read".into()]),
            credential_version: 1,
            revoked: false,
            budget_remaining: 2,
            last_seen_unix: now,
        })
        .unwrap();
    let s = WorkerSession {
        tenant: "tenantA",
        agent: "workera",
        credential: 1,
        control_generation: 3,
        generation: 0,
        now,
        authorized_until: now + 120,
        availability_window: 100,
    };
    let generation_connection =
        std::path::PathBuf::from(std::env::var_os("MH_WORKER_GENERATIONS_CONNECTION").unwrap());
    let generations = mh_ssdb::worker_generations::WorkerGenerations::open(
        &generation_connection,
        "worker-generations",
        BoundedName::parse("native-cycle").unwrap(),
    )
    .unwrap();
    stage("generation-store-open");
    let runtime = Mutex::new(r);
    if persistent {
        let guard = Guard(true);
        let services = WorkflowDispatchServices {
            registry: &registry,
            authenticator: &auth,
            backend_authorizer: &AllowBackend,
            write_approver: &Approval(false),
            destination_guard: &guard,
            adapter: &Read,
            clock: &clock,
        };
        let (links, mut admitted) = workflow_link_queue();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let service = serve_workflow_until_stopped(
            &server,
            &runtime,
            &generations,
            s,
            &lab,
            &services,
            &auth,
            WORKER_CREDENTIAL,
            links,
            stopped,
        );
        let owner = async {
            let mut outgoing = client.connect().await.unwrap();
            let link = admitted.recv().await.unwrap();
            assert!(link.session.generation > 0);
            for run in [&run, &next_run] {
                let session = WorkerSession {
                    now: clock.now_unix(),
                    ..link.session
                };
                let placement = {
                    let mut r = runtime.lock().unwrap();
                    let p = r
                        .place_worker_job(session, "read", 0, BTreeSet::new(), 1)
                        .unwrap();
                    r.claim_worker_job(
                        &p,
                        session,
                        session
                            .authorized_until
                            .checked_sub(session.now)
                            .unwrap()
                            .min(90),
                    )
                    .unwrap();
                    p
                };
                let job = placement.job();
                let mut nonce = [0; 16];
                getrandom::fill(&mut nonce).unwrap();
                let route = || {
                    OpenRoute {
                        service: "inventory",
                        operation: "read",
                        destination: "workera",
                        capability: &nonce,
                    }
                    .frame(1)
                    .unwrap()
                };
                let open = route();
                let scope = runtime
                    .lock()
                    .unwrap()
                    .worker_invocation_scope(
                        &placement,
                        session,
                        &open,
                        WorkerInvocation {
                            caller: "callerA",
                            service: "inventory",
                            nonce,
                            policy_revision: 1,
                            payload: b"item",
                        },
                    )
                    .unwrap();
                lab.grants.insert(&mh_amf::grant_for(scope)).unwrap();
                let (outcome, result) = tokio::sync::oneshot::channel();
                let (ready, prepared) = tokio::sync::oneshot::channel();
                assert!(link
                    .jobs
                    .send(GrantedWorkflowStep {
                        placement,
                        open,
                        caller: "callerA".into(),
                        service: "inventory".into(),
                        nonce,
                        policy_revision: 1,
                        payload: b"item".to_vec(),
                        run: run.clone(),
                        step: id("step-one"),
                        lease_seconds: 45,
                        caller_credential: CALLER_CREDENTIAL.to_vec(),
                        ready: Some(ready),
                        outcome,
                    })
                    .await
                    .is_ok());
                // Readiness does not grant authority or prove closure.
                prepared.await.unwrap().unwrap();
                assert_eq!(
                    lab.store
                        .get_run(&id("tenantA"), run)
                        .unwrap()
                        .unwrap()
                        .status,
                    amf_core::workflow_runtime::WorkflowRunStatus::Succeeded
                );
                // Readiness must not assert that final delivery/closure completed.
                assert_ne!(
                    runtime.lock().unwrap().scheduler.state(job),
                    Some(mh_workload::JobState::Succeeded)
                );
                if revocation.is_some() {
                    revoked.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let received = exchange(&mut outgoing, &route(), b"item").await;
                let finished = result.await.unwrap();
                if revocation.is_some() {
                    assert!(received.is_err(), "revoked principal received a result");
                    assert!(
                        matches!(finished, Err(ApplicationError::Denied)),
                        "revocation did not produce an authorization denial"
                    );
                    assert_ne!(
                        runtime.lock().unwrap().scheduler.state(job),
                        Some(mh_workload::JobState::Succeeded)
                    );
                    assert_eq!(
                        lab.store
                            .get_run(&id("tenantA"), run)
                            .unwrap()
                            .unwrap()
                            .status,
                        amf_core::workflow_runtime::WorkflowRunStatus::Succeeded
                    );
                    break;
                }
                assert_eq!(received.unwrap(), b"inventory");
                finished.unwrap();
                assert_eq!(
                    runtime.lock().unwrap().scheduler.state(job),
                    Some(mh_workload::JobState::Succeeded)
                );
                assert_eq!(
                    lab.store
                        .get_run(&id("tenantA"), run)
                        .unwrap()
                        .unwrap()
                        .status,
                    amf_core::workflow_runtime::WorkflowRunStatus::Succeeded
                );
            }
            if revocation.is_none() {
                stop.send(true).unwrap();
            } else {
                let _ = stop.send(true);
            }
            outgoing.close();
            link.session
        };
        let (served, retired) = tokio::join!(service, owner);
        if revocation.is_some() {
            assert!(served.is_err());
        } else {
            assert_eq!(served.unwrap(), 2);
        }
        assert!(runtime
            .lock()
            .unwrap()
            .place_worker_job(
                WorkerSession {
                    now: clock.now_unix(),
                    ..retired
                },
                "read",
                0,
                BTreeSet::new(),
                1,
            )
            .is_err());
        return;
    }
    stage("connect-start");
    let (incoming, outgoing) = tokio::join!(server.accept(), client.connect());
    stage("connect-complete");
    let mut incoming = incoming.unwrap();
    let mut outgoing = outgoing.unwrap();
    let mut connection =
        WorkerConnection::admit_next(&runtime, &generations, &clock, s, &auth, WORKER_CREDENTIAL)
            .unwrap();
    stage("generation-admitted");
    connection.heartbeat(&auth, WORKER_CREDENTIAL).unwrap();
    let s = connection.current_session().unwrap();
    let p = {
        let mut r = runtime.lock().unwrap();
        let placement = r
            .place_worker_job(s, "read", 0, BTreeSet::new(), 1)
            .unwrap();
        r.claim_worker_job(
            &placement,
            s,
            s.authorized_until.checked_sub(s.now).unwrap().min(90),
        )
        .unwrap();
        placement
    };
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let open = mh_anp::routing::OpenRoute {
        service: "inventory",
        operation: "read",
        destination: "workera",
        capability: &nonce,
    }
    .frame(1)
    .unwrap();
    let invocation = || WorkerInvocation {
        caller: "callerA",
        service: "inventory",
        nonce,
        policy_revision: 1,
        payload: b"item",
    };
    let scope = runtime
        .lock()
        .unwrap()
        .worker_invocation_scope(&p, s, &open, invocation())
        .unwrap();
    lab.grants.insert(&mh_amf::grant_for(scope)).unwrap();
    let custody = super::super::WorkerCustody {
        runtime: &runtime,
        placement: &p,
        session: s,
        clock: &clock,
        generations: &generations,
    };
    let guard = Guard(true);
    let d = WorkerDestination {
        custody: &custody,
        destination: &guard,
        grants: lab.grants().as_durable(),
        open: &open,
        invocation: invocation(),
    };
    let services = WorkflowDispatchServices {
        registry: &registry,
        authenticator: &auth,
        backend_authorizer: &AllowBackend,
        write_approver: &Approval(false),
        destination_guard: &guard,
        adapter: &Read,
        clock: &clock,
    };
    let step = id("step-one");
    stage("step-exchange-start");
    let (served, received) = tokio::join!(
        d.serve_laboratory_step(
            &mut incoming,
            &lab,
            &services,
            &auth,
            WORKER_CREDENTIAL,
            CALLER_CREDENTIAL,
            &run,
            &step,
            45
        ),
        exchange(&mut outgoing, &open, b"item")
    );
    stage("step-exchange-complete");
    eprintln!("native cycle results served={served:?} received={received:?}");
    served.unwrap();
    assert_eq!(received.unwrap(), b"inventory");
    assert_eq!(
        runtime.lock().unwrap().scheduler.state(p.job()),
        Some(mh_workload::JobState::Succeeded)
    );
    assert_eq!(
        lab.store
            .get_run(&id("tenantA"), &run)
            .unwrap()
            .unwrap()
            .status,
        amf_core::workflow_runtime::WorkflowRunStatus::Succeeded
    );
    connection.disconnect().unwrap();
    assert!(connection.current_session().is_err());
}
const WORKER_CREDENTIAL: &[u8] = b"workflow-dispatch-worker-credential";
const CALLER_CREDENTIAL: &[u8] = b"workflow-dispatch-caller-credential";
fn id(value: &str) -> Identifier {
    Identifier::parse(value).unwrap()
}

fn op(value: &str) -> Identifier {
    Identifier::parse_operation(value).unwrap()
}

fn registry_read_only() -> ServiceRegistry {
    let mut registry = ServiceRegistry::default();
    registry
        .register(ServiceSpec {
            service_id: id("inventory"),
            kind: ServiceKind::Custom,
            tenant_id: id("tenantA"),
            app_router_id: id("routerA"),
            operations: vec!["read".to_owned(), "write:item".to_owned()],
            write_operations: Vec::new(),
            max_payload_bytes: 1024,
            max_result_bytes: 1024,
        })
        .unwrap();
    registry
}

fn definition(operation: &str, write: bool) -> WorkflowDefinition {
    WorkflowDefinition {
        tenant: id("tenantA"),
        app_router: id("routerA"),
        workflow_id: id("inventory-sync"),
        revision: 1,
        trigger_event: id("sync.requested"),
        steps: vec![WorkflowStep {
            step_id: id("step-one"),
            service_id: id("inventory"),
            operation: op(operation),
            depends_on: Vec::new(),
            effect: if write {
                StepEffect::Write
            } else {
                StepEffect::Read
            },
            approval: if write {
                ApprovalRequirement::ExactAction
            } else {
                ApprovalRequirement::None
            },
            max_attempts: 3,
            timeout_seconds: 60,
            max_input_bytes: 128,
            max_output_bytes: 64,
        }],
    }
}

struct WorkerAuth;
impl WorkflowWorkerAuthenticator for WorkerAuth {
    fn authorize_worker(
        &self,
        tenant: &Identifier,
        worker: &Identifier,
        digest: &str,
        now_unix: u64,
    ) -> Option<u64> {
        (tenant == &id("tenantA")
            && worker == &id("workera")
            && digest == sha256_digest(WORKER_CREDENTIAL))
        .then_some(now_unix + 120)
    }
}

struct CallerAuth;
impl PrincipalAuthenticator for CallerAuth {
    fn authenticate(
        &self,
        credential: &[u8],
        _scope: &InvocationScope,
    ) -> Result<PrincipalClaims, DispatchError> {
        if credential != CALLER_CREDENTIAL {
            return Err(DispatchError::AuthenticationDenied);
        }
        Ok(PrincipalClaims {
            tenant_id: id("tenantA"),
            app_router_id: id("routerA"),
            caller_id: id("callerA"),
        })
    }
}

impl WorkflowOriginAuthenticator for CallerAuth {
    fn authorize_origin(
        &self,
        tenant: &Identifier,
        app_router: &Identifier,
        caller_id: &Identifier,
        credential_digest: &str,
        now_unix: u64,
    ) -> Option<u64> {
        (tenant == &id("tenantA")
            && app_router == &id("routerA")
            && caller_id == &id("callerA")
            && credential_digest == sha256_digest(CALLER_CREDENTIAL))
        .then_some(now_unix + 120)
    }
}

fn authenticated_origin(now_unix: u64) -> amf_core::workflow_runtime::AuthenticatedWorkflowOrigin {
    authenticate_workflow_origin(
        &CallerAuth,
        &id("tenantA"),
        &id("routerA"),
        &id("callerA"),
        CALLER_CREDENTIAL,
        now_unix,
    )
    .unwrap()
}

struct AllowBackend;
impl BackendAuthorizer for AllowBackend {
    fn authorize(
        &self,
        _: &PrincipalClaims,
        _: &InvocationScope,
        _: &[u8],
    ) -> Result<(), DispatchError> {
        Ok(())
    }
}

struct Approval(bool);
impl WriteApprover for Approval {
    fn approve_exact_action(
        &self,
        _: &PrincipalClaims,
        _: &InvocationScope,
        _: &[u8],
    ) -> Result<(), DispatchError> {
        if self.0 {
            Ok(())
        } else {
            Err(DispatchError::WriteApprovalDenied)
        }
    }
}

struct Guard(bool);
impl DestinationGuard for Guard {
    fn authorize(&self, _: &InvocationScope) -> Result<(), DispatchError> {
        if self.0 {
            Ok(())
        } else {
            Err(DispatchError::GuardDenied)
        }
    }
}

use amf_core::workflow_runtime::{
    authenticate_workflow_admin, AuthenticatedWorkflowAdmin, WorkflowAdminAction,
    WorkflowAdminAuthenticator,
};

#[test]
#[ignore = "requires an isolated enrolled native SSDB fixture"]
fn authenticated_run_cancellation() {
    let path = std::path::PathBuf::from(std::env::var_os("MH_SSDB_FIXTURE").unwrap());
    let lab = LaboratoryWorkflow::open_ssdb(&path, "runs", "grants").unwrap();
    let clock = SystemWorkflowClock;
    let now = clock.now_unix();
    let run = id(&format!("cancel-{now}"));
    let registry = registry_read_only();
    lab.create_run(
        &definition("read", false),
        &registry,
        &WorkflowRunRequest {
            run_id: run.clone(),
            trigger_sequence: now,
            trigger_digest: sha256_digest(run.as_str().as_bytes()),
            origin: Some(authenticated_origin(now)),
            created_at_unix: now,
        },
    )
    .unwrap();
    let principal = admin(clock.now_unix());
    assert!(lab
        .cancel_run(&principal, &id("tenantB"), &run, &clock)
        .is_err());
    lab.cancel_run(&principal, &id("tenantA"), &run, &clock)
        .unwrap();
    drop(lab);
    let reopened = LaboratoryWorkflow::open_ssdb(&path, "runs", "grants").unwrap();
    assert_eq!(
        reopened
            .store
            .get_run(&id("tenantA"), &run)
            .unwrap()
            .unwrap()
            .status,
        amf_core::workflow_runtime::WorkflowRunStatus::Cancelled
    );
}
const ADMIN_CREDENTIAL: &[u8] = b"workflow-dispatch-admin-credential";
struct AdminAuth;
impl WorkflowAdminAuthenticator for AdminAuth {
    fn authorize_admin(
        &self,
        tenant: &Identifier,
        admin: &Identifier,
        action: WorkflowAdminAction,
        digest: &str,
        now_unix: u64,
    ) -> Option<u64> {
        (tenant == &id("tenantA")
            && admin == &id("opsA")
            && action == WorkflowAdminAction::CancelRun
            && digest == sha256_digest(ADMIN_CREDENTIAL))
        .then_some(now_unix + 120)
    }
}

fn admin(now_unix: u64) -> AuthenticatedWorkflowAdmin {
    authenticate_workflow_admin(
        &AdminAuth,
        &id("tenantA"),
        &id("opsA"),
        WorkflowAdminAction::CancelRun,
        ADMIN_CREDENTIAL,
        now_unix,
    )
    .unwrap()
}

// These are lab principal adapters, not production Auth qualification.
// The flag changes only after the test independently observes durable completion.
struct CycleAuth<'a> {
    revoked: &'a std::sync::atomic::AtomicBool,
    worker_revocation: bool,
}
impl PrincipalAuthenticator for CycleAuth<'_> {
    fn authenticate(
        &self,
        credential: &[u8],
        scope: &InvocationScope,
    ) -> Result<PrincipalClaims, DispatchError> {
        if !self.worker_revocation && self.revoked.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(DispatchError::AuthenticationDenied);
        }
        CallerAuth.authenticate(credential, scope)
    }
}
impl WorkflowWorkerAuthenticator for CycleAuth<'_> {
    fn authorize_worker(
        &self,
        tenant: &Identifier,
        worker: &Identifier,
        digest: &str,
        now: u64,
    ) -> Option<u64> {
        if self.worker_revocation && self.revoked.load(std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        WorkerAuth.authorize_worker(tenant, worker, digest, now)
    }
}
