//! Explicit laboratory entry points. The owner pins the peer and provisions
//! the route, worker credentials and workflow identifiers out of band.
use super::*;

mod service;
use amf_core::{
    dispatch::{BackendAuthorizer, PrincipalAuthenticator, WriteApprover},
    workflow_dispatch::{
        dispatch_leased_step, IdempotentWorkflowAdapter, WorkflowDispatchServices,
        WorkflowStepDispatchRequest,
    },
    workflow_runtime::{
        authenticate_workflow_worker, ClaimStepRequest, DurableWorkflowRunStore, FinishStepRequest,
        StepOutcome,
    },
};
pub use mh_anp::pinned::{configured_application_client, configured_application_server};
pub use mh_anp::routing::OpenRoute;
pub use mh_anp::{
    ApplicationClient, ApplicationClientSession, ApplicationRoute, ApplicationServer,
    ApplicationServerSession, ApplicationStreamGrant, KeyProvider, MAX_APPLICATION_BYTES,
    MAX_APPLICATION_CHUNK,
};
pub use service::{
    mcp_link_queue, serve_mcp_until_stopped, serve_workflow_until_stopped, workflow_link_queue,
    ApplicationLink, GrantedMcpCall, GrantedWorkflowStep, McpLink, WorkflowLink,
    MAX_PENDING_WORKFLOW_STEPS,
};
use std::{path::Path, time::Duration};

#[derive(Debug, PartialEq, Eq)]
pub enum ApplicationError {
    Transport,
    Denied,
    Storage,
    Dispatch,
    Workflow(amf_core::workflow_dispatch::WorkflowStepDispatchError),
    Custody,
}
use ApplicationError::*;
// Test qualification preserves the canonical failure before the stable SDK
// error mapping. No transport deadline, grant or retry behavior is changed.
fn transport_failure(error: mh_anp::TransportError) -> ApplicationError {
    #[cfg(test)]
    eprintln!("native application transport failure: {error:?}");
    let _ = error;
    Transport
}

pub struct LaboratoryWorkflow {
    store: DurableWorkflowRunStore,
    grants: mh_amf::LaboratoryGuard,
}
impl Runtime {
    /// Open both pre-enrolled SSDB tables before admitting the first session.
    pub fn laboratory_ssdb(
        mode: mh_contracts::DeploymentMode,
        connection: &Path,
        runs: &str,
        grants: &str,
    ) -> Result<(Self, LaboratoryWorkflow), ApplicationError> {
        let workflow = LaboratoryWorkflow::open_ssdb(connection, runs, grants)?;
        Ok((Self::laboratory(mode), workflow))
    }
}
impl LaboratoryWorkflow {
    /// Submit a locally configured workflow through the canonical AMF origin
    /// authenticator and this runtime's existing SSDB store. This is admission
    /// only: the destination still requires its independently authorized grant.
    pub fn submit_authenticated<A: amf_core::workflow_runtime::WorkflowOriginAuthenticator>(
        &self,
        authority: &A,
        registry: &amf_core::services::ServiceRegistry,
        clock: &dyn amf_core::workflow_dispatch::WorkflowClock,
        submission: mh_amf::workflow::durable::Submission<'_>,
    ) -> Result<
        amf_core::workflow_runtime::WorkflowRunReceipt,
        amf_core::workflow_runtime::WorkflowRunError,
    > {
        mh_amf::workflow::durable::submit_authenticated(
            &self.store,
            authority,
            registry,
            clock,
            submission,
        )
    }

    /// Authenticate the administrator for this exact tenant and cancellation.
    pub fn cancel_authenticated<A: amf_core::workflow_runtime::WorkflowAdminAuthenticator>(
        &self,
        authority: &A,
        tenant: &Identifier,
        run: &Identifier,
        admin: &Identifier,
        credential: &[u8],
        clock: &dyn amf_core::workflow_dispatch::WorkflowClock,
    ) -> Result<(), amf_core::workflow_runtime::WorkflowRunError> {
        mh_amf::workflow::durable::cancel_authenticated(
            &self.store,
            authority,
            tenant,
            run,
            admin,
            credential,
            clock,
        )
    }

    /// Compatibility with explicitly pre-authenticated laboratory requests.
    /// Callers with live credentials should use submit_authenticated instead.
    pub fn create_run(
        &self,
        definition: &amf_core::workflow::WorkflowDefinition,
        registry: &amf_core::services::ServiceRegistry,
        request: &amf_core::workflow_runtime::WorkflowRunRequest,
    ) -> Result<
        amf_core::workflow_runtime::WorkflowRunReceipt,
        amf_core::workflow_runtime::WorkflowRunError,
    > {
        self.store.create_run(definition, registry, request)
    }

    pub fn grants(&self) -> &mh_amf::LaboratoryGuard {
        &self.grants
    }
    pub fn cancel_run(
        &self,
        admin: &amf_core::workflow_runtime::AuthenticatedWorkflowAdmin,
        tenant: &Identifier,
        run: &Identifier,
        clock: &dyn amf_core::workflow_dispatch::WorkflowClock,
    ) -> Result<(), ApplicationError> {
        self.store
            .cancel_run(admin, tenant, run, clock.now_unix())
            .map_err(|_| Storage)
    }
    pub fn open_ssdb(
        connection: &Path,
        table: &str,
        grant_table: &str,
    ) -> Result<Self, ApplicationError> {
        if table == grant_table {
            return Err(Denied);
        }
        let (store, grants) =
            mh_amf::LaboratoryGuard::open_laboratory_workflow(connection, table, grant_table)
                .map_err(|_| Storage)?;
        Ok(Self { store, grants })
    }
}

fn route(open: &Frame) -> Result<ApplicationRoute, ApplicationError> {
    let r = open.open_route().map_err(|_| Denied)?;
    ApplicationRoute::new(
        r.service.into(),
        r.operation.into(),
        r.destination.into(),
        r.capability.try_into().map_err(|_| Denied)?,
    )
    .map_err(|_| Denied)
}

pub async fn exchange(
    session: &mut ApplicationClientSession,
    open: &Frame,
    payload: &[u8],
) -> Result<Vec<u8>, ApplicationError> {
    exchange_validated(session, open, payload, |_| Ok(())).await
}

/// Validate the complete response before acknowledging receipt to the peer.
/// A failed validation drops the stream and closes the uncertain session.
pub async fn exchange_validated(
    session: &mut ApplicationClientSession,
    open: &Frame,
    payload: &[u8],
    validate: impl FnOnce(&[u8]) -> Result<(), ApplicationError>,
) -> Result<Vec<u8>, ApplicationError> {
    let mut stream = session
        .open_stream(&route(open)?, payload.len(), MAX_APPLICATION_BYTES)
        .await
        .map_err(transport_failure)?;
    let (tx, rx) = stream.split();
    for part in payload.chunks(MAX_APPLICATION_CHUNK) {
        tx.write(part).await.map_err(transport_failure)?;
    }
    tx.finish().map_err(transport_failure)?;
    let mut output = Vec::new();
    let mut buf = [0; MAX_APPLICATION_CHUNK];
    while let Some(n) = rx.read(&mut buf).await.map_err(transport_failure)? {
        output.extend_from_slice(&buf[..n]);
    }
    validate(&output)?;
    stream.complete().await.map_err(transport_failure)?;
    Ok(output)
}

async fn receive_exact<'a>(
    session: &'a mut ApplicationServerSession,
    open: &Frame,
    payload: &[u8],
    start: u64,
    expires: u64,
) -> Result<mh_anp::ApplicationStream<'a>, ApplicationError> {
    let lifetime = expires.checked_sub(start).ok_or(Denied)?.min(300);
    let grant = ApplicationStreamGrant::new(
        route(open)?,
        payload.len(),
        MAX_APPLICATION_BYTES,
        Duration::from_secs(lifetime),
    )
    .map_err(|_| Denied)?;
    let mut stream = session
        .accept_stream(grant)
        .await
        .map_err(transport_failure)?;
    let (_, rx) = stream.split();
    let mut buf = [0; MAX_APPLICATION_CHUNK];
    let mut expected = payload;
    while let Some(n) = rx.read(&mut buf).await.map_err(transport_failure)? {
        expected = expected.strip_prefix(&buf[..n]).ok_or(Denied)?;
    }
    if !expected.is_empty() {
        return Err(Denied);
    }
    Ok(stream)
}

impl<G: DestinationGuard> WorkerDestination<'_, G> {
    /// The ANP route grant covers the exact JSON-RPC envelope. AMF's MCP
    /// executor independently validates the tool's canonical argument digest.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_laboratory_mcp<P, A, B, W, D, H>(
        &self,
        session: &mut ApplicationServerSession,
        lab: &LaboratoryWorkflow,
        catalogue: &crate::mcp_gateway::ConnectorCatalogue,
        key: &crate::mcp_connectors::ConnectorKey,
        connector: &crate::mcp_connectors::Session,
        authentication: &mut impl crate::mcp_dispatch::CurrentPrincipal,
        executor: &amf_core::mcp_dispatch_executor::GuardedMcpHttpExecutor<P, A, B, W, D, H>,
        cancellation: &amf_core::mcp_http_server::McpHttpCancellation,
    ) -> Result<(), ApplicationError>
    where
        amf_core::mcp_dispatch_executor::GuardedMcpHttpExecutor<P, A, B, W, D, H>:
            amf_core::mcp_http_server::McpHttpToolExecutor,
    {
        use crate::mcp_dispatch::{dispatch_guarded, prepare_authenticated_call};
        let c = self.custody;
        let now = || c.clock.now_unix();
        let start = now();
        let mut scope = self.bound(start).map_err(|_| Denied)?;
        if !std::ptr::eq(self.grants, lab.grants.as_durable())
            || scope.service.as_str() != "mcp"
            || cancellation.is_cancelled()
        {
            return Err(Denied);
        }
        let mut stream = receive_exact(
            session,
            self.open,
            self.invocation.payload,
            start,
            scope.expires_at_unix,
        )
        .await?;
        let (principal, version) = authentication.current().map_err(|_| Denied)?;
        if principal.caller_id != scope.caller.as_str()
            || principal.tenant_id != scope.tenant.as_str()
            || principal.expires_at_unix <= now()
        {
            return Err(Denied);
        }
        let payload = self.invocation.payload;
        let shared = {
            let runtime = c.runtime.lock().map_err(|_| Custody)?;
            runtime.mcp_connectors.clone()
        };
        let directory = &*shared;
        let call = prepare_authenticated_call(
            directory,
            catalogue,
            key,
            connector,
            authentication,
            payload,
        )
        .map_err(|_| Denied)?;
        let checked = now();
        if checked < start || cancellation.is_cancelled() {
            return Err(Denied);
        }
        {
            let directory = directory.lock().map_err(|_| Denied)?;
            let resolved = catalogue
                .recheck(&directory, connector, checked, &call)
                .map_err(|_| Denied)?;
            if scope.operation.as_str() != "tools/call" || resolved.operation.is_empty() {
                return Err(Denied);
            }
        }
        scope.expires_at_unix = scope.expires_at_unix.min(principal.expires_at_unix);
        scope.argument_digest = sha256_digest(payload);
        self.authorize(&scope).map_err(|_| Denied)?;
        if authentication.current().map_err(|_| Denied)? != (principal.clone(), version)
            || c.current_generation(now()).is_none()
        {
            return Err(Denied);
        }
        let result = dispatch_guarded(
            directory,
            catalogue,
            key,
            connector,
            &call,
            authentication,
            executor,
            cancellation,
        )
        .map_err(|_| Dispatch)?;
        let output = serde_json::to_vec(&result).map_err(|_| Dispatch)?;
        let end = now();
        if cancellation.is_cancelled()
            || end < checked
            || end >= scope.expires_at_unix
            || output.len() > MAX_APPLICATION_BYTES
            || authentication.current().map_err(|_| Denied)? != (principal.clone(), version)
        {
            return Err(Denied);
        }
        let receipt = self.bound(end).map_err(|_| Denied)?;
        let output = c
            .runtime
            .lock()
            .map_err(|_| Custody)?
            .record_worker_result(
                c.placement,
                WorkerSession {
                    now: end,
                    ..c.session
                },
                &receipt.argument_digest,
                output,
                end < scope.expires_at_unix,
            )
            .map_err(|_| Custody)?;
        let (tx, _) = stream.split();
        let mut ensure_current = || {
            let current = c.current_generation(now()).ok_or(Denied)?;
            let (caller, epoch) = authentication.current().map_err(|_| Denied)?;
            if cancellation.is_cancelled()
                || current < end
                || current >= scope.expires_at_unix
                || caller != principal
                || epoch != version
            {
                return Err(Denied);
            }
            c.runtime
                .lock()
                .map_err(|_| Custody)?
                .worker_report(
                    c.placement,
                    WorkerSession {
                        now: current,
                        ..c.session
                    },
                )
                .map_err(|_| Denied)?;
            Ok(())
        };
        for part in output.chunks(MAX_APPLICATION_CHUNK) {
            ensure_current()?;
            tx.write(part).await.map_err(transport_failure)?;
        }
        ensure_current()?;
        tx.finish().map_err(transport_failure)?;
        stream.complete().await.map_err(transport_failure)
    }

    /// Serve exactly one preassigned step. Keep the session for the next
    /// provisioned grant only after the ANP receipt handshake succeeds.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_laboratory_step<A, B, W, H, T>(
        &self,
        session: &mut ApplicationServerSession,
        lab: &LaboratoryWorkflow,
        services: &WorkflowDispatchServices<'_, A, B, W, G, H>,
        authority: &T,
        worker_secret: &[u8],
        caller_secret: &[u8],
        run: &Identifier,
        step: &Identifier,
        lease_seconds: u64,
    ) -> Result<(), ApplicationError>
    where
        A: PrincipalAuthenticator,
        B: BackendAuthorizer,
        W: WriteApprover,
        H: IdempotentWorkflowAdapter,
        T: WorkflowWorkerAuthenticator,
    {
        self.serve_laboratory_step_ready(
            session,
            lab,
            services,
            authority,
            worker_secret,
            caller_secret,
            run,
            step,
            lease_seconds,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_laboratory_step_ready<A, B, W, H, T>(
        &self,
        session: &mut ApplicationServerSession,
        lab: &LaboratoryWorkflow,
        services: &WorkflowDispatchServices<'_, A, B, W, G, H>,
        authority: &T,
        worker_secret: &[u8],
        caller_secret: &[u8],
        run: &Identifier,
        step: &Identifier,
        lease_seconds: u64,
        ready: Option<tokio::sync::oneshot::Sender<Result<(), ApplicationError>>>,
    ) -> Result<(), ApplicationError>
    where
        A: PrincipalAuthenticator,
        B: BackendAuthorizer,
        W: WriteApprover,
        H: IdempotentWorkflowAdapter,
        T: WorkflowWorkerAuthenticator,
    {
        let c = self.custody;
        if !std::ptr::eq(self.grants, lab.grants.as_durable()) {
            return Err(Denied);
        }
        let now = || c.clock.now_unix();
        let start = now();
        let mut scope = self.bound(start).map_err(|_| Denied)?;
        scope.argument_digest = sha256_digest(self.invocation.payload);
        if !std::ptr::eq(self.destination, services.destination_guard) {
            return Err(Denied);
        }
        let auth = WorkerAuthority {
            custody: c,
            authority,
        };
        let id = Identifier::parse(c.session.agent).map_err(|_| Denied)?;
        let authenticate = || {
            authenticate_workflow_worker(&auth, &scope.tenant, &id, worker_secret, now())
                .map_err(|_| Denied)
        };
        let worker = authenticate()?;
        let claim_time = now();
        if claim_time
            .checked_add(lease_seconds)
            .is_none_or(|t| t > worker.expires_at_unix())
        {
            return Err(Denied);
        }
        let lease = lab
            .store
            .claim_step(
                &ClaimStepRequest {
                    tenant: scope.tenant.clone(),
                    run_id: run.clone(),
                    step_id: step.clone(),
                    worker: worker.clone(),
                    now_unix: claim_time,
                    lease_seconds,
                },
                services.registry,
            )
            .map_err(|_| Storage)?;
        scope.expires_at_unix = scope
            .expires_at_unix
            .min(lease.lease_until_unix)
            .min(worker.expires_at_unix());
        let guarded = WorkflowDispatchServices {
            registry: services.registry,
            authenticator: services.authenticator,
            backend_authorizer: services.backend_authorizer,
            write_approver: services.write_approver,
            destination_guard: self,
            adapter: services.adapter,
            clock: c.clock,
        };
        let receipt = dispatch_leased_step(
            &lab.store,
            &guarded,
            &WorkflowStepDispatchRequest {
                lease: &lease,
                worker: &worker,
                caller_credential: caller_secret,
                scope: &scope,
                payload: self.invocation.payload,
            },
        )
        .map_err(Workflow)?;
        let fresh = authenticate_workflow_worker(&auth, &scope.tenant, &id, worker_secret, now())
            .map_err(|_| Denied)?;
        let end = now();
        if end < claim_time
            || end >= scope.expires_at_unix
            || receipt.output.len() > MAX_APPLICATION_BYTES
        {
            return Err(Denied);
        }
        lab.store
            .finish_step(&FinishStepRequest {
                tenant: scope.tenant.clone(),
                run_id: run.clone(),
                step_id: step.clone(),
                worker: fresh,
                generation: lease.generation,
                now_unix: end,
                outcome: StepOutcome::Succeeded,
            })
            .map_err(|_| Storage)?;
        // Completion does not itself authorize disclosure. Recheck the exact
        // original principal and backend policy after the external commit.
        let claims = services
            .authenticator
            .authenticate(caller_secret, &scope)
            .map_err(|_| Denied)?;
        if claims.tenant_id != scope.tenant
            || claims.caller_id != scope.caller
            || claims.app_router_id != lease.app_router
        {
            return Err(Denied);
        }
        services
            .backend_authorizer
            .authorize(&claims, &scope, self.invocation.payload)
            .map_err(|_| Denied)?;
        let _disclosure_before_request =
            authenticate_workflow_worker(&auth, &scope.tenant, &id, worker_secret, now())
                .map_err(|_| Denied)?;
        // Notify only the local exact grant owner after authorized execution
        // and durable completion. This is retrieval readiness, not an execution
        // grant or independent closure proof.
        if let Some(ready) = ready {
            ready.send(Ok(())).map_err(|_| Denied)?;
            tokio::task::yield_now().await;
        }
        // This operation was assigned locally with an exact native grant.
        // The dispatch above still authenticates and authorizes execution;
        // a transport request or queue acknowledgement is never its authority.
        // Keep slow durable execution outside the bounded result stream. A
        // lost request leaves the committed outcome in custody, never replayed.
        let mut stream = receive_exact(
            session,
            self.open,
            self.invocation.payload,
            start,
            scope.expires_at_unix,
        )
        .await?;
        let (tx, _) = stream.split();
        if now() < start {
            return Err(Denied);
        }
        // A completed local operation is not permission to disclose its
        // result. Reauthenticate both principals after the exact request.
        let claims = services
            .authenticator
            .authenticate(caller_secret, &scope)
            .map_err(|_| Denied)?;
        if claims.tenant_id != scope.tenant
            || claims.caller_id != scope.caller
            || claims.app_router_id != lease.app_router
        {
            return Err(Denied);
        }
        services
            .backend_authorizer
            .authorize(&claims, &scope, self.invocation.payload)
            .map_err(|_| Denied)?;
        let disclosure =
            authenticate_workflow_worker(&auth, &scope.tenant, &id, worker_secret, now())
                .map_err(|_| Denied)?;
        let output = {
            let checked = c.current_generation(now()).ok_or(Denied)?;
            let mut runtime = c.runtime.lock().map_err(|_| Custody)?;
            if checked < end || checked >= scope.expires_at_unix {
                return Err(Denied);
            }
            runtime
                .record_worker_result(
                    c.placement,
                    WorkerSession {
                        now: checked,
                        ..c.session
                    },
                    &receipt.idempotency_key,
                    receipt.output,
                    checked < disclosure.expires_at_unix(),
                )
                .map_err(|_| Custody)?
        };
        let ensure_current = || {
            let current = c.current_generation(now()).ok_or(Denied)?;
            if current < end
                || current >= scope.expires_at_unix.min(disclosure.expires_at_unix())
                || c.runtime
                    .lock()
                    .map_err(|_| Custody)?
                    .worker_report(
                        c.placement,
                        WorkerSession {
                            now: current,
                            ..c.session
                        },
                    )
                    .is_err()
            {
                return Err(Denied);
            }
            Ok(())
        };
        for part in output.chunks(MAX_APPLICATION_CHUNK) {
            ensure_current()?;
            tx.write(part).await.map_err(transport_failure)?;
        }
        ensure_current()?;
        tx.finish().map_err(transport_failure)?;
        stream.complete().await.map_err(transport_failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn open(capability: &[u8]) -> Frame {
        mh_anp::routing::OpenRoute {
            service: "inventory",
            operation: "read",
            destination: "east",
            capability,
        }
        .frame(1)
        .unwrap()
    }
    #[test]
    fn route_requires_anp_grant_identifier() {
        assert!(route(&open(b"cap")).is_err());
        assert!(route(&open(&[0; 16])).is_err());
        assert!(route(&open(&[1; 16])).is_ok());
    }
    #[test]
    fn missing_ssdb_does_not_fall_back_to_memory() {
        assert!(
            LaboratoryWorkflow::open_ssdb(Path::new("/dev/null/missing"), "runs", "grants")
                .is_err()
        );
    }
}
#[cfg(test)]
#[test]
#[ignore = "requires an isolated enrolled native SSDB fixture"]
fn durable_admission() {
    use amf_core::workflow_dispatch::{SystemWorkflowClock, WorkflowClock};
    let path = std::path::PathBuf::from(std::env::var_os("MH_SSDB_FIXTURE").unwrap());
    let open = || LaboratoryWorkflow::open_ssdb(&path, "runs", "grants").unwrap();
    let now = SystemWorkflowClock.now_unix();
    let lab = open();
    let scope = || {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        mh_amf::invocation(
            "ship",
            "operator",
            "inventory",
            "read",
            b"approved",
            now + 120,
            nonce,
            1,
        )
        .unwrap()
    };
    let valid = scope();
    let revoked = scope();
    assert!(lab
        .store
        .get_run(&valid.tenant, &Identifier::parse("absent").unwrap())
        .unwrap()
        .is_none());
    for s in [&valid, &revoked] {
        lab.grants.insert(&mh_amf::grant_for(s.clone())).unwrap();
    }
    drop(lab);
    assert!(open().grants.revoke(&revoked).unwrap());
    assert!(open().grants.authorize(&revoked, now).is_err());
    open().grants.authorize(&valid, now).unwrap();
    assert!(open().grants.authorize(&valid, now).is_err());
}
#[cfg(test)]
mod cycle;
