//! Persistent destination for independently approved workflow steps.
//! A pinned ANP session owns a fresh durable worker generation. The local
//! authority owner supplies the exact placement and pre-approved operation;
//! the remote peer cannot select a grant or create an execution authority.
use super::*;
use crate::worker::WorkerConnection;
use crate::{
    mcp_connectors::{ConnectorKey, Session},
    mcp_dispatch::CurrentPrincipal,
    mcp_gateway::ConnectorCatalogue,
};
use amf_core::{
    mcp_dispatch_executor::GuardedMcpHttpExecutor,
    mcp_http_server::{McpHttpCancellation, McpHttpToolExecutor},
};
use tokio::sync::{mpsc, oneshot, watch};

pub const MAX_PENDING_WORKFLOW_STEPS: usize = 8;
const MAX_STEPS_PER_LINK: usize = 64;
const LINK_IDLE: Duration = Duration::from_secs(10);

/// A trusted local grant owner supplies one already claimed placement and
/// independently approved route and caller credential. No remote grant API.
/// The existing workflow step implementation validates all authority again.
pub struct GrantedWorkflowStep {
    pub placement: Placement,
    pub open: Frame,
    pub caller: String,
    pub service: String,
    pub nonce: [u8; 16],
    pub policy_revision: u64,
    pub payload: Vec<u8>,
    pub run: Identifier,
    pub step: Identifier,
    pub lease_seconds: u64,
    pub caller_credential: Vec<u8>,
    /// Local result readiness only; neither admission nor authorization.
    pub ready: Option<oneshot::Sender<Result<(), ApplicationError>>>,
    pub outcome: oneshot::Sender<Result<(), ApplicationError>>,
}

impl GrantedWorkflowStep {
    fn invocation(&self) -> WorkerInvocation<'_> {
        WorkerInvocation {
            caller: &self.caller,
            service: &self.service,
            nonce: self.nonce,
            policy_revision: self.policy_revision,
            payload: &self.payload,
        }
    }
    fn valid(&self) -> bool {
        !self.outcome.is_closed()
            && self.ready.as_ref().is_some_and(|ready| !ready.is_closed())
            && self.nonce != [0; 16]
            && self.policy_revision != 0
            && (16..=4096).contains(&self.caller_credential.len())
            && self.payload.len() <= MAX_APPLICATION_BYTES
            && self.lease_seconds != 0
            && self.open.open_route().is_ok_and(|route| {
                route.service == self.service && route.capability == self.nonce.as_slice()
            })
    }
}

/// The independent owner receives the actual admitted generation before
/// placing a job or producing its exact AMF grant. Every new transport gets
/// a different queue, so work from a retired generation cannot be replayed
/// automatically on a replacement connection.
pub struct ApplicationLink<'a, W> {
    pub session: WorkerSession<'a>,
    pub jobs: mpsc::Sender<W>,
}
pub type WorkflowLink<'a> = ApplicationLink<'a, GrantedWorkflowStep>;
pub type McpLink<'a, U> = ApplicationLink<'a, GrantedMcpCall<U>>;

/// An exact local grant for an MCP call on an already claimed placement.
/// The principal adapter must independently reauthenticate the original caller
/// and resolve the current connector credential revision on every check.
pub struct GrantedMcpCall<U> {
    pub placement: Placement,
    pub open: Frame,
    pub caller: String,
    pub nonce: [u8; 16],
    pub policy_revision: u64,
    pub payload: Vec<u8>,
    pub key: ConnectorKey,
    pub connector: Session,
    pub authentication: U,
    pub cancellation: McpHttpCancellation,
    pub outcome: oneshot::Sender<Result<(), ApplicationError>>,
}

pub fn mcp_link_queue<'a, U>() -> (mpsc::Sender<McpLink<'a, U>>, mpsc::Receiver<McpLink<'a, U>>) {
    mpsc::channel(1)
}

trait WorkItem {
    fn valid(&self) -> bool;
    fn finish(self, result: Result<(), ApplicationError>) -> bool;
}

impl WorkItem for GrantedWorkflowStep {
    fn valid(&self) -> bool {
        self.valid()
    }
    fn finish(mut self, result: Result<(), ApplicationError>) -> bool {
        self.caller_credential.fill(0);
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Err(Denied));
        }
        self.outcome.send(result).is_ok()
    }
}

impl<U> WorkItem for GrantedMcpCall<U> {
    fn valid(&self) -> bool {
        !self.outcome.is_closed()
            && !self.cancellation.is_cancelled()
            && self.nonce != [0; 16]
            && self.policy_revision != 0
            && self.payload.len() <= MAX_APPLICATION_BYTES
            && self.open.open_route().is_ok_and(|route| {
                route.service == "mcp"
                    && route.operation == "tools/call"
                    && route.capability == self.nonce.as_slice()
            })
    }
    fn finish(self, result: Result<(), ApplicationError>) -> bool {
        self.outcome.send(result).is_ok()
    }
}

trait WorkDispatch<W> {
    async fn execute(
        &self,
        transport: &mut ApplicationServerSession,
        runtime: &Mutex<Runtime>,
        generations: &WorkerGenerations,
        clock: &dyn WorkflowClock,
        session: WorkerSession<'_>,
        work: &mut W,
    ) -> Result<(), ApplicationError>;
}

struct WorkflowDispatch<'a, 's, A, B, W, G, H, T> {
    lab: &'a LaboratoryWorkflow,
    services: &'a WorkflowDispatchServices<'s, A, B, W, G, H>,
    authority: &'a T,
    worker_credential: &'a [u8],
}

impl<A, B, W, G, H, T> WorkDispatch<GrantedWorkflowStep>
    for WorkflowDispatch<'_, '_, A, B, W, G, H, T>
where
    A: PrincipalAuthenticator,
    B: BackendAuthorizer,
    W: WriteApprover,
    G: DestinationGuard,
    H: IdempotentWorkflowAdapter,
    T: WorkflowWorkerAuthenticator,
{
    async fn execute(
        &self,
        transport: &mut ApplicationServerSession,
        runtime: &Mutex<Runtime>,
        generations: &WorkerGenerations,
        clock: &dyn WorkflowClock,
        session: WorkerSession<'_>,
        work: &mut GrantedWorkflowStep,
    ) -> Result<(), ApplicationError> {
        let ready = work.ready.take().ok_or(Denied)?;
        let custody = WorkerCustody {
            runtime,
            placement: &work.placement,
            session,
            clock,
            generations,
        };
        let destination = WorkerDestination {
            custody: &custody,
            destination: self.services.destination_guard,
            grants: self.lab.grants().as_durable(),
            open: &work.open,
            invocation: work.invocation(),
        };
        destination
            .serve_laboratory_step_ready(
                transport,
                self.lab,
                self.services,
                self.authority,
                self.worker_credential,
                &work.caller_credential,
                &work.run,
                &work.step,
                work.lease_seconds,
                Some(ready),
            )
            .await
    }
}

struct McpDispatch<'a, P, A, B, W, G, D, H> {
    lab: &'a LaboratoryWorkflow,
    catalogue: &'a ConnectorCatalogue,
    guard: &'a G,
    executor: &'a GuardedMcpHttpExecutor<P, A, B, W, D, H>,
}
impl<P, A, B, W, G, D, H, U> WorkDispatch<GrantedMcpCall<U>>
    for McpDispatch<'_, P, A, B, W, G, D, H>
where
    G: DestinationGuard,
    U: CurrentPrincipal,
    GuardedMcpHttpExecutor<P, A, B, W, D, H>: McpHttpToolExecutor,
{
    async fn execute(
        &self,
        transport: &mut ApplicationServerSession,
        runtime: &Mutex<Runtime>,
        generations: &WorkerGenerations,
        clock: &dyn WorkflowClock,
        session: WorkerSession<'_>,
        work: &mut GrantedMcpCall<U>,
    ) -> Result<(), ApplicationError> {
        let custody = WorkerCustody {
            runtime,
            placement: &work.placement,
            session,
            clock,
            generations,
        };
        let destination = WorkerDestination {
            custody: &custody,
            destination: self.guard,
            grants: self.lab.grants().as_durable(),
            open: &work.open,
            invocation: WorkerInvocation {
                caller: &work.caller,
                service: "mcp",
                nonce: work.nonce,
                policy_revision: work.policy_revision,
                payload: &work.payload,
            },
        };
        destination
            .serve_laboratory_mcp(
                transport,
                self.lab,
                self.catalogue,
                &work.key,
                &work.connector,
                &mut work.authentication,
                self.executor,
                &work.cancellation,
            )
            .await
    }
}

pub fn workflow_link_queue<'a>() -> (
    mpsc::Sender<WorkflowLink<'a>>,
    mpsc::Receiver<WorkflowLink<'a>>,
) {
    mpsc::channel(1)
}

/// Own the listener, worker transport lifecycle and repeated workflow steps.
/// This remains the reviewed draft application profile: the embedding must
/// provision the actual Auth, AMF, SSDB and execution adapters independently.
/// The local owner can create placement and route grants only after receiving
/// each authenticated generation. No placement or grant is minted here.
/// Stop closes idle admission, drains a started step and retires the link.
/// Refusal, uncertainty or a lost result receiver ends the service, never
/// automatically retries a step or transfers queued work to a new link.
#[allow(clippy::too_many_arguments)]
pub async fn serve_workflow_until_stopped<'a, P, A, B, W, G, H, T>(
    server: &ApplicationServer<P>,
    runtime: &'a Mutex<Runtime>,
    generations: &'a WorkerGenerations,
    initial: WorkerSession<'a>,
    lab: &LaboratoryWorkflow,
    services: &WorkflowDispatchServices<'a, A, B, W, G, H>,
    authority: &T,
    worker_credential: &[u8],
    links: mpsc::Sender<WorkflowLink<'a>>,
    stop: watch::Receiver<bool>,
) -> Result<u64, ApplicationError>
where
    P: KeyProvider + Send + Sync + 'static,
    A: PrincipalAuthenticator,
    B: BackendAuthorizer,
    W: WriteApprover,
    G: DestinationGuard,
    H: IdempotentWorkflowAdapter,
    T: WorkflowWorkerAuthenticator,
{
    serve_links(
        server,
        runtime,
        generations,
        initial,
        services.clock,
        authority,
        worker_credential,
        links,
        stop,
        &WorkflowDispatch {
            lab,
            services,
            authority,
            worker_credential,
        },
    )
    .await
}

/// Persistent MCP destination uses the same exact worker admission and
/// retirement path as workflow execution. No MCP discovery, credential or
/// grant is inferred from the network request.
#[allow(clippy::too_many_arguments)]
pub async fn serve_mcp_until_stopped<'a, P, E, A, B, W, G, D, H, T, U>(
    server: &ApplicationServer<P>,
    runtime: &'a Mutex<Runtime>,
    generations: &'a WorkerGenerations,
    initial: WorkerSession<'a>,
    clock: &'a dyn WorkflowClock,
    lab: &LaboratoryWorkflow,
    catalogue: &ConnectorCatalogue,
    guard: &G,
    executor: &GuardedMcpHttpExecutor<E, A, B, W, D, H>,
    authority: &T,
    worker_credential: &[u8],
    links: mpsc::Sender<McpLink<'a, U>>,
    stop: watch::Receiver<bool>,
) -> Result<u64, ApplicationError>
where
    P: KeyProvider + Send + Sync + 'static,
    G: DestinationGuard,
    T: WorkflowWorkerAuthenticator,
    U: CurrentPrincipal,
    GuardedMcpHttpExecutor<E, A, B, W, D, H>: McpHttpToolExecutor,
{
    serve_links(
        server,
        runtime,
        generations,
        initial,
        clock,
        authority,
        worker_credential,
        links,
        stop,
        &McpDispatch {
            lab,
            catalogue,
            guard,
            executor,
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_links<'a, P, T, W, D>(
    server: &ApplicationServer<P>,
    runtime: &'a Mutex<Runtime>,
    generations: &'a WorkerGenerations,
    initial: WorkerSession<'a>,
    clock: &'a dyn WorkflowClock,
    authority: &T,
    worker_credential: &[u8],
    links: mpsc::Sender<ApplicationLink<'a, W>>,
    mut stop: watch::Receiver<bool>,
    dispatch: &D,
) -> Result<u64, ApplicationError>
where
    P: KeyProvider + Send + Sync + 'static,
    T: WorkflowWorkerAuthenticator,
    W: WorkItem,
    D: WorkDispatch<W>,
{
    if initial.generation != 0
        || links.max_capacity() != 1
        || !(16..=4096).contains(&worker_credential.len())
    {
        return Err(Denied);
    }
    let mut completed = 0u64;
    loop {
        if stopped(&stop) || links.is_closed() {
            return Ok(completed);
        }
        if clock.now_unix() >= initial.authorized_until {
            return Err(Denied);
        }
        let mut transport = tokio::select! {
            biased;
            _ = stop.changed() => return Ok(completed),
            _ = links.closed() => return Ok(completed),
            incoming = server.accept() => incoming.map_err(|_| Transport)?,
        };
        if stopped(&stop) {
            transport.close();
            return Ok(completed);
        }
        let mut connection = match WorkerConnection::admit_next(
            runtime,
            generations,
            clock,
            initial,
            authority,
            worker_credential,
        ) {
            Ok(connection) => connection,
            Err(_) => {
                transport.close();
                return Err(Denied);
            }
        };
        let (jobs, mut pending) = mpsc::channel(MAX_PENDING_WORKFLOW_STEPS);
        let result: Result<(), ApplicationError> = async {
            let session = connection.current_session().map_err(|_| Custody)?;
            links
                .try_send(ApplicationLink { session, jobs })
                .map_err(|_| Custody)?;
            for _ in 0..MAX_STEPS_PER_LINK {
                if stopped(&stop) || links.is_closed() {
                    return Ok(());
                }
                let work = tokio::select! {
                    biased;
                    _ = stop.changed() => return Ok(()),
                    _ = links.closed() => return Ok(()),
                    received = tokio::time::timeout(LINK_IDLE, pending.recv()) => received,
                };
                let mut work = match work {
                    Ok(Some(work)) => work,
                    _ => return Ok(()), // rotate idle or retired link
                };
                if stopped(&stop) || links.is_closed() {
                    let _ = work.finish(Err(Denied));
                    return Ok(());
                }
                if !work.valid() {
                    let _ = work.finish(Err(Denied));
                    return Err(Denied);
                }
                let result = async {
                    connection
                        .heartbeat(authority, worker_credential)
                        .map_err(|_| Custody)?;
                    let session = connection.current_session().map_err(|_| Custody)?;
                    // Do not cancel an admitted operation on shutdown.
                    dispatch
                        .execute(
                            &mut transport,
                            runtime,
                            generations,
                            clock,
                            session,
                            &mut work,
                        )
                        .await
                }
                .await;
                let success = result.is_ok();
                if !work.finish(result) || !success {
                    return Err(Transport);
                }
                completed = completed.checked_add(1).ok_or(Custody)?;
            }
            Ok(())
        }
        .await;
        // A retired generation must give every accepted queue entry a
        // definite outcome. Never leave an owner waiting on a dropped sender
        // or carry its work into the next authenticated connection.
        deny_pending(&mut pending);
        transport.close();
        let retired = connection.disconnect().map_err(|_| Custody);
        result?;
        retired?;
    }
}

fn deny_pending<W: WorkItem>(pending: &mut mpsc::Receiver<W>) {
    pending.close();
    while let Ok(work) = pending.try_recv() {
        let _ = work.finish(Err(Denied));
    }
}

fn stopped(stop: &watch::Receiver<bool>) -> bool {
    *stop.borrow() || stop.has_changed().is_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug)]
    struct Queued(oneshot::Sender<Result<(), ApplicationError>>);
    impl WorkItem for Queued {
        fn valid(&self) -> bool {
            true
        }
        fn finish(self, result: Result<(), ApplicationError>) -> bool {
            self.0.send(result).is_ok()
        }
    }
    #[test]
    fn retirement_denies_every_queued_step() {
        let (tx, mut pending) = mpsc::channel(2);
        let (first, first_result) = oneshot::channel();
        let (second, second_result) = oneshot::channel();
        tx.try_send(Queued(first)).unwrap();
        tx.try_send(Queued(second)).unwrap();
        deny_pending(&mut pending);
        assert!(matches!(first_result.blocking_recv(), Ok(Err(Denied))));
        assert!(matches!(second_result.blocking_recv(), Ok(Err(Denied))));
        assert!(tx.is_closed());
    }
    #[test]
    fn owner_link_queue_is_bounded_and_shutdown_is_fail_closed() {
        let (tx, rx) = workflow_link_queue();
        assert_eq!(tx.max_capacity(), 1);
        assert_eq!(rx.max_capacity(), 1);
        let (mcp_tx, mcp_rx) = mcp_link_queue::<()>();
        assert_eq!(mcp_tx.max_capacity(), 1);
        assert_eq!(mcp_rx.max_capacity(), 1);
        let (stop, stopped_rx) = watch::channel(false);
        assert!(!stopped(&stopped_rx));
        stop.send(true).unwrap();
        assert!(stopped(&stopped_rx));
        drop(stop);
        assert!(stopped(&stopped_rx));
    }
}
