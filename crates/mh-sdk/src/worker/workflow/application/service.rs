//! Persistent destination for independently approved workflow steps.
//! A pinned ANP session owns a fresh durable worker generation. The local
//! authority owner supplies the exact placement and pre-approved operation;
//! the remote peer cannot select a grant or create an execution authority.
use super::*;
use crate::worker::WorkerConnection;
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
pub struct WorkflowLink<'a> {
    pub session: WorkerSession<'a>,
    pub jobs: mpsc::Sender<GrantedWorkflowStep>,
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
    mut stop: watch::Receiver<bool>,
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
    if initial.generation != 0 || links.max_capacity() != 1
        || !(16..=4096).contains(&worker_credential.len())
    {
        return Err(Denied);
    }
    let clock = services.clock;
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
            runtime, generations, clock, initial, authority, worker_credential,
        ) {
            Ok(connection) => connection,
            Err(_) => {
                transport.close();
                return Err(Denied);
            }
        };
        let result: Result<(), ApplicationError> = async {
            let session = connection.current_session().map_err(|_| Custody)?;
            let (jobs, mut pending) = mpsc::channel(MAX_PENDING_WORKFLOW_STEPS);
            links.try_send(WorkflowLink { session, jobs }).map_err(|_| Custody)?;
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
                    let _ = work.outcome.send(Err(Denied));
                    return Ok(());
                }
                if !work.valid() {
                    let _ = work.outcome.send(Err(Denied));
                    return Err(Denied);
                }
                let result = async {
                    connection.heartbeat(authority, worker_credential).map_err(|_| Custody)?;
                    let session = connection.current_session().map_err(|_| Custody)?;
                    let custody = WorkerCustody {
                        runtime, placement: &work.placement, session, clock, generations,
                    };
                    let destination = WorkerDestination {
                        custody: &custody,
                        destination: services.destination_guard,
                        grants: lab.grants().as_durable(),
                        open: &work.open,
                        invocation: work.invocation(),
                    };
                    // No select around this admitted operation: stop may
                    // retire the next admission, never drop a claimed step.
                    destination.serve_laboratory_step(
                        &mut transport, lab, services, authority, worker_credential,
                        &work.caller_credential, &work.run, &work.step, work.lease_seconds,
                    ).await
                }.await;
                // Drop credentials after the one operation. Do not include
                // them in an outcome or retain the grant for reconnect.
                work.caller_credential.fill(0);
                let success = result.is_ok();
                if work.outcome.send(result).is_err() || !success {
                    return Err(Transport);
                }
                completed = completed.checked_add(1).ok_or(Custody)?;
            }
            Ok(())
        }.await;
        transport.close();
        let retired = connection.disconnect().map_err(|_| Custody);
        result?;
        retired?;
        // Dropping pending work here cannot start it on another generation.
    }
}

fn stopped(stop: &watch::Receiver<bool>) -> bool {
    *stop.borrow() || stop.has_changed().is_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_link_queue_is_bounded_and_shutdown_is_fail_closed() {
        let (tx, rx) = workflow_link_queue();
        assert_eq!(tx.max_capacity(), 1);
        assert_eq!(rx.max_capacity(), 1);
        let (stop, stopped_rx) = watch::channel(false);
        assert!(!stopped(&stopped_rx));
        stop.send(true).unwrap();
        assert!(stopped(&stopped_rx));
        drop(stop);
        assert!(stopped(&stopped_rx));
    }
}
