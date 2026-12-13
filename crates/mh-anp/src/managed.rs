//! Deadline-bound ownership of the canonical ANP control channel.
//! The wrapper does not grant application or destination authority.
use anp_core::{
    control_channel::DraftControl,
    control_lifecycle::Event,
    framing::Frame,
    transport::{ControlChannel, TransportError},
};
use std::time::{Duration, Instant};

const MAX_WRITE: Duration = Duration::from_secs(5);
const MAX_READ: Duration = Duration::from_secs(60);

pub struct ManagedControl<C: ControlChannel> {
    control: DraftControl<C>,
}

impl<C: ControlChannel> ManagedControl<C> {
    pub(crate) fn new(control: DraftControl<C>) -> Self {
        Self { control }
    }

    pub fn is_closed(&self) -> bool {
        self.control.is_closed()
    }

    pub fn pending_count(&self) -> usize {
        self.control.pending_count()
    }

    pub fn close(&mut self) {
        self.control.close();
    }

    fn deadline(&mut self, budget: Duration) -> Result<Instant, TransportError> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let now = Instant::now();
        let Some(limit) = now.checked_add(budget) else {
            self.close();
            return Err(TransportError::Policy);
        };
        let end = self.control.next_deadline().map_or(limit, |d| d.min(limit));
        if now >= end {
            self.close();
            return Err(TransportError::Timeout);
        }
        Ok(end)
    }

    /// Bound writes by both outstanding obligations and a fresh write budget.
    /// Cancellation of a partially sent frame is terminal in DraftControl.
    pub async fn send(&mut self, frame: &Frame) -> Result<Event, TransportError> {
        let end = self.deadline(MAX_WRITE)?;
        let result = tokio::time::timeout_at(
            tokio::time::Instant::from_std(end),
            self.control.send(frame),
        )
        .await;
        match result {
            Ok(Ok(event)) if Instant::now() < end => Ok(event),
            Ok(Err(error)) => {
                self.close();
                Err(error)
            }
            _ => {
                self.close();
                Err(TransportError::Timeout)
            }
        }
    }

    pub async fn receive(&mut self) -> Result<(Frame, Event), TransportError> {
        self.receive_correlated()
            .await
            .map(|(frame, event, _)| (frame, event))
    }

    pub async fn receive_correlated(
        &mut self,
    ) -> Result<(Frame, Event, Option<Frame>), TransportError> {
        self.receive_within(MAX_READ).await
    }

    /// Never poll a partial receive again after a deadline. The connection
    /// is closed even if timeout fired before the inner future was polled.
    pub async fn receive_within(
        &mut self,
        budget: Duration,
    ) -> Result<(Frame, Event, Option<Frame>), TransportError> {
        let end = self.deadline(budget.min(MAX_READ))?;
        let result = tokio::time::timeout_at(
            tokio::time::Instant::from_std(end),
            self.control.receive_correlated(),
        )
        .await;
        match result {
            Ok(Ok(event)) if Instant::now() < end => Ok(event),
            Ok(Err(error)) => {
                self.close();
                Err(error)
            }
            _ => {
                self.close();
                Err(TransportError::Timeout)
            }
        }
    }

    /// Callers never recover an expired request into a fresh channel.
    pub fn expire(&mut self) -> Result<Vec<u32>, TransportError> {
        if let Some(deadline) = self.control.next_deadline() {
            if Instant::now() >= deadline {
                self.close();
                return Err(TransportError::Timeout);
            }
        }
        match self.control.expire() {
            Ok(ids) if ids.is_empty() => Ok(ids),
            Ok(_) => {
                self.close();
                Err(TransportError::Timeout)
            }
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anp_core::{
        framing::{FrameType, OpenRoute},
        negotiation::PreAuthNegotiation,
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    struct Wire {
        closed: Arc<AtomicBool>,
        answer: Option<Frame>,
    }
    impl ControlChannel for Wire {
        async fn send_frame(&mut self, _frame: &Frame) -> Result<(), TransportError> {
            Ok(())
        }
        async fn recv_frame(&mut self) -> Result<Option<Frame>, TransportError> {
            if let Some(frame) = self.answer.take() {
                Ok(Some(frame))
            } else {
                std::future::pending().await
            }
        }
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    // Structural state fixture only, not proof verification or real QUIC.
    fn control(answer: Option<Frame>) -> (ManagedControl<Wire>, Arc<AtomicBool>) {
        let (mut initiator, offer) =
            PreAuthNegotiation::pinned_initiator([1; 48], [2; 48]).unwrap();
        let mut responder = PreAuthNegotiation::pinned_responder([2; 48], [1; 48]).unwrap();
        let select = responder.receive(&offer).unwrap().unwrap();
        initiator.receive(&select).unwrap();
        let proof = Frame::new(FrameType::IdentityProof, 0, &[0, 0, 0, 1, 1]).unwrap();
        initiator.receive(&proof).unwrap();
        responder.receive(&proof).unwrap();
        let ready_i = initiator.accept_verified_proof().unwrap();
        let ready_r = responder.accept_verified_proof().unwrap();
        responder.receive(&ready_i).unwrap();
        initiator.receive(&ready_r).unwrap();
        let closed = Arc::new(AtomicBool::new(false));
        let owner = DraftControl::after_ready(
            Wire {
                closed: closed.clone(),
                answer,
            },
            &initiator,
        )
        .unwrap();
        (ManagedControl::new(owner), closed)
    }

    #[tokio::test]
    async fn correlated_route_survives_bounded_exchange() {
        let (mut c, closed) = control(Some(
            Frame::new(FrameType::Decision, 17, &[0, 0, 0, 1]).unwrap(),
        ));
        let open = OpenRoute {
            service: "terminal",
            operation: "inspect",
            destination: "east",
            capability: &[1],
        }
        .frame(17)
        .unwrap();
        assert_eq!(
            c.send(&open).await,
            Ok(Event::OpenRecorded { request_id: 17 })
        );
        let (_, event, original) = c.receive_within(Duration::from_secs(1)).await.unwrap();
        assert_eq!(
            event,
            Event::DecisionRecorded {
                request_id: 17,
                allowed: false,
                reason: 1
            }
        );
        assert!(original.unwrap() == open);
        assert_eq!(c.pending_count(), 0);
        assert!(!closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn stalled_receive_closes_exact_channel_and_never_replays() {
        let (mut c, closed) = control(None);
        let ping = Frame::new(FrameType::Ping, 0, &[3; 8]).unwrap();
        c.send(&ping).await.unwrap();
        assert!(matches!(
            c.receive_within(Duration::from_millis(10)).await,
            Err(TransportError::Timeout)
        ));
        assert!(c.is_closed() && closed.load(Ordering::SeqCst));
        assert_eq!(c.send(&ping).await, Err(TransportError::Closed));
    }

    #[tokio::test]
    async fn zero_budget_closes_even_without_polling_wire() {
        let (mut c, closed) = control(None);
        assert!(matches!(
            c.receive_within(Duration::ZERO).await,
            Err(TransportError::Timeout)
        ));
        assert!(closed.load(Ordering::SeqCst));
    }
}
