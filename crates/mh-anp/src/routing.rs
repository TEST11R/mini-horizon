//! Post-Ready control events only. The transport and the exact Open/Decision
//! matching stay upstream. No event here authorizes a stream or an effect.
pub use anp_core::framing::{Frame, OpenRoute};
use anp_core::{
    control_channel::DraftControl, control_lifecycle::Event, framing::FrameType,
    transport::TransportError,
};
use anp_transport_quic::QuicChannel;

pub enum Incoming {
    Request(Frame),
    Decision {
        original: Frame,
        allowed: bool,
        reason: u16,
    },
    Ping(Frame),
    Pong(Frame),
    Closed,
}

fn incoming(
    frame: Frame,
    event: Event,
    original: Option<Frame>,
) -> Result<Incoming, TransportError> {
    match (event, original) {
        (Event::OpenRecorded { request_id }, None)
            if frame.kind() == FrameType::Open && frame.request_id() == request_id =>
        {
            Ok(Incoming::Request(frame))
        }
        (
            Event::DecisionRecorded {
                request_id,
                allowed,
                reason,
            },
            Some(open),
        ) if open.kind() == FrameType::Open
            && open.request_id() == request_id
            && frame.kind() == FrameType::Decision
            && frame.request_id() == request_id =>
        {
            Ok(Incoming::Decision {
                original: open,
                allowed,
                reason,
            })
        }
        (Event::Ping, None) => Ok(Incoming::Ping(frame)),
        (Event::Pong, None) => Ok(Incoming::Pong(frame)),
        (Event::Closed, None) => Ok(Incoming::Closed),
        _ => Err(TransportError::UnexpectedFrame),
    }
}

/// Owned by a single pinned channel. Reconnect creates a different owner.
pub struct RoutedControl(DraftControl<QuicChannel>);
impl RoutedControl {
    pub(crate) fn new(channel: DraftControl<QuicChannel>) -> Self {
        Self(channel)
    }

    pub async fn request(&mut self, id: u32, route: OpenRoute<'_>) -> Result<(), TransportError> {
        let frame = route.frame(id)?;
        self.0.send(&frame).await?;
        Ok(())
    }

    pub async fn next_event(&mut self) -> Result<Incoming, TransportError> {
        let (frame, event, original) = self.0.receive_correlated().await?;
        incoming(frame, event, original).inspect_err(|_| self.0.close())
    }

    pub async fn deny(&mut self, id: u32, reason: u16) -> Result<(), TransportError> {
        let [hi, lo] = reason.to_be_bytes();
        let frame = Frame::new(FrameType::Decision, id, &[0, 0, hi, lo])?;
        self.0.send(&frame).await?;
        Ok(())
    }

    pub async fn pong(&mut self, ping: &Frame) -> Result<(), TransportError> {
        if ping.kind() != FrameType::Ping {
            return Err(TransportError::UnexpectedFrame);
        }
        let frame = Frame::new(FrameType::Pong, 0, ping.payload())?;
        self.0.send(&frame).await?;
        Ok(())
    }

    pub fn expire(&mut self) -> Result<Vec<u32>, TransportError> {
        self.0.expire()
    }
    pub fn close(&mut self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decision_requires_exact_correlated_request() {
        let open = OpenRoute {
            service: "inventory",
            operation: "read",
            destination: "agent-a",
            capability: b"opaque",
        }
        .frame(3)
        .unwrap();
        let decision = Frame::new(FrameType::Decision, 3, &[0, 0, 0, 1]).unwrap();
        let event = Event::DecisionRecorded {
            request_id: 3,
            allowed: false,
            reason: 1,
        };
        assert!(incoming(decision.clone(), event, None).is_err());
        assert!(incoming(
            decision.clone(),
            event,
            Some(open.open_route().unwrap().frame(4).unwrap())
        )
        .is_err());
        let Incoming::Decision {
            original, allowed, ..
        } = incoming(decision, event, Some(open)).unwrap()
        else {
            panic!()
        };
        assert!(!allowed);
        assert_eq!(original.open_route().unwrap().destination, "agent-a");
    }
}
