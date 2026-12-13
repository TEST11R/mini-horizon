//! Application-facing control exchange over the canonical owned channel.
//! These APIs exchange route decisions only. They never open an application
//! stream or execute an effect; a peer Decision is not local authority.
use crate::managed::ManagedControl;
use anp_core::{
    control_lifecycle::Event,
    framing::{Frame, FrameType, OpenRoute},
    transport::{ControlChannel, TransportError},
};
use std::time::{Duration, Instant};

/// A peer observation, not an executable capability or a destination permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerDecision {
    pub request_id: u32,
    pub allowed: bool,
    pub reason: u16,
}

/// An initiator owns this channel exclusively. One complete exchange at a
/// time; fresh IDs are allocated locally and never retried on a new connection.
pub struct RouteClient<C: ControlChannel> {
    channel: ManagedControl<C>,
    next_id: u32,
    next_ping: u64,
}

impl<C: ControlChannel> RouteClient<C> {
    pub fn new(channel: ManagedControl<C>) -> Result<Self, TransportError> {
        if channel.is_closed() || channel.pending_count() != 0 {
            return Err(TransportError::Policy);
        }
        Ok(Self {
            channel,
            next_id: 1,
            next_ping: 1,
        })
    }

    pub fn close(&mut self) {
        self.channel.close();
    }

    pub async fn decide(&mut self, route: &OpenRoute<'_>) -> Result<PeerDecision, TransportError> {
        // Do not keep an ambiguous exchange alive if its outer future is
        // cancelled between I/O operations.
        let result = self.decide_inner(route).await;
        if result.is_err() {
            self.close();
        }
        result
    }

    /// Round-trip an exact Ping/Pong on this channel. No application grant
    /// or liveness inference from a different connection is accepted.
    pub async fn ping(&mut self) -> Result<(), TransportError> {
        if self.channel.pending_count() != 0 || self.channel.is_closed() || self.next_ping > 4096 {
            self.close();
            return Err(TransportError::Policy);
        }
        let mut exchange = Exchange {
            channel: &mut self.channel,
            complete: false,
        };
        let end = Instant::now() + Duration::from_secs(5);
        let token = self.next_ping.to_be_bytes();
        self.next_ping += 1;
        let ping = Frame::new(FrameType::Ping, 0, &token)?;
        if exchange.channel.send(&ping).await? != Event::Ping {
            return Err(TransportError::UnexpectedFrame);
        }
        loop {
            let (frame, event, _) = exchange
                .channel
                .receive_within(end.saturating_duration_since(Instant::now()))
                .await?;
            match event {
                Event::Pong if frame.payload() == token.as_slice() => {
                    if Instant::now() >= end {
                        return Err(TransportError::Timeout);
                    }
                    exchange.complete = true;
                    return Ok(());
                }
                Event::Ping => {
                    let pong = Frame::new(FrameType::Pong, 0, frame.payload())?;
                    exchange.channel.send(&pong).await?;
                }
                Event::Closed => return Err(TransportError::Closed),
                _ => return Err(TransportError::UnexpectedFrame),
            }
        }
    }

    async fn decide_inner(
        &mut self,
        route: &OpenRoute<'_>,
    ) -> Result<PeerDecision, TransportError> {
        if self.next_id > 4096 || self.channel.pending_count() != 0 {
            return Err(TransportError::Policy);
        }
        let id = self.next_id;
        self.next_id += 1;
        let original = route.frame(id)?;
        let mut exchange = Exchange {
            channel: &mut self.channel,
            complete: false,
        };
        let end = Instant::now() + Duration::from_secs(5);
        if exchange.channel.send(&original).await? != (Event::OpenRecorded { request_id: id }) {
            return Err(TransportError::UnexpectedFrame);
        }
        loop {
            let (frame, event, matched) = exchange
                .channel
                .receive_within(end.saturating_duration_since(Instant::now()))
                .await?;
            match event {
                Event::Ping => {
                    let pong = Frame::new(FrameType::Pong, 0, frame.payload())?;
                    exchange.channel.send(&pong).await?;
                }
                Event::DecisionRecorded {
                    request_id,
                    allowed,
                    reason,
                } if request_id == id && matched.as_ref() == Some(&original) => {
                    if Instant::now() >= end {
                        return Err(TransportError::Timeout);
                    }
                    exchange.complete = true;
                    return Ok(PeerDecision {
                        request_id,
                        allowed,
                        reason,
                    });
                }
                Event::Closed => return Err(TransportError::Closed),
                _ => return Err(TransportError::UnexpectedFrame),
            }
        }
    }
}

struct Exchange<'a, C: ControlChannel> {
    channel: &'a mut ManagedControl<C>,
    complete: bool,
}

impl<C: ControlChannel> Drop for Exchange<'_, C> {
    fn drop(&mut self) {
        if !self.complete {
            self.channel.close();
        }
    }
}

/// Serve one canonical control message. Until an application stream profile
/// and destination provider are independently qualified, Open is denied.
/// Ping is answered on this exact channel. No caller-supplied approval flag
/// or executable callback can turn a control frame into a remote effect.
pub async fn respond_once<C: ControlChannel>(
    channel: &mut ManagedControl<C>,
) -> Result<bool, TransportError> {
    let mut exchange = Exchange {
        channel,
        complete: false,
    };
    let (frame, event) = exchange.channel.receive().await?;
    let response = match event {
        Event::OpenRecorded { request_id } => {
            let _route = frame.open_route()?;
            // A generic policy denial; the draft has no application mapping.
            Frame::new(FrameType::Decision, request_id, &[0, 0, 0, 1])?
        }
        Event::Ping => Frame::new(FrameType::Pong, 0, frame.payload())?,
        Event::Closed => {
            exchange.complete = true;
            return Ok(false);
        }
        _ => return Err(TransportError::UnexpectedFrame),
    };
    exchange.channel.send(&response).await?;
    exchange.complete = true;
    Ok(true)
}
