//! Configured ANP QUIC control transport. Application dispatch is a separate layer.

use crate::{
    exchange::{respond_once, RouteClient},
    managed::ManagedControl,
};
use anp_core::{
    local::{discovery::ConfiguredPeers, keys::KeyProvider},
    release_gate::ReleaseGate,
    transport::TransportError,
};
use anp_transport_quic::{ConfiguredAddress, DraftPinnedEndpoint, QuicChannel};
use mh_session::Reconnect;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

pub use anp_transport_quic::{DraftIdentity, TlsCredentials};

/// Bind using operator-supplied local peers and an independently provisioned
/// peer identity pin. Production review is required before socket creation.
pub fn bind_control<P: KeyProvider + Send + Sync + 'static>(
    local_peers: &ConfiguredPeers,
    bind: SocketAddr,
    tls: TlsCredentials,
    identity: Arc<DraftIdentity<P>>,
    peer_pin: [u8; 48],
) -> Result<ConfiguredControlListener<P>, TransportError> {
    reviewed(|| {
        let bind = ConfiguredAddress::from_local_peers(bind, local_peers)?;
        DraftPinnedEndpoint::configured_server(&bind, tls, identity, peer_pin)
            .map(|endpoint| ConfiguredControlListener { endpoint })
    })
}

/// Own the canonical listener and wrap every accepted channel in a bounded
/// control session. The raw transport is never returned to the caller.
pub struct ConfiguredControlListener<P> {
    endpoint: DraftPinnedEndpoint<P>,
}

impl<P: KeyProvider + Send + Sync + 'static> ConfiguredControlListener<P> {
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint.local_addr()
    }

    pub async fn accept(&self) -> Result<ManagedControl<QuicChannel>, TransportError> {
        self.endpoint.accept().await.map(ManagedControl::new)
    }

    /// Drive a bounded canonical control session after exact pinned identity
    /// verification. Open is denied until the separate data-plane profile is
    /// qualified. Idle, cancelled or malformed sessions close on drop.
    pub async fn serve_control_session(&self) -> Result<(), TransportError> {
        let mut channel = self.accept().await?;
        // Limit lifetime independently of per-frame activity.
        let result = tokio::time::timeout(Duration::from_secs(300), async {
            for _ in 0..4096 {
                if !respond_once(&mut channel).await? {
                    return Ok(());
                }
            }
            Err(TransportError::Policy)
        })
        .await;
        channel.close();
        result.map_err(|_| TransportError::Timeout)?
    }
}

/// Reuse the same bound endpoint and peer pin across control reconnects.
/// Each successful dial performs the upstream identity and Ready exchange again.
pub struct ConfiguredControlDialer<P> {
    endpoint: DraftPinnedEndpoint<P>,
    peer: SocketAddr,
    server_name: String,
}

impl<P: KeyProvider + Send + Sync + 'static> ConfiguredControlDialer<P> {
    pub fn new(
        local_peers: &ConfiguredPeers,
        bind: SocketAddr,
        peer: SocketAddr,
        server_name: &str,
        tls: TlsCredentials,
        identity: Arc<DraftIdentity<P>>,
        peer_pin: [u8; 48],
    ) -> Result<Self, TransportError> {
        let endpoint = reviewed(|| {
            let source = ConfiguredAddress::from_local_peers(bind, local_peers)?;
            let target = ConfiguredAddress::from_local_peers(peer, local_peers)?;
            DraftPinnedEndpoint::configured_client(&source, &target, tls, identity, peer_pin)
        })?;
        Ok(Self {
            endpoint,
            peer,
            server_name: server_name.to_owned(),
        })
    }

    pub async fn connect(&self) -> Result<ManagedControl<QuicChannel>, TransportError> {
        self.endpoint
            .connect(self.peer, &self.server_name)
            .await
            .map(ManagedControl::new)
    }

    /// Construct the route driver only from a fresh owned canonical channel.
    /// A successful Decision is a peer observation, not an execution permit.
    pub async fn connect_routes(&self) -> Result<RouteClient<QuicChannel>, TransportError> {
        RouteClient::new(self.connect().await?)
    }

    /// Reconnect a lost control channel within the caller's time budget.
    /// No Open request or previous channel state is carried into a new dial.
    /// Identity, handshake and protocol errors terminate the attempt.
    pub async fn reconnect(
        &self,
        budget: Duration,
        jitter_unit: u16,
    ) -> Result<ManagedControl<QuicChannel>, TransportError> {
        reconnect_with(budget, jitter_unit, || self.connect()).await
    }
}

async fn reconnect_with<T, F, Fut>(
    budget: Duration,
    jitter_unit: u16,
    mut dial: F,
) -> Result<T, TransportError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, TransportError>>,
{
    if budget.is_zero() {
        return Err(TransportError::Timeout);
    }
    let mut backoff = Reconnect::new(5_000);
    tokio::time::timeout(budget, async {
        loop {
            match dial().await {
                Err(TransportError::Closed | TransportError::Io | TransportError::Timeout) => {
                    let delay = backoff.next_delay_ms(jitter_unit);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                result => return result,
            }
        }
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

/// Connect once to the exact configured endpoint.
pub async fn connect_control<P: KeyProvider + Send + Sync + 'static>(
    local_peers: &ConfiguredPeers,
    bind: SocketAddr,
    peer: SocketAddr,
    server_name: &str,
    tls: TlsCredentials,
    identity: Arc<DraftIdentity<P>>,
    peer_pin: [u8; 48],
) -> Result<ManagedControl<QuicChannel>, TransportError> {
    ConfiguredControlDialer::new(
        local_peers,
        bind,
        peer,
        server_name,
        tls,
        identity,
        peer_pin,
    )?
    .connect()
    .await
}

fn reviewed<T>(open: impl FnOnce() -> Result<T, TransportError>) -> Result<T, TransportError> {
    if !ReleaseGate::ANP_READY || !ReleaseGate::IDENTITY_BINDING_FROZEN {
        return Err(TransportError::IdentityBindingPending);
    }
    open()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reconnect_retries_io_then_returns_fresh_channel() {
        let mut attempts = 0;
        let result = reconnect_with(Duration::from_secs(2), 0, || {
            attempts += 1;
            std::future::ready(if attempts == 1 {
                Err(TransportError::Io)
            } else {
                Ok(42)
            })
        })
        .await;
        assert_eq!(attempts, 2);
        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test]
    async fn reconnect_preserves_terminal_errors_and_stops_at_budget() {
        let mut attempts = 0;
        let denied = reconnect_with(Duration::from_secs(2), 0, || {
            attempts += 1;
            std::future::ready(Err::<(), _>(TransportError::Policy))
        })
        .await;
        assert!(matches!(denied, Err(TransportError::Policy)));
        assert_eq!(attempts, 1);
        let timeout = reconnect_with(
            Duration::from_millis(20),
            0,
            std::future::pending::<Result<(), TransportError>>,
        )
        .await;
        assert!(matches!(timeout, Err(TransportError::Timeout)));
    }

    #[test]
    fn upstream_gate_refuses_before_transport_construction() {
        let result: Result<(), TransportError> =
            reviewed(|| panic!("closed gate must never construct the transport"));
        assert!(matches!(
            result,
            Err(TransportError::IdentityBindingPending)
        ));
    }
}
