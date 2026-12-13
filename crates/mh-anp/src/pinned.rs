//! Configured ANP QUIC control transport. Application dispatch is a separate layer.

use anp_core::{
    control_channel::DraftControl,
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
) -> Result<DraftPinnedEndpoint<P>, TransportError> {
    reviewed(|| {
        let bind = ConfiguredAddress::from_local_peers(bind, local_peers)?;
        DraftPinnedEndpoint::configured_server(&bind, tls, identity, peer_pin)
    })
}

/// Accept only through the upstream pinned handshake. Remain closed even
/// if an embedding supplies a draft endpoint obtained outside this adapter.
pub async fn accept_routed<P: KeyProvider + Send + Sync + 'static>(
    endpoint: &DraftPinnedEndpoint<P>,
) -> Result<crate::routing::RoutedControl, TransportError> {
    reviewed(|| Ok(()))?;
    endpoint
        .accept()
        .await
        .map(crate::routing::RoutedControl::new)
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

    pub async fn connect(&self) -> Result<DraftControl<QuicChannel>, TransportError> {
        self.endpoint.connect(self.peer, &self.server_name).await
    }

    /// Start a new routed control owner without carrying any outstanding
    /// requests over from a prior connection.
    pub async fn reconnect_routed(
        &self,
        budget: Duration,
        jitter_unit: u16,
    ) -> Result<crate::routing::RoutedControl, TransportError> {
        self.reconnect(budget, jitter_unit)
            .await
            .map(crate::routing::RoutedControl::new)
    }

    /// Reconnect a lost control channel within the caller's time budget.
    /// No Open request or previous channel state is carried into a new dial.
    /// Identity, handshake and protocol errors terminate the attempt.
    pub async fn reconnect(
        &self,
        budget: Duration,
        jitter_unit: u16,
    ) -> Result<DraftControl<QuicChannel>, TransportError> {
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
) -> Result<DraftControl<QuicChannel>, TransportError> {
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
