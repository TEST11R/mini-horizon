//! Configured ANP QUIC control transport. Application dispatch is a separate layer.

use anp_core::{
    control_channel::DraftControl,
    local::{discovery::ConfiguredPeers, keys::KeyProvider},
    release_gate::ReleaseGate,
    transport::TransportError,
};
use anp_transport_quic::{ConfiguredAddress, DraftPinnedEndpoint, QuicChannel};
use std::{net::SocketAddr, sync::Arc};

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

/// Connect to an exact operator-configured QUIC address and verify the
/// independently provisioned peer identity on the resulting control channel.
pub async fn connect_control<P: KeyProvider + Send + Sync + 'static>(
    local_peers: &ConfiguredPeers,
    bind: SocketAddr,
    peer: SocketAddr,
    server_name: &str,
    tls: TlsCredentials,
    identity: Arc<DraftIdentity<P>>,
    peer_pin: [u8; 48],
) -> Result<DraftControl<QuicChannel>, TransportError> {
    let endpoint = reviewed(|| {
        let bind = ConfiguredAddress::from_local_peers(bind, local_peers)?;
        let peer = ConfiguredAddress::from_local_peers(peer, local_peers)?;
        DraftPinnedEndpoint::configured_client(&bind, &peer, tls, identity, peer_pin)
    })?;
    endpoint.connect(peer, server_name).await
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
