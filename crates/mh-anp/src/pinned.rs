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

/// Build the existing bounded application client from locally provisioned
/// identity and exact peer configuration. No connection is attempted here.
/// The caller must protect the passphrase reader and independently approve
/// the local and remote endpoint pins. Production gates remain unchanged.
pub fn configured_application_client(
    local: SocketAddr,
    peer: SocketAddr,
    server_name: String,
    identity_directory: &std::path::Path,
    passphrase: impl std::io::Read,
    local_pin: [u8; 48],
    peer_pin: [u8; 48],
) -> Result<crate::ApplicationClient<impl KeyProvider + Send + Sync + 'static>, TransportError> {
    use anp_core::local::{
        discovery::{Candidate, PeerDefinition, TransportKind},
        EndpointId, SCHEMA_VERSION,
    };
    if local_pin == [0; 48]
        || peer_pin == [0; 48]
        || local_pin == peer_pin
        || local.port() == 0
        || peer.port() == 0
        || local == peer
        || server_name.is_empty()
        || server_name.len() > 253
    {
        return Err(TransportError::Configuration);
    }
    let identity = Arc::new(DraftIdentity::open_local(identity_directory, passphrase)?);
    if identity.pin() != local_pin {
        return Err(TransportError::Policy);
    }
    let tls = TlsCredentials::from_private_directory(&identity_directory.join("tls"))?;
    let entry = |pin, address| PeerDefinition {
        endpoint: EndpointId::from_pinned_bytes(pin),
        candidates: vec![Candidate {
            priority: 1,
            transport: TransportKind::Quic,
            address,
        }],
    };
    let peers = ConfiguredPeers::from_local_config(
        SCHEMA_VERSION,
        vec![entry(local_pin, local), entry(peer_pin, peer)],
    )
    .map_err(|_| TransportError::Configuration)?;
    crate::ApplicationClient::configured(&peers, local, peer, server_name, tls, identity, peer_pin)
}

/// Open the existing pinned application listener from a distinct local
/// identity and independently configured peer. This explicit application
/// transport supplies no destination grant, execution or production permit.
pub fn configured_application_server(
    local: SocketAddr,
    peer: SocketAddr,
    identity_directory: &std::path::Path,
    passphrase: impl std::io::Read,
    local_pin: [u8; 48],
    peer_pin: [u8; 48],
) -> Result<crate::ApplicationServer<impl KeyProvider + Send + Sync + 'static>, TransportError> {
    use anp_core::local::{
        discovery::{Candidate, PeerDefinition, TransportKind},
        EndpointId, SCHEMA_VERSION,
    };
    if local_pin == [0; 48]
        || peer_pin == [0; 48]
        || local_pin == peer_pin
        || local.port() == 0
        || peer.port() == 0
        || local == peer
    {
        return Err(TransportError::Configuration);
    }
    let identity = Arc::new(DraftIdentity::open_local(identity_directory, passphrase)?);
    if identity.pin() != local_pin {
        return Err(TransportError::Policy);
    }
    let tls = TlsCredentials::from_private_directory(&identity_directory.join("tls"))?;
    let entry = |pin, address| PeerDefinition {
        endpoint: EndpointId::from_pinned_bytes(pin),
        candidates: vec![Candidate {
            priority: 1,
            transport: TransportKind::Quic,
            address,
        }],
    };
    let peers = ConfiguredPeers::from_local_config(
        SCHEMA_VERSION,
        vec![entry(local_pin, local), entry(peer_pin, peer)],
    )
    .map_err(|_| TransportError::Configuration)?;
    crate::ApplicationServer::bind_configured(&peers, local, peer, tls, identity, peer_pin)
}

/// Explicit loopback-only draft transport for a local operator. It performs
/// the canonical pinned identity proof over real hybrid QUIC. It does not
/// enable the reviewed configured transport, application streams or effects.
pub fn bind_loopback_draft<P: KeyProvider + Send + Sync + 'static>(
    bind: SocketAddr,
    tls: TlsCredentials,
    identity: Arc<DraftIdentity<P>>,
    peer_pin: [u8; 48],
) -> Result<LoopbackDraftListener<P>, TransportError> {
    if !bind.ip().is_loopback() {
        return Err(TransportError::Policy);
    }
    DraftPinnedEndpoint::loopback_server(bind, tls, identity, peer_pin)
        .map(|endpoint| LoopbackDraftListener { endpoint })
}

/// Separate type prevents promoting an unreviewed local channel into a
/// configured production listener.
pub struct LoopbackDraftListener<P> {
    endpoint: DraftPinnedEndpoint<P>,
}

impl<P: KeyProvider + Send + Sync + 'static> LoopbackDraftListener<P> {
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint.local_addr()
    }

    pub async fn serve_session(&self) -> Result<(), TransportError> {
        let channel = ManagedControl::new(self.endpoint.accept().await?);
        serve_bounded(channel).await
    }

    /// Run the local pinned draft endpoint until an explicit local stop.
    /// All accepted sessions are owned, bounded, and reaped on shutdown.
    pub async fn serve_until_stopped<F: Future<Output = ()>>(
        &self,
        max_sessions: usize,
        stop: F,
    ) -> Result<ServeReport, TransportError> {
        serve_endpoint(&self.endpoint, max_sessions, stop).await
    }
}

/// Dial an exact local endpoint using independently supplied TLS and ANP
/// pins. No configured/non-loopback address is accepted on this draft path.
pub fn loopback_draft_dialer<P: KeyProvider + Send + Sync + 'static>(
    bind: SocketAddr,
    peer: SocketAddr,
    server_name: &str,
    tls: TlsCredentials,
    identity: Arc<DraftIdentity<P>>,
    peer_pin: [u8; 48],
) -> Result<LoopbackDraftDialer<P>, TransportError> {
    if !bind.ip().is_loopback() || !peer.ip().is_loopback() || peer.port() == 0 {
        return Err(TransportError::Policy);
    }
    let endpoint = DraftPinnedEndpoint::loopback_client(bind, tls, identity, peer_pin)?;
    Ok(LoopbackDraftDialer {
        endpoint,
        peer,
        server_name: server_name.to_owned(),
    })
}

/// Own the local endpoint for its entire lifetime. The borrowed route
/// session cannot outlive the endpoint.
pub struct LoopbackDraftDialer<P> {
    endpoint: DraftPinnedEndpoint<P>,
    peer: SocketAddr,
    server_name: String,
}

pub struct LoopbackDraftSession<'a, P> {
    _owner: &'a LoopbackDraftDialer<P>,
    routes: RouteClient<QuicChannel>,
}

impl<P: KeyProvider + Send + Sync + 'static> LoopbackDraftDialer<P> {
    pub async fn connect(&self) -> Result<LoopbackDraftSession<'_, P>, TransportError> {
        let control = self.endpoint.connect(self.peer, &self.server_name).await?;
        Ok(LoopbackDraftSession {
            _owner: self,
            routes: RouteClient::new(ManagedControl::new(control))?,
        })
    }
}

impl<P> LoopbackDraftSession<'_, P> {
    pub async fn ping(&mut self) -> Result<(), TransportError> {
        self.routes.ping().await
    }

    pub async fn decide(
        &mut self,
        route: &anp_core::framing::OpenRoute<'_>,
    ) -> Result<crate::exchange::PeerDecision, TransportError> {
        self.routes.decide(route).await
    }

    pub fn close(&mut self) {
        self.routes.close();
    }
}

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
        serve_bounded(self.accept().await?).await
    }

    /// Same bounded ownership as the loopback listener; construction of this
    /// configured listener still requires the independent release review.
    pub async fn serve_until_stopped<F: Future<Output = ()>>(
        &self,
        max_sessions: usize,
        stop: F,
    ) -> Result<ServeReport, TransportError> {
        serve_endpoint(&self.endpoint, max_sessions, stop).await
    }
}

/// Counters for the local operator; a successful control session is not a
/// grant to access an application or destination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServeReport {
    pub accepted: u64,
    pub completed: u64,
    pub failed: u64,
    pub rejected: u64,
    pub cancelled: u64,
}

impl ServeReport {
    fn joined(&mut self, result: Result<Result<(), TransportError>, tokio::task::JoinError>) {
        match result {
            Ok(Ok(())) => self.completed = self.completed.saturating_add(1),
            Err(error) if error.is_cancelled() => {
                self.cancelled = self.cancelled.saturating_add(1);
            }
            _ => self.failed = self.failed.saturating_add(1),
        }
    }
}

async fn serve_endpoint<P: KeyProvider + Send + Sync + 'static, F: Future<Output = ()>>(
    endpoint: &DraftPinnedEndpoint<P>,
    max_sessions: usize,
    stop: F,
) -> Result<ServeReport, TransportError> {
    if !(1..=16).contains(&max_sessions) {
        return Err(TransportError::Configuration);
    }
    let mut jobs = tokio::task::JoinSet::new();
    let mut report = ServeReport::default();
    tokio::pin!(stop);
    let outcome = loop {
        while let Some(result) = jobs.try_join_next() {
            report.joined(result);
        }
        if jobs.len() >= max_sessions {
            tokio::select! {
                biased;
                _ = &mut stop => break Ok(()),
                result = jobs.join_next() => {
                    if let Some(result) = result {
                        report.joined(result);
                    }
                }
            }
            continue;
        }
        // Do not race an in-progress handshake against unrelated session
        // completion: dropping that accept future would abort a valid peer.
        let incoming = tokio::select! {
            biased;
            _ = &mut stop => break Ok(()),
            incoming = endpoint.accept() => incoming,
        };
        match incoming {
            Ok(channel) => {
                report.accepted = report.accepted.saturating_add(1);
                jobs.spawn(serve_bounded(ManagedControl::new(channel)));
            }
            Err(
                error @ (TransportError::Closed
                | TransportError::Configuration
                | TransportError::IdentityBindingPending
                | TransportError::UnsupportedProfile),
            ) => {
                break Err(error);
            }
            Err(_) => {
                report.rejected = report.rejected.saturating_add(1);
                tokio::select! {
                    biased;
                    _ = &mut stop => break Ok(()),
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        }
    };
    // An orderly local stop closes every owned channel, including idle
    // readers and partial exchanges. No session can escape the JoinSet.
    while let Some(result) = jobs.try_join_next() {
        report.joined(result);
    }
    jobs.abort_all();
    while let Some(result) = jobs.join_next().await {
        report.joined(result);
    }
    outcome.map(|()| report)
}

async fn serve_bounded(mut channel: ManagedControl<QuicChannel>) -> Result<(), TransportError> {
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

/// Accept only through the upstream pinned handshake. Remain closed even
/// if an embedding supplies a draft endpoint obtained outside this adapter.
pub async fn accept_routed<P: KeyProvider + Send + Sync + 'static>(
    endpoint: &ConfiguredControlListener<P>,
) -> Result<crate::routing::RoutedControl, TransportError> {
    reviewed(|| Ok(()))?;
    endpoint
        .accept()
        .await
        .map(crate::routing::RoutedControl::new)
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
