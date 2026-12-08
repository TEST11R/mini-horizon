#![forbid(unsafe_code)]

//! One-host hybrid handshake using rustls and aws-lc.
//!
//! The provider is rustls 0.23.46 with `X25519MLKEM768` and
//! `TLS13_AES_256_GCM_SHA384` only. aws-lc contains C and assembly. This
//! crate does not implement a handshake, a combiner, or a primitive.
//!
//! A completed session is not canonical ANP, not a second host, and not a
//! production approval. `mh_profile::negotiate` still returns `HybridUnwired`
//! when a caller only names the profile.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use mh_profile::NetworkProfile;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HybridError {
    Handshake,
    PeerRejected,
    ClassicalAccepted,
}

pub struct EstablishedSession {
    _private: (),
}

impl EstablishedSession {
    #[must_use]
    pub const fn profile(&self) -> NetworkProfile {
        NetworkProfile::Tls13X25519Mlkem768Aes256Gcm
    }
}

pub fn establish_loopback() -> Result<EstablishedSession, HybridError> {
    handshake(true, true)?;
    Ok(EstablishedSession { _private: () })
}

pub fn reject_classical_downgrade() -> Result<(), HybridError> {
    match handshake(true, false) {
        Err(HybridError::PeerRejected) => Ok(()),
        Ok(()) => Err(HybridError::ClassicalAccepted),
        Err(err) => Err(err),
    }
}

fn handshake(server_hybrid: bool, client_hybrid: bool) -> Result<(), HybridError> {
    let (certs, key) = identity()?;
    let root = certs[0].clone();
    let server_cfg = server_config(server_hybrid, certs, key)?;
    let client_cfg = client_config(client_hybrid, root)?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| HybridError::Handshake)?;
    let addr = listener.local_addr().map_err(|_| HybridError::Handshake)?;
    let joined = thread::spawn(move || -> Result<(), HybridError> {
        let (mut sock, _) = listener.accept().map_err(|_| HybridError::Handshake)?;
        let mut conn = ServerConnection::new(server_cfg).map_err(|_| HybridError::Handshake)?;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        let mut buf = [0u8; 4];
        stream
            .read_exact(&mut buf)
            .map_err(|_| HybridError::Handshake)?;
        if &buf != b"ping" {
            return Err(HybridError::Handshake);
        }
        stream
            .write_all(b"pong")
            .map_err(|_| HybridError::Handshake)?;
        if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(HybridError::Handshake);
        }
        let suite = conn
            .negotiated_cipher_suite()
            .ok_or(HybridError::Handshake)?
            .suite();
        if suite != rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 {
            return Err(HybridError::Handshake);
        }
        Ok(())
    });
    let mut sock = TcpStream::connect(addr).map_err(|_| HybridError::Handshake)?;
    let name = ServerName::try_from("localhost").map_err(|_| HybridError::Handshake)?;
    let mut conn = ClientConnection::new(client_cfg, name).map_err(|_| HybridError::Handshake)?;
    let client_result = (|| -> Result<(), HybridError> {
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        stream.write_all(b"ping").map_err(map_io)?;
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).map_err(map_io)?;
        if &buf != b"pong" {
            return Err(HybridError::Handshake);
        }
        Ok(())
    })();
    let server_result = joined.join().map_err(|_| HybridError::Handshake)?;
    client_result.and(server_result)
}

fn map_io(err: std::io::Error) -> HybridError {
    if err.to_string().contains("HandshakeFailure") {
        HybridError::PeerRejected
    } else {
        HybridError::Handshake
    }
}

fn identity() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HybridError> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|_| HybridError::Handshake)?;
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    Ok((vec![cert], key))
}

fn provider(hybrid_only: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = if hybrid_only {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![kx_group::X25519]
    };
    Arc::new(provider)
}

fn server_config(
    hybrid_only: bool,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, HybridError> {
    Ok(Arc::new(
        ServerConfig::builder_with_provider(provider(hybrid_only))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| HybridError::Handshake)?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_| HybridError::Handshake)?,
    ))
}

fn client_config(
    hybrid_only: bool,
    root: CertificateDer<'static>,
) -> Result<Arc<ClientConfig>, HybridError> {
    let mut roots = RootCertStore::empty();
    roots.add(root).map_err(|_| HybridError::Handshake)?;
    Ok(Arc::new(
        ClientConfig::builder_with_provider(provider(hybrid_only))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| HybridError::Handshake)?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// Laboratory hybrid listener identity. The certificate is pinned by the
/// client. It is not a public CA and not an ANP identity.
pub struct LaboratoryIdentity {
    server: Arc<ServerConfig>,
    cert: CertificateDer<'static>,
}

impl LaboratoryIdentity {
    pub fn generate() -> Result<Self, HybridError> {
        let (certs, key) = identity()?;
        let cert = certs.first().cloned().ok_or(HybridError::Handshake)?;
        let server = server_config(true, certs, key)?;
        Ok(Self { server, cert })
    }

    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        self.cert.as_ref()
    }

    pub fn accept(
        &self,
        listener: &TcpListener,
    ) -> Result<StreamOwned<ServerConnection, TcpStream>, HybridError> {
        let (sock, peer) = listener.accept().map_err(|_| HybridError::Handshake)?;
        if !peer.ip().is_loopback() {
            return Err(HybridError::Handshake);
        }
        let conn =
            ServerConnection::new(Arc::clone(&self.server)).map_err(|_| HybridError::Handshake)?;
        Ok(StreamOwned::new(conn, sock))
    }
}

pub fn connect_pinned(
    addr: &str,
    cert_der: &[u8],
) -> Result<StreamOwned<ClientConnection, TcpStream>, HybridError> {
    let cert = CertificateDer::from(cert_der.to_vec());
    let config = client_config(true, cert)?;
    let sock = TcpStream::connect(addr).map_err(|_| HybridError::Handshake)?;
    let name = ServerName::try_from("localhost").map_err(|_| HybridError::Handshake)?;
    let conn = ClientConnection::new(config, name).map_err(|_| HybridError::Handshake)?;
    Ok(StreamOwned::new(conn, sock))
}

pub fn require_tls13_aes256(
    version: Option<rustls::ProtocolVersion>,
    suite: Option<rustls::CipherSuite>,
) -> Result<(), HybridError> {
    if version != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(HybridError::Handshake);
    }
    if suite != Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384) {
        return Err(HybridError::Handshake);
    }
    Ok(())
}

pub type QuicLaboratoryConfigs = (Arc<ServerConfig>, Arc<ClientConfig>, Arc<ClientConfig>);

/// rustls configs for a laboratory QUIC endpoint.
///
/// ALPN is `mh-lab`. The hybrid client offers only `X25519MLKEM768`.
/// The classical client offers only `X25519` and must be rejected.
/// These configs are not canonical ANP. The tuple is server, hybrid client,
/// classical client.
pub fn quic_laboratory_configs() -> Result<QuicLaboratoryConfigs, HybridError> {
    let (certs, key) = identity()?;
    let root = certs.first().cloned().ok_or(HybridError::Handshake)?;
    let mut server = ServerConfig::builder_with_provider(provider(true))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| HybridError::Handshake)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| HybridError::Handshake)?;
    server.alpn_protocols = vec![b"mh-lab".to_vec()];
    let mut hybrid = client_owned(true, root.clone())?;
    hybrid.alpn_protocols = vec![b"mh-lab".to_vec()];
    let mut classical = client_owned(false, root)?;
    classical.alpn_protocols = vec![b"mh-lab".to_vec()];
    Ok((Arc::new(server), Arc::new(hybrid), Arc::new(classical)))
}

fn client_owned(
    hybrid_only: bool,
    root: CertificateDer<'static>,
) -> Result<ClientConfig, HybridError> {
    let mut roots = RootCertStore::empty();
    roots.add(root).map_err(|_| HybridError::Handshake)?;
    Ok(ClientConfig::builder_with_provider(provider(hybrid_only))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| HybridError::Handshake)?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Explicit two-peer laboratory profile. Both trust stores contain only
/// the independently provisioned peer certificate; no system CA is loaded.
/// The caller still checks the exact peer leaf after the handshake.
/// This is not ANP identity, an application grant, or production readiness.
pub fn quic_peer_server(
    local: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    peer: CertificateDer<'static>,
) -> Result<Arc<ServerConfig>, HybridError> {
    let crypto = provider(true);
    let mut roots = RootCertStore::empty();
    roots.add(peer).map_err(|_| HybridError::Handshake)?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&crypto),
    )
    .build()
    .map_err(|_| HybridError::Handshake)?;
    let mut config = ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| HybridError::Handshake)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![local], key)
        .map_err(|_| HybridError::Handshake)?;
    config.alpn_protocols = vec![b"mh-peer-lab-v1".to_vec()];
    Ok(Arc::new(config))
}

/// `hybrid_only = false` is exclusively a negative-test client profile.
pub fn quic_peer_client(
    local: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    peer: CertificateDer<'static>,
    hybrid_only: bool,
) -> Result<Arc<ClientConfig>, HybridError> {
    let mut roots = RootCertStore::empty();
    roots.add(peer).map_err(|_| HybridError::Handshake)?;
    let mut config = ClientConfig::builder_with_provider(provider(hybrid_only))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| HybridError::Handshake)?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![local], key)
        .map_err(|_| HybridError::Handshake)?;
    config.alpn_protocols = vec![b"mh-peer-lab-v1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_hybrid_handshake_rejects_a_classical_client() {
        let session = establish_loopback().unwrap();
        assert_eq!(
            session.profile(),
            NetworkProfile::Tls13X25519Mlkem768Aes256Gcm
        );
        assert!(reject_classical_downgrade().is_ok());
    }
}
