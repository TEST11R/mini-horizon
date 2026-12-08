//! Laboratory QUIC on one loopback socket.
//!
//! The handshake is the same rustls 0.23 / aws-lc profile as `mh-hybrid`:
//! `X25519MLKEM768` and `TLS13_AES_256_GCM_SHA384` only. QUIC Initial packets
//! still use AES-128-GCM, because that is what RFC 9001 requires. That suite
//! is passed only as the Initial protector. It is not in the handshake
//! provider. aws-lc contains C and assembly. This is not canonical ANP.
//! `ANP_READY` stays false and no ANP transport is started. One host only.

use std::net::SocketAddr;
use std::sync::Arc;

use mh_hybrid::{quic_laboratory_configs, HybridError};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::quic::Suite;

#[derive(Debug)]
pub enum QuicLabError {
    Hybrid(HybridError),
    Crypto,
    Transport,
    ClassicalAccepted,
}

pub async fn exchange_ping() -> Result<Vec<u8>, QuicLabError> {
    let (server_cfg, client_cfg, _) = quic_laboratory_configs().map_err(QuicLabError::Hybrid)?;
    let mut got = exchange(server_cfg, client_cfg, &[b"ping"], &[b"pong"]).await?;
    got.pop().ok_or(QuicLabError::Transport)
}

/// Two bidirectional streams on one connection. Each payload stays on its stream.
pub async fn exchange_two_streams() -> Result<(Vec<u8>, Vec<u8>), QuicLabError> {
    let (server_cfg, client_cfg, _) = quic_laboratory_configs().map_err(QuicLabError::Hybrid)?;
    let replies = exchange(
        server_cfg,
        client_cfg,
        &[b"one.", b"two."],
        &[b"ONE.", b"TWO."],
    )
    .await?;
    let mut replies = replies.into_iter();
    Ok((
        replies.next().ok_or(QuicLabError::Transport)?,
        replies.next().ok_or(QuicLabError::Transport)?,
    ))
}

pub async fn classical_client_is_rejected() -> Result<(), QuicLabError> {
    let (server_cfg, _, classical) = quic_laboratory_configs().map_err(QuicLabError::Hybrid)?;
    match exchange(server_cfg, classical, &[b"ping"], &[b"pong"]).await {
        Err(QuicLabError::Transport) => Ok(()),
        Ok(_) => Err(QuicLabError::ClassicalAccepted),
        Err(err) => Err(err),
    }
}

async fn exchange(
    server_cfg: Arc<rustls::ServerConfig>,
    client_cfg: Arc<rustls::ClientConfig>,
    payloads: &'static [&'static [u8]],
    replies: &'static [&'static [u8]],
) -> Result<Vec<Vec<u8>>, QuicLabError> {
    let server_crypto = QuicServerConfig::with_initial(server_cfg, initial_suite()?)
        .map_err(|_| QuicLabError::Crypto)?;
    let server = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    let server_ep =
        quinn::Endpoint::server(server, loopback()).map_err(|_| QuicLabError::Transport)?;
    let addr = server_ep
        .local_addr()
        .map_err(|_| QuicLabError::Transport)?;
    let client_crypto = QuicClientConfig::with_initial(client_cfg, initial_suite()?)
        .map_err(|_| QuicLabError::Crypto)?;
    let client = quinn::ClientConfig::new(Arc::new(client_crypto));
    let client_ep = quinn::Endpoint::client(loopback()).map_err(|_| QuicLabError::Transport)?;
    let connecting = client_ep
        .connect_with(client, addr, "localhost")
        .map_err(|_| QuicLabError::Transport)?;

    let server_task = async move {
        let incoming = server_ep.accept().await.ok_or(QuicLabError::Transport)?;
        let connection = incoming.await.map_err(|_| QuicLabError::Transport)?;
        for (payload, reply) in payloads.iter().zip(replies.iter()) {
            accept_echo(&connection, payload, reply).await?;
        }
        connection.closed().await;
        Ok(())
    };
    let client_task = async move {
        let connection = connecting.await.map_err(|_| QuicLabError::Transport)?;
        let mut got = Vec::with_capacity(payloads.len());
        for payload in payloads {
            got.push(round_trip(&connection, payload).await?);
        }
        Ok(got)
    };
    let (server_result, client_result) = tokio::join!(server_task, client_task);
    server_result?;
    let got = client_result?;
    drop(client_ep);
    Ok(got)
}

async fn accept_echo(
    connection: &quinn::Connection,
    expect: &[u8],
    reply: &[u8],
) -> Result<(), QuicLabError> {
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(|_| QuicLabError::Transport)?;
    let mut buf = vec![0u8; expect.len()];
    recv.read_exact(&mut buf)
        .await
        .map_err(|_| QuicLabError::Transport)?;
    if buf != expect {
        return Err(QuicLabError::Transport);
    }
    send.write_all(reply)
        .await
        .map_err(|_| QuicLabError::Transport)?;
    send.finish().map_err(|_| QuicLabError::Transport)?;
    Ok(())
}

async fn round_trip(
    connection: &quinn::Connection,
    payload: &[u8],
) -> Result<Vec<u8>, QuicLabError> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|_| QuicLabError::Transport)?;
    send.write_all(payload)
        .await
        .map_err(|_| QuicLabError::Transport)?;
    send.finish().map_err(|_| QuicLabError::Transport)?;
    let mut buf = vec![0u8; payload.len()];
    recv.read_exact(&mut buf)
        .await
        .map_err(|_| QuicLabError::Transport)?;
    Ok(buf)
}

/// AES-128-GCM exists only so QUIC can protect Initial packets.
/// The handshake config does not offer it.
fn initial_suite() -> Result<Suite, QuicLabError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .iter()
        .find_map(|suite| {
            if suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 {
                suite.tls13()?.quic_suite()
            } else {
                None
            }
        })
        .ok_or(QuicLabError::Crypto)
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_host_quic_echo_rejects_classical() {
        let pong = exchange_ping().await.unwrap();
        assert_eq!(pong, b"pong");
        let (first, second) = exchange_two_streams().await.unwrap();
        assert_eq!(first, b"ONE.");
        assert_eq!(second, b"TWO.");
        classical_client_is_rejected().await.unwrap();
    }
}
