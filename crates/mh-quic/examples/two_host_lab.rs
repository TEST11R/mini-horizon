#![forbid(unsafe_code)]
//! Bounded, mutually pinned two-host QUIC laboratory. Fixed inert messages only.
//! No ANP, application credentials, executor, listener daemon or production gate.
use mh_hybrid::{quic_peer_client, quic_peer_server};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::{
    env, fs,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

const DEADLINE: Duration = Duration::from_secs(40);
type LabResult<T> = Result<T, Box<dyn std::error::Error>>;
fn err(s: &'static str) -> Box<dyn std::error::Error> {
    s.into()
}

fn load_cert(path: &str) -> LabResult<CertificateDer<'static>> {
    let b = fs::read(path)?;
    if b.is_empty() || b.len() > 8192 {
        return Err(err("invalid cert length"));
    }
    Ok(CertificateDer::from(b))
}
fn load_key(path: &str) -> LabResult<PrivateKeyDer<'static>> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.mode() & 0o077 != 0 || m.nlink() != 1 || m.len() > 8192 {
        return Err(err("private key must be a protected regular file"));
    }
    let p = Path::new(path);
    if !p.is_absolute() || p.canonicalize()? != p {
        return Err(err("key path must be exact and absolute"));
    }
    PrivateKeyDer::try_from(fs::read(p)?).map_err(|_| err("invalid DER key"))
}
fn initial_suite() -> LabResult<rustls::quic::Suite> {
    rustls::crypto::aws_lc_rs::default_provider()
        .cipher_suites
        .iter()
        .find_map(|s| {
            if s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 {
                s.tls13()?.quic_suite()
            } else {
                None
            }
        })
        .ok_or_else(|| err("missing QUIC Initial protector"))
}
fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(2u32.into());
    t.max_concurrent_uni_streams(0u32.into());
    t.max_idle_timeout(Some(
        Duration::from_secs(8).try_into().expect("bounded timeout"),
    ));
    Arc::new(t)
}
fn check_peer(conn: &quinn::Connection, expected: &CertificateDer<'_>) -> LabResult<()> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| err("missing authenticated peer"))?;
    let chain = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| err("unexpected peer identity"))?;
    if chain.len() != 1 || chain[0].as_ref() != expected.as_ref() {
        return Err(err("peer leaf pin mismatch"));
    }
    Ok(())
}
async fn serve(args: &[String]) -> LabResult<()> {
    let bind: SocketAddr = args[0].parse()?;
    let allowed: IpAddr = args[1].parse()?;
    if bind.ip().is_unspecified() || allowed.is_unspecified() || bind.port() == 0 {
        return Err(err("explicit bind and peer required"));
    }
    let peer = load_cert(&args[4])?;
    let tls = quic_peer_server(load_cert(&args[2])?, load_key(&args[3])?, peer.clone())
        .map_err(|_| err("server profile"))?;
    let crypto = QuicServerConfig::with_initial(tls, initial_suite()?)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(transport());
    let endpoint = quinn::Endpoint::server(cfg, bind)?;
    println!("listening {}", endpoint.local_addr()?);
    let mut accepted = None;
    for _ in 0..8 {
        let incoming = endpoint
            .accept()
            .await
            .ok_or_else(|| err("endpoint closed"))?;
        if incoming.remote_address().ip() != allowed {
            incoming.refuse();
            continue;
        }
        match incoming.await {
            Ok(conn) if check_peer(&conn, &peer).is_ok() => {
                accepted = Some(conn);
                break;
            }
            Ok(conn) => {
                conn.close(1u32.into(), b"peer denied");
            }
            Err(_) => {
                println!("handshake rejected");
            }
        }
    }
    let conn = accepted.ok_or_else(|| err("no pinned peer accepted"))?;
    let mut seen = [false; 2];
    for _ in 0..2 {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let body = recv.read_to_end(4).await?;
        let (i, reply): (usize, &[u8]) = match body.as_slice() {
            b"one." => (0, b"ONE."),
            b"two." => (1, b"TWO."),
            _ => return Err(err("unknown inert message")),
        };
        if seen[i] {
            return Err(err("duplicate stream"));
        }
        seen[i] = true;
        send.write_all(reply).await?;
        send.finish()?;
    }
    if seen != [true, true] {
        return Err(err("missing stream"));
    }
    // Wait for the client to acknowledge both replies with its explicit close.
    match conn.closed().await {
        quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == 0u32.into() && close.reason.as_ref() == b"verified" =>
        {
            ()
        }
        _ => return Err(err("unconfirmed client closure")),
    }
    println!("PASS mutually pinned hybrid peer; two inert streams");
    endpoint.close(0u32.into(), b"done");
    Ok(())
}
async fn round_trip(conn: &quinn::Connection, msg: &[u8], expected: &[u8]) -> LabResult<()> {
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(msg).await?;
    send.finish()?;
    if recv.read_to_end(4).await? != expected {
        return Err(err("stream reply mismatch"));
    }
    Ok(())
}
async fn client(args: &[String]) -> LabResult<()> {
    let addr: SocketAddr = args[0].parse()?;
    let hybrid = match args[4].as_str() {
        "hybrid" => true,
        "classical" => false,
        _ => return Err(err("profile")),
    };
    let peer = load_cert(&args[3])?;
    let tls = quic_peer_client(
        load_cert(&args[1])?,
        load_key(&args[2])?,
        peer.clone(),
        hybrid,
    )
    .map_err(|_| err("client profile"))?;
    let crypto = QuicClientConfig::with_initial(tls, initial_suite()?)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(transport());
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()?;
    let ep = quinn::Endpoint::client(bind)?;
    let result = ep.connect_with(cfg, addr, "localhost")?.await;
    if !hybrid {
        // A timeout, routing failure or refused UDP packet is not downgrade evidence.
        return match result {
            Err(quinn::ConnectionError::ConnectionClosed(e))
                if u64::from(e.error_code) == 0x128 =>
            {
                println!("PASS classical TLS handshake explicitly rejected by peer (0x128)");
                Ok(())
            }
            Err(e) => {
                eprintln!("unexpected rejection: {e:?}");
                Err(err("classical rejection not demonstrated"))
            }
            Ok(conn) => {
                conn.close(1u32.into(), b"classical accepted");
                Err(err("classical handshake unexpectedly accepted"))
            }
        };
    }
    let conn = result?;
    check_peer(&conn, &peer)?;
    let (a, b) = tokio::join!(
        round_trip(&conn, b"one.", b"ONE."),
        round_trip(&conn, b"two.", b"TWO.")
    );
    a?;
    b?;
    conn.close(0u32.into(), b"verified");
    ep.wait_idle().await;
    println!("PASS mutually pinned hybrid peer; two inert streams");
    Ok(())
}
#[tokio::main]
async fn main() -> LabResult<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let mode = args.first().map(String::as_str);
    if args.len() != 6 {
        return Err(err("usage: serve BIND PEER_IP CERT KEY PEER_CERT | client ADDR CERT KEY PEER_CERT hybrid|classical"));
    }
    match mode {
        Some("serve") => tokio::time::timeout(DEADLINE, serve(&args[1..])).await?,
        Some("client") => tokio::time::timeout(DEADLINE, client(&args[1..])).await?,
        _ => Err(err("mode")),
    }
}
