//! Loopback inspection API for Central Horizon records.
//!
//! This is not an authenticated production management plane. It refuses a
//! non-loopback bind. Any local user who can open the socket can call it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::{AppRegistration, CentralError, ControlPlane, FreshPolicy, RoutePolicy};
use mh_contracts::{BoundedName, CHECKPOINT};

const MAX_REQUEST: usize = 8_192;

#[derive(Debug)]
pub enum InspectError {
    NotLoopback,
    Io(std::io::Error),
}

impl From<std::io::Error> for InspectError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

pub async fn listen(addr: SocketAddr, plane: Arc<Mutex<ControlPlane>>) -> Result<(), InspectError> {
    if !addr.ip().is_loopback() {
        return Err(InspectError::NotLoopback);
    }
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (sock, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            drop(sock);
            continue;
        }
        let plane = Arc::clone(&plane);
        tokio::spawn(async move {
            let _ = handle(sock, plane).await;
        });
    }
}

pub async fn listen_on(
    listener: TcpListener,
    plane: Arc<Mutex<ControlPlane>>,
) -> Result<(), InspectError> {
    let local = listener.local_addr()?;
    if !local.ip().is_loopback() {
        return Err(InspectError::NotLoopback);
    }
    loop {
        let (sock, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            drop(sock);
            continue;
        }
        let plane = Arc::clone(&plane);
        tokio::spawn(async move {
            let _ = handle(sock, plane).await;
        });
    }
}

async fn handle(mut sock: TcpStream, plane: Arc<Mutex<ControlPlane>>) -> Result<(), InspectError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_REQUEST {
            let response = reply(400, r#"{"error":"too-large"}"#);
            sock.write_all(response.as_bytes()).await?;
            return Ok(());
        }
        if request_complete(&buf) {
            break;
        }
    }
    let request = String::from_utf8_lossy(&buf);
    let response = dispatch(&request, &plane);
    sock.write_all(response.as_bytes()).await?;
    sock.shutdown().await?;
    Ok(())
}

fn request_complete(buf: &[u8]) -> bool {
    let Some(text) = std::str::from_utf8(buf).ok() else {
        return true;
    };
    let Some((_, rest)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let header = text.split_once("\r\n\r\n").map(|(header, _)| header);
    let length = header
        .and_then(|header| {
            header.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
        })
        .unwrap_or(0);
    rest.len() >= length
}

fn dispatch(request: &str, plane: &Mutex<ControlPlane>) -> String {
    let Some((start, rest)) = request.split_once("\r\n") else {
        return reply(400, r#"{"error":"bad-request"}"#);
    };
    let mut parts = start.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let body = rest
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut guard = plane.lock().expect("central lock");
    match (method, path) {
        ("GET", "/v1/status") => {
            let link_up = guard.link_is_up();
            reply(
                200,
                &format!(
                    r#"{{"checkpoint":"{CHECKPOINT}","qualified":false,"production_approved":false,"two_host_acceptance":false,"remote_policy_link":{link_up},"role":"laboratory-inspection"}}"#
                ),
            )
        }
        ("GET", "/v1/apps") => reply(200, &apps_json(&guard)),
        ("POST", "/v1/apps") => match parse_app(body) {
            Ok(app) => {
                guard.register_app(app);
                reply(201, r#"{"registered":true}"#)
            }
            Err(()) => reply(400, r#"{"error":"invalid-app"}"#),
        },
        ("POST", "/v1/policy") => match parse_policy(body) {
            Ok(policy) => match guard.publish_policy(policy) {
                Ok(()) => reply(201, r#"{"published":true}"#),
                Err(CentralError::Stale) => reply(409, r#"{"error":"stale"}"#),
                Err(CentralError::Malformed) => reply(400, r#"{"error":"malformed"}"#),
                Err(CentralError::UnknownApplication) => reply(404, r#"{"error":"unknown"}"#),
                Err(CentralError::UnknownPeer) => reply(404, r#"{"error":"unknown-peer"}"#),
                Err(CentralError::Unavailable) => reply(409, r#"{"error":"unavailable"}"#),
            },
            Err(()) => reply(400, r#"{"error":"invalid-policy"}"#),
        },
        ("POST", "/v1/link") => match body.contains("\"up\":false") {
            true => {
                guard.set_link(false);
                reply(200, r#"{"up":false}"#)
            }
            false if body.contains("\"up\":true") => {
                guard.set_link(true);
                reply(200, r#"{"up":true}"#)
            }
            false => reply(400, r#"{"error":"invalid-link"}"#),
        },
        ("GET", "/v1/policy") => {
            let ns = query_value(query, "ns").unwrap_or("");
            let now = query_value(query, "now")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            match guard.fresh_policy(ns, now) {
                Ok(route) => reply(
                    200,
                    &format!(
                        r#"{{"namespace":"{}","version":{},"relays":{}}}"#,
                        route.namespace.as_str(),
                        route.version,
                        json_strings(&route.relays)
                    ),
                ),
                Err(CentralError::Stale) => reply(409, r#"{"error":"stale"}"#),
                Err(CentralError::Unavailable) => reply(409, r#"{"error":"unavailable"}"#),
                Err(CentralError::UnknownApplication) => reply(404, r#"{"error":"unknown"}"#),
                Err(CentralError::UnknownPeer) => reply(404, r#"{"error":"unknown-peer"}"#),
                Err(CentralError::Malformed) => reply(400, r#"{"error":"malformed"}"#),
            }
        }
        _ => reply(404, r#"{"error":"not-found"}"#),
    }
}

fn apps_json(plane: &ControlPlane) -> String {
    let items: Vec<String> = plane
        .applications()
        .map(|app| {
            format!(
                r#"{{"namespace":"{}","owner":"{}","revision":{}}}"#,
                app.namespace.as_str(),
                app.owner.as_str(),
                app.revision
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn parse_app(body: &str) -> Result<AppRegistration, ()> {
    let namespace = json_string(body, "namespace").ok_or(())?;
    let owner = json_string(body, "owner").ok_or(())?;
    Ok(AppRegistration {
        namespace: BoundedName::parse(namespace).map_err(|_| ())?,
        owner: BoundedName::parse(owner).map_err(|_| ())?,
        revision: 1,
    })
}

fn parse_policy(body: &str) -> Result<FreshPolicy, ()> {
    let namespace = json_string(body, "namespace").ok_or(())?;
    let version = json_u64(body, "version").ok_or(())?;
    let fetched_at_unix = json_u64(body, "fetched_at_unix").ok_or(())?;
    let ttl_secs = json_u64(body, "ttl_secs").ok_or(())?;
    let relays = json_string_array(body, "relays").ok_or(())?;
    Ok(FreshPolicy {
        route: RoutePolicy {
            namespace: BoundedName::parse(namespace).map_err(|_| ())?,
            version,
            relays,
        },
        fetched_at_unix,
        ttl_secs,
    })
}

fn json_string<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let index = body.find(&needle)?;
    let tail = &body[index + needle.len()..];
    let start = tail.find('"')? + 1;
    let rest = &tail[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn json_u64(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let index = body.find(&needle)?;
    let tail = body[index + needle.len()..].trim_start();
    let tail = tail.strip_prefix(':')?.trim_start();
    let end = tail
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(tail.len());
    tail[..end].parse().ok()
}

fn json_string_array(body: &str, key: &str) -> Option<Vec<String>> {
    let needle = format!("\"{key}\"");
    let index = body.find(&needle)?;
    let tail = &body[index + needle.len()..];
    let start = tail.find('[')? + 1;
    let rest = &tail[start..];
    let end = rest.find(']')?;
    let inner = &rest[..end];
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let value = part.trim().trim_matches('"');
        if value.is_empty() || value.contains(['\\', '"']) {
            return None;
        }
        out.push(value.to_owned());
    }
    Some(out)
}

fn json_strings(values: &[String]) -> String {
    let parts: Vec<String> = values
        .iter()
        .map(|value| format!("\"{}\"", value.replace('"', "")))
        .collect();
    format!("[{}]", parts.join(","))
}

fn query_value<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        if name == key {
            return Some(value);
        }
    }
    None
}

fn reply(status: u16, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn exchange(addr: SocketAddr, method: &str, target: &str, body: &str) -> String {
        let raw = if body.is_empty() {
            format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        } else {
            format!(
                "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(raw.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut buf))
            .await
            .unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn loopback_policy_fails_closed_when_the_link_drops() {
        let plane = Arc::new(Mutex::new(ControlPlane::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = listen_on(listener, plane).await;
        });

        let status = exchange(addr, "GET", "/v1/status", "").await;
        assert!(status.contains("\"qualified\":false"));
        assert!(status.contains("\"remote_policy_link\":false"));

        let created = exchange(
            addr,
            "POST",
            "/v1/apps",
            r#"{"namespace":"terminal","owner":"arcum"}"#,
        )
        .await;
        assert!(created.starts_with("HTTP/1.1 201"));

        let published = exchange(
            addr,
            "POST",
            "/v1/policy",
            r#"{"namespace":"terminal","version":4,"relays":["relay-east"],"fetched_at_unix":100,"ttl_secs":10}"#,
        )
        .await;
        assert!(published.starts_with("HTTP/1.1 201"), "{published}");

        let older = exchange(
            addr,
            "POST",
            "/v1/policy",
            r#"{"namespace":"terminal","version":3,"relays":["relay-west"],"fetched_at_unix":100,"ttl_secs":10}"#,
        )
        .await;
        assert!(older.starts_with("HTTP/1.1 409"), "{older}");
        assert!(older.contains("\"error\":\"stale\""), "{older}");

        let up = exchange(addr, "POST", "/v1/link", r#"{"up":true}"#).await;
        assert!(up.contains("\"up\":true"));

        let fresh = exchange(addr, "GET", "/v1/policy?ns=terminal&now=105", "").await;
        assert!(fresh.contains("\"version\":4"), "{fresh}");

        let down = exchange(addr, "POST", "/v1/link", r#"{"up":false}"#).await;
        assert!(down.contains("\"up\":false"));
        let denied = exchange(addr, "GET", "/v1/policy?ns=terminal&now=105", "").await;
        assert!(denied.contains("\"error\":\"unavailable\""), "{denied}");
    }

    #[tokio::test]
    async fn public_bind_is_refused() {
        let plane = Arc::new(Mutex::new(ControlPlane::default()));
        let err = listen("0.0.0.0:9".parse().unwrap(), plane).await;
        assert!(matches!(err, Err(InspectError::NotLoopback)));
    }
}
