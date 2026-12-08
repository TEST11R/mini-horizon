#![forbid(unsafe_code)]

//! Laboratory MCP listener over the hybrid TLS session.
//!
//! The token below is public fixture data. It has no authority outside this
//! process. Tool calls stay inert. `tls-serve` keeps the registry in memory.
//! `tls-serve-store` reloads it from an AMF `KvStore` and keeps grants in the
//! same connection file. Killing that process and starting it again is not an
//! engine qualification, not ZERO, and not two hosts. This is not canonical ANP.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::ExitCode;
use std::time::Duration;

use amf_contracts::InvocationScope;
use amf_guard::{Denial, StoreError};
use amf_storage::SsdbKvStore;
use mh_amf::LaboratoryGuard;
use mh_hybrid::{connect_pinned, require_tls13_aes256, LaboratoryIdentity};
use mh_mcp::{
    insert_grant, scope_for_call, CallRequest, Ceiling, ConnectorManager, Dispatch, GrantParts,
    McpError, RegisterInbound,
};
use serde_json::{json, Value};

const MAX_FRAME: usize = 65_536;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("tls-serve") => {
            let Some(addr) = args.next() else {
                return usage();
            };
            let Some(cert_path) = args.next() else {
                return usage();
            };
            match serve(&addr, &cert_path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("serve failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        Some("tls-serve-store") => {
            let Some(addr) = args.next() else {
                return usage();
            };
            let Some(cert_path) = args.next() else {
                return usage();
            };
            let Some(connection) = args.next() else {
                return usage();
            };
            match serve_store(&addr, &cert_path, &connection) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("serve failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        Some("tls-call") => {
            let Some(addr) = args.next() else {
                return usage();
            };
            let Some(cert_path) = args.next() else {
                return usage();
            };
            let Some(kind) = args.next() else {
                return usage();
            };
            match call(&addr, &cert_path, &kind, args.next()) {
                Ok(body) => {
                    println!("{body}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("call failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: horizon-mcp tls-serve ADDR CERT | tls-serve-store ADDR CERT CONNECTION | tls-call ADDR CERT list|call|bad|expired [NONCE]"
    );
    ExitCode::from(2)
}

fn serve(addr_text: &str, cert_path: &str) -> Result<(), String> {
    let listener = bind_loopback(addr_text)?;
    let identity = LaboratoryIdentity::generate().map_err(|_| "identity".to_owned())?;
    fs::write(cert_path, identity.cert_der()).map_err(|error| error.to_string())?;
    let (manager, guard) = laboratory();
    session_loop(listener, identity, manager, guard, None)
}

fn serve_store(addr_text: &str, cert_path: &str, connection: &str) -> Result<(), String> {
    let connectors =
        SsdbKvStore::open_table(connection, "connectors").map_err(|error| error.to_string())?;
    let guard =
        LaboratoryGuard::open_ssdb(connection, "grants").map_err(|error| error.to_string())?;
    let mut manager =
        ConnectorManager::load_registry(&connectors).map_err(|error| format!("{error:?}"))?;
    if manager.registry_empty() {
        manager = fixture_manager();
        manager
            .save_registry(&connectors)
            .map_err(|error| format!("{error:?}"))?;
        match guard.insert(&mh_amf::grant_for(fixture_scope())) {
            Ok(()) | Err(StoreError::GrantAlreadyExists) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    let listener = bind_loopback(addr_text)?;
    let identity = LaboratoryIdentity::generate().map_err(|_| "identity".to_owned())?;
    fs::write(cert_path, identity.cert_der()).map_err(|error| error.to_string())?;
    session_loop(listener, identity, manager, guard, Some(&connectors))
}

fn bind_loopback(addr_text: &str) -> Result<TcpListener, String> {
    let addr: SocketAddr = addr_text.parse().map_err(|_| "address".to_owned())?;
    if !addr.ip().is_loopback() {
        return Err("not-loopback".to_owned());
    }
    TcpListener::bind(addr).map_err(|error| error.to_string())
}

fn session_loop(
    listener: TcpListener,
    identity: LaboratoryIdentity,
    mut manager: ConnectorManager,
    guard: LaboratoryGuard,
    persist: Option<&SsdbKvStore>,
) -> Result<(), String> {
    let local = listener.local_addr().map_err(|error| error.to_string())?;
    println!("listening {local}");
    let _ = std::io::stdout().flush();
    loop {
        let Ok(mut stream) = identity.accept(&listener) else {
            continue;
        };
        let _ = stream.sock.set_read_timeout(Some(Duration::from_secs(3)));
        let Ok(request) = read_frame(&mut stream) else {
            continue;
        };
        if require_tls13_aes256(
            stream.conn.protocol_version(),
            stream
                .conn
                .negotiated_cipher_suite()
                .map(|suite| suite.suite()),
        )
        .is_err()
        {
            continue;
        }
        let mut response = dispatch_frame(&mut manager, &guard, &request);
        if let Some(store) = persist {
            if !response.contains("\"error\"") && manager.save_registry(store).is_err() {
                response = json!({"error":"protocol"}).to_string();
            }
        }
        let _ = write_frame(&mut stream, response.as_bytes());
    }
}

fn call(addr: &str, cert_path: &str, kind: &str, nonce: Option<String>) -> Result<String, String> {
    let cert = fs::read(cert_path).map_err(|error| error.to_string())?;
    let mut stream = connect_pinned(addr, &cert).map_err(|_| "handshake".to_owned())?;
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    let body = request_json(kind, nonce)?;
    write_frame(&mut stream, body.as_bytes()).map_err(|error| error.to_string())?;
    require_tls13_aes256(
        stream.conn.protocol_version(),
        stream
            .conn
            .negotiated_cipher_suite()
            .map(|suite| suite.suite()),
    )
    .map_err(|_| "suite".to_owned())?;
    let response = read_frame(&mut stream).map_err(|error| error.to_string())?;
    String::from_utf8(response).map_err(|_| "utf8".to_owned())
}

fn request_json(kind: &str, nonce: Option<String>) -> Result<String, String> {
    let (token, now, nonce) = match kind {
        "list" => ("token-1", 10_u64, 1_u8),
        "call" => (
            "token-1",
            10,
            nonce
                .as_deref()
                .unwrap_or("3")
                .parse::<u8>()
                .map_err(|_| "nonce".to_owned())?,
        ),
        "bad" => ("nope", 10, 1),
        "expired" => ("token-1", 500, 1),
        _ => return Err("kind".to_owned()),
    };
    let payload = if kind == "call" {
        call_payload()
    } else {
        list_payload()
    };
    Ok(json!({
        "app": "terminal",
        "tenant": "tenant-a",
        "inbound": "client-1",
        "token": token,
        "credential_version": 1,
        "outbound": "endpoint-a",
        "now_unix": now,
        "nonce": nonce,
        "expires_at_unix": 50,
        "policy_revision": 1,
        "payload": payload,
    })
    .to_string())
}

fn dispatch_frame(manager: &mut ConnectorManager, guard: &LaboratoryGuard, bytes: &[u8]) -> String {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return json!({"error":"protocol"}).to_string();
    };
    let Some(payload) = value.get("payload").and_then(Value::as_str) else {
        return json!({"error":"protocol"}).to_string();
    };
    if payload.len() > MAX_FRAME {
        return json!({"error":"protocol"}).to_string();
    }
    let nonce = value.get("nonce").and_then(Value::as_u64).unwrap_or(0);
    if nonce > u64::from(u8::MAX) {
        return json!({"error":"protocol"}).to_string();
    }
    let request = CallRequest {
        app: value.get("app").and_then(Value::as_str).unwrap_or(""),
        tenant: value.get("tenant").and_then(Value::as_str).unwrap_or(""),
        inbound: value.get("inbound").and_then(Value::as_str).unwrap_or(""),
        token: value.get("token").and_then(Value::as_str).unwrap_or(""),
        credential_version: value
            .get("credential_version")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        outbound: value.get("outbound").and_then(Value::as_str).unwrap_or(""),
        now_unix: value.get("now_unix").and_then(Value::as_u64).unwrap_or(0),
        payload: payload.as_bytes(),
        nonce: [u8::try_from(nonce).unwrap_or(0); 16],
        expires_at_unix: value
            .get("expires_at_unix")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        policy_revision: value
            .get("policy_revision")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    };
    match manager.dispatch(request, guard) {
        Ok(Dispatch::Discovery(_)) => json!({"result":"discovery"}).to_string(),
        Ok(Dispatch::InertAuthorized { tool, .. }) => {
            json!({"result":"inert","tool":tool}).to_string()
        }
        Err(error) => json!({"error": error_name(&error)}).to_string(),
    }
}

fn error_name(error: &McpError) -> &'static str {
    match error {
        McpError::InvalidName => "invalid-name",
        McpError::Collision => "collision",
        McpError::SharedBearer => "shared-bearer",
        McpError::Unknown => "unknown",
        McpError::CrossApplication => "cross-application",
        McpError::CrossTenant => "cross-tenant",
        McpError::CrossConnector => "cross-connector",
        McpError::Expired => "expired",
        McpError::Revoked => "revoked",
        McpError::Disabled => "disabled",
        McpError::Cancelled => "cancelled",
        McpError::Ceiling => "ceiling",
        McpError::Quota => "quota",
        McpError::Unapproved => "unapproved",
        McpError::Protocol => "protocol",
        McpError::Guard(Denial::Replay) => "replay",
        McpError::Guard(Denial::Revoked) => "revoked",
        McpError::Guard(Denial::Expired) => "expired",
        McpError::Guard(_) => "guard",
    }
}

fn laboratory() -> (ConnectorManager, LaboratoryGuard) {
    let manager = fixture_manager();
    let guard = LaboratoryGuard::memory();
    insert_grant(&guard, fixture_scope()).expect("fixture grant");
    (manager, guard)
}

fn fixture_manager() -> ConnectorManager {
    let mut manager = ConnectorManager::new();
    let ceiling = Ceiling {
        read: true,
        write: false,
        execute: true,
    };
    manager
        .register_inbound(RegisterInbound {
            app: "terminal".into(),
            tenant: "tenant-a".into(),
            id: "client-1".into(),
            token: "token-1".into(),
            expires_at_unix: 100,
            ceiling,
            quota: 8,
        })
        .expect("fixture inbound");
    manager
        .register_outbound("terminal", "tenant-a", "endpoint-a")
        .expect("fixture outbound");
    manager
        .advertise(
            "terminal",
            "tenant-a",
            "endpoint-a",
            "lookup",
            "read a record",
            true,
        )
        .expect("fixture tool");
    manager
        .approve("terminal", "tenant-a", "endpoint-a", "lookup")
        .expect("fixture approval");
    manager
}

fn fixture_scope() -> InvocationScope {
    scope_for_call(GrantParts {
        tenant: "tenant-a",
        inbound: "client-1",
        outbound: "endpoint-a",
        operation: "tools/call:lookup",
        arguments: &json!({}),
        expires_at_unix: 50,
        nonce: [3; 16],
        policy_revision: 1,
    })
    .expect("fixture scope")
}

fn list_payload() -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    })
    .to_string()
}

fn call_payload() -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            },
            "name": "lookup",
            "arguments": {}
        }
    })
    .to_string()
}

fn write_frame(stream: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn read_frame(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0_u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame",
        ));
    }
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body)?;
    Ok(body)
}
