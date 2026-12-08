//! Bounded local stdio discovery for independently provisioned MCP endpoints.
//! This owns no process launcher, URL resolver, credentials, or effect path.
//! A trusted embedding supplies an already connected local byte stream.
use std::{
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use amf_core::json_wire::parse_strict_json;
use amf_core::mcp_gateway::{
    McpToolDescriptor, MAX_MCP_MESSAGE_BYTES, MAX_MCP_TOOLS, MCP_PROTOCOL_VERSION,
};
use mh_contracts::BoundedName;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::{
    mcp_connectors::{ConnectorDirectory, ConnectorKey, Direction, Error, Session},
    mcp_gateway::{ConnectorCatalogue, GatewayError},
};

#[derive(Debug, PartialEq, Eq)]
pub enum LocalDiscoveryError {
    Lifecycle(Error),
    WrongEndpoint,
    AuthorityUnavailable,
    InvalidDeadline,
    Timeout,
    Transport,
    Protocol,
    ResourceLimit,
    Catalogue(GatewayError),
}

pub struct ProvisionedLocalEndpoint<S> {
    key: ConnectorKey,
    session: Session,
    credential_version: u64,
    endpoint_ref: BoundedName,
    stream: S,
}

impl<S> ProvisionedLocalEndpoint<S> {
    /// Trusted application adapter only. This binds a pre-opened local stream
    /// to provisioned endpoint custody; it does not authenticate the peer.
    pub fn new(
        key: ConnectorKey,
        session: Session,
        credential_version: u64,
        endpoint_ref: BoundedName,
        stream: S,
    ) -> Self {
        Self {
            key,
            session,
            credential_version,
            endpoint_ref,
            stream,
        }
    }
}

fn now() -> Result<u64, LocalDiscoveryError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| LocalDiscoveryError::AuthorityUnavailable)
}

fn check<S>(
    directory: &ConnectorDirectory,
    endpoint: &ProvisionedLocalEndpoint<S>,
    time: u64,
) -> Result<(), LocalDiscoveryError> {
    directory
        .check_authenticated_session(
            &endpoint.key,
            &endpoint.session,
            endpoint.credential_version,
            time,
        )
        .map_err(LocalDiscoveryError::Lifecycle)?;
    match directory
        .direction(&endpoint.key)
        .map_err(LocalDiscoveryError::Lifecycle)?
    {
        Direction::Outbound { endpoint_ref } if endpoint_ref == &endpoint.endpoint_ref => Ok(()),
        _ => Err(LocalDiscoveryError::WrongEndpoint),
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    id: u64,
    method: &'static str,
) -> Result<Value, LocalDiscoveryError> {
    let request = json!({
        "jsonrpc": "2.0", "id": id, "method": method,
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {}
        }}
    });
    let mut bytes = serde_json::to_vec(&request).map_err(|_| LocalDiscoveryError::Protocol)?;
    bytes.push(b'\n');
    stream
        .get_mut()
        .write_all(&bytes)
        .await
        .map_err(|_| LocalDiscoveryError::Transport)?;
    stream
        .get_mut()
        .flush()
        .await
        .map_err(|_| LocalDiscoveryError::Transport)?;

    let mut response = Vec::new();
    loop {
        let available = stream
            .fill_buf()
            .await
            .map_err(|_| LocalDiscoveryError::Transport)?;
        if available.is_empty() {
            return Err(LocalDiscoveryError::Transport);
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |i| i);
        if take > MAX_MCP_MESSAGE_BYTES.saturating_sub(response.len()) {
            return Err(LocalDiscoveryError::ResourceLimit);
        }
        response.extend_from_slice(&available[..take]);
        stream.consume(take + usize::from(newline.is_some()));
        if newline.is_some() {
            break;
        }
    }
    let value = parse_strict_json(&response).map_err(|_| LocalDiscoveryError::Protocol)?;
    if value.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || value.get("id").and_then(Value::as_u64) != Some(id)
        || value.get("error").is_some()
    {
        return Err(LocalDiscoveryError::Protocol);
    }
    let result = value
        .get("result")
        .filter(|r| r.is_object())
        .ok_or(LocalDiscoveryError::Protocol)?;
    if result.get("resultType").and_then(Value::as_str) != Some("complete") {
        return Err(LocalDiscoveryError::Protocol);
    }
    Ok(result.clone())
}

async fn discover<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
) -> Result<Vec<McpToolDescriptor>, LocalDiscoveryError> {
    let mut stream = BufReader::with_capacity(4096, stream);
    let discovery = exchange(&mut stream, 1, "server/discover").await?;
    if !discovery
        .get("supportedVersions")
        .and_then(Value::as_array)
        .is_some_and(|v| v.iter().any(|x| x.as_str() == Some(MCP_PROTOCOL_VERSION)))
        || !discovery
            .get("capabilities")
            .and_then(|c| c.get("tools"))
            .is_some_and(Value::is_object)
    {
        return Err(LocalDiscoveryError::Protocol);
    }
    let listed = exchange(&mut stream, 2, "tools/list").await?;
    if listed.get("nextCursor").is_some_and(|v| !v.is_null()) {
        return Err(LocalDiscoveryError::Protocol);
    }
    let tools = listed
        .get("tools")
        .and_then(Value::as_array)
        .ok_or(LocalDiscoveryError::Protocol)?;
    if tools.len() > MAX_MCP_TOOLS {
        return Err(LocalDiscoveryError::ResourceLimit);
    }
    tools
        .iter()
        .map(|tool| {
            Ok(McpToolDescriptor {
                name: tool
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or(LocalDiscoveryError::Protocol)?
                    .into(),
                description: tool
                    .get("description")
                    .and_then(Value::as_str)
                    .ok_or(LocalDiscoveryError::Protocol)?
                    .into(),
                input_schema: tool
                    .get("inputSchema")
                    .cloned()
                    .ok_or(LocalDiscoveryError::Protocol)?,
                // A remote readOnlyHint is not trusted owner effect classification.
                read_only: false,
            })
        })
        .collect()
}

/// Discover and stage one complete catalogue using canonical AMF descriptor
/// validation. No approval, execution, credential issuance, or network bind.
/// The stream is consumed (and closed on timeout or error); never retry an
/// uncertain effect. The directory mutex is not held during async I/O.
pub async fn discover_and_stage<S: AsyncRead + AsyncWrite + Unpin>(
    directory: &Mutex<ConnectorDirectory>,
    endpoint: ProvisionedLocalEndpoint<S>,
    revision: u64,
    deadline: Duration,
) -> Result<ConnectorCatalogue, LocalDiscoveryError> {
    if deadline.is_zero() || deadline > Duration::from_secs(30) || revision == 0 {
        return Err(LocalDiscoveryError::InvalidDeadline);
    }
    {
        let state = directory
            .lock()
            .map_err(|_| LocalDiscoveryError::AuthorityUnavailable)?;
        check(&state, &endpoint, now()?)?;
    }
    let ProvisionedLocalEndpoint {
        key,
        session,
        credential_version,
        endpoint_ref,
        stream,
    } = endpoint;
    let discovery = tokio::time::timeout(deadline, discover(stream))
        .await
        .map_err(|_| LocalDiscoveryError::Timeout)
        .and_then(|result| result);
    let binding = ProvisionedLocalEndpoint {
        key,
        session,
        credential_version,
        endpoint_ref,
        stream: (),
    };
    let mut state = directory
        .lock()
        .map_err(|_| LocalDiscoveryError::AuthorityUnavailable)?;
    let time = now()?;
    check(&state, &binding, time)?;
    let descriptors = match discovery {
        Ok(descriptors) => descriptors,
        Err(error) => {
            state
                .transport_failed(&binding.key, &binding.session, time)
                .map_err(LocalDiscoveryError::Lifecycle)?;
            return Err(error);
        }
    };
    ConnectorCatalogue::stage(
        &mut state,
        &binding.key,
        &binding.session,
        time,
        revision,
        descriptors,
    )
    .map_err(LocalDiscoveryError::Catalogue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_core::mcp_gateway::{McpGateway, McpGatewayOutcome, McpServerInfo};
    use tokio::io::duplex;

    fn provision() -> (
        Mutex<ConnectorDirectory>,
        ConnectorKey,
        Session,
        BoundedName,
    ) {
        let mut directory = ConnectorDirectory::new(8).unwrap();
        let key = ConnectorKey::parse("app", "tenant", "endpoint").unwrap();
        let reference = BoundedName::parse("local-provider").unwrap();
        let now = now().unwrap();
        directory
            .register(
                key.clone(),
                Direction::Outbound {
                    endpoint_ref: reference.clone(),
                },
                1,
                now + 120,
                1,
                now,
            )
            .unwrap();
        let session = directory.open_session(&key, 1, now + 120, now).unwrap();
        (Mutex::new(directory), key, session, reference)
    }

    #[tokio::test]
    async fn canonical_local_discovery_stages_but_never_approves() {
        let (directory, key, session, endpoint_ref) = provision();
        let (client, server) = duplex(4096);
        let gateway = McpGateway::new(
            McpServerInfo {
                name: "fixture".into(),
                version: "1".into(),
            },
            [McpToolDescriptor {
                name: "inspect".into(),
                description: "fixture".into(),
                input_schema: json!({"type":"object","properties":{},"additionalProperties":false}),
                read_only: true,
            }],
        )
        .unwrap();
        let serve = async {
            let mut server = BufReader::new(server);
            for _ in 0..2 {
                let mut request = Vec::new();
                server.read_until(b'\n', &mut request).await.unwrap();
                let McpGatewayOutcome::Response(response) =
                    gateway.handle_stateless(&request).unwrap()
                else {
                    panic!("expected canonical response");
                };
                let mut bytes = serde_json::to_vec(&response).unwrap();
                bytes.push(b'\n');
                server.get_mut().write_all(&bytes).await.unwrap();
                server.get_mut().flush().await.unwrap();
            }
        };
        let staged = discover_and_stage(
            &directory,
            ProvisionedLocalEndpoint::new(key.clone(), session.clone(), 1, endpoint_ref, client),
            1,
            Duration::from_secs(2),
        );
        let (result, ()) = tokio::join!(staged, serve);
        let catalogue = result.unwrap();
        let offer = catalogue.descriptor_offer("inspect").unwrap();
        assert_eq!(
            directory.lock().unwrap().descriptor_is_approved(
                &key,
                &session,
                now().unwrap(),
                1,
                "inspect",
                offer.descriptor_digest,
            ),
            Err(Error::NotApproved)
        );
    }

    #[tokio::test]
    async fn wrong_endpoint_and_stalled_stream_fail_closed() {
        let (directory, key, session, endpoint_ref) = provision();
        let (client, _server) = duplex(4096);
        let result = discover_and_stage(
            &directory,
            ProvisionedLocalEndpoint::new(
                key.clone(),
                session.clone(),
                1,
                BoundedName::parse("wrong").unwrap(),
                client,
            ),
            1,
            Duration::from_secs(1),
        )
        .await;
        assert!(matches!(result, Err(LocalDiscoveryError::WrongEndpoint)));
        let before_timeout = now().unwrap();
        let (client, _server) = duplex(4096);
        let result = discover_and_stage(
            &directory,
            ProvisionedLocalEndpoint::new(key.clone(), session.clone(), 1, endpoint_ref, client),
            1,
            Duration::from_millis(10),
        )
        .await;
        assert!(matches!(result, Err(LocalDiscoveryError::Timeout)));
        let mut state = directory.lock().unwrap();
        assert_eq!(
            state.check_session(&key, &session, before_timeout),
            Err(Error::Stale)
        );
        assert!(matches!(
            state.open_session(&key, 1, before_timeout + 30, before_timeout),
            Err(Error::Backoff)
        ));
    }
}
