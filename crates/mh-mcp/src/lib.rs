#![forbid(unsafe_code)]

//! Multi-MCP connector manager.
//!
//! Mini Horizon owns connector identity, ceilings, quotas and approval.
//! Protocol parsing and tool-call shaping stay in canonical `amf_core::mcp_gateway`.
//! Authorization of a shaped call stays in AMF `DurableGuard`.
//!
//! Discovery does not approve a tool. A tool call returned by the gateway is
//! inert until this manager checks the connector ceiling and the guard.
//! Nothing here executes a filesystem or shell operation.
//!
//! The registry can be snapshotted through AMF `KvStore`. A live engine is a
//! separate `ssdb` process reached by `SsdbKvStore`. This crate does not link
//! that engine. Raw bearer tokens are not written. Restart does not qualify
//! the engine, ZERO, or a remote executor.

mod persist;

use std::collections::{BTreeMap, BTreeSet};

use amf_contracts::{sha256_digest, Identifier, InvocationScope};
use amf_core::mcp_gateway::{
    McpGateway, McpGatewayOutcome, McpProtocolError, McpServerInfo, McpToolDescriptor,
};
use amf_guard::Denial;
use mh_amf::{grant_for, LaboratoryGuard};
use mh_session::Reconnect;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ceiling {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Ceiling {
    pub const fn none() -> Self {
        Self {
            read: false,
            write: false,
            execute: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum McpError {
    InvalidName,
    Collision,
    SharedBearer,
    Unknown,
    CrossApplication,
    CrossTenant,
    CrossConnector,
    Expired,
    Revoked,
    Disabled,
    Cancelled,
    Ceiling,
    Quota,
    Unapproved,
    Protocol,
    Guard(Denial),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Dispatch {
    /// Gateway response such as `tools/list`. Not an execution.
    Discovery(Value),
    /// Guard accepted the inert tool call. No side effect was run.
    InertAuthorized { tool: String, operation: String },
}

pub(crate) struct Inbound {
    pub(crate) app: String,
    pub(crate) tenant: String,
    pub(crate) bearer: String,
    pub(crate) credential_version: u64,
    pub(crate) expires_at_unix: u64,
    pub(crate) revoked: bool,
    pub(crate) enabled: bool,
    pub(crate) cancelled: bool,
    pub(crate) ceiling: Ceiling,
    pub(crate) quota: u32,
}

pub(crate) struct ToolMeta {
    pub(crate) description: String,
    pub(crate) read_only: bool,
}

pub(crate) struct Outbound {
    pub(crate) app: String,
    pub(crate) tenant: String,
    pub(crate) gateway: McpGateway,
    pub(crate) approved: BTreeSet<String>,
    pub(crate) schemas: BTreeMap<String, ToolMeta>,
    pub(crate) catalogue_revision: u64,
    pub(crate) enabled: bool,
    pub(crate) reconnect: Reconnect,
}

/// Many inbound clients and many outbound endpoints. There is no singleton.
pub struct ConnectorManager {
    pub(crate) inbounds: BTreeMap<(String, String, String), Inbound>,
    pub(crate) outbounds: BTreeMap<(String, String, String), Outbound>,
    pub(crate) bearers: BTreeSet<String>,
}

pub struct RegisterInbound {
    pub app: String,
    pub tenant: String,
    pub id: String,
    pub token: String,
    pub expires_at_unix: u64,
    pub ceiling: Ceiling,
    pub quota: u32,
}

pub struct CallRequest<'a> {
    pub app: &'a str,
    pub tenant: &'a str,
    pub inbound: &'a str,
    pub token: &'a str,
    pub credential_version: u64,
    pub outbound: &'a str,
    pub now_unix: u64,
    pub payload: &'a [u8],
    pub nonce: [u8; 16],
    pub expires_at_unix: u64,
    pub policy_revision: u64,
}

impl ConnectorManager {
    pub fn new() -> Self {
        Self {
            inbounds: BTreeMap::new(),
            outbounds: BTreeMap::new(),
            bearers: BTreeSet::new(),
        }
    }

    pub fn inbound_present(&self, app: &str, tenant: &str, id: &str) -> bool {
        key(app, tenant, id)
            .ok()
            .is_some_and(|id| self.inbounds.contains_key(&id))
    }

    pub fn outbound_present(&self, app: &str, tenant: &str, id: &str) -> bool {
        key(app, tenant, id)
            .ok()
            .is_some_and(|id| self.outbounds.contains_key(&id))
    }

    pub fn registry_empty(&self) -> bool {
        self.inbounds.is_empty() && self.outbounds.is_empty()
    }

    pub fn register_inbound(&mut self, reg: RegisterInbound) -> Result<(), McpError> {
        let key = key(&reg.app, &reg.tenant, &reg.id)?;
        if reg.token.is_empty() {
            return Err(McpError::Protocol);
        }
        let bearer = sha256_digest(reg.token.as_bytes());
        if self.bearers.contains(&bearer) {
            return Err(McpError::SharedBearer);
        }
        if self.inbounds.contains_key(&key) {
            return Err(McpError::Collision);
        }
        self.bearers.insert(bearer.clone());
        self.inbounds.insert(
            key,
            Inbound {
                app: reg.app,
                tenant: reg.tenant,
                bearer,
                credential_version: 1,
                expires_at_unix: reg.expires_at_unix,
                revoked: false,
                enabled: true,
                cancelled: false,
                ceiling: reg.ceiling,
                quota: reg.quota,
            },
        );
        Ok(())
    }

    /// Any conforming endpoint name. Nothing is hardcoded to a provider.
    pub fn register_outbound(&mut self, app: &str, tenant: &str, id: &str) -> Result<(), McpError> {
        let key = key(app, tenant, id)?;
        if self.outbounds.contains_key(&key) {
            return Err(McpError::Collision);
        }
        let gateway = McpGateway::new(
            McpServerInfo {
                name: "mh-mcp".into(),
                version: "0.1.0".into(),
            },
            [],
        )
        .map_err(|_| McpError::InvalidName)?;
        self.outbounds.insert(
            key,
            Outbound {
                app: app.to_owned(),
                tenant: tenant.to_owned(),
                gateway,
                approved: BTreeSet::new(),
                schemas: BTreeMap::new(),
                catalogue_revision: 1,
                enabled: true,
                reconnect: Reconnect::new(1_500),
            },
        );
        Ok(())
    }

    /// Advertisement only. The tool is not approved and not executable.
    pub fn advertise(
        &mut self,
        app: &str,
        tenant: &str,
        outbound: &str,
        name: &str,
        description: &str,
        read_only: bool,
    ) -> Result<u64, McpError> {
        let key = key(app, tenant, outbound)?;
        let endpoint = self.outbounds.get_mut(&key).ok_or(McpError::Unknown)?;
        let descriptor = McpToolDescriptor {
            name: name.to_owned(),
            description: description.to_owned(),
            input_schema: json!({"type": "object"}),
            read_only,
        };
        let meta = ToolMeta {
            description: description.to_owned(),
            read_only,
        };
        if let Some(previous) = endpoint.schemas.get(name) {
            endpoint
                .gateway
                .remove_tool(name)
                .map_err(|_| McpError::Protocol)?;
            if previous.description != meta.description || previous.read_only != meta.read_only {
                endpoint.approved.remove(name);
            }
        }
        endpoint
            .gateway
            .register_tool(descriptor)
            .map_err(|_| McpError::Protocol)?;
        endpoint.schemas.insert(name.to_owned(), meta);
        endpoint.catalogue_revision = endpoint.catalogue_revision.saturating_add(1);
        Ok(endpoint.catalogue_revision)
    }

    pub fn approve(
        &mut self,
        app: &str,
        tenant: &str,
        outbound: &str,
        tool: &str,
    ) -> Result<(), McpError> {
        let key = key(app, tenant, outbound)?;
        let endpoint = self.outbounds.get_mut(&key).ok_or(McpError::Unknown)?;
        if !endpoint.schemas.contains_key(tool) {
            return Err(McpError::Unknown);
        }
        endpoint.approved.insert(tool.to_owned());
        Ok(())
    }

    pub fn revoke_inbound(&mut self, app: &str, tenant: &str, id: &str) -> Result<(), McpError> {
        let inbound = self.inbound_mut(app, tenant, id)?;
        inbound.revoked = true;
        Ok(())
    }

    /// Compatibility session-version fence; does not change the bearer.
    /// Use rotate_inbound_bearer to actually replace a credential.
    pub fn rotate_inbound(&mut self, app: &str, tenant: &str, id: &str) -> Result<u64, McpError> {
        let inbound = self.inbound_mut(app, tenant, id)?;
        inbound.credential_version = inbound
            .credential_version
            .checked_add(1)
            .ok_or(McpError::Protocol)?;
        Ok(inbound.credential_version)
    }

    /// Replace one connector's bearer and fence its old credential version.
    /// Expiry, quota, ceiling, revocation and cancellation are unchanged.
    /// The caller must save the registry before relying on restart persistence.
    pub fn rotate_inbound_bearer(
        &mut self,
        app: &str,
        tenant: &str,
        id: &str,
        new_token: &str,
    ) -> Result<u64, McpError> {
        let key = key(app, tenant, id)?;
        if new_token.is_empty() {
            return Err(McpError::Protocol);
        }
        let bearer = sha256_digest(new_token.as_bytes());
        if self.bearers.contains(&bearer) {
            return Err(McpError::SharedBearer);
        }
        let inbound = self.inbounds.get_mut(&key).ok_or(McpError::Unknown)?;
        let version = inbound
            .credential_version
            .checked_add(1)
            .ok_or(McpError::Protocol)?;
        self.bearers.remove(&inbound.bearer);
        self.bearers.insert(bearer.clone());
        inbound.bearer = bearer;
        inbound.credential_version = version;
        Ok(version)
    }

    pub fn set_enabled(
        &mut self,
        app: &str,
        tenant: &str,
        outbound: &str,
        enabled: bool,
    ) -> Result<(), McpError> {
        let key = key(app, tenant, outbound)?;
        let endpoint = self.outbounds.get_mut(&key).ok_or(McpError::Unknown)?;
        endpoint.enabled = enabled;
        Ok(())
    }

    pub fn cancel_inbound(&mut self, app: &str, tenant: &str, id: &str) -> Result<(), McpError> {
        let inbound = self.inbound_mut(app, tenant, id)?;
        inbound.cancelled = true;
        Ok(())
    }

    pub fn note_disconnect(
        &mut self,
        app: &str,
        tenant: &str,
        outbound: &str,
    ) -> Result<u64, McpError> {
        let key = key(app, tenant, outbound)?;
        let endpoint = self.outbounds.get_mut(&key).ok_or(McpError::Unknown)?;
        Ok(endpoint.reconnect.next_delay_ms(0))
    }

    pub fn dispatch(
        &mut self,
        request: CallRequest<'_>,
        guard: &LaboratoryGuard,
    ) -> Result<Dispatch, McpError> {
        self.authenticate(&request)?;
        let out_key = key(request.app, request.tenant, request.outbound)?;
        let step = {
            let endpoint = self.outbounds.get(&out_key).ok_or(McpError::Unknown)?;
            if endpoint.app != request.app {
                return Err(McpError::CrossApplication);
            }
            if endpoint.tenant != request.tenant {
                return Err(McpError::CrossTenant);
            }
            if !endpoint.enabled {
                return Err(McpError::Disabled);
            }
            match endpoint
                .gateway
                .handle_stateless(request.payload)
                .map_err(map_protocol)?
            {
                McpGatewayOutcome::Response(value) => Step::Discover(value),
                McpGatewayOutcome::ToolCall(call) => {
                    if !endpoint.approved.contains(&call.tool_name) {
                        return Err(McpError::Unapproved);
                    }
                    let read_only = endpoint
                        .schemas
                        .get(&call.tool_name)
                        .ok_or(McpError::Unknown)?
                        .read_only;
                    Step::Invoke {
                        tool: call.tool_name,
                        operation: call.operation,
                        argument_digest: call.argument_digest,
                        read_only,
                    }
                }
                McpGatewayOutcome::NotificationAccepted
                | McpGatewayOutcome::SubscriptionListen { .. }
                | McpGatewayOutcome::Cancellation { .. } => return Err(McpError::Protocol),
            }
        };
        match step {
            Step::Discover(value) => {
                self.charge(&request)?;
                Ok(Dispatch::Discovery(value))
            }
            Step::Invoke {
                tool,
                operation,
                argument_digest,
                read_only,
            } => {
                let inbound = self
                    .inbounds
                    .get(&key(request.app, request.tenant, request.inbound)?)
                    .ok_or(McpError::Unknown)?;
                let ceiling = inbound.ceiling;
                if read_only && !ceiling.read || !read_only && !ceiling.execute {
                    return Err(McpError::Ceiling);
                }
                // Guard authorization consumes a one-time nonce. Exhausted
                // local quota must refuse before that durable side effect.
                if inbound.quota == 0 {
                    return Err(McpError::Quota);
                }
                let scope = InvocationScope {
                    tenant: Identifier::parse(request.tenant).map_err(|_| McpError::InvalidName)?,
                    caller: Identifier::parse(request.inbound)
                        .map_err(|_| McpError::InvalidName)?,
                    service: Identifier::parse(request.outbound)
                        .map_err(|_| McpError::InvalidName)?,
                    operation: Identifier::parse_operation(&operation)
                        .map_err(|_| McpError::InvalidName)?,
                    argument_digest,
                    expires_at_unix: request.expires_at_unix,
                    nonce: request.nonce,
                    policy_revision: request.policy_revision,
                };
                guard
                    .authorize(&scope, request.now_unix)
                    .map_err(McpError::Guard)?;
                self.charge(&request)?;
                Ok(Dispatch::InertAuthorized { tool, operation })
            }
        }
    }

    fn authenticate(&self, request: &CallRequest<'_>) -> Result<(), McpError> {
        let inbound = self
            .inbounds
            .get(&key(request.app, request.tenant, request.inbound)?)
            .ok_or(McpError::Unknown)?;
        if inbound.app != request.app {
            return Err(McpError::CrossApplication);
        }
        if inbound.tenant != request.tenant {
            return Err(McpError::CrossTenant);
        }
        let presented = sha256_digest(request.token.as_bytes());
        if presented != inbound.bearer {
            return Err(McpError::CrossConnector);
        }
        if request.credential_version != inbound.credential_version {
            return Err(McpError::CrossConnector);
        }
        if inbound.revoked {
            return Err(McpError::Revoked);
        }
        if !inbound.enabled {
            return Err(McpError::Disabled);
        }
        if inbound.cancelled {
            return Err(McpError::Cancelled);
        }
        if request.now_unix > inbound.expires_at_unix {
            return Err(McpError::Expired);
        }
        Ok(())
    }

    fn charge(&mut self, request: &CallRequest<'_>) -> Result<(), McpError> {
        let inbound = self.inbound_mut(request.app, request.tenant, request.inbound)?;
        if inbound.quota == 0 {
            return Err(McpError::Quota);
        }
        inbound.quota -= 1;
        Ok(())
    }

    fn inbound_mut(&mut self, app: &str, tenant: &str, id: &str) -> Result<&mut Inbound, McpError> {
        let key = key(app, tenant, id)?;
        self.inbounds.get_mut(&key).ok_or(McpError::Unknown)
    }
}

impl Default for ConnectorManager {
    fn default() -> Self {
        Self::new()
    }
}

enum Step {
    Discover(Value),
    Invoke {
        tool: String,
        operation: String,
        argument_digest: String,
        read_only: bool,
    },
}

fn key(app: &str, tenant: &str, id: &str) -> Result<(String, String, String), McpError> {
    for part in [app, tenant, id] {
        if mh_contracts::BoundedName::parse(part).is_err() {
            return Err(McpError::InvalidName);
        }
    }
    Ok((app.to_owned(), tenant.to_owned(), id.to_owned()))
}

fn map_protocol(err: McpProtocolError) -> McpError {
    let _ = err;
    McpError::Protocol
}

pub struct GrantParts<'a> {
    pub tenant: &'a str,
    pub inbound: &'a str,
    pub outbound: &'a str,
    pub operation: &'a str,
    pub arguments: &'a Value,
    pub expires_at_unix: u64,
    pub nonce: [u8; 16],
    pub policy_revision: u64,
}

/// Exposed so a test can build the same grant the guard expects.
pub fn scope_for_call(parts: GrantParts<'_>) -> Result<InvocationScope, McpError> {
    let digest = amf_core::json_wire::canonical_json_digest(parts.arguments)
        .map_err(|_| McpError::Protocol)?;
    Ok(InvocationScope {
        tenant: Identifier::parse(parts.tenant).map_err(|_| McpError::InvalidName)?,
        caller: Identifier::parse(parts.inbound).map_err(|_| McpError::InvalidName)?,
        service: Identifier::parse(parts.outbound).map_err(|_| McpError::InvalidName)?,
        operation: Identifier::parse_operation(parts.operation)
            .map_err(|_| McpError::InvalidName)?,
        argument_digest: digest,
        expires_at_unix: parts.expires_at_unix,
        nonce: parts.nonce,
        policy_revision: parts.policy_revision,
    })
}

pub fn insert_grant(guard: &LaboratoryGuard, scope: InvocationScope) -> Result<(), McpError> {
    guard
        .insert(&grant_for(scope))
        .map_err(|_| McpError::Protocol)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteBindError {
    /// A boolean claim is not an authenticated TLS handshake.
    /// Cleartext laboratory transport is not a substitute.
    AuthenticatedTlsRequired,
}

/// Remote MCP ingress is refused in this checkpoint.
pub const fn bind_remote_mcp(_claims_authenticated_tls: bool) -> Result<(), RemoteBindError> {
    Err(RemoteBindError::AuthenticatedTlsRequired)
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_storage::KvStore;

    fn manager() -> (ConnectorManager, LaboratoryGuard) {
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
                quota: 4,
            })
            .unwrap();
        manager
            .register_inbound(RegisterInbound {
                app: "terminal".into(),
                tenant: "tenant-a".into(),
                id: "client-2".into(),
                token: "token-2".into(),
                expires_at_unix: 100,
                ceiling,
                quota: 4,
            })
            .unwrap();
        manager
            .register_outbound("terminal", "tenant-a", "endpoint-a")
            .unwrap();
        manager
            .register_outbound("terminal", "tenant-a", "endpoint-b")
            .unwrap();
        (manager, LaboratoryGuard::memory())
    }

    fn list_payload() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }))
        .unwrap()
    }

    fn call_payload(name: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                },
                "name": name,
                "arguments": {}
            }
        }))
        .unwrap()
    }

    fn call<'a>(
        inbound: &'a str,
        token: &'a str,
        version: u64,
        outbound: &'a str,
        payload: &'a [u8],
        nonce: u8,
    ) -> CallRequest<'a> {
        CallRequest {
            app: "terminal",
            tenant: "tenant-a",
            inbound,
            token,
            credential_version: version,
            outbound,
            now_unix: 10,
            payload,
            nonce: [nonce; 16],
            expires_at_unix: 50,
            policy_revision: 1,
        }
    }

    #[test]
    fn two_clients_and_two_endpoints_do_not_share_authority() {
        let (mut manager, guard) = manager();
        assert_eq!(
            manager.register_inbound(RegisterInbound {
                app: "terminal".into(),
                tenant: "tenant-a".into(),
                id: "client-3".into(),
                token: "token-1".into(),
                expires_at_unix: 100,
                ceiling: Ceiling::none(),
                quota: 1,
            }),
            Err(McpError::SharedBearer)
        );
        manager
            .advertise(
                "terminal",
                "tenant-a",
                "endpoint-a",
                "lookup",
                "read a record",
                true,
            )
            .unwrap();
        manager
            .advertise(
                "terminal",
                "tenant-a",
                "endpoint-b",
                "lookup",
                "read a record",
                true,
            )
            .unwrap();
        let listed = list_payload();
        let discovery = manager
            .dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &listed, 1),
                &guard,
            )
            .unwrap();
        assert!(matches!(discovery, Dispatch::Discovery(_)));
        let payload = call_payload("lookup");
        assert_eq!(
            manager.dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &payload, 2),
                &guard
            ),
            Err(McpError::Unapproved)
        );
        manager
            .approve("terminal", "tenant-a", "endpoint-a", "lookup")
            .unwrap();
        let scope = scope_for_call(GrantParts {
            tenant: "tenant-a",
            inbound: "client-1",
            outbound: "endpoint-a",
            operation: "tools/call:lookup",
            arguments: &json!({}),
            expires_at_unix: 50,
            nonce: [3; 16],
            policy_revision: 1,
        })
        .unwrap();
        insert_grant(&guard, scope).unwrap();
        let allowed = manager
            .dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &payload, 3),
                &guard,
            )
            .unwrap();
        assert!(matches!(allowed, Dispatch::InertAuthorized { .. }));
        assert_eq!(
            manager.dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &payload, 3),
                &guard
            ),
            Err(McpError::Guard(Denial::Replay))
        );
        assert_eq!(
            manager.dispatch(
                call("client-2", "token-1", 1, "endpoint-b", &payload, 4),
                &guard
            ),
            Err(McpError::CrossConnector)
        );
        manager
            .approve("terminal", "tenant-a", "endpoint-b", "lookup")
            .unwrap();
        let other = scope_for_call(GrantParts {
            tenant: "tenant-a",
            inbound: "client-2",
            outbound: "endpoint-b",
            operation: "tools/call:lookup",
            arguments: &json!({}),
            expires_at_unix: 50,
            nonce: [5; 16],
            policy_revision: 1,
        })
        .unwrap();
        insert_grant(&guard, other).unwrap();
        assert!(manager
            .dispatch(
                call("client-2", "token-2", 1, "endpoint-b", &payload, 5),
                &guard
            )
            .is_ok());
    }

    #[test]
    fn unknown_endpoint_schema_change_and_revocation_stay_local() {
        let (mut manager, guard) = manager();
        manager
            .register_outbound("terminal", "tenant-a", "endpoint-c")
            .unwrap();
        manager
            .advertise(
                "terminal",
                "tenant-a",
                "endpoint-c",
                "lookup",
                "read a record",
                true,
            )
            .unwrap();
        manager
            .approve("terminal", "tenant-a", "endpoint-c", "lookup")
            .unwrap();
        let revision = manager
            .advertise(
                "terminal",
                "tenant-a",
                "endpoint-c",
                "lookup",
                "write a record",
                false,
            )
            .unwrap();
        assert!(revision > 1);
        let payload = call_payload("lookup");
        assert_eq!(
            manager.dispatch(
                call("client-1", "token-1", 1, "endpoint-c", &payload, 8),
                &guard
            ),
            Err(McpError::Unapproved)
        );
        manager
            .approve("terminal", "tenant-a", "endpoint-c", "lookup")
            .unwrap();
        manager
            .register_inbound(RegisterInbound {
                app: "terminal".into(),
                tenant: "tenant-a".into(),
                id: "reader".into(),
                token: "token-r".into(),
                expires_at_unix: 100,
                ceiling: Ceiling {
                    read: true,
                    write: false,
                    execute: false,
                },
                quota: 2,
            })
            .unwrap();
        assert_eq!(
            manager.dispatch(
                call("reader", "token-r", 1, "endpoint-c", &payload, 9),
                &guard
            ),
            Err(McpError::Ceiling)
        );
        manager
            .revoke_inbound("terminal", "tenant-a", "client-1")
            .unwrap();
        assert_eq!(
            manager.dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &list_payload(), 1),
                &guard
            ),
            Err(McpError::Revoked)
        );
        assert!(manager
            .dispatch(
                call("client-2", "token-2", 1, "endpoint-a", &list_payload(), 2),
                &guard
            )
            .is_ok());
        assert_eq!(
            manager
                .rotate_inbound("terminal", "tenant-a", "client-2")
                .unwrap(),
            2
        );
        assert_eq!(
            manager.dispatch(
                call("client-2", "token-2", 1, "endpoint-a", &list_payload(), 3),
                &guard
            ),
            Err(McpError::CrossConnector)
        );
        manager
            .cancel_inbound("terminal", "tenant-a", "client-2")
            .unwrap();
        assert_eq!(
            manager.dispatch(
                call("client-2", "token-2", 2, "endpoint-a", &list_payload(), 4),
                &guard
            ),
            Err(McpError::Cancelled)
        );
    }

    #[test]
    fn quota_disconnect_and_foreign_tenant_fail_closed() {
        let (mut manager, guard) = manager();
        let listed = list_payload();
        for nonce in 1..=4 {
            manager
                .dispatch(
                    call("client-1", "token-1", 1, "endpoint-a", &listed, nonce),
                    &guard,
                )
                .unwrap();
        }
        assert_eq!(
            manager.dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &listed, 9),
                &guard
            ),
            Err(McpError::Quota)
        );
        let first = manager
            .note_disconnect("terminal", "tenant-a", "endpoint-a")
            .unwrap();
        let second = manager
            .note_disconnect("terminal", "tenant-a", "endpoint-a")
            .unwrap();
        assert!(second > first);
        assert_eq!(
            manager.register_outbound("other", "tenant-b", "endpoint-a"),
            Ok(())
        );
        let mut foreign = call("client-1", "token-1", 1, "endpoint-a", &listed, 1);
        foreign.tenant = "tenant-b";
        foreign.app = "other";
        assert_eq!(manager.dispatch(foreign, &guard), Err(McpError::Unknown));
    }

    #[test]
    fn rejected_registration_does_not_reserve_a_bearer() {
        let mut manager = ConnectorManager::new();
        let registration = |app: &str, token: &str| RegisterInbound {
            app: app.into(),
            tenant: "tenant-a".into(),
            id: "client-1".into(),
            token: token.into(),
            expires_at_unix: 100,
            ceiling: Ceiling::none(),
            quota: 1,
        };
        assert_eq!(
            manager.register_inbound(registration("", "valid-token")),
            Err(McpError::InvalidName)
        );
        assert_eq!(
            manager.register_inbound(registration("terminal", "")),
            Err(McpError::Protocol)
        );
        assert!(manager
            .register_inbound(registration("terminal", "valid-token"))
            .is_ok());
    }

    #[test]
    fn bearer_rotation_rejects_old_secret_and_survives_snapshot() {
        let (mut manager, guard) = manager();
        assert_eq!(
            manager.rotate_inbound_bearer("terminal", "tenant-a", "client-1", "token-2"),
            Err(McpError::SharedBearer)
        );
        assert_eq!(
            manager.rotate_inbound_bearer("terminal", "tenant-a", "client-1", ""),
            Err(McpError::Protocol)
        );
        assert_eq!(
            manager.rotate_inbound_bearer("terminal", "tenant-a", "client-1", "replacement"),
            Ok(2)
        );
        let store = amf_storage::MemoryKvStore::default();
        manager.save_registry(&store).unwrap();
        let mut restored = ConnectorManager::load_registry(&store).unwrap();
        let listed = list_payload();
        for (token, version) in [("token-1", 2), ("replacement", 1)] {
            assert_eq!(
                restored.dispatch(
                    call("client-1", token, version, "endpoint-a", &listed, 1),
                    &guard,
                ),
                Err(McpError::CrossConnector)
            );
        }
        assert!(restored
            .dispatch(
                call("client-1", "replacement", 2, "endpoint-a", &listed, 2),
                &guard,
            )
            .is_ok());
        assert!(restored
            .dispatch(
                call("client-2", "token-2", 1, "endpoint-b", &listed, 3),
                &guard,
            )
            .is_ok());
        for (_, value) in store.scan_prefix("mh-mcp/").unwrap() {
            assert!(!value
                .windows(b"replacement".len())
                .any(|part| part == b"replacement"));
        }
    }

    #[test]
    fn exhausted_quota_does_not_consume_an_amf_nonce() {
        let (mut manager, guard) = manager();
        manager
            .advertise(
                "terminal",
                "tenant-a",
                "endpoint-a",
                "lookup",
                "read a record",
                true,
            )
            .unwrap();
        manager
            .approve("terminal", "tenant-a", "endpoint-a", "lookup")
            .unwrap();
        let listed = list_payload();
        for nonce in 1..=4 {
            manager
                .dispatch(
                    call("client-1", "token-1", 1, "endpoint-a", &listed, nonce),
                    &guard,
                )
                .unwrap();
        }
        let scope = || {
            scope_for_call(GrantParts {
                tenant: "tenant-a",
                inbound: "client-1",
                outbound: "endpoint-a",
                operation: "tools/call:lookup",
                arguments: &json!({}),
                expires_at_unix: 50,
                nonce: [9; 16],
                policy_revision: 1,
            })
            .unwrap()
        };
        insert_grant(&guard, scope()).unwrap();
        let payload = call_payload("lookup");
        assert_eq!(
            manager.dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &payload, 9),
                &guard,
            ),
            Err(McpError::Quota)
        );
        assert!(guard.authorize(&scope(), 10).is_ok());
    }

    #[test]
    fn remote_mcp_listener_is_not_the_laboratory_socket() {
        assert_eq!(
            bind_remote_mcp(false),
            Err(RemoteBindError::AuthenticatedTlsRequired)
        );
        assert_eq!(
            bind_remote_mcp(true),
            Err(RemoteBindError::AuthenticatedTlsRequired)
        );
    }

    #[test]
    fn registry_snapshot_keeps_digest_quota_and_approval() {
        let (mut manager, guard) = manager();
        manager
            .advertise(
                "terminal",
                "tenant-a",
                "endpoint-a",
                "lookup",
                "read a record",
                true,
            )
            .unwrap();
        manager
            .approve("terminal", "tenant-a", "endpoint-a", "lookup")
            .unwrap();
        manager
            .dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &list_payload(), 1),
                &guard,
            )
            .unwrap();
        manager
            .note_disconnect("terminal", "tenant-a", "endpoint-a")
            .unwrap();
        manager
            .revoke_inbound("terminal", "tenant-a", "client-2")
            .unwrap();
        let store = amf_storage::MemoryKvStore::default();
        manager.save_registry(&store).unwrap();
        let dumped = store.scan_prefix("mh-mcp/").unwrap();
        assert!(!dumped.is_empty());
        for (_, value) in &dumped {
            assert!(!value
                .windows(b"token-1".len())
                .any(|part| part == b"token-1"));
            assert!(!value
                .windows(b"token-2".len())
                .any(|part| part == b"token-2"));
        }
        let mut restored = ConnectorManager::load_registry(&store).unwrap();
        let payload = call_payload("lookup");
        let scope = scope_for_call(GrantParts {
            tenant: "tenant-a",
            inbound: "client-1",
            outbound: "endpoint-a",
            operation: "tools/call:lookup",
            arguments: &json!({}),
            expires_at_unix: 50,
            nonce: [4; 16],
            policy_revision: 1,
        })
        .unwrap();
        insert_grant(&guard, scope).unwrap();
        assert!(matches!(
            restored
                .dispatch(
                    call("client-1", "token-1", 1, "endpoint-a", &payload, 4),
                    &guard
                )
                .unwrap(),
            Dispatch::InertAuthorized { .. }
        ));
        for nonce in 5..=6 {
            restored
                .dispatch(
                    call(
                        "client-1",
                        "token-1",
                        1,
                        "endpoint-a",
                        &list_payload(),
                        nonce,
                    ),
                    &guard,
                )
                .unwrap();
        }
        assert_eq!(
            restored.dispatch(
                call("client-1", "token-1", 1, "endpoint-a", &list_payload(), 8),
                &guard
            ),
            Err(McpError::Quota)
        );
        assert_eq!(
            restored.dispatch(
                call("client-2", "token-2", 1, "endpoint-b", &list_payload(), 1),
                &guard
            ),
            Err(McpError::Revoked)
        );
        let again = restored
            .note_disconnect("terminal", "tenant-a", "endpoint-a")
            .unwrap();
        let mut fresh = ConnectorManager::new();
        fresh
            .register_outbound("terminal", "tenant-a", "endpoint-a")
            .unwrap();
        let first = fresh
            .note_disconnect("terminal", "tenant-a", "endpoint-a")
            .unwrap();
        assert!(again > first);
        restored
            .set_enabled("terminal", "tenant-a", "endpoint-b", false)
            .unwrap();
        drop(restored);
        let emptied = {
            let mut gone = manager;
            gone.outbounds.clear();
            gone.inbounds.clear();
            gone.bearers.clear();
            gone
        };
        emptied.save_registry(&store).unwrap();
        let empty = ConnectorManager::load_registry(&store).unwrap();
        assert!(empty.inbounds.is_empty());
        assert!(empty.outbounds.is_empty());
    }
}
