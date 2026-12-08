//! Connector snapshot through an AMF `KvStore`.
//!
//! Rows live in whatever table the caller opened. The SSDB engine is not
//! linked. Bearer tokens are stored only as the digest already kept in
//! memory. A batch larger than AMF's 16-mutation limit is split, so one
//! snapshot is not a crash-atomic multi-batch commit. A process kill after
//! a completed snapshot is a separate probe and is not an engine qualification.

use std::collections::{BTreeMap, BTreeSet};

use amf_core::mcp_gateway::{McpGateway, McpServerInfo, McpToolDescriptor};
use amf_storage::{KvStore, Mutation, StoreError};
use mh_session::Reconnect;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{Ceiling, ConnectorManager, Inbound, McpError, Outbound, ToolMeta};

const PREFIX: &str = "mh-mcp/";
const IN_PREFIX: &str = "mh-mcp/in/";
const OUT_PREFIX: &str = "mh-mcp/out/";
const BATCH: usize = 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredInbound {
    version: u8,
    app: String,
    tenant: String,
    id: String,
    bearer: String,
    credential_version: u64,
    expires_at_unix: u64,
    revoked: bool,
    enabled: bool,
    cancelled: bool,
    read: bool,
    write: bool,
    execute: bool,
    quota: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTool {
    name: String,
    description: String,
    read_only: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOutbound {
    version: u8,
    app: String,
    tenant: String,
    id: String,
    approved: BTreeSet<String>,
    tools: Vec<StoredTool>,
    catalogue_revision: u64,
    enabled: bool,
    reconnect_attempt: u32,
    reconnect_cap_ms: u64,
}

impl ConnectorManager {
    pub fn save_registry(&self, store: &dyn KvStore) -> Result<(), McpError> {
        let existing = store.scan_prefix(PREFIX).map_err(store_err)?;
        let mut desired = BTreeMap::new();
        for ((app, tenant, id), inbound) in &self.inbounds {
            let key = inbound_key(app, tenant, id);
            desired.insert(key, encode_inbound(app, tenant, id, inbound)?);
        }
        for ((app, tenant, id), outbound) in &self.outbounds {
            let key = outbound_key(app, tenant, id);
            desired.insert(key, encode_outbound(app, tenant, id, outbound)?);
        }
        let mut owned = Vec::new();
        for (key, _) in existing {
            if !key.starts_with(IN_PREFIX) && !key.starts_with(OUT_PREFIX) {
                return Err(McpError::Protocol);
            }
            if !desired.contains_key(&key) {
                owned.push((key, None));
            }
        }
        for (key, value) in desired {
            owned.push((key, Some(value)));
        }
        for chunk in owned.chunks(BATCH) {
            let mutations = chunk
                .iter()
                .map(|(key, value)| match value {
                    Some(bytes) => Mutation::Put {
                        key: key.as_str(),
                        value: bytes.as_slice(),
                    },
                    None => Mutation::Delete { key: key.as_str() },
                })
                .collect::<Vec<_>>();
            store.apply(&mutations).map_err(store_err)?;
        }
        Ok(())
    }

    pub fn load_registry(store: &dyn KvStore) -> Result<Self, McpError> {
        let rows = store.scan_prefix(PREFIX).map_err(store_err)?;
        let mut manager = ConnectorManager::new();
        for (key, value) in rows {
            if let Some(rest) = key.strip_prefix(IN_PREFIX) {
                let record: StoredInbound =
                    serde_json::from_slice(&value).map_err(|_| McpError::Protocol)?;
                if record.version != 1 || format_id(&record.app, &record.tenant, &record.id) != rest
                {
                    return Err(McpError::Protocol);
                }
                manager.restore_inbound(record)?;
            } else if let Some(rest) = key.strip_prefix(OUT_PREFIX) {
                let record: StoredOutbound =
                    serde_json::from_slice(&value).map_err(|_| McpError::Protocol)?;
                if record.version != 1 || format_id(&record.app, &record.tenant, &record.id) != rest
                {
                    return Err(McpError::Protocol);
                }
                manager.restore_outbound(record)?;
            } else {
                return Err(McpError::Protocol);
            }
        }
        Ok(manager)
    }

    fn restore_inbound(&mut self, record: StoredInbound) -> Result<(), McpError> {
        let id = crate::key(&record.app, &record.tenant, &record.id)?;
        if record.bearer.is_empty() || record.credential_version == 0 {
            return Err(McpError::Protocol);
        }
        if !self.bearers.insert(record.bearer.clone()) {
            return Err(McpError::SharedBearer);
        }
        if self.inbounds.contains_key(&id) {
            return Err(McpError::Collision);
        }
        self.inbounds.insert(
            id,
            Inbound {
                app: record.app,
                tenant: record.tenant,
                bearer: record.bearer,
                credential_version: record.credential_version,
                expires_at_unix: record.expires_at_unix,
                revoked: record.revoked,
                enabled: record.enabled,
                cancelled: record.cancelled,
                ceiling: Ceiling {
                    read: record.read,
                    write: record.write,
                    execute: record.execute,
                },
                quota: record.quota,
            },
        );
        Ok(())
    }

    fn restore_outbound(&mut self, record: StoredOutbound) -> Result<(), McpError> {
        let id = crate::key(&record.app, &record.tenant, &record.id)?;
        if self.outbounds.contains_key(&id) || record.catalogue_revision == 0 {
            return Err(McpError::Protocol);
        }
        let gateway = McpGateway::new(
            McpServerInfo {
                name: "mh-mcp".into(),
                version: "0.1.0".into(),
            },
            [],
        )
        .map_err(|_| McpError::Protocol)?;
        let mut schemas = BTreeMap::new();
        for tool in record.tools {
            if schemas.contains_key(&tool.name) {
                return Err(McpError::Protocol);
            }
            gateway
                .register_tool(McpToolDescriptor {
                    name: tool.name.clone(),
                    description: tool.description.clone(),
                    input_schema: json!({"type": "object"}),
                    read_only: tool.read_only,
                })
                .map_err(|_| McpError::Protocol)?;
            schemas.insert(
                tool.name,
                ToolMeta {
                    description: tool.description,
                    read_only: tool.read_only,
                },
            );
        }
        for name in &record.approved {
            if !schemas.contains_key(name) {
                return Err(McpError::Protocol);
            }
        }
        self.outbounds.insert(
            id,
            Outbound {
                app: record.app,
                tenant: record.tenant,
                gateway,
                approved: record.approved,
                schemas,
                catalogue_revision: record.catalogue_revision,
                enabled: record.enabled,
                reconnect: Reconnect::with_attempt(
                    record.reconnect_cap_ms,
                    record.reconnect_attempt,
                ),
            },
        );
        Ok(())
    }
}

fn encode_inbound(
    app: &str,
    tenant: &str,
    id: &str,
    inbound: &Inbound,
) -> Result<Vec<u8>, McpError> {
    serde_json::to_vec(&StoredInbound {
        version: 1,
        app: app.to_owned(),
        tenant: tenant.to_owned(),
        id: id.to_owned(),
        bearer: inbound.bearer.clone(),
        credential_version: inbound.credential_version,
        expires_at_unix: inbound.expires_at_unix,
        revoked: inbound.revoked,
        enabled: inbound.enabled,
        cancelled: inbound.cancelled,
        read: inbound.ceiling.read,
        write: inbound.ceiling.write,
        execute: inbound.ceiling.execute,
        quota: inbound.quota,
    })
    .map_err(|_| McpError::Protocol)
}

fn encode_outbound(
    app: &str,
    tenant: &str,
    id: &str,
    outbound: &Outbound,
) -> Result<Vec<u8>, McpError> {
    let tools = outbound
        .schemas
        .iter()
        .map(|(name, meta)| StoredTool {
            name: name.clone(),
            description: meta.description.clone(),
            read_only: meta.read_only,
        })
        .collect();
    serde_json::to_vec(&StoredOutbound {
        version: 1,
        app: app.to_owned(),
        tenant: tenant.to_owned(),
        id: id.to_owned(),
        approved: outbound.approved.clone(),
        tools,
        catalogue_revision: outbound.catalogue_revision,
        enabled: outbound.enabled,
        reconnect_attempt: outbound.reconnect.attempt(),
        reconnect_cap_ms: outbound.reconnect.cap_ms(),
    })
    .map_err(|_| McpError::Protocol)
}

fn inbound_key(app: &str, tenant: &str, id: &str) -> String {
    format!("{IN_PREFIX}{}", format_id(app, tenant, id))
}

fn outbound_key(app: &str, tenant: &str, id: &str) -> String {
    format!("{OUT_PREFIX}{}", format_id(app, tenant, id))
}

fn format_id(app: &str, tenant: &str, id: &str) -> String {
    format!("{app}|{tenant}|{id}")
}

fn store_err(err: StoreError) -> McpError {
    let _ = err;
    McpError::Protocol
}
