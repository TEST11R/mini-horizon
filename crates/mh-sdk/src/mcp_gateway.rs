//! Laboratory adapter to the canonical AMF MCP gateway.
//!
//! A prepared tool call is inert. The trusted embedding must authenticate the
//! client, enforce application policy and execute only through AMF's guarded
//! dispatcher. This module opens no sockets, issues no credentials and does not
//! implement a second MCP parser, Guard or remote execution path.

use amf_core::json_wire::canonical_json_digest;
use amf_core::mcp_gateway::{
    McpGateway, McpGatewayOutcome, McpProtocolError, McpServerInfo, McpToolCall, McpToolDescriptor,
};
use mh_contracts::BoundedName;
use serde_json::Value;

use crate::mcp_connectors::{
    ConnectorDirectory, ConnectorKey, Error, Session, ToolOffer, MAX_TOOLS,
};

#[derive(Debug, PartialEq, Eq)]
pub enum GatewayError {
    Lifecycle(Error),
    Protocol(McpProtocolError),
    Descriptor,
    Unsupported,
}

impl From<Error> for GatewayError {
    fn from(error: Error) -> Self {
        Self::Lifecycle(error)
    }
}

impl From<McpProtocolError> for GatewayError {
    fn from(error: McpProtocolError) -> Self {
        Self::Protocol(error)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Prepared {
    Response(Value),
    /// Inert request, not an authorization decision.
    ToolCall(Box<PreparedCall>),
}

/// An inert, immutable protocol call bound to its originating session and
/// catalogue revision. Not a lease, grant, or capability to execute.
#[derive(Debug, PartialEq, Eq)]
pub struct PreparedCall {
    key: ConnectorKey,
    session: Session,
    revision: u64,
    consent_epoch: u64,
    call: McpToolCall,
}

pub struct ConnectorCatalogue {
    key: ConnectorKey,
    revision: u64,
    descriptors: Vec<(McpToolDescriptor, ToolOffer)>,
}

fn server_info() -> McpServerInfo {
    McpServerInfo {
        name: "mini-horizon".into(),
        version: env!("CARGO_PKG_VERSION").into(),
    }
}

fn offer(descriptor: &McpToolDescriptor) -> Result<ToolOffer, GatewayError> {
    let value = serde_json::to_value(descriptor).map_err(|_| GatewayError::Descriptor)?;
    let digest = canonical_json_digest(&value).map_err(|_| GatewayError::Descriptor)?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GatewayError::Descriptor);
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16)
            .map_err(|_| GatewayError::Descriptor)?;
    }
    Ok(ToolOffer {
        name: BoundedName::parse(&descriptor.name).map_err(|_| GatewayError::Descriptor)?,
        descriptor_digest: bytes,
    })
}

impl ConnectorCatalogue {
    /// Validate exact AMF descriptors before atomically staging a revision.
    /// The embedding adapter supplies the discovered descriptors; staging does
    /// not register them in a public gateway or authorize them for execution.
    pub fn stage(
        directory: &mut ConnectorDirectory,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
        revision: u64,
        descriptors: Vec<McpToolDescriptor>,
    ) -> Result<Self, GatewayError> {
        directory.check_session(key, session, now)?;
        if descriptors.len() > MAX_TOOLS {
            return Err(Error::Capacity.into());
        }
        McpGateway::new(server_info(), descriptors.iter().cloned())?;
        let descriptors = descriptors
            .into_iter()
            .map(|descriptor| {
                let offer = offer(&descriptor)?;
                Ok((descriptor, offer))
            })
            .collect::<Result<Vec<_>, GatewayError>>()?;
        let offers: Vec<_> = descriptors.iter().map(|(_, offer)| offer.clone()).collect();
        directory.stage_catalogue(key, session, now, revision, &offers)?;
        Ok(Self {
            key: key.clone(),
            revision,
            descriptors,
        })
    }

    /// Return the reviewed descriptor digest for trusted application policy.
    /// The caller must separately obtain approval before calling the directory.
    pub fn descriptor_offer(&self, tool: &str) -> Option<&ToolOffer> {
        self.descriptors
            .iter()
            .find(|(_, offer)| offer.name.as_str() == tool)
            .map(|(_, offer)| offer)
    }

    /// Build a stateless AMF protocol view containing only this connector's
    /// currently approved descriptors. No global tenant catalogue is used.
    /// Subscriptions and cancellation require the persistent transport layer
    /// and are deliberately not implemented by this short-lived adapter.
    pub fn prepare(
        &self,
        directory: &ConnectorDirectory,
        session: &Session,
        now: u64,
        payload: &[u8],
    ) -> Result<Prepared, GatewayError> {
        directory.check_catalogue(&self.key, session, now, self.revision)?;
        let mut approved = Vec::new();
        for (descriptor, offer) in &self.descriptors {
            match directory.descriptor_is_approved(
                &self.key,
                session,
                now,
                self.revision,
                offer.name.as_str(),
                offer.descriptor_digest,
            ) {
                Ok(()) => approved.push(descriptor.clone()),
                Err(Error::NotApproved) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let gateway = McpGateway::new(server_info(), approved)?;
        match gateway.handle_stateless(payload)? {
            McpGatewayOutcome::Response(response) => Ok(Prepared::Response(response)),
            McpGatewayOutcome::ToolCall(call) => Ok(Prepared::ToolCall(Box::new(PreparedCall {
                key: self.key.clone(),
                session: session.clone(),
                revision: self.revision,
                consent_epoch: directory.consent_epoch(&self.key, session, now, self.revision)?,
                call,
            }))),
            _ => Err(GatewayError::Unsupported),
        }
    }

    /// Recheck lifecycle and catalogue consent just before passing an inert
    /// call to AMF Guard. This is not a substitute for exact dispatch policy.
    pub fn recheck<'a>(
        &self,
        directory: &ConnectorDirectory,
        session: &Session,
        now: u64,
        prepared: &'a PreparedCall,
    ) -> Result<&'a McpToolCall, GatewayError> {
        if prepared.key != self.key
            || prepared.revision != self.revision
            || &prepared.session != session
        {
            return Err(Error::Stale.into());
        }
        // Both handles must belong to this directory, even when their
        // numeric IDs and credential versions happen to match.
        directory.check_session(&self.key, &prepared.session, now)?;
        if directory.consent_epoch(&self.key, session, now, self.revision)?
            != prepared.consent_epoch
        {
            return Err(Error::Stale.into());
        }
        let offer = self
            .descriptor_offer(&prepared.call.tool_name)
            .ok_or(GatewayError::Descriptor)?;
        directory.descriptor_is_approved(
            &self.key,
            session,
            now,
            self.revision,
            offer.name.as_str(),
            offer.descriptor_digest,
        )?;
        Ok(&prepared.call)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_connectors::Direction;
    use amf_core::mcp_gateway::MCP_PROTOCOL_VERSION;
    use serde_json::json;

    fn descriptor(name: &str) -> McpToolDescriptor {
        McpToolDescriptor {
            name: name.into(),
            description: "test descriptor, no execution".into(),
            input_schema: json!({"type":"object","properties":{},"additionalProperties":false}),
            read_only: true,
        }
    }

    fn request(method: &str, tool: Option<&str>) -> Vec<u8> {
        let mut params = json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        });
        if let Some(tool) = tool {
            params["name"] = json!(tool);
            params["arguments"] = json!({});
        }
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
            .unwrap()
    }

    fn add(directory: &mut ConnectorDirectory, id: &str) -> (ConnectorKey, Session) {
        let key = ConnectorKey::parse("app", "tenant", id).unwrap();
        directory
            .register(key.clone(), Direction::Inbound, 1, 100, 2, 1)
            .unwrap();
        let session = directory.open_session(&key, 1, 50, 2).unwrap();
        (key, session)
    }

    fn approve(
        directory: &mut ConnectorDirectory,
        key: &ConnectorKey,
        session: &Session,
        catalogue: &ConnectorCatalogue,
        name: &str,
    ) {
        let offer = catalogue.descriptor_offer(name).unwrap();
        directory
            .approve_descriptor(
                key,
                session,
                3,
                catalogue.revision,
                name,
                offer.descriptor_digest,
            )
            .unwrap();
    }

    fn list(
        catalogue: &ConnectorCatalogue,
        directory: &ConnectorDirectory,
        session: &Session,
    ) -> Value {
        match catalogue
            .prepare(directory, session, 4, &request("tools/list", None))
            .unwrap()
        {
            Prepared::Response(v) => v,
            _ => panic!("expected list response"),
        }
    }

    #[test]
    fn canonical_gateway_lists_only_approved_connector_tools() {
        let mut d = ConnectorDirectory::new(8).unwrap();
        let (a, sa) = add(&mut d, "a");
        let (b, sb) = add(&mut d, "b");
        let ca = ConnectorCatalogue::stage(
            &mut d,
            &a,
            &sa,
            3,
            1,
            vec![descriptor("inspect"), descriptor("other")],
        )
        .unwrap();
        let cb =
            ConnectorCatalogue::stage(&mut d, &b, &sb, 3, 1, vec![descriptor("inspect")]).unwrap();
        assert_eq!(list(&ca, &d, &sa)["result"]["tools"], json!([]));
        approve(&mut d, &a, &sa, &ca, "inspect");
        let result = list(&ca, &d, &sa);
        assert_eq!(result["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(result["result"]["tools"][0]["name"], "inspect");
        assert_eq!(list(&cb, &d, &sb)["result"]["tools"], json!([]));
        assert_eq!(
            ca.prepare(&d, &sb, 4, &request("tools/list", None)),
            Err(GatewayError::Lifecycle(Error::Unknown))
        );
    }

    #[test]
    fn prepared_call_is_inert_and_revocation_or_revision_change_denies_recheck() {
        let mut d = ConnectorDirectory::new(8).unwrap();
        let (key, session) = add(&mut d, "a");
        let c =
            ConnectorCatalogue::stage(&mut d, &key, &session, 3, 1, vec![descriptor("inspect")])
                .unwrap();
        let request = request("tools/call", Some("inspect"));
        assert!(c.prepare(&d, &session, 4, &request).is_err());
        approve(&mut d, &key, &session, &c, "inspect");
        let call = match c.prepare(&d, &session, 4, &request).unwrap() {
            Prepared::ToolCall(call) => call,
            _ => panic!("expected inert call"),
        };
        assert_eq!(
            c.recheck(&d, &session, 4, &call).unwrap().tool_name,
            "inspect"
        );
        let _next = ConnectorCatalogue::stage(&mut d, &key, &session, 5, 2, Vec::new()).unwrap();
        assert_eq!(
            c.recheck(&d, &session, 5, &call),
            Err(GatewayError::Lifecycle(Error::Stale))
        );
        d.revoke(&key).unwrap();
        assert_eq!(
            c.prepare(&d, &session, 6, &request),
            Err(GatewayError::Lifecycle(Error::Revoked))
        );
    }

    #[test]
    fn prepared_calls_cannot_be_transferred_between_sessions() {
        let mut d = ConnectorDirectory::new(8).unwrap();
        let (key, session) = add(&mut d, "a");
        let other_session = d.open_session(&key, 1, 50, 2).unwrap();
        let c =
            ConnectorCatalogue::stage(&mut d, &key, &session, 3, 1, vec![descriptor("inspect")])
                .unwrap();
        approve(&mut d, &key, &session, &c, "inspect");
        let Prepared::ToolCall(call) = c
            .prepare(&d, &session, 4, &request("tools/call", Some("inspect")))
            .unwrap()
        else {
            panic!("expected inert call");
        };
        assert_eq!(
            c.recheck(&d, &other_session, 4, &call),
            Err(GatewayError::Lifecycle(Error::Stale))
        );
        d.disconnect(&key, &session).unwrap();
        assert_eq!(
            c.recheck(&d, &session, 4, &call),
            Err(GatewayError::Lifecycle(Error::Stale))
        );
    }

    #[test]
    fn prepared_call_cannot_revive_after_tool_reapproval() {
        let mut d = ConnectorDirectory::new(8).unwrap();
        let (key, session) = add(&mut d, "a");
        let c =
            ConnectorCatalogue::stage(&mut d, &key, &session, 3, 1, vec![descriptor("inspect")])
                .unwrap();
        approve(&mut d, &key, &session, &c, "inspect");
        let Prepared::ToolCall(call) = c
            .prepare(&d, &session, 4, &request("tools/call", Some("inspect")))
            .unwrap()
        else {
            panic!("expected inert call");
        };
        let digest = c.descriptor_offer("inspect").unwrap().descriptor_digest;
        d.withdraw_descriptor(&key, &session, 4, 1, "inspect", digest)
            .unwrap();
        d.approve_descriptor(&key, &session, 5, 1, "inspect", digest)
            .unwrap();
        assert_eq!(
            c.recheck(&d, &session, 5, &call),
            Err(GatewayError::Lifecycle(Error::Stale))
        );
    }

    #[test]
    fn oversized_discovery_preserves_the_approved_catalogue() {
        let mut directory = ConnectorDirectory::new(8).unwrap();
        let (key, session) = add(&mut directory, "a");
        let catalogue = ConnectorCatalogue::stage(
            &mut directory,
            &key,
            &session,
            3,
            1,
            vec![descriptor("inspect")],
        )
        .unwrap();
        approve(&mut directory, &key, &session, &catalogue, "inspect");

        let result = ConnectorCatalogue::stage(
            &mut directory,
            &key,
            &session,
            4,
            2,
            vec![descriptor("duplicate"); MAX_TOOLS + 1],
        );
        assert!(matches!(
            result,
            Err(GatewayError::Lifecycle(Error::Capacity))
        ));
        assert_eq!(
            list(&catalogue, &directory, &session)["result"]["tools"][0]["name"],
            "inspect"
        );
    }

    #[test]
    fn invalid_amf_descriptors_do_not_replace_a_valid_catalogue() {
        let mut d = ConnectorDirectory::new(8).unwrap();
        let (key, session) = add(&mut d, "a");
        let c =
            ConnectorCatalogue::stage(&mut d, &key, &session, 3, 1, vec![descriptor("inspect")])
                .unwrap();
        approve(&mut d, &key, &session, &c, "inspect");
        assert!(ConnectorCatalogue::stage(
            &mut d,
            &key,
            &session,
            4,
            2,
            vec![descriptor("inspect"), descriptor("inspect")]
        )
        .is_err());
        assert_eq!(
            list(&c, &d, &session)["result"]["tools"][0]["name"],
            "inspect"
        );
    }
}
