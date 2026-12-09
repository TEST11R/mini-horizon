//! Local composition boundary for canonical AMF guarded dispatch.
//! A trusted embedding must reauthenticate on each call to the provider.
//! The directory and catalogue are lifecycle state, never execution grants.
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use amf_core::arcum_auth_mcp::{ArcumAuthMcpAuthenticator, ArcumAuthTokenVerifier};
use amf_core::json_wire::parse_strict_json;
use amf_core::mcp_dispatch_executor::GuardedMcpHttpExecutor;
use amf_core::mcp_gateway::{McpProtocolError, MAX_MCP_MESSAGE_BYTES};
use amf_core::mcp_http_server::{
    McpHttpAuthenticationError, McpHttpAuthenticator, McpHttpCancellation, McpHttpPrincipal,
    McpHttpToolExecutor,
};
use mh_contracts::BoundedName;
use mh_ssdb::connector_registry::ConnectorRegistry;
use serde_json::Value;

use crate::mcp_connectors::{ConnectorDirectory, ConnectorKey, Direction, Session};
use crate::mcp_gateway::{ConnectorCatalogue, GatewayError, Prepared, PreparedCall};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchBoundaryError {
    AuthorityUnavailable,
    IdentityMismatch,
    LifecycleDenied,
    CancelledBeforeDispatch,
    /// The guarded executor was entered. No automatic replay is permitted.
    OutcomeUnconfirmed,
}

/// Trusted authentication adapter supplies a fresh canonical AMF principal
/// and the associated connector credential revision. This is not a bearer
/// parser, and must never be implemented using caller-controlled JSON fields.
pub trait CurrentPrincipal {
    fn current(&mut self) -> Result<(McpHttpPrincipal, u64), DispatchBoundaryError>;
}

/// Resolves the current credential revision of this exact verified token.
/// Bind the token identifier to the connector revision in trusted custody.
/// A lookup of only the connector's latest revision can accept a rotated token.
pub trait ConnectorCredentialAuthority {
    fn revision_for(&mut self, principal: &McpHttpPrincipal) -> Result<u64, DispatchBoundaryError>;
}

/// An explicitly selected inbound authority adapter. The token's revision
/// still comes from its issuer-side binding. The SSDB registration is an
/// additional current restriction and is consulted on every lookup.
pub struct RegisteredCredentialAuthority<'a> {
    registry: &'a ConnectorRegistry,
    token_binding: &'a mut dyn ConnectorCredentialAuthority,
}

impl<'a> RegisteredCredentialAuthority<'a> {
    pub fn new(
        registry: &'a ConnectorRegistry,
        token_binding: &'a mut dyn ConnectorCredentialAuthority,
    ) -> Self {
        Self {
            registry,
            token_binding,
        }
    }
}

impl ConnectorCredentialAuthority for RegisteredCredentialAuthority<'_> {
    fn revision_for(&mut self, principal: &McpHttpPrincipal) -> Result<u64, DispatchBoundaryError> {
        if !self
            .registry
            .matches_scope(&principal.app_router_id, &principal.tenant_id)
        {
            return Err(DispatchBoundaryError::IdentityMismatch);
        }
        let connector = BoundedName::parse(principal.caller_id.as_str())
            .map_err(|_| DispatchBoundaryError::IdentityMismatch)?;
        let version = self.token_binding.revision_for(principal)?;
        let record = self
            .registry
            .get(&connector)
            .map_err(|_| DispatchBoundaryError::AuthorityUnavailable)?
            .ok_or(DispatchBoundaryError::LifecycleDenied)?;
        if !record.enabled || record.endpoint_ref.is_some() || record.credential_revision != version
        {
            return Err(DispatchBoundaryError::LifecycleDenied);
        }
        Ok(version)
    }
}

/// Request-scoped composition with the canonical AMF Arcum Auth adapter.
/// The deployment supplies the verifier and the independent revision binding.
/// The bearer stays borrowed for the duration of the request.
pub struct ArcumConnectorPrincipal<'a, V> {
    authenticator: &'a ArcumAuthMcpAuthenticator<V>,
    bearer: &'a [u8],
    credentials: &'a mut dyn ConnectorCredentialAuthority,
}

impl<'a, V: ArcumAuthTokenVerifier> ArcumConnectorPrincipal<'a, V> {
    pub fn new(
        authenticator: &'a ArcumAuthMcpAuthenticator<V>,
        bearer: &'a [u8],
        credentials: &'a mut dyn ConnectorCredentialAuthority,
    ) -> Self {
        Self {
            authenticator,
            bearer,
            credentials,
        }
    }
}

impl<V: ArcumAuthTokenVerifier> CurrentPrincipal for ArcumConnectorPrincipal<'_, V> {
    fn current(&mut self) -> Result<(McpHttpPrincipal, u64), DispatchBoundaryError> {
        let principal = self
            .authenticator
            .authenticate_bearer(self.bearer)
            .map_err(|error| match error {
                McpHttpAuthenticationError::InvalidCredential => {
                    DispatchBoundaryError::IdentityMismatch
                }
                McpHttpAuthenticationError::AuthorityUnavailable => {
                    DispatchBoundaryError::AuthorityUnavailable
                }
            })?;
        let revision = self.credentials.revision_for(&principal)?;
        if revision == 0 {
            return Err(DispatchBoundaryError::IdentityMismatch);
        }
        Ok((principal, revision))
    }
}

fn unix_now() -> Result<u64, DispatchBoundaryError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| DispatchBoundaryError::AuthorityUnavailable)
}

fn check_identity(
    directory: &ConnectorDirectory,
    key: &ConnectorKey,
    session: &Session,
    principal: &McpHttpPrincipal,
    version: u64,
    now: u64,
) -> Result<(), DispatchBoundaryError> {
    check_scoped_identity(
        directory,
        key,
        session,
        principal,
        version,
        now,
        "mcp:tools:call",
    )
}

fn check_scoped_identity(
    directory: &ConnectorDirectory,
    key: &ConnectorKey,
    session: &Session,
    principal: &McpHttpPrincipal,
    version: u64,
    now: u64,
    scope: &str,
) -> Result<(), DispatchBoundaryError> {
    let principal_key = ConnectorKey::parse(
        &principal.app_router_id,
        &principal.tenant_id,
        &principal.caller_id,
    )
    .map_err(|_| DispatchBoundaryError::IdentityMismatch)?;
    if &principal_key != key
        || principal.issued_at_unix > now
        || now >= principal.expires_at_unix
        || !principal.scopes.contains(scope)
    {
        return Err(DispatchBoundaryError::IdentityMismatch);
    }
    directory
        .check_authenticated_session(key, session, version, now)
        .map_err(|_| DispatchBoundaryError::LifecycleDenied)?;
    if !matches!(directory.direction(key), Ok(Direction::Inbound)) {
        return Err(DispatchBoundaryError::LifecycleDenied);
    }
    Ok(())
}

/// Local guarded dispatch composition. Only the canonical guarded executor
/// type is accepted; an arbitrary callback cannot substitute for AMF Guard.
/// Authentication is repeated before execution and before result disclosure.
/// Native destination authorization remains responsible for the actual effect.
/// No transport, credential issuance or automatic retry is implemented here.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_guarded<P, A, B, W, G, H>(
    directory: &Mutex<ConnectorDirectory>,
    catalogue: &ConnectorCatalogue,
    key: &ConnectorKey,
    session: &Session,
    prepared: &PreparedCall,
    authentication: &mut impl CurrentPrincipal,
    executor: &GuardedMcpHttpExecutor<P, A, B, W, G, H>,
    cancellation: &McpHttpCancellation,
) -> Result<Value, DispatchBoundaryError>
where
    GuardedMcpHttpExecutor<P, A, B, W, G, H>: McpHttpToolExecutor,
{
    if cancellation.is_cancelled() {
        return Err(DispatchBoundaryError::CancelledBeforeDispatch);
    }
    let (principal, version) = authentication.current()?;
    let call = {
        let directory = directory
            .lock()
            .map_err(|_| DispatchBoundaryError::AuthorityUnavailable)?;
        let now = unix_now()?;
        check_identity(&directory, key, session, &principal, version, now)?;
        catalogue
            .recheck(&directory, session, now, prepared)
            .map_err(|_| DispatchBoundaryError::LifecycleDenied)?
    };
    if cancellation.is_cancelled() {
        return Err(DispatchBoundaryError::CancelledBeforeDispatch);
    }
    let result = executor
        .execute(&principal, call, cancellation)
        .map_err(|_| DispatchBoundaryError::OutcomeUnconfirmed)?;
    // Do not hold the lifecycle mutex across dispatch. A concurrent revocation
    // may invalidate disclosure, but is not proof that an effect was undone.
    let (current, current_version) = authentication
        .current()
        .map_err(|_| DispatchBoundaryError::OutcomeUnconfirmed)?;
    if cancellation.is_cancelled() || current != principal || current_version != version {
        return Err(DispatchBoundaryError::OutcomeUnconfirmed);
    }
    let directory = directory
        .lock()
        .map_err(|_| DispatchBoundaryError::OutcomeUnconfirmed)?;
    let now = unix_now().map_err(|_| DispatchBoundaryError::OutcomeUnconfirmed)?;
    check_identity(&directory, key, session, &current, current_version, now)
        .map_err(|_| DispatchBoundaryError::OutcomeUnconfirmed)?;
    catalogue
        .recheck(&directory, session, now, prepared)
        .map_err(|_| DispatchBoundaryError::OutcomeUnconfirmed)?;
    Ok(result)
}

#[derive(Debug, PartialEq, Eq)]
pub enum PrepareCallError {
    Boundary(DispatchBoundaryError),
    Gateway(GatewayError),
    ExpectedToolCall,
}

/// Return approved catalogue metadata for a current inbound session with
/// AMF's read scope. The canonical parser and gateway validate the envelope.
pub fn discover_authenticated_tools(
    directory: &Mutex<ConnectorDirectory>,
    catalogue: &ConnectorCatalogue,
    key: &ConnectorKey,
    session: &Session,
    authentication: &mut impl CurrentPrincipal,
    payload: &[u8],
) -> Result<Value, PrepareCallError> {
    let (principal, version) = authentication
        .current()
        .map_err(PrepareCallError::Boundary)?;
    let protocol_error = |error| PrepareCallError::Gateway(GatewayError::Protocol(error));
    if payload.len() > MAX_MCP_MESSAGE_BYTES {
        return Err(protocol_error(McpProtocolError::MessageTooLarge));
    }
    let request =
        parse_strict_json(payload).map_err(|_| protocol_error(McpProtocolError::ParseError))?;
    if !matches!(
        request.get("method").and_then(Value::as_str),
        Some("server/discover" | "tools/list")
    ) {
        return Err(protocol_error(McpProtocolError::InvalidRequest));
    }
    let prepared = {
        let directory = directory
            .lock()
            .map_err(|_| PrepareCallError::Boundary(DispatchBoundaryError::AuthorityUnavailable))?;
        let now = unix_now().map_err(PrepareCallError::Boundary)?;
        check_scoped_identity(
            &directory,
            key,
            session,
            &principal,
            version,
            now,
            "mcp:tools:read",
        )
        .map_err(PrepareCallError::Boundary)?;
        catalogue
            .prepare(&directory, session, now, payload)
            .map_err(PrepareCallError::Gateway)?
    };
    // A token may be revoked while the view is being prepared. Revalidate
    // with the independent authority without holding the lifecycle mutex.
    let (current, current_version) = authentication
        .current()
        .map_err(PrepareCallError::Boundary)?;
    if current != principal || current_version != version {
        return Err(PrepareCallError::Boundary(
            DispatchBoundaryError::IdentityMismatch,
        ));
    }
    let directory = directory
        .lock()
        .map_err(|_| PrepareCallError::Boundary(DispatchBoundaryError::AuthorityUnavailable))?;
    let disclosure_time = unix_now().map_err(PrepareCallError::Boundary)?;
    check_scoped_identity(
        &directory,
        key,
        session,
        &current,
        current_version,
        disclosure_time,
        "mcp:tools:read",
    )
    .map_err(PrepareCallError::Boundary)?;
    // Consent and the catalogue may have changed during reauthentication.
    // Never return a previously prepared response if the current view differs.
    let current_view = catalogue
        .prepare(&directory, session, disclosure_time, payload)
        .map_err(PrepareCallError::Gateway)?;
    if prepared != current_view {
        return Err(PrepareCallError::Boundary(
            DispatchBoundaryError::LifecycleDenied,
        ));
    }
    let ended = unix_now().map_err(PrepareCallError::Boundary)?;
    check_scoped_identity(
        &directory,
        key,
        session,
        &current,
        current_version,
        ended,
        "mcp:tools:read",
    )
    .map_err(PrepareCallError::Boundary)?;
    match prepared {
        Prepared::Response(response) => Ok(response),
        Prepared::ToolCall(_) => Err(protocol_error(McpProtocolError::InvalidRequest)),
    }
}

/// Prepare an inbound call using the current authenticated connector. The
/// returned call remains inert until `dispatch_guarded` revalidates it.
/// Catalogue responses stay on a separately scoped discovery path.
pub fn prepare_authenticated_call(
    directory: &Mutex<ConnectorDirectory>,
    catalogue: &ConnectorCatalogue,
    key: &ConnectorKey,
    session: &Session,
    authentication: &mut impl CurrentPrincipal,
    payload: &[u8],
) -> Result<PreparedCall, PrepareCallError> {
    let (principal, version) = authentication
        .current()
        .map_err(PrepareCallError::Boundary)?;
    let directory = directory
        .lock()
        .map_err(|_| PrepareCallError::Boundary(DispatchBoundaryError::AuthorityUnavailable))?;
    let now = unix_now().map_err(PrepareCallError::Boundary)?;
    check_identity(&directory, key, session, &principal, version, now)
        .map_err(PrepareCallError::Boundary)?;
    match catalogue
        .prepare(&directory, session, now, payload)
        .map_err(PrepareCallError::Gateway)?
    {
        Prepared::ToolCall(call) => Ok(*call),
        Prepared::Response(_) => Err(PrepareCallError::ExpectedToolCall),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_core::arcum_auth_mcp::VerifiedArcumAuthClaims;
    use amf_core::mcp_http_server::McpPrincipalKind;
    use mh_contracts::BoundedName;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    fn principal() -> McpHttpPrincipal {
        McpHttpPrincipal {
            subject: "user".into(),
            tenant_id: "tenant".into(),
            app_router_id: "app".into(),
            caller_id: "client".into(),
            issuer: "auth".into(),
            audience: "mcp".into(),
            token_id: "fixture".into(),
            issued_at_unix: 1,
            expires_at_unix: 10,
            principal_kind: McpPrincipalKind::Human,
            scopes: ["mcp:tools:call".into()].into_iter().collect(),
            delegation_chain: Vec::new(),
        }
    }

    struct FixtureVerifier(Arc<AtomicBool>);

    impl ArcumAuthTokenVerifier for FixtureVerifier {
        fn verify_and_introspect(
            &self,
            bearer: &[u8],
            now: u64,
        ) -> Result<VerifiedArcumAuthClaims, McpHttpAuthenticationError> {
            if bearer != b"fixture" || self.0.load(Ordering::Relaxed) {
                return Err(McpHttpAuthenticationError::InvalidCredential);
            }
            let p = principal();
            Ok(VerifiedArcumAuthClaims {
                issuer: p.issuer,
                subject: p.subject,
                tenant_id: p.tenant_id,
                app_router_id: p.app_router_id,
                caller_id: p.caller_id,
                principal_kind: p.principal_kind,
                audience: p.audience,
                token_id: p.token_id,
                issued_at_unix: now,
                expires_at_unix: now + 30,
                scopes: p.scopes.into_iter().collect(),
                delegation_chain: p.delegation_chain,
            })
        }
    }

    struct FixtureCredentials(u64);

    impl ConnectorCredentialAuthority for FixtureCredentials {
        fn revision_for(&mut self, p: &McpHttpPrincipal) -> Result<u64, DispatchBoundaryError> {
            assert_eq!(
                (&*p.tenant_id, &*p.caller_id, &*p.token_id),
                ("tenant", "client", "fixture")
            );
            Ok(self.0)
        }
    }

    struct ReadOnlyPrincipal(u64);

    impl CurrentPrincipal for ReadOnlyPrincipal {
        fn current(&mut self) -> Result<(McpHttpPrincipal, u64), DispatchBoundaryError> {
            let mut p = principal();
            p.issued_at_unix = self.0;
            p.expires_at_unix = self.0 + 60;
            p.scopes = ["mcp:tools:read".into()].into_iter().collect();
            Ok((p, 2))
        }
    }

    struct RevokedOnDisclosure<'a> {
        initial: ReadOnlyPrincipal,
        directory: &'a Mutex<ConnectorDirectory>,
        calls: usize,
    }

    impl CurrentPrincipal for RevokedOnDisclosure<'_> {
        fn current(&mut self) -> Result<(McpHttpPrincipal, u64), DispatchBoundaryError> {
            self.calls += 1;
            // External authority must never run with the directory locked.
            assert!(self.directory.try_lock().is_ok());
            if self.calls == 1 {
                self.initial.current()
            } else {
                Err(DispatchBoundaryError::IdentityMismatch)
            }
        }
    }

    #[test]
    fn discovery_reauthenticates_before_disclosure_without_holding_directory() {
        let now = unix_now().unwrap();
        let key = ConnectorKey::parse("app", "tenant", "client").unwrap();
        let mut directory = ConnectorDirectory::new(8).unwrap();
        directory
            .register(key.clone(), Direction::Inbound, 2, now + 60, 1, now)
            .unwrap();
        let session = directory.open_session(&key, 2, now + 60, now).unwrap();
        let catalogue =
            ConnectorCatalogue::stage(&mut directory, &key, &session, now, 1, vec![]).unwrap();
        let directory = Mutex::new(directory);
        let mut auth = RevokedOnDisclosure {
            initial: ReadOnlyPrincipal(now),
            directory: &directory,
            calls: 0,
        };
        let payload = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list",
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": amf_core::mcp_gateway::MCP_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            }}
        }))
        .unwrap();
        assert_eq!(
            discover_authenticated_tools(
                &directory, &catalogue, &key, &session, &mut auth, &payload,
            ),
            Err(PrepareCallError::Boundary(
                DispatchBoundaryError::IdentityMismatch
            ))
        );
        assert_eq!(auth.calls, 2);
    }

    #[test]
    fn arcum_connector_principal_revalidates_bearer_and_binds_revision() {
        let revoked = Arc::new(AtomicBool::new(false));
        let authenticator = ArcumAuthMcpAuthenticator::new_for_mcp(
            FixtureVerifier(Arc::clone(&revoked)),
            "auth",
            "mcp",
            60,
        )
        .unwrap();
        let mut credentials = FixtureCredentials(0);
        assert_eq!(
            ArcumConnectorPrincipal::new(&authenticator, b"fixture", &mut credentials).current(),
            Err(DispatchBoundaryError::IdentityMismatch),
        );
        credentials.0 = 2;
        let mut request =
            ArcumConnectorPrincipal::new(&authenticator, b"fixture", &mut credentials);
        assert_eq!(request.current().unwrap().1, 2);
        revoked.store(true, Ordering::Relaxed);
        assert_eq!(
            request.current(),
            Err(DispatchBoundaryError::IdentityMismatch)
        );
    }

    #[test]
    fn authenticated_preparation_withholds_catalogue_responses() {
        let now = unix_now().unwrap();
        let key = ConnectorKey::parse("app", "tenant", "client").unwrap();
        let mut directory = ConnectorDirectory::new(8).unwrap();
        directory
            .register(key.clone(), Direction::Inbound, 2, now + 60, 1, now)
            .unwrap();
        let session = directory.open_session(&key, 2, now + 60, now).unwrap();
        let catalogue =
            ConnectorCatalogue::stage(&mut directory, &key, &session, now, 1, vec![]).unwrap();
        let directory = Mutex::new(directory);
        let revoked = Arc::new(AtomicBool::new(false));
        let verifier = ArcumAuthMcpAuthenticator::new_for_mcp(
            FixtureVerifier(Arc::clone(&revoked)),
            "auth",
            "mcp",
            60,
        )
        .unwrap();
        let mut credentials = FixtureCredentials(2);
        let mut request = ArcumConnectorPrincipal::new(&verifier, b"fixture", &mut credentials);
        let payload = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list",
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": amf_core::mcp_gateway::MCP_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            }}
        })).unwrap();
        assert_eq!(
            discover_authenticated_tools(
                &directory,
                &catalogue,
                &key,
                &session,
                &mut request,
                &payload
            ),
            Err(PrepareCallError::Boundary(
                DispatchBoundaryError::IdentityMismatch
            )),
        );
        let mut reader = ReadOnlyPrincipal(now);
        assert_eq!(
            discover_authenticated_tools(
                &directory,
                &catalogue,
                &key,
                &session,
                &mut reader,
                &payload
            )
            .unwrap()["result"]["tools"],
            serde_json::json!([]),
        );
        assert_eq!(
            prepare_authenticated_call(
                &directory,
                &catalogue,
                &key,
                &session,
                &mut reader,
                &payload
            ),
            Err(PrepareCallError::Boundary(
                DispatchBoundaryError::IdentityMismatch
            )),
        );
        assert_eq!(
            prepare_authenticated_call(
                &directory,
                &catalogue,
                &key,
                &session,
                &mut request,
                &payload
            ),
            Err(PrepareCallError::ExpectedToolCall)
        );
        revoked.store(true, Ordering::Relaxed);
        assert_eq!(
            prepare_authenticated_call(
                &directory,
                &catalogue,
                &key,
                &session,
                &mut request,
                &payload
            ),
            Err(PrepareCallError::Boundary(
                DispatchBoundaryError::IdentityMismatch
            ))
        );
    }

    #[test]
    fn authenticated_connector_identity_and_version_are_exact() {
        let mut d = ConnectorDirectory::new(8).unwrap();
        let k = ConnectorKey::parse("app", "tenant", "client").unwrap();
        d.register(k.clone(), Direction::Inbound, 1, 20, 1, 1)
            .unwrap();
        let s = d.open_session(&k, 1, 15, 2).unwrap();
        let p = principal();
        assert_eq!(check_identity(&d, &k, &s, &p, 1, 3), Ok(()));
        for field in ["tenant", "app", "caller"] {
            let mut other = p.clone();
            match field {
                "tenant" => other.tenant_id = "other".into(),
                "app" => other.app_router_id = "other".into(),
                _ => other.caller_id = "other".into(),
            }
            assert_eq!(
                check_identity(&d, &k, &s, &other, 1, 3),
                Err(DispatchBoundaryError::IdentityMismatch)
            );
        }
        assert_eq!(
            check_identity(&d, &k, &s, &p, 2, 3),
            Err(DispatchBoundaryError::LifecycleDenied)
        );
        assert_eq!(
            check_identity(&d, &k, &s, &p, 1, 10),
            Err(DispatchBoundaryError::IdentityMismatch)
        );
        let mut no_scope = p.clone();
        no_scope.scopes.clear();
        assert!(check_identity(&d, &k, &s, &no_scope, 1, 3).is_err());
        d.revoke(&k).unwrap();
        assert!(check_identity(&d, &k, &s, &p, 1, 3).is_err());
    }

    #[test]
    fn outbound_record_cannot_act_as_an_inbound_client() {
        let mut d = ConnectorDirectory::new(8).unwrap();
        let k = ConnectorKey::parse("app", "tenant", "client").unwrap();
        d.register(
            k.clone(),
            Direction::Outbound {
                endpoint_ref: BoundedName::parse("fixture").unwrap(),
            },
            1,
            20,
            1,
            1,
        )
        .unwrap();
        let s = d.open_session(&k, 1, 15, 2).unwrap();
        assert_eq!(
            check_identity(&d, &k, &s, &principal(), 1, 3),
            Err(DispatchBoundaryError::LifecycleDenied)
        );
    }
}
