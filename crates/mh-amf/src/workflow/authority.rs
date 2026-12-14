//! Bind a local workflow submission to a fresh independently verified Arcum
//! Auth principal. No token minting, policy inference or execution permission
//! is implemented here. The embedding owns the configured Auth verifier and
//! selects the exact registered application, caller and scope.
use amf_contracts::{sha256_digest, Identifier};
use amf_core::arcum_auth_mcp::{ArcumAuthMcpAuthenticator, ArcumAuthTokenVerifier};
use amf_core::mcp_http_server::McpHttpAuthenticator;
use amf_core::workflow_dispatch::WorkflowClock;
use amf_core::workflow_runtime::{WorkflowOriginAuthenticator, WorkflowRunError};

/// Exact application identity and required operation scope from trusted local
/// deployment configuration. Never construct this pin from a submitted request.
pub struct OriginPin<'a> {
    pub tenant: &'a Identifier,
    pub app_router: &'a Identifier,
    pub caller: &'a Identifier,
    pub subject: &'a str,
    pub required_scope: &'a str,
}

/// Borrow one credential for the lifetime of a local authenticated submission.
/// Re-introspect it on every authorization; never cache or persist its claims.
pub struct ArcumAuthOrigin<'a, V> {
    authenticator: &'a ArcumAuthMcpAuthenticator<V>,
    credential: &'a [u8],
    clock: &'a dyn WorkflowClock,
    pin: OriginPin<'a>,
}

impl<'a, V: ArcumAuthTokenVerifier> ArcumAuthOrigin<'a, V> {
    pub fn new(
        authenticator: &'a ArcumAuthMcpAuthenticator<V>,
        credential: &'a [u8],
        clock: &'a dyn WorkflowClock,
        pin: OriginPin<'a>,
    ) -> Result<Self, WorkflowRunError> {
        if !(16..=4096).contains(&credential.len())
            || !credential.iter().all(|b| b.is_ascii_graphic())
            || pin.subject.is_empty()
            || pin.subject.len() > 256
            || pin.subject.chars().any(char::is_control)
            || pin.required_scope.is_empty()
            || pin.required_scope.len() > 128
            || !pin.required_scope.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b":._/-".contains(&b)
            })
        {
            return Err(WorkflowRunError::OriginAuthenticationDenied);
        }
        Ok(Self { authenticator, credential, clock, pin })
    }
}

impl<V: ArcumAuthTokenVerifier> WorkflowOriginAuthenticator for ArcumAuthOrigin<'_, V> {
    fn authorize_origin(
        &self,
        tenant: &Identifier,
        app_router: &Identifier,
        caller_id: &Identifier,
        credential_digest: &str,
        now: u64,
    ) -> Option<u64> {
        if now == 0
            || tenant != self.pin.tenant
            || app_router != self.pin.app_router
            || caller_id != self.pin.caller
            || credential_digest != sha256_digest(self.credential)
            || self.clock.now_unix() < now
        {
            return None;
        }
        let principal = self.authenticator.authenticate_bearer(self.credential).ok()?;
        let checked = self.clock.now_unix();
        if checked < now
            || principal.subject != self.pin.subject
            || principal.tenant_id != tenant.as_str()
            || principal.app_router_id != app_router.as_str()
            || principal.caller_id != caller_id.as_str()
            || !principal.scopes.contains(self.pin.required_scope)
            || !principal.delegation_chain.is_empty()
            || principal.issued_at_unix > checked
            || principal.expires_at_unix <= checked
            || principal.expires_at_unix > now.saturating_add(300)
        {
            return None;
        }
        Some(principal.expires_at_unix)
    }
}
