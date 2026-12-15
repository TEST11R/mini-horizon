//! Bind a local workflow submission to a fresh independently verified Arcum
//! Auth principal. No token minting, policy inference or execution permission
//! is implemented here. The embedding owns the configured Auth verifier and
//! selects the exact registered application, caller and scope.
use amf_contracts::{sha256_digest, Identifier};
use amf_core::arcum_auth_mcp::{ArcumAuthMcpAuthenticator, ArcumAuthTokenVerifier};
use amf_core::mcp_http_server::McpHttpAuthenticator;
use amf_core::workflow_dispatch::WorkflowClock;
use amf_core::workflow_runtime::{
    WorkflowAdminAction, WorkflowAdminAuthenticator, WorkflowOriginAuthenticator, WorkflowRunError,
    WorkflowWorkerAuthenticator,
};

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
            || !pin
                .required_scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":._/-".contains(&b))
        {
            return Err(WorkflowRunError::OriginAuthenticationDenied);
        }
        Ok(Self {
            authenticator,
            credential,
            clock,
            pin,
        })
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
        let principal = self
            .authenticator
            .authenticate_bearer(self.credential)
            .ok()?;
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

/// Administrator authorization is pinned separately from workflow submission.
/// The configured scope and action must be granted by independent Arcum Auth.
pub struct ArcumAuthAdmin<'a, V> {
    identity: ArcumAuthOrigin<'a, V>,
    action: WorkflowAdminAction,
}

impl<'a, V: ArcumAuthTokenVerifier> ArcumAuthAdmin<'a, V> {
    pub fn new(
        authenticator: &'a ArcumAuthMcpAuthenticator<V>,
        credential: &'a [u8],
        clock: &'a dyn WorkflowClock,
        pin: OriginPin<'a>,
        action: WorkflowAdminAction,
    ) -> Result<Self, WorkflowRunError> {
        Ok(Self {
            identity: ArcumAuthOrigin::new(authenticator, credential, clock, pin)?,
            action,
        })
    }
}

impl<V: ArcumAuthTokenVerifier> WorkflowAdminAuthenticator for ArcumAuthAdmin<'_, V> {
    fn authorize_admin(
        &self,
        tenant: &Identifier,
        admin_id: &Identifier,
        action: WorkflowAdminAction,
        digest: &str,
        now: u64,
    ) -> Option<u64> {
        if action != self.action {
            return None;
        }
        self.identity
            .authorize_origin(tenant, self.identity.pin.app_router, admin_id, digest, now)
    }
}

/// Worker identity uses independently configured pins and scope. This does not
/// confer a worker lease, placement, or destination execution authority.
pub struct ArcumAuthWorker<'a, V> {
    identity: ArcumAuthOrigin<'a, V>,
}

impl<'a, V: ArcumAuthTokenVerifier> ArcumAuthWorker<'a, V> {
    pub fn new(
        authenticator: &'a ArcumAuthMcpAuthenticator<V>,
        credential: &'a [u8],
        clock: &'a dyn WorkflowClock,
        pin: OriginPin<'a>,
    ) -> Result<Self, WorkflowRunError> {
        Ok(Self {
            identity: ArcumAuthOrigin::new(authenticator, credential, clock, pin)?,
        })
    }
}

impl<V: ArcumAuthTokenVerifier> WorkflowWorkerAuthenticator for ArcumAuthWorker<'_, V> {
    fn authorize_worker(
        &self,
        tenant: &Identifier,
        worker_id: &Identifier,
        digest: &str,
        now: u64,
    ) -> Option<u64> {
        self.identity
            .authorize_origin(tenant, self.identity.pin.app_router, worker_id, digest, now)
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use amf_core::arcum_auth_mcp::VerifiedArcumAuthClaims;
    use amf_core::mcp_http_server::{McpHttpAuthenticationError, McpPrincipalKind};
    use amf_core::workflow_dispatch::SystemWorkflowClock;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    struct Verifier {
        enabled: Arc<AtomicBool>,
        scope: &'static str,
    }
    impl ArcumAuthTokenVerifier for Verifier {
        fn verify_and_introspect(
            &self,
            _: &[u8],
            now: u64,
        ) -> Result<VerifiedArcumAuthClaims, McpHttpAuthenticationError> {
            if !self.enabled.load(Ordering::SeqCst) {
                return Err(McpHttpAuthenticationError::InvalidCredential);
            }
            Ok(VerifiedArcumAuthClaims {
                issuer: "issuer".into(),
                subject: "subject".into(),
                tenant_id: "tenant".into(),
                app_router_id: "router".into(),
                caller_id: "principal".into(),
                principal_kind: McpPrincipalKind::Human,
                audience: "audience".into(),
                token_id: "token-id".into(),
                issued_at_unix: now.saturating_sub(1),
                expires_at_unix: now + 60,
                scopes: vec![self.scope.into()],
                delegation_chain: vec![],
            })
        }
    }
    fn id(v: &str) -> Identifier {
        Identifier::parse(v).unwrap()
    }
    #[test]
    fn separately_scoped_admin_and_worker_reauthenticate_and_bind_identity() {
        let enabled = Arc::new(AtomicBool::new(true));
        let verifier = Verifier {
            enabled: enabled.clone(),
            scope: "workflow.cancel",
        };
        let auth =
            ArcumAuthMcpAuthenticator::new_for_mcp(verifier, "issuer", "audience", 120).unwrap();
        let clock = SystemWorkflowClock;
        let tenant = id("tenant");
        let router = id("router");
        let principal = id("principal");
        let pin = || OriginPin {
            tenant: &tenant,
            app_router: &router,
            caller: &principal,
            subject: "subject",
            required_scope: "workflow.cancel",
        };
        let credential = b"fixture-credential-not-secret";
        let digest = sha256_digest(credential);
        let admin = ArcumAuthAdmin::new(
            &auth,
            credential,
            &clock,
            pin(),
            WorkflowAdminAction::CancelRun,
        )
        .unwrap();
        let now = clock.now_unix();
        assert!(admin
            .authorize_admin(
                &tenant,
                &principal,
                WorkflowAdminAction::CancelRun,
                &digest,
                now
            )
            .is_some());
        assert!(admin
            .authorize_admin(
                &tenant,
                &principal,
                WorkflowAdminAction::ArchiveRuns,
                &digest,
                now
            )
            .is_none());
        assert!(admin
            .authorize_admin(
                &id("foreign"),
                &principal,
                WorkflowAdminAction::CancelRun,
                &digest,
                now
            )
            .is_none());
        assert!(admin
            .authorize_admin(
                &tenant,
                &principal,
                WorkflowAdminAction::CancelRun,
                "wrong",
                now
            )
            .is_none());
        let worker_pin = || OriginPin {
            tenant: &tenant,
            app_router: &router,
            caller: &principal,
            subject: "subject",
            required_scope: "workflow.work",
        };
        let denied_worker = ArcumAuthWorker::new(&auth, credential, &clock, worker_pin()).unwrap();
        assert!(denied_worker
            .authorize_worker(&tenant, &principal, &digest, now)
            .is_none());
        let worker_auth = ArcumAuthMcpAuthenticator::new_for_mcp(
            Verifier {
                enabled: enabled.clone(),
                scope: "workflow.work",
            },
            "issuer",
            "audience",
            120,
        )
        .unwrap();
        let worker = ArcumAuthWorker::new(&worker_auth, credential, &clock, worker_pin()).unwrap();
        assert!(worker
            .authorize_worker(&tenant, &principal, &digest, now)
            .is_some());
        assert!(worker
            .authorize_worker(&tenant, &id("other"), &digest, now)
            .is_none());
        enabled.store(false, Ordering::SeqCst);
        assert!(worker
            .authorize_worker(&tenant, &principal, &digest, now)
            .is_none());
        assert!(admin
            .authorize_admin(
                &tenant,
                &principal,
                WorkflowAdminAction::CancelRun,
                &digest,
                now
            )
            .is_none());
    }
}
