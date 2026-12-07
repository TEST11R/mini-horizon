#![forbid(unsafe_code)]

//! Central Horizon control-plane records.
//!
//! Loss of the control plane does not widen authority. Operations that need
//! fresh policy fail closed instead of reusing a cached decision.

mod http;

pub use http::{listen, listen_on, InspectError};

use std::collections::BTreeMap;

use mh_contracts::BoundedName;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppRegistration {
    pub namespace: BoundedName,
    pub owner: BoundedName,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutePolicy {
    pub namespace: BoundedName,
    pub version: u64,
    pub relays: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreshPolicy {
    pub route: RoutePolicy,
    pub fetched_at_unix: u64,
    pub ttl_secs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CentralError {
    UnknownApplication,
    Stale,
    Unavailable,
}

#[derive(Clone, Debug, Default)]
pub struct ControlPlane {
    apps: BTreeMap<String, AppRegistration>,
    policy: BTreeMap<String, FreshPolicy>,
    link_up: bool,
}

impl ControlPlane {
    pub const fn link_is_up(&self) -> bool {
        self.link_up
    }

    pub fn applications(&self) -> impl Iterator<Item = &AppRegistration> {
        self.apps.values()
    }

    pub const fn set_link(&mut self, up: bool) {
        self.link_up = up;
    }

    pub fn register_app(&mut self, app: AppRegistration) {
        self.apps.insert(app.namespace.as_str().to_owned(), app);
    }

    pub fn publish_policy(&mut self, policy: FreshPolicy) {
        self.policy
            .insert(policy.route.namespace.as_str().to_owned(), policy);
    }

    pub fn fresh_policy(
        &self,
        namespace: &str,
        now_unix: u64,
    ) -> Result<&RoutePolicy, CentralError> {
        if !self.link_up {
            return Err(CentralError::Unavailable);
        }
        let cached = self
            .policy
            .get(namespace)
            .ok_or(CentralError::Unavailable)?;
        if now_unix.saturating_sub(cached.fetched_at_unix) > cached.ttl_secs {
            return Err(CentralError::Stale);
        }
        self.apps
            .get(namespace)
            .ok_or(CentralError::UnknownApplication)?;
        Ok(&cached.route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plane() -> ControlPlane {
        let mut plane = ControlPlane::default();
        plane.set_link(true);
        plane.register_app(AppRegistration {
            namespace: BoundedName::parse("terminal").unwrap(),
            owner: BoundedName::parse("arcum").unwrap(),
            revision: 1,
        });
        plane.publish_policy(FreshPolicy {
            route: RoutePolicy {
                namespace: BoundedName::parse("terminal").unwrap(),
                version: 4,
                relays: vec!["relay-east".to_owned()],
            },
            fetched_at_unix: 100,
            ttl_secs: 10,
        });
        plane
    }

    #[test]
    fn central_loss_does_not_reuse_cached_policy() {
        let mut plane = plane();
        assert_eq!(plane.fresh_policy("terminal", 105).unwrap().version, 4);
        plane.set_link(false);
        assert_eq!(
            plane.fresh_policy("terminal", 105),
            Err(CentralError::Unavailable)
        );
    }

    #[test]
    fn expired_policy_fails_closed_while_link_is_up() {
        let plane = plane();
        assert_eq!(
            plane.fresh_policy("terminal", 111),
            Err(CentralError::Stale)
        );
        assert_eq!(
            plane.fresh_policy("missing", 105),
            Err(CentralError::Unavailable)
        );
    }
}
