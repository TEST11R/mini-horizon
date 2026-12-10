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
pub struct PeerRegistration {
    pub host: BoundedName,
    pub namespace: BoundedName,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreshPolicy {
    pub route: RoutePolicy,
    pub fetched_at_unix: u64,
    pub ttl_secs: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceAdvertisement {
    pub namespace: BoundedName,
    pub service: BoundedName,
    pub revision: u64,
    pub digest_hex: String,
    pub fetched_at_unix: u64,
    pub ttl_secs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CentralError {
    UnknownApplication,
    UnknownPeer,
    Stale,
    Unavailable,
    Malformed,
}

#[derive(Clone, Debug, Default)]
pub struct ControlPlane {
    apps: BTreeMap<String, AppRegistration>,
    peers: BTreeMap<String, PeerRegistration>,
    policy: BTreeMap<String, FreshPolicy>,
    services: BTreeMap<String, ServiceAdvertisement>,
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

    /// A peer record is membership metadata. It does not authorize execution,
    /// and it is not consulted when the policy link is down.
    pub fn register_peer(&mut self, peer: PeerRegistration) -> Result<(), CentralError> {
        if !self.apps.contains_key(peer.namespace.as_str()) {
            return Err(CentralError::UnknownApplication);
        }
        let key = peer_key(peer.namespace.as_str(), peer.host.as_str());
        self.peers.insert(key, peer);
        Ok(())
    }

    pub fn peer_policy(
        &self,
        namespace: &str,
        host: &str,
        now_unix: u64,
    ) -> Result<&RoutePolicy, CentralError> {
        let route = self.fresh_policy(namespace, now_unix)?;
        if !self.peers.contains_key(&peer_key(namespace, host)) {
            return Err(CentralError::UnknownPeer);
        }
        Ok(route)
    }

    /// Catalogue metadata. This is not an AMF grant and not an execution permit.
    pub const fn service_advertisement_is_grant() -> bool {
        false
    }

    pub fn publish_service(
        &mut self,
        advertisement: ServiceAdvertisement,
    ) -> Result<(), CentralError> {
        if advertisement.revision == 0 || !hex64(&advertisement.digest_hex) {
            return Err(CentralError::Malformed);
        }
        if !self.apps.contains_key(advertisement.namespace.as_str()) {
            return Err(CentralError::UnknownApplication);
        }
        let key = service_key(
            advertisement.namespace.as_str(),
            advertisement.service.as_str(),
        );
        self.services.insert(key, advertisement);
        Ok(())
    }

    pub fn fresh_service(
        &self,
        namespace: &str,
        service: &str,
        now_unix: u64,
    ) -> Result<&ServiceAdvertisement, CentralError> {
        if !self.link_up {
            return Err(CentralError::Unavailable);
        }
        self.apps
            .get(namespace)
            .ok_or(CentralError::UnknownApplication)?;
        let cached = self
            .services
            .get(&service_key(namespace, service))
            .ok_or(CentralError::Unavailable)?;
        if now_unix.saturating_sub(cached.fetched_at_unix) > cached.ttl_secs {
            return Err(CentralError::Stale);
        }
        Ok(cached)
    }
}

fn peer_key(namespace: &str, host: &str) -> String {
    format!("{namespace}:{host}")
}

fn service_key(namespace: &str, service: &str) -> String {
    format!("service:{namespace}:{service}")
}

fn hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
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

    #[test]
    fn peer_membership_does_not_survive_link_loss() {
        let mut plane = plane();
        plane
            .register_peer(PeerRegistration {
                host: BoundedName::parse("host-east").unwrap(),
                namespace: BoundedName::parse("terminal").unwrap(),
                revision: 1,
            })
            .unwrap();
        assert!(plane
            .register_peer(PeerRegistration {
                host: BoundedName::parse("orphan").unwrap(),
                namespace: BoundedName::parse("missing").unwrap(),
                revision: 1,
            })
            .is_err());
        assert_eq!(
            plane
                .peer_policy("terminal", "host-east", 105)
                .unwrap()
                .version,
            4
        );
        assert_eq!(
            plane.peer_policy("terminal", "host-west", 105),
            Err(CentralError::UnknownPeer)
        );
        plane.set_link(false);
        assert_eq!(
            plane.peer_policy("terminal", "host-east", 105),
            Err(CentralError::Unavailable)
        );
    }

    #[test]
    fn a_service_advertisement_is_not_a_grant_and_dies_with_the_link() {
        let mut plane = plane();
        assert!(!ControlPlane::service_advertisement_is_grant());
        let digest = "ab".repeat(32);
        assert_eq!(
            plane.publish_service(ServiceAdvertisement {
                namespace: BoundedName::parse("terminal").unwrap(),
                service: BoundedName::parse("echo").unwrap(),
                revision: 0,
                digest_hex: digest.clone(),
                fetched_at_unix: 100,
                ttl_secs: 10,
            }),
            Err(CentralError::Malformed)
        );
        plane
            .publish_service(ServiceAdvertisement {
                namespace: BoundedName::parse("terminal").unwrap(),
                service: BoundedName::parse("echo").unwrap(),
                revision: 2,
                digest_hex: digest,
                fetched_at_unix: 100,
                ttl_secs: 10,
            })
            .unwrap();
        assert_eq!(
            plane
                .fresh_service("terminal", "echo", 105)
                .unwrap()
                .revision,
            2
        );
        plane.set_link(false);
        assert_eq!(
            plane.fresh_service("terminal", "echo", 105),
            Err(CentralError::Unavailable)
        );
    }
}
