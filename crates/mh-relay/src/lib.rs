#![forbid(unsafe_code)]

//! Application relay registry and explicit relay-to-relay trust.
//!
//! Ordinary application data is not required to pass through Central Horizon.
//! Cross-application forwarding is denied. Missing trust is denied.

use std::collections::{BTreeMap, BTreeSet};

use mh_contracts::BoundedName;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayId(BoundedName);

impl RelayId {
    pub fn parse(value: impl Into<String>) -> Result<Self, mh_contracts::ContractError> {
        Ok(Self(BoundedName::parse(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enrollment {
    pub app: BoundedName,
    pub tenant: BoundedName,
    pub device: BoundedName,
    pub relay: RelayId,
    pub generation: u64,
    pub capabilities: BTreeSet<String>,
    pub fresh_until_unix: u64,
    pub capacity: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayDeny {
    Unknown,
    Stale,
    CrossApplication,
    CrossTenant,
    UntrustedHop,
    NoCapacity,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayOffer {
    pub relay: RelayId,
    pub app: BoundedName,
    pub fresh_until_unix: u64,
    pub capacity: u32,
}

#[derive(Clone, Debug, Default)]
pub struct RelayFabric {
    enrollments: BTreeMap<(String, String, String), Enrollment>,
    trusts: BTreeSet<(String, String)>,
    offers: Vec<RelayOffer>,
    unavailable: BTreeSet<String>,
}

impl RelayFabric {
    pub fn enroll(&mut self, enrollment: Enrollment) {
        let key = (
            enrollment.app.as_str().to_owned(),
            enrollment.tenant.as_str().to_owned(),
            enrollment.device.as_str().to_owned(),
        );
        self.enrollments.insert(key, enrollment);
    }

    pub fn trust(&mut self, left: &RelayId, right: &RelayId) {
        let mut pair = [left.as_str().to_owned(), right.as_str().to_owned()];
        pair.sort();
        self.trusts.insert((pair[0].clone(), pair[1].clone()));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn route(
        &self,
        from_app: &str,
        to_app: &str,
        tenant: &str,
        device: &str,
        from_relay: &str,
        to_relay: &str,
        now_unix: u64,
    ) -> Result<&Enrollment, RelayDeny> {
        if from_app != to_app {
            return Err(RelayDeny::CrossApplication);
        }
        let enrollment = self
            .enrollments
            .get(&(from_app.to_owned(), tenant.to_owned(), device.to_owned()))
            .ok_or(RelayDeny::Unknown)?;
        if enrollment.tenant.as_str() != tenant {
            return Err(RelayDeny::CrossTenant);
        }
        if now_unix > enrollment.fresh_until_unix {
            return Err(RelayDeny::Stale);
        }
        if enrollment.capacity == 0 {
            return Err(RelayDeny::NoCapacity);
        }
        if from_relay != to_relay && !self.trusted(from_relay, to_relay) {
            return Err(RelayDeny::UntrustedHop);
        }
        if enrollment.relay.as_str() != from_relay && enrollment.relay.as_str() != to_relay {
            return Err(RelayDeny::Unknown);
        }
        Ok(enrollment)
    }

    pub fn offer(&mut self, offer: RelayOffer) {
        self.offers.push(offer);
    }

    pub fn mark_unavailable(&mut self, relay: &str) {
        self.unavailable.insert(relay.to_owned());
    }

    /// Pick one fresh relay for this application. A failed relay is skipped.
    /// An offer for a different application is never selected.
    pub fn select(&self, app: &str, now_unix: u64) -> Result<&RelayOffer, RelayDeny> {
        let mut best: Option<&RelayOffer> = None;
        let mut saw_app = false;
        let mut saw_fresh = false;
        let mut saw_blocked = false;
        for offer in &self.offers {
            if offer.app.as_str() != app {
                continue;
            }
            saw_app = true;
            if now_unix > offer.fresh_until_unix {
                continue;
            }
            saw_fresh = true;
            if self.unavailable.contains(offer.relay.as_str()) {
                saw_blocked = true;
                continue;
            }
            if offer.capacity == 0 {
                continue;
            }
            best = Some(match best {
                None => offer,
                Some(current) => {
                    if offer.capacity > current.capacity
                        || (offer.capacity == current.capacity
                            && offer.relay.as_str() < current.relay.as_str())
                    {
                        offer
                    } else {
                        current
                    }
                }
            });
        }
        if let Some(selected) = best {
            return Ok(selected);
        }
        if !saw_app {
            return Err(RelayDeny::Unknown);
        }
        if !saw_fresh {
            return Err(RelayDeny::Stale);
        }
        if saw_blocked {
            return Err(RelayDeny::Unavailable);
        }
        Err(RelayDeny::NoCapacity)
    }

    fn trusted(&self, left: &str, right: &str) -> bool {
        let mut pair = [left.to_owned(), right.to_owned()];
        pair.sort();
        self.trusts.contains(&(pair[0].clone(), pair[1].clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(v: &str) -> BoundedName {
        BoundedName::parse(v).unwrap()
    }

    fn fabric() -> RelayFabric {
        let mut fabric = RelayFabric::default();
        fabric.enroll(Enrollment {
            app: name("terminal"),
            tenant: name("tenant-a"),
            device: name("device-1"),
            relay: RelayId::parse("relay-east").unwrap(),
            generation: 1,
            capabilities: BTreeSet::from(["echo".to_owned()]),
            fresh_until_unix: 100,
            capacity: 2,
        });
        fabric
    }

    #[test]
    fn cross_application_and_untrusted_hops_are_denied() {
        let mut fabric = fabric();
        assert_eq!(
            fabric
                .route(
                    "terminal",
                    "other",
                    "tenant-a",
                    "device-1",
                    "relay-east",
                    "relay-east",
                    50
                )
                .unwrap_err(),
            RelayDeny::CrossApplication
        );
        assert_eq!(
            fabric
                .route(
                    "terminal",
                    "terminal",
                    "tenant-a",
                    "device-1",
                    "relay-east",
                    "relay-west",
                    50
                )
                .unwrap_err(),
            RelayDeny::UntrustedHop
        );
        fabric.trust(
            &RelayId::parse("relay-east").unwrap(),
            &RelayId::parse("relay-west").unwrap(),
        );
        assert!(fabric
            .route(
                "terminal",
                "terminal",
                "tenant-a",
                "device-1",
                "relay-east",
                "relay-west",
                50
            )
            .is_ok());
    }

    #[test]
    fn stale_or_unknown_enrollment_fails_closed() {
        let fabric = fabric();
        assert_eq!(
            fabric
                .route(
                    "terminal",
                    "terminal",
                    "tenant-a",
                    "device-1",
                    "relay-east",
                    "relay-east",
                    101
                )
                .unwrap_err(),
            RelayDeny::Stale
        );
        assert_eq!(
            fabric
                .route(
                    "terminal",
                    "terminal",
                    "tenant-b",
                    "device-1",
                    "relay-east",
                    "relay-east",
                    50
                )
                .unwrap_err(),
            RelayDeny::Unknown
        );
    }

    #[test]
    fn selection_fails_over_inside_one_application() {
        let mut fabric = RelayFabric::default();
        fabric.offer(RelayOffer {
            relay: RelayId::parse("relay-east").unwrap(),
            app: name("terminal"),
            fresh_until_unix: 100,
            capacity: 1,
        });
        fabric.offer(RelayOffer {
            relay: RelayId::parse("relay-west").unwrap(),
            app: name("terminal"),
            fresh_until_unix: 100,
            capacity: 4,
        });
        fabric.offer(RelayOffer {
            relay: RelayId::parse("relay-other").unwrap(),
            app: name("other-app"),
            fresh_until_unix: 100,
            capacity: 9,
        });
        assert_eq!(
            fabric.select("terminal", 50).unwrap().relay.as_str(),
            "relay-west"
        );
        fabric.mark_unavailable("relay-west");
        assert_eq!(
            fabric.select("terminal", 50).unwrap().relay.as_str(),
            "relay-east"
        );
        fabric.mark_unavailable("relay-east");
        assert_eq!(
            fabric.select("terminal", 50).unwrap_err(),
            RelayDeny::Unavailable
        );
        assert_eq!(
            fabric.select("other-app", 50).unwrap().relay.as_str(),
            "relay-other"
        );
        assert_eq!(
            fabric.select("missing", 50).unwrap_err(),
            RelayDeny::Unknown
        );
        assert_eq!(
            fabric.select("terminal", 101).unwrap_err(),
            RelayDeny::Stale
        );
    }
}
