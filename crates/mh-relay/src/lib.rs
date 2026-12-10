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
    pub generation: u64,
}

#[derive(Clone, Debug, Default)]
pub struct RelayFabric {
    enrollments: BTreeMap<(String, String, String), Enrollment>,
    trusts: BTreeSet<(String, String)>,
    offers: Vec<RelayOffer>,
    unavailable: BTreeSet<String>,
    held: BTreeMap<String, u32>,
}

impl RelayFabric {
    pub fn enroll(&mut self, enrollment: Enrollment) -> Result<(), RelayDeny> {
        let key = (
            enrollment.app.as_str().to_owned(),
            enrollment.tenant.as_str().to_owned(),
            enrollment.device.as_str().to_owned(),
        );
        if let Some(existing) = self.enrollments.get(&key) {
            if enrollment.generation <= existing.generation {
                return Err(RelayDeny::Stale);
            }
        }
        self.enrollments.insert(key, enrollment);
        Ok(())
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

    /// Record an offer. Generation zero is rejected. An equal or older
    /// generation for the same application and relay is rejected and leaves
    /// the current capacity in place. A newer generation is refused while a
    /// hold is outstanding so a replacement cannot drop a reservation.
    pub fn offer(&mut self, offer: RelayOffer) -> Result<(), RelayDeny> {
        if offer.generation == 0 {
            return Err(RelayDeny::Stale);
        }
        let key = hold_key(offer.app.as_str(), offer.relay.as_str());
        if let Some(index) = self.offers.iter().position(|existing| {
            existing.app.as_str() == offer.app.as_str()
                && existing.relay.as_str() == offer.relay.as_str()
        }) {
            if offer.generation <= self.offers[index].generation {
                return Err(RelayDeny::Stale);
            }
            if self.held.get(&key).copied().unwrap_or(0) > 0 {
                return Err(RelayDeny::Unavailable);
            }
            self.offers[index] = offer;
            return Ok(());
        }
        self.offers.push(offer);
        Ok(())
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

    /// Reserve one unit on the offer `select` would return.
    /// Capacity is not shared across applications.
    pub fn reserve(&mut self, app: &str, now_unix: u64) -> Result<RelayId, RelayDeny> {
        let name = self.select(app, now_unix)?.relay.as_str().to_owned();
        let key = hold_key(app, &name);
        let next_held = self
            .held
            .get(&key)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(RelayDeny::NoCapacity)?;
        let offer = self
            .offers
            .iter_mut()
            .find(|offer| offer.app.as_str() == app && offer.relay.as_str() == name)
            .ok_or(RelayDeny::Unknown)?;
        if offer.capacity == 0 {
            return Err(RelayDeny::NoCapacity);
        }
        offer.capacity -= 1;
        self.held.insert(key, next_held);
        RelayId::parse(name).map_err(|_| RelayDeny::Unknown)
    }

    /// Return one reserved unit. A release without a hold does not add capacity.
    pub fn release(&mut self, app: &str, relay: &str) -> Result<(), RelayDeny> {
        let key = hold_key(app, relay);
        let held = self.held.get_mut(&key).ok_or(RelayDeny::Unknown)?;
        if *held == 0 {
            return Err(RelayDeny::Unknown);
        }
        *held -= 1;
        let offer = self
            .offers
            .iter_mut()
            .find(|offer| offer.app.as_str() == app && offer.relay.as_str() == relay)
            .ok_or(RelayDeny::Unknown)?;
        offer.capacity = offer.capacity.checked_add(1).ok_or(RelayDeny::NoCapacity)?;
        Ok(())
    }

    fn trusted(&self, left: &str, right: &str) -> bool {
        let mut pair = [left.to_owned(), right.to_owned()];
        pair.sort();
        self.trusts.contains(&(pair[0].clone(), pair[1].clone()))
    }
}

fn hold_key(app: &str, relay: &str) -> String {
    format!("{app}\n{relay}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(v: &str) -> BoundedName {
        BoundedName::parse(v).unwrap()
    }

    fn fabric() -> RelayFabric {
        let mut fabric = RelayFabric::default();
        fabric
            .enroll(Enrollment {
                app: name("terminal"),
                tenant: name("tenant-a"),
                device: name("device-1"),
                relay: RelayId::parse("relay-east").unwrap(),
                generation: 1,
                capabilities: BTreeSet::from(["echo".to_owned()]),
                fresh_until_unix: 100,
                capacity: 2,
            })
            .unwrap();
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
        fabric
            .offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 1,
                generation: 1,
            })
            .unwrap();
        fabric
            .offer(RelayOffer {
                relay: RelayId::parse("relay-west").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 4,
                generation: 1,
            })
            .unwrap();
        fabric
            .offer(RelayOffer {
                relay: RelayId::parse("relay-other").unwrap(),
                app: name("other-app"),
                fresh_until_unix: 100,
                capacity: 9,
                generation: 1,
            })
            .unwrap();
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

    #[test]
    fn a_lower_generation_does_not_replace_enrollment() {
        let mut fabric = fabric();
        let mut older = Enrollment {
            app: name("terminal"),
            tenant: name("tenant-a"),
            device: name("device-1"),
            relay: RelayId::parse("relay-west").unwrap(),
            generation: 1,
            capabilities: BTreeSet::new(),
            fresh_until_unix: 500,
            capacity: 9,
        };
        assert_eq!(fabric.enroll(older.clone()), Err(RelayDeny::Stale));
        older.generation = 0;
        assert_eq!(fabric.enroll(older), Err(RelayDeny::Stale));
        assert_eq!(
            fabric
                .route(
                    "terminal",
                    "terminal",
                    "tenant-a",
                    "device-1",
                    "relay-east",
                    "relay-east",
                    50
                )
                .unwrap()
                .generation,
            1
        );
    }

    #[test]
    fn reserve_does_not_borrow_another_application_or_inflate_on_release() {
        let mut fabric = RelayFabric::default();
        fabric
            .offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 1,
                generation: 1,
            })
            .unwrap();
        fabric
            .offer(RelayOffer {
                relay: RelayId::parse("relay-other").unwrap(),
                app: name("other-app"),
                fresh_until_unix: 100,
                capacity: 1,
                generation: 1,
            })
            .unwrap();
        assert_eq!(
            fabric.reserve("terminal", 50).unwrap().as_str(),
            "relay-east"
        );
        assert_eq!(fabric.reserve("terminal", 50), Err(RelayDeny::NoCapacity));
        assert_eq!(
            fabric.reserve("other-app", 50).unwrap().as_str(),
            "relay-other"
        );
        assert_eq!(
            fabric.release("terminal", "relay-other"),
            Err(RelayDeny::Unknown)
        );
        fabric.release("terminal", "relay-east").unwrap();
        assert_eq!(
            fabric.reserve("terminal", 50).unwrap().as_str(),
            "relay-east"
        );
        assert_eq!(
            fabric.release("missing", "relay-east"),
            Err(RelayDeny::Unknown)
        );
    }

    #[test]
    fn a_lower_offer_generation_does_not_replace_capacity() {
        let mut fabric = RelayFabric::default();
        fabric
            .offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 2,
                generation: 3,
            })
            .unwrap();
        assert_eq!(
            fabric.offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 9,
                generation: 3,
            }),
            Err(RelayDeny::Stale)
        );
        assert_eq!(
            fabric.offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 9,
                generation: 0,
            }),
            Err(RelayDeny::Stale)
        );
        assert_eq!(fabric.select("terminal", 50).unwrap().capacity, 2);
        assert_eq!(
            fabric.reserve("terminal", 50).unwrap().as_str(),
            "relay-east"
        );
        assert_eq!(
            fabric.offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 9,
                generation: 4,
            }),
            Err(RelayDeny::Unavailable)
        );
        assert_eq!(fabric.select("terminal", 50).unwrap().capacity, 1);
        fabric.release("terminal", "relay-east").unwrap();
        fabric
            .offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: name("terminal"),
                fresh_until_unix: 100,
                capacity: 4,
                generation: 4,
            })
            .unwrap();
        assert_eq!(fabric.select("terminal", 50).unwrap().capacity, 4);
    }
}
