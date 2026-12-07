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
}

#[derive(Clone, Debug, Default)]
pub struct RelayFabric {
    enrollments: BTreeMap<(String, String, String), Enrollment>,
    trusts: BTreeSet<(String, String)>,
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
}
