#![forbid(unsafe_code)]

//! Host identity classification.
//!
//! Two names on one machine are not the section 17 acceptance gate.
//! `satisfies_section_17` stays false until that procedure is actually run
//! on two independently configured hosts. This crate does not run it.

use mh_contracts::{BoundedName, ContractError};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostId {
    name: BoundedName,
    machine: u64,
}

impl HostId {
    pub fn new(name: &str, machine: u64) -> Result<Self, ContractError> {
        Ok(Self {
            name: BoundedName::parse(name)?,
            machine,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostRelation {
    IdenticalIdentity,
    SameMachine,
    DistinctHostIds,
}

#[must_use]
pub fn relate(left: &HostId, right: &HostId) -> HostRelation {
    if left.machine == right.machine && left.name == right.name {
        HostRelation::IdenticalIdentity
    } else if left.machine == right.machine {
        HostRelation::SameMachine
    } else {
        HostRelation::DistinctHostIds
    }
}

/// Section 17 is a procedure, not a boolean a single process can set.
#[must_use]
pub const fn satisfies_section_17(_relation: HostRelation, _hybrid_anp_qualified: bool) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_machine_is_not_two_host_acceptance() {
        let east = HostId::new("host-east", 1).unwrap();
        let also_east = HostId::new("host-east", 1).unwrap();
        let peer = HostId::new("host-west", 1).unwrap();
        let other = HostId::new("host-west", 2).unwrap();
        assert_eq!(relate(&east, &also_east), HostRelation::IdenticalIdentity);
        assert_eq!(relate(&east, &peer), HostRelation::SameMachine);
        assert_eq!(relate(&east, &other), HostRelation::DistinctHostIds);
        assert!(!satisfies_section_17(HostRelation::DistinctHostIds, true));
        assert!(!satisfies_section_17(HostRelation::SameMachine, false));
    }
}
