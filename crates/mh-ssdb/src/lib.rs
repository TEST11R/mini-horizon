#![forbid(unsafe_code)]

//! SSDB authority boundary.
//!
//! Applications and Mini Horizon must not link the SSDB engine. The canonical
//! client lives in `TEST11R/ssdb-grid` and is reached through AMF's
//! `amf-storage` adapter, not by embedding a second database.

pub mod connector_registry;

pub const SSDB_REPOSITORY: &str = "https://github.com/TEST11R/ssdb-grid";
pub const SSDB_COMMIT: &str = "02d5c72a74cc2d9440f143fc75207560eaa8e07b";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceClaim {
    /// No engine was running for this checkpoint.
    EngineNotQualified { commit: &'static str },
}

#[must_use]
pub const fn claim() -> PersistenceClaim {
    PersistenceClaim::EngineNotQualified {
        commit: SSDB_COMMIT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_is_not_claimed_qualified() {
        assert_eq!(
            claim(),
            PersistenceClaim::EngineNotQualified {
                commit: SSDB_COMMIT
            }
        );
    }
}
