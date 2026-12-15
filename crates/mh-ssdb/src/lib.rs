#![forbid(unsafe_code)]

//! SSDB authority boundary.
//!
//! Applications and Mini Horizon must not link the SSDB engine. The canonical
//! client lives in `TEST11R/ssdb-grid` and is reached through AMF's
//! `amf-storage` adapter, not by embedding a second database.

pub mod connector_registry;
pub mod worker_generations;

pub const SSDB_REPOSITORY: &str = "https://github.com/TEST11R/ssdb-grid";
/// Provenance pin recorded for the engine. Not a qualification.
pub const SSDB_COMMIT: &str = "02d5c72a74cc2d9440f143fc75207560eaa8e07b";
/// Engine commit used by the optional `MH_SSDB_BIN` laboratory probe.
/// Its `libssdb` client matched the AMF vendor byte for byte. Not a qualification.
pub const SSDB_PROBE_COMMIT: &str = "eecb1b9ce59345303d64145de9526d7ce277e90f";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceClaim {
    /// The engine is not qualified. A laboratory probe does not change this.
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
        assert_ne!(SSDB_PROBE_COMMIT, SSDB_COMMIT);
    }
}
