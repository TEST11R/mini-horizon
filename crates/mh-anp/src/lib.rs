#![forbid(unsafe_code)]

//! Boundary to canonical ANP. This crate does not vendor or replace it.
//!
//! Inspected revision `d1d754c1c2b9490b78da8b6db2d8d20629683f0c` of
//! `TEST11R/arcum-protocol-build` records `ANP_READY` false and G0–G6 open.
//! AMF's own audit at that lineage found no application DATA stream contract
//! and no persistent connection-owning authenticated session to adapt yet.

pub const ANP_REPOSITORY: &str = "https://github.com/TEST11R/arcum-protocol-build";
pub const ANP_COMMIT: &str = "d1d754c1c2b9490b78da8b6db2d8d20629683f0c";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnpBinding {
    /// Gates remain open. Mini Horizon must not pretend this is a data plane.
    NotWired { commit: &'static str },
}

#[must_use]
pub const fn binding() -> AnpBinding {
    AnpBinding::NotWired { commit: ANP_COMMIT }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_anp_is_not_marked_ready() {
        assert_eq!(binding(), AnpBinding::NotWired { commit: ANP_COMMIT });
    }
}
