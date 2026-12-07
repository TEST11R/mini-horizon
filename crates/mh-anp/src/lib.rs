//! Boundary to canonical ANP. This crate does not vendor or replace it.
//!
//! Inspected revision `d1d754c1c2b9490b78da8b6db2d8d20629683f0c`.
//! `anp_core::release_gate::ReleaseGate::ANP_READY` is the constant `false`.
//! `crates/anp-transport-quic` exists in that tree. `anp-core` depends on
//! `aws-lc-rs`, which needs CMake and a C toolchain to build. This workspace
//! does not link that crate. The constants below are the inspection record,
//! not a live call into ANP.

pub const ANP_REPOSITORY: &str = "https://github.com/TEST11R/arcum-protocol-build";
pub const ANP_COMMIT: &str = "d1d754c1c2b9490b78da8b6db2d8d20629683f0c";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnpBinding {
    /// Gates remain open. Mini Horizon must not pretend this is a data plane.
    NotWired { commit: &'static str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnpInspection {
    pub commit: &'static str,
    /// Copied from the inspected `ReleaseGate::ANP_READY` constant.
    pub anp_ready_constant: bool,
    /// `anp-transport-quic` is present in the inspected tree.
    pub quic_adapter_present: bool,
    /// Linking `anp-core` pulls `aws-lc-rs`.
    pub aws_lc_required_to_link: bool,
    /// This workspace did not compile or call ANP.
    pub linked_in_this_workspace: bool,
}

#[must_use]
pub const fn binding() -> AnpBinding {
    AnpBinding::NotWired { commit: ANP_COMMIT }
}

#[must_use]
pub const fn inspection() -> AnpInspection {
    AnpInspection {
        commit: ANP_COMMIT,
        anp_ready_constant: false,
        quic_adapter_present: true,
        aws_lc_required_to_link: true,
        linked_in_this_workspace: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_anp_is_not_marked_ready_or_linked() {
        assert_eq!(binding(), AnpBinding::NotWired { commit: ANP_COMMIT });
        let inspected = inspection();
        assert!(!inspected.anp_ready_constant);
        assert!(inspected.quic_adapter_present);
        assert!(inspected.aws_lc_required_to_link);
        assert!(!inspected.linked_in_this_workspace);
    }
}
