//! Boundary to canonical ANP. This crate does not vendor or replace it.
//!
//! Inspected and linked revision `6f2b655b0bff0efe4d2a24af19ab16c7ff384a91`.
//! `anp_core::release_gate::ReleaseGate::ANP_READY` is read from that crate.
//! It is false. Configured transport and production application streams remain closed.
//! Explicit draft application sessions support bounded, locally authorized data exchanges.
//! The separate report profile remains compatible; production effects remain closed.
//! The explicit loopback draft adapter links the real canonical QUIC owner;
//! its authenticated control exchange is not a reviewed production session.

mod draft;
pub mod exchange;
pub mod managed;
pub mod pinned;
pub mod routing;

// Direct use of the linked canonical adapter, not a second transport.
pub use anp_core::{local::keys::KeyProvider, transport::TransportError};
pub use anp_transport_quic::{
    ApplicationClient, ApplicationClientSession, ApplicationGrant, ApplicationReceive,
    ApplicationRoute, ApplicationSend, ApplicationServer, ApplicationServerSession,
    ApplicationStream, ApplicationStreamGrant, LabReportClient, LabReportServer, ReportGrant,
    MAX_APPLICATION_BYTES, MAX_APPLICATION_CHUNK, MAX_REPORT_BYTES,
};

pub use draft::{
    accept_unreviewed_proof, denied_primary_suite_is_rejected, exchange_until_unreviewed_proof,
    open_data_plane, truncated_frame_rejected, DraftError, DraftStop,
};

pub const ANP_REPOSITORY: &str = "https://github.com/TEST11R/arcum-protocol-build";
pub const ANP_COMMIT: &str = "6f2b655b0bff0efe4d2a24af19ab16c7ff384a91";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnpBinding {
    /// The release gate is closed. Linking the crate is not a data plane.
    NotWired { commit: &'static str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnpInspection {
    pub commit: &'static str,
    /// Value of the linked `ReleaseGate::ANP_READY` constant.
    pub anp_ready_constant: bool,
    /// `anp-transport-quic` supplies the review-gated control adapter.
    pub quic_adapter_present: bool,
    /// Linking `anp-core` pulls `aws-lc-rs`.
    pub aws_lc_required_to_link: bool,
    /// `anp-core` is a dependency of this crate. No transport is started.
    pub linked_in_this_workspace: bool,
    /// In-process draft control ran. That is not a transport.
    pub draft_control_in_process: bool,
}

#[must_use]
pub const fn binding() -> AnpBinding {
    AnpBinding::NotWired { commit: ANP_COMMIT }
}

#[must_use]
pub const fn inspection() -> AnpInspection {
    AnpInspection {
        commit: ANP_COMMIT,
        anp_ready_constant: anp_core::release_gate::ReleaseGate::ANP_READY,
        quic_adapter_present: true,
        aws_lc_required_to_link: true,
        linked_in_this_workspace: true,
        draft_control_in_process: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_anp_gate_is_closed_after_link() {
        assert_eq!(binding(), AnpBinding::NotWired { commit: ANP_COMMIT });
        let inspected = inspection();
        assert!(!inspected.anp_ready_constant);
        assert!(inspected.quic_adapter_present);
        assert!(inspected.aws_lc_required_to_link);
        assert!(inspected.linked_in_this_workspace);
        assert!(inspected.draft_control_in_process);
        assert!(matches!(binding(), AnpBinding::NotWired { .. }));
        let stop = exchange_until_unreviewed_proof().unwrap();
        assert!(!stop.transport_opened);
        assert_eq!(open_data_plane(), Err(DraftError::TransportClosed));
    }
}
