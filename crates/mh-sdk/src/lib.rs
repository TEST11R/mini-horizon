#![forbid(unsafe_code)]

//! Composition root for embedded, sidecar and federated modes.
//!
//! `production` refuses to construct a runtime. CP-002 has no qualified
//! hybrid transport, ZERO executor, or live SSDB engine.

pub mod mcp_connectors;
pub mod mcp_dispatch;
pub mod mcp_gateway;

use mcp_connectors::ConnectorDirectory;
use mh_agent::AgentDirectory;
use mh_anp::AnpBinding;
use mh_central::ControlPlane;
use mh_contracts::DeploymentMode;
use mh_profile::NegotiationPolicy;
use mh_relay::RelayFabric;
use mh_session::GenerationFence;
use mh_ssdb::PersistenceClaim;
use mh_workload::Scheduler;
use mh_zero::{destination_permit, UnqualifiedZero};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SdkError {
    NotQualified,
    DestinationDenied,
}

pub struct Runtime {
    pub mode: DeploymentMode,
    pub anp: AnpBinding,
    pub zero: UnqualifiedZero,
    pub persistence: PersistenceClaim,
    pub profile: NegotiationPolicy,
    pub central: ControlPlane,
    pub relay: RelayFabric,
    pub agents: AgentDirectory,
    pub scheduler: Scheduler,
    pub sessions: GenerationFence,
    pub mcp_connectors: ConnectorDirectory,
}

impl Runtime {
    pub fn laboratory(mode: DeploymentMode) -> Self {
        Self {
            mode,
            anp: mh_anp::binding(),
            zero: UnqualifiedZero,
            persistence: mh_ssdb::claim(),
            profile: NegotiationPolicy::laboratory(),
            central: ControlPlane::default(),
            relay: RelayFabric::default(),
            agents: AgentDirectory::default(),
            scheduler: Scheduler::new(4),
            sessions: GenerationFence::new(),
            mcp_connectors: ConnectorDirectory::new(128)
                .expect("constant laboratory connector limit is valid"),
        }
    }

    pub const fn production() -> Result<Self, SdkError> {
        Err(SdkError::NotQualified)
    }

    pub fn local_execution_permit(&self) -> bool {
        destination_permit(&self.zero)
    }

    pub fn execute_with_permit(&self, permit: bool) -> Result<(), SdkError> {
        if permit && self.local_execution_permit() {
            Ok(())
        } else {
            Err(SdkError::DestinationDenied)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_constructor_is_refused() {
        assert!(matches!(Runtime::production(), Err(SdkError::NotQualified)));
    }

    #[test]
    fn embedded_runtime_does_not_gain_zero_authority() {
        let runtime = Runtime::laboratory(DeploymentMode::Embedded);
        assert!(!runtime.local_execution_permit());
        assert_eq!(
            runtime.execute_with_permit(true),
            Err(SdkError::DestinationDenied)
        );
        assert!(matches!(runtime.anp, AnpBinding::NotWired { .. }));
        assert!(matches!(
            runtime.persistence,
            PersistenceClaim::EngineNotQualified { .. }
        ));
    }
}
