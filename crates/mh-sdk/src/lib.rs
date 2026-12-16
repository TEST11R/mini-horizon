#![forbid(unsafe_code)]

//! Composition root for embedded, sidecar and federated modes.
//!
//! `production` refuses to construct a runtime. A one-host rustls handshake
//! does not qualify ZERO, live SSDB, or canonical ANP.

pub mod mcp_connectors;
pub mod mcp_dispatch;
pub mod mcp_gateway;
pub mod mcp_local;
pub mod worker;

use mcp_connectors::ConnectorDirectory;
use mh_agent::AgentDirectory;
use mh_anp::AnpBinding;
use mh_central::ControlPlane;
use mh_contracts::DeploymentMode;
use mh_effect::{self, EffectGate, RemoteEffect};
use mh_host::HostRelation;
use mh_product::Product;
use mh_profile::NegotiationPolicy;
use mh_relay::RelayFabric;
use mh_session::GenerationFence;
use mh_ssdb::PersistenceClaim;
use mh_workload::Scheduler;
use mh_zero::{destination_permit, UnqualifiedZero};
use std::sync::Mutex;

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
    worker_links: std::collections::BTreeMap<String, worker::WorkerLink>,
    /// Local connector lifecycle only; canonical AMF and independent Auth still enforce calls.
    pub mcp_connectors: std::sync::Arc<Mutex<ConnectorDirectory>>,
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
            worker_links: Default::default(),
            mcp_connectors: std::sync::Arc::new(Mutex::new(
                ConnectorDirectory::new(128).expect("constant connector limit is valid"),
            )),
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

    pub fn authorize_remote(&self, effect: RemoteEffect) -> Result<(), SdkError> {
        let gate = EffectGate {
            anp_ready: anp_is_ready(self.anp),
            zero_permits: self.local_execution_permit(),
            guard_accepted: false,
            application_authority: false,
        };
        mh_effect::authorize(effect, gate).map_err(|_| SdkError::DestinationDenied)
    }

    /// Deliver one completed, locally authorized guest job directly through
    /// the linked ANP report endpoint. No network request can launch a guest.
    /// A running job is retained, a collected job is never automatically
    /// retried, and production/remote-effect permissions remain unchanged.
    #[cfg(target_os = "linux")]
    pub async fn deliver_guest_report<P: mh_anp::KeyProvider + Send + Sync + 'static>(
        &self,
        supervisor: &mut mh_zero::supervisor::GuestSupervisor,
        job: mh_zero::supervisor::GuestJobId,
        server: &mh_anp::LabReportServer<P>,
        destination: String,
        report_id: [u8; 16],
        lifetime: std::time::Duration,
    ) -> Result<(), mh_anp::TransportError> {
        let report = supervisor
            .collect(job)
            .map_err(|_| mh_anp::TransportError::Io)?
            .ok_or(mh_anp::TransportError::Policy)?;
        let bytes = report
            .encode()
            .map_err(|_| mh_anp::TransportError::Policy)?;
        let grant = mh_anp::ReportGrant::new(destination, report_id, bytes, lifetime)?;
        server.serve_once(grant).await
    }

    /// Fetch an exact report over the separate local pinned ANP profile.
    /// A decoded process report never becomes an execution permit.
    #[cfg(target_os = "linux")]
    pub async fn fetch_guest_report<P: mh_anp::KeyProvider + Send + Sync + 'static>(
        &self,
        client: &mh_anp::LabReportClient<P>,
        destination: &str,
        report_id: [u8; 16],
    ) -> Result<mh_zero::conventional::GuestReport, mh_anp::TransportError> {
        let bytes = client.fetch(destination, report_id).await?;
        mh_zero::conventional::GuestReport::decode(&bytes)
            .map_err(|_| mh_anp::TransportError::Policy)
    }

    /// Send a completed, locally collected result over an already authenticated
    /// application session. The empty request and exact route are locally approved.
    /// This is result delivery only; it does not authorize guest launch.
    #[cfg(target_os = "linux")]
    pub async fn deliver_application_report(
        &self,
        session: &mut mh_anp::ApplicationServerSession,
        supervisor: &mut mh_zero::supervisor::GuestSupervisor,
        job: mh_zero::supervisor::GuestJobId,
        destination: String,
        report_id: [u8; 16],
        lifetime: std::time::Duration,
    ) -> Result<(), mh_anp::TransportError> {
        let route = mh_anp::ApplicationRoute::new(
            "minihorizon".into(),
            "guest-report".into(),
            destination,
            report_id,
        )?;
        let report = supervisor
            .collect(job)
            .map_err(|_| mh_anp::TransportError::Io)?
            .ok_or(mh_anp::TransportError::Policy)?;
        let bytes = report
            .encode()
            .map_err(|_| mh_anp::TransportError::Policy)?;
        let grant = mh_anp::ApplicationGrant::new(route, Vec::new(), bytes, lifetime)?;
        session.serve_next(grant).await?;
        Ok(())
    }

    /// Receive and validate a result before acknowledging the application stream.
    #[cfg(target_os = "linux")]
    pub async fn fetch_application_report(
        &self,
        session: &mut mh_anp::ApplicationClientSession,
        destination: String,
        report_id: [u8; 16],
    ) -> Result<mh_zero::conventional::GuestReport, mh_anp::TransportError> {
        let route = mh_anp::ApplicationRoute::new(
            "minihorizon".into(),
            "guest-report".into(),
            destination,
            report_id,
        )?;
        let bytes = session
            .exchange(&route, &[], |payload| {
                mh_zero::conventional::GuestReport::validate_encoded(payload)
                    .map_err(|_| mh_anp::TransportError::Policy)
            })
            .await?;
        mh_zero::conventional::GuestReport::decode(&bytes)
            .map_err(|_| mh_anp::TransportError::Policy)
    }

    pub fn attach_terminal(&self) -> Result<(), mh_product::ProductError> {
        let _ = self;
        mh_product::attach(Product::TerminalV4, false)
    }

    #[must_use]
    pub const fn two_host_accepted(&self) -> bool {
        let _ = self;
        mh_host::satisfies_section_17(HostRelation::DistinctHostIds, true)
    }
}

fn anp_is_ready(binding: AnpBinding) -> bool {
    match binding {
        AnpBinding::NotWired { .. } => false,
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
        assert_eq!(
            runtime.authorize_remote(RemoteEffect::Command),
            Err(SdkError::DestinationDenied)
        );
        assert_eq!(
            runtime.authorize_remote(RemoteEffect::Filesystem),
            Err(SdkError::DestinationDenied)
        );
        assert!(runtime.attach_terminal().is_err());
        assert!(!runtime.two_host_accepted());
    }

    #[test]
    fn draft_control_and_group_membership_do_not_open_execution() {
        use mh_agent::{Agent, AgentId};
        use mh_contracts::{BoundedName, IdentityKind};
        use std::collections::BTreeSet;

        let stop = mh_anp::exchange_until_unreviewed_proof().unwrap();
        assert!(!stop.transport_opened);
        assert!(!stop.anp_ready);
        assert!(!stop.proof_reviewed);
        assert_eq!(
            mh_anp::open_data_plane(),
            Err(mh_anp::DraftError::TransportClosed)
        );
        let mut runtime = Runtime::laboratory(DeploymentMode::Embedded);
        let id = AgentId::parse("planner").unwrap();
        runtime
            .agents
            .register(Agent {
                id: id.clone(),
                kind: IdentityKind::Agent,
                tenant: BoundedName::parse("tenant-a").unwrap(),
                capabilities: BTreeSet::from(["echo".to_owned()]),
                credential_version: 1,
                revoked: false,
                budget_remaining: 1,
                last_seen_unix: 10,
            })
            .unwrap();
        runtime.agents.join_group("tenant-a", "desk", &id).unwrap();
        assert_eq!(
            runtime.authorize_remote(RemoteEffect::Command),
            Err(SdkError::DestinationDenied)
        );
        assert!(matches!(runtime.anp, AnpBinding::NotWired { .. }));
        assert!(!runtime.two_host_accepted());
        assert!(matches!(Runtime::production(), Err(SdkError::NotQualified)));
    }

    #[test]
    fn a_planned_workflow_does_not_execute_or_widen_the_agent() {
        use amf_contracts::Identifier;
        use amf_core::services::{ServiceKind, ServiceSpec};
        use amf_core::workflow::{
            ApprovalRequirement, StepEffect, WorkflowDefinition, WorkflowStep,
        };
        use mh_amf::workflow::{execute_plan, plan_workflow, ExecutionRefusal};

        let id = |value: &str| Identifier::parse(value).unwrap();
        let mut registry = amf_core::services::ServiceRegistry::default();
        registry
            .register(ServiceSpec {
                service_id: id("desk"),
                kind: ServiceKind::Custom,
                tenant_id: id("tenant-a"),
                app_router_id: id("router-a"),
                operations: vec!["echo".into()],
                write_operations: Vec::new(),
                max_payload_bytes: 4096,
                max_result_bytes: 4096,
            })
            .unwrap();
        let plan = plan_workflow(
            &WorkflowDefinition {
                tenant: id("tenant-a"),
                app_router: id("router-a"),
                workflow_id: id("daily"),
                revision: 1,
                trigger_event: id("tick"),
                steps: vec![WorkflowStep {
                    step_id: id("once"),
                    service_id: id("desk"),
                    operation: id("echo"),
                    depends_on: Vec::new(),
                    effect: StepEffect::Read,
                    approval: ApprovalRequirement::None,
                    max_attempts: 1,
                    timeout_seconds: 30,
                    max_input_bytes: 64,
                    max_output_bytes: 64,
                }],
            },
            &registry,
        )
        .unwrap();
        assert_eq!(execute_plan(&plan), Err(ExecutionRefusal::Closed));
        let mut runtime = Runtime::laboratory(DeploymentMode::Embedded);
        runtime
            .agents
            .register(mh_agent::Agent {
                id: mh_agent::AgentId::parse("planner").unwrap(),
                kind: mh_contracts::IdentityKind::Agent,
                tenant: mh_contracts::BoundedName::parse("tenant-a").unwrap(),
                capabilities: std::collections::BTreeSet::from(["echo".to_owned()]),
                credential_version: 1,
                revoked: false,
                budget_remaining: 1,
                last_seen_unix: 10,
            })
            .unwrap();
        runtime.agents.authorize_step("planner", "echo", 1).unwrap();
        assert_eq!(
            runtime.agents.authorize_step("planner", "admin", 1),
            Err(mh_agent::AgentError::Denied)
        );
        assert_eq!(
            runtime.authorize_remote(RemoteEffect::Command),
            Err(SdkError::DestinationDenied)
        );
    }

    #[test]
    fn local_fences_do_not_open_remote_execution() {
        use mh_central::{AppRegistration, FreshPolicy, RoutePolicy, ServiceAdvertisement};
        use mh_contracts::BoundedName;
        use mh_relay::{RelayDeny, RelayId, RelayOffer};
        use mh_session::{LaboratorySession, SessionError};
        use mh_workload::{JobState, WorkError};
        use std::collections::BTreeSet;

        let mut runtime = Runtime::laboratory(DeploymentMode::Embedded);
        runtime.central.set_link(true);
        runtime.central.register_app(AppRegistration {
            namespace: BoundedName::parse("terminal").unwrap(),
            owner: BoundedName::parse("arcum").unwrap(),
            revision: 1,
        });
        runtime
            .central
            .publish_policy(FreshPolicy {
                route: RoutePolicy {
                    namespace: BoundedName::parse("terminal").unwrap(),
                    version: 2,
                    relays: vec!["relay-east".to_owned()],
                },
                fetched_at_unix: 10,
                ttl_secs: 30,
            })
            .unwrap();
        assert_eq!(
            runtime.central.publish_policy(FreshPolicy {
                route: RoutePolicy {
                    namespace: BoundedName::parse("terminal").unwrap(),
                    version: 1,
                    relays: vec!["relay-west".to_owned()],
                },
                fetched_at_unix: 10,
                ttl_secs: 30,
            }),
            Err(mh_central::CentralError::Stale)
        );
        assert_eq!(
            runtime
                .central
                .fresh_policy("terminal", 12)
                .unwrap()
                .version,
            2
        );
        let digest = "ab".repeat(32);
        runtime
            .central
            .publish_service(ServiceAdvertisement {
                namespace: BoundedName::parse("terminal").unwrap(),
                service: BoundedName::parse("echo").unwrap(),
                revision: 1,
                digest_hex: digest,
                fetched_at_unix: 10,
                ttl_secs: 30,
            })
            .unwrap();
        assert!(!mh_central::ControlPlane::service_advertisement_is_grant());

        runtime
            .relay
            .offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: BoundedName::parse("terminal").unwrap(),
                fresh_until_unix: 100,
                capacity: 1,
                generation: 2,
            })
            .unwrap();
        assert_eq!(
            runtime.relay.offer(RelayOffer {
                relay: RelayId::parse("relay-east").unwrap(),
                app: BoundedName::parse("terminal").unwrap(),
                fresh_until_unix: 100,
                capacity: 8,
                generation: 1,
            }),
            Err(RelayDeny::Stale)
        );

        runtime
            .scheduler
            .register_worker(mh_workload::WorkerId::parse("worker-a").unwrap());
        let parent = runtime.scheduler.submit(1, BTreeSet::new(), 1);
        let child = runtime.scheduler.submit(1, BTreeSet::from([parent]), 1);
        runtime.scheduler.cancel(parent).unwrap();
        assert_eq!(runtime.scheduler.state(child), Some(JobState::Cancelled));
        assert_eq!(
            runtime.scheduler.dispatch_off_box(true),
            Err(WorkError::RemoteUnqualified)
        );

        let mut session = LaboratorySession::new(5, 2);
        session.beat(10).unwrap();
        session.open_stream(1, 12).unwrap();
        assert_eq!(
            session.open_stream(2, 30),
            Err(SessionError::HeartbeatStale)
        );
        assert!(session.is_closed());
        assert!(!runtime.two_host_accepted());
        assert!(matches!(Runtime::production(), Err(SdkError::NotQualified)));
        assert_eq!(
            runtime.authorize_remote(RemoteEffect::Filesystem),
            Err(SdkError::DestinationDenied)
        );
    }
}
