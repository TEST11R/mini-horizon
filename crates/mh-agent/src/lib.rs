#![forbid(unsafe_code)]

//! Agent registration, groups, budgets and credential versions.
//!
//! A workflow ticket cannot widen an agent's own capabilities.

use std::collections::{BTreeMap, BTreeSet};

use mh_contracts::{BoundedName, IdentityKind};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentId(BoundedName);

impl AgentId {
    pub fn parse(value: impl Into<String>) -> Result<Self, mh_contracts::ContractError> {
        Ok(Self(BoundedName::parse(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Agent {
    pub id: AgentId,
    pub kind: IdentityKind,
    pub tenant: BoundedName,
    pub capabilities: BTreeSet<String>,
    pub credential_version: u64,
    pub revoked: bool,
    pub budget_remaining: u32,
    pub last_seen_unix: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    pub seq: u64,
    pub actor: String,
    pub action: String,
}

#[derive(Clone, Debug)]
pub struct AgentDirectory {
    agents: BTreeMap<String, Agent>,
    groups: BTreeMap<(String, String), BTreeSet<String>>,
    audit: Vec<AuditEvent>,
    next_audit: u64,
    audit_cap: usize,
}

impl Default for AgentDirectory {
    fn default() -> Self {
        Self::with_audit_capacity(4_096)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentError {
    Unknown,
    Revoked,
    StaleCredential,
    Budget,
    Deadline,
    Unavailable,
    Denied,
    /// The audit record is full. The mutation is not applied.
    AuditFull,
}

impl AgentDirectory {
    pub fn with_audit_capacity(audit_cap: usize) -> Self {
        Self {
            agents: BTreeMap::new(),
            groups: BTreeMap::new(),
            audit: Vec::new(),
            next_audit: 0,
            audit_cap,
        }
    }

    pub fn register(&mut self, agent: Agent) -> Result<(), AgentError> {
        if let Some(current) = self.agents.get(agent.id.as_str()) {
            return if current == &agent {
                Ok(())
            } else {
                Err(AgentError::Denied)
            };
        }
        self.push_audit("registry", "register")?;
        self.agents.insert(agent.id.as_str().to_owned(), agent);
        Ok(())
    }

    /// Membership is tenant-scoped and audited. It does not add capabilities.
    /// A full audit leaves the group unchanged.
    pub fn join_group(
        &mut self,
        tenant: &str,
        group: &str,
        agent: &AgentId,
    ) -> Result<(), AgentError> {
        let tenant_name = BoundedName::parse(tenant).map_err(|_| AgentError::Denied)?;
        let group_name = BoundedName::parse(group).map_err(|_| AgentError::Denied)?;
        let record = self.agents.get(agent.as_str()).ok_or(AgentError::Unknown)?;
        if record.revoked {
            return Err(AgentError::Revoked);
        }
        if record.tenant.as_str() != tenant_name.as_str() {
            return Err(AgentError::Denied);
        }
        self.push_audit(agent.as_str(), "join")?;
        self.groups
            .entry((
                tenant_name.as_str().to_owned(),
                group_name.as_str().to_owned(),
            ))
            .or_default()
            .insert(agent.as_str().to_owned());
        Ok(())
    }

    /// Revoked members stay recorded and are omitted from the active set.
    pub fn active_members(
        &self,
        tenant: &str,
        group: &str,
    ) -> Result<BTreeSet<String>, AgentError> {
        let tenant_name = BoundedName::parse(tenant).map_err(|_| AgentError::Denied)?;
        let group_name = BoundedName::parse(group).map_err(|_| AgentError::Denied)?;
        let set = self
            .groups
            .get(&(
                tenant_name.as_str().to_owned(),
                group_name.as_str().to_owned(),
            ))
            .ok_or(AgentError::Unknown)?;
        let mut active = BTreeSet::new();
        for id in set {
            if self.agents.get(id).is_some_and(|agent| {
                !agent.revoked && agent.tenant.as_str() == tenant_name.as_str()
            }) {
                active.insert(id.clone());
            }
        }
        Ok(active)
    }

    /// Leaving is audited. Capabilities and budget stay as they were.
    /// A full audit does not remove the member.
    pub fn leave_group(
        &mut self,
        tenant: &str,
        group: &str,
        agent: &AgentId,
    ) -> Result<(), AgentError> {
        let tenant_name = BoundedName::parse(tenant).map_err(|_| AgentError::Denied)?;
        let group_name = BoundedName::parse(group).map_err(|_| AgentError::Denied)?;
        let record = self.agents.get(agent.as_str()).ok_or(AgentError::Unknown)?;
        if record.tenant.as_str() != tenant_name.as_str() {
            return Err(AgentError::Denied);
        }
        let key = (
            tenant_name.as_str().to_owned(),
            group_name.as_str().to_owned(),
        );
        let present = self
            .groups
            .get(&key)
            .is_some_and(|members| members.contains(agent.as_str()));
        if !present {
            return Err(AgentError::Unknown);
        }
        self.push_audit(agent.as_str(), "leave")?;
        self.groups
            .get_mut(&key)
            .expect("membership checked")
            .remove(agent.as_str());
        Ok(())
    }

    pub fn revoke(&mut self, agent: &str) -> Result<(), AgentError> {
        if !self.agents.contains_key(agent) {
            return Err(AgentError::Unknown);
        }
        self.push_audit(agent, "revoke")?;
        self.agents.get_mut(agent).expect("agent present").revoked = true;
        Ok(())
    }

    pub fn rotate(&mut self, agent: &str) -> Result<u64, AgentError> {
        let version = {
            let record = self.agents.get(agent).ok_or(AgentError::Unknown)?;
            record
                .credential_version
                .checked_add(1)
                .ok_or(AgentError::Denied)?
        };
        self.push_audit(agent, "rotate")?;
        let record = self.agents.get_mut(agent).expect("agent present");
        record.credential_version = version;
        Ok(version)
    }

    /// Refresh liveness for an identity verified by the caller's transport.
    /// The caller supplies the local receive time from its trusted clock.
    pub fn record_heartbeat(
        &mut self,
        tenant: &str,
        agent: &str,
        credential_version: u64,
        received_at_unix: u64,
    ) -> Result<(), AgentError> {
        let record = self.agents.get_mut(agent).ok_or(AgentError::Unknown)?;
        if record.tenant.as_str() != tenant {
            return Err(AgentError::Denied);
        }
        if record.revoked {
            return Err(AgentError::Revoked);
        }
        if record.credential_version != credential_version {
            return Err(AgentError::StaleCredential);
        }
        if received_at_unix < record.last_seen_unix {
            return Err(AgentError::Unavailable);
        }
        record.last_seen_unix = received_at_unix;
        Ok(())
    }

    pub fn present(
        &self,
        agent: &str,
        credential_version: u64,
        now_unix: u64,
        deadline_unix: u64,
        availability_window: u64,
    ) -> Result<&Agent, AgentError> {
        if now_unix > deadline_unix {
            return Err(AgentError::Deadline);
        }
        let record = self.agents.get(agent).ok_or(AgentError::Unknown)?;
        if record.revoked {
            return Err(AgentError::Revoked);
        }
        if credential_version != record.credential_version {
            return Err(AgentError::StaleCredential);
        }
        if record.budget_remaining == 0 {
            return Err(AgentError::Budget);
        }
        if now_unix < record.last_seen_unix
            || now_unix - record.last_seen_unix > availability_window
        {
            return Err(AgentError::Unavailable);
        }
        Ok(record)
    }

    /// Intersection only. Ticket entries the agent does not already hold are dropped.
    pub fn effective_capabilities(
        &self,
        agent: &str,
        ticket: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, AgentError> {
        let record = self.agents.get(agent).ok_or(AgentError::Unknown)?;
        if record.revoked {
            return Err(AgentError::Revoked);
        }
        Ok(record.capabilities.intersection(ticket).cloned().collect())
    }

    pub fn spend(&mut self, agent: &str, cost: u32) -> Result<(), AgentError> {
        let record = self.agents.get_mut(agent).ok_or(AgentError::Unknown)?;
        if record.budget_remaining < cost {
            return Err(AgentError::Budget);
        }
        record.budget_remaining -= cost;
        Ok(())
    }

    /// A step name must already be a capability. The spend is audited.
    /// A full audit or a zero cost does not change the budget.
    pub fn authorize_step(
        &mut self,
        agent: &str,
        operation: &str,
        cost: u32,
    ) -> Result<(), AgentError> {
        if cost == 0 || operation.is_empty() {
            return Err(AgentError::Denied);
        }
        let remaining = {
            let record = self.agents.get(agent).ok_or(AgentError::Unknown)?;
            if record.revoked {
                return Err(AgentError::Revoked);
            }
            if !record.capabilities.contains(operation) {
                return Err(AgentError::Denied);
            }
            if record.budget_remaining < cost {
                return Err(AgentError::Budget);
            }
            record.budget_remaining
        };
        self.push_audit(agent, "step")?;
        let record = self.agents.get_mut(agent).expect("agent present");
        record.budget_remaining = remaining - cost;
        Ok(())
    }

    pub fn audit_log(&self) -> &[AuditEvent] {
        &self.audit
    }

    fn push_audit(&mut self, actor: &str, action: &str) -> Result<(), AgentError> {
        if self.audit.len() >= self.audit_cap {
            return Err(AgentError::AuditFull);
        }
        self.next_audit = self.next_audit.saturating_add(1);
        self.audit.push(AuditEvent {
            seq: self.next_audit,
            actor: actor.to_owned(),
            action: action.to_owned(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Agent {
        Agent {
            id: AgentId::parse("planner").unwrap(),
            kind: IdentityKind::Agent,
            tenant: BoundedName::parse("tenant-a").unwrap(),
            capabilities: BTreeSet::from(["echo".to_owned()]),
            credential_version: 1,
            revoked: false,
            budget_remaining: 2,
            last_seen_unix: 10,
        }
    }

    #[test]
    fn duplicate_registration_cannot_replace_identity_or_restore_revoked_access() {
        let mut dir = AgentDirectory::default();
        dir.register(agent()).unwrap();
        dir.register(agent()).unwrap();

        let mut replacement = agent();
        replacement.tenant = BoundedName::parse("tenant-b").unwrap();
        replacement.credential_version = 2;
        assert_eq!(dir.register(replacement), Err(AgentError::Denied));
        assert_eq!(
            dir.present("planner", 1, 12, 20, 5)
                .unwrap()
                .tenant
                .as_str(),
            "tenant-a"
        );

        dir.rotate("planner").unwrap();
        assert_eq!(dir.register(agent()), Err(AgentError::Denied));
        dir.revoke("planner").unwrap();
        assert_eq!(dir.register(agent()), Err(AgentError::Denied));
        assert_eq!(
            dir.present("planner", 2, 12, 20, 5),
            Err(AgentError::Revoked)
        );
    }

    #[test]
    fn reconnect_heartbeat_preserves_tenant_and_credential_fences() {
        let mut dir = AgentDirectory::default();
        dir.register(agent()).unwrap();
        dir.rotate("planner").unwrap();
        assert_eq!(
            dir.present("planner", 2, 17, 30, 5),
            Err(AgentError::Unavailable)
        );
        assert_eq!(
            dir.record_heartbeat("tenant-b", "planner", 2, 17),
            Err(AgentError::Denied)
        );
        assert_eq!(
            dir.record_heartbeat("tenant-a", "planner", 1, 17),
            Err(AgentError::StaleCredential)
        );
        dir.record_heartbeat("tenant-a", "planner", 2, 17).unwrap();
        assert_eq!(
            dir.record_heartbeat("tenant-a", "planner", 2, 16),
            Err(AgentError::Unavailable)
        );
        assert_eq!(
            dir.present("planner", 2, 16, 30, 5),
            Err(AgentError::Unavailable)
        );
        let record = dir.present("planner", 2, 18, 30, 5).unwrap();
        assert_eq!(record.last_seen_unix, 17);
        assert_eq!(record.budget_remaining, 2);
        dir.revoke("planner").unwrap();
        assert_eq!(
            dir.record_heartbeat("tenant-a", "planner", 2, 18),
            Err(AgentError::Revoked)
        );
    }

    #[test]
    fn workflow_ticket_cannot_widen_authority() {
        let mut dir = AgentDirectory::default();
        dir.register(agent()).unwrap();
        let ticket = BTreeSet::from(["echo".to_owned(), "admin".to_owned()]);
        let caps = dir.effective_capabilities("planner", &ticket).unwrap();
        assert!(caps.contains("echo"));
        assert!(!caps.contains("admin"));
        dir.revoke("planner").unwrap();
        assert_eq!(
            dir.effective_capabilities("planner", &ticket),
            Err(AgentError::Revoked)
        );
    }

    #[test]
    fn rotated_credentials_and_deadlines_fail_closed() {
        let mut dir = AgentDirectory::default();
        dir.register(agent()).unwrap();
        assert!(dir.present("planner", 1, 12, 20, 5).is_ok());
        let version = dir.rotate("planner").unwrap();
        assert_eq!(version, 2);
        assert_eq!(
            dir.present("planner", 1, 12, 20, 5),
            Err(AgentError::StaleCredential)
        );
        assert_eq!(
            dir.present("planner", 2, 21, 20, 5),
            Err(AgentError::Deadline)
        );
        dir.spend("planner", 2).unwrap();
        assert_eq!(
            dir.present("planner", 2, 12, 20, 5),
            Err(AgentError::Budget)
        );
    }

    #[test]
    fn a_full_audit_does_not_apply_the_mutation() {
        let mut dir = AgentDirectory::with_audit_capacity(1);
        dir.register(agent()).unwrap();
        let mut second = agent();
        second.id = AgentId::parse("other").unwrap();
        assert_eq!(dir.register(second), Err(AgentError::AuditFull));
        assert!(dir.audit_log().len() == 1);
        assert_eq!(dir.revoke("planner"), Err(AgentError::AuditFull));
        assert!(dir.present("planner", 1, 12, 20, 5).is_ok());
    }

    #[test]
    fn group_membership_does_not_widen_or_cross_tenants() {
        let mut dir = AgentDirectory::default();
        let planner = agent();
        let id = planner.id.clone();
        dir.register(planner).unwrap();
        let before = dir
            .effective_capabilities("planner", &BTreeSet::from(["echo".into()]))
            .unwrap();
        dir.join_group("tenant-a", "desk", &id).unwrap();
        let after = dir
            .effective_capabilities("planner", &BTreeSet::from(["echo".into(), "admin".into()]))
            .unwrap();
        assert_eq!(before, BTreeSet::from(["echo".to_owned()]));
        assert_eq!(after, before);
        assert_eq!(
            dir.active_members("tenant-a", "desk").unwrap(),
            BTreeSet::from(["planner".to_owned()])
        );
        assert_eq!(
            dir.join_group("tenant-b", "desk", &id),
            Err(AgentError::Denied)
        );
        assert_eq!(
            dir.active_members("tenant-b", "desk"),
            Err(AgentError::Unknown)
        );
        dir.revoke("planner").unwrap();
        assert!(dir.active_members("tenant-a", "desk").unwrap().is_empty());
        assert_eq!(dir.join_group("", "desk", &id), Err(AgentError::Denied));
    }

    #[test]
    fn a_full_audit_does_not_insert_group_membership() {
        let mut dir = AgentDirectory::with_audit_capacity(1);
        let planner = agent();
        let id = planner.id.clone();
        dir.register(planner).unwrap();
        assert_eq!(
            dir.join_group("tenant-a", "desk", &id),
            Err(AgentError::AuditFull)
        );
        assert_eq!(
            dir.active_members("tenant-a", "desk"),
            Err(AgentError::Unknown)
        );
    }

    #[test]
    fn step_authority_does_not_spend_when_the_audit_or_capability_refuses() {
        let mut dir = AgentDirectory::with_audit_capacity(1);
        dir.register(agent()).unwrap();
        assert_eq!(
            dir.authorize_step("planner", "admin", 1),
            Err(AgentError::Denied)
        );
        assert_eq!(
            dir.authorize_step("planner", "echo", 0),
            Err(AgentError::Denied)
        );
        assert_eq!(
            dir.present("planner", 1, 12, 20, 5)
                .unwrap()
                .budget_remaining,
            2
        );
        assert_eq!(
            dir.authorize_step("planner", "echo", 1),
            Err(AgentError::AuditFull)
        );
        assert_eq!(
            dir.present("planner", 1, 12, 20, 5)
                .unwrap()
                .budget_remaining,
            2
        );
        let mut room = AgentDirectory::default();
        room.register(agent()).unwrap();
        room.authorize_step("planner", "echo", 1).unwrap();
        assert_eq!(
            room.present("planner", 1, 12, 20, 5)
                .unwrap()
                .budget_remaining,
            1
        );
        room.revoke("planner").unwrap();
        assert_eq!(
            room.authorize_step("planner", "echo", 1),
            Err(AgentError::Revoked)
        );
    }

    #[test]
    fn leaving_a_group_does_not_change_capabilities_or_budget() {
        let mut dir = AgentDirectory::default();
        let planner = agent();
        let id = planner.id.clone();
        dir.register(planner).unwrap();
        dir.join_group("tenant-a", "desk", &id).unwrap();
        dir.leave_group("tenant-a", "desk", &id).unwrap();
        assert!(dir.active_members("tenant-a", "desk").unwrap().is_empty());
        assert_eq!(
            dir.effective_capabilities("planner", &BTreeSet::from(["echo".into()]))
                .unwrap(),
            BTreeSet::from(["echo".to_owned()])
        );
        assert_eq!(
            dir.present("planner", 1, 12, 20, 5)
                .unwrap()
                .budget_remaining,
            2
        );
        assert_eq!(
            dir.leave_group("tenant-a", "desk", &id),
            Err(AgentError::Unknown)
        );
        assert_eq!(
            dir.leave_group("tenant-b", "desk", &id),
            Err(AgentError::Denied)
        );

        let mut full = AgentDirectory::with_audit_capacity(2);
        let planner = agent();
        let id = planner.id.clone();
        full.register(planner).unwrap();
        full.join_group("tenant-a", "desk", &id).unwrap();
        assert_eq!(
            full.leave_group("tenant-a", "desk", &id),
            Err(AgentError::AuditFull)
        );
        assert_eq!(
            full.active_members("tenant-a", "desk").unwrap(),
            BTreeSet::from(["planner".to_owned()])
        );
    }
}
