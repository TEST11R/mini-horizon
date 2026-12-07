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

#[derive(Clone, Debug, Default)]
pub struct AgentDirectory {
    agents: BTreeMap<String, Agent>,
    groups: BTreeMap<String, BTreeSet<String>>,
    audit: Vec<AuditEvent>,
    next_audit: u64,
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
}

impl AgentDirectory {
    pub fn register(&mut self, agent: Agent) {
        self.audit("registry", "register", agent.id.as_str());
        self.agents.insert(agent.id.as_str().to_owned(), agent);
    }

    pub fn join_group(&mut self, group: &str, agent: &AgentId) {
        self.groups
            .entry(group.to_owned())
            .or_default()
            .insert(agent.as_str().to_owned());
    }

    pub fn revoke(&mut self, agent: &str) -> Result<(), AgentError> {
        let record = self.agents.get_mut(agent).ok_or(AgentError::Unknown)?;
        record.revoked = true;
        self.audit(agent, "revoke", agent);
        Ok(())
    }

    pub fn rotate(&mut self, agent: &str) -> Result<u64, AgentError> {
        let record = self.agents.get_mut(agent).ok_or(AgentError::Unknown)?;
        record.credential_version = record.credential_version.saturating_add(1);
        let version = record.credential_version;
        self.audit(agent, "rotate", agent);
        Ok(version)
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
        if now_unix.saturating_sub(record.last_seen_unix) > availability_window {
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

    pub fn audit_log(&self) -> &[AuditEvent] {
        &self.audit
    }

    fn audit(&mut self, actor: &str, action: &str, _detail: &str) {
        self.next_audit = self.next_audit.saturating_add(1);
        self.audit.push(AuditEvent {
            seq: self.next_audit,
            actor: actor.to_owned(),
            action: action.to_owned(),
        });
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
    fn workflow_ticket_cannot_widen_authority() {
        let mut dir = AgentDirectory::default();
        dir.register(agent());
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
        dir.register(agent());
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
}
