//! Laboratory multi-MCP lifecycle state, not an authenticator or executor.
//! Callers must be trusted application adapters. A successful check below
//! is only a lifecycle precondition; canonical AMF Guard and exact application
//! authorization remain mandatory for discovery disclosure and every call.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use mh_contracts::BoundedName;

pub(crate) const MAX_TOOLS: usize = 256;
const MAX_CONNECTORS: usize = 4096;
const MAX_SESSIONS: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ConnectorKey {
    application: String,
    tenant: String,
    connector: String,
}

impl ConnectorKey {
    pub fn parse(application: &str, tenant: &str, connector: &str) -> Result<Self, Error> {
        let name = |s: &str| {
            BoundedName::parse(s)
                .map(|n| n.as_str().to_owned())
                .map_err(|_| Error::Invalid)
        };
        Ok(Self {
            application: name(application)?,
            tenant: name(tenant)?,
            connector: name(connector)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Direction {
    Inbound,
    /// Opaque identifier resolved by a future trusted endpoint adapter.
    /// Never interpreted as a URL or opened by this registry.
    Outbound {
        endpoint_ref: BoundedName,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Duplicate,
    Unknown,
    Capacity,
    Disabled,
    Revoked,
    Expired,
    Stale,
    NotApproved,
    Backoff,
}

/// Local lifecycle state for trusted management adapters. It carries no
/// assertion of network connectivity or execution authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectorStatus {
    Revoked,
    Disabled,
    CredentialExpired,
    Enabled {
        active_sessions: usize,
        retry_at: Option<u64>,
    },
}

#[derive(Clone, Debug)]
pub struct Session {
    instance: Arc<()>,
    key: ConnectorKey,
    id: u64,
    credential_version: u64,
}

impl PartialEq for Session {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.instance, &other.instance)
            && self.key == other.key
            && self.id == other.id
            && self.credential_version == other.credential_version
    }
}
impl Eq for Session {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolOffer {
    pub name: BoundedName,
    /// Digest of exact canonical AMF descriptor bytes from a trusted adapter.
    pub descriptor_digest: [u8; 32],
}

struct Entry {
    direction: Direction,
    credential_version: u64,
    credential_expiry: u64,
    enabled: bool,
    revoked: bool,
    session_limit: usize,
    sessions: BTreeMap<u64, u64>,
    catalogue_revision: u64,
    offers: BTreeMap<String, [u8; 32]>,
    approved: BTreeSet<String>,
    consent_epoch: u64,
    failures: u32,
    retry_at: u64,
}

impl Entry {
    fn bump_consent(&mut self) -> Result<(), Error> {
        self.consent_epoch = self.consent_epoch.checked_add(1).ok_or(Error::Capacity)?;
        Ok(())
    }

    fn check(&self, version: u64, now: u64) -> Result<(), Error> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        if !self.enabled {
            return Err(Error::Disabled);
        }
        if version != self.credential_version {
            return Err(Error::Stale);
        }
        if now >= self.credential_expiry {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// In-memory CP-002 laboratory state. No credentials, tokens, network I/O,
/// dispatch or persistence. The embedding process serializes mutations.
pub struct ConnectorDirectory {
    instance: Arc<()>,
    entries: BTreeMap<ConnectorKey, Entry>,
    limit: usize,
    next_session: u64,
}

impl ConnectorDirectory {
    pub fn new(limit: usize) -> Result<Self, Error> {
        if limit == 0 || limit > MAX_CONNECTORS {
            return Err(Error::Invalid);
        }
        Ok(Self {
            instance: Arc::new(()),
            entries: BTreeMap::new(),
            limit,
            next_session: 0,
        })
    }

    pub fn register(
        &mut self,
        key: ConnectorKey,
        direction: Direction,
        credential_version: u64,
        credential_expiry: u64,
        session_limit: usize,
        now: u64,
    ) -> Result<(), Error> {
        if credential_version == 0
            || credential_expiry <= now
            || session_limit == 0
            || session_limit > MAX_SESSIONS
        {
            return Err(Error::Invalid);
        }
        if self.entries.contains_key(&key) {
            return Err(Error::Duplicate);
        }
        if self.entries.len() >= self.limit {
            return Err(Error::Capacity);
        }
        self.entries.insert(
            key,
            Entry {
                direction,
                credential_version,
                credential_expiry,
                enabled: true,
                revoked: false,
                session_limit,
                sessions: BTreeMap::new(),
                catalogue_revision: 0,
                offers: BTreeMap::new(),
                approved: BTreeSet::new(),
                consent_epoch: 0,
                failures: 0,
                retry_at: 0,
            },
        );
        Ok(())
    }

    pub fn direction(&self, key: &ConnectorKey) -> Result<&Direction, Error> {
        Ok(&self.entries.get(key).ok_or(Error::Unknown)?.direction)
    }

    /// Read the exact registry record after the embedding authorizes access.
    /// Expired logical sessions do not count even before the next cleanup.
    pub fn status(&self, key: &ConnectorKey, now: u64) -> Result<ConnectorStatus, Error> {
        let entry = self.entries.get(key).ok_or(Error::Unknown)?;
        if entry.revoked {
            return Ok(ConnectorStatus::Revoked);
        }
        if !entry.enabled {
            return Ok(ConnectorStatus::Disabled);
        }
        if now >= entry.credential_expiry {
            return Ok(ConnectorStatus::CredentialExpired);
        }
        Ok(ConnectorStatus::Enabled {
            active_sessions: entry
                .sessions
                .values()
                .filter(|&&expires| expires > now)
                .count(),
            retry_at: (entry.retry_at > now).then_some(entry.retry_at),
        })
    }

    pub fn set_enabled(&mut self, key: &ConnectorKey, enabled: bool) -> Result<(), Error> {
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if entry.revoked {
            return Err(Error::Revoked);
        }
        if !enabled {
            entry.bump_consent()?;
        }
        entry.enabled = enabled;
        if !enabled {
            entry.sessions.clear();
            entry.approved.clear();
        }
        Ok(())
    }

    pub fn revoke(&mut self, key: &ConnectorKey) -> Result<(), Error> {
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        entry.revoked = true;
        entry.sessions.clear();
        entry.approved.clear();
        Ok(())
    }

    pub fn rotate(
        &mut self,
        key: &ConnectorKey,
        version: u64,
        expires: u64,
        now: u64,
    ) -> Result<(), Error> {
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if entry.revoked {
            return Err(Error::Revoked);
        }
        if version <= entry.credential_version || expires <= now {
            return Err(Error::Stale);
        }
        entry.bump_consent()?;
        entry.credential_version = version;
        entry.failures = 0;
        entry.retry_at = 0;
        entry.credential_expiry = expires;
        entry.sessions.clear();
        // Require fresh tool approval after a credential identity change.
        entry.approved.clear();
        Ok(())
    }

    /// The credential version is already authenticated by the embedding
    /// adapter. This method does NOT authenticate a caller.
    pub fn open_session(
        &mut self,
        key: &ConnectorKey,
        version: u64,
        expires: u64,
        now: u64,
    ) -> Result<Session, Error> {
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        entry.check(version, now)?;
        if now < entry.retry_at {
            return Err(Error::Backoff);
        }
        if expires <= now || expires > entry.credential_expiry {
            return Err(Error::Expired);
        }
        entry.sessions.retain(|_, end| *end > now);
        if entry.sessions.len() >= entry.session_limit {
            return Err(Error::Capacity);
        }
        let id = self.next_session.checked_add(1).ok_or(Error::Capacity)?;
        self.next_session = id;
        entry.sessions.insert(id, expires);
        Ok(Session {
            instance: Arc::clone(&self.instance),
            key: key.clone(),
            id,
            credential_version: version,
        })
    }

    pub fn check_session(
        &self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
    ) -> Result<(), Error> {
        if key != &session.key || !Arc::ptr_eq(&self.instance, &session.instance) {
            return Err(Error::Unknown);
        }
        let entry = self.entries.get(key).ok_or(Error::Unknown)?;
        entry.check(session.credential_version, now)?;
        let expires = entry.sessions.get(&session.id).ok_or(Error::Stale)?;
        if now >= *expires {
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// Match an already verified credential revision to the exact session.
    /// This does not authenticate any credential itself.
    pub(crate) fn check_authenticated_session(
        &self,
        key: &ConnectorKey,
        session: &Session,
        credential_version: u64,
        now: u64,
    ) -> Result<(), Error> {
        if session.credential_version != credential_version {
            return Err(Error::Stale);
        }
        self.check_session(key, session, now)
    }

    pub fn disconnect(&mut self, key: &ConnectorKey, session: &Session) -> Result<(), Error> {
        if key != &session.key || !Arc::ptr_eq(&self.instance, &session.instance) {
            return Err(Error::Unknown);
        }
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if entry.sessions.remove(&session.id).is_none() {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Reject stale catalogue views, including empty catalogues.
    pub fn check_catalogue(
        &self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
        revision: u64,
    ) -> Result<(), Error> {
        self.check_session(key, session, now)?;
        let entry = self.entries.get(key).ok_or(Error::Unknown)?;
        if revision == 0 || entry.catalogue_revision != revision {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Stage an externally discovered catalogue; no approval is implied.
    /// Every new revision clears approval, even for unchanged descriptors.
    pub fn stage_catalogue(
        &mut self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
        revision: u64,
        offers: &[ToolOffer],
    ) -> Result<(), Error> {
        self.check_session(key, session, now)?;
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if revision <= entry.catalogue_revision {
            return Err(Error::Stale);
        }
        if offers.len() > MAX_TOOLS {
            return Err(Error::Capacity);
        }
        let mut next = BTreeMap::new();
        for offer in offers {
            if offer.descriptor_digest == [0; 32]
                || next
                    .insert(offer.name.as_str().to_owned(), offer.descriptor_digest)
                    .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        entry.bump_consent()?;
        entry.offers = next;
        entry.catalogue_revision = revision;
        entry.approved.clear();
        Ok(())
    }

    /// Called only after independent application policy approval. This is
    /// catalogue consent, not an AMF grant or authorization to execute.
    pub fn approve_descriptor(
        &mut self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
        revision: u64,
        tool: &str,
        digest: [u8; 32],
    ) -> Result<(), Error> {
        self.check_session(key, session, now)?;
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if entry.catalogue_revision != revision || entry.offers.get(tool) != Some(&digest) {
            return Err(Error::Stale);
        }
        if !entry.approved.contains(tool) {
            entry.bump_consent()?;
            entry.approved.insert(tool.to_owned());
        }
        Ok(())
    }

    /// Trusted management adapter withdraws consent for one tool. Previously
    /// prepared calls remain invalid even if the same descriptor is reapproved.
    pub fn withdraw_descriptor(
        &mut self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
        revision: u64,
        tool: &str,
        digest: [u8; 32],
    ) -> Result<(), Error> {
        self.check_session(key, session, now)?;
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if entry.catalogue_revision != revision || entry.offers.get(tool) != Some(&digest) {
            return Err(Error::Stale);
        }
        if entry.approved.contains(tool) {
            entry.bump_consent()?;
            entry.approved.remove(tool);
        }
        Ok(())
    }

    pub(crate) fn consent_epoch(
        &self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
        revision: u64,
    ) -> Result<u64, Error> {
        self.check_catalogue(key, session, now, revision)?;
        Ok(self.entries.get(key).ok_or(Error::Unknown)?.consent_epoch)
    }

    /// Outbound transport failure reported by the trusted adapter. Close only
    /// this session and back off new sessions for this connector. No automatic
    /// retry or replay of a tool call is performed here.
    pub fn transport_failed(
        &mut self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
    ) -> Result<u64, Error> {
        self.check_session(key, session, now)?;
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if !matches!(&entry.direction, Direction::Outbound { .. }) {
            return Err(Error::Invalid);
        }
        entry.sessions.remove(&session.id);
        entry.failures = entry.failures.saturating_add(1).min(7);
        let delay = (1_u64 << (entry.failures - 1)).min(60);
        entry.retry_at = entry.retry_at.max(now.saturating_add(delay));
        Ok(entry.retry_at)
    }

    /// Only a positively verified outbound protocol handshake may reset the
    /// backoff. A failed or stale session cannot clear it.
    pub fn transport_ready(
        &mut self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
    ) -> Result<(), Error> {
        self.check_session(key, session, now)?;
        let entry = self.entries.get_mut(key).ok_or(Error::Unknown)?;
        if !matches!(&entry.direction, Direction::Outbound { .. }) || now < entry.retry_at {
            return Err(Error::Invalid);
        }
        entry.failures = 0;
        entry.retry_at = 0;
        Ok(())
    }

    /// A positive result is only a catalogue/lifecycle precondition. It does
    /// not authorize an invocation, disclose data, or substitute for Guard.
    pub fn descriptor_is_approved(
        &self,
        key: &ConnectorKey,
        session: &Session,
        now: u64,
        revision: u64,
        tool: &str,
        digest: [u8; 32],
    ) -> Result<(), Error> {
        self.check_session(key, session, now)?;
        let entry = self.entries.get(key).ok_or(Error::Unknown)?;
        if entry.catalogue_revision != revision || entry.offers.get(tool) != Some(&digest) {
            return Err(Error::Stale);
        }
        if !entry.approved.contains(tool) {
            return Err(Error::NotApproved);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(app: &str, tenant: &str, id: &str) -> ConnectorKey {
        ConnectorKey::parse(app, tenant, id).unwrap()
    }
    fn directory() -> ConnectorDirectory {
        ConnectorDirectory::new(8).unwrap()
    }
    fn add(d: &mut ConnectorDirectory, k: &ConnectorKey, direction: Direction) {
        d.register(k.clone(), direction, 1, 100, 2, 1).unwrap();
    }
    fn open(d: &mut ConnectorDirectory, k: &ConnectorKey) -> Session {
        d.open_session(k, 1, 50, 2).unwrap()
    }
    fn outbound(id: &str) -> Direction {
        Direction::Outbound {
            endpoint_ref: BoundedName::parse(id).unwrap(),
        }
    }
    fn offer(byte: u8) -> ToolOffer {
        ToolOffer {
            name: BoundedName::parse("inspect").unwrap(),
            descriptor_digest: [byte; 32],
        }
    }

    #[test]
    fn status_reports_only_current_local_lifecycle() {
        let mut directory = directory();
        let connector = key("terminal", "ship", "a");
        let other = key("terminal", "other", "a");
        add(&mut directory, &connector, outbound("endpoint-a"));
        let session = open(&mut directory, &connector);
        let retry_at = directory.transport_failed(&connector, &session, 3).unwrap();
        assert_eq!(directory.status(&other, 3), Err(Error::Unknown));
        assert_eq!(
            directory.status(&connector, 3),
            Ok(ConnectorStatus::Enabled {
                active_sessions: 0,
                retry_at: Some(retry_at),
            })
        );
        directory.open_session(&connector, 1, 50, retry_at).unwrap();
        for (time, active_sessions) in [(retry_at, 1), (50, 0)] {
            assert_eq!(
                directory.status(&connector, time),
                Ok(ConnectorStatus::Enabled {
                    active_sessions,
                    retry_at: None,
                })
            );
        }
        assert_eq!(
            directory.status(&connector, 100),
            Ok(ConnectorStatus::CredentialExpired)
        );
        directory.set_enabled(&connector, false).unwrap();
        assert_eq!(
            directory.status(&connector, 101),
            Ok(ConnectorStatus::Disabled)
        );
        directory.revoke(&connector).unwrap();
        assert_eq!(
            directory.status(&connector, 101),
            Ok(ConnectorStatus::Revoked)
        );
    }

    #[test]
    fn multiple_independent_inbound_and_outbound_records() {
        let mut d = directory();
        let keys =
            ["one", "two", "unknown-provider", "another"].map(|id| key("terminal", "ship", id));
        add(&mut d, &keys[0], Direction::Inbound);
        add(&mut d, &keys[1], Direction::Inbound);
        add(&mut d, &keys[2], outbound("endpoint-a"));
        add(&mut d, &keys[3], outbound("endpoint-b"));
        let sessions = keys.each_ref().map(|k| open(&mut d, k));
        for (k, s) in keys.iter().zip(sessions.iter()) {
            assert_eq!(d.check_session(k, s, 3), Ok(()));
        }
        assert_eq!(d.direction(&keys[2]), Ok(&outbound("endpoint-a")));
        assert_eq!(
            d.check_session(&keys[1], &sessions[0], 3),
            Err(Error::Unknown)
        );
    }

    #[test]
    fn identical_names_in_other_namespaces_are_isolated() {
        let mut d = directory();
        let a = key("terminal", "ship", "same");
        let b = key("vault", "ship", "same");
        let c = key("terminal", "other", "same");
        for k in [&a, &b, &c] {
            add(&mut d, k, Direction::Inbound);
        }
        let s = open(&mut d, &a);
        assert_eq!(d.check_session(&b, &s, 3), Err(Error::Unknown));
        assert_eq!(d.check_session(&c, &s, 3), Err(Error::Unknown));
        assert_eq!(
            d.register(a, Direction::Inbound, 2, 100, 1, 3),
            Err(Error::Duplicate)
        );
    }

    #[test]
    fn rotation_revocation_and_disable_are_independent() {
        let mut d = directory();
        let a = key("app", "tenant", "a");
        let b = key("app", "tenant", "b");
        add(&mut d, &a, Direction::Inbound);
        add(&mut d, &b, Direction::Inbound);
        let s = open(&mut d, &a);
        let t = open(&mut d, &b);
        d.rotate(&a, 2, 90, 4).unwrap();
        assert_eq!(d.check_session(&a, &s, 5), Err(Error::Stale));
        assert_eq!(d.rotate(&a, 2, 90, 5), Err(Error::Stale));
        let s2 = d.open_session(&a, 2, 50, 5).unwrap();
        d.set_enabled(&a, false).unwrap();
        assert_eq!(d.check_session(&a, &s2, 6), Err(Error::Disabled));
        d.set_enabled(&a, true).unwrap();
        assert_eq!(d.check_session(&a, &s2, 6), Err(Error::Stale));
        d.revoke(&a).unwrap();
        assert_eq!(d.set_enabled(&a, true), Err(Error::Revoked));
        assert_eq!(d.rotate(&a, 3, 90, 6), Err(Error::Revoked));
        assert_eq!(d.check_session(&b, &t, 6), Ok(()));
    }

    #[test]
    fn bounded_sessions_expire_and_disconnect() {
        let mut d = directory();
        let a = key("app", "tenant", "a");
        add(&mut d, &a, Direction::Inbound);
        let s = open(&mut d, &a);
        let t = open(&mut d, &a);
        assert_eq!(d.open_session(&a, 1, 50, 3), Err(Error::Capacity));
        assert_eq!(d.open_session(&a, 1, 101, 3), Err(Error::Expired));
        d.disconnect(&a, &s).unwrap();
        assert_eq!(d.check_session(&a, &s, 3), Err(Error::Stale));
        let n = open(&mut d, &a);
        assert_eq!(d.check_session(&a, &t, 50), Err(Error::Expired));
        let fresh = d.open_session(&a, 1, 80, 50).unwrap();
        assert_ne!(fresh, n);
        assert_eq!(d.check_session(&a, &fresh, 100), Err(Error::Expired));
    }

    #[test]
    fn discovery_is_not_approval_and_changed_catalogue_invalidates() {
        let mut d = directory();
        let a = key("app", "tenant", "a");
        add(&mut d, &a, outbound("custom"));
        let s = open(&mut d, &a);
        d.stage_catalogue(&a, &s, 3, 1, &[offer(1)]).unwrap();
        assert_eq!(
            d.descriptor_is_approved(&a, &s, 3, 1, "inspect", [1; 32]),
            Err(Error::NotApproved)
        );
        d.approve_descriptor(&a, &s, 3, 1, "inspect", [1; 32])
            .unwrap();
        assert_eq!(
            d.descriptor_is_approved(&a, &s, 3, 1, "inspect", [1; 32]),
            Ok(())
        );
        d.stage_catalogue(&a, &s, 4, 2, &[offer(2)]).unwrap();
        assert_eq!(
            d.descriptor_is_approved(&a, &s, 4, 1, "inspect", [1; 32]),
            Err(Error::Stale)
        );
        assert_eq!(
            d.descriptor_is_approved(&a, &s, 4, 2, "inspect", [2; 32]),
            Err(Error::NotApproved)
        );
        assert_eq!(
            d.stage_catalogue(&a, &s, 4, 1, &[offer(1)]),
            Err(Error::Stale)
        );
    }

    #[test]
    fn duplicate_discovery_is_atomic_and_approval_is_scoped() {
        let mut d = directory();
        let a = key("app", "tenant", "a");
        let b = key("app", "tenant", "b");
        add(&mut d, &a, outbound("custom-a"));
        add(&mut d, &b, outbound("custom-b"));
        let s = open(&mut d, &a);
        let t = open(&mut d, &b);
        d.stage_catalogue(&a, &s, 3, 1, &[offer(1)]).unwrap();
        d.stage_catalogue(&b, &t, 3, 1, &[offer(1)]).unwrap();
        d.approve_descriptor(&a, &s, 3, 1, "inspect", [1; 32])
            .unwrap();
        assert_eq!(
            d.stage_catalogue(&a, &s, 4, 2, &[offer(1), offer(2)]),
            Err(Error::Invalid)
        );
        assert_eq!(
            d.descriptor_is_approved(&a, &s, 4, 1, "inspect", [1; 32]),
            Ok(())
        );
        assert_eq!(
            d.descriptor_is_approved(&b, &t, 4, 1, "inspect", [1; 32]),
            Err(Error::NotApproved)
        );
        d.rotate(&a, 2, 90, 5).unwrap();
        let n = d.open_session(&a, 2, 50, 5).unwrap();
        assert_eq!(
            d.descriptor_is_approved(&a, &n, 5, 1, "inspect", [1; 32]),
            Err(Error::NotApproved)
        );
    }

    #[test]
    fn another_directory_cannot_reuse_a_session_handle() {
        let a = key("app", "tenant", "a");
        let mut first = directory();
        let mut second = directory();
        add(&mut first, &a, Direction::Inbound);
        add(&mut second, &a, Direction::Inbound);
        let foreign = open(&mut first, &a);
        let local = open(&mut second, &a);
        assert_eq!(second.check_session(&a, &foreign, 3), Err(Error::Unknown));
        assert_eq!(second.disconnect(&a, &foreign), Err(Error::Unknown));
        assert_eq!(second.check_session(&a, &local, 3), Ok(()));
    }

    #[test]
    fn tool_withdrawal_and_reapproval_advance_consent() {
        let mut d = directory();
        let k = key("app", "tenant", "a");
        add(&mut d, &k, outbound("custom"));
        let s = open(&mut d, &k);
        d.stage_catalogue(&k, &s, 3, 1, &[offer(1)]).unwrap();
        d.approve_descriptor(&k, &s, 3, 1, "inspect", [1; 32])
            .unwrap();
        let epoch = d.consent_epoch(&k, &s, 3, 1).unwrap();
        d.withdraw_descriptor(&k, &s, 4, 1, "inspect", [1; 32])
            .unwrap();
        assert_eq!(
            d.descriptor_is_approved(&k, &s, 4, 1, "inspect", [1; 32]),
            Err(Error::NotApproved)
        );
        d.approve_descriptor(&k, &s, 5, 1, "inspect", [1; 32])
            .unwrap();
        assert!(d.consent_epoch(&k, &s, 5, 1).unwrap() > epoch);
    }

    #[test]
    fn backoff_is_per_outbound_connector_and_does_not_replay() {
        let mut d = directory();
        let a = key("app", "tenant", "a");
        let b = key("app", "tenant", "b");
        add(&mut d, &a, outbound("custom-a"));
        add(&mut d, &b, outbound("custom-b"));
        let sa = open(&mut d, &a);
        let sb = open(&mut d, &b);
        assert_eq!(d.transport_failed(&a, &sa, 3), Ok(4));
        assert_eq!(d.check_session(&a, &sa, 3), Err(Error::Stale));
        assert_eq!(d.open_session(&a, 1, 50, 3), Err(Error::Backoff));
        assert_eq!(d.check_session(&b, &sb, 3), Ok(()));
        let retry = d.open_session(&a, 1, 50, 4).unwrap();
        assert_eq!(d.transport_failed(&a, &retry, 4), Ok(6));
        let fresh = d.open_session(&a, 1, 50, 6).unwrap();
        d.transport_ready(&a, &fresh, 6).unwrap();
        assert_eq!(d.transport_failed(&a, &fresh, 7), Ok(8));
    }

    #[test]
    fn bounded_directory_and_invalid_names_fail_closed() {
        assert!(ConnectorDirectory::new(0).is_err());
        assert!(ConnectorKey::parse("app", "bad tenant", "a").is_err());
        let mut d = ConnectorDirectory::new(1).unwrap();
        let a = key("app", "tenant", "a");
        let b = key("app", "tenant", "b");
        add(&mut d, &a, Direction::Inbound);
        assert_eq!(
            d.register(b, Direction::Inbound, 1, 100, 2, 1),
            Err(Error::Capacity)
        );
    }
}
