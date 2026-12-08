//! Scoped, durable connector registration metadata through AMF's SSDB client.
//! Callers must supply a provisioned native connection and authorize reads and
//! changes independently. A stored record cannot restore sessions or approvals.

use std::path::Path;

use amf_storage::{KvStore, SsdbKvStore, StoreError};
use mh_contracts::BoundedName;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub revision: u64,
    pub endpoint_ref: Option<String>,
    pub credential_revision: u64,
    pub enabled: bool,
}

impl Registration {
    fn valid(&self) -> bool {
        self.revision > 0
            && self.credential_revision > 0
            && self
                .endpoint_ref
                .as_deref()
                .is_none_or(|value| BoundedName::parse(value).is_ok())
    }
}

pub struct ConnectorRegistry {
    store: Box<dyn KvStore>,
    application: BoundedName,
    tenant: BoundedName,
}

impl ConnectorRegistry {
    pub fn matches_scope(&self, application: &str, tenant: &str) -> bool {
        self.application.as_str() == application && self.tenant.as_str() == tenant
    }

    pub fn open(
        connection_file: impl AsRef<Path>,
        table: &str,
        application: BoundedName,
        tenant: BoundedName,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            store: Box::new(SsdbKvStore::open_table(connection_file, table)?),
            application,
            tenant,
        })
    }

    fn key(&self, connector: &BoundedName) -> String {
        format!(
            "mh/connector/v1/{}/{}/{}",
            self.application.as_str(),
            self.tenant.as_str(),
            connector.as_str()
        )
    }

    fn decode(bytes: &[u8]) -> Result<Registration, StoreError> {
        if bytes.len() > 1024 {
            return Err(StoreError::Corrupt);
        }
        let record: Registration =
            serde_json::from_slice(bytes).map_err(|_| StoreError::Corrupt)?;
        if !record.valid() {
            return Err(StoreError::Corrupt);
        }
        Ok(record)
    }

    pub fn get(&self, connector: &BoundedName) -> Result<Option<Registration>, StoreError> {
        self.store
            .get(&self.key(connector))?
            .as_deref()
            .map(Self::decode)
            .transpose()
    }

    /// Atomically stage exactly one revision on the bound native table.
    /// An indeterminate outcome must be reconciled by reading the record.
    pub fn compare_and_store(
        &self,
        connector: &BoundedName,
        expected_revision: Option<u64>,
        next: &Registration,
    ) -> Result<(), StoreError> {
        let key = self.key(connector);
        let previous = self.store.get(&key)?;
        let stored = previous.as_deref().map(Self::decode).transpose()?;
        if stored.as_ref().map(|record| record.revision) != expected_revision
            || expected_revision.unwrap_or(0).checked_add(1) != Some(next.revision)
        {
            return Err(StoreError::Conflict);
        }
        if !next.valid()
            || stored
                .as_ref()
                .is_some_and(|record| next.credential_revision < record.credential_revision)
        {
            return Err(StoreError::InvalidKey);
        }
        let encoded = serde_json::to_vec(next).map_err(|_| StoreError::Corrupt)?;
        self.store.compare_put(&key, previous.as_deref(), &encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_storage::MemoryKvStore;

    #[test]
    fn registration_is_scoped_and_rejects_stale_updates() {
        let mut registry = ConnectorRegistry {
            store: Box::new(MemoryKvStore::default()),
            application: BoundedName::parse("terminal").unwrap(),
            tenant: BoundedName::parse("first").unwrap(),
        };
        let connector = BoundedName::parse("connector").unwrap();
        let name = |s| BoundedName::parse(s).unwrap();
        let mut record = Registration {
            revision: 1,
            endpoint_ref: Some("provisioned".into()),
            credential_revision: 3,
            enabled: true,
        };
        registry
            .compare_and_store(&connector, None, &record)
            .unwrap();
        registry.tenant = name("second");
        assert_eq!(registry.get(&connector).unwrap(), None);
        registry.tenant = name("first");
        assert_eq!(registry.get(&connector).unwrap(), Some(record.clone()));
        assert_eq!(
            registry.compare_and_store(&connector, None, &record),
            Err(StoreError::Conflict)
        );
        record.revision = 2;
        record.credential_revision = 2;
        assert_eq!(
            registry.compare_and_store(&connector, Some(1), &record),
            Err(StoreError::InvalidKey)
        );
        record.credential_revision = 4;
        registry
            .compare_and_store(&connector, Some(1), &record)
            .unwrap();
        assert_eq!(registry.get(&connector).unwrap(), Some(record));
    }
}
