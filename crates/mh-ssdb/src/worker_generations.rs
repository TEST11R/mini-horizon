//! Persistent worker connection fences through AMF's SSDB adapter.

use std::path::Path;

use amf_storage::{KvStore, SsdbKvStore, StoreError};
use mh_contracts::BoundedName;

pub struct WorkerGenerations {
    store: Box<dyn KvStore>,
    application: BoundedName,
}

impl WorkerGenerations {
    pub fn open(
        connection_file: impl AsRef<Path>,
        table: &str,
        application: BoundedName,
    ) -> Result<Self, StoreError> {
        Ok(Self::from_store(
            Box::new(SsdbKvStore::open_table(connection_file, table)?),
            application,
        ))
    }

    pub fn from_store(store: Box<dyn KvStore>, application: BoundedName) -> Self {
        Self { store, application }
    }

    fn key(&self, tenant: &BoundedName, worker: &BoundedName) -> String {
        format!(
            "mh/worker-generation/v1/{}/{}/{}",
            self.application.as_str(),
            tenant.as_str(),
            worker.as_str()
        )
    }

    fn decode(raw: &[u8]) -> Result<u64, StoreError> {
        let value = u64::from_be_bytes(raw.try_into().map_err(|_| StoreError::Corrupt)?);
        if value == 0 {
            return Err(StoreError::Corrupt);
        }
        Ok(value)
    }

    /// Check that a previously admitted connection still owns the stored
    /// generation. Absence, corruption and supersession are not authorization.
    pub fn require_current(
        &self,
        tenant: &BoundedName,
        worker: &BoundedName,
        generation: u64,
    ) -> Result<(), StoreError> {
        if generation == 0 {
            return Err(StoreError::InvalidKey);
        }
        let raw = self
            .store
            .get(&self.key(tenant, worker))?
            .ok_or(StoreError::Conflict)?;
        if Self::decode(&raw)? != generation {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    /// Allocate the next generation from the durable value, never from a
    /// peer-supplied counter. One compare-put wins against concurrent claims.
    /// Conflict or uncertainty is returned without automatic retry.
    pub fn claim_next(
        &self,
        tenant: &BoundedName,
        worker: &BoundedName,
    ) -> Result<u64, StoreError> {
        let key = self.key(tenant, worker);
        let previous = self.store.get(&key)?;
        let next = match &previous {
            Some(raw) => Self::decode(raw)?
                .checked_add(1)
                .ok_or(StoreError::Capacity)?,
            None => 1,
        };
        self.store
            .compare_put(&key, previous.as_deref(), &next.to_be_bytes())?;
        Ok(next)
    }

    /// Reserve a strictly newer generation. On an uncertain commit callers
    /// must abandon this generation and authenticate a later connection.
    pub fn claim(
        &self,
        tenant: &BoundedName,
        worker: &BoundedName,
        generation: u64,
    ) -> Result<(), StoreError> {
        if generation == 0 {
            return Err(StoreError::InvalidKey);
        }
        let key = self.key(tenant, worker);
        let previous = self.store.get(&key)?;
        if let Some(raw) = &previous {
            if generation <= Self::decode(raw)? {
                return Err(StoreError::Conflict);
            }
        }
        self.store
            .compare_put(&key, previous.as_deref(), &generation.to_be_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_storage::MemoryKvStore;

    #[test]
    fn one_generation_wins_and_tenants_are_independent() {
        let name = |value| BoundedName::parse(value).unwrap();
        let store = WorkerGenerations::from_store(Box::new(MemoryKvStore::default()), name("app"));
        let tenant = name("first");
        let worker = name("worker");
        std::thread::scope(|scope| {
            let first = scope.spawn(|| store.claim(&tenant, &worker, 4));
            let other = store.claim(&tenant, &worker, 4);
            let first = first.join().unwrap();
            assert!(matches!(
                (first, other),
                (Ok(()), Err(StoreError::Conflict)) | (Err(StoreError::Conflict), Ok(()))
            ));
        });
        assert_eq!(store.claim(&tenant, &worker, 3), Err(StoreError::Conflict));
        assert_eq!(store.claim(&tenant, &worker, 5), Ok(()));
        assert_eq!(store.claim(&name("second"), &worker, 1), Ok(()));
    }

    #[test]
    fn next_generation_is_durable_scoped_and_never_wraps() {
        let name = |value| BoundedName::parse(value).unwrap();
        let store = WorkerGenerations::from_store(Box::new(MemoryKvStore::default()), name("app"));
        let tenant = name("first");
        let worker = name("worker");
        assert_eq!(store.claim_next(&tenant, &worker), Ok(1));
        assert_eq!(store.claim_next(&tenant, &worker), Ok(2));
        assert_eq!(
            store.require_current(&tenant, &worker, 1),
            Err(StoreError::Conflict)
        );
        assert_eq!(store.claim_next(&name("second"), &worker), Ok(1));
        let other = name("parallel");
        std::thread::scope(|scope| {
            let first = scope.spawn(|| store.claim_next(&tenant, &other));
            let second = store.claim_next(&tenant, &other);
            let first = first.join().unwrap();
            // Both may serialize successfully; identical generations must
            // never be returned to separate connections.
            assert!(matches!(
                (first, second),
                (Ok(1), Ok(2))
                    | (Ok(2), Ok(1))
                    | (Ok(1), Err(StoreError::Conflict))
                    | (Err(StoreError::Conflict), Ok(1))
            ));
        });
        store.claim(&tenant, &worker, u64::MAX).unwrap();
        assert_eq!(
            store.claim_next(&tenant, &worker),
            Err(StoreError::Capacity)
        );
        assert_eq!(store.require_current(&tenant, &worker, u64::MAX), Ok(()));
    }

    #[test]
    fn current_generation_does_not_accept_missing_or_superseded_records() {
        let name = |value| BoundedName::parse(value).unwrap();
        let store = WorkerGenerations::from_store(Box::new(MemoryKvStore::default()), name("app"));
        let tenant = name("first");
        let other = name("second");
        let worker = name("worker");
        assert_eq!(
            store.require_current(&tenant, &worker, 1),
            Err(StoreError::Conflict)
        );
        store.claim(&tenant, &worker, 1).unwrap();
        assert_eq!(store.require_current(&tenant, &worker, 1), Ok(()));
        assert_eq!(
            store.require_current(&other, &worker, 1),
            Err(StoreError::Conflict)
        );
        store.claim(&tenant, &worker, 2).unwrap();
        assert_eq!(
            store.require_current(&tenant, &worker, 1),
            Err(StoreError::Conflict)
        );
        assert_eq!(store.require_current(&tenant, &worker, 2), Ok(()));
    }

    #[test]
    #[ignore = "requires a fresh disposable native worker-generations table"]
    fn worker_generation_survives_reopening_native_store() {
        let connection = std::env::var_os("MH_WORKER_GENERATIONS_CONNECTION").unwrap();
        let name = |value| BoundedName::parse(value).unwrap();
        let open = || WorkerGenerations::open(&connection, "worker-generations", name("lab"));
        let tenant = name("tenant");
        let worker = name("worker");
        if std::env::var_os("MH_CHECK_WORKER_GENERATIONS_AFTER_RESTART").is_some() {
            let restarted = open().unwrap();
            assert_eq!(
                restarted.claim(&tenant, &worker, 5),
                Err(StoreError::Conflict)
            );
            restarted.claim(&tenant, &worker, 6).unwrap();
            return;
        }
        open().unwrap().claim(&tenant, &worker, 4).unwrap();
        let reopened = open().unwrap();
        assert_eq!(
            reopened.claim(&tenant, &worker, 4),
            Err(StoreError::Conflict)
        );
        reopened.claim(&tenant, &worker, 5).unwrap();
    }
}
