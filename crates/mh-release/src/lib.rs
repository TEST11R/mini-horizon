#![forbid(unsafe_code)]

//! Release, upgrade, and rollback refusal.
//!
//! No signature algorithm is implemented here. ML-DSA-65 is named only as the
//! unwired target. Unsigned manifests are rejected. `apply` does not write
//! an artifact.

use mh_contracts::{BoundedName, ContractError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    Unsigned,
    /// Mandatory target. Not linked and not implemented in this crate.
    MlDsa65Unwired,
    OtherUnwired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub version: BoundedName,
    pub digest_hex: String,
    pub algorithm: SignatureAlgorithm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseError {
    Unsigned,
    AlgorithmUnwired,
    DigestMalformed,
    InvalidVersion,
    NotApplied,
}

impl From<ContractError> for ReleaseError {
    fn from(value: ContractError) -> Self {
        match value {
            ContractError::InvalidName => Self::InvalidVersion,
        }
    }
}

pub fn verify(manifest: &Manifest) -> Result<(), ReleaseError> {
    if manifest.digest_hex.len() != 64
        || !manifest
            .digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ReleaseError::DigestMalformed);
    }
    match manifest.algorithm {
        SignatureAlgorithm::Unsigned => Err(ReleaseError::Unsigned),
        SignatureAlgorithm::MlDsa65Unwired | SignatureAlgorithm::OtherUnwired => {
            Err(ReleaseError::AlgorithmUnwired)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Upgrade {
    version: String,
}

impl Upgrade {
    pub fn plan(manifest: &Manifest) -> Result<Self, ReleaseError> {
        verify(manifest)?;
        Ok(Self {
            version: manifest.version.as_str().to_owned(),
        })
    }

    pub fn apply(&self) -> Result<(), ReleaseError> {
        let _ = &self.version;
        Err(ReleaseError::NotApplied)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Rollback {
    requested: Vec<String>,
}

impl Rollback {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request(&mut self, version: &str) -> Result<(), ReleaseError> {
        BoundedName::parse(version)?;
        self.requested.push(version.to_owned());
        Err(ReleaseError::NotApplied)
    }

    #[must_use]
    pub fn requests(&self) -> usize {
        self.requested.len()
    }

    #[must_use]
    pub const fn applied_bytes(&self) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(algorithm: SignatureAlgorithm, digest: &str) -> Manifest {
        Manifest {
            version: BoundedName::parse("0.1.0").unwrap(),
            digest_hex: digest.to_owned(),
            algorithm,
        }
    }

    #[test]
    fn unsigned_and_unwired_signatures_are_rejected() {
        let digest = "ab".repeat(32);
        assert_eq!(
            verify(&manifest(SignatureAlgorithm::Unsigned, &digest)),
            Err(ReleaseError::Unsigned)
        );
        assert_eq!(
            verify(&manifest(SignatureAlgorithm::MlDsa65Unwired, &digest)),
            Err(ReleaseError::AlgorithmUnwired)
        );
        assert_eq!(
            verify(&manifest(SignatureAlgorithm::OtherUnwired, "abc")),
            Err(ReleaseError::DigestMalformed)
        );
        assert!(Upgrade::plan(&manifest(SignatureAlgorithm::Unsigned, &digest)).is_err());
    }

    #[test]
    fn rollback_records_intent_and_applies_nothing() {
        let mut journal = Rollback::new();
        assert_eq!(journal.request("0.1.0"), Err(ReleaseError::NotApplied));
        assert_eq!(journal.requests(), 1);
        assert_eq!(journal.applied_bytes(), 0);
        assert_eq!(journal.request(""), Err(ReleaseError::InvalidVersion));
        assert_eq!(journal.requests(), 1);
    }
}
