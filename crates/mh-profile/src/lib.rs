#![forbid(unsafe_code)]

//! Cryptographic profile negotiation.
//!
//! `Tls13X25519Mlkem768Aes256Gcm` is the mandatory target profile.
//! `mh-hybrid` can complete that handshake on one loopback socket with rustls
//! and aws-lc. Naming the profile here is still not a handshake:
//! `negotiate` returns `HybridUnwired`. Laboratory loopback cannot satisfy
//! the mandatory profile. This crate does not implement a primitive.

use mh_contracts::CHECKPOINT;

pub const PROFILE_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkProfile {
    /// Preferred initial network profile. Unwired until a reviewed rustls/aws-lc
    /// handshake is built and tested. Not claimed here.
    Tls13X25519Mlkem768Aes256Gcm,
    /// Explicitly authorized cleartext laboratory transport. Not production.
    LaboratoryLoopback,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileError {
    DowngradeRejected,
    UnknownProfile,
    LaboratoryNotPermitted,
    HybridUnwired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileOffer {
    pub hybrid: bool,
    pub laboratory: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiationPolicy {
    pub mandatory_hybrid: bool,
    pub laboratory_permit: bool,
}

impl NegotiationPolicy {
    pub const fn production() -> Self {
        Self {
            mandatory_hybrid: true,
            laboratory_permit: false,
        }
    }

    pub const fn laboratory() -> Self {
        Self {
            mandatory_hybrid: false,
            laboratory_permit: true,
        }
    }
}

pub fn negotiate(
    policy: NegotiationPolicy,
    offer: ProfileOffer,
) -> Result<NetworkProfile, ProfileError> {
    if policy.mandatory_hybrid {
        if offer.hybrid {
            // Offering the hybrid name is not evidence that a handshake ran.
            return Err(ProfileError::HybridUnwired);
        }
        return Err(ProfileError::DowngradeRejected);
    }
    if offer.laboratory {
        if policy.laboratory_permit {
            return Ok(NetworkProfile::LaboratoryLoopback);
        }
        return Err(ProfileError::LaboratoryNotPermitted);
    }
    Err(ProfileError::UnknownProfile)
}

pub fn checkpoint() -> &'static str {
    CHECKPOINT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_rejects_classical_and_laboratory_downgrade() {
        let policy = NegotiationPolicy::production();
        let laboratory = ProfileOffer {
            hybrid: false,
            laboratory: true,
        };
        assert_eq!(
            negotiate(policy, laboratory),
            Err(ProfileError::DowngradeRejected)
        );
        let neither = ProfileOffer {
            hybrid: false,
            laboratory: false,
        };
        assert_eq!(
            negotiate(policy, neither),
            Err(ProfileError::DowngradeRejected)
        );
    }

    #[test]
    fn naming_hybrid_does_not_fabricate_a_handshake() {
        let err = negotiate(
            NegotiationPolicy::production(),
            ProfileOffer {
                hybrid: true,
                laboratory: false,
            },
        );
        assert_eq!(err, Err(ProfileError::HybridUnwired));
    }

    #[test]
    fn laboratory_requires_an_explicit_permit() {
        let offer = ProfileOffer {
            hybrid: false,
            laboratory: true,
        };
        assert_eq!(
            negotiate(NegotiationPolicy::laboratory(), offer),
            Ok(NetworkProfile::LaboratoryLoopback)
        );
        let blocked = NegotiationPolicy {
            mandatory_hybrid: false,
            laboratory_permit: false,
        };
        assert_eq!(
            negotiate(blocked, offer),
            Err(ProfileError::LaboratoryNotPermitted)
        );
    }
}
