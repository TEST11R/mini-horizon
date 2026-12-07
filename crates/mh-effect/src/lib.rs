#![forbid(unsafe_code)]

//! Remote effect gate.
//!
//! Filesystem, command, and inspection effects stay closed until canonical
//! ANP, ZERO, destination Guard, and application authority are all present.
//! This crate does not execute any of those effects. A caller that sets every
//! flag still gets `ExecutorAbsent`, because no executor is linked.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteEffect {
    Inspect,
    Filesystem,
    Command,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectGate {
    pub anp_ready: bool,
    pub zero_permits: bool,
    pub guard_accepted: bool,
    pub application_authority: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectError {
    AnpClosed,
    ZeroClosed,
    GuardClosed,
    AuthorityMissing,
    ExecutorAbsent,
}

pub fn authorize(effect: RemoteEffect, gate: EffectGate) -> Result<(), EffectError> {
    let _ = effect;
    if !gate.anp_ready {
        return Err(EffectError::AnpClosed);
    }
    if !gate.zero_permits {
        return Err(EffectError::ZeroClosed);
    }
    if !gate.guard_accepted {
        return Err(EffectError::GuardClosed);
    }
    if !gate.application_authority {
        return Err(EffectError::AuthorityMissing);
    }
    Err(EffectError::ExecutorAbsent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> EffectGate {
        EffectGate {
            anp_ready: true,
            zero_permits: true,
            guard_accepted: true,
            application_authority: true,
        }
    }

    #[test]
    fn filesystem_and_command_never_run() {
        for effect in [
            RemoteEffect::Inspect,
            RemoteEffect::Filesystem,
            RemoteEffect::Command,
        ] {
            assert_eq!(authorize(effect, open()), Err(EffectError::ExecutorAbsent));
        }
    }

    #[test]
    fn missing_gates_fail_closed_in_order() {
        let mut gate = open();
        gate.anp_ready = false;
        assert_eq!(
            authorize(RemoteEffect::Command, gate),
            Err(EffectError::AnpClosed)
        );
        gate.anp_ready = true;
        gate.zero_permits = false;
        assert_eq!(
            authorize(RemoteEffect::Filesystem, gate),
            Err(EffectError::ZeroClosed)
        );
        gate.zero_permits = true;
        gate.guard_accepted = false;
        assert_eq!(
            authorize(RemoteEffect::Inspect, gate),
            Err(EffectError::GuardClosed)
        );
        gate.guard_accepted = true;
        gate.application_authority = false;
        assert_eq!(
            authorize(RemoteEffect::Command, gate),
            Err(EffectError::AuthorityMissing)
        );
    }
}
