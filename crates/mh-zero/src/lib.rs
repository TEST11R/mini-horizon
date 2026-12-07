#![forbid(unsafe_code)]

//! ZERO adapter boundary. No operating-system isolation is implemented here.
//!
//! `TEST11R/arcum-zero` at `8a64fd0e32a9c4b662737024da987b9be4aecc66` is the
//! inspected source. Its own commit states the change is not a PASS.

pub const ZERO_REPOSITORY: &str = "https://github.com/TEST11R/arcum-zero";
pub const ZERO_COMMIT: &str = "8a64fd0e32a9c4b662737024da987b9be4aecc66";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZeroStatus {
    NotQualified { commit: &'static str },
}

pub trait ZeroPort {
    fn status(&self) -> ZeroStatus;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnqualifiedZero;

impl ZeroPort for UnqualifiedZero {
    fn status(&self) -> ZeroStatus {
        ZeroStatus::NotQualified {
            commit: ZERO_COMMIT,
        }
    }
}

/// Execution permit is explicit. The unqualified adapter never grants it.
#[must_use]
pub fn destination_permit(port: &impl ZeroPort) -> bool {
    !matches!(port.status(), ZeroStatus::NotQualified { .. })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unqualified_zero_does_not_grant_execution() {
        assert!(!destination_permit(&UnqualifiedZero));
    }
}
