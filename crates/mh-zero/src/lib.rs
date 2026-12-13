#![forbid(unsafe_code)]

//! ZERO adapter boundary. No operating-system isolation is implemented here.
//!
//! `TEST11R/arcum-zero` at `8a64fd0e32a9c4b662737024da987b9be4aecc66` is the
//! inspected source. Its own commit states the change is not a PASS.

/// Conventional, operator-visible KVM guest lifecycle. Not canonical ZERO qualification.
#[cfg(target_os = "linux")]
pub mod conventional;

/// Local, operator-visible guest supervision. Never a canonical ZERO permit.
#[cfg(target_os = "linux")]
pub mod supervisor;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZeroClass {
    Compute,
    Filesystem,
    Command,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZeroDecision {
    Denied { commit: &'static str },
}

/// Every class is denied while the only adapter is unqualified.
/// `arcum-zero` is not imported. Its inspected commit is not a PASS.
#[must_use]
pub fn admit(port: &impl ZeroPort, class: ZeroClass) -> ZeroDecision {
    let _ = class;
    match port.status() {
        ZeroStatus::NotQualified { commit } => ZeroDecision::Denied { commit },
    }
}

/// Non-invasive host prerequisites for a conventional, operator-visible KVM
/// destination. Availability is not attestation or permission. No processes,
/// kernel policy, files, devices or services are modified by this inspection.
pub mod preflight {
    use std::{fs, path::Path};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct HostPrerequisites {
        pub linux: bool,
        pub kvm_device: bool,
        pub firecracker: bool,
        pub jailer: bool,
    }

    impl HostPrerequisites {
        /// Inspect explicit local operator paths; never resolve a remote request
        /// into an executable. This does not launch either executable.
        #[must_use]
        pub fn inspect(firecracker: &Path, jailer: &Path) -> Self {
            Self {
                linux: cfg!(target_os = "linux"),
                kvm_device: kvm_device(Path::new("/dev/kvm")),
                firecracker: executable(firecracker),
                jailer: executable(jailer),
            }
        }

        /// Necessary, not sufficient, for a conventional VM installation.
        #[must_use]
        pub const fn prerequisites_present(self) -> bool {
            self.linux && self.kvm_device && self.firecracker && self.jailer
        }

        /// The current canonical ZERO revision has no qualified destination
        /// execution provider. Host feature flags cannot open that gate.
        #[must_use]
        pub const fn status(self) -> super::ZeroStatus {
            let _ = self;
            super::ZeroStatus::NotQualified {
                commit: super::ZERO_COMMIT,
            }
        }
    }

    impl super::ZeroPort for HostPrerequisites {
        fn status(&self) -> super::ZeroStatus {
            (*self).status()
        }
    }

    #[cfg(unix)]
    fn kvm_device(path: &Path) -> bool {
        use std::os::unix::fs::FileTypeExt;
        fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_char_device())
    }

    #[cfg(not(unix))]
    fn kvm_device(_path: &Path) -> bool {
        false
    }

    #[cfg(unix)]
    fn executable(path: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        path.is_absolute()
            && fs::symlink_metadata(path)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }

    #[cfg(not(unix))]
    fn executable(_path: &Path) -> bool {
        false
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{admit, destination_permit, ZeroClass, ZeroDecision, ZERO_COMMIT};

        #[test]
        fn missing_paths_are_not_available() {
            let report = HostPrerequisites::inspect(Path::new("firecracker"), Path::new("jailer"));
            assert!(!report.firecracker);
            assert!(!report.jailer);
            assert!(!report.prerequisites_present());
            assert!(!destination_permit(&report));
        }

        #[test]
        fn host_capability_is_never_an_execution_grant() {
            let report = HostPrerequisites {
                linux: true,
                kvm_device: true,
                firecracker: true,
                jailer: true,
            };
            assert!(report.prerequisites_present());
            assert!(!destination_permit(&report));
            for class in [
                ZeroClass::Compute,
                ZeroClass::Filesystem,
                ZeroClass::Command,
            ] {
                assert_eq!(
                    admit(&report, class),
                    ZeroDecision::Denied {
                        commit: ZERO_COMMIT
                    }
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unqualified_zero_does_not_grant_execution() {
        assert!(!destination_permit(&UnqualifiedZero));
        for class in [
            ZeroClass::Compute,
            ZeroClass::Filesystem,
            ZeroClass::Command,
        ] {
            assert_eq!(
                admit(&UnqualifiedZero, class),
                ZeroDecision::Denied {
                    commit: ZERO_COMMIT
                }
            );
        }
    }
}
