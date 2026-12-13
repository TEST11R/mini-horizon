//! Local operator-visible QEMU/KVM execution, separate from canonical ZERO.
//!
//! No remote input, host filesystems, guest networking, administrator
//! concealment, kernel policy modification, or production execution grant.
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

/// Locally provisioned immutable guest kernel/initramfs. The caller must
/// independently authenticate their provenance before installing them into
/// root-controlled storage. No guest-supplied path or argument is accepted.
pub struct Guest {
    qemu: PathBuf,
    kernel: PathBuf,
    initramfs: PathBuf,
    memory_mib: u16,
    budget: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestExit {
    Exited { code: Option<i32>, success: bool },
    TimedOut,
    Cancelled,
}

impl Guest {
    pub fn configure(
        qemu: &Path,
        kernel: &Path,
        initramfs: &Path,
        memory_mib: u16,
        budget: Duration,
    ) -> io::Result<Self> {
        if !(64..=512).contains(&memory_mib)
            || budget.is_zero()
            || budget > Duration::from_secs(120)
        {
            return Err(invalid("guest resource bounds"));
        }
        Ok(Self {
            qemu: trusted_file(qemu, true)?,
            kernel: trusted_file(kernel, false)?,
            initramfs: trusted_file(initramfs, false)?,
            memory_mib,
            budget,
        })
    }

    /// Start a single KVM guest from an operator-installed kernel and initrd.
    /// Inherit the console for normal host supervision and audit. The caller
    /// retains the cancellation handle; this never changes a ZERO permit.
    pub fn run(&self, cancel: &AtomicBool) -> io::Result<GuestExit> {
        if effective_uid()? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "non-root VM account required",
            ));
        }
        if !fs::symlink_metadata("/dev/kvm")?
            .file_type()
            .is_char_device()
        {
            return Err(invalid("actual KVM character device required"));
        }
        // Revalidate the locally provisioned files at launch.
        trusted_file(&self.qemu, true)?;
        trusted_file(&self.kernel, false)?;
        trusted_file(&self.initramfs, false)?;
        if cancel.load(Ordering::Acquire) {
            return Ok(GuestExit::Cancelled);
        }
        let mut command = Command::new(&self.qemu);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .current_dir("/")
            .args([
                "-no-user-config",
                "-nodefaults",
                "-machine",
                "q35,accel=kvm",
                "-smp",
                "1",
                "-m",
            ])
            .arg(self.memory_mib.to_string())
            .args([
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-nic",
                "none",
                "-no-reboot",
                "-kernel",
            ])
            .arg(&self.kernel)
            .arg("-initrd")
            .arg(&self.initramfs)
            .args(["-append", "console=ttyS0 panic=1 rdinit=/init"])
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        supervise(command.spawn()?, self.budget, cancel)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn effective_uid() -> io::Result<u32> {
    let status = fs::read_to_string("/proc/self/status")?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|uid| uid.parse().ok())
        .ok_or_else(|| invalid("effective uid unavailable"))
}

fn trusted_file(path: &Path, executable: bool) -> io::Result<PathBuf> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err(invalid("canonical absolute operator file required"));
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_file()
        || m.uid() != 0
        || m.len() == 0
        || m.permissions().mode() & 0o022 != 0
        || (executable && m.permissions().mode() & 0o111 == 0)
    {
        return Err(invalid("root-owned protected regular artifact required"));
    }
    for parent in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(parent)?;
        if !m.is_dir() || m.uid() != 0 || m.permissions().mode() & 0o022 != 0 {
            return Err(invalid("root-controlled protected parent required"));
        }
    }
    Ok(path.to_owned())
}

fn exited(status: ExitStatus) -> GuestExit {
    GuestExit::Exited {
        code: status.code(),
        success: status.success(),
    }
}

struct OwnedChild {
    child: Child,
    reaped: bool,
}

impl OwnedChild {
    fn terminate(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_none() {
            // A guest may exit between try_wait and kill. Accept that race
            // only after confirming it really exited.
            if let Err(error) = self.child.kill() {
                if self.child.try_wait()?.is_none() {
                    return Err(error);
                }
            }
        }
        self.child.wait()?;
        self.reaped = true;
        Ok(())
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.terminate();
        }
    }
}

fn supervise(child: Child, budget: Duration, cancel: &AtomicBool) -> io::Result<GuestExit> {
    let mut owner = OwnedChild {
        child,
        reaped: false,
    };
    let end = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| invalid("guest deadline"))?;
    loop {
        if let Some(status) = owner.child.try_wait()? {
            owner.reaped = true;
            return Ok(exited(status));
        }
        let now = Instant::now();
        let stop = if cancel.load(Ordering::Acquire) {
            Some(GuestExit::Cancelled)
        } else if now >= end {
            Some(GuestExit::TimedOut)
        } else {
            None
        };
        if let Some(reason) = stop {
            owner.terminate()?;
            return Ok(reason);
        }
        thread::sleep(
            end.saturating_duration_since(now)
                .min(Duration::from_millis(10)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_child_exit_and_timeout_are_reaped() {
        let cancel = AtomicBool::new(false);
        let child = Command::new("/bin/true").spawn().unwrap();
        assert_eq!(
            supervise(child, Duration::from_secs(1), &cancel).unwrap(),
            GuestExit::Exited {
                code: Some(0),
                success: true
            }
        );
        let child = Command::new("/bin/sleep").arg("10").spawn().unwrap();
        let pid = child.id();
        assert_eq!(
            supervise(child, Duration::from_millis(50), &cancel).unwrap(),
            GuestExit::TimedOut
        );
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn real_child_cancellation_is_reaped() {
        let child = Command::new("/bin/sleep").arg("10").spawn().unwrap();
        let pid = child.id();
        let cancel = AtomicBool::new(true);
        assert_eq!(
            supervise(child, Duration::from_secs(1), &cancel).unwrap(),
            GuestExit::Cancelled
        );
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn rejects_unbounded_or_untrusted_configuration() {
        let p = Path::new("/usr/bin/true");
        assert!(Guest::configure(p, p, p, 513, Duration::from_secs(1)).is_err());
        assert!(Guest::configure(p, p, p, 64, Duration::from_secs(121)).is_err());
        assert!(Guest::configure(Path::new("qemu"), p, p, 64, Duration::from_secs(1)).is_err());
    }
}
