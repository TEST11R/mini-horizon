//! Local operator-visible QEMU/KVM execution, separate from canonical ZERO.
//!
//! No remote input, host filesystems, guest networking, administrator
//! concealment, kernel policy modification, or production execution grant.
use std::{
    fs, io,
    io::Read,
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

/// Bounded console evidence from a locally authorized conventional guest.
/// The exit code is QEMU process status, not an attested guest result.
#[derive(Debug)]
pub struct GuestReport {
    pub exit: GuestExit,
    pub console: Vec<u8>,
    pub diagnostics: Vec<u8>,
    pub console_truncated: bool,
    pub diagnostics_truncated: bool,
}

const MAX_OUTPUT: usize = 64 * 1024;

// Fixed versioned representation for one completed, conventional guest report.
// It is evidence of a process result, not attestation or execution authority.
const REPORT_MAGIC: &[u8; 8] = b"MHGUEST1";
const REPORT_HEADER: usize = 20;

impl GuestReport {
    /// Encode without UTF-8 conversion, terminal escapes, or unbounded growth.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.console.len() > MAX_OUTPUT || self.diagnostics.len() > MAX_OUTPUT {
            return Err(invalid("guest report exceeds output bounds"));
        }
        let (kind, code, success) = match self.exit {
            GuestExit::Exited { code, success } => {
                if success != (code == Some(0)) {
                    return Err(invalid("inconsistent process exit"));
                }
                match code {
                    Some(value) => (0, value, success),
                    None => (1, 0, false),
                }
            }
            GuestExit::TimedOut => (2, 0, false),
            GuestExit::Cancelled => (3, 0, false),
        };
        let flags = u8::from(success)
            | (u8::from(self.console_truncated) << 1)
            | (u8::from(self.diagnostics_truncated) << 2);
        let mut bytes =
            Vec::with_capacity(REPORT_HEADER + self.console.len() + self.diagnostics.len());
        bytes.extend_from_slice(REPORT_MAGIC);
        bytes.push(kind);
        bytes.push(flags);
        bytes.extend_from_slice(&code.to_be_bytes());
        // 24-bit lengths cover the exact per-output ceiling of 65536.
        let console_len = (self.console.len() as u32).to_be_bytes();
        let diagnostics_len = (self.diagnostics.len() as u32).to_be_bytes();
        bytes.extend_from_slice(&console_len[1..]);
        bytes.extend_from_slice(&diagnostics_len[1..]);
        bytes.extend_from_slice(&self.console);
        bytes.extend_from_slice(&self.diagnostics);
        Ok(bytes)
    }

    /// Check a complete wire report without allocating copies of either output.
    pub fn validate_encoded(bytes: &[u8]) -> io::Result<()> {
        Self::parse_header(bytes).map(|_| ())
    }

    fn parse_header(bytes: &[u8]) -> io::Result<(GuestExit, usize, u8)> {
        if bytes.len() < REPORT_HEADER
            || bytes.len() > REPORT_HEADER + 2 * MAX_OUTPUT
            || &bytes[..8] != REPORT_MAGIC
            || bytes[9] & !7 != 0
        {
            return Err(invalid("invalid guest report header"));
        }
        let flags = bytes[9];
        let success = flags & 1 != 0;
        let code = i32::from_be_bytes(bytes[10..14].try_into().map_err(|_| invalid("exit code"))?);
        let console_len = u32::from_be_bytes([0, bytes[14], bytes[15], bytes[16]]) as usize;
        let diagnostics_len = u32::from_be_bytes([0, bytes[17], bytes[18], bytes[19]]) as usize;
        if console_len > MAX_OUTPUT
            || diagnostics_len > MAX_OUTPUT
            || REPORT_HEADER + console_len + diagnostics_len != bytes.len()
        {
            return Err(invalid("invalid guest report lengths"));
        }
        let exit = match bytes[8] {
            0 if success == (code == 0) => GuestExit::Exited {
                code: Some(code),
                success,
            },
            1 if code == 0 && !success => GuestExit::Exited {
                code: None,
                success: false,
            },
            2 if code == 0 && !success => GuestExit::TimedOut,
            3 if code == 0 && !success => GuestExit::Cancelled,
            _ => return Err(invalid("invalid guest report exit")),
        };
        Ok((exit, REPORT_HEADER + console_len, flags))
    }

    /// Decode a complete bounded report, rejecting trailing or malformed bytes.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let (exit, boundary, flags) = Self::parse_header(bytes)?;
        Ok(Self {
            exit,
            console: bytes[REPORT_HEADER..boundary].to_vec(),
            diagnostics: bytes[boundary..].to_vec(),
            console_truncated: flags & 2 != 0,
            diagnostics_truncated: flags & 4 != 0,
        })
    }
}

impl Guest {
    pub(crate) fn memory_mib(&self) -> u16 {
        self.memory_mib
    }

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
        let mut command = self.command()?;
        if cancel.load(Ordering::Acquire) {
            return Ok(GuestExit::Cancelled);
        }
        command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        supervise(command.spawn()?, self.budget, cancel)
    }

    /// Execute only the locally provisioned fixed guest. Capture bounded
    /// output while draining both pipes concurrently to prevent a full pipe
    /// from suspending the guest. No network or remote input is accepted.
    pub fn run_report(&self, cancel: &AtomicBool) -> io::Result<GuestReport> {
        let mut command = self.command()?;
        if cancel.load(Ordering::Acquire) {
            return Ok(GuestReport {
                exit: GuestExit::Cancelled,
                console: Vec::new(),
                diagnostics: Vec::new(),
                console_truncated: false,
                diagnostics_truncated: false,
            });
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = command.spawn()?;
        capture(child, self.budget, cancel)
    }

    fn command(&self) -> io::Result<Command> {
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
            .stdin(Stdio::null());
        Ok(command)
    }
}

fn drain(mut input: impl Read) -> io::Result<(Vec<u8>, bool)> {
    let mut bytes = Vec::new();
    let mut truncated = false;
    let mut buffer = [0_u8; 4096];
    loop {
        let n = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let keep = n.min(MAX_OUTPUT.saturating_sub(bytes.len()));
        bytes.extend_from_slice(&buffer[..keep]);
        truncated |= keep < n;
    }
    Ok((bytes, truncated))
}

fn capture(child: Child, budget: Duration, cancel: &AtomicBool) -> io::Result<GuestReport> {
    let mut owner = OwnedChild {
        child,
        reaped: false,
    };
    let stdout = owner
        .child
        .stdout
        .take()
        .ok_or_else(|| invalid("console pipe missing"))?;
    let stderr = owner
        .child
        .stderr
        .take()
        .ok_or_else(|| invalid("diagnostic pipe missing"))?;
    let console = thread::Builder::new()
        .name("guest-console".into())
        .spawn(move || drain(stdout))?;
    let diagnostics = match thread::Builder::new()
        .name("guest-diagnostics".into())
        .spawn(move || drain(stderr))
    {
        Ok(reader) => reader,
        Err(error) => {
            owner.terminate()?;
            let _ = console.join();
            return Err(error);
        }
    };
    let exit = supervise_owned(&mut owner, budget, cancel);
    // On a supervisor error explicitly stop and reap before joining the
    // readers; the fixed QEMU process owns these pipes.
    if exit.is_err() {
        owner.terminate()?;
    }
    let (console, console_truncated) = console
        .join()
        .map_err(|_| invalid("console reader failed"))??;
    let (diagnostics, diagnostics_truncated) = diagnostics
        .join()
        .map_err(|_| invalid("diagnostics reader failed"))??;
    Ok(GuestReport {
        exit: exit?,
        console,
        diagnostics,
        console_truncated,
        diagnostics_truncated,
    })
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
    supervise_owned(&mut owner, budget, cancel)
}

fn supervise_owned(
    owner: &mut OwnedChild,
    budget: Duration,
    cancel: &AtomicBool,
) -> io::Result<GuestExit> {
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
    fn guest_report_round_trip_and_exact_bounds() {
        let report = GuestReport {
            exit: GuestExit::Exited {
                code: Some(0),
                success: true,
            },
            console: vec![0xff; MAX_OUTPUT],
            diagnostics: vec![0, 10, 27],
            console_truncated: true,
            diagnostics_truncated: false,
        };
        let bytes = report.encode().unwrap();
        let decoded = GuestReport::decode(&bytes).unwrap();
        assert_eq!(decoded.exit, report.exit);
        assert_eq!(decoded.console, report.console);
        assert_eq!(decoded.diagnostics, report.diagnostics);
        assert!(decoded.console_truncated);
        assert!(!decoded.diagnostics_truncated);
        assert!(GuestReport::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(GuestReport::decode(&extra).is_err());
        let mut invalid = bytes;
        invalid[9] |= 128;
        assert!(GuestReport::decode(&invalid).is_err());
    }

    #[test]
    fn output_capture_is_bounded_and_drained() {
        let (bytes, truncated) = drain(&vec![42; MAX_OUTPUT + 8192][..]).unwrap();
        assert_eq!(bytes, vec![42; MAX_OUTPUT]);
        assert!(truncated);
        let child = Command::new("/bin/echo")
            .arg("visible guest fixture")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let report = capture(child, Duration::from_secs(1), &AtomicBool::new(false)).unwrap();
        assert_eq!(report.console, b"visible guest fixture\n");
        assert!(!report.console_truncated);
        assert!(matches!(
            report.exit,
            GuestExit::Exited { success: true, .. }
        ));
    }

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
