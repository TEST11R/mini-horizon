//! Local operator CLI for the conventional QEMU/KVM guest provider.
//! Not an ANP service, not canonical ZERO, not a concealed guest.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use mh_zero::{
        conventional::{Guest, GuestExit},
        supervisor::GuestSupervisor,
    };
    use std::{path::Path, process::ExitCode, sync::atomic::AtomicBool, time::Duration};

    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    let binary_report = args.first().is_some_and(|arg| arg == "--binary-report");
    let report = binary_report || args.first().is_some_and(|arg| arg == "--report");
    if report {
        args.remove(0);
    }
    if args.len() != 5 {
        eprintln!(
            "usage: horizon-visible-guest [--report|--binary-report] QEMU KERNEL INITRAMFS MEMORY_MIB MAX_SECONDS"
        );
        eprintln!("Local non-root operator only; no networking or host filesystem sharing.");
        return ExitCode::from(2);
    }
    let memory = args[3].to_str().and_then(|s| s.parse::<u16>().ok());
    let seconds = args[4].to_str().and_then(|s| s.parse::<u64>().ok());
    let (Some(memory), Some(seconds)) = (memory, seconds) else {
        eprintln!("invalid resource limits");
        return ExitCode::from(2);
    };
    let guest = match Guest::configure(
        Path::new(&args[0]),
        Path::new(&args[1]),
        Path::new(&args[2]),
        memory,
        Duration::from_secs(seconds),
    ) {
        Ok(guest) => guest,
        Err(error) => {
            eprintln!("guest configuration refused: {error}");
            return ExitCode::from(2);
        }
    };
    eprintln!("Starting operator-visible local KVM guest with {memory} MiB and {seconds}s budget");
    let cancel = AtomicBool::new(false);
    let result = if report {
        GuestSupervisor::new(1, u32::from(memory))
            .and_then(|mut supervisor| {
                let id = supervisor.start(std::sync::Arc::new(guest))?;
                supervisor.wait(id)
            })
            .and_then(|report| {
                if binary_report {
                    use std::io::Write;
                    let bytes = report.encode()?;
                    std::io::stdout().lock().write_all(&bytes)?;
                    return Ok(report.exit);
                }
                // Do not write raw guest escape sequences to the operator's
                // terminal. The bounded byte evidence is escaped.
                println!("console={:?}", String::from_utf8_lossy(&report.console));
                println!(
                    "diagnostics={:?}",
                    String::from_utf8_lossy(&report.diagnostics)
                );
                println!("console_truncated={}", report.console_truncated);
                println!("diagnostics_truncated={}", report.diagnostics_truncated);
                Ok(report.exit)
            })
    } else {
        guest.run(&cancel)
    };
    match result {
        Ok(GuestExit::Exited { success: true, .. }) => ExitCode::SUCCESS,
        Ok(reason) => {
            eprintln!("guest stopped: {reason:?}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("guest launch failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("conventional KVM requires Linux");
    std::process::ExitCode::from(2)
}
