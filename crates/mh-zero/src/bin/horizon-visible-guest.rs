//! Local operator CLI for the conventional QEMU/KVM guest provider.
//! Not an ANP service, not canonical ZERO, not a concealed guest.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use mh_zero::conventional::{Guest, GuestExit};
    use std::{path::Path, process::ExitCode, sync::atomic::AtomicBool, time::Duration};

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 5 {
        eprintln!("usage: horizon-visible-guest QEMU KERNEL INITRAMFS MEMORY_MIB MAX_SECONDS");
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
    match guest.run(&AtomicBool::new(false)) {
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
