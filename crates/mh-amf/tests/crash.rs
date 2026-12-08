//! SIGKILL is not a clean `ssdb stop`.
//!
//! The authorize call has already returned, so this is a committed row after
//! the process is killed. It is not a torn-write suite and it does not
//! qualify the engine. Without `MH_SSDB_BIN` the probe only checks that a
//! missing connection file fails closed.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use mh_amf::{grant_for, invocation, LaboratoryGuard};

#[test]
fn live_engine_grant_survives_sigkill() {
    let Ok(bin) = std::env::var("MH_SSDB_BIN") else {
        let err = LaboratoryGuard::open_ssdb("/tmp/mh-no-such-ssdb-connection", "grants");
        assert!(err.is_err());
        return;
    };
    let root = std::env::temp_dir().join(format!("mh-ssdb-kill-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let bin_path = PathBuf::from(&bin);
    assert!(bin_path.is_file(), "MH_SSDB_BIN is not a file: {bin}");
    run(&bin_path, &["init", root.to_str().unwrap()]);
    run(
        &bin_path,
        &[
            "enroll",
            root.to_str().unwrap(),
            "mh",
            "private",
            "last_row=18446744073709551615",
            "records=128",
            "request_bytes=65536",
            "output_bytes=65536",
            "wake_window_ms=60000",
            "wake_maximum=1000",
        ],
    );
    run(
        &bin_path,
        &[
            "table",
            root.to_str().unwrap(),
            "mh",
            "create",
            "grants",
            "!text",
            "bytes",
        ],
    );
    let mut child = Command::new(&bin_path)
        .args(["serve", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let connection = root.join("apps").join("mh").join("connection");
    let guard = open_guard(&connection);
    let scope = invocation(
        "tenant-a", "caller-1", "echo-svc", "echo", b"ping", 50, [9; 16], 1,
    )
    .unwrap();
    guard.insert(&grant_for(scope.clone())).expect("insert");
    guard.authorize(&scope, 10).expect("authorize");
    drop(guard);
    child.kill().expect("sigkill");
    let _ = child.wait();

    let mut child = Command::new(&bin_path)
        .args(["serve", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let guard = open_guard(&connection);
    let persisted = guard.authorize(&scope, 12);
    drop(guard);
    let _ = Command::new(&bin_path)
        .args(["stop", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);
    assert!(
        persisted.is_err(),
        "a consumed nonce must still be denied after SIGKILL"
    );
}

fn open_guard(connection: &std::path::Path) -> LaboratoryGuard {
    let mut guard = None;
    for _ in 0..50 {
        if let Ok(opened) = LaboratoryGuard::open_ssdb(connection, "grants") {
            guard = Some(opened);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    guard.expect("grants table did not accept a session")
}

fn run(bin: &std::path::Path, args: &[&str]) {
    let output = Command::new(bin).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "ssdb {args:?} exited {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}
