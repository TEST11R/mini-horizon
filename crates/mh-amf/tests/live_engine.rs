//! Live SSDB engine probe.
//!
//! Set `MH_SSDB_BIN` to the `ssdb` server from `ssdb-grid`. The engine is a
//! separate process. This crate does not link it. Without that variable the
//! probe is not a live-engine pass.
//!
//! The enrolled policy widens the row range because AMF allocates random row
//! identifiers, and it raises the wake budget because each engine call spends
//! one. That is a laboratory enrollment, not an engine qualification.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use mh_amf::{grant_for, invocation, LaboratoryGuard};

#[test]
fn live_engine_grant_survives_a_separate_process() {
    let Ok(bin) = std::env::var("MH_SSDB_BIN") else {
        let err = LaboratoryGuard::open_ssdb("/tmp/mh-no-such-ssdb-connection", "grants");
        assert!(err.is_err());
        return;
    };
    let root = std::env::temp_dir().join(format!("mh-ssdb-{}", std::process::id()));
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
    let child = Command::new(&bin_path)
        .args(["serve", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let connection = root.join("apps").join("mh").join("connection");
    let mut guard = None;
    for _ in 0..50 {
        if let Ok(opened) = LaboratoryGuard::open_ssdb(&connection, "grants") {
            guard = Some(opened);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let guard = guard.expect("enrolled grants table did not accept a session");
    let scope = invocation(
        "tenant-a", "caller-1", "echo-svc", "echo", b"ping", 50, [7; 16], 1,
    )
    .unwrap();
    let inserted = guard.insert(&grant_for(scope.clone()));
    let authorized = guard.authorize(&scope, 10);
    let replay = guard.authorize(&scope, 10);
    drop(guard);
    stop(&bin_path, &root, child);
    inserted.expect("insert");
    authorized.expect("authorize");
    assert!(replay.is_err());

    let child = Command::new(&bin_path)
        .args(["serve", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut guard = None;
    for _ in 0..50 {
        if let Ok(opened) = LaboratoryGuard::open_ssdb(&connection, "grants") {
            guard = Some(opened);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let guard = guard.expect("grant table did not reopen after a clean restart");
    let persisted = guard.authorize(&scope, 11);
    stop(&bin_path, &root, child);
    let _ = fs::remove_dir_all(&root);
    assert!(
        persisted.is_err(),
        "a consumed nonce must still be denied after the engine process restarts"
    );
}

fn stop(bin: &std::path::Path, root: &std::path::Path, mut child: std::process::Child) {
    let _ = Command::new(bin)
        .args(["stop", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.wait();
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
