//! Kill `ssdb` while a client is still inserting grants.
//!
//! CP-008 killed the process only after `authorize` had returned. This probe
//! starts a batch and signals SIGKILL before that batch function returns.
//! A row seen after restart must authorize once and then deny replay. A row
//! that never became visible stays absent. Either result is accepted.
//! This is not a torn-page suite and it does not qualify the engine.
//! Without `MH_SSDB_BIN` the probe only checks that a missing connection file
//! fails closed.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mh_amf::{grant_for, invocation, LaboratoryGuard};

#[test]
fn kill_during_insert_batch_reopens_without_a_partial_grant() {
    let Ok(bin) = std::env::var("MH_SSDB_BIN") else {
        let err = LaboratoryGuard::open_ssdb("/tmp/mh-no-such-ssdb-connection", "grants");
        assert!(err.is_err());
        return;
    };
    let root = std::env::temp_dir().join(format!("mh-ssdb-inflight-{}", std::process::id()));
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
    let baseline = invocation(
        "tenant-a",
        "caller-1",
        "echo-svc",
        "echo",
        b"baseline",
        50,
        [9; 16],
        1,
    )
    .unwrap();
    guard
        .insert(&grant_for(baseline.clone()))
        .expect("baseline insert");
    guard.authorize(&baseline, 10).expect("baseline authorize");

    let entered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&entered);
    let path = connection.clone();
    let worker = thread::spawn(move || {
        let guard = open_guard(&path);
        let payload = vec![0xab; 24_576];
        flag.store(true, Ordering::SeqCst);
        for index in 1u8..24 {
            let mut nonce = [0u8; 16];
            nonce[0] = index;
            nonce[1] = 1;
            let scope = invocation(
                "tenant-a", "caller-1", "echo-svc", "echo", &payload, 50, nonce, 1,
            )
            .unwrap();
            if guard.insert(&grant_for(scope)).is_err() {
                break;
            }
        }
    });
    while !entered.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(5));
    }
    thread::sleep(Duration::from_millis(15));
    child.kill().expect("sigkill");
    let _ = child.wait();
    let _ = worker.join();

    let mut child = Command::new(&bin_path)
        .args(["serve", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let guard = open_guard(&connection);
    let baseline_again = guard.authorize(&baseline, 12);
    assert!(
        baseline_again.is_err(),
        "the committed nonce must stay denied"
    );
    let payload = vec![0xab; 24_576];
    for index in 1u8..24 {
        let mut nonce = [0u8; 16];
        nonce[0] = index;
        let scope = invocation(
            "tenant-a", "caller-1", "echo-svc", "echo", &payload, 50, nonce, 1,
        )
        .unwrap();
        if guard.authorize(&scope, 20).is_ok() {
            assert!(
                guard.authorize(&scope, 21).is_err(),
                "a recovered grant must be a complete one-use row"
            );
        }
    }
    drop(guard);
    let _ = Command::new(&bin_path)
        .args(["stop", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);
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
