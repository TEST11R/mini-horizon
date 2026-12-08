//! Optional live SSDB snapshot of the connector registry.
//!
//! Set `MH_SSDB_BIN` to the `ssdb` server. The engine stays a separate
//! process. Without that variable this file only checks that a missing
//! connection file does not become a registry.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use amf_storage::{KvStore, SsdbKvStore};
use mh_mcp::{Ceiling, ConnectorManager, RegisterInbound};

#[test]
fn connector_registry_round_trips_through_a_separate_engine() {
    let Ok(bin) = std::env::var("MH_SSDB_BIN") else {
        let err = SsdbKvStore::open_table("/tmp/mh-no-such-ssdb-connection", "connectors");
        assert!(err.is_err());
        return;
    };
    let root = std::env::temp_dir().join(format!("mh-mcp-ssdb-{}", std::process::id()));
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
            "connectors",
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
    let mut opened = None;
    for _ in 0..50 {
        if let Ok(store) = SsdbKvStore::open_table(&connection, "connectors") {
            opened = Some(store);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let store = opened.expect("connectors table did not accept a session");
    let mut manager = ConnectorManager::new();
    manager
        .register_inbound(RegisterInbound {
            app: "terminal".into(),
            tenant: "tenant-a".into(),
            id: "client-1".into(),
            token: "token-1".into(),
            expires_at_unix: 100,
            ceiling: Ceiling {
                read: true,
                write: false,
                execute: false,
            },
            quota: 3,
        })
        .unwrap();
    manager
        .register_inbound(RegisterInbound {
            app: "terminal".into(),
            tenant: "tenant-a".into(),
            id: "client-2".into(),
            token: "token-2".into(),
            expires_at_unix: 100,
            ceiling: Ceiling {
                read: false,
                write: true,
                execute: false,
            },
            quota: 1,
        })
        .unwrap();
    manager
        .register_outbound("terminal", "tenant-a", "endpoint-a")
        .unwrap();
    manager
        .register_outbound("terminal", "tenant-b", "endpoint-b")
        .unwrap();
    manager.save_registry(&store).unwrap();
    drop(manager);
    drop(store);
    stop(&bin_path, &root, child);

    let child = Command::new(&bin_path)
        .args(["serve", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut opened = None;
    for _ in 0..50 {
        if let Ok(store) = SsdbKvStore::open_table(&connection, "connectors") {
            opened = Some(store);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let store = opened.expect("connectors table did not reopen after a clean restart");
    let loaded = ConnectorManager::load_registry(&store).unwrap();
    assert!(loaded.inbound_present("terminal", "tenant-a", "client-1"));
    assert!(loaded.inbound_present("terminal", "tenant-a", "client-2"));
    assert!(loaded.outbound_present("terminal", "tenant-a", "endpoint-a"));
    assert!(loaded.outbound_present("terminal", "tenant-b", "endpoint-b"));
    assert!(!loaded.inbound_present("terminal", "tenant-a", "client-3"));
    drop(loaded);
    drop(store);
    stop(&bin_path, &root, child);
    let stopped = SsdbKvStore::open_table(&connection, "connectors").and_then(|opened| {
        opened
            .get("mh-mcp/in/terminal|tenant-a|client-1")
            .map(|_| ())
    });
    assert!(stopped.is_err());
    let _ = fs::remove_dir_all(&root);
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
