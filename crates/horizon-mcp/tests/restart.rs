//! Kill `horizon-mcp` and start another process on the same SSDB connection.
//!
//! The consumed nonce has to stay consumed, and tools/list has to work
//! because the registry was loaded rather than kept only in the dead
//! process. This is one host. It does not qualify remote execution.
//! Without `MH_SSDB_BIN` the store command must fail closed.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[test]
fn horizon_mcp_restart_keeps_the_consumed_nonce() {
    let mcp = env!("CARGO_BIN_EXE_horizon-mcp");
    let Ok(bin) = std::env::var("MH_SSDB_BIN") else {
        let output = Command::new(mcp)
            .args([
                "tls-serve-store",
                "127.0.0.1:0",
                "/tmp/mh-no-cert-cp008",
                "/tmp/mh-no-such-ssdb-connection",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains("serve failed"), "{err}");
        return;
    };
    let root = std::env::temp_dir().join(format!("mh-hmcp-{}", std::process::id()));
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
    for table in ["grants", "connectors"] {
        run(
            &bin_path,
            &[
                "table",
                root.to_str().unwrap(),
                "mh",
                "create",
                table,
                "!text",
                "bytes",
            ],
        );
    }
    let mut engine = Command::new(&bin_path)
        .args(["serve", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let connection = root.join("apps").join("mh").join("connection");
    let cert = std::env::temp_dir().join(format!("mh-hmcp-{}-cert.der", std::process::id()));
    let (addr, mut child) = listen(mcp, &cert, &connection);
    let listed = call(mcp, &addr, &cert, &["list"]);
    assert!(listed.contains("discovery"), "{listed}");
    let called = call(mcp, &addr, &cert, &["call", "3"]);
    assert!(called.contains("inert"), "{called}");
    child.kill().expect("sigkill horizon-mcp");
    let _ = child.wait();

    let (addr, mut child) = listen(mcp, &cert, &connection);
    let replay = call(mcp, &addr, &cert, &["call", "3"]);
    assert!(replay.contains("replay"), "{replay}");
    let listed = call(mcp, &addr, &cert, &["list"]);
    assert!(listed.contains("discovery"), "{listed}");
    let mut plain = TcpStream::connect(&addr).unwrap();
    plain
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let _ = plain.write_all(b"GET / HTTP/1.0\r\n\r\n");
    let mut buf = [0_u8; 128];
    let n = plain.read(&mut buf).unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(!text.contains("discovery"));
    assert!(!text.contains("inert"));
    child.kill().expect("sigkill horizon-mcp");
    let _ = child.wait();
    let _ = Command::new(&bin_path)
        .args(["stop", root.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = engine.wait();
    let _ = fs::remove_file(&cert);
    let _ = fs::remove_dir_all(&root);
}

fn listen(
    bin: &str,
    cert: &std::path::Path,
    connection: &std::path::Path,
) -> (String, std::process::Child) {
    let mut last = String::new();
    for _ in 0..50 {
        let mut child = Command::new(bin)
            .args([
                "tls-serve-store",
                "127.0.0.1:0",
                cert.to_str().unwrap(),
                connection.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let mut line = String::new();
        let mut byte = [0_u8; 1];
        loop {
            let n = stdout.read(&mut byte).unwrap();
            if n == 0 {
                break;
            }
            line.push(char::from(byte[0]));
            if byte[0] == b'\n' {
                break;
            }
        }
        if let Some(addr) = line.trim().strip_prefix("listening ") {
            return (addr.to_owned(), child);
        }
        let _ = child.kill();
        let _ = child.wait();
        let mut err = String::new();
        let _ = stderr.read_to_string(&mut err);
        last = err;
        thread::sleep(Duration::from_millis(50));
    }
    panic!("horizon-mcp did not listen: {last}");
}

fn call(bin: &str, addr: &str, cert: &std::path::Path, extra: &[&str]) -> String {
    let mut args = vec!["tls-call", addr, cert.to_str().unwrap()];
    args.extend_from_slice(extra);
    let output = Command::new(bin).args(&args).output().unwrap();
    assert!(
        output.status.success(),
        "call failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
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
