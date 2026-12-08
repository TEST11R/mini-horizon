use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn external_client_over_hybrid_tls_fails_closed() {
    let bin = env!("CARGO_BIN_EXE_horizon-mcp");
    let cert = std::env::temp_dir().join(format!("mh-mcp-{}-cert.der", std::process::id()));
    let mut child = Command::new(bin)
        .args(["tls-serve", "127.0.0.1:0", cert.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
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
    let addr = line
        .trim()
        .strip_prefix("listening ")
        .expect("listening line")
        .to_owned();

    let listed = run(bin, &addr, &cert, &["list"]);
    assert!(listed.contains("discovery"), "{listed}");

    let bad = run(bin, &addr, &cert, &["bad"]);
    assert!(bad.contains("cross-connector"), "{bad}");

    let expired = run(bin, &addr, &cert, &["expired"]);
    assert!(expired.contains("expired"), "{expired}");

    let called = run(bin, &addr, &cert, &["call", "3"]);
    assert!(called.contains("inert"), "{called}");
    assert!(!called.contains("lookup output"));

    let replay = run(bin, &addr, &cert, &["call", "3"]);
    assert!(replay.contains("replay"), "{replay}");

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

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cert);
}

fn run(bin: &str, addr: &str, cert: &std::path::Path, extra: &[&str]) -> String {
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
