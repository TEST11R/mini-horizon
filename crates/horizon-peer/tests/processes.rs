use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn two_processes_on_one_host_echo_then_replay() {
    let bin = env!("CARGO_BIN_EXE_horizon-peer");
    let mut child = Command::new(bin)
        .args(["laboratory-serve", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let addr = line
        .trim()
        .strip_prefix("listening ")
        .expect("listening line")
        .to_owned();

    let ok = Command::new(bin)
        .args(["laboratory-call", &addr])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "echo failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("echo ping"));

    let denied = Command::new(bin)
        .args(["laboratory-call", &addr])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stdout).contains("denied 9"));

    let _ = child.kill();
    let _ = child.wait();
    let _ = Duration::from_millis(1);
}
