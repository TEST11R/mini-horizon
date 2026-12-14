#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use mh_central::ControlPlane;
use mh_contracts::{DeploymentMode, CHECKPOINT};
use mh_sdk::Runtime;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => {
            let bind = args.next().unwrap_or_else(|| "127.0.0.1:9478".to_owned());
            let addr: SocketAddr = match bind.parse() {
                Ok(addr) => addr,
                Err(_) => {
                    eprintln!("serve requires a loopback socket address");
                    return ExitCode::from(2);
                }
            };
            if !addr.ip().is_loopback() {
                eprintln!("serve requires a loopback socket address");
                return ExitCode::from(2);
            }
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(listener) => listener,
                Err(err) => {
                    eprintln!("serve failed: {err}");
                    return ExitCode::from(2);
                }
            };
            let actual_addr = match listener.local_addr() {
                Ok(addr) => addr,
                Err(err) => {
                    eprintln!("serve failed: {err}");
                    return ExitCode::from(2);
                }
            };
            let plane = Arc::new(Mutex::new(ControlPlane::default()));
            let mut stdout = io::stdout();
            writeln!(stdout, "listening {actual_addr} checkpoint {CHECKPOINT}").unwrap();
            stdout.flush().unwrap();
            if let Err(err) = mh_central::listen_on(listener, plane).await {
                eprintln!("serve failed: {err:?}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Some(_) => {
            eprintln!(
                "usage: horizon-central [serve 127.0.0.1:PORT]\n\
                 the inspection API is laboratory-only and is not authenticated"
            );
            ExitCode::from(2)
        }
        None => {
            let runtime = Runtime::laboratory(DeploymentMode::Embedded);
            println!("checkpoint {CHECKPOINT}");
            println!("mode embedded");
            println!("anp-binding not-wired");
            println!("zero-permit {}", runtime.local_execution_permit());
            println!(
                "production-constructor {}",
                if Runtime::production().is_err() {
                    "refused"
                } else {
                    "unexpected"
                }
            );
            println!("register registers/milestones.json");
            ExitCode::SUCCESS
        }
    }
}
