#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use mh_amf::LaboratoryGuard;
use mh_link::{
    fixture, fixture_invoke, install_fixture, laboratory_call, laboratory_serve, LaboratoryPermit,
    LinkError, PeerSession,
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let permit = LaboratoryPermit::acknowledge_not_production();
    match args.next().as_deref() {
        Some("laboratory-serve") => {
            let bind = args.next().unwrap_or_else(|| "127.0.0.1:0".to_owned());
            let listener = match TcpListener::bind(&bind).await {
                Ok(listener) => listener,
                Err(err) => {
                    eprintln!("bind failed: {err}");
                    return ExitCode::from(2);
                }
            };
            let addr = match listener.local_addr() {
                Ok(addr) => addr,
                Err(err) => {
                    eprintln!("local address failed: {err}");
                    return ExitCode::from(2);
                }
            };
            let mut stdout = io::stdout();
            writeln!(stdout, "listening {addr}").unwrap();
            stdout.flush().unwrap();
            let guard = LaboratoryGuard::memory();
            if let Err(err) = install_fixture(&guard) {
                eprintln!("fixture grant failed: {err}");
                return ExitCode::from(2);
            }
            let session = Arc::new(Mutex::new(PeerSession::new(guard, fixture::NOW)));
            if let Err(err) = laboratory_serve(listener, session, permit).await {
                eprintln!("serve failed: {err:?}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Some("laboratory-call") => {
            let Some(addr) = args.next() else {
                eprintln!("laboratory-call requires an address");
                return ExitCode::from(2);
            };
            match laboratory_call(&addr, fixture_invoke(), permit).await {
                Ok(payload) => {
                    println!("echo {}", String::from_utf8_lossy(&payload));
                    ExitCode::SUCCESS
                }
                Err(LinkError::Remote(code)) => {
                    println!("denied {code}");
                    ExitCode::from(1)
                }
                Err(err) => {
                    eprintln!("call failed: {err:?}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!(
                "usage: horizon-peer laboratory-serve [addr] | laboratory-call <addr>\n\
                 hybrid ANP is not wired; this process is an explicit laboratory fixture"
            );
            ExitCode::from(2)
        }
    }
}
