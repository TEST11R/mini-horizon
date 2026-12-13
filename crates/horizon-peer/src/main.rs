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
        #[cfg(target_os = "linux")]
        Some(command @ ("report-serve" | "report-fetch")) => {
            match report_command(command, args.collect()).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("report exchange refused: {error}");
                    ExitCode::from(2)
                }
            }
        }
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
                 report-serve BIND IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID REPORT_FILE\n\
                 report-fetch PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID SERVER_NAME\n\
                 Report commands use the separate loopback-only pinned hybrid ANP profile.\n\
                 Passphrase input: protected noninteractive stdin. Production ANP remains closed."
            );
            ExitCode::from(2)
        }
    }
}


/// A direct entry point in the existing peer executable. All configuration
/// is locally supplied; the network cannot choose a file or launch a guest.
/// One process handles one explicitly authorized read-only report transfer.
#[cfg(target_os = "linux")]
async fn report_command(
    command: &str,
    args: Vec<String>,
) -> Result<(), mh_anp::TransportError> {
    use anp_core::local::EndpointId;
    use anp_keys_aws_lc::files;
    use mh_anp::{
        pinned::{DraftIdentity, TlsCredentials},
        LabReportClient, LabReportServer, ReportGrant, TransportError, MAX_REPORT_BYTES,
    };
    use mh_zero::conventional::GuestReport;
    use std::{io::IsTerminal, net::SocketAddr, path::Path, time::Duration};

    if args.len() != 6 || files::uid() == 0 || io::stdin().is_terminal() {
        return Err(TransportError::Configuration);
    }
    if command == "report-fetch" && io::stdout().is_terminal() {
        return Err(TransportError::Configuration);
    }
    let addr: SocketAddr = args[0].parse().map_err(|_| TransportError::Configuration)?;
    let directory = files::open_private_dir(Path::new(&args[1]))
        .map_err(|_| TransportError::Policy)?;
    let pin: EndpointId = args[2].parse().map_err(|_| TransportError::Configuration)?;
    let destination = &args[3];
    let id = report_id(&args[4])?;
    let tls = TlsCredentials::from_private_directory(&directory.join("tls"))?;
    let identity = Arc::new(DraftIdentity::open_local(&directory, io::stdin().lock())?);
    if command == "report-serve" {
        // The fixed report file is selected by the local operator only. Read
        // bounded bytes from a protected directory, never a remote path.
        let source = Path::new(&args[5]);
        let parent = files::open_private_dir(source.parent().ok_or(TransportError::Configuration)?)
            .map_err(|_| TransportError::Policy)?;
        let name = source.file_name().and_then(|s| s.to_str())
            .ok_or(TransportError::Configuration)?;
        let bytes = files::read_private(&parent, name, MAX_REPORT_BYTES)
            .map_err(|_| TransportError::Policy)?;
        GuestReport::decode(&bytes).map_err(|_| TransportError::Policy)?;
        let grant = ReportGrant::new(destination.clone(), id, bytes, Duration::from_secs(120))?;
        let server = LabReportServer::bind(addr, tls, identity, *pin.as_bytes())?;
        eprintln!("local report endpoint listening {}", server.local_addr()?);
        server.serve_once(grant).await
    } else {
        let bind = if addr.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
        let bind = bind.parse().map_err(|_| TransportError::Configuration)?;
        let client = LabReportClient::new(bind, addr, args[5].clone(), tls, identity, *pin.as_bytes())?;
        let bytes = client.fetch(destination, id).await?;
        GuestReport::decode(&bytes).map_err(|_| TransportError::Policy)?;
        let mut output = io::stdout().lock();
        output.write_all(&bytes).and_then(|_| output.flush()).map_err(|_| TransportError::Io)
    }
}

#[cfg(target_os = "linux")]
fn report_id(text: &str) -> Result<[u8; 16], mh_anp::TransportError> {
    use mh_anp::TransportError;
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
        return Err(TransportError::Configuration);
    }
    let mut bytes = [0_u8; 16];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| TransportError::Configuration)?;
    }
    if bytes == [0; 16] {
        return Err(TransportError::Configuration);
    }
    Ok(bytes)
}
