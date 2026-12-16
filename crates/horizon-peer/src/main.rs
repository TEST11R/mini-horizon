#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod report_batch;
#[cfg(target_os = "linux")]
mod report_file;

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;
#[cfg(feature = "laboratory-fixture")]
use std::sync::Mutex;

#[cfg(feature = "laboratory-fixture")]
use mh_amf::LaboratoryGuard;
#[cfg(feature = "laboratory-fixture")]
use mh_link::{
    fixture, fixture_invoke, install_fixture, laboratory_call, laboratory_serve, LaboratoryPermit,
    LinkError, PeerSession,
};
#[cfg(feature = "laboratory-fixture")]
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    #[cfg(feature = "laboratory-fixture")]
    let permit = LaboratoryPermit::acknowledge_not_production();
    match args.next().as_deref() {
        #[cfg(target_os = "linux")]
        Some(command @ ("application-report-batch-serve" | "application-report-batch-fetch")) => {
            match report_batch::run(command, args.collect()).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("report batch refused or uncertain: {error}");
                    ExitCode::from(2)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Some(
            command @ ("report-serve"
            | "report-fetch"
            | "report-serve-configured"
            | "report-fetch-configured"
            | "guest-run-serve"
            | "application-report-serve"
            | "application-report-fetch"
            | "application-guest-run-serve"),
        ) => match report_command(command, args.collect()).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("report exchange refused: {error}");
                ExitCode::from(2)
            }
        },
        #[cfg(feature = "laboratory-fixture")]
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
        #[cfg(feature = "laboratory-fixture")]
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
            #[cfg(feature = "laboratory-fixture")]
            eprintln!("legacy laboratory-serve [addr] | laboratory-call <addr>");
            eprintln!(
                "usage: horizon-peer\n\
                 report-serve BIND IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID REPORT_FILE\n\
                 report-fetch PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID SERVER_NAME [--output PRIVATE_FILE]\n\
                 report-serve-configured LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID REPORT_FILE\n\
                 report-fetch-configured LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID SERVER_NAME [--output PRIVATE_FILE]\n\
                 application-report-serve LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID REPORT_FILE\n\
                 application-report-fetch LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID SERVER_NAME [--output PRIVATE_FILE]\n\
                 application-report-batch-serve LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION PRIVATE_BATCH_DIR\n\
                 application-report-batch-fetch LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION PRIVATE_BATCH_DIR SERVER_NAME\n\
                 application-guest-run-serve LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID QEMU KERNEL INITRAMFS MEMORY_MIB MAX_SECONDS --report-output PRIVATE_FILE\n\
                 guest-run-serve LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID QEMU KERNEL INITRAMFS MEMORY_MIB MAX_SECONDS\n\
                 Configured commands require exact locally supplied socket and peer pins.\n\
                 Guest execution is started by the local operator, never the network.\n\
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
async fn report_command(command: &str, args: Vec<String>) -> Result<(), mh_anp::TransportError> {
    use anp_core::local::{
        discovery::{Candidate, ConfiguredPeers, PeerDefinition, TransportKind},
        EndpointId, SCHEMA_VERSION,
    };
    use anp_keys_aws_lc::files;
    use mh_anp::{
        pinned::{DraftIdentity, TlsCredentials},
        ApplicationClient, ApplicationGrant, ApplicationRoute, ApplicationServer, LabReportClient,
        LabReportServer, ReportGrant, TransportError,
    };
    use mh_zero::conventional::GuestReport;
    use std::{io::IsTerminal, net::SocketAddr, path::Path, time::Duration};

    let application = matches!(
        command,
        "application-report-serve" | "application-report-fetch" | "application-guest-run-serve"
    );
    let configured = application
        || matches!(
            command,
            "report-serve-configured" | "report-fetch-configured" | "guest-run-serve"
        );
    let run_guest = matches!(command, "guest-run-serve" | "application-guest-run-serve");
    let serving = matches!(
        command,
        "report-serve"
            | "report-serve-configured"
            | "guest-run-serve"
            | "application-report-serve"
            | "application-guest-run-serve"
    );
    let expected = if run_guest {
        11
    } else if configured {
        7
    } else {
        6
    };
    let save = !serving && args.len() == expected + 2 && args[expected] == "--output";
    let retain_guest = application
        && run_guest
        && args.len() == expected + 2
        && args[expected] == "--report-output";
    if (application && run_guest && !retain_guest)
        || (!save && !retain_guest && args.len() != expected)
        || files::uid() == 0
        || io::stdin().is_terminal()
    {
        return Err(TransportError::Configuration);
    }
    if !serving && !save && io::stdout().is_terminal() {
        return Err(TransportError::Configuration);
    }
    let local_or_peer: SocketAddr = args[0].parse().map_err(|_| TransportError::Configuration)?;
    let offset = usize::from(configured);
    let peer = if configured {
        Some(
            args[1]
                .parse::<SocketAddr>()
                .map_err(|_| TransportError::Configuration)?,
        )
    } else {
        None
    };
    let directory = files::open_private_dir(Path::new(&args[1 + offset]))
        .map_err(|_| TransportError::Policy)?;
    let pin: EndpointId = args[2 + offset]
        .parse()
        .map_err(|_| TransportError::Configuration)?;
    let destination = &args[3 + offset];
    let id = report_id(&args[4 + offset])?;
    let tls = TlsCredentials::from_private_directory(&directory.join("tls"))?;
    let identity = Arc::new(DraftIdentity::open_local(&directory, io::stdin().lock())?);
    // Construct the existing canonical peer table from explicit local
    // operator arguments. No network record can supply either address.
    let peers = peer
        .map(|peer| {
            let entry = |endpoint, address| PeerDefinition {
                endpoint,
                candidates: vec![Candidate {
                    priority: 1,
                    transport: TransportKind::Quic,
                    address,
                }],
            };
            ConfiguredPeers::from_local_config(
                SCHEMA_VERSION,
                vec![
                    entry(EndpointId::from_pinned_bytes(identity.pin()), local_or_peer),
                    entry(pin, peer),
                ],
            )
            .map_err(|_| TransportError::Configuration)
        })
        .transpose()?;
    if application {
        let peers = peers.as_ref().ok_or(TransportError::Configuration)?;
        let peer = peer.ok_or(TransportError::Configuration)?;
        let route = ApplicationRoute::new(
            "minihorizon".into(),
            "guest-report".into(),
            destination.clone(),
            id,
        )?;
        if serving {
            // Reserve the output and bind the exact permitted socket before
            // running the locally authorized guest. No network message may
            // trigger a launch. Consume its ID before any local execution.
            let output = if retain_guest {
                Some(report_file::Output::prepare(Path::new(
                    &args[expected + 1],
                ))?)
            } else {
                None
            };
            let server = ApplicationServer::bind_configured(
                peers,
                local_or_peer,
                peer,
                tls,
                identity,
                *pin.as_bytes(),
            )?;
            let bytes = if run_guest {
                let output = output.ok_or(TransportError::Configuration)?;
                report_file::consume(&directory, id)?;
                let bytes = local_guest_report(&args).await?;
                output.publish(&bytes)?;
                eprintln!("local guest report durably published");
                bytes
            } else {
                read_report(Path::new(&args[5 + offset]))?
            };
            let grant = ApplicationGrant::new(route, Vec::new(), bytes, Duration::from_secs(120))?;
            eprintln!(
                "application report endpoint listening {}",
                server.local_addr()?
            );
            return tokio::time::timeout(Duration::from_secs(120), async {
                let mut session = server.accept().await?;
                if !run_guest {
                    report_file::consume(&directory, id)?;
                }
                session.serve_next(grant).await?;
                session.wait_for_peer_close().await
            })
            .await
            .map_err(|_| TransportError::Timeout)?;
        }
        let destination_file = if save {
            Some(report_file::Output::prepare(Path::new(
                &args[expected + 1],
            ))?)
        } else {
            None
        };
        let client = ApplicationClient::configured(
            peers,
            local_or_peer,
            peer,
            args[5 + offset].clone(),
            tls,
            identity,
            *pin.as_bytes(),
        )?;
        let mut session = client.connect().await?;
        report_file::consume(&directory, id)?;
        let bytes = session
            .exchange(&route, &[], |payload| {
                GuestReport::validate_encoded(payload).map_err(|_| TransportError::Policy)?;
                if let Some(file) = destination_file {
                    // A file-mode receipt is emitted only after local durable
                    // publication. Lost receipt leaves the output and spent ID.
                    file.publish(payload)?;
                }
                Ok(())
            })
            .await?;
        session.close();
        client.drain().await;
        if save {
            return Ok(());
        }
        let mut output = io::stdout().lock();
        return output
            .write_all(&bytes)
            .and_then(|_| output.flush())
            .map_err(|_| TransportError::Io);
    }
    if serving {
        let server = match (&peers, peer) {
            (Some(peers), Some(peer)) => LabReportServer::bind_configured(
                peers,
                local_or_peer,
                peer,
                tls,
                identity,
                *pin.as_bytes(),
            )?,
            (None, None) => LabReportServer::bind(local_or_peer, tls, identity, *pin.as_bytes())?,
            _ => return Err(TransportError::Configuration),
        };
        let bytes = if run_guest {
            local_guest_report(&args).await?
        } else {
            read_report(Path::new(&args[5 + offset]))?
        };
        let grant = ReportGrant::new(destination.clone(), id, bytes, Duration::from_secs(120))?;
        eprintln!("one-use report endpoint listening {}", server.local_addr()?);
        server.serve_once(grant).await
    } else {
        let destination_file = if save {
            Some(report_file::Output::prepare(Path::new(
                &args[expected + 1],
            ))?)
        } else {
            None
        };
        let client = match (&peers, peer) {
            (Some(peers), Some(peer)) => LabReportClient::configured(
                peers,
                local_or_peer,
                peer,
                args[5 + offset].clone(),
                tls,
                identity,
                *pin.as_bytes(),
            )?,
            (None, None) => {
                let bind = if local_or_peer.is_ipv4() {
                    "127.0.0.1:0"
                } else {
                    "[::1]:0"
                };
                let bind = bind.parse().map_err(|_| TransportError::Configuration)?;
                LabReportClient::new(
                    bind,
                    local_or_peer,
                    args[5].clone(),
                    tls,
                    identity,
                    *pin.as_bytes(),
                )?
            }
            _ => return Err(TransportError::Configuration),
        };
        let bytes = client
            .fetch_validated(destination, id, |payload| {
                GuestReport::validate_encoded(payload).map_err(|_| TransportError::Policy)?;
                if let Some(file) = destination_file {
                    file.publish(payload)?;
                }
                Ok(())
            })
            .await?;
        if save {
            return Ok(());
        }
        let mut output = io::stdout().lock();
        output
            .write_all(&bytes)
            .and_then(|_| output.flush())
            .map_err(|_| TransportError::Io)
    }
}

#[cfg(target_os = "linux")]
fn report_id(text: &str) -> Result<[u8; 16], mh_anp::TransportError> {
    use mh_anp::TransportError;
    if text.len() != 32
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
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

#[cfg(target_os = "linux")]
fn read_report(source: &std::path::Path) -> Result<Vec<u8>, mh_anp::TransportError> {
    use anp_keys_aws_lc::files;
    use mh_anp::{TransportError, MAX_REPORT_BYTES};
    use mh_zero::conventional::GuestReport;
    let parent = files::open_private_dir(source.parent().ok_or(TransportError::Configuration)?)
        .map_err(|_| TransportError::Policy)?;
    let name = source
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(TransportError::Configuration)?;
    let bytes =
        files::read_private(&parent, name, MAX_REPORT_BYTES).map_err(|_| TransportError::Policy)?;
    GuestReport::validate_encoded(&bytes).map_err(|_| TransportError::Policy)?;
    Ok(bytes)
}

/// Run only the immutable guest selected by the local operator. No accepted
/// frame selects a guest, triggers execution or controls its host resources.
#[cfg(target_os = "linux")]
async fn local_guest_report(args: &[String]) -> Result<Vec<u8>, mh_anp::TransportError> {
    use mh_anp::TransportError;
    use mh_zero::{
        conventional::{Guest, GuestReport},
        supervisor::GuestSupervisor,
    };
    use std::{path::Path, time::Duration};
    let memory = args[9]
        .parse::<u16>()
        .map_err(|_| TransportError::Configuration)?;
    let seconds = args[10]
        .parse::<u64>()
        .map_err(|_| TransportError::Configuration)?;
    let guest = Guest::configure(
        Path::new(&args[6]),
        Path::new(&args[7]),
        Path::new(&args[8]),
        memory,
        Duration::from_secs(seconds),
    )
    .map_err(|_| TransportError::Policy)?;
    eprintln!("starting operator-authorized visible KVM guest");
    let report = tokio::task::spawn_blocking(move || {
        let mut supervisor = GuestSupervisor::new(1, u32::from(memory))?;
        let job = supervisor.start(Arc::new(guest))?;
        supervisor.wait(job)
    })
    .await
    .map_err(|_| TransportError::Io)?
    .map_err(|_| TransportError::Io)?;
    let bytes = report.encode().map_err(|_| TransportError::Policy)?;
    GuestReport::validate_encoded(&bytes).map_err(|_| TransportError::Policy)?;
    Ok(bytes)
}
