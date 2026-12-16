//! One authenticated ANP session for a bounded batch of read-only guest reports.
//! All routes, IDs and file names are selected locally, never by the peer.
use super::{read_report, report_file, report_id};
use anp_core::local::{
    discovery::{Candidate, ConfiguredPeers, PeerDefinition, TransportKind},
    EndpointId, SCHEMA_VERSION,
};
use anp_keys_aws_lc::files;
use mh_anp::{
    pinned::{DraftIdentity, TlsCredentials},
    ApplicationClient, ApplicationGrant, ApplicationRoute, ApplicationServer, TransportError,
};
use mh_zero::conventional::GuestReport;
use std::{
    collections::BTreeSet,
    io::{self, IsTerminal},
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::time::{timeout_at, Instant};

const MAX_REPORTS: usize = 32;
const BATCH_LIFETIME: Duration = Duration::from_secs(120);

pub async fn run(command: &str, args: Vec<String>) -> Result<(), TransportError> {
    let serving = command == "application-report-batch-serve";
    if args.len() != if serving { 6 } else { 7 } {
        return Err(TransportError::Configuration);
    }
    if files::uid() == 0 || io::stdin().is_terminal() {
        return Err(TransportError::Configuration);
    }
    let bind: SocketAddr = args[0].parse().map_err(|_| TransportError::Configuration)?;
    let peer: SocketAddr = args[1].parse().map_err(|_| TransportError::Configuration)?;
    let directory =
        files::open_private_dir(Path::new(&args[2])).map_err(|_| TransportError::Policy)?;
    let pin: EndpointId = args[3].parse().map_err(|_| TransportError::Configuration)?;
    let destination = &args[4];
    let batch = files::open_private_dir(Path::new(&args[5])).map_err(|_| TransportError::Policy)?;
    let raw = files::read_private(&batch, "reports.txt", MAX_REPORTS * 33)
        .map_err(|_| TransportError::Policy)?;
    let manifest = std::str::from_utf8(&raw).map_err(|_| TransportError::Configuration)?;
    let mut unique = BTreeSet::new();
    let mut entries = Vec::new();
    for line in manifest.lines() {
        let id = report_id(line)?;
        if !unique.insert(id) || entries.len() == MAX_REPORTS {
            return Err(TransportError::Configuration);
        }
        let route = ApplicationRoute::new(
            "minihorizon".into(),
            "guest-report".into(),
            destination.clone(),
            id,
        )?;
        let path = batch.join(format!("report-{line}.bin"));
        // Preflight each local source or destination before connecting.
        let output = if serving {
            read_report(&path)?;
            None
        } else {
            Some(report_file::Output::prepare(&path)?)
        };
        entries.push((id, route, path, output));
    }
    if entries.is_empty() {
        return Err(TransportError::Configuration);
    }
    let tls = TlsCredentials::from_private_directory(&directory.join("tls"))?;
    let identity = Arc::new(DraftIdentity::open_local(&directory, io::stdin().lock())?);
    let entry = |endpoint, address| PeerDefinition {
        endpoint,
        candidates: vec![Candidate {
            priority: 1,
            transport: TransportKind::Quic,
            address,
        }],
    };
    let peers = ConfiguredPeers::from_local_config(
        SCHEMA_VERSION,
        vec![
            entry(EndpointId::from_pinned_bytes(identity.pin()), bind),
            entry(pin, peer),
        ],
    )
    .map_err(|_| TransportError::Configuration)?;
    let deadline = Instant::now() + BATCH_LIFETIME;
    let count = entries.len();
    timeout_at(deadline, async {
        if serving {
            let server = ApplicationServer::bind_configured(
                &peers,
                bind,
                peer,
                tls,
                identity,
                *pin.as_bytes(),
            )?;
            eprintln!(
                "application report batch listening {}",
                server.local_addr()?
            );
            let mut session = server.accept().await?;
            for (id, route, path, _) in entries {
                let bytes = read_report(&path)?;
                let remaining = deadline.saturating_duration_since(Instant::now());
                let grant = ApplicationGrant::new(route, Vec::new(), bytes, remaining)?;
                report_file::consume(&directory, id)?;
                if Instant::now() >= deadline {
                    return Err(TransportError::Timeout);
                }
                session.serve_next(grant).await?;
            }
            session.wait_for_peer_close().await?;
        } else {
            let client = ApplicationClient::configured(
                &peers,
                bind,
                peer,
                args[6].clone(),
                tls,
                identity,
                *pin.as_bytes(),
            )?;
            let mut session = client.connect().await?;
            for (id, route, _, output) in entries {
                let output = output.ok_or(TransportError::Configuration)?;
                report_file::consume(&directory, id)?;
                if Instant::now() >= deadline {
                    return Err(TransportError::Timeout);
                }
                session
                    .exchange(&route, &[], |payload| {
                        GuestReport::validate_encoded(payload)
                            .map_err(|_| TransportError::Policy)?;
                        output.publish(payload)
                    })
                    .await?;
            }
            session.close();
            client.drain().await;
        }
        Ok(())
    })
    .await
    .map_err(|_| TransportError::Timeout)??;
    eprintln!("delivered {count} authorized reports");
    Ok(())
}
