//! The validation callback must run before the application receipt handshake.
use mh_anp::{
    pinned::{DraftIdentity, TlsCredentials},
    ApplicationClient, ApplicationGrant, ApplicationRoute, ApplicationServer,
};
use mh_sdk::worker::workflow::application::{exchange_validated, ApplicationError, OpenRoute};
use std::{path::Path, sync::Arc, time::Duration};

#[tokio::test]
#[ignore = "requires isolated laboratory ANP identities"]
async fn validate_before_ack() {
    let dir = std::path::PathBuf::from(std::env::var_os("MH_ANP_FIXTURE").unwrap());
    let identity = |role: &str| {
        Arc::new(
            DraftIdentity::open_local(
                &dir.join(role),
                std::fs::File::open(dir.join(format!("{role}.pass"))).unwrap(),
            )
            .unwrap(),
        )
    };
    let tls = |role: &str| {
        TlsCredentials::from_private_directory(Path::new(&dir).join(role).join("tls").as_path())
            .unwrap()
    };
    let client_id = identity("client");
    let server_id = identity("server");
    let client_pin = client_id.pin();
    let server_pin = server_id.pin();
    let server = ApplicationServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        tls("server"),
        server_id.clone(),
        client_pin,
    )
    .unwrap();
    let client = ApplicationClient::new(
        "127.0.0.1:0".parse().unwrap(),
        server.local_addr().unwrap(),
        "localhost".into(),
        tls("client"),
        client_id.clone(),
        server_pin,
    )
    .unwrap();
    // A failed exchange closes its session; a later new request reconnects
    // through the same pinned client, with a distinct one-use grant.
    for accept in [false, true] {
        let (incoming, outgoing) = tokio::join!(server.accept(), client.connect());
        let (mut incoming, mut outgoing) = (incoming.unwrap(), outgoing.unwrap());
        let nonce = [if accept { 1 } else { 2 }; 16];
        let frame = OpenRoute {
            service: "terminal",
            operation: "file",
            destination: "worker",
            capability: &nonce,
        }
        .frame(1)
        .unwrap();
        let route = ApplicationRoute::new("terminal".into(), "file".into(), "worker".into(), nonce)
            .unwrap();
        let grant = ApplicationGrant::new(
            route,
            b"request".to_vec(),
            b"response".to_vec(),
            Duration::from_secs(10),
        )
        .unwrap();
        let (served, received) = tokio::join!(
            incoming.serve_next(grant),
            exchange_validated(&mut outgoing, &frame, b"request", |response| {
                assert_eq!(response, b"response");
                if accept {
                    Ok(())
                } else {
                    Err(ApplicationError::Denied)
                }
            })
        );
        if accept {
            assert!(served.is_ok());
            assert_eq!(received.unwrap(), b"response");
        } else {
            assert!(
                served.is_err(),
                "server must not observe an acknowledgement after rejection"
            );
            assert_eq!(received, Err(ApplicationError::Denied));
        }
    }
}
