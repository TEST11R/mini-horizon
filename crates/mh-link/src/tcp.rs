use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::codec::{decode, encode, Frame, InvokeBody};
use crate::mux::{MuxError, StreamMux};
use crate::peer::{fixture, CallError, PeerSession};
use crate::MAX_FRAME_BYTES;

/// Explicit permit for the cleartext laboratory transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaboratoryPermit {
    _private: (),
}

impl LaboratoryPermit {
    pub const fn acknowledge_not_production() -> Self {
        Self { _private: () }
    }
}

#[derive(Debug)]
pub enum LinkError {
    Io(std::io::Error),
    Codec,
    Rejected(u16),
    Remote(u16),
    Timeout,
}

impl From<std::io::Error> for LinkError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

pub fn result_code(err: CallError) -> u16 {
    match err {
        CallError::StaleGeneration => 1,
        CallError::HeartbeatStale => 2,
        CallError::Quota => 3,
        CallError::SessionRevoked => 4,
        CallError::GuardInvalid => 5,
        CallError::GuardExpired => 6,
        CallError::GuardRevoked => 7,
        CallError::GuardMismatch => 8,
        CallError::GuardReplay => 9,
        CallError::UnknownOperation => 10,
        CallError::Stream => 11,
        CallError::Closed => 12,
    }
}

pub async fn serve_connection(
    sock: &mut TcpStream,
    session: &Mutex<PeerSession>,
    permit: LaboratoryPermit,
) -> Result<(), LinkError> {
    let _ = permit;
    let hello = read_frame(sock).await?;
    match hello {
        Frame::Hello {
            hybrid_required, ..
        } if hybrid_required => {
            write_frame(sock, &Frame::HelloReject { code: 1 }).await?;
            Err(LinkError::Rejected(1))
        }
        Frame::Hello { .. } => {
            write_frame(sock, &Frame::HelloOk).await?;
            let mut mux = StreamMux::standard();
            loop {
                let frame = read_frame(sock).await?;
                match frame {
                    Frame::Heartbeat {
                        generation,
                        now_unix,
                    } => {
                        let failed = {
                            let mut guard = session.lock().expect("peer lock");
                            guard.beat(generation, now_unix).err()
                        };
                        if let Some(err) = failed {
                            write_frame(
                                sock,
                                &Frame::Result {
                                    code: result_code(err),
                                    payload: Vec::new(),
                                },
                            )
                            .await?;
                        }
                    }
                    Frame::Invoke(body) => {
                        let outcome = {
                            let mut guard = session.lock().expect("peer lock");
                            guard.invoke(&body)
                        };
                        let (code, payload) = match outcome {
                            Ok(payload) => (0, payload),
                            Err(err) => (result_code(err), Vec::new()),
                        };
                        write_frame(sock, &Frame::Result { code, payload }).await?;
                    }
                    Frame::OpenStream { id } => match mux.open(id) {
                        Ok(credit) => {
                            write_frame(sock, &Frame::StreamCredit { id, credit }).await?;
                        }
                        Err(_) => {
                            write_frame(sock, &Frame::StreamReset { id, code: 3 }).await?;
                        }
                    },
                    Frame::StreamData { id, fin, payload } => match mux.push(id, &payload, fin) {
                        Ok(inbound) => {
                            // Laboratory reflector. Delivery is not execution.
                            write_frame(
                                sock,
                                &Frame::StreamData {
                                    id,
                                    fin: inbound.fin,
                                    payload: inbound.bytes,
                                },
                            )
                            .await?;
                            if inbound.fin {
                                let _ = mux.retire(id);
                            }
                        }
                        Err(MuxError::Credit | MuxError::Quota) => {
                            let _ = mux.reset(id).and_then(|()| mux.retire(id));
                            write_frame(sock, &Frame::StreamReset { id, code: 3 }).await?;
                        }
                        Err(_) => {
                            write_frame(sock, &Frame::StreamReset { id, code: 11 }).await?;
                        }
                    },
                    Frame::StreamCredit { id, credit } => {
                        let _ = mux.grant(id, credit);
                    }
                    Frame::StreamReset { id, .. } => {
                        let _ = mux.reset(id).and_then(|()| mux.retire(id));
                    }
                    Frame::Result { .. }
                    | Frame::HelloOk
                    | Frame::HelloReject { .. }
                    | Frame::Hello { .. } => {
                        return Err(LinkError::Codec);
                    }
                }
            }
        }
        _ => Err(LinkError::Codec),
    }
}

pub async fn laboratory_call(
    addr: &str,
    body: InvokeBody,
    permit: LaboratoryPermit,
) -> Result<Vec<u8>, LinkError> {
    let _ = permit;
    let mut sock = TcpStream::connect(addr).await?;
    write_frame(
        &mut sock,
        &Frame::Hello {
            peer: fixture::CALLER.into(),
            hybrid_required: false,
        },
    )
    .await?;
    match read_frame(&mut sock).await? {
        Frame::HelloOk => {}
        Frame::HelloReject { code } => return Err(LinkError::Rejected(code)),
        _ => return Err(LinkError::Codec),
    }
    write_frame(
        &mut sock,
        &Frame::Heartbeat {
            generation: body.generation,
            now_unix: body.now_unix,
        },
    )
    .await?;
    write_frame(&mut sock, &Frame::Invoke(body)).await?;
    match read_frame(&mut sock).await? {
        Frame::Result { code: 0, payload } => Ok(payload),
        Frame::Result { code, .. } => Err(LinkError::Remote(code)),
        _ => Err(LinkError::Codec),
    }
}

pub async fn laboratory_streams(
    addr: &str,
    permit: LaboratoryPermit,
) -> Result<(Vec<u8>, Vec<u8>), LinkError> {
    let _ = permit;
    let mut sock = TcpStream::connect(addr).await?;
    write_frame(
        &mut sock,
        &Frame::Hello {
            peer: fixture::CALLER.into(),
            hybrid_required: false,
        },
    )
    .await?;
    match read_frame(&mut sock).await? {
        Frame::HelloOk => {}
        Frame::HelloReject { code } => return Err(LinkError::Rejected(code)),
        _ => return Err(LinkError::Codec),
    }
    write_frame(&mut sock, &Frame::OpenStream { id: 1 }).await?;
    write_frame(&mut sock, &Frame::OpenStream { id: 2 }).await?;
    let mut got_credit = 0;
    let mut first = Vec::new();
    let mut second = Vec::new();
    let mut first_fin = false;
    let mut second_fin = false;
    while got_credit < 2 {
        match read_frame(&mut sock).await? {
            Frame::StreamCredit { .. } => got_credit += 1,
            _ => return Err(LinkError::Codec),
        }
    }
    write_frame(
        &mut sock,
        &Frame::StreamData {
            id: 1,
            fin: false,
            payload: b"alpha".to_vec(),
        },
    )
    .await?;
    write_frame(
        &mut sock,
        &Frame::StreamData {
            id: 2,
            fin: true,
            payload: b"beta".to_vec(),
        },
    )
    .await?;
    write_frame(
        &mut sock,
        &Frame::StreamData {
            id: 1,
            fin: true,
            payload: b"!".to_vec(),
        },
    )
    .await?;
    while !first_fin || !second_fin {
        match read_frame(&mut sock).await? {
            Frame::StreamData {
                id: 1,
                fin,
                payload,
            } => {
                first.extend(payload);
                first_fin = fin || first_fin;
            }
            Frame::StreamData {
                id: 2,
                fin,
                payload,
            } => {
                second.extend(payload);
                second_fin = fin || second_fin;
            }
            _ => return Err(LinkError::Codec),
        }
    }
    Ok((first, second))
}

pub async fn laboratory_serve(
    listener: TcpListener,
    session: std::sync::Arc<Mutex<PeerSession>>,
    permit: LaboratoryPermit,
) -> Result<(), LinkError> {
    loop {
        let (mut sock, _) = listener.accept().await?;
        let session = std::sync::Arc::clone(&session);
        tokio::spawn(async move {
            let _ = serve_connection(&mut sock, &session, permit).await;
        });
    }
}

async fn write_frame(sock: &mut TcpStream, frame: &Frame) -> Result<(), LinkError> {
    let bytes = encode(frame).map_err(|_| LinkError::Codec)?;
    sock.write_all(&bytes).await?;
    Ok(())
}

async fn read_frame(sock: &mut TcpStream) -> Result<Frame, LinkError> {
    let read = async {
        let mut len_buf = [0u8; 4];
        sock.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf);
        let len_usize = usize::try_from(len).map_err(|_| std::io::Error::other("frame length"))?;
        if len_usize == 0 || len_usize > MAX_FRAME_BYTES {
            return Err(std::io::Error::other("frame length"));
        }
        let mut buf = vec![0u8; 4 + len_usize];
        buf[..4].copy_from_slice(&len_buf);
        sock.read_exact(&mut buf[4..]).await?;
        decode(&buf).map_err(|_| std::io::Error::other("frame decode"))
    };
    match tokio::time::timeout(Duration::from_secs(2), read).await {
        Ok(Ok(frame)) => Ok(frame),
        Ok(Err(err)) => Err(LinkError::Io(err)),
        Err(_) => Err(LinkError::Timeout),
    }
}

pub fn fixture_invoke() -> InvokeBody {
    InvokeBody {
        generation: fixture::GENERATION,
        now_unix: fixture::NOW,
        expires_at_unix: fixture::EXPIRES,
        policy_revision: fixture::POLICY,
        nonce: fixture::NONCE,
        tenant: fixture::TENANT.into(),
        caller: fixture::CALLER.into(),
        service: fixture::SERVICE.into(),
        operation: fixture::OPERATION.into(),
        payload: fixture::PAYLOAD.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::codec::Frame;
    use crate::peer::install_fixture;
    use mh_amf::{grant_for, invocation, LaboratoryGuard};
    use tokio::net::{TcpListener, TcpStream};

    fn permit() -> LaboratoryPermit {
        LaboratoryPermit::acknowledge_not_production()
    }

    #[tokio::test]
    async fn finished_and_reset_streams_release_slots_on_the_same_connection() {
        let guard = LaboratoryGuard::memory();
        let session = Arc::new(Mutex::new(PeerSession::new(guard, fixture::NOW)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = laboratory_serve(listener, session, permit()).await;
        });
        let mut sock = TcpStream::connect(addr).await.unwrap();
        write_frame(
            &mut sock,
            &Frame::Hello {
                peer: fixture::CALLER.into(),
                hybrid_required: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(read_frame(&mut sock).await.unwrap(), Frame::HelloOk);
        for id in 1..=20 {
            write_frame(&mut sock, &Frame::OpenStream { id })
                .await
                .unwrap();
            assert!(matches!(
                read_frame(&mut sock).await.unwrap(),
                Frame::StreamCredit { id: received, .. } if received == id
            ));
            if id % 2 == 0 {
                write_frame(&mut sock, &Frame::StreamReset { id, code: 3 })
                    .await
                    .unwrap();
            } else {
                let finished = Frame::StreamData {
                    id,
                    fin: true,
                    payload: vec![42],
                };
                write_frame(&mut sock, &finished).await.unwrap();
                assert_eq!(read_frame(&mut sock).await.unwrap(), finished);
            }
        }
        write_frame(&mut sock, &Frame::OpenStream { id: 1 })
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut sock).await.unwrap(),
            Frame::StreamReset { id: 1, code: 3 }
        );
    }

    #[tokio::test]
    async fn two_sockets_echo_then_replay_and_reject_hybrid() {
        let guard = LaboratoryGuard::memory();
        install_fixture(&guard).unwrap();
        let session = Arc::new(Mutex::new(PeerSession::new(guard, fixture::NOW)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_session = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = laboratory_serve(listener, serve_session, permit()).await;
        });

        let echoed = laboratory_call(&addr.to_string(), fixture_invoke(), permit())
            .await
            .unwrap();
        assert_eq!(echoed, b"ping");
        let replay = laboratory_call(&addr.to_string(), fixture_invoke(), permit()).await;
        assert!(matches!(replay, Err(LinkError::Remote(9))));

        let mut sock = TcpStream::connect(addr).await.unwrap();
        write_frame(
            &mut sock,
            &Frame::Hello {
                peer: "lab-client".into(),
                hybrid_required: true,
            },
        )
        .await
        .unwrap();
        let reply = read_frame(&mut sock).await.unwrap();
        assert_eq!(reply, Frame::HelloReject { code: 1 });
    }

    #[tokio::test]
    async fn a_later_generation_works_after_the_socket_closes() {
        let guard = LaboratoryGuard::memory();
        let first = invocation(
            "tenant-a",
            "caller-1",
            "echo-svc",
            "echo",
            b"one",
            fixture::EXPIRES,
            [1; 16],
            1,
        )
        .unwrap();
        let second = invocation(
            "tenant-a",
            "caller-1",
            "echo-svc",
            "echo",
            b"two",
            fixture::EXPIRES,
            [2; 16],
            1,
        )
        .unwrap();
        guard.insert(&grant_for(first)).unwrap();
        guard.insert(&grant_for(second)).unwrap();
        let session = Arc::new(Mutex::new(PeerSession::new(guard, fixture::NOW)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = laboratory_serve(listener, session, permit()).await;
        });

        let mut once = fixture_invoke();
        once.generation = 1;
        once.tenant = "tenant-a".into();
        once.caller = "caller-1".into();
        once.service = "echo-svc".into();
        once.nonce = [1; 16];
        once.payload = b"one".to_vec();
        assert_eq!(
            laboratory_call(&addr.to_string(), once, permit())
                .await
                .unwrap(),
            b"one"
        );

        let mut again = fixture_invoke();
        again.generation = 2;
        again.tenant = "tenant-a".into();
        again.caller = "caller-1".into();
        again.service = "echo-svc".into();
        again.nonce = [2; 16];
        again.payload = b"two".to_vec();
        assert_eq!(
            laboratory_call(&addr.to_string(), again, permit())
                .await
                .unwrap(),
            b"two"
        );
    }

    #[tokio::test]
    async fn one_connection_carries_two_independent_streams() {
        let guard = LaboratoryGuard::memory();
        install_fixture(&guard).unwrap();
        let session = Arc::new(Mutex::new(PeerSession::new(guard, fixture::NOW)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = laboratory_serve(listener, session, permit()).await;
        });
        let (first, second) = laboratory_streams(&addr.to_string(), permit())
            .await
            .unwrap();
        assert_eq!(first, b"alpha!");
        assert_eq!(second, b"beta");
    }
}
