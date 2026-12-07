#![forbid(unsafe_code)]

//! Authenticated loopback sidecar.
//!
//! This is not the Central Horizon inspection API and it is not a remote
//! command channel. It accepts one fixed token, answers a status query, and
//! refuses an execute opcode. It does not open a public socket.

use std::net::SocketAddr;

use mh_contracts::{DeploymentMode, CHECKPOINT};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN_LEN: usize = 32;
const STATUS: u8 = 1;
const EXECUTE: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SidecarToken([u8; TOKEN_LEN]);

impl SidecarToken {
    pub fn new(bytes: [u8; TOKEN_LEN]) -> Result<Self, SidecarError> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SidecarError::EmptyToken);
        }
        Ok(Self(bytes))
    }

    fn as_bytes(&self) -> &[u8; TOKEN_LEN] {
        &self.0
    }
}

#[derive(Debug)]
pub enum SidecarError {
    EmptyToken,
    WrongMode,
    NotLoopback,
    Rejected,
    UnknownOpcode,
    Io(std::io::Error),
}

impl From<std::io::Error> for SidecarError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SidecarReply {
    Status {
        checkpoint: String,
        qualified: bool,
        production: bool,
    },
    ExecuteRefused,
}

pub fn admission(mode: DeploymentMode, addr: SocketAddr) -> Result<(), SidecarError> {
    if mode != DeploymentMode::Sidecar {
        return Err(SidecarError::WrongMode);
    }
    if !addr.ip().is_loopback() {
        return Err(SidecarError::NotLoopback);
    }
    Ok(())
}

pub async fn serve_one(
    mode: DeploymentMode,
    listener: TcpListener,
    token: SidecarToken,
) -> Result<(), SidecarError> {
    let local = listener.local_addr()?;
    admission(mode, local)?;
    let (sock, peer) = listener.accept().await?;
    if !peer.ip().is_loopback() {
        return Err(SidecarError::NotLoopback);
    }
    handle(sock, token).await
}

pub async fn call(
    addr: SocketAddr,
    presented: [u8; TOKEN_LEN],
    opcode: u8,
) -> Result<SidecarReply, SidecarError> {
    let mut sock = TcpStream::connect(addr).await?;
    let mut request = [0u8; TOKEN_LEN + 1];
    request[..TOKEN_LEN].copy_from_slice(&presented);
    request[TOKEN_LEN] = opcode;
    sock.write_all(&request).await?;
    let code = sock.read_u8().await?;
    match code {
        0 => read_status(&mut sock).await,
        1 => Err(SidecarError::Rejected),
        2 => Ok(SidecarReply::ExecuteRefused),
        _ => Err(SidecarError::UnknownOpcode),
    }
}

async fn handle(mut sock: TcpStream, token: SidecarToken) -> Result<(), SidecarError> {
    let mut request = [0u8; TOKEN_LEN + 1];
    sock.read_exact(&mut request).await?;
    let mut presented = [0u8; TOKEN_LEN];
    presented.copy_from_slice(&request[..TOKEN_LEN]);
    if !tokens_equal(token.as_bytes(), &presented) {
        sock.write_all(&[1]).await?;
        sock.shutdown().await?;
        return Ok(());
    }
    match request[TOKEN_LEN] {
        STATUS => {
            let checkpoint = CHECKPOINT.as_bytes();
            let len = u16::try_from(checkpoint.len()).expect("checkpoint name fits in u16");
            let mut out = Vec::with_capacity(3 + checkpoint.len() + 2);
            out.push(0);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(checkpoint);
            out.push(0);
            out.push(0);
            sock.write_all(&out).await?;
        }
        EXECUTE => sock.write_all(&[2]).await?,
        _ => sock.write_all(&[3]).await?,
    }
    sock.shutdown().await?;
    Ok(())
}

async fn read_status(sock: &mut TcpStream) -> Result<SidecarReply, SidecarError> {
    let len = usize::from(sock.read_u16().await?);
    if len > 64 {
        return Err(SidecarError::UnknownOpcode);
    }
    let mut bytes = vec![0u8; len];
    sock.read_exact(&mut bytes).await?;
    let qualified = sock.read_u8().await?;
    let production = sock.read_u8().await?;
    let checkpoint = String::from_utf8(bytes).map_err(|_| SidecarError::UnknownOpcode)?;
    Ok(SidecarReply::Status {
        checkpoint,
        qualified: qualified != 0,
        production: production != 0,
    })
}

fn tokens_equal(left: &[u8; TOKEN_LEN], right: &[u8; TOKEN_LEN]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    fn token() -> SidecarToken {
        SidecarToken::new([9u8; 32]).unwrap()
    }

    async fn pair() -> (
        SocketAddr,
        tokio::task::JoinHandle<Result<(), SidecarError>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = token();
        let server =
            tokio::spawn(async move { serve_one(DeploymentMode::Sidecar, listener, token).await });
        (addr, server)
    }

    #[test]
    fn embedded_and_public_binds_are_refused() {
        let loopback: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let public: SocketAddr = "0.0.0.0:9".parse().unwrap();
        assert!(matches!(
            admission(DeploymentMode::Embedded, loopback),
            Err(SidecarError::WrongMode)
        ));
        assert!(matches!(
            admission(DeploymentMode::Federated, loopback),
            Err(SidecarError::WrongMode)
        ));
        assert!(matches!(
            admission(DeploymentMode::Sidecar, public),
            Err(SidecarError::NotLoopback)
        ));
        assert!(admission(DeploymentMode::Sidecar, loopback).is_ok());
        assert!(SidecarToken::new([0u8; 32]).is_err());
    }

    #[tokio::test]
    async fn status_requires_the_token_and_does_not_claim_qualification() {
        let (addr, server) = pair().await;
        let reply = timeout(Duration::from_secs(2), call(addr, [9u8; 32], STATUS))
            .await
            .unwrap()
            .unwrap();
        match reply {
            SidecarReply::Status {
                checkpoint,
                qualified,
                production,
            } => {
                assert_eq!(checkpoint, CHECKPOINT);
                assert!(!qualified);
                assert!(!production);
            }
            SidecarReply::ExecuteRefused => panic!("status was treated as execute"),
        }
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn wrong_token_and_execute_opcode_fail_closed() {
        let (addr, server) = pair().await;
        let rejected = timeout(Duration::from_secs(2), call(addr, [4u8; 32], STATUS))
            .await
            .unwrap();
        assert!(matches!(rejected, Err(SidecarError::Rejected)));
        server.await.unwrap().unwrap();

        let (addr, server) = pair().await;
        let refused = timeout(Duration::from_secs(2), call(addr, [9u8; 32], EXECUTE))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refused, SidecarReply::ExecuteRefused);
        server.await.unwrap().unwrap();

        let (addr, server) = pair().await;
        let unknown = timeout(Duration::from_secs(2), call(addr, [9u8; 32], 9))
            .await
            .unwrap();
        assert!(matches!(unknown, Err(SidecarError::UnknownOpcode)));
        server.await.unwrap().unwrap();
    }
}
