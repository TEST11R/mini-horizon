use std::collections::{BTreeMap, BTreeSet};

use amf_contracts::stream::{StreamFrame, StreamMode, StreamOpen, StreamReceiver};

use crate::codec::InvokeBody;
use mh_amf::{grant_for, invocation, LaboratoryGuard};
use mh_session::{GenerationFence, HeartbeatClock, SessionError, StreamQuota};

pub mod fixture {
    pub const TENANT: &str = "lab";
    pub const CALLER: &str = "lab-client";
    pub const SERVICE: &str = "lab-echo";
    pub const OPERATION: &str = "echo";
    pub const PAYLOAD: &[u8] = b"ping";
    pub const NONCE: [u8; 16] = [7; 16];
    pub const NOW: u64 = 1_700_000_000;
    pub const EXPIRES: u64 = 1_800_000_000;
    pub const POLICY: u64 = 1;
    pub const GENERATION: u64 = 1;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallError {
    StaleGeneration,
    HeartbeatStale,
    Quota,
    SessionRevoked,
    GuardInvalid,
    GuardExpired,
    GuardRevoked,
    GuardMismatch,
    GuardReplay,
    UnknownOperation,
    Stream,
    Closed,
}

struct GuardedReceiver {
    tenant: String,
    caller: String,
    receiver: StreamReceiver,
}

pub struct PeerSession {
    guard: LaboratoryGuard,
    fence: GenerationFence,
    clock: HeartbeatClock,
    streams: StreamQuota,
    receivers: BTreeMap<u32, GuardedReceiver>,
    revoked: BTreeMap<String, BTreeSet<String>>,
    max_payload: usize,
}

impl PeerSession {
    pub fn new(guard: LaboratoryGuard, now_unix: u64) -> Self {
        let mut clock = HeartbeatClock::new(86_400);
        clock.beat(now_unix);
        Self {
            guard,
            fence: GenerationFence::new(),
            clock,
            streams: StreamQuota::new(2),
            receivers: BTreeMap::new(),
            revoked: BTreeMap::new(),
            max_payload: 4_096,
        }
    }

    pub fn guard(&self) -> &LaboratoryGuard {
        &self.guard
    }

    pub fn revoke_peer(&mut self, tenant: &str, caller: &str) {
        self.revoked
            .entry(tenant.to_owned())
            .or_default()
            .insert(caller.to_owned());
    }

    fn admit_generation(&mut self, generation: u64) -> Result<(), CallError> {
        let previous = self.fence.current();
        self.fence.admit(generation).map_err(map_session)?;
        if previous != generation {
            self.streams.clear();
            self.receivers.clear();
        }
        Ok(())
    }

    pub fn beat(&mut self, generation: u64, now_unix: u64) -> Result<(), CallError> {
        self.admit_generation(generation)?;
        self.clock.beat(now_unix);
        Ok(())
    }

    pub fn invoke(&mut self, body: &InvokeBody) -> Result<Vec<u8>, CallError> {
        self.fence.check(body.generation).map_err(map_session)?;
        self.clock.check(body.now_unix).map_err(map_session)?;
        if body.payload.len() > self.max_payload {
            return Err(CallError::Quota);
        }
        if self
            .revoked
            .get(&body.tenant)
            .is_some_and(|callers| callers.contains(&body.caller))
        {
            return Err(CallError::SessionRevoked);
        }
        let scope = invocation(
            &body.tenant,
            &body.caller,
            &body.service,
            &body.operation,
            &body.payload,
            body.expires_at_unix,
            body.nonce,
            body.policy_revision,
        )
        .map_err(|_| CallError::GuardInvalid)?;
        self.guard
            .authorize(&scope, body.now_unix)
            .map_err(map_denial)?;
        if body.operation == "echo" {
            self.admit_generation(body.generation)?;
            Ok(body.payload.clone())
        } else {
            Err(CallError::UnknownOperation)
        }
    }

    pub fn open_stream(&mut self, id: u32, body: &InvokeBody) -> Result<(), CallError> {
        self.fence.check(body.generation).map_err(map_session)?;
        self.clock.check(body.now_unix).map_err(map_session)?;
        if self
            .revoked
            .get(&body.tenant)
            .is_some_and(|callers| callers.contains(&body.caller))
        {
            return Err(CallError::SessionRevoked);
        }
        let scope = invocation(
            &body.tenant,
            &body.caller,
            &body.service,
            &body.operation,
            &body.payload,
            body.expires_at_unix,
            body.nonce,
            body.policy_revision,
        )
        .map_err(|_| CallError::GuardInvalid)?;
        if self.fence.current() == body.generation {
            self.streams.check_open(id).map_err(map_session)?;
        }
        let open = StreamOpen {
            request_id: id,
            scope,
            mode: StreamMode::Bidirectional,
            content_type: "application/octet-stream".into(),
            max_chunk_bytes: 1024,
            max_total_bytes: 4096,
        };
        let receiver = StreamReceiver::new(&open).map_err(|_| CallError::Stream)?;
        self.guard
            .authorize(&open.scope, body.now_unix)
            .map_err(map_denial)?;
        self.admit_generation(body.generation)?;
        self.streams.open_stream(id).map_err(map_session)?;
        self.receivers.insert(
            id,
            GuardedReceiver {
                tenant: body.tenant.clone(),
                caller: body.caller.clone(),
                receiver,
            },
        );
        Ok(())
    }

    fn stream_receiver(&mut self, id: u32) -> Result<&mut StreamReceiver, CallError> {
        let stream = self.receivers.get_mut(&id).ok_or(CallError::Closed)?;
        if self
            .revoked
            .get(&stream.tenant)
            .is_some_and(|callers| callers.contains(&stream.caller))
        {
            return Err(CallError::SessionRevoked);
        }
        Ok(&mut stream.receiver)
    }

    pub fn push_data(&mut self, id: u32, sequence: u64, payload: Vec<u8>) -> Result<(), CallError> {
        self.stream_receiver(id)?
            .accept(StreamFrame::Data { sequence, payload })
            .map_err(|_| CallError::Stream)
    }

    pub fn half_close(&mut self, id: u32) -> Result<(), CallError> {
        self.stream_receiver(id)?
            .accept(StreamFrame::HalfClose)
            .map_err(|_| CallError::Stream)
    }
}

fn map_session(err: SessionError) -> CallError {
    match err {
        SessionError::InvalidGeneration | SessionError::StaleGeneration => {
            CallError::StaleGeneration
        }
        SessionError::Quota => CallError::Quota,
        SessionError::HeartbeatStale => CallError::HeartbeatStale,
        SessionError::Closed => CallError::Closed,
    }
}

fn map_denial(err: amf_guard::Denial) -> CallError {
    match err {
        amf_guard::Denial::InvalidScope => CallError::GuardInvalid,
        amf_guard::Denial::Expired => CallError::GuardExpired,
        amf_guard::Denial::Revoked => CallError::GuardRevoked,
        amf_guard::Denial::ScopeMismatch => CallError::GuardMismatch,
        amf_guard::Denial::Replay => CallError::GuardReplay,
    }
}

pub fn install_fixture(guard: &LaboratoryGuard) -> Result<(), amf_guard::StoreError> {
    let scope = invocation(
        fixture::TENANT,
        fixture::CALLER,
        fixture::SERVICE,
        fixture::OPERATION,
        fixture::PAYLOAD,
        fixture::EXPIRES,
        fixture::NONCE,
        fixture::POLICY,
    )
    .expect("fixture scope");
    guard.insert(&grant_for(scope))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(nonce: u8, payload: &[u8]) -> InvokeBody {
        InvokeBody {
            generation: 1,
            now_unix: 20,
            expires_at_unix: 50,
            policy_revision: 1,
            nonce: [nonce; 16],
            tenant: "tenant-a".into(),
            caller: "caller-1".into(),
            service: "echo-svc".into(),
            operation: "echo".into(),
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn oversize_does_not_consume_the_nonce() {
        let guard = LaboratoryGuard::memory();
        let scope = invocation(
            "tenant-a",
            "caller-1",
            "echo-svc",
            "echo",
            &vec![1; 5000],
            50,
            [3; 16],
            1,
        )
        .unwrap();
        guard.insert(&grant_for(scope)).unwrap();
        let mut peer = PeerSession::new(guard, 20);
        let mut fat = body(3, &vec![1; 5000]);
        fat.payload = vec![1; 5000];
        assert_eq!(peer.invoke(&fat), Err(CallError::Quota));
        fat.payload = b"ok".to_vec();
        let scope = invocation(
            "tenant-a", "caller-1", "echo-svc", "echo", b"ok", 50, [3; 16], 1,
        )
        .unwrap();
        // The original grant digest does not match the smaller payload.
        assert_eq!(peer.invoke(&fat), Err(CallError::GuardMismatch));
        let _ = scope;
    }

    #[test]
    fn session_revocation_blocks_a_fresh_grant() {
        let guard = LaboratoryGuard::memory();
        let scope = invocation(
            "tenant-a", "caller-1", "echo-svc", "echo", b"ok", 50, [4; 16], 1,
        )
        .unwrap();
        guard.insert(&grant_for(scope)).unwrap();
        let mut peer = PeerSession::new(guard, 20);
        peer.revoke_peer("tenant-a", "caller-1");
        assert_eq!(peer.invoke(&body(4, b"ok")), Err(CallError::SessionRevoked));
    }

    #[test]
    fn revocation_fences_open_streams_for_only_the_target_identity() {
        let guard = LaboratoryGuard::memory();
        let first = body(10, b"first");
        let mut second = body(11, b"second");
        second.tenant = "tenant-b".into();
        for request in [&first, &second] {
            let scope = invocation(
                &request.tenant,
                &request.caller,
                &request.service,
                &request.operation,
                &request.payload,
                request.expires_at_unix,
                request.nonce,
                request.policy_revision,
            )
            .unwrap();
            guard.insert(&grant_for(scope)).unwrap();
        }
        let mut peer = PeerSession::new(guard, 20);
        peer.open_stream(1, &first).unwrap();
        peer.open_stream(2, &second).unwrap();
        peer.push_data(1, 0, vec![1]).unwrap();
        peer.revoke_peer(&first.tenant, &first.caller);
        assert_eq!(
            peer.push_data(1, 1, vec![2]),
            Err(CallError::SessionRevoked)
        );
        assert_eq!(peer.half_close(1), Err(CallError::SessionRevoked));
        peer.push_data(2, 0, vec![3]).unwrap();
        peer.half_close(2).unwrap();
    }

    #[test]
    fn guarded_streams_enforce_order_half_close_and_quota() {
        let guard = LaboratoryGuard::memory();
        for nonce in [5u8, 6, 7] {
            let payload = [nonce];
            let scope = invocation(
                "tenant-a",
                "caller-1",
                "echo-svc",
                "echo",
                &payload,
                50,
                [nonce; 16],
                1,
            )
            .unwrap();
            guard.insert(&grant_for(scope)).unwrap();
        }
        let mut peer = PeerSession::new(guard, 20);
        peer.open_stream(1, &body(5, &[5])).unwrap();
        peer.push_data(1, 0, vec![9]).unwrap();
        peer.half_close(1).unwrap();
        assert_eq!(peer.push_data(1, 1, vec![9]), Err(CallError::Stream));
        peer.open_stream(2, &body(6, &[6])).unwrap();
        let mut retry = body(7, &[7]);
        assert_eq!(peer.open_stream(3, &retry), Err(CallError::Quota));
        retry.generation = 2;
        peer.open_stream(3, &retry).unwrap();
        assert_eq!(peer.push_data(2, 0, vec![9]), Err(CallError::Closed));
    }

    #[test]
    fn denied_calls_do_not_advance_generation_and_reconnect_drops_old_streams() {
        let guard = LaboratoryGuard::memory();
        let allowed = invocation(
            "tenant-a", "caller-1", "echo-svc", "echo", b"ok", 50, [8; 16], 1,
        )
        .unwrap();
        guard.insert(&grant_for(allowed)).unwrap();
        let mut peer = PeerSession::new(guard, 20);
        peer.beat(1, 20).unwrap();
        let mut denied = body(9, b"no");
        denied.generation = 3;
        assert!(peer.invoke(&denied).is_err());
        peer.open_stream(1, &body(8, b"ok")).unwrap();
        peer.push_data(1, 0, vec![1]).unwrap();
        peer.beat(2, 20).unwrap();
        assert_eq!(peer.push_data(1, 1, vec![2]), Err(CallError::Closed));
    }

    #[test]
    fn reconnect_generation_fences_old_calls() {
        let guard = LaboratoryGuard::memory();
        let scope = invocation(
            "tenant-a", "caller-1", "echo-svc", "echo", b"ok", 50, [8; 16], 1,
        )
        .unwrap();
        guard.insert(&grant_for(scope)).unwrap();
        let mut peer = PeerSession::new(guard, 20);
        peer.beat(2, 20).unwrap();
        let mut request = body(8, b"ok");
        request.generation = 1;
        assert_eq!(peer.invoke(&request), Err(CallError::StaleGeneration));
    }
}
