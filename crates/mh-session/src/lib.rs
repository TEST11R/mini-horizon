#![forbid(unsafe_code)]

//! Session generation, heartbeat priority, backoff and quotas.
//!
//! This is the composition runtime's session state. It is not canonical ANP
//! and it does not provide transport confidentiality.

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    InvalidGeneration,
    StaleGeneration,
    Quota,
    HeartbeatStale,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationFence {
    current: u64,
}

impl GenerationFence {
    pub const fn new() -> Self {
        Self { current: 0 }
    }

    pub const fn current(&self) -> u64 {
        self.current
    }

    pub fn check(&self, generation: u64) -> Result<(), SessionError> {
        if generation == 0 {
            return Err(SessionError::InvalidGeneration);
        }
        if self.current != 0 && generation < self.current {
            return Err(SessionError::StaleGeneration);
        }
        Ok(())
    }

    pub fn admit(&mut self, generation: u64) -> Result<(), SessionError> {
        self.check(generation)?;
        if generation > self.current {
            self.current = generation;
        }
        Ok(())
    }
}

impl Default for GenerationFence {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic exponential backoff with bounded jitter.
///
/// `jitter_unit` is `0..=1000`. The delay stays within 80%..=100% of the
/// capped exponential base and never exceeds `cap_ms`.
pub fn backoff_delay_ms(attempt: u32, cap_ms: u64, jitter_unit: u16) -> u64 {
    let exp = attempt.min(10);
    let base = 200u64.saturating_mul(1_u64 << exp).min(cap_ms.max(1));
    let span = base / 5;
    let unit = u64::from(jitter_unit.min(1000));
    let delta = span.saturating_mul(unit) / 1000;
    base.saturating_sub(span)
        .saturating_add(delta)
        .min(cap_ms.max(1))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outbound {
    Heartbeat { generation: u64 },
    Data { stream_id: u32, bytes: Vec<u8> },
}

#[derive(Debug)]
pub struct OutboundQueue {
    heartbeats: VecDeque<Outbound>,
    data: VecDeque<Outbound>,
    cap: usize,
    byte_limit: usize,
    queued_bytes: usize,
}

impl OutboundQueue {
    /// Bound both frame count and payload bytes. The default admits up to
    /// 32 KiB of payload per configured frame slot in aggregate.
    pub fn new(cap: usize) -> Self {
        Self::with_byte_limit(cap, cap.saturating_mul(32 * 1024))
    }

    pub fn with_byte_limit(cap: usize, byte_limit: usize) -> Self {
        Self {
            heartbeats: VecDeque::new(),
            data: VecDeque::new(),
            cap,
            byte_limit,
            queued_bytes: 0,
        }
    }

    pub const fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub fn push(&mut self, item: Outbound) -> Result<(), SessionError> {
        if self.len() >= self.cap {
            return Err(SessionError::Quota);
        }
        match item {
            Outbound::Heartbeat { .. } => self.heartbeats.push_back(item),
            Outbound::Data { ref bytes, .. } => {
                let total = self
                    .queued_bytes
                    .checked_add(bytes.len())
                    .ok_or(SessionError::Quota)?;
                if total > self.byte_limit {
                    return Err(SessionError::Quota);
                }
                self.queued_bytes = total;
                self.data.push_back(item);
            }
        }
        Ok(())
    }

    pub fn pop(&mut self) -> Option<Outbound> {
        if let Some(heartbeat) = self.heartbeats.pop_front() {
            return Some(heartbeat);
        }
        let item = self.data.pop_front()?;
        if let Outbound::Data { ref bytes, .. } = item {
            self.queued_bytes -= bytes.len();
        }
        Some(item)
    }

    pub fn len(&self) -> usize {
        self.heartbeats.len() + self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug)]
pub struct ConnectionPool {
    max_conns: usize,
    open: usize,
}

impl ConnectionPool {
    pub const fn new(max_conns: usize) -> Self {
        Self { max_conns, open: 0 }
    }

    pub fn acquire(&mut self) -> Result<(), SessionError> {
        if self.open >= self.max_conns {
            return Err(SessionError::Quota);
        }
        self.open += 1;
        Ok(())
    }

    pub fn release(&mut self) {
        self.open = self.open.saturating_sub(1);
    }

    pub const fn open(&self) -> usize {
        self.open
    }
}

#[derive(Debug)]
pub struct StreamQuota {
    max_streams: usize,
    open: BTreeMap<u32, ()>,
}

impl StreamQuota {
    pub fn new(max_streams: usize) -> Self {
        Self {
            max_streams,
            open: BTreeMap::new(),
        }
    }

    pub fn check_open(&self, id: u32) -> Result<(), SessionError> {
        if id == 0 || self.open.contains_key(&id) {
            return Err(SessionError::Closed);
        }
        if self.open.len() >= self.max_streams {
            return Err(SessionError::Quota);
        }
        Ok(())
    }

    pub fn open_stream(&mut self, id: u32) -> Result<(), SessionError> {
        self.check_open(id)?;
        self.open.insert(id, ());
        Ok(())
    }

    pub fn close_stream(&mut self, id: u32) -> Result<(), SessionError> {
        if self.open.remove(&id).is_none() {
            return Err(SessionError::Closed);
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        self.open.clear();
    }

    pub fn len(&self) -> usize {
        self.open.len()
    }

    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }
}

/// Client reconnect schedule. The attempt counter is local bookkeeping.
/// It does not reopen a socket by itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reconnect {
    attempt: u32,
    cap_ms: u64,
}

impl Reconnect {
    pub const fn new(cap_ms: u64) -> Self {
        Self { attempt: 0, cap_ms }
    }

    /// Restore bookkeeping. This does not open a socket.
    pub const fn with_attempt(cap_ms: u64, attempt: u32) -> Self {
        Self { attempt, cap_ms }
    }

    pub const fn cap_ms(&self) -> u64 {
        self.cap_ms
    }

    pub fn next_delay_ms(&mut self, jitter_unit: u16) -> u64 {
        let delay = backoff_delay_ms(self.attempt, self.cap_ms, jitter_unit);
        self.attempt = self.attempt.saturating_add(1);
        delay
    }

    pub const fn reset(&mut self) {
        self.attempt = 0;
    }

    pub const fn attempt(&self) -> u32 {
        self.attempt
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeartbeatClock {
    last_unix: u64,
    window_secs: u64,
}

impl HeartbeatClock {
    pub const fn new(window_secs: u64) -> Self {
        Self {
            last_unix: 0,
            window_secs,
        }
    }

    pub const fn beat(&mut self, now_unix: u64) {
        if now_unix > self.last_unix {
            self.last_unix = now_unix;
        }
    }

    pub const fn check(&self, now_unix: u64) -> Result<(), SessionError> {
        if self.last_unix == 0
            || now_unix < self.last_unix
            || now_unix - self.last_unix > self.window_secs
        {
            return Err(SessionError::HeartbeatStale);
        }
        Ok(())
    }
}

/// In-process session bookkeeping. A stale heartbeat closes the record.
/// This type does not open a socket.
#[derive(Debug)]
pub struct LaboratorySession {
    clock: HeartbeatClock,
    streams: StreamQuota,
    closed: bool,
}

impl LaboratorySession {
    pub fn new(window_secs: u64, max_streams: usize) -> Self {
        Self {
            clock: HeartbeatClock::new(window_secs),
            streams: StreamQuota::new(max_streams),
            closed: false,
        }
    }

    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn beat(&mut self, now_unix: u64) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        // A late or backwards heartbeat cannot revive an expired connection.
        // A fresh transport must construct a fresh session instead.
        if now_unix == 0 || (self.clock.last_unix != 0 && self.clock.check(now_unix).is_err()) {
            self.closed = true;
            self.streams.clear();
            return Err(SessionError::HeartbeatStale);
        }
        self.clock.beat(now_unix);
        Ok(())
    }

    pub fn open_stream(&mut self, id: u32, now_unix: u64) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        if self.clock.check(now_unix).is_err() {
            self.closed = true;
            self.streams.clear();
            return Err(SessionError::HeartbeatStale);
        }
        self.streams.open_stream(id)
    }

    pub fn close_stream(&mut self, id: u32) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        self.streams.close_stream(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_generation_is_rejected_after_reconnect() {
        let mut fence = GenerationFence::new();
        assert!(fence.admit(1).is_ok());
        assert!(fence.admit(1).is_ok());
        assert!(fence.admit(2).is_ok());
        assert_eq!(fence.admit(1), Err(SessionError::StaleGeneration));
        assert_eq!(fence.admit(0), Err(SessionError::InvalidGeneration));
    }

    #[test]
    fn backoff_is_capped_and_jitter_changes_delay() {
        let low = backoff_delay_ms(0, 10_000, 0);
        let high = backoff_delay_ms(0, 10_000, 1000);
        assert!(low < high);
        assert!(high <= 200);
        let capped = backoff_delay_ms(30, 1_500, 1000);
        assert!(capped <= 1_500);
        assert!(backoff_delay_ms(3, 10_000, 0) > backoff_delay_ms(1, 10_000, 1000));
    }

    #[test]
    fn heartbeats_leave_the_queue_before_data() {
        let mut q = OutboundQueue::new(4);
        q.push(Outbound::Data {
            stream_id: 1,
            bytes: vec![1],
        })
        .unwrap();
        q.push(Outbound::Heartbeat { generation: 3 }).unwrap();
        assert_eq!(q.pop(), Some(Outbound::Heartbeat { generation: 3 }));
        assert!(matches!(q.pop(), Some(Outbound::Data { .. })));
    }

    #[test]
    fn queue_payload_budget_is_recovered_on_pop() {
        let mut q = OutboundQueue::with_byte_limit(4, 5);
        let data = |n| Outbound::Data {
            stream_id: 1,
            bytes: vec![0; n],
        };
        q.push(data(4)).unwrap();
        assert_eq!(q.push(data(2)), Err(SessionError::Quota));
        assert_eq!(q.queued_bytes(), 4);
        q.push(Outbound::Heartbeat { generation: 1 }).unwrap();
        assert_eq!(q.pop(), Some(Outbound::Heartbeat { generation: 1 }));
        assert_eq!(q.queued_bytes(), 4);
        assert_eq!(q.pop(), Some(data(4)));
        assert_eq!(q.queued_bytes(), 0);
        q.push(data(5)).unwrap();
        assert_eq!(q.push(data(1)), Err(SessionError::Quota));
    }

    #[test]
    fn late_or_backward_heartbeat_cannot_revive_a_session() {
        for now in [9, 16] {
            let mut session = LaboratorySession::new(5, 2);
            session.beat(10).unwrap();
            session.open_stream(1, 10).unwrap();
            assert_eq!(session.beat(now), Err(SessionError::HeartbeatStale));
            assert!(session.is_closed());
            assert_eq!(session.beat(17), Err(SessionError::Closed));
            assert_eq!(session.open_stream(2, 17), Err(SessionError::Closed));
        }
        let mut invalid = LaboratorySession::new(5, 1);
        assert_eq!(invalid.beat(0), Err(SessionError::HeartbeatStale));
    }

    #[test]
    fn pool_and_stream_quotas_fail_closed() {
        let mut pool = ConnectionPool::new(1);
        assert!(pool.acquire().is_ok());
        assert_eq!(pool.acquire(), Err(SessionError::Quota));
        pool.release();
        assert!(pool.acquire().is_ok());

        let mut streams = StreamQuota::new(1);
        assert!(streams.open_stream(1).is_ok());
        assert_eq!(streams.open_stream(2), Err(SessionError::Quota));
        assert!(streams.close_stream(1).is_ok());
        assert!(streams.open_stream(2).is_ok());
    }

    #[test]
    fn stale_heartbeat_blocks_work() {
        let mut clock = HeartbeatClock::new(5);
        assert_eq!(clock.check(10), Err(SessionError::HeartbeatStale));
        clock.beat(10);
        clock.beat(9);
        assert_eq!(clock.check(9), Err(SessionError::HeartbeatStale));
        assert!(clock.check(15).is_ok());
        assert_eq!(clock.check(16), Err(SessionError::HeartbeatStale));
    }

    #[test]
    fn reconnect_delay_grows_until_the_cap_then_resets() {
        let mut schedule = Reconnect::new(1_500);
        let first = schedule.next_delay_ms(0);
        let second = schedule.next_delay_ms(0);
        assert!(second > first);
        for _ in 0..12 {
            assert!(schedule.next_delay_ms(1000) <= 1_500);
        }
        schedule.reset();
        assert_eq!(schedule.attempt(), 0);
        assert_eq!(schedule.next_delay_ms(0), first);
    }

    #[test]
    fn a_stale_heartbeat_closes_the_laboratory_session() {
        let mut session = LaboratorySession::new(5, 2);
        assert_eq!(
            session.open_stream(1, 10),
            Err(SessionError::HeartbeatStale)
        );
        assert!(session.is_closed());
        assert_eq!(session.beat(10), Err(SessionError::Closed));

        let mut live = LaboratorySession::new(5, 1);
        live.beat(10).unwrap();
        live.open_stream(1, 12).unwrap();
        assert_eq!(live.open_stream(2, 14), Err(SessionError::Quota));
        assert!(!live.is_closed());
        assert_eq!(live.open_stream(2, 20), Err(SessionError::HeartbeatStale));
        assert!(live.is_closed());
        assert_eq!(live.close_stream(1), Err(SessionError::Closed));
    }
}
