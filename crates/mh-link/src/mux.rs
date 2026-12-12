//! Logical streams on one laboratory connection.
//!
//! Bytes accepted here are not executed and are not an AMF grant.
//! This is not QUIC and it does not provide flow control on the wire
//! beyond the credit counter in this process.

use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_STREAMS: usize = 8;
pub const DEFAULT_CREDIT: u32 = 4_096;
const DEFAULT_STREAM_HISTORY: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MuxError {
    Invalid,
    Duplicate,
    Quota,
    Unknown,
    Closed,
    Credit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inbound {
    pub bytes: Vec<u8>,
    pub fin: bool,
}

#[derive(Debug)]
struct Stream {
    recv_left: u32,
    recv_fin: bool,
    reset: bool,
}

#[derive(Debug)]
pub struct StreamMux {
    max_streams: usize,
    initial_credit: u32,
    max_stream_ids: usize,
    streams: BTreeMap<u32, Stream>,
    retired: BTreeSet<u32>,
}

impl StreamMux {
    pub fn standard() -> Self {
        Self::with_limits(DEFAULT_MAX_STREAMS, DEFAULT_CREDIT)
    }

    pub fn with_limits(max_streams: usize, initial_credit: u32) -> Self {
        Self::with_stream_history(
            max_streams,
            initial_credit,
            DEFAULT_STREAM_HISTORY.max(max_streams),
        )
    }

    fn with_stream_history(max_streams: usize, initial_credit: u32, max_stream_ids: usize) -> Self {
        Self {
            max_streams,
            max_stream_ids,
            initial_credit,
            streams: BTreeMap::new(),
            retired: BTreeSet::new(),
        }
    }

    pub fn open(&mut self, id: u32) -> Result<u32, MuxError> {
        if id == 0 {
            return Err(MuxError::Invalid);
        }
        if self.retired.contains(&id) {
            return Err(MuxError::Closed);
        }
        if self.streams.contains_key(&id) {
            return Err(MuxError::Duplicate);
        }
        // Reserve space for every accepted ID until the connection ends.
        if self.streams.len() >= self.max_streams
            || self.retired.len() + self.streams.len() >= self.max_stream_ids
        {
            return Err(MuxError::Quota);
        }
        self.streams.insert(
            id,
            Stream {
                recv_left: self.initial_credit,
                recv_fin: false,
                reset: false,
            },
        );
        Ok(self.initial_credit)
    }

    pub fn push(&mut self, id: u32, bytes: &[u8], fin: bool) -> Result<Inbound, MuxError> {
        let stream = self.stream_mut(id)?;
        if stream.reset || stream.recv_fin {
            return Err(MuxError::Closed);
        }
        let len = u32::try_from(bytes.len()).map_err(|_| MuxError::Credit)?;
        if len > stream.recv_left {
            return Err(MuxError::Credit);
        }
        stream.recv_left -= len;
        stream.recv_fin = fin;
        Ok(Inbound {
            bytes: bytes.to_vec(),
            fin,
        })
    }

    pub fn grant(&mut self, id: u32, credit: u32) -> Result<(), MuxError> {
        let initial = self.initial_credit;
        let stream = self.stream_mut(id)?;
        if stream.reset || stream.recv_fin {
            return Err(MuxError::Closed);
        }
        let cap = initial.saturating_mul(4).max(initial);
        stream.recv_left = stream.recv_left.saturating_add(credit).min(cap);
        Ok(())
    }

    pub fn reset(&mut self, id: u32) -> Result<(), MuxError> {
        let stream = self.stream_mut(id)?;
        stream.reset = true;
        stream.recv_fin = true;
        Ok(())
    }

    /// Free a finished stream so a new id can use the slot.
    /// The retired id cannot be opened again on this mux.
    pub fn retire(&mut self, id: u32) -> Result<(), MuxError> {
        if self.retired.contains(&id) {
            return Err(MuxError::Closed);
        }
        let stream = self.streams.get(&id).ok_or(MuxError::Unknown)?;
        if !stream.recv_fin && !stream.reset {
            return Err(MuxError::Invalid);
        }
        self.streams.remove(&id);
        self.retired.insert(id);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    fn stream_mut(&mut self, id: u32) -> Result<&mut Stream, MuxError> {
        if self.retired.contains(&id) {
            return Err(MuxError::Closed);
        }
        self.streams.get_mut(&id).ok_or(MuxError::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_history_is_bounded_without_allowing_id_reuse() {
        let mut mux = StreamMux::with_stream_history(1, 4, 2);
        for id in [9, 3] {
            mux.open(id).unwrap();
            mux.reset(id).unwrap();
            mux.retire(id).unwrap();
        }
        assert!(mux.is_empty());
        assert_eq!(mux.open(9), Err(MuxError::Closed));
        assert_eq!(mux.open(4), Err(MuxError::Quota));
    }

    #[test]
    fn two_streams_stay_independent_until_half_close() {
        let mut mux = StreamMux::standard();
        assert_eq!(mux.open(1).unwrap(), DEFAULT_CREDIT);
        assert_eq!(mux.open(2).unwrap(), DEFAULT_CREDIT);
        let first = mux.push(1, b"alpha", false).unwrap();
        let second = mux.push(2, b"beta", true).unwrap();
        assert_eq!(first.bytes, b"alpha");
        assert!(!first.fin);
        assert_eq!(second.bytes, b"beta");
        assert!(second.fin);
        assert_eq!(mux.push(2, b"more", false).unwrap_err(), MuxError::Closed);
        assert_eq!(mux.push(1, b"!", true).unwrap().bytes, b"!");
    }

    #[test]
    fn credit_quota_and_reset_fail_closed() {
        let mut mux = StreamMux::with_limits(1, 4);
        assert_eq!(mux.open(0).unwrap_err(), MuxError::Invalid);
        mux.open(1).unwrap();
        assert_eq!(mux.open(1).unwrap_err(), MuxError::Duplicate);
        assert_eq!(mux.open(2).unwrap_err(), MuxError::Quota);
        assert_eq!(mux.push(1, b"12345", false).unwrap_err(), MuxError::Credit);
        assert_eq!(mux.push(1, b"1234", false).unwrap().bytes, b"1234");
        mux.reset(1).unwrap();
        assert_eq!(mux.push(1, b"z", false).unwrap_err(), MuxError::Closed);
        assert_eq!(mux.push(9, b"z", false).unwrap_err(), MuxError::Unknown);
    }

    #[test]
    fn retiring_a_finished_stream_frees_the_slot_without_reusing_the_id() {
        let mut mux = StreamMux::with_limits(1, 4);
        mux.open(1).unwrap();
        assert_eq!(mux.retire(1).unwrap_err(), MuxError::Invalid);
        assert!(mux.push(1, b"ab", true).unwrap().fin);
        assert_eq!(mux.grant(1, 1), Err(MuxError::Closed));
        mux.retire(1).unwrap();
        assert_eq!(mux.open(1).unwrap_err(), MuxError::Closed);
        assert_eq!(mux.push(1, b"z", false).unwrap_err(), MuxError::Closed);
        assert_eq!(mux.retire(1).unwrap_err(), MuxError::Closed);
        mux.open(2).unwrap();
        assert_eq!(mux.len(), 1);
        mux.reset(2).unwrap();
        mux.retire(2).unwrap();
        assert!(mux.is_empty());
    }
}
