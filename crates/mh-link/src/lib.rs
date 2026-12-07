#![forbid(unsafe_code)]

//! Laboratory TCP link and in-process peer session.
//!
//! Frames are length-prefixed and cleartext. This module refuses a peer that
//! requires hybrid key establishment because that handshake is not wired.
//! It is not QUIC, not TLS, and not canonical ANP.

mod codec;
mod mux;
mod peer;
mod tcp;

pub use codec::{decode, encode, Frame, InvokeBody};
pub use mux::{Inbound, MuxError, StreamMux, DEFAULT_CREDIT, DEFAULT_MAX_STREAMS};
pub use peer::{fixture, install_fixture, CallError, PeerSession};
pub use tcp::{
    fixture_invoke, laboratory_call, laboratory_serve, laboratory_streams, serve_connection,
    LaboratoryPermit, LinkError,
};

pub const MAX_FRAME_BYTES: usize = 32 * 1024;
