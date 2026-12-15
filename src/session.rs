// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! What a sending and a receiving session share: the error type, progress
//! counters, cancellation, and reading and writing frames on QUIC streams.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::Notify;

use crate::error::Error;
use crate::frame::{Frame, FrameHeader, HEADER_LEN};

/// Why a transfer ended without finishing.
#[derive(Debug)]
pub enum HopError {
    /// The peer sent something the protocol refuses (see [`Error`]).
    Protocol(Error),
    /// Reading or writing a local file failed.
    Io(std::io::Error),
    /// The connection failed or closed (an interruption: a receiver keeps what
    /// it has, and a later session resumes).
    Connection(String),
    /// The user cancelled here; a receiver deletes its partial files.
    Cancelled,
    /// The peer cancelled.
    PeerCancelled,
    /// The other device refused this one before any transfer: it has not paired
    /// with this device (or forgot it), or it is not receiving. Pair again.
    NotPaired,
    /// The receiver said no.
    Declined,
    /// The receiver cannot take a transfer now.
    Busy,
    /// A chunk's bytes did not match its hash.
    BadChunk,
    /// A finished file did not match the sender's hash for it.
    BadFile(String),
    /// The peer is not a Hop of a version this one speaks.
    Version(u16),
    /// A source file changed while it was being sent.
    SourceChanged(String),
    /// The destination cannot be used.
    Destination(String),
}

impl std::fmt::Display for HopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::Io(e) => write!(f, "file error: {e}"),
            Self::Connection(e) => write!(f, "connection lost: {e}"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::PeerCancelled => f.write_str("the other device cancelled"),
            Self::NotPaired => f.write_str(
                "the other device does not know this one or is not receiving: pair again",
            ),
            Self::Declined => f.write_str("the other device declined"),
            Self::Busy => f.write_str("the other device is busy"),
            Self::BadChunk => f.write_str("a chunk did not match its hash"),
            Self::BadFile(p) => write!(f, "{p} did not match its hash after receiving"),
            Self::Version(v) => write!(f, "unsupported protocol version {v}"),
            Self::SourceChanged(p) => write!(f, "{p} changed while sending"),
            Self::Destination(d) => write!(f, "cannot receive here: {d}"),
        }
    }
}

impl std::error::Error for HopError {}

impl From<Error> for HopError {
    fn from(e: Error) -> Self {
        Self::Protocol(e)
    }
}

impl From<std::io::Error> for HopError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// TLS alert 40, sent by a receiver whose policy refuses our certificate.
const TLS_ALERT_HANDSHAKE_FAILURE: u8 = 40;

fn from_connection(e: &quinn::ConnectionError) -> HopError {
    match e {
        quinn::ConnectionError::ApplicationClosed(c)
            if c.error_code == quinn::VarInt::from_u32(CLOSE_CANCELLED) =>
        {
            HopError::PeerCancelled
        }
        quinn::ConnectionError::ApplicationClosed(c)
            if c.error_code == quinn::VarInt::from_u32(CLOSE_REFUSED) =>
        {
            HopError::NotPaired
        }
        // A receiver that only admits paired devices fails the TLS handshake
        // for any other (alert 40, "handshake failure"): the same answer.
        quinn::ConnectionError::ConnectionClosed(c)
            if c.error_code == quinn::TransportErrorCode::crypto(TLS_ALERT_HANDSHAKE_FAILURE) =>
        {
            HopError::NotPaired
        }
        other => HopError::Connection(other.to_string()),
    }
}

/// The control stream ended without the protocol saying so. When the other end
/// closed the whole connection (a cancel, a crash) the stream's end can reach
/// us before the close does, so look at the connection for a moment to say
/// why.
pub(crate) async fn stream_ended(conn: &quinn::Connection) -> HopError {
    match tokio::time::timeout(std::time::Duration::from_millis(1500), conn.closed()).await {
        Ok(e) => from_connection(&e),
        Err(_) => HopError::Connection("control stream ended".into()),
    }
}

impl From<quinn::ConnectionError> for HopError {
    fn from(e: quinn::ConnectionError) -> Self {
        from_connection(&e)
    }
}

impl From<quinn::ReadError> for HopError {
    fn from(e: quinn::ReadError) -> Self {
        match &e {
            quinn::ReadError::ConnectionLost(c) => from_connection(c),
            _ => Self::Connection(e.to_string()),
        }
    }
}

impl From<quinn::ReadExactError> for HopError {
    fn from(e: quinn::ReadExactError) -> Self {
        match e {
            quinn::ReadExactError::ReadError(r) => r.into(),
            other => Self::Connection(other.to_string()),
        }
    }
}

impl From<quinn::WriteError> for HopError {
    fn from(e: quinn::WriteError) -> Self {
        match &e {
            quinn::WriteError::ConnectionLost(c) => from_connection(c),
            _ => Self::Connection(e.to_string()),
        }
    }
}

impl From<tokio::task::JoinError> for HopError {
    fn from(e: tokio::task::JoinError) -> Self {
        Self::Connection(format!("worker failed: {e}"))
    }
}

/// Live numbers for a transfer, shared with the UI (relaxed atomics: a UI
/// reads them a few times a second).
#[derive(Debug, Default)]
pub struct Progress {
    /// Bytes of file data in the whole transfer.
    pub total_bytes: AtomicU64,
    /// Bytes handed over so far, resumed bytes included.
    pub done_bytes: AtomicU64,
    /// Files in the transfer.
    pub total_files: AtomicU64,
    /// Files finished.
    pub done_files: AtomicU64,
}

impl Progress {
    /// A fresh counter set.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn add_bytes(&self, n: u64) {
        self.done_bytes.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn add_file(&self) {
        self.done_files.fetch_add(1, Ordering::Relaxed);
    }
}

/// A cancel switch for one transfer, cloneable across threads.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<CancelInner>);

#[derive(Debug, Default)]
struct CancelInner {
    flag: AtomicBool,
    notify: Notify,
}

impl CancelToken {
    /// A token that has not been cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels the transfer.
    pub fn cancel(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }

    /// True once cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }

    /// Resolves when cancelled.
    pub async fn cancelled(&self) {
        loop {
            let waiting = self.0.notify.notified();
            if self.is_cancelled() {
                return;
            }
            waiting.await;
        }
    }
}

/// Reads frames from a stream into one reused buffer.
pub(crate) struct FrameReader {
    stream: quinn::RecvStream,
    pub(crate) buf: Vec<u8>,
}

impl FrameReader {
    pub(crate) fn new(stream: quinn::RecvStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    /// Reads the next frame's header and payload into `self.buf`. `Ok(None)`
    /// when the stream ended cleanly before a header.
    pub(crate) async fn next(&mut self) -> Result<Option<FrameHeader>, HopError> {
        let mut head = [0u8; HEADER_LEN];
        match self.stream.read_exact(&mut head).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        // The cap check happens here, before the payload is allocated.
        let header = FrameHeader::decode(&head)?;
        let len = usize::try_from(header.len).map_err(|_| Error::Invalid("length"))?;
        self.buf.clear();
        self.buf.resize(len, 0);
        self.stream.read_exact(&mut self.buf).await?;
        Ok(Some(header))
    }
}

/// Encodes and writes one control frame.
pub(crate) async fn write_frame(
    stream: &mut quinn::SendStream,
    frame: &Frame<'_>,
) -> Result<(), HopError> {
    let mut out = Vec::new();
    frame.encode(&mut out)?;
    stream.write_all(&out).await?;
    Ok(())
}

/// Offset of chunk `index` in its file.
pub(crate) fn chunk_offset(index: u64) -> Option<u64> {
    index.checked_mul(u64::from(crate::CHUNK_SIZE))
}

/// Writes a frame whose payload is already encoded.
pub(crate) async fn write_raw(
    stream: &mut quinn::SendStream,
    kind: u8,
    payload: &[u8],
) -> Result<(), HopError> {
    let len = u32::try_from(payload.len()).map_err(|_| Error::Invalid("length"))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(HEADER_LEN));
    out.push(kind);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    stream.write_all(&out).await?;
    Ok(())
}

/// The application close code for "the user cancelled" (anything else is an
/// interruption that a later session can resume).
pub const CLOSE_CANCELLED: u32 = 1;
/// The application close code for a finished transfer.
pub const CLOSE_DONE: u32 = 0;
/// The application close code for "this device is not allowed to do that":
/// not paired there, or the other device is not receiving.
pub const CLOSE_REFUSED: u32 = 3;
