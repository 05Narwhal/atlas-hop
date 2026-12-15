// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The sending side of a transfer.
//!
//! One control stream carries the hello, the manifest, the receiver's reply
//! and resume list, and the per-file hashes. Chunks go out on several
//! unidirectional streams: each worker pulls the next (file, chunk) job from
//! one shared queue, so the chunks of a big file spread over the streams and a
//! folder of small files is not queued behind a big one. A worker reads and
//! hashes the next chunk while the previous one is on the wire. Frames are
//! built in one buffer and handed to QUIC without a copy.

use std::collections::HashMap;
use std::fs::File;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use crate::error::Error;
use crate::frame::{Frame, HASH_LEN, HEADER_LEN, Held, ReplyCode};
use crate::fsx::read_exact_at;
use crate::plan::SendPlan;
use crate::session::{
    CLOSE_CANCELLED, CLOSE_DONE, CancelToken, FrameReader, HopError, Progress, chunk_offset,
    stream_ended, write_frame, write_raw,
};
use crate::tls::Fingerprint;
use crate::{PROTOCOL_VERSION, chunk_count, chunk_len, file_hash};

const CHUNK_KIND: u8 = 5;
/// Bytes of a chunk frame before the data: header, file number, chunk index.
const CHUNK_PREFIX: usize = HEADER_LEN + 4 + 8;
/// Most resume ranges a receiver may report in total.
const MAX_TOTAL_RANGES: usize = 1 << 22;

/// How to send.
#[derive(Debug, Clone)]
pub struct SendOptions {
    /// Device name shown to the receiver.
    pub name: String,
    /// This device's certificate fingerprint.
    pub fingerprint: Fingerprint,
    /// Chunk streams to run at once.
    pub streams: usize,
}

impl SendOptions {
    /// Options with the default stream count.
    #[must_use]
    pub fn new(name: &str, fingerprint: Fingerprint) -> Self {
        Self {
            name: name.to_owned(),
            fingerprint,
            streams: 4,
        }
    }
}

/// What a finished send did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendOutcome {
    /// Files now in place on the receiver.
    pub files: u64,
    /// Bytes in them.
    pub bytes: u64,
    /// Of those, bytes the receiver already held from an earlier try.
    pub resumed_bytes: u64,
}

/// What the receiver already has, checked against the manifest.
#[derive(Default)]
struct HeldMap {
    complete: Vec<bool>,
    ranges: HashMap<u32, Vec<(u64, u64)>>,
}

impl HeldMap {
    fn has(&self, file: u32, index: u64) -> bool {
        let Some(r) = self.ranges.get(&file) else {
            return false;
        };
        // Sorted, merged, disjoint ranges: find the last one starting at or
        // before `index`.
        let at = r.partition_point(|&(start, _)| start <= index);
        at.checked_sub(1)
            .and_then(|i| r.get(i))
            .is_some_and(|&(start, len)| index.saturating_sub(start) < len)
    }
}

struct Job {
    file: u32,
    index: u64,
    send: bool,
}

struct FileAgg {
    hashes: Vec<[u8; HASH_LEN]>,
    remaining: u64,
}

struct JobGen {
    file: u32,
    index: u64,
    chunks: u64,
    /// The next file to start when the current one is queued.
    next_file: u32,
}

struct Shared {
    plan: Arc<SendPlan>,
    held: HeldMap,
    jobs: Mutex<JobGen>,
    aggs: Mutex<HashMap<u32, FileAgg>>,
    file_done: mpsc::UnboundedSender<(u32, [u8; HASH_LEN])>,
    progress: Arc<Progress>,
    cancel: CancelToken,
}

impl Shared {
    /// The next chunk to read, or `None` when every file is queued. Files
    /// with nothing to read (empty) and files the receiver has are settled
    /// here.
    fn next_job(&self) -> Option<Job> {
        let mut g = self.jobs.lock().ok()?;
        loop {
            if g.index < g.chunks {
                let job = Job {
                    file: g.file,
                    index: g.index,
                    send: !self.held.has(g.file, g.index),
                };
                g.index = g.index.saturating_add(1);
                return Some(job);
            }
            // The current file is queued: start the next one.
            let next = g.next_file;
            let entry = self.plan.manifest.file(next)?;
            g.next_file = next.checked_add(1)?;
            g.file = next;
            g.index = 0;
            g.chunks = chunk_count(entry.size);
            if self.held.complete.get(usize::try_from(next).ok()?) == Some(&true) {
                g.chunks = 0;
                continue;
            }
            if g.chunks == 0 {
                // An empty file: its hash is the hash of no chunks.
                let _ = self.file_done.send((next, file_hash([])));
                continue;
            }
            let n = usize::try_from(g.chunks).ok()?;
            if let Ok(mut aggs) = self.aggs.lock() {
                aggs.insert(
                    next,
                    FileAgg {
                        hashes: vec![[0; HASH_LEN]; n],
                        remaining: g.chunks,
                    },
                );
            }
        }
    }

    fn record(&self, file: u32, index: u64, hash: [u8; HASH_LEN]) {
        let Ok(mut aggs) = self.aggs.lock() else {
            return;
        };
        let done = match aggs.get_mut(&file) {
            Some(agg) => {
                if let Some(slot) = usize::try_from(index)
                    .ok()
                    .and_then(|i| agg.hashes.get_mut(i))
                {
                    *slot = hash;
                }
                agg.remaining = agg.remaining.saturating_sub(1);
                agg.remaining == 0
            }
            None => false,
        };
        if done && let Some(agg) = aggs.remove(&file) {
            let _ = self.file_done.send((file, file_hash(agg.hashes.iter())));
        }
    }
}

struct ChunkRead {
    job: Job,
    frame: Vec<u8>,
    hash: [u8; HASH_LEN],
    len: usize,
}

type FileCache = Arc<Mutex<Option<(u32, Arc<File>)>>>;

fn read_job(shared: &Shared, cache: &FileCache) -> Result<Option<ChunkRead>, HopError> {
    let Some(job) = shared.next_job() else {
        return Ok(None);
    };
    let entry = shared
        .plan
        .manifest
        .file(job.file)
        .ok_or(Error::NoSuchChunk)?;
    let source = shared
        .plan
        .file_source(job.file)
        .ok_or(Error::NoSuchChunk)?;
    let name = entry.path.clone();
    let file = {
        let mut slot = cache
            .lock()
            .map_err(|_| HopError::Connection("poisoned".into()))?;
        match slot.as_ref() {
            Some((f, h)) if *f == job.file => h.clone(),
            _ => {
                let h = Arc::new(File::open(source)?);
                if h.metadata()?.len() != entry.size {
                    return Err(HopError::SourceChanged(name));
                }
                *slot = Some((job.file, h.clone()));
                h
            }
        }
    };
    let len = chunk_len(entry.size, job.index).ok_or(Error::NoSuchChunk)?;
    let len = usize::try_from(len).map_err(|_| Error::Invalid("chunk length"))?;
    let total = CHUNK_PREFIX
        .checked_add(len)
        .and_then(|n| n.checked_add(HASH_LEN))
        .ok_or(Error::Invalid("chunk length"))?;
    let mut frame = vec![0u8; total];
    let payload =
        u32::try_from(total.saturating_sub(HEADER_LEN)).map_err(|_| Error::Invalid("length"))?;
    let (head, rest) = frame.split_at_mut(CHUNK_PREFIX);
    head.get_mut(0).map(|b| *b = CHUNK_KIND);
    head.get_mut(1..5)
        .map(|b| b.copy_from_slice(&payload.to_le_bytes()));
    head.get_mut(5..9)
        .map(|b| b.copy_from_slice(&job.file.to_le_bytes()));
    head.get_mut(9..17)
        .map(|b| b.copy_from_slice(&job.index.to_le_bytes()));
    let (data, tail) = rest.split_at_mut(len);
    let offset = chunk_offset(job.index).ok_or(Error::NoSuchChunk)?;
    read_exact_at(&file, data, offset).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            HopError::SourceChanged(name)
        } else {
            e.into()
        }
    })?;
    let hash = *blake3::hash(data).as_bytes();
    tail.copy_from_slice(&hash);
    Ok(Some(ChunkRead {
        job,
        frame,
        hash,
        len,
    }))
}

fn spawn_read(
    shared: &Arc<Shared>,
    cache: &FileCache,
) -> JoinHandle<Result<Option<ChunkRead>, HopError>> {
    let (shared, cache) = (shared.clone(), cache.clone());
    tokio::task::spawn_blocking(move || {
        if shared.cancel.is_cancelled() {
            return Err(HopError::Cancelled);
        }
        read_job(&shared, &cache)
    })
}

async fn worker(shared: Arc<Shared>, conn: quinn::Connection) -> Result<Done, HopError> {
    let cache: FileCache = Arc::default();
    let mut stream: Option<quinn::SendStream> = None;
    let mut pending = spawn_read(&shared, &cache);
    loop {
        let Some(read) = pending.await?? else {
            break;
        };
        // Read and hash the next chunk while this one is on the wire.
        pending = spawn_read(&shared, &cache);
        let ChunkRead {
            job,
            frame,
            hash,
            len,
        } = read;
        let len = len as u64;
        if job.send {
            if stream.is_none() {
                stream = Some(conn.open_uni().await?);
            }
            if let Some(s) = stream.as_mut() {
                if let Err(e) = s.write_chunk(Bytes::from(frame)).await {
                    return Err(match e {
                        // The receiver stopped reading: it may be going away
                        // altogether (a cancel); the connection says which.
                        quinn::WriteError::Stopped(_) => stream_ended(&conn).await,
                        other => other.into(),
                    });
                }
            }
        }
        shared.progress.add_bytes(if job.send { len } else { 0 });
        shared.record(job.file, job.index, hash);
    }
    if let Some(mut s) = stream {
        s.finish()
            .map_err(|e| HopError::Connection(e.to_string()))?;
    }
    Ok(Done::Worker)
}

enum Done {
    Worker,
    Writer(quinn::SendStream),
    Finished { files: u64, bytes: u64 },
}

async fn control_writer(
    mut tx: quinn::SendStream,
    mut rx: mpsc::UnboundedReceiver<(u32, [u8; HASH_LEN])>,
) -> Result<Done, HopError> {
    while let Some((file, hash)) = rx.recv().await {
        write_frame(&mut tx, &Frame::FileDone { file, hash }).await?;
    }
    // Everything is sent. The stream stays open (it is handed back to be kept):
    // finishing it would look to the receiver like the sender going away.
    Ok(Done::Writer(tx))
}

async fn control_reader(
    mut reader: FrameReader,
    conn: quinn::Connection,
) -> Result<Done, HopError> {
    loop {
        let Some(h) = reader.next().await? else {
            return Err(stream_ended(&conn).await);
        };
        match Frame::decode_payload(h.kind, &reader.buf)? {
            Frame::Finished { files, bytes } => return Ok(Done::Finished { files, bytes }),
            Frame::Cancel(_) => return Err(HopError::PeerCancelled),
            _ => return Err(Error::Invalid("unexpected frame").into()),
        }
    }
}

fn merge(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, len) in ranges {
        let end = start.saturating_add(len);
        if let Some(last) = out.last_mut() {
            let last_end = last.0.saturating_add(last.1);
            if start <= last_end {
                last.1 = end.max(last_end).saturating_sub(last.0);
                continue;
            }
        }
        out.push((start, len));
    }
    out
}

/// Sends `plan` over `conn`. The receiver must be running
/// [`crate::recv::receive`] on the other end. Returns when the receiver has
/// verified and placed every file.
///
/// # Errors
/// [`HopError`]: declined, cancelled, a lost connection (resumable), a failed
/// local read.
pub async fn send(
    conn: &quinn::Connection,
    plan: Arc<SendPlan>,
    opts: &SendOptions,
    progress: Arc<Progress>,
    cancel: CancelToken,
) -> Result<SendOutcome, HopError> {
    let result = tokio::select! {
        r = send_inner(conn, plan, opts, progress, cancel.clone()) => r,
        () = cancel.cancelled() => Err(HopError::Cancelled),
    };
    match &result {
        Ok(_) => conn.close(CLOSE_DONE.into(), b"done"),
        Err(HopError::Cancelled) => conn.close(CLOSE_CANCELLED.into(), b"cancelled"),
        Err(_) => conn.close(2u32.into(), b"error"),
    }
    result
}

async fn send_inner(
    conn: &quinn::Connection,
    plan: Arc<SendPlan>,
    opts: &SendOptions,
    progress: Arc<Progress>,
    cancel: CancelToken,
) -> Result<SendOutcome, HopError> {
    let manifest = &plan.manifest;
    progress
        .total_bytes
        .store(manifest.total_bytes(), std::sync::atomic::Ordering::Relaxed);
    progress.total_files.store(
        manifest.file_count() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );

    let (mut tx, rx) = conn.open_bi().await?;
    write_frame(
        &mut tx,
        &Frame::Hello {
            version: PROTOCOL_VERSION,
            name: &opts.name,
            fingerprint: opts.fingerprint,
        },
    )
    .await?;
    for page in &plan.pages {
        write_raw(&mut tx, 2, page).await?;
    }
    write_frame(
        &mut tx,
        &Frame::ManifestEnd {
            entries: manifest.entries().len() as u64,
            files: manifest.file_count() as u64,
            bytes: manifest.total_bytes(),
        },
    )
    .await?;

    // The receiver's hello, its answer, and what it already holds.
    let mut reader = FrameReader::new(rx);
    let mut held = HeldMap {
        complete: vec![false; manifest.file_count()],
        ranges: HashMap::new(),
    };
    let mut resumed_bytes = 0u64;
    let mut total_ranges = 0usize;
    let mut state = 0u8; // 0 hello, 1 reply, 2 resume
    loop {
        let Some(h) = reader.next().await? else {
            return Err(stream_ended(conn).await);
        };
        match (state, Frame::decode_payload(h.kind, &reader.buf)?) {
            (
                0,
                Frame::Hello {
                    version,
                    fingerprint,
                    ..
                },
            ) => {
                if version != PROTOCOL_VERSION {
                    return Err(HopError::Version(version));
                }
                // The hello names the certificate the peer must have presented.
                if crate::tls::peer_fingerprint(conn) != Some(fingerprint) {
                    return Err(Error::Invalid("hello fingerprint").into());
                }
                state = 1;
            }
            (1, Frame::Reply(ReplyCode::Accept)) => state = 2,
            (1, Frame::Reply(ReplyCode::Decline)) => return Err(HopError::Declined),
            (1, Frame::Reply(ReplyCode::Busy)) => return Err(HopError::Busy),
            (2, Frame::Resume { last, entries }) => {
                for e in entries {
                    let entry = manifest.file(e.file).ok_or(Error::NoSuchChunk)?;
                    let slot = usize::try_from(e.file).map_err(|_| Error::NoSuchChunk)?;
                    match e.held {
                        Held::Complete => {
                            if let Some(c) = held.complete.get_mut(slot) {
                                *c = true;
                            }
                            resumed_bytes = resumed_bytes.saturating_add(entry.size);
                        }
                        Held::Ranges(ranges) => {
                            total_ranges = total_ranges.saturating_add(ranges.len());
                            if total_ranges > MAX_TOTAL_RANGES {
                                return Err(Error::TooMany("resume ranges").into());
                            }
                            let chunks = chunk_count(entry.size);
                            for &(start, len) in &ranges {
                                let end = start.checked_add(len).ok_or(Error::Invalid("range"))?;
                                if end > chunks {
                                    return Err(Error::NoSuchChunk.into());
                                }
                            }
                            held.ranges.entry(e.file).or_default().extend(ranges);
                        }
                    }
                }
                if last {
                    break;
                }
            }
            (_, Frame::Cancel(_)) => return Err(HopError::PeerCancelled),
            _ => return Err(Error::Invalid("unexpected frame").into()),
        }
    }
    for (file, ranges) in &mut held.ranges {
        let merged = merge(std::mem::take(ranges));
        if let Some(entry) = manifest.file(*file) {
            for &(start, len) in &merged {
                for index in start..start.saturating_add(len) {
                    // Summing chunk by chunk keeps the last short chunk exact.
                    resumed_bytes = resumed_bytes
                        .saturating_add(u64::from(chunk_len(entry.size, index).unwrap_or(0)));
                }
            }
        }
        *ranges = merged;
    }
    progress.add_bytes(resumed_bytes);

    let (fd_tx, fd_rx) = mpsc::unbounded_channel();
    let shared = Arc::new(Shared {
        plan: plan.clone(),
        held,
        jobs: Mutex::new(JobGen {
            file: 0,
            index: 0,
            chunks: 0,
            next_file: 0,
        }),
        aggs: Mutex::new(HashMap::new()),
        file_done: fd_tx,
        progress: progress.clone(),
        cancel,
    });
    let mut set: JoinSet<Result<Done, HopError>> = JoinSet::new();
    for _ in 0..opts.streams.clamp(1, 16) {
        set.spawn(worker(shared.clone(), conn.clone()));
    }
    // The workers now hold the only senders: when they finish, the writer
    // sees the channel close and ends the control stream.
    drop(shared);
    set.spawn(control_writer(tx, fd_rx));
    set.spawn(control_reader(reader, conn.clone()));

    let mut finished = None;
    let mut keep_open = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(Done::Finished { files, bytes })) => finished = Some((files, bytes)),
            Ok(Ok(Done::Writer(tx))) => keep_open = Some(tx),
            Ok(Ok(Done::Worker)) => {}
            Ok(Err(e)) => {
                set.abort_all();
                return Err(e);
            }
            Err(e) => {
                set.abort_all();
                return Err(e.into());
            }
        }
    }
    drop(keep_open);
    let (files, bytes) = finished.ok_or_else(|| HopError::Connection("no confirmation".into()))?;
    Ok(SendOutcome {
        files,
        bytes,
        resumed_bytes,
    })
}
