// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The receiving side of a transfer.
//!
//! The receiver checks the manifest, asks for consent, then writes each file
//! into a **state folder** next to the destination (`.hop-<id>`): a journal and
//! one `<n>.part` file per file, preallocated, written at chunk offsets. A
//! chunk is hashed by the receiver itself (the hash in the frame is only the
//! sender's claim) before it is written. A file is renamed into place only when
//! all its chunks are in and the hash over them matches the sender's. Any
//! interruption keeps the state folder; the next session resumes from it. A
//! cancel by either user deletes it.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::error::Error;
use crate::frame::{
    Frame, HASH_LEN, Held, MAX_RESUME_ENTRIES, MAX_RESUME_RANGES, ReplyCode, ResumeEntry,
};
use crate::fsx::{read_exact_at, write_all_at};
use crate::journal::{Journal, JournalWriter, MAX_JOURNAL_BYTES, Record};
use crate::manifest::{EntryKind, Manifest, ManifestBuilder, ManifestHasher};
use crate::names;
use crate::path::TargetPolicy;
use crate::session::{
    CLOSE_CANCELLED, CLOSE_DONE, CancelToken, FrameReader, HopError, Progress, chunk_offset,
    write_frame,
};
use crate::tls::{Fingerprint, hex};
use crate::{PROTOCOL_VERSION, chunk_count, chunk_len, file_hash};

/// Chunks being received or written at once, over all streams: bounds memory
/// (each is up to 4 MiB) and, by not reading a stream when it is full, applies
/// QUIC's flow control to the sender.
const IN_FLIGHT_CHUNKS: usize = 32;
/// Chunk bytes written between `fsync`s of the journal.
const JOURNAL_SYNC_EVERY: u64 = 64 * 1024 * 1024;

/// What the user is asked to accept.
#[derive(Debug, Clone)]
pub struct Offer {
    /// The sender's device name.
    pub sender_name: String,
    /// The sender's certificate fingerprint.
    pub sender_fingerprint: Fingerprint,
    /// Files offered.
    pub files: u64,
    /// Folders offered.
    pub dirs: u64,
    /// Bytes in the files.
    pub bytes: u64,
    /// Entries stored under another name than they were sent with.
    pub renamed: usize,
    /// An earlier, interrupted transfer of this same offer is on disk.
    pub resumable: bool,
}

/// The consent callback: it may block (it is run on a blocking thread).
pub type Consent = Arc<dyn Fn(&Offer) -> ReplyCode + Send + Sync>;

/// How to receive.
#[derive(Clone)]
pub struct ReceiveOptions {
    /// The folder files are placed in.
    pub dest: PathBuf,
    /// Device name shown to the sender.
    pub name: String,
    /// This device's certificate fingerprint.
    pub fingerprint: Fingerprint,
    /// Asked once per offer.
    pub consent: Consent,
    /// Which names the destination volume cannot hold.
    pub policy: TargetPolicy,
    /// On resume, re-read finished files and check their hash (slower, safest)
    /// instead of trusting size and time.
    pub verify_finished: bool,
}

impl ReceiveOptions {
    /// Options for the host platform that **decline every offer** until a
    /// consent policy is set (`consent` field or [`ReceiveOptions::accept_all`]).
    #[must_use]
    pub fn new(dest: &Path, name: &str, fingerprint: Fingerprint) -> Self {
        Self {
            dest: dest.to_owned(),
            name: name.to_owned(),
            fingerprint,
            consent: Arc::new(|_| ReplyCode::Decline),
            policy: names::host_policy(),
            verify_finished: false,
        }
    }
}

impl ReceiveOptions {
    /// Accepts every offer. Only for tests and tools that have already
    /// decided whom to trust: the application's receive path goes through the
    /// [`crate::service::Service`], which asks the user.
    #[must_use]
    pub fn accept_all(mut self) -> Self {
        self.consent = Arc::new(|_| ReplyCode::Accept);
        self
    }
}

/// What a finished receive did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveOutcome {
    /// Files in place.
    pub files: u64,
    /// Bytes in them.
    pub bytes: u64,
    /// Entries that were stored under another name.
    pub renamed: usize,
    /// Bytes that were already on disk from an earlier try.
    pub resumed_bytes: u64,
}

#[derive(Default)]
struct FileState {
    size: u64,
    chunks: u64,
    have: Vec<bool>,
    hashes: Vec<[u8; HASH_LEN]>,
    received: u64,
    done_hash: Option<[u8; HASH_LEN]>,
    part: Option<Arc<File>>,
    finished: bool,
}

impl FileState {
    fn new(size: u64) -> Self {
        Self {
            size,
            chunks: chunk_count(size),
            ..Self::default()
        }
    }

    fn materialise(&mut self) {
        if self.have.is_empty() {
            let n = usize::try_from(self.chunks).unwrap_or(0);
            self.have = vec![false; n];
            self.hashes = vec![[0; HASH_LEN]; n];
        }
    }

    fn reset(&mut self) {
        let size = self.size;
        *self = Self::new(size);
    }
}

struct Shared {
    manifest: Manifest,
    /// Where each entry goes, relative to `dest`.
    names: Vec<String>,
    dest: PathBuf,
    state_dir: PathBuf,
    files: Vec<Mutex<FileState>>,
    journal: Mutex<JournalWriter>,
    since_sync: AtomicU64,
    remaining: AtomicU64,
    done: Notify,
    progress: Arc<Progress>,
    sem: Arc<Semaphore>,
    made_dirs: Mutex<HashSet<PathBuf>>,
    /// The transfer id's hex prefix, in the names of beside-the-file parts.
    tag: String,
}

impl Shared {
    /// Where a file's bytes are kept until it is verified. A file of one chunk
    /// (4 MiB or less) is written **beside its final place** under a name only
    /// Hop makes (`.hop-<id>-<n>.part`) and renamed when verified: measured on
    /// 50,000 files, the same-folder rename is cheap, while moving each file
    /// in from a shared state folder was not (concurrent renames out of one
    /// big folder cost NTFS about 5 ms each). A larger file lives in the state
    /// folder with the journal, preallocated, and is renamed in when verified.
    fn part_path(&self, file: u32) -> PathBuf {
        let small = self
            .manifest
            .file(file)
            .is_some_and(|e| chunk_count(e.size) <= 1);
        if small && let Some(f) = self.final_path(file) {
            let name = format!(".hop-{}-{file}.part", self.tag);
            return f
                .parent()
                .map_or_else(|| PathBuf::from(&name), |p| p.join(&name));
        }
        self.state_dir.join(format!("{file}.part"))
    }

    /// Creates `final_path`'s folder once per folder.
    fn ensure_parent(&self, final_path: &Path) -> std::io::Result<()> {
        if let Some(parent) = final_path.parent() {
            let first = self
                .made_dirs
                .lock()
                .map(|mut d| d.insert(parent.to_owned()))
                .unwrap_or(true);
            if first {
                std::fs::create_dir_all(parent)?;
            }
        }
        Ok(())
    }

    /// Removes the beside-the-file parts of single-chunk files that never
    /// finished (a cancel: finished files stay, partial ones go). Only names
    /// Hop made are ever removed.
    fn sweep_small_parts(&self) {
        for (i, slot) in self.files.iter().enumerate() {
            let Ok(file) = u32::try_from(i) else { break };
            let unfinished = slot.lock().is_ok_and(|s| !s.finished && s.chunks <= 1);
            if unfinished {
                let _ = std::fs::remove_file(self.part_path(file));
            }
        }
    }

    fn final_path(&self, file: u32) -> Option<PathBuf> {
        let at = self
            .manifest
            .file_entry_index(usize::try_from(file).ok()?)?;
        Some(join_rel(&self.dest, self.names.get(at)?))
    }

    fn journal(&self, rec: &Record) -> Result<(), HopError> {
        let mut j = self
            .journal
            .lock()
            .map_err(|_| HopError::Connection("journal lock poisoned".into()))?;
        j.push(rec)?;
        Ok(())
    }

    /// As [`Shared::journal`], written out at once.
    fn journal_now(&self, rec: &Record) -> Result<(), HopError> {
        let mut j = self
            .journal
            .lock()
            .map_err(|_| HopError::Connection("journal lock poisoned".into()))?;
        j.push_now(rec)?;
        Ok(())
    }

    fn state(&self, file: u32) -> Result<std::sync::MutexGuard<'_, FileState>, HopError> {
        self.files
            .get(usize::try_from(file).map_err(|_| Error::NoSuchChunk)?)
            .ok_or(Error::NoSuchChunk)?
            .lock()
            .map_err(|_| HopError::Connection("file state poisoned".into()))
    }

    fn file_finished(&self) {
        self.progress.add_file();
        if self.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.done.notify_one();
        }
    }

    /// Hashes and writes one chunk (blocking). Finishes the file when this
    /// was the last piece.
    fn store_chunk(
        &self,
        file: u32,
        index: u64,
        data: &[u8],
        claimed: [u8; HASH_LEN],
    ) -> Result<(), HopError> {
        let hash = *blake3::hash(data).as_bytes();
        if hash != claimed {
            return Err(HopError::BadChunk);
        }
        let offset = chunk_offset(index).ok_or(Error::NoSuchChunk)?;
        let (part, chunks) = {
            let mut st = self.state(file)?;
            if st.finished {
                return Ok(());
            }
            if st.part.is_none() {
                let small = st.chunks <= 1;
                if small && let Some(fp) = self.final_path(file) {
                    self.ensure_parent(&fp)?;
                }
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(small)
                    .open(self.part_path(file))?;
                // Preallocate a large file: the size is final, and a long write
                // run does not fragment or grow it a chunk at a time.
                if !small && f.metadata()?.len() != st.size {
                    f.set_len(st.size)?;
                }
                st.part = Some(Arc::new(f));
            }
            (st.part.clone().ok_or(Error::NoSuchChunk)?, st.chunks)
        };
        write_all_at(&part, data, offset)?;
        self.progress.add_bytes(data.len() as u64);
        let ready = {
            let mut st = self.state(file)?;
            st.materialise();
            let slot = usize::try_from(index).map_err(|_| Error::NoSuchChunk)?;
            let fresh = st.have.get(slot) == Some(&false);
            if fresh {
                if let Some(h) = st.have.get_mut(slot) {
                    *h = true;
                }
                if let Some(h) = st.hashes.get_mut(slot) {
                    *h = hash;
                }
                st.received = st.received.saturating_add(1);
                if chunks > 1 {
                    self.journal_now(&Record::Chunk { file, index, hash })?;
                    let done = self
                        .since_sync
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    if done >= JOURNAL_SYNC_EVERY {
                        self.since_sync.store(0, Ordering::Relaxed);
                        // The part file first, then the journal that claims it.
                        part.sync_data()?;
                        if let Ok(mut j) = self.journal.lock() {
                            j.sync()?;
                        }
                    }
                }
            }
            st.received == st.chunks && st.done_hash.is_some() && !st.finished
        };
        if ready {
            self.finish_file(file)?;
        }
        Ok(())
    }

    /// Notes the sender's file hash; finishes the file if all chunks are in.
    fn file_done(&self, file: u32, hash: [u8; HASH_LEN]) -> Result<(), HopError> {
        let ready = {
            let mut st = self.state(file)?;
            if st.finished || st.done_hash.is_some() {
                return Err(Error::Invalid("file done twice").into());
            }
            st.done_hash = Some(hash);
            st.received == st.chunks
        };
        if ready {
            self.finish_file(file)?;
        }
        Ok(())
    }

    /// Checks the whole file, then renames it into place (blocking).
    fn finish_file(&self, file: u32) -> Result<(), HopError> {
        let final_path = self.final_path(file).ok_or(Error::NoSuchChunk)?;
        let entry = self.manifest.file(file).ok_or(Error::NoSuchChunk)?;
        let (part, hashes, want, chunks) = {
            let mut st = self.state(file)?;
            if st.finished {
                return Ok(());
            }
            st.finished = true;
            (
                st.part.take(),
                std::mem::take(&mut st.hashes),
                st.done_hash,
                st.chunks,
            )
        };
        let part = match part {
            Some(p) => p,
            // An empty file never had a chunk to open its part file.
            None => Arc::new({
                self.ensure_parent(&final_path)?;
                OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(self.part_path(file))?
            }),
        };
        let got = file_hash(hashes.iter());
        if Some(got) != want {
            // Do not keep claims about bytes that failed: start the file over.
            let _ = std::fs::remove_file(self.part_path(file));
            self.journal(&Record::Reset { file })?;
            if let Ok(mut st) = self.state(file) {
                st.reset();
            }
            return Err(HopError::BadFile(entry.path.clone()));
        }
        if chunks > 1 {
            part.sync_data()?;
        }
        if entry.mtime_ms != 0 {
            let _ = part.set_modified(time_from_ms(entry.mtime_ms));
        }
        drop(part);
        self.ensure_parent(&final_path)?;
        std::fs::rename(self.part_path(file), &final_path)?;
        self.journal(&Record::Complete { file, hash: got })?;
        self.file_finished();
        Ok(())
    }
}

/// A modification time from the wire; a time that does not fit a `SystemTime`
/// (the sender controls it) becomes the epoch instead of a panic.
/// The exclusive lock on a transfer's state; the lock file goes with it.
struct StateLock {
    _file: File,
    path: PathBuf,
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// What `receive` needs to clean up after however the session ended.
#[derive(Default)]
struct Slots {
    dir: Mutex<Option<PathBuf>>,
    shared: Mutex<Option<Arc<Shared>>>,
}

/// Waits until no chunk or file is being written: every blocking job holds a
/// permit, so holding all of them means none is running.
async fn quiesce(shared: &Shared) {
    let all = u32::try_from(IN_FLIGHT_CHUNKS).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(Duration::from_secs(60), shared.sem.acquire_many(all)).await;
}

/// Runs `work` on a blocking thread, holding `permit` until it is done. Its
/// error, or a panic in it, reaches `err_tx`: nothing is ever lost on a
/// detached thread, so the session fails instead of hanging.
fn run_blocking(
    shared: &Arc<Shared>,
    err_tx: &mpsc::UnboundedSender<HopError>,
    permit: tokio::sync::OwnedSemaphorePermit,
    work: impl FnOnce(&Shared) -> Result<(), HopError> + Send + 'static,
) {
    let s = shared.clone();
    let tx = err_tx.clone();
    let handle = tokio::task::spawn_blocking(move || {
        let result = work(&s);
        drop(permit);
        if let Err(e) = result {
            let _ = tx.send(e);
        }
    });
    let tx = err_tx.clone();
    tokio::spawn(async move {
        if let Err(e) = handle.await {
            let _ = tx.send(HopError::Connection(format!("worker failed: {e}")));
        }
    });
}

fn time_from_ms(ms: i64) -> SystemTime {
    u64::try_from(ms)
        .ok()
        .and_then(|p| UNIX_EPOCH.checked_add(Duration::from_millis(p)))
        .unwrap_or(UNIX_EPOCH)
}

fn ms_of(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut p = base.to_owned();
    for part in rel.split('/') {
        p.push(part);
    }
    p
}

/// Deletes the state folder: a cancel, by either user, discards the partial
/// files and the journal.
fn discard_state(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

/// What was recovered from an earlier try.
struct Recovered {
    journal: Option<Journal>,
}

fn read_journal(state_dir: &Path, manifest: &Manifest, id: &[u8; HASH_LEN]) -> Recovered {
    let path = state_dir.join("journal");
    let mut bytes = Vec::new();
    let read = File::open(&path).and_then(|f| {
        let limit = u64::try_from(MAX_JOURNAL_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        f.take(limit).read_to_end(&mut bytes)
    });
    let journal = read
        .ok()
        .and_then(|_| Journal::parse(&bytes, manifest).ok())
        .filter(|j| j.manifest_hash == *id);
    Recovered { journal }
}

/// Re-reads chunks the journal claims from the part file; keeps those whose
/// hash still matches (power loss can leave a claimed chunk unwritten).
fn recheck_part(
    shared: &Shared,
    file: u32,
    claims: &std::collections::HashMap<u64, [u8; HASH_LEN]>,
) {
    let Some(entry) = shared.manifest.file(file) else {
        return;
    };
    let Ok(f) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(shared.part_path(file))
    else {
        return;
    };
    if f.metadata().map(|m| m.len()).ok() != Some(entry.size) {
        return;
    }
    let f = Arc::new(f);
    let mut buf = Vec::new();
    let Ok(mut st) = shared.state(file) else {
        return;
    };
    st.materialise();
    let mut indexes: Vec<u64> = claims.keys().copied().collect();
    indexes.sort_unstable();
    for index in indexes {
        let (Some(len), Some(offset), Some(claimed)) = (
            chunk_len(entry.size, index).and_then(|l| usize::try_from(l).ok()),
            chunk_offset(index),
            claims.get(&index),
        ) else {
            continue;
        };
        buf.resize(len, 0);
        if read_exact_at(&f, &mut buf, offset).is_err() {
            continue;
        }
        let hash = *blake3::hash(&buf).as_bytes();
        if hash != *claimed {
            continue;
        }
        let Some(slot) = usize::try_from(index).ok() else {
            continue;
        };
        if let Some(h) = st.have.get_mut(slot)
            && !*h
        {
            *h = true;
            st.received = st.received.saturating_add(1);
            if let Some(x) = st.hashes.get_mut(slot) {
                *x = hash;
            }
            shared.progress.add_bytes(len as u64);
        }
    }
    st.part = Some(f);
}

/// Checks a file the journal says is finished (blocking).
fn finished_file_ok(shared: &Shared, file: u32, claimed: &[u8; HASH_LEN], full: bool) -> bool {
    let (Some(path), Some(entry)) = (shared.final_path(file), shared.manifest.file(file)) else {
        return false;
    };
    let Ok(meta) = std::fs::metadata(&path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != entry.size {
        return false;
    }
    if !full {
        // Quick: the size, and the modification time that was set on finishing.
        return entry.mtime_ms == 0
            || meta
                .modified()
                .map(ms_of)
                .is_ok_and(|m| m.abs_diff(entry.mtime_ms) <= 2);
    }
    let Ok(f) = File::open(&path) else {
        return false;
    };
    let mut hashes = Vec::new();
    let mut buf = Vec::new();
    for index in 0..chunk_count(entry.size) {
        let (Some(len), Some(offset)) = (
            chunk_len(entry.size, index).and_then(|l| usize::try_from(l).ok()),
            chunk_offset(index),
        ) else {
            return false;
        };
        buf.resize(len, 0);
        if read_exact_at(&f, &mut buf, offset).is_err() {
            return false;
        }
        hashes.push(*blake3::hash(&buf).as_bytes());
    }
    file_hash(hashes.iter()) == *claimed
}

/// Receives one offer over `conn` into `opts.dest`. **No pairing gate:** who
/// may connect is the caller's business (tests and tools); the application
/// goes through [`crate::service::Service`]. The sender must be running
/// [`crate::send::send`].
///
/// # Errors
/// [`HopError`]. After a lost connection the state folder stays, and a later
/// call resumes; after [`HopError::Cancelled`] or [`HopError::PeerCancelled`]
/// it is deleted.
pub async fn receive(
    conn: &quinn::Connection,
    opts: &ReceiveOptions,
    progress: Arc<Progress>,
    cancel: CancelToken,
) -> Result<ReceiveOutcome, HopError> {
    receive_on(conn, None, opts, progress, cancel).await
}

/// The stream a session opened and its first frame, already read: the
/// service looks at it to tell a pairing from a transfer.
pub(crate) struct Opened {
    pub(crate) tx: quinn::SendStream,
    pub(crate) reader: FrameReader,
    pub(crate) kind: u8,
}

/// Like [`receive`], for a session whose first frame the caller has read.
pub(crate) async fn receive_on(
    conn: &quinn::Connection,
    first: Option<Opened>,
    opts: &ReceiveOptions,
    progress: Arc<Progress>,
    cancel: CancelToken,
) -> Result<ReceiveOutcome, HopError> {
    let slots: Arc<Slots> = Arc::default();
    let result = tokio::select! {
        r = receive_inner(conn, first, opts, progress, slots.clone()) => r,
        () = cancel.cancelled() => Err(HopError::Cancelled),
    };
    let dir = slots.dir.lock().ok().and_then(|d| d.clone());
    // Whatever way the session ended, no blocking write of it may still be
    // running when the caller sees the result.
    let shared = slots.shared.lock().ok().and_then(|s| s.clone());
    if let Some(sh) = shared {
        quiesce(&sh).await;
        if matches!(result, Err(HopError::Cancelled | HopError::PeerCancelled)) {
            let sh2 = sh.clone();
            let _ = tokio::task::spawn_blocking(move || sh2.sweep_small_parts()).await;
        }
    }
    match &result {
        Ok(_) => conn.close(CLOSE_DONE.into(), b"done"),
        Err(HopError::Cancelled) => {
            conn.close(CLOSE_CANCELLED.into(), b"cancelled");
            if let Some(d) = dir {
                discard_state(&d);
            }
        }
        Err(HopError::PeerCancelled | HopError::Declined) => {
            if let Some(d) = dir {
                discard_state(&d);
            }
        }
        Err(_) => conn.close(2u32.into(), b"error"),
    }
    result
}

#[allow(clippy::too_many_lines)]
async fn receive_inner(
    conn: &quinn::Connection,
    first: Option<Opened>,
    opts: &ReceiveOptions,
    progress: Arc<Progress>,
    slots: Arc<Slots>,
) -> Result<ReceiveOutcome, HopError> {
    let sender_fp = crate::tls::peer_fingerprint(conn)
        .ok_or_else(|| HopError::Connection("the peer presented no certificate".into()))?;
    let (mut tx, mut reader, kind) = match first {
        Some(o) => (o.tx, o.reader, o.kind),
        None => {
            let (tx, rx) = conn.accept_bi().await?;
            let mut reader = FrameReader::new(rx);
            let h = reader.next().await?.ok_or(Error::Truncated)?;
            (tx, reader, h.kind)
        }
    };

    // Hello, then the manifest pages, hashed as they arrive.
    let Frame::Hello {
        version,
        name,
        fingerprint,
    } = Frame::decode_payload(kind, &reader.buf)?
    else {
        return Err(Error::Invalid("expected hello").into());
    };
    if version != PROTOCOL_VERSION {
        return Err(HopError::Version(version));
    }
    // The hello names the certificate the peer must have presented.
    if fingerprint != sender_fp {
        return Err(Error::Invalid("hello fingerprint").into());
    }
    let sender_name = name.to_owned();
    write_frame(
        &mut tx,
        &Frame::Hello {
            version: PROTOCOL_VERSION,
            name: &opts.name,
            fingerprint: opts.fingerprint,
        },
    )
    .await?;
    let mut builder = ManifestBuilder::new();
    let mut hasher = ManifestHasher::new();
    let manifest = loop {
        let h = reader.next().await?.ok_or(Error::Truncated)?;
        match Frame::decode_payload(h.kind, &reader.buf)? {
            Frame::ManifestPage(entries) => {
                hasher.page(&reader.buf);
                builder.add_page(entries)?;
            }
            Frame::ManifestEnd {
                entries,
                files,
                bytes,
            } => break builder.finish(entries, files, bytes)?,
            Frame::Cancel(_) => return Err(HopError::PeerCancelled),
            _ => return Err(Error::Invalid("expected manifest").into()),
        }
    };
    let total_bytes = manifest.total_bytes();
    let total_files = manifest.file_count() as u64;
    progress.total_bytes.store(total_bytes, Ordering::Relaxed);
    progress.total_files.store(total_files, Ordering::Relaxed);

    // Is this a resumption? The journal is named for the manifest and sender.
    let mut id_hasher = blake3::Hasher::new_derive_key("atlas-hop 2026-12 transfer id v1");
    id_hasher.update(&hasher.finish());
    id_hasher.update(&sender_fp);
    let id = *id_hasher.finalize().as_bytes();
    let state_dir = opts
        .dest
        .join(format!(".hop-{}", hex(id.get(..8).unwrap_or(&[]))));
    if !opts.dest.is_dir() {
        let _ = write_frame(&mut tx, &Frame::Reply(ReplyCode::Busy)).await;
        return Err(HopError::Destination(format!(
            "{} is not a folder",
            opts.dest.display()
        )));
    }
    // One session at a time per transfer: a sender that restarts while the
    // receiver still waits on the dead connection is told to try again, rather
    // than two sessions sharing one journal.
    let lock_path = opts
        .dest
        .join(format!(".hop-{}.lock", hex(id.get(..8).unwrap_or(&[]))));
    let lock = {
        let path = lock_path.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<Option<File>> {
            let f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(path)?;
            match f.try_lock() {
                Ok(()) => Ok(Some(f)),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(e)) => Err(e),
            }
        })
        .await??
    };
    let Some(lock) = lock else {
        write_frame(&mut tx, &Frame::Reply(ReplyCode::Busy)).await?;
        let _ = tx.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), tx.stopped()).await;
        return Err(HopError::Busy);
    };
    let _lock = StateLock {
        _file: lock,
        path: lock_path.clone(),
    };
    if let Ok(mut slot) = slots.dir.lock() {
        *slot = Some(state_dir.clone());
    }
    let recovered = {
        let (sd, m) = (state_dir.clone(), manifest.clone());
        tokio::task::spawn_blocking(move || read_journal(&sd, &m, &id)).await?
    };
    let names_list = match &recovered.journal {
        Some(j) => manifest
            .entries()
            .iter()
            .enumerate()
            .map(|(i, e)| {
                u32::try_from(i)
                    .ok()
                    .and_then(|i| j.names.get(&i))
                    .cloned()
                    .unwrap_or_else(|| e.path.clone())
            })
            .collect(),
        None => names::plan_names(&manifest, opts.policy, &opts.dest),
    };
    let offer = Offer {
        sender_name,
        sender_fingerprint: sender_fp,
        files: total_files,
        dirs: (manifest.entries().len() as u64).saturating_sub(total_files),
        bytes: total_bytes,
        renamed: names::renamed(&manifest, &names_list),
        resumable: recovered.journal.is_some(),
    };
    let consent = opts.consent.clone();
    let reply = tokio::task::spawn_blocking(move || consent(&offer)).await?;
    write_frame(&mut tx, &Frame::Reply(reply)).await?;
    if reply != ReplyCode::Accept {
        // Let the answer reach the sender before the connection goes away.
        let _ = tx.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), tx.stopped()).await;
        return Err(if reply == ReplyCode::Decline {
            HopError::Declined
        } else {
            HopError::Busy
        });
    }

    // Prepare the state folder, the journal and every file's state.
    let manifest_for_blocking = manifest.clone();
    let (sd, dest, verify) = (state_dir.clone(), opts.dest.clone(), opts.verify_finished);
    let names_b = names_list.clone();
    let tag_b = hex(id.get(..8).unwrap_or(&[]));
    let prep = tokio::task::spawn_blocking(move || -> Result<Arc<Shared>, HopError> {
        let manifest = manifest_for_blocking;
        let journal_file = sd.join("journal");
        let (jw, resumed) = if let Some(j) = recovered.journal.as_ref() {
            let f = OpenOptions::new().write(true).open(&journal_file)?;
            // Drop a torn tail, then append after the last good record.
            f.set_len(u64::try_from(j.valid_len).map_err(|_| Error::Invalid("journal"))?)?;
            let mut f = f;
            std::io::Seek::seek(&mut f, std::io::SeekFrom::End(0))?;
            (JournalWriter::append(f), true)
        } else {
            let _ = std::fs::remove_dir_all(&sd);
            std::fs::create_dir_all(&sd)?;
            let f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&journal_file)?;
            let mut w = JournalWriter::create(f, id)?;
            for (i, (e, n)) in manifest.entries().iter().zip(&names_b).enumerate() {
                if e.path != *n {
                    w.push(&Record::Name {
                        entry: u32::try_from(i).map_err(|_| Error::TooMany("entries"))?,
                        path: n.clone(),
                    })?;
                }
            }
            w.flush()?;
            (w, false)
        };
        let files = (0..manifest.file_count())
            .map(|i| {
                let size = u32::try_from(i)
                    .ok()
                    .and_then(|i| manifest.file(i))
                    .map_or(0, |e| e.size);
                Mutex::new(FileState::new(size))
            })
            .collect();
        let shared = Arc::new(Shared {
            manifest,
            names: names_b,
            dest,
            state_dir: sd,
            files,
            journal: Mutex::new(jw),
            since_sync: AtomicU64::new(0),
            remaining: AtomicU64::new(0),
            done: Notify::new(),
            progress: progress.clone(),
            sem: Arc::new(Semaphore::new(IN_FLIGHT_CHUNKS)),
            made_dirs: Mutex::new(HashSet::new()),
            tag: tag_b,
        });
        // Folders first, so empty ones exist.
        for (i, e) in shared.manifest.entries().iter().enumerate() {
            if e.kind == EntryKind::Dir
                && let Some(n) = shared.names.get(i)
            {
                std::fs::create_dir_all(join_rel(&shared.dest, n))?;
            }
        }
        if resumed && let Some(j) = recovered.journal.as_ref() {
            for (&file, hash) in &j.complete {
                // A one-chunk file is not synced before its record is written
                // (50,000 syncs would cost more than the files), so its bytes
                // are checked by hash; larger files were synced first.
                let small = shared
                    .manifest
                    .file(file)
                    .is_some_and(|e| chunk_count(e.size) <= 1);
                if finished_file_ok(&shared, file, hash, verify || small) {
                    if let Ok(mut st) = shared.state(file) {
                        st.finished = true;
                        let size = st.size;
                        shared.progress.add_bytes(size);
                    }
                    shared.progress.add_file();
                } else {
                    shared.journal(&Record::Reset { file })?;
                }
            }
            for (&file, claims) in &j.chunks {
                if j.complete.contains_key(&file) {
                    continue;
                }
                recheck_part(&shared, file, claims);
            }
        }
        let open = shared
            .files
            .iter()
            .filter(|f| f.lock().is_ok_and(|s| !s.finished))
            .count() as u64;
        shared.remaining.store(open, Ordering::SeqCst);
        Ok(shared)
    })
    .await??;
    let shared = prep;
    if let Ok(mut slot) = slots.shared.lock() {
        *slot = Some(shared.clone());
    }

    // Tell the sender what is already here.
    let mut resumed_bytes = 0u64;
    let mut entries: Vec<ResumeEntry> = Vec::new();
    let mut budget = 0usize;
    let mut frames: Vec<Vec<ResumeEntry>> = Vec::new();
    for (i, slot) in shared.files.iter().enumerate() {
        let Ok(file) = u32::try_from(i) else { break };
        let Ok(st) = slot.lock() else { continue };
        let held = if st.finished {
            resumed_bytes = resumed_bytes.saturating_add(st.size);
            Some((Held::Complete, 5usize))
        } else if st.received > 0 {
            let mut ranges: Vec<(u64, u64)> = Vec::new();
            let mut run: Option<(u64, u64)> = None;
            for (idx, have) in st.have.iter().enumerate() {
                let idx = idx as u64;
                match (*have, run.as_mut()) {
                    (true, Some(r)) => r.1 = r.1.saturating_add(1),
                    (true, None) => run = Some((idx, 1)),
                    (false, _) => {
                        if let Some(r) = run.take() {
                            ranges.push(r);
                        }
                    }
                }
                if ranges.len() >= MAX_RESUME_RANGES {
                    break;
                }
            }
            if let Some(r) = run
                && ranges.len() < MAX_RESUME_RANGES
            {
                ranges.push(r);
            }
            for &(s, l) in &ranges {
                for c in s..s.saturating_add(l) {
                    resumed_bytes =
                        resumed_bytes.saturating_add(u64::from(chunk_len(st.size, c).unwrap_or(0)));
                }
            }
            let cost = ranges.len().saturating_mul(16).saturating_add(9);
            (!ranges.is_empty()).then_some((Held::Ranges(ranges), cost))
        } else {
            None
        };
        if let Some((held, cost)) = held {
            if budget.saturating_add(cost) > 512 * 1024 || entries.len() >= MAX_RESUME_ENTRIES {
                frames.push(std::mem::take(&mut entries));
                budget = 0;
            }
            budget = budget.saturating_add(cost);
            entries.push(ResumeEntry { file, held });
        }
    }
    frames.push(entries);
    let count = frames.len();
    for (n, entries) in frames.into_iter().enumerate() {
        write_frame(
            &mut tx,
            &Frame::Resume {
                last: n.saturating_add(1) == count,
                entries,
            },
        )
        .await?;
    }

    // Run: control frames, chunk streams, and the first error from either.
    let (err_tx, mut err_rx) = mpsc::unbounded_channel::<HopError>();
    let mut tasks: JoinSet<Result<(), HopError>> = JoinSet::new();
    {
        let (shared, err_tx, conn) = (shared.clone(), err_tx.clone(), conn.clone());
        tasks.spawn(async move {
            loop {
                let Some(h) = reader.next().await? else {
                    return Err(crate::session::stream_ended(&conn).await);
                };
                match Frame::decode_payload(h.kind, &reader.buf)? {
                    Frame::FileDone { file, hash } => {
                        // Finishing a file (hash, rename) runs beside the next
                        // frames, not before them.
                        let permit = shared
                            .sem
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| HopError::Connection("closed".into()))?;
                        run_blocking(&shared, &err_tx, permit, move |s| s.file_done(file, hash));
                    }
                    Frame::Cancel(_) => return Err(HopError::PeerCancelled),
                    _ => return Err(Error::Invalid("unexpected frame").into()),
                }
            }
        });
    }
    {
        let (shared, conn, err_tx) = (shared.clone(), conn.clone(), err_tx.clone());
        tasks.spawn(async move {
            // The stream readers belong to this task: aborting it stops them.
            let mut streams: JoinSet<Result<(), HopError>> = JoinSet::new();
            loop {
                tokio::select! {
                    stream = conn.accept_uni() => {
                        let (shared, err_tx) = (shared.clone(), err_tx.clone());
                        streams.spawn(read_chunks(shared, stream?, err_tx));
                    }
                    Some(done) = streams.join_next() => done??,
                }
            }
        });
    }
    drop(err_tx);
    let mut failure = None;
    if shared.remaining.load(Ordering::SeqCst) > 0 {
        loop {
            tokio::select! {
                () = shared.done.notified() => break,
                Some(e) = err_rx.recv() => { failure = Some(e); break; }
                joined = tasks.join_next() => match joined {
                    Some(Ok(Err(e))) => { failure = Some(e); break; }
                    Some(Err(e)) => { failure = Some(e.into()); break; }
                    _ => {}
                },
            }
            if shared.remaining.load(Ordering::SeqCst) == 0 {
                break;
            }
        }
    }
    // Stop the readers, then wait until no blocking write is still running:
    // nothing of this session may touch the state folder after we return.
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    quiesce(&shared).await;
    if let Some(e) = failure {
        if let Ok(mut j) = shared.journal.lock() {
            let _ = j.sync();
        }
        return Err(e);
    }
    if let Ok(mut j) = shared.journal.lock() {
        let _ = j.sync();
    }
    write_frame(
        &mut tx,
        &Frame::Finished {
            files: total_files,
            bytes: total_bytes,
        },
    )
    .await?;
    tx.finish()
        .map_err(|e| HopError::Connection(e.to_string()))?;
    // Let the sender read the confirmation before the connection closes.
    let _ = tokio::time::timeout(Duration::from_secs(5), tx.stopped()).await;
    discard_state(&state_dir);
    Ok(ReceiveOutcome {
        files: total_files,
        bytes: total_bytes,
        renamed: names::renamed(&shared.manifest, &shared.names),
        resumed_bytes,
    })
}

/// Reads chunk frames from one unidirectional stream until it ends. The next
/// frame is read while the previous chunk is hashed and written; the permit
/// count bounds how many are in flight over all streams.
async fn read_chunks(
    shared: Arc<Shared>,
    stream: quinn::RecvStream,
    err_tx: mpsc::UnboundedSender<HopError>,
) -> Result<(), HopError> {
    let mut reader = FrameReader::new(stream);
    loop {
        // Wait for room before reading the next chunk off the stream.
        let permit = shared
            .sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| HopError::Connection("closed".into()))?;
        let Some(h) = reader.next().await? else {
            return Ok(());
        };
        let buf = std::mem::take(&mut reader.buf);
        let (file, index, data_range, hash) = match Frame::decode_payload(h.kind, &buf)? {
            Frame::Chunk {
                file,
                index,
                data,
                hash,
            } => {
                shared.manifest.check_chunk(file, index, data.len())?;
                let end = CHUNK_HEAD.checked_add(data.len()).ok_or(Error::Truncated)?;
                (file, index, CHUNK_HEAD..end, hash)
            }
            _ => return Err(Error::Invalid("expected chunk").into()),
        };
        run_blocking(&shared, &err_tx, permit, move |s| {
            let data = buf.get(data_range).ok_or(Error::Truncated)?;
            s.store_chunk(file, index, data, hash)
        });
    }
}

/// Bytes before the data in a chunk frame payload: file number and index.
const CHUNK_HEAD: usize = 12;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_modification_times_do_not_panic() {
        for ms in [i64::MAX, i64::MIN, 0, -1, 1 << 62] {
            let _ = time_from_ms(ms);
        }
        assert_eq!(time_from_ms(i64::MIN), UNIX_EPOCH);
        assert_eq!(time_from_ms(1500), UNIX_EPOCH + Duration::from_millis(1500));
    }
}
