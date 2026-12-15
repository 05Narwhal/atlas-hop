// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The resume journal: one append-only file per transfer on the receiving
//! side. After a crash, a power cut or a dropped connection the receiver reads
//! it to learn which files are finished and which chunks of the others it
//! already holds.
//!
//! The journal is hostile input. A crash tears its tail and anything can edit
//! it, so [`Journal::parse`] never panics, never trusts a length or an index,
//! and stops quietly at the first record whose check does not match (a torn
//! tail is normal, not an error). Even what it accepts is only a *claim*: the
//! receiver re-hashes each claimed chunk from the part file before relying on
//! it (see `DESIGN.md`).
//!
//! Record: `kind u8 | len u16 | payload | check 8`, where `check` is the first
//! eight bytes of the BLAKE3 hash of everything before it in the record.

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;

use crate::error::Error;
use crate::frame::{Cursor, HASH_LEN};
use crate::manifest::Manifest;
use crate::path;

/// First four bytes of the header record's payload.
pub const MAGIC: [u8; 4] = *b"HOPJ";
/// Journal format version.
pub const VERSION: u16 = 1;
/// The most journal bytes read. A longer journal is treated as torn at this
/// point: resume then knows less, which only costs a resend.
pub const MAX_JOURNAL_BYTES: usize = 64 * 1024 * 1024;

const HEADER: u8 = 1;
const CHUNK: u8 = 2;
const COMPLETE: u8 = 3;
const NAME: u8 = 4;
const RESET: u8 = 5;

const CHECK_LEN: usize = 8;

/// One thing the journal records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// First record: which manifest this journal belongs to.
    Header {
        /// BLAKE3 over the manifest's page payloads (see
        /// [`crate::manifest::ManifestHasher`]).
        manifest_hash: [u8; HASH_LEN],
    },
    /// A chunk was received, verified and written.
    Chunk {
        /// File number, as on the wire.
        file: u32,
        /// Chunk index within the file.
        index: u64,
        /// The receiver's own BLAKE3 hash of the chunk.
        hash: [u8; HASH_LEN],
    },
    /// A file is finished and renamed into place.
    Complete {
        /// File number.
        file: u32,
        /// The file hash that was verified.
        hash: [u8; HASH_LEN],
    },
    /// The receiver stores entry `entry` under `path` instead of its manifest
    /// path (a name the disk cannot hold, or a name already taken).
    Name {
        /// Index into the manifest's entries.
        entry: u32,
        /// The relative path used instead.
        path: String,
    },
    /// Forget the chunks of a file (its verification failed).
    Reset {
        /// File number.
        file: u32,
    },
}

impl Record {
    /// Appends the record, with its check, to `out`.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the payload would not fit the length field.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let start = out.len();
        let mut body = Vec::new();
        let kind = match self {
            Self::Header { manifest_hash } => {
                body.extend_from_slice(&MAGIC);
                body.extend_from_slice(&VERSION.to_le_bytes());
                body.extend_from_slice(manifest_hash);
                HEADER
            }
            Self::Chunk { file, index, hash } => {
                body.extend_from_slice(&file.to_le_bytes());
                body.extend_from_slice(&index.to_le_bytes());
                body.extend_from_slice(hash);
                CHUNK
            }
            Self::Complete { file, hash } => {
                body.extend_from_slice(&file.to_le_bytes());
                body.extend_from_slice(hash);
                COMPLETE
            }
            Self::Name { entry, path } => {
                body.extend_from_slice(&entry.to_le_bytes());
                body.extend_from_slice(path.as_bytes());
                NAME
            }
            Self::Reset { file } => {
                body.extend_from_slice(&file.to_le_bytes());
                RESET
            }
        };
        let len = u16::try_from(body.len()).map_err(|_| Error::Invalid("journal record"))?;
        out.push(kind);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&body);
        let sum = blake3::hash(out.get(start..).unwrap_or(&[]));
        out.extend_from_slice(sum.as_bytes().get(..CHECK_LEN).unwrap_or(&[]));
        Ok(())
    }
}

/// What a journal says, checked against the manifest it should belong to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Journal {
    /// The manifest hash in the header.
    pub manifest_hash: [u8; HASH_LEN],
    /// Per file number, the chunks claimed: index to hash. A later record for
    /// the same chunk wins.
    pub chunks: HashMap<u32, HashMap<u64, [u8; HASH_LEN]>>,
    /// Files claimed finished, with the verified file hash.
    pub complete: HashMap<u32, [u8; HASH_LEN]>,
    /// Entries stored under another name.
    pub names: HashMap<u32, String>,
    /// Bytes of the input that were valid records (the rest was a torn tail).
    pub valid_len: usize,
}

impl Journal {
    /// Parses a journal. `manifest` bounds every file number, chunk index and
    /// entry index, so nothing the journal says can point outside it.
    ///
    /// # Errors
    /// Only when the *header* is missing or wrong (nothing to resume from);
    /// a bad record after it ends the journal there without an error.
    pub fn parse(bytes: &[u8], manifest: &Manifest) -> Result<Self, Error> {
        let bytes = bytes
            .get(..bytes.len().min(MAX_JOURNAL_BYTES))
            .unwrap_or(&[]);
        let mut at = 0usize;
        let (first, used) = read_record(bytes, at).ok_or(Error::Invalid("journal header"))?;
        let Record::Header { manifest_hash } = first else {
            return Err(Error::Invalid("journal header"));
        };
        at = used;
        let mut j = Self {
            manifest_hash,
            ..Self::default()
        };
        let entries = u32::try_from(manifest.entries().len()).unwrap_or(u32::MAX);
        while let Some((rec, used)) = read_record(bytes, at) {
            let ok = match rec {
                Record::Header { .. } => false,
                Record::Chunk { file, index, hash } => {
                    let fits = manifest
                        .file(file)
                        .is_some_and(|e| index < crate::chunk_count(e.size));
                    if fits {
                        j.chunks.entry(file).or_default().insert(index, hash);
                    }
                    fits
                }
                Record::Complete { file, hash } => {
                    let fits = manifest.file(file).is_some();
                    if fits {
                        j.complete.insert(file, hash);
                    }
                    fits
                }
                Record::Name { entry, path } => {
                    let fits = entry < entries && path::validate(&path).is_ok();
                    if fits {
                        j.names.insert(entry, path);
                    }
                    fits
                }
                Record::Reset { file } => {
                    let fits = manifest.file(file).is_some();
                    if fits {
                        j.chunks.remove(&file);
                        j.complete.remove(&file);
                    }
                    fits
                }
            };
            if !ok {
                break;
            }
            at = used;
        }
        j.valid_len = at;
        Ok(j)
    }
}

/// Reads one record at `at`; `None` for anything torn, corrupt or unknown.
fn read_record(bytes: &[u8], at: usize) -> Option<(Record, usize)> {
    let rest = bytes.get(at..)?;
    let mut c = Cursor::new(rest);
    let kind = c.u8().ok()?;
    let len = usize::from(c.u16().ok()?);
    let body = c.take(len).ok()?;
    let check = c.take(CHECK_LEN).ok()?;
    let used = 3usize.checked_add(len)?.checked_add(CHECK_LEN)?;
    let sum = blake3::hash(rest.get(..used.checked_sub(CHECK_LEN)?)?);
    if sum.as_bytes().get(..CHECK_LEN)? != check {
        return None;
    }
    let mut p = Cursor::new(body);
    let rec = match kind {
        HEADER => {
            if p.take(4).ok()? != MAGIC || p.u16().ok()? != VERSION {
                return None;
            }
            Record::Header {
                manifest_hash: p.hash().ok()?,
            }
        }
        CHUNK => Record::Chunk {
            file: p.u32().ok()?,
            index: p.u64().ok()?,
            hash: p.hash().ok()?,
        },
        COMPLETE => Record::Complete {
            file: p.u32().ok()?,
            hash: p.hash().ok()?,
        },
        NAME => {
            let entry = p.u32().ok()?;
            let text = std::str::from_utf8(p.rest()).ok()?;
            Record::Name {
                entry,
                path: text.to_owned(),
            }
        }
        RESET => Record::Reset {
            file: p.u32().ok()?,
        },
        _ => return None,
    };
    if kind != NAME && !p.is_empty() {
        return None;
    }
    Some((rec, used.min(rest.len()).checked_add(at)?))
}

/// Appends records to the journal file, buffered: a crash may lose the tail,
/// and the parser and the re-hash on resume are built for that.
#[derive(Debug)]
pub struct JournalWriter {
    file: File,
    buf: Vec<u8>,
    last_flush: std::time::Instant,
}

impl JournalWriter {
    /// Buffered bytes that trigger a write.
    const FLUSH_AT: usize = 64 * 1024;
    /// Longest a buffered record waits for the next record to push it out.
    const MAX_AGE: std::time::Duration = std::time::Duration::from_millis(100);

    /// Starts a new journal in `file` (which must be empty) with its header.
    ///
    /// # Errors
    /// An I/O error from writing the header.
    pub fn create(file: File, manifest_hash: [u8; HASH_LEN]) -> std::io::Result<Self> {
        let mut w = Self::append(file);
        w.push(&Record::Header { manifest_hash })?;
        w.flush()?;
        Ok(w)
    }

    /// Continues a journal already holding a valid prefix.
    #[must_use]
    pub fn append(file: File) -> Self {
        Self {
            file,
            buf: Vec::with_capacity(Self::FLUSH_AT.saturating_add(1024)),
            last_flush: std::time::Instant::now(),
        }
    }

    /// Buffers one record; writes when the buffer is large.
    ///
    /// # Errors
    /// An I/O error from the write, or an unencodable record.
    pub fn push(&mut self, rec: &Record) -> std::io::Result<()> {
        rec.encode(&mut self.buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        // Written out when it is large or has waited a tenth of a second, so a
        // killed process loses at most that much of the record.
        if self.buf.len() >= Self::FLUSH_AT || self.last_flush.elapsed() >= Self::MAX_AGE {
            self.flush()?;
        }
        Ok(())
    }

    /// Buffers one record and writes the buffer now (one small write: used
    /// for chunk records, each of which stands for megabytes of data).
    ///
    /// # Errors
    /// As [`JournalWriter::push`].
    pub fn push_now(&mut self, rec: &Record) -> std::io::Result<()> {
        self.push(rec)?;
        self.flush()
    }

    /// Writes the buffer to the file.
    ///
    /// # Errors
    /// An I/O error from the write.
    pub fn flush(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            self.file.write_all(&self.buf)?;
            self.buf.clear();
        }
        self.last_flush = std::time::Instant::now();
        Ok(())
    }

    /// Flushes and asks the OS to put the journal on disk.
    ///
    /// # Errors
    /// An I/O error from the write or the sync.
    pub fn sync(&mut self) -> std::io::Result<()> {
        self.flush()?;
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Entry, ManifestBuilder};

    fn manifest() -> Manifest {
        let mut b = ManifestBuilder::new();
        b.add_page(vec![
            Entry::dir("d"),
            Entry::file("d/big", 10_000_000, 1),
            Entry::file("small", 5, 2),
        ])
        .unwrap();
        b.finish(3, 2, 10_000_005).unwrap()
    }

    fn journal(recs: &[Record]) -> Vec<u8> {
        let mut out = Vec::new();
        for r in recs {
            r.encode(&mut out).unwrap();
        }
        out
    }

    fn header() -> Record {
        Record::Header {
            manifest_hash: [9; 32],
        }
    }

    #[test]
    fn records_round_trip_and_later_ones_win() {
        let m = manifest();
        let bytes = journal(&[
            header(),
            Record::Chunk {
                file: 0,
                index: 1,
                hash: [1; 32],
            },
            Record::Chunk {
                file: 0,
                index: 1,
                hash: [2; 32],
            },
            Record::Complete {
                file: 1,
                hash: [3; 32],
            },
            Record::Name {
                entry: 0,
                path: "d (2)".into(),
            },
        ]);
        let j = Journal::parse(&bytes, &m).unwrap();
        assert_eq!(j.manifest_hash, [9; 32]);
        assert_eq!(j.chunks[&0][&1], [2; 32]);
        assert_eq!(j.complete[&1], [3; 32]);
        assert_eq!(j.names[&0], "d (2)");
        assert_eq!(j.valid_len, bytes.len());
    }

    #[test]
    fn torn_and_flipped_tails_stop_the_journal_without_an_error() {
        let m = manifest();
        let chunk = |i| Record::Chunk {
            file: 0,
            index: i,
            hash: [i as u8; 32],
        };
        let bytes = journal(&[header(), chunk(0), chunk(1), chunk(2)]);
        let whole = Journal::parse(&bytes, &m).unwrap();
        assert_eq!(whole.chunks[&0].len(), 3);
        // Cut anywhere inside the last record: two chunks survive.
        for cut in 1..40 {
            let j = Journal::parse(&bytes[..bytes.len() - cut], &m).unwrap();
            assert!(j.chunks[&0].len() <= 2, "cut {cut}");
        }
        // Flip one byte in the middle record: only the first survives.
        let rec_len = journal(&[chunk(0)]).len();
        let mut bad = bytes.clone();
        let at = journal(&[header()]).len() + rec_len + 5;
        bad[at] ^= 0x40;
        let j = Journal::parse(&bad, &m).unwrap();
        assert_eq!(j.chunks[&0].len(), 1);
    }

    #[test]
    fn claims_outside_the_manifest_end_the_journal() {
        let m = manifest();
        // File 9 does not exist; chunk 3 of a 3-chunk file does not exist.
        for rec in [
            Record::Chunk {
                file: 9,
                index: 0,
                hash: [0; 32],
            },
            Record::Chunk {
                file: 0,
                index: 3,
                hash: [0; 32],
            },
            Record::Name {
                entry: 3,
                path: "x".into(),
            },
            Record::Name {
                entry: 0,
                path: "../x".into(),
            },
        ] {
            let mut bytes = journal(&[header()]);
            rec.encode(&mut bytes).unwrap();
            Record::Complete {
                file: 0,
                hash: [1; 32],
            }
            .encode(&mut bytes)
            .unwrap();
            let j = Journal::parse(&bytes, &m).unwrap();
            assert!(j.complete.is_empty() && j.chunks.is_empty() && j.names.is_empty());
        }
    }

    #[test]
    fn a_missing_or_foreign_header_is_an_error() {
        let m = manifest();
        assert!(Journal::parse(&[], &m).is_err());
        let no_header = journal(&[Record::Reset { file: 0 }]);
        assert!(Journal::parse(&no_header, &m).is_err());
        let mut bad_magic = journal(&[header()]);
        bad_magic[3] = b'X';
        assert!(Journal::parse(&bad_magic, &m).is_err());
    }

    #[test]
    fn reset_forgets_a_file() {
        let m = manifest();
        let bytes = journal(&[
            header(),
            Record::Chunk {
                file: 0,
                index: 0,
                hash: [1; 32],
            },
            Record::Reset { file: 0 },
        ]);
        let j = Journal::parse(&bytes, &m).unwrap();
        assert!(j.chunks.is_empty());
    }
}
