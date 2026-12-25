// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The transfer manifest: the list of directories and files a sender offers.
//!
//! It travels as a sequence of page frames (so 50,000 files do not need a
//! 50,000-entry frame) and an end frame with the totals. [`ManifestBuilder`]
//! assembles the pages on the receiving side and refuses anything unsafe: bad
//! paths, duplicates, a file that is also a folder, sizes that overflow, totals
//! that do not add up and too many entries. Chunk hashes are *not* in the manifest:
//! they travel with the chunks, so a sender starts sending at once.

use std::collections::HashMap;

use atlas_casefold::fold_str;

use crate::error::Error;
use crate::frame::Cursor;
use crate::path::{self, NameIssue, TargetPolicy};

/// Most payload bytes in one page frame.
pub const MAX_PAGE_BYTES: u32 = 1024 * 1024;
/// Most entries in one page.
pub const MAX_PAGE_ENTRIES: usize = 8192;
/// Most entries (files and directories) in a manifest.
pub const MAX_ENTRIES: usize = 4 * 1024 * 1024;
/// Most bytes of path text the receiver keeps for one manifest, counting the
/// directory prefixes it tracks. Bounds memory against a hostile peer.
pub const MAX_PATH_MEMORY: usize = 256 * 1024 * 1024;

/// A file or a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A file with a size and chunks.
    File,
    /// A directory (an empty one is only sent as an entry).
    Dir,
}

/// One entry of the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Relative `/`-separated path, valid under [`path::validate`].
    pub path: String,
    /// File or directory.
    pub kind: EntryKind,
    /// File size in bytes; zero for a directory.
    pub size: u64,
    /// Modification time, milliseconds since the Unix epoch.
    pub mtime_ms: i64,
}

impl Entry {
    /// A file entry.
    #[must_use]
    pub fn file(path: &str, size: u64, mtime_ms: i64) -> Self {
        Self {
            path: path.to_owned(),
            kind: EntryKind::File,
            size,
            mtime_ms,
        }
    }

    /// A directory entry.
    #[must_use]
    pub fn dir(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: EntryKind::Dir,
            size: 0,
            mtime_ms: 0,
        }
    }
}

/// Appends one page payload (not the frame header) to `out`.
///
/// # Errors
/// [`Error::TooMany`] or [`Error::BadPath`] when an entry breaks the limits.
pub fn encode_page(entries: &[Entry], out: &mut Vec<u8>) -> Result<(), Error> {
    if entries.len() > MAX_PAGE_ENTRIES {
        return Err(Error::TooMany("entries in a page"));
    }
    let count = u32::try_from(entries.len()).map_err(|_| Error::TooMany("entries in a page"))?;
    out.extend_from_slice(&count.to_le_bytes());
    for e in entries {
        path::validate(&e.path)?;
        let len = u16::try_from(e.path.len()).map_err(|_| Error::Invalid("path length"))?;
        out.push(match e.kind {
            EntryKind::File => 0,
            EntryKind::Dir => 1,
        });
        out.extend_from_slice(&e.size.to_le_bytes());
        out.extend_from_slice(&e.mtime_ms.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(e.path.as_bytes());
    }
    Ok(())
}

/// Parses a page payload, validating every path.
///
/// # Errors
/// Any malformed field; [`Error::BadPath`] for an unsafe path.
pub fn decode_page(payload: &[u8]) -> Result<Vec<Entry>, Error> {
    let mut c = Cursor::new(payload);
    let count = usize::try_from(c.u32()?).map_err(|_| Error::TooMany("entries in a page"))?;
    if count > MAX_PAGE_ENTRIES {
        return Err(Error::TooMany("entries in a page"));
    }
    // Never reserve from the claimed count alone: the payload bounds it.
    let mut entries = Vec::with_capacity(count.min(payload.len() / MIN_ENTRY_BYTES));
    for _ in 0..count {
        let kind = match c.u8()? {
            0 => EntryKind::File,
            1 => EntryKind::Dir,
            _ => return Err(Error::Invalid("entry kind")),
        };
        let size = c.u64()?;
        let mtime_ms = c.i64()?;
        let len = usize::from(c.u16()?);
        if len > path::MAX_PATH_BYTES {
            return Err(path::PathError::TooLong.into());
        }
        let path = std::str::from_utf8(c.take(len)?).map_err(|_| Error::Invalid("path text"))?;
        path::validate(path)?;
        if kind == EntryKind::Dir && size != 0 {
            return Err(Error::Invalid("directory size"));
        }
        entries.push(Entry {
            path: path.to_owned(),
            kind,
            size,
            mtime_ms,
        });
    }
    if !c.is_empty() {
        return Err(Error::Invalid("trailing bytes"));
    }
    Ok(entries)
}

/// Bytes of an entry with a one-byte path: kind, size, mtime, length, path.
const MIN_ENTRY_BYTES: usize = 1 + 8 + 8 + 2 + 1;

/// Hashes the manifest as it goes by on the wire: the raw payload of every
/// page (the end totals are checked separately, against the pages). Both sides compute it from the same bytes, and the
/// receiver names its journal after it, so a transfer resumes only against
/// the identical manifest (same names, sizes and times).
#[derive(Debug, Clone)]
pub struct ManifestHasher(blake3::Hasher);

impl Default for ManifestHasher {
    fn default() -> Self {
        Self(blake3::Hasher::new_derive_key(
            "atlas-hop 2026-12 manifest hash v1",
        ))
    }
}

impl ManifestHasher {
    /// A fresh hasher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the payload of one manifest page frame.
    pub fn page(&mut self, payload: &[u8]) {
        self.0.update(&(payload.len() as u64).to_le_bytes());
        self.0.update(payload);
    }

    /// The hash over the pages added so far.
    #[must_use]
    pub fn finish(&self) -> [u8; crate::frame::HASH_LEN] {
        *self.0.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, Copy)]
enum Seen {
    File,
    /// A directory; `explicit` is true once an entry named it.
    Dir {
        explicit: bool,
    },
}

/// Assembles pages into a [`Manifest`], checking each one as it arrives. After
/// an error the builder is spent: drop it and refuse the transfer.
#[derive(Debug, Default)]
pub struct ManifestBuilder {
    entries: Vec<Entry>,
    seen: HashMap<String, Seen>,
    files: u64,
    bytes: u64,
    path_memory: usize,
}

impl ManifestBuilder {
    /// An empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one page.
    ///
    /// # Errors
    /// [`Error::DuplicatePath`], [`Error::ParentIsFile`], [`Error::SizeOverflow`],
    /// [`Error::TooMany`] or [`Error::BadPath`].
    pub fn add_page(&mut self, page: Vec<Entry>) -> Result<(), Error> {
        for entry in page {
            self.add(entry)?;
        }
        Ok(())
    }

    fn add(&mut self, entry: Entry) -> Result<(), Error> {
        path::validate(&entry.path)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(Error::TooMany("entries"));
        }
        if entry.kind == EntryKind::Dir && entry.size != 0 {
            return Err(Error::Invalid("directory size"));
        }
        self.charge(entry.path.len())?;
        // Every proper prefix is a directory; a file there is a conflict.
        for (at, _) in entry.path.match_indices('/') {
            let Some(prefix) = entry.path.get(..at) else {
                continue;
            };
            match self.seen.get(prefix) {
                Some(Seen::File) => return Err(Error::ParentIsFile),
                Some(Seen::Dir { .. }) => {}
                None => {
                    self.charge(prefix.len())?;
                    self.seen
                        .insert(prefix.to_owned(), Seen::Dir { explicit: false });
                }
            }
        }
        match (self.seen.get_mut(&entry.path), entry.kind) {
            (None, kind) => {
                let state = match kind {
                    EntryKind::File => Seen::File,
                    EntryKind::Dir => Seen::Dir { explicit: true },
                };
                self.charge(entry.path.len())?;
                self.seen.insert(entry.path.clone(), state);
            }
            (Some(Seen::Dir { explicit }), EntryKind::Dir) if !*explicit => *explicit = true,
            (Some(Seen::Dir { explicit: false }), EntryKind::File) => {
                return Err(Error::ParentIsFile);
            }
            (Some(_), _) => return Err(Error::DuplicatePath),
        }
        if entry.kind == EntryKind::File {
            self.files = self.files.checked_add(1).ok_or(Error::SizeOverflow)?;
            self.bytes = self
                .bytes
                .checked_add(entry.size)
                .ok_or(Error::SizeOverflow)?;
        }
        self.entries.push(entry);
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.path_memory = self
            .path_memory
            .checked_add(bytes)
            .filter(|&m| m <= MAX_PATH_MEMORY)
            .ok_or(Error::TooMany("path bytes"))?;
        Ok(())
    }

    /// Closes the manifest against the totals of the end frame.
    ///
    /// # Errors
    /// [`Error::TotalsMismatch`] when the pages do not add up to the totals.
    pub fn finish(self, entries: u64, files: u64, bytes: u64) -> Result<Manifest, Error> {
        let count = u64::try_from(self.entries.len()).map_err(|_| Error::SizeOverflow)?;
        if count != entries || self.files != files || self.bytes != bytes {
            return Err(Error::TotalsMismatch);
        }
        let file_index = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == EntryKind::File)
            .map(|(i, _)| i)
            .collect();
        Ok(Manifest {
            entries: self.entries,
            file_index,
            bytes: self.bytes,
        })
    }
}

/// A complete, validated manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    entries: Vec<Entry>,
    /// Position in `entries` of each file, in order: the "file number" of
    /// the chunk and file-done frames.
    file_index: Vec<usize>,
    bytes: u64,
}

/// A name the chosen receiver cannot store as sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetConflict {
    /// A component the filesystem cannot hold (skip the entry, or rename it).
    Unrepresentable {
        /// Index into [`Manifest::entries`].
        entry: usize,
        /// Why.
        issue: NameIssue,
    },
    /// Folds to the same name as an earlier entry (or a parent of one).
    Collides {
        /// Index of the later entry.
        entry: usize,
        /// Index of the entry that has the name first.
        with: usize,
    },
}

impl Manifest {
    /// All entries, in the order sent.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Sum of the file sizes.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.bytes
    }

    /// Number of files.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.file_index.len()
    }

    /// Position in [`Manifest::entries`] of file number `n`.
    pub(crate) fn file_entry_index(&self, n: usize) -> Option<usize> {
        self.file_index.get(n).copied()
    }

    /// The file with the number used on the wire.
    #[must_use]
    pub fn file(&self, number: u32) -> Option<&Entry> {
        let at = *self.file_index.get(usize::try_from(number).ok()?)?;
        self.entries.get(at)
    }

    /// Checks that a chunk frame names a real chunk and carries exactly the
    /// bytes that chunk should have.
    ///
    /// # Errors
    /// [`Error::NoSuchChunk`] for an unknown file or chunk, [`Error::Invalid`]
    /// for the wrong length.
    pub fn check_chunk(&self, file: u32, index: u64, data_len: usize) -> Result<(), Error> {
        let entry = self.file(file).ok_or(Error::NoSuchChunk)?;
        let want = crate::chunk_len(entry.size, index).ok_or(Error::NoSuchChunk)?;
        if usize::try_from(want).ok() == Some(data_len) {
            Ok(())
        } else {
            Err(Error::Invalid("chunk length"))
        }
    }

    /// What this receiver cannot store as sent. Not an error: a Linux sender
    /// may have `CON` or both `a` and `A`. The caller skips or renames.
    #[must_use]
    pub fn check_target(&self, policy: TargetPolicy) -> Vec<TargetConflict> {
        let mut out = Vec::new();
        // Folded path -> (index of the entry that introduced it, original
        // spelling, is a file).
        let mut folded: HashMap<String, (usize, &str, bool)> = HashMap::new();
        for (i, entry) in self.entries.iter().enumerate() {
            if let Some(issue) = entry
                .path
                .split('/')
                .find_map(|c| path::name_issue(c, policy))
            {
                out.push(TargetConflict::Unrepresentable { entry: i, issue });
                continue;
            }
            if !policy.fold_names {
                continue;
            }
            let is_file = entry.kind == EntryKind::File;
            let mut clash = None;
            let mut check = |text: &'_ str, original: &'_ str, file: bool| {
                let key = fold_str(text);
                match folded.get(&key) {
                    Some(&(with, first, first_is_file))
                        if first != original && (file || first_is_file) =>
                    {
                        clash.get_or_insert(with);
                    }
                    Some(_) => {}
                    None => {}
                }
                key
            };
            // Parents first, as directories; then the entry itself.
            let mut new_keys = Vec::new();
            for (at, _) in entry.path.match_indices('/') {
                if let Some(prefix) = entry.path.get(..at) {
                    new_keys.push((check(prefix, prefix, false), prefix, false));
                }
            }
            new_keys.push((
                check(&entry.path, &entry.path, is_file),
                &entry.path,
                is_file,
            ));
            if let Some(with) = clash {
                out.push(TargetConflict::Collides { entry: i, with });
                continue;
            }
            for (key, original, file) in new_keys {
                folded.entry(key).or_insert((i, original, file));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(entries: Vec<Entry>) -> Result<Manifest, Error> {
        let files = entries.iter().filter(|e| e.kind == EntryKind::File).count() as u64;
        let bytes = entries.iter().fold(0u64, |a, e| a.wrapping_add(e.size));
        let n = entries.len() as u64;
        let mut b = ManifestBuilder::new();
        b.add_page(entries)?;
        b.finish(n, files, bytes)
    }

    #[test]
    fn pages_round_trip_and_totals_check() {
        let entries = vec![
            Entry::dir("a"),
            Entry::file("a/x.bin", 9_000_000, 5),
            Entry::file("top.txt", 0, -1),
            Entry::file("deep/er/file", 1, 0),
        ];
        let mut buf = Vec::new();
        encode_page(&entries, &mut buf).unwrap();
        assert_eq!(decode_page(&buf).unwrap(), entries);
        let m = build(entries).unwrap();
        assert_eq!(m.total_bytes(), 9_000_001);
        assert_eq!(m.file_count(), 3);
        assert_eq!(m.file(0).unwrap().path, "a/x.bin");
        assert!(m.file(3).is_none());
        // Chunk checks: 9,000,000 bytes is 3 chunks, the last one short.
        assert_eq!(m.check_chunk(0, 2, 9_000_000 - 2 * 4_194_304), Ok(()));
        assert_eq!(m.check_chunk(0, 3, 0), Err(Error::NoSuchChunk));
        assert_eq!(m.check_chunk(0, 0, 10), Err(Error::Invalid("chunk length")));
        assert_eq!(m.check_chunk(1, 0, 0), Err(Error::NoSuchChunk));
    }

    #[test]
    fn totals_must_match() {
        let mut b = ManifestBuilder::new();
        b.add_page(vec![Entry::file("a", 5, 0)]).unwrap();
        assert_eq!(b.finish(1, 1, 6).unwrap_err(), Error::TotalsMismatch);
    }

    #[test]
    fn hostile_pages_are_refused() {
        // Duplicate path, also across the file/dir split.
        assert_eq!(
            build(vec![Entry::file("a", 1, 0), Entry::file("a", 1, 0)]).unwrap_err(),
            Error::DuplicatePath
        );
        assert_eq!(
            build(vec![Entry::dir("a"), Entry::dir("a")]).unwrap_err(),
            Error::DuplicatePath
        );
        // A file that is the parent of another entry, in either order.
        assert_eq!(
            build(vec![Entry::file("a", 1, 0), Entry::file("a/b", 1, 0)]).unwrap_err(),
            Error::ParentIsFile
        );
        assert_eq!(
            build(vec![Entry::file("a/b", 1, 0), Entry::file("a", 1, 0)]).unwrap_err(),
            Error::ParentIsFile
        );
        // Sizes that overflow u64.
        assert_eq!(
            build(vec![Entry::file("a", u64::MAX, 0), Entry::file("b", 1, 0)]).unwrap_err(),
            Error::SizeOverflow
        );
        // Traversal in a decoded page.
        let mut buf = Vec::new();
        encode_page(&[Entry::file("ok", 1, 0)], &mut buf).unwrap();
        let i = buf.len() - 2;
        buf[i] = b'.';
        buf[i + 1] = b'.';
        assert!(matches!(decode_page(&buf), Err(Error::BadPath(_))));
        // A claimed count far past the payload, and one past the cap.
        assert_eq!(
            decode_page(&[0xff, 0xff, 0xff, 0x7f]).unwrap_err(),
            Error::TooMany("entries in a page")
        );
        assert_eq!(decode_page(&[2, 0, 0, 0]).unwrap_err(), Error::Truncated);
        // A directory with a size.
        let mut bad = Entry::dir("d");
        bad.size = 3;
        assert!(build(vec![bad]).is_err());
    }

    #[test]
    fn a_sparse_file_of_any_size_is_fine() {
        let m = build(vec![Entry::file("big.img", 20 * 1024 * 1024 * 1024, 0)]).unwrap();
        assert_eq!(m.total_bytes(), 20 * 1024 * 1024 * 1024);
        assert_eq!(m.check_chunk(0, 5119, 4_194_304), Ok(()));
        assert_eq!(m.check_chunk(0, 5120, 0), Err(Error::NoSuchChunk));
    }

    #[test]
    fn fifty_thousand_files_fit_in_pages() {
        let all: Vec<Entry> = (0..50_000)
            .map(|i| Entry::file(&format!("d{}/f{i}.txt", i % 100), 10, 0))
            .collect();
        let mut b = ManifestBuilder::new();
        for page in all.chunks(MAX_PAGE_ENTRIES) {
            let mut buf = Vec::new();
            encode_page(page, &mut buf).unwrap();
            assert!(buf.len() <= MAX_PAGE_BYTES as usize);
            b.add_page(decode_page(&buf).unwrap()).unwrap();
        }
        assert_eq!(
            b.finish(50_000, 50_000, 500_000).unwrap().file_count(),
            50_000
        );
    }

    #[test]
    fn target_conflicts_are_classified_not_rejected() {
        let m = build(vec![
            Entry::file("CON", 1, 0),
            Entry::file("notes/a.txt", 1, 0),
            Entry::file("notes/A.txt", 1, 0),
            Entry::file("Docs", 1, 0),
            Entry::file("docs/x", 1, 0),
            Entry::file("e\u{301}.txt", 1, 0),
            Entry::file("\u{e9}.txt", 1, 0),
            Entry::file("what?.txt", 1, 0),
        ])
        .unwrap();
        assert!(m.check_target(TargetPolicy::LINUX).is_empty());
        let mac = m.check_target(TargetPolicy::MACOS);
        assert!(mac.contains(&TargetConflict::Collides { entry: 2, with: 1 }));
        assert!(mac.contains(&TargetConflict::Collides { entry: 4, with: 3 }));
        assert!(mac.contains(&TargetConflict::Collides { entry: 6, with: 5 }));
        assert!(
            !mac.iter()
                .any(|c| matches!(c, TargetConflict::Unrepresentable { .. }))
        );
        let win = m.check_target(TargetPolicy::WINDOWS);
        assert!(win.contains(&TargetConflict::Unrepresentable {
            entry: 0,
            issue: NameIssue::ReservedName
        }));
        assert!(win.contains(&TargetConflict::Unrepresentable {
            entry: 7,
            issue: NameIssue::InvalidChar
        }));
        assert!(win.contains(&TargetConflict::Collides { entry: 2, with: 1 }));
    }

    #[test]
    fn directories_that_differ_only_in_case_merge_without_conflict() {
        let m = build(vec![
            Entry::file("Photos/a", 1, 0),
            Entry::file("photos/b", 1, 0),
        ])
        .unwrap();
        assert!(m.check_target(TargetPolicy::MACOS).is_empty());
    }
}
