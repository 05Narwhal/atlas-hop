// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! What a sender offers: the folders and files under the paths the user
//! picked, as a manifest plus where each file is read from.
//!
//! The walk is **deterministic**: directory entries are sorted by name and the
//! pages are split by a fixed rule, so walking the same tree twice gives the
//! same bytes, the same manifest hash, and so a transfer interrupted by an app
//! restart resumes against the journal the receiver kept.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::manifest::{
    self, Entry, EntryKind, MAX_PAGE_BYTES, MAX_PAGE_ENTRIES, Manifest, ManifestBuilder,
    ManifestHasher,
};
use crate::path;
use crate::session::HopError;

/// A file or folder left out of the offer, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// Where it is.
    pub path: PathBuf,
    /// Why it is not offered.
    pub reason: String,
}

/// A manifest ready to send, and where its files are read from.
#[derive(Debug)]
pub struct SendPlan {
    pub(crate) manifest: Manifest,
    /// Per entry, the local path (directories included).
    pub(crate) sources: Vec<PathBuf>,
    /// The encoded page payloads, in order.
    pub(crate) pages: Vec<Vec<u8>>,
    /// The manifest hash (see [`ManifestHasher`]).
    pub(crate) manifest_hash: [u8; 32],
    /// Left out of the offer.
    pub skipped: Vec<Skipped>,
}

impl SendPlan {
    /// Walks `roots` (files and folders) into a plan. Each root is offered
    /// under its own name; symbolic links, special files and names that Hop
    /// cannot carry are skipped and listed in [`SendPlan::skipped`].
    ///
    /// # Errors
    /// [`HopError::Io`] when a root cannot be read, or a protocol error when
    /// two roots share a name or the tree is over the manifest limits.
    pub fn new(roots: &[PathBuf]) -> Result<Self, HopError> {
        let mut entries = Vec::new();
        let mut sources = Vec::new();
        let mut skipped = Vec::new();
        for root in roots {
            let name = root.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                HopError::Destination(format!("{} has no usable name", root.display()))
            })?;
            walk(root, name, &mut entries, &mut sources, &mut skipped, true)?;
        }
        let mut pages = Vec::new();
        let mut builder = ManifestBuilder::new();
        let mut hasher = ManifestHasher::new();
        let mut files = 0u64;
        let mut bytes = 0u64;
        let mut start = 0usize;
        while start < entries.len() {
            let mut end = start;
            let mut size = 4usize;
            while let Some(e) = entries.get(end) {
                let add = e.path.len().saturating_add(19);
                if end.saturating_sub(start) >= MAX_PAGE_ENTRIES
                    || size.saturating_add(add) > MAX_PAGE_BYTES as usize / 2
                {
                    break;
                }
                size = size.saturating_add(add);
                end = end.saturating_add(1);
            }
            let page = entries.get(start..end).unwrap_or(&[]);
            let mut payload = Vec::new();
            manifest::encode_page(page, &mut payload)?;
            hasher.page(&payload);
            builder.add_page(page.to_vec())?;
            for e in page {
                if e.kind == EntryKind::File {
                    files = files.saturating_add(1);
                    bytes = bytes.saturating_add(e.size);
                }
            }
            pages.push(payload);
            start = end;
        }
        let manifest = builder.finish(entries.len() as u64, files, bytes)?;
        Ok(Self {
            manifest,
            sources,
            pages,
            manifest_hash: hasher.finish(),
            skipped,
        })
    }

    /// The hash of the manifest as it goes on the wire; it names the resume
    /// state on the receiver.
    #[must_use]
    pub fn manifest_hash(&self) -> [u8; 32] {
        self.manifest_hash
    }

    /// The manifest that will be offered.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The local path of file number `file`.
    pub(crate) fn file_source(&self, file: u32) -> Option<&Path> {
        let n = usize::try_from(file).ok()?;
        let at = self.manifest.file_entry_index(n)?;
        self.sources.get(at).map(PathBuf::as_path)
    }
}

fn mtime_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn skip(skipped: &mut Vec<Skipped>, path: &Path, reason: impl Into<String>) {
    skipped.push(Skipped {
        path: path.to_owned(),
        reason: reason.into(),
    });
}

fn walk(
    local: &Path,
    rel: &str,
    entries: &mut Vec<Entry>,
    sources: &mut Vec<PathBuf>,
    skipped: &mut Vec<Skipped>,
    is_root: bool,
) -> Result<(), HopError> {
    let meta = match std::fs::symlink_metadata(local) {
        Ok(m) => m,
        Err(e) if is_root => return Err(e.into()),
        Err(e) => {
            skip(skipped, local, e.to_string());
            return Ok(());
        }
    };
    if let Err(e) = path::validate(rel) {
        skip(skipped, local, format!("name cannot be sent: {e}"));
        return Ok(());
    }
    if meta.file_type().is_symlink() {
        skip(skipped, local, "symbolic link");
    } else if meta.is_file() {
        entries.push(Entry::file(rel, meta.len(), mtime_ms(&meta)));
        sources.push(local.to_owned());
    } else if meta.is_dir() {
        entries.push(Entry::dir(rel));
        sources.push(local.to_owned());
        let mut names = Vec::new();
        match std::fs::read_dir(local) {
            Ok(rd) => {
                for item in rd {
                    match item {
                        Ok(item) => names.push(item.file_name()),
                        Err(e) => skip(skipped, local, e.to_string()),
                    }
                }
            }
            Err(e) => skip(skipped, local, e.to_string()),
        }
        names.sort();
        for name in names {
            let Some(text) = name.to_str() else {
                skip(skipped, &local.join(&name), "name is not valid Unicode");
                continue;
            };
            let child_rel = format!("{rel}/{text}");
            walk(
                &local.join(&name),
                &child_rel,
                entries,
                sources,
                skipped,
                false,
            )?;
        }
    } else {
        skip(skipped, local, "not a regular file or folder");
    }
    Ok(())
}
