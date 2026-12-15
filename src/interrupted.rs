// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Transfers that were interrupted and never resumed.
//!
//! A receive keeps its state when the link drops, the app closes or the
//! machine restarts, so a later session can resume. If that session never
//! comes, the state stays: a `.hop-<id>` folder (the journal and the large
//! files' partial bytes), a `.hop-<id>.lock` file, and, for files of one
//! chunk, `.hop-<id>-<n>.part` files beside their final names. This module
//! lists what is left in a download folder and discards one transfer's state
//! on request. Finished files are never touched.
//!
//! Nothing here runs by itself: the app decides when to offer the clean-up.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::session::HopError;

/// Length of a transfer's tag in hex digits (8 bytes of its id).
const TAG_LEN: usize = 16;
/// Directory entries one walk looks at before it gives up (a download folder
/// can be huge; a discard is an explicit action, not a scan on every start).
const WALK_LIMIT: u64 = 2_000_000;
/// Deepest folder a walk enters.
const DEPTH_LIMIT: u32 = 64;

/// What is left of one interrupted transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interrupted {
    /// The transfer's tag (16 hex digits); pass it to [`discard`].
    pub id: String,
    /// The state folder (`.hop-<id>`).
    pub state_dir: PathBuf,
    /// Bytes in the state folder: the journal and the partial large files.
    /// Small files' parts are beside their final names and not counted here.
    pub state_bytes: u64,
    /// When the state was last written (`None` if the system cannot say).
    pub modified: Option<SystemTime>,
}

/// `true` for a tag as Hop writes it: 16 lowercase hex digits.
fn is_tag(s: &str) -> bool {
    s.len() == TAG_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The tag in a state folder name (`.hop-<tag>`), if it is one.
fn state_tag(name: &str) -> Option<&str> {
    name.strip_prefix(".hop-").filter(|t| is_tag(t))
}

/// Whether `name` is a small file's part of the transfer `tag`
/// (`.hop-<tag>-<n>.part`).
fn is_part_of(name: &str, tag: &str) -> bool {
    name.strip_prefix(".hop-")
        .and_then(|r| r.strip_prefix(tag))
        .and_then(|r| r.strip_prefix('-'))
        .and_then(|r| r.strip_suffix(".part"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn lock_path(dest: &Path, tag: &str) -> PathBuf {
    dest.join(format!(".hop-{tag}.lock"))
}

/// Whether a session is receiving into this state right now (its lock is
/// held). A missing or free lock file means nobody is.
fn in_use(dest: &Path, tag: &str) -> bool {
    let Ok(file) = OpenOptions::new().read(true).open(lock_path(dest, tag)) else {
        return false;
    };
    matches!(file.try_lock_shared(), Err(fs::TryLockError::WouldBlock))
}

/// Size of a folder's files, bounded; unreadable parts count as nothing.
fn folder_bytes(dir: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut seen: u64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for entry in rd.flatten() {
            seen = seen.saturating_add(1);
            if seen > WALK_LIMIT {
                return total;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Lists the interrupted transfers in `dest`: state folders that no running
/// session holds. Cheap (one directory listing and the state folders), so the
/// app may call it when it opens the downloads view.
///
/// # Errors
/// The folder cannot be read.
pub fn list(dest: &Path) -> io::Result<Vec<Interrupted>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dest)? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(tag) = name.to_str().and_then(state_tag) else {
            continue;
        };
        // `file_type` of a directory entry does not follow a link: a link
        // named like a state folder is not one.
        if !entry.file_type().is_ok_and(|t| t.is_dir()) || in_use(dest, tag) {
            continue;
        }
        let path = entry.path();
        found.push(Interrupted {
            id: tag.to_owned(),
            state_bytes: folder_bytes(&path),
            modified: entry.metadata().and_then(|m| m.modified()).ok(),
            state_dir: path,
        });
    }
    found.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(found)
}

/// Discards one interrupted transfer's state: its folder, its lock file and
/// the small files' parts beside their final names. Files that were finished
/// stay. Returns how many part files were removed.
///
/// # Errors
/// `Busy` if a session is receiving into this state now; `Destination` for a
/// tag that is not one Hop writes or a `dest` that is not a folder; `Io` if
/// the state folder cannot be removed.
pub fn discard(dest: &Path, id: &str) -> Result<u64, HopError> {
    if !is_tag(id) {
        return Err(HopError::Destination(format!("{id} is not a transfer id")));
    }
    if !dest.is_dir() {
        return Err(HopError::Destination(format!(
            "{} is not a folder",
            dest.display()
        )));
    }
    // Take the same lock a receive takes, so a session that starts now waits
    // (it is told Busy) instead of finding its state half deleted.
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(lock_path(dest, id))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Err(HopError::Busy),
        Err(fs::TryLockError::Error(e)) => return Err(HopError::Io(e)),
    }
    let state = dest.join(format!(".hop-{id}"));
    match fs::remove_dir_all(&state) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(HopError::Io(e)),
    }
    let removed = remove_parts(dest, id);
    drop(lock);
    let _ = fs::remove_file(lock_path(dest, id));
    Ok(removed)
}

/// Removes `.hop-<id>-<n>.part` files under `dest`, never following links and
/// never entering another transfer's state folder.
fn remove_parts(dest: &Path, id: &str) -> u64 {
    let mut removed: u64 = 0;
    let mut seen: u64 = 0;
    let mut stack: Vec<(PathBuf, u32)> = vec![(dest.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            seen = seen.saturating_add(1);
            if seen > WALK_LIMIT {
                return removed;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if depth < DEPTH_LIMIT && state_tag(name).is_none() {
                    stack.push((entry.path(), depth.saturating_add(1)));
                }
            } else if kind.is_file()
                && is_part_of(name, id)
                && fs::remove_file(entry.path()).is_ok()
            {
                removed = removed.saturating_add(1);
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("atlas-hop-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const TAG: &str = "0123456789abcdef";

    #[test]
    fn names_are_matched_strictly() {
        assert!(is_tag(TAG));
        for bad in [
            "",
            "0123456789ABCDEF",
            "0123456789abcde",
            "0123456789abcdeg",
            "../0123456789abc",
        ] {
            assert!(!is_tag(bad), "{bad}");
        }
        assert!(is_part_of(".hop-0123456789abcdef-12.part", TAG));
        for bad in [
            ".hop-0123456789abcdef-.part",
            ".hop-0123456789abcdef-1x.part",
            ".hop-0123456789abcdee-1.part",
            ".hop-0123456789abcdef-1.part.txt",
            "hop-0123456789abcdef-1.part",
        ] {
            assert!(!is_part_of(bad, TAG), "{bad}");
        }
    }

    #[test]
    fn list_and_discard_remove_only_the_transfers_own_state() {
        let dest = scratch("discard");
        // The state of one transfer: folder, lock, a nested part, a part beside a top-level file.
        fs::create_dir_all(dest.join(format!(".hop-{TAG}"))).unwrap();
        fs::write(dest.join(format!(".hop-{TAG}")).join("journal"), [1u8; 100]).unwrap();
        fs::write(dest.join(format!(".hop-{TAG}.lock")), b"").unwrap();
        fs::create_dir_all(dest.join("album").join("cd1")).unwrap();
        fs::write(
            dest.join("album")
                .join("cd1")
                .join(format!(".hop-{TAG}-7.part")),
            b"half",
        )
        .unwrap();
        fs::write(dest.join(format!(".hop-{TAG}-0.part")), b"half").unwrap();
        // Things that must survive: a finished file, another transfer's state and part.
        fs::write(dest.join("album").join("done.bin"), b"whole").unwrap();
        let other = "fedcba9876543210";
        fs::create_dir_all(dest.join(format!(".hop-{other}"))).unwrap();
        fs::write(
            dest.join("album").join(format!(".hop-{other}-1.part")),
            b"theirs",
        )
        .unwrap();

        let all = list(&dest).unwrap();
        assert_eq!(all.len(), 2);
        let mine = all.iter().find(|i| i.id == TAG).unwrap();
        assert_eq!(mine.state_bytes, 100);

        assert_eq!(discard(&dest, TAG).unwrap(), 2);
        assert!(!dest.join(format!(".hop-{TAG}")).exists());
        assert!(!dest.join(format!(".hop-{TAG}.lock")).exists());
        assert!(!dest.join(format!(".hop-{TAG}-0.part")).exists());
        assert!(
            !dest
                .join("album")
                .join("cd1")
                .join(format!(".hop-{TAG}-7.part"))
                .exists()
        );
        assert!(dest.join("album").join("done.bin").exists());
        assert!(dest.join(format!(".hop-{other}")).exists());
        assert!(
            dest.join("album")
                .join(format!(".hop-{other}-1.part"))
                .exists()
        );
        assert_eq!(list(&dest).unwrap().len(), 1);
        // Discarding what is gone is not an error.
        assert_eq!(discard(&dest, TAG).unwrap(), 0);
        fs::remove_dir_all(&dest).unwrap();
    }

    #[test]
    fn a_bad_id_or_a_busy_transfer_is_refused() {
        let dest = scratch("busy");
        for bad in ["", "..", "../x", "0123456789ABCDEF"] {
            assert!(
                matches!(discard(&dest, bad), Err(HopError::Destination(_))),
                "{bad}"
            );
        }
        // A session holding the lock: listed as not interrupted, and not discardable.
        fs::create_dir_all(dest.join(format!(".hop-{TAG}"))).unwrap();
        let held = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(lock_path(&dest, TAG))
            .unwrap();
        held.try_lock().unwrap();
        assert!(list(&dest).unwrap().is_empty());
        assert!(matches!(discard(&dest, TAG), Err(HopError::Busy)));
        assert!(dest.join(format!(".hop-{TAG}")).exists());
        drop(held);
        assert_eq!(list(&dest).unwrap().len(), 1);
        assert_eq!(discard(&dest, TAG).unwrap(), 0);
        fs::remove_dir_all(&dest).unwrap();
    }
}
