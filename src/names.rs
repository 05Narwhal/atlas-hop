// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Where each entry of a manifest is stored on the receiver.
//!
//! The manifest's names are valid on the wire, but the disk they land on may
//! not hold some of them (`CON` on Windows, `a` and `A` together on a
//! case-insensitive volume), and a name may already be taken. Nothing is ever
//! overwritten and nothing is dropped silently: such entries are **renamed**
//! (the receive sheet shows how many) by rules that are deterministic, and the
//! chosen names are written to the journal so a resumed transfer reuses them.

use std::collections::HashSet;
use std::path::Path;

use atlas_casefold::fold_str;

use crate::manifest::{EntryKind, Manifest, TargetConflict};
use crate::path::{self, TargetPolicy};

/// The receiver's policy for the platform this build runs on.
#[must_use]
pub fn host_policy() -> TargetPolicy {
    if cfg!(windows) {
        TargetPolicy::WINDOWS
    } else if cfg!(target_os = "macos") {
        TargetPolicy::MACOS
    } else {
        TargetPolicy::LINUX
    }
}

/// Makes one path component storable under `policy`.
fn sanitize(component: &str, policy: TargetPolicy) -> String {
    if path::name_issue(component, policy).is_none() {
        return component.to_owned();
    }
    let mut s: String = component
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s.push('_');
    }
    // Stay under 255 UTF-16 units.
    while s.encode_utf16().count() > path::MAX_COMPONENT_BYTES {
        s.pop();
    }
    if path::name_issue(&s, policy) == Some(path::NameIssue::ReservedName) {
        s.insert(0, '_');
    }
    s
}

/// `name (2).ext`, `name (3).ext`, and so on.
fn numbered(component: &str, n: u32) -> String {
    match component.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{component} ({n})"),
    }
}

/// How many entries got a name other than the one they were sent with.
#[must_use]
pub fn renamed(manifest: &Manifest, names: &[String]) -> usize {
    manifest
        .entries()
        .iter()
        .zip(names)
        .filter(|(e, n)| e.path != **n)
        .count()
}

/// The path (relative to the destination) of every entry, in manifest order.
#[must_use]
pub fn plan_names(manifest: &Manifest, policy: TargetPolicy, dest: &Path) -> Vec<String> {
    let mut unrepresentable = HashSet::new();
    let mut colliding = HashSet::new();
    for c in manifest.check_target(policy) {
        match c {
            TargetConflict::Unrepresentable { entry, .. } => {
                unrepresentable.insert(entry);
            }
            TargetConflict::Collides { entry, .. } => {
                colliding.insert(entry);
            }
        }
    }
    let key = |p: &str| {
        if policy.fold_names {
            fold_str(p)
        } else {
            p.to_owned()
        }
    };
    let mut taken: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(manifest.entries().len());
    for (i, e) in manifest.entries().iter().enumerate() {
        let mut parts: Vec<String> = e.path.split('/').map(str::to_owned).collect();
        if unrepresentable.contains(&i) {
            for p in &mut parts {
                *p = sanitize(p, policy);
            }
        }
        let is_dir = e.kind == EntryKind::Dir;
        let mut n = 1u32;
        loop {
            let mut candidate = parts.clone();
            if n > 1 || colliding.contains(&i) {
                if let Some(last) = candidate.last_mut() {
                    *last = numbered(last, n.max(2));
                }
            }
            let joined = candidate.join("/");
            let k = key(&joined);
            // A directory may share a name with another directory (they merge).
            if taken.contains(&k) && !is_dir {
                n = n.saturating_add(1).max(2);
                continue;
            }
            if !is_dir || !taken.contains(&k) {
                taken.insert(k);
            }
            out.push(joined);
            break;
        }
    }
    avoid_existing(&mut out, dest, policy);
    out
}

/// Renames the top-level component of every entry whose first component
/// already exists in `dest`, so nothing there is overwritten or merged into.
fn avoid_existing(names: &mut [String], dest: &Path, policy: TargetPolicy) {
    let mut firsts: Vec<String> = Vec::new();
    for n in names.iter() {
        let first = n.split('/').next().unwrap_or("");
        if !firsts.iter().any(|f| f == first) {
            firsts.push(first.to_owned());
        }
    }
    let mut reserved: HashSet<String> = firsts.iter().map(|f| fold_if(f, policy)).collect();
    let mut map: Vec<(String, String)> = Vec::new();
    for first in &firsts {
        if std::fs::symlink_metadata(dest.join(first)).is_err() {
            continue;
        }
        let mut n = 2u32;
        let new = loop {
            let candidate = numbered(first, n);
            if std::fs::symlink_metadata(dest.join(&candidate)).is_err()
                && !reserved.contains(&fold_if(&candidate, policy))
            {
                break candidate;
            }
            n = n.saturating_add(1);
        };
        reserved.insert(fold_if(&new, policy));
        map.push((first.clone(), new));
    }
    for name in names.iter_mut() {
        let (first, rest) = match name.split_once('/') {
            Some((f, r)) => (f.to_owned(), Some(r.to_owned())),
            None => (name.clone(), None),
        };
        if let Some((_, new)) = map.iter().find(|(old, _)| *old == first) {
            *name = match rest {
                Some(r) => format!("{new}/{r}"),
                None => new.clone(),
            };
        }
    }
}

fn fold_if(s: &str, policy: TargetPolicy) -> String {
    if policy.fold_names {
        fold_str(s)
    } else {
        s.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Entry, ManifestBuilder};

    fn manifest(entries: Vec<Entry>) -> Manifest {
        let files = entries.iter().filter(|e| e.kind == EntryKind::File).count() as u64;
        let bytes = entries.iter().map(|e| e.size).sum();
        let n = entries.len() as u64;
        let mut b = ManifestBuilder::new();
        b.add_page(entries).unwrap();
        b.finish(n, files, bytes).unwrap()
    }

    #[test]
    fn windows_names_are_repaired_and_collisions_numbered() {
        let m = manifest(vec![
            Entry::dir("d"),
            Entry::file("d/CON", 1, 0),
            Entry::file("d/a?b.txt", 1, 0),
            Entry::file("d/Readme.md", 1, 0),
            Entry::file("d/readme.md", 1, 0),
            Entry::file("d/dot.", 1, 0),
        ]);
        let tmp = std::env::temp_dir().join("atlas-hop-names-none");
        let names = plan_names(&m, TargetPolicy::WINDOWS, &tmp);
        assert_eq!(names[1], "d/_CON");
        assert_eq!(names[2], "d/a_b.txt");
        assert_eq!(names[3], "d/Readme.md");
        assert_eq!(names[4], "d/readme (2).md");
        assert_eq!(names[5], "d/dot");
        assert_eq!(renamed(&m, &names), 4);
        // Every result is storable.
        for n in &names {
            for c in n.split('/') {
                assert_eq!(path::name_issue(c, TargetPolicy::WINDOWS), None, "{n}");
            }
        }
        // A case-sensitive volume keeps both names.
        let names = plan_names(&m, TargetPolicy::LINUX, &tmp);
        assert_eq!(names[4], "d/readme.md");
    }

    #[test]
    fn an_existing_top_level_name_is_not_overwritten() {
        let dest = std::env::temp_dir().join(format!("atlas-hop-names-{}", std::process::id()));
        std::fs::create_dir_all(dest.join("photos")).unwrap();
        let m = manifest(vec![
            Entry::dir("photos"),
            Entry::file("photos/a.jpg", 1, 0),
        ]);
        let names = plan_names(&m, TargetPolicy::LINUX, &dest);
        assert_eq!(names, vec!["photos (2)", "photos (2)/a.jpg"]);
        std::fs::remove_dir_all(&dest).unwrap();
    }
}
