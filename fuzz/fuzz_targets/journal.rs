// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes the resume journal parser with arbitrary bytes (a torn, edited or
//! hostile journal). It must never panic, and whatever it accepts must lie
//! inside the manifest it was parsed against.

#![no_main]

use atlas_hop::journal::Journal;
use atlas_hop::manifest::{Entry, ManifestBuilder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut b = ManifestBuilder::new();
    let ok = b
        .add_page(vec![
            Entry::dir("d"),
            Entry::file("d/big", 10_000_000, 1),
            Entry::file("small", 5, 2),
            Entry::file("empty", 0, 3),
        ])
        .is_ok();
    let Ok(manifest) = b.finish(4, 3, 10_000_005) else {
        assert!(!ok);
        return;
    };
    if let Ok(j) = Journal::parse(data, &manifest) {
        assert!(j.valid_len <= data.len());
        for (file, chunks) in &j.chunks {
            let entry = manifest.file(*file).expect("claimed file exists");
            for index in chunks.keys() {
                assert!(*index < atlas_hop::chunk_count(entry.size));
            }
        }
        for file in j.complete.keys() {
            assert!(manifest.file(*file).is_some());
        }
        for entry in j.names.keys() {
            assert!((*entry as usize) < manifest.entries().len());
        }
    }
});
