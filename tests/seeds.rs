// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writes valid frame streams as fuzz seeds:
//! `ATLAS_HOP_FUZZ_SEEDS=$PWD/fuzz/seeds/frames cargo test --test seeds -- --ignored`.
//! Also checks the streams parse, so the seeds cannot rot.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use atlas_hop::frame::{Frame, ReplyCode};
use atlas_hop::manifest::Entry;

fn streams() -> Vec<(&'static str, Vec<u8>)> {
    let hello = Frame::Hello {
        version: atlas_hop::PROTOCOL_VERSION,
        name: "Seed laptop",
        fingerprint: [3; 32],
    };
    let page = Frame::ManifestPage(vec![
        Entry::dir("photos"),
        Entry::file("photos/a.jpg", 5_000_000, 1_700_000_000_000),
        Entry::file("notes/CON", 7, 0),
        Entry::file("notes/Readme.md", 7, 0),
        Entry::file("notes/readme.md", 9, 0),
    ]);
    let end = Frame::ManifestEnd {
        entries: 5,
        files: 4,
        bytes: 5_000_023,
    };
    let chunk = Frame::Chunk {
        file: 0,
        index: 1,
        data: &[9; 64],
        hash: [4; 32],
    };
    let rest = [
        Frame::Reply(ReplyCode::Accept),
        chunk,
        Frame::FileDone {
            file: 0,
            hash: [5; 32],
        },
        Frame::Cancel(1),
    ];
    let mut whole = Vec::new();
    for f in [&hello, &page, &end].into_iter().chain(rest.iter()) {
        f.encode(&mut whole).unwrap();
    }
    let mut manifest_only = Vec::new();
    for f in [&page, &end] {
        f.encode(&mut manifest_only).unwrap();
    }
    vec![("session", whole), ("manifest", manifest_only)]
}

#[test]
fn seed_streams_parse() {
    for (name, bytes) in streams() {
        let mut rest = bytes.as_slice();
        let mut frames = 0;
        while !rest.is_empty() {
            let (_, used) = Frame::parse(rest).unwrap_or_else(|e| panic!("{name}: {e}"));
            rest = &rest[used..];
            frames += 1;
        }
        assert!(frames >= 2, "{name}");
    }
}

#[test]
#[ignore = "writes files; needs ATLAS_HOP_FUZZ_SEEDS"]
fn write_fuzz_seeds() {
    let dir = std::env::var_os("ATLAS_HOP_FUZZ_SEEDS").expect("set ATLAS_HOP_FUZZ_SEEDS");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in streams() {
        std::fs::write(std::path::Path::new(&dir).join(name), bytes).unwrap();
    }
}
