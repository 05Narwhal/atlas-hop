// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes the wire parsers: a stream of frames as a hostile peer would send
//! it. Manifest pages feed the builder, which must refuse anything unsafe,
//! and a manifest that builds must survive the target-name checks and chunk
//! lookups without a panic.

#![no_main]

use atlas_hop::frame::Frame;
use atlas_hop::manifest::ManifestBuilder;
use atlas_hop::path::TargetPolicy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let mut builder = ManifestBuilder::new();
    let mut ok = true;
    // Every frame consumes at least its header, so this ends.
    while let Ok((frame, used)) = Frame::parse(rest) {
        match frame {
            Frame::ManifestPage(entries) if ok => ok = builder.add_page(entries).is_ok(),
            Frame::ManifestEnd {
                entries,
                files,
                bytes,
            } if ok => {
                let done = std::mem::take(&mut builder);
                if let Ok(manifest) = done.finish(entries, files, bytes) {
                    for policy in [TargetPolicy::WINDOWS, TargetPolicy::MACOS, TargetPolicy::LINUX] {
                        let _ = manifest.check_target(policy);
                    }
                    let _ = manifest.check_chunk(0, 0, 0);
                    let _ = manifest.check_chunk(u32::MAX, u64::MAX, usize::MAX);
                }
                ok = false;
            }
            _ => {}
        }
        rest = rest.get(used..).unwrap_or(&[]);
    }
});
