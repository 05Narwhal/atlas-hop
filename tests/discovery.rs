// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Real multicast discovery between two instances on this machine. Ignored by
//! default: it opens multicast sockets, which raises a firewall prompt on a
//! dev PC. Run it with `cargo test --test discovery -- --ignored`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::{Duration, Instant};

use atlas_hop::discover::{Discovery, FP_PREFIX};
use atlas_hop::tls::Identity;
use atlas_hop::trust::Visibility;

#[test]
#[ignore = "opens multicast sockets (firewall prompt on a dev PC)"]
fn an_announcement_is_seen_by_a_second_instance_and_withdrawn() {
    let id = Identity::generate().unwrap();
    let fp = id.fingerprint();
    let a = Discovery::start().unwrap();
    let b = Discovery::start().unwrap();
    a.announce(Visibility::Everyone, "Test Laptop", &fp, 40_404)
        .unwrap();
    let seen = wait(&b, |n| {
        n.iter().any(|d| d.name.as_deref() == Some("Test Laptop"))
    });
    let device = seen.expect("the announcement was not seen within 15 s");
    assert_eq!(device.fp_prefix.as_slice(), fp.get(..FP_PREFIX).unwrap());
    assert!(device.addrs.iter().all(|s| s.port() == 40_404));
    assert!(!device.addrs.is_empty());

    // Off withdraws it (goodbye packets).
    a.announce(Visibility::Off, "Test Laptop", &fp, 40_404)
        .unwrap();
    let start = Instant::now();
    while !b.nearby().is_empty() {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "still listed after Off"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn wait(
    d: &Discovery,
    mut done: impl FnMut(&[atlas_hop::discover::Nearby]) -> bool,
) -> Option<atlas_hop::discover::Nearby> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        let n = d.nearby();
        if done(&n) {
            return n.into_iter().next();
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}
