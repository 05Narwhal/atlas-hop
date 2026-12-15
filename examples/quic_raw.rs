// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Raw QUIC throughput with Hop's transport settings and no files, hashes or
//! journal: the ceiling the transfer engine can reach. `quic_raw [GiB] [streams]`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss
)]

use std::sync::Arc;
use std::time::Instant;

use atlas_hop::net::{self, NetConfig};
use atlas_hop::tls::{AllowAll, Identity};
use bytes::Bytes;

#[tokio::main]
async fn main() {
    let gib: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let streams: u64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let (ia, ib) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let srv = net::endpoint(
        &ia,
        Arc::new(AllowAll),
        "127.0.0.1:0".parse().unwrap(),
        NetConfig::default(),
    )
    .unwrap();
    let cli = net::endpoint(
        &ib,
        Arc::new(AllowAll),
        "127.0.0.1:0".parse().unwrap(),
        NetConfig::default(),
    )
    .unwrap();
    let addr = srv.local_addr().unwrap();
    let total = gib * 1024 * 1024 * 1024;
    let per = total / streams;
    let recv = tokio::spawn(async move {
        let conn = srv.accept().await.unwrap().await.unwrap();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..streams {
            let mut s = conn.accept_uni().await.unwrap();
            set.spawn(async move {
                let mut n = 0u64;
                while let Some(c) = s.read_chunk(usize::MAX, true).await.unwrap() {
                    n += c.bytes.len() as u64;
                }
                n
            });
        }
        let mut n = 0;
        while let Some(r) = set.join_next().await {
            n += r.unwrap();
        }
        n
    });
    let t0 = Instant::now();
    let conn = cli.connect(addr, net::SERVER_NAME).unwrap().await.unwrap();
    let chunk = Bytes::from(vec![7u8; 4 * 1024 * 1024]);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..streams {
        let conn = conn.clone();
        let chunk = chunk.clone();
        set.spawn(async move {
            let mut s = conn.open_uni().await.unwrap();
            let mut sent = 0;
            while sent < per {
                s.write_chunk(chunk.clone()).await.unwrap();
                sent += chunk.len() as u64;
            }
            s.finish().unwrap();
            let _ = s.stopped().await;
        });
    }
    while set.join_next().await.is_some() {}
    let n = recv.await.unwrap();
    let secs = t0.elapsed().as_secs_f64();
    println!(
        "raw QUIC {} streams: {} bytes in {secs:.2}s = {:.0} MB/s",
        streams,
        n,
        n as f64 / 1e6 / secs
    );
}
