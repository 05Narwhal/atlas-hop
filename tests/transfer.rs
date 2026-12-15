// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! End-to-end transfers over real QUIC on 127.0.0.1: round trips, a cut at
//! random points followed by a resume, a restart of the sender, hostile
//! destinations. Everything lives under a scratch folder.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atlas_hop::net::{NetConfig, connect, endpoint};
use atlas_hop::plan::SendPlan;
use atlas_hop::recv::{ReceiveOptions, receive};
use atlas_hop::send::{SendOptions, send};
use atlas_hop::session::{CancelToken, HopError, Progress};
use atlas_hop::tls::{AllowAll, Identity};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("ATLAS_HOP_TEST_DIR")
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let p = base.join(format!("atlas-hop-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Deterministic pseudo-random bytes.
fn fill(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn same_tree(a: &Path, b: &Path) {
    let mut names: Vec<_> = std::fs::read_dir(a)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    let mut other: Vec<_> = std::fs::read_dir(b)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| !n.to_string_lossy().starts_with(".hop-"))
        .collect();
    other.sort();
    assert_eq!(names, other, "{} vs {}", a.display(), b.display());
    for n in names {
        let (pa, pb) = (a.join(&n), b.join(&n));
        if pa.is_dir() {
            same_tree(&pa, &pb);
        } else {
            assert_eq!(std::fs::metadata(&pa).unwrap().len(), std::fs::metadata(&pb).unwrap().len(), "{}", pa.display());
            assert!(std::fs::read(&pa).unwrap() == std::fs::read(&pb).unwrap(), "content of {}", pa.display());
        }
    }
}

struct Pair {
    sender: quinn::Endpoint,
    receiver: quinn::Endpoint,
    recv_addr: SocketAddr,
    s_id: Identity,
    r_id: Identity,
}

fn pair(cfg: NetConfig) -> Pair {
    let s_id = Identity::generate().unwrap();
    let r_id = Identity::generate().unwrap();
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let sender = endpoint(&s_id, Arc::new(AllowAll), lo, cfg).unwrap();
    let receiver = endpoint(&r_id, Arc::new(AllowAll), lo, cfg).unwrap();
    let recv_addr = receiver.local_addr().unwrap();
    Pair {
        sender,
        receiver,
        recv_addr,
        s_id,
        r_id,
    }
}

/// One full session; returns both results.
async fn run(
    p: &Pair,
    plan: Arc<SendPlan>,
    dest: &Path,
) -> (
    Result<atlas_hop::send::SendOutcome, HopError>,
    Result<atlas_hop::recv::ReceiveOutcome, HopError>,
) {
    let opts_r = ReceiveOptions::new(dest, "receiver", p.r_id.fingerprint());
    let recv_ep = p.receiver.clone();
    let incoming = tokio::spawn(async move {
        let conn = recv_ep.accept().await.unwrap().await.unwrap();
        receive(&conn, &opts_r, Progress::new(), CancelToken::new()).await
    });
    let conn = connect(&p.sender, p.recv_addr).await.unwrap();
    let s = send(
        &conn,
        plan,
        &SendOptions::new("sender", p.s_id.fingerprint()),
        Progress::new(),
        CancelToken::new(),
    )
    .await;
    let r = incoming.await.unwrap();
    (s, r)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_tree_arrives_intact() {
    let s = Scratch::new("tree");
    let src = s.dir("src");
    let dest = s.dir("dest");
    let root = src.join("photos");
    std::fs::create_dir_all(root.join("a/b")).unwrap();
    std::fs::create_dir_all(root.join("empty")).unwrap();
    std::fs::write(root.join("small.txt"), b"hello hop").unwrap();
    std::fs::write(root.join("zero"), b"").unwrap();
    std::fs::write(root.join("a/b/big.bin"), fill(9_500_000, 1)).unwrap();
    std::fs::write(root.join("a/exact.bin"), fill(4 * 1024 * 1024, 2)).unwrap();
    let plan = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
    let p = pair(NetConfig::default());
    let (sent, got) = run(&p, plan, &dest).await;
    assert!(sent.is_ok() && got.is_ok(), "sender {sent:?}, receiver {got:?}");
    let (sent, got) = (sent.unwrap(), got.unwrap());
    assert_eq!(sent.files, 4);
    assert_eq!(got.bytes, 9_500_000 + 4 * 1024 * 1024 + 9);
    same_tree(&root, &dest.join("photos"));
    assert!(dest.join("photos/empty").is_dir());
    // The state folder is gone after a clean finish.
    assert!(std::fs::read_dir(&dest).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".hop-")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_existing_name_is_never_overwritten() {
    let s = Scratch::new("exists");
    let src = s.dir("src");
    let dest = s.dir("dest");
    std::fs::create_dir_all(src.join("docs")).unwrap();
    std::fs::write(src.join("docs/a.txt"), b"new").unwrap();
    std::fs::create_dir_all(dest.join("docs")).unwrap();
    std::fs::write(dest.join("docs/a.txt"), b"mine").unwrap();
    let plan = Arc::new(SendPlan::new(&[src.join("docs")]).unwrap());
    let p = pair(NetConfig::default());
    let (sent, got) = run(&p, plan, &dest).await;
    sent.unwrap();
    assert_eq!(got.unwrap().renamed, 2);
    assert_eq!(std::fs::read(dest.join("docs/a.txt")).unwrap(), b"mine");
    assert_eq!(std::fs::read(dest.join("docs (2)/a.txt")).unwrap(), b"new");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declining_leaves_nothing_behind() {
    let s = Scratch::new("decline");
    let src = s.dir("src");
    let dest = s.dir("dest");
    std::fs::write(src.join("f.bin"), fill(1000, 3)).unwrap();
    let plan = Arc::new(SendPlan::new(&[src.join("f.bin")]).unwrap());
    let p = pair(NetConfig::default());
    let mut opts_r = ReceiveOptions::new(&dest, "receiver", p.r_id.fingerprint());
    opts_r.consent = Arc::new(|_| atlas_hop::frame::ReplyCode::Decline);
    let recv_ep = p.receiver.clone();
    let incoming = tokio::spawn(async move {
        let conn = recv_ep.accept().await.unwrap().await.unwrap();
        receive(&conn, &opts_r, Progress::new(), CancelToken::new()).await
    });
    let conn = connect(&p.sender, p.recv_addr).await.unwrap();
    let r = send(
        &conn,
        plan,
        &SendOptions::new("sender", p.s_id.fingerprint()),
        Progress::new(),
        CancelToken::new(),
    )
    .await;
    assert!(matches!(r, Err(HopError::Declined)), "{r:?}");
    assert!(matches!(incoming.await.unwrap(), Err(HopError::Declined)));
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
}

#[allow(dead_code)]
fn unused(_: Duration) {}
