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
    clippy::arithmetic_side_effects,
    clippy::print_stderr,
    clippy::cloned_ref_to_slice_refs,
    clippy::cast_possible_truncation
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
        let base =
            std::env::var_os("ATLAS_HOP_TEST_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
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
        .collect();
    other.sort();
    assert_eq!(names, other, "{} vs {}", a.display(), b.display());
    for n in names {
        let (pa, pb) = (a.join(&n), b.join(&n));
        if pa.is_dir() {
            same_tree(&pa, &pb);
        } else {
            assert_eq!(
                std::fs::metadata(&pa).unwrap().len(),
                std::fs::metadata(&pb).unwrap().len(),
                "{}",
                pa.display()
            );
            assert!(
                std::fs::read(&pa).unwrap() == std::fs::read(&pb).unwrap(),
                "content of {}",
                pa.display()
            );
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
    let opts_r = ReceiveOptions::new(dest, "receiver", p.r_id.fingerprint()).accept_all();
    let recv_ep = p.receiver.clone();
    let rprog = Progress::new();
    let sprog = Progress::new();
    if std::env::var_os("ATLAS_HOP_TRACE").is_some() {
        let (r, sp) = (rprog.clone(), sprog.clone());
        tokio::spawn(async move {
            let o = std::sync::atomic::Ordering::Relaxed;
            loop {
                eprintln!(
                    "recv files {} bytes {} | send bytes {}",
                    r.done_files.load(o),
                    r.done_bytes.load(o),
                    sp.done_bytes.load(o)
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
    }
    let incoming = tokio::spawn(async move {
        let conn = recv_ep.accept().await.unwrap().await.unwrap();
        receive(&conn, &opts_r, rprog, CancelToken::new()).await
    });
    let conn = connect(&p.sender, p.recv_addr).await.unwrap();
    let mut so = SendOptions::new("sender", p.s_id.fingerprint());
    if let Some(n) = std::env::var("ATLAS_HOP_STREAMS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        so.streams = n;
    }
    let s = send(&conn, plan, &so, sprog, CancelToken::new()).await;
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
    assert!(
        sent.is_ok() && got.is_ok(),
        "sender {sent:?}, receiver {got:?}"
    );
    let (sent, got) = (sent.unwrap(), got.unwrap());
    assert_eq!(sent.files, 4);
    assert_eq!(got.bytes, 9_500_000 + 4 * 1024 * 1024 + 9);
    same_tree(&root, &dest.join("photos"));
    assert!(dest.join("photos/empty").is_dir());
    // The state folder is gone after a clean finish.
    assert!(std::fs::read_dir(&dest).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".hop-")
    }));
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
    let mut opts_r = ReceiveOptions::new(&dest, "receiver", p.r_id.fingerprint()).accept_all();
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

/// Starts a session and kills the receiver once it has stored `cut_at` bytes
/// (a crash: nothing is flushed, the connection just goes). Returns whether
/// the transfer got to finish first.
async fn run_and_cut(p: &Pair, plan: Arc<SendPlan>, dest: &Path, cut_at: u64) -> bool {
    let opts_r = ReceiveOptions::new(dest, "receiver", p.r_id.fingerprint()).accept_all();
    let recv_ep = p.receiver.clone();
    let r_progress = Progress::new();
    let rp = r_progress.clone();
    let (conn_tx, conn_rx) = tokio::sync::oneshot::channel();
    let incoming = tokio::spawn(async move {
        let conn = recv_ep.accept().await.unwrap().await.unwrap();
        let _ = conn_tx.send(conn.clone());
        receive(&conn, &opts_r, rp, CancelToken::new()).await
    });
    let conn = connect(&p.sender, p.recv_addr).await.unwrap();
    let sender = tokio::spawn({
        let (conn, s_id) = (conn.clone(), p.s_id.fingerprint());
        async move {
            send(
                &conn,
                plan,
                &SendOptions::new("sender", s_id),
                Progress::new(),
                CancelToken::new(),
            )
            .await
        }
    });
    let rconn = conn_rx.await.unwrap();
    let mut finished = false;
    loop {
        if r_progress
            .done_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
            >= cut_at
        {
            break;
        }
        if incoming.is_finished() {
            finished = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    if !finished {
        incoming.abort();
        rconn.close(9u32.into(), b"crash");
    }
    let _ = sender.await;
    // Let detached chunk tasks of the killed receiver notice and stop.
    tokio::time::sleep(Duration::from_millis(400)).await;
    finished
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transfer_cut_at_random_points_resumes_to_the_same_bytes() {
    let s = Scratch::new("cut");
    let src = s.dir("src");
    let root = src.join("data");
    std::fs::create_dir_all(root.join("many")).unwrap();
    std::fs::write(root.join("big.bin"), fill(64 * 1024 * 1024 + 123, 7)).unwrap();
    std::fs::write(root.join("mid.bin"), fill(9_000_000, 8)).unwrap();
    for i in 0..150 {
        std::fs::write(
            root.join(format!("many/f{i:03}.txt")),
            fill(1000 + i * 37, i as u64),
        )
        .unwrap();
    }
    let total = 64 * 1024 * 1024 + 123 + 9_000_000;
    let mut resumed_any = false;
    for (round, frac) in [0.05, 0.3, 0.55, 0.8, 0.97].into_iter().enumerate() {
        let dest = s.dir(&format!("dest{round}"));
        let p = pair(NetConfig::default());
        let plan1 = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
        let finished = run_and_cut(&p, plan1.clone(), &dest, (total as f64 * frac) as u64).await;
        // The sender is restarted: it walks the tree again, and must offer
        // the identical manifest for the receiver's journal to match.
        let plan2 = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
        assert_eq!(plan1.manifest_hash(), plan2.manifest_hash());
        let (sent, got) = run(&p, plan2, &dest).await;
        assert!(
            sent.is_ok() && got.is_ok(),
            "round {round}: {sent:?} / {got:?}"
        );
        let (sent, got) = (sent.unwrap(), got.unwrap());
        same_tree(&root, &dest.join("data"));
        if !finished && got.resumed_bytes > 0 {
            resumed_any = true;
            assert_eq!(sent.resumed_bytes, got.resumed_bytes, "round {round}");
        }
        eprintln!(
            "round {round}: cut at {frac}, resumed {} of {total}",
            got.resumed_bytes
        );
    }
    assert!(resumed_any, "no round resumed anything");
}

/// A UDP relay between a sender and a receiver whose link can be cut (every
/// packet dropped, both ways) and, optionally, made lossy.
struct Link {
    addr: SocketAddr,
    cut: Arc<std::sync::atomic::AtomicBool>,
}

async fn link(to: SocketAddr, loss_percent: u64) -> Link {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::net::UdpSocket;
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    let cut = Arc::new(AtomicBool::new(false));
    let client: Arc<std::sync::Mutex<Option<SocketAddr>>> = Arc::default();
    let lossy = {
        let mut x = 0x1234_5678_u64;
        move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % 100 < loss_percent
        }
    };
    let lossy = Arc::new(std::sync::Mutex::new(lossy));
    {
        let (front, back, cut, client, lossy) = (
            front.clone(),
            back.clone(),
            cut.clone(),
            client.clone(),
            lossy.clone(),
        );
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = front.recv_from(&mut buf).await {
                *client.lock().unwrap() = Some(from);
                if cut.load(Ordering::Relaxed) || (lossy.lock().unwrap())() {
                    continue;
                }
                let _ = back.send_to(&buf[..n], to).await;
            }
        });
    }
    {
        let (front, back, cut, client) = (front.clone(), back.clone(), cut.clone(), client.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _)) = back.recv_from(&mut buf).await {
                let to = *client.lock().unwrap();
                if cut.load(Ordering::Relaxed) || (lossy.lock().unwrap())() {
                    continue;
                }
                if let Some(to) = to {
                    let _ = front.send_to(&buf[..n], to).await;
                }
            }
        });
    }
    Link { addr, cut }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_link_is_an_interruption_and_the_next_session_resumes() {
    use std::sync::atomic::Ordering;
    let s = Scratch::new("link");
    let src = s.dir("src");
    let root = src.join("data");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("big.bin"), fill(48 * 1024 * 1024 + 5, 11)).unwrap();
    std::fs::write(root.join("note.txt"), b"x").unwrap();
    let mut interrupted = 0;
    for (round, frac) in [0.2, 0.6].into_iter().enumerate() {
        let dest = s.dir(&format!("dest{round}"));
        let cfg = NetConfig {
            idle_timeout: Duration::from_secs(2),
            keep_alive: Duration::from_millis(500),
        };
        let p = pair(cfg);
        let relay = link(p.recv_addr, 1).await; // one percent loss all along
        let r_progress = Progress::new();
        let (opts_r, recv_ep, rp) = (
            ReceiveOptions::new(&dest, "receiver", p.r_id.fingerprint()).accept_all(),
            p.receiver.clone(),
            r_progress.clone(),
        );
        let incoming = tokio::spawn(async move {
            let conn = recv_ep.accept().await.unwrap().await.unwrap();
            receive(&conn, &opts_r, rp, CancelToken::new()).await
        });
        let conn = connect(&p.sender, relay.addr).await.unwrap();
        let plan = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
        let total = plan.manifest().total_bytes();
        let sending = tokio::spawn({
            let (conn, fp) = (conn.clone(), p.s_id.fingerprint());
            let plan = plan.clone();
            async move {
                send(
                    &conn,
                    plan,
                    &SendOptions::new("sender", fp),
                    Progress::new(),
                    CancelToken::new(),
                )
                .await
            }
        });
        while r_progress.done_bytes.load(Ordering::Relaxed) < (total as f64 * frac) as u64 {
            if incoming.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        relay.cut.store(true, Ordering::Relaxed); // the cable is pulled
        let (sent, got) = (sending.await.unwrap(), incoming.await.unwrap());
        if sent.is_ok() && got.is_ok() {
            continue; // finished before the cut: nothing to resume
        }
        interrupted += 1;
        assert!(
            matches!(sent, Err(HopError::Connection(_))),
            "sender: {sent:?}"
        );
        assert!(
            matches!(got, Err(HopError::Connection(_))),
            "receiver: {got:?}"
        );
        // The state folder is still there: an interruption keeps what arrived.
        assert!(std::fs::read_dir(&dest).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".hop-")
        }));
        // The cable is back (a direct session, same identities).
        let (sent, got) = run(&p, Arc::new(SendPlan::new(&[root.clone()]).unwrap()), &dest).await;
        assert!(
            sent.is_ok() && got.is_ok(),
            "round {round}: {sent:?} / {got:?}"
        );
        assert!(
            got.unwrap().resumed_bytes > 0,
            "round {round} resumed nothing"
        );
        same_tree(&root, &dest.join("data"));
    }
    assert!(interrupted > 0, "no round was actually interrupted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_by_the_receiving_user_deletes_the_partial_files() {
    use std::sync::atomic::Ordering;
    let s = Scratch::new("cancel");
    let src = s.dir("src");
    let dest = s.dir("dest");
    let root = src.join("pack");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("zbig.bin"), fill(64 * 1024 * 1024, 12)).unwrap();
    for i in 0..400 {
        std::fs::write(
            root.join(format!("a{i:03}.txt")),
            fill(500 + i * 11, i as u64),
        )
        .unwrap();
    }
    let plan = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
    let p = pair(NetConfig::default());
    let cancel = CancelToken::new();
    let r_progress = Progress::new();
    let (opts_r, recv_ep, rp, c2) = (
        ReceiveOptions::new(&dest, "receiver", p.r_id.fingerprint()).accept_all(),
        p.receiver.clone(),
        r_progress.clone(),
        cancel.clone(),
    );
    let incoming = tokio::spawn(async move {
        let conn = recv_ep.accept().await.unwrap().await.unwrap();
        receive(&conn, &opts_r, rp, c2).await
    });
    let conn = connect(&p.sender, p.recv_addr).await.unwrap();
    let sending = tokio::spawn({
        let (conn, fp) = (conn.clone(), p.s_id.fingerprint());
        async move {
            send(
                &conn,
                plan,
                &SendOptions::new("sender", fp),
                Progress::new(),
                CancelToken::new(),
            )
            .await
        }
    });
    while r_progress.done_bytes.load(Ordering::Relaxed) < 8 * 1024 * 1024 && !incoming.is_finished()
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    cancel.cancel();
    assert!(matches!(incoming.await.unwrap(), Err(HopError::Cancelled)));
    let sent = sending.await.unwrap();
    assert!(matches!(sent, Err(HopError::PeerCancelled)), "{sent:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Finished small files stay and are right; nothing half-done and no Hop
    // name is left anywhere.
    fn walk(dir: &Path, root: &Path, dest: &Path, kept: &mut usize) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".hop-"),
                "left behind: {}",
                e.path().display()
            );
            if e.path().is_dir() {
                walk(&e.path(), root, dest, kept);
            } else {
                let rel = e.path().strip_prefix(dest).unwrap().to_owned();
                let orig = root.parent().unwrap().join(rel);
                assert!(
                    std::fs::read(e.path()).unwrap() == std::fs::read(&orig).unwrap(),
                    "{} is partial",
                    e.path().display()
                );
                *kept += 1;
            }
        }
    }
    let mut kept = 0;
    walk(&dest, &root, &dest, &mut kept);
    assert!(
        !dest.join("pack/zbig.bin").exists(),
        "the big partial file must be gone"
    );
    eprintln!("cancel kept {kept} finished small files");
}

fn gb_from_env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// 50,000 small files. Ignored by default (it is a measurement); run with
/// `cargo test --release --test transfer fifty_thousand -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a measurement; writes tens of thousands of files"]
async fn fifty_thousand_small_files() {
    let s = Scratch::new("small");
    let n = gb_from_env("ATLAS_HOP_SMALL_FILES", 50_000);
    // A tree kept between runs (ATLAS_HOP_SRC_TREE) lets robocopy be timed on
    // the identical files.
    let (root, keep) = match std::env::var_os("ATLAS_HOP_SRC_TREE") {
        Some(k) => (PathBuf::from(k), true),
        None => (s.dir("src").join("tree"), false),
    };
    if !root.exists() {
        let t0 = std::time::Instant::now();
        for d in 0..(n / 500).max(1) {
            let dir = root.join(format!("d{d:03}"));
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..500 {
                let len = 200 + ((d * 500 + i) * 7919) % 6000;
                std::fs::write(
                    dir.join(format!("f{i:04}.dat")),
                    fill(len as usize, d * 500 + i),
                )
                .unwrap();
            }
        }
        eprintln!("created {n} files in {:?}", t0.elapsed());
    }
    let _ = keep;
    let dest = s.dir("dest");
    let p = pair(NetConfig::default());
    let t = std::time::Instant::now();
    let plan = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
    let walked = t.elapsed();
    let (sent, got) = run(&p, plan, &dest).await;
    let took = t.elapsed();
    assert!(sent.is_ok() && got.is_ok(), "{sent:?} / {got:?}");
    let got = got.unwrap();
    eprintln!(
        "{n} files, {} MB: walk {:?}, whole transfer {:?} ({:.0} files/s, {:.0} MB/s)",
        got.bytes / 1_000_000,
        walked,
        took,
        n as f64 / took.as_secs_f64(),
        got.bytes as f64 / 1e6 / took.as_secs_f64()
    );
    same_tree(&root, &dest.join("tree"));
}

/// One big file (default 20 GB, `ATLAS_HOP_BIG_GB`), created without writing
/// it all (a sparse file reads as zeros), with marker blocks that make each
/// region different. Run with `--release -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a measurement; moves tens of gigabytes"]
async fn one_big_sparse_file() {
    use std::io::{Seek, SeekFrom, Write};
    let s = Scratch::new("big");
    let src = s.dir("src");
    let dest = s.dir("dest");
    let size = gb_from_env("ATLAS_HOP_BIG_GB", 20) * 1_000_000_000 + 12_345;
    let file = src.join("huge.bin");
    {
        let mut f = std::fs::File::create(&file).unwrap();
        f.set_len(size).unwrap();
        for k in 0..64u64 {
            f.seek(SeekFrom::Start(k * (size / 64))).unwrap();
            f.write_all(&fill(100_000, k)).unwrap();
        }
        f.seek(SeekFrom::Start(size - 4)).unwrap();
        f.write_all(b"END!").unwrap();
    }
    let p = pair(NetConfig::default());
    let plan = Arc::new(SendPlan::new(&[file.clone()]).unwrap());
    let t = std::time::Instant::now();
    let (sent, got) = run(&p, plan, &dest).await;
    let took = t.elapsed();
    assert!(sent.is_ok() && got.is_ok(), "{sent:?} / {got:?}");
    eprintln!(
        "{} bytes in {:?}: {:.0} MB/s",
        size,
        took,
        size as f64 / 1e6 / took.as_secs_f64()
    );
    let out = dest.join("huge.bin");
    assert_eq!(std::fs::metadata(&out).unwrap().len(), size);
    use std::io::Read;
    let (mut a, mut b) = (
        std::fs::File::open(&file).unwrap(),
        std::fs::File::open(&out).unwrap(),
    );
    for k in 0..64u64 {
        let (mut x, mut y) = (vec![0u8; 100_000], vec![0u8; 100_000]);
        a.seek(SeekFrom::Start(k * (size / 64))).unwrap();
        b.seek(SeekFrom::Start(k * (size / 64))).unwrap();
        a.read_exact(&mut x).unwrap();
        b.read_exact(&mut y).unwrap();
        assert!(x == y, "block {k}");
    }
}

fn state_dir_of(dest: &Path) -> PathBuf {
    std::fs::read_dir(dest)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.is_dir()
                && p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".hop-")
        })
        .expect("an interrupted transfer leaves its state folder")
}

/// After a cut, damage what the receiver kept, then resume: the bytes that
/// arrive must still be the source's. Bytes the journal claims are re-hashed
/// from the part file, so damage there costs a resend, never a bad file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damaged_state_is_never_trusted() {
    let s = Scratch::new("damage");
    let src = s.dir("src");
    let root = src.join("data");
    std::fs::create_dir_all(&root).unwrap();
    let size = 40 * 1024 * 1024 + 7;
    std::fs::write(root.join("big.bin"), fill(size, 21)).unwrap();
    for (round, damage) in [
        "flip a byte in every chunk",
        "truncate the part",
        "flip a byte in the journal",
        "delete the journal",
    ]
    .into_iter()
    .enumerate()
    {
        let dest = s.dir(&format!("dest{round}"));
        let p = pair(NetConfig::default());
        let plan = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
        let finished = run_and_cut(&p, plan, &dest, (size as f64 * 0.6) as u64).await;
        assert!(!finished, "round {round}: the cut missed");
        let dir = state_dir_of(&dest);
        let part = dir.join("0.part");
        match round {
            0 => {
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&part)
                    .unwrap();
                for k in 0..11u64 {
                    let at = k * 4 * 1024 * 1024 + 5;
                    let mut b = [0u8; 1];
                    atlas_hop::fsx::read_exact_at(&f, &mut b, at).unwrap();
                    atlas_hop::fsx::write_all_at(&f, &[b[0] ^ 0x55], at).unwrap();
                }
            }
            1 => std::fs::OpenOptions::new()
                .write(true)
                .open(&part)
                .unwrap()
                .set_len(size as u64 / 2)
                .unwrap(),
            2 => {
                let j = dir.join("journal");
                let mut bytes = std::fs::read(&j).unwrap();
                let mid = bytes.len() / 2;
                bytes[mid] ^= 0x01;
                std::fs::write(&j, bytes).unwrap();
            }
            _ => std::fs::remove_file(dir.join("journal")).unwrap(),
        }
        let plan = Arc::new(SendPlan::new(&[root.clone()]).unwrap());
        let (sent, got) = run(&p, plan, &dest).await;
        assert!(sent.is_ok() && got.is_ok(), "{damage}: {sent:?} / {got:?}");
        eprintln!(
            "{damage}: resumed {} bytes",
            got.as_ref().unwrap().resumed_bytes
        );
        if round < 2 {
            assert_eq!(
                got.unwrap().resumed_bytes,
                0,
                "{damage}: damaged chunks must not be trusted"
            );
        }
        let dest_data = if round == 3 {
            // With no journal the receiver starts fresh; the old top-level
            // folder is not touched, so the new copy is numbered.
            dest.join("data (2)")
        } else {
            dest.join("data")
        };
        same_tree(&root, &dest_data);
    }
}

/// A peer the policy does not list cannot complete a handshake, in either
/// direction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinning_refuses_unlisted_peers_both_ways() {
    use atlas_hop::tls::AllowList;
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let cfg = NetConfig::default();
    let (a, b, stranger) = (
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
    );
    // The client lists a stranger, not the server: the client refuses the server.
    let server = endpoint(&b, Arc::new(AllowAll), lo, cfg).unwrap();
    let client = endpoint(
        &a,
        Arc::new(AllowList(vec![stranger.fingerprint()])),
        lo,
        cfg,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let accepting = tokio::spawn({
        let server = server.clone();
        async move {
            if let Some(i) = server.accept().await {
                let _ = i.await;
            }
        }
    });
    assert!(
        connect(&client, addr).await.is_err(),
        "client must refuse an unlisted server"
    );
    accepting.abort();
    // The server lists a stranger, not the client: it refuses the client.
    let server = endpoint(
        &b,
        Arc::new(AllowList(vec![stranger.fingerprint()])),
        lo,
        cfg,
    )
    .unwrap();
    let client = endpoint(&a, Arc::new(AllowAll), lo, cfg).unwrap();
    let addr = server.local_addr().unwrap();
    let accepting = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.unwrap().await }
    });
    // TLS 1.3 completes on the client first; the server then closes the
    // connection, so the first use of it fails.
    let used = match connect(&client, addr).await {
        Err(_) => false,
        Ok(conn) => {
            let used = async {
                let (mut tx, _rx) = conn.open_bi().await.ok()?;
                tx.write_all(b"x").await.ok()?;
                conn.closed().await;
                Some(())
            };
            tokio::time::timeout(Duration::from_secs(3), used)
                .await
                .is_ok_and(|r| r.is_none())
                || conn.close_reason().is_some()
        }
    };
    assert!(
        accepting.await.unwrap().is_err(),
        "the server must not accept an unlisted client"
    );
    let _ = used;
}

/// How fast the disk itself creates small files, with and without the extra
/// steps the receiver takes. A yardstick for the 50,000-file measurement.
#[test]
#[ignore = "a measurement"]
fn small_file_floor() {
    let s = Scratch::new("floor");
    let d = s.dir("d");
    let st = s.dir("state");
    let data = fill(3000, 1);
    let n = 3000;
    let t = std::time::Instant::now();
    for i in 0..n {
        std::fs::write(d.join(format!("a{i}")), &data).unwrap();
    }
    eprintln!("plain write: {:?} per file", t.elapsed() / n);
    let t = std::time::Instant::now();
    for i in 0..n {
        let p = st.join(format!("{i}.part"));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .unwrap();
        f.metadata().unwrap();
        f.set_len(3000).unwrap();
        atlas_hop::fsx::write_all_at(&f, &data, 0).unwrap();
        f.set_modified(std::time::SystemTime::now()).unwrap();
        drop(f);
        std::fs::rename(&p, d.join(format!("b{i}"))).unwrap();
    }
    eprintln!("receiver sequence: {:?} per file", t.elapsed() / n);
    let t = std::time::Instant::now();
    for i in 0..n {
        let p = st.join(format!("c{i}.part"));
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .unwrap();
        atlas_hop::fsx::write_all_at(&f, &data, 0).unwrap();
        drop(f);
        std::fs::rename(&p, d.join(format!("c{i}"))).unwrap();
    }
    eprintln!("create+write+rename: {:?} per file", t.elapsed() / n);
    // Many parts at once, then all renamed (what the receiver does when the
    // data runs ahead of the file-done frames).
    let st2 = s.dir("state2");
    let d2 = s.dir("d2");
    for i in 0..n {
        let f = std::fs::File::create(st2.join(format!("{i}.part"))).unwrap();
        atlas_hop::fsx::write_all_at(&f, &data, 0).unwrap();
    }
    let t = std::time::Instant::now();
    for i in 0..n {
        std::fs::rename(st2.join(format!("{i}.part")), d2.join(format!("{i}"))).unwrap();
    }
    eprintln!(
        "rename out of a folder holding {n}: {:?} per file",
        t.elapsed() / n
    );
    // Same, but the part sits next to its final place.
    let t = std::time::Instant::now();
    for i in 0..n {
        let p = d2.join(format!("x{i}.part"));
        std::fs::write(&p, &data).unwrap();
        std::fs::rename(&p, d2.join(format!("x{i}"))).unwrap();
    }
    eprintln!(
        "write + rename in the final folder: {:?} per file",
        t.elapsed() / n
    );
    // The same, from 16 threads at once.
    for (label, rename) in [
        ("direct write", false),
        ("write + rename", true),
        ("part in a shared state folder + rename", true),
    ] {
        let base = s.dir(&format!(
            "par-{}",
            label.replace(' ', "-").replace('+', "p")
        ));
        let shared_state = s.dir(&format!("shared-{}", label.len()));
        let t = std::time::Instant::now();
        std::thread::scope(|sc| {
            for th in 0..16usize {
                let (base, data, shared_state) = (&base, &data, &shared_state);
                sc.spawn(move || {
                    let dir = base.join(format!("t{th}"));
                    std::fs::create_dir_all(&dir).unwrap();
                    for i in 0..(n as usize / 16) {
                        if rename {
                            let p = if label.starts_with("part in") {
                                shared_state.join(format!("{th}-{i}.part"))
                            } else {
                                dir.join(format!("f{i}.part"))
                            };
                            std::fs::write(&p, data).unwrap();
                            std::fs::rename(&p, dir.join(format!("f{i}"))).unwrap();
                        } else {
                            std::fs::write(dir.join(format!("f{i}")), data).unwrap();
                        }
                    }
                });
            }
        });
        eprintln!(
            "16 threads, {label}: {:?} per file overall",
            t.elapsed() / n
        );
    }
}

/// A policy that can be flipped while the endpoints live (H2's "forget this
/// device"). It must be consulted on *every* connection: a TLS session ticket
/// from an earlier handshake must not let a forgotten peer skip the check.
struct Flip(std::sync::atomic::AtomicBool);

impl atlas_hop::tls::PeerPolicy for Flip {
    fn allow(&self, _: &atlas_hop::tls::Fingerprint) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forgotten_peer_cannot_resume_a_tls_session() {
    use std::sync::atomic::Ordering;
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let cfg = NetConfig::default();
    let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let server_policy = Arc::new(Flip(true.into()));
    let client_policy = Arc::new(Flip(true.into()));
    let server = endpoint(&b, server_policy.clone(), lo, cfg).unwrap();
    let client = endpoint(&a, client_policy.clone(), lo, cfg).unwrap();
    let addr = server.local_addr().unwrap();
    let accepting = tokio::spawn({
        let server = server.clone();
        async move {
            while let Some(i) = server.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = i.await {
                        // Hold it open a moment, as a real session would.
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        drop(conn);
                    }
                });
            }
        }
    });
    // First connection: allowed. Let tickets arrive, then close.
    let c1 = connect(&client, addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    c1.close(0u32.into(), b"done");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Both sides forget each other.
    server_policy.0.store(false, Ordering::SeqCst);
    client_policy.0.store(false, Ordering::SeqCst);
    let second = connect(&client, addr).await;
    assert!(
        second.is_err(),
        "a forgotten peer must fail the handshake, not resume"
    );
    accepting.abort();
}
