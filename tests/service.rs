// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The listener's rules end to end: who may connect, what an unpaired device
//! may do (pair, and nothing else), consent, "always accept", forgetting.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::print_stderr
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atlas_hop::net::{self, Expect, NetConfig};
use atlas_hop::pair::{PairPeer, PairPrompt, PairUi};
use atlas_hop::plan::SendPlan;
use atlas_hop::recv::Offer;
use atlas_hop::send::{SendOptions, send};
use atlas_hop::service::{Decision, Service, ServiceConfig, ServiceUi};
use atlas_hop::session::{CancelToken, HopError, Progress};
use atlas_hop::tls::{AllowAll, Identity};
use atlas_hop::trust::{TrustStore, TrustedDevice, Visibility};

struct Ui {
    pair_ok: bool,
    decision: Mutex<Decision>,
    offers: AtomicUsize,
    codes: Mutex<Vec<String>>,
}

impl Ui {
    fn new(pair_ok: bool, decision: Decision) -> Arc<Self> {
        Arc::new(Self {
            pair_ok,
            decision: Mutex::new(decision),
            offers: AtomicUsize::new(0),
            codes: Mutex::new(Vec::new()),
        })
    }
}

impl PairUi for Ui {
    fn request(&self, _: &PairPeer, _: &CancelToken) -> bool {
        self.pair_ok
    }
    fn confirm(&self, p: &PairPrompt) -> bool {
        self.codes.lock().unwrap().push(p.code.clone());
        self.pair_ok
    }
}

impl ServiceUi for Ui {
    fn offer(&self, _: &TrustedDevice, _: &Offer) -> Decision {
        self.offers.fetch_add(1, Ordering::SeqCst);
        *self.decision.lock().unwrap()
    }
}

struct Peer {
    svc: Service,
    ui: Arc<Ui>,
    dest: PathBuf,
    addr: SocketAddr,
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hop-svc-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn peer(tag: &str, vis: Visibility, ui: Arc<Ui>) -> Peer {
    let dest = scratch(&format!("{tag}-dest"));
    let svc = Service::start(
        Identity::generate().unwrap(),
        Arc::new(TrustStore::in_memory(vis)),
        ui.clone(),
        ServiceConfig {
            name: tag.to_owned(),
            dest: dest.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            net: NetConfig::default(),
            discovery: false,
            verify_finished: false,
        },
    )
    .unwrap();
    let addr = svc.local_addr().unwrap();
    Peer {
        svc,
        ui,
        dest,
        addr,
    }
}

fn source(tag: &str) -> PathBuf {
    let dir = scratch(&format!("{tag}-src"));
    std::fs::write(dir.join("a.txt"), b"hello hop").unwrap();
    dir.join("a.txt")
}

fn pair(a: &Peer, b: &Peer) {
    a.svc.pair(b.addr).wait().unwrap();
    assert!(a.svc.store().is_trusted(&b.svc.fingerprint()));
    assert!(b.svc.store().is_trusted(&a.svc.fingerprint()));
}

fn entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn pairing_then_sending_asks_once_and_always_accept_stops_the_asking() {
    let a = peer(
        "a",
        Visibility::TrustedOnly,
        Ui::new(true, Decision::Accept),
    );
    let b = peer(
        "b",
        Visibility::Everyone,
        Ui::new(true, Decision::AcceptAlways),
    );
    pair(&a, &b);
    assert_eq!(a.ui.codes.lock().unwrap()[0], b.ui.codes.lock().unwrap()[0]);

    let src = source("t1");
    // First offer: asked, and the answer is "always".
    let out = a
        .svc
        .send(&b.svc.fingerprint(), b.addr, std::slice::from_ref(&src))
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(out.files, 1);
    assert_eq!(b.ui.offers.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(b.dest.join("a.txt")).unwrap(), b"hello hop");
    assert!(
        b.svc
            .store()
            .get(&a.svc.fingerprint())
            .unwrap()
            .always_accept
    );
    // Second offer: not asked.
    a.svc
        .send(&b.svc.fingerprint(), b.addr, &[src])
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(b.ui.offers.load(Ordering::SeqCst), 1);
    assert!(b.dest.join("a (2).txt").exists() || b.dest.join("a.txt (2)").exists());
}

#[test]
fn a_declined_offer_leaves_nothing_behind() {
    let a = peer(
        "c",
        Visibility::TrustedOnly,
        Ui::new(true, Decision::Accept),
    );
    let b = peer("d", Visibility::Everyone, Ui::new(true, Decision::Decline));
    pair(&a, &b);
    let r = a
        .svc
        .send(&b.svc.fingerprint(), b.addr, &[source("t2")])
        .unwrap()
        .wait();
    assert!(matches!(r, Err(HopError::Declined)), "{r:?}");
    // The receiver tidies its lock file just after the sender sees the answer.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !entries(&b.dest).is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(entries(&b.dest).is_empty(), "{:?}", entries(&b.dest));
}

#[test]
fn an_unpaired_peer_can_do_nothing_but_pair() {
    // `everyone` lets the handshake through; the session layer must refuse.
    let b = peer("e", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let stranger = Identity::generate().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let result = rt.block_on(async {
        let ep = net::server_endpoint(
            &stranger,
            Arc::new(AllowAll),
            "127.0.0.1:0".parse().unwrap(),
            NetConfig::default(),
        )
        .unwrap();
        let conn = net::connect_expecting(
            &ep,
            &stranger,
            b.addr,
            Expect::Pairing,
            NetConfig::default(),
        )
        .await
        .unwrap();
        let plan = Arc::new(SendPlan::new(&[source("t3")]).unwrap());
        let opts = SendOptions::new("stranger", stranger.fingerprint());
        send(&conn, plan, &opts, Progress::new(), CancelToken::new()).await
    });
    assert!(
        result.is_err(),
        "an unpaired device's offer must fail: {result:?}"
    );
    assert!(
        entries(&b.dest).is_empty(),
        "nothing may appear: {:?}",
        entries(&b.dest)
    );
    assert_eq!(
        b.ui.offers.load(Ordering::SeqCst),
        0,
        "the user was never asked"
    );
}

#[test]
fn trusted_only_refuses_strangers_in_the_handshake_and_off_refuses_everyone() {
    let a = peer("f", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let b = peer("g", Visibility::Everyone, Ui::new(true, Decision::Accept));
    pair(&a, &b);
    let stranger = peer("h", Visibility::Everyone, Ui::new(true, Decision::Accept));
    b.svc.set_visibility(Visibility::TrustedOnly).unwrap();
    assert!(stranger.svc.pair(b.addr).wait().is_err());
    assert!(
        b.svc.store().list().len() == 1,
        "the stranger was not trusted"
    );
    // A trusted device still gets in.
    a.svc
        .send(&b.svc.fingerprint(), b.addr, &[source("t4")])
        .unwrap()
        .wait()
        .unwrap();
    b.svc.set_visibility(Visibility::Off).unwrap();
    let r = a
        .svc
        .send(&b.svc.fingerprint(), b.addr, &[source("t4b")])
        .unwrap()
        .wait();
    assert!(
        r.is_err(),
        "off receives nothing, even from a trusted device"
    );
}

#[test]
fn a_forgotten_device_is_refused_on_its_next_connection() {
    let a = peer("i", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let b = peer(
        "j",
        Visibility::TrustedOnly,
        Ui::new(true, Decision::Accept),
    );
    // b is trusted-only, so a (unpaired) cannot pair with it: pair the other way.
    b.svc.set_visibility(Visibility::Everyone).unwrap();
    pair(&a, &b);
    b.svc.set_visibility(Visibility::TrustedOnly).unwrap();
    a.svc
        .send(&b.svc.fingerprint(), b.addr, &[source("t5")])
        .unwrap()
        .wait()
        .unwrap();
    assert!(b.svc.store().forget(&a.svc.fingerprint()).unwrap());
    let r = a
        .svc
        .send(&b.svc.fingerprint(), b.addr, &[source("t5b")])
        .unwrap()
        .wait();
    assert!(matches!(r, Err(HopError::NotPaired)), "forgotten: {r:?}");
}

#[test]
fn a_sender_the_other_side_forgot_is_told_to_pair_again() {
    let a = peer("p", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let b = peer("q", Visibility::Everyone, Ui::new(true, Decision::Accept));
    pair(&a, &b);
    assert!(b.svc.store().forget(&a.svc.fingerprint()).unwrap());
    let r = a
        .svc
        .send(&b.svc.fingerprint(), b.addr, &[source("t5c")])
        .unwrap()
        .wait();
    assert!(matches!(r, Err(HopError::NotPaired)), "{r:?}");
    assert!(entries(&b.dest).is_empty());
}

#[test]
fn an_impostor_at_a_trusted_address_is_never_offered_a_file() {
    let a = peer("k", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let b = peer("l", Visibility::Everyone, Ui::new(true, Decision::Accept));
    pair(&a, &b);
    // Another device now answers at some other address; a is told it is b.
    let impostor = peer("m", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let r = a
        .svc
        .send(&b.svc.fingerprint(), impostor.addr, &[source("t6")])
        .unwrap()
        .wait();
    assert!(r.is_err(), "pinned handshake must fail: {r:?}");
    assert_eq!(impostor.ui.offers.load(Ordering::SeqCst), 0);
    assert!(entries(&impostor.dest).is_empty());
}

#[test]
fn sending_to_an_unpaired_device_is_refused_locally() {
    let a = peer("n", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let b = peer("o", Visibility::Everyone, Ui::new(true, Decision::Accept));
    let r = a.svc.send(&b.svc.fingerprint(), b.addr, &[source("t7")]);
    assert!(matches!(r, Err(HopError::Destination(_))));
}
