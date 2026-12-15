// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! A command-line Hop peer for hand tests between two real processes
//! (two machines, Windows and WSL, two profiles).
//!
//! ```text
//! hop_peer listen --state DIR --dest DIR [--name N] [--bind ADDR] [--discovery]
//! hop_peer pair   --state DIR --to ADDR [--name N]
//! hop_peer send   --state DIR --to ADDR PATH...
//! hop_peer nearby --state DIR [--secs 6]
//! ```
//!
//! `listen` accepts every pairing and every offer (a test tool, not a policy).
//! `send` sends to the first paired device.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::cast_precision_loss
)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use atlas_hop::net::NetConfig;
use atlas_hop::pair::{PairPeer, PairPrompt, PairUi};
use atlas_hop::recv::{Offer, ReceiveOutcome};
use atlas_hop::service::{Decision, Service, ServiceConfig, ServiceUi};
use atlas_hop::session::{CancelToken, HopError, Progress};
use atlas_hop::tls::{Identity, hex};
use atlas_hop::trust::{TrustStore, TrustedDevice, Visibility};

struct Ui;

impl PairUi for Ui {
    fn request(&self, p: &PairPeer, _: &CancelToken) -> bool {
        println!("PAIR-REQUEST from {} {}", p.name, hex(&p.fingerprint));
        true
    }
    fn confirm(&self, p: &PairPrompt) -> bool {
        println!("PAIR-CODE {} peer {}", p.code, p.peer.name);
        true
    }
}

impl ServiceUi for Ui {
    fn offer(&self, from: &TrustedDevice, o: &Offer) -> Decision {
        println!(
            "OFFER from {}: {} files, {} bytes, resumable {}",
            from.name, o.files, o.bytes, o.resumable
        );
        Decision::AcceptAlways
    }
    fn receive_started(&self, from: &TrustedDevice, p: Arc<Progress>, _: CancelToken) {
        println!("RECEIVE-START from {}", from.name);
        let t0 = Instant::now();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let (d, t) = (
                    p.done_bytes.load(Ordering::Relaxed),
                    p.total_bytes.load(Ordering::Relaxed),
                );
                println!("RECV-PROGRESS {d}/{t} {:.1}s", t0.elapsed().as_secs_f64());
                if t > 0 && d >= t {
                    break;
                }
            }
        });
    }
    fn receive_ended(&self, from: &TrustedDevice, r: &Result<ReceiveOutcome, HopError>) {
        match r {
            Ok(o) => println!(
                "RECEIVE-DONE from {}: {} files {} bytes resumed {}",
                from.name, o.files, o.bytes, o.resumed_bytes
            ),
            Err(e) => println!("RECEIVE-ENDED from {}: {e:?}", from.name),
        }
    }
}

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_default();
    let state = PathBuf::from(arg(&args, "--state").expect("--state DIR"));
    std::fs::create_dir_all(&state).unwrap();
    let identity = Identity::load_or_create(&state.join("identity")).unwrap();
    let store = Arc::new(TrustStore::open(&state.join("trust"), Visibility::Everyone).unwrap());
    let dest = PathBuf::from(
        arg(&args, "--dest").unwrap_or_else(|| state.join("in").display().to_string()),
    );
    std::fs::create_dir_all(&dest).unwrap();
    let svc = Service::start(
        identity,
        store.clone(),
        Arc::new(Ui),
        ServiceConfig {
            name: arg(&args, "--name").unwrap_or_else(|| "hop-peer".into()),
            dest,
            bind: arg(&args, "--bind")
                .unwrap_or_else(|| "0.0.0.0:0".into())
                .parse()
                .unwrap(),
            net: NetConfig::default(),
            discovery: cmd == "nearby" || args.iter().any(|a| a == "--discovery"),
            verify_finished: true,
        },
    )
    .unwrap();
    println!(
        "FINGERPRINT {} ADDR {}",
        hex(&svc.fingerprint()),
        svc.local_addr().unwrap()
    );
    let to = || -> SocketAddr { arg(&args, "--to").expect("--to ADDR").parse().unwrap() };
    match cmd.as_str() {
        "listen" => loop {
            std::thread::sleep(Duration::from_secs(3600));
        },
        "pair" => match svc.pair(to()).wait() {
            Ok(d) => println!("PAIRED {} {}", d.name, hex(&d.fingerprint)),
            Err(e) => {
                println!("PAIR-FAILED {e:?}");
                std::process::exit(1);
            }
        },
        "nearby" => {
            let secs: u64 = arg(&args, "--secs")
                .and_then(|s| s.parse().ok())
                .unwrap_or(6);
            std::thread::sleep(Duration::from_secs(secs));
            for n in svc.nearby() {
                println!(
                    "NEARBY {} {:?} trusted {}",
                    n.name,
                    n.addrs,
                    n.trusted.is_some()
                );
            }
        }
        "send" => {
            let roots: Vec<PathBuf> = args
                .iter()
                .skip_while(|a| *a != "--to")
                .skip(2)
                .map(PathBuf::from)
                .collect();
            let dev = store.list().into_iter().next().expect("no paired device");
            let t0 = Instant::now();
            let tr = svc.send(&dev.fingerprint, to(), &roots).unwrap();
            let p = tr.progress().clone();
            let watcher = std::thread::spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    println!(
                        "SEND-PROGRESS {}/{}",
                        p.done_bytes.load(Ordering::Relaxed),
                        p.total_bytes.load(Ordering::Relaxed)
                    );
                }
            });
            let r = tr.wait();
            let secs = t0.elapsed().as_secs_f64();
            match r {
                Ok(o) => println!(
                    "SEND-DONE files {} bytes {} resumed {} secs {:.2} MBps {:.1} files/s {:.0}",
                    o.files,
                    o.bytes,
                    o.resumed_bytes,
                    secs,
                    (o.bytes - o.resumed_bytes) as f64 / 1e6 / secs,
                    o.files as f64 / secs
                ),
                Err(e) => {
                    println!("SEND-FAILED {e:?} after {secs:.2}s");
                    std::process::exit(2);
                }
            }
            drop(watcher);
        }
        _ => eprintln!("commands: listen pair send nearby"),
    }
}
