# atlas-hop

**Encrypted, resumable peer-to-peer file transfer between two computers.**

Hop sends files and folders straight from one computer to another on a local network: QUIC transport, pinned device certificates, chunk hashes, and a journal so that an interrupted transfer continues from the last verified chunk when the files are sent again. Pairing needs two people to compare a six-digit code.

**Status: 26.2.0-a is pre-release.** The wire parsers and the transfer engine are here: send and receive over QUIC with pinned mutual TLS (key exchange: the post-quantum hybrid X25519MLKEM768 between two peers that have it, plain X25519 with an older one), per-chunk hashing, and resume from a journal after any interruption. Discovery (mDNS announce and browse), pairing by a 6-digit code (commit-reveal over the TLS exporter, both users confirm), the trusted-device list, the visibility setting and per-offer consent are here too, behind `service::Service`: an unpaired device can do nothing but pair.

## Quick start

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_hop::net::NetConfig;
use atlas_hop::pair::{PairPeer, PairPrompt, PairUi};
use atlas_hop::recv::Offer;
use atlas_hop::service::{Decision, Service, ServiceConfig, ServiceUi};
use atlas_hop::session::CancelToken;
use atlas_hop::tls::Identity;
use atlas_hop::trust::{TrustStore, TrustedDevice, Visibility};

/// Asks the person at the keyboard.
fn ask(question: &str) -> bool {
    println!("{question} [y/N]");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).is_ok() && answer.trim() == "y"
}

struct Ui;

impl PairUi for Ui {
    fn request(&self, peer: &PairPeer, _: &CancelToken) -> bool {
        ask(&format!("\"{}\" asks to pair. Continue?", peer.name))
    }
    fn confirm(&self, prompt: &PairPrompt) -> bool {
        ask(&format!("Does the other screen show {}?", prompt.code))
    }
}

impl ServiceUi for Ui {
    fn offer(&self, from: &TrustedDevice, offer: &Offer) -> Decision {
        if ask(&format!("{} offers {} files. Accept?", from.name, offer.files)) {
            Decision::Accept
        } else {
            Decision::Decline
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let service = Service::start(
        Identity::load_or_create(Path::new("hop-identity"))?,
        Arc::new(TrustStore::open(Path::new("hop-trust"), Visibility::Everyone)?),
        Arc::new(Ui),
        ServiceConfig {
            name: "Kitchen PC".into(),
            dest: "Downloads".into(),
            bind: "0.0.0.0:0".parse()?,
            net: NetConfig::default(),
            discovery: true,
            verify_finished: false,
        },
    )?;
    println!("listening on {}", service.local_addr()?);
    loop {
        std::thread::park();
    }
}
```

`Service::pair`, `Service::nearby` and `Service::send` do the rest. The documentation has a page for each step and the security model.

## What is here

- **Engine** (`node`, `send`, `recv`, `net`, `tls`, `plan`): `Node::send(addr, roots)` and `Node::accept(options)` run a transfer on a runtime the crate owns and return a `Transfer` (progress, cancel, wait). The async core is `send::send` and `recv::receive` over a `quinn::Connection`. Large folders (up to about 4 million entries); 4 MiB chunks over several QUIC streams; each chunk BLAKE3-hashed by the receiver; files renamed into place only after their whole-file hash matches. **Interruptions resume**: after a dropped link, a crash or a restart, sending the same files again continues from the last verified chunk (`journal`); a cancel by either user deletes the partial files. A name that already exists in the destination when the offer arrives is received under a new name, and names the destination cannot hold are renamed (`names`). A file created under one of the chosen names after that is replaced, so receive into a folder nothing else writes to.

- **Wire frames** (`frame`): `type | length | payload`, with a length cap per type checked before any allocation. Hello, manifest pages, reply, chunk, file-done and cancel frames, with encoders and parsers.
- **Manifest** (`manifest`): the list of files a sender offers, sent in pages so 50,000 files do not need one giant frame. The builder refuses duplicate paths, a file that is the parent of another entry, overflowing sizes and wrong totals.
- **Path rules** (`path`): refuses `..`, absolute paths, drive letters, backslashes, colons (NTFS streams), control characters and dot-and-space names. Names a particular receiver cannot hold (`CON`, `a?b`, case-only duplicates) are *classified* for the receiver's filesystem, not rejected.
- **Chunk maths** (`chunk_count`, `chunk_len`): 4 MiB chunks, checked at the edges.

```rust
use atlas_hop::manifest::{Entry, ManifestBuilder};
use atlas_hop::path::TargetPolicy;

let mut builder = ManifestBuilder::new();
builder.add_page(vec![Entry::file("photos/a.jpg", 5_000_000, 1_700_000_000_000)])?;
let manifest = builder.finish(1, 1, 5_000_000)?;
assert!(manifest.check_target(TargetPolicy::WINDOWS).is_empty());
```

## Safety and robustness

- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
- **Network bytes are hostile.** Every length, count and index is validated before use. Errors are returned, never a panic, an unchecked index or an unbounded loop. Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` lints are denied for the library.
- **Fuzzed.** `cargo-fuzz` targets in `fuzz/` feed frame streams to the parsers and the manifest builder (`frames`) and arbitrary bytes to the resume journal parser (`journal`).
- **Pinned, mutual TLS 1.3** (Ed25519 certificates, ALPN `hop/1`); the handshake signature is verified, the peer's certificate fingerprint is checked by your `PeerPolicy`.
- **Not yet:** sparse-aware transfer, symbolic links, permissions and extended attributes, internet reach.

## Install

```toml
[dependencies]
atlas-hop = "26.2.0-a"
```

Building needs a C compiler (the TLS library, AWS-LC, is C).

## Licence

MIT OR Apache-2.0, at your option.
