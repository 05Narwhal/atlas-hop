## How the pieces fit

Hop sends files and folders straight from one computer to another over QUIC. There is no server in the middle. The API is blocking: the crate runs its own `tokio` runtime, and your program calls it from ordinary threads.

A program needs four things to take part:

| Piece | Type | What it is |
|---|---|---|
| An identity | [`Identity`](tls::Identity) | a key and a self-signed certificate, made once and kept |
| The devices it trusts | [`TrustStore`](trust::TrustStore) | filled by pairing, and saved to a file |
| Your user interface | [`ServiceUi`](service::ServiceUi) | the questions only a person can answer |
| The service | [`Service`](service::Service) | listens, announces, pairs, sends and receives |

The order of events between two computers that have never met:

1. Both start a [`Service`](service::Service).
2. They find each other on the local network, or one is given the other's address.
3. One starts a pairing. Both people compare a six-digit code.
4. From then on either can send files to the other. The receiver is asked about each offer, unless it chose to accept everything from that device.
5. An interrupted transfer continues when the same files are sent again.

### Two ways in

[`Service`](service::Service) is the one to use. It refuses everything an unpaired device is not allowed to do.

[`Node`](node::Node) and the async functions [`send::send`] and [`recv::receive`] are the engine underneath. They have **no pairing gate**: they admit whatever the [`PeerPolicy`](tls::PeerPolicy) you give them admits, and accept offers as your [`ReceiveOptions`](recv::ReceiveOptions) say. They are for tests and tools.

The `examples/hop_peer.rs` program is a command-line peer for trying two real machines. It accepts every pairing and every offer, so do not run it on a network you do not trust.

## Starting a service

Make the identity and the trust store once, then start the service. Keep both files: a new identity means every device has to pair again.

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

fn ask(question: &str) -> bool {
    println!("{question} [y/N]");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).is_ok() && answer.trim() == "y"
}

struct Ui;

impl PairUi for Ui {
    fn request(&self, peer: &PairPeer, _cancel: &CancelToken) -> bool {
        ask(&format!("\"{}\" asks to pair. Continue?", peer.name))
    }
    fn confirm(&self, prompt: &PairPrompt) -> bool {
        ask(&format!("Does the other screen show {}?", prompt.code))
    }
}

impl ServiceUi for Ui {
    fn offer(&self, from: &TrustedDevice, offer: &Offer) -> Decision {
        let question = format!("{}: {} files, {} bytes?", from.name, offer.files, offer.bytes);
        if ask(&question) {
            Decision::Accept
        } else {
            Decision::Decline
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::load_or_create(Path::new("hop-identity"))?;
    let store = Arc::new(TrustStore::open(Path::new("hop-trust"), Visibility::Everyone)?);
    let service = Service::start(
        identity,
        store,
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

The destination folder must exist. Every method of your interface may block: each call runs on its own thread.

| Setting | Meaning |
|---|---|
| `name` | what other devices see |
| `dest` | where received files go |
| `bind` | the address to listen on; port 0 picks a free one |
| `net` | idle timeout (15 seconds by default) and keep-alive (4 seconds) |
| `discovery` | announce and browse with mDNS |
| `verify_finished` | on resume, hash finished files again instead of trusting size and time |

[`set_name`](service::Service::set_name), [`set_dest`](service::Service::set_dest) and [`set_visibility`](service::Service::set_visibility) change settings while it runs. Dropping the service stops it.

Two more calls tell you how a receive is going. `receive_started` gives a [`Progress`](session::Progress) and a [`CancelToken`](session::CancelToken); it is called when a paired device opens a transfer, before the offer is asked, and it must return quickly because the transfer waits for it. `receive_ended` gives the result.

## Finding devices

With discovery on, the service announces itself over mDNS as `_hop._udp.local.` and lists the others.

```rust,no_run
use atlas_hop::service::Service;

fn list(service: &Service) {
    if let Some(why) = service.discovery_error() {
        println!("no discovery: {why}");
    }
    for device in service.nearby() {
        let known = if device.trusted.is_some() { "paired" } else { "new" };
        println!("{} ({known}) at {:?}", device.name, device.addrs);
    }
}
```

A network that blocks multicast hides devices from each other. You can still pair and send by address.

### Visibility

[`Visibility`](trust::Visibility) decides who may reach this device.

| Setting | Announced | Who may connect |
|---|---|---|
| `Off` | no | nobody; sending from this device still works |
| `TrustedOnly` | without a name | paired devices |
| `Everyone` | with the name | anyone, but an unpaired device can only ask to pair |

A change applies to new connections. It does not stop a transfer that is running. The setting is not saved in the trust file: you give it each time you open the store.

### What an announcement says

It carries a protocol version, the first 16 bytes of the certificate fingerprint and, for `Everyone`, the device name. The fingerprint never changes, so **anyone on the network can recognise a device by it**, even with `TrustedOnly`. Use `Off` to stay unannounced.

An announcement is only a hint. A paired device is shown under the name you know it by. A copied fingerprint prefix can make a stranger appear in the list as that device, but the connection checks the whole fingerprint and fails. At most 256 devices are remembered.

## Pairing

Pairing is how two devices learn to trust each other's certificate. It needs `Everyone` visibility on the side that answers.

```rust,no_run
use std::net::SocketAddr;

use atlas_hop::service::Service;

fn pair(service: &Service, addr: SocketAddr) {
    // Blocks until both people have answered. Not for a UI thread.
    match service.pair(addr).wait() {
        Ok(device) => println!("paired with {}", device.name),
        Err(e) => println!("not paired: {e}"),
    }
}
```

What happens:

1. The answering side is asked whether to continue ([`PairUi::request`](pair::PairUi::request)). Nothing is sent back before that.
2. Each side sends a commitment to a random number.
3. Only then does each side reveal its number.
4. Both compute a six-digit code from the numbers, both certificate fingerprints and a secret of this TLS session.
5. Each person compares the code with the other screen ([`PairUi::confirm`](pair::PairUi::confirm)).
6. A device is stored only when **both** said yes.

**The comparison is the security.** Software cannot check it. A person who says yes without looking has no protection against someone in the middle. With the check, an attacker in the middle holds two sessions that give two codes. It has to guess, and gets one chance in a million for each attempt.

The name shown in a request is whatever the other side claims. It proves nothing.

Limits on the answering side:

- one pairing at a time;
- after three failed attempts within a minute, pairing is locked until the oldest is a minute old. A refusal counts, so a stranger on the network can cause this lock;
- a person has two minutes to answer.

### The trusted devices

```rust,no_run
use atlas_hop::trust::{TrustError, TrustStore};

fn tidy(store: &TrustStore) -> Result<(), TrustError> {
    for device in store.list() {
        store.set_always_accept(&device.fingerprint, false)?;
        if device.name == "Old laptop" {
            store.forget(&device.fingerprint)?;
        }
    }
    Ok(())
}
```

[`rename`](trust::TrustStore::rename), [`set_always_accept`](trust::TrustStore::set_always_accept) and [`forget`](trust::TrustStore::forget) are saved at once. A forgotten device is refused on its next connection. A transfer it already has under way finishes.

## Sending and receiving

```rust,no_run
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use atlas_hop::service::Service;
use atlas_hop::session::HopError;
use atlas_hop::tls::Fingerprint;

fn send(service: &Service, to: Fingerprint, addr: SocketAddr) -> Result<(), HopError> {
    let transfer = service.send(&to, addr, &[PathBuf::from("Photos")])?;
    while !transfer.is_finished() {
        let done = transfer.progress().done_bytes.load(Ordering::Relaxed);
        println!("{done} bytes");
        std::thread::sleep(Duration::from_millis(250));
    }
    let outcome = transfer.wait()?;
    println!("{} files, {} bytes", outcome.files, outcome.bytes);
    Ok(())
}
```

`send` only works for a paired device, and the connection is pinned to its certificate. Anyone else answering at that address is refused before any file is named.

A transfer ends with success only when the receiver has checked and placed every file. The errors of [`HopError`](session::HopError) say why otherwise:

| Error | Meaning |
|---|---|
| `Declined` | the other person said no |
| `NotPaired` | the other side does not know this device, or is not receiving |
| `Busy` | the other side cannot take it now, or is still holding this transfer |
| `Cancelled`, `PeerCancelled` | one side stopped it |
| `Connection` | the link dropped; send again to resume |
| `SourceChanged` | a file changed length while being read |
| `BadChunk`, `BadFile` | the bytes did not match their hash |

[`Transfer::cancel`](node::Transfer::cancel) stops a transfer.

### Without the service

[`Node`](node::Node) runs one transfer with no pairing. Pin the other side's fingerprint, so that only it can connect.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_hop::net::NetConfig;
use atlas_hop::node::Node;
use atlas_hop::recv::ReceiveOptions;
use atlas_hop::tls::{AllowList, Fingerprint, Identity};

fn receive_one(me: Identity, sender: Fingerprint) -> Result<(), Box<dyn std::error::Error>> {
    let fingerprint = me.fingerprint();
    let node = Node::new(
        me,
        "tool",
        Arc::new(AllowList(vec![sender])),
        "0.0.0.0:4433".parse()?,
        NetConfig::default(),
    )?;
    // `ReceiveOptions` declines everything until told otherwise.
    let options = ReceiveOptions::new(Path::new("in"), "tool", fingerprint).accept_all();
    let outcome = node.accept(options).wait()?;
    println!("{} files", outcome.files);
    Ok(())
}
```

## Resuming and cleaning up

Files travel in chunks of [`CHUNK_SIZE`], 4 MiB. The receiver hashes each chunk itself, and renames a file into place only when the hash over all its chunks matches the sender's.

While a transfer runs, the destination folder holds:

| Name | What it is |
|---|---|
| `.hop-<id>` | a folder with the journal and the partial large files |
| `.hop-<id>.lock` | held while a session is receiving |
| `.hop-<id>-<n>.part` | a partial file of one chunk or less, beside its final place |

**Resume.** A dropped link, a crash or a restart keeps this state. When the same sender sends the same files again, to the same destination, the transfer continues. "The same" means the same names, sizes and modification times. The receiver reads back what its journal claims and checks the hashes before it trusts them. Finished files are checked by size and time, or by hash when they are one chunk or less, or when `verify_finished` is on. The sender reads partly sent files again but does not resend the chunks the receiver holds.

**Cancel.** A cancel from either side deletes the partial files and the journal. Files already finished stay. Declining an offer that would have resumed also deletes the journal and the large partial files, but it leaves the small `.part` files of the earlier try.

**Abandoned transfers.** If the sender never comes back, the state stays until you remove it.

```rust,no_run
use std::path::Path;

use atlas_hop::interrupted;

fn clean(dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    for left in interrupted::list(dest)? {
        println!("{}: {} bytes", left.id, left.state_bytes);
        let parts = interrupted::discard(dest, &left.id)?;
        println!("removed {parts} part files");
    }
    Ok(())
}
```

Nothing is cleaned up by itself. A transfer that is running is not listed and cannot be discarded.

## Names and what is carried

A transfer carries files and folders, their names, sizes, content and the modification time of each file.

It does **not** carry permissions, owners, extended attributes, creation times or the times of folders. Sparse files arrive filled in.

### Left out by the sender

[`SendPlan`](plan::SendPlan) walks what you pick. It skips symbolic links, special files and names that cannot travel: names that are not Unicode, or that hold a colon, a backslash or a control character. [`SendPlan::skipped`](plan::SendPlan::skipped) lists them. [`Service::send`](service::Service::send) makes its own plan and does not report the list, so build a plan first if you want to show it.

```rust,no_run
use std::path::PathBuf;

use atlas_hop::plan::SendPlan;
use atlas_hop::session::HopError;

fn preview(roots: &[PathBuf]) -> Result<(), HopError> {
    let plan = SendPlan::new(roots)?;
    println!("{} files", plan.manifest().file_count());
    for skipped in &plan.skipped {
        println!("left out: {} ({})", skipped.path.display(), skipped.reason);
    }
    Ok(())
}
```

### Renamed by the receiver

The receiver's system may not hold every name. It renames rather than drops: `CON` becomes `_CON` and `a?b` becomes `a_b` on Windows, and `readme.md` beside `Readme.md` becomes `readme (2).md` where case does not count. If a top-level name already exists in the destination, the whole item is received as `name (2)`. [`Offer::renamed`](recv::Offer::renamed) counts the renamed entries.

The rules follow the system the program runs on, not the volume the folder is on. [`ReceiveOptions::policy`](recv::ReceiveOptions::policy) changes them.

> **Names are chosen when the offer arrives.** A file that appears under one of those names later is replaced: while the person is still deciding, during the transfer, between an interruption and its resume, or from another transfer running at the same time. Receive into a folder that nothing else is writing to.

## The wire protocol

The protocol version is [`PROTOCOL_VERSION`], 1. Every message is a [`Frame`](frame::Frame): one byte of type, four bytes of length, then the payload. Each type has a largest length, and it is checked before anything is allocated.

A transfer:

1. The sender opens a control stream and sends a hello, then the manifest in pages, then its totals.
2. The receiver answers with its own hello, then accept, decline or busy.
3. After an accept, the receiver lists what it already holds.
4. The sender sends chunks, each with its hash, on up to 8 streams at once, and a file hash for each file on the control stream.
5. The receiver says it has finished when everything is in place.

A pairing uses three message types of its own: commit, reveal and done.

The types in [`frame`], [`manifest`], [`path`] and [`journal`] are public, so a test or another program can read and write the same bytes.

| Limit | Value |
|---|---|
| Entries in one manifest | [`MAX_ENTRIES`](manifest::MAX_ENTRIES), about 4 million |
| Path text kept for one manifest | 256 MiB |
| One manifest page | 1 MiB, 8,192 entries |
| One path | 4,096 bytes, 128 levels, 255 bytes a component |
| Device name | 64 bytes |
| Chunks held in memory by a receiver | 32 |
| Paired devices | 4,096 |

## Security model and limits

### What is protected

- **Encryption.** Every connection is TLS 1.3 over QUIC, so file names, content and certificates are encrypted. Discovery announcements are in the clear, and an observer can see that a connection is a Hop connection.
- **Both sides prove who they are.** Each presents its certificate. A peer is identified by the BLAKE3 hash of the whole certificate, not by a name or a certificate authority. The handshake signature is verified.
- **No resumed sessions.** Every connection runs the full handshake, so a forgotten device cannot come back on an old ticket.
- **Unpaired devices** can do nothing but ask to pair, and only with `Everyone` visibility. A transfer from one is refused before a folder or file is created. This holds for [`Service`](service::Service), not for [`Node`](node::Node).
- **Paths.** A path from the other side that could leave the destination is refused: `..`, absolute paths, backslashes, drive letters and streams.
- **Parsers** check every length, count and index. Frames and the journal have fuzz targets. The crate forbids `unsafe`.

### Key exchange

Two current peers agree keys with X25519MLKEM768, a post-quantum hybrid. A peer that offers only X25519 is still accepted; that session is encrypted and pinned but **not post-quantum**, and the crate does not tell you which one a connection used. Certificates and signatures are Ed25519, which is not post-quantum.

### What is not protected

- **A paired device is trusted.** It chooses what it sends. The hashes catch damage, not a sender that means harm. There is no size limit and no free space check, so a device set to "always accept" can fill the disk.
- **The key file is not encrypted.** It is written readable by its owner only on Unix. On Windows it has the permissions of the folder you put it in. The folder must support hard links.
- **The trust file is not signed.** Its checksum finds damage. Anyone who can write the file can add a device.
- **The network.** The listener answers any address that can reach its port. Nothing limits it to the local network.
- **Traffic analysis.** An observer sees which computers talk, when and how much.
- **Availability.** A stranger on the network can lock pairing or fill the list of nearby devices.
- **No audit.** The protocol and the code have not been reviewed by an outside security expert.

### Not there yet

Symbolic links, permissions, extended attributes, sparse files, and transfer across the internet: there is no NAT traversal or relay.
