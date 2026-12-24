# atlas-hop design (H0 note 2026-12-15, H1 and H2 updates 2026-12-15)

Hop moves files between two copies of Disk Atlas, on any platform, over the same network first. The goals, from Julian: as fast as the link allows, resumes after any interruption, encrypted, any size. H0 built the wire frames, the manifest and the name rules (everything that reads hostile bytes). H1 built the transfer engine, the resume journal and pinned TLS (this note's "Transfer engine" section). H2 built discovery, pairing, trust and the listener ("Pairing, trust and the listener" below). The app (H3) builds on it. This note refines the plan's design points in four places, listed under "Refinements"; nothing in the plan is reversed.

## Layers

```
discovery   mDNS announce and browse                       (H2, `discover`)
transport   QUIC, one connection, many streams, pinned certificates   (H1)
pairing     commit-reveal short code over the TLS exporter  (H2, `pair`, `trust`, `service`)
session     Hello, manifest pages, Reply, chunks, FileDone  (frames: this crate, H0)
journal     per-file verified-chunk record, resume          (H1)
```

## Dependencies (recorded, none added to Cargo.toml in H0)

| Crate | Version checked 2026-12-15 | Licence | Use | Decision |
|---|---|---|---|---|
| `quinn` | 0.11.12 (2026-09-14) | MIT OR Apache-2.0 | QUIC | Added in H1; already in the app's `Cargo.lock`. Features: `runtime-tokio`, `rustls-aws-lc-rs` only. |
| `rustls` | 0.23.49 (0.23.46 in the app's lock: 2026-10-14) | Apache-2.0 OR ISC OR MIT | TLS 1.3, pinned certificates | Added in H1; `aws_lc_rs` and `std` features only. |
| `aws-lc-rs` | 1.20.0 (2026-12-12) | ISC AND Apache-2.0 OR ISC (`aws-lc-sys`: ISC AND Apache-2.0 AND MIT AND BSD-3-Clause) | rustls crypto provider | Replaced `ring` on 2026-12-24 (Y6 unit BG4), which has no post-quantum key exchange. All GPL-compatible. A C build: it needs a C compiler on every platform; on Windows x86-64 it uses the prebuilt NASM objects the crate ships, so NASM need not be installed. `ring` is still built for `rcgen`, which makes the identity certificate. |
| `rcgen` | 0.14.12 (2026-12-07) | MIT OR Apache-2.0 | Self-signed certificate, Ed25519 key | **Replaces `ed25519-dalek`**: the identity key *is* the TLS certificate key, so no second signature library is needed. |
| `blake3` | 1.8.9 (1.8.7: 2026-08-20) | CC0-1.0 OR Apache-2.0 | Chunk, file, manifest and id hashes | Added in H1. |
| `tokio` | 1.54.2 (1.54.1: 2026-10-21) | MIT | The runtime quinn runs on | Added in H1; `rt-multi-thread`, `sync`, `time`, `net`, `io-util`, `macros`. The engine owns its runtime (`node::Node`), so the app's API stays blocking. |
| `bytes` | 1.12.2 (2026-11-17) | MIT | Zero-copy hand-off of chunk frames to QUIC | Added in H1 (already a dependency of quinn). |
| `mdns-sd` | 0.23.0 (2026-12-14) | Apache-2.0 OR MIT | mDNS announce and browse | Added in H2 (release date checked on the crates.io API 2026-12-15). Default features off (no async, no logging). |
| `atlas-casefold` | 26.1.1-a | MIT OR Apache-2.0 | Fold names for collision detection | **Used in H0** (the only dependency of this crate today). |

Release dates are from the crates.io API on 2026-12-15.

## Refinements to the plan

1. **Chunk hashes do not go in the manifest.** The plan's "manifest with a BLAKE3 hash per 4 MiB chunk" would make the sender read and hash every byte before the first byte is sent: the data is read twice and the transfer starts late (rule 11). Instead the manifest has paths, sizes and times only, and **each chunk frame carries its own BLAKE3 hash** (the sender hashes a chunk as it reads it, once). A file ends with a `FileDone` frame holding the **file hash: BLAKE3 over the chunk hashes in chunk order**, with the key-derivation context `"atlas-hop 2026-12 file hash v1"` (a zero-chunk file hashes the empty string under that context). Chunks can arrive out of order on parallel streams; the file hash is only computed once all are in. The chunk count is never transmitted: it is `ceil(size / 4 MiB)` from the size, so it cannot disagree with the size.
2. **The manifest is paged.** 50,000 files would not fit one frame. A page frame holds at most 8,192 entries and 1 MiB; an end frame carries the totals (entries, files, bytes) and the receiver refuses a mismatch. The sender may start sending chunks for the pages the receiver has already accepted only after `Reply(Accept)`; the receiver replies after `ManifestEnd` and the user's consent.
3. **Pairing is a commit-reveal short code, not a bare exporter digest.** The plan derives the 6 digits from the TLS exporter so a man in the middle changes it. That is **grindable**: 6 digits are 20 bits, and a man in the middle who relays two TLS sessions chooses its own randoms and key shares for one of them and can retry about a million times in seconds until the two codes match. The fix is the commit-reveal used by ZRTP: each side sends `commit = BLAKE3(nonce)` before it sees the other's nonce, then reveals the nonce; the code is `u64(BLAKE3-derive("atlas-hop pairing v1", exporter ‖ nonce_low ‖ nonce_high ‖ fp_low ‖ fp_high)[..8]) mod 10^6`, where *low* and *high* order the two sides by sorted fingerprint, so both compute the same digits. The attacker must commit before it knows the victim's nonce, so each attempt succeeds with probability 2^-20 and a mismatch ends the pairing. The lock is **global, not per address** (H2 refinement 5 below). The TLS exporter label is `"EXPORTER-atlas-hop-pairing-v1"` (RFC 5705 / RFC 8446 section 7.5), 32 bytes, empty context. Pairing frames are in the reserved type range 16 to 31 (built in H2, see below).
4. **Names a receiver cannot hold are classified, not rejected** (see "Names" below): a Linux sender legitimately has `CON`, or both `a` and `A`.

## Identity and certificates

Each install has one long-lived Ed25519 key and a self-signed certificate (rcgen), created on first use and stored with the app's settings. The **fingerprint** is `BLAKE3(certificate DER)`, 32 bytes. (H1 changed this from the SPKI hash H0 planned: the certificate is generated once, stored, and has the maximum validity, so hashing it pins the key just as well and needs no X.509 parser of ours, which would be one more hostile-input parser. A future certificate renewal would be a re-pairing.) After pairing, each side stores the other's fingerprint with a name; a connection is accepted only if the peer certificate's fingerprint is a stored one (a custom `rustls` verifier ignores the certificate chain and the host name entirely, but **does verify the handshake signature** with the provider's algorithms: without that, a replayed public certificate would pass). TLS 1.3 only, client certificates required, ALPN `hop/1`. The fingerprint in a Hello must equal the TLS peer's, or the session is refused. **TLS session tickets and resumption are off** (a resumed TLS 1.3 session skips the certificate check, which would let a peer the policy has since forgotten back in): every connection runs the full handshake and the pin check; a test flips the policy between two connections.. Unpaired peers may connect only to pair; all other frames from them are refused. ALPN: `hop/1`.

## Wire format

All frames: `type: u8 | length: u32 LE | payload`. The length is checked against a per-type cap before any payload is read or allocated (`frame::payload_cap`). A frame with trailing bytes, a short field or an unknown type is an error, and an error closes the connection. Integers are little-endian.

| Type | Name | Payload | Cap |
|---|---|---|---|
| 1 | Hello | version u16, name_len u8 (1 to 64), name UTF-8 (no control characters), fingerprint 32, reserved u8 = 0 | 100 |
| 2 | ManifestPage | count u32 (at most 8,192), then per entry: kind u8 (0 file, 1 dir), size u64, mtime_ms i64, path_len u16, path | 1 MiB |
| 3 | ManifestEnd | entries u64, files u64, bytes u64 | 24 |
| 4 | Reply | 1 accept, 2 decline, 3 busy | 1 |
| 5 | Chunk | file u32, index u64, data (at most 4 MiB), blake3(data) 32 | 4 MiB + 44 |
| 6 | FileDone | file u32, file hash 32 | 36 |
| 7 | Cancel | reason u8 | 1 |
| 8 | Resume | last u8 (0 or 1), count u32 (at most 8,192), then per entry: file u32, kind u8 (0 complete; 1 ranges: n u32 (1 to 4,096), then n times start u64, len u64, len > 0, start + len without overflow) | 1 MiB |
| 9 | Finished | files u64, bytes u64 | 16 |

`file` in Chunk and FileDone is the number of the file among the file entries, in manifest order (`Manifest::file`). `Manifest::check_chunk` verifies the file exists, the chunk index is `< ceil(size / 4 MiB)` and the data length is exactly the chunk's length (4 MiB, or the remainder for the last one).

**Streams (H1, as built):** stream 0 (bidirectional, opened by the sender) carries Hello each way, the manifest pages and end, the receiver's Reply, its Resume frames, then FileDone from the sender and finally Finished from the receiver. Chunks travel on unidirectional streams the sender opens: **8 workers by default** (`SendOptions::streams`, 1 to 16; H4 measured 4 to 8 doubling small-file speed, 8 to 16 no further gain, big files unchanged), each pulling the next (file, chunk) job from **one shared queue** and keeping its own stream open, so the chunks of a big file spread over the streams in order and a folder of small files is not queued behind a big one. A worker reads and hashes the next chunk while the previous one is on the wire; the frame is built in one buffer and handed to QUIC without a copy. The receiver allows 32 concurrent unidirectional streams (a hostile sender cannot multiply 4 MiB buffers) and holds at most 32 chunks in memory over all streams: it does not read a stream while the pool is full, so QUIC's flow control is the backpressure. Stream and connection windows are 16 MiB and 128 MiB.

## Manifest rules (what `ManifestBuilder` refuses)

Hard errors, each a peer bug or attack:

- A path that is empty, absolute (a leading `/` makes an empty first component), has an empty, `.` or `..` component, or a component made only of dots and spaces (Windows strips trailing dots and spaces, so `".. "` is `".."`).
- A component or path containing NUL or any control character (including C1), a backslash (a separator on Windows), or a colon (a drive letter, or an NTFS alternate data stream).
- Over the caps: 4,096 bytes per path, 255 bytes per component, 128 components, 8,192 entries per page, 4,194,304 entries per manifest, 256 MiB of path text kept by the builder (a hostile peer cannot exhaust memory with deep unique prefixes).
- The same path twice; a file entry that is also the parent directory of another entry, in either order; a directory entry with a size.
- Sizes that overflow `u64` when added; totals in `ManifestEnd` that do not match the pages.
- A chunk frame for a file or chunk the manifest does not have, or with the wrong length.

## Names a receiver cannot hold

`Manifest::check_target(TargetPolicy)` returns a list and never an error:

- **Windows rules** (`windows_names`): the device names `CON PRN AUX NUL CONIN$ CONOUT$ COM1..9 LPT1..9` (also with an extension, in any case, and the superscript digits), the characters `< > " | ? *`, a name ending in a dot or space, a component over 255 UTF-16 units.
- **Folding** (`fold_names`, for NTFS, FAT, exFAT, and APFS or HFS+ in their default case-insensitive form): two entries whose paths fold equal (`atlas_casefold::fold_str`: case and Unicode normalisation) but are spelled differently collide, unless both are directories (which merge). A file that folds onto a parent directory of another entry also collides.

The receiver's policy comes from the volume it writes to (the engine's capability for the target). **Default action: rename**, shown in the receive sheet and the history, never silent: invalid characters become `_`, trailing dots and spaces are removed, a reserved name gets a leading `_`, and the later of two colliding entries gets ` (2)` before the extension (then ` (3)`). The user can choose **skip** instead. Journals are keyed by manifest position, not path, so a rename does not affect resume.

## Transfer engine and resume (built in H1)

**State folder.** The receiver keeps one folder per transfer in the destination, `.hop-<id>`, where `id` is the first 8 bytes of `BLAKE3(manifest hash, sender fingerprint)` (the manifest hash is over the raw page payloads, so the same offer from the same device is the same transfer, and a different device or a changed tree is not). It holds `journal` and one `<file number>.part` per file in progress (named by number, so a 255-byte name cannot overflow a path). A file of one chunk (4 MiB or less) is written whole to its `.part` and renamed; a larger one is preallocated to its final size and written at chunk offsets in any order. `.hop-<id>.lock` beside it holds an exclusive OS lock for the whole session: a second session on the same transfer (a sender that restarts before the receiver gave up on the dead connection) is answered **Busy** and retries; two sessions never share one journal.

**The journal** is one append-only file of records `kind u8 | len u16 | payload | check 8` (`check` = first 8 bytes of BLAKE3 of the record before it): Header (magic `HOPJ`, version, transfer id), Chunk (file, index, the receiver's own hash), Complete (file, verified file hash), Name (entry, path: where an entry was stored when not under its manifest name), Reset (forget a file). It is hostile input: reading stops quietly at the first record with a bad check, an unknown kind or any file number, chunk index or entry outside the manifest; a torn tail is normal. Input over 64 MiB is treated as torn at that point (a resume then knows less and resends more). The parser has its own fuzz target.

**What is trusted on resume.** Nothing the journal says is believed without a check:
- A claimed chunk is **re-hashed from the `.part`** (the part must also have the exact final length) and kept only if it matches: a power cut can leave a claimed chunk unwritten, so chunk records need no `fsync` each. Chunk records are written out at once (a few bytes per 4 MiB), other records within 100 ms; the part and the journal are `fsync`ed every 64 MiB and at the end.
- A file claimed complete must exist at its final path with the right size and modification time; **a file of one chunk is always re-hashed** (it was not synced before its record, as 50,000 syncs would cost more than the transfer), a larger one was synced first. `ReceiveOptions::verify_finished` re-hashes every finished file.
- Anything that fails is dropped from the claims and sent again.

**Receiving.** The receiver hashes every chunk itself (the frame's hash is only the sender's claim) before writing it; its own hashes feed the journal and the file hash. A file is finished when all its chunks are in **and** the sender's `FileDone` has arrived (in either order): the file hash (BLAKE3 over its chunk hashes in order, context `"atlas-hop 2026-12 file hash v1"`) must match, the part is `fsync`ed (more than one chunk), given its modification time, and renamed into place; a mismatch deletes the part, writes Reset and fails the transfer (`BadFile`). Names that cannot be stored are renamed by `names::plan_names` (rules in "Names"), and a **top-level name that already exists in the destination is never written into or over**: the new copy is `name (2)`. Chosen names are in the journal, so a resume reuses them.

**Resume handshake.** After Accept the receiver sends Resume frames (complete files, then chunk ranges per partial file, as much as fits; reporting less than it has is safe and only costs a resend). The sender checks every entry against its manifest (file in range, ranges inside the chunk count, a cap of 4 M ranges in total), skips what is held, and **re-reads and re-hashes the held chunks of a partly-held file locally** (no network) because the file hash needs every chunk hash. The sender's walk is sorted and its paging deterministic, so a restarted app produces the identical manifest and the journal matches.

**Cancel and interruption.** The connection's application close code says which: **1 is the user cancelling** (either side): the receiver deletes the state folder (partial files and journal; finished files stay). Any other end, a dropped link, a crash, a sleeping laptop, is an **interruption**: everything is kept and the next session resumes. A quiet connection is dropped after 15 s (keep-alive every 4 s).

**Panics and detached work.** Every blocking write or finish runs under a permit of one 32-permit pool; a failure or panic reaches the session through a channel, and the session ends only after it has held all 32 permits (no write of it is still running). A stream that ends without the protocol's say-so is explained by the connection's close reason before it is reported.

**Not in H1:** sparse-aware transfer (a 20 GB file of zeros sends 20 GB), symbolic links (skipped and listed in `SendPlan::skipped`), preserving permissions or extended attributes, internet reach, more than one transfer per connection.

**API.** `node::Node` (blocking, owns a runtime and an endpoint: `send(addr, roots)` and `accept(ReceiveOptions)` return a `Transfer` with `progress()`, `cancel()`, `is_finished()` and `wait()`; never call `wait` on the UI thread). The async core is `send::send`, `recv::receive` over any `quinn::Connection`, `net::endpoint` and `tls`.

## Key exchange: a post-quantum hybrid, with a fallback

Both sides offer, best first, `X25519MLKEM768` and then plain `X25519` (`tls::KX_GROUPS`, the one place the policy is). Two peers of this version agree on the hybrid: what an eavesdropper records today cannot be decrypted later unless both X25519 and ML-KEM-768 break. A peer built before the hybrid has no ML-KEM, so the pair falls back to `X25519` and transfers as it did before (Julian, 2026-12-24). That session is **not** post-quantum, and no text may call it that. Pairing, the pinned certificates, the exporter-bound code and the frames are the same on both paths, so the ALPN and the protocol version did not change. Refusing older peers later means deleting one line; such a peer then fails the handshake with alert 40, which `session` already reports as not paired, so that change also needs a clearer message.

Not covered: the identity keys and handshake signatures are Ed25519. An attacker who has a quantum computer **during** a handshake could impersonate a paired device.

Identities made before the switch load unchanged and keep their fingerprint, so nobody has to pair again (a test holds one made with `ring`).

## Pairing, trust and the listener (built in H2)

**Frames.** `PairCommit` (16: version u16, name, fingerprint 32, commit 32; cap 131), `PairReveal` (17: nonce 32) and `PairDone` (18: verdict 0 or 1). `PairDone` is an H2 addition: without a final verdict from each user one side could store trust after the other side's user said no.

**The exchange** (`pair`): the initiator connects accepting any certificate (the code authenticates it), sends `PairCommit`. The responder asks its user first ("X wants to pair": `PairUi::request`) and answers with its own `PairCommit` only if the user agrees; a device nobody wants costs the user one refusal. Each side then sends `PairReveal` only **after** the other's commitment is in (the order is structural: `finish` runs after both commitments are known), and checks `commit = BLAKE3-derive("atlas-hop 2026-12 pairing commit v1", fingerprint ‖ exporter ‖ nonce)`. The commitment binds the committer's fingerprint and this TLS session; a peer commit that is not from the authenticated certificate, is our own fingerprint, or equals our own commitment, is refused. The six digits come from `BLAKE3-derive("atlas-hop 2026-12 pairing code v1", exporter ‖ nonce_lo ‖ nonce_hi ‖ fp_lo ‖ fp_hi)` (sides ordered by fingerprint), first 8 bytes little-endian, mod 10^6. Both users see the code (`PairUi::confirm`), each sends `PairDone`, and **trust is stored only when both said yes**. A man in the middle holds two TLS sessions, so the exporters and the fingerprints differ and the two codes are independent 20-bit values it must make equal before seeing either nonce (it has to commit first): one attempt in 2^20, and a failed attempt is visible on two screens.

**Refinements made in H2 (advisor-reviewed):**
5. *The failure lock is global, not per address.* A man in the middle could keep one session with A and open many background sessions to B, each with a fresh random code, aborting each before the reveal until B's code equals A's; addresses on a LAN are free, so a per-address limit does nothing. What stops it: (a) B's user is asked *before* any commitment is sent, so every background session is a visible prompt; (b) one pairing at a time; (c) any pairing that does not succeed counts as a failure, and three failures in 60 seconds lock pairing for the rest of the minute, whatever address they came from.
6. *"Off" refuses everything incoming*, trusted devices included (AirDrop's meaning of receiving off). Sending to a trusted device still works. *Trusted only* announces no name (only a version and 16 bytes of the fingerprint), admits only trusted fingerprints in the TLS handshake, and answers no pairing. *Everyone* announces the name, admits any certificate to the handshake, and lets an unpaired device do one thing: pair.
7. *Per-connection pins on outgoing connections.* The old endpoint used one policy both ways. Now the listener's policy is the trust store with the visibility (`TrustStore: PeerPolicy`), and each outgoing connection builds its own client config: `Expect::Device(fingerprint)` for a trusted device (an impostor at that address fails the handshake and is never offered a file), `Expect::Pairing` for a new one.
8. *`ReceiveOptions::new` now declines every offer.* `accept_all()` is for tests; the app's receive path is the service, which asks the user.

**One-sided trust.** If the link drops after one side has read the other's `PairDone(yes)` and before the other read ours, only the first side stores trust. This is not a hole (the side that did not store refuses the other as unpaired), and pairing again repairs it; the app should say "not paired on the other device, pair again" when a send to a trusted device is refused with close code 3.

**The listener** (`service::Service`): a bounded routing stage (16 handshakes and first frames at once, 10 s for the first frame) reads the first frame of the first stream. `PairCommit` goes to the pairing responder if the visibility is *everyone*. `Hello` is accepted only from a fingerprint in the trust store, checked **before** the receive code creates a state folder, a lock or a journal; anything else closes the connection with code 3. The consent callback looks the device up again on every offer (forgotten since? decline), skips the question for "always accept" devices and otherwise asks `ServiceUi::offer`, which may answer *accept always*. Rename and forget take effect at the next handshake, and TLS session resumption is off (H1), so a forgotten device cannot get back in on an old ticket.

**State files.** `trust::TrustStore` saves atomically (temporary file, `fsync`, rename; a failed save leaves memory and file unchanged) in a checksummed format (`HOPT`, version, devices); a damaged file is an error, never an empty store that then overwrites it. Dropping a `Service` never waits for a dialog (`shutdown_background`): the app may drop it from the thread that answers the dialogs. `tls::Identity::load_or_create` keeps the certificate and key in a checksummed file (`HOPI`), written to a synced temporary file and hard-linked to its name (mode 0600 on Unix), so the file is absent or whole, an identity is never replaced, and two instances starting together end up with one, and refuses a certificate that does not belong to its key. Both parsers are fuzz-friendly (every flipped byte is an error: tested).

## Discovery (built in H2)

mDNS service `_hop._udp.local.`, instance name 8 random hex characters (the device name is not in the instance name). TXT: `v=1`, `fp=<first 16 bytes of the fingerprint, hex>`, and `n=<device name>` only when the visibility is *everyone*. The port is in SRV. TXT is hostile input (`discover::parse_txt`: version must be 1, `fp` exactly 32 hex digits, `n` a valid name; anything else is ignored), the table holds at most 256 devices, addresses that cannot be dialled (unspecified, multicast, broadcast, IPv6 link-local) are dropped, and the announcement is only a hint: a trusted device is shown under the name in the trust store and every connection is pinned to the whole stored fingerprint. A device that announces no name and is not trusted is not listed. The Windows firewall rule for the app (inbound UDP, Private and Domain profiles, per program because the port is chosen by the system and mDNS needs 5353) is `tools/y5/hop-firewall.ps1` in the app repository.

## Interrupted transfers and refusals (H2 follow-up)

**Clean-up.** An interrupted receive keeps `.hop-<id>` (journal and large partial files), `.hop-<id>.lock` and, for one-chunk files, `.hop-<id>-<n>.part` beside the final names. `interrupted::list(dest)` lists the state folders no running session holds (it looks at the lock the receive takes, and never creates one); `interrupted::discard(dest, id)` takes that lock (a live session means `Busy`), removes the folder, the parts (a bounded walk of `dest`: no links, 64 levels, 2 million entries, never into another transfer's state) and the lock file. Finished files are never touched. Nothing runs by itself; the app offers it (H3).

**Refusals.** A close code 3 from the receiver (not paired there, or receiving is off) and a TLS handshake failure alert 40 (a trusted-only receiver refusing our certificate) both surface as `HopError::NotPaired`: the app says "pair again".

## Limits that apply to everything

Every length, count and index from the network is checked before use; arithmetic on them is checked; parsers return `Error` and never panic (clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` are denied for the library); there is no `unsafe`. A frame is never allocated from its claimed length before the cap check.

## Open

- Internet reach (a later phase on the same protocol): a rendezvous and relay are out of scope for Y5.
- Discovery across two machines (H4). `tests/discovery.rs` (ignored by default: it raises a firewall prompt) runs two instances on one PC over real multicast; it was run under a test-named firewall rule through the admin runner.
