# atlas-hop design (H0 note, 2026-12-15)

Hop moves files between two copies of Disk Atlas, on any platform, over the same network first. The goals, from Julian: as fast as the link allows, resumes after any interruption, encrypted, any size. H0 builds the wire frames, the manifest and the name rules (everything that reads hostile bytes) and fixes the design of the rest. H1 to H4 build on it. This note refines the plan's design points in four places, listed under "Refinements"; nothing in the plan is reversed.

## Layers

```
discovery   mDNS announce and browse                       (H2)
transport   QUIC, one connection, many streams, pinned certificates   (H1)
pairing     commit-reveal short code over the TLS exporter  (H2)
session     Hello, manifest pages, Reply, chunks, FileDone  (frames: this crate, H0)
journal     per-file verified-chunk record, resume          (H1)
```

## Dependencies (recorded, none added to Cargo.toml in H0)

| Crate | Version checked 2026-12-15 | Licence | Use | Decision |
|---|---|---|---|---|
| `quinn` | 0.11.12 | MIT OR Apache-2.0 | QUIC | Already in the app's `Cargo.lock`: no new compile cost. H1 adds it. |
| `rustls` | 0.23 | Apache-2.0 OR ISC OR MIT | TLS 1.3, certificate pinning, exporter | Already in the lock. |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | rustls crypto provider | **Chosen**: already in the lock, GPL-compatible. `aws-lc-rs` 1.20 (ISC AND Apache-2.0 OR ISC; `aws-lc-sys` adds MIT and BSD-3-Clause) is also GPL-compatible but is a second C crypto build, so it is not used. |
| `rcgen` | 0.14.12 | MIT OR Apache-2.0 | Self-signed certificate, Ed25519 key | **Replaces `ed25519-dalek`**: the identity key *is* the TLS certificate key, so no second signature library is needed. `ed25519-dalek` 3.0.0 (BSD-3-Clause) stays out. |
| `blake3` | 1.8.7 | CC0-1.0 OR Apache-2.0 | Chunk, file and fingerprint hashes | H1. Multithreaded hashing (`update_rayon` or `Hasher::update_mmap`) keeps hashing off the critical path. |
| `mdns-sd` | 0.23.0 | Apache-2.0 OR MIT | mDNS announce and browse | H2. |
| `atlas-casefold` | 26.1.1-a | MIT OR Apache-2.0 | Fold names for collision detection | **Used in H0** (the only dependency of this crate today). |

Every release date must be re-checked against rule 7's 18-month window by the session that adds the crate (H1 for the first five, H2 for `mdns-sd`); the table records version and licence, which are what H0 could verify offline.

## Refinements to the plan

1. **Chunk hashes do not go in the manifest.** The plan's "manifest with a BLAKE3 hash per 4 MiB chunk" would make the sender read and hash every byte before the first byte is sent: the data is read twice and the transfer starts late (rule 11). Instead the manifest has paths, sizes and times only, and **each chunk frame carries its own BLAKE3 hash** (the sender hashes a chunk as it reads it, once). A file ends with a `FileDone` frame holding the **file hash: BLAKE3 over the chunk hashes in chunk order**, with the key-derivation context `"atlas-hop 2026-12 file hash v1"` (a zero-chunk file hashes the empty string under that context). Chunks can arrive out of order on parallel streams; the file hash is only computed once all are in. The chunk count is never transmitted: it is `ceil(size / 4 MiB)` from the size, so it cannot disagree with the size.
2. **The manifest is paged.** 50,000 files would not fit one frame. A page frame holds at most 8,192 entries and 1 MiB; an end frame carries the totals (entries, files, bytes) and the receiver refuses a mismatch. The sender may start sending chunks for the pages the receiver has already accepted only after `Reply(Accept)`; the receiver replies after `ManifestEnd` and the user's consent.
3. **Pairing is a commit-reveal short code, not a bare exporter digest.** The plan derives the 6 digits from the TLS exporter so a man in the middle changes it. That is **grindable**: 6 digits are 20 bits, and a man in the middle who relays two TLS sessions chooses its own randoms and key shares for one of them and can retry about a million times in seconds until the two codes match. The fix is the commit-reveal used by ZRTP: each side sends `commit = BLAKE3(nonce)` before it sees the other's nonce, then reveals the nonce; the code is `u64(BLAKE3-derive("atlas-hop pairing v1", exporter ‖ nonce_low ‖ nonce_high ‖ fp_low ‖ fp_high)[..8]) mod 10^6`, where *low* and *high* order the two sides by sorted fingerprint, so both compute the same digits. The attacker must commit before it knows the victim's nonce, so each attempt succeeds with probability 2^-20 and a mismatch ends the pairing. Three failed pairings from one address lock pairing for 60 seconds. The TLS exporter label is `"EXPORTER-atlas-hop-pairing-v1"` (RFC 5705 / RFC 8446 section 7.5), 32 bytes, empty context. Pairing frames (`PairCommit`, `PairReveal`) are added in H2 in the reserved type range 16 to 31. **H2 is a commit-time advisor unit (crypto): the advisor reviews this construction.**
4. **Names a receiver cannot hold are classified, not rejected** (see "Names" below): a Linux sender legitimately has `CON`, or both `a` and `A`.

## Identity and certificates

Each install has one long-lived Ed25519 key and a self-signed certificate (rcgen), created on first use and stored with the app's settings. The **fingerprint** is `BLAKE3(SubjectPublicKeyInfo DER)`, 32 bytes. After pairing, each side stores the other's fingerprint with a name; a connection is accepted only if the peer certificate's fingerprint is a stored one (a custom `rustls` verifier ignores the certificate chain and the host name entirely). Unpaired peers may connect only to pair; all other frames from them are refused. ALPN: `hop/1`.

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

`file` in Chunk and FileDone is the number of the file among the file entries, in manifest order (`Manifest::file`). `Manifest::check_chunk` verifies the file exists, the chunk index is `< ceil(size / 4 MiB)` and the data length is exactly the chunk's length (4 MiB, or the remainder for the last one).

**Streams (H1):** stream 0 (bidirectional, opened by the sender) carries Hello, ManifestPage, ManifestEnd, Reply, FileDone and Cancel. Chunks travel on unidirectional streams the sender opens: one stream per small file batch (so a folder of small files is not serialised behind a big file) and up to 4 streams per large file, each taking a range of chunks, so one slow stream never stalls the transfer. QUIC flow control is the backpressure; the receiver's write queue is bounded and stops reading a stream when full.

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

## Resume journal (built in H1)

Receiving a file writes `<final name>.hop-part` (preallocated to the final size, chunks written at their offsets) and `<final name>.hop-journal`. The journal is hostile input on resume (a crash can tear it, anything can edit it):

- Records: `kind u8 | len u16 | payload | check 8`, `check` = the first 8 bytes of BLAKE3 of the record before it. The header record holds magic `HOPJ`, version, the manifest hash (`BLAKE3` of all page payloads, in order, plus the sender fingerprint), file number, size and mtime. A chunk record holds the chunk index and its BLAKE3 hash.
- Reading stops at the first record with a bad check, bad length or a chunk index out of range: **a torn tail is ignored**, not an error.
- **Claimed chunks are trusted only after re-hashing them from the `.hop-part`** (in parallel; BLAKE3 is far faster than the disk). That makes power loss safe without an `fsync` per chunk: the journal may claim a chunk whose data never reached the disk, and the re-hash catches it. The `.hop-part` is `fsync`ed every 64 MiB and at the end.
- The finished file is hashed as a whole (the file hash of refinement 1) and renamed into place only if it matches `FileDone`; then the journal is deleted.
- A resumed transfer sends the same manifest; the receiver matches its manifest hash to the journals it has, tells the sender which chunks it already holds (a `Resume` frame, added in H1 in the reserved range), and the sender skips them. **H1's fuzz target is the journal parser** (`journal` module); its seeds are valid journals with torn and flipped tails.

## Discovery (H2)

mDNS service `_hop._udp.local.`, instance name 8 random hex characters (the device name is not in the instance name). TXT: `v=1` (protocol), `n=<device name, UTF-8, at most 64 bytes>`, `fp=<first 16 bytes of the fingerprint, hex>`. The port is in SRV. The visibility setting (off, trusted only, everyone on this network) decides whether to announce and whether to answer pairing requests; browsing does not need to be on. The Windows firewall rule for the QUIC port is added by the installer and `tools/y5/hop-firewall.ps1` through the admin runner.

## Limits that apply to everything

Every length, count and index from the network is checked before use; arithmetic on them is checked; parsers return `Error` and never panic (clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` are denied for the library); there is no `unsafe`. A frame is never allocated from its claimed length before the cap check.

## Open for H1 and later

- The journal parser needs its own fuzz target (H1).
- Pairing frames and the commit-reveal construction (H2, advisor review).
- Internet reach (a later phase on the same protocol): a rendezvous and relay are out of scope for Y5.
