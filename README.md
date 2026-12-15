# atlas-hop

**Encrypted, resumable peer-to-peer file transfer between two copies of Disk Atlas.**

Hop moves files and folders of any size over the local network: QUIC transport, pinned device certificates, chunk hashes, and a journal so any interruption resumes from the last verified chunk. The design is in [`DESIGN.md`](DESIGN.md).

**Status: 26.2.0-a is the first step.** It contains the parts that read bytes from the network and so must survive hostile input; the transfer engine, discovery and pairing follow in later releases.

## What is here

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
- **Fuzzed.** A `cargo-fuzz` target in `fuzz/` feeds frame streams to the parsers and the manifest builder.

## Install

```toml
[dependencies]
atlas-hop = "26.2.0-a"
```

## Licence

MIT OR Apache-2.0, at your option.
