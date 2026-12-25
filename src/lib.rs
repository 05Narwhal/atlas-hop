// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Hop: encrypted, resumable peer-to-peer file transfer.
//!
//! The parts that read bytes from the network and so must survive hostile
//! input: the wire [`frame`]s, the transfer [`manifest`], the [`path`] rules and
//! the resume [`journal`]. On them stand the engine ([`send`], [`recv`],
//! [`net`], [`tls`], and the blocking [`node::Node`]). Discovery ([`discover`]),
//! pairing ([`pair`]), trust ([`trust`]) and the listener that enforces them
//! ([`service::Service`]) sit on top. The guide below covers each topic.
//!
//! ```
//! use atlas_hop::manifest::{Entry, ManifestBuilder};
//!
//! # fn main() -> Result<(), atlas_hop::Error> {
//! let mut builder = ManifestBuilder::new();
//! builder.add_page(vec![Entry::file("photos/a.jpg", 5_000_000, 1_700_000_000_000)])?;
//! let manifest = builder.finish(1, 1, 5_000_000)?;
//! assert_eq!(manifest.total_bytes(), 5_000_000);
//! # Ok(())
//! # }
//! ```
#![doc = include_str!("../docs/guide.md")]
#![forbid(unsafe_code)]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
#![cfg_attr(
    test,
    allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

pub mod discover;
pub mod error;
pub mod frame;
pub mod fsx;
pub mod interrupted;
pub mod journal;
pub mod manifest;
pub mod names;
pub mod net;
pub mod node;
pub mod pair;
pub mod path;
pub mod plan;
pub mod recv;
pub mod send;
pub mod service;
pub mod session;
pub mod tls;
pub mod trust;

pub use error::Error;

/// Wire protocol version carried in the hello frame.
pub const PROTOCOL_VERSION: u16 = 1;

/// Bytes in one chunk: the unit that is hashed, journaled and resumed.
pub const CHUNK_SIZE: u32 = 4 * 1024 * 1024;

/// The number of chunks in a file of `size` bytes: `ceil(size / CHUNK_SIZE)`.
/// A zero-byte file has no chunks.
#[must_use]
pub fn chunk_count(size: u64) -> u64 {
    size.div_ceil(u64::from(CHUNK_SIZE))
}

/// The length of chunk `index` of a file of `size` bytes, or `None` when the
/// file has no such chunk.
#[must_use]
pub fn chunk_len(size: u64, index: u64) -> Option<u32> {
    if index >= chunk_count(size) {
        return None;
    }
    let chunk = u64::from(CHUNK_SIZE);
    // `index < chunk_count`, so `index * chunk < size` and cannot overflow.
    let start = index.checked_mul(chunk)?;
    let left = size.checked_sub(start)?;
    u32::try_from(left.min(chunk)).ok()
}

/// The file hash that ends a file: BLAKE3 over the chunk hashes in chunk
/// order, under a fixed context (a zero-chunk file hashes nothing).
#[must_use]
pub fn file_hash<'a>(chunk_hashes: impl IntoIterator<Item = &'a [u8; 32]>) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("atlas-hop 2026-12 file hash v1");
    for c in chunk_hashes {
        h.update(c);
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_math_at_the_edges() {
        let c = u64::from(CHUNK_SIZE);
        assert_eq!(chunk_count(0), 0);
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(c), 1);
        assert_eq!(chunk_count(c + 1), 2);
        assert_eq!(chunk_count(u64::MAX), u64::MAX / c + 1);
        assert_eq!(chunk_len(c + 1, 0), Some(CHUNK_SIZE));
        assert_eq!(chunk_len(c + 1, 1), Some(1));
        assert_eq!(chunk_len(c + 1, 2), None);
        assert_eq!(chunk_len(0, 0), None);
        assert!(chunk_len(u64::MAX, u64::MAX / c).is_some());
    }
}
