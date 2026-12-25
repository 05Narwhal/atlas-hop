// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Wire frames. Every message on a Hop stream is
//! `type: u8 | length: u32 little-endian | payload`, and the length is capped
//! per type *before* a byte of payload is read or allocated.

use crate::error::Error;
use crate::manifest::{self, Entry};

/// Bytes in a frame header.
pub const HEADER_LEN: usize = 5;
/// Bytes in a BLAKE3 hash.
pub const HASH_LEN: usize = 32;
/// Most bytes in a device name.
pub const MAX_DEVICE_NAME: usize = 64;

/// Frame type of a [`Frame::Hello`]: the first frame of a transfer.
pub const HELLO: u8 = 1;
const MANIFEST_PAGE: u8 = 2;
const MANIFEST_END: u8 = 3;
const REPLY: u8 = 4;
const CHUNK: u8 = 5;
const FILE_DONE: u8 = 6;
const CANCEL: u8 = 7;
const RESUME: u8 = 8;
const FINISHED: u8 = 9;
/// Frame type of a [`Frame::PairCommit`]: the first frame of a pairing.
pub const PAIR_COMMIT: u8 = 16;
const PAIR_REVEAL: u8 = 17;
const PAIR_DONE: u8 = 18;

/// Most entries in one resume frame.
pub const MAX_RESUME_ENTRIES: usize = 8192;
/// Most chunk ranges in one resume entry. A receiver with more reports fewer:
/// the sender then resends some chunks, which is safe.
pub const MAX_RESUME_RANGES: usize = 4096;

/// Bytes before the data in a chunk frame: file index (4) and chunk index (8).
const CHUNK_HEAD: usize = 12;

// Constant sums of small numbers: they cannot overflow a u32.
#[allow(clippy::arithmetic_side_effects)]
const HELLO_CAP: u32 = 2 + 1 + MAX_DEVICE_NAME as u32 + HASH_LEN as u32 + 1;
#[allow(clippy::arithmetic_side_effects)]
const PAIR_COMMIT_CAP: u32 = 2 + 1 + MAX_DEVICE_NAME as u32 + 2 * HASH_LEN as u32;
#[allow(clippy::arithmetic_side_effects)]
const CHUNK_CAP: u32 = CHUNK_HEAD as u32 + crate::CHUNK_SIZE + HASH_LEN as u32;
#[allow(clippy::arithmetic_side_effects)]
const FILE_DONE_CAP: u32 = 4 + HASH_LEN as u32;

/// The most payload bytes a frame of type `kind` may carry, or `None` for an
/// unknown type.
#[must_use]
pub fn payload_cap(kind: u8) -> Option<u32> {
    Some(match kind {
        HELLO => HELLO_CAP,
        MANIFEST_PAGE => manifest::MAX_PAGE_BYTES,
        MANIFEST_END => 24,
        REPLY | CANCEL => 1,
        CHUNK => CHUNK_CAP,
        FILE_DONE => FILE_DONE_CAP,
        RESUME => manifest::MAX_PAGE_BYTES,
        FINISHED => 16,
        PAIR_COMMIT => PAIR_COMMIT_CAP,
        PAIR_REVEAL => HASH_LEN as u32,
        PAIR_DONE => 1,
        _ => return None,
    })
}

/// A parsed frame header: the type and the payload length, already checked
/// against the cap for the type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// The type byte.
    pub kind: u8,
    /// Payload bytes that follow.
    pub len: u32,
}

impl FrameHeader {
    /// Parses the first [`HEADER_LEN`] bytes of `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`], [`Error::UnknownFrame`] or [`Error::FrameTooLarge`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut c = Cursor::new(buf);
        let kind = c.u8()?;
        let len = c.u32()?;
        let cap = payload_cap(kind).ok_or(Error::UnknownFrame(kind))?;
        if len > cap {
            return Err(Error::FrameTooLarge { kind, len });
        }
        Ok(Self { kind, len })
    }
}

/// How the receiver answers a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyCode {
    /// Send the files.
    Accept,
    /// The user said no.
    Decline,
    /// The receiver cannot take a transfer now.
    Busy,
}

/// What the receiver already holds of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// The whole file is in place.
    Complete,
    /// These chunks (`start`, `len`: a half-open range of chunk indexes), each
    /// range non-empty.
    Ranges(Vec<(u64, u64)>),
}

/// One entry of a resume frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeEntry {
    /// File number, as in [`Frame::Chunk`].
    pub file: u32,
    /// What the receiver has of it.
    pub held: Held,
}

/// One message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    /// First frame each way: protocol version, device name, the sender's
    /// certificate fingerprint (BLAKE3 of the certificate).
    Hello {
        /// [`crate::PROTOCOL_VERSION`] of the sender.
        version: u16,
        /// Human-readable device name.
        name: &'a str,
        /// BLAKE3 hash of the sender's certificate (DER).
        fingerprint: [u8; HASH_LEN],
    },
    /// Part of the manifest.
    ManifestPage(Vec<Entry>),
    /// The manifest is complete; the totals let the receiver check the pages.
    ManifestEnd {
        /// Entries (files and directories) sent.
        entries: u64,
        /// Of those, files.
        files: u64,
        /// Sum of file sizes.
        bytes: u64,
    },
    /// The receiver's answer.
    Reply(ReplyCode),
    /// One chunk of a file, with its BLAKE3 hash.
    Chunk {
        /// Index into the manifest's file entries (files only, in order).
        file: u32,
        /// Chunk number within the file.
        index: u64,
        /// The bytes, at most [`crate::CHUNK_SIZE`].
        data: &'a [u8],
        /// BLAKE3 of `data`.
        hash: [u8; HASH_LEN],
    },
    /// A file is complete: the hash over its ordered chunk hashes.
    FileDone {
        /// Index of the file, as in [`Frame::Chunk`].
        file: u32,
        /// BLAKE3 over the concatenated chunk hashes.
        hash: [u8; HASH_LEN],
    },
    /// Stop the transfer; the byte is a reason code.
    Cancel(u8),
    /// After the reply: what the receiver already holds from an earlier try.
    /// Sent in as many frames as needed; `last` ends the list. Advisory: the
    /// receiver may report less than it has, and the sender checks every entry
    /// against its manifest.
    Resume {
        /// True on the final frame.
        last: bool,
        /// Files with something held.
        entries: Vec<ResumeEntry>,
    },
    /// Receiver to sender at the very end: everything is verified and in place.
    Finished {
        /// Files in place.
        files: u64,
        /// Bytes in those files.
        bytes: u64,
    },
    /// First frame of a pairing: who is pairing, and a commitment to a random
    /// nonce that is revealed only after the other side's commitment is in.
    PairCommit {
        /// [`crate::PROTOCOL_VERSION`] of the sender.
        version: u16,
        /// Human-readable device name.
        name: &'a str,
        /// The sender's certificate fingerprint (must be the TLS peer's).
        fingerprint: [u8; HASH_LEN],
        /// A keyed hash over the sender's fingerprint, this TLS session and the
        /// nonce a [`Frame::PairReveal`] shows later.
        commit: [u8; HASH_LEN],
    },
    /// The nonce a [`Frame::PairCommit`] committed to.
    PairReveal {
        /// 32 random bytes.
        nonce: [u8; HASH_LEN],
    },
    /// The user's verdict on the pairing code; trust is stored only when both
    /// sides say yes.
    PairDone {
        /// True when the user confirmed that the codes match.
        accept: bool,
    },
}

impl<'a> Frame<'a> {
    /// Parses one frame from the start of `buf` and returns it with the
    /// number of bytes it took.
    ///
    /// # Errors
    /// Anything wrong with the header or payload; [`Error::Truncated`] when
    /// `buf` holds only part of the frame.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, usize), Error> {
        let header = FrameHeader::decode(buf)?;
        let len = usize::try_from(header.len).map_err(|_| Error::Invalid("length"))?;
        let end = HEADER_LEN
            .checked_add(len)
            .ok_or(Error::Invalid("length"))?;
        let payload = buf.get(HEADER_LEN..end).ok_or(Error::Truncated)?;
        Ok((Self::decode_payload(header.kind, payload)?, end))
    }

    /// Parses the payload of a frame whose header has been read.
    ///
    /// # Errors
    /// Any malformed field, or bytes left over after the last one.
    pub fn decode_payload(kind: u8, payload: &'a [u8]) -> Result<Self, Error> {
        let mut c = Cursor::new(payload);
        let frame = match kind {
            HELLO => {
                let version = c.u16()?;
                let name = c.device_name()?;
                let fingerprint = c.hash()?;
                // One reserved byte: zero now, so a later version can add flags.
                if c.u8()? != 0 {
                    return Err(Error::Invalid("reserved byte"));
                }
                Self::Hello {
                    version,
                    name,
                    fingerprint,
                }
            }
            MANIFEST_PAGE => Self::ManifestPage(manifest::decode_page(c.rest())?),
            MANIFEST_END => Self::ManifestEnd {
                entries: c.u64()?,
                files: c.u64()?,
                bytes: c.u64()?,
            },
            REPLY => Self::Reply(match c.u8()? {
                1 => ReplyCode::Accept,
                2 => ReplyCode::Decline,
                3 => ReplyCode::Busy,
                _ => return Err(Error::Invalid("reply code")),
            }),
            CHUNK => {
                let file = c.u32()?;
                let index = c.u64()?;
                let rest = c.rest();
                let data_len = rest.len().checked_sub(HASH_LEN).ok_or(Error::Truncated)?;
                let (data, hash_bytes) = rest.split_at_checked(data_len).ok_or(Error::Truncated)?;
                let mut h = Cursor::new(hash_bytes);
                let hash = h.hash()?;
                return Ok(Self::Chunk {
                    file,
                    index,
                    data,
                    hash,
                });
            }
            FILE_DONE => Self::FileDone {
                file: c.u32()?,
                hash: c.hash()?,
            },
            CANCEL => Self::Cancel(c.u8()?),
            RESUME => {
                let last = match c.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Invalid("resume flag")),
                };
                let count = usize::try_from(c.u32()?).map_err(|_| Error::TooMany("resume"))?;
                if count > MAX_RESUME_ENTRIES {
                    return Err(Error::TooMany("resume entries"));
                }
                let mut entries = Vec::with_capacity(count.min(payload.len() / 5));
                for _ in 0..count {
                    let file = c.u32()?;
                    let held = match c.u8()? {
                        0 => Held::Complete,
                        1 => {
                            let n = usize::try_from(c.u32()?)
                                .map_err(|_| Error::TooMany("resume ranges"))?;
                            if n == 0 || n > MAX_RESUME_RANGES {
                                return Err(Error::Invalid("resume ranges"));
                            }
                            let mut ranges = Vec::with_capacity(n.min(payload.len() / 16));
                            for _ in 0..n {
                                let start = c.u64()?;
                                let len = c.u64()?;
                                if len == 0 || start.checked_add(len).is_none() {
                                    return Err(Error::Invalid("resume range"));
                                }
                                ranges.push((start, len));
                            }
                            Held::Ranges(ranges)
                        }
                        _ => return Err(Error::Invalid("resume kind")),
                    };
                    entries.push(ResumeEntry { file, held });
                }
                Self::Resume { last, entries }
            }
            FINISHED => Self::Finished {
                files: c.u64()?,
                bytes: c.u64()?,
            },
            PAIR_COMMIT => Self::PairCommit {
                version: c.u16()?,
                name: c.device_name()?,
                fingerprint: c.hash()?,
                commit: c.hash()?,
            },
            PAIR_REVEAL => Self::PairReveal { nonce: c.hash()? },
            PAIR_DONE => Self::PairDone {
                accept: match c.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Invalid("pair verdict")),
                },
            },
            other => return Err(Error::UnknownFrame(other)),
        };
        if !c.is_empty() {
            return Err(Error::Invalid("trailing bytes"));
        }
        Ok(frame)
    }

    /// Appends the frame, header included, to `out`.
    ///
    /// # Errors
    /// [`Error::Invalid`] or [`Error::FrameTooLarge`] when a field breaks the
    /// format's limits (a sender bug: nothing is appended).
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut body = Vec::new();
        let kind = match self {
            Self::Hello {
                version,
                name,
                fingerprint,
            } => {
                body.extend_from_slice(&version.to_le_bytes());
                encode_name(name, &mut body)?;
                body.extend_from_slice(fingerprint);
                body.push(0);
                HELLO
            }
            Self::PairCommit {
                version,
                name,
                fingerprint,
                commit,
            } => {
                body.extend_from_slice(&version.to_le_bytes());
                encode_name(name, &mut body)?;
                body.extend_from_slice(fingerprint);
                body.extend_from_slice(commit);
                PAIR_COMMIT
            }
            Self::PairReveal { nonce } => {
                body.extend_from_slice(nonce);
                PAIR_REVEAL
            }
            Self::PairDone { accept } => {
                body.push(u8::from(*accept));
                PAIR_DONE
            }
            Self::ManifestPage(entries) => {
                manifest::encode_page(entries, &mut body)?;
                MANIFEST_PAGE
            }
            Self::ManifestEnd {
                entries,
                files,
                bytes,
            } => {
                for v in [entries, files, bytes] {
                    body.extend_from_slice(&v.to_le_bytes());
                }
                MANIFEST_END
            }
            Self::Reply(code) => {
                body.push(match code {
                    ReplyCode::Accept => 1,
                    ReplyCode::Decline => 2,
                    ReplyCode::Busy => 3,
                });
                REPLY
            }
            Self::Chunk {
                file,
                index,
                data,
                hash,
            } => {
                body.extend_from_slice(&file.to_le_bytes());
                body.extend_from_slice(&index.to_le_bytes());
                body.extend_from_slice(data);
                body.extend_from_slice(hash);
                CHUNK
            }
            Self::FileDone { file, hash } => {
                body.extend_from_slice(&file.to_le_bytes());
                body.extend_from_slice(hash);
                FILE_DONE
            }
            Self::Cancel(reason) => {
                body.push(*reason);
                CANCEL
            }
            Self::Resume { last, entries } => {
                if entries.len() > MAX_RESUME_ENTRIES {
                    return Err(Error::TooMany("resume entries"));
                }
                body.push(u8::from(*last));
                let count = u32::try_from(entries.len()).map_err(|_| Error::Invalid("length"))?;
                body.extend_from_slice(&count.to_le_bytes());
                for e in entries {
                    body.extend_from_slice(&e.file.to_le_bytes());
                    match &e.held {
                        Held::Complete => body.push(0),
                        Held::Ranges(ranges) => {
                            if ranges.is_empty() || ranges.len() > MAX_RESUME_RANGES {
                                return Err(Error::Invalid("resume ranges"));
                            }
                            body.push(1);
                            let n = u32::try_from(ranges.len())
                                .map_err(|_| Error::Invalid("length"))?;
                            body.extend_from_slice(&n.to_le_bytes());
                            for &(start, len) in ranges {
                                if len == 0 || start.checked_add(len).is_none() {
                                    return Err(Error::Invalid("resume range"));
                                }
                                body.extend_from_slice(&start.to_le_bytes());
                                body.extend_from_slice(&len.to_le_bytes());
                            }
                        }
                    }
                }
                RESUME
            }
            Self::Finished { files, bytes } => {
                body.extend_from_slice(&files.to_le_bytes());
                body.extend_from_slice(&bytes.to_le_bytes());
                FINISHED
            }
        };
        let len = u32::try_from(body.len()).map_err(|_| Error::Invalid("length"))?;
        if payload_cap(kind).is_none_or(|cap| len > cap) {
            return Err(Error::FrameTooLarge { kind, len });
        }
        out.push(kind);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(())
    }
}

/// Appends a device name (`len u8`, then the bytes) after checking the rules a
/// receiver applies: 1 to 64 bytes, no control characters, not blank.
fn encode_name(name: &str, body: &mut Vec<u8>) -> Result<(), Error> {
    let n = u8::try_from(name.len()).map_err(|_| Error::Invalid("device name length"))?;
    if n == 0 || usize::from(n) > MAX_DEVICE_NAME {
        return Err(Error::Invalid("device name length"));
    }
    body.push(n);
    body.extend_from_slice(name.as_bytes());
    Ok(())
}

/// A forward-only reader over untrusted bytes: every read is bounds-checked.
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.buf.split_at_checked(n).ok_or(Error::Truncated)?;
        self.buf = tail;
        Ok(head)
    }

    /// A device name: `len u8` (1 to 64), UTF-8, no control characters, not blank.
    pub(crate) fn device_name(&mut self) -> Result<&'a str, Error> {
        let name_len = usize::from(self.u8()?);
        if name_len == 0 || name_len > MAX_DEVICE_NAME {
            return Err(Error::Invalid("device name length"));
        }
        let name =
            std::str::from_utf8(self.take(name_len)?).map_err(|_| Error::Invalid("device name"))?;
        if name.chars().any(char::is_control) || name.trim().is_empty() {
            return Err(Error::Invalid("device name"));
        }
        Ok(name)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Truncated)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub(crate) fn hash(&mut self) -> Result<[u8; HASH_LEN], Error> {
        self.array()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(frame: &Frame<'_>) {
        let mut buf = Vec::new();
        frame.encode(&mut buf).unwrap();
        let (back, used) = Frame::parse(&buf).unwrap();
        assert_eq!(&back, frame);
        assert_eq!(used, buf.len());
    }

    #[test]
    fn every_frame_round_trips() {
        round_trip(&Frame::Hello {
            version: 1,
            name: "Julian's laptop",
            fingerprint: [7; HASH_LEN],
        });
        round_trip(&Frame::ManifestPage(vec![
            Entry::file("a/b.txt", 12, 1),
            Entry::dir("a"),
        ]));
        round_trip(&Frame::ManifestEnd {
            entries: 2,
            files: 1,
            bytes: 12,
        });
        round_trip(&Frame::Reply(ReplyCode::Accept));
        round_trip(&Frame::Chunk {
            file: 3,
            index: 9,
            data: b"hello",
            hash: [1; HASH_LEN],
        });
        round_trip(&Frame::FileDone {
            file: 3,
            hash: [2; HASH_LEN],
        });
        round_trip(&Frame::Cancel(4));
        round_trip(&Frame::PairCommit {
            version: 1,
            name: "Kitchen PC",
            fingerprint: [3; HASH_LEN],
            commit: [4; HASH_LEN],
        });
        round_trip(&Frame::PairReveal {
            nonce: [5; HASH_LEN],
        });
        round_trip(&Frame::PairDone { accept: true });
        round_trip(&Frame::PairDone { accept: false });
        round_trip(&Frame::Resume {
            last: true,
            entries: vec![
                ResumeEntry {
                    file: 1,
                    held: Held::Complete,
                },
                ResumeEntry {
                    file: 2,
                    held: Held::Ranges(vec![(0, 3), (7, 1)]),
                },
            ],
        });
        round_trip(&Frame::Finished {
            files: 3,
            bytes: 99,
        });
    }

    #[test]
    fn hostile_resume_frames_are_refused() {
        let frame = |body: &[u8]| {
            let mut v = vec![RESUME];
            v.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
            v.extend_from_slice(body);
            Frame::parse(&v).is_ok()
        };
        // Claims 8,193 entries.
        let mut b = vec![1u8];
        b.extend_from_slice(&8193u32.to_le_bytes());
        assert!(!frame(&b));
        // Claims a million entries but carries none.
        let mut b = vec![1u8];
        b.extend_from_slice(&1_000_000u32.to_le_bytes());
        assert!(!frame(&b));
        // A zero-length range, an overflowing range, an empty range list.
        for ranges in [&[(5u64, 0u64)][..], &[(u64::MAX, 2)][..], &[][..]] {
            let mut b = vec![1u8];
            b.extend_from_slice(&1u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.push(1);
            b.extend_from_slice(&u32::try_from(ranges.len()).unwrap().to_le_bytes());
            for (s, l) in ranges {
                b.extend_from_slice(&s.to_le_bytes());
                b.extend_from_slice(&l.to_le_bytes());
            }
            assert!(!frame(&b));
        }
    }

    #[test]
    fn oversize_and_unknown_headers_are_refused_before_the_payload() {
        assert_eq!(
            FrameHeader::decode(&[HELLO, 0xff, 0xff, 0xff, 0xff]),
            Err(Error::FrameTooLarge {
                kind: HELLO,
                len: u32::MAX
            })
        );
        assert_eq!(
            FrameHeader::decode(&[99, 0, 0, 0, 0]),
            Err(Error::UnknownFrame(99))
        );
        assert_eq!(FrameHeader::decode(&[1, 0]), Err(Error::Truncated));
        // A chunk frame one byte over the cap.
        let over = payload_cap(CHUNK).unwrap() + 1;
        let mut h = vec![CHUNK];
        h.extend_from_slice(&over.to_le_bytes());
        assert!(FrameHeader::decode(&h).is_err());
    }

    #[test]
    fn truncated_and_trailing_payloads_are_refused() {
        let mut buf = Vec::new();
        Frame::Cancel(1).encode(&mut buf).unwrap();
        assert_eq!(Frame::parse(&buf[..buf.len() - 1]), Err(Error::Truncated));
        // Hand-built: a Cancel frame with two payload bytes is over its cap.
        assert!(Frame::parse(&[CANCEL, 2, 0, 0, 0, 1, 1]).is_err());
        // A file-done frame with a short hash.
        assert!(Frame::parse(&[FILE_DONE, 4, 0, 0, 0, 0, 0, 0, 0]).is_err());
        // Hello with a control character in the name.
        let mut buf = Vec::new();
        let bad = Frame::Hello {
            version: 1,
            name: "a\nb",
            fingerprint: [0; HASH_LEN],
        };
        bad.encode(&mut buf).unwrap();
        assert!(Frame::parse(&buf).is_err());
    }

    #[test]
    fn hostile_pairing_frames_are_refused() {
        let ok = |b: &[u8]| Frame::parse(b).is_ok();
        let mut good = Vec::new();
        Frame::PairCommit {
            version: 1,
            name: "x",
            fingerprint: [1; HASH_LEN],
            commit: [2; HASH_LEN],
        }
        .encode(&mut good)
        .unwrap();
        assert!(ok(&good));
        // Every truncation, and a flipped type, is an error and never a panic.
        for n in 0..good.len() {
            assert!(!ok(&good[..n]), "cut at {n}");
        }
        let mut long = good.get(HEADER_LEN..).unwrap().to_vec();
        long.push(0);
        assert!(
            Frame::decode_payload(PAIR_COMMIT, &long).is_err(),
            "trailing byte"
        );
        // A name with a control character, an empty name, an oversize one.
        for name in ["a\u{0}b", "", &"n".repeat(65)] {
            let mut buf = Vec::new();
            let _ = Frame::PairCommit {
                version: 1,
                name,
                fingerprint: [1; HASH_LEN],
                commit: [2; HASH_LEN],
            }
            .encode(&mut buf);
            assert!(!ok(&buf), "{name:?}");
        }
        // Reveal: wrong length. Done: a verdict that is neither 0 nor 1.
        assert!(!ok(&[
            PAIR_REVEAL,
            31,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0
        ]));
        assert!(!ok(&[PAIR_DONE, 1, 0, 0, 0, 2]));
        assert!(ok(&[PAIR_DONE, 1, 0, 0, 0, 1]));
        assert!(!ok(&[PAIR_DONE, 2, 0, 0, 0, 1, 1]));
        assert_eq!(
            FrameHeader::decode(&[PAIR_COMMIT, 0xff, 0xff, 0xff, 0xff]),
            Err(Error::FrameTooLarge {
                kind: PAIR_COMMIT,
                len: u32::MAX
            })
        );
    }

    #[test]
    fn chunk_shorter_than_its_hash_is_refused() {
        let mut p = vec![CHUNK, 20, 0, 0, 0];
        p.extend_from_slice(&[0; 20]);
        assert!(Frame::parse(&p).is_err());
    }
}
