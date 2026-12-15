// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The error type of every parser in the crate.

use std::fmt;

/// Why bytes from a peer were refused. Never a panic: a hostile peer only
/// ever gets one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input ended before a field was complete.
    Truncated,
    /// A frame type byte this version does not know.
    UnknownFrame(u8),
    /// A frame's length is over the cap for its type.
    FrameTooLarge {
        /// The frame type byte.
        kind: u8,
        /// The length the header claimed.
        len: u32,
    },
    /// A field holds a value the format does not allow.
    Invalid(&'static str),
    /// A path in the manifest is unsafe to write (see [`crate::path::PathError`]).
    BadPath(crate::path::PathError),
    /// The same path appears twice.
    DuplicatePath,
    /// A file entry is also the parent directory of another entry.
    ParentIsFile,
    /// The manifest is over a size cap.
    TooMany(&'static str),
    /// Sizes added up past `u64::MAX`.
    SizeOverflow,
    /// The totals in the end frame do not match the pages received.
    TotalsMismatch,
    /// A chunk frame names a file or chunk the manifest does not have.
    NoSuchChunk,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input ended early"),
            Self::UnknownFrame(k) => write!(f, "unknown frame type {k}"),
            Self::FrameTooLarge { kind, len } => {
                write!(f, "frame type {kind} claims {len} bytes, over its cap")
            }
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::BadPath(e) => write!(f, "unsafe path: {e}"),
            Self::DuplicatePath => f.write_str("the same path appears twice"),
            Self::ParentIsFile => f.write_str("a file is also the parent of another entry"),
            Self::TooMany(what) => write!(f, "too many {what}"),
            Self::SizeOverflow => f.write_str("total size overflows"),
            Self::TotalsMismatch => f.write_str("end totals do not match the pages"),
            Self::NoSuchChunk => f.write_str("chunk is not in the manifest"),
        }
    }
}

impl std::error::Error for Error {}

impl From<crate::path::PathError> for Error {
    fn from(e: crate::path::PathError) -> Self {
        Self::BadPath(e)
    }
}
