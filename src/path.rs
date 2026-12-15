// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Paths from a peer. Two layers:
//!
//! * [`validate`] is a **hard** check on the wire form: a relative path of
//!   `/`-separated components that can never escape the receive folder on any
//!   platform. A failure means the peer is broken or hostile.
//! * [`name_issue`] **classifies** a component the receiver's own filesystem
//!   cannot hold (`CON`, `a?b`, a trailing dot). A Linux sender may well have
//!   such names, so this is not an error: the receiver skips or renames them.

use std::fmt;

/// Most bytes in a whole path.
pub const MAX_PATH_BYTES: usize = 4096;
/// Most bytes in one component.
pub const MAX_COMPONENT_BYTES: usize = 255;
/// Most components in a path.
pub const MAX_DEPTH: usize = 128;

/// Why a wire path is unsafe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// The path or a component is empty (this includes a leading, trailing
    /// or doubled `/`, which is how an absolute path shows up).
    Empty,
    /// Over [`MAX_PATH_BYTES`], [`MAX_COMPONENT_BYTES`] or [`MAX_DEPTH`].
    TooLong,
    /// A `.` or `..` component, or one made only of dots and spaces (Windows
    /// strips trailing dots and spaces, so `".. "` is `".."`).
    DotComponent,
    /// A NUL or other control character.
    Control,
    /// `\`, which is a separator on Windows.
    Backslash,
    /// `:`, a drive letter or an NTFS alternate data stream.
    Colon,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty path or component",
            Self::TooLong => "path or component too long or too deep",
            Self::DotComponent => "dot component",
            Self::Control => "control character",
            Self::Backslash => "backslash",
            Self::Colon => "colon",
        })
    }
}

/// Checks a wire path. Accepts only relative `/`-separated paths with at
/// least one component.
///
/// # Errors
/// The first [`PathError`] found.
pub fn validate(path: &str) -> Result<(), PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }
    let mut depth = 0usize;
    for component in path.split('/') {
        depth = depth.saturating_add(1);
        if depth > MAX_DEPTH {
            return Err(PathError::TooLong);
        }
        validate_component(component)?;
    }
    Ok(())
}

fn validate_component(c: &str) -> Result<(), PathError> {
    if c.is_empty() {
        return Err(PathError::Empty);
    }
    if c.len() > MAX_COMPONENT_BYTES {
        return Err(PathError::TooLong);
    }
    if c.chars().all(|ch| ch == '.' || ch == ' ') {
        return Err(PathError::DotComponent);
    }
    for ch in c.chars() {
        if ch.is_control() {
            return Err(PathError::Control);
        }
        match ch {
            '\\' => return Err(PathError::Backslash),
            ':' => return Err(PathError::Colon),
            _ => {}
        }
    }
    Ok(())
}

/// A reason one receiver cannot store a name that [`validate`] accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameIssue {
    /// A Windows device name: `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`,
    /// `LPT1` to `LPT9`, with or without an extension, in any case.
    ReservedName,
    /// One of `< > " | ? *`.
    InvalidChar,
    /// Ends in a dot or a space, which Windows silently strips.
    TrailingDotOrSpace,
    /// Longer than 255 UTF-16 units (the NTFS, exFAT and ReFS limit).
    TooLongUtf16,
}

/// What the receiving filesystem cannot hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TargetPolicy {
    /// Windows naming rules (NTFS, FAT, exFAT, or any volume Windows writes).
    pub windows_names: bool,
    /// Names that fold together (case and Unicode normalisation) are one
    /// name: NTFS, APFS and HFS+ by default, FAT, exFAT.
    pub fold_names: bool,
}

impl TargetPolicy {
    /// Windows or a case-insensitive volume: both rules on.
    pub const WINDOWS: Self = Self {
        windows_names: true,
        fold_names: true,
    };
    /// macOS default (APFS or HFS+, case-insensitive): folding, no Windows rules.
    pub const MACOS: Self = Self {
        windows_names: false,
        fold_names: true,
    };
    /// A case-sensitive Linux volume: everything `validate` accepts is fine.
    pub const LINUX: Self = Self {
        windows_names: false,
        fold_names: false,
    };
}

/// The first reason `component` cannot be stored under `policy`, or `None`.
/// `component` must already have passed [`validate`].
#[must_use]
pub fn name_issue(component: &str, policy: TargetPolicy) -> Option<NameIssue> {
    if !policy.windows_names {
        return None;
    }
    if component.encode_utf16().count() > MAX_COMPONENT_BYTES {
        return Some(NameIssue::TooLongUtf16);
    }
    if component
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Some(NameIssue::InvalidChar);
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Some(NameIssue::TrailingDotOrSpace);
    }
    if is_reserved(component) {
        return Some(NameIssue::ReservedName);
    }
    None
}

/// `CON`, `CON.txt`, `com1 .x`: the stem before the first dot, trailing
/// spaces ignored, matched without case.
fn is_reserved(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    let upper = stem.to_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let mut chars = upper.chars();
            let head: String = chars.by_ref().take(3).collect();
            let digit = chars.next();
            let rest = chars.next();
            (head == "COM" || head == "LPT")
                && rest.is_none()
                && matches!(digit, Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_every_traversal_form() {
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "a//b",
            "a/",
            "../x",
            "a/../b",
            "./a",
            "a/.",
            "...",
            ".. ",
            "a/ ./b",
            "C:x",
            "a/C:/b",
            "\\\\?\\C:\\x",
            "a\\b",
            "a/b:stream",
            "a\0b",
            "a/\u{7}",
            "a/\u{85}b",
        ] {
            assert!(validate(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn accepts_ordinary_and_unicode_names() {
        for good in [
            "a",
            "a/b/c.txt",
            "Photos/été 2024/IMG 1.jpg",
            "…/日本語",
            ".hidden",
            "a./b",
            "x y",
        ] {
            assert_eq!(validate(good), Ok(()), "{good:?}");
        }
    }

    #[test]
    fn caps_hold() {
        assert_eq!(validate(&"a".repeat(MAX_COMPONENT_BYTES)), Ok(()));
        assert_eq!(
            validate(&"a".repeat(MAX_COMPONENT_BYTES + 1)),
            Err(PathError::TooLong)
        );
        let deep = vec!["a"; MAX_DEPTH + 1].join("/");
        assert_eq!(validate(&deep), Err(PathError::TooLong));
        let wide = vec!["a".repeat(200); 21].join("/");
        assert_eq!(validate(&wide), Err(PathError::TooLong));
    }

    #[test]
    fn classifies_names_a_windows_volume_cannot_hold() {
        let w = TargetPolicy::WINDOWS;
        assert_eq!(name_issue("CON", w), Some(NameIssue::ReservedName));
        assert_eq!(name_issue("aux.txt", w), Some(NameIssue::ReservedName));
        assert_eq!(name_issue("com1", w), Some(NameIssue::ReservedName));
        assert_eq!(name_issue("LPT9.tar.gz", w), Some(NameIssue::ReservedName));
        assert_eq!(name_issue("COM\u{b9}", w), Some(NameIssue::ReservedName));
        assert_eq!(name_issue("a?b", w), Some(NameIssue::InvalidChar));
        assert_eq!(name_issue("a.", w), Some(NameIssue::TrailingDotOrSpace));
        assert_eq!(name_issue("a ", w), Some(NameIssue::TrailingDotOrSpace));
        assert_eq!(
            name_issue(&"é".repeat(256), w),
            Some(NameIssue::TooLongUtf16)
        );
        for fine in ["COM10", "console", "CONX.txt", "com0", "a.b", "LPT"] {
            assert_eq!(name_issue(fine, w), None, "{fine}");
        }
        assert_eq!(name_issue("CON", TargetPolicy::LINUX), None);
        assert_eq!(name_issue("CON", TargetPolicy::MACOS), None);
    }
}
