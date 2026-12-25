// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Trusted devices and the visibility setting.
//!
//! A device becomes trusted only by pairing (see [`crate::pair`]). The store
//! maps certificate fingerprints to names and to the "always accept from this
//! device" choice; it can be saved to a file and is the [`PeerPolicy`] the
//! listening endpoint consults on every handshake, so renaming or forgetting a
//! device takes effect on its next connection.

use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::frame::{HASH_LEN, MAX_DEVICE_NAME};
use crate::tls::{Fingerprint, PeerPolicy};

/// Most devices a store holds.
pub const MAX_TRUSTED: usize = 4096;
/// Largest trust file read (a hostile or damaged file cannot make us read
/// without bound).
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAGIC: &[u8; 4] = b"HOPT";
const FILE_VERSION: u8 = 1;
const CHECK_LEN: usize = 8;

/// Who may reach this device over the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// Not announced; every incoming connection is refused (Hop receives
    /// nothing, from anyone). Sending to a trusted device still works.
    Off,
    /// Announced without a name; only trusted devices may connect.
    TrustedOnly,
    /// Announced with the device name; anyone on the network may connect, but
    /// an unpaired device can only ask to pair (and the user is shown the
    /// code before anything is stored).
    Everyone,
}

impl Visibility {
    fn to_u8(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::TrustedOnly => 1,
            Self::Everyone => 2,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Off,
            2 => Self::Everyone,
            _ => Self::TrustedOnly,
        }
    }
}

/// A device this one has paired with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedDevice {
    /// The certificate fingerprint pinned at pairing.
    pub fingerprint: Fingerprint,
    /// The name shown for it (the user can rename it).
    pub name: String,
    /// When it was paired, milliseconds since the Unix epoch.
    pub paired_ms: i64,
    /// Receive from it without asking each time.
    pub always_accept: bool,
}

/// Why a trust file could not be used.
#[derive(Debug)]
pub enum TrustError {
    /// Reading or writing the file failed.
    Io(std::io::Error),
    /// The file is not a trust file, is damaged, or is too large. The file is
    /// left as it is.
    Corrupt(&'static str),
}

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "trust file: {e}"),
            Self::Corrupt(why) => write!(f, "trust file is damaged: {why}"),
        }
    }
}

impl std::error::Error for TrustError {}

impl From<std::io::Error> for TrustError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// The trusted devices and the visibility, shared by the listener, the
/// pairing code and your program (hold it in an `Arc`).
pub struct TrustStore {
    devices: RwLock<Vec<TrustedDevice>>,
    visibility: AtomicU8,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustStore")
            .field("devices", &self.list().len())
            .field("visibility", &self.visibility())
            .finish_non_exhaustive()
    }
}

impl TrustStore {
    /// An empty store that is never saved (tests, and programs that persist it
    /// themselves with [`TrustStore::to_bytes`]).
    #[must_use]
    pub fn in_memory(visibility: Visibility) -> Self {
        Self {
            devices: RwLock::new(Vec::new()),
            visibility: AtomicU8::new(visibility.to_u8()),
            path: None,
        }
    }

    /// Opens the store saved at `path` (empty if the file does not exist) and
    /// saves every later change there.
    ///
    /// # Errors
    /// [`TrustError`] when the file exists and cannot be read or is damaged;
    /// the file is not touched, and the caller decides what to do (a damaged
    /// store must not silently become an empty one that then overwrites it).
    pub fn open(path: &Path, visibility: Visibility) -> Result<Self, TrustError> {
        let devices = match std::fs::metadata(path) {
            Ok(m) if m.len() > MAX_FILE_BYTES => return Err(TrustError::Corrupt("too large")),
            Ok(_) => parse(&std::fs::read(path)?)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            devices: RwLock::new(devices),
            visibility: AtomicU8::new(visibility.to_u8()),
            path: Some(path.to_owned()),
        })
    }

    /// Who may reach this device.
    #[must_use]
    pub fn visibility(&self) -> Visibility {
        Visibility::from_u8(self.visibility.load(Ordering::SeqCst))
    }

    /// Changes who may reach this device (takes effect on the next
    /// handshake; [`crate::service::Service::set_visibility`] also updates the
    /// announcement).
    pub fn set_visibility(&self, v: Visibility) {
        self.visibility.store(v.to_u8(), Ordering::SeqCst);
    }

    /// All trusted devices.
    #[must_use]
    pub fn list(&self) -> Vec<TrustedDevice> {
        self.devices.read().map(|d| d.clone()).unwrap_or_default()
    }

    /// The device with this fingerprint, if trusted.
    #[must_use]
    pub fn get(&self, fp: &Fingerprint) -> Option<TrustedDevice> {
        self.devices
            .read()
            .ok()?
            .iter()
            .find(|d| &d.fingerprint == fp)
            .cloned()
    }

    /// True if `fp` is a trusted device.
    #[must_use]
    pub fn is_trusted(&self, fp: &Fingerprint) -> bool {
        self.devices
            .read()
            .is_ok_and(|d| d.iter().any(|t| &t.fingerprint == fp))
    }

    /// The trusted device whose fingerprint starts with `prefix` (what a
    /// discovery announcement carries). Only a hint: the connection is still
    /// pinned to the whole fingerprint.
    #[must_use]
    pub fn find_by_prefix(&self, prefix: &[u8]) -> Option<TrustedDevice> {
        if prefix.is_empty() {
            return None;
        }
        self.devices
            .read()
            .ok()?
            .iter()
            .find(|d| d.fingerprint.starts_with(prefix))
            .cloned()
    }

    /// Trusts a device (called when a pairing succeeded). A device already
    /// trusted keeps its "always accept" choice and gets the new name.
    ///
    /// # Errors
    /// [`TrustError`] when the name is invalid, the store is full, or saving
    /// failed (the device is then not trusted).
    pub fn add(&self, fp: Fingerprint, name: &str, paired_ms: i64) -> Result<(), TrustError> {
        check_name(name)?;
        let mut devices = self
            .devices
            .write()
            .map_err(|_| TrustError::Corrupt("poisoned"))?;
        let mut next = devices.clone();
        if let Some(d) = next.iter_mut().find(|d| d.fingerprint == fp) {
            d.name = name.to_owned();
            d.paired_ms = paired_ms;
        } else {
            if next.len() >= MAX_TRUSTED {
                return Err(TrustError::Corrupt("too many devices"));
            }
            next.push(TrustedDevice {
                fingerprint: fp,
                name: name.to_owned(),
                paired_ms,
                always_accept: false,
            });
        }
        self.commit(&mut devices, next)
    }

    /// Renames a trusted device. Returns false if it is not trusted.
    ///
    /// # Errors
    /// [`TrustError`] for an invalid name or a failed save.
    pub fn rename(&self, fp: &Fingerprint, name: &str) -> Result<bool, TrustError> {
        self.edit(fp, |d| {
            check_name(name)?;
            d.name = name.to_owned();
            Ok(())
        })
    }

    /// Sets "always accept from this device". Returns false if it is not
    /// trusted.
    ///
    /// # Errors
    /// [`TrustError`] for a failed save.
    pub fn set_always_accept(&self, fp: &Fingerprint, on: bool) -> Result<bool, TrustError> {
        self.edit(fp, |d| {
            d.always_accept = on;
            Ok(())
        })
    }

    /// Forgets a device: it must pair again. Returns false if it was not
    /// trusted.
    ///
    /// # Errors
    /// [`TrustError`] for a failed save (the device is then still trusted).
    pub fn forget(&self, fp: &Fingerprint) -> Result<bool, TrustError> {
        let mut devices = self
            .devices
            .write()
            .map_err(|_| TrustError::Corrupt("poisoned"))?;
        let mut next = devices.clone();
        let before = next.len();
        next.retain(|d| &d.fingerprint != fp);
        if next.len() == before {
            return Ok(false);
        }
        self.commit(&mut devices, next)?;
        Ok(true)
    }

    fn edit(
        &self,
        fp: &Fingerprint,
        f: impl FnOnce(&mut TrustedDevice) -> Result<(), TrustError>,
    ) -> Result<bool, TrustError> {
        let mut devices = self
            .devices
            .write()
            .map_err(|_| TrustError::Corrupt("poisoned"))?;
        let mut next = devices.clone();
        let Some(d) = next.iter_mut().find(|d| &d.fingerprint == fp) else {
            return Ok(false);
        };
        f(d)?;
        self.commit(&mut devices, next)?;
        Ok(true)
    }

    /// Saves `next` (when the store has a file) and only then makes it the
    /// live list: a failed save leaves both the file and the memory as they
    /// were.
    fn commit(
        &self,
        live: &mut Vec<TrustedDevice>,
        next: Vec<TrustedDevice>,
    ) -> Result<(), TrustError> {
        if let Some(path) = &self.path {
            write_atomic(path, &encode(&next))?;
        }
        *live = next;
        Ok(())
    }

    /// The store as bytes (for a program that keeps it inside its own settings).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        encode(&self.list())
    }

    /// Replaces the contents from bytes [`TrustStore::to_bytes`] made.
    ///
    /// # Errors
    /// [`TrustError::Corrupt`]; the store is left as it was.
    pub fn load_bytes(&self, bytes: &[u8]) -> Result<(), TrustError> {
        let next = parse(bytes)?;
        let mut devices = self
            .devices
            .write()
            .map_err(|_| TrustError::Corrupt("poisoned"))?;
        self.commit(&mut devices, next)
    }
}

/// The policy of the listening endpoint: visibility decides, then trust.
impl PeerPolicy for TrustStore {
    fn allow(&self, fingerprint: &Fingerprint) -> bool {
        match self.visibility() {
            Visibility::Off => false,
            Visibility::TrustedOnly => self.is_trusted(fingerprint),
            Visibility::Everyone => true,
        }
    }
}

fn check_name(name: &str) -> Result<(), TrustError> {
    if name.is_empty()
        || name.len() > MAX_DEVICE_NAME
        || name.chars().any(char::is_control)
        || name.trim().is_empty()
    {
        return Err(TrustError::Corrupt("device name"));
    }
    Ok(())
}

fn encode(devices: &[TrustedDevice]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(FILE_VERSION);
    let count = u32::try_from(devices.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_le_bytes());
    for d in devices {
        out.extend_from_slice(&d.fingerprint);
        out.push(u8::from(d.always_accept));
        out.extend_from_slice(&d.paired_ms.to_le_bytes());
        // `check_name` keeps names within 64 bytes.
        out.push(u8::try_from(d.name.len()).unwrap_or(0));
        out.extend_from_slice(d.name.as_bytes());
    }
    let check = blake3::hash(&out);
    out.extend_from_slice(check.as_bytes().get(..CHECK_LEN).unwrap_or(&[]));
    out
}

fn parse(bytes: &[u8]) -> Result<Vec<TrustedDevice>, TrustError> {
    use crate::frame::Cursor;
    let body_len = bytes
        .len()
        .checked_sub(CHECK_LEN)
        .ok_or(TrustError::Corrupt("short"))?;
    let (body, check) = bytes
        .split_at_checked(body_len)
        .ok_or(TrustError::Corrupt("short"))?;
    if blake3::hash(body).as_bytes().get(..CHECK_LEN) != Some(check) {
        return Err(TrustError::Corrupt("checksum"));
    }
    let bad = |_| TrustError::Corrupt("truncated");
    let mut c = Cursor::new(body);
    if c.take(MAGIC.len()).map_err(bad)? != MAGIC {
        return Err(TrustError::Corrupt("not a trust file"));
    }
    if c.u8().map_err(bad)? != FILE_VERSION {
        return Err(TrustError::Corrupt("unknown version"));
    }
    let count = usize::try_from(c.u32().map_err(bad)?).map_err(|_| TrustError::Corrupt("count"))?;
    if count > MAX_TRUSTED {
        return Err(TrustError::Corrupt("too many devices"));
    }
    let mut out: Vec<TrustedDevice> = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let fingerprint: [u8; HASH_LEN] = c.hash().map_err(bad)?;
        let always_accept = match c.u8().map_err(bad)? {
            0 => false,
            1 => true,
            _ => return Err(TrustError::Corrupt("flag")),
        };
        let paired_ms = c.i64().map_err(bad)?;
        let n = usize::from(c.u8().map_err(bad)?);
        let name = std::str::from_utf8(c.take(n).map_err(bad)?)
            .map_err(|_| TrustError::Corrupt("name"))?;
        check_name(name)?;
        if out.iter().any(|d| d.fingerprint == fingerprint) {
            return Err(TrustError::Corrupt("duplicate device"));
        }
        out.push(TrustedDevice {
            fingerprint,
            name: name.to_owned(),
            paired_ms,
            always_accept,
        });
    }
    if !c.is_empty() {
        return Err(TrustError::Corrupt("trailing bytes"));
    }
    Ok(out)
}

/// Writes `bytes` to a sibling temporary file, syncs it, and renames it over
/// `path`: a crash leaves the old file or the new one, never half of either.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(n: u8) -> Fingerprint {
        [n; HASH_LEN]
    }

    #[test]
    fn visibility_decides_the_tls_policy() {
        let s = TrustStore::in_memory(Visibility::Everyone);
        s.add(fp(1), "Laptop", 5).unwrap();
        assert!(s.allow(&fp(1)) && s.allow(&fp(2)));
        s.set_visibility(Visibility::TrustedOnly);
        assert!(s.allow(&fp(1)) && !s.allow(&fp(2)));
        s.set_visibility(Visibility::Off);
        assert!(!s.allow(&fp(1)) && !s.allow(&fp(2)));
    }

    #[test]
    fn rename_forget_and_always_accept_take_effect_and_survive_a_reopen() {
        let dir = std::env::temp_dir().join(format!("hop-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trusted.bin");
        let _ = std::fs::remove_file(&path);
        let s = TrustStore::open(&path, Visibility::TrustedOnly).unwrap();
        s.add(fp(1), "Laptop", 5).unwrap();
        s.add(fp(2), "Phone", 6).unwrap();
        assert!(s.set_always_accept(&fp(1), true).unwrap());
        assert!(s.rename(&fp(2), "Julian's phone").unwrap());
        assert!(s.forget(&fp(2)).unwrap());
        assert!(!s.forget(&fp(2)).unwrap());
        // Re-pairing keeps the choice and takes the new name.
        s.add(fp(1), "Laptop (new)", 9).unwrap();
        let again = TrustStore::open(&path, Visibility::TrustedOnly).unwrap();
        let d = again.get(&fp(1)).unwrap();
        assert_eq!(
            (d.name.as_str(), d.always_accept, d.paired_ms),
            ("Laptop (new)", true, 9)
        );
        assert!(!again.is_trusted(&fp(2)));
        assert!(again.find_by_prefix(&fp(1)[..16]).is_some());
        assert!(again.find_by_prefix(&[]).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_file_is_an_error_not_an_empty_store() {
        let s = TrustStore::in_memory(Visibility::Off);
        s.add(fp(1), "A", 1).unwrap();
        let good = s.to_bytes();
        assert_eq!(parse(&good).unwrap().len(), 1);
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x40;
            assert!(parse(&bad).is_err(), "flip at {i}");
        }
        assert!(parse(&good[..good.len() - 1]).is_err());
        assert!(parse(&[]).is_err());
        // Names the file format could not hold are refused on the way in.
        assert!(s.add(fp(3), "", 1).is_err());
        assert!(s.add(fp(3), "a\nb", 1).is_err());
        assert!(s.add(fp(3), &"x".repeat(65), 1).is_err());
    }

    #[test]
    fn a_failed_save_leaves_memory_unchanged() {
        let dir = std::env::temp_dir().join(format!("hop-trust-ro-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("missing-dir").join("t.bin");
        let s = TrustStore::open(&path, Visibility::Off).unwrap();
        assert!(s.add(fp(1), "A", 1).is_err());
        assert!(!s.is_trusted(&fp(1)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
