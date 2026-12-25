// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Finding devices on the network: mDNS announce and browse.
//!
//! Everything an announcement says is a hint from a stranger. The device name
//! is shown only for devices that are not trusted (a trusted device is shown
//! under the name the user knows it by), the fingerprint prefix only picks
//! which trusted device to expect, and a connection is always pinned to the
//! whole fingerprint in the trust store, so a forged announcement can at worst
//! make a connection fail.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

use crate::frame::MAX_DEVICE_NAME;
use crate::tls::{self, Fingerprint, hex};
use crate::trust::Visibility;

/// The DNS-SD service type: QUIC runs over UDP.
pub const SERVICE_TYPE: &str = "_hop._udp.local.";
/// Most devices remembered at once; a flood of announcements cannot grow the
/// table past this.
pub const MAX_NEARBY: usize = 256;
/// Most addresses kept per device.
const MAX_ADDRS: usize = 8;
/// Bytes of the fingerprint an announcement carries.
pub const FP_PREFIX: usize = 16;

/// A device seen on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nearby {
    /// The service instance (unique per announcement, not per device).
    pub fullname: String,
    /// The name it announced, if it announced one (devices that are visible to
    /// trusted devices only announce none).
    pub name: Option<String>,
    /// The first bytes of its certificate fingerprint.
    pub fp_prefix: [u8; FP_PREFIX],
    /// Where to connect, best first.
    pub addrs: Vec<SocketAddr>,
}

/// The TXT properties to announce for `visibility`, or `None` when nothing
/// should be announced. Devices visible to trusted devices only carry no name.
#[must_use]
pub fn build_txt(
    visibility: Visibility,
    name: &str,
    fp: &Fingerprint,
) -> Option<Vec<(String, String)>> {
    let mut props = vec![
        ("v".to_owned(), "1".to_owned()),
        (
            "fp".to_owned(),
            hex(fp.get(..FP_PREFIX).unwrap_or_default()),
        ),
    ];
    match visibility {
        Visibility::Off => return None,
        Visibility::TrustedOnly => {}
        Visibility::Everyone => props.push(("n".to_owned(), name.to_owned())),
    }
    Some(props)
}

/// Reads a hostile announcement: the protocol version must be 1, `fp` exactly
/// 32 hex digits, `n` (optional) a valid device name.
#[must_use]
pub fn parse_txt<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
) -> Option<(Option<String>, [u8; FP_PREFIX])> {
    if get("v")? != "1" {
        return None;
    }
    let fp = get("fp")?;
    if fp.len() != FP_PREFIX.checked_mul(2)? || !fp.is_ascii() {
        return None;
    }
    let mut prefix = [0u8; FP_PREFIX];
    for (i, out) in prefix.iter_mut().enumerate() {
        let pair = fp.get(i.checked_mul(2)?..i.checked_mul(2)?.checked_add(2)?)?;
        *out = u8::from_str_radix(pair, 16).ok()?;
    }
    let name = match get("n") {
        None => None,
        Some(n) => {
            if n.is_empty()
                || n.len() > MAX_DEVICE_NAME
                || n.chars().any(char::is_control)
                || n.trim().is_empty()
            {
                return None;
            }
            Some(n.to_owned())
        }
    };
    Some((name, prefix))
}

/// True for an address worth connecting to: not unspecified, multicast or
/// IPv6 link-local (which needs an interface the table does not keep).
#[must_use]
pub fn usable_addr(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !a.is_unspecified() && !a.is_multicast() && !a.is_broadcast(),
        IpAddr::V6(a) => {
            !a.is_unspecified() && !a.is_multicast() && (a.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Failure to start discovery (no network, or the OS refused the sockets).
#[derive(Debug)]
pub struct DiscoveryError(
    /// What went wrong, as text.
    pub String,
);

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "discovery: {}", self.0)
    }
}

impl std::error::Error for DiscoveryError {}

/// Announcing this device and listing the others.
pub struct Discovery {
    daemon: ServiceDaemon,
    table: Arc<Mutex<HashMap<String, Nearby>>>,
    instance: String,
    registered: Mutex<Option<String>>,
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery").finish_non_exhaustive()
    }
}

impl Discovery {
    /// Starts the mDNS daemon and a thread that keeps the table of nearby
    /// devices. Nothing is announced until [`Discovery::announce`].
    ///
    /// # Errors
    /// [`DiscoveryError`] when the daemon cannot start.
    pub fn start() -> Result<Self, DiscoveryError> {
        let e = |x: mdns_sd::Error| DiscoveryError(x.to_string());
        let daemon = ServiceDaemon::new().map_err(e)?;
        let rx = daemon.browse(SERVICE_TYPE).map_err(e)?;
        let table: Arc<Mutex<HashMap<String, Nearby>>> = Arc::default();
        let random = tls::random32().map_err(|x| DiscoveryError(x.to_string()))?;
        let instance = hex(random.get(..4).unwrap_or_default());
        let t = table.clone();
        let own = instance.clone();
        std::thread::Builder::new()
            .name("atlas-hop-mdns".into())
            .spawn(move || {
                while let Ok(event) = rx.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let Some((name, fp_prefix)) =
                                parse_txt(|k| info.get_property_val_str(k))
                            else {
                                continue;
                            };
                            let full = info.get_fullname().to_owned();
                            if full.starts_with(&own) {
                                continue;
                            }
                            let port = info.get_port();
                            let addrs: Vec<SocketAddr> = info
                                .get_addresses()
                                .iter()
                                .map(mdns_sd::ScopedIp::to_ip_addr)
                                .filter(usable_addr)
                                .take(MAX_ADDRS)
                                .map(|ip| SocketAddr::new(ip, port))
                                .collect();
                            if addrs.is_empty() || port == 0 {
                                continue;
                            }
                            if let Ok(mut t) = t.lock()
                                && (t.len() < MAX_NEARBY || t.contains_key(&full))
                            {
                                t.insert(
                                    full.clone(),
                                    Nearby {
                                        fullname: full,
                                        name,
                                        fp_prefix,
                                        addrs,
                                    },
                                );
                            }
                        }
                        ServiceEvent::ServiceRemoved(_, full) => {
                            if let Ok(mut t) = t.lock() {
                                t.remove(&full);
                            }
                        }
                        _ => {}
                    }
                }
            })
            .map_err(|x| DiscoveryError(x.to_string()))?;
        Ok(Self {
            daemon,
            table,
            instance,
            registered: Mutex::new(None),
        })
    }

    /// Announces this device as `visibility` allows (or stops announcing).
    /// Safe to call again whenever the setting, the name or the port changes.
    ///
    /// # Errors
    /// [`DiscoveryError`] when the announcement cannot be registered.
    pub fn announce(
        &self,
        visibility: Visibility,
        name: &str,
        fp: &Fingerprint,
        port: u16,
    ) -> Result<(), DiscoveryError> {
        let e = |x: mdns_sd::Error| DiscoveryError(x.to_string());
        let mut reg = self
            .registered
            .lock()
            .map_err(|_| DiscoveryError("poisoned".into()))?;
        if let Some(old) = reg.take() {
            let _ = self.daemon.unregister(&old);
        }
        let Some(props) = build_txt(visibility, name, fp) else {
            return Ok(());
        };
        let host = format!("{}.local.", self.instance);
        let info = ServiceInfo::new(SERVICE_TYPE, &self.instance, &host, "", port, &props[..])
            .map_err(e)?
            .enable_addr_auto();
        let full = info.get_fullname().to_owned();
        self.daemon.register(info).map_err(e)?;
        *reg = Some(full);
        Ok(())
    }

    /// The devices seen now.
    #[must_use]
    pub fn nearby(&self) -> Vec<Nearby> {
        self.table
            .lock()
            .map(|t| t.values().cloned().collect())
            .unwrap_or_default()
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        // Goodbye packets for our own announcement, then stop the daemon.
        if let Ok(mut r) = self.registered.lock()
            && let Some(old) = r.take()
        {
            let _ = self.daemon.unregister(&old);
        }
        let _ = self.daemon.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(props: &'a [(String, String)]) -> impl Fn(&str) -> Option<&'a str> {
        move |k| {
            props
                .iter()
                .find(|(pk, _)| pk == k)
                .map(|(_, v)| v.as_str())
        }
    }

    #[test]
    fn what_we_announce_we_can_read_and_visibility_hides_the_name() {
        let fp = [0xabu8; 32];
        assert!(build_txt(Visibility::Off, "Laptop", &fp).is_none());
        let trusted = build_txt(Visibility::TrustedOnly, "Laptop", &fp).unwrap();
        assert!(
            trusted.iter().all(|(k, _)| k != "n"),
            "no name for strangers"
        );
        let (name, prefix) = parse_txt(lookup(&trusted)).unwrap();
        assert_eq!((name, prefix), (None, [0xab; FP_PREFIX]));
        let open = build_txt(Visibility::Everyone, "Laptop", &fp).unwrap();
        let (name, _) = parse_txt(lookup(&open)).unwrap();
        assert_eq!(name.as_deref(), Some("Laptop"));
    }

    #[test]
    fn hostile_announcements_are_ignored() {
        let good_fp = "ab".repeat(16);
        let ok = |pairs: &[(&str, &str)]| {
            parse_txt(|k| pairs.iter().find(|(pk, _)| *pk == k).map(|(_, v)| *v)).is_some()
        };
        assert!(ok(&[("v", "1"), ("fp", &good_fp)]));
        assert!(!ok(&[("v", "2"), ("fp", &good_fp)]));
        assert!(!ok(&[("fp", &good_fp)]));
        assert!(!ok(&[("v", "1")]));
        assert!(!ok(&[("v", "1"), ("fp", &"ab".repeat(15))]));
        assert!(!ok(&[("v", "1"), ("fp", &"zz".repeat(16))]));
        assert!(!ok(&[("v", "1"), ("fp", &"é".repeat(16))]));
        assert!(!ok(&[("v", "1"), ("fp", &good_fp), ("n", "")]));
        assert!(!ok(&[("v", "1"), ("fp", &good_fp), ("n", "a\u{7}b")]));
        assert!(!ok(&[("v", "1"), ("fp", &good_fp), ("n", "   ")]));
        assert!(!ok(&[("v", "1"), ("fp", &good_fp), ("n", &"x".repeat(65))]));
        assert!(ok(&[("v", "1"), ("fp", &good_fp), ("n", &"x".repeat(64))]));
    }

    #[test]
    fn only_addresses_worth_dialling_are_kept() {
        for (s, want) in [
            ("192.168.1.5", true),
            ("169.254.3.4", true),
            ("0.0.0.0", false),
            ("224.0.0.251", false),
            ("255.255.255.255", false),
            ("fe80::1", false),
            ("ff02::fb", false),
            ("::", false),
            ("fd00::5", true),
            ("2001:db8::1", true),
        ] {
            assert_eq!(usable_addr(&s.parse().unwrap()), want, "{s}");
        }
    }
}
