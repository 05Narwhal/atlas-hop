// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Identity and pinned mutual TLS.
//!
//! Each install has one long-lived self-signed Ed25519 certificate. Its
//! **fingerprint** is the BLAKE3 hash of the certificate's DER bytes: the
//! certificate is created once and stored, so hashing the whole certificate
//! pins the key and needs no X.509 parsing of our own. Both sides present a
//! certificate and both check the peer's fingerprint with a [`PeerPolicy`]
//! instead of a chain or a host name. The handshake signature is still
//! verified with the provider's algorithms: without that, anyone could replay
//! a victim's public certificate and pinning would mean nothing.

use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, ring};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::frame::HASH_LEN;

/// The ALPN protocol both sides must offer.
pub const ALPN: &[u8] = b"hop/1";

/// A certificate fingerprint: BLAKE3 of the certificate DER.
pub type Fingerprint = [u8; HASH_LEN];

/// Why an identity or a TLS configuration could not be made.
#[derive(Debug)]
pub struct TlsError(pub String);

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tls: {}", self.0)
    }
}

impl std::error::Error for TlsError {}

fn err<E: std::fmt::Display>(e: E) -> TlsError {
    TlsError(e.to_string())
}

/// The fingerprint of a certificate.
#[must_use]
pub fn fingerprint_of(cert_der: &[u8]) -> Fingerprint {
    *blake3::hash(cert_der).as_bytes()
}

/// This install's certificate and private key.
#[derive(Clone)]
pub struct Identity {
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &hex(&self.fingerprint()))
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Makes a new identity (a fresh Ed25519 key and a self-signed certificate).
    ///
    /// # Errors
    /// [`TlsError`] if the key or certificate cannot be generated.
    pub fn generate() -> Result<Self, TlsError> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(err)?;
        let params = rcgen::CertificateParams::new(vec!["hop.local".to_owned()]).map_err(err)?;
        let cert = params.self_signed(&key).map_err(err)?;
        Ok(Self {
            cert: cert.der().to_vec(),
            key: key.serialize_der(),
        })
    }

    /// Rebuilds an identity from the bytes [`Identity::cert_der`] and
    /// [`Identity::key_der`] gave earlier.
    #[must_use]
    pub fn from_der(cert: Vec<u8>, key: Vec<u8>) -> Self {
        Self { cert, key }
    }

    /// Loads the identity stored at `path`, or makes one and stores it there.
    /// The file holds the private key: it is created with the owner's
    /// permissions only where the platform has such a notion, and a damaged
    /// file is an error (a new identity would silently unpair every device).
    ///
    /// # Errors
    /// [`TlsError`] for I/O failures or a damaged file.
    pub fn load_or_create(path: &std::path::Path) -> Result<Self, TlsError> {
        match std::fs::read(path) {
            Ok(bytes) => Self::from_file_bytes(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let id = Self::generate()?;
                match write_private(path, &id.to_file_bytes()) {
                    Ok(()) => Ok(id),
                    // Another instance made one first: use that one.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        Self::from_file_bytes(&std::fs::read(path).map_err(err)?)
                    }
                    Err(e) => Err(err(e)),
                }
            }
            Err(e) => Err(err(e)),
        }
    }

    fn to_file_bytes(&self) -> Vec<u8> {
        let mut out = b"HOPI\x01".to_vec();
        for part in [&self.cert, &self.key] {
            out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(0).to_le_bytes());
            out.extend_from_slice(part);
        }
        let check = blake3::hash(&out);
        out.extend_from_slice(check.as_bytes().get(..8).unwrap_or(&[]));
        out
    }

    fn from_file_bytes(bytes: &[u8]) -> Result<Self, TlsError> {
        use crate::frame::Cursor;
        let bad = || TlsError("identity file is damaged".into());
        if bytes.len() > 64 * 1024 {
            return Err(bad());
        }
        let body_len = bytes.len().checked_sub(8).ok_or_else(bad)?;
        let (body, check) = bytes.split_at_checked(body_len).ok_or_else(bad)?;
        if blake3::hash(body).as_bytes().get(..8) != Some(check) {
            return Err(bad());
        }
        let mut c = Cursor::new(body);
        if c.take(5).map_err(|_| bad())? != b"HOPI\x01" {
            return Err(bad());
        }
        let mut parts = Vec::new();
        for _ in 0..2 {
            let n = usize::try_from(c.u32().map_err(|_| bad())?).map_err(|_| bad())?;
            parts.push(c.take(n).map_err(|_| bad())?.to_vec());
        }
        if !c.is_empty() {
            return Err(bad());
        }
        let key = parts.pop().ok_or_else(bad)?;
        let cert = parts.pop().ok_or_else(bad)?;
        // The key must match the certificate, or every handshake fails later.
        let id = Self { cert, key };
        server_config(&id, Arc::new(AllowAll))?;
        Ok(id)
    }

    /// The certificate, DER. Safe to show or send.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert
    }

    /// The private key, PKCS#8 DER. Store it with the app's settings and
    /// never send it.
    #[must_use]
    pub fn key_der(&self) -> &[u8] {
        &self.key
    }

    /// This identity's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.cert)
    }
}

/// Decides which peers may complete a handshake, by fingerprint.
pub trait PeerPolicy: Send + Sync + 'static {
    /// True to continue the handshake with this peer. A peer that is not yet
    /// trusted is still let through when pairing is allowed; the session layer
    /// then lets it do nothing but pair.
    fn allow(&self, fingerprint: &Fingerprint) -> bool;
}

/// Lets every peer through (tests, and the pairing step).
#[derive(Debug, Clone, Copy)]
pub struct AllowAll;

impl PeerPolicy for AllowAll {
    fn allow(&self, _: &Fingerprint) -> bool {
        true
    }
}

/// Lets through exactly the listed fingerprints.
#[derive(Debug, Clone)]
pub struct AllowList(pub Vec<Fingerprint>);

impl PeerPolicy for AllowList {
    fn allow(&self, fingerprint: &Fingerprint) -> bool {
        self.0.contains(fingerprint)
    }
}

// rustls 0.23.48 deprecates the ring provider (no post-quantum key exchange).
// It stays for now: ring is already in the app's build, aws-lc-rs would add a C
// build. The move is a decision recorded in DESIGN.md and the progress note.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// 32 random bytes from the TLS provider's generator.
///
/// # Errors
/// [`TlsError`] if the system generator fails.
pub fn random32() -> Result<[u8; 32], TlsError> {
    let mut out = [0u8; 32];
    provider()
        .secure_random
        .fill(&mut out)
        .map_err(|_| TlsError("no random numbers".into()))?;
    Ok(out)
}

/// Key material both ends of `conn` derive identically and no one else can
/// (RFC 8446 section 7.5): binds the pairing code to this TLS session.
///
/// # Errors
/// [`TlsError`] if the handshake is not finished.
pub fn exporter(conn: &quinn::Connection, label: &[u8]) -> Result<[u8; 32], TlsError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label, &[])
        .map_err(|_| TlsError("exporter unavailable".into()))?;
    Ok(out)
}

/// Verifies the peer's certificate by pinning, and its handshake signature
/// for real.
#[derive(Debug)]
struct Pinned {
    policy: Arc<dyn PeerPolicy>,
    algs: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for dyn PeerPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerPolicy")
    }
}

impl Pinned {
    fn new(policy: Arc<dyn PeerPolicy>) -> Arc<Self> {
        Arc::new(Self {
            policy,
            algs: provider().signature_verification_algorithms,
        })
    }

    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        if self.policy.allow(&fingerprint_of(end_entity.as_ref())) {
            Ok(())
        } else {
            Err(rustls::Error::General("peer is not trusted".into()))
        }
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

impl ClientCertVerifier for Pinned {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn chain_and_key(id: &Identity) -> (Vec<CertificateDer<'static>>, PrivatePkcs8KeyDer<'static>) {
    (
        vec![CertificateDer::from(id.cert.clone())],
        PrivatePkcs8KeyDer::from(id.key.clone()),
    )
}

/// The TLS side of a listening endpoint: our identity, and the policy that
/// admits peers.
///
/// # Errors
/// [`TlsError`] if the key does not match or the provider lacks QUIC support.
pub fn server_config(
    id: &Identity,
    policy: Arc<dyn PeerPolicy>,
) -> Result<QuicServerConfig, TlsError> {
    let (chain, key) = chain_and_key(id);
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .with_client_cert_verifier(Pinned::new(policy))
        .with_single_cert(chain, key.into())
        .map_err(err)?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    // No session tickets: a resumed TLS 1.3 session skips the certificate
    // check, so a peer the policy has since forgotten would get back in. Every
    // connection runs the full handshake and the pin check.
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    QuicServerConfig::try_from(cfg).map_err(err)
}

/// The TLS side of an outgoing connection.
///
/// # Errors
/// [`TlsError`] as for [`server_config`].
pub fn client_config(
    id: &Identity,
    policy: Arc<dyn PeerPolicy>,
) -> Result<QuicClientConfig, TlsError> {
    let (chain, key) = chain_and_key(id);
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .dangerous()
        .with_custom_certificate_verifier(Pinned::new(policy))
        .with_client_auth_cert(chain, key.into())
        .map_err(err)?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    QuicClientConfig::try_from(cfg).map_err(err)
}

/// The fingerprint of the certificate the peer of `conn` presented.
#[must_use]
pub fn peer_fingerprint(conn: &quinn::Connection) -> Option<Fingerprint> {
    let any = conn.peer_identity()?;
    let certs = any.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    certs.first().map(|c| fingerprint_of(c.as_ref()))
}

/// Writes the identity file so that it is either absent or whole, and never
/// replaces one that exists: the bytes go to a temporary file that is synced,
/// then are linked to the final name (which fails with `AlreadyExists` when
/// another instance got there first).
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = std::path::PathBuf::from(tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Owner only; Windows keeps the file in the user's profile, which it
        // already restricts to the user.
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::hard_link(&tmp, path)
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Lower-case hex of a fingerprint (for logs and the pairing screen).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_round_trips_and_has_a_stable_fingerprint() {
        let a = Identity::generate().unwrap();
        let b = Identity::from_der(a.cert_der().to_vec(), a.key_der().to_vec());
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.fingerprint(), Identity::generate().unwrap().fingerprint());
    }

    #[test]
    fn identity_file_round_trips_and_damage_is_an_error() {
        let dir = std::env::temp_dir().join(format!("hop-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.bin");
        let _ = std::fs::remove_file(&path);
        let a = Identity::load_or_create(&path).unwrap();
        let b = Identity::load_or_create(&path).unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint(), "loaded, not regenerated");
        let good = std::fs::read(&path).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(Identity::from_file_bytes(&bad).is_err(), "flip at {i}");
        }
        std::fs::write(&path, &good[..good.len() - 3]).unwrap();
        assert!(
            Identity::load_or_create(&path).is_err(),
            "never silently replaced"
        );
        // A certificate that does not belong to the key is refused.
        let other = Identity::generate().unwrap();
        let mixed = Identity::from_der(a.cert_der().to_vec(), other.key_der().to_vec());
        assert!(Identity::from_file_bytes(&mixed.to_file_bytes()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn configs_build() {
        let id = Identity::generate().unwrap();
        server_config(&id, Arc::new(AllowAll)).unwrap();
        client_config(&id, Arc::new(AllowAll)).unwrap();
    }
}
