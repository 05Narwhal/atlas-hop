// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Pairing: how two devices come to trust each other's certificate.
//!
//! Both users compare a 6-digit code shown on both screens. The code is
//! derived from the TLS session's exporter, both certificate fingerprints and
//! two random nonces, and the nonces are **committed to before either is
//! revealed** (as in ZRTP's short authentication string): a man in the middle
//! holds two TLS sessions, so its two sessions have different exporters and
//! different fingerprints and the two codes differ, unless it guesses both
//! nonces' effect on a 20-bit value, which it must do before it sees either.
//!
//! ```text
//! initiator                       responder
//!   PairCommit(name, fp, C_i) -->
//!                               (user is asked: "X wants to pair")
//!                           <-- PairCommit(name, fp, C_r)
//!   PairReveal(N_i) -->
//!                           <-- PairReveal(N_r)
//!   (both check C = commit(fp, exporter, N) and show the code)
//!   PairDone(user said yes?) --> <-- PairDone(user said yes?)
//! ```
//!
//! Each side stores the other's fingerprint only when **both** users said
//! yes. See `DESIGN.md` ("Pairing") for the attacks this is built against.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::PROTOCOL_VERSION;
use crate::error::Error;
use crate::frame::{Frame, HASH_LEN};
use crate::net::{self, Expect, NetConfig};
use crate::recv::Opened;
use crate::session::{CancelToken, FrameReader, HopError, write_frame};
use crate::tls::{self, Fingerprint, Identity};
use crate::trust::{TrustError, TrustStore, TrustedDevice};

/// The TLS exporter label (RFC 8446 section 7.5).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-atlas-hop-pairing-v1";
/// How long a user has to say yes or no to a code (and to a request).
pub const CONFIRM_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a peer may take between two protocol steps that need no user.
const STEP_TIMEOUT: Duration = Duration::from_secs(30);
/// Failures (anything but a success) that lock pairing...
const LOCK_AFTER: usize = 3;
/// ...within this window, and for this long.
const LOCK_WINDOW: Duration = Duration::from_secs(60);

/// The device on the other end, as it describes itself. The name is the
/// peer's claim and proves nothing; the fingerprint is the certificate it
/// presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairPeer {
    /// The name the peer gave.
    pub name: String,
    /// Its certificate fingerprint.
    pub fingerprint: Fingerprint,
}

/// What the user is shown to confirm.
#[derive(Debug, Clone)]
pub struct PairPrompt {
    /// Six digits, the same on both screens when nobody is in the middle.
    pub code: String,
    /// The other device.
    pub peer: PairPeer,
    /// True when this device started the pairing.
    pub we_started: bool,
    /// Set when the prompt is no longer wanted (timeout, connection lost):
    /// a dialog that polls it can close itself.
    pub cancel: CancelToken,
}

/// The user interface of a pairing. Both calls block (they run on a blocking
/// thread) and return the user's answer.
pub trait PairUi: Send + Sync + 'static {
    /// Another device asks to pair with this one. Asked before this device
    /// answers at all, so a device that is not wanted costs the user one
    /// refusal and nothing more. Return false to refuse. `cancel` is set when
    /// the request is no longer wanted (timeout, connection lost): a dialog
    /// that polls it can close itself.
    fn request(&self, peer: &PairPeer, cancel: &CancelToken) -> bool;
    /// Both screens show the code: true if the user says it matches the other
    /// screen.
    fn confirm(&self, prompt: &PairPrompt) -> bool;
}

/// Why a pairing did not complete.
#[derive(Debug)]
pub enum PairError {
    /// The peer broke the protocol.
    Protocol(Error),
    /// The connection failed or closed.
    Connection(String),
    /// The peer's revealed nonce did not match its commitment: someone is
    /// interfering, or the peer is broken. Nothing was stored.
    BadReveal,
    /// This device's user said no (to the request or to the code).
    Declined,
    /// The other device's user said no.
    PeerDeclined,
    /// A step or a user took too long.
    TimedOut,
    /// Another pairing is running here.
    Busy,
    /// Too many failed pairings lately; try again in a minute.
    Locked,
    /// The trust store refused the device (full, or could not be saved).
    Store(TrustError),
    /// The system's random generator failed.
    Random,
}

impl std::fmt::Display for PairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "pairing protocol error: {e}"),
            Self::Connection(e) => write!(f, "connection lost while pairing: {e}"),
            Self::BadReveal => f.write_str("the other device's pairing values do not match"),
            Self::Declined => f.write_str("pairing declined"),
            Self::PeerDeclined => f.write_str("the other device declined to pair"),
            Self::TimedOut => f.write_str("pairing timed out"),
            Self::Busy => f.write_str("another pairing is in progress"),
            Self::Locked => f.write_str("pairing is locked for a minute after failed attempts"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Random => f.write_str("no random numbers available"),
        }
    }
}

impl std::error::Error for PairError {}

impl From<HopError> for PairError {
    fn from(e: HopError) -> Self {
        match e {
            HopError::Protocol(p) => Self::Protocol(p),
            other => Self::Connection(other.to_string()),
        }
    }
}

impl From<Error> for PairError {
    fn from(e: Error) -> Self {
        Self::Protocol(e)
    }
}

/// The nonce commitment: binds the committer's fingerprint and this TLS
/// session, so a commitment cannot be replayed into another session or
/// claimed by another device.
fn commit_of(fp: &Fingerprint, exporter: &[u8; 32], nonce: &[u8; 32]) -> [u8; HASH_LEN] {
    let mut h = blake3::Hasher::new_derive_key("atlas-hop 2026-12 pairing commit v1");
    h.update(fp);
    h.update(exporter);
    h.update(nonce);
    *h.finalize().as_bytes()
}

/// The six digits both users compare. The two sides are ordered by
/// fingerprint, so both compute the same digits.
#[must_use]
pub fn pairing_code(
    exporter: &[u8; 32],
    fp_a: &Fingerprint,
    nonce_a: &[u8; 32],
    fp_b: &Fingerprint,
    nonce_b: &[u8; 32],
) -> String {
    let ((lo_fp, lo_n), (hi_fp, hi_n)) = if fp_a <= fp_b {
        ((fp_a, nonce_a), (fp_b, nonce_b))
    } else {
        ((fp_b, nonce_b), (fp_a, nonce_a))
    };
    let mut h = blake3::Hasher::new_derive_key("atlas-hop 2026-12 pairing code v1");
    h.update(exporter);
    h.update(lo_n);
    h.update(hi_n);
    h.update(lo_fp);
    h.update(hi_fp);
    let d = h.finalize();
    let mut eight = [0u8; 8];
    eight.copy_from_slice(d.as_bytes().get(..8).unwrap_or(&[0; 8]));
    // 2^64 mod 10^6 is tiny against 2^64: the bias is below 1e-13.
    format!(
        "{:06}",
        u64::from_le_bytes(eight)
            .checked_rem(1_000_000)
            .unwrap_or(0)
    )
}

/// One pairing at a time, and a global lock after repeated failures. Global,
/// not per address: addresses on a LAN cost nothing, and an attacker who tries
/// many sessions to get two codes to agree must be slowed whatever address each
/// session comes from.
#[derive(Default)]
pub(crate) struct PairGuard {
    busy: AtomicBool,
    failures: Mutex<VecDeque<Instant>>,
}

/// Held while a pairing runs; records the outcome.
pub(crate) struct PairTicket<'a> {
    guard: &'a PairGuard,
    ok: bool,
}

impl PairGuard {
    pub(crate) fn begin(&self) -> Result<PairTicket<'_>, PairError> {
        if let Ok(mut f) = self.failures.lock() {
            let now = Instant::now();
            while f
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) > LOCK_WINDOW)
            {
                f.pop_front();
            }
            if f.len() >= LOCK_AFTER {
                return Err(PairError::Locked);
            }
        }
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(PairError::Busy);
        }
        Ok(PairTicket {
            guard: self,
            ok: false,
        })
    }
}

impl PairTicket<'_> {
    fn succeed(&mut self) {
        self.ok = true;
    }
}

impl Drop for PairTicket<'_> {
    fn drop(&mut self) {
        if let Ok(mut f) = self.guard.failures.lock() {
            if self.ok {
                f.clear();
            } else {
                f.push_back(Instant::now());
            }
        }
        self.guard.busy.store(false, Ordering::SeqCst);
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

struct PeerCommit {
    peer: PairPeer,
    commit: [u8; HASH_LEN],
}

async fn read_next(
    reader: &mut FrameReader,
    wait: Duration,
) -> Result<crate::frame::FrameHeader, PairError> {
    match tokio::time::timeout(wait, reader.next()).await {
        Err(_) => Err(PairError::TimedOut),
        Ok(Err(e)) => Err(e.into()),
        Ok(Ok(None)) => Err(PairError::Connection("the pairing stream ended".into())),
        Ok(Ok(Some(h))) => Ok(h),
    }
}

fn parse_commit(kind: u8, payload: &[u8]) -> Result<PeerCommit, PairError> {
    match Frame::decode_payload(kind, payload)? {
        Frame::PairCommit {
            version,
            name,
            fingerprint,
            commit,
        } => {
            if version != PROTOCOL_VERSION {
                return Err(Error::Invalid("pairing version").into());
            }
            Ok(PeerCommit {
                peer: PairPeer {
                    name: name.to_owned(),
                    fingerprint,
                },
                commit,
            })
        }
        _ => Err(Error::Invalid("expected a pairing commitment").into()),
    }
}

async fn next_reveal(reader: &mut FrameReader) -> Result<[u8; 32], PairError> {
    let h = read_next(reader, STEP_TIMEOUT).await?;
    match Frame::decode_payload(h.kind, &reader.buf)? {
        Frame::PairReveal { nonce } => Ok(nonce),
        _ => Err(Error::Invalid("expected a pairing reveal").into()),
    }
}

async fn next_done(reader: &mut FrameReader) -> Result<bool, PairError> {
    let h = read_next(reader, CONFIRM_TIMEOUT.saturating_add(STEP_TIMEOUT)).await?;
    match Frame::decode_payload(h.kind, &reader.buf)? {
        Frame::PairDone { accept } => Ok(accept),
        _ => Err(Error::Invalid("expected a pairing verdict").into()),
    }
}

/// Asks the user on a blocking thread, with a time limit; a dialog still open
/// at the limit sees its token cancelled.
async fn ask_user<T: Send + 'static>(
    cancel: &CancelToken,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, PairError> {
    let task = tokio::task::spawn_blocking(f);
    match tokio::time::timeout(CONFIRM_TIMEOUT, task).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(PairError::Connection(format!("dialog failed: {e}"))),
        Err(_) => {
            cancel.cancel();
            Err(PairError::TimedOut)
        }
    }
}

/// Everything after the two commitments are known. `sent_commit` has been
/// sent; `theirs` has been received and checked by the caller.
#[allow(clippy::too_many_arguments)]
async fn finish(
    tx: &mut quinn::SendStream,
    reader: &mut FrameReader,
    theirs: PeerCommit,
    my_fp: Fingerprint,
    exporter: [u8; 32],
    nonce: [u8; 32],
    we_started: bool,
    ui: &Arc<dyn PairUi>,
    store: &TrustStore,
) -> Result<TrustedDevice, PairError> {
    // The reveal goes out only now: the peer's commitment is already in, so
    // neither side can pick its nonce after seeing the other's.
    write_frame(tx, &Frame::PairReveal { nonce }).await?;
    let their_nonce = next_reveal(reader).await?;
    if their_nonce == nonce
        || commit_of(&theirs.peer.fingerprint, &exporter, &their_nonce) != theirs.commit
    {
        return Err(PairError::BadReveal);
    }
    let code = pairing_code(
        &exporter,
        &my_fp,
        &nonce,
        &theirs.peer.fingerprint,
        &their_nonce,
    );
    let cancel = CancelToken::new();
    let prompt = PairPrompt {
        code,
        peer: theirs.peer.clone(),
        we_started,
        cancel: cancel.clone(),
    };
    let ui2 = ui.clone();
    let mine = ask_user(&cancel, move || ui2.confirm(&prompt)).await;
    let mine = matches!(mine, Ok(true));
    write_frame(tx, &Frame::PairDone { accept: mine }).await?;
    if !mine {
        let _ = tx.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), tx.stopped()).await;
        return Err(PairError::Declined);
    }
    // Trust is stored only once the other user has said yes as well.
    if !next_done(reader).await? {
        return Err(PairError::PeerDeclined);
    }
    store
        .add(theirs.peer.fingerprint, &theirs.peer.name, now_ms())
        .map_err(PairError::Store)?;
    let _ = tx.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), tx.stopped()).await;
    store
        .get(&theirs.peer.fingerprint)
        .ok_or(PairError::Store(TrustError::Corrupt(
            "device missing after add",
        )))
}

fn check_peer_commit(
    pc: &PeerCommit,
    peer_fp: &Fingerprint,
    my_fp: &Fingerprint,
    my_commit: &[u8; HASH_LEN],
) -> Result<(), PairError> {
    // The commitment must come from the certificate this connection
    // authenticated, from a different device, and not be a reflection of ours.
    if &pc.peer.fingerprint != peer_fp || peer_fp == my_fp || &pc.commit == my_commit {
        return Err(Error::Invalid("pairing identity").into());
    }
    Ok(())
}

/// Pairs with the Hop at `addr`: connects (accepting any certificate, the code
/// authenticates it), runs the exchange and, if both users agree, stores the
/// device.
///
/// # Errors
/// [`PairError`]; nothing is stored unless it is `Ok`.
pub async fn initiate(
    ep: &quinn::Endpoint,
    identity: &Identity,
    name: &str,
    addr: SocketAddr,
    cfg: NetConfig,
    store: &TrustStore,
    ui: &Arc<dyn PairUi>,
) -> Result<TrustedDevice, PairError> {
    let conn = net::connect_expecting(ep, identity, addr, Expect::Pairing, cfg).await?;
    let result = initiate_on(&conn, identity, name, store, ui).await;
    conn.close(u32::from(result.is_err()).into(), b"pairing over");
    result
}

pub(crate) async fn initiate_on(
    conn: &quinn::Connection,
    identity: &Identity,
    name: &str,
    store: &TrustStore,
    ui: &Arc<dyn PairUi>,
) -> Result<TrustedDevice, PairError> {
    let my_fp = identity.fingerprint();
    let peer_fp = tls::peer_fingerprint(conn)
        .ok_or_else(|| PairError::Connection("the peer presented no certificate".into()))?;
    let exporter =
        tls::exporter(conn, EXPORTER_LABEL).map_err(|e| PairError::Connection(e.to_string()))?;
    let nonce = tls::random32().map_err(|_| PairError::Random)?;
    let my_commit = commit_of(&my_fp, &exporter, &nonce);
    let (mut tx, rx) = conn.open_bi().await.map_err(HopError::from)?;
    let mut reader = FrameReader::new(rx);
    write_frame(
        &mut tx,
        &Frame::PairCommit {
            version: PROTOCOL_VERSION,
            name,
            fingerprint: my_fp,
            commit: my_commit,
        },
    )
    .await?;
    // The other user is asked first, so this wait covers a person.
    let h = read_next(&mut reader, CONFIRM_TIMEOUT.saturating_add(STEP_TIMEOUT)).await?;
    let theirs = parse_commit(h.kind, &reader.buf)?;
    check_peer_commit(&theirs, &peer_fp, &my_fp, &my_commit)?;
    finish(
        &mut tx,
        &mut reader,
        theirs,
        my_fp,
        exporter,
        nonce,
        true,
        ui,
        store,
    )
    .await
}

/// Answers a pairing that arrived as `first` (its first frame, a
/// `PairCommit`, is in the reader). The user is asked before anything is sent
/// back.
pub(crate) async fn respond(
    conn: &quinn::Connection,
    first: Opened,
    identity: &Identity,
    name: &str,
    store: &TrustStore,
    ui: &Arc<dyn PairUi>,
    guard: &PairGuard,
) -> Result<TrustedDevice, PairError> {
    let Opened {
        mut tx,
        mut reader,
        kind,
    } = first;
    let my_fp = identity.fingerprint();
    let peer_fp = tls::peer_fingerprint(conn)
        .ok_or_else(|| PairError::Connection("the peer presented no certificate".into()))?;
    let theirs = parse_commit(kind, &reader.buf)?;
    // A commit that cannot be ours is refused before it costs the user a
    // prompt; the reflection check needs our own commitment, so it comes below.
    if theirs.peer.fingerprint != peer_fp || peer_fp == my_fp {
        return Err(Error::Invalid("pairing identity").into());
    }
    let mut ticket = guard.begin()?;
    let cancel = CancelToken::new();
    let (ui2, peer, c2) = (ui.clone(), theirs.peer.clone(), cancel.clone());
    if !matches!(
        ask_user(&cancel, move || ui2.request(&peer, &c2)).await,
        Ok(true)
    ) {
        return Err(PairError::Declined);
    }
    let exporter =
        tls::exporter(conn, EXPORTER_LABEL).map_err(|e| PairError::Connection(e.to_string()))?;
    let nonce = tls::random32().map_err(|_| PairError::Random)?;
    let my_commit = commit_of(&my_fp, &exporter, &nonce);
    check_peer_commit(&theirs, &peer_fp, &my_fp, &my_commit)?;
    write_frame(
        &mut tx,
        &Frame::PairCommit {
            version: PROTOCOL_VERSION,
            name,
            fingerprint: my_fp,
            commit: my_commit,
        },
    )
    .await?;
    let device = finish(
        &mut tx,
        &mut reader,
        theirs,
        my_fp,
        exporter,
        nonce,
        false,
        ui,
        store,
    )
    .await?;
    ticket.succeed();
    Ok(device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::AllowAll;
    use crate::trust::Visibility;
    use std::sync::atomic::AtomicUsize;

    /// A scripted user: records the codes it was shown and answers as told.
    struct Script {
        answer: bool,
        requests: AtomicUsize,
        codes: Mutex<Vec<String>>,
    }

    impl Script {
        fn new(answer: bool) -> Arc<Self> {
            Arc::new(Self {
                answer,
                requests: AtomicUsize::new(0),
                codes: Mutex::new(Vec::new()),
            })
        }
        fn code(&self) -> Option<String> {
            self.codes.lock().unwrap().first().cloned()
        }
    }

    impl PairUi for Script {
        fn request(&self, _: &PairPeer, _: &CancelToken) -> bool {
            self.requests.fetch_add(1, Ordering::SeqCst);
            self.answer
        }
        fn confirm(&self, p: &PairPrompt) -> bool {
            self.codes.lock().unwrap().push(p.code.clone());
            self.answer
        }
    }

    struct Party {
        id: Identity,
        ep: quinn::Endpoint,
        store: Arc<TrustStore>,
        guard: Arc<PairGuard>,
    }

    fn party(vis: Visibility) -> Party {
        let id = Identity::generate().unwrap();
        let store = Arc::new(TrustStore::in_memory(vis));
        let ep = net::server_endpoint(
            &id,
            Arc::new(AllowAll),
            "127.0.0.1:0".parse().unwrap(),
            NetConfig::default(),
        )
        .unwrap();
        Party {
            id,
            ep,
            store,
            guard: Arc::new(PairGuard::default()),
        }
    }

    /// Serves exactly one pairing on `p`.
    fn serve_one(
        p: &Party,
        ui: Arc<dyn PairUi>,
    ) -> tokio::task::JoinHandle<Result<TrustedDevice, PairError>> {
        let (ep, id, store, guard) = (p.ep.clone(), p.id.clone(), p.store.clone(), p.guard.clone());
        tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let (tx, rx) = conn.accept_bi().await.unwrap();
            let mut reader = FrameReader::new(rx);
            let h = reader.next().await.unwrap().unwrap();
            let first = Opened {
                tx,
                reader,
                kind: h.kind,
            };
            let r = respond(&conn, first, &id, "responder", &store, &ui, &guard).await;
            conn.close(0u32.into(), b"");
            r
        })
    }

    async fn pair(a: &Party, b: &Party, ui_a: Arc<dyn PairUi>) -> Result<TrustedDevice, PairError> {
        initiate(
            &a.ep,
            &a.id,
            "initiator",
            b.ep.local_addr().unwrap(),
            NetConfig::default(),
            &a.store,
            &ui_a,
        )
        .await
    }

    #[tokio::test]
    async fn both_users_agree_and_both_sides_store_the_other() {
        let (a, b) = (party(Visibility::Everyone), party(Visibility::Everyone));
        let (ua, ub) = (Script::new(true), Script::new(true));
        let server = serve_one(&b, ub.clone());
        let got = pair(&a, &b, ua.clone()).await.unwrap();
        let theirs = server.await.unwrap().unwrap();
        assert_eq!(got.fingerprint, b.id.fingerprint());
        assert_eq!(theirs.fingerprint, a.id.fingerprint());
        assert!(a.store.is_trusted(&b.id.fingerprint()));
        assert!(b.store.is_trusted(&a.id.fingerprint()));
        assert_eq!(b.store.get(&a.id.fingerprint()).unwrap().name, "initiator");
        assert_eq!(ua.code(), ub.code());
        assert_eq!(ua.code().unwrap().len(), 6);
        assert_eq!(ub.requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn one_no_means_nobody_stores_anything() {
        for (init_yes, resp_yes) in [(true, false), (false, true), (false, false)] {
            let (a, b) = (party(Visibility::Everyone), party(Visibility::Everyone));
            // The responder says yes to the request but its confirm differs.
            struct Split {
                request: bool,
                confirm: bool,
            }
            impl PairUi for Split {
                fn request(&self, _: &PairPeer, _: &CancelToken) -> bool {
                    self.request
                }
                fn confirm(&self, _: &PairPrompt) -> bool {
                    self.confirm
                }
            }
            let ub: Arc<dyn PairUi> = Arc::new(Split {
                request: true,
                confirm: resp_yes,
            });
            let ua: Arc<dyn PairUi> = Arc::new(Split {
                request: true,
                confirm: init_yes,
            });
            let server = serve_one(&b, ub);
            let got = pair(&a, &b, ua).await;
            let theirs = server.await.unwrap();
            assert!(got.is_err() && theirs.is_err(), "{init_yes} {resp_yes}");
            assert!(a.store.list().is_empty() && b.store.list().is_empty());
        }
    }

    #[tokio::test]
    async fn a_refused_request_costs_the_other_side_nothing() {
        let (a, b) = (party(Visibility::Everyone), party(Visibility::Everyone));
        let ub = Script::new(false);
        let server = serve_one(&b, ub.clone());
        let got = pair(&a, &b, Script::new(true)).await;
        assert!(got.is_err());
        assert!(matches!(server.await.unwrap(), Err(PairError::Declined)));
        assert!(ub.code().is_none(), "no code was ever derived or shown");
        assert!(a.store.list().is_empty() && b.store.list().is_empty());
    }

    #[tokio::test]
    async fn a_man_in_the_middle_gets_two_different_codes() {
        // M is a full pairing responder towards A and a full initiator towards
        // B, each with its own TLS session and certificate, auto-confirming.
        let (a, m, b) = (
            party(Visibility::Everyone),
            party(Visibility::Everyone),
            party(Visibility::Everyone),
        );
        let (ua, ub, um1, um2) = (
            Script::new(true),
            Script::new(true),
            Script::new(true),
            Script::new(true),
        );
        let to_b = serve_one(&b, ub.clone());
        let to_m = serve_one(&m, um1);
        let m_side = tokio::spawn({
            let (ep, id, store) = (m.ep.clone(), m.id.clone(), m.store.clone());
            let b_addr = b.ep.local_addr().unwrap();
            async move {
                let ui: Arc<dyn PairUi> = um2;
                initiate(
                    &ep,
                    &id,
                    "responder",
                    b_addr,
                    NetConfig::default(),
                    &store,
                    &ui,
                )
                .await
            }
        });
        let got = pair(&a, &m, ua.clone()).await;
        let _ = (got, to_m.await, m_side.await, to_b.await);
        let (ca, cb) = (ua.code(), ub.code());
        assert!(ca.is_some() && cb.is_some());
        // Two unrelated 20-bit values: they collide once in a million runs.
        assert_ne!(ca, cb);
    }

    #[tokio::test]
    async fn frames_out_of_order_or_wrong_are_refused() {
        // A scripted initiator that skips the reveal and sends its verdict,
        // one that reveals a nonce that does not match its commitment, and one
        // that sends a second commitment where a reveal is due.
        for case in 0..3 {
            let (a, b) = (party(Visibility::Everyone), party(Visibility::Everyone));
            let ub = Script::new(true);
            let server = serve_one(&b, ub.clone());
            let conn = net::connect_expecting(
                &a.ep,
                &a.id,
                b.ep.local_addr().unwrap(),
                Expect::Pairing,
                NetConfig::default(),
            )
            .await
            .unwrap();
            let exporter = tls::exporter(&conn, EXPORTER_LABEL).unwrap();
            let nonce = tls::random32().unwrap();
            let (mut tx, rx) = conn.open_bi().await.unwrap();
            let mut reader = FrameReader::new(rx);
            let commit = commit_of(&a.id.fingerprint(), &exporter, &nonce);
            write_frame(
                &mut tx,
                &Frame::PairCommit {
                    version: PROTOCOL_VERSION,
                    name: "scripted",
                    fingerprint: a.id.fingerprint(),
                    commit,
                },
            )
            .await
            .unwrap();
            let got = match case {
                0 => {
                    let h = reader.next().await.unwrap().unwrap();
                    assert!(parse_commit(h.kind, &reader.buf).is_ok());
                    write_frame(&mut tx, &Frame::PairDone { accept: true })
                        .await
                        .unwrap();
                    server.await.unwrap()
                }
                1 => {
                    let h = reader.next().await.unwrap().unwrap();
                    assert!(parse_commit(h.kind, &reader.buf).is_ok());
                    write_frame(&mut tx, &Frame::PairReveal { nonce: [9; 32] })
                        .await
                        .unwrap();
                    server.await.unwrap()
                }
                _ => {
                    // Reveal the responder's own commitment as ours... by
                    // sending a second PairCommit instead of a reveal.
                    let h = reader.next().await.unwrap().unwrap();
                    let theirs = parse_commit(h.kind, &reader.buf).unwrap();
                    write_frame(
                        &mut tx,
                        &Frame::PairCommit {
                            version: PROTOCOL_VERSION,
                            name: "scripted",
                            fingerprint: a.id.fingerprint(),
                            commit: theirs.commit,
                        },
                    )
                    .await
                    .unwrap();
                    server.await.unwrap()
                }
            };
            assert!(got.is_err(), "case {case}");
            assert!(b.store.list().is_empty(), "case {case}");
            assert_eq!(
                ub.codes.lock().unwrap().len(),
                0,
                "case {case}: no code shown"
            );
        }
    }

    #[tokio::test]
    async fn an_honest_side_never_reveals_before_it_has_the_peers_commitment() {
        // This is what defeats an adaptive man in the middle: a nonce shown
        // before the other side committed could be answered with a chosen one.
        let (a, b) = (party(Visibility::Everyone), party(Visibility::Everyone));
        let ua = Script::new(true);
        let (ep, id) = (b.ep.clone(), b.id.clone());
        let scripted = tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let (mut tx, rx) = conn.accept_bi().await.unwrap();
            let mut reader = FrameReader::new(rx);
            let h = reader.next().await.unwrap().unwrap();
            let theirs = parse_commit(h.kind, &reader.buf).unwrap();
            // We have not committed: nothing, in particular no reveal, may
            // arrive however long we wait.
            let early = tokio::time::timeout(Duration::from_millis(600), reader.next()).await;
            assert!(
                early.is_err(),
                "the initiator sent something before our commitment"
            );
            let exporter = tls::exporter(&conn, EXPORTER_LABEL).unwrap();
            let nonce = tls::random32().unwrap();
            write_frame(
                &mut tx,
                &Frame::PairCommit {
                    version: PROTOCOL_VERSION,
                    name: "scripted",
                    fingerprint: id.fingerprint(),
                    commit: commit_of(&id.fingerprint(), &exporter, &nonce),
                },
            )
            .await
            .unwrap();
            // Now, and only now, the reveal follows, and it matches.
            let h = read_next(&mut reader, Duration::from_secs(5))
                .await
                .unwrap();
            let Frame::PairReveal { nonce: n } =
                Frame::decode_payload(h.kind, &reader.buf).unwrap()
            else {
                panic!("expected a reveal");
            };
            assert_eq!(
                commit_of(&theirs.peer.fingerprint, &exporter, &n),
                theirs.commit
            );
            conn.close(0u32.into(), b"");
        });
        let got = pair(&a, &b, ua).await;
        scripted.await.unwrap();
        assert!(got.is_err(), "the scripted peer never confirms");
    }

    #[test]
    fn the_guard_runs_one_at_a_time_and_locks_after_three_failures() {
        let g = PairGuard::default();
        let t = g.begin().unwrap();
        assert!(matches!(g.begin(), Err(PairError::Busy)));
        drop(t); // a failure
        drop(g.begin().unwrap());
        drop(g.begin().unwrap());
        assert!(matches!(g.begin(), Err(PairError::Locked)));
        let g = PairGuard::default();
        drop(g.begin().unwrap());
        let mut ok = g.begin().unwrap();
        ok.succeed();
        drop(ok); // a success clears the record
        drop(g.begin().unwrap());
        assert!(g.begin().is_ok());
    }

    #[test]
    fn the_code_is_symmetric_and_depends_on_everything() {
        let (e, fa, fb, na, nb) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]);
        let c = pairing_code(&e, &fa, &na, &fb, &nb);
        assert_eq!(c, pairing_code(&e, &fb, &nb, &fa, &na));
        assert_eq!(c.len(), 6);
        assert_ne!(c, pairing_code(&[9; 32], &fa, &na, &fb, &nb));
        assert_ne!(c, pairing_code(&e, &fa, &[9; 32], &fb, &nb));
        assert_ne!(c, pairing_code(&e, &fa, &na, &[9; 32], &nb));
    }
}
