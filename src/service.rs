// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The long-running side of Hop: a listener that tells pairings from
//! transfers, refuses everything an unpaired device is not allowed to do,
//! asks the user about each offer, announces this device and lists the others.
//!
//! The rules the listener enforces, in order:
//!
//! 1. The TLS handshake admits a peer by [`TrustStore`] and the visibility
//!    setting: *off* admits nobody, *trusted only* admits trusted devices,
//!    *everyone* admits anyone (so a new device can pair).
//! 2. The first frame of the session decides what it is. A pairing is
//!    answered only when visibility is *everyone*, one at a time, and only
//!    after the user agreed to be asked ([`crate::pair`]).
//! 3. A transfer (`Hello`) is accepted only from a **trusted** fingerprint,
//!    checked here, before any folder or lock file is created; everything
//!    else closes the connection.
//! 4. A trusted device that is "always accept" is received from without a
//!    question; any other offer goes to [`ServiceUi::offer`].

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::runtime::Runtime;
use tokio::sync::Semaphore;

use crate::discover::{Discovery, DiscoveryError, FP_PREFIX};
use crate::frame::{HELLO, PAIR_COMMIT, ReplyCode};
use crate::net::{self, Expect, NetConfig};
use crate::node::Transfer;
use crate::pair::{self, PairError, PairGuard, PairUi};
use crate::plan::SendPlan;
use crate::recv::{Offer, Opened, ReceiveOptions, ReceiveOutcome, receive_on};
use crate::send::{SendOptions, SendOutcome, send};
use crate::session::{CancelToken, FrameReader, HopError, Progress};
use crate::tls::{self, Fingerprint, Identity};
use crate::trust::{TrustStore, TrustedDevice, Visibility};

/// Handshakes and first frames in flight at once (an unpaired peer on a
/// busy network cannot hold more than this many connections half-open).
const ROUTING_SLOTS: usize = 16;
/// How long a connection has to show its first frame.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
pub use crate::session::CLOSE_REFUSED;

/// The user's answer to an offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Receive this one.
    Accept,
    /// Receive this one, and everything later from this device without asking.
    AcceptAlways,
    /// No.
    Decline,
}

/// What your program provides: the pairing dialogs ([`PairUi`]) and the
/// receive sheet. Every method may block; each runs on its own thread.
pub trait ServiceUi: PairUi {
    /// A trusted device offers files. Not called for a device set to
    /// "always accept".
    fn offer(&self, from: &TrustedDevice, offer: &Offer) -> Decision;
    /// A pairing this device answered has finished and `device` is trusted.
    fn paired(&self, _device: &TrustedDevice) {}
    /// A paired device has opened a transfer. This comes before the offer is
    /// asked (and before it is accepted), and the transfer waits for this call
    /// to return. Call `cancel.cancel()` to stop it.
    fn receive_started(
        &self,
        _from: &TrustedDevice,
        _progress: Arc<Progress>,
        _cancel: CancelToken,
    ) {
    }
    /// A receive ended, either way ([`HopError::Connection`] is an
    /// interruption a later session resumes).
    fn receive_ended(&self, _from: &TrustedDevice, _result: &Result<ReceiveOutcome, HopError>) {}
}

/// Settings of a service.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// The name other devices see.
    pub name: String,
    /// Where received files go.
    pub dest: PathBuf,
    /// The address to listen on (`0.0.0.0:0` for any port).
    pub bind: SocketAddr,
    /// Transport timeouts.
    pub net: NetConfig,
    /// Announce and browse with mDNS.
    pub discovery: bool,
    /// On resume, re-read finished files and check their hashes.
    pub verify_finished: bool,
}

struct Settings {
    name: String,
    dest: PathBuf,
}

struct Shared {
    identity: Identity,
    store: Arc<TrustStore>,
    ui: Arc<dyn ServiceUi>,
    settings: Mutex<Settings>,
    guard: PairGuard,
    verify_finished: bool,
}

/// A device on the network, for the Nearby list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearbyDevice {
    /// The name to show: the user's own name for a trusted device, else the
    /// one it announced.
    pub name: String,
    /// Set when it is a trusted device.
    pub trusted: Option<TrustedDevice>,
    /// Where to connect, best first.
    pub addrs: Vec<SocketAddr>,
    /// The first bytes of its fingerprint.
    pub fp_prefix: [u8; FP_PREFIX],
}

/// A pairing in progress that was started here.
pub struct PairHandle {
    task: tokio::task::JoinHandle<Result<TrustedDevice, PairError>>,
    handle: tokio::runtime::Handle,
}

impl PairHandle {
    /// Gives up (nothing is stored).
    pub fn cancel(&self) {
        self.task.abort();
    }

    /// True once it has ended, either way.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Waits for the end. Never call it on the UI thread.
    ///
    /// # Errors
    /// [`PairError`].
    pub fn wait(self) -> Result<TrustedDevice, PairError> {
        match self.handle.block_on(self.task) {
            Ok(r) => r,
            Err(e) => Err(PairError::Connection(format!("pairing stopped: {e}"))),
        }
    }
}

/// A running Hop: listener, announcements and the list of nearby devices.
pub struct Service {
    rt: Option<Runtime>,
    endpoint: quinn::Endpoint,
    shared: Arc<Shared>,
    net: NetConfig,
    discovery: Option<Discovery>,
    discovery_error: Option<String>,
    accept: tokio::task::JoinHandle<()>,
}

impl Service {
    /// Starts listening, and announcing when `cfg.discovery` is set (a failure
    /// to start discovery is kept in [`Service::discovery_error`], not fatal:
    /// a device can still be reached by address).
    ///
    /// # Errors
    /// [`HopError::Destination`] when the endpoint cannot start.
    pub fn start(
        identity: Identity,
        store: Arc<TrustStore>,
        ui: Arc<dyn ServiceUi>,
        cfg: ServiceConfig,
    ) -> Result<Self, HopError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("atlas-hop")
            .build()?;
        let endpoint = {
            let _guard = rt.enter();
            net::server_endpoint(&identity, store.clone(), cfg.bind, cfg.net)
                .map_err(|e| HopError::Destination(e.to_string()))?
        };
        let shared = Arc::new(Shared {
            identity,
            store,
            ui,
            settings: Mutex::new(Settings {
                name: cfg.name.clone(),
                dest: cfg.dest.clone(),
            }),
            guard: PairGuard::default(),
            verify_finished: cfg.verify_finished,
        });
        let accept = rt.spawn(accept_loop(endpoint.clone(), shared.clone()));
        let (discovery, discovery_error) = if cfg.discovery {
            match Discovery::start() {
                Ok(d) => (Some(d), None),
                Err(DiscoveryError(e)) => (None, Some(e)),
            }
        } else {
            (None, None)
        };
        let svc = Self {
            rt: Some(rt),
            endpoint,
            shared,
            net: cfg.net,
            discovery,
            discovery_error,
            accept,
        };
        let _ = svc.reannounce();
        Ok(svc)
    }

    /// The address the listener is bound to.
    ///
    /// # Errors
    /// The socket error as text.
    pub fn local_addr(&self) -> Result<SocketAddr, HopError> {
        self.endpoint
            .local_addr()
            .map_err(|e| HopError::Connection(e.to_string()))
    }

    /// Why discovery is not running, if it is not.
    #[must_use]
    pub fn discovery_error(&self) -> Option<&str> {
        self.discovery_error.as_deref()
    }

    /// The trust store (the same one the listener consults).
    #[must_use]
    pub fn store(&self) -> &Arc<TrustStore> {
        &self.shared.store
    }

    /// This device's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.shared.identity.fingerprint()
    }

    /// Changes who may reach this device, at once for new connections, and
    /// re-announces.
    ///
    /// # Errors
    /// [`DiscoveryError`] when the announcement could not be updated (the
    /// setting itself is changed anyway).
    pub fn set_visibility(&self, v: Visibility) -> Result<(), DiscoveryError> {
        self.shared.store.set_visibility(v);
        self.reannounce()
    }

    /// Changes the device name (and the announcement).
    ///
    /// # Errors
    /// [`DiscoveryError`] as for [`Service::set_visibility`].
    pub fn set_name(&self, name: &str) -> Result<(), DiscoveryError> {
        if let Ok(mut s) = self.shared.settings.lock() {
            name.clone_into(&mut s.name);
        }
        self.reannounce()
    }

    /// Changes where received files go (for new transfers).
    pub fn set_dest(&self, dest: PathBuf) {
        if let Ok(mut s) = self.shared.settings.lock() {
            s.dest = dest;
        }
    }

    fn reannounce(&self) -> Result<(), DiscoveryError> {
        let (Some(d), Ok(addr)) = (&self.discovery, self.endpoint.local_addr()) else {
            return Ok(());
        };
        let name = self
            .shared
            .settings
            .lock()
            .map(|s| s.name.clone())
            .unwrap_or_default();
        d.announce(
            self.shared.store.visibility(),
            &name,
            &self.shared.identity.fingerprint(),
            addr.port(),
        )
    }

    /// The devices on the network now. A device without a name that is not
    /// trusted (it is visible to trusted devices only) is left out.
    #[must_use]
    pub fn nearby(&self) -> Vec<NearbyDevice> {
        let Some(d) = &self.discovery else {
            return Vec::new();
        };
        let mut out: Vec<NearbyDevice> = d
            .nearby()
            .into_iter()
            .filter_map(|n| {
                let trusted = self.shared.store.find_by_prefix(&n.fp_prefix);
                let name = match (&trusted, n.name) {
                    (Some(t), _) => t.name.clone(),
                    (None, Some(name)) => name,
                    (None, None) => return None,
                };
                Some(NearbyDevice {
                    name,
                    trusted,
                    addrs: n.addrs,
                    fp_prefix: n.fp_prefix,
                })
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Sends `roots` to the trusted device `to` at `addr`. The connection is
    /// pinned to that device's certificate: anyone else answering at the
    /// address is refused in the handshake and is never offered a file.
    ///
    /// # Errors
    /// [`HopError::Destination`] when the device is not trusted; walking the
    /// roots can fail at once; the transfer's own errors come from
    /// [`Transfer::wait`].
    pub fn send(
        &self,
        to: &Fingerprint,
        addr: SocketAddr,
        roots: &[PathBuf],
    ) -> Result<Transfer<SendOutcome>, HopError> {
        if !self.shared.store.is_trusted(to) {
            return Err(HopError::Destination("that device is not paired".into()));
        }
        let plan = Arc::new(SendPlan::new(roots)?);
        let name = self
            .shared
            .settings
            .lock()
            .map(|s| s.name.clone())
            .unwrap_or_default();
        let opts = SendOptions::new(&name, self.shared.identity.fingerprint());
        let (progress, cancel) = (Progress::new(), CancelToken::new());
        let (ep, id, cfg, to) = (
            self.endpoint.clone(),
            self.shared.identity.clone(),
            self.net,
            *to,
        );
        let (p, c) = (progress.clone(), cancel.clone());
        let task = self.rt().spawn(async move {
            let conn = net::connect_expecting(&ep, &id, addr, Expect::Device(to), cfg).await?;
            send(&conn, plan, &opts, p, c).await
        });
        Ok(Transfer::new(
            progress,
            cancel,
            task,
            self.rt().handle().clone(),
        ))
    }

    /// Starts pairing with the device at `addr` (from [`Service::nearby`] or
    /// typed in). The dialogs are the service's [`PairUi`].
    #[must_use]
    pub fn pair(&self, addr: SocketAddr) -> PairHandle {
        let sh = self.shared.clone();
        let (ep, cfg) = (self.endpoint.clone(), self.net);
        let name = sh
            .settings
            .lock()
            .map(|s| s.name.clone())
            .unwrap_or_default();
        let task = self.rt().spawn(async move {
            let ui: Arc<dyn PairUi> = sh.ui.clone();
            pair::initiate(&ep, &sh.identity, &name, addr, cfg, &sh.store, &ui).await
        });
        PairHandle {
            task,
            handle: self.rt().handle().clone(),
        }
    }
}

impl Service {
    fn rt(&self) -> &Runtime {
        // Only `Drop` takes the runtime out.
        #[allow(clippy::expect_used)]
        self.rt.as_ref().expect("the runtime lives until drop")
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.accept.abort();
        self.endpoint.close(0u32.into(), b"shutting down");
        // A dropped runtime waits for every blocking task, and the dialogs are
        // blocking callbacks the application may be answering on the thread
        // that is dropping us: never wait for them.
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

async fn accept_loop(ep: quinn::Endpoint, shared: Arc<Shared>) {
    let routing = Arc::new(Semaphore::new(ROUTING_SLOTS));
    while let Some(incoming) = ep.accept().await {
        let Ok(permit) = routing.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let sh = shared.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            handle(conn, sh, permit).await;
        });
    }
}

async fn handle(
    conn: quinn::Connection,
    sh: Arc<Shared>,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let Some(peer) = tls::peer_fingerprint(&conn) else {
        conn.close(CLOSE_REFUSED.into(), b"no certificate");
        return;
    };
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, async {
        let (tx, rx) = conn.accept_bi().await?;
        let mut reader = FrameReader::new(rx);
        let h = reader
            .next()
            .await?
            .ok_or_else(|| HopError::Connection("no first frame".into()))?;
        Ok::<_, HopError>(Opened {
            tx,
            reader,
            kind: h.kind,
        })
    })
    .await;
    // The routing slot is for handshakes and first frames only.
    drop(permit);
    let Ok(Ok(opened)) = first else {
        conn.close(CLOSE_REFUSED.into(), b"no first frame");
        return;
    };
    let visibility = sh.store.visibility();
    match opened.kind {
        PAIR_COMMIT if visibility == Visibility::Everyone => {
            let name = sh
                .settings
                .lock()
                .map(|s| s.name.clone())
                .unwrap_or_default();
            let ui: Arc<dyn PairUi> = sh.ui.clone();
            let r = pair::respond(
                &conn,
                opened,
                &sh.identity,
                &name,
                &sh.store,
                &ui,
                &sh.guard,
            )
            .await;
            if let Ok(device) = &r {
                let (ui, d) = (sh.ui.clone(), device.clone());
                let _ = tokio::task::spawn_blocking(move || ui.paired(&d)).await;
            }
            conn.close(u32::from(r.is_err()).into(), b"pairing over");
        }
        HELLO if visibility != Visibility::Off => {
            // The gate: a transfer only from a fingerprint the user paired
            // with, decided here and before the receive code runs, so nothing
            // from an unpaired device creates a folder, a lock or a journal.
            let Some(device) = sh.store.get(&peer) else {
                conn.close(CLOSE_REFUSED.into(), b"not paired");
                return;
            };
            receive_from(&conn, opened, device, &sh).await;
        }
        _ => conn.close(CLOSE_REFUSED.into(), b"refused"),
    }
}

async fn receive_from(
    conn: &quinn::Connection,
    opened: Opened,
    device: TrustedDevice,
    sh: &Arc<Shared>,
) {
    let (name, dest) = match sh.settings.lock() {
        Ok(s) => (s.name.clone(), s.dest.clone()),
        Err(_) => {
            conn.close(CLOSE_REFUSED.into(), b"settings");
            return;
        }
    };
    let mut opts = ReceiveOptions::new(&dest, &name, sh.identity.fingerprint());
    opts.verify_finished = sh.verify_finished;
    let (store, ui, dev) = (sh.store.clone(), sh.ui.clone(), device.clone());
    opts.consent = Arc::new(move |offer: &Offer| {
        // Look the device up again: it may have been forgotten since the
        // connection opened, and "always accept" may have changed.
        let Some(now) = store.get(&dev.fingerprint) else {
            return ReplyCode::Decline;
        };
        if now.always_accept {
            return ReplyCode::Accept;
        }
        match ui.offer(&now, offer) {
            Decision::Accept => ReplyCode::Accept,
            Decision::AcceptAlways => {
                // Best effort: a failed save only means we ask again next time.
                let _ = store.set_always_accept(&dev.fingerprint, true);
                ReplyCode::Accept
            }
            Decision::Decline => ReplyCode::Decline,
        }
    });
    let (progress, cancel) = (Progress::new(), CancelToken::new());
    {
        let (ui, d, p, c) = (
            sh.ui.clone(),
            device.clone(),
            progress.clone(),
            cancel.clone(),
        );
        let _ = tokio::task::spawn_blocking(move || ui.receive_started(&d, p, c)).await;
    }
    let result = receive_on(conn, Some(opened), &opts, progress, cancel).await;
    let (ui, d) = (sh.ui.clone(), device);
    let _ = tokio::task::spawn_blocking(move || ui.receive_ended(&d, &result)).await;
}
