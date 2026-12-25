// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! QUIC endpoints with Hop's transport settings and pinned TLS.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig, VarInt};

use crate::tls::{self, Identity, PeerPolicy, TlsError};

/// The name every Hop certificate is addressed to; the pin, not the name,
/// decides trust.
pub const SERVER_NAME: &str = "hop.local";

/// Tuning for an endpoint.
#[derive(Debug, Clone, Copy)]
pub struct NetConfig {
    /// A silent connection is dropped after this long (a pulled cable shows up
    /// as an error then, and the transfer is resumable).
    pub idle_timeout: Duration,
    /// Keep-alive packets this often while a connection is open.
    pub keep_alive: Duration,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(15),
            keep_alive: Duration::from_secs(4),
        }
    }
}

fn transport(cfg: NetConfig) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    // A hostile sender cannot open more than this many chunk streams (each can
    // make the receiver buffer a chunk).
    t.max_concurrent_uni_streams(VarInt::from_u32(32));
    t.max_concurrent_bidi_streams(VarInt::from_u32(4));
    // Windows sized for a fast LAN (the default is for the open internet).
    t.stream_receive_window(VarInt::from_u32(16 * 1024 * 1024));
    t.receive_window(VarInt::from_u32(128 * 1024 * 1024));
    t.send_window(128 * 1024 * 1024);
    t.keep_alive_interval(Some(cfg.keep_alive));
    if let Ok(idle) = cfg.idle_timeout.try_into() {
        t.max_idle_timeout(Some(idle));
    }
    Arc::new(t)
}

/// Opens a UDP endpoint on `bind` that accepts connections and can connect
/// out (**no pairing gate**: for tests and tools; other programs should use
/// [`crate::service::Service`]), presenting `identity` and admitting peers by `policy`.
///
/// # Errors
/// [`TlsError`] for a bad identity, or the socket error as text.
pub fn endpoint(
    identity: &Identity,
    policy: Arc<dyn PeerPolicy>,
    bind: SocketAddr,
    cfg: NetConfig,
) -> Result<Endpoint, TlsError> {
    let t = transport(cfg);
    let mut server =
        ServerConfig::with_crypto(Arc::new(tls::server_config(identity, policy.clone())?));
    server.transport_config(t.clone());
    let mut ep = Endpoint::server(server, bind).map_err(|e| TlsError(e.to_string()))?;
    let mut client = ClientConfig::new(Arc::new(tls::client_config(identity, policy)?));
    client.transport_config(t);
    ep.set_default_client_config(client);
    Ok(ep)
}

/// Whom an outgoing connection may end at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// Only the device with this certificate fingerprint (a trusted device:
    /// anyone else answering at that address is refused in the handshake, so
    /// no file is ever offered to an impostor).
    Device(tls::Fingerprint),
    /// Any device, to pair with it: nothing but pairing frames may follow, and
    /// the code both users compare is what authenticates the peer.
    Pairing,
}

/// Opens a UDP endpoint that only accepts connections (admitting peers by
/// `policy`) and connects out per call with [`connect_expecting`].
///
/// # Errors
/// [`TlsError`] for a bad identity, or the socket error as text.
pub fn server_endpoint(
    identity: &Identity,
    policy: Arc<dyn PeerPolicy>,
    bind: SocketAddr,
    cfg: NetConfig,
) -> Result<Endpoint, TlsError> {
    let mut server = ServerConfig::with_crypto(Arc::new(tls::server_config(identity, policy)?));
    server.transport_config(transport(cfg));
    Endpoint::server(server, bind).map_err(|e| TlsError(e.to_string()))
}

/// Connects to `addr`, accepting only the peer `expect` names.
///
/// # Errors
/// The connection error as text; a pinned handshake that meets another
/// certificate fails here.
pub async fn connect_expecting(
    ep: &Endpoint,
    identity: &Identity,
    addr: SocketAddr,
    expect: Expect,
    cfg: NetConfig,
) -> Result<quinn::Connection, crate::session::HopError> {
    let policy: Arc<dyn PeerPolicy> = match expect {
        Expect::Device(fp) => Arc::new(tls::AllowList(vec![fp])),
        Expect::Pairing => Arc::new(tls::AllowAll),
    };
    let tls_cfg = tls::client_config(identity, policy)
        .map_err(|e| crate::session::HopError::Connection(e.to_string()))?;
    let mut client = ClientConfig::new(Arc::new(tls_cfg));
    client.transport_config(transport(cfg));
    ep.connect_with(client, addr, SERVER_NAME)
        .map_err(|e| crate::session::HopError::Connection(e.to_string()))?
        .await
        .map_err(Into::into)
}

/// Connects to a Hop peer at `addr`.
///
/// # Errors
/// The connection error as text.
pub async fn connect(
    ep: &Endpoint,
    addr: SocketAddr,
) -> Result<quinn::Connection, crate::session::HopError> {
    ep.connect(addr, SERVER_NAME)
        .map_err(|e| crate::session::HopError::Connection(e.to_string()))?
        .await
        .map_err(Into::into)
}
