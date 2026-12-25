// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! A blocking, thread-safe front for the engine: a [`Node`] owns a runtime and
//! a UDP endpoint, and every transfer is a [`Transfer`] handle that can be
//! polled, cancelled and waited for from any thread. The caller never sees
//! async code.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use crate::net::{self, NetConfig};
use crate::plan::SendPlan;
use crate::recv::{ReceiveOptions, ReceiveOutcome, receive};
use crate::send::{SendOptions, SendOutcome, send};
use crate::session::{CancelToken, HopError, Progress};
use crate::tls::{Identity, PeerPolicy, TlsError};

/// A running Hop endpoint. **No pairing gate:** it admits peers by whatever
/// [`PeerPolicy`] it is given and consents as [`ReceiveOptions`] say. For tests
/// and tools; other programs should use [`crate::service::Service`].
pub struct Node {
    rt: Runtime,
    endpoint: quinn::Endpoint,
    identity: Identity,
    name: String,
}

/// One transfer in progress.
pub struct Transfer<T> {
    progress: Arc<Progress>,
    cancel: CancelToken,
    task: JoinHandle<Result<T, HopError>>,
    handle: tokio::runtime::Handle,
}

impl<T> Transfer<T> {
    pub(crate) fn new(
        progress: Arc<Progress>,
        cancel: CancelToken,
        task: JoinHandle<Result<T, HopError>>,
        handle: tokio::runtime::Handle,
    ) -> Self {
        Self {
            progress,
            cancel,
            task,
            handle,
        }
    }

    /// Live counters.
    #[must_use]
    pub fn progress(&self) -> &Arc<Progress> {
        &self.progress
    }

    /// Cancels the transfer (a receiver then deletes its partial files).
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// True once the transfer has ended, either way.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Waits for the end of the transfer.
    ///
    /// # Errors
    /// Whatever ended it; [`HopError::Connection`] is an interruption a later
    /// session resumes.
    pub fn wait(self) -> Result<T, HopError> {
        self.handle.block_on(self.task).map_err(HopError::from)?
    }
}

impl Node {
    /// Starts a node listening on `bind` (port 0 for any), presenting
    /// `identity` and admitting peers by `policy`.
    ///
    /// # Errors
    /// [`TlsError`] for a bad identity or an unusable address.
    pub fn new(
        identity: Identity,
        name: &str,
        policy: Arc<dyn PeerPolicy>,
        bind: SocketAddr,
        cfg: NetConfig,
    ) -> Result<Self, TlsError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("atlas-hop")
            .build()
            .map_err(|e| TlsError(e.to_string()))?;
        // `Endpoint::server` needs a runtime context to register its socket.
        let endpoint = {
            let _guard = rt.enter();
            net::endpoint(&identity, policy, bind, cfg)?
        };
        Ok(Self {
            rt,
            endpoint,
            identity,
            name: name.to_owned(),
        })
    }

    /// The address the node listens on.
    ///
    /// # Errors
    /// The socket error as text.
    pub fn local_addr(&self) -> Result<SocketAddr, TlsError> {
        self.endpoint
            .local_addr()
            .map_err(|e| TlsError(e.to_string()))
    }

    /// This node's identity.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Sends `roots` (files and folders) to the peer at `addr`.
    ///
    /// # Errors
    /// Walking the roots can fail at once; the transfer's own errors come from
    /// [`Transfer::wait`].
    pub fn send(
        &self,
        addr: SocketAddr,
        roots: &[PathBuf],
    ) -> Result<Transfer<SendOutcome>, HopError> {
        let plan = Arc::new(SendPlan::new(roots)?);
        let opts = SendOptions::new(&self.name, self.identity.fingerprint());
        let (progress, cancel) = (Progress::new(), CancelToken::new());
        let ep = self.endpoint.clone();
        let (p, c) = (progress.clone(), cancel.clone());
        let task = self.rt.spawn(async move {
            let conn = net::connect(&ep, addr).await?;
            send(&conn, plan, &opts, p, c).await
        });
        Ok(Transfer {
            progress,
            cancel,
            task,
            handle: self.rt.handle().clone(),
        })
    }

    /// Waits for one incoming transfer and receives it with `opts`.
    #[must_use]
    pub fn accept(&self, opts: ReceiveOptions) -> Transfer<ReceiveOutcome> {
        let (progress, cancel) = (Progress::new(), CancelToken::new());
        let ep = self.endpoint.clone();
        let (p, c) = (progress.clone(), cancel.clone());
        let task = self.rt.spawn(async move {
            let incoming = tokio::select! {
                i = ep.accept() => i,
                () = c.cancelled() => return Err(HopError::Cancelled),
            };
            let conn = incoming
                .ok_or_else(|| HopError::Connection("endpoint closed".into()))?
                .await?;
            receive(&conn, &opts, p, c).await
        });
        Transfer {
            progress,
            cancel,
            task,
            handle: self.rt.handle().clone(),
        }
    }
}
