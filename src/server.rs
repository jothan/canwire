// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Multi-client CANwire server supporting simultaneous IPv4 and `IPV6_V6ONLY` IPv6
//! endpoints, SocketCAN bridging, and client-to-client fan-out.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use quinn::{Endpoint, Incoming};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::can::{CanBus, CanError, SocketCanBus, StampedFrame, prepare_interface};
use crate::config::{Config, Mode};
use crate::crypto::{PublicKey, peer_public_key};
use crate::transport::{
    BridgeStats, CLOSE_CODE_SHUTDOWN, CLOSE_CODE_SUPERSEDED, IncomingFrame, IncomingFrameSink,
    PeerHandle, TransportError, build_server_endpoint_config, create_peer_session,
    make_quinn_endpoint,
};

/// Maximum CAN frames drained per zero-delay batch from the local CAN socket.
const MAX_CAN_DRAIN_BATCH: usize = 64;

/// Bounded queue depth for frames heading to the local CAN TX task.
const CAN_TX_QUEUE_CAP: usize = 512;

/// Maximum time to wait for QUIC endpoints to flush close frames on shutdown.
const SHUTDOWN_IDLE_TIMEOUT: Duration = Duration::from_millis(500);

/// Errors returned while starting or running the CANwire server.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("configuration is not in server mode")]
    WrongMode,

    #[error("CAN interface error: {0}")]
    Can(#[from] CanError),

    #[error("QUIC transport error: {0}")]
    Transport(#[from] TransportError),
}

struct ActivePeer {
    public_key: PublicKey,
    handle: PeerHandle,
}

type SessionTable = Arc<RwLock<HashMap<u64, ActivePeer>>>;

/// Bound CANwire server ready to accept client connections and bridge CAN frames.
pub struct BoundServer<B: CanBus> {
    config: Arc<Config>,
    bus: Arc<B>,
    stats: Arc<BridgeStats>,
    endpoints: Vec<Endpoint>,
    peer_names: Arc<HashMap<PublicKey, String>>,
}

impl<B: CanBus> BoundServer<B> {
    /// Bind all configured UDP `listen_addrs` (with `IPV6_V6ONLY = true` on IPv6)
    /// and prepare the server for [`Self::run`].
    pub fn bind(config: Config, bus: B, stats: Arc<BridgeStats>) -> Result<Self, ServerError> {
        if config.interface.mode != Mode::Server {
            return Err(ServerError::WrongMode);
        }

        let server_cfg = build_server_endpoint_config(&config)?;
        let mut endpoints = Vec::with_capacity(config.interface.listen_addrs.len());
        for addr in config.interface.bind_addrs() {
            let ep = make_quinn_endpoint(
                addr,
                Some(server_cfg.clone()),
                config.interface.dscp,
                config.interface.socket_priority,
            )?;
            let local = ep.local_addr().unwrap_or(addr);
            tracing::info!(addr = %local, interface = %config.interface.interface, "server listening");
            endpoints.push(ep);
        }

        let peer_names: HashMap<PublicKey, String> = config
            .peers
            .iter()
            .filter_map(|p| p.name.as_ref().map(|n| (p.public_key, n.clone())))
            .collect();

        Ok(Self {
            config: Arc::new(config),
            bus: Arc::new(bus),
            stats,
            endpoints,
            peer_names: Arc::new(peer_names),
        })
    }

    /// Return the actual bound socket addresses (useful when binding port `0` in tests).
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.endpoints
            .iter()
            .filter_map(|ep| ep.local_addr().ok())
            .collect()
    }

    /// Run the server until `shutdown` becomes `true` or the CAN bus encounters a fatal error.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), ServerError> {
        let sessions: SessionTable = Arc::new(RwLock::new(HashMap::new()));
        let next_session_id = Arc::new(AtomicU64::new(1));
        let (can_tx_sender, can_tx_receiver) = mpsc::channel::<IncomingFrame>(CAN_TX_QUEUE_CAP);

        let mut tasks = JoinSet::new();

        // Local CAN TX writer task
        tasks.spawn(run_can_tx_loop(
            Arc::clone(&self.bus),
            Arc::clone(&self.stats),
            can_tx_receiver,
        ));

        // Local CAN RX reader & fan-out task
        let mut can_rx_handle = tokio::spawn(run_can_rx_loop(
            Arc::clone(&self.bus),
            Arc::clone(&sessions),
            Arc::clone(&self.stats),
        ));

        // One accept loop per bound UDP endpoint (IPv4 + IPV6_V6ONLY IPv6)
        for endpoint in &self.endpoints {
            tasks.spawn(run_accept_loop(
                endpoint.clone(),
                Arc::clone(&self.config),
                Arc::clone(&self.stats),
                Arc::clone(&sessions),
                Arc::clone(&self.peer_names),
                Arc::clone(&next_session_id),
                can_tx_sender.clone(),
                shutdown.clone(),
            ));
        }

        let mut fatal_err = None;
        let mut can_rx_finished = false;
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => {
                tracing::info!("server received shutdown signal");
            }
            res = &mut can_rx_handle => {
                can_rx_finished = true;
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        tracing::error!(error = %err, "CAN RX loop terminated");
                        fatal_err = Some(ServerError::Can(err));
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "CAN RX task panicked");
                    }
                }
            }
        }

        if !can_rx_finished {
            can_rx_handle.abort();
            let _ = can_rx_handle.await;
        }

        // Close and drop all active client session handles cleanly
        {
            let mut guard = sessions.write().unwrap_or_else(PoisonError::into_inner);
            for (_, peer) in guard.drain() {
                peer.handle.close(CLOSE_CODE_SHUTDOWN, b"server shutdown");
            }
        }

        for ep in &self.endpoints {
            ep.close(CLOSE_CODE_SHUTDOWN, b"server shutdown");
        }

        tasks.abort_all();
        while tasks.join_next().await.is_some() {}

        for ep in &self.endpoints {
            let _ = tokio::time::timeout(SHUTDOWN_IDLE_TIMEOUT, ep.wait_idle()).await;
        }

        tracing::info!(stats = %self.stats.snapshot(), "server stopped");
        match fatal_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// Prepare the configured SocketCAN interface and run the server until `shutdown`.
pub async fn run_server(
    config: Config,
    stats: Arc<BridgeStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ServerError> {
    if config.interface.mode != Mode::Server {
        return Err(ServerError::WrongMode);
    }
    prepare_interface(&config.interface).await?;
    let bus = SocketCanBus::open(&config.interface.interface)?;
    let server = BoundServer::bind(config, bus, stats)?;
    server.run(shutdown).await
}

struct ServerPeerSink {
    sender_id: u64,
    sessions: SessionTable,
    can_tx: mpsc::Sender<IncomingFrame>,
    stats: Arc<BridgeStats>,
}

impl IncomingFrameSink for ServerPeerSink {
    async fn deliver(&self, item: IncomingFrame) {
        // Fan out to all other connected clients (never echo back to sender)
        let stamped = StampedFrame::now(item.frame);
        {
            let guard = self.sessions.read().unwrap_or_else(PoisonError::into_inner);
            for (&id, peer) in guard.iter() {
                if id != self.sender_id {
                    peer.handle.enqueue(stamped);
                }
            }
        }

        // Inject onto local CAN bus (reliable awaits for QUIC backpressure; unreliable drops if full)
        if item.reliable {
            let _ = self.can_tx.send(item).await;
        } else if self.can_tx.try_send(item).is_err() {
            self.stats
                .can_tx
                .expired_drops
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn run_can_rx_loop<B: CanBus>(
    bus: Arc<B>,
    sessions: SessionTable,
    stats: Arc<BridgeStats>,
) -> Result<(), CanError> {
    let mut batch = Vec::with_capacity(MAX_CAN_DRAIN_BATCH);
    loop {
        bus.recv_batch(&mut batch, MAX_CAN_DRAIN_BATCH).await?;
        stats.can_rx_frames.fetch_add(
            u64::try_from(batch.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );

        let guard = sessions.read().unwrap_or_else(PoisonError::into_inner);
        if guard.is_empty() {
            continue;
        }
        for &stamped in &batch {
            for peer in guard.values() {
                peer.handle.enqueue(stamped);
            }
        }
    }
}

async fn run_can_tx_loop<B: CanBus>(
    bus: Arc<B>,
    stats: Arc<BridgeStats>,
    mut rx: mpsc::Receiver<IncomingFrame>,
) {
    while let Some(item) = rx.recv().await {
        if let Err(err) = bus
            .send_frame(&item.frame, item.deadline, &stats.can_tx)
            .await
        {
            tracing::error!(error = %err, "fatal SocketCAN TX error");
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_accept_loop(
    endpoint: Endpoint,
    config: Arc<Config>,
    stats: Arc<BridgeStats>,
    sessions: SessionTable,
    peer_names: Arc<HashMap<PublicKey, String>>,
    next_session_id: Arc<AtomicU64>,
    can_tx: mpsc::Sender<IncomingFrame>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut client_tasks = JoinSet::new();

    loop {
        while client_tasks.try_join_next().is_some() {}
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => break,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                client_tasks.spawn(handle_incoming_client(
                    incoming,
                    Arc::clone(&config),
                    Arc::clone(&stats),
                    Arc::clone(&sessions),
                    Arc::clone(&peer_names),
                    Arc::clone(&next_session_id),
                    can_tx.clone(),
                    shutdown.clone(),
                ));
            }
        }
    }

    client_tasks.abort_all();
    while client_tasks.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_client(
    incoming: Incoming,
    config: Arc<Config>,
    stats: Arc<BridgeStats>,
    sessions: SessionTable,
    peer_names: Arc<HashMap<PublicKey, String>>,
    next_session_id: Arc<AtomicU64>,
    can_tx: mpsc::Sender<IncomingFrame>,
    shutdown: watch::Receiver<bool>,
) {
    let remote = incoming.remote_address();
    let conn = match incoming.await {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(%remote, error = %err, "client handshake failed");
            return;
        }
    };

    let peer_pk = match peer_public_key(&conn) {
        Ok(pk) => pk,
        Err(err) => {
            tracing::warn!(%remote, error = %err, "missing or invalid peer raw public key");
            conn.close(CLOSE_CODE_SHUTDOWN, b"missing peer identity");
            return;
        }
    };

    let peer_label = peer_names
        .get(&peer_pk)
        .cloned()
        .unwrap_or_else(|| peer_pk.to_base64());

    let session_id = next_session_id.fetch_add(1, Ordering::Relaxed);
    let sink = Arc::new(ServerPeerSink {
        sender_id: session_id,
        sessions: Arc::clone(&sessions),
        can_tx,
        stats: Arc::clone(&stats),
    });

    let (handle, runner) = create_peer_session(conn.clone(), config, stats, sink, shutdown);

    // Register session, replacing any stale connection from the same peer public key
    let superseded = {
        let mut guard = sessions.write().unwrap_or_else(PoisonError::into_inner);
        let old_ids: Vec<u64> = guard
            .iter()
            .filter_map(|(&id, p)| (p.public_key == peer_pk).then_some(id))
            .collect();
        let mut old_handles = Vec::with_capacity(old_ids.len());
        for old_id in old_ids {
            if let Some(old) = guard.remove(&old_id) {
                old_handles.push(old.handle);
            }
        }
        guard.insert(
            session_id,
            ActivePeer {
                public_key: peer_pk,
                handle,
            },
        );
        old_handles
    };

    for old in superseded {
        tracing::info!(peer = %peer_label, "replacing prior session for reconnecting peer");
        old.close(CLOSE_CODE_SUPERSEDED, b"superseded by new connection");
    }

    tracing::info!(
        session_id,
        peer = %peer_label,
        %remote,
        "client connected"
    );

    runner.await;

    let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
    {
        let mut guard = sessions.write().unwrap_or_else(PoisonError::into_inner);
        guard.remove(&session_id);
    }

    tracing::info!(
        session_id,
        peer = %peer_label,
        %remote,
        rtt_ms = format_args!("{rtt_ms:.2}"),
        "client disconnected"
    );
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}
