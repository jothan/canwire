// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Single-server CANwire client with persistent CAN interface, IPv6/IPv4 endpoint
//! resolution, and bounded exponential reconnect backoff.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use backon::{BackoffBuilder as _, ExponentialBuilder};
use quinn::{ClientConfig, Connection, Endpoint};
use thiserror::Error;
use tokio::sync::{mpsc, watch};

use crate::can::{CanBus, CanError, SocketCanBus, prepare_interface};
use crate::config::{Config, EndpointAddr, Mode};
use crate::transport::{
    BridgeStats, CLOSE_CODE_SHUTDOWN, IncomingFrame, IncomingFrameSink, PeerHandle, TransportError,
    build_client_endpoint_config, create_peer_session, make_quinn_endpoint,
};

/// Maximum CAN frames drained per zero-delay batch from the local CAN socket.
const MAX_CAN_DRAIN_BATCH: usize = 64;

/// Bounded queue depth for frames heading to the local CAN TX task.
const CAN_TX_QUEUE_CAP: usize = 512;

/// Reconnect backoff schedule (100 ms initial, 1 s base cap → `[1 s, 2 s)` with jitter).
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BASE_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(2);

/// Minimum healthy session duration before resetting reconnect backoff.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(2);

const RECONNECT_BACKOFF: ExponentialBuilder = ExponentialBuilder::new()
    .with_min_delay(INITIAL_BACKOFF)
    .with_max_delay(MAX_BASE_BACKOFF)
    .without_max_times()
    .with_jitter();

/// Maximum time to wait for QUIC endpoint cleanup on disconnect/shutdown.
const ENDPOINT_IDLE_TIMEOUT: Duration = Duration::from_millis(250);

/// Fixed SNI server name used with RFC 7250 raw public key pinning.
const QUIC_SERVER_NAME: &str = "canwire";

/// Errors returned while starting or running the CANwire client.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("configuration is not in client mode")]
    WrongMode,

    #[error("client configuration is missing server endpoint")]
    MissingEndpoint,

    #[error("CAN interface error: {0}")]
    Can(#[from] CanError),

    #[error("QUIC transport error: {0}")]
    Transport(#[from] TransportError),
}

struct ClientSink {
    can_tx: mpsc::Sender<IncomingFrame>,
    stats: Arc<BridgeStats>,
}

impl IncomingFrameSink for ClientSink {
    async fn deliver(&self, item: IncomingFrame) {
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

/// Prepare the configured CAN interface (creating `vcan` if requested) and run the client
/// until `shutdown` becomes `true`.
pub async fn run_client(
    config: Config,
    stats: Arc<BridgeStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ClientError> {
    if config.interface.mode != Mode::Client {
        return Err(ClientError::WrongMode);
    }
    prepare_interface(&config.interface).await?;
    let bus = SocketCanBus::open(&config.interface.interface)?;
    run_client_with_bus(config, bus, stats, shutdown).await
}

/// Run the CANwire client against a provided [`CanBus`] implementation.
///
/// The CAN bus remains open for the full lifetime of this function across disconnects
/// and reconnects so local applications attached to `vcan` are never disrupted.
pub async fn run_client_with_bus<B: CanBus>(
    config: Config,
    bus: B,
    stats: Arc<BridgeStats>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), ClientError> {
    if config.interface.mode != Mode::Client {
        return Err(ClientError::WrongMode);
    }
    let endpoint_addr = config.peers[0]
        .endpoint
        .clone()
        .ok_or(ClientError::MissingEndpoint)?;

    let client_cfg = build_client_endpoint_config(&config)?;
    let config = Arc::new(config);
    let bus = Arc::new(bus);

    let active_peer: Arc<RwLock<Option<PeerHandle>>> = Arc::new(RwLock::new(None));
    let (can_tx_sender, can_tx_receiver) = mpsc::channel::<IncomingFrame>(CAN_TX_QUEUE_CAP);

    let (bus_err_tx, mut bus_err_rx) = mpsc::channel::<CanError>(1);

    let can_tx_task = tokio::spawn(run_can_tx_loop(
        Arc::clone(&bus),
        Arc::clone(&stats),
        can_tx_receiver,
        bus_err_tx.clone(),
    ));

    let can_rx_task = tokio::spawn(run_can_rx_loop(
        Arc::clone(&bus),
        Arc::clone(&active_peer),
        Arc::clone(&stats),
        bus_err_tx,
    ));

    let sink = Arc::new(ClientSink {
        can_tx: can_tx_sender,
        stats: Arc::clone(&stats),
    });

    let connect_timeout =
        Duration::from_millis(config.interface.idle_timeout_ms).max(Duration::from_secs(2));
    let mut backoff = RECONNECT_BACKOFF.build();
    let mut addr_cursor: usize = 0;
    let mut fatal_err = None;

    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Ok(err) = bus_err_rx.try_recv() {
            fatal_err = Some(ClientError::Can(err));
            break;
        }

        let (quic_endpoint, conn, target) = match attempt_connect(
            &endpoint_addr,
            &mut addr_cursor,
            &client_cfg,
            &config,
            connect_timeout,
            &mut shutdown,
        )
        .await
        {
            ConnectAttempt::Connected {
                endpoint,
                conn,
                target,
            } => (endpoint, conn, target),
            ConnectAttempt::Retry => {
                let delay = backoff.next().unwrap_or(MAX_BACKOFF);
                if sleep_or_shutdown(delay, &mut shutdown).await {
                    break;
                }
                continue;
            }
            ConnectAttempt::Shutdown => break,
        };

        tracing::info!(remote = %target, "connected to server");
        let connected_at = Instant::now();

        let (session_stop_tx, session_stop_rx) = watch::channel(*shutdown.borrow());
        let (handle, runner) = create_peer_session(
            conn.clone(),
            Arc::clone(&config),
            &config.peers[0],
            Arc::clone(&stats),
            Arc::clone(&sink),
            session_stop_rx,
        );

        {
            let mut guard = active_peer.write().unwrap_or_else(PoisonError::into_inner);
            *guard = Some(handle);
        }

        tokio::pin!(runner);
        tokio::select! {
            () = &mut runner => {}
            () = wait_for_shutdown(&mut shutdown) => {
                let _ = session_stop_tx.send(true);
                runner.await;
            }
            Some(err) = bus_err_rx.recv() => {
                fatal_err = Some(ClientError::Can(err));
                let _ = session_stop_tx.send(true);
                runner.await;
            }
        }

        {
            let mut guard = active_peer.write().unwrap_or_else(PoisonError::into_inner);
            *guard = None;
        }

        let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
        quic_endpoint.close(CLOSE_CODE_SHUTDOWN, b"reconnect");
        let _ = tokio::time::timeout(ENDPOINT_IDLE_TIMEOUT, quic_endpoint.wait_idle()).await;

        if *shutdown.borrow() || fatal_err.is_some() {
            break;
        }

        // Only reset backoff after a sustained session so flapping connections still back off
        if connected_at.elapsed() >= BACKOFF_RESET_AFTER {
            backoff = RECONNECT_BACKOFF.build();
        }
        let delay = backoff.next().unwrap_or(MAX_BACKOFF);

        tracing::warn!(
            remote = %target,
            rtt_ms = format_args!("{rtt_ms:.2}"),
            backoff_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "disconnected from server; reconnecting"
        );

        if sleep_or_shutdown(delay, &mut shutdown).await {
            break;
        }
    }

    can_rx_task.abort();
    can_tx_task.abort();
    let _ = can_rx_task.await;
    let _ = can_tx_task.await;

    tracing::info!(stats = %stats.snapshot(), "client stopped");
    match fatal_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

enum ConnectAttempt {
    Connected {
        endpoint: Endpoint,
        conn: Connection,
        target: SocketAddr,
    },
    Retry,
    Shutdown,
}

async fn attempt_connect(
    endpoint_addr: &EndpointAddr,
    addr_cursor: &mut usize,
    client_cfg: &ClientConfig,
    config: &Config,
    connect_timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> ConnectAttempt {
    let candidates = match resolve_endpoint(endpoint_addr).await {
        Ok(addrs) if !addrs.is_empty() => addrs,
        Ok(_) => {
            tracing::warn!(endpoint = %endpoint_addr, "endpoint resolved to no addresses");
            return ConnectAttempt::Retry;
        }
        Err(err) => {
            tracing::warn!(endpoint = %endpoint_addr, error = %err, "failed to resolve endpoint");
            return ConnectAttempt::Retry;
        }
    };

    let target = candidates[*addr_cursor % candidates.len()];
    *addr_cursor = addr_cursor.wrapping_add(1);

    let local_bind = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let endpoint = match make_quinn_endpoint(
        local_bind,
        None,
        config.interface.dscp,
        config.interface.socket_priority,
    ) {
        Ok(ep) => ep,
        Err(err) => {
            tracing::warn!(%target, error = %err, "failed to bind local UDP socket");
            return ConnectAttempt::Retry;
        }
    };

    tracing::info!(
        endpoint = %endpoint_addr,
        remote = %target,
        interface = %config.interface.interface,
        "connecting to server"
    );

    let connecting = match endpoint.connect_with(client_cfg.clone(), target, QUIC_SERVER_NAME) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(remote = %target, error = %err, "failed to initiate QUIC connect");
            endpoint.close(CLOSE_CODE_SHUTDOWN, b"connect failed");
            return ConnectAttempt::Retry;
        }
    };

    let conn_res = tokio::select! {
        () = wait_for_shutdown(shutdown) => {
            endpoint.close(CLOSE_CODE_SHUTDOWN, b"shutdown");
            return ConnectAttempt::Shutdown;
        }
        res = tokio::time::timeout(connect_timeout, connecting) => res,
    };

    match conn_res {
        Ok(Ok(conn)) => ConnectAttempt::Connected {
            endpoint,
            conn,
            target,
        },
        Ok(Err(err)) => {
            tracing::warn!(remote = %target, error = %err, "QUIC handshake failed");
            endpoint.close(CLOSE_CODE_SHUTDOWN, b"handshake failed");
            ConnectAttempt::Retry
        }
        Err(_) => {
            tracing::warn!(remote = %target, "QUIC connect timed out");
            endpoint.close(CLOSE_CODE_SHUTDOWN, b"connect timeout");
            ConnectAttempt::Retry
        }
    }
}

async fn resolve_endpoint(endpoint: &EndpointAddr) -> Result<Vec<SocketAddr>, std::io::Error> {
    match endpoint {
        EndpointAddr::Socket(addr) => Ok(vec![*addr]),
        EndpointAddr::Host { host, port } => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                .await?
                .collect();
            Ok(addrs)
        }
    }
}

async fn run_can_rx_loop<B: CanBus>(
    bus: Arc<B>,
    active_peer: Arc<RwLock<Option<PeerHandle>>>,
    stats: Arc<BridgeStats>,
    bus_err_tx: mpsc::Sender<CanError>,
) {
    let mut batch = Vec::with_capacity(MAX_CAN_DRAIN_BATCH);
    loop {
        if let Err(err) = bus.recv_batch(&mut batch, MAX_CAN_DRAIN_BATCH).await {
            tracing::error!(error = %err, "CAN RX loop terminated");
            let _ = bus_err_tx.try_send(err);
            return;
        }
        let batch_len = u64::try_from(batch.len()).unwrap_or(u64::MAX);
        stats.can_rx_frames.fetch_add(batch_len, Ordering::Relaxed);

        let guard = active_peer.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(peer) = guard.as_ref() {
            for &stamped in &batch {
                peer.enqueue(stamped);
            }
        } else {
            // Drain and discard while offline so stale bursts never accumulate in kernel buffers
            stats
                .can_rx_offline_drops
                .fetch_add(batch_len, Ordering::Relaxed);
        }
    }
}

async fn run_can_tx_loop<B: CanBus>(
    bus: Arc<B>,
    stats: Arc<BridgeStats>,
    mut rx: mpsc::Receiver<IncomingFrame>,
    bus_err_tx: mpsc::Sender<CanError>,
) {
    while let Some(item) = rx.recv().await {
        if let Err(err) = bus
            .send_frame(&item.frame, item.deadline, &stats.can_tx)
            .await
        {
            tracing::error!(error = %err, "fatal SocketCAN TX error");
            let _ = bus_err_tx.try_send(err);
            return;
        }
    }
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

async fn sleep_or_shutdown(duration: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = wait_for_shutdown(shutdown) => true,
        () = tokio::time::sleep(duration) => *shutdown.borrow(),
    }
}
