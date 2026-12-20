// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! QUIC transport setup, UDP socket binding (`IPV6_V6ONLY` + DSCP), per-flow scheduling,
//! and connection-scoped RX/TX pipelines.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn::{
    AckFrequencyConfig, ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout,
    ReadExactError, RecvStream, SendDatagramError, ServerConfig, TokioRuntime, TransportConfig,
    VarInt,
};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use zerocopy::FromBytes as _;

use crate::can::{CanTxCounters, RawCanFrame, StampedFrame};
use crate::config::{
    Config, CongestionControl, Dscp, InterfaceConfig, MatchedRule, PeerConfig, RecvPolicy, SendMode,
};
use crate::crypto::{CryptoError, build_quinn_client_config, build_quinn_server_config};
use crate::wire::{
    DatagramBatcher, FlowDecision, FlowTracker, FrameHeader, HEADER_LEN, MAX_FD_DATA_LEN,
    WireFrame, unpack_datagram_batch,
};

/// Bound on QUIC datagram send/receive queues to prevent bufferbloat.
const DATAGRAM_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum frames buffered per peer for unreliable datagrams (drop-oldest when full).
const UNRELIABLE_TX_QUEUE_CAP: usize = 256;

/// Maximum frames buffered per peer at the reliable TX ingress before closing a stalled peer.
const RELIABLE_TX_INGRESS_CAP: usize = 256;

/// Maximum frames buffered per reliable uni stream writer before closing a stalled peer.
const RELIABLE_FLOW_QUEUE_CAP: usize = 128;

/// Maximum frames coalesced per `write_all` call on a reliable stream (zero delay).
const RELIABLE_WRITE_COALESCE_MAX: u64 = 64;

/// QUIC application error codes used when closing connections.
pub const CLOSE_CODE_SHUTDOWN: VarInt = VarInt::from_u32(0);
pub const CLOSE_CODE_TX_OVERFLOW: VarInt = VarInt::from_u32(1);
pub const CLOSE_CODE_PROTOCOL_ERROR: VarInt = VarInt::from_u32(2);
pub const CLOSE_CODE_SUPERSEDED: VarInt = VarInt::from_u32(3);

/// Errors returned while constructing sockets, QUIC endpoints, or transport configs.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("crypto configuration error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("failed to bind UDP socket on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },

    #[error("failed to initialize QUIC endpoint: {0}")]
    Endpoint(io::Error),

    #[error("invalid QUIC transport parameter: {0}")]
    InvalidParameter(String),
}

/// Bind a non-blocking UDP socket with explicit `IPV6_V6ONLY = true` on IPv6,
/// plus optional DSCP (`IP_TOS` / `IPV6_TCLASS`) and best-effort `SO_PRIORITY`.
pub fn bind_udp_socket(
    addr: SocketAddr,
    dscp: Option<Dscp>,
    socket_priority: Option<u32>,
) -> Result<StdUdpSocket, TransportError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };

    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|source| TransportError::Bind { addr, source })?;

    if addr.is_ipv6() {
        sock.set_only_v6(true)
            .map_err(|source| TransportError::Bind { addr, source })?;
    }

    sock.set_nonblocking(true)
        .map_err(|source| TransportError::Bind { addr, source })?;

    if let Some(dscp) = dscp {
        let tos = u32::from(dscp.to_tos_byte());
        let res = match addr {
            SocketAddr::V4(_) => sock.set_tos_v4(tos),
            SocketAddr::V6(_) => sock.set_tclass_v6(tos),
        };
        if let Err(err) = res {
            tracing::warn!(
                %addr,
                dscp = dscp.raw(),
                error = %err,
                "failed to set DSCP socket option; continuing"
            );
        }
    }

    if let Some(prio) = socket_priority
        && let Err(err) = sock.set_priority(prio)
    {
        tracing::warn!(
            %addr,
            socket_priority = prio,
            error = %err,
            "failed to set SO_PRIORITY (values >= 7 require CAP_NET_ADMIN); continuing"
        );
    }

    sock.bind(&addr.into())
        .map_err(|source| TransportError::Bind { addr, source })?;

    Ok(sock.into())
}

/// Create a `quinn::Endpoint` backed by [`bind_udp_socket`].
pub fn make_quinn_endpoint(
    addr: SocketAddr,
    server_config: Option<ServerConfig>,
    dscp: Option<Dscp>,
    socket_priority: Option<u32>,
) -> Result<Endpoint, TransportError> {
    let udp = bind_udp_socket(addr, dscp, socket_priority)?;
    Endpoint::new(
        EndpointConfig::default(),
        server_config,
        udp,
        Arc::new(TokioRuntime),
    )
    .map_err(TransportError::Endpoint)
}

/// Build real-time tuned `quinn::TransportConfig` from `[interface]`.
pub fn build_transport_config(
    iface: &InterfaceConfig,
) -> Result<Arc<TransportConfig>, TransportError> {
    let mut transport = TransportConfig::default();

    let idle = IdleTimeout::try_from(Duration::from_millis(iface.idle_timeout_ms))
        .map_err(|e| TransportError::InvalidParameter(format!("idle_timeout_ms: {e}")))?;
    transport.max_idle_timeout(Some(idle));

    if iface.keep_alive_ms > 0 {
        transport.keep_alive_interval(Some(Duration::from_millis(iface.keep_alive_ms)));
    }

    let mut ack_freq = AckFrequencyConfig::default();
    ack_freq.max_ack_delay(Some(Duration::from_millis(iface.max_ack_delay_ms)));
    transport.ack_frequency_config(Some(ack_freq));

    match iface.congestion_control {
        CongestionControl::Bbr => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        CongestionControl::NewReno => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        CongestionControl::Cubic => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
    }

    transport.datagram_send_buffer_size(DATAGRAM_BUFFER_BYTES);
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_BYTES));

    let max_uni =
        u32::try_from(iface.max_flows.min(usize::from(u16::MAX))).unwrap_or(u32::from(u16::MAX));
    transport.max_concurrent_uni_streams(VarInt::from_u32(max_uni));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));

    Ok(Arc::new(transport))
}

/// Build a full `quinn::ServerConfig` (RFC 7250 mutual auth + real-time transport tuning).
pub fn build_server_endpoint_config(cfg: &Config) -> Result<ServerConfig, TransportError> {
    let allowed: Vec<_> = cfg.peers.iter().map(|p| p.public_key).collect();
    let mut server_cfg = build_quinn_server_config(&cfg.interface.private_key, &allowed)?;
    server_cfg.transport_config(build_transport_config(&cfg.interface)?);
    Ok(server_cfg)
}

/// Build a full `quinn::ClientConfig` (RFC 7250 pinned server key + real-time transport tuning).
pub fn build_client_endpoint_config(cfg: &Config) -> Result<ClientConfig, TransportError> {
    let server_key = cfg.peers[0].public_key;
    let mut client_cfg = build_quinn_client_config(&cfg.interface.private_key, &server_key)?;
    client_cfg.transport_config(build_transport_config(&cfg.interface)?);
    Ok(client_cfg)
}

/// Shared atomic telemetry counters for a running server or client bridge.
#[derive(Debug, Default)]
pub struct BridgeStats {
    pub can_tx: CanTxCounters,
    pub can_rx_frames: AtomicU64,
    pub can_rx_offline_drops: AtomicU64,

    pub quic_tx_reliable_frames: AtomicU64,
    pub quic_tx_unreliable_frames: AtomicU64,
    pub quic_tx_datagrams: AtomicU64,
    pub quic_tx_datagram_drops: AtomicU64,
    pub quic_tx_expired_drops: AtomicU64,
    pub quic_tx_unreliable_queue_drops: AtomicU64,
    pub quic_tx_reliable_overflows: AtomicU64,
    pub quic_tx_flow_full_drops: AtomicU64,

    pub quic_rx_reliable_frames: AtomicU64,
    pub quic_rx_unreliable_frames: AtomicU64,
    pub quic_rx_datagrams: AtomicU64,
    pub quic_rx_stale_drops: AtomicU64,
    pub quic_rx_flow_full_drops: AtomicU64,
    pub quic_rx_malformed: AtomicU64,
}

/// Point-in-time snapshot of [`BridgeStats`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeStatsSnapshot {
    pub can_rx_frames: u64,
    pub can_rx_offline_drops: u64,
    pub can_tx_frames: u64,
    pub can_tx_enobufs_retries: u64,
    pub can_tx_expired_drops: u64,
    pub quic_tx_reliable_frames: u64,
    pub quic_tx_unreliable_frames: u64,
    pub quic_tx_datagrams: u64,
    pub quic_tx_datagram_drops: u64,
    pub quic_tx_expired_drops: u64,
    pub quic_tx_unreliable_queue_drops: u64,
    pub quic_tx_reliable_overflows: u64,
    pub quic_tx_flow_full_drops: u64,
    pub quic_rx_reliable_frames: u64,
    pub quic_rx_unreliable_frames: u64,
    pub quic_rx_datagrams: u64,
    pub quic_rx_stale_drops: u64,
    pub quic_rx_flow_full_drops: u64,
    pub quic_rx_malformed: u64,
}

impl BridgeStats {
    pub fn snapshot(&self) -> BridgeStatsSnapshot {
        BridgeStatsSnapshot {
            can_rx_frames: self.can_rx_frames.load(Ordering::Relaxed),
            can_rx_offline_drops: self.can_rx_offline_drops.load(Ordering::Relaxed),
            can_tx_frames: self.can_tx.tx_frames.load(Ordering::Relaxed),
            can_tx_enobufs_retries: self.can_tx.enobufs_retries.load(Ordering::Relaxed),
            can_tx_expired_drops: self.can_tx.expired_drops.load(Ordering::Relaxed),
            quic_tx_reliable_frames: self.quic_tx_reliable_frames.load(Ordering::Relaxed),
            quic_tx_unreliable_frames: self.quic_tx_unreliable_frames.load(Ordering::Relaxed),
            quic_tx_datagrams: self.quic_tx_datagrams.load(Ordering::Relaxed),
            quic_tx_datagram_drops: self.quic_tx_datagram_drops.load(Ordering::Relaxed),
            quic_tx_expired_drops: self.quic_tx_expired_drops.load(Ordering::Relaxed),
            quic_tx_unreliable_queue_drops: self
                .quic_tx_unreliable_queue_drops
                .load(Ordering::Relaxed),
            quic_tx_reliable_overflows: self.quic_tx_reliable_overflows.load(Ordering::Relaxed),
            quic_tx_flow_full_drops: self.quic_tx_flow_full_drops.load(Ordering::Relaxed),
            quic_rx_reliable_frames: self.quic_rx_reliable_frames.load(Ordering::Relaxed),
            quic_rx_unreliable_frames: self.quic_rx_unreliable_frames.load(Ordering::Relaxed),
            quic_rx_datagrams: self.quic_rx_datagrams.load(Ordering::Relaxed),
            quic_rx_stale_drops: self.quic_rx_stale_drops.load(Ordering::Relaxed),
            quic_rx_flow_full_drops: self.quic_rx_flow_full_drops.load(Ordering::Relaxed),
            quic_rx_malformed: self.quic_rx_malformed.load(Ordering::Relaxed),
        }
    }
}

impl fmt::Display for BridgeStatsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "can_rx={} can_tx={} enobufs_retries={} can_tx_expired={} offline_drops={} \
             quic_tx_rel={} quic_tx_unrel={} quic_tx_dgrams={} quic_tx_drops(dgram={},exp={},qfull={},rel_ovf={},flow_full={}) \
             quic_rx_rel={} quic_rx_unrel={} quic_rx_dgrams={} quic_rx_drops(stale={},flow_full={},malformed={})",
            self.can_rx_frames,
            self.can_tx_frames,
            self.can_tx_enobufs_retries,
            self.can_tx_expired_drops,
            self.can_rx_offline_drops,
            self.quic_tx_reliable_frames,
            self.quic_tx_unreliable_frames,
            self.quic_tx_datagrams,
            self.quic_tx_datagram_drops,
            self.quic_tx_expired_drops,
            self.quic_tx_unreliable_queue_drops,
            self.quic_tx_reliable_overflows,
            self.quic_tx_flow_full_drops,
            self.quic_rx_reliable_frames,
            self.quic_rx_unreliable_frames,
            self.quic_rx_datagrams,
            self.quic_rx_stale_drops,
            self.quic_rx_flow_full_drops,
            self.quic_rx_malformed,
        )
    }
}

/// Frame received from a remote QUIC peer and accepted by receiver policy.
#[derive(Copy, Clone, Debug)]
pub struct IncomingFrame {
    pub frame: RawCanFrame,
    pub reliable: bool,
    pub deadline: Option<Instant>,
}

/// Sink that consumes frames received from a QUIC peer connection.
pub trait IncomingFrameSink: Send + Sync + 'static {
    fn deliver(&self, item: IncomingFrame) -> impl Future<Output = ()> + Send;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    rule_index: Option<usize>,
    group_key: u32,
}

struct FlowEntry {
    flow_id: u16,
    next_seq: u32,
}

/// Connection-scoped sender flow allocator assigning `(flow_id, seq)` per `(rule, group_key)`.
struct FlowRouter {
    max_flows: usize,
    next_flow_id: u16,
    flows: HashMap<FlowKey, FlowEntry>,
}

impl FlowRouter {
    fn new(max_flows: usize) -> Self {
        Self {
            max_flows: max_flows.min(usize::from(u16::MAX)),
            next_flow_id: 0,
            flows: HashMap::new(),
        }
    }

    fn allocate(&mut self, rule_index: Option<usize>, group_key: u32) -> Option<(u16, u32)> {
        let key = FlowKey {
            rule_index,
            group_key,
        };
        if let Some(entry) = self.flows.get_mut(&key) {
            let seq = entry.next_seq;
            entry.next_seq = entry.next_seq.wrapping_add(1);
            return Some((entry.flow_id, seq));
        }

        if self.flows.len() >= self.max_flows {
            return None;
        }

        let flow_id = self.next_flow_id;
        self.next_flow_id = self.next_flow_id.wrapping_add(1);
        self.flows.insert(
            key,
            FlowEntry {
                flow_id,
                next_seq: 1,
            },
        );
        Some((flow_id, 0))
    }
}

#[derive(Copy, Clone, Debug)]
struct QueuedUnreliable {
    frame: RawCanFrame,
    received_at: Instant,
    rule_index: Option<usize>,
    group_key: u32,
    max_age: Option<Duration>,
}

#[derive(Copy, Clone, Debug)]
struct QueuedReliable {
    frame: RawCanFrame,
    rule_index: Option<usize>,
    group_key: u32,
    priority: i32,
}

/// Bounded drop-oldest ring buffer for unreliable outbound frames.
struct UnreliableRing {
    cap: usize,
    queue: Mutex<VecDeque<QueuedUnreliable>>,
    notify: Notify,
}

impl UnreliableRing {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            queue: Mutex::new(VecDeque::with_capacity(cap.max(1))),
            notify: Notify::new(),
        }
    }

    /// Push a frame, dropping the oldest entry when full. Returns `true` if an old frame was dropped.
    fn push(&self, item: QueuedUnreliable) -> bool {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = if q.len() >= self.cap {
            q.pop_front();
            true
        } else {
            false
        };
        q.push_back(item);
        drop(q);
        self.notify.notify_one();
        dropped
    }

    /// Wait until at least one item is available, then drain all currently queued items at once.
    async fn drain_into(&self, out: &mut Vec<QueuedUnreliable>) {
        out.clear();
        loop {
            let notified = self.notify.notified();
            {
                let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                if !q.is_empty() {
                    out.extend(q.drain(..));
                    return;
                }
            }
            notified.await;
        }
    }
}

/// Non-blocking handle for enqueuing outbound CAN frames onto an active QUIC peer connection.
#[derive(Clone)]
pub struct PeerHandle {
    conn: Connection,
    config: Arc<Config>,
    peer_default: MatchedRule<'static>,
    stats: Arc<BridgeStats>,
    unreliable: Arc<UnreliableRing>,
    reliable_tx: mpsc::Sender<QueuedReliable>,
}

impl PeerHandle {
    /// Non-blockingly enqueue a local CAN frame for transmission to this peer.
    ///
    /// - `unreliable` rules drop oldest on overflow so the caller never stalls.
    /// - `reliable` rules close the stalled peer connection cleanly on overflow rather
    ///   than blocking the CAN bus reader or building unbounded latency.
    pub fn enqueue(&self, stamped: StampedFrame) {
        let frame = stamped.frame;
        let matched =
            self.config
                .match_rule_or(self.peer_default, frame.is_extended(), frame.can_id);
        let group_key = matched.group_mask.map_or(0, |mask| frame.can_id & mask);

        match matched.send_mode {
            SendMode::Unreliable => {
                let item = QueuedUnreliable {
                    frame,
                    received_at: stamped.received_at,
                    rule_index: matched.index,
                    group_key,
                    max_age: matched.max_age_ms.map(Duration::from_millis),
                };
                if self.unreliable.push(item) {
                    self.stats
                        .quic_tx_unreliable_queue_drops
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            SendMode::Reliable => {
                let item = QueuedReliable {
                    frame,
                    rule_index: matched.index,
                    group_key,
                    priority: matched.priority,
                };
                if let Err(mpsc::error::TrySendError::Full(_)) = self.reliable_tx.try_send(item) {
                    self.stats
                        .quic_tx_reliable_overflows
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        remote = %self.conn.remote_address(),
                        "reliable TX queue overflow; closing stalled peer connection"
                    );
                    self.conn
                        .close(CLOSE_CODE_TX_OVERFLOW, b"reliable tx queue overflow");
                }
            }
        }
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn rtt(&self) -> Duration {
        self.conn.rtt()
    }

    pub fn close(&self, code: VarInt, reason: &[u8]) {
        self.conn.close(code, reason);
    }
}

/// Pair a [`PeerHandle`] with its runner future for a single established QUIC connection.
pub fn create_peer_session<S: IncomingFrameSink>(
    conn: Connection,
    config: Arc<Config>,
    peer: &PeerConfig,
    stats: Arc<BridgeStats>,
    sink: Arc<S>,
    shutdown: watch::Receiver<bool>,
) -> (PeerHandle, impl Future<Output = ()> + Send + use<S>) {
    let peer_default = peer.default_rule();
    let unreliable = Arc::new(UnreliableRing::new(UNRELIABLE_TX_QUEUE_CAP));
    let (reliable_tx, reliable_rx) = mpsc::channel(RELIABLE_TX_INGRESS_CAP);

    let handle = PeerHandle {
        conn: conn.clone(),
        config: Arc::clone(&config),
        peer_default,
        stats: Arc::clone(&stats),
        unreliable: Arc::clone(&unreliable),
        reliable_tx,
    };

    let runner = run_peer_connection(
        conn,
        config,
        peer_default,
        stats,
        sink,
        unreliable,
        reliable_rx,
        shutdown,
    );

    (handle, runner)
}

#[allow(clippy::too_many_arguments)]
async fn run_peer_connection<S: IncomingFrameSink>(
    conn: Connection,
    config: Arc<Config>,
    peer_default: MatchedRule<'static>,
    stats: Arc<BridgeStats>,
    sink: Arc<S>,
    unreliable: Arc<UnreliableRing>,
    reliable_rx: mpsc::Receiver<QueuedReliable>,
    mut shutdown: watch::Receiver<bool>,
) {
    let router = Arc::new(Mutex::new(FlowRouter::new(config.interface.max_flows)));
    let tracker = Arc::new(Mutex::new(FlowTracker::new(config.interface.max_flows)));

    let mut tasks = JoinSet::new();

    // Unreliable datagram TX loop
    tasks.spawn(run_unreliable_tx(
        conn.clone(),
        Arc::clone(&router),
        Arc::clone(&stats),
        unreliable,
    ));

    // Reliable per-flow uni stream TX dispatcher
    tasks.spawn(run_reliable_tx(
        conn.clone(),
        Arc::clone(&router),
        Arc::clone(&stats),
        reliable_rx,
    ));

    // Unreliable datagram RX loop
    tasks.spawn(run_datagram_rx(
        conn.clone(),
        Arc::clone(&config),
        peer_default,
        Arc::clone(&tracker),
        Arc::clone(&stats),
        Arc::clone(&sink),
    ));

    // Reliable uni stream RX accept loop
    tasks.spawn(run_stream_accept_rx(
        conn.clone(),
        Arc::clone(&config),
        peer_default,
        Arc::clone(&tracker),
        Arc::clone(&stats),
        sink,
    ));

    let closed_fut = conn.closed();
    tokio::pin!(closed_fut);

    tokio::select! {
        reason = &mut closed_fut => {
            tracing::debug!(remote = %conn.remote_address(), %reason, "QUIC connection closed");
        }
        () = wait_for_shutdown(&mut shutdown) => {
            conn.close(CLOSE_CODE_SHUTDOWN, b"shutdown");
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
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

async fn run_unreliable_tx(
    conn: Connection,
    router: Arc<Mutex<FlowRouter>>,
    stats: Arc<BridgeStats>,
    ring: Arc<UnreliableRing>,
) {
    let mut batch = Vec::with_capacity(64);
    loop {
        ring.drain_into(&mut batch).await;
        let Some(max_dgram) = conn.max_datagram_size() else {
            stats.quic_tx_datagram_drops.fetch_add(
                u64::try_from(batch.len()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            tracing::warn!(
                remote = %conn.remote_address(),
                "peer does not advertise QUIC datagram support; dropping unreliable frames"
            );
            continue;
        };

        let mut batcher = DatagramBatcher::new(max_dgram);
        let mut frames_in_dgram = 0u64;

        for item in batch.drain(..) {
            if let Some(max_age) = item.max_age
                && item.received_at.elapsed() > max_age
            {
                stats.quic_tx_expired_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let alloc = {
                let mut r = router.lock().unwrap_or_else(PoisonError::into_inner);
                r.allocate(item.rule_index, item.group_key)
            };
            let Some((flow_id, seq)) = alloc else {
                stats
                    .quic_tx_flow_full_drops
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };

            let wire = match item.frame.to_wire(flow_id, seq) {
                Ok(w) => w,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to encode unreliable CAN frame");
                    continue;
                }
            };

            match batcher.push(&wire) {
                Ok(Some(flushed)) => {
                    if !send_dgram(&conn, flushed, frames_in_dgram, &stats) {
                        return;
                    }
                    frames_in_dgram = 1;
                }
                Ok(None) => {
                    frames_in_dgram += 1;
                }
                Err(err) => {
                    stats.quic_tx_datagram_drops.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %err, "frame exceeds QUIC max_datagram_size");
                }
            }
        }

        if let Some(flushed) = batcher.finish()
            && !send_dgram(&conn, flushed, frames_in_dgram, &stats)
        {
            return;
        }
    }
}

fn send_dgram(
    conn: &Connection,
    dgram: bytes::Bytes,
    frame_count: u64,
    stats: &BridgeStats,
) -> bool {
    match conn.send_datagram(dgram) {
        Ok(()) => {
            stats.quic_tx_datagrams.fetch_add(1, Ordering::Relaxed);
            stats
                .quic_tx_unreliable_frames
                .fetch_add(frame_count, Ordering::Relaxed);
            true
        }
        Err(SendDatagramError::ConnectionLost(_)) => false,
        Err(err) => {
            stats
                .quic_tx_datagram_drops
                .fetch_add(frame_count, Ordering::Relaxed);
            tracing::debug!(error = %err, "failed to send QUIC datagram");
            true
        }
    }
}

async fn run_reliable_tx(
    conn: Connection,
    router: Arc<Mutex<FlowRouter>>,
    stats: Arc<BridgeStats>,
    mut rx: mpsc::Receiver<QueuedReliable>,
) {
    let mut flow_senders: HashMap<u16, mpsc::Sender<WireFrame>> = HashMap::new();
    let mut writers = JoinSet::new();

    while let Some(item) = rx.recv().await {
        while writers.try_join_next().is_some() {}
        let alloc = {
            let mut r = router.lock().unwrap_or_else(PoisonError::into_inner);
            r.allocate(item.rule_index, item.group_key)
        };
        let Some((flow_id, seq)) = alloc else {
            stats
                .quic_tx_flow_full_drops
                .fetch_add(1, Ordering::Relaxed);
            continue;
        };

        let wire = match item.frame.to_wire(flow_id, seq) {
            Ok(w) => w,
            Err(err) => {
                tracing::warn!(error = %err, "failed to encode reliable CAN frame");
                continue;
            }
        };

        let sender = flow_senders.entry(flow_id).or_insert_with(|| {
            let (tx, flow_rx) = mpsc::channel(RELIABLE_FLOW_QUEUE_CAP);
            writers.spawn(run_reliable_flow_writer(
                conn.clone(),
                flow_id,
                item.priority,
                Arc::clone(&stats),
                flow_rx,
            ));
            tx
        });

        match sender.try_send(wire) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                stats
                    .quic_tx_reliable_overflows
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    remote = %conn.remote_address(),
                    flow_id,
                    "per-flow reliable TX queue overflow; closing stalled peer connection"
                );
                conn.close(CLOSE_CODE_TX_OVERFLOW, b"reliable flow overflow");
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => break,
        }
    }

    drop(flow_senders);
    writers.abort_all();
    while writers.join_next().await.is_some() {}
}

async fn run_reliable_flow_writer(
    conn: Connection,
    flow_id: u16,
    priority: i32,
    stats: Arc<BridgeStats>,
    mut rx: mpsc::Receiver<WireFrame>,
) {
    let mut stream = match conn.open_uni().await {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(
                remote = %conn.remote_address(),
                flow_id,
                error = %err,
                "failed to open reliable uni stream"
            );
            return;
        }
    };

    if let Err(err) = stream.set_priority(priority) {
        tracing::debug!(flow_id, priority, error = %err, "failed to set stream priority");
    }

    let mut buf = BytesMut::with_capacity(256);
    while let Some(first) = rx.recv().await {
        buf.clear();
        first.encode_into(&mut buf);
        let mut count = 1u64;

        while count < RELIABLE_WRITE_COALESCE_MAX {
            match rx.try_recv() {
                Ok(frame) => {
                    frame.encode_into(&mut buf);
                    count += 1;
                }
                Err(_) => break,
            }
        }

        if let Err(err) = stream.write_all(&buf).await {
            tracing::debug!(
                remote = %conn.remote_address(),
                flow_id,
                error = %err,
                "reliable uni stream write failed"
            );
            return;
        }

        stats
            .quic_tx_reliable_frames
            .fetch_add(count, Ordering::Relaxed);
    }

    let _ = stream.finish();
}

async fn run_datagram_rx<S: IncomingFrameSink>(
    conn: Connection,
    config: Arc<Config>,
    peer_default: MatchedRule<'static>,
    tracker: Arc<Mutex<FlowTracker>>,
    stats: Arc<BridgeStats>,
    sink: Arc<S>,
) {
    loop {
        let Ok(dgram) = conn.read_datagram().await else {
            return;
        };
        stats.quic_rx_datagrams.fetch_add(1, Ordering::Relaxed);

        let frames = match unpack_datagram_batch(&dgram) {
            Ok(f) => f,
            Err(err) => {
                stats.quic_rx_malformed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    remote = %conn.remote_address(),
                    error = %err,
                    "malformed QUIC datagram batch; closing peer connection"
                );
                conn.close(CLOSE_CODE_PROTOCOL_ERROR, b"malformed datagram");
                return;
            }
        };

        let now = Instant::now();
        for wire in frames {
            if let Some(incoming) =
                apply_recv_policy(&wire, false, now, &config, peer_default, &tracker, &stats)
            {
                stats
                    .quic_rx_unreliable_frames
                    .fetch_add(1, Ordering::Relaxed);
                sink.deliver(incoming).await;
            }
        }
    }
}

async fn run_stream_accept_rx<S: IncomingFrameSink>(
    conn: Connection,
    config: Arc<Config>,
    peer_default: MatchedRule<'static>,
    tracker: Arc<Mutex<FlowTracker>>,
    stats: Arc<BridgeStats>,
    sink: Arc<S>,
) {
    let mut readers = JoinSet::new();
    loop {
        while readers.try_join_next().is_some() {}
        match conn.accept_uni().await {
            Ok(stream) => {
                readers.spawn(run_stream_reader(
                    conn.clone(),
                    stream,
                    Arc::clone(&config),
                    peer_default,
                    Arc::clone(&tracker),
                    Arc::clone(&stats),
                    Arc::clone(&sink),
                ));
            }
            Err(_) => break,
        }
    }

    readers.abort_all();
    while readers.join_next().await.is_some() {}
}

async fn run_stream_reader<S: IncomingFrameSink>(
    conn: Connection,
    mut stream: RecvStream,
    config: Arc<Config>,
    peer_default: MatchedRule<'static>,
    tracker: Arc<Mutex<FlowTracker>>,
    stats: Arc<BridgeStats>,
    sink: Arc<S>,
) {
    let mut hdr_buf = [0u8; HEADER_LEN];
    let mut payload_buf = [0u8; MAX_FD_DATA_LEN];

    loop {
        match stream.read_exact(&mut hdr_buf).await {
            Ok(()) => {}
            Err(ReadExactError::FinishedEarly(0)) => return,
            Err(ReadExactError::FinishedEarly(n)) => {
                stats.quic_rx_malformed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    remote = %conn.remote_address(),
                    bytes = n,
                    "truncated frame header on uni stream; closing peer connection"
                );
                conn.close(CLOSE_CODE_PROTOCOL_ERROR, b"truncated stream header");
                return;
            }
            Err(_) => return,
        }

        let Ok(header) = FrameHeader::read_from_bytes(&hdr_buf) else {
            stats.quic_rx_malformed.fetch_add(1, Ordering::Relaxed);
            conn.close(CLOSE_CODE_PROTOCOL_ERROR, b"invalid stream header");
            return;
        };

        let flags = match header.validate() {
            Ok(f) => f,
            Err(err) => {
                stats.quic_rx_malformed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    remote = %conn.remote_address(),
                    error = %err,
                    "invalid wire header on uni stream; closing peer connection"
                );
                conn.close(CLOSE_CODE_PROTOCOL_ERROR, b"invalid frame header");
                return;
            }
        };

        let payload_len = header.payload_len();
        if payload_len > 0 {
            match stream.read_exact(&mut payload_buf[..payload_len]).await {
                Ok(()) => {}
                Err(ReadExactError::FinishedEarly(_)) => {
                    stats.quic_rx_malformed.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        remote = %conn.remote_address(),
                        "truncated frame payload on uni stream; closing peer connection"
                    );
                    conn.close(CLOSE_CODE_PROTOCOL_ERROR, b"truncated stream payload");
                    return;
                }
                Err(_) => return,
            }
        }

        let Ok(wire) = WireFrame::new(
            header.can_id(),
            header.seq(),
            header.flow_id(),
            flags,
            &payload_buf[..payload_len],
        ) else {
            stats.quic_rx_malformed.fetch_add(1, Ordering::Relaxed);
            conn.close(CLOSE_CODE_PROTOCOL_ERROR, b"invalid wire frame");
            return;
        };

        let now = Instant::now();
        if let Some(incoming) =
            apply_recv_policy(&wire, true, now, &config, peer_default, &tracker, &stats)
        {
            stats
                .quic_rx_reliable_frames
                .fetch_add(1, Ordering::Relaxed);
            sink.deliver(incoming).await;
        }
    }
}

fn apply_recv_policy(
    wire: &WireFrame,
    reliable: bool,
    now: Instant,
    config: &Config,
    peer_default: MatchedRule<'static>,
    tracker: &Mutex<FlowTracker>,
    stats: &BridgeStats,
) -> Option<IncomingFrame> {
    let raw = RawCanFrame::from_wire(wire).ok()?;
    let matched = config.match_rule_or(peer_default, raw.is_extended(), raw.can_id);

    if matched.recv_policy == RecvPolicy::DropOld {
        let decision = {
            let mut t = tracker.lock().unwrap_or_else(PoisonError::into_inner);
            t.check_and_update(wire.header.flow_id(), wire.header.seq())
        };
        match decision {
            FlowDecision::Accept => {}
            FlowDecision::DropStale => {
                stats.quic_rx_stale_drops.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            FlowDecision::DropTableFull => {
                stats
                    .quic_rx_flow_full_drops
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }
    }

    let deadline = if reliable {
        None
    } else {
        matched.max_age_ms.map(|ms| now + Duration::from_millis(ms))
    };

    Some(IncomingFrame {
        frame: raw,
        reliable,
        deadline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_router_assigns_monotonic_seqs_and_enforces_cap() {
        let mut router = FlowRouter::new(2);
        assert_eq!(router.allocate(Some(0), 0), Some((0, 0)));
        assert_eq!(router.allocate(Some(0), 0), Some((0, 1)));
        assert_eq!(router.allocate(Some(1), 0x100), Some((1, 0)));
        // Third distinct flow exceeds cap of 2
        assert_eq!(router.allocate(Some(1), 0x102), None);
        // Existing flows continue working
        assert_eq!(router.allocate(Some(1), 0x100), Some((1, 1)));
    }

    #[test]
    fn bind_udp_socket_sets_ipv6_v6only() {
        let v6_addr: SocketAddr = "[::1]:0".parse().unwrap();
        let udp = bind_udp_socket(v6_addr, Some(Dscp::parse("EF").unwrap()), None).unwrap();
        let sock = Socket::from(udp);
        assert!(sock.only_v6().unwrap());
    }
}
