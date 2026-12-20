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
use tokio::task::JoinSet;

use crate::can::{CanBus, CanError, SocketCanBus, prepare_interface};
use crate::config::{Config, EndpointAddr, Mode};
use crate::transport::{
    BridgeStats, CLOSE_CODE_SHUTDOWN, IncomingFrame, IncomingFrameSink, PeerHandle, TransportError,
    build_client_endpoint_config, create_peer_session, make_quinn_endpoint, run_can_tx_loop,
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

/// RFC 8305 Happy Eyeballs connection attempt stagger delay between addresses.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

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
        Duration::from_millis(config.interface.idle_timeout_ms.get()).max(Duration::from_secs(2));
    let mut backoff = RECONNECT_BACKOFF.build();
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
        let need_stop = tokio::select! {
            () = &mut runner => false,
            _ = shutdown.wait_for(|&stop| stop) => true,
            Some(err) = bus_err_rx.recv() => {
                fatal_err = Some(ClientError::Can(err));
                true
            }
        };
        if need_stop {
            let _ = session_stop_tx.send(true);
            runner.await;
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

struct CloseOnDrop(Option<Endpoint>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(ep) = self.0.take() {
            ep.close(CLOSE_CODE_SHUTDOWN, b"cancelled");
        }
    }
}

/// Interleave IPv6 and IPv4 addresses (IPv6 first, deduplicated) per RFC 8305 §4.
fn interleave_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let (mut v6, mut v4) = (Vec::new(), Vec::new());
    for addr in addrs {
        let list = if addr.is_ipv6() { &mut v6 } else { &mut v4 };
        if !list.contains(&addr) {
            list.push(addr);
        }
    }
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    for i in 0..v6.len().max(v4.len()) {
        out.extend(v6.get(i).copied());
        out.extend(v4.get(i).copied());
    }
    out
}

async fn attempt_connect(
    endpoint_addr: &EndpointAddr,
    client_cfg: &ClientConfig,
    config: &Arc<Config>,
    connect_timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> ConnectAttempt {
    let resolved = tokio::select! {
        _ = shutdown.wait_for(|&stop| stop) => return ConnectAttempt::Shutdown,
        res = tokio::time::timeout(connect_timeout, resolve_endpoint(endpoint_addr)) => res,
    };

    let candidates = match resolved {
        Ok(Ok(addrs)) if !addrs.is_empty() => interleave_addrs(addrs),
        Ok(Ok(_)) => {
            tracing::warn!(endpoint = %endpoint_addr, "endpoint resolved to no addresses");
            return ConnectAttempt::Retry;
        }
        Ok(Err(err)) => {
            tracing::warn!(endpoint = %endpoint_addr, error = %err, "failed to resolve endpoint");
            return ConnectAttempt::Retry;
        }
        Err(_) => {
            tracing::warn!(endpoint = %endpoint_addr, "endpoint resolution timed out");
            return ConnectAttempt::Retry;
        }
    };

    tracing::info!(
        endpoint = %endpoint_addr,
        candidates = candidates.len(),
        interface = %config.interface.interface,
        "connecting to server"
    );

    connect_happy_eyeballs(
        candidates,
        client_cfg,
        config,
        connect_timeout,
        HAPPY_EYEBALLS_DELAY,
        shutdown,
    )
    .await
}

async fn connect_happy_eyeballs(
    candidates: Vec<SocketAddr>,
    client_cfg: &ClientConfig,
    config: &Arc<Config>,
    connect_timeout: Duration,
    stagger: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> ConnectAttempt {
    let deadline = tokio::time::Instant::now() + connect_timeout;
    let mut remaining = candidates.into_iter();
    let mut in_flight = JoinSet::new();
    let mut next_launch = Some(tokio::time::Instant::now());

    let outcome = loop {
        tokio::select! {
            _ = shutdown.wait_for(|&stop| stop) => break ConnectAttempt::Shutdown,
            () = tokio::time::sleep_until(deadline) => {
                tracing::warn!("QUIC connect timed out");
                break ConnectAttempt::Retry;
            }
            () = tokio::time::sleep_until(next_launch.unwrap_or(deadline)), if next_launch.is_some() => {}
            Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                if let Ok(Some((endpoint, conn, target))) = res {
                    break ConnectAttempt::Connected { endpoint, conn, target };
                }
            }
        }
        if let Some(addr) = remaining.next() {
            in_flight.spawn(connect_single(addr, client_cfg.clone(), Arc::clone(config)));
            next_launch = (remaining.len() > 0).then(|| tokio::time::Instant::now() + stagger);
        } else {
            next_launch = None;
            if in_flight.is_empty() {
                break ConnectAttempt::Retry;
            }
        }
    };

    in_flight.abort_all();
    while in_flight.join_next().await.is_some() {}
    outcome
}

async fn connect_single(
    target: SocketAddr,
    client_cfg: ClientConfig,
    config: Arc<Config>,
) -> Option<(Endpoint, Connection, SocketAddr)> {
    let bind = SocketAddr::new(
        if target.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        },
        0,
    );
    let mut guard = CloseOnDrop(Some(
        make_quinn_endpoint(
            bind,
            None,
            config.interface.dscp,
            config.interface.socket_priority,
        )
        .inspect_err(|err| tracing::warn!(%target, error = %err, "failed to bind UDP socket"))
        .ok()?,
    ));
    let connecting = guard
        .0
        .as_ref()?
        .connect_with(client_cfg, target, QUIC_SERVER_NAME)
        .inspect_err(|err| {
            tracing::warn!(remote = %target, error = %err, "failed to initiate QUIC connect");
        })
        .ok()?;
    let conn = connecting
        .await
        .inspect_err(|err| tracing::warn!(remote = %target, error = %err, "QUIC handshake failed"))
        .ok()?;
    Some((guard.0.take()?, conn, target))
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

async fn sleep_or_shutdown(duration: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    let stopped = tokio::select! {
        _ = shutdown.wait_for(|&stop| stop) => true,
        () = tokio::time::sleep(duration) => false,
    };
    stopped || *shutdown.borrow()
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;

    use crate::crypto::PrivateKey;
    use crate::transport::build_server_endpoint_config;

    use super::*;

    #[test]
    fn interleave_addrs_prefers_v6_and_deduplicates() {
        let v4_a: SocketAddr = "192.0.2.1:51821".parse().unwrap();
        let v4_b: SocketAddr = "192.0.2.2:51821".parse().unwrap();
        let v6_a: SocketAddr = "[2001:db8::1]:51821".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8::2]:51821".parse().unwrap();

        assert_eq!(
            interleave_addrs([v4_a, v6_a, v6_b, v4_a, v4_b, v6_a]),
            vec![v6_a, v4_a, v6_b, v4_b]
        );
        assert_eq!(interleave_addrs([v4_a, v4_b]), vec![v4_a, v4_b]);
        assert_eq!(interleave_addrs([v6_a]), vec![v6_a]);
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_past_blackholed_first_candidate() {
        let server_sk = PrivateKey::generate().unwrap();
        let client_sk = PrivateKey::generate().unwrap();

        // Blackhole UDP socket that accepts packets and never responds
        let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();

        // Live QUIC server on a second loopback address
        let server_cfg = Config::parse_str(&format!(
            r#"
[interface]
mode = "server"
interface = "can0"
listen_addrs = ["127.0.0.1"]
listen_port = 0
private_key = "{}"

[[peer]]
public_key = "{}"
"#,
            server_sk.to_base64().as_str(),
            client_sk.public_key().to_base64(),
        ))
        .unwrap();
        let srv_ep = make_quinn_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            Some(build_server_endpoint_config(&server_cfg).unwrap()),
            None,
            None,
        )
        .unwrap();
        let live_addr = srv_ep.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let conn = srv_ep.accept().await.unwrap().await.unwrap();
            (srv_ep, conn)
        });

        let client_cfg = Arc::new(
            Config::parse_str(&format!(
                r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"

[[peer]]
public_key = "{}"
endpoint = "{live_addr}"
"#,
                client_sk.to_base64().as_str(),
                server_sk.public_key().to_base64(),
            ))
            .unwrap(),
        );
        let quic_client_cfg = build_client_endpoint_config(&client_cfg).unwrap();
        let (_stop_tx, mut stop_rx) = watch::channel(false);

        let started = Instant::now();
        let attempt = connect_happy_eyeballs(
            vec![blackhole_addr, live_addr],
            &quic_client_cfg,
            &client_cfg,
            Duration::from_secs(5),
            Duration::from_millis(100),
            &mut stop_rx,
        )
        .await;
        let elapsed = started.elapsed();

        let ConnectAttempt::Connected {
            endpoint,
            conn,
            target,
        } = attempt
        else {
            panic!("expected Happy Eyeballs to connect to live_addr");
        };
        assert_eq!(target, live_addr);
        assert!(
            elapsed < Duration::from_secs(2),
            "Happy Eyeballs waited too long ({elapsed:?}) instead of staggering past blackhole"
        );

        let (srv_ep, srv_conn) = accept_task.await.unwrap();
        conn.close(CLOSE_CODE_SHUTDOWN, b"done");
        srv_conn.close(CLOSE_CODE_SHUTDOWN, b"done");
        endpoint.wait_idle().await;
        srv_ep.wait_idle().await;
        drop(blackhole);
    }
}
