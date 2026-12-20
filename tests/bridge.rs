// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use socketcan::{CanFrame, EmbeddedFrame as _, ExtendedId, Id, StandardId};
use tokio::sync::{Mutex, mpsc, watch};

use canwire::can::{
    CanBus, CanError, CanTxCounters, SendOutcome, SocketCanBus, StampedFrame, prepare_interface,
};
use canwire::client::{run_client, run_client_with_bus};
use canwire::config::Config;
use canwire::crypto::{PrivateKey, PublicKey};
use canwire::server::{BoundServer, ServerError};
use canwire::transport::{
    BridgeStats, CLOSE_CODE_PROTOCOL_ERROR, CLOSE_CODE_SUPERSEDED, CLOSE_CODE_TX_OVERFLOW,
    IncomingFrame, IncomingFrameSink, build_client_endpoint_config, build_server_endpoint_config,
    create_peer_session, make_quinn_endpoint,
};
use canwire::wire::{FrameFlags, WireFrame, pack_datagram_batch};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct MemoryCanBus {
    rx: Arc<Mutex<mpsc::Receiver<StampedFrame>>>,
    tx: mpsc::Sender<CanFrame>,
}

struct MemoryCanEndpoint {
    tx_to_bus: mpsc::Sender<StampedFrame>,
    rx_from_bus: mpsc::Receiver<CanFrame>,
}

impl MemoryCanBus {
    fn pair(capacity: usize) -> (Self, MemoryCanEndpoint) {
        let (tx_to_bus, rx) = mpsc::channel(capacity);
        let (tx, rx_from_bus) = mpsc::channel(capacity);
        (
            Self {
                rx: Arc::new(Mutex::new(rx)),
                tx,
            },
            MemoryCanEndpoint {
                tx_to_bus,
                rx_from_bus,
            },
        )
    }
}

impl CanBus for MemoryCanBus {
    async fn recv_batch(
        &self,
        out: &mut Vec<StampedFrame>,
        max_batch: usize,
    ) -> Result<(), CanError> {
        out.clear();
        let cap = max_batch.max(1);
        let mut rx = self.rx.lock().await;
        let first = rx.recv().await.ok_or(CanError::Closed)?;
        out.push(first);
        while out.len() < cap {
            match rx.try_recv() {
                Ok(frame) => out.push(frame),
                Err(_) => break,
            }
        }
        Ok(())
    }

    async fn send_frame(
        &self,
        frame: &CanFrame,
        deadline: Option<Instant>,
        counters: &CanTxCounters,
    ) -> Result<SendOutcome, CanError> {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            counters.expired_drops.fetch_add(1, Ordering::Relaxed);
            return Ok(SendOutcome::Expired);
        }
        if let Some(dl) = deadline {
            let remaining = dl.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, self.tx.send(*frame)).await {
                Ok(Ok(())) => {
                    counters.tx_frames.fetch_add(1, Ordering::Relaxed);
                    Ok(SendOutcome::Sent)
                }
                Ok(Err(_)) => Err(CanError::Closed),
                Err(_) => {
                    counters.expired_drops.fetch_add(1, Ordering::Relaxed);
                    Ok(SendOutcome::Expired)
                }
            }
        } else {
            self.tx.send(*frame).await.map_err(|_| CanError::Closed)?;
            counters.tx_frames.fetch_add(1, Ordering::Relaxed);
            Ok(SendOutcome::Sent)
        }
    }
}

fn make_id(can_id: u32, extended: bool) -> Id {
    if extended {
        Id::Extended(ExtendedId::new(can_id).expect("valid extended CAN ID"))
    } else {
        Id::Standard(
            StandardId::new(u16::try_from(can_id).expect("std ID fits u16"))
                .expect("valid standard CAN ID"),
        )
    }
}

fn data_frame(can_id: u32, extended: bool, payload: &[u8]) -> CanFrame {
    CanFrame::new(make_id(can_id, extended), payload).expect("valid data CAN frame")
}

fn remote_frame(can_id: u32, extended: bool, dlc: usize) -> CanFrame {
    CanFrame::new_remote(make_id(can_id, extended), dlc).expect("valid remote CAN frame")
}

fn make_server_config(
    server_sk: &PrivateKey,
    listen_addrs: &[&str],
    listen_port: u16,
    peers: &[(&str, PublicKey)],
    rules_toml: &str,
) -> Config {
    let addrs_toml: Vec<String> = listen_addrs.iter().map(|a| format!("\"{a}\"")).collect();
    let mut doc = format!(
        r#"
[interface]
mode = "server"
interface = "can0"
listen_addrs = [{}]
listen_port = {}
private_key = "{}"
idle_timeout_ms = 2000
keep_alive_ms = 500
max_ack_delay_ms = 2
"#,
        addrs_toml.join(", "),
        listen_port,
        server_sk.to_base64().as_str(),
    );

    for (name, pk) in peers {
        let _ = write!(
            doc,
            r#"
[[peer]]
name = "{name}"
public_key = "{}"
"#,
            pk.to_base64(),
        );
    }

    doc.push_str(rules_toml);
    Config::parse_str(&doc).expect("valid server config")
}

fn make_client_config(
    client_sk: &PrivateKey,
    server_pk: &PublicKey,
    endpoint: SocketAddr,
    rules_toml: &str,
) -> Config {
    let doc = format!(
        r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"
idle_timeout_ms = 2000
keep_alive_ms = 500
max_ack_delay_ms = 2

[[peer]]
public_key = "{}"
endpoint = "{}"
{}
"#,
        client_sk.to_base64().as_str(),
        server_pk.to_base64(),
        endpoint,
        rules_toml,
    );
    Config::parse_str(&doc).expect("valid client config")
}

async fn recv_frame(ep: &mut MemoryCanEndpoint) -> CanFrame {
    tokio::time::timeout(TEST_TIMEOUT, ep.rx_from_bus.recv())
        .await
        .expect("timed out waiting for bridged CAN frame")
        .expect("CAN endpoint channel closed")
}

#[tokio::test]
async fn memory_can_bus_drains_batch_and_enforces_deadline() {
    let (bus, ep) = MemoryCanBus::pair(4);
    let f1 = data_frame(0x100, false, &[1]);
    let f2 = data_frame(0x101, false, &[2]);
    ep.tx_to_bus.send(StampedFrame::now(f1)).await.unwrap();
    ep.tx_to_bus.send(StampedFrame::now(f2)).await.unwrap();

    let mut batch = Vec::new();
    bus.recv_batch(&mut batch, 8).await.unwrap();
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].frame, f1);
    assert_eq!(batch[1].frame, f2);

    let counters = CanTxCounters::default();
    let expired = bus
        .send_frame(&f1, Some(Instant::now()), &counters)
        .await
        .unwrap();
    assert_eq!(expired, SendOutcome::Expired);
    assert_eq!(counters.expired_drops.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn single_client_bridges_reliable_unreliable_std_ext_and_rtr() {
    let server_sk = PrivateKey::generate().unwrap();
    let client_sk = PrivateKey::generate().unwrap();

    let rules = r#"
[[rule]]
match = "std:*"
send_mode = "reliable"
recv_policy = "pass"
priority = 100

[[rule]]
match = "ext:0x1FFCC000/0x1FFFC000"
send_mode = "unreliable"
recv_policy = "drop-old"
max_age_ms = 200
priority = 10

[[rule]]
match = "*"
send_mode = "reliable"
recv_policy = "pass"
priority = 20
"#;

    let server_cfg = make_server_config(
        &server_sk,
        &["127.0.0.1"],
        0,
        &[("client-a", client_sk.public_key())],
        rules,
    );
    let (server_bus, mut server_ep) = MemoryCanBus::pair(64);
    let server_stats = Arc::new(BridgeStats::default());
    let bound_server =
        BoundServer::bind(server_cfg, server_bus, Arc::clone(&server_stats)).unwrap();
    let server_addr = bound_server.local_addrs()[0];

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(bound_server.run(shutdown_rx.clone()));

    let client_cfg = make_client_config(&client_sk, &server_sk.public_key(), server_addr, rules);
    let (client_bus, mut client_ep) = MemoryCanBus::pair(64);
    let client_stats = Arc::new(BridgeStats::default());
    let client_task = tokio::spawn(run_client_with_bus(
        client_cfg,
        client_bus,
        Arc::clone(&client_stats),
        shutdown_rx.clone(),
    ));

    // Wait for initial handshake by sending a probe frame from client -> server
    let probe = data_frame(0x100, false, &[0xAA, 0xBB]);
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        client_ep
            .tx_to_bus
            .send(StampedFrame::now(probe))
            .await
            .unwrap();
        if let Ok(Some(got)) =
            tokio::time::timeout(Duration::from_millis(100), server_ep.rx_from_bus.recv()).await
        {
            assert_eq!(got, probe);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "client failed to connect in time"
        );
    }

    // Send ordered reliable 11-bit frames, low extended ID (0x100), and RTR from client -> server
    let f_std1 = data_frame(0x3F0, false, &[1, 2, 3, 4]);
    let f_std2 = data_frame(0x3F1, false, &[5, 6, 7, 8]);
    let f_ext_low = data_frame(0x100, true, &[0xDE, 0xAD]);
    let f_rtr = remote_frame(0x200, false, 5);

    for f in [f_std1, f_std2, f_ext_low, f_rtr] {
        client_ep
            .tx_to_bus
            .send(StampedFrame::now(f))
            .await
            .unwrap();
    }

    let mut received = Vec::new();
    for _ in 0..4 {
        received.push(recv_frame(&mut server_ep).await);
    }
    // std:* frames share one reliable flow so f_std1 strictly precedes f_std2
    let idx1 = received.iter().position(|f| f == &f_std1).unwrap();
    let idx2 = received.iter().position(|f| f == &f_std2).unwrap();
    assert!(idx1 < idx2, "reliable flow order violated");
    assert!(received.contains(&f_ext_low));
    assert!(received.contains(&f_rtr));

    // Send unreliable extended telemetry burst from server -> client (zero-delay batched datagram)
    let telem1 = data_frame(0x1FFC_C001, true, &[10, 11]);
    let telem2 = data_frame(0x1FFC_C002, true, &[12, 13]);
    server_ep
        .tx_to_bus
        .send(StampedFrame::now(telem1))
        .await
        .unwrap();
    server_ep
        .tx_to_bus
        .send(StampedFrame::now(telem2))
        .await
        .unwrap();

    assert_eq!(recv_frame(&mut client_ep).await, telem1);
    assert_eq!(recv_frame(&mut client_ep).await, telem2);

    // Verify unreliable datagram path + reliable stream path were both exercised
    let srv_snap = server_stats.snapshot();
    let cli_snap = client_stats.snapshot();
    assert!(srv_snap.quic_tx_datagrams >= 1);
    assert_eq!(srv_snap.quic_tx_unreliable_frames, 2);
    assert_eq!(cli_snap.quic_rx_unreliable_frames, 2);
    assert!(cli_snap.quic_tx_reliable_frames >= 5);
    assert!(srv_snap.quic_rx_reliable_frames >= 5);

    shutdown_tx.send(true).unwrap();
    client_task.await.unwrap().unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn multi_client_ipv4_and_ipv6_fanout_without_self_echo() {
    let server_sk = PrivateKey::generate().unwrap();
    let client_a_sk = PrivateKey::generate().unwrap();
    let client_b_sk = PrivateKey::generate().unwrap();

    let rules = r#"
[[rule]]
match = "*"
send_mode = "reliable"
recv_policy = "pass"
"#;

    let server_cfg = make_server_config(
        &server_sk,
        &["127.0.0.1", "::1"],
        0,
        &[
            ("client-v4", client_a_sk.public_key()),
            ("client-v6", client_b_sk.public_key()),
        ],
        rules,
    );
    let (server_bus, mut server_ep) = MemoryCanBus::pair(64);
    let server_stats = Arc::new(BridgeStats::default());
    let bound_server =
        BoundServer::bind(server_cfg, server_bus, Arc::clone(&server_stats)).unwrap();
    let addrs = bound_server.local_addrs();
    assert_eq!(addrs.len(), 2);
    let v4_addr = addrs.iter().copied().find(SocketAddr::is_ipv4).unwrap();
    let v6_addr = addrs.iter().copied().find(SocketAddr::is_ipv6).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(bound_server.run(shutdown_rx.clone()));

    let (bus_a, mut ep_a) = MemoryCanBus::pair(64);
    let task_a = tokio::spawn(run_client_with_bus(
        make_client_config(&client_a_sk, &server_sk.public_key(), v4_addr, rules),
        bus_a,
        Arc::new(BridgeStats::default()),
        shutdown_rx.clone(),
    ));

    let (bus_b, mut ep_b) = MemoryCanBus::pair(64);
    let task_b = tokio::spawn(run_client_with_bus(
        make_client_config(&client_b_sk, &server_sk.public_key(), v6_addr, rules),
        bus_b,
        Arc::new(BridgeStats::default()),
        shutdown_rx.clone(),
    ));

    // Wait until both clients are connected by probing each one
    let probe_a = data_frame(0x101, false, &[1]);
    let probe_b = data_frame(0x102, false, &[2]);
    let deadline = Instant::now() + TEST_TIMEOUT;
    let mut saw_a = false;
    let mut saw_b = false;
    while !(saw_a && saw_b) {
        if !saw_a {
            ep_a.tx_to_bus
                .send(StampedFrame::now(probe_a))
                .await
                .unwrap();
        }
        if !saw_b {
            ep_b.tx_to_bus
                .send(StampedFrame::now(probe_b))
                .await
                .unwrap();
        }
        if let Ok(Some(f)) =
            tokio::time::timeout(Duration::from_millis(80), server_ep.rx_from_bus.recv()).await
        {
            if f == probe_a {
                saw_a = true;
            } else if f == probe_b {
                saw_b = true;
            }
        }
        assert!(Instant::now() < deadline, "clients failed to connect");
    }
    // Drain any probe fan-out frames from ep_a and ep_b
    tokio::time::sleep(Duration::from_millis(50)).await;
    while ep_a.rx_from_bus.try_recv().is_ok() {}
    while ep_b.rx_from_bus.try_recv().is_ok() {}
    while server_ep.rx_from_bus.try_recv().is_ok() {}

    // 1) Frame from Server CAN bus -> reaches BOTH Client A (IPv4) and Client B (IPv6)
    let from_bus = data_frame(0x300, false, &[0x11, 0x22]);
    server_ep
        .tx_to_bus
        .send(StampedFrame::now(from_bus))
        .await
        .unwrap();
    assert_eq!(recv_frame(&mut ep_a).await, from_bus);
    assert_eq!(recv_frame(&mut ep_b).await, from_bus);

    // 2) Frame from Client A -> reaches Server CAN bus AND Client B, NOT echoed back to Client A
    let from_a = data_frame(0x400, false, &[0x33, 0x44]);
    ep_a.tx_to_bus
        .send(StampedFrame::now(from_a))
        .await
        .unwrap();
    assert_eq!(recv_frame(&mut server_ep).await, from_a);
    assert_eq!(recv_frame(&mut ep_b).await, from_a);
    assert!(
        tokio::time::timeout(Duration::from_millis(120), ep_a.rx_from_bus.recv())
            .await
            .is_err(),
        "server must not echo Client A's frame back to Client A"
    );

    // 3) Frame from Client B (IPv6) -> reaches Server CAN bus AND Client A (IPv4), NOT Client B
    let from_b = data_frame(0x500, true, &[0x55, 0x66]);
    ep_b.tx_to_bus
        .send(StampedFrame::now(from_b))
        .await
        .unwrap();
    assert_eq!(recv_frame(&mut server_ep).await, from_b);
    assert_eq!(recv_frame(&mut ep_a).await, from_b);
    assert!(
        tokio::time::timeout(Duration::from_millis(120), ep_b.rx_from_bus.recv())
            .await
            .is_err(),
        "server must not echo Client B's frame back to Client B"
    );

    shutdown_tx.send(true).unwrap();
    task_a.await.unwrap().unwrap();
    task_b.await.unwrap().unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn client_reconnects_after_server_restart_and_discards_offline_frames() {
    let server_sk = PrivateKey::generate().unwrap();
    let client_sk = PrivateKey::generate().unwrap();

    let rules = r#"
[[rule]]
match = "ext:*"
send_mode = "unreliable"
recv_policy = "drop-old"

[[rule]]
match = "*"
send_mode = "reliable"
recv_policy = "pass"
"#;

    // Start Server #1 on an ephemeral IPv4 port
    let (srv_bus1, mut srv_ep1) = MemoryCanBus::pair(64);
    let bound1 = BoundServer::bind(
        make_server_config(
            &server_sk,
            &["127.0.0.1"],
            0,
            &[("client", client_sk.public_key())],
            rules,
        ),
        srv_bus1,
        Arc::new(BridgeStats::default()),
    )
    .unwrap();
    let server_addr = bound1.local_addrs()[0];

    let (srv1_stop_tx, srv1_stop_rx) = watch::channel(false);
    let srv1_task = tokio::spawn(bound1.run(srv1_stop_rx));

    // Start Client with a persistent MemoryCanBus
    let (cli_bus, cli_ep) = MemoryCanBus::pair(64);
    let cli_stats = Arc::new(BridgeStats::default());
    let (cli_stop_tx, cli_stop_rx) = watch::channel(false);
    let cli_task = tokio::spawn(run_client_with_bus(
        make_client_config(&client_sk, &server_sk.public_key(), server_addr, rules),
        cli_bus,
        Arc::clone(&cli_stats),
        cli_stop_rx,
    ));

    // Exchange frames on connection #1 (advancing unreliable seq > 0)
    let first_ext = data_frame(0x1000, true, &[1]);
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        cli_ep
            .tx_to_bus
            .send(StampedFrame::now(first_ext))
            .await
            .unwrap();
        if let Ok(Some(got)) =
            tokio::time::timeout(Duration::from_millis(80), srv_ep1.rx_from_bus.recv()).await
        {
            assert_eq!(got, first_ext);
            break;
        }
        assert!(Instant::now() < deadline, "initial connect timed out");
    }

    // Stop Server #1 and wait for it to release the UDP port
    srv1_stop_tx.send(true).unwrap();
    srv1_task.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Inject a frame while offline — client must drain and discard it rather than bursting later
    let offline_frame = data_frame(0x777, false, &[0xFF]);
    cli_ep
        .tx_to_bus
        .send(StampedFrame::now(offline_frame))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        cli_stats.can_rx_offline_drops.load(Ordering::Relaxed) >= 1,
        "expected offline frame to be drained and discarded"
    );

    // Start Server #2 on the exact same port; client must reconnect automatically
    let (srv_bus2, mut srv_ep2) = MemoryCanBus::pair(64);
    let bound2 = BoundServer::bind(
        make_server_config(
            &server_sk,
            &["127.0.0.1"],
            server_addr.port(),
            &[("client", client_sk.public_key())],
            rules,
        ),
        srv_bus2,
        Arc::new(BridgeStats::default()),
    )
    .unwrap();
    let (srv2_stop_tx, srv2_stop_rx) = watch::channel(false);
    let srv2_task = tokio::spawn(bound2.run(srv2_stop_rx));

    // Send a new unreliable frame; seq resets to 0 on the new connection and must be accepted!
    let after_reconnect = data_frame(0x1000, true, &[2]);
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        cli_ep
            .tx_to_bus
            .send(StampedFrame::now(after_reconnect))
            .await
            .unwrap();
        if let Ok(Some(got)) =
            tokio::time::timeout(Duration::from_millis(100), srv_ep2.rx_from_bus.recv()).await
        {
            assert_ne!(
                got, offline_frame,
                "stale offline frame leaked after reconnect"
            );
            if got == after_reconnect {
                break;
            }
        }
        assert!(Instant::now() < deadline, "client failed to reconnect");
    }

    cli_stop_tx.send(true).unwrap();
    srv2_stop_tx.send(true).unwrap();
    cli_task.await.unwrap().unwrap();
    srv2_task.await.unwrap().unwrap();
}

struct ChannelSink(mpsc::Sender<IncomingFrame>);

impl IncomingFrameSink for ChannelSink {
    async fn deliver(&self, item: IncomingFrame) {
        let _ = self.0.send(item).await;
    }
}

#[tokio::test]
async fn unreliable_max_age_expiry_and_rfc1982_drop_old() {
    let server_sk = PrivateKey::generate().unwrap();
    let client_sk = PrivateKey::generate().unwrap();

    let rules = r#"
[[rule]]
match = "ext:0x1FFCC000/0x1FFFC000"
send_mode = "unreliable"
recv_policy = "drop-old"
max_age_ms = 20
"#;

    let server_cfg = Arc::new(make_server_config(
        &server_sk,
        &["127.0.0.1"],
        0,
        &[("client", client_sk.public_key())],
        rules,
    ));

    let srv_ep = make_quinn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        Some(build_server_endpoint_config(&server_cfg).unwrap()),
        None,
        None,
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let client_cfg = Arc::new(make_client_config(
        &client_sk,
        &server_sk.public_key(),
        srv_addr,
        rules,
    ));
    let cli_ep = make_quinn_endpoint("127.0.0.1:0".parse().unwrap(), None, None, None).unwrap();
    let cli_quic_cfg = build_client_endpoint_config(&client_cfg).unwrap();

    let accept_task = tokio::spawn(async move { srv_ep.accept().await.unwrap().await.unwrap() });
    let cli_conn = cli_ep
        .connect_with(cli_quic_cfg, srv_addr, "canwire")
        .unwrap()
        .await
        .unwrap();
    let srv_conn = accept_task.await.unwrap();

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_stats = Arc::new(BridgeStats::default());
    let cli_stats = Arc::new(BridgeStats::default());

    let (srv_rx_tx, mut srv_rx_rx) = mpsc::channel(16);
    let (cli_rx_tx, _cli_rx_rx) = mpsc::channel(16);

    let (_srv_handle, srv_runner) = create_peer_session(
        srv_conn,
        Arc::clone(&server_cfg),
        &server_cfg.peers[0],
        Arc::clone(&srv_stats),
        Arc::new(ChannelSink(srv_rx_tx)),
        stop_rx.clone(),
    );
    let (cli_handle, cli_runner) = create_peer_session(
        cli_conn.clone(),
        Arc::clone(&client_cfg),
        &client_cfg.peers[0],
        Arc::clone(&cli_stats),
        Arc::new(ChannelSink(cli_rx_tx)),
        stop_rx,
    );

    let srv_task = tokio::spawn(srv_runner);
    let cli_task = tokio::spawn(cli_runner);

    // 1) Local max_age_ms expiry on sender: old frame dropped before sending, fresh frame delivered
    let stale_frame = data_frame(0x1FFC_C001, true, &[0x01]);
    let fresh_frame = data_frame(0x1FFC_C001, true, &[0x02]);
    let stale_received_at = Instant::now();
    tokio::time::sleep(Duration::from_millis(30)).await;
    cli_handle.enqueue(StampedFrame {
        frame: stale_frame,
        received_at: stale_received_at,
    });
    cli_handle.enqueue(StampedFrame::now(fresh_frame));

    let got = tokio::time::timeout(TEST_TIMEOUT, srv_rx_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.frame, fresh_frame);
    assert_eq!(cli_stats.quic_tx_expired_drops.load(Ordering::Relaxed), 1);

    // 2) Receiver RFC 1982 drop-old: send raw datagrams with seq=10, then stale seq=9, then seq=11
    //    on flow_id=99. Only seq=10 and seq=11 should be delivered.
    let w10 = WireFrame::new(0x1FFC_C002, 10, 99, FrameFlags::EFF, &[10]).unwrap();
    let w9 = WireFrame::new(0x1FFC_C002, 9, 99, FrameFlags::EFF, &[9]).unwrap();
    let w11 = WireFrame::new(0x1FFC_C002, 11, 99, FrameFlags::EFF, &[11]).unwrap();

    for w in [w10, w9, w11] {
        let dgrams = pack_datagram_batch(&[w], 1200).unwrap();
        cli_conn.send_datagram(dgrams[0].clone()).unwrap();
    }

    let r1 = tokio::time::timeout(TEST_TIMEOUT, srv_rx_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let r2 = tokio::time::timeout(TEST_TIMEOUT, srv_rx_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1.frame.data(), &[10]);
    assert_eq!(r2.frame.data(), &[11]);
    assert_eq!(srv_stats.quic_rx_stale_drops.load(Ordering::Relaxed), 1);

    stop_tx.send(true).unwrap();
    cli_task.await.unwrap();
    srv_task.await.unwrap();
}

#[tokio::test]
async fn per_peer_defaults_apply_without_rules() {
    let server_sk = PrivateKey::generate().unwrap();
    let reliable_sk = PrivateKey::generate().unwrap();
    let unreliable_sk = PrivateKey::generate().unwrap();

    // Zero [[rule]] sections: Peer A uses built-in reliable/pass defaults,
    // while Peer B overrides send_mode = "unreliable" per-peer.
    let server_cfg = Config::parse_str(&format!(
        r#"
[interface]
mode = "server"
interface = "can0"
listen_addrs = ["127.0.0.1"]
listen_port = 0
private_key = "{}"

[[peer]]
name = "reliable-peer"
public_key = "{}"

[[peer]]
name = "unreliable-peer"
public_key = "{}"
send_mode = "unreliable"
recv_policy = "drop-old"
"#,
        server_sk.to_base64().as_str(),
        reliable_sk.public_key().to_base64(),
        unreliable_sk.public_key().to_base64(),
    ))
    .unwrap();

    let (srv_bus, srv_ep) = MemoryCanBus::pair(64);
    let srv_stats = Arc::new(BridgeStats::default());
    let bound = BoundServer::bind(server_cfg, srv_bus, Arc::clone(&srv_stats)).unwrap();
    let srv_addr = bound.local_addrs()[0];

    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_task = tokio::spawn(bound.run(stop_rx.clone()));

    let (bus_a, mut ep_a) = MemoryCanBus::pair(64);
    let stats_a = Arc::new(BridgeStats::default());
    let task_a = tokio::spawn(run_client_with_bus(
        make_client_config(&reliable_sk, &server_sk.public_key(), srv_addr, ""),
        bus_a,
        Arc::clone(&stats_a),
        stop_rx.clone(),
    ));

    let (bus_b, mut ep_b) = MemoryCanBus::pair(64);
    let stats_b = Arc::new(BridgeStats::default());
    let task_b = tokio::spawn(run_client_with_bus(
        make_client_config(&unreliable_sk, &server_sk.public_key(), srv_addr, ""),
        bus_b,
        Arc::clone(&stats_b),
        stop_rx.clone(),
    ));

    // Wait until both clients receive a broadcast frame from the server bus
    let frame = data_frame(0x123, false, &[0x42]);
    let deadline = Instant::now() + TEST_TIMEOUT;
    let mut got_a = false;
    let mut got_b = false;
    while !(got_a && got_b) {
        srv_ep
            .tx_to_bus
            .send(StampedFrame::now(frame))
            .await
            .unwrap();
        if !got_a
            && matches!(
                tokio::time::timeout(Duration::from_millis(80), ep_a.rx_from_bus.recv()).await,
                Ok(Some(f)) if f == frame
            )
        {
            got_a = true;
        }
        if !got_b
            && matches!(
                tokio::time::timeout(Duration::from_millis(80), ep_b.rx_from_bus.recv()).await,
                Ok(Some(f)) if f == frame
            )
        {
            got_b = true;
        }
        assert!(Instant::now() < deadline, "clients failed to receive frame");
    }

    // Peer A received via reliable stream; Peer B received via unreliable datagram
    assert!(stats_a.quic_rx_reliable_frames.load(Ordering::Relaxed) >= 1);
    assert_eq!(stats_a.quic_rx_unreliable_frames.load(Ordering::Relaxed), 0);
    assert!(stats_b.quic_rx_unreliable_frames.load(Ordering::Relaxed) >= 1);
    assert_eq!(stats_b.quic_rx_reliable_frames.load(Ordering::Relaxed), 0);

    stop_tx.send(true).unwrap();
    task_a.await.unwrap().unwrap();
    task_b.await.unwrap().unwrap();
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
#[ignore = "requires CAP_NET_ADMIN and vcan kernel module (run inside: unshare -U -r -n -- sh -c 'ip link set lo up && cargo test --test bridge live_vcan -- --ignored')"]
async fn live_vcan_end_to_end_bridging() {
    use socketcan::SocketOptions as _;
    use socketcan::tokio::CanSocket;

    let server_sk = PrivateKey::generate().unwrap();
    let client_sk = PrivateKey::generate().unwrap();

    let rules = r#"
[[rule]]
match = "std:*"
send_mode = "reliable"
recv_policy = "pass"
priority = 100

[[rule]]
match = "ext:0x1FF00000/0x1FFF0000"
send_mode = "unreliable"
recv_policy = "drop-old"
max_age_ms = 200
priority = 10

[[rule]]
match = "*"
send_mode = "reliable"
recv_policy = "pass"
"#;

    // Pre-create server-side vcan via prepare_interface (simulating pre-existing can0),
    // then verify server-mode prepare_interface applies tx_queue_len.
    let precreate_cfg = Config::parse_str(&format!(
        r#"
[interface]
mode = "client"
interface = "vcan_srv"
create_interface = true
private_key = "{}"

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"
"#,
        server_sk.to_base64().as_str(),
        client_sk.public_key().to_base64(),
    ))
    .unwrap();
    prepare_interface(&precreate_cfg.interface)
        .await
        .expect("failed to create vcan_srv (requires CAP_NET_ADMIN + vcan module)");

    let server_cfg = Config::parse_str(&format!(
        r#"
[interface]
mode = "server"
interface = "vcan_srv"
tx_queue_len = 128
listen_addrs = ["127.0.0.1"]
listen_port = 0
private_key = "{}"
idle_timeout_ms = 2000
keep_alive_ms = 500
max_ack_delay_ms = 2

[[peer]]
name = "vcan-client"
public_key = "{}"
{}
"#,
        server_sk.to_base64().as_str(),
        client_sk.public_key().to_base64(),
        rules,
    ))
    .unwrap();

    prepare_interface(&server_cfg.interface).await.unwrap();
    let server_bus = SocketCanBus::open("vcan_srv").unwrap();
    let server_stats = Arc::new(BridgeStats::default());
    let bound_server =
        BoundServer::bind(server_cfg, server_bus, Arc::clone(&server_stats)).unwrap();
    let server_addr = bound_server.local_addrs()[0];

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(bound_server.run(shutdown_rx.clone()));

    // Client runs the real production path including create_interface = true + tx_queue_len = 128
    let client_cfg = Config::parse_str(&format!(
        r#"
[interface]
mode = "client"
interface = "vcan_cli"
create_interface = true
tx_queue_len = 128
private_key = "{}"
idle_timeout_ms = 2000
keep_alive_ms = 500
max_ack_delay_ms = 2

[[peer]]
public_key = "{}"
endpoint = "{}"
{}
"#,
        client_sk.to_base64().as_str(),
        server_sk.public_key().to_base64(),
        server_addr,
        rules,
    ))
    .unwrap();

    let client_stats = Arc::new(BridgeStats::default());
    let client_task = tokio::spawn(run_client(
        client_cfg,
        Arc::clone(&client_stats),
        shutdown_rx.clone(),
    ));

    // Wait for client's prepare_interface to create vcan_cli and attach external sockets
    let srv_ext = CanSocket::open("vcan_srv").unwrap();
    srv_ext.set_recv_own_msgs(false).unwrap();

    let deadline = Instant::now() + TEST_TIMEOUT;
    let cli_ext = loop {
        match CanSocket::open("vcan_cli") {
            Ok(sock) => {
                sock.set_recv_own_msgs(false).unwrap();
                break sock;
            }
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => panic!("client did not create vcan_cli in time: {err}"),
        }
    };

    // Probe until handshake completes
    let probe = data_frame(0x100, false, &[0xCA, 0xFE]);
    loop {
        cli_ext.write_frame(probe).await.unwrap();
        if let Ok(Ok(got)) =
            tokio::time::timeout(Duration::from_millis(100), srv_ext.read_frame()).await
            && got == probe
        {
            break;
        }
        assert!(Instant::now() < deadline, "live vcan handshake timed out");
    }

    // Drain any extra probe frames
    while srv_ext.try_read_frame().is_ok() {}
    while cli_ext.try_read_frame().is_ok() {}

    // Client -> Server: standard reliable data + RTR
    let std_frame = data_frame(0x234, false, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let rtr_frame = remote_frame(0x235, false, 4);
    cli_ext.write_frame(std_frame).await.unwrap();
    cli_ext.write_frame(rtr_frame).await.unwrap();

    let got1 = tokio::time::timeout(TEST_TIMEOUT, srv_ext.read_frame())
        .await
        .unwrap()
        .unwrap();
    let got2 = tokio::time::timeout(TEST_TIMEOUT, srv_ext.read_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got1, std_frame);
    assert_eq!(got2, rtr_frame);

    // Verify no self-echo back to vcan_cli
    assert!(
        tokio::time::timeout(Duration::from_millis(100), cli_ext.read_frame())
            .await
            .is_err(),
        "unexpected echo back to vcan_cli"
    );

    // Server -> Client: extended unreliable datagram frame
    let ext_frame = data_frame(0x1FF0_1234, true, &[0xDE, 0xAD, 0xBE, 0xEF]);
    srv_ext.write_frame(ext_frame).await.unwrap();

    let got_ext = tokio::time::timeout(TEST_TIMEOUT, cli_ext.read_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_ext, ext_frame);

    // Verify no self-echo back to vcan_srv
    assert!(
        tokio::time::timeout(Duration::from_millis(100), srv_ext.read_frame())
            .await
            .is_err(),
        "unexpected echo back to vcan_srv"
    );

    assert!(server_stats.quic_tx_datagrams.load(Ordering::Relaxed) >= 1);
    assert!(
        client_stats
            .quic_rx_unreliable_frames
            .load(Ordering::Relaxed)
            >= 1
    );

    shutdown_tx.send(true).unwrap();
    client_task.await.unwrap().unwrap();
    server_task.await.unwrap().unwrap();
}

async fn connect_pair(
    rules: &str,
) -> (
    Arc<Config>,
    Arc<Config>,
    quinn::Connection,
    quinn::Connection,
) {
    let server_sk = PrivateKey::generate().unwrap();
    let client_sk = PrivateKey::generate().unwrap();

    let server_cfg = Arc::new(make_server_config(
        &server_sk,
        &["127.0.0.1"],
        0,
        &[("client", client_sk.public_key())],
        rules,
    ));
    let srv_ep = make_quinn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        Some(build_server_endpoint_config(&server_cfg).unwrap()),
        None,
        None,
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let client_cfg = Arc::new(make_client_config(
        &client_sk,
        &server_sk.public_key(),
        srv_addr,
        rules,
    ));
    let cli_ep = make_quinn_endpoint("127.0.0.1:0".parse().unwrap(), None, None, None).unwrap();
    let cli_quic_cfg = build_client_endpoint_config(&client_cfg).unwrap();

    let accept_task = tokio::spawn(async move { srv_ep.accept().await.unwrap().await.unwrap() });
    let cli_conn = cli_ep
        .connect_with(cli_quic_cfg, srv_addr, "canwire")
        .unwrap()
        .await
        .unwrap();
    let srv_conn = accept_task.await.unwrap();
    (server_cfg, client_cfg, srv_conn, cli_conn)
}

#[tokio::test]
async fn server_terminates_on_fatal_can_tx_error() {
    let server_sk = PrivateKey::generate().unwrap();
    let client_sk = PrivateKey::generate().unwrap();
    let server_cfg = make_server_config(
        &server_sk,
        &["127.0.0.1"],
        0,
        &[("client", client_sk.public_key())],
        "",
    );
    let (server_bus, server_ep) = MemoryCanBus::pair(16);
    let bound_server =
        BoundServer::bind(server_cfg, server_bus, Arc::new(BridgeStats::default())).unwrap();
    let server_addr = bound_server.local_addrs()[0];

    // Keep tx_to_bus alive so RX stays blocked while dropping rx_from_bus causes TX to fail
    let _keep_rx_open = server_ep.tx_to_bus;
    drop(server_ep.rx_from_bus);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(bound_server.run(shutdown_rx.clone()));

    let (client_bus, client_ep) = MemoryCanBus::pair(16);
    let client_task = tokio::spawn(run_client_with_bus(
        make_client_config(&client_sk, &server_sk.public_key(), server_addr, ""),
        client_bus,
        Arc::new(BridgeStats::default()),
        shutdown_rx,
    ));

    let probe = data_frame(0x123, false, &[1, 2, 3]);
    let deadline = Instant::now() + TEST_TIMEOUT;
    let server_res = loop {
        let _ = client_ep.tx_to_bus.send(StampedFrame::now(probe)).await;
        if server_task.is_finished() {
            break server_task.await.unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "server did not exit after fatal CAN TX error"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert!(
        matches!(server_res, Err(ServerError::Can(CanError::Closed))),
        "expected ServerError::Can(Closed), got {server_res:?}"
    );

    shutdown_tx.send(true).unwrap();
    let _ = client_task.await;
}

#[tokio::test]
async fn stalled_peer_disconnected_on_reliable_tx_overflow() {
    let (server_cfg, _client_cfg, srv_conn, cli_conn) = connect_pair("").await;
    let (_stop_tx, stop_rx) = watch::channel(false);
    let srv_stats = Arc::new(BridgeStats::default());
    let (rx_tx, _rx_rx) = mpsc::channel(16);

    let (handle, runner) = create_peer_session(
        srv_conn,
        Arc::clone(&server_cfg),
        &server_cfg.peers[0],
        Arc::clone(&srv_stats),
        Arc::new(ChannelSink(rx_tx)),
        stop_rx,
    );

    // Do not start `runner` yet so `reliable_tx` fills immediately and overflows
    let frame = data_frame(0x100, false, &[0xAA; 8]);
    for _ in 0..300 {
        handle.enqueue(StampedFrame::now(frame));
    }

    assert!(
        srv_stats.quic_tx_reliable_overflows.load(Ordering::Relaxed) >= 1,
        "expected reliable TX overflow counter to increment"
    );
    let close_err = tokio::time::timeout(TEST_TIMEOUT, cli_conn.closed())
        .await
        .expect("client must observe TX overflow close");
    assert!(
        matches!(
            close_err,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code == CLOSE_CODE_TX_OVERFLOW
        ),
        "expected CLOSE_CODE_TX_OVERFLOW, got {close_err:?}"
    );
    drop(runner);
}

#[tokio::test]
async fn peer_reconnect_supersedes_prior_session_without_dropping_new_one() {
    let server_sk = PrivateKey::generate().unwrap();
    let client_sk = PrivateKey::generate().unwrap();
    let server_cfg = make_server_config(
        &server_sk,
        &["127.0.0.1"],
        0,
        &[("client", client_sk.public_key())],
        "",
    );
    let (server_bus, mut server_ep) = MemoryCanBus::pair(32);
    let bound_server =
        BoundServer::bind(server_cfg, server_bus, Arc::new(BridgeStats::default())).unwrap();
    let server_addr = bound_server.local_addrs()[0];

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(bound_server.run(shutdown_rx.clone()));

    let cli_cfg = Arc::new(make_client_config(
        &client_sk,
        &server_sk.public_key(),
        server_addr,
        "",
    ));
    let cli_quic_cfg = build_client_endpoint_config(&cli_cfg).unwrap();

    // Open session #1 with client_sk
    let ep1 = make_quinn_endpoint("127.0.0.1:0".parse().unwrap(), None, None, None).unwrap();
    let conn1 = ep1
        .connect_with(cli_quic_cfg.clone(), server_addr, "canwire")
        .unwrap()
        .await
        .unwrap();

    // Open session #2 with the exact same client_sk while session #1 is still alive
    let ep2 = make_quinn_endpoint("127.0.0.1:0".parse().unwrap(), None, None, None).unwrap();
    let conn2 = ep2
        .connect_with(cli_quic_cfg, server_addr, "canwire")
        .unwrap()
        .await
        .unwrap();

    // Session #1 must be closed with CLOSE_CODE_SUPERSEDED
    let close_err = tokio::time::timeout(TEST_TIMEOUT, conn1.closed())
        .await
        .expect("old session must be superseded promptly");
    assert!(
        matches!(
            close_err,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code == CLOSE_CODE_SUPERSEDED
        ),
        "expected CLOSE_CODE_SUPERSEDED, got {close_err:?}"
    );

    // Session #2 must remain registered and bridge frames cleanly
    let (rx_tx, mut rx_rx) = mpsc::channel(16);
    let (handle2, runner2) = create_peer_session(
        conn2,
        Arc::clone(&cli_cfg),
        &cli_cfg.peers[0],
        Arc::new(BridgeStats::default()),
        Arc::new(ChannelSink(rx_tx)),
        shutdown_rx,
    );
    let runner2_task = tokio::spawn(runner2);

    let from_cli = data_frame(0x321, false, &[7, 8]);
    handle2.enqueue(StampedFrame::now(from_cli));
    assert_eq!(recv_frame(&mut server_ep).await, from_cli);

    let from_srv = data_frame(0x322, false, &[9, 10]);
    server_ep
        .tx_to_bus
        .send(StampedFrame::now(from_srv))
        .await
        .unwrap();
    let got = tokio::time::timeout(TEST_TIMEOUT, rx_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.frame, from_srv);

    shutdown_tx.send(true).unwrap();
    runner2_task.await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn malformed_stream_and_datagram_close_peer_with_protocol_error() {
    // 1) Truncated header on uni stream
    let (server_cfg, _client_cfg, srv_conn, cli_conn) = connect_pair("").await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_stats = Arc::new(BridgeStats::default());
    let (rx_tx, _rx_rx) = mpsc::channel(16);
    let (_handle, runner) = create_peer_session(
        srv_conn,
        Arc::clone(&server_cfg),
        &server_cfg.peers[0],
        Arc::clone(&srv_stats),
        Arc::new(ChannelSink(rx_tx)),
        stop_rx,
    );
    let srv_task = tokio::spawn(runner);

    let mut uni = cli_conn.open_uni().await.unwrap();
    uni.write_all(&[0x01, 0x02, 0x03]).await.unwrap();
    uni.finish().unwrap();

    let close_err = tokio::time::timeout(TEST_TIMEOUT, cli_conn.closed())
        .await
        .expect("client must observe protocol error on truncated stream");
    assert!(
        matches!(
            close_err,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code == CLOSE_CODE_PROTOCOL_ERROR
        ),
        "expected CLOSE_CODE_PROTOCOL_ERROR, got {close_err:?}"
    );
    assert_eq!(srv_stats.quic_rx_malformed.load(Ordering::Relaxed), 1);
    let _ = stop_tx.send(true);
    srv_task.await.unwrap();

    // 2) Malformed datagram (reserved flag bits)
    let (server_cfg, _client_cfg, srv_conn, cli_conn) = connect_pair("").await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_stats = Arc::new(BridgeStats::default());
    let (rx_tx, _rx_rx) = mpsc::channel(16);
    let (_handle, runner) = create_peer_session(
        srv_conn,
        Arc::clone(&server_cfg),
        &server_cfg.peers[0],
        Arc::clone(&srv_stats),
        Arc::new(ChannelSink(rx_tx)),
        stop_rx,
    );
    let srv_task = tokio::spawn(runner);

    let mut bad_dgram = [0u8; 12];
    bad_dgram[10] = 0x80; // reserved flag bit
    cli_conn
        .send_datagram(bytes::Bytes::copy_from_slice(&bad_dgram))
        .unwrap();

    let close_err = tokio::time::timeout(TEST_TIMEOUT, cli_conn.closed())
        .await
        .expect("client must observe protocol error on malformed datagram");
    assert!(
        matches!(
            close_err,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code == CLOSE_CODE_PROTOCOL_ERROR
        ),
        "expected CLOSE_CODE_PROTOCOL_ERROR, got {close_err:?}"
    );
    assert_eq!(srv_stats.quic_rx_malformed.load(Ordering::Relaxed), 1);
    let _ = stop_tx.send(true);
    srv_task.await.unwrap();
}

#[tokio::test]
async fn reset_reliable_stream_closes_peer_instead_of_blackholing() {
    let (server_cfg, _client_cfg, srv_conn, cli_conn) = connect_pair("").await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_stats = Arc::new(BridgeStats::default());
    let (rx_tx, _rx_rx) = mpsc::channel(16);
    let (srv_handle, srv_runner) = create_peer_session(
        srv_conn,
        Arc::clone(&server_cfg),
        &server_cfg.peers[0],
        Arc::clone(&srv_stats),
        Arc::new(ChannelSink(rx_tx)),
        stop_rx,
    );
    let srv_task = tokio::spawn(srv_runner);

    // Trigger opening of the reliable uni stream and immediately stop receiving it on client
    let f = data_frame(0x100, false, &[1, 2, 3, 4]);
    srv_handle.enqueue(StampedFrame::now(f));
    let mut recv_stream = tokio::time::timeout(TEST_TIMEOUT, cli_conn.accept_uni())
        .await
        .unwrap()
        .unwrap();
    recv_stream.stop(0u32.into()).unwrap();

    // Subsequent reliable frames must cause the sender to close the connection rather than hang
    let deadline = Instant::now() + TEST_TIMEOUT;
    let closed_fut = cli_conn.closed();
    tokio::pin!(closed_fut);
    let close_err = loop {
        srv_handle.enqueue(StampedFrame::now(f));
        tokio::select! {
            err = &mut closed_fut => break err,
            () = tokio::time::sleep(Duration::from_millis(20)) => {
                assert!(
                    Instant::now() < deadline,
                    "connection stayed open after reliable stream reset"
                );
            }
        }
    };

    assert!(
        matches!(
            close_err,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code == CLOSE_CODE_PROTOCOL_ERROR
        ),
        "expected CLOSE_CODE_PROTOCOL_ERROR, got {close_err:?}"
    );
    let _ = stop_tx.send(true);
    srv_task.await.unwrap();
}
