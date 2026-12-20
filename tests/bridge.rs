// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};

use canwire::can::{MemoryCanBus, MemoryCanEndpoint, RawCanFrame, StampedFrame};
use canwire::client::run_client_with_bus;
use canwire::config::Config;
use canwire::crypto::{PrivateKey, PublicKey};
use canwire::server::BoundServer;
use canwire::transport::{
    BridgeStats, IncomingFrame, IncomingFrameSink, build_client_endpoint_config,
    build_server_endpoint_config, create_peer_session, make_quinn_endpoint,
};
use canwire::wire::{FrameFlags, WireFrame, pack_datagram_batch};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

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

async fn recv_frame(ep: &mut MemoryCanEndpoint) -> RawCanFrame {
    tokio::time::timeout(TEST_TIMEOUT, ep.rx_from_bus.recv())
        .await
        .expect("timed out waiting for bridged CAN frame")
        .expect("CAN endpoint channel closed")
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
    let probe = RawCanFrame::new_data(0x100, false, &[0xAA, 0xBB]).unwrap();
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
    let f_std1 = RawCanFrame::new_data(0x3F0, false, &[1, 2, 3, 4]).unwrap();
    let f_std2 = RawCanFrame::new_data(0x3F1, false, &[5, 6, 7, 8]).unwrap();
    let f_ext_low = RawCanFrame::new_data(0x100, true, &[0xDE, 0xAD]).unwrap();
    let f_rtr = RawCanFrame::new_remote(0x200, false, 5).unwrap();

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
    let telem1 = RawCanFrame::new_data(0x1FFC_C001, true, &[10, 11]).unwrap();
    let telem2 = RawCanFrame::new_data(0x1FFC_C002, true, &[12, 13]).unwrap();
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
    let probe_a = RawCanFrame::new_data(0x101, false, &[1]).unwrap();
    let probe_b = RawCanFrame::new_data(0x102, false, &[2]).unwrap();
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
    let from_bus = RawCanFrame::new_data(0x300, false, &[0x11, 0x22]).unwrap();
    server_ep
        .tx_to_bus
        .send(StampedFrame::now(from_bus))
        .await
        .unwrap();
    assert_eq!(recv_frame(&mut ep_a).await, from_bus);
    assert_eq!(recv_frame(&mut ep_b).await, from_bus);

    // 2) Frame from Client A -> reaches Server CAN bus AND Client B, NOT echoed back to Client A
    let from_a = RawCanFrame::new_data(0x400, false, &[0x33, 0x44]).unwrap();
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
    let from_b = RawCanFrame::new_data(0x500, true, &[0x55, 0x66]).unwrap();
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
    let first_ext = RawCanFrame::new_data(0x1000, true, &[1]).unwrap();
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
    let offline_frame = RawCanFrame::new_data(0x777, false, &[0xFF]).unwrap();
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
    let after_reconnect = RawCanFrame::new_data(0x1000, true, &[2]).unwrap();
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
        Arc::clone(&srv_stats),
        Arc::new(ChannelSink(srv_rx_tx)),
        stop_rx.clone(),
    );
    let (cli_handle, cli_runner) = create_peer_session(
        cli_conn.clone(),
        Arc::clone(&client_cfg),
        Arc::clone(&cli_stats),
        Arc::new(ChannelSink(cli_rx_tx)),
        stop_rx,
    );

    let srv_task = tokio::spawn(srv_runner);
    let cli_task = tokio::spawn(cli_runner);

    // 1) Local max_age_ms expiry on sender: old frame dropped before sending, fresh frame delivered
    let stale_frame = RawCanFrame::new_data(0x1FFC_C001, true, &[0x01]).unwrap();
    let fresh_frame = RawCanFrame::new_data(0x1FFC_C001, true, &[0x02]).unwrap();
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
    assert_eq!(r1.frame.payload(), &[10]);
    assert_eq!(r2.frame.payload(), &[11]);
    assert_eq!(srv_stats.quic_rx_stale_drops.load(Ordering::Relaxed), 1);

    stop_tx.send(true).unwrap();
    cli_task.await.unwrap();
    srv_task.await.unwrap();
}
