// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux SocketCAN I/O, `rtnetlink` interface management, and testable CAN bus abstraction.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::TryStreamExt as _;
use rtnetlink::{LinkUnspec, LinkVcan};
use socketcan::tokio::CanSocket;
use socketcan::{
    CanDataFrame, CanFrame, CanRemoteFrame, EmbeddedFrame as _, ExtendedId, Id, SocketOptions as _,
    StandardId,
};
use thiserror::Error;
use tokio::sync::{Mutex, mpsc};

use crate::config::InterfaceConfig;
use crate::wire::{
    EXT_ID_MAX, FrameFlags, MAX_CLASSIC_DATA_LEN, MAX_FD_DATA_LEN, STD_ID_MAX, WireError, WireFrame,
};

/// Linux `ENOBUFS` errno value on `asm-generic` architectures (x86_64, aarch64, arm, riscv64).
const LINUX_ENOBUFS: i32 = 105;
const LINUX_EEXIST: i32 = 17;
const LINUX_EPERM: i32 = 1;
const LINUX_EACCES: i32 = 13;

/// Initial and maximum sleep intervals when retrying SocketCAN `ENOBUFS`.
const ENOBUFS_INITIAL_BACKOFF: Duration = Duration::from_micros(200);
const ENOBUFS_MAX_BACKOFF: Duration = Duration::from_millis(2);
const ENOBUFS_WARN_INTERVAL: u64 = 100;

/// Errors returned by CAN frame conversion, SocketCAN I/O, or `rtnetlink` setup.
#[derive(Debug, Error)]
pub enum CanError {
    #[error("failed to open SocketCAN interface '{interface}': {source}")]
    Open {
        interface: String,
        #[source]
        source: io::Error,
    },

    #[error("SocketCAN I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("rtnetlink error on interface '{interface}': {message}")]
    Netlink { interface: String, message: String },

    #[error("invalid CAN frame: {0}")]
    InvalidFrame(String),

    #[error("CAN bus channel closed")]
    Closed,
}

/// Protocol-independent CAN frame payload without wire sequence/flow metadata.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RawCanFrame {
    pub can_id: u32,
    pub flags: FrameFlags,
    len: u8,
    data: [u8; MAX_FD_DATA_LEN],
}

impl RawCanFrame {
    /// Construct a validated Classic CAN data frame.
    pub fn new_data(can_id: u32, extended: bool, payload: &[u8]) -> Result<Self, CanError> {
        let max_id = if extended { EXT_ID_MAX } else { STD_ID_MAX };
        if can_id > max_id {
            return Err(CanError::InvalidFrame(format!(
                "CAN ID 0x{can_id:x} out of range for extended={extended}"
            )));
        }
        let Ok(len) = u8::try_from(payload.len()) else {
            return Err(CanError::InvalidFrame(format!(
                "classic CAN payload length {} exceeds {MAX_CLASSIC_DATA_LEN}",
                payload.len()
            )));
        };
        if usize::from(len) > MAX_CLASSIC_DATA_LEN {
            return Err(CanError::InvalidFrame(format!(
                "classic CAN payload length {len} exceeds {MAX_CLASSIC_DATA_LEN}"
            )));
        }
        let mut data = [0u8; MAX_FD_DATA_LEN];
        data[..payload.len()].copy_from_slice(payload);
        let flags = if extended {
            FrameFlags::EFF
        } else {
            FrameFlags::empty()
        };
        Ok(Self {
            can_id,
            flags,
            len,
            data,
        })
    }

    /// Construct a validated Classic CAN remote transmission request (RTR) frame.
    pub fn new_remote(can_id: u32, extended: bool, dlc: usize) -> Result<Self, CanError> {
        let max_id = if extended { EXT_ID_MAX } else { STD_ID_MAX };
        if can_id > max_id {
            return Err(CanError::InvalidFrame(format!(
                "CAN ID 0x{can_id:x} out of range for extended={extended}"
            )));
        }
        let Ok(len) = u8::try_from(dlc) else {
            return Err(CanError::InvalidFrame(format!(
                "classic CAN RTR DLC {dlc} exceeds {MAX_CLASSIC_DATA_LEN}"
            )));
        };
        if usize::from(len) > MAX_CLASSIC_DATA_LEN {
            return Err(CanError::InvalidFrame(format!(
                "classic CAN RTR DLC {len} exceeds {MAX_CLASSIC_DATA_LEN}"
            )));
        }
        let mut flags = FrameFlags::RTR;
        if extended {
            flags |= FrameFlags::EFF;
        }
        Ok(Self {
            can_id,
            flags,
            len,
            data: [0u8; MAX_FD_DATA_LEN],
        })
    }

    /// Convert a `socketcan::CanFrame` into a [`RawCanFrame`].
    ///
    /// Returns `Ok(None)` for SocketCAN error frames, which are local controller diagnostics
    /// and are not bridged across CANwire.
    pub fn from_socketcan(frame: &CanFrame) -> Result<Option<Self>, CanError> {
        match frame {
            CanFrame::Data(f) => {
                let (can_id, extended) = extract_id(f.id());
                Self::new_data(can_id, extended, f.data()).map(Some)
            }
            CanFrame::Remote(f) => {
                let (can_id, extended) = extract_id(f.id());
                Self::new_remote(can_id, extended, f.dlc()).map(Some)
            }
            CanFrame::Error(_) => Ok(None),
        }
    }

    /// Convert this [`RawCanFrame`] into a `socketcan::CanFrame` for transmission.
    ///
    /// Returns `Ok(None)` for error frames or unsupported CAN FD frames.
    pub fn to_socketcan(&self) -> Result<Option<CanFrame>, CanError> {
        if self.flags.contains(FrameFlags::ERR) || self.flags.contains(FrameFlags::FD) {
            return Ok(None);
        }

        let id = if self.is_extended() {
            let ext = ExtendedId::new(self.can_id).ok_or_else(|| {
                CanError::InvalidFrame(format!("extended CAN ID 0x{:x} out of range", self.can_id))
            })?;
            Id::Extended(ext)
        } else {
            let std_id = u16::try_from(self.can_id)
                .ok()
                .and_then(StandardId::new)
                .ok_or_else(|| {
                    CanError::InvalidFrame(format!(
                        "standard CAN ID 0x{:x} out of range",
                        self.can_id
                    ))
                })?;
            Id::Standard(std_id)
        };

        if self.flags.contains(FrameFlags::RTR) {
            let remote = CanRemoteFrame::new_remote(id, self.payload_len()).ok_or_else(|| {
                CanError::InvalidFrame(format!("invalid RTR DLC {}", self.payload_len()))
            })?;
            Ok(Some(CanFrame::Remote(remote)))
        } else {
            let data = CanDataFrame::new(id, self.payload()).ok_or_else(|| {
                CanError::InvalidFrame(format!(
                    "invalid classic payload len {}",
                    self.payload_len()
                ))
            })?;
            Ok(Some(CanFrame::Data(data)))
        }
    }

    /// Convert a decoded [`WireFrame`] into a [`RawCanFrame`].
    pub fn from_wire(wire: &WireFrame) -> Result<Self, WireError> {
        let flags = wire.header.validate()?;
        let mut data = [0u8; MAX_FD_DATA_LEN];
        let payload = wire.payload();
        data[..payload.len()].copy_from_slice(payload);
        Ok(Self {
            can_id: wire.header.can_id(),
            flags,
            len: wire.header.len,
            data,
        })
    }

    /// Convert this [`RawCanFrame`] into a [`WireFrame`] with assigned `flow_id` and `seq`.
    pub fn to_wire(&self, flow_id: u16, seq: u32) -> Result<WireFrame, WireError> {
        WireFrame::new(self.can_id, seq, flow_id, self.flags, self.payload())
    }

    pub fn is_extended(&self) -> bool {
        self.flags.contains(FrameFlags::EFF)
    }

    pub fn payload_len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn payload(&self) -> &[u8] {
        &self.data[..self.payload_len()]
    }
}

fn extract_id(id: Id) -> (u32, bool) {
    match id {
        Id::Standard(s) => (u32::from(s.as_raw()), false),
        Id::Extended(e) => (e.as_raw(), true),
    }
}

/// CAN frame paired with a local monotonic arrival timestamp (`Instant::now()`).
#[derive(Copy, Clone, Debug)]
pub struct StampedFrame {
    pub frame: RawCanFrame,
    pub received_at: Instant,
}

impl StampedFrame {
    pub fn now(frame: RawCanFrame) -> Self {
        Self {
            frame,
            received_at: Instant::now(),
        }
    }
}

/// Outcome of attempting to write a frame to a CAN bus.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Sent,
    Expired,
    Skipped,
}

/// Atomic counters for local CAN transmit behavior.
#[derive(Debug, Default)]
pub struct CanTxCounters {
    pub tx_frames: AtomicU64,
    pub enobufs_retries: AtomicU64,
    pub expired_drops: AtomicU64,
}

/// Abstract async CAN bus backend supporting zero-delay drain-batching and `ENOBUFS` retry.
pub trait CanBus: Send + Sync + 'static {
    /// Block until at least one CAN frame is available, then immediately drain up to
    /// `max_batch` total frames without waiting.
    fn recv_batch(
        &self,
        out: &mut Vec<StampedFrame>,
        max_batch: usize,
    ) -> impl Future<Output = Result<(), CanError>> + Send;

    /// Inject `frame` onto the local CAN bus, retrying transient `ENOBUFS`/`WouldBlock`
    /// conditions until `deadline` (if present) expires.
    fn send_frame(
        &self,
        frame: &RawCanFrame,
        deadline: Option<Instant>,
        counters: &CanTxCounters,
    ) -> impl Future<Output = Result<SendOutcome, CanError>> + Send;
}

/// Real Linux SocketCAN bus backed by a single shared non-blocking `CanSocket`.
///
/// Using a single socket for both RX and TX with `CAN_RAW_RECV_OWN_MSGS = 0` and
/// `CAN_RAW_LOOPBACK = 1` prevents self-echo loops while still delivering injected
/// frames to other local applications on the same interface.
#[derive(Clone, Debug)]
pub struct SocketCanBus {
    interface: String,
    socket: Arc<CanSocket>,
}

impl SocketCanBus {
    /// Open and configure a SocketCAN interface by name (e.g. `can0`, `vcan0`).
    pub fn open(interface: &str) -> Result<Self, CanError> {
        let socket = CanSocket::open(interface).map_err(|source| CanError::Open {
            interface: interface.to_string(),
            source,
        })?;
        socket.set_loopback(true).map_err(|source| CanError::Open {
            interface: interface.to_string(),
            source,
        })?;
        socket
            .set_recv_own_msgs(false)
            .map_err(|source| CanError::Open {
                interface: interface.to_string(),
                source,
            })?;
        Ok(Self {
            interface: interface.to_string(),
            socket: Arc::new(socket),
        })
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }
}

impl CanBus for SocketCanBus {
    async fn recv_batch(
        &self,
        out: &mut Vec<StampedFrame>,
        max_batch: usize,
    ) -> Result<(), CanError> {
        out.clear();
        let cap = max_batch.max(1);

        loop {
            let first = self.socket.read_frame().await?;
            let now = Instant::now();
            if let Some(raw) = RawCanFrame::from_socketcan(&first)? {
                out.push(StampedFrame {
                    frame: raw,
                    received_at: now,
                });
                break;
            }
            tracing::debug!(interface = %self.interface, "ignoring local SocketCAN error frame");
        }

        while out.len() < cap {
            match self.socket.try_read_frame() {
                Ok(frame) => {
                    let now = Instant::now();
                    if let Some(raw) = RawCanFrame::from_socketcan(&frame)? {
                        out.push(StampedFrame {
                            frame: raw,
                            received_at: now,
                        });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    tracing::warn!(
                        interface = %self.interface,
                        error = %err,
                        "transient error draining SocketCAN batch"
                    );
                    break;
                }
            }
        }

        Ok(())
    }

    async fn send_frame(
        &self,
        frame: &RawCanFrame,
        deadline: Option<Instant>,
        counters: &CanTxCounters,
    ) -> Result<SendOutcome, CanError> {
        let Some(can_frame) = frame.to_socketcan()? else {
            return Ok(SendOutcome::Skipped);
        };

        let mut backoff = ENOBUFS_INITIAL_BACKOFF;
        loop {
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                counters.expired_drops.fetch_add(1, Ordering::Relaxed);
                return Ok(SendOutcome::Expired);
            }

            match self.socket.write_frame(can_frame).await {
                Ok(()) => {
                    counters.tx_frames.fetch_add(1, Ordering::Relaxed);
                    return Ok(SendOutcome::Sent);
                }
                Err(err) if is_enobufs(&err) => {
                    let retries = counters.enobufs_retries.fetch_add(1, Ordering::Relaxed) + 1;
                    if retries == 1 || retries.is_multiple_of(ENOBUFS_WARN_INTERVAL) {
                        tracing::warn!(
                            interface = %self.interface,
                            retries,
                            "SocketCAN TX queue full (ENOBUFS); retrying"
                        );
                    }
                    let sleep_for = match deadline {
                        Some(dl) => {
                            let remaining = dl.saturating_duration_since(Instant::now());
                            if remaining.is_zero() {
                                counters.expired_drops.fetch_add(1, Ordering::Relaxed);
                                return Ok(SendOutcome::Expired);
                            }
                            backoff.min(remaining)
                        }
                        None => backoff,
                    };
                    tokio::time::sleep(sleep_for).await;
                    backoff = (backoff * 2).min(ENOBUFS_MAX_BACKOFF);
                }
                Err(err) => return Err(CanError::Io(err)),
            }
        }
    }
}

fn is_enobufs(err: &io::Error) -> bool {
    err.raw_os_error() == Some(LINUX_ENOBUFS)
}

/// Optional `rtnetlink` interface preparation: creates a `vcan` link when
/// `create_interface = true` and best-effort configures `tx_queue_len`.
pub async fn prepare_interface(iface: &InterfaceConfig) -> Result<(), CanError> {
    if !iface.create_interface && iface.tx_queue_len.is_none() {
        return Ok(());
    }

    let (connection, handle, _) = rtnetlink::new_connection().map_err(|e| CanError::Netlink {
        interface: iface.interface.clone(),
        message: format!("failed to open rtnetlink socket: {e}"),
    })?;
    let conn_task = tokio::spawn(connection);

    let result = prepare_interface_with_handle(&handle, iface).await;
    conn_task.abort();
    result
}

async fn prepare_interface_with_handle(
    handle: &rtnetlink::Handle,
    iface: &InterfaceConfig,
) -> Result<(), CanError> {
    let name = &iface.interface;

    if iface.create_interface {
        let exists = link_exists(handle, name).await?;
        if !exists {
            tracing::info!(interface = %name, "creating virtual CAN interface");
            match handle
                .link()
                .add(LinkVcan::new(name).build())
                .execute()
                .await
            {
                Ok(()) => {}
                Err(err) if is_netlink_errno(&err, LINUX_EEXIST) => {}
                Err(err) => {
                    return Err(CanError::Netlink {
                        interface: name.clone(),
                        message: format!(
                            "failed to create vcan interface (requires CAP_NET_ADMIN): {err}"
                        ),
                    });
                }
            }
        }

        let mut builder = LinkUnspec::new_with_name(name).up();
        if let Some(qlen) = iface.tx_queue_len {
            builder = builder.txqueuelen(qlen);
        }
        if let Err(err) = handle.link().change(builder.build()).execute().await {
            if is_netlink_permission_denied(&err) {
                tracing::warn!(
                    interface = %name,
                    error = %err,
                    "lacking CAP_NET_ADMIN to bring up interface / set tx_queue_len; continuing"
                );
            } else {
                return Err(CanError::Netlink {
                    interface: name.clone(),
                    message: format!("failed to configure vcan interface: {err}"),
                });
            }
        }
        return Ok(());
    }

    if let Some(qlen) = iface.tx_queue_len {
        let msg = LinkUnspec::new_with_name(name).txqueuelen(qlen).build();
        if let Err(err) = handle.link().change(msg).execute().await {
            if is_netlink_permission_denied(&err) {
                tracing::warn!(
                    interface = %name,
                    tx_queue_len = qlen,
                    "lacking CAP_NET_ADMIN to set tx_queue_len; continuing with existing value"
                );
            } else {
                tracing::warn!(
                    interface = %name,
                    tx_queue_len = qlen,
                    error = %err,
                    "failed to set tx_queue_len; continuing with existing value"
                );
            }
        } else {
            tracing::info!(interface = %name, tx_queue_len = qlen, "configured tx_queue_len");
        }
    }

    Ok(())
}

async fn link_exists(handle: &rtnetlink::Handle, name: &str) -> Result<bool, CanError> {
    let mut links = handle.link().get().match_name(name.to_string()).execute();
    match links.try_next().await {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(rtnetlink::Error::NetlinkError(msg)) if msg.raw_code() == -19 => Ok(false), // ENODEV
        Err(err) => Err(CanError::Netlink {
            interface: name.to_string(),
            message: format!("failed to query link: {err}"),
        }),
    }
}

fn is_netlink_errno(err: &rtnetlink::Error, errno: i32) -> bool {
    matches!(
        err,
        rtnetlink::Error::NetlinkError(msg) if msg.raw_code().abs() == errno
    )
}

fn is_netlink_permission_denied(err: &rtnetlink::Error) -> bool {
    is_netlink_errno(err, LINUX_EPERM) || is_netlink_errno(err, LINUX_EACCES)
}

/// In-memory channel-backed [`CanBus`] for deterministic tests without requiring `vcan`.
#[derive(Clone)]
pub struct MemoryCanBus {
    rx: Arc<Mutex<mpsc::Receiver<StampedFrame>>>,
    tx: mpsc::Sender<RawCanFrame>,
}

/// External test handle connected to the opposite side of a [`MemoryCanBus`].
pub struct MemoryCanEndpoint {
    pub tx_to_bus: mpsc::Sender<StampedFrame>,
    pub rx_from_bus: mpsc::Receiver<RawCanFrame>,
}

impl MemoryCanBus {
    /// Create a [`MemoryCanBus`] and its paired external test endpoint.
    pub fn pair(capacity: usize) -> (Self, MemoryCanEndpoint) {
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
        frame: &RawCanFrame,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_can_frame_round_trips_socketcan_and_wire() {
        // Standard data frame
        let std_frame = RawCanFrame::new_data(0x3F0, false, &[1, 2, 3, 4]).unwrap();
        let sc = std_frame.to_socketcan().unwrap().unwrap();
        let back = RawCanFrame::from_socketcan(&sc).unwrap().unwrap();
        assert_eq!(back, std_frame);

        // Extended data frame with low ID (<= 0x7FF) must preserve EFF flag
        let ext_low = RawCanFrame::new_data(0x100, true, &[0xDE, 0xAD]).unwrap();
        let sc = ext_low.to_socketcan().unwrap().unwrap();
        let back = RawCanFrame::from_socketcan(&sc).unwrap().unwrap();
        assert_eq!(back, ext_low);
        assert!(back.is_extended());

        // Extended 29-bit data frame via WireFrame
        let ext_high = RawCanFrame::new_data(0x1FFC_C001, true, &[0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
        let wire = ext_high.to_wire(7, 42).unwrap();
        let from_wire = RawCanFrame::from_wire(&wire).unwrap();
        assert_eq!(from_wire, ext_high);

        // Mutated out-of-range standard ID must not silently truncate to u16
        let mut bogus_std = std_frame;
        bogus_std.can_id = 0x0001_0000;
        assert!(bogus_std.to_socketcan().is_err());

        // Classic RTR frame preserves DLC across SocketCAN and WireFrame
        let rtr = RawCanFrame::new_remote(0x123, false, 6).unwrap();
        let wire = rtr.to_wire(2, 9).unwrap();
        assert_eq!(wire.header.payload_len(), 6);
        let sc = RawCanFrame::from_wire(&wire)
            .unwrap()
            .to_socketcan()
            .unwrap()
            .unwrap();
        let back = RawCanFrame::from_socketcan(&sc).unwrap().unwrap();
        assert_eq!(back, rtr);
    }

    #[tokio::test]
    async fn memory_can_bus_drains_batch_and_enforces_deadline() {
        let (bus, ep) = MemoryCanBus::pair(4);
        let f1 = RawCanFrame::new_data(0x100, false, &[1]).unwrap();
        let f2 = RawCanFrame::new_data(0x101, false, &[2]).unwrap();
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
}
