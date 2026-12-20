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

use crate::config::InterfaceConfig;
use crate::wire::{FrameFlags, FrameHeader, MAX_CLASSIC_DATA_LEN, WireError, WireFrame};

/// Initial and maximum sleep intervals when retrying SocketCAN `ENOBUFS`.
const ENOBUFS_INITIAL_BACKOFF: Duration = Duration::from_micros(200);
const ENOBUFS_MAX_BACKOFF: Duration = Duration::from_millis(2);
const ENOBUFS_WARN_INTERVAL: u64 = 100;

/// Errors returned by SocketCAN I/O or `rtnetlink` setup.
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

    #[error("CAN bus channel closed")]
    Closed,
}

/// Extract `(is_extended, raw_id)` from a `socketcan::CanFrame`.
#[must_use]
pub fn can_frame_id(frame: &CanFrame) -> (bool, u32) {
    match frame.id() {
        Id::Standard(s) => (false, u32::from(s.as_raw())),
        Id::Extended(e) => (true, e.as_raw()),
    }
}

/// Encode a `socketcan::CanFrame` into a [`WireFrame`] with assigned `flow_id` and `seq`.
pub fn can_frame_to_wire(frame: &CanFrame, flow_id: u16, seq: u32) -> Result<WireFrame, WireError> {
    let (is_ext, can_id) = can_frame_id(frame);
    let mut flags = if is_ext {
        FrameFlags::EFF
    } else {
        FrameFlags::empty()
    };
    match frame {
        CanFrame::Data(f) => WireFrame::new(can_id, seq, flow_id, flags, f.data()),
        CanFrame::Remote(f) => {
            flags |= FrameFlags::RTR;
            let zeros = [0u8; MAX_CLASSIC_DATA_LEN];
            let dlc = f.dlc();
            let payload = zeros.get(..dlc).ok_or(WireError::InvalidPayloadLen {
                len: dlc,
                max: MAX_CLASSIC_DATA_LEN,
                flags,
            })?;
            WireFrame::new(can_id, seq, flow_id, flags, payload)
        }
        CanFrame::Error(_) => Err(WireError::InvalidFlags(FrameFlags::ERR)),
    }
}

/// Convert validated wire frame parts into a `socketcan::CanFrame`.
///
/// Returns `Ok(None)` for error frames or unsupported CAN FD frames.
pub fn can_frame_from_wire_parts(
    header: FrameHeader,
    flags: FrameFlags,
    payload: &[u8],
) -> Result<Option<CanFrame>, WireError> {
    if flags.contains(FrameFlags::ERR) || flags.contains(FrameFlags::FD) {
        return Ok(None);
    }

    let can_id = header.can_id();
    let is_ext = flags.contains(FrameFlags::EFF);
    let id = if is_ext {
        let ext = ExtendedId::new(can_id).ok_or(WireError::InvalidCanId {
            id: can_id,
            extended: true,
        })?;
        Id::Extended(ext)
    } else {
        let std_id = u16::try_from(can_id).ok().and_then(StandardId::new).ok_or(
            WireError::InvalidCanId {
                id: can_id,
                extended: false,
            },
        )?;
        Id::Standard(std_id)
    };

    if flags.contains(FrameFlags::RTR) {
        let remote =
            CanRemoteFrame::new_remote(id, payload.len()).ok_or(WireError::InvalidPayloadLen {
                len: payload.len(),
                max: MAX_CLASSIC_DATA_LEN,
                flags,
            })?;
        Ok(Some(CanFrame::Remote(remote)))
    } else {
        let data = CanDataFrame::new(id, payload).ok_or(WireError::InvalidPayloadLen {
            len: payload.len(),
            max: MAX_CLASSIC_DATA_LEN,
            flags,
        })?;
        Ok(Some(CanFrame::Data(data)))
    }
}

/// CAN frame paired with a local monotonic arrival timestamp (`Instant::now()`).
#[derive(Copy, Clone, Debug)]
pub struct StampedFrame {
    pub frame: CanFrame,
    pub received_at: Instant,
}

impl StampedFrame {
    #[must_use]
    pub fn now(frame: CanFrame) -> Self {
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
        frame: &CanFrame,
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
            if !matches!(first, CanFrame::Error(_)) {
                out.push(StampedFrame {
                    frame: first,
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
                    if !matches!(frame, CanFrame::Error(_)) {
                        out.push(StampedFrame {
                            frame,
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
        frame: &CanFrame,
        deadline: Option<Instant>,
        counters: &CanTxCounters,
    ) -> Result<SendOutcome, CanError> {
        if matches!(frame, CanFrame::Error(_)) {
            return Ok(SendOutcome::Skipped);
        }

        let mut backoff = ENOBUFS_INITIAL_BACKOFF;
        loop {
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                counters.expired_drops.fetch_add(1, Ordering::Relaxed);
                return Ok(SendOutcome::Expired);
            }

            match self.socket.write_frame(*frame).await {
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
    err.raw_os_error() == Some(libc::ENOBUFS)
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
                Err(err) if is_netlink_errno(&err, libc::EEXIST) => {}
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
            builder = builder.txqueuelen(qlen.get());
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
        let qlen = qlen.get();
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
        Err(err) if is_netlink_errno(&err, libc::ENODEV) => Ok(false),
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
    is_netlink_errno(err, libc::EPERM) || is_netlink_errno(err, libc::EACCES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_frame_round_trips_wire_format() {
        // Standard data frame
        let std_frame = CanFrame::new(StandardId::new(0x3F0).unwrap(), &[1, 2, 3, 4]).unwrap();
        let wire = can_frame_to_wire(&std_frame, 1, 10).unwrap();
        let flags = wire.header.validate().unwrap();
        let back = can_frame_from_wire_parts(wire.header, flags, wire.payload())
            .unwrap()
            .unwrap();
        assert_eq!(back, std_frame);

        // Extended data frame with low ID (<= 0x7FF) must preserve EFF flag
        let ext_low = CanFrame::new(ExtendedId::new(0x100).unwrap(), &[0xDE, 0xAD]).unwrap();
        let wire = can_frame_to_wire(&ext_low, 2, 20).unwrap();
        let flags = wire.header.validate().unwrap();
        let back = can_frame_from_wire_parts(wire.header, flags, wire.payload())
            .unwrap()
            .unwrap();
        assert_eq!(back, ext_low);
        assert!(back.is_extended());

        // Extended 29-bit data frame
        let ext_high = CanFrame::new(
            ExtendedId::new(0x1FFC_C001).unwrap(),
            &[0, 1, 2, 3, 4, 5, 6, 7],
        )
        .unwrap();
        let wire = can_frame_to_wire(&ext_high, 7, 42).unwrap();
        let flags = wire.header.validate().unwrap();
        let back = can_frame_from_wire_parts(wire.header, flags, wire.payload())
            .unwrap()
            .unwrap();
        assert_eq!(back, ext_high);

        // Classic RTR frame preserves DLC across WireFrame
        let rtr = CanFrame::new_remote(StandardId::new(0x123).unwrap(), 6).unwrap();
        let wire = can_frame_to_wire(&rtr, 2, 9).unwrap();
        assert_eq!(wire.header.payload_len(), 6);
        let flags = wire.header.validate().unwrap();
        let back = can_frame_from_wire_parts(wire.header, flags, wire.payload())
            .unwrap()
            .unwrap();
        assert_eq!(back, rtr);

        // Unsupported CAN FD wire frames are skipped cleanly
        let fd = WireFrame::new(0x100, 1, 0, FrameFlags::FD, &[7u8; 16]).unwrap();
        let fd_flags = fd.header.validate().unwrap();
        assert_eq!(
            can_frame_from_wire_parts(fd.header, fd_flags, fd.payload()).unwrap(),
            None
        );
    }
}
