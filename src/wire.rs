// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! CANwire v1 wire format (`canwire/1`) and RFC 1982 sequence tracking.

use std::collections::HashMap;
use std::mem::size_of;

use bitflags::bitflags;
use bytes::{Bytes, BytesMut};
use thiserror::Error;
use zerocopy::big_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// TLS/QUIC ALPN protocol identifier for CANwire v1.
pub const ALPN: &[u8] = b"canwire/1";

/// Fixed wire header length in bytes.
pub const HEADER_LEN: usize = 12;

/// Maximum payload length for Classic CAN 2.0A/B frames.
pub const MAX_CLASSIC_DATA_LEN: usize = 8;

/// Maximum payload length for CAN FD frames.
pub const MAX_FD_DATA_LEN: usize = 64;

/// Maximum 11-bit standard CAN identifier.
pub const STD_ID_MAX: u32 = 0x7FF;

/// Maximum 29-bit extended CAN identifier.
pub const EXT_ID_MAX: u32 = 0x1FFF_FFFF;

/// Default per-connection cap on tracked sender `flow_id` entries.
pub const DEFAULT_MAX_FLOWS: usize = 4096;

bitflags! {
    /// Wire frame flags carried in byte 10 of [`FrameHeader`].
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
    pub struct FrameFlags: u8 {
        /// 29-bit extended frame format (clear = 11-bit standard frame).
        const EFF = 1 << 0;
        /// Remote transmission request (Classic CAN only).
        const RTR = 1 << 1;
        /// CAN error frame.
        const ERR = 1 << 2;
        /// CAN FD frame (0..=64 bytes).
        const FD  = 1 << 3;
        /// CAN FD bit-rate switch (valid only with `FD`).
        const BRS = 1 << 4;
        /// CAN FD error state indicator (valid only with `FD`).
        const ESI = 1 << 5;
    }
}

/// Errors returned when validating, encoding, or decoding wire frames.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("frame buffer truncated: need at least {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },

    #[error("empty datagram batch")]
    EmptyDatagram,

    #[error("reserved frame flag bits set: 0x{0:02x}")]
    ReservedFlags(u8),

    #[error("invalid flag combination: {0:?}")]
    InvalidFlags(FrameFlags),

    #[error("CAN ID 0x{id:x} out of range (extended={extended})")]
    InvalidCanId { id: u32, extended: bool },

    #[error("payload length {len} exceeds maximum {max} for frame flags {flags:?}")]
    InvalidPayloadLen {
        len: usize,
        max: usize,
        flags: FrameFlags,
    },

    #[error("frame encoded size {frame_len} exceeds max datagram size {max_datagram_size}")]
    FrameExceedsDatagramMtu {
        frame_len: usize,
        max_datagram_size: usize,
    },
}

/// 12-byte big-endian CANwire frame header laid out for zero-copy serialization.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct FrameHeader {
    pub can_id: U32,
    pub seq: U32,
    pub flow_id: U16,
    pub flags: u8,
    pub len: u8,
}

const _: () = assert!(size_of::<FrameHeader>() == HEADER_LEN);

impl FrameHeader {
    /// Construct and validate a new wire frame header.
    pub fn new(
        can_id: u32,
        seq: u32,
        flow_id: u16,
        flags: FrameFlags,
        len: u8,
    ) -> Result<Self, WireError> {
        let header = Self {
            can_id: U32::new(can_id),
            seq: U32::new(seq),
            flow_id: U16::new(flow_id),
            flags: flags.bits(),
            len,
        };
        header.validate()?;
        Ok(header)
    }

    /// Validate flag bits, CAN ID range, and payload length.
    pub fn validate(&self) -> Result<FrameFlags, WireError> {
        let flags =
            FrameFlags::from_bits(self.flags).ok_or(WireError::ReservedFlags(self.flags))?;

        let is_fd = flags.contains(FrameFlags::FD);
        if !is_fd && flags.intersects(FrameFlags::BRS | FrameFlags::ESI) {
            return Err(WireError::InvalidFlags(flags));
        }
        if is_fd && flags.contains(FrameFlags::RTR) {
            return Err(WireError::InvalidFlags(flags));
        }

        let is_ext = flags.contains(FrameFlags::EFF);
        let id = self.can_id.get();
        let max_id = if is_ext { EXT_ID_MAX } else { STD_ID_MAX };
        if id > max_id {
            return Err(WireError::InvalidCanId {
                id,
                extended: is_ext,
            });
        }

        let max_len = if is_fd {
            MAX_FD_DATA_LEN
        } else {
            MAX_CLASSIC_DATA_LEN
        };
        let len = usize::from(self.len);
        if len > max_len {
            return Err(WireError::InvalidPayloadLen {
                len,
                max: max_len,
                flags,
            });
        }

        Ok(flags)
    }

    pub fn can_id(&self) -> u32 {
        self.can_id.get()
    }

    pub fn seq(&self) -> u32 {
        self.seq.get()
    }

    pub fn flow_id(&self) -> u16 {
        self.flow_id.get()
    }

    pub fn flags(&self) -> Result<FrameFlags, WireError> {
        FrameFlags::from_bits(self.flags).ok_or(WireError::ReservedFlags(self.flags))
    }

    pub fn payload_len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_extended(&self) -> bool {
        (self.flags & FrameFlags::EFF.bits()) != 0
    }
}

/// Complete decoded CANwire frame with inline payload storage (zero heap allocation).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub header: FrameHeader,
    data: [u8; MAX_FD_DATA_LEN],
}

impl WireFrame {
    /// Construct a validated wire frame from its components.
    pub fn new(
        can_id: u32,
        seq: u32,
        flow_id: u16,
        flags: FrameFlags,
        payload: &[u8],
    ) -> Result<Self, WireError> {
        let len = u8::try_from(payload.len()).map_err(|_| WireError::InvalidPayloadLen {
            len: payload.len(),
            max: if flags.contains(FrameFlags::FD) {
                MAX_FD_DATA_LEN
            } else {
                MAX_CLASSIC_DATA_LEN
            },
            flags,
        })?;
        let header = FrameHeader::new(can_id, seq, flow_id, flags, len)?;
        let mut data = [0u8; MAX_FD_DATA_LEN];
        data[..payload.len()].copy_from_slice(payload);
        Ok(Self { header, data })
    }

    /// Active payload bytes (`0..=8` for Classic CAN, `0..=64` for CAN FD).
    pub fn payload(&self) -> &[u8] {
        &self.data[..self.header.payload_len()]
    }

    /// Total serialized byte length (`HEADER_LEN + payload.len()`).
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.header.payload_len()
    }

    /// Append this frame to `dst`.
    pub fn encode_into(&self, dst: &mut BytesMut) {
        dst.reserve(self.encoded_len());
        dst.extend_from_slice(self.header.as_bytes());
        dst.extend_from_slice(self.payload());
    }

    /// Decode a single frame from the start of `buf`, returning the frame and remaining slice.
    pub fn decode_prefix(buf: &[u8]) -> Result<(Self, &[u8]), WireError> {
        let (header, rest) =
            FrameHeader::read_from_prefix(buf).map_err(|_| WireError::Truncated {
                expected: HEADER_LEN,
                actual: buf.len(),
            })?;
        header.validate()?;

        let len = header.payload_len();
        if rest.len() < len {
            return Err(WireError::Truncated {
                expected: HEADER_LEN + len,
                actual: buf.len(),
            });
        }

        let mut data = [0u8; MAX_FD_DATA_LEN];
        data[..len].copy_from_slice(&rest[..len]);
        Ok((Self { header, data }, &rest[len..]))
    }
}

/// Zero-delay packer that concatenates already-available frames into QUIC datagrams
/// bounded by `max_datagram_size`.
pub struct DatagramBatcher {
    max_datagram_size: usize,
    buf: BytesMut,
}

impl DatagramBatcher {
    pub fn new(max_datagram_size: usize) -> Self {
        Self {
            max_datagram_size,
            buf: BytesMut::with_capacity(max_datagram_size.min(1500)),
        }
    }

    /// Append `frame` to the current batch. If adding it would exceed `max_datagram_size`,
    /// returns the flushed prior datagram and starts a new batch with `frame`.
    pub fn push(&mut self, frame: &WireFrame) -> Result<Option<Bytes>, WireError> {
        let frame_len = frame.encoded_len();
        if frame_len > self.max_datagram_size {
            return Err(WireError::FrameExceedsDatagramMtu {
                frame_len,
                max_datagram_size: self.max_datagram_size,
            });
        }

        let flushed = if !self.buf.is_empty() && self.buf.len() + frame_len > self.max_datagram_size
        {
            Some(self.buf.split().freeze())
        } else {
            None
        };

        frame.encode_into(&mut self.buf);
        Ok(flushed)
    }

    /// Flush any buffered frames into a datagram, returning `None` if empty.
    pub fn finish(&mut self) -> Option<Bytes> {
        if self.buf.is_empty() {
            None
        } else {
            Some(self.buf.split().freeze())
        }
    }
}

/// Pack a slice of frames into one or more QUIC datagram payloads of at most `max_datagram_size`.
pub fn pack_datagram_batch(
    frames: &[WireFrame],
    max_datagram_size: usize,
) -> Result<Vec<Bytes>, WireError> {
    let mut batcher = DatagramBatcher::new(max_datagram_size);
    let mut out = Vec::new();
    for frame in frames {
        if let Some(dgram) = batcher.push(frame)? {
            out.push(dgram);
        }
    }
    if let Some(dgram) = batcher.finish() {
        out.push(dgram);
    }
    Ok(out)
}

/// Unpack a QUIC datagram into one or more validated frames, enforcing exact boundary framing.
pub fn unpack_datagram_batch(mut buf: &[u8]) -> Result<Vec<WireFrame>, WireError> {
    if buf.is_empty() {
        return Err(WireError::EmptyDatagram);
    }
    let mut frames = Vec::new();
    while !buf.is_empty() {
        let (frame, rest) = WireFrame::decode_prefix(buf)?;
        frames.push(frame);
        buf = rest;
    }
    Ok(frames)
}

/// RFC 1982 Section 3.2 serial number comparison for 32-bit unsigned sequence numbers.
///
/// Returns `true` iff `seq` is strictly newer than `last_seen` (`1 <= (seq - last_seen) mod 2^32 < 2^31`).
/// Equal values (`diff == 0`) and the half-space boundary (`diff == 2^31`) return `false`.
#[inline]
#[must_use]
pub fn rfc1982_is_newer(seq: u32, last_seen: u32) -> bool {
    seq.wrapping_sub(last_seen).cast_signed() > 0
}

/// Outcome of applying RFC 1982 `drop-old` filtering to an incoming frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FlowDecision {
    /// First frame seen for this `flow_id`, or strictly newer than `last_seen`.
    Accept,
    /// Duplicate or older sequence number (RFC 1982).
    DropStale,
    /// New `flow_id` could not be admitted because the per-connection cap was reached.
    DropTableFull,
}

/// Connection-scoped RFC 1982 sequence tracker keyed by sender `flow_id`.
#[derive(Debug)]
pub struct FlowTracker {
    max_flows: usize,
    last_seen: HashMap<u16, u32>,
}

impl FlowTracker {
    pub fn new(max_flows: usize) -> Self {
        Self {
            max_flows,
            last_seen: HashMap::new(),
        }
    }

    /// Check `seq` against the last seen sequence for `flow_id`, updating state when accepted.
    pub fn check_and_update(&mut self, flow_id: u16, seq: u32) -> FlowDecision {
        if let Some(prev) = self.last_seen.get_mut(&flow_id) {
            if rfc1982_is_newer(seq, *prev) {
                *prev = seq;
                FlowDecision::Accept
            } else {
                FlowDecision::DropStale
            }
        } else if self.last_seen.len() < self.max_flows {
            self.last_seen.insert(flow_id, seq);
            FlowDecision::Accept
        } else {
            FlowDecision::DropTableFull
        }
    }

    /// Clear all tracked flows (must be called on QUIC reconnect).
    pub fn reset(&mut self) {
        self.last_seen.clear();
    }

    pub fn len(&self) -> usize {
        self.last_seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last_seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip_classic_std_and_ext() {
        let std_frame =
            WireFrame::new(0x3F0, 42, 7, FrameFlags::empty(), &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(std_frame.encoded_len(), 20);

        let ext_frame =
            WireFrame::new(0x1FFF_1234, 0xDEAD_BEEF, 12, FrameFlags::EFF, &[0xAA, 0xBB]).unwrap();
        assert_eq!(ext_frame.encoded_len(), 14);

        let mut buf = BytesMut::new();
        std_frame.encode_into(&mut buf);
        ext_frame.encode_into(&mut buf);

        let (dec1, rest) = WireFrame::decode_prefix(&buf).unwrap();
        assert_eq!(dec1, std_frame);
        let (dec2, rest) = WireFrame::decode_prefix(rest).unwrap();
        assert_eq!(dec2, ext_frame);
        assert_eq!(rest, []);
    }

    #[test]
    fn frame_validation_rejects_bad_ids_flags_and_lengths() {
        // 11-bit ID overflow without EFF
        assert!(matches!(
            WireFrame::new(0x800, 0, 0, FrameFlags::empty(), &[]),
            Err(WireError::InvalidCanId {
                id: 0x800,
                extended: false
            })
        ));

        // 29-bit ID overflow with EFF
        assert!(matches!(
            WireFrame::new(0x2000_0000, 0, 0, FrameFlags::EFF, &[]),
            Err(WireError::InvalidCanId {
                id: 0x2000_0000,
                extended: true
            })
        ));

        // > 8 bytes on Classic CAN
        assert!(matches!(
            WireFrame::new(0x100, 0, 0, FrameFlags::empty(), &[0u8; 9]),
            Err(WireError::InvalidPayloadLen { len: 9, max: 8, .. })
        ));

        // CAN FD allows up to 64 bytes with BRS
        let fd = WireFrame::new(0x100, 1, 0, FrameFlags::FD | FrameFlags::BRS, &[7u8; 64]).unwrap();
        assert_eq!(fd.payload().len(), 64);

        // BRS without FD is invalid
        assert!(matches!(
            WireFrame::new(0x100, 0, 0, FrameFlags::BRS, &[]),
            Err(WireError::InvalidFlags(_))
        ));

        // FD + RTR is invalid
        assert!(matches!(
            WireFrame::new(0x100, 0, 0, FrameFlags::FD | FrameFlags::RTR, &[]),
            Err(WireError::InvalidFlags(_))
        ));

        // Reserved flag bit set on wire
        let mut raw = [0u8; HEADER_LEN];
        raw[10] = 0x80;
        assert_eq!(
            WireFrame::decode_prefix(&raw),
            Err(WireError::ReservedFlags(0x80))
        );
    }

    #[test]
    fn datagram_batching_splits_at_mtu_and_validates_boundaries() {
        let f1 = WireFrame::new(0x100, 1, 1, FrameFlags::empty(), &[1; 8]).unwrap(); // 20 B
        let f2 = WireFrame::new(0x101, 2, 1, FrameFlags::empty(), &[2; 8]).unwrap(); // 20 B
        let f3 = WireFrame::new(0x102, 3, 1, FrameFlags::empty(), &[3; 4]).unwrap(); // 16 B

        // MTU = 40 packs f1+f2 into first datagram, f3 into second
        let dgrams = pack_datagram_batch(&[f1, f2, f3], 40).unwrap();
        assert_eq!(dgrams.len(), 2);
        assert_eq!(unpack_datagram_batch(&dgrams[0]).unwrap(), vec![f1, f2]);
        assert_eq!(unpack_datagram_batch(&dgrams[1]).unwrap(), vec![f3]);

        // Empty datagram rejected
        assert_eq!(unpack_datagram_batch(&[]), Err(WireError::EmptyDatagram));

        // Truncated trailing bytes rejected
        let mut truncated = dgrams[0].to_vec();
        truncated.pop();
        assert!(matches!(
            unpack_datagram_batch(&truncated),
            Err(WireError::Truncated { .. })
        ));

        // Frame larger than MTU rejected
        assert!(matches!(
            pack_datagram_batch(&[f1], 19),
            Err(WireError::FrameExceedsDatagramMtu {
                frame_len: 20,
                max_datagram_size: 19
            })
        ));
    }

    #[test]
    fn rfc1982_wrap_around_and_boundary_semantics() {
        assert!(!rfc1982_is_newer(0, 0));
        assert!(rfc1982_is_newer(1, 0));
        assert!(!rfc1982_is_newer(0, 1));

        // Wrap across u32::MAX -> 0
        assert!(rfc1982_is_newer(0, u32::MAX));
        assert!(rfc1982_is_newer(5, u32::MAX - 10));
        assert!(!rfc1982_is_newer(u32::MAX, 0));

        // Half-space boundary: diff == 2^31 - 1 is newer; diff == 2^31 is undefined (not newer)
        assert!(rfc1982_is_newer(0x7FFF_FFFF, 0));
        assert!(!rfc1982_is_newer(0x8000_0000, 0));
        assert!(!rfc1982_is_newer(0x8000_0001, 0));
    }

    #[test]
    fn flow_tracker_enforces_order_cap_and_reset() {
        let mut tracker = FlowTracker::new(2);

        assert_eq!(tracker.check_and_update(1, 10), FlowDecision::Accept);
        assert_eq!(tracker.check_and_update(1, 10), FlowDecision::DropStale);
        assert_eq!(tracker.check_and_update(1, 9), FlowDecision::DropStale);
        assert_eq!(tracker.check_and_update(1, 12), FlowDecision::Accept);
        assert_eq!(tracker.check_and_update(1, 11), FlowDecision::DropStale);

        // Wrap-around
        assert_eq!(tracker.check_and_update(2, u32::MAX), FlowDecision::Accept);
        assert_eq!(tracker.check_and_update(2, 0), FlowDecision::Accept);
        assert_eq!(
            tracker.check_and_update(2, u32::MAX),
            FlowDecision::DropStale
        );

        // Table cap enforced
        assert_eq!(tracker.check_and_update(3, 0), FlowDecision::DropTableFull);

        // Reset clears state for reconnect
        tracker.reset();
        assert!(tracker.is_empty());
        assert_eq!(tracker.check_and_update(1, 0), FlowDecision::Accept);
    }
}
