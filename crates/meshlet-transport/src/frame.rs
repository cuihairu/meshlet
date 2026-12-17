//! Length-prefixed datagram framing over a reliable TLS byte stream (ADR-018 §6.2).
//!
//! Wire format (big-endian):
//! ```text
//! [kind: u8][len: u32_be][payload: len bytes]
//! ```
//!
//! - `kind = 1` (`Auth`): UTF-8 JSON [`crate::PathAuth`], sent once by the
//!   dialer immediately after the TLS 1.3 handshake (before any datagram);
//! - `kind = 2` (`Datagram`): one raw WireGuard UDP packet (32..=65535 bytes;
//!   WireGuard handshake initiation is 148 bytes, data packets are MTU+32).
//!
//! [`FrameDecoder`] is incremental: arbitrary TCP segmentation and coalesced
//! frames are handled without assuming one `read()` equals one frame, and any
//! frame declaring `len > MAX_FRAME_PAYLOAD` is rejected before allocating.

use crate::error::TransportError;

/// First frame sent by the dialer: path authentication (`PathAuth` JSON).
pub const FRAME_AUTH: u8 = 1;
/// Subsequent frames in both directions: one raw WireGuard UDP datagram.
pub const FRAME_DATAGRAM: u8 = 2;

/// Maximum payload of one frame (the IPv4/UDP maximum datagram size).
/// Prevents a malicious or corrupt peer from forcing unbounded allocations.
pub const MAX_FRAME_PAYLOAD: usize = 65_535;
/// Header size in bytes (`kind` + `len`).
pub const FRAME_HEADER_LEN: usize = 5;

/// Validate a frame kind byte.
pub fn validate_kind(kind: u8) -> Result<(), TransportError> {
    match kind {
        FRAME_AUTH | FRAME_DATAGRAM => Ok(()),
        other => Err(TransportError::Frame(format!("unknown frame kind {other}"))),
    }
}

/// Encode one frame (`kind` + big-endian `len` + `payload`).
pub fn encode_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    validate_kind(kind)?;
    if kind == FRAME_AUTH && payload.is_empty() {
        return Err(TransportError::Frame("empty auth frame".into()));
    }
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(TransportError::Frame(format!(
            "frame payload {} exceeds {MAX_FRAME_PAYLOAD}",
            payload.len()
        )));
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.push(kind);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Incremental stream decoder for [`encode_frame`] frames.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append newly read stream bytes. Bytes beyond `2 * MAX_FRAME_PAYLOAD`
    /// without producing a frame indicate a desynchronized/oversized stream.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        if self.buf.len().saturating_add(bytes.len()) > 2 * MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN {
            return Err(TransportError::Frame("decoder buffer overflow".into()));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Pop the next complete frame, or `Ok(None)` if more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>, TransportError> {
        if self.buf.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let kind = self.buf[0];
        validate_kind(kind)?;
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if len > MAX_FRAME_PAYLOAD {
            return Err(TransportError::Frame(format!(
                "declared frame length {len} exceeds {MAX_FRAME_PAYLOAD}"
            )));
        }
        if self.buf.len() < FRAME_HEADER_LEN + len {
            return Ok(None);
        }
        let payload = self.buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec();
        self.buf.drain(..FRAME_HEADER_LEN + len);
        Ok(Some((kind, payload)))
    }

    /// True when no complete or partial frame bytes remain buffered.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_coalesced_frames_decode_exactly() {
        let f1 = encode_frame(FRAME_AUTH, br#"{"relay_id":"r1"}"#).unwrap();
        let f2 = encode_frame(FRAME_DATAGRAM, &[0xAA; 148]).unwrap();
        let f3 = encode_frame(FRAME_DATAGRAM, &[0xBB; 1400]).unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&f1);
        wire.extend_from_slice(&f2);
        wire.extend_from_slice(&f3);

        // Feed one byte at a time (worst-case segmentation).
        let mut dec = FrameDecoder::new();
        let mut got = Vec::new();
        for (i, b) in wire.iter().enumerate() {
            dec.push(&[*b]).unwrap();
            while let Some(frame) = dec.next_frame().unwrap() {
                got.push(frame);
            }
            if i + 1 < wire.len() {
                assert!(got.len() < 3);
            }
        }
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].0, FRAME_AUTH);
        assert_eq!(got[1].1, vec![0xAA; 148]);
        assert_eq!(got[2].1, vec![0xBB; 1400]);
        assert!(dec.is_empty());
    }

    #[test]
    fn oversized_and_unknown_frames_fail_closed() {
        // Declared length > 65535 must error as soon as the 5-byte header arrives,
        // without waiting for (or allocating) the claimed body.
        let mut dec = FrameDecoder::new();
        dec.push(&[FRAME_DATAGRAM, 0x00, 0x01, 0x00, 0x01]).unwrap();
        assert!(matches!(dec.next_frame(), Err(TransportError::Frame(_))));

        let mut unknown = FrameDecoder::new();
        unknown.push(&[99, 0, 0, 0, 1, 0]).unwrap();
        assert!(matches!(
            unknown.next_frame(),
            Err(TransportError::Frame(_))
        ));

        assert!(encode_frame(FRAME_AUTH, b"").is_err());
        assert!(encode_frame(FRAME_DATAGRAM, &vec![0; MAX_FRAME_PAYLOAD + 1]).is_err());
        assert_eq!(
            encode_frame(FRAME_DATAGRAM, &[1, 2, 3]).unwrap(),
            vec![2, 0, 0, 0, 3, 1, 2, 3]
        );
    }
}
