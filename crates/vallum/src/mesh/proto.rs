// SPDX-License-Identifier: Apache-2.0

//! The board wire protocol (ADR-0069 D1): length-prefixed frames over TCP
//! inside the tunnel.
//!
//! TCP because the channel is already authenticated and encrypted by the
//! tunnel that carries it — the protocol's job is framing, not security.
//! What security semantics exist live in the payloads: descriptors verify
//! or they do not, fingerprints pin or they do not. The framing here is
//! deliberately minimal: fixed layout, strict parse, no versioning
//! negotiation beyond a byte that can only move forward.
//!
//! ## Framing
//!
//! ```text
//! [len u32 BE][type u8][payload ...]
//! len covers type + payload; len ∈ [1, MAX_FRAME]
//! ```
//!
//! ## Messages
//!
//! ```text
//! 0x01 PUBLISH      payload: descriptor blob verbatim
//! 0x02 PUBLISH_OK   payload: [board_serial u64]
//! 0x03 POLL         payload: empty
//! 0x04 PEER_SET     payload: [board_serial u64][count u16] then entries:
//!                   [line_len u16][public_line][overlay_count u8]
//!                   per overlay: [family u8][addr bytes]
//!                   then [descriptor_len u32][blob — len 0 means none]
//! 0x05 REFUSED      payload: [reason_len u16][reason utf8]
//! ```

use crate::error::Error;
use crate::mesh::fingerprint::Fingerprint;
use std::io::{Read, Write};
use std::net::IpAddr;

pub const TYPE_PUBLISH: u8 = 0x01;
pub const TYPE_PUBLISH_OK: u8 = 0x02;
pub const TYPE_POLL: u8 = 0x03;
pub const TYPE_PEER_SET: u8 = 0x04;
pub const TYPE_REFUSED: u8 = 0x05;

/// The most a frame may carry. A descriptor is at most 16 KiB; a peer set
/// of a hundred fully-described peers fits in ten times that. Personal
/// tailnets are smaller by orders of magnitude — the bound exists so a
/// corrupt length prefix can never command unbounded allocation.
pub const MAX_FRAME: u32 = 1 << 20;

/// One entry of a peer set: server-authoritative membership plus the
/// client-authoritative descriptor when one has been published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    pub public_line: String,
    pub overlays: Vec<IpAddr>,
    /// The descriptor blob verbatim, if the peer has ever published. The
    /// fingerprint is never transmitted — it is derived from the line,
    /// because a transmitted copy would be one more thing to falsify.
    pub descriptor: Option<Vec<u8>>,
}

impl PeerEntry {
    /// The canonical reference, derived where it is used.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.public_line)
    }
}

/// A decoded peer set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSet {
    pub board_serial: u64,
    pub entries: Vec<PeerEntry>,
}

/// The board-side decode of one frame's meaningful payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Publish(Vec<u8>),
    PublishOk(u64),
    Poll,
    PeerSet(PeerSet),
    Refused(String),
}

/// Read big-endian integers from slices whose length the framing already
/// proved — `take` returns exactly what was asked or errors first, so the
/// indexing here is structural, never a runtime risk.
fn be_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn bad(what: &str) -> Error {
    Error::Identity(format!("mesh: protocol malformed: {what}"))
}

/// Encode a frame. Returns the bytes to write, length prefix included.
pub fn encode_frame(msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let len = 1 + payload.len() as u32;
    if len > MAX_FRAME {
        return Err(Error::Usage(format!(
            "mesh: frame of {len} bytes exceeds the {MAX_FRAME} maximum"
        )));
    }
    let mut out = Vec::with_capacity(4 + len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encode the publish of a descriptor blob.
pub fn encode_publish(descriptor_blob: &[u8]) -> Result<Vec<u8>, Error> {
    encode_frame(TYPE_PUBLISH, descriptor_blob)
}

pub fn encode_publish_ok(board_serial: u64) -> Result<Vec<u8>, Error> {
    encode_frame(TYPE_PUBLISH_OK, &board_serial.to_be_bytes())
}

pub fn encode_poll() -> Result<Vec<u8>, Error> {
    encode_frame(TYPE_POLL, &[])
}

pub fn encode_refused(reason: &str) -> Result<Vec<u8>, Error> {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&(reason.len() as u16).to_be_bytes());
    payload.extend_from_slice(reason.as_bytes());
    encode_frame(TYPE_REFUSED, &payload)
}

/// Encode a peer set. Entries are written in canonical fingerprint order —
/// the set is a set, and canonical ordering means two encodings of the same
/// membership are byte-identical, which pins cheaply test.
pub fn encode_peer_set(set: &PeerSet) -> Result<Vec<u8>, Error> {
    let mut entries: Vec<&PeerEntry> = set.entries.iter().collect();
    entries.sort_by_key(|entry| entry.fingerprint());
    let mut payload = Vec::with_capacity(1024);
    payload.extend_from_slice(&set.board_serial.to_be_bytes());
    payload.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for entry in entries {
        let line = entry.public_line.as_bytes();
        payload.extend_from_slice(&(line.len() as u16).to_be_bytes());
        payload.extend_from_slice(line);
        payload.push(entry.overlays.len() as u8);
        for overlay in &entry.overlays {
            match overlay {
                IpAddr::V4(v4) => {
                    payload.push(4);
                    payload.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    payload.push(6);
                    payload.extend_from_slice(&v6.octets());
                }
            }
        }
        match &entry.descriptor {
            Some(blob) => {
                payload.extend_from_slice(&(blob.len() as u32).to_be_bytes());
                payload.extend_from_slice(blob);
            }
            None => payload.extend_from_slice(&0u32.to_be_bytes()),
        }
    }
    encode_frame(TYPE_PEER_SET, &payload)
}

/// Read one frame from a stream. EOF before any byte is clean shutdown;
/// mid-frame EOF is corruption.
pub fn read_frame(reader: &mut impl Read) -> Result<Option<(u8, Vec<u8>)>, Error> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(Error::Io(error)),
    }
    let len = u32::from_be_bytes(len_buf);
    if len == 0 || len > MAX_FRAME {
        return Err(bad("frame length out of bounds"));
    }
    let mut body = vec![0u8; len as usize];
    reader.read_exact(&mut body).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            bad("frame truncated mid-body")
        } else {
            Error::Io(error)
        }
    })?;
    Ok(Some((body[0], body[1..].to_vec())))
}

/// Decode a frame body into a message. Strict: trailing bytes refuse.
pub fn decode_message(msg_type: u8, payload: &[u8]) -> Result<Message, Error> {
    match msg_type {
        TYPE_PUBLISH => {
            if payload.is_empty() {
                return Err(bad("empty publish"));
            }
            Ok(Message::Publish(payload.to_vec()))
        }
        TYPE_PUBLISH_OK => {
            if payload.len() != 8 {
                return Err(bad("publish-ok length is not 8"));
            }
            Ok(Message::PublishOk(be_u64(payload)))
        }
        TYPE_POLL => {
            if !payload.is_empty() {
                return Err(bad("poll carries payload"));
            }
            Ok(Message::Poll)
        }
        TYPE_REFUSED => {
            if payload.len() < 2 {
                return Err(bad("refused truncated"));
            }
            let len = be_u16(&payload[..2]) as usize;
            if payload.len() != 2 + len {
                return Err(bad("refused length mismatch"));
            }
            let reason =
                std::str::from_utf8(&payload[2..]).map_err(|_| bad("refused reason not utf-8"))?;
            Ok(Message::Refused(reason.to_owned()))
        }
        TYPE_PEER_SET => decode_peer_set(payload).map(Message::PeerSet),
        other => Err(bad(&format!("unknown message type 0x{other:02x}"))),
    }
}

fn decode_peer_set(payload: &[u8]) -> Result<PeerSet, Error> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize, what: &str| -> Result<&[u8], Error> {
        if payload.len() < *pos + n {
            return Err(bad(what));
        }
        let out = &payload[*pos..*pos + n];
        *pos += n;
        Ok(out)
    };
    let board_serial = be_u64(take(&mut pos, 8, "truncated serial")?);
    let count = be_u16(take(&mut pos, 2, "truncated count")?) as usize;
    let mut entries = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let line_len = be_u16(take(&mut pos, 2, "truncated line length")?) as usize;
        let line = std::str::from_utf8(take(&mut pos, line_len, "truncated public line")?)
            .map_err(|_| bad("public line not utf-8"))?
            .to_owned();
        let overlay_count = take(&mut pos, 1, "truncated overlay count")?[0] as usize;
        let mut overlays = Vec::with_capacity(overlay_count.min(8));
        for _ in 0..overlay_count {
            let family = take(&mut pos, 1, "truncated overlay family")?[0];
            let len = match family {
                4 => 4,
                6 => 16,
                _ => return Err(bad("unknown overlay family")),
            };
            let bytes = take(&mut pos, len, "truncated overlay address")?;
            let addr = if family == 4 {
                IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                IpAddr::from([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                    bytes[15],
                ])
            };
            overlays.push(addr);
        }
        let descriptor_len = be_u32(take(&mut pos, 4, "truncated descriptor length")?) as usize;
        let descriptor = if descriptor_len == 0 {
            None
        } else {
            Some(take(&mut pos, descriptor_len, "truncated descriptor")?.to_vec())
        };
        entries.push(PeerEntry {
            public_line: line,
            overlays,
            descriptor,
        });
    }
    if pos != payload.len() {
        return Err(bad("trailing bytes after peer set"));
    }
    Ok(PeerSet {
        board_serial,
        entries,
    })
}

/// Write a whole frame to a stream.
pub fn write_frame(writer: &mut impl Write, frame: &[u8]) -> Result<(), Error> {
    writer.write_all(frame).map_err(Error::Io)?;
    writer.flush().map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::io::Cursor;

    fn sample_set() -> PeerSet {
        PeerSet {
            board_serial: 42,
            entries: vec![
                PeerEntry {
                    public_line: "vallum1:0003:peer-a:sig-a".to_owned(),
                    overlays: vec!["10.7.0.4".parse().unwrap()],
                    descriptor: Some(vec![1, 2, 3, 4]),
                },
                PeerEntry {
                    public_line: "vallum1:0003:peer-b:sig-b".to_owned(),
                    overlays: vec!["10.7.0.9".parse().unwrap(), "fd00:7::9".parse().unwrap()],
                    descriptor: None,
                },
            ],
        }
    }

    #[test]
    fn peer_sets_round_trip_byte_exact() {
        let frame = encode_peer_set(&sample_set()).unwrap();
        let mut cursor = Cursor::new(&frame);
        let (msg_type, payload) = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(msg_type, TYPE_PEER_SET);
        match decode_message(msg_type, &payload).unwrap() {
            Message::PeerSet(set) => assert_eq!(set.entries, sample_set().entries),
            other => panic!("wrong message: {other:?}"),
        }
    }

    #[test]
    fn encoding_is_canonical_under_entry_order() {
        let mut reversed = sample_set();
        reversed.entries.reverse();
        assert_eq!(
            encode_peer_set(&sample_set()).unwrap(),
            encode_peer_set(&reversed).unwrap(),
            "a set is a set — ordering must not change the bytes"
        );
    }

    #[test]
    fn every_message_type_round_trips() {
        for (frame, want_type) in [
            (encode_publish(&[9, 9, 9]).unwrap(), TYPE_PUBLISH),
            (encode_publish_ok(7).unwrap(), TYPE_PUBLISH_OK),
            (encode_poll().unwrap(), TYPE_POLL),
            (encode_refused("not enrolled").unwrap(), TYPE_REFUSED),
        ] {
            let mut cursor = Cursor::new(&frame);
            let (msg_type, payload) = read_frame(&mut cursor).unwrap().unwrap();
            assert_eq!(msg_type, want_type);
            decode_message(msg_type, &payload).unwrap();
        }
    }

    #[test]
    fn trailing_bytes_in_a_peer_set_are_refused() {
        let frame = encode_peer_set(&sample_set()).unwrap();
        // Rebuild the payload manually with an extra byte appended.
        let mut payload = frame[4..].to_vec();
        payload.push(0);
        assert!(decode_message(TYPE_PEER_SET, &payload[1..]).is_err());
    }

    #[test]
    fn an_overlarge_length_prefix_is_refused_before_allocation() {
        let mut cursor = Cursor::new((MAX_FRAME + 1).to_be_bytes());
        assert!(read_frame(&mut cursor).is_err());
    }

    #[test]
    fn mid_frame_eof_is_corruption_not_shutdown() {
        let frame = encode_poll().unwrap();
        let mut cursor = Cursor::new(&frame[..frame.len() - 1]);
        assert!(read_frame(&mut cursor).is_err());
    }

    #[test]
    fn clean_eof_is_none() {
        let mut cursor = Cursor::new(Vec::<u8>::new());
        assert!(read_frame(&mut cursor).unwrap().is_none());
    }
}
