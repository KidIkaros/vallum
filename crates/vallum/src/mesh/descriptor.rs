// SPDX-License-Identifier: Apache-2.0

//! The self-signed presence descriptor (ADR-0069 D1).
//!
//! A descriptor is how a mesh client asserts its own current state: its
//! public line, its monotonic serial, and its candidate endpoints. The
//! server distributes these blobs verbatim — it composes nothing, because
//! anything it composes is something it could falsify. The signature is
//! hybrid (fail-closed, both legs must verify) and covers the exact wire
//! bytes with a domain label, so what verifies is what was transmitted —
//! never a reconstruction.
//!
//! ## Layout (fixed, big-endian, strictly parsed)
//!
//! ```text
//! [0]        version u8 = 1
//! [1..9]     serial u64            publisher-monotonic, never decreasing
//! [9..17]    issued_at u64         unix seconds
//! [17..19]   public_line_len u16
//! [19..]     public_line           UTF-8 `vallum1:...` line
//! then       candidate_count u8
//! per candidate:
//!            family u8             4 or 6
//!            addr                  4 or 16 bytes by family
//!            port u16
//!            kind u8               1=lan 2=stun 3=port-forward
//! then       sig_len u16
//!            sig                   hybrid signature over DOMAIN || all prior bytes
//! ```

use crate::error::Error;
use crate::keys;
use vallum_protocol::sans_io::crypto::CryptoSuite;

/// Domain separation: a descriptor signature can never verify as anything
/// else, anywhere else in the system.
const DOMAIN: &[u8] = b"vallum:mesh:descriptor:v1";

pub const VERSION: u8 = 1;
pub const KIND_LAN: u8 = 1;
pub const KIND_STUN: u8 = 2;
pub const KIND_PORT_FORWARD: u8 = 3;

/// The most bytes a descriptor may occupy. Public lines are suite-dependent
/// but bounded; candidates are bounded at 16; the hybrid signature is the
/// large part. Generous but finite, so a length field can never demand more.
pub const MAX_DESCRIPTOR_LEN: usize = 16384;
const MAX_CANDIDATES: usize = 16;

/// One candidate endpoint the publisher believes it is reachable at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub addr: std::net::IpAddr,
    pub port: u16,
    pub kind: u8,
}

/// A parsed descriptor whose structure is valid. Verification of the
/// signature is a separate step — parse-then-verify, never parse-as-verify.
#[derive(Debug, Clone)]
pub struct Descriptor {
    pub serial: u64,
    pub issued_at: u64,
    pub public_line: String,
    pub candidates: Vec<Candidate>,
    /// The exact bytes the signature covers (`DOMAIN` is implicit) — kept so
    /// verification hashes what was received, not what was reconstructed.
    body: Vec<u8>,
    sig: Vec<u8>,
    /// The whole blob, verbatim — what the board stores and redistributes.
    blob: Vec<u8>,
}

impl Descriptor {
    /// Build and sign a descriptor. The identity must carry a signing half —
    /// a KEM-only key cannot publish, because unsigned presence is worthless.
    pub fn sign(
        suite: &dyn CryptoSuite,
        identity: &vallum_protocol::sans_io::core::identity::StaticIdentity,
        public_line: &str,
        serial: u64,
        issued_at: u64,
        candidates: &[Candidate],
    ) -> Result<Vec<u8>, Error> {
        let Some(signing) = identity.signing() else {
            return Err(Error::Usage(
                "mesh: this key has no signing half — a mesh identity needs `keygen --signing`"
                    .to_owned(),
            ));
        };
        if candidates.len() > MAX_CANDIDATES {
            return Err(Error::Usage(format!(
                "mesh: at most {MAX_CANDIDATES} candidates, got {}",
                candidates.len()
            )));
        }
        let mut body = Vec::with_capacity(256);
        body.push(VERSION);
        body.extend_from_slice(&serial.to_be_bytes());
        body.extend_from_slice(&issued_at.to_be_bytes());
        let line_bytes = public_line.as_bytes();
        body.extend_from_slice(&(line_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(line_bytes);
        body.push(candidates.len() as u8);
        for candidate in candidates {
            encode_candidate(&mut body, candidate)?;
        }

        let mut input = Vec::with_capacity(DOMAIN.len() + body.len());
        input.extend_from_slice(DOMAIN);
        input.extend_from_slice(&body);
        let sig = suite.sign(signing.secret(), &input).map_err(|error| {
            Error::Identity(format!("mesh: descriptor signing failed: {error}"))
        })?;

        let mut blob = body;
        blob.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        blob.extend_from_slice(&sig);
        Ok(blob)
    }

    /// Parse the blob structurally. Strict: trailing garbage, truncation,
    /// impossible counts, and unknown versions all refuse.
    pub fn parse(blob: &[u8]) -> Result<Self, Error> {
        let bad = |what: &str| Error::Identity(format!("mesh: descriptor malformed: {what}"));
        if blob.len() > MAX_DESCRIPTOR_LEN {
            return Err(bad("over maximum length"));
        }
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize, what: &str| -> Result<&[u8], Error> {
            if blob.len() < *pos + n {
                return Err(bad(what));
            }
            let out = &blob[*pos..*pos + n];
            *pos += n;
            Ok(out)
        };
        let version = take(&mut pos, 1, "truncated version")?[0];
        if version != VERSION {
            return Err(bad("unknown version"));
        }
        let serial = be_u64(take(&mut pos, 8, "truncated serial")?);
        let issued_at = be_u64(take(&mut pos, 8, "truncated timestamp")?);
        let line_len = be_u16(take(&mut pos, 2, "truncated line length")?) as usize;
        let line_bytes = take(&mut pos, line_len, "truncated public line")?;
        let public_line = std::str::from_utf8(line_bytes)
            .map_err(|_| bad("public line is not UTF-8"))?
            .to_owned();
        let count = take(&mut pos, 1, "truncated candidate count")?[0] as usize;
        if count > MAX_CANDIDATES {
            return Err(bad("candidate count over maximum"));
        }
        let mut candidates = Vec::with_capacity(count);
        for _ in 0..count {
            candidates
                .push(decode_candidate(blob, &mut pos).ok_or_else(|| bad("truncated candidate"))?);
        }
        // Everything up to here is the signed body.
        let body = blob[..pos].to_vec();
        let sig_len = be_u16(take(&mut pos, 2, "truncated signature length")?) as usize;
        let sig = take(&mut pos, sig_len, "truncated signature")?.to_vec();
        if pos != blob.len() {
            return Err(bad("trailing bytes after signature"));
        }
        Ok(Descriptor {
            serial,
            issued_at,
            public_line,
            candidates,
            body,
            sig,
            blob: blob.to_vec(),
        })
    }

    /// Verify the signature against the public line the blob itself carries.
    /// Hybrid and fail-closed: the suite comes from the line, both legs must
    /// verify, and a KEM-only line is a refusal, never a downgrade.
    pub fn verify(&self) -> Result<crate::mesh::fingerprint::Fingerprint, Error> {
        let (suite_id, peer) = keys::decode_public(&self.public_line).map_err(|error| {
            Error::Identity(format!("mesh: descriptor public line invalid: {error}"))
        })?;
        let suite = vallum_protocol::Suite::from_id(suite_id)
            .map_err(|error| Error::Suite(error.to_string()))?;
        let Some(signing_pk) = peer.signing() else {
            return Err(Error::Identity(
                "mesh: descriptor public line carries no signing key — unsigned presence is \
                 not presence"
                    .to_owned(),
            ));
        };
        let mut input = Vec::with_capacity(DOMAIN.len() + self.body.len());
        input.extend_from_slice(DOMAIN);
        input.extend_from_slice(&self.body);
        if !suite.verify(signing_pk, &input, &self.sig) {
            return Err(Error::Identity(
                "mesh: descriptor signature does not verify".to_owned(),
            ));
        }
        Ok(crate::mesh::fingerprint::Fingerprint::of(&self.public_line))
    }

    /// The blob verbatim — what the board stores and serves.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }
}

/// Read big-endian integers from slices whose length the framing already
/// proved — `take` returns exactly what was asked or errors first.
fn be_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

fn be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn encode_candidate(body: &mut Vec<u8>, candidate: &Candidate) -> Result<(), Error> {
    match candidate.addr {
        std::net::IpAddr::V4(v4) => {
            body.push(4);
            body.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            body.push(6);
            body.extend_from_slice(&v6.octets());
        }
    }
    body.extend_from_slice(&candidate.port.to_be_bytes());
    if !(KIND_LAN..=KIND_PORT_FORWARD).contains(&candidate.kind) {
        return Err(Error::Usage(format!(
            "mesh: candidate kind {} is not a known kind",
            candidate.kind
        )));
    }
    body.push(candidate.kind);
    Ok(())
}

fn decode_candidate(blob: &[u8], pos: &mut usize) -> Option<Candidate> {
    let family = *blob.get(*pos)?;
    *pos += 1;
    let addr_len = match family {
        4 => 4,
        6 => 16,
        _ => return None,
    };
    let addr_bytes = blob.get(*pos..*pos + addr_len)?;
    *pos += addr_len;
    let addr = if family == 4 {
        std::net::IpAddr::from(<[u8; 4]>::try_from(addr_bytes).ok()?)
    } else {
        std::net::IpAddr::from(<[u8; 16]>::try_from(addr_bytes).ok()?)
    };
    let port = u16::from_be_bytes(blob.get(*pos..*pos + 2)?.try_into().ok()?);
    *pos += 2;
    let kind = *blob.get(*pos)?;
    *pos += 1;
    Some(Candidate { addr, port, kind })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use vallum_protocol::sans_io::core::identity::StaticIdentity;

    fn identity_with_signing() -> (vallum_protocol::Suite, StaticIdentity, String) {
        let suite = vallum_protocol::Suite::TriHybrid;
        let identity = StaticIdentity::generate_with_signing(&suite, &[7u8; 32]).unwrap();
        let line = identity.to_peer().to_public_line(suite.suite_id());
        (suite, identity, line)
    }

    fn candidates() -> Vec<Candidate> {
        vec![
            Candidate {
                addr: "192.168.1.5".parse().unwrap(),
                port: 51820,
                kind: KIND_LAN,
            },
            Candidate {
                addr: "2001:db8::7".parse().unwrap(),
                port: 51820,
                kind: KIND_STUN,
            },
        ]
    }

    #[test]
    fn a_signed_descriptor_round_trips_and_verifies() {
        let (suite, identity, line) = identity_with_signing();
        let blob =
            Descriptor::sign(&suite, &identity, &line, 3, 1700000000, &candidates()).unwrap();
        let parsed = Descriptor::parse(&blob).unwrap();
        assert_eq!(parsed.serial, 3);
        assert_eq!(parsed.issued_at, 1700000000);
        assert_eq!(parsed.public_line, line);
        assert_eq!(parsed.candidates, candidates());
        let fp = parsed.verify().expect("a valid signature verifies");
        assert_eq!(fp, crate::mesh::fingerprint::Fingerprint::of(&line));
    }

    #[test]
    fn a_byte_flipped_in_the_body_fails_verification() {
        let (suite, identity, line) = identity_with_signing();
        let mut blob =
            Descriptor::sign(&suite, &identity, &line, 3, 1700000000, &candidates()).unwrap();
        // Flip one byte inside the serial — deep in the signed region.
        blob[3] ^= 0x01;
        let parsed = Descriptor::parse(&blob).unwrap();
        assert!(parsed.verify().is_err(), "a tampered body must not verify");
    }

    #[test]
    fn a_byte_flipped_in_the_signature_fails_verification() {
        let (suite, identity, line) = identity_with_signing();
        let mut blob =
            Descriptor::sign(&suite, &identity, &line, 3, 1700000000, &candidates()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        let parsed = Descriptor::parse(&blob);
        // The flip may corrupt structure or signature — either way it must not verify.
        if let Ok(parsed) = parsed {
            assert!(parsed.verify().is_err());
        }
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let (suite, identity, line) = identity_with_signing();
        let mut blob = Descriptor::sign(&suite, &identity, &line, 1, 1, &[]).unwrap();
        blob.push(0);
        assert!(Descriptor::parse(&blob).is_err());
    }

    #[test]
    fn truncation_at_any_point_is_refused() {
        let (suite, identity, line) = identity_with_signing();
        let blob = Descriptor::sign(&suite, &identity, &line, 1, 1, &candidates()).unwrap();
        for cut in [0, 1, 8, 9, 17, 19, blob.len() / 2, blob.len() - 1] {
            assert!(
                Descriptor::parse(&blob[..cut]).is_err(),
                "truncation at {cut} must refuse"
            );
        }
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let (suite, identity, line) = identity_with_signing();
        let mut blob = Descriptor::sign(&suite, &identity, &line, 1, 1, &[]).unwrap();
        blob[0] = 99;
        assert!(Descriptor::parse(&blob).is_err());
    }

    #[test]
    fn v4_and_v6_candidates_round_trip_exactly() {
        let (suite, identity, line) = identity_with_signing();
        let mixed = vec![
            Candidate {
                addr: "10.0.0.1".parse().unwrap(),
                port: 1,
                kind: KIND_LAN,
            },
            Candidate {
                addr: "fe80::1".parse().unwrap(),
                port: 65535,
                kind: KIND_PORT_FORWARD,
            },
        ];
        let blob = Descriptor::sign(&suite, &identity, &line, 1, 1, &mixed).unwrap();
        let parsed = Descriptor::parse(&blob).unwrap();
        assert_eq!(
            parsed.candidates, mixed,
            "families must survive exactly (ADR-0069: v6 in schema from day one)"
        );
    }
}
