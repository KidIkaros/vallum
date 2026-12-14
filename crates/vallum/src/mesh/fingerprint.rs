// SPDX-License-Identifier: Apache-2.0

//! The canonical mesh peer reference (ADR-0069 D1): the full-width hash of
//! the public line.
//!
//! `keys::fingerprint` already exists, but it is the *human* form — 12 hex
//! characters meant for operator eyeballs. Machine keying deserves full
//! width: board rows, pin files, key-exchange state, and migration state all
//! reference peers by this value, and only this value. The derivation label
//! is deliberately the same one the human form uses — one peer, one
//! fingerprint, two widths — so the machine form is never a third identity
//! for the same key.

use crate::keys;
use vallum_protocol::sans_io::crypto::CryptoSuite;

/// The full 32-byte fingerprint of a public line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    /// Hash the public line into its canonical machine reference.
    pub fn of(public_line: &str) -> Self {
        // Same label, same suite choice as the human form — see
        // `keys::fingerprint` for why the always-compiled suite is used.
        let suite = vallum_protocol::Suite::X25519Sntrup761;
        let hash = suite.hash(b"vallum/peer/fingerprint/v1", public_line.as_bytes());
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&hash[..32]);
        Fingerprint(bytes)
    }

    /// The human form — the same 12 characters `keys::fingerprint` produces.
    pub fn short(&self) -> String {
        keys::hex_encode(&self.0[..6])
    }

    /// Full hex, for state files.
    pub fn hex(&self) -> String {
        keys::hex_encode(&self.0)
    }

    /// Parse the full-hex form from a state file.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = keys::hex_decode(text.trim()).ok()?;
        let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
        Some(Fingerprint(arr))
    }
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.hex())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_short_form_matches_the_human_fingerprint_exactly() {
        let line = "vallum1:0003:aa:bb";
        let fp = Fingerprint::of(line);
        assert_eq!(
            fp.short(),
            keys::fingerprint(line),
            "machine and human forms are widths of one identity, never two identities"
        );
    }

    #[test]
    fn hex_round_trips() {
        let fp = Fingerprint::of("vallum1:0006:x:y");
        assert_eq!(Fingerprint::from_hex(&fp.hex()), Some(fp));
    }

    #[test]
    fn distinct_lines_have_distinct_fingerprints() {
        assert_ne!(
            Fingerprint::of("vallum1:0003:a:b"),
            Fingerprint::of("vallum1:0003:a:c")
        );
    }
}
