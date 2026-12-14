// SPDX-License-Identifier: Apache-2.0

//! The board: membership, publication validation, distribution (ADR-0069
//! D1, D8).
//!
//! The trust division, stated once and enforced everywhere:
//!
//! - **Membership is server-authoritative.** Who is enrolled, with what
//!   public line and overlay addresses, comes from the server's own peer
//!   table — the enrolment authority is the only source. Clients pin this
//!   (D7) precisely because the server is the authority and could abuse it.
//! - **Presence is client-authoritative.** Candidates and liveness arrive
//!   only as self-signed descriptors, stored and redistributed verbatim.
//!   The server cannot forge them because it does not hold the signing
//!   keys; it can only withhold, which is visibility, not impersonation.
//!
//! A publish passes four gates in order — signature, enrolment, cryptokey
//! binding, serial monotonicity — and a failure at any gate names the gate,
//! because "rejected" without a reason is how operators lose afternoons.

use crate::error::Error;
use crate::mesh::descriptor::Descriptor;
use crate::mesh::fingerprint::Fingerprint;
use crate::mesh::proto::{PeerEntry, PeerSet};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

/// The schema byte of the board state file, so a format change is a loud
/// refusal rather than a silent misparse.
const STATE_VERSION: u8 = 1;

/// Read a big-endian integer from a slice whose length the framing already
/// proved — indexing here can never panic because `take` returns exactly
/// what was asked for or errors first.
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

/// One enrolled peer as the board knows it.
#[derive(Debug, Clone)]
struct Row {
    public_line: String,
    overlays: Vec<IpAddr>,
    /// The descriptor blob verbatim, when published. Never mutated, never
    /// re-serialized: redistribution is byte-identical republication.
    descriptor: Option<Vec<u8>>,
    /// The highest serial seen in a valid publish — monotonicity state.
    descriptor_serial: u64,
}

/// The board. Membership follows the config file: the service re-reads it
/// on change and merges by fingerprint, carrying descriptor state across
/// the merge and continuing the serial sequence rather than restarting it.
/// What persists across restarts lives in the state file — serial plus the
/// descriptor blobs — re-verified on every load, per the ADR.
#[derive(Debug)]
pub struct Board {
    rows: HashMap<Fingerprint, Row>,
    serial: u64,
    /// Whether the tenancy policy isolates clients from each other. When it
    /// does, distribution is empty for everyone (ADR-0069 D8): meshing must
    /// never silently dismantle the boundary the forwarding plane enforces.
    isolated: bool,
}

/// Why a publish was refused — the gate name is the operator's diagnosis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The descriptor does not parse or its signature does not verify.
    MalformedOrForged,
    /// The public line is validly signed but not in the enrolment table.
    NotEnrolled,
    /// The publish arrived from an overlay address the peer does not own —
    /// the cryptokey binding is the identity, and it did not match.
    SourceMismatch,
    /// The serial did not advance — replay or clock confusion.
    SerialNotMonotonic,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Refusal::MalformedOrForged => "the descriptor does not parse or does not verify",
            Refusal::NotEnrolled => "the public line is not enrolled on this server",
            Refusal::SourceMismatch => {
                "the publish did not come from the overlay address this peer owns"
            }
            Refusal::SerialNotMonotonic => "the serial did not advance — replay or regression",
        };
        write!(f, "{text}")
    }
}

impl Board {
    /// Build membership from the server's own config. Peers without overlay
    /// addresses are invisible to the mesh — they cannot be addressed, so
    /// there is nothing to distribute.
    pub fn from_config(config: &vallum_config::Config) -> Self {
        let mut rows = HashMap::new();
        for peer in &config.peers {
            // A peer without a public line has no mesh identity at all —
            // enrolment that way predates the mesh; it simply never meshes.
            let Some(public_line) = &peer.public_key else {
                continue;
            };
            // Single-host entries only. A range like `10.8.0.0/24` is a
            // site or subnet route, not the peer's own address: it cannot
            // be a publish source (the cryptokey binding would accept the
            // network base as the peer!), and distributing it as an overlay
            // would point mesh traffic at the wrong thing — the same trap
            // the naming service's range filter exists for.
            let overlays: Vec<IpAddr> = peer
                .allowed_ips
                .iter()
                .filter(|text| {
                    !text.contains('/') || text.ends_with("/32") || text.ends_with("/128")
                })
                .filter_map(|text| text.split('/').next()?.parse::<IpAddr>().ok())
                .collect();
            if overlays.is_empty() {
                continue;
            }
            let fingerprint = Fingerprint::of(public_line);
            rows.insert(
                fingerprint,
                Row {
                    public_line: public_line.clone(),
                    overlays,
                    descriptor: None,
                    descriptor_serial: 0,
                },
            );
        }
        Board {
            rows,
            serial: 0,
            isolated: config.interface.client_isolation.unwrap_or(false),
        }
    }

    /// The current board serial — poll responses carry it so clients can
    /// detect rollback and staleness.
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// Set the serial — used only by membership reload, where the merged
    /// board must continue the sequence rather than restart it. Monotonicity
    /// is the client's rollback signal; resetting it would be silent fraud.
    pub fn set_serial(&mut self, serial: u64) {
        self.serial = serial;
    }

    /// Carry a verified descriptor into this board from a previous
    /// membership generation — used by reload merging. Re-validates the
    /// blob: inheritance is a load path, and every load path verifies.
    pub fn inherit_descriptor(&mut self, public_line: &str, blob: Vec<u8>) {
        let fingerprint = Fingerprint::of(public_line);
        let Some(row) = self.rows.get_mut(&fingerprint) else {
            return; // the peer itself did not survive the reload
        };
        if let Ok(parsed) = Descriptor::parse(&blob) {
            if parsed.verify().is_ok() {
                row.descriptor_serial = parsed.serial;
                row.descriptor = Some(blob);
            }
        }
    }

    /// Validate a publish and, if it passes every gate, store the blob.
    ///
    /// `source` is the overlay address the datagram arrived from — trusted
    /// because the tunnel's cryptokey enforcement is bidirectional: a packet
    /// inside the tunnel claiming a source outside the sender's allowed set
    /// never reaches this service. What remains is to check the source
    /// matches the *claimed identity* — the binding is the identity.
    pub fn publish(&mut self, blob: &[u8], source: IpAddr) -> Result<u64, Refusal> {
        let parsed = Descriptor::parse(blob)
            .and_then(|parsed| parsed.verify().map(|fingerprint| (parsed, fingerprint)));
        let (parsed, fingerprint) = match parsed {
            Ok(pair) => pair,
            Err(_) => return Err(Refusal::MalformedOrForged),
        };
        let row = match self.rows.get_mut(&fingerprint) {
            Some(row) => row,
            None => return Err(Refusal::NotEnrolled),
        };
        if !row.overlays.contains(&source) {
            return Err(Refusal::SourceMismatch);
        }
        if parsed.serial <= row.descriptor_serial {
            return Err(Refusal::SerialNotMonotonic);
        }
        row.descriptor = Some(parsed.blob().to_vec());
        row.descriptor_serial = parsed.serial;
        self.serial += 1;
        Ok(self.serial)
    }

    /// The peer set for a polling client, scoped by tenancy policy (D8).
    /// Isolation means an empty mesh — not an error, but exactly what the
    /// operator configured. The polling peer itself is included: its own
    /// descriptor round-tripping is the cheapest end-to-end proof the
    /// machinery works, and self-knowledge is harmless.
    pub fn peer_set(&self) -> PeerSet {
        if self.isolated {
            return PeerSet {
                board_serial: self.serial,
                entries: Vec::new(),
            };
        }
        let mut entries: Vec<PeerEntry> = self
            .rows
            .values()
            .map(|row| PeerEntry {
                public_line: row.public_line.clone(),
                overlays: row.overlays.clone(),
                descriptor: row.descriptor.clone(),
            })
            .collect();
        entries.sort_by_key(|entry| entry.fingerprint());
        PeerSet {
            board_serial: self.serial,
            entries,
        }
    }

    /// Persist the board state: serial plus the descriptor blobs. The blobs
    /// are evidence, re-verified on every load — the file is integrity
    /// protection only as deep as filesystem permissions go, and the ADR's
    /// rule is verify-on-every-load regardless.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let mut out = Vec::with_capacity(4096);
        out.push(STATE_VERSION);
        out.extend_from_slice(&self.serial.to_be_bytes());
        let described = self
            .rows
            .values()
            .filter(|row| row.descriptor.is_some())
            .count() as u16;
        out.extend_from_slice(&described.to_be_bytes());
        let mut described_rows: Vec<&Row> = self
            .rows
            .values()
            .filter(|row| row.descriptor.is_some())
            .collect();
        described_rows.sort_by_key(|row| Fingerprint::of(&row.public_line));
        for row in described_rows {
            let Some(blob) = row.descriptor.as_ref() else {
                continue;
            };
            let line = row.public_line.as_bytes();
            out.extend_from_slice(&(line.len() as u16).to_be_bytes());
            out.extend_from_slice(line);
            out.extend_from_slice(&row.descriptor_serial.to_be_bytes());
            out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
            out.extend_from_slice(blob);
        }
        crate::keys::write_private(path, &out)
    }

    /// Load persisted state into a fresh board built `from_config`. Peers
    /// whose descriptors no longer correspond to enrolment are dropped;
    /// descriptors that fail verification are dropped with them. A board
    /// that cannot load its state starts empty — never silently trusts
    /// bytes it cannot prove.
    pub fn load(path: &Path, config: &vallum_config::Config) -> Result<Self, Error> {
        let mut board = Self::from_config(config);
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(board),
            Err(error) => return Err(Error::Io(error)),
        };
        let bad = |what: &str| Error::Identity(format!("mesh: board state malformed: {what}"));
        if bytes.first() != Some(&STATE_VERSION) {
            return Err(bad("unknown version"));
        }
        let mut pos = 1usize;
        let take = |pos: &mut usize, n: usize, what: &str| -> Result<&[u8], Error> {
            if bytes.len() < *pos + n {
                return Err(bad(what));
            }
            let out = &bytes[*pos..*pos + n];
            *pos += n;
            Ok(out)
        };
        board.serial = be_u64(take(&mut pos, 8, "truncated serial")?);
        let count = be_u16(take(&mut pos, 2, "truncated count")?) as usize;
        for _ in 0..count {
            let line_len = be_u16(take(&mut pos, 2, "truncated line length")?) as usize;
            let line = std::str::from_utf8(take(&mut pos, line_len, "truncated line")?)
                .map_err(|_| bad("line not utf-8"))?
                .to_owned();
            let descriptor_serial = be_u64(take(&mut pos, 8, "truncated descriptor serial")?);
            let blob_len = be_u32(take(&mut pos, 4, "truncated blob length")?) as usize;
            let blob = take(&mut pos, blob_len, "truncated blob")?;
            // Verify-on-load, per ADR-0069: unverified data is refused
            // regardless of freshness. A drop is silent by design — the
            // alternative is trusting bytes the file cannot prove.
            let fingerprint = Fingerprint::of(&line);
            if let Some(row) = board.rows.get_mut(&fingerprint) {
                if let Ok(parsed) = Descriptor::parse(blob) {
                    if parsed.verify().is_ok() {
                        row.descriptor = Some(blob.to_vec());
                        row.descriptor_serial = descriptor_serial;
                    }
                }
            }
        }
        Ok(board)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::mesh::descriptor::{Candidate, KIND_LAN};
    use vallum_protocol::sans_io::core::identity::StaticIdentity;
    use vallum_protocol::sans_io::crypto::CryptoSuite;

    fn config_with_peers(peers: &[(&str, &str)]) -> vallum_config::Config {
        // peers: (public_line, overlay)
        let mut text = String::from(
            "[interface]\nname = \"vallum0\"\naddress = \"10.7.0.1/24\"\nlisten = \"0.0.0.0:51820\"\nprivate_key = \"server.key\"\n",
        );
        for (line, overlay) in peers {
            text.push_str(&format!(
                "\n[[peer]]\nname = \"p\"\npublic_key = \"{line}\"\nallowed_ips = [\"{overlay}/32\"]\n"
            ));
        }
        toml::from_str(&text).unwrap()
    }

    fn publisher(seed: u8) -> (vallum_protocol::Suite, StaticIdentity, String) {
        let suite = vallum_protocol::Suite::TriHybrid;
        let identity = StaticIdentity::generate_with_signing(&suite, &[seed; 32]).unwrap();
        let line = identity.to_peer().to_public_line(suite.suite_id());
        (suite, identity, line)
    }

    fn publish_blob(
        suite: &vallum_protocol::Suite,
        identity: &StaticIdentity,
        line: &str,
        serial: u64,
    ) -> Vec<u8> {
        Descriptor::sign(
            suite,
            identity,
            line,
            serial,
            1_700_000_000,
            &[Candidate {
                addr: "192.168.1.5".parse().unwrap(),
                port: 51820,
                kind: KIND_LAN,
            }],
        )
        .unwrap()
    }

    #[test]
    fn a_valid_publish_advances_the_serial_and_round_trips_verbatim() {
        let (suite, identity, line) = publisher(3);
        let config = config_with_peers(&[(&line, "10.7.0.4")]);
        let mut board = Board::from_config(&config);
        let blob = publish_blob(&suite, &identity, &line, 1);
        let serial = board
            .publish(&blob, "10.7.0.4".parse().unwrap())
            .expect("a valid publish is accepted");
        assert_eq!(serial, 1);
        let set = board.peer_set();
        let entry = set
            .entries
            .iter()
            .find(|entry| entry.public_line == line)
            .unwrap();
        assert_eq!(
            entry.descriptor.as_deref(),
            Some(blob.as_slice()),
            "redistribution is byte-identical republication"
        );
    }

    #[test]
    fn a_publish_from_the_wrong_overlay_address_is_refused() {
        let (suite, identity, line) = publisher(3);
        let config = config_with_peers(&[(&line, "10.7.0.4")]);
        let mut board = Board::from_config(&config);
        let blob = publish_blob(&suite, &identity, &line, 1);
        let refusal = board
            .publish(&blob, "10.7.0.99".parse().unwrap())
            .expect_err("the cryptokey binding is the identity");
        assert_eq!(refusal, Refusal::SourceMismatch);
    }

    #[test]
    fn an_unenrolled_publication_is_refused() {
        let (suite, identity, line) = publisher(3);
        let config = config_with_peers(&[]);
        let mut board = Board::from_config(&config);
        let blob = publish_blob(&suite, &identity, &line, 1);
        assert_eq!(
            board.publish(&blob, "10.7.0.4".parse().unwrap()),
            Err(Refusal::NotEnrolled)
        );
    }

    #[test]
    fn a_replayed_serial_is_refused() {
        let (suite, identity, line) = publisher(3);
        let config = config_with_peers(&[(&line, "10.7.0.4")]);
        let mut board = Board::from_config(&config);
        let blob = publish_blob(&suite, &identity, &line, 5);
        board.publish(&blob, "10.7.0.4".parse().unwrap()).unwrap();
        assert_eq!(
            board.publish(&blob, "10.7.0.4".parse().unwrap()),
            Err(Refusal::SerialNotMonotonic),
            "the same serial twice is replay, not freshness"
        );
        let older = publish_blob(&suite, &identity, &line, 4);
        assert_eq!(
            board.publish(&older, "10.7.0.4".parse().unwrap()),
            Err(Refusal::SerialNotMonotonic)
        );
    }

    #[test]
    fn a_forged_descriptor_never_enters_the_board() {
        let (suite, identity, line) = publisher(3);
        let config = config_with_peers(&[(&line, "10.7.0.4")]);
        let mut board = Board::from_config(&config);
        let mut blob = publish_blob(&suite, &identity, &line, 1);
        blob[3] ^= 0x01;
        assert_eq!(
            board.publish(&blob, "10.7.0.4".parse().unwrap()),
            Err(Refusal::MalformedOrForged)
        );
        assert!(board.peer_set().entries[0].descriptor.is_none());
    }

    #[test]
    fn isolation_means_an_empty_mesh_not_an_error() {
        let (suite, identity, line) = publisher(3);
        let mut text = String::from(
            "[interface]\nname = \"vallum0\"\naddress = \"10.7.0.1/24\"\nlisten = \"0.0.0.0:51820\"\nprivate_key = \"server.key\"\nclient_isolation = true\n",
        );
        text.push_str(&format!(
            "\n[[peer]]\nname = \"p\"\npublic_key = \"{line}\"\nallowed_ips = [\"10.7.0.4/32\"]\n"
        ));
        let config: vallum_config::Config = toml::from_str(&text).unwrap();
        let mut board = Board::from_config(&config);
        // Publishing still works — presence is harmless — but distribution is empty.
        let blob = publish_blob(&suite, &identity, &line, 1);
        board.publish(&blob, "10.7.0.4".parse().unwrap()).unwrap();
        assert!(
            board.peer_set().entries.is_empty(),
            "isolated tenants mesh with no one (ADR-0069 D8)"
        );
    }

    #[test]
    fn range_entries_are_not_overlay_addresses() {
        let (suite, identity, line) = publisher(3);
        let mut text = String::from(
            "[interface]\nname = \"vallum0\"\naddress = \"10.7.0.1/24\"\nlisten = \"0.0.0.0:51820\"\nprivate_key = \"server.key\"\n",
        );
        text.push_str(&format!(
            "\n[[peer]]\nname = \"p\"\npublic_key = \"{line}\"\nallowed_ips = [\"10.7.0.4/32\", \"10.8.0.0/24\"]\n"
        ));
        let config: vallum_config::Config = toml::from_str(&text).unwrap();
        let board = Board::from_config(&config);
        let entry = &board.peer_set().entries[0];
        assert_eq!(
            entry.overlays,
            vec!["10.7.0.4".parse::<IpAddr>().unwrap()],
            "the /24 is a site route, not the peer — it must not leak into membership"
        );
        // And the cryptokey binding rejects a publish claiming the range base.
        let mut board = Board::from_config(&config);
        let blob = publish_blob(&suite, &identity, &line, 1);
        assert_eq!(
            board.publish(&blob, "10.8.0.0".parse().unwrap()),
            Err(Refusal::SourceMismatch),
            "the network base is not the peer"
        );
    }

    #[test]
    fn state_round_trips_and_reverifies_on_load() {
        let (suite, identity, line) = publisher(3);
        let config = config_with_peers(&[(&line, "10.7.0.4")]);
        let mut board = Board::from_config(&config);
        let blob = publish_blob(&suite, &identity, &line, 7);
        board.publish(&blob, "10.7.0.4".parse().unwrap()).unwrap();

        let dir = std::env::temp_dir().join(format!("mesh-board-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("board.state");
        board.save(&path).unwrap();

        let loaded = Board::load(&path, &config).expect("state loads");
        assert_eq!(loaded.serial(), board.serial());
        let entry = &loaded.peer_set().entries[0];
        assert_eq!(entry.descriptor.as_deref(), Some(blob.as_slice()));

        // Corrupt one byte of the stored blob: the descriptor must drop on
        // load, never verify — verify-on-every-load is the ADR's rule.
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&path, bytes).unwrap();
        let loaded = Board::load(&path, &config).expect("corrupt evidence still loads the board");
        assert!(
            loaded.peer_set().entries[0].descriptor.is_none(),
            "unprovable bytes are dropped, never trusted"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
