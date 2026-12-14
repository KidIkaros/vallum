// SPDX-License-Identifier: Apache-2.0

//! The client mesh agent (ADR-0069 D4, first slice).
//!
//! The agent's loop: sign a presence descriptor with the client's own key,
//! publish it to the board, poll the peer set, pin every fingerprint, and
//! write what it learned as machine-consumable state. In this increment
//! the agent deliberately touches **nothing** else: no control socket, no
//! peer entries, no data plane — the scoped control credential that would
//! make those writes safe does not exist yet, and an unprivileged agent
//! that only *knows* things is a strict improvement with zero new attack
//! surface in the daemon.
//!
//! What it produces is evidence. The state file is how an operator's other
//! tooling — and eventually `vallum show` — answers "what does the mesh
//! think the tailnet looks like, and has anything screamed?"

use crate::error::Error;
use crate::mesh::descriptor::Descriptor;
use crate::mesh::fingerprint::Fingerprint;
use crate::mesh::pins::Pins;
use crate::mesh::proto;
use crate::mesh::serve::BOARD_PORT;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How often the agent republishes and repolls. Presence this fresh is
/// pointless for a coordination substrate — but staleness detection in
/// later increments keys off republish cadence, so the constant is named.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(20);

/// The machine-consumable state document (ADR-0069: agent-consumable
/// identity, not scraped human output). Versioned because agents parse it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentState {
    pub version: u32,
    /// Our own next publish serial — publisher monotonicity survives
    /// restarts because it is carried here.
    pub next_serial: u64,
    pub board_serial: u64,
    /// Unix seconds of the last successful poll round trip.
    pub last_poll_ok: u64,
    /// Alarms, human-legible because they are legible evidence: each entry
    /// is a complete sentence about what changed and why it matters.
    pub alarms: Vec<String>,
    pub peers: Vec<PeerState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerState {
    /// Full-width fingerprint hex — the canonical reference.
    pub fingerprint: String,
    /// The 12-character operator form, same identity.
    pub fingerprint_short: String,
    pub overlays: Vec<IpAddr>,
    /// Whether the peer has ever published a descriptor the board carries.
    pub present: bool,
    /// Whether the descriptor blob verified against the peer's own line.
    /// Distribution is verbatim; verification is the consumer's job.
    pub descriptor_verified: bool,
}

impl AgentState {
    fn empty() -> Self {
        AgentState {
            version: 1,
            next_serial: 1,
            board_serial: 0,
            last_poll_ok: 0,
            alarms: Vec::new(),
            peers: Vec::new(),
        }
    }
}

/// Paths the agent uses, derived from the interface config path.
#[derive(Debug)]
pub struct AgentPaths {
    pub pins: PathBuf,
    pub state: PathBuf,
}

pub fn paths_for(config_path: &Path) -> AgentPaths {
    let stem = config_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "client.toml".to_owned());
    AgentPaths {
        pins: config_path.with_file_name(format!("{stem}.mesh-pins")),
        state: config_path.with_file_name(format!("{stem}.mesh-agent")),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Load the agent state, tolerating absence — but not corruption. A
/// corrupt state file means next_serial is unknown, and guessing low means
/// the board refuses publishes as replays. Refusing loudly beats silent
/// serial confusion.
pub fn load_state(path: &Path) -> Result<AgentState, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|error| {
            Error::Identity(format!(
                "mesh: agent state {} is corrupt ({error}) — refusing to guess serials",
                path.display()
            ))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(AgentState::empty()),
        Err(error) => Err(Error::Io(error)),
    }
}

pub fn save_state(path: &Path, state: &AgentState) -> Result<(), Error> {
    let text = serde_json::to_string_pretty(state)
        .map_err(|error| Error::Identity(format!("mesh: agent state cannot serialize: {error}")))?;
    crate::keys::write_private(path, text.as_bytes())
}

/// One publish+poll round trip against the board. Returns nothing — the
/// outcome is written into `state` and `pins`, because the round trip is
/// not a query but a maintenance act. Connectivity failure is not an error
/// of the agent: the board may be unreachable because the tunnel is down,
/// and the correct response is the next interval, not a crash.
pub fn round_trip(
    board: IpAddr,
    port: u16,
    descriptor_blob: &[u8],
    pins: &mut Pins,
    state: &mut AgentState,
) -> Result<(), Error> {
    let stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::new(board, port),
        Duration::from_secs(10),
    );
    let mut stream = match stream {
        Ok(stream) => stream,
        Err(error) => {
            state.alarms.truncate(32);
            state
                .alarms
                .insert(0, format!("board unreachable at {board}:{port} — {error}"));
            return Ok(());
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    use std::io::Write;
    if stream
        .write_all(&proto::encode_publish(descriptor_blob)?)
        .is_err()
    {
        return Ok(());
    }
    let publish_reply = proto::read_frame(&mut stream)
        .ok()
        .flatten()
        .and_then(|(t, p)| proto::decode_message(t, &p).ok());
    match publish_reply {
        Some(proto::Message::PublishOk(serial)) => {
            state.board_serial = state.board_serial.max(serial);
        }
        Some(proto::Message::Refused(reason)) => {
            state.alarms.truncate(32);
            state
                .alarms
                .insert(0, format!("the board refused our publish: {reason}"));
        }
        _ => return Ok(()),
    }

    if stream.write_all(&proto::encode_poll()?).is_err() {
        return Ok(());
    }
    let poll_reply = proto::read_frame(&mut stream)
        .ok()
        .flatten()
        .and_then(|(t, p)| proto::decode_message(t, &p).ok());
    let Some(proto::Message::PeerSet(set)) = poll_reply else {
        return Ok(());
    };

    // Rollback detection: the serial must never retreat. A retreating
    // board serial means the server's state was wiped or substituted —
    // either way it is exactly the class of event this design exists to
    // make loud.
    if set.board_serial < state.board_serial {
        state.alarms.truncate(32);
        state.alarms.insert(
            0,
            format!(
                "the board serial RETREATED from {} to {} — server state was wiped or the \
                 distribution is being substituted",
                state.board_serial, set.board_serial
            ),
        );
    }
    state.board_serial = set.board_serial;
    state.last_poll_ok = unix_now();

    let mut peers = Vec::with_capacity(set.entries.len());
    for entry in &set.entries {
        let fingerprint = entry.fingerprint();
        // Pinning, keyed on the overlay because the overlay is the stable
        // reference: the substitution attack retells an existing address
        // with a new key, and only address-keyed memory catches that.
        // Pinned/Steady are silent by design; Changed screams the operator's
        // own reference for the peer — the address they assigned.
        let (verdict, changed) = pins.observe(&entry.overlays, &fingerprint);
        if verdict == crate::mesh::pins::PinVerdict::Changed {
            state.alarms.truncate(32);
            state.alarms.insert(
                0,
                format!(
                    "the KEY at {} CHANGED (now {}): either you re-enrolled this peer, or \
                     distribution is being substituted — there is no third explanation",
                    changed
                        .iter()
                        .map(|o| o.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                    fingerprint.short()
                ),
            );
        }
        // Every descriptor is verified where it is consumed — distribution
        // proves nothing by itself.
        let (present, verified) = match &entry.descriptor {
            None => (false, false),
            Some(blob) => {
                let ok = Descriptor::parse(blob)
                    .and_then(|parsed| parsed.verify().map(|_| ()))
                    .is_ok();
                (true, ok)
            }
        };
        if present && !verified {
            state.alarms.truncate(32);
            state.alarms.insert(
                0,
                format!(
                    "a descriptor for {} FAILED verification as distributed — the board is \
                     carrying bytes the peer never signed",
                    fingerprint.short()
                ),
            );
        }
        peers.push(PeerState {
            fingerprint: fingerprint.hex(),
            fingerprint_short: fingerprint.short(),
            overlays: entry.overlays.clone(),
            present,
            descriptor_verified: verified,
        });
    }
    peers.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    state.peers = peers;
    Ok(())
}

/// Build the client's next descriptor. Candidates are empty in this
/// increment by design: presence and pinning are the substrate; candidate
/// machinery arrives with its own increment. Serials are monotone in file
/// state, not in clocks — the wall clock timestamps `issued_at` but never
/// drives ordering.
pub fn next_descriptor(
    suite: &vallum_protocol::Suite,
    identity: &vallum_protocol::sans_io::core::identity::StaticIdentity,
    public_line: &str,
    state: &mut AgentState,
) -> Result<Vec<u8>, Error> {
    let blob = Descriptor::sign(
        suite,
        identity,
        public_line,
        state.next_serial,
        unix_now(),
        &[],
    )?;
    state.next_serial += 1;
    Ok(blob)
}

/// Parse the board address from client configuration: `[mesh] board` is a
/// host or host:port inside the overlay.
pub fn board_address(config: &vallum_config::Config) -> Option<(IpAddr, u16)> {
    let board = config.mesh.board.as_deref()?;
    if let Some((host, port_text)) = board.rsplit_once(':') {
        if let (Ok(ip), Ok(port)) = (host.parse::<IpAddr>(), port_text.parse::<u16>()) {
            return Some((ip, port));
        }
    }
    board.parse::<IpAddr>().ok().map(|ip| (ip, BOARD_PORT))
}

/// The agent runtime. Opt-in or loud absence: a config without `[mesh]
/// board` is a client that does not mesh, and the correct behavior is to
/// say so and stop — never to guess a board.
pub fn run(config_path: &Path, interval: Duration) -> Result<(), Error> {
    let config = vallum_config::Config::load(config_path).map_err(|e| {
        Error::Usage(format!(
            "mesh agent: cannot load {}: {e}",
            config_path.display()
        ))
    })?;
    let Some((board, port)) = board_address(&config) else {
        return Err(Error::Usage(format!(
            "mesh agent: {} carries no `[mesh] board` — this client does not mesh. Re-enrol \
             against a meshing server or set it by hand.",
            config_path.display()
        )));
    };
    let key_path = crate::config::resolve_key_path(config_path, &config.interface.private_key);
    let secret = crate::keys::load_secret(&key_path)?;
    let suite = vallum_protocol::Suite::from_id(secret.suite)
        .map_err(|error| Error::Suite(error.to_string()))?;
    let identity = crate::keys::identity(&suite, &secret)?;
    if identity.signing().is_none() {
        return Err(Error::Usage(format!(
            "mesh agent: {} is a KEM-only key. Mesh presence is signed presence — re-enrol \
             with a signing-capable key (`vallum keygen --signing`).",
            key_path.display()
        )));
    }
    let public_line = crate::keys::encode_public(secret.suite, &identity.to_peer());

    let paths = paths_for(config_path);
    let mut pins = Pins::load(&paths.pins)?;
    let mut state = load_state(&paths.state)?;
    eprintln!(
        "vallum mesh agent: board at {board}:{port}, publishing as {}",
        Fingerprint::of(&public_line).short()
    );

    loop {
        let before = state.alarms.len();
        match next_descriptor(&suite, &identity, &public_line, &mut state) {
            Ok(blob) => {
                round_trip(board, port, &blob, &mut pins, &mut state)?;
            }
            Err(error) => {
                state.alarms.truncate(32);
                state
                    .alarms
                    .insert(0, format!("cannot sign presence: {error}"));
            }
        }
        // New alarms are loud in the journal — the state file is for
        // machines, the journal is for operators, and silence is the enemy.
        if state.alarms.len() > before {
            if let Some(alarm) = state.alarms.first() {
                eprintln!("vallum mesh agent ALARM: {alarm}");
            }
        }
        // Persistence is every-loop, not best-effort-at-exit: an agent that
        // dies must not take its memory with it.
        pins.save(&paths.pins)?;
        save_state(&paths.state, &state)?;
        std::thread::sleep(interval);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::mesh::proto::{PeerEntry, PeerSet};
    use std::io::Write;

    /// A test board: one TCP accept, speaks publish-ok then peer-set with
    /// the entries it was given. The point is control over what the server
    /// distributes — including distribution that lies.
    fn serve_once(entries: Vec<PeerEntry>, serial: u64) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                for _ in 0..2 {
                    let Ok(Some((t, p))) = proto::read_frame(&mut stream) else {
                        return;
                    };
                    let reply = match proto::decode_message(t, &p) {
                        Ok(proto::Message::Publish(_)) => proto::encode_publish_ok(serial).unwrap(),
                        Ok(proto::Message::Poll) => proto::encode_peer_set(&PeerSet {
                            board_serial: serial,
                            entries: entries.clone(),
                        })
                        .unwrap(),
                        _ => return,
                    };
                    if stream.write_all(&reply).is_err() {
                        return;
                    }
                }
            }
        });
        port
    }

    fn entry(overlay: &str, line: &str) -> PeerEntry {
        PeerEntry {
            public_line: line.to_owned(),
            overlays: vec![overlay.parse().unwrap()],
            descriptor: None,
        }
    }

    fn scratch(tag: &str) -> (Pins, AgentState, AgentPaths) {
        let dir =
            std::env::temp_dir().join(format!("mesh-agent-test-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = AgentPaths {
            pins: dir.join("pins"),
            state: dir.join("state"),
        };
        (
            Pins::load(&paths.pins).unwrap(),
            load_state(&paths.state).unwrap(),
            paths,
        )
    }

    #[test]
    fn honest_distribution_pins_and_reports_peers() {
        let (mut pins, mut state, _paths) = scratch("honest");
        let entries = vec![entry("10.7.0.4", "vallum1:0003:aa:bb")];
        let port = serve_once(entries, 7);
        round_trip(
            "127.0.0.1".parse().unwrap(),
            port,
            &[1, 2, 3],
            &mut pins,
            &mut state,
        )
        .unwrap();
        assert_eq!(state.board_serial, 7);
        assert_eq!(state.peers.len(), 1);
        assert!(state.alarms.is_empty(), "honest distribution is silent");
        assert_eq!(pins.len(), 1);
    }

    #[test]
    fn key_substitution_at_a_known_overlay_screams() {
        let (mut pins, mut state, _paths) = scratch("substitution");
        let overlay = "10.7.0.4";
        // Round one: the honest key pins.
        let port = serve_once(vec![entry(overlay, "vallum1:0003:honest:sig")], 1);
        round_trip(
            "127.0.0.1".parse().unwrap(),
            port,
            &[1],
            &mut pins,
            &mut state,
        )
        .unwrap();
        assert!(state.alarms.is_empty());
        // Round two: the server now tells us the same overlay has a
        // DIFFERENT key — the distribution-time substitution the ADR names.
        let port = serve_once(vec![entry(overlay, "vallum1:0003:substituted:sig")], 2);
        round_trip(
            "127.0.0.1".parse().unwrap(),
            port,
            &[1],
            &mut pins,
            &mut state,
        )
        .unwrap();
        assert!(
            state
                .alarms
                .iter()
                .any(|a| a.contains("10.7.0.4") && a.contains("CHANGED")),
            "the attack must surface by the operator's own reference for the peer: {:?}",
            state.alarms
        );
    }

    #[test]
    fn a_retreating_board_serial_is_an_alarm() {
        let (mut pins, mut state, _paths) = scratch("rollback");
        let entries = vec![entry("10.7.0.4", "vallum1:0003:aa:bb")];
        let port = serve_once(entries.clone(), 50);
        round_trip(
            "127.0.0.1".parse().unwrap(),
            port,
            &[1],
            &mut pins,
            &mut state,
        )
        .unwrap();
        assert_eq!(state.board_serial, 50);
        // The server's state was wiped — or someone is serving different
        // truth. Either way the retreat must be loud.
        let port = serve_once(entries, 3);
        round_trip(
            "127.0.0.1".parse().unwrap(),
            port,
            &[1],
            &mut pins,
            &mut state,
        )
        .unwrap();
        assert!(
            state.alarms.iter().any(|a| a.contains("RETREATED")),
            "rollback must be loud: {:?}",
            state.alarms
        );
    }

    #[test]
    fn an_unreachable_board_degrades_to_next_interval_not_a_crash() {
        let (mut pins, mut state, _paths) = scratch("unreachable");
        // Nothing listens here — the tunnel-down shape.
        round_trip("127.0.0.1".parse().unwrap(), 1, &[1], &mut pins, &mut state).unwrap();
        assert!(state.peers.is_empty());
    }
}
