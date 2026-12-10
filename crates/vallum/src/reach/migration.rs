// SPDX-License-Identifier: Apache-2.0

//! The tunnel↔Reach migration-validation composition (product ADR-0064).
//!
//! Protocol ADR-0065 gives the tunnel no migration machinery of its own: it
//! emits endpoint-validation triggers, and only an explicit validated-endpoint
//! event commits a new tuple. This module is the host composition between the
//! two — it owns the per-peer `MigrationProbeDriver` instances, the reach-state
//! lookup that supplies path keys and roles, the exact-local substitution a
//! wildcard-bound daemon needs, and the probe routing that keeps `VRP2`
//! datagrams out of the tunnel's wire format.
//!
//! Precision note (ADR-0064, D4): the exact local tuple is the socket's bound
//! address with a wildcard IP replaced by the host's primary interface address.
//! That is exact for the common single-homed daemon and coherent everywhere —
//! validation identifiers are computed in the challenger's own perspective and
//! echoed, never recomputed, so a less precise local never *breaks* validation;
//! it merely proves less on a multihomed host. Per-packet `IP_PKTINFO`
//! exactness is the separately gated phase 2.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use vallum_protocol::reach::PATH_PROBE_LEN;
use vallum_protocol::reach::{
    MigrationDriverAction, MigrationProbeDriver, MigrationValidator, ReachRole,
};
use vallum_protocol::sans_io::crypto::{CryptoSuite, Randomness, SharedSecret};

use crate::reach::state;

/// One probe the composition wants sent on the tunnel socket, verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSend {
    /// Exact destination tuple.
    pub remote: SocketAddr,
    /// The whole datagram.
    pub bytes: Vec<u8>,
}

/// A migration that completed validation and must be committed in the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMigration {
    /// The peer's public line — the run loop's key back to a `PeerId`.
    pub peer_line: String,
    /// Exact local tuple the validation was computed over (substituted form).
    pub local: SocketAddr,
    /// The validated remote endpoint — what the tunnel commits.
    pub remote: SocketAddr,
    /// Whether only the remote port changed.
    pub port_only: bool,
}

/// What one composition step produced.
#[derive(Debug, Default)]
pub struct CompositionOutput {
    /// Probes to send on the tunnel UDP socket.
    pub probes: Vec<ProbeSend>,
    /// Successful validations to commit, in order.
    pub validated: Vec<ValidatedMigration>,
    /// Failed validations — operator-visible, because "why didn't it roam"
    /// deserves an answer in the journal rather than silence.
    pub failed: Vec<(String, SocketAddr)>,
    /// Unvalidated tuples whose answering probe was withheld by the
    /// anti-amplification byte ceiling — the attack signal worth surfacing.
    pub suppressed: Vec<SocketAddr>,
}

/// Whether a peer carries usable reach state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerMigrationSupport {
    /// A driver exists or the state file offers key material for this peer.
    Supported,
    /// No pairing artifact exists — the trigger keeps the fail-closed log.
    NoState,
}

/// The composition layer: one instance per running daemon.
///
/// `local_hint` is the daemon socket's exactness-substituted local tuple,
/// computed once at startup and whenever the socket is rebound: the wildcard
/// IP replaced by the primary interface address. Every report to every
/// validator uses this one value, which is what keeps exact-path identifiers
/// internally coherent.
pub struct MigrationComposition {
    suite: &'static dyn CryptoSuite,
    state_path: PathBuf,
    local_hint: SocketAddr,
    /// The key is kept beside its driver for exactly one reason: re-pairing
    /// replaces it, and `track` must notice — a validator built on the old
    /// key would echo nothing the re-paired peer can prove.
    drivers: HashMap<String, ([u8; 32], MigrationProbeDriver<'static>)>,
}

impl std::fmt::Debug for MigrationComposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrationComposition")
            .field("state_path", &self.state_path)
            .field("local_hint", &self.local_hint)
            .field("drivers", &self.drivers.len())
            .finish()
    }
}

impl MigrationComposition {
    /// Construct the composition. `suite` must be a process-lifetime reference —
    /// leak it once at daemon startup; the alternative self-referential struct
    /// is worse than a bounded one-per-process leak.
    pub fn new(
        suite: &'static dyn CryptoSuite,
        state_path: PathBuf,
        local_hint: SocketAddr,
    ) -> Self {
        Self {
            suite,
            state_path,
            local_hint,
            drivers: HashMap::new(),
        }
    }

    /// Cheap wire-format gate: is this datagram a `VRP2` probe at all?
    ///
    /// The tunnel's own messages never begin with this magic, so a `true`
    /// answer is routing evidence, not authentication — authentication is the
    /// driver layer's job downstream.
    pub fn is_probe(bytes: &[u8]) -> bool {
        bytes.len() == PATH_PROBE_LEN && bytes.starts_with(b"VRP2")
    }

    /// Refresh the exact-local hint after a socket rebind.
    pub fn set_local_hint(&mut self, local_hint: SocketAddr) {
        self.local_hint = local_hint;
    }

    /// Drop a peer's driver — enrolment removal's counterpart in the run loop.
    pub fn forget(&mut self, peer_line: &str) {
        self.drivers.remove(peer_line);
    }

    /// Instantiate a peer's driver before it is needed, if state exists.
    ///
    /// Echo-side correctness depends on this: a validator created lazily at
    /// the first trigger can *challenge*, but a laptop that has roamed answers
    /// challenges only when a driver already exists to decode them. The run
    /// loop therefore tracks every reach-paired peer at handshake
    /// establishment — the earliest moment a committed endpoint exists — so
    /// the echo path is live before anything ever roams. Idempotent, and a
    /// no-op for peers without pairing state.
    pub fn track(&mut self, peer_line: &str, committed_remote: SocketAddr) {
        // Re-pairing is the case that matters here: the state file silently
        // gains a new path key, and the running driver must not keep answering
        // with the old one. Routine tunnel rekeys also fire `Established`,
        // but the key has not changed then, so nothing is rebuilt.
        let current_key = self.drivers.get(peer_line).map(|(key, _)| *key);
        if let Some(current) = current_key {
            let refreshed = state::lookup(&self.state_path, peer_line)
                .ok()
                .flatten()
                .map(|(_, key)| key);
            match refreshed {
                Some(key) if key == current => return,
                Some(_) => {
                    self.drivers.remove(peer_line);
                }
                None => return,
            }
        }
        let _ = self.driver_for(peer_line, committed_remote);
    }

    /// Whether roaming machinery exists for this peer: a live driver, or state
    /// on disk a driver can be built from.
    pub fn support(&mut self, peer_line: &str) -> PeerMigrationSupport {
        if self.drivers.contains_key(peer_line) {
            return PeerMigrationSupport::Supported;
        }
        match state::lookup(&self.state_path, peer_line) {
            Ok(Some(_)) => PeerMigrationSupport::Supported,
            _ => PeerMigrationSupport::NoState,
        }
    }

    fn driver_for(
        &mut self,
        peer_line: &str,
        committed_remote: SocketAddr,
    ) -> Option<&mut MigrationProbeDriver<'static>> {
        if !self.drivers.contains_key(peer_line) {
            let (role, path_key) = state::lookup(&self.state_path, peer_line).ok()??;
            let (offerer, joiner) = match role {
                ReachRole::Offerer => (self.local_hint, committed_remote),
                ReachRole::Joiner => (committed_remote, self.local_hint),
            };
            let validator = MigrationValidator::new(self.suite, role, offerer, joiner).ok()?;
            let driver =
                MigrationProbeDriver::new(self.suite, SharedSecret::new(path_key), validator);
            self.drivers
                .insert(peer_line.to_owned(), (path_key, driver));
        }
        self.drivers.get_mut(peer_line).map(|(_, driver)| driver)
    }

    /// The tunnel observed authenticated traffic on an unvalidated tuple.
    ///
    /// `committed_remote` is the peer's currently committed endpoint as the
    /// device reports it — the validator's retention anchor. Returns `None`
    /// when the peer carries no reach state, which is the caller's cue to keep
    /// the fail-closed log line.
    pub fn observe(
        &mut self,
        peer_line: &str,
        committed_remote: SocketAddr,
        source: SocketAddr,
        bytes_received: usize,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Option<CompositionOutput> {
        let local = self.local_hint;
        let driver = self.driver_for(peer_line, committed_remote)?;
        let actions = driver
            .observe_authenticated_remote(local, source, bytes_received, rng, now_ms)
            .ok()?;
        Some(translate_actions(peer_line, actions))
    }

    /// One inbound `VRP2` datagram. Routing: every driver gets the chance its
    /// outstanding transaction or validated peer relationship implies — probe
    /// traffic is rare and peer counts are small, so the scan is cheap; the
    /// protocol authenticates everything, so a wrong first offer is harmless.
    pub fn on_probe(&mut self, source: SocketAddr, bytes: &[u8], now_ms: u64) -> CompositionOutput {
        let local = self.local_hint;
        let mut claimed: Option<(String, Vec<MigrationDriverAction>)> = None;
        for (line, (_, driver)) in self.drivers.iter_mut() {
            let Ok(actions) = driver.on_datagram(local, source, bytes, now_ms) else {
                continue;
            };
            if actions.is_empty() {
                continue;
            }
            // A driver that emitted anything has claimed the datagram: probes
            // are exact-transaction echoes or responses, and two peers never
            // share one transaction.
            claimed = Some((line.clone(), actions));
            break;
        }
        match claimed {
            Some((line, actions)) => translate_actions(&line, actions),
            None => CompositionOutput::default(),
        }
    }

    /// Retransmission and expiry. Cheap when idle — the validators gate on
    /// their own deadlines — so the run loop may call it every tick.
    pub fn poll(&mut self, now_ms: u64) -> CompositionOutput {
        let mut merged = CompositionOutput::default();
        for (line, (_, driver)) in self.drivers.iter_mut() {
            if let Ok(actions) = driver.poll(now_ms) {
                let piece = translate_actions(line, actions);
                merged.probes.extend(piece.probes);
                merged.validated.extend(piece.validated);
            }
        }
        merged
    }
}

fn translate_actions(peer_line: &str, actions: Vec<MigrationDriverAction>) -> CompositionOutput {
    let mut out = CompositionOutput::default();
    for action in actions {
        match action {
            MigrationDriverAction::SendProbe {
                kind: _kind,
                transaction: _,
                identifier: _,
                local: _,
                remote,
                bytes,
            } => out.probes.push(ProbeSend {
                remote,
                bytes: bytes.to_vec(),
            }),
            MigrationDriverAction::MigrationSucceeded {
                epoch: _,
                local,
                remote,
                port_only,
            } => out.validated.push(ValidatedMigration {
                peer_line: peer_line.to_owned(),
                local,
                remote,
                port_only,
            }),
            MigrationDriverAction::ProbeSuppressed { remote } => {
                out.suppressed.push(remote);
            }
            MigrationDriverAction::MigrationFailed { remote } => {
                out.failed.push((peer_line.to_owned(), remote));
            }
            _ => {}
        }
    }
    out
}

/// Compute the exactness-substituted local tuple for a bound daemon socket.
///
/// A specifically bound socket already reports exact addresses; a wildcard
/// bind is replaced by the host's primary interface address at the same port.
/// Returns `None` when substitution is impossible — the caller then runs
/// without a composition and roaming stays fail-closed, honestly logged.
pub fn exact_local_hint(bound: SocketAddr) -> Option<SocketAddr> {
    if !bound.ip().is_unspecified() {
        return Some(bound);
    }
    match bound {
        SocketAddr::V4(_) => crate::reach::lan::primary_ipv4()
            .map(|ip| SocketAddr::new(std::net::IpAddr::V4(ip), bound.port())),
        SocketAddr::V6(_) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::entropy::OsRng;

    fn suite() -> &'static dyn CryptoSuite {
        // A test-only leak of the always-compiled suite: bounded, process-wide.
        Box::leak(Box::new(vallum_protocol::Suite::X25519Sntrup761)) as &'static dyn CryptoSuite
    }

    const LINE: &str = "vallum1:x25519.test-peer";

    fn write_state(dir: &std::path::Path, role: ReachRole, key: &[u8; 32]) -> PathBuf {
        let path = dir.join("x.reach-state");
        state::upsert(&path, LINE, role, key).unwrap();
        path
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("migration-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn addresses() -> (SocketAddr, SocketAddr, SocketAddr) {
        let server: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let laptop_old: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let laptop_new: SocketAddr = "203.0.113.9:51000".parse().unwrap();
        (server, laptop_old, laptop_new)
    }

    #[test]
    fn wildcard_hints_substitute_and_specific_binds_pass_through() {
        let specific: SocketAddr = "192.0.2.5:51820".parse().unwrap();
        assert_eq!(exact_local_hint(specific), Some(specific));
        // The wildcard case depends on the host having a non-loopback v4
        // interface; on the dev/CI host it does, and the port must survive.
        if let Some(hint) = exact_local_hint("0.0.0.0:51820".parse().unwrap()) {
            assert_eq!(hint.port(), 51820);
            assert!(!hint.ip().is_unspecified());
        }
    }

    #[test]
    fn a_full_migration_validates_bilaterally_in_memory() {
        // The pairing shared this key; one side offerer (server), one joiner
        // (laptop). The laptop roams: the server sees authenticated traffic
        // from the new tuple, challenges it, the laptop echoes, the server
        // commits. Every step is in-memory — the wire format is honoured
        // byte-for-byte because both ends run the real driver.
        let key = [42u8; 32];
        let dir = tempdir("bilateral");
        // Each host holds its own state file recording *its* pairing role —
        // the server offered, the laptop joined. Sharing one file would
        // instantiate both sides with the same role and nothing authenticates.
        let server_state = dir.join("server.reach-state");
        state::upsert(&server_state, LINE, ReachRole::Offerer, &key).unwrap();
        let laptop_state = dir.join("laptop.reach-state");
        state::upsert(&laptop_state, LINE, ReachRole::Joiner, &key).unwrap();
        let (server_addr, laptop_old, laptop_new) = addresses();

        let mut server = MigrationComposition::new(suite(), server_state, server_addr);
        let mut laptop = MigrationComposition::new(suite(), laptop_state, server_addr);
        // The laptop's own hint is its old tuple at instantiation — roaming
        // is exactly the host not knowing its new public tuple yet.
        laptop.set_local_hint(laptop_old);
        // What the run loop does at handshake establishment: the echo path
        // exists before anything roams.
        laptop.track(LINE, server_addr);

        let mut rng = OsRng;
        let now = 1_000u64;

        // 1. The server observes authenticated traffic from the new tuple.
        let output = server
            .observe(LINE, laptop_old, laptop_new, 200, &mut rng, now)
            .expect("state exists for the peer");
        assert_eq!(output.probes.len(), 1, "one challenge probe");
        assert!(output.validated.is_empty());
        let challenge = &output.probes[0];
        assert_eq!(
            challenge.remote, laptop_new,
            "the challenge targets the candidate"
        );
        assert!(MigrationComposition::is_probe(&challenge.bytes));

        // 2. The laptop's composition receives the challenge and echoes it.
        // The datagram's source is the server's endpoint — `laptop_new` is
        // where it was sent *to*, not where it came from.
        let echo = laptop.on_probe(server_addr, &challenge.bytes, now + 30);
        assert_eq!(echo.probes.len(), 1, "one echo response");
        assert!(
            echo.validated.is_empty(),
            "the echoing side commits nothing"
        );

        // 3. The server accepts the echo on the candidate tuple and validates.
        let done = server.on_probe(laptop_new, &echo.probes[0].bytes, now + 60);
        assert_eq!(done.validated.len(), 1, "the migration validates");
        let migration = &done.validated[0];
        assert_eq!(migration.remote, laptop_new);
        assert_eq!(migration.local, server_addr);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_forged_probe_with_a_bad_key_never_validates() {
        let key = [42u8; 32];
        let dir = tempdir("forgery");
        let server_state = dir.join("server.reach-state");
        state::upsert(&server_state, LINE, ReachRole::Offerer, &key).unwrap();
        let (server_addr, laptop_old, laptop_new) = addresses();

        let mut server = MigrationComposition::new(suite(), server_state, server_addr);
        let attacker_key = [7u8; 32];
        let attacker_state = dir.join("attacker.reach-state");
        state::upsert(&attacker_state, LINE, ReachRole::Joiner, &attacker_key).unwrap();
        let mut attacker = MigrationComposition::new(suite(), attacker_state, laptop_old);
        attacker.track(LINE, server_addr);

        let mut rng = OsRng;
        let now = 1_000u64;
        let output = server
            .observe(LINE, laptop_old, laptop_new, 200, &mut rng, now)
            .unwrap();
        let challenge = output.probes[0].clone();

        // The attacker holds a wrong key: its driver cannot even decode the
        // challenge honestly, and anything it emits is unforgeable noise.
        let noise = attacker.on_probe(server_addr, &challenge.bytes, now + 30);
        for probe in noise.probes {
            let result = server.on_probe(laptop_new, &probe.bytes, now + 60);
            assert!(
                result.validated.is_empty(),
                "forged material must not validate"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peers_without_state_are_absence_not_error() {
        let dir = tempdir("nostate");
        let state_path = dir.join("x.reach-state");
        let (server_addr, laptop_old, laptop_new) = addresses();
        let mut server = MigrationComposition::new(suite(), state_path, server_addr);
        let mut rng = OsRng;
        assert!(server
            .observe(LINE, laptop_old, laptop_new, 200, &mut rng, 1_000)
            .is_none());
        assert_eq!(server.support(LINE), PeerMigrationSupport::NoState);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probes_expire_without_echoes_and_do_not_validate() {
        let key = [9u8; 32];
        let dir = tempdir("expiry");
        let server_state = write_state(&dir, ReachRole::Offerer, &key);
        let (server_addr, laptop_old, laptop_new) = addresses();
        let mut server = MigrationComposition::new(suite(), server_state, server_addr);
        let mut rng = OsRng;
        let now = 1_000u64;
        server.observe(LINE, laptop_old, laptop_new, 200, &mut rng, now);
        // Far past the 4s transaction deadline: retransmissions stop and
        // nothing validates.
        let late = server.poll(now + 30_000);
        assert!(late.validated.is_empty());
        assert!(
            late.probes.is_empty(),
            "an expired transaction does not retransmit"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
