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
    MigrationConfig, MigrationDriverAction, MigrationProbeDriver, MigrationValidator, ReachRole,
};
use vallum_protocol::sans_io::crypto::{CryptoSuite, Randomness, SharedSecret};

use crate::reach::state;

/// One tracked peer's driver and the bookkeeping that decides when the
/// validator inside it must be rebuilt.
struct DriverEntry {
    /// This host's pairing role (`Offerer` / `Joiner`) — kept beside the key
    /// so an epoch-boundary rebuild can re-anchor in memory even when the
    /// state file is no longer readable (for example, under `seccomp`).
    role: ReachRole,
    /// The pairing path key the driver was built on — re-pairing replaces it,
    /// and a driver answering with the old key proves nothing to the new peer.
    path_key: [u8; 32],
    /// The tunnel session epoch the driver was built at. The protocol scopes
    /// a validator to one selected-path session — its validation budget, its
    /// echo-side rate limits, and its anti-amplification accounting are all
    /// per-session state. A tunnel rekey *is* a new session, so the driver is
    /// rebuilt at every epoch boundary: the budget the protocol intended to
    /// be per-session must not silently become per-daemon-lifetime.
    epoch: u64,
    driver: MigrationProbeDriver<'static>,
    /// Whether budget exhaustion has already been signalled for this driver.
    /// The signal is once per session: a silenced trigger is operator-visible
    /// exactly because it is rare, and per-packet repetition would drown it.
    exhaustion_signalled: bool,
}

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
    /// The local tuple in the wire domain — what the tunnel's datagram reader
    /// reports, not the validation's substituted form. The tunnel stores this
    /// in `endpoint_local` and compares it against per-datagram locals, so the
    /// substituted form would blind every path-scope comparison it makes.
    pub local: SocketAddr,
    /// The validated remote endpoint — what the tunnel commits.
    pub remote: SocketAddr,
    /// Whether only the remote port changed.
    pub port_only: bool,
    /// The tunnel session epoch the validation belonged to. A validated
    /// migration is evidence about the world as it was when the challenge
    /// was answered; a rekey since then is newer evidence — it commits the
    /// endpoint the handshake arrived on — and committing this validation
    /// after it would flip the endpoint backwards (issue #58). The run loop
    /// drops the commit when the peer's epoch has moved on.
    pub epoch: u64,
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
    /// Peers whose validation budget is exhausted for the current session —
    /// a genuine migration trigger arrived and the validator silently refused
    /// it. Emitted at most once per session per peer; after the per-epoch
    /// re-anchoring this can only mean eight validations inside one tunnel
    /// session, which is attack-shape or pathology, never routine.
    pub budget_exhausted: Vec<String>,
}

/// A by-value snapshot of one peer's migration-validation state, for the
/// control plane to publish. Everything in it is derived from the protocol's
/// own inspection surface — no authentication-critical bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerMigrationState {
    /// Whether a validation transaction is outstanding right now.
    pub validating: bool,
    /// Validation transactions started in the current session.
    pub validation_attempts: u8,
    /// The session's validation budget.
    pub max_validations: u8,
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
    /// The socket's own bound tuple, exactly as the datagram reader reports
    /// it — wildcard and all. Validation runs in the hint's domain, but the
    /// tunnel compares `endpoint_local` against the locals the reader passes
    /// with each datagram, so a commit that carries the substituted form is
    /// a value in the wrong domain: it never equals what the reader reports,
    /// and every path-scope comparison in the tunnel goes silently blind
    /// after the first migration (issue #59). Committed locals are therefore
    /// translated back into the wire domain at the boundary — see
    /// [`ValidatedMigration`]. When the phase-2 `IP_PKTINFO` work lands the
    /// reader will report exact destinations and this translation must be
    /// revisited with it.
    wire_local: SocketAddr,
    /// Peer state preloaded before privilege drop / seccomp install. Used when
    /// `disk_lookup` is disabled (sandboxed daemon, where `openat` is
    /// forbidden) or as a fallback whenever `state_path` cannot be opened.
    preloaded: HashMap<String, (ReachRole, [u8; 32])>,
    /// Whether runtime lookups may touch `state_path` on disk. Disabled once
    /// the daemon installs seccomp so no post-sandbox `openat` is ever issued.
    disk_lookup: bool,
    drivers: HashMap<String, DriverEntry>,
}

impl std::fmt::Debug for MigrationComposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrationComposition")
            .field("state_path", &self.state_path)
            .field("local_hint", &self.local_hint)
            .field("preloaded", &self.preloaded.len())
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
        wire_local: SocketAddr,
    ) -> Self {
        Self {
            suite,
            state_path,
            local_hint,
            wire_local,
            preloaded: HashMap::new(),
            disk_lookup: true,
            drivers: HashMap::new(),
        }
    }

    /// Seed the composition with reach state loaded before the sandbox closed
    /// `openat`. When `disk_lookup` is `false` (a sandboxed daemon), lookups
    /// stay strictly in memory and never issue `openat`; when `true`, live disk
    /// lookups still win so re-pairing takes effect without restart.
    #[must_use]
    pub fn with_preloaded(
        mut self,
        preloaded: HashMap<String, (ReachRole, [u8; 32])>,
        disk_lookup: bool,
    ) -> Self {
        self.preloaded = preloaded;
        self.disk_lookup = disk_lookup;
        self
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

    /// Refresh the wire-domain local after a socket rebind. The two domains
    /// are one socket fact and must never be refreshed separately — this
    /// exists only because the rebind path learns the two values in the same
    /// breath and the tests build sockets in stages.
    pub fn set_wire_local(&mut self, wire_local: SocketAddr) {
        self.wire_local = wire_local;
    }

    /// Drop a peer's driver — enrolment removal's counterpart in the run loop.
    pub fn forget(&mut self, peer_line: &str) {
        self.drivers.remove(peer_line);
        self.preloaded.remove(peer_line.trim());
    }

    /// Drop every driver whose peer line is not in `configured`.
    ///
    /// Removal paths in the control plane are several — peer removal,
    /// `replace_peers`, a failed re-add rolled back — and a driver that
    /// survives any of them keeps answering challenges with pairing keys the
    /// configuration no longer admits, for the life of the daemon (issue
    /// #60). Reconciliation at the mutation point is the robust shape: it
    /// cannot miss a path, because it does not care which path ran.
    pub fn retain(&mut self, configured: &std::collections::HashSet<String>) {
        self.drivers
            .retain(|line, _| configured.contains(line.as_str()));
        self.preloaded
            .retain(|line, _| configured.contains(line.as_str()));
    }

    fn lookup_state(&self, peer_line: &str) -> Option<(ReachRole, [u8; 32])> {
        if !self.disk_lookup {
            return self.preloaded.get(peer_line.trim()).copied();
        }
        match state::lookup(&self.state_path, peer_line) {
            Ok(Some(found)) => Some(found),
            Ok(None) => None,
            Err(_) => self.preloaded.get(peer_line.trim()).copied(),
        }
    }

    fn insert_driver(
        &mut self,
        peer_line: &str,
        role: ReachRole,
        path_key: [u8; 32],
        committed_remote: SocketAddr,
        epoch: u64,
    ) -> Option<&mut MigrationProbeDriver<'static>> {
        let (offerer, joiner) = match role {
            ReachRole::Offerer => (self.local_hint, committed_remote),
            ReachRole::Joiner => (committed_remote, self.local_hint),
        };
        // The validator's path epoch is seeded with the tunnel session
        // epoch rather than zero. This is not a strict uniqueness
        // guarantee — a validator's internal epoch can advance past the
        // next tunnel epoch within one session — but exact-path confusion
        // across sessions additionally requires a transaction collision,
        // challenges are opaque to the echoer, and the worst outcome is
        // validating a tuple the peer demonstrably emits from. Seeding
        // makes the common case distinct for free.
        let validator = MigrationValidator::with_config(
            self.suite,
            role,
            offerer,
            joiner,
            epoch,
            MigrationConfig::default(),
        )
        .ok()?;
        let driver = MigrationProbeDriver::new(self.suite, SharedSecret::new(path_key), validator);
        self.drivers.insert(
            peer_line.to_owned(),
            DriverEntry {
                role,
                path_key,
                epoch,
                driver,
                exhaustion_signalled: false,
            },
        );
        self.drivers
            .get_mut(peer_line)
            .map(|entry| &mut entry.driver)
    }

    /// Instantiate a peer's driver before it is needed, if state exists.
    ///
    /// Echo-side correctness depends on this: a validator created lazily at
    /// the first trigger can *challenge*, but a laptop that has roamed answers
    /// challenges only when a driver already exists to decode them. The run
    /// loop therefore tracks every reach-paired peer at handshake
    /// establishment — the earliest moment a committed endpoint exists — so
    /// the echo path is live before anything ever roams. Idempotent per
    /// session, and a no-op for peers without pairing state.
    ///
    /// `epoch` is the tunnel session epoch the establishment completed at.
    /// The driver is rebuilt at every epoch boundary, because the validator's
    /// budget and rate limits are per-session protocol state: a daemon that
    /// never rebuilt would let eight lifetime validations exhaust roaming for
    /// the whole process, silently (issue #57 — reproduced in production as
    /// an 84-second blackout versus the sub-second validated roam). Rebuilds
    /// also re-anchor the validator at the endpoint the rekey itself just
    /// committed, so the one thing a rebuild can abandon — an in-flight
    /// validation — is already moot: the rekey either committed the migration
    /// or the next trigger restarts validation within seconds.
    pub fn track(&mut self, peer_line: &str, committed_remote: SocketAddr, epoch: u64) {
        if let Some(entry) = self.drivers.get(peer_line) {
            let cached_role = entry.role;
            let cached_key = entry.path_key;
            let cached_epoch = entry.epoch;
            let (next_role, next_key) = self
                .lookup_state(peer_line)
                .unwrap_or((cached_role, cached_key));
            let material_changed = next_role != cached_role || next_key != cached_key;
            // Re-pairing rebuilds mid-session — the old driver answers with a
            // key the re-paired peer cannot prove. A new tunnel epoch rebuilds
            // even when the state file is unreachable (seccomp or deletion) —
            // returning early here would keep the previous session's exhausted
            // validator alive and silently revive issue #57.
            if !material_changed && epoch == cached_epoch {
                return;
            }
            self.drivers.remove(peer_line);
            let _ = self.insert_driver(peer_line, next_role, next_key, committed_remote, epoch);
            return;
        }
        let _ = self.driver_for(peer_line, committed_remote, epoch);
    }

    /// Whether roaming machinery exists for this peer: a live driver, or state
    /// on disk (or preloaded) a driver can be built from.
    pub fn support(&mut self, peer_line: &str) -> PeerMigrationSupport {
        if self.drivers.contains_key(peer_line) || self.lookup_state(peer_line).is_some() {
            return PeerMigrationSupport::Supported;
        }
        PeerMigrationSupport::NoState
    }

    fn driver_for(
        &mut self,
        peer_line: &str,
        committed_remote: SocketAddr,
        epoch: u64,
    ) -> Option<&mut MigrationProbeDriver<'static>> {
        if !self.drivers.contains_key(peer_line) {
            let (role, path_key) = self.lookup_state(peer_line)?;
            return self.insert_driver(peer_line, role, path_key, committed_remote, epoch);
        }
        self.drivers
            .get_mut(peer_line)
            .map(|entry| &mut entry.driver)
    }

    /// The tunnel observed authenticated traffic on an unvalidated tuple.
    ///
    /// `committed_remote` is the peer's currently committed endpoint as the
    /// device reports it — the validator's retention anchor. Returns `None`
    /// when the peer carries no reach state, which is the caller's cue to keep
    /// the fail-closed log line. `epoch` is the peer's current tunnel session
    /// epoch, used only if the driver has to be built lazily here — in
    /// practice `track` at establishment always beats the first trigger.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        peer_line: &str,
        committed_remote: SocketAddr,
        epoch: u64,
        source: SocketAddr,
        bytes_received: usize,
        rng: &mut dyn Randomness,
        now_ms: u64,
    ) -> Option<CompositionOutput> {
        let local = self.local_hint;
        // Budget exhaustion must be detected before delegating, because the
        // validator answers a spent budget with the same empty action list as
        // it answers a trigger it is already handling — the difference
        // between "validation is coming" and "validation can never come this
        // session" was exactly the silence production hit. The signal fires
        // once per session: the flag resets when the epoch rebuilds the
        // driver, which is also when the budget itself resets.
        let exhausted = self.drivers.get(peer_line).is_some_and(|entry| {
            !entry.exhaustion_signalled
                && !entry.driver.validator().validating()
                && entry
                    .driver
                    .validator()
                    .inspection(now_ms)
                    .validation_attempts
                    >= entry.driver.validator().inspection(now_ms).max_validations
        });
        let driver = self.driver_for(peer_line, committed_remote, epoch)?;
        let actions = driver
            .observe_authenticated_remote(local, source, bytes_received, rng, now_ms)
            .ok()?;
        let epoch = self.drivers.get(peer_line).map_or(0, |entry| entry.epoch);
        let mut out = translate_actions(peer_line, self.wire_local, epoch, actions);
        if exhausted {
            if let Some(entry) = self.drivers.get_mut(peer_line) {
                entry.exhaustion_signalled = true;
            }
            out.budget_exhausted.push(peer_line.to_owned());
        }
        Some(out)
    }

    /// One inbound `VRP2` datagram. Routing: every driver gets the chance its
    /// outstanding transaction or validated peer relationship implies — probe
    /// traffic is rare and peer counts are small, so the scan is cheap; the
    /// protocol authenticates everything, so a wrong first offer is harmless.
    pub fn on_probe(&mut self, source: SocketAddr, bytes: &[u8], now_ms: u64) -> CompositionOutput {
        let local = self.local_hint;
        let mut claimed: Option<(String, u64, Vec<MigrationDriverAction>)> = None;
        for (line, entry) in self.drivers.iter_mut() {
            let Ok(actions) = entry.driver.on_datagram(local, source, bytes, now_ms) else {
                continue;
            };
            if actions.is_empty() {
                continue;
            }
            // A driver that emitted anything has claimed the datagram: probes
            // are exact-transaction echoes or responses, and two peers never
            // share one transaction.
            claimed = Some((line.clone(), entry.epoch, actions));
            break;
        }
        match claimed {
            Some((line, epoch, actions)) => {
                translate_actions(&line, self.wire_local, epoch, actions)
            }
            None => CompositionOutput::default(),
        }
    }

    /// Retransmission and expiry. Cheap when idle — the validators gate on
    /// their own deadlines — so the run loop may call it every tick.
    pub fn poll(&mut self, now_ms: u64) -> CompositionOutput {
        let mut merged = CompositionOutput::default();
        for (line, entry) in self.drivers.iter_mut() {
            if let Ok(actions) = entry.driver.poll(now_ms) {
                let piece = translate_actions(line, self.wire_local, entry.epoch, actions);
                merged.probes.extend(piece.probes);
                merged.validated.extend(piece.validated);
            }
        }
        merged
    }

    /// Snapshot one peer's migration-validation state for the control plane.
    /// `None` means no driver exists — the peer was never reach-paired, or
    /// its establishment has not happened yet this daemon run.
    pub fn inspect(&self, peer_line: &str, now_ms: u64) -> Option<PeerMigrationState> {
        let entry = self.drivers.get(peer_line)?;
        let inspection = entry.driver.validator().inspection(now_ms);
        Some(PeerMigrationState {
            validating: entry.driver.validator().validating(),
            validation_attempts: inspection.validation_attempts,
            max_validations: inspection.max_validations,
        })
    }
}

fn translate_actions(
    peer_line: &str,
    wire_local: SocketAddr,
    epoch: u64,
    actions: Vec<MigrationDriverAction>,
) -> CompositionOutput {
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
                local: _,
                remote,
                port_only,
            } => out.validated.push(ValidatedMigration {
                peer_line: peer_line.to_owned(),
                // The validated exact local is validation-domain evidence —
                // it proves which interface the path uses, and the probe
                // exchange is over. What the tunnel needs is a value in the
                // domain it will compare against, and it compares against
                // the reader's reports, which never carry the substitution.
                local: wire_local,
                remote,
                port_only,
                epoch,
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
    fn probe_detection_rejects_partial_matches() {
        // Mutation testing (unclebob/mutator pilot) survived `&& -> ||` here:
        // nothing fed the partial-match shapes. A datagram that is VRP2-magic
        // but the wrong length, or exactly probe-length but not VRP2, is frame
        // confusion — misrouting evidence, never a probe.
        let probe_len = PATH_PROBE_LEN;

        let mut magic_wrong_len = b"VRP2".to_vec();
        magic_wrong_len.resize(probe_len + 1, 0u8);
        assert!(!MigrationComposition::is_probe(&magic_wrong_len));
        magic_wrong_len.truncate(probe_len - 1);
        assert!(!MigrationComposition::is_probe(&magic_wrong_len));

        let right_len_no_magic = vec![0u8; probe_len];
        assert!(!MigrationComposition::is_probe(&right_len_no_magic));

        let mut right_len_wrong_magic = vec![0u8; probe_len];
        right_len_wrong_magic[..4].copy_from_slice(b"VRP3");
        assert!(!MigrationComposition::is_probe(&right_len_wrong_magic));

        // The positive shape still holds: exact length, correct magic.
        let mut probe = vec![0u8; probe_len];
        probe[..4].copy_from_slice(b"VRP2");
        assert!(MigrationComposition::is_probe(&probe));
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

        let mut server = MigrationComposition::new(suite(), server_state, server_addr, server_addr);
        let mut laptop = MigrationComposition::new(suite(), laptop_state, server_addr, laptop_old);
        // The laptop's own hint is its old tuple at instantiation — roaming
        // is exactly the host not knowing its new public tuple yet.
        laptop.set_local_hint(laptop_old);
        // What the run loop does at handshake establishment: the echo path
        // exists before anything roams.
        laptop.track(LINE, server_addr, 0);

        let mut rng = OsRng;
        let now = 1_000u64;

        // 1. The server observes authenticated traffic from the new tuple.
        let output = server
            .observe(LINE, laptop_old, 0, laptop_new, 200, &mut rng, now)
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

        let mut server = MigrationComposition::new(suite(), server_state, server_addr, server_addr);
        let attacker_key = [7u8; 32];
        let attacker_state = dir.join("attacker.reach-state");
        state::upsert(&attacker_state, LINE, ReachRole::Joiner, &attacker_key).unwrap();
        let mut attacker =
            MigrationComposition::new(suite(), attacker_state, laptop_old, laptop_old);
        attacker.track(LINE, server_addr, 0);

        let mut rng = OsRng;
        let now = 1_000u64;
        let output = server
            .observe(LINE, laptop_old, 0, laptop_new, 200, &mut rng, now)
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
        let mut server = MigrationComposition::new(suite(), state_path, server_addr, server_addr);
        let mut rng = OsRng;
        assert!(server
            .observe(LINE, laptop_old, 0, laptop_new, 200, &mut rng, 1_000)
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
        let mut server = MigrationComposition::new(suite(), server_state, server_addr, server_addr);
        let mut rng = OsRng;
        let now = 1_000u64;
        server.observe(LINE, laptop_old, 0, laptop_new, 200, &mut rng, now);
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

    /// Drive one full validation to success, server side challenging and the
    /// laptop echoing. Returns nothing — the assertion is the caller's.
    fn validate_once(
        server: &mut MigrationComposition,
        laptop: &mut MigrationComposition,
        server_addr: SocketAddr,
        committed: SocketAddr,
        candidate: SocketAddr,
        epoch: u64,
        now: u64,
    ) -> CompositionOutput {
        let mut rng = OsRng;
        let output = server
            .observe(LINE, committed, epoch, candidate, 200, &mut rng, now)
            .expect("state exists");
        assert_eq!(output.probes.len(), 1, "a challenge must start");
        let echo = laptop.on_probe(server_addr, &output.probes[0].bytes, now + 30);
        assert_eq!(echo.probes.len(), 1, "the echo must answer");
        server.on_probe(candidate, &echo.probes[0].bytes, now + 60)
    }

    #[test]
    fn the_validation_budget_reanchors_at_each_tunnel_epoch() {
        // Issue #57, restated for the vallum-protocol v0.5 burst semantics:
        // `validation_attempts` is now scoped to the burst since the last
        // successful commit, so successful roams reset it and can never
        // exhaust the budget — the only remaining exhaustion shape is
        // consecutive *unanswered* validations. What the composition must
        // still guarantee: exhaustion is operator-visible (the
        // budget_exhausted signal, once per session) and the rebuild at the
        // next tunnel epoch restores roaming. Here eight unanswered
        // validations burn the burst inside one epoch, the ninth trigger is
        // refused with the signal, and epoch 1 must validate again.
        let key = [42u8; 32];
        let dir = tempdir("reanchor");
        let server_state = dir.join("server.reach-state");
        state::upsert(&server_state, LINE, ReachRole::Offerer, &key).unwrap();
        let laptop_state = dir.join("laptop.reach-state");
        state::upsert(&laptop_state, LINE, ReachRole::Joiner, &key).unwrap();
        let (server_addr, laptop_old, _) = addresses();

        let mut server = MigrationComposition::new(suite(), server_state, server_addr, server_addr);
        let mut laptop = MigrationComposition::new(suite(), laptop_state, server_addr, laptop_old);
        laptop.set_local_hint(laptop_old);
        laptop.track(LINE, server_addr, 0);
        server.track(LINE, laptop_old, 0);

        let now = 1_000u64;
        let committed = laptop_old;
        // Eight validations inside epoch 0, each toward a fresh tuple, none
        // answered: the trigger fires, the challenge goes out, and the poll
        // five seconds later expires it (the timeout is four). Successful
        // migrations would reset the burst — these never commit, so the
        // count climbs.
        for round in 0..8u16 {
            let candidate: SocketAddr = format!("203.0.113.9:{}", 51000 + round).parse().unwrap();
            let t = now + u64::from(round) * 10_000;
            let mut rng = OsRng;
            let output = server
                .observe(LINE, committed, 0, candidate, 200, &mut rng, t)
                .expect("state exists");
            assert_eq!(
                output.probes.len(),
                1,
                "validation {round} must start — the burst is not yet spent"
            );
            let expired = server.poll(t + 5_000);
            assert!(
                expired.validated.is_empty(),
                "an unanswered validation must not commit"
            );
        }
        let inspection = server.inspect(LINE, now).expect("a driver exists");
        assert_eq!(inspection.validation_attempts, 8);
        assert_eq!(inspection.max_validations, 8);

        // The ninth trigger inside the same epoch: no validation, and the
        // silence is exactly what the budget_exhausted signal exists to break.
        let mut rng = OsRng;
        let ninth: SocketAddr = "203.0.113.9:51999".parse().unwrap();
        let out = server
            .observe(LINE, committed, 0, ninth, 200, &mut rng, now + 90_000)
            .unwrap();
        assert!(out.validated.is_empty() && out.probes.is_empty());
        assert_eq!(out.budget_exhausted, vec![LINE.to_owned()]);
        // And the signal is once per session — repetition would be spam.
        let out = server
            .observe(LINE, committed, 0, ninth, 200, &mut rng, now + 91_000)
            .unwrap();
        assert!(out.budget_exhausted.is_empty());

        // The rekey: epoch 1 establishes. The driver rebuilds, the budget is
        // fresh, and roaming validates again inside a second.
        server.track(LINE, committed, 1);
        let inspection = server.inspect(LINE, now).expect("the rebuilt driver");
        assert_eq!(inspection.validation_attempts, 0);
        let tenth: SocketAddr = "203.0.113.9:52000".parse().unwrap();
        // The echo side rekeys too — both halves of the pair rebuild together.
        laptop.track(LINE, server_addr, 1);
        let done = validate_once(
            &mut server,
            &mut laptop,
            server_addr,
            committed,
            tenth,
            1,
            now + 100_000,
        );
        assert_eq!(
            done.validated.len(),
            1,
            "validation after the epoch boundary must succeed — the budget is per-session"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_committed_migration_carries_the_wire_domain_local() {
        // Issue #59: validation runs over the exactness-substituted hint
        // (a real interface address), but the tunnel compares `endpoint_local`
        // against the reader's reports — the wildcard-bound socket's own
        // tuple. A commit carrying the substituted form never equals any
        // reported local, and loss/counter-gap accounting goes blind after
        // the first migration. The commit must cross back into the wire
        // domain at the composition boundary.
        let key = [42u8; 32];
        let dir = tempdir("wiredomain");
        let server_state = dir.join("server.reach-state");
        state::upsert(&server_state, LINE, ReachRole::Offerer, &key).unwrap();
        let laptop_state = dir.join("laptop.reach-state");
        state::upsert(&laptop_state, LINE, ReachRole::Joiner, &key).unwrap();
        let (server_addr, laptop_old, laptop_new) = addresses();

        // The server validates over its substituted interface address but its
        // socket is wildcard-bound: the two domains genuinely differ.
        let substituted: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let wildcard: SocketAddr = "0.0.0.0:51820".parse().unwrap();
        assert_ne!(substituted, wildcard);
        let mut server = MigrationComposition::new(suite(), server_state, substituted, wildcard);
        let mut laptop = MigrationComposition::new(suite(), laptop_state, server_addr, laptop_old);
        laptop.set_local_hint(laptop_old);
        laptop.track(LINE, server_addr, 0);
        server.track(LINE, laptop_old, 0);

        let done = validate_once(
            &mut server,
            &mut laptop,
            server_addr,
            laptop_old,
            laptop_new,
            0,
            1_000,
        );
        assert_eq!(done.validated.len(), 1);
        assert_eq!(
            done.validated[0].local, wildcard,
            "the commit must carry what the datagram reader reports, not the validation hint"
        );
        assert_eq!(done.validated[0].remote, laptop_new);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retain_drops_drivers_for_peers_no_longer_configured() {
        // Issue #60: a driver that survives its peer's removal keeps pairing
        // keys live for the daemon's lifetime. Reconciliation drops them.
        let key = [42u8; 32];
        let dir = tempdir("retain");
        let server_state = write_state(&dir, ReachRole::Offerer, &key);
        let (server_addr, laptop_old, _) = addresses();
        let mut server = MigrationComposition::new(suite(), server_state, server_addr, server_addr);
        server.track(LINE, laptop_old, 0);
        assert!(
            server.inspect(LINE, 1_000).is_some(),
            "driver exists after track"
        );

        let mut configured = std::collections::HashSet::new();
        configured.insert(LINE.to_owned());
        server.retain(&configured);
        assert!(
            server.inspect(LINE, 1_000).is_some(),
            "configured peers keep their drivers"
        );

        configured.clear();
        server.retain(&configured);
        assert!(
            server.inspect(LINE, 1_000).is_none(),
            "a peer absent from the configuration loses its driver"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn track_within_one_epoch_preserves_an_outstanding_validation() {
        // Rekey rebuilds must not fire inside a session: `Established` repeats
        // for the same epoch are possible in principle, and rebuilding then
        // would abandon every validation mid-flight.
        let key = [42u8; 32];
        let dir = tempdir("sameepoch");
        let server_state = dir.join("server.reach-state");
        state::upsert(&server_state, LINE, ReachRole::Offerer, &key).unwrap();
        let laptop_state = dir.join("laptop.reach-state");
        state::upsert(&laptop_state, LINE, ReachRole::Joiner, &key).unwrap();
        let (server_addr, laptop_old, laptop_new) = addresses();

        let mut server = MigrationComposition::new(suite(), server_state, server_addr, server_addr);
        let mut laptop = MigrationComposition::new(suite(), laptop_state, server_addr, laptop_old);
        laptop.set_local_hint(laptop_old);
        laptop.track(LINE, server_addr, 0);
        server.track(LINE, laptop_old, 0);

        let mut rng = OsRng;
        let now = 1_000u64;
        let output = server
            .observe(LINE, laptop_old, 0, laptop_new, 200, &mut rng, now)
            .unwrap();
        assert_eq!(output.probes.len(), 1);
        // A same-epoch track mid-validation: the outstanding transaction must
        // survive — rebuilding here would forget the challenge entirely.
        server.track(LINE, laptop_old, 0);
        let echo = laptop.on_probe(server_addr, &output.probes[0].bytes, now + 30);
        let done = server.on_probe(laptop_new, &echo.probes[0].bytes, now + 60);
        assert_eq!(
            done.validated.len(),
            1,
            "same-epoch track must not abandon the outstanding validation"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shared harness for the re-pairing matrix: server challenges a migration,
    /// then the state file is rewritten and `track` repeats at the *same* epoch.
    /// Returns what the outstanding echo finally does, post-retrack.
    fn retrack_after_rewrite(
        dir: &std::path::Path,
        rewrite_role: ReachRole,
        rewrite_key: &[u8; 32],
    ) -> usize {
        let key = [42u8; 32];
        let server_state = dir.join("server.reach-state");
        state::upsert(&server_state, LINE, ReachRole::Offerer, &key).unwrap();
        let laptop_state = dir.join("laptop.reach-state");
        state::upsert(&laptop_state, LINE, ReachRole::Joiner, &key).unwrap();
        let (server_addr, laptop_old, laptop_new) = addresses();

        let mut server =
            MigrationComposition::new(suite(), server_state.clone(), server_addr, server_addr);
        let mut laptop = MigrationComposition::new(suite(), laptop_state, server_addr, laptop_old);
        laptop.set_local_hint(laptop_old);
        laptop.track(LINE, server_addr, 0);
        server.track(LINE, laptop_old, 0);

        let mut rng = OsRng;
        let now = 1_000u64;
        let output = server
            .observe(LINE, laptop_old, 0, laptop_new, 200, &mut rng, now)
            .unwrap();
        assert_eq!(output.probes.len(), 1);

        // Re-pairing lands mid-validation: the state file changes, then the
        // control plane re-tracks the peer at the same tunnel epoch.
        state::upsert(&server_state, LINE, rewrite_role, rewrite_key).unwrap();
        server.track(LINE, laptop_old, 0);

        let echo = laptop.on_probe(server_addr, &output.probes[0].bytes, now + 30);
        let done = server.on_probe(laptop_new, &echo.probes[0].bytes, now + 60);
        done.validated.len()
    }

    #[test]
    fn key_only_repairing_rebuilds_the_driver() {
        // Mutation testing survived `|| -> &&` in `track`'s material_changed:
        // nothing exercised asymmetric re-pairing. A new path key with the
        // role unchanged is the natural re-enrolment shape — the driver must
        // rebuild, forgetting the outstanding validation keyed under the old
        // material.
        let dir = tempdir("repair-key-only");
        let validated = retrack_after_rewrite(&dir, ReachRole::Offerer, &[43u8; 32]);
        assert_eq!(
            validated, 0,
            "a key-only re-pairing must rebuild the driver mid-session"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn role_only_repairing_rebuilds_the_driver() {
        // The other arm of the same mutation: role flip with the key unchanged
        // is not a realistic ceremony shape, but `track`'s contract is exact —
        // any material change rebuilds — and the test pins both arms so the
        // `&&` mutant has nowhere to hide.
        let dir = tempdir("repair-role-only");
        let validated = retrack_after_rewrite(&dir, ReachRole::Joiner, &[42u8; 32]);
        assert_eq!(
            validated, 0,
            "a role-only re-pairing must rebuild the driver mid-session"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn epoch_rebuild_succeeds_even_when_state_file_is_unreachable() {
        // Under seccomp (`openat` -> EPERM) or after state-file deletion, an
        // epoch boundary must still rebuild the validator from its in-memory
        // `(role, path_key)` so the per-session budget resets (#57).
        let key = [42u8; 32];
        let dir = tempdir("unreachable-rebuild");
        let server_state = dir.join("server.reach-state");
        state::upsert(&server_state, LINE, ReachRole::Offerer, &key).unwrap();
        let laptop_state = dir.join("laptop.reach-state");
        state::upsert(&laptop_state, LINE, ReachRole::Joiner, &key).unwrap();
        let (server_addr, laptop_old, laptop_new) = addresses();

        let mut server =
            MigrationComposition::new(suite(), server_state.clone(), server_addr, server_addr);
        let mut laptop = MigrationComposition::new(suite(), laptop_state, server_addr, laptop_old);
        laptop.set_local_hint(laptop_old);
        laptop.track(LINE, server_addr, 0);
        server.track(LINE, laptop_old, 0);

        let now = 1_000u64;
        let mut rng = OsRng;
        // Start one unanswered validation so the session budget is non-zero
        // (under v0.5 burst semantics, only unanswered attempts accumulate).
        let out = server
            .observe(LINE, laptop_old, 0, laptop_new, 200, &mut rng, now)
            .unwrap();
        assert_eq!(out.probes.len(), 1);
        let _ = server.poll(now + 10_000);
        assert_eq!(
            server
                .inspect(LINE, now + 10_000)
                .unwrap()
                .validation_attempts,
            1
        );

        // Remove the state file before the rekey — disk lookup can no longer
        // succeed, yet epoch 1 must still rebuild from in-memory `(role, key)`,
        // reset the budget, and validate a new roam end-to-end.
        std::fs::remove_file(&server_state).unwrap();
        server.track(LINE, laptop_old, 1);
        assert_eq!(
            server
                .inspect(LINE, now + 10_000)
                .unwrap()
                .validation_attempts,
            0,
            "epoch boundary must reset the validator even when the state file is gone"
        );
        laptop.track(LINE, server_addr, 1);
        let done = validate_once(
            &mut server,
            &mut laptop,
            server_addr,
            laptop_old,
            laptop_new,
            1,
            now + 20_000,
        );
        assert_eq!(
            done.validated.len(),
            1,
            "the in-memory rebuilt driver must still validate with its preserved key"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preloaded_state_serves_sandboxed_daemons_when_disk_lookup_errors() {
        let key = [7u8; 32];
        let dir = tempdir("preloaded");
        let (server_addr, laptop_old, _) = addresses();
        let mut preloaded = HashMap::new();
        preloaded.insert(LINE.to_owned(), (ReachRole::Offerer, key));

        // With `disk_lookup = false` (the sandboxed daemon mode), lookups stay
        // purely in memory without touching the filesystem at all.
        let mut sandboxed = MigrationComposition::new(
            suite(),
            dir.join("never-opened.reach-state"),
            server_addr,
            server_addr,
        )
        .with_preloaded(preloaded.clone(), false);
        assert_eq!(sandboxed.support(LINE), PeerMigrationSupport::Supported);
        sandboxed.track(LINE, laptop_old, 0);
        assert!(sandboxed.inspect(LINE, 1_000).is_some());

        // Passing a directory path with `disk_lookup = true` forces
        // `read_to_string` to return an I/O error (EISDIR), exercising the
        // error fallback path too.
        let mut server = MigrationComposition::new(suite(), dir.clone(), server_addr, server_addr)
            .with_preloaded(preloaded, true);
        assert_eq!(server.support(LINE), PeerMigrationSupport::Supported);
        server.track(LINE, laptop_old, 0);
        assert!(server.inspect(LINE, 1_000).is_some());

        // Peer removal must drop preloaded material too (#60).
        server.retain(&std::collections::HashSet::new());
        assert_eq!(server.support(LINE), PeerMigrationSupport::NoState);
        sandboxed.retain(&std::collections::HashSet::new());
        assert_eq!(sandboxed.support(LINE), PeerMigrationSupport::NoState);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
