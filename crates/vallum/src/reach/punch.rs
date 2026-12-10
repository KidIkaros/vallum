// SPDX-License-Identifier: Apache-2.0

//! Authenticated `VRP2` direct-path validation for Vallum Reach.
//!
//! The protocol driver is sans-I/O. This module owns only the product's UDP
//! socket loop: it feeds datagrams in, sends probes out, supplies a monotonic
//! clock and randomness, and returns only after one exact `(local, remote)`
//! tuple has been nominated. There is no silent relay fallback — when every
//! exchanged candidate pair fails, the pairing fails explicitly.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use vallum_protocol::reach::{
    candidate_pair_id, ordered_candidate_pairs, CandidatePair, ChecklistConfig, PathChecklist,
    PathDriverAction, PathProbeDriver, ReachCandidate, ReachRole,
};
use vallum_protocol::sans_io::crypto::{CryptoSuite, Randomness, SharedSecret};

use crate::Error;

/// How long a winner keeps answering probes after nomination.
///
/// The controlling side can finish one round trip before the controlled side's
/// reciprocal triggered check. Exiting at the first `Selected` action would
/// strand that final response, so the socket stays in the driver loop briefly.
const SELECTED_GRACE: Duration = Duration::from_secs(1);

/// Production budget for initial direct-path validation.
///
/// Human confirmation makes the two sides start validation seconds apart. The
/// checklist transaction below is therefore stretched across this budget while
/// remaining inside the protocol driver's per-tuple probe-seed allowance.
pub const DIRECT_PATH_TIMEOUT: Duration = Duration::from_secs(30);

fn validation_checklist_config() -> ChecklistConfig {
    ChecklistConfig {
        timeout_ms: 25_000,
        initial_rto_ms: 500,
        max_rto_ms: 4_000,
        max_attempts: 8,
        ..ChecklistConfig::default()
    }
}

/// The validated direct Reach path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReachPath {
    /// Exact local base validated by `VRP2`.
    pub local: SocketAddr,
    /// Exact remote candidate validated and nominated by `VRP2`.
    pub remote: SocketAddr,
}

/// Configuration for one Reach path-validation attempt.
pub struct PunchConfig<'a> {
    /// Session key exported by the completed Reach exchange.
    pub path_key: &'a [u8; 32],
    /// Whether this host is the exchange offerer (the controlling checklist side).
    pub role: ReachRole,
    /// This host's typed candidates as sent in the Reach exchange.
    pub local_candidates: &'a [ReachCandidate],
    /// The peer's typed candidates as received in the Reach exchange.
    pub peer_candidates: &'a [ReachCandidate],
    /// Overall validation budget.
    pub direct_timeout: Duration,
}

impl std::fmt::Debug for PunchConfig<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PunchConfig")
            .field("path_key", &"[REDACTED]")
            .field("role", &self.role)
            .field("local_candidates", &self.local_candidates)
            .field("peer_candidates", &self.peer_candidates)
            .field("direct_timeout", &self.direct_timeout)
            .finish()
    }
}

/// Establish a direct authenticated path to the peer.
///
/// # Errors
///
/// Returns an error when candidates cannot form a valid checklist, validation
/// exhausts every pair, the timeout expires, or socket/timer operations fail.
pub fn establish_path(
    socket: &UdpSocket,
    suite: &dyn CryptoSuite,
    rng: &mut dyn Randomness,
    cfg: &PunchConfig<'_>,
) -> Result<ReachPath, Error> {
    let previous_timeout = socket.read_timeout().map_err(Error::Io)?;
    let result = establish_path_inner(socket, suite, rng, cfg);
    let _ = socket.set_read_timeout(previous_timeout);
    result
}

fn establish_path_inner(
    socket: &UdpSocket,
    suite: &dyn CryptoSuite,
    rng: &mut dyn Randomness,
    cfg: &PunchConfig<'_>,
) -> Result<ReachPath, Error> {
    let (offerer_candidates, joiner_candidates) = match cfg.role {
        ReachRole::Offerer => (cfg.local_candidates, cfg.peer_candidates),
        ReachRole::Joiner => (cfg.peer_candidates, cfg.local_candidates),
    };
    let ordered = ordered_candidate_pairs(offerer_candidates, joiner_candidates)
        .map_err(|e| Error::Usage(format!("reach candidate pairing failed: {e}")))?;
    if ordered.is_empty() {
        return Err(Error::Usage(
            "reach found no compatible direct candidate pairs".to_owned(),
        ));
    }

    let local_base = socket.local_addr().map_err(Error::Io)?;
    // One UDP socket can represent one address family. A v4 wildcard socket
    // cannot honestly validate v6 exact paths, so those pairs are left out
    // rather than reported as validated on the wrong local base.
    let pairs: Vec<CandidatePair> = ordered
        .into_iter()
        .filter(|pair| {
            let local = match cfg.role {
                ReachRole::Offerer => pair.offerer,
                ReachRole::Joiner => pair.joiner,
            };
            if local.address.is_ipv4() != local_base.is_ipv4() {
                return false;
            }
            // A configured daemon endpoint is useful for the peer as a remote
            // target, but this temporary Reach socket is not its local base.
            // Excluding it locally is the honest ICE base distinction; host
            // and server-observed candidates discovered on this socket do
            // share `local_base` as their probe source.
            local.provenance != vallum_protocol::reach::CandidateProvenance::Configured
                || local.address == local_base
        })
        .collect();
    if pairs.is_empty() {
        return Err(Error::Usage(format!(
            "reach has no candidate pairs for this socket's address family ({local_base})"
        )));
    }
    let pair_ids = pairs
        .iter()
        .map(|pair| candidate_pair_id(suite, pair))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error::Usage(format!("reach candidate pair keying failed: {e}")))?;
    let local_bases = vec![local_base; pairs.len()];
    let checklist = PathChecklist::with_config(
        cfg.role,
        pairs,
        pair_ids,
        local_bases,
        validation_checklist_config(),
    )
    .map_err(|e| Error::Usage(format!("reach path checklist failed: {e}")))?;
    let mut driver = PathProbeDriver::new(suite, SharedSecret::new(*cfg.path_key), checklist)
        .map_err(|e| Error::Usage(format!("reach probe driver failed: {e}")))?;

    let started = Instant::now();
    let deadline = started + cfg.direct_timeout;
    let monotonic_ms = |at: Instant| {
        u64::try_from(at.saturating_duration_since(started).as_millis()).unwrap_or(u64::MAX)
    };

    let mut selected: Option<ReachPath> = None;
    let mut selected_at: Option<Instant> = None;
    let mut failed = false;
    let mut buf = [0u8; 2048];

    let mut actions = driver
        .start(rng, monotonic_ms(Instant::now()))
        .map_err(|e| Error::Usage(format!("reach probe driver failed: {e}")))?;
    apply_actions(
        socket,
        actions.drain(..),
        &mut selected,
        &mut selected_at,
        &mut failed,
    );

    while selected_at.is_none_or(|at| at.elapsed() < SELECTED_GRACE) && !failed {
        let now_instant = Instant::now();
        if now_instant >= deadline {
            break;
        }
        let now_ms = monotonic_ms(now_instant);
        let wake_ms = driver.next_wake_ms().unwrap_or(now_ms.saturating_add(50));
        let wait_ms = wake_ms.saturating_sub(now_ms).clamp(5, 50);
        socket
            .set_read_timeout(Some(Duration::from_millis(wait_ms)))
            .map_err(Error::Io)?;

        match socket.recv_from(&mut buf) {
            Ok((n, remote)) => {
                let now_ms = monotonic_ms(Instant::now());
                let mut inbound = driver
                    .on_datagram(local_base, remote, &buf[..n], rng, now_ms)
                    .map_err(|e| Error::Usage(format!("reach probe driver failed: {e}")))?;
                apply_actions(
                    socket,
                    inbound.drain(..),
                    &mut selected,
                    &mut selected_at,
                    &mut failed,
                );
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(Error::Io(error)),
        }

        let now_ms = monotonic_ms(Instant::now());
        let mut polled = driver
            .poll(rng, now_ms)
            .map_err(|e| Error::Usage(format!("reach probe driver failed: {e}")))?;
        apply_actions(
            socket,
            polled.drain(..),
            &mut selected,
            &mut selected_at,
            &mut failed,
        );
    }

    if let Some(path) = selected {
        return Ok(path);
    }
    if failed {
        return Err(Error::Usage(
            "reach could not validate any direct candidate pair; no data relay is configured"
                .to_owned(),
        ));
    }
    Err(Error::Usage(format!(
        "timed out validating a direct reach path after {} ms; no data relay is configured",
        cfg.direct_timeout.as_millis()
    )))
}

fn apply_actions(
    socket: &UdpSocket,
    actions: impl Iterator<Item = PathDriverAction>,
    selected: &mut Option<ReachPath>,
    selected_at: &mut Option<Instant>,
    failed: &mut bool,
) {
    for action in actions {
        match action {
            PathDriverAction::SendProbe { remote, bytes, .. } => {
                // A probe send can fail immediately on one pair (for example
                // network-unreachable) while another pair remains viable. The
                // checklist's own retransmission/expiry decides the pair's fate.
                let _ = socket.send_to(&bytes, remote);
            }
            PathDriverAction::ProbeSuppressed { .. } => {}
            PathDriverAction::Selected { local, remote, .. } => {
                if selected.is_none() {
                    *selected = Some(ReachPath { local, remote });
                    *selected_at = Some(Instant::now());
                }
            }
            PathDriverAction::NoDirectPath => *failed = true,
            _ => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn empty_candidate_sets_fail_before_probing() {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let suite = vallum_protocol::Suite::PostLatticeDual;
        let mut rng = crate::entropy::OsRng;
        let key = [7u8; 32];
        let err = establish_path(
            &socket,
            &suite,
            &mut rng,
            &PunchConfig {
                path_key: &key,
                role: ReachRole::Joiner,
                local_candidates: &[],
                peer_candidates: &[],
                direct_timeout: Duration::from_millis(20),
            },
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("no compatible direct candidate pairs"));
    }
}
