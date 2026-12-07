// SPDX-License-Identifier: Apache-2.0

//! Simultaneous authenticated `VRP1` UDP hole-punching with opaque relay fallback.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use vallum_protocol::reach::{encode_punch_probe, verify_punch_probe};
use vallum_protocol::sans_io::crypto::{CryptoSuite, Randomness};

use crate::reach::relay::request_relay_port;
use crate::Error;

/// Resolved path after NAT traversal negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachPath {
    /// Direct peer-to-peer UDP socket address verified by `VRP1` probe.
    Direct(SocketAddr),
    /// Opaque UDP relay forwarder address allocated on `VRR1`.
    Relayed(SocketAddr),
}

/// Parameters controlling simultaneous `VRP1` hole-punching and relay fallback.
#[derive(Debug)]
pub struct PunchConfig<'a> {
    /// Authenticated key used to sign/verify `VRP1` UDP probes.
    pub punch_key: &'a [u8; 32],
    /// Ordered candidate endpoints advertised by the remote peer.
    pub peer_candidates: &'a [SocketAddr],
    /// Optional blind relay server address for Tier 4 fallback.
    pub relay_server: Option<SocketAddr>,
    /// 16-byte ephemeral allocation token for `VRR1`.
    pub relay_token: [u8; 16],
    /// Maximum wait for a direct `VRP1` probe before falling back to relay.
    pub direct_timeout: Duration,
}

/// Attempt simultaneous authenticated `VRP1` UDP hole-punching against all
/// `cfg.peer_candidates` on `socket`. Falls back to an opaque `VRR1` relay port
/// if no verified probe arrives before `cfg.direct_timeout`.
pub fn establish_path(
    socket: &UdpSocket,
    suite: &dyn CryptoSuite,
    rng: &mut dyn Randomness,
    cfg: &PunchConfig<'_>,
) -> Result<ReachPath, Error> {
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce);
    let probe = encode_punch_probe(suite, cfg.punch_key, &nonce);

    let prev = socket.read_timeout().ok().flatten();
    let _ = socket.set_read_timeout(Some(Duration::from_millis(80)));
    let deadline = Instant::now() + cfg.direct_timeout;
    let mut buf = [0u8; 512];

    while !cfg.peer_candidates.is_empty() && Instant::now() < deadline {
        for &cand in cfg.peer_candidates {
            let _ = socket.send_to(&probe, cand);
        }
        if let Ok((n, src)) = socket.recv_from(&mut buf) {
            if verify_punch_probe(suite, cfg.punch_key, &buf[..n]) {
                // Send two final confirmation probes so the peer also converges on Direct.
                for _ in 0..2 {
                    let _ = socket.send_to(&probe, src);
                }
                let _ = socket.set_read_timeout(prev);
                return Ok(ReachPath::Direct(src));
            }
        }
    }

    let _ = socket.set_read_timeout(prev);
    if let Some(relay) = cfg.relay_server {
        let relay_addr = request_relay_port(relay, cfg.relay_token)?;
        // Do not send from the temporary discovery socket: let the real tunnel endpoints claim slots.
        return Ok(ReachPath::Relayed(relay_addr));
    }

    Err(Error::Usage(
        "direct hole-punch timed out and no relay server is available".to_owned(),
    ))
}
