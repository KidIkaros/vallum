// SPDX-License-Identifier: Apache-2.0

//! The per-carrier wire-overhead model, tested against real wire sizes.
//!
//! `Carrier::wire_overhead` is the arithmetic the outer-budget derivation
//! subtracts beside the IP/UDP header. A wrong number is not a style issue: too
//! small and the tunnel builds datagrams the path drops, too large and every
//! inner MTU is smaller than the path could carry. These tests measure what the
//! carriers actually put on the wire and hold the model to it.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use vallum::config::{Carrier, Config, ResolveConfig};
use vallum::keys;
use vallum::net::DatagramSocket;
use vallum::tls_quic::QuicTransport;
use vallum_protocol::Suite;

const SUITE: u16 = 0x0003;
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "vallum-overhead-{tag}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn suite() -> Suite {
    Suite::TriHybrid
}

/// Resolve a minimal two-host config with `carrier` at `outer_mtu`, and return
/// `(outer_budget, inner mtu)`.
fn derive(carrier: &str, outer_mtu: u16) -> (usize, u16) {
    let dir = TempDir::new(carrier);
    let secret = keys::new_secret(SUITE, false, [0xC1; 32]);
    let key_path = dir.path.join("a.key");
    keys::save_secret(&key_path, &secret).expect("write key file");
    let peer_secret = keys::new_secret(SUITE, false, [0xC2; 32]);
    let peer_identity = keys::identity(&suite(), &peer_secret).expect("peer identity");
    let peer_public = keys::encode_public(SUITE, &peer_identity.to_peer());
    let text = format!(
        "[interface]\nname = \"vallum0\"\nprivate_key = \"{}\"\n\
         address = \"10.7.0.1/24\"\nlisten = \"203.0.113.9:51820\"\n\
         carrier = \"{carrier}\"\nouter_mtu = {outer_mtu}\n\
         \n[log]\nlevel = \"info\"\n\n[[peer]]\nname = \"peer\"\n\
         public_key = \"{peer_public}\"\nallowed_ips = [\"10.7.0.2/32\"]\n",
        key_path.display()
    );
    let path = dir.path.join("a.toml");
    fs::write(&path, text).expect("write config");
    let config = Config::load(&path).expect("the config parses");
    let resolved = config
        .resolve_with(&path, &suite(), false)
        .expect("a carrier config at this outer_mtu resolves");
    (resolved.outer_budget, resolved.mtu)
}

// ── the model against real wire sizes ────────────────────────────────

#[test]
fn ss_wire_overhead_matches_the_model() {
    let suite = suite();
    let key = vallum_protocol::carrier::ss::derive_ss_key(&suite, Some("overhead-test"));
    let nonce = [7u8; vallum_protocol::carrier::ss::SS_NONCE_LEN];
    for payload_len in [64usize, 512, 1200] {
        let payload = vec![0xABu8; payload_len];
        let wire = vallum_protocol::carrier::ss::seal_ss_packet(&suite, &key, &nonce, &payload)
            .expect("seal ss");
        assert_eq!(
            wire.len(),
            payload_len + Carrier::Ss.wire_overhead(),
            "an ss datagram is the payload plus the modelled overhead"
        );
    }
    // The model and the codec must never drift apart: the constant lives in
    // vallum-tunnel, the model in vallum-config, and neither names the other.
    assert_eq!(
        Carrier::Ss.wire_overhead(),
        vallum_protocol::carrier::ss::SS_OVERHEAD,
        "the modelled ss overhead is the codec's SS_OVERHEAD"
    );
}

#[test]
fn stream_frame_overhead_matches_the_model() {
    for payload_len in [64usize, 512, 1200] {
        let payload = vec![0xCDu8; payload_len];
        let wire = vallum_protocol::carrier::stream::frame(&payload).expect("frame");
        assert_eq!(
            wire.len(),
            payload_len + Carrier::Tcp.wire_overhead(),
            "a framed packet is the payload plus the modelled tcp overhead"
        );
    }
    assert_eq!(
        Carrier::Tcp.wire_overhead(),
        vallum_protocol::carrier::stream::FRAME_LEN_SIZE,
        "the modelled tcp overhead is the frame prefix length"
    );
    assert_eq!(
        Carrier::Tls.wire_overhead(),
        vallum_protocol::carrier::stream::FRAME_LEN_SIZE,
        "tls carries the same frames inside its records"
    );
}

#[test]
fn lwo_is_zero_overhead_on_the_wire() {
    assert_eq!(Carrier::Lwo.wire_overhead(), 0);
    assert_eq!(Carrier::Udp.wire_overhead(), 0);
    // The mask rewrites header bytes in place; the wire length is the
    // packet's own, which is what "zero-overhead" means.
    let mut packet = vec![0x42u8; 512];
    packet[0] = 1; // a vallum message type, so the mask applies
    let before = packet.len();
    assert!(vallum_protocol::carrier::lwo::mask_in_place(&mut packet));
    assert_eq!(
        packet.len(),
        before,
        "lwo masks in place; it does not append"
    );
}

#[test]
fn auto_accounts_for_the_worst_of_its_raced_set() {
    // The race must hold the budget for whichever path it locks: the model is
    // the maximum overhead over the carriers auto can pick.
    let worst = Carrier::Auto.wire_overhead();
    assert!(worst >= Carrier::Lwo.wire_overhead());
    assert!(worst >= Carrier::Tcp.wire_overhead());
}

// ── quic, measured on a real loopback wire ───────────────────────────

/// A two-way UDP relay that records the payload sizes flowing client→server.
/// QUIC encrypts end-to-end, so the only way to know what the carrier costs
/// is to stand on the wire and look.
struct SizeRecorder {
    sizes: Arc<Mutex<Vec<usize>>>,
    stop: Arc<AtomicU64>,
}

fn spawn_recording_proxy(server: SocketAddr) -> (SocketAddr, SizeRecorder) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind proxy");
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("timeout");
    let proxy_addr = socket.local_addr().expect("proxy addr");
    let sizes = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicU64::new(0));
    let recorder = SizeRecorder {
        sizes: Arc::clone(&sizes),
        stop: Arc::clone(&stop),
    };
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut client: Option<SocketAddr> = None;
        while stop.load(Ordering::Relaxed) == 0 {
            let Ok((n, source)) = socket.recv_from(&mut buf) else {
                continue;
            };
            if source == server {
                if let Some(client) = client {
                    let _ = socket.send_to(&buf[..n], client);
                }
            } else {
                // Anything not from the server is the client end of the relay.
                client = Some(source);
                if let Ok(mut sizes) = sizes.lock() {
                    sizes.push(n);
                }
                let _ = socket.send_to(&buf[..n], server);
            }
        }
    });
    (proxy_addr, recorder)
}

fn recv_until(
    sock: &dyn DatagramSocket,
    deadline: Instant,
) -> std::io::Result<(Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => return Ok((buf[..n].to_vec(), src)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

#[test]
fn quic_wire_overhead_is_measured_not_guessed() {
    let server = QuicTransport::bind_with_options(
        "127.0.0.1:0".parse().expect("addr"),
        0,
        Some("cdn.example.com"),
    )
    .expect("bind quic server");
    let client = QuicTransport::bind_with_options(
        "127.0.0.1:0".parse().expect("addr"),
        0,
        Some("cdn.example.com"),
    )
    .expect("bind quic client");
    let server_addr = server.local_addr().expect("server addr");
    let (proxy_addr, recorder) = spawn_recording_proxy(server_addr);

    // Establish first, so handshake-sized datagrams are done before the
    // measurement: the client thinks the server lives at the proxy.
    let knock = b"vallum-quic-overhead-knock";
    client.send_to(knock, proxy_addr).expect("knock");
    let (_, client_addr) =
        recv_until(&server, Instant::now() + Duration::from_secs(5)).expect("server recv knock");
    server.send_to(knock, client_addr).expect("pong");
    let _ = recv_until(&client, Instant::now() + Duration::from_secs(5)).expect("client recv pong");

    // Now measure. The structural floor — short header, DATAGRAM frame header,
    // AEAD tag — is invariant for a given connection, but any sample can also
    // carry bundled control traffic: quinn-proto rides pending ACK frames in
    // outgoing data packets rather than always sending them standalone, and
    // the handshake's completion stragglers discharge into the first datagrams
    // after it. That noise only ever *adds* bytes, so the minimum across
    // enough samples is the noise-free floor — provided some samples escape
    // it. Cadence is what makes escaping possible: at a fast pace the control
    // traffic cannot ride every packet (empirically every second datagram at
    // 20 ms escapes), while at a slow pace every sample carries noise. The
    // original 120 ms pacing with five samples is exactly what made this test
    // flaky: whether any sample escaped noise was a race the slow CI machine
    // sometimes lost, and the failure looked like the model being wrong.
    let payload_len = 1000usize;
    let payload = vec![0x5Au8; payload_len];
    {
        let Ok(mut sizes) = recorder.sizes.lock() else {
            panic!("sizes poisoned");
        };
        sizes.clear();
    }
    for _ in 0..16 {
        client.send_to(&payload, proxy_addr).expect("measured send");
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(400));
    recorder.stop.store(1, Ordering::Relaxed);

    let sizes = recorder.sizes.lock().expect("sizes").clone();
    // The purest sample: the smallest datagram at or above the payload size —
    // the payload with no control noise around it. The measurement is only
    // evidence if the floor was actually reached more than once: a lone
    // minimum could be noise coincidence, so demand corroboration.
    let floor_size = sizes
        .iter()
        .copied()
        .filter(|n| *n >= payload_len)
        .min()
        .unwrap_or_else(|| panic!("no payload-sized datagrams recorded; saw {sizes:?}"));
    let floor_samples = sizes.iter().filter(|n| **n == floor_size).count();
    assert!(
        floor_samples >= 3,
        "the measurement never repeatedly escaped control noise: floor {floor_size} hit \
         {floor_samples} time(s) in {sizes:?} — the samples are noise, not evidence"
    );
    let measured = floor_size - payload_len;
    assert!(
        measured >= 16,
        "a QUIC datagram carries at least its AEAD tag; measured {measured} (sizes {sizes:?})"
    );
    assert!(
        measured <= Carrier::Quic.wire_overhead(),
        "measured quic overhead {measured} exceeds the modelled {} bytes (sizes {sizes:?}): \
         the model must be conservative or the budget overpromises",
        Carrier::Quic.wire_overhead()
    );
}

// ── the derivation subtracts what the carrier costs ──────────────────

#[test]
fn ss_derives_a_smaller_budget_than_udp_at_the_same_outer_mtu() {
    let (udp_budget, _) = derive("udp", 1500);
    let (ss_budget, _) = derive("ss", 1500);
    assert_eq!(udp_budget - ss_budget, Carrier::Ss.wire_overhead());
    // Sanity against the known udp arithmetic: 1500 - 48 - 0 = 1452 budget,
    // then the inner MTU is the budget less the data-plane overhead.
    assert_eq!(udp_budget, 1452);
    // The inner MTU comparison has to happen below the DEFAULT_MTU cap: at
    // 1500 udp's derivation is already capped, which absorbs part of the
    // carrier cost. At 1400 neither carrier caps and the difference is exact.
    let (udp_budget_low, udp_mtu) = derive("udp", 1400);
    let (ss_budget_low, ss_mtu) = derive("ss", 1400);
    assert!(udp_budget_low - vallum::tun::DATA_OVERHEAD < usize::from(vallum::tun::DEFAULT_MTU));
    assert_eq!(udp_mtu - ss_mtu, Carrier::Ss.wire_overhead() as u16);
    let _ = ss_budget_low;
}

#[test]
fn tcp_and_quic_derive_their_own_budgets() {
    let (udp_budget, _) = derive("udp", 1500);
    let (tcp_budget, _) = derive("tcp", 1500);
    assert_eq!(udp_budget - tcp_budget, 2);

    // QUIC has two regimes. On a wide path the transport's 1200-byte
    // bootstrap ceiling binds: the budget is the 1152-byte cap no matter
    // what the arithmetic would allow, because a datagram above it is
    // refused, not fragmented. Below the ceiling the per-packet overhead
    // arithmetic governs like every other carrier.
    let (quic_wide, _) = derive("quic", 1500);
    assert_eq!(
        quic_wide,
        Carrier::Quic.budget_cap().expect("quic has a cap"),
        "on a 1500 path the quic budget is the bootstrap cap, not the arithmetic"
    );
    // 1200 - 48 - 32 = 1120 < 1152: arithmetic governs at this width.
    let (udp_narrow, _) = derive("udp", 1200);
    let (quic_narrow, _) = derive("quic", 1200);
    assert_eq!(
        udp_narrow - quic_narrow,
        Carrier::Quic.wire_overhead(),
        "below the ceiling the quic budget is the overhead arithmetic"
    );
}

#[test]
fn the_minimum_outer_mtu_floor_rises_with_the_carrier() {
    // A path too narrow for the carrier's expansion is refused at load, not
    // discovered as a blackhole: ss needs 56 bytes more headroom than udp.
    let dir = TempDir::new("floor");
    let secret = keys::new_secret(SUITE, false, [0xC3; 32]);
    let key_path = dir.path.join("a.key");
    keys::save_secret(&key_path, &secret).expect("write key file");
    let peer_secret = keys::new_secret(SUITE, false, [0xC4; 32]);
    let peer_identity = keys::identity(&suite(), &peer_secret).expect("peer identity");
    let peer_public = keys::encode_public(SUITE, &peer_identity.to_peer());
    // The udp floor is MIN_MTU (576) + DATA_OVERHEAD (58) + 48 = 682; ss's
    // floor is 56 bytes higher at 738. 700 fits udp but not ss; 760 fits both.
    for (carrier, width, should_pass) in [
        ("udp", 700u16, true),
        ("ss", 700u16, false),
        ("ss", 760u16, true),
    ] {
        let text = format!(
            "[interface]\nname = \"vallum0\"\nprivate_key = \"{}\"\n\
             address = \"10.7.0.1/24\"\nlisten = \"203.0.113.9:51820\"\n\
             carrier = \"{carrier}\"\nouter_mtu = {width}\n\
             \n[log]\nlevel = \"info\"\n\n[[peer]]\nname = \"peer\"\n\
             public_key = \"{peer_public}\"\nallowed_ips = [\"10.7.0.2/32\"]\n",
            key_path.display()
        );
        let path = dir.path.join(format!("{carrier}-{width}.toml"));
        fs::write(&path, text).expect("write config");
        let result = Config::load(&path)
            .map_err(vallum::Error::from)
            .and_then(|config| config.resolve_with(&path, &suite(), false));
        assert_eq!(
            result.is_ok(),
            should_pass,
            "carrier {carrier} at outer_mtu {width}: expected pass={should_pass}, got {:?}",
            result.map(|r| (r.outer_budget, r.mtu))
        );
    }
}
