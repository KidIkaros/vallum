// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for Vallum Reach (3-word pairing, Auto-Reach, STUN,
//! simultaneous UDP hole-punching, Tier 3 DNS TXT, Tier 4 opaque UDP relay,
//! and ZTNA capability compilation).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use vallum::entropy::OsRng;
use vallum::keys;
use vallum::reach::dns::resolve_vallum_txt;
use vallum::reach::punch::{establish_path, PunchConfig, ReachPath};
use vallum::reach::relay::{mailbox_get, mailbox_put, run_relay_with_sockets, RelayConfig};
use vallum::reach::stun::query_mapped_addr;
use vallum_protocol::reach::{
    compile_allowed_ips, derive_auto_slot, derive_phrase_slot, epoch_window, format_dns_txt,
    generate_phrase, public_line_fingerprint, verify_public_line, JoinerPayload, OffererPayload,
    ReachCapability, ReachJoiner, ReachOfferer,
};
use vallum_protocol::{
    Channel, CryptoSuite, DeterministicAccept, DeterministicInit, HandshakeConfig, Initiator,
    Responder, Suite, SystemClock,
};

fn start_loopback_relay() -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let (sock, tcp, addr) = (0..16)
        .find_map(|_| {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
            let addr = udp.local_addr().ok()?;
            let tcp = TcpListener::bind(addr).ok()?;
            Some((udp, tcp, addr))
        })
        .expect("bind matching loopback UDP+TCP relay port");
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    let cfg = RelayConfig {
        listen: addr,
        relay_port_start: 0,
        relay_port_end: 0,
        slot_ttl: Duration::from_secs(60),
    };
    let handle = thread::spawn(move || {
        let _ = run_relay_with_sockets(sock, tcp, cfg, flag);
    });
    thread::sleep(Duration::from_millis(50));
    (addr, shutdown, handle)
}

#[test]
fn reach_three_word_pairing_punches_direct_and_completes_0x0006_handshake() {
    let (relay_addr, shutdown, relay_handle) = start_loopback_relay();
    let suite = Suite::PostLatticeDual;
    let mut rng_a = OsRng;
    let mut rng_b = OsRng;

    let alice_sec = keys::new_secret(suite.suite_id(), true, [0x11; 32]);
    let bob_sec = keys::new_secret(suite.suite_id(), true, [0x22; 32]);
    let alice_id = keys::identity(&suite, &alice_sec).unwrap();
    let bob_id = keys::identity(&suite, &bob_sec).unwrap();
    let alice_line = keys::encode_public(suite.suite_id(), &alice_id.to_peer());
    let bob_line = keys::encode_public(suite.suite_id(), &bob_id.to_peer());

    let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sock_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    // Verify built-in RFC 8489 STUN responder on relay returns exact loopback address.
    let mapped_a = query_mapped_addr(&sock_a, relay_addr, &mut rng_a, Duration::from_millis(500));
    let mapped_b = query_mapped_addr(&sock_b, relay_addr, &mut rng_b, Duration::from_millis(500));
    assert_eq!(mapped_a, Some(addr_a));
    assert_eq!(mapped_b, Some(addr_b));

    let phrase = generate_phrase(&mut rng_a);
    let win = epoch_window(1_733_600_000);
    let slot_a = derive_phrase_slot(&suite, &phrase, win).unwrap();
    let slot_b = derive_phrase_slot(&suite, &phrase, win).unwrap();

    let (offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot_a).unwrap();
    mailbox_put(relay_addr, &slot_a.slot_id, 1, m1).unwrap();

    let got_m1 = mailbox_get(relay_addr, &slot_b.slot_id, 1, Duration::from_secs(3)).unwrap();
    let (joiner, m2) = ReachJoiner::accept_offer(
        &suite,
        &mut rng_b,
        &slot_b,
        &got_m1,
        &JoinerPayload {
            public_line: bob_line.clone(),
            candidates: vec![addr_b],
            requested_capability: ReachCapability::Exit,
            device_name: "laptop".into(),
        },
    )
    .unwrap();
    mailbox_put(relay_addr, &slot_b.slot_id, 2, m2).unwrap();

    let got_m2 = mailbox_get(relay_addr, &slot_a.slot_id, 2, Duration::from_secs(3)).unwrap();
    let (out_a, m3) = offerer
        .accept_join(&suite, &mut rng_a, &got_m2, |_| {
            Ok(OffererPayload {
                public_line: alice_line.clone(),
                candidates: vec![addr_a],
                accepted_capability: ReachCapability::Exit,
                tunnel_cidr: "10.7.0.1/20".into(),
                peer_ip: "10.7.0.9".into(),
                suite_id: suite.suite_id(),
                relay_hint: Some(relay_addr),
            })
        })
        .unwrap();
    mailbox_put(relay_addr, &slot_a.slot_id, 3, m3).unwrap();

    let got_m3 = mailbox_get(relay_addr, &slot_b.slot_id, 3, Duration::from_secs(3)).unwrap();
    let out_b = joiner.finish(&suite, &got_m3).unwrap();
    assert_eq!(out_a.confirmation, out_b.confirmation);

    // Run simultaneous authenticated VRP1 hole punch in parallel threads.
    let pk_a = out_a.punch_key;
    let tok_a = out_a.relay_token;
    let cands_a = out_a.peer_candidates.clone();
    let t_a = thread::spawn(move || {
        let mut r = OsRng;
        establish_path(
            &sock_a,
            &Suite::PostLatticeDual,
            &mut r,
            &PunchConfig {
                punch_key: &pk_a,
                peer_candidates: &cands_a,
                relay_server: Some(relay_addr),
                relay_token: tok_a,
                direct_timeout: Duration::from_secs(2),
            },
        )
        .unwrap()
    });

    let path_b = establish_path(
        &sock_b,
        &suite,
        &mut rng_b,
        &PunchConfig {
            punch_key: &out_b.punch_key,
            peer_candidates: &out_b.peer_candidates,
            relay_server: Some(relay_addr),
            relay_token: out_b.relay_token,
            direct_timeout: Duration::from_secs(2),
        },
    )
    .unwrap();
    let path_a = t_a.join().unwrap();

    assert_eq!(path_a, ReachPath::Direct(addr_b));
    assert_eq!(path_b, ReachPath::Direct(addr_a));

    // Prove exchanged public lines complete a full Suite 0x0006 Vallum channel handshake.
    let (_b_suite, peer_bob) = keys::decode_public(&out_a.peer_public_line).unwrap();
    let (_a_suite, peer_alice) = keys::decode_public(&out_b.peer_public_line).unwrap();
    let wall = SystemClock::try_wall_now().unwrap();
    let (init, hs1) = Initiator::start_deterministic(
        HandshakeConfig::new(suite, &bob_id, &peer_alice),
        DeterministicInit::new(NonZeroU32::new(1).unwrap(), wall, [0xA1; 32]),
    )
    .unwrap();
    let (resp, hs2) = Responder::accept_deterministic(
        HandshakeConfig::new(suite, &alice_id, &peer_bob),
        &hs1,
        DeterministicAccept::new(NonZeroU32::new(2).unwrap(), [0xB2; 32]),
    )
    .unwrap();
    let (mut chan_b, hs3) = init.finish(&hs2).unwrap();
    let mut chan_a: Channel = resp.finish(&hs3).unwrap();
    let sealed = chan_b.seal(b"vallum-reach-ok").unwrap();
    assert_eq!(chan_a.open(&sealed).unwrap(), b"vallum-reach-ok");

    shutdown.store(true, Ordering::Relaxed);
    let _ = relay_handle.join();
}

#[test]
fn reach_opaque_udp_relay_forwards_datagrams_when_direct_fails() {
    let (relay_addr, shutdown, relay_handle) = start_loopback_relay();
    let suite = Suite::PostLatticeDual;
    let mut rng = OsRng;

    let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sock_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let punch_key = [0x44u8; 32];
    let token = [0x99u8; 16];

    // No peer candidates -> direct cannot succeed -> must fall back cleanly to VRR1 relay port.
    let path_a = establish_path(
        &sock_a,
        &suite,
        &mut rng,
        &PunchConfig {
            punch_key: &punch_key,
            peer_candidates: &[],
            relay_server: Some(relay_addr),
            relay_token: token,
            direct_timeout: Duration::from_millis(100),
        },
    )
    .unwrap();
    let path_b = establish_path(
        &sock_b,
        &suite,
        &mut rng,
        &PunchConfig {
            punch_key: &punch_key,
            peer_candidates: &[],
            relay_server: Some(relay_addr),
            relay_token: token,
            direct_timeout: Duration::from_millis(100),
        },
    )
    .unwrap();

    let (ReachPath::Relayed(r_a), ReachPath::Relayed(r_b)) = (path_a, path_b) else {
        panic!("expected Relayed paths, got {path_a:?} and {path_b:?}");
    };
    assert_eq!(r_a, r_b);

    // Simulate real tunnel daemons (separate sockets from temporary discovery sockets) exchanging frames.
    let tunnel_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tunnel_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    tunnel_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    tunnel_b
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    tunnel_b.send_to(b"peer-b-init", r_b).unwrap();
    tunnel_a.send_to(b"opaque-sealed-packet", r_a).unwrap();
    let mut buf = [0u8; 128];
    let (n, src) = tunnel_b.recv_from(&mut buf).unwrap();
    assert_eq!(src, r_b);
    assert_eq!(&buf[..n], b"opaque-sealed-packet");
    tunnel_b.send_to(b"peer-b-reply", r_b).unwrap();
    let (n2, src2) = tunnel_a.recv_from(&mut buf).unwrap();
    assert_eq!(src2, r_a);
    assert_eq!(&buf[..n2], b"peer-b-reply");

    shutdown.store(true, Ordering::Relaxed);
    let _ = relay_handle.join();
}

#[test]
fn reach_auto_slot_and_tier3_dns_and_ztna_roles() {
    let suite = Suite::PostLatticeDual;
    let sec = keys::new_secret(suite.suite_id(), true, [0x77; 32]);
    let id = keys::identity(&suite, &sec).unwrap();
    let pub_line = keys::encode_public(suite.suite_id(), &id.to_peer());
    let fp = public_line_fingerprint(&suite, &pub_line);
    let txt_value = format_dns_txt(&fp, "198.51.100.4:51820");

    // Mock loopback RFC 1035 DNS TXT responder.
    let dns_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    let txt_clone = txt_value.clone();
    let dns_thread = thread::spawn(move || {
        let mut req = [0u8; 512];
        let (n, src) = dns_sock.recv_from(&mut req).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&req[..2]); // TXID
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // response, noerror
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        resp.extend_from_slice(&0u32.to_be_bytes()); // NSCOUNT + ARCOUNT = 0
        resp.extend_from_slice(&req[12..n]); // echo question
        resp.extend_from_slice(&[0xC0, 0x0C]); // name pointer to question
        resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let tb = txt_clone.as_bytes();
        resp.extend_from_slice(&((1 + tb.len()) as u16).to_be_bytes());
        resp.push(tb.len() as u8);
        resp.extend_from_slice(tb);
        dns_sock.send_to(&resp, src).unwrap();
    });

    let mut rec = resolve_vallum_txt("vpn.example.com", Some(dns_addr)).unwrap();
    dns_thread.join().unwrap();
    assert_eq!(rec.endpoint, "198.51.100.4:51820");
    verify_public_line(&suite, &pub_line, &rec).unwrap();
    rec.fingerprint[0] ^= 0x80;
    assert!(verify_public_line(&suite, &pub_line, &rec).is_err());

    // Auto-Reach rotating vault slot determinism + ZTNA policy compilation.
    let win = epoch_window(1_733_600_000);
    let slot_server = derive_auto_slot(&suite, &[0xAB; 32], win).unwrap();
    let slot_laptop = derive_auto_slot(&suite, &[0xAB; 32], win).unwrap();
    assert_eq!(slot_server, slot_laptop);

    assert_eq!(
        compile_allowed_ips(&ReachCapability::Exit, true, "10.7.0.2"),
        vec!["10.7.0.2/32"]
    );
    assert_eq!(
        compile_allowed_ips(
            &ReachCapability::ServicePort {
                subnet: "10.7.0.1/32".into(),
                ports: vec![2222]
            },
            false,
            "10.7.0.2"
        ),
        vec!["10.7.0.1/32"]
    );
}
