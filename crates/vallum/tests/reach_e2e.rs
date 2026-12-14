// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for Vallum Reach (VRC3 3-word pairing, Auto-Reach slots,
//! STUN, typed candidate exchange, `VRP2` direct-path validation, Tier 3 DNS
//! TXT, explicit direct-path failure, and ZTNA capability compilation).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use vallum::entropy::OsRng;
use vallum::keys;
use vallum::reach::direct::get_until;
use vallum::reach::dns::resolve_vallum_txt;
use vallum::reach::punch::{establish_path, PunchConfig, DIRECT_PATH_TIMEOUT};
use vallum::reach::rendezvous::{run_rendezvous_with_sockets, RendezvousClient, RendezvousConfig};
use vallum::reach::stun::query_mapped_addr;
use vallum::reach::MailboxClient;
use vallum_protocol::reach::{
    compile_allowed_ips, derive_auto_slot, derive_phrase_slot, epoch_window, format_dns_txt,
    generate_phrase, public_line_fingerprint, verify_public_line, JoinerPayload, OffererPayload,
    ReachCandidate, ReachCapability, ReachJoiner, ReachOfferer, ReachRole,
};
use vallum_protocol::{
    Channel, CryptoSuite, DeterministicAccept, DeterministicInit, HandshakeConfig, Initiator,
    Responder, Suite, SystemClock,
};

/// A non-loopback IPv4 address that can bind real test sockets.
///
/// VRC3 intentionally rejects loopback candidates: they are not routable
/// unicast reachability evidence. CI therefore uses the host interface selected
/// by the kernel. The UDP connect below chooses a source address without
/// sending any traffic.
fn test_ipv4() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match probe.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() => {
            Some(ip)
        }
        _ => None,
    }
}

fn start_test_rendezvous(ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let (sock, tcp, addr) = (0..16)
        .find_map(|_| {
            let udp = UdpSocket::bind((ip, 0)).ok()?;
            let addr = udp.local_addr().ok()?;
            let tcp = TcpListener::bind(addr).ok()?;
            Some((udp, tcp, addr))
        })
        .expect("bind matching UDP+TCP rendezvous port");
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    let cfg = RendezvousConfig {
        listen: addr,
        slot_ttl: Duration::from_secs(60),
    };
    let handle = thread::spawn(move || {
        let _ = run_rendezvous_with_sockets(sock, tcp, cfg, flag);
    });
    thread::sleep(Duration::from_millis(50));
    (addr, shutdown, handle)
}

#[test]
fn reach_three_word_pairing_validates_direct_vrp2_and_completes_0x0006_handshake() {
    let Some(host_ip) = test_ipv4() else {
        eprintln!("skipping: no usable non-loopback IPv4 interface");
        return;
    };
    let (rendezvous_addr, shutdown, rendezvous_handle) = start_test_rendezvous(host_ip);
    let suite = Suite::PostLatticeDual;
    let mut rng_a = OsRng;
    let mut rng_b = OsRng;

    let alice_sec = keys::new_secret(suite.suite_id(), true, [0x11; 32]);
    let bob_sec = keys::new_secret(suite.suite_id(), true, [0x22; 32]);
    let alice_id = keys::identity(&suite, &alice_sec).unwrap();
    let bob_id = keys::identity(&suite, &bob_sec).unwrap();
    let alice_line = keys::encode_public(suite.suite_id(), &alice_id.to_peer());
    let bob_line = keys::encode_public(suite.suite_id(), &bob_id.to_peer());

    let sock_a = UdpSocket::bind((host_ip, 0)).unwrap();
    let sock_b = UdpSocket::bind((host_ip, 0)).unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let cand_a = ReachCandidate::host(addr_a);
    let cand_b = ReachCandidate::host(addr_b);

    // The built-in RFC 8489 responder reports the exact non-loopback mapping.
    let mapped_a = query_mapped_addr(
        &sock_a,
        rendezvous_addr,
        &mut rng_a,
        Duration::from_millis(500),
    );
    let mapped_b = query_mapped_addr(
        &sock_b,
        rendezvous_addr,
        &mut rng_b,
        Duration::from_millis(500),
    );
    assert_eq!(mapped_a, Some(addr_a));
    assert_eq!(mapped_b, Some(addr_b));

    let phrase = generate_phrase(&mut rng_a);
    let win = epoch_window(1_733_600_000);
    let slot_a = derive_phrase_slot(&suite, &phrase, win).unwrap();
    let slot_b = derive_phrase_slot(&suite, &phrase, win).unwrap();

    let (offerer, m1) = ReachOfferer::start(&suite, &mut rng_a, &slot_a).unwrap();
    let rendezvous = RendezvousClient {
        server: rendezvous_addr,
    };
    rendezvous.put(&slot_a.slot_id, 1, m1).unwrap();

    let got_m1 = get_until(&rendezvous, &slot_b.slot_id, 1, Duration::from_secs(3))
        .unwrap()
        .expect("stage 1 arrives");
    let (joiner, m2) = ReachJoiner::accept_offer(
        &suite,
        &mut rng_b,
        &slot_b,
        &got_m1,
        &JoinerPayload {
            public_line: bob_line.clone(),
            candidates: vec![cand_b],
            requested_capability: ReachCapability::Exit,
            device_name: "laptop".into(),
        },
    )
    .unwrap();
    rendezvous.put(&slot_b.slot_id, 2, m2).unwrap();

    let got_m2 = get_until(&rendezvous, &slot_a.slot_id, 2, Duration::from_secs(3))
        .unwrap()
        .expect("stage 2 arrives");
    let (unconfirmed_a, m3) = offerer
        .accept_join(&suite, &mut rng_a, &got_m2, |_| {
            Ok(OffererPayload {
                public_line: alice_line.clone(),
                candidates: vec![cand_a],
                accepted_capability: ReachCapability::Exit,
                tunnel_cidr: "10.7.0.1/20".into(),
                peer_ip: "10.7.0.9".into(),
                suite_id: suite.suite_id(),
            })
        })
        .unwrap();
    rendezvous.put(&slot_a.slot_id, 3, m3).unwrap();

    let got_m3 = get_until(&rendezvous, &slot_b.slot_id, 3, Duration::from_secs(3))
        .unwrap()
        .expect("stage 3 arrives");
    let unconfirmed_b = joiner.finish(&suite, &got_m3).unwrap();
    assert_eq!(
        unconfirmed_a.confirmation().to_string(),
        unconfirmed_b.confirmation().to_string()
    );
    // The test has now compared the human-verifiable values explicitly; only
    // then may either side consume the outcome and release traversal material.
    let out_a = unconfirmed_a.confirm_match();
    let out_b = unconfirmed_b.confirm_match();

    let key_a = out_a.path_key;
    let local_a = vec![cand_a];
    let remote_a = out_a.peer_candidates.clone();
    let punch_a = thread::spawn(move || {
        let mut rng = OsRng;
        let suite = Suite::PostLatticeDual;
        establish_path(
            &sock_a,
            &suite,
            &mut rng,
            &PunchConfig {
                path_key: &key_a,
                role: ReachRole::Offerer,
                local_candidates: &local_a,
                peer_candidates: &remote_a,
                direct_timeout: DIRECT_PATH_TIMEOUT,
            },
        )
    });

    let key_b = out_b.path_key;
    let local_b = vec![cand_b];
    let remote_b = out_b.peer_candidates.clone();
    let confirmation_skew = Duration::from_secs(5);
    thread::sleep(confirmation_skew);

    let path_b = establish_path(
        &sock_b,
        &suite,
        &mut rng_b,
        &PunchConfig {
            path_key: &key_b,
            role: ReachRole::Joiner,
            local_candidates: &local_b,
            peer_candidates: &remote_b,
            direct_timeout: DIRECT_PATH_TIMEOUT,
        },
    )
    .unwrap();
    let path_a = punch_a.join().unwrap().unwrap();

    assert_eq!(path_a.local, addr_a);
    assert_eq!(path_a.remote, addr_b);
    assert_eq!(path_b.local, addr_b);
    assert_eq!(path_b.remote, addr_a);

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
    let _ = rendezvous_handle.join();
}

#[test]
fn reach_without_compatible_candidates_fails_instead_of_relaying() {
    let suite = Suite::PostLatticeDual;
    let mut rng = OsRng;
    let Some(host_ip) = test_ipv4() else {
        eprintln!("skipping: no usable non-loopback IPv4 interface");
        return;
    };
    let socket = UdpSocket::bind((host_ip, 0)).unwrap();
    let key = [0x44u8; 32];
    let error = establish_path(
        &socket,
        &suite,
        &mut rng,
        &PunchConfig {
            path_key: &key,
            role: ReachRole::Joiner,
            local_candidates: &[],
            peer_candidates: &[],
            direct_timeout: Duration::from_millis(100),
        },
    )
    .unwrap_err();
    let text = error.to_string();
    assert!(text.contains("no compatible direct candidate pairs"));
    assert!(!text.contains("relay allocated"));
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
        compile_allowed_ips(&ReachCapability::Exit, true, "10.7.0.2").unwrap(),
        vec!["10.7.0.2/32".to_owned()]
    );
    assert_eq!(
        compile_allowed_ips(
            &ReachCapability::ServicePort {
                subnet: "10.7.0.1/32".into(),
                ports: vec![2222]
            },
            false,
            "10.7.0.2"
        )
        .unwrap(),
        vec!["10.7.0.1/32".to_owned()]
    );
    assert!(compile_allowed_ips(
        &ReachCapability::ServicePort {
            subnet: "not-a-cidr".into(),
            ports: vec![2222]
        },
        false,
        "10.7.0.2"
    )
    .is_err());
}
