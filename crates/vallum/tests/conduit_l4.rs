// SPDX-License-Identifier: Apache-2.0

//! Integration tests for Vallum's rootless Layer-4 stream & SOCKS5 conduit (`ADR-0042`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use vallum::conduit::{
    ConduitCarrierKind, ConduitClientConfig, ConduitServerConfig, RunningConduitClient,
    RunningConduitServer,
};
use vallum_protocol::sans_io::core::identity::StaticIdentity;
use vallum_protocol::sans_io::crypto_sdk::SUITE_POST_LATTICE;
use vallum_protocol::Suite;

fn spawn_echo_server() -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let addr = listener.local_addr().expect("echo local_addr");
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    workers.push(thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (addr, stop, handle)
}

#[test]
fn l4_port_forward_suite_0004_over_tls_multiplexed_and_large_payload() {
    let suite = Suite::PostLattice;
    let server_id = Arc::new(StaticIdentity::generate(&suite, &[0x11u8; 32]).unwrap());
    let client_id = Arc::new(StaticIdentity::generate(&suite, &[0x22u8; 32]).unwrap());

    let (echo_addr, echo_stop, echo_handle) = spawn_echo_server();

    let server = RunningConduitServer::start(ConduitServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        suite_id: SUITE_POST_LATTICE,
        identity: Arc::clone(&server_id),
        allowed_peer: client_id.to_peer(),
        allowed_targets: vec![echo_addr.to_string()],
        carrier: ConduitCarrierKind::Tls,
        sni: "localhost".to_owned(),
    })
    .expect("start L4 TLS conduit server");

    let client = RunningConduitClient::connect(ConduitClientConfig {
        endpoint: server.local_addr(),
        suite_id: SUITE_POST_LATTICE,
        identity: client_id,
        server_peer: server_id.to_peer(),
        carrier: ConduitCarrierKind::Tls,
        sni: "localhost".to_owned(),
        port_forward: Some(("127.0.0.1:0".parse().unwrap(), echo_addr.to_string())),
        socks5_listen: None,
    })
    .expect("connect L4 TLS conduit client");

    let fwd_addr = client.forward_addr().expect("forward addr present");

    // Two concurrent TCP connections carrying > 28 KB payloads (multi-chunk inside AEAD).
    let mut workers = Vec::new();
    for tag in [0xA5u8, 0x5Au8] {
        workers.push(thread::spawn(move || {
            let mut conn = TcpStream::connect(fwd_addr).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            conn.set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();

            let payload: Vec<u8> = (0..28_500).map(|i| tag ^ (i as u8)).collect();
            conn.write_all(&payload).unwrap();
            conn.flush().unwrap();

            let mut echoed = vec![0u8; payload.len()];
            conn.read_exact(&mut echoed).unwrap();
            assert_eq!(echoed, payload);
            let _ = conn.shutdown(Shutdown::Both);
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    client.shutdown();
    server.shutdown();
    echo_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(echo_addr);
    let _ = echo_handle.join();
}

#[test]
fn l4_socks5_suite_0004_over_tcp_and_allowlist_refusal() {
    let suite = Suite::PostLattice;
    let server_id = Arc::new(StaticIdentity::generate(&suite, &[0x31u8; 32]).unwrap());
    let client_id = Arc::new(StaticIdentity::generate(&suite, &[0x42u8; 32]).unwrap());

    let (echo_addr, echo_stop, echo_handle) = spawn_echo_server();

    let server = RunningConduitServer::start(ConduitServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        suite_id: SUITE_POST_LATTICE,
        identity: Arc::clone(&server_id),
        allowed_peer: client_id.to_peer(),
        allowed_targets: vec![echo_addr.to_string()],
        carrier: ConduitCarrierKind::Tcp,
        sni: "localhost".to_owned(),
    })
    .expect("start L4 TCP conduit server");

    let client = RunningConduitClient::connect(ConduitClientConfig {
        endpoint: server.local_addr(),
        suite_id: SUITE_POST_LATTICE,
        identity: client_id,
        server_peer: server_id.to_peer(),
        carrier: ConduitCarrierKind::Tcp,
        sni: "localhost".to_owned(),
        port_forward: None,
        socks5_listen: Some("127.0.0.1:0".parse().unwrap()),
    })
    .expect("connect L4 TCP conduit client");

    let socks_addr = client.socks5_addr().expect("socks5 addr present");

    // 1. Authorized SOCKS5 CONNECT -> succeeds and echoes cleanly.
    let mut s = TcpStream::connect(socks_addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method_resp = [0u8; 2];
    s.read_exact(&mut method_resp).unwrap();
    assert_eq!(method_resp, [0x05, 0x00]);

    let std::net::IpAddr::V4(v4) = echo_addr.ip() else {
        panic!("expected ipv4 loopback");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s.write_all(&req).unwrap();

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00, "authorized SOCKS5 target must succeed");

    let msg = b"hello via rootless PQ L4 SOCKS5!";
    s.write_all(msg).unwrap();
    let mut back = vec![0u8; msg.len()];
    s.read_exact(&mut back).unwrap();
    assert_eq!(back, msg);

    // 2. Disallowed SOCKS5 CONNECT target -> server allowlist refuses cleanly!
    let mut bad = TcpStream::connect(socks_addr).unwrap();
    bad.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    bad.write_all(&[0x05, 0x01, 0x00]).unwrap();
    bad.read_exact(&mut method_resp).unwrap();
    let bad_req = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x01]; // 127.0.0.1:1
    bad.write_all(&bad_req).unwrap();
    let mut bad_rep = [0u8; 10];
    bad.read_exact(&mut bad_rep).unwrap();
    assert_eq!(bad_rep[0], 0x05);
    assert_ne!(bad_rep[1], 0x00, "disallowed target must be refused");

    client.shutdown();
    server.shutdown();
    echo_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(echo_addr);
    let _ = echo_handle.join();
}

#[test]
fn l4_rejects_mismatched_peer_key() {
    let suite = Suite::PostLattice;
    let server_id = Arc::new(StaticIdentity::generate(&suite, &[0x51u8; 32]).unwrap());
    let client_id = Arc::new(StaticIdentity::generate(&suite, &[0x62u8; 32]).unwrap());
    let wrong_peer = StaticIdentity::generate(&suite, &[0x99u8; 32])
        .unwrap()
        .to_peer();

    let server = RunningConduitServer::start(ConduitServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        suite_id: SUITE_POST_LATTICE,
        identity: server_id,
        allowed_peer: client_id.to_peer(),
        allowed_targets: vec!["127.0.0.1:9".to_owned()],
        carrier: ConduitCarrierKind::Tcp,
        sni: "localhost".to_owned(),
    })
    .unwrap();

    let err = RunningConduitClient::connect(ConduitClientConfig {
        endpoint: server.local_addr(),
        suite_id: SUITE_POST_LATTICE,
        identity: client_id,
        server_peer: wrong_peer,
        carrier: ConduitCarrierKind::Tcp,
        sni: "localhost".to_owned(),
        port_forward: None,
        socks5_listen: Some("127.0.0.1:0".parse().unwrap()),
    });
    assert!(err.is_err(), "mismatched peer key must fail handshake");
    server.shutdown();
}
