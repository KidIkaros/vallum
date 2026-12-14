// SPDX-License-Identifier: Apache-2.0

//! The board service runtime: a TCP listener on the server's overlay
//! address, reachable only through the tunnel.
//!
//! Threads, not async: a personal tailnet is single-digit peers polling on
//! seconds-long intervals, and the naming service's lesson applies — the
//! simplest correct machinery is the machinery that ships. One thread per
//! connection, connections bounded, every shared access through one mutex.
//!
//! Reload semantics mirror the naming service: membership is re-read when
//! the config file changes, descriptors carry over by fingerprint, and a
//! config that fails mid-edit keeps the last good membership. Board state
//! (serial + blobs) persists across restarts so serial monotonicity — the
//! client's rollback signal — survives a reboot.

use crate::error::Error;
use crate::mesh::board::Board;
use crate::mesh::proto;
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The board's port inside the tunnel. Arbitrary — the tunnel provides
/// reachability and authentication; this number is only a rendezvous. It is
/// fixed rather than configured because one less configuration surface is
/// one less way to drift.
pub const BOARD_PORT: u16 = 51821;

/// At most this many simultaneous connections. Peers poll every few
/// seconds and hold connections briefly; this bound exists for the hostile
/// or broken client that opens without reading.
const MAX_CONNECTIONS: usize = 64;

/// A connection that says nothing for this long is hung up on. Slowloris
/// inside a tunnel is still slowloris.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve the board for the interface whose config is at `config_path`.
/// Runs forever or until a fatal error; intended for `vallum-mesh@<iface>`.
pub fn serve(config_path: &Path) -> Result<(), Error> {
    serve_with(config_path, Duration::from_secs(3), None)
}

/// The testable body, mirroring the naming service: `poll` is the reload
/// check cadence, and `bound_port` reports the actual bound port.
pub fn serve_with(
    config_path: &Path,
    poll: Duration,
    mut bound_port: Option<&mut u16>,
) -> Result<(), Error> {
    let config = load_config(config_path)?;
    let state_path = state_path_for(config_path);
    let board = Board::load(&state_path, &config).unwrap_or_else(|_| Board::from_config(&config));
    let board = Arc::new(Mutex::new(board));

    let bind_ip = overlay_address(&config)?;
    let listener = bind_overlay(bind_ip, BOARD_PORT)?;
    listener
        .set_nonblocking(true)
        .map_err(|e| Error::Usage(format!("mesh: cannot set listener nonblocking: {e}")))?;
    if let Some(out) = &mut bound_port {
        **out = listener
            .local_addr()
            .map_err(|e| Error::Usage(format!("mesh: listener address unreadable: {e}")))?
            .port();
    }
    let peer_count = board
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .peer_set()
        .entries
        .len();
    eprintln!(
        "vallum mesh: board on {bind_ip}:{BOARD_PORT} ({peer_count} enrolled peer(s), serial {})",
        board
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .serial()
    );

    let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut mtime = config_mtime(config_path);
    loop {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                if live.load(std::sync::atomic::Ordering::Relaxed) >= MAX_CONNECTIONS {
                    eprintln!("vallum mesh: connection cap reached — dropping {peer_addr}");
                    drop(stream);
                    continue;
                }
                let board = Arc::clone(&board);
                let live = Arc::clone(&live);
                let state_path = state_path.clone();
                live.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::thread::spawn(move || {
                    handle_connection(stream, peer_addr.ip(), board, &state_path);
                    live.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(poll);
            }
            Err(e) => return Err(Error::Usage(format!("mesh: accept error: {e}"))),
        }

        let now = config_mtime(config_path);
        if now != mtime {
            if let Ok(fresh) = vallum_config::Config::load(config_path) {
                let mut board = board
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                merge_membership(&mut board, &fresh);
                mtime = now;
                eprintln!(
                    "vallum mesh: reloaded — {} enrolled peer(s)",
                    board.peer_set().entries.len()
                );
            }
            // A mid-edit config that fails to load keeps the last good
            // membership — slightly stale truth beats an empty board.
        }
    }
}

/// Re-read membership into a live board, preserving descriptor state for
/// peers whose fingerprint survives the reload. Peers absent from the new
/// config drop out entirely — removal is removal.
fn merge_membership(board: &mut Board, fresh: &vallum_config::Config) {
    let mut merged = Board::from_config(fresh);
    merged.set_serial(board.serial());
    for entry in board.peer_set().entries {
        if let Some(blob) = entry.descriptor {
            merged.inherit_descriptor(&entry.public_line, blob);
        }
    }
    *board = merged;
}

/// One connection: a loop of frames, each answered exactly once. The
/// connection dies silently on any protocol violation — a board inside the
/// tunnel owes strangers nothing, not even an error frame, though enrolled
/// peers making honest mistakes get REFUSED with a reason.
fn handle_connection(
    mut stream: TcpStream,
    source: IpAddr,
    board: Arc<Mutex<Board>>,
    state_path: &Path,
) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    loop {
        let frame = match proto::read_frame(&mut stream) {
            Ok(Some(frame)) => frame,
            Ok(None) => return, // clean shutdown
            Err(_) => return,   // corruption or timeout — silent hangup
        };
        let (msg_type, payload) = frame;
        let response = match proto::decode_message(msg_type, &payload) {
            Ok(proto::Message::Publish(blob)) => {
                let mut board = board
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match board.publish(&blob, source) {
                    Ok(serial) => {
                        let _ = board.save(state_path);
                        proto::encode_publish_ok(serial)
                    }
                    Err(refusal) => proto::encode_refused(&refusal.to_string()),
                }
            }
            Ok(proto::Message::Poll) => {
                let set = board
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .peer_set();
                proto::encode_peer_set(&set)
            }
            Ok(_) => proto::encode_refused("message out of role — this is the board"),
            Err(_) => return, // malformed protocol — silent hangup
        };
        let Ok(response) = response else {
            return;
        };
        if proto::write_frame(&mut stream, &response).is_err() {
            return;
        }
    }
}

fn load_config(config_path: &Path) -> Result<vallum_config::Config, Error> {
    vallum_config::Config::load(config_path)
        .map_err(|e| Error::Usage(format!("mesh: cannot load {}: {e}", config_path.display())))
}

/// The board state lives beside the interface config, named for it.
fn state_path_for(config_path: &Path) -> PathBuf {
    let stem = config_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vallum0.toml".to_owned());
    config_path.with_file_name(format!("{stem}.mesh-board"))
}

fn config_mtime(config_path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(config_path)
        .and_then(|m| m.modified())
        .ok()
}

/// The address the board binds: the host part of `[interface] address`,
/// same as the naming service — overlay-only is the security property.
fn overlay_address(config: &vallum_config::Config) -> Result<Ipv4Addr, Error> {
    let addr = config.interface.address.as_deref().unwrap_or("");
    let host = addr.split('/').next().unwrap_or("");
    host.parse::<Ipv4Addr>().map_err(|_| {
        Error::Usage(format!(
            "mesh: [interface] address `{addr}` is not an IPv4 host/prefix the board can bind"
        ))
    })
}

/// Bind TCP on the overlay address, retrying while the tunnel interface
/// may still be coming up — the same ordering tolerance the naming service
/// learned first. A taken port is fatal immediately: silent contention is
/// how split-brain services happen.
fn bind_overlay(ip: Ipv4Addr, port: u16) -> Result<TcpListener, Error> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match TcpListener::bind((ip, port)) {
            Ok(listener) => return Ok(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                if Instant::now() > deadline {
                    return Err(Error::Usage(format!(
                        "mesh: overlay address {ip} never came up within two minutes"
                    )));
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            Err(e) => return Err(Error::Usage(format!("mesh: cannot bind {ip}:{port} — {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::mesh::board::Board;
    use crate::mesh::descriptor::{Candidate, Descriptor, KIND_LAN};
    use std::io::Write;
    use vallum_protocol::sans_io::core::identity::StaticIdentity;
    use vallum_protocol::sans_io::crypto::CryptoSuite;

    fn config_with_peer(line: &str) -> vallum_config::Config {
        let text = format!(
            "[interface]\nname = \"vallum0\"\naddress = \"127.0.0.1/8\"\nlisten = \"0.0.0.0:51820\"\nprivate_key = \"server.key\"\n\n[[peer]]\nname = \"p\"\npublic_key = \"{line}\"\nallowed_ips = [\"10.7.0.4/32\"]\n"
        );
        toml::from_str(&text).unwrap()
    }

    fn publisher(seed: u8) -> (vallum_protocol::Suite, StaticIdentity, String) {
        let suite = vallum_protocol::Suite::TriHybrid;
        let identity = StaticIdentity::generate_with_signing(&suite, &[seed; 32]).unwrap();
        let line = identity.to_peer().to_public_line(suite.suite_id());
        (suite, identity, line)
    }

    fn blob_for(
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

    /// Run one connection against a live board over a real TCP socket pair.
    /// The connection's source address is the loopback peer, so publishes
    /// arrive from 127.0.0.1 — the test peers must own that overlay.
    fn with_board(
        config: &vallum_config::Config,
        act: impl FnOnce(&mut TcpStream),
    ) -> Arc<Mutex<Board>> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let board = Arc::new(Mutex::new(Board::from_config(config)));
        let server_board = Arc::clone(&board);
        let state = std::env::temp_dir().join(format!("mesh-serve-test-{}", std::process::id()));
        let thread_state = state.clone();
        std::thread::spawn(move || {
            if let Ok((stream, addr)) = listener.accept() {
                handle_connection(stream, addr.ip(), server_board, &thread_state);
            }
        });
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        act(&mut client);
        drop(client);
        std::thread::sleep(Duration::from_millis(50));
        std::fs::remove_file(&state).ok();
        board
    }

    fn exchange(client: &mut TcpStream, frame: &[u8]) -> proto::Message {
        client.write_all(frame).unwrap();
        client.flush().unwrap();
        let (msg_type, payload) = proto::read_frame(client).unwrap().unwrap();
        proto::decode_message(msg_type, &payload).unwrap()
    }

    #[test]
    fn publish_from_an_unowned_overlay_is_refused_over_the_wire() {
        let (suite, identity, line) = publisher(9);
        let config = config_with_peer(&line);
        let blob = blob_for(&suite, &identity, &line, 1);
        let board = with_board(&config, |client| {
            let reply = exchange(client, &proto::encode_publish(&blob).unwrap());
            match reply {
                proto::Message::Refused(reason) => {
                    assert!(
                        reason.contains("overlay address"),
                        "the refusal names the gate: {reason}"
                    );
                }
                other => panic!("expected refusal, got {other:?}"),
            }
        });
        assert!(board.lock().unwrap().peer_set().entries[0]
            .descriptor
            .is_none());
    }

    #[test]
    fn poll_returns_the_membership_and_serial_over_the_wire() {
        let (_, _, line) = publisher(9);
        let config = config_with_peer(&line);
        let board = with_board(&config, |client| {
            let reply = exchange(client, &proto::encode_poll().unwrap());
            match reply {
                proto::Message::PeerSet(set) => {
                    assert_eq!(set.entries.len(), 1);
                    assert_eq!(set.entries[0].public_line, line);
                    assert_eq!(
                        set.entries[0].overlays,
                        vec!["10.7.0.4".parse::<IpAddr>().unwrap()]
                    );
                }
                other => panic!("expected peer set, got {other:?}"),
            }
        });
        assert_eq!(board.lock().unwrap().serial(), 0);
    }

    #[test]
    fn a_valid_publish_round_trips_and_poll_returns_the_blob_verbatim() {
        let (suite, identity, line) = publisher(9);
        // The peer owns the loopback overlay so the connection source
        // matches — the cryptokey binding, emulated honestly.
        let text = format!(
            "[interface]\nname = \"vallum0\"\naddress = \"127.0.0.1/8\"\nlisten = \"0.0.0.0:51820\"\nprivate_key = \"server.key\"\n\n[[peer]]\nname = \"p\"\npublic_key = \"{line}\"\nallowed_ips = [\"127.0.0.1/32\"]\n"
        );
        let config: vallum_config::Config = toml::from_str(&text).unwrap();
        let blob = blob_for(&suite, &identity, &line, 1);
        let blob_copy = blob.clone();
        let board = with_board(&config, |client| {
            let reply = exchange(client, &proto::encode_publish(&blob_copy).unwrap());
            match reply {
                proto::Message::PublishOk(serial) => assert_eq!(serial, 1),
                other => panic!("expected publish-ok, got {other:?}"),
            }
            let reply = exchange(client, &proto::encode_poll().unwrap());
            match reply {
                proto::Message::PeerSet(set) => {
                    assert_eq!(
                        set.entries[0].descriptor.as_deref(),
                        Some(blob_copy.as_slice()),
                        "the board republication is byte-identical to what was published"
                    );
                    assert_eq!(set.board_serial, 1);
                }
                other => panic!("expected peer set, got {other:?}"),
            }
        });
        assert_eq!(board.lock().unwrap().serial(), 1);
    }

    #[test]
    fn malformed_frames_hang_up_silently() {
        let (_, _, line) = publisher(9);
        let config = config_with_peer(&line);
        with_board(&config, |client| {
            // Unknown message type: decode fails, connection dies.
            client
                .write_all(&proto::encode_frame(0x77, &[]).unwrap())
                .unwrap();
            client.flush().unwrap();
            let mut buf = [0u8; 8];
            use std::io::Read;
            client
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            match client.read(&mut buf) {
                Ok(0) | Err(_) => {} // hung up — correct
                Ok(n) => panic!("expected silent hangup, read {n} bytes"),
            }
        });
    }
}
