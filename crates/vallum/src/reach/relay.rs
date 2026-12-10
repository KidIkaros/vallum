// SPDX-License-Identifier: Apache-2.0

//! Blind rendezvous mailbox (`VRM1`), built-in RFC 8489 STUN responder, and
//! Tier 4 opaque UDP datagram relay (`VRR1`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use vallum_protocol::reach::{
    decode_mailbox_request, decode_mailbox_response, decode_relay_request, decode_relay_response,
    encode_mailbox_request, encode_mailbox_response, encode_relay_request, encode_relay_response,
    MailboxRequest, MailboxResponse, RelayRequest, RelayResponse, MAX_MAILBOX_PACKET,
};

use crate::reach::stun::{encode_binding_response, parse_binding_request};
use crate::Error;

const MAX_SLOTS: usize = 256;
const MAX_RELAYS: usize = 128;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_MAX_PUT_PER_IP: usize = 60;
const RATE_MAX_GET_PER_IP: usize = 600;
const RELAY_IDLE_TTL: Duration = Duration::from_secs(300);

/// Configuration for [`run_relay_server`].
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Listening UDP socket for `VRM1` mailbox, STUN, and `VRR1` relay allocation requests.
    pub listen: SocketAddr,
    /// First port for allocated opaque UDP forwarders (use `0` for OS-ephemeral range).
    pub relay_port_start: u16,
    /// Last inclusive port for allocated opaque UDP forwarders (`0` for ephemeral).
    pub relay_port_end: u16,
    /// Expiration duration for unconsumed mailbox slots.
    pub slot_ttl: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 51822),
            relay_port_start: 52000,
            relay_port_end: 52099,
            slot_ttl: Duration::from_secs(300),
        }
    }
}

struct SlotEntry {
    created: Instant,
    stages: [Option<Vec<u8>>; 3],
}

#[derive(Default)]
struct ServerState {
    slots: HashMap<[u8; 32], SlotEntry>,
    put_rates: HashMap<IpAddr, Vec<Instant>>,
    get_rates: HashMap<IpAddr, Vec<Instant>>,
    relays: HashMap<[u8; 16], (u16, Instant)>,
    next_port_offset: u16,
}

/// Bind and run the blind rendezvous (TCP + UDP fallback) + STUN + opaque UDP relay server until `shutdown` is set.
pub fn run_relay_server(cfg: RelayConfig, shutdown: Arc<AtomicBool>) -> Result<(), Error> {
    let sock = UdpSocket::bind(cfg.listen).map_err(Error::Io)?;
    let local = sock.local_addr().map_err(Error::Io)?;
    let tcp = TcpListener::bind(local).map_err(Error::Io)?;
    run_relay_with_sockets(sock, tcp, cfg, shutdown)
}

/// Run the relay server on an already-bound UDP socket, binding matching TCP on the same address.
pub fn run_relay_on_socket(
    sock: UdpSocket,
    cfg: RelayConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), Error> {
    let local = sock.local_addr().map_err(Error::Io)?;
    let tcp = TcpListener::bind(local).map_err(Error::Io)?;
    run_relay_with_sockets(sock, tcp, cfg, shutdown)
}

/// Run the relay server on already-bound UDP and TCP sockets (used cleanly in tests too).
pub fn run_relay_with_sockets(
    sock: UdpSocket,
    tcp: TcpListener,
    cfg: RelayConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), Error> {
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(Error::Io)?;
    tcp.set_nonblocking(true).map_err(Error::Io)?;

    let state = Arc::new(Mutex::new(ServerState::default()));
    let cfg = Arc::new(cfg);

    let tcp_state = Arc::clone(&state);
    let tcp_cfg = Arc::clone(&cfg);
    let tcp_shutdown = Arc::clone(&shutdown);
    let tcp_handle = thread::spawn(move || run_tcp_mailbox(tcp, tcp_state, tcp_cfg, tcp_shutdown));

    let mut buf = vec![0u8; MAX_MAILBOX_PACKET];
    while !shutdown.load(Ordering::Relaxed) {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => continue,
        };
        let pkt = &buf[..n];

        if let Some(txid) = parse_binding_request(pkt) {
            let reply = encode_binding_response(&txid, src);
            let _ = sock.send_to(&reply, src);
            continue;
        }

        if let Ok(req) = decode_mailbox_request(pkt) {
            let resp = handle_mailbox(&state, &cfg, src.ip(), req);
            if let Ok(bytes) = encode_mailbox_response(&resp) {
                let _ = sock.send_to(&bytes, src);
            }
            continue;
        }

        if let Ok(RelayRequest::Alloc { token }) = decode_relay_request(pkt) {
            let resp = handle_relay_alloc(&state, &cfg, cfg.listen.ip(), token);
            let _ = sock.send_to(&encode_relay_response(&resp), src);
        }
    }

    let _ = tcp_handle.join();
    Ok(())
}

fn run_tcp_mailbox(
    tcp: TcpListener,
    state: Arc<Mutex<ServerState>>,
    cfg: Arc<RelayConfig>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        match tcp.accept() {
            Ok((stream, peer)) => {
                let st = Arc::clone(&state);
                let c = Arc::clone(&cfg);
                thread::spawn(move || handle_tcp_client(stream, peer.ip(), &st, &c));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn handle_tcp_client(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: &Mutex<ServerState>,
    cfg: &RelayConfig,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let Ok(req_bytes) = read_frame(&mut stream) else {
        return;
    };
    let resp = match decode_mailbox_request(&req_bytes) {
        Ok(req) => handle_mailbox(state, cfg, peer_ip, req),
        Err(_) => MailboxResponse::Error(4),
    };
    if let Ok(resp_bytes) = encode_mailbox_response(&resp) {
        let _ = write_frame(&mut stream, &resp_bytes);
    }
}

fn write_frame(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    if data.len() > MAX_MAILBOX_PACKET {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mailbox frame exceeds cap",
        ));
    }
    let len = u32::try_from(data.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame length overflow")
    })?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(data)?;
    stream.flush()
}

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_MAILBOX_PACKET {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid mailbox frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn admit_bucket(
    rates: &mut HashMap<IpAddr, Vec<Instant>>,
    ip: IpAddr,
    now: Instant,
    limit: usize,
) -> bool {
    if ip.is_loopback() {
        return true;
    }
    let hits = rates.entry(ip).or_default();
    hits.retain(|t| now.duration_since(*t) < RATE_WINDOW);
    if hits.len() >= limit {
        return false;
    }
    hits.push(now);
    true
}

fn handle_mailbox(
    state: &Mutex<ServerState>,
    cfg: &RelayConfig,
    ip: IpAddr,
    req: MailboxRequest,
) -> MailboxResponse {
    let now = Instant::now();
    let Ok(mut st) = state.lock() else {
        return MailboxResponse::Error(1);
    };
    st.slots
        .retain(|_, v| now.duration_since(v.created) < cfg.slot_ttl);

    let admitted = match &req {
        MailboxRequest::Get { .. } => admit_bucket(&mut st.get_rates, ip, now, RATE_MAX_GET_PER_IP),
        _ => admit_bucket(&mut st.put_rates, ip, now, RATE_MAX_PUT_PER_IP),
    };
    if !admitted {
        return MailboxResponse::RateLimited;
    }

    match req {
        MailboxRequest::Put {
            slot_id,
            stage,
            payload,
        } => {
            if !(1..=3).contains(&stage) {
                return MailboxResponse::Error(2);
            }
            if !st.slots.contains_key(&slot_id) && st.slots.len() >= MAX_SLOTS {
                return MailboxResponse::RateLimited;
            }
            let entry = st.slots.entry(slot_id).or_insert_with(|| SlotEntry {
                created: now,
                stages: [None, None, None],
            });
            let cell = &mut entry.stages[(stage - 1) as usize];
            match cell {
                None => {
                    *cell = Some(payload);
                    MailboxResponse::Ok
                }
                // Retransmission of the same message is an idempotent retry;
                // replacement is a mailbox race/takeover attempt and loses.
                Some(existing) if *existing == payload => MailboxResponse::Ok,
                Some(_) => MailboxResponse::Error(4),
            }
        }
        MailboxRequest::Get { slot_id, stage } => {
            if !(1..=3).contains(&stage) {
                return MailboxResponse::Error(2);
            }
            let Some(entry) = st.slots.get_mut(&slot_id) else {
                return MailboxResponse::NotFound;
            };
            let Some(data) = entry.stages[(stage - 1) as usize].clone() else {
                return MailboxResponse::NotFound;
            };
            if stage == 3 {
                // Burn completed 3-message mailbox slot once reply is fetched.
                st.slots.remove(&slot_id);
            }
            MailboxResponse::Payload(data)
        }
        _ => MailboxResponse::Error(3),
    }
}

fn handle_relay_alloc(
    state: &Mutex<ServerState>,
    cfg: &RelayConfig,
    bind_ip: IpAddr,
    token: [u8; 16],
) -> RelayResponse {
    let now = Instant::now();
    let Ok(mut st) = state.lock() else {
        return RelayResponse::Denied;
    };
    st.relays
        .retain(|_, (_, created)| now.duration_since(*created) < RELAY_IDLE_TTL);

    if let Some(&(port, _)) = st.relays.get(&token) {
        return RelayResponse::Allocated { port };
    }
    if st.relays.len() >= MAX_RELAYS {
        return RelayResponse::Denied;
    }

    let sock = bind_relay_socket(cfg, bind_ip, &mut st.next_port_offset);
    let Ok(fwd_sock) = sock else {
        return RelayResponse::Denied;
    };
    let Ok(local) = fwd_sock.local_addr() else {
        return RelayResponse::Denied;
    };
    let port = local.port();
    st.relays.insert(token, (port, now));

    thread::spawn(move || run_opaque_forwarder(fwd_sock));
    RelayResponse::Allocated { port }
}

fn bind_relay_socket(
    cfg: &RelayConfig,
    bind_ip: IpAddr,
    next_offset: &mut u16,
) -> std::io::Result<UdpSocket> {
    if cfg.relay_port_start == 0 || cfg.relay_port_end < cfg.relay_port_start {
        return UdpSocket::bind(SocketAddr::new(bind_ip, 0));
    }
    let span = cfg.relay_port_end - cfg.relay_port_start + 1;
    for step in 0..span {
        let port = cfg.relay_port_start + ((*next_offset).wrapping_add(step) % span);
        if let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, port)) {
            *next_offset = (*next_offset).wrapping_add(step + 1) % span;
            return Ok(sock);
        }
    }
    UdpSocket::bind(SocketAddr::new(bind_ip, 0))
}

fn run_opaque_forwarder(sock: UdpSocket) {
    const PEER_REBIND_GRACE: Duration = Duration::from_secs(10);

    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let now0 = Instant::now();
    let mut slots: [(Option<SocketAddr>, Instant); 2] = [(None, now0), (None, now0)];
    let mut last_active = now0;
    let mut buf = [0u8; 4096];

    while last_active.elapsed() < RELAY_IDLE_TTL {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        };
        let now = Instant::now();
        last_active = now;

        let idx = if slots[0].0 == Some(src) {
            0
        } else if slots[1].0 == Some(src) {
            1
        } else if slots[0].0.is_none() {
            0
        } else if slots[1].0.is_none() {
            1
        } else if now.duration_since(slots[0].1) >= PEER_REBIND_GRACE && slots[0].1 <= slots[1].1 {
            0
        } else if now.duration_since(slots[1].1) >= PEER_REBIND_GRACE {
            1
        } else {
            continue;
        };

        slots[idx] = (Some(src), now);
        if let Some(other) = slots[1 - idx].0 {
            let _ = sock.send_to(&buf[..n], other);
        }
    }
}

fn send_tcp_mailbox(server: SocketAddr, req_bytes: &[u8]) -> Result<MailboxResponse, Error> {
    let mut stream =
        TcpStream::connect_timeout(&server, Duration::from_secs(3)).map_err(Error::Io)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(Error::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(Error::Io)?;
    write_frame(&mut stream, req_bytes).map_err(Error::Io)?;
    let resp_bytes = read_frame(&mut stream).map_err(Error::Io)?;
    decode_mailbox_response(&resp_bytes).map_err(|e| Error::Usage(format!("mailbox decode: {e}")))
}

/// Store a mailbox stage payload on the blind rendezvous server over length-prefixed TCP.
pub fn mailbox_put(
    server: SocketAddr,
    slot_id: &[u8; 32],
    stage: u8,
    payload: Vec<u8>,
) -> Result<(), Error> {
    let pkt = encode_mailbox_request(&MailboxRequest::Put {
        slot_id: *slot_id,
        stage,
        payload,
    })
    .map_err(|e| Error::Usage(format!("mailbox encode: {e}")))?;

    for _ in 0..3 {
        if let Ok(resp) = send_tcp_mailbox(server, &pkt) {
            match resp {
                MailboxResponse::Ok => return Ok(()),
                MailboxResponse::RateLimited => {
                    return Err(Error::Usage("rendezvous rate-limited".to_owned()));
                }
                MailboxResponse::Error(c) => {
                    return Err(Error::Usage(format!(
                        "rendezvous rejected write (code {c})"
                    )));
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(Error::Usage(format!(
        "rendezvous server {server} did not acknowledge slot upload"
    )))
}

/// Poll `(slot_id, stage)` over TCP until bytes arrive or `timeout` elapses.
pub fn mailbox_get(
    server: SocketAddr,
    slot_id: &[u8; 32],
    stage: u8,
    timeout: Duration,
) -> Result<Vec<u8>, Error> {
    let pkt = encode_mailbox_request(&MailboxRequest::Get {
        slot_id: *slot_id,
        stage,
    })
    .map_err(|e| Error::Usage(format!("mailbox encode: {e}")))?;

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match send_tcp_mailbox(server, &pkt) {
            Ok(MailboxResponse::Payload(bytes)) => return Ok(bytes),
            Ok(MailboxResponse::RateLimited) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(Duration::from_secs(2)));
                continue;
            }
            _ => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        thread::sleep(remaining.min(Duration::from_millis(500)));
    }

    Err(Error::Usage(format!(
        "timed out waiting for peer message stage {stage}"
    )))
}

/// Request an opaque UDP forwarder port on `server` for `token`.
pub fn request_relay_port(server: SocketAddr, token: [u8; 16]) -> Result<SocketAddr, Error> {
    let req = encode_relay_request(&RelayRequest::Alloc { token });
    let sock = bind_client_for(server)?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 64];

    for _ in 0..3 {
        sock.send_to(&req, server).map_err(Error::Io)?;
        if let Ok((n, src)) = sock.recv_from(&mut buf) {
            if src == server {
                if let Ok(RelayResponse::Allocated { port }) = decode_relay_response(&buf[..n]) {
                    return Ok(SocketAddr::new(server.ip(), port));
                }
            }
        }
    }
    Err(Error::Usage(format!(
        "relay server {server} could not allocate opaque forwarder port"
    )))
}

fn bind_client_for(target: SocketAddr) -> Result<UdpSocket, Error> {
    let ip = if target.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::from([0u8; 16])
    };
    UdpSocket::bind((ip, 0)).map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_rate_budget_exceeds_put_cap_for_long_polling() {
        let state = Mutex::new(ServerState::default());
        let cfg = RelayConfig::default();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let slot_id = [7u8; 32];

        for _ in 0..RATE_MAX_PUT_PER_IP {
            let resp = handle_mailbox(
                &state,
                &cfg,
                ip,
                MailboxRequest::Put {
                    slot_id,
                    stage: 1,
                    payload: vec![1, 2, 3],
                },
            );
            assert!(matches!(resp, MailboxResponse::Ok));
        }
        let capped_put = handle_mailbox(
            &state,
            &cfg,
            ip,
            MailboxRequest::Put {
                slot_id,
                stage: 1,
                payload: vec![1, 2, 3],
            },
        );
        assert!(matches!(capped_put, MailboxResponse::RateLimited));

        // Polling stage 2 must still succeed well past RATE_MAX_PUT_PER_IP.
        for _ in 0..(RATE_MAX_PUT_PER_IP * 3) {
            let resp = handle_mailbox(&state, &cfg, ip, MailboxRequest::Get { slot_id, stage: 2 });
            assert!(matches!(resp, MailboxResponse::NotFound));
        }
    }

    #[test]
    fn mailbox_put_is_first_write_wins_with_idempotent_retry() {
        let state = Mutex::new(ServerState::default());
        let cfg = RelayConfig::default();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        let slot_id = [9u8; 32];
        let put = |payload: &[u8]| {
            handle_mailbox(
                &state,
                &cfg,
                ip,
                MailboxRequest::Put {
                    slot_id,
                    stage: 1,
                    payload: payload.to_vec(),
                },
            )
        };

        assert!(matches!(put(b"legitimate"), MailboxResponse::Ok));
        assert!(matches!(put(b"legitimate"), MailboxResponse::Ok));
        assert!(matches!(put(b"replacement"), MailboxResponse::Error(4)));
        assert!(matches!(
            handle_mailbox(&state, &cfg, ip, MailboxRequest::Get { slot_id, stage: 1 }),
            MailboxResponse::Payload(bytes) if bytes == b"legitimate"
        ));
    }
}
