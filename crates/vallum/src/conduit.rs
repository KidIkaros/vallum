// SPDX-License-Identifier: Apache-2.0

//! Rootless Layer-4 stream & SOCKS5 conduit (`ADR-0042`).
//!
//! Reuses `vallum-core`'s 3-message hybrid-PQ handshake and committing AEAD data
//! plane (`Sender` / `Receiver`) over an outer TCP or TLS 1.3 stream carrier
//! (`vallum_protocol::carrier::stream`) without opening `/dev/net/tun` or requiring root /
//! `CAP_NET_ADMIN`.
//!
//! Because outbound connections at the server are dialed via native OS TCP
//! sockets (`TcpStream::connect_timeout`), destination hosts observe the OS's
//! native `1500`-byte NIC `MSS = 1460` (`JA4T`-clean).

use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver as MpscReceiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::{ClientConnection, ServerConnection};
use vallum_protocol::carrier::stream::{frame, FrameReader};
use vallum_protocol::sans_io::core::data::{establish, Receiver, Sender};
use vallum_protocol::sans_io::core::handshake::{
    initiator_hello, initiator_process_resp, responder_process_conf, responder_process_init,
};
use vallum_protocol::sans_io::core::identity::{PeerIdentity, StaticIdentity};
use vallum_protocol::sans_io::core::Role;
use vallum_protocol::sans_io::crypto::CryptoSuite;
use vallum_protocol::Suite;

use crate::clock::{SystemClock, TimeSource};
use crate::tls_quic::{build_tls_configs, server_name_for};
use crate::Error;

/// Maximum plaintext stream bytes carried per multiplexed `OP_DATA` frame.
/// Sized comfortably beneath `MAX_DATA_MESSAGE` (16 KiB) and `MAX_FRAME` (32 KiB).
pub const MAX_CONDUIT_CHUNK: usize = 12 * 1024;
/// Maximum concurrent multiplexed local streams per L4 conduit connection.
pub const MAX_STREAMS_PER_CONDUIT: usize = 128;

const OP_OPEN: u8 = 0x01;
const OP_OPEN_OK: u8 = 0x02;
const OP_OPEN_ERR: u8 = 0x03;
const OP_DATA: u8 = 0x04;
const OP_CLOSE: u8 = 0x05;
const OP_KEEPALIVE: u8 = 0x06;

const HEADER_BYTES: usize = 5;
const TLS_CONDUIT_ALPN: &[&[u8]] = &[b"h2", b"http/1.1", b"vallum"];
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TARGET_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Outer stream carrier for `vallum forward`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConduitCarrierKind {
    /// Raw TCP with 2-byte length-prefixed framing (`vallum_protocol::carrier::stream`).
    Tcp,
    /// Outer TLS 1.3 tunnel via `rustls` wrapping the length-prefixed stream.
    Tls,
}

impl ConduitCarrierKind {
    /// Parse `--carrier <tcp|tls>`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "tls" => Ok(Self::Tls),
            other => Err(Error::Usage(format!(
                "unsupported L4 conduit carrier `{other}` (expected `tcp` or `tls`)"
            ))),
        }
    }

    /// Canonical lowercase name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }
}

/// Configuration for [`RunningConduitServer`] (`vallum forward serve`).
#[derive(Debug, Clone)]
pub struct ConduitServerConfig {
    /// Local address to bind (e.g. `0.0.0.0:8443` or `127.0.0.1:0`).
    pub listen: SocketAddr,
    /// Cryptographic suite ID (`0x0001`–`0x0004`, `0x0006`, or `0x0007`).
    pub suite_id: u16,
    /// Responder's static PQ-hybrid identity.
    pub identity: Arc<StaticIdentity>,
    /// Authorized initiator peer public identity.
    pub allowed_peer: PeerIdentity,
    /// Explicit exit target allowlist (`host:port` exact or `SocketAddr` match; fail-closed).
    pub allowed_targets: Vec<String>,
    /// Outer stream carrier (`Tcp` or `Tls`).
    pub carrier: ConduitCarrierKind,
    /// Outer TLS SNI / self-signed certificate SAN.
    pub sni: String,
}

/// Configuration for [`RunningConduitClient`] (`vallum forward connect`).
#[derive(Debug, Clone)]
pub struct ConduitClientConfig {
    /// Remote `vallum forward serve` endpoint.
    pub endpoint: SocketAddr,
    /// Cryptographic suite ID (`0x0001`–`0x0004`, `0x0006`, or `0x0007`).
    pub suite_id: u16,
    /// Initiator's static PQ-hybrid identity.
    pub identity: Arc<StaticIdentity>,
    /// Responder's pinned public identity.
    pub server_peer: PeerIdentity,
    /// Outer stream carrier (`Tcp` or `Tls`).
    pub carrier: ConduitCarrierKind,
    /// Outer TLS SNI string.
    pub sni: String,
    /// Optional local TCP port-forward `(local_bind_addr, remote_target_host_port)`.
    pub port_forward: Option<(SocketAddr, String)>,
    /// Optional local RFC 1928 SOCKS5 listener address.
    pub socks5_listen: Option<SocketAddr>,
}

fn encode_msg(op: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
    out.push(op);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_msg(bytes: &[u8]) -> Option<(u8, u32, &[u8])> {
    if bytes.len() < HEADER_BYTES {
        return None;
    }
    let op = bytes[0];
    let stream_id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    Some((op, stream_id, &bytes[HEADER_BYTES..]))
}

fn random_seed() -> Result<[u8; 32], Error> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| Error::Io(io::Error::other(format!("OS CSPRNG failed: {e}"))))?;
    Ok(seed)
}

fn random_u32() -> Result<u32, Error> {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b)
        .map_err(|e| Error::Io(io::Error::other(format!("OS CSPRNG failed: {e}"))))?;
    Ok(u32::from_le_bytes(b))
}

fn suite_from_id(suite_id: u16) -> Result<Arc<dyn CryptoSuite>, Error> {
    let suite = Suite::from_id(suite_id)
        .map_err(|e| Error::Suite(format!("suite 0x{suite_id:04x}: {e}")))?;
    Ok(Arc::new(suite))
}

// ── Outer Stream Carrier (TCP / TLS 1.3) ─────────────────────────────────

enum TlsRole {
    Server(Box<ServerConnection>),
    Client(Box<ClientConnection>),
}

impl TlsRole {
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Server(c) => c.is_handshaking(),
            Self::Client(c) => c.is_handshaking(),
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            Self::Server(c) => c.wants_write(),
            Self::Client(c) => c.wants_write(),
        }
    }

    fn wants_read(&self) -> bool {
        match self {
            Self::Server(c) => c.wants_read(),
            Self::Client(c) => c.wants_read(),
        }
    }

    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        match self {
            Self::Server(c) => c.read_tls(rd),
            Self::Client(c) => c.read_tls(rd),
        }
    }

    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        match self {
            Self::Server(c) => c.write_tls(wr),
            Self::Client(c) => c.write_tls(wr),
        }
    }

    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error> {
        match self {
            Self::Server(c) => c.process_new_packets(),
            Self::Client(c) => c.process_new_packets(),
        }
    }

    fn reader(&mut self) -> rustls::Reader<'_> {
        match self {
            Self::Server(c) => c.reader(),
            Self::Client(c) => c.reader(),
        }
    }

    fn writer(&mut self) -> rustls::Writer<'_> {
        match self {
            Self::Server(c) => c.writer(),
            Self::Client(c) => c.writer(),
        }
    }
}

enum InnerConn {
    Tcp {
        pending_write: Vec<u8>,
    },
    Tls {
        conn: TlsRole,
        pending_plain: Vec<u8>,
    },
}

impl InnerConn {
    fn tls_handshake_blocking(&mut self, tcp: &mut TcpStream) -> io::Result<()> {
        let Self::Tls { conn, .. } = self else {
            return Ok(());
        };
        while conn.is_handshaking() {
            while conn.wants_write() {
                conn.write_tls(tcp)?;
            }
            tcp.flush()?;
            if !conn.is_handshaking() {
                break;
            }
            let n = conn.read_tls(tcp)?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "EOF during outer TLS handshake",
                ));
            }
            conn.process_new_packets()
                .map_err(|e| io::Error::other(format!("outer TLS handshake failed: {e}")))?;
        }
        while conn.wants_write() {
            conn.write_tls(tcp)?;
        }
        tcp.flush()
    }

    fn flush_blocking(&mut self, tcp: &mut TcpStream) -> io::Result<()> {
        match self {
            Self::Tcp { pending_write } => {
                if !pending_write.is_empty() {
                    tcp.write_all(pending_write)?;
                    pending_write.clear();
                }
                tcp.flush()
            }
            Self::Tls {
                conn,
                pending_plain,
            } => {
                while !pending_plain.is_empty() {
                    let n = conn.writer().write(pending_plain)?;
                    if n > 0 {
                        pending_plain.drain(..n);
                    }
                    while conn.wants_write() {
                        conn.write_tls(tcp)?;
                    }
                }
                while conn.wants_write() {
                    conn.write_tls(tcp)?;
                }
                tcp.flush()
            }
        }
    }

    fn write_plain_blocking(&mut self, tcp: &mut TcpStream, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp { .. } => {
                tcp.write_all(data)?;
                tcp.flush()
            }
            Self::Tls { pending_plain, .. } => {
                pending_plain.extend_from_slice(data);
                self.flush_blocking(tcp)
            }
        }
    }

    fn read_plain_chunk_blocking(
        &mut self,
        tcp: &mut TcpStream,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        match self {
            Self::Tcp { .. } => tcp.read(buf),
            Self::Tls { conn, .. } => loop {
                match conn.reader().read(buf) {
                    Ok(n) if n > 0 => return Ok(n),
                    Ok(_) => return Ok(0),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                while conn.wants_write() {
                    conn.write_tls(tcp)?;
                }
                let n = conn.read_tls(tcp)?;
                if n == 0 {
                    return Ok(0);
                }
                conn.process_new_packets()
                    .map_err(|e| io::Error::other(format!("tls read: {e}")))?;
            },
        }
    }

    fn queue_plain_nb(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp { pending_write } => pending_write.extend_from_slice(data),
            Self::Tls { pending_plain, .. } => pending_plain.extend_from_slice(data),
        }
        Ok(())
    }

    fn flush_nb(&mut self, tcp: &mut TcpStream) -> io::Result<()> {
        match self {
            Self::Tcp { pending_write } => {
                while !pending_write.is_empty() {
                    match tcp.write(pending_write) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                ErrorKind::WriteZero,
                                "peer closed write socket",
                            ));
                        }
                        Ok(n) => {
                            pending_write.drain(..n);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
            Self::Tls {
                conn,
                pending_plain,
            } => loop {
                while !pending_plain.is_empty() {
                    match conn.writer().write(pending_plain) {
                        Ok(0) => break,
                        Ok(n) => {
                            pending_plain.drain(..n);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                let mut wrote_tls = false;
                while conn.wants_write() {
                    match conn.write_tls(tcp) {
                        Ok(0) => break,
                        Ok(_) => wrote_tls = true,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                if pending_plain.is_empty() || !wrote_tls {
                    return Ok(());
                }
            },
        }
    }

    fn pump_read_nb(&mut self, tcp: &mut TcpStream, reader: &mut FrameReader) -> io::Result<bool> {
        let mut scratch = [0u8; 8192];
        match self {
            Self::Tcp { .. } => loop {
                match tcp.read(&mut scratch) {
                    Ok(0) => return Ok(true),
                    Ok(n) => reader.push(&scratch[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            },
            Self::Tls { conn, .. } => {
                let mut eof = false;
                loop {
                    let mut drained = false;
                    loop {
                        match conn.reader().read(&mut scratch) {
                            Ok(0) => {
                                eof = true;
                                break;
                            }
                            Ok(n) => {
                                drained = true;
                                reader.push(&scratch[..n]);
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    if eof || !conn.wants_read() {
                        if !drained {
                            break;
                        }
                        continue;
                    }
                    match conn.read_tls(tcp) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(_) => {
                            conn.process_new_packets()
                                .map_err(|e| io::Error::other(format!("tls read: {e}")))?;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(eof)
            }
        }
    }
}

struct ConduitCarrier {
    tcp: TcpStream,
    conn: InnerConn,
    reader: FrameReader,
}

impl ConduitCarrier {
    fn accept(mut tcp: TcpStream, kind: ConduitCarrierKind, sni: &str) -> io::Result<Self> {
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

        let mut conn = match kind {
            ConduitCarrierKind::Tcp => InnerConn::Tcp {
                pending_write: Vec::new(),
            },
            ConduitCarrierKind::Tls => {
                let (srv_cfg, _) = build_tls_configs(sni, TLS_CONDUIT_ALPN)?;
                let tls = ServerConnection::new(srv_cfg)
                    .map_err(|e| io::Error::other(format!("rustls ServerConnection: {e}")))?;
                InnerConn::Tls {
                    conn: TlsRole::Server(Box::new(tls)),
                    pending_plain: Vec::new(),
                }
            }
        };
        conn.tls_handshake_blocking(&mut tcp)?;
        Ok(Self {
            tcp,
            conn,
            reader: FrameReader::new(),
        })
    }

    fn connect(endpoint: SocketAddr, kind: ConduitCarrierKind, sni: &str) -> io::Result<Self> {
        let mut tcp = TcpStream::connect_timeout(&endpoint, HANDSHAKE_TIMEOUT)?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

        let mut conn = match kind {
            ConduitCarrierKind::Tcp => InnerConn::Tcp {
                pending_write: Vec::new(),
            },
            ConduitCarrierKind::Tls => {
                let (_, cli_cfg) = build_tls_configs(sni, TLS_CONDUIT_ALPN)?;
                let server_name = server_name_for(sni)?;
                let tls = ClientConnection::new(cli_cfg, server_name)
                    .map_err(|e| io::Error::other(format!("rustls ClientConnection: {e}")))?;
                InnerConn::Tls {
                    conn: TlsRole::Client(Box::new(tls)),
                    pending_plain: Vec::new(),
                }
            }
        };
        conn.tls_handshake_blocking(&mut tcp)?;
        Ok(Self {
            tcp,
            conn,
            reader: FrameReader::new(),
        })
    }

    fn send_blocking(&mut self, pkt: &[u8]) -> io::Result<()> {
        let framed = frame(pkt).map_err(|e| io::Error::other(format!("frame encode: {e}")))?;
        self.conn.write_plain_blocking(&mut self.tcp, &framed)
    }

    fn recv_blocking(&mut self) -> io::Result<Vec<u8>> {
        let mut scratch = [0u8; 8192];
        loop {
            if let Some(pkt) = self
                .reader
                .next_frame()
                .map_err(|e| io::Error::other(format!("frame decode: {e}")))?
            {
                return Ok(pkt);
            }
            let n = self
                .conn
                .read_plain_chunk_blocking(&mut self.tcp, &mut scratch)?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "EOF before complete handshake frame",
                ));
            }
            self.reader.push(&scratch[..n]);
        }
    }

    fn into_nonblocking(self) -> io::Result<Self> {
        self.tcp.set_nonblocking(true)?;
        Ok(self)
    }

    fn send_packet_nb(&mut self, pkt: &[u8]) -> io::Result<()> {
        let framed = frame(pkt).map_err(|e| io::Error::other(format!("frame encode: {e}")))?;
        self.conn.queue_plain_nb(&framed)?;
        self.conn.flush_nb(&mut self.tcp)
    }

    fn flush_nb(&mut self) -> io::Result<()> {
        self.conn.flush_nb(&mut self.tcp)
    }

    fn pump_read_nb(&mut self) -> io::Result<bool> {
        self.conn.pump_read_nb(&mut self.tcp, &mut self.reader)
    }

    fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.reader
            .next_frame()
            .map_err(|e| io::Error::other(format!("frame decode: {e}")))
    }
}

fn client_handshake(
    carrier: &mut ConduitCarrier,
    suite_id: u16,
    identity: &StaticIdentity,
    server_peer: &PeerIdentity,
) -> Result<(Sender, Receiver), Error> {
    let suite = suite_from_id(suite_id)?;
    let clock = SystemClock::new();
    let idx = random_u32()?;
    let seed = random_seed()?;

    let (init_msg, init_state) = initiator_hello(
        suite.as_ref(),
        identity,
        server_peer,
        idx,
        *clock.wall().as_bytes(),
        &seed,
    )
    .map_err(|e| Error::Identity(format!("initiator_hello: {e}")))?;
    carrier.send_blocking(&init_msg).map_err(Error::Io)?;

    let resp_msg = carrier.recv_blocking().map_err(Error::Io)?;
    let (conf_msg, keys) = initiator_process_resp(suite.as_ref(), init_state, identity, &resp_msg)
        .map_err(|e| Error::Identity(format!("initiator_process_resp: {e}")))?;
    carrier.send_blocking(&conf_msg).map_err(Error::Io)?;

    establish(suite.as_ref(), &keys, Role::Initiator)
        .map_err(|e| Error::Identity(format!("establish data plane: {e}")))
}

fn server_handshake(
    carrier: &mut ConduitCarrier,
    suite_id: u16,
    identity: &StaticIdentity,
    allowed_peer: &PeerIdentity,
) -> Result<(Sender, Receiver), Error> {
    let suite = suite_from_id(suite_id)?;
    let idx = random_u32()?;
    let seed = random_seed()?;

    let init_msg = carrier.recv_blocking().map_err(Error::Io)?;
    let (resp_msg, resp_state) = responder_process_init(
        suite.as_ref(),
        identity,
        allowed_peer,
        &init_msg,
        idx,
        &seed,
    )
    .map_err(|e| Error::Identity(format!("responder_process_init: {e}")))?;
    carrier.send_blocking(&resp_msg).map_err(Error::Io)?;

    let conf_msg = carrier.recv_blocking().map_err(Error::Io)?;
    let keys = responder_process_conf(suite.as_ref(), resp_state, &conf_msg)
        .map_err(|e| Error::Identity(format!("responder_process_conf: {e}")))?;

    establish(suite.as_ref(), &keys, Role::Responder)
        .map_err(|e| Error::Identity(format!("establish data plane: {e}")))
}

fn seal_frame(
    suite: &dyn CryptoSuite,
    sender: &mut Sender,
    op: u8,
    stream_id: u32,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let msg = encode_msg(op, stream_id, payload);
    sender
        .seal(suite, &msg)
        .map_err(|e| io::Error::other(format!("aead seal: {e}")))
}

fn is_target_allowed(allowed: &[String], target: &str) -> bool {
    if target.is_empty() || target.len() > 255 {
        return false;
    }
    if allowed.iter().any(|entry| entry == target) {
        return true;
    }
    if let Ok(req_addr) = target.parse::<SocketAddr>() {
        return allowed
            .iter()
            .filter_map(|entry| entry.parse::<SocketAddr>().ok())
            .any(|addr| addr == req_addr);
    }
    false
}

fn connect_target(target: &str) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = target.to_socket_addrs()?.collect();
    let Some(first) = addrs.first().copied() else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("no resolved address for `{target}`"),
        ));
    };
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, TARGET_DIAL_TIMEOUT) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let _ = s.set_nonblocking(true);
                return Ok(s);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other(format!("failed connecting to {first}"))))
}

struct NbTcpStream {
    stream: TcpStream,
    pending_write: Vec<u8>,
}

impl NbTcpStream {
    fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            pending_write: Vec::new(),
        })
    }

    fn flush_write(&mut self) -> io::Result<()> {
        while !self.pending_write.is_empty() {
            match self.stream.write(&self.pending_write) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "local stream write closed",
                    ));
                }
                Ok(n) => {
                    self.pending_write.drain(..n);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

// ── Server (`vallum forward serve`) ──────────────────────────────────────

/// Running rootless L4 stream conduit server.
#[derive(Debug)]
pub struct RunningConduitServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RunningConduitServer {
    /// Start listening on `cfg.listen` and relay allowlisted targets over `vallum-core`.
    pub fn start(cfg: ConduitServerConfig) -> Result<Self, Error> {
        if cfg.allowed_targets.is_empty() {
            return Err(Error::Usage(
                "refusing empty allowed_targets (specify at least one `--allow-target <HOST:PORT>`)"
                    .to_owned(),
            ));
        }
        let listener = TcpListener::bind(cfg.listen).map_err(Error::Io)?;
        let addr = listener.local_addr().map_err(Error::Io)?;
        listener.set_nonblocking(true).map_err(Error::Io)?;

        let stop = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let stop_bg = Arc::clone(&stop);
        let running_bg = Arc::clone(&running);

        let handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        let c = cfg.clone();
                        let s = Arc::clone(&stop_bg);
                        workers.push(thread::spawn(move || {
                            if let Err(e) = serve_conduit_client(tcp, c, Arc::clone(&s)) {
                                if !s.load(Ordering::Acquire) {
                                    eprintln!("vallum forward server session error: {e}");
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
            running_bg.store(false, Ordering::Release);
        });

        Ok(Self {
            addr,
            stop,
            running,
            handle: Some(handle),
        })
    }

    /// Listening socket address (`127.0.0.1:<port>` etc.).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// True while the accept loop is active.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire)
    }

    /// Gracefully stop the server and join all worker threads.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningConduitServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn serve_conduit_client(
    tcp: TcpStream,
    cfg: ConduitServerConfig,
    stop: Arc<AtomicBool>,
) -> Result<(), Error> {
    let suite = suite_from_id(cfg.suite_id)?;
    let mut carrier = ConduitCarrier::accept(tcp, cfg.carrier, &cfg.sni).map_err(Error::Io)?;
    let (mut sender, mut receiver) =
        server_handshake(&mut carrier, cfg.suite_id, &cfg.identity, &cfg.allowed_peer)?;
    let mut carrier = carrier.into_nonblocking().map_err(Error::Io)?;

    let mut streams: HashMap<u32, NbTcpStream> = HashMap::new();
    let mut read_buf = [0u8; MAX_CONDUIT_CHUNK];

    while !stop.load(Ordering::Acquire) {
        let mut did_work = false;

        if carrier.flush_nb().is_err() {
            break;
        }
        let eof = match carrier.pump_read_nb() {
            Ok(eof) => eof,
            Err(_) => break,
        };

        loop {
            let pkt = match carrier.next_frame() {
                Ok(Some(pkt)) => pkt,
                Ok(None) => break,
                Err(e) => return Err(Error::Io(e)),
            };
            did_work = true;
            let Ok(pt) = receiver.open(suite.as_ref(), &pkt) else {
                return Ok(());
            };
            let Some((op, stream_id, payload)) = decode_msg(&pt) else {
                continue;
            };
            match op {
                OP_KEEPALIVE => {}
                OP_OPEN => {
                    let target = String::from_utf8_lossy(payload);
                    if streams.len() >= MAX_STREAMS_PER_CONDUIT {
                        let err_pkt = seal_frame(
                            suite.as_ref(),
                            &mut sender,
                            OP_OPEN_ERR,
                            stream_id,
                            b"stream limit reached",
                        )
                        .map_err(Error::Io)?;
                        let _ = carrier.send_packet_nb(&err_pkt);
                        continue;
                    }
                    if !is_target_allowed(&cfg.allowed_targets, &target) {
                        let err_pkt = seal_frame(
                            suite.as_ref(),
                            &mut sender,
                            OP_OPEN_ERR,
                            stream_id,
                            b"target refused by --allow-target policy",
                        )
                        .map_err(Error::Io)?;
                        let _ = carrier.send_packet_nb(&err_pkt);
                        continue;
                    }
                    match connect_target(&target).and_then(NbTcpStream::new) {
                        Ok(nb) => {
                            streams.insert(stream_id, nb);
                            let ok_pkt =
                                seal_frame(suite.as_ref(), &mut sender, OP_OPEN_OK, stream_id, &[])
                                    .map_err(Error::Io)?;
                            let _ = carrier.send_packet_nb(&ok_pkt);
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            let err_pkt = seal_frame(
                                suite.as_ref(),
                                &mut sender,
                                OP_OPEN_ERR,
                                stream_id,
                                reason.as_bytes(),
                            )
                            .map_err(Error::Io)?;
                            let _ = carrier.send_packet_nb(&err_pkt);
                        }
                    }
                }
                OP_DATA => {
                    if let Some(st) = streams.get_mut(&stream_id) {
                        st.pending_write.extend_from_slice(payload);
                        if st.flush_write().is_err() {
                            streams.remove(&stream_id);
                            let close_pkt =
                                seal_frame(suite.as_ref(), &mut sender, OP_CLOSE, stream_id, &[])
                                    .map_err(Error::Io)?;
                            let _ = carrier.send_packet_nb(&close_pkt);
                        }
                    }
                }
                OP_CLOSE => {
                    if let Some(mut st) = streams.remove(&stream_id) {
                        let _ = st.flush_write();
                        let _ = st.stream.shutdown(std::net::Shutdown::Both);
                    }
                }
                _ => {}
            }
        }

        if eof && streams.is_empty() {
            break;
        }

        let mut dead = Vec::new();
        for (&sid, st) in &mut streams {
            if st.flush_write().is_err() {
                dead.push(sid);
                continue;
            }
            loop {
                match st.stream.read(&mut read_buf) {
                    Ok(0) => {
                        dead.push(sid);
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        let pkt =
                            seal_frame(suite.as_ref(), &mut sender, OP_DATA, sid, &read_buf[..n])
                                .map_err(Error::Io)?;
                        if carrier.send_packet_nb(&pkt).is_err() {
                            return Ok(());
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        dead.push(sid);
                        break;
                    }
                }
            }
        }
        for sid in dead {
            streams.remove(&sid);
            if let Ok(close_pkt) = seal_frame(suite.as_ref(), &mut sender, OP_CLOSE, sid, &[]) {
                let _ = carrier.send_packet_nb(&close_pkt);
            }
        }

        let _ = carrier.flush_nb();
        if !did_work {
            thread::sleep(Duration::from_millis(2));
        }
    }
    Ok(())
}

// ── Client (`vallum forward connect`) ────────────────────────────────────

enum ClientCtrl {
    Open {
        stream_id: u32,
        target: String,
        stream: TcpStream,
        socks5_reply: bool,
        reply_tx: SyncSender<Result<(), String>>,
    },
}

struct ClientLocalStream {
    nb: NbTcpStream,
    state: ClientStreamState,
    pending_upstream: VecDeque<Vec<u8>>,
}

enum ClientStreamState {
    Opening {
        socks5_reply: bool,
        reply_tx: Option<SyncSender<Result<(), String>>>,
    },
    Open,
}

/// Running rootless L4 port-forward & SOCKS5 conduit client.
#[derive(Debug)]
pub struct RunningConduitClient {
    forward_addr: Option<SocketAddr>,
    socks5_addr: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl RunningConduitClient {
    /// Connect to `cfg.endpoint`, authenticate via `vallum-core` PQ handshake, and
    /// expose local TCP forwarder and/or RFC 1928 SOCKS5 listener.
    pub fn connect(cfg: ConduitClientConfig) -> Result<Self, Error> {
        if cfg.port_forward.is_none() && cfg.socks5_listen.is_none() {
            return Err(Error::Usage(
                "specify at least one of `--listen <ADDR> --target <HOST:PORT>` or `--socks5 <ADDR>`"
                    .to_owned(),
            ));
        }

        let suite = suite_from_id(cfg.suite_id)?;
        let mut carrier =
            ConduitCarrier::connect(cfg.endpoint, cfg.carrier, &cfg.sni).map_err(Error::Io)?;
        let (sender, receiver) =
            client_handshake(&mut carrier, cfg.suite_id, &cfg.identity, &cfg.server_peer)?;
        let carrier = carrier.into_nonblocking().map_err(Error::Io)?;

        let forward_listener = match &cfg.port_forward {
            Some((bind_addr, _)) => {
                let l = TcpListener::bind(*bind_addr).map_err(Error::Io)?;
                l.set_nonblocking(true).map_err(Error::Io)?;
                Some(l)
            }
            None => None,
        };
        let forward_addr = forward_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
            .map_err(Error::Io)?;

        let socks5_listener = match cfg.socks5_listen {
            Some(bind_addr) => {
                let l = TcpListener::bind(bind_addr).map_err(Error::Io)?;
                l.set_nonblocking(true).map_err(Error::Io)?;
                Some(l)
            }
            None => None,
        };
        let socks5_addr = socks5_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
            .map_err(Error::Io)?;

        let stop = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let (ctrl_tx, ctrl_rx) = mpsc::sync_channel::<ClientCtrl>(64);
        let next_stream_id = Arc::new(Mutex::new(1u32));
        let mut handles = Vec::new();

        let stop_pump = Arc::clone(&stop);
        let running_pump = Arc::clone(&running);
        handles.push(thread::spawn(move || {
            run_client_pump(carrier, suite, sender, receiver, ctrl_rx, stop_pump);
            running_pump.store(false, Ordering::Release);
        }));

        if let (Some(listener), Some((_, target))) = (forward_listener, cfg.port_forward) {
            let tx = ctrl_tx.clone();
            let sid_ctr = Arc::clone(&next_stream_id);
            let s = Arc::clone(&stop);
            handles.push(thread::spawn(move || {
                while !s.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let sid = alloc_stream_id(&sid_ctr);
                            let (rtx, rrx) = mpsc::sync_channel(1);
                            if tx
                                .send(ClientCtrl::Open {
                                    stream_id: sid,
                                    target: target.clone(),
                                    stream,
                                    socks5_reply: false,
                                    reply_tx: rtx,
                                })
                                .is_ok()
                            {
                                let _ = rrx.recv();
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            }));
        }

        if let Some(listener) = socks5_listener {
            let tx = ctrl_tx;
            let sid_ctr = Arc::clone(&next_stream_id);
            let s = Arc::clone(&stop);
            handles.push(thread::spawn(move || {
                while !s.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let tx_one = tx.clone();
                            let sid = alloc_stream_id(&sid_ctr);
                            thread::spawn(move || {
                                handle_socks5_accept(stream, sid, tx_one);
                            });
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            }));
        }

        Ok(Self {
            forward_addr,
            socks5_addr,
            stop,
            running,
            handles,
        })
    }

    /// Bound local port-forward socket address if configured.
    #[must_use]
    pub fn forward_addr(&self) -> Option<SocketAddr> {
        self.forward_addr
    }

    /// Bound local SOCKS5 proxy socket address if configured.
    #[must_use]
    pub fn socks5_addr(&self) -> Option<SocketAddr> {
        self.socks5_addr
    }

    /// True while the conduit pump thread is live.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire)
    }

    /// Cleanly shut down the conduit and listeners.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(addr) = self.forward_addr {
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(40));
        }
        if let Some(addr) = self.socks5_addr {
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(40));
        }
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for RunningConduitClient {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn alloc_stream_id(ctr: &Mutex<u32>) -> u32 {
    match ctr.lock() {
        Ok(mut g) => {
            let id = *g;
            *g = g.wrapping_add(1).max(1);
            id
        }
        Err(_) => 1,
    }
}

fn handle_socks5_accept(mut stream: TcpStream, stream_id: u32, ctrl_tx: SyncSender<ClientCtrl>) {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_nonblocking(false);

    let Ok(target) = negotiate_socks5(&mut stream) else {
        return;
    };
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if ctrl_tx
        .send(ClientCtrl::Open {
            stream_id,
            target,
            stream,
            socks5_reply: true,
            reply_tx,
        })
        .is_err()
    {
        return;
    }
    let _ = reply_rx.recv();
}

fn negotiate_socks5(stream: &mut TcpStream) -> io::Result<String> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "not a SOCKS5 greeting",
        ));
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods)?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]);
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "SOCKS5 client requires unsupported auth method",
        ));
    }
    stream.write_all(&[0x05, 0x00])?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req)?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = stream.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "only SOCKS5 CONNECT (0x01) is supported",
        ));
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip)?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut domain = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut domain)?;
            String::from_utf8(domain)
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "non-UTF-8 SOCKS5 domain"))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip)?;
            format!("[{}]", Ipv6Addr::from(ip))
        }
        _ => {
            let _ = stream.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "unsupported SOCKS5 ATYP",
            ));
        }
    };

    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);
    Ok(format!("{host}:{port}"))
}

fn run_client_pump(
    mut carrier: ConduitCarrier,
    suite: Arc<dyn CryptoSuite>,
    mut sender: Sender,
    mut receiver: Receiver,
    ctrl_rx: MpscReceiver<ClientCtrl>,
    stop: Arc<AtomicBool>,
) {
    let mut streams: HashMap<u32, ClientLocalStream> = HashMap::new();
    let mut read_buf = [0u8; MAX_CONDUIT_CHUNK];
    let mut last_tx = Instant::now();

    while !stop.load(Ordering::Acquire) {
        let mut did_work = false;

        while let Ok(msg) = ctrl_rx.try_recv() {
            did_work = true;
            match msg {
                ClientCtrl::Open {
                    stream_id,
                    target,
                    stream,
                    socks5_reply,
                    reply_tx,
                } => match NbTcpStream::new(stream).and_then(|nb| {
                    let pkt = seal_frame(
                        suite.as_ref(),
                        &mut sender,
                        OP_OPEN,
                        stream_id,
                        target.as_bytes(),
                    )?;
                    carrier.send_packet_nb(&pkt)?;
                    Ok(nb)
                }) {
                    Ok(nb) => {
                        last_tx = Instant::now();
                        streams.insert(
                            stream_id,
                            ClientLocalStream {
                                nb,
                                state: ClientStreamState::Opening {
                                    socks5_reply,
                                    reply_tx: Some(reply_tx),
                                },
                                pending_upstream: VecDeque::new(),
                            },
                        );
                    }
                    Err(e) => {
                        let _ = reply_tx.send(Err(format!("open failed: {e}")));
                    }
                },
            }
        }

        if carrier.flush_nb().is_err() {
            break;
        }
        let eof = match carrier.pump_read_nb() {
            Ok(eof) => eof,
            Err(_) => break,
        };

        loop {
            let pkt = match carrier.next_frame() {
                Ok(Some(pkt)) => pkt,
                Ok(None) => break,
                Err(_) => return,
            };
            did_work = true;
            let Ok(pt) = receiver.open(suite.as_ref(), &pkt) else {
                return;
            };
            let Some((op, stream_id, payload)) = decode_msg(&pt) else {
                continue;
            };
            match op {
                OP_KEEPALIVE => {}
                OP_OPEN_OK => {
                    if let Some(st) = streams.get_mut(&stream_id) {
                        if let ClientStreamState::Opening {
                            socks5_reply,
                            ref mut reply_tx,
                        } = st.state
                        {
                            if socks5_reply {
                                st.nb
                                    .pending_write
                                    .extend_from_slice(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                                let _ = st.nb.flush_write();
                            }
                            if let Some(tx) = reply_tx.take() {
                                let _ = tx.send(Ok(()));
                            }
                            st.state = ClientStreamState::Open;
                            while let Some(chunk) = st.pending_upstream.pop_front() {
                                if let Ok(data_pkt) = seal_frame(
                                    suite.as_ref(),
                                    &mut sender,
                                    OP_DATA,
                                    stream_id,
                                    &chunk,
                                ) {
                                    let _ = carrier.send_packet_nb(&data_pkt);
                                    last_tx = Instant::now();
                                }
                            }
                        }
                    }
                }
                OP_OPEN_ERR => {
                    let msg = String::from_utf8_lossy(payload).into_owned();
                    if let Some(mut st) = streams.remove(&stream_id) {
                        if let ClientStreamState::Opening {
                            socks5_reply,
                            ref mut reply_tx,
                        } = st.state
                        {
                            if socks5_reply {
                                st.nb
                                    .pending_write
                                    .extend_from_slice(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                                let _ = st.nb.flush_write();
                            }
                            if let Some(tx) = reply_tx.take() {
                                let _ = tx.send(Err(msg));
                            }
                        }
                    }
                }
                OP_DATA => {
                    if let Some(st) = streams.get_mut(&stream_id) {
                        st.nb.pending_write.extend_from_slice(payload);
                        if st.nb.flush_write().is_err() {
                            streams.remove(&stream_id);
                        }
                    }
                }
                OP_CLOSE => {
                    if let Some(mut st) = streams.remove(&stream_id) {
                        let _ = st.nb.flush_write();
                        let _ = st.nb.stream.shutdown(std::net::Shutdown::Both);
                    }
                }
                _ => {}
            }
        }

        if eof && streams.is_empty() {
            break;
        }

        let mut dead = Vec::new();
        for (&sid, st) in &mut streams {
            if st.nb.flush_write().is_err() {
                dead.push(sid);
                continue;
            }
            loop {
                match st.nb.stream.read(&mut read_buf) {
                    Ok(0) => {
                        dead.push(sid);
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        match st.state {
                            ClientStreamState::Opening { .. } => {
                                st.pending_upstream.push_back(read_buf[..n].to_vec());
                            }
                            ClientStreamState::Open => {
                                if let Ok(pkt) = seal_frame(
                                    suite.as_ref(),
                                    &mut sender,
                                    OP_DATA,
                                    sid,
                                    &read_buf[..n],
                                ) {
                                    if carrier.send_packet_nb(&pkt).is_err() {
                                        return;
                                    }
                                    last_tx = Instant::now();
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        dead.push(sid);
                        break;
                    }
                }
            }
        }
        for sid in dead {
            streams.remove(&sid);
            if let Ok(pkt) = seal_frame(suite.as_ref(), &mut sender, OP_CLOSE, sid, &[]) {
                let _ = carrier.send_packet_nb(&pkt);
                last_tx = Instant::now();
            }
        }

        if last_tx.elapsed() >= KEEPALIVE_INTERVAL {
            if let Ok(ka) = seal_frame(suite.as_ref(), &mut sender, OP_KEEPALIVE, 0, &[]) {
                let _ = carrier.send_packet_nb(&ka);
            }
            last_tx = Instant::now();
        }

        let _ = carrier.flush_nb();
        if !did_work {
            thread::sleep(Duration::from_millis(2));
        }
    }
}
