// SPDX-License-Identifier: Apache-2.0

//! Tailnet naming (ADR-0068): a companion resolver bound to the server
//! daemon's overlay address, answering `A` queries for the tailnet zone from
//! the config's `[[peer]]` entries.
//!
//! The module is deliberately self-contained: the codec is the half of DNS
//! the service needs — strict query parsing and exact answer encoding —
//! with no compression in questions accepted and no recursion offered. A
//! malformed datagram is dropped, never answered: a resolver that cannot be
//! sure what was asked says nothing.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use crate::Error;

/// The TTL of a positive answer: short enough that a reallocation propagates
/// while a peer is remembered, long enough that a shell loop is not a query
/// storm. The zone rebuilds within one poll interval anyway.
const ANSWER_TTL: u32 = 30;

/// RFC 1035 caps a DNS-over-UDP message at 512; nothing here answers close
/// to it, but a query can be padded.
const MAX_PACKET: usize = 4096;

/// One parsed DNS query — the first question only, which is the only shape
/// a real stub resolver sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The transaction id, echoed in the response.
    pub tx_id: u16,
    /// The request flags, needed to copy the recursion-desired bit.
    pub flags: u16,
    /// The qname, lowercase, dots between labels, no trailing dot.
    pub qname: String,
    /// The qtype (`A` is 1).
    pub qtype: u16,
    /// Offset just past the question section — the response copies the
    /// question verbatim over this range.
    pub question_end: usize,
}

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

const RCODE_NXDOMAIN: u16 = 3;
const RCODE_REFUSED: u16 = 5;

/// Parse a query datagram strictly. `None` means drop: not a query, a
/// compressed or over-long qname, a non-ASCII label, or truncation anywhere.
/// Compression in the *question* is rejected outright — a stub never needs
/// it, and accepting it is where DNS parsers grow loops.
#[must_use]
pub fn parse_query(packet: &[u8]) -> Option<Query> {
    if packet.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        return None; // a response, not a query
    }
    if u16::from_be_bytes([packet[4], packet[5]]) == 0 {
        return None; // no questions
    }

    let mut pos = 12usize;
    let mut qname = String::new();
    loop {
        let len = usize::from(*packet.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || len > 63 {
            return None; // compression pointer or impossible label
        }
        let label = packet.get(pos..pos + len)?;
        let label_str = std::str::from_utf8(label).ok()?;
        if !label_str.is_ascii() {
            return None;
        }
        if !qname.is_empty() {
            qname.push('.');
        }
        qname.push_str(&label_str.to_ascii_lowercase());
        if qname.len() > 253 {
            return None;
        }
        pos += len;
    }

    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*packet.get(pos + 2)?, *packet.get(pos + 3)?]);
    if qclass != CLASS_IN {
        return None;
    }
    Some(Query {
        tx_id,
        flags,
        qname,
        qtype,
        question_end: pos + 4,
    })
}

/// Whether `name` is a valid single DNS label for answering purposes:
/// lowercase alphanumeric and hyphens, within the 63-byte limit. A peer name
/// that fails this does not resolve — it is never mangled into another name.
#[must_use]
pub fn valid_label(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The answers one config file provides: peer name to overlay address.
#[derive(Debug, Default, Clone)]
pub struct ZoneData {
    zone: String,
    answers: HashMap<String, Ipv4Addr>,
}

impl ZoneData {
    /// Build from a parsed config: zone from `[names]`, one answer per peer
    /// whose first `allowed_ips` entry is a single host IPv4. Entries that
    /// cannot yield a clean answer — ranges, invalid labels — are skipped,
    /// which is the resolver's whole honesty story: it answers exactly what
    /// the config says, or nothing.
    #[must_use]
    pub fn from_config(config: &vallum_config::Config) -> Self {
        let zone = config.names.zone_or_default();
        let mut answers = HashMap::new();
        for peer in &config.peers {
            let Some(first) = peer.allowed_ips.first() else {
                continue;
            };
            // Single-host entries only: a range like `10.8.0.0/24` is a site
            // or subnet route, not the peer's own address, and answering it
            // would name the wrong thing.
            let single_host = !first.contains('/') || first.ends_with("/32");
            if !single_host {
                continue;
            }
            let addr_part = first.split('/').next().unwrap_or("");
            let Ok(ip) = addr_part.parse::<Ipv4Addr>() else {
                continue;
            };
            let label = peer.name.to_ascii_lowercase();
            if valid_label(&label) {
                answers.insert(label, ip);
            }
        }
        Self { zone, answers }
    }

    /// The zone this data answers for, lowercase, no trailing dot.
    #[must_use]
    pub fn zone(&self) -> &str {
        &self.zone
    }

    /// Strip the zone suffix from a qname, returning the single leading
    /// label if the qname is exactly `<label>.<zone>`. Anything else in-zone
    /// — deeper names, the bare zone — is `Some` with an empty label, which
    /// answers NXDOMAIN; out-of-zone is `None`, which answers REFUSED.
    fn in_zone_label<'q>(&self, qname: &'q str) -> Option<&'q str> {
        let suffix = format!(".{}", self.zone);
        if qname == self.zone {
            return Some("");
        }
        let head = qname.strip_suffix(&suffix)?;
        if head.contains('.') {
            return Some(""); // a deeper name: in-zone but unanswerable
        }
        Some(head)
    }

    /// Answer a parsed query. The question bytes are copied verbatim from
    /// the request, so the caller passes the original datagram alongside.
    #[must_use]
    pub fn answer(&self, query: &Query, request: &[u8]) -> Vec<u8> {
        let Some(label) = self.in_zone_label(&query.qname) else {
            return encode_response(query, request, RCODE_REFUSED, false, &[]);
        };
        if label.is_empty() {
            return encode_response(query, request, RCODE_NXDOMAIN, true, &[]);
        }
        let Some(ip) = self.answers.get(label) else {
            return encode_response(query, request, RCODE_NXDOMAIN, true, &[]);
        };
        if query.qtype != TYPE_A {
            return encode_response(query, request, 0, true, &[]); // NODATA
        }
        encode_response(query, request, 0, true, &ip.octets())
    }
}

/// Encode a response: question copied verbatim, answer (when any) as a
/// compression pointer back to the question's qname. `aa` is the
/// authoritative bit — set for everything in-zone, clear for REFUSED.
fn encode_response(query: &Query, request: &[u8], rcode: u16, aa: bool, a_rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(query.question_end + 16);
    let mut flags = 0x8000u16; // QR: this is a response
    if aa {
        flags |= 0x0400;
    }
    flags |= query.flags & 0x0100; // copy RD; RA stays clear — no recursion here
    flags |= rcode & 0x000f;

    out.extend_from_slice(&query.tx_id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    let ancount = u16::from(a_rdata.len() == 4);
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // nscount
    out.extend_from_slice(&0u16.to_be_bytes()); // arcount

    let question = request.get(12..query.question_end).unwrap_or(&[]);
    out.extend_from_slice(question);

    if ancount == 1 {
        out.extend_from_slice(&[0xc0, 0x0c]); // name: pointer to the question's qname
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ANSWER_TTL.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        out.extend_from_slice(a_rdata);
    }
    out
}

/// The long-running service behind `vallum names`: bind the overlay address
/// and answer until killed. The config is re-read when its mtime changes so
/// `peer add` needs no restart.
pub fn serve(config_path: &Path) -> Result<(), Error> {
    serve_with(config_path, Duration::from_secs(3), None)
}

/// The testable body: `poll` is the config re-read interval, and
/// `bound_port` reports the actual bound address back for assertions.
pub fn serve_with(
    config_path: &Path,
    poll: Duration,
    mut bound_port: Option<&mut u16>,
) -> Result<(), Error> {
    let config = vallum_config::Config::load(config_path)
        .map_err(|e| Error::Usage(format!("names: cannot load {}: {e}", config_path.display())))?;
    let data = ZoneData::from_config(&config);

    let bind_ip = overlay_address(&config)?;
    let sock = bind_overlay(bind_ip)?;
    sock.set_read_timeout(Some(poll))
        .map_err(|e| Error::Usage(format!("names: cannot set socket timeout: {e}")))?;
    if let Some(port_out) = &mut bound_port {
        **port_out = sock
            .local_addr()
            .map_err(|e| Error::Usage(format!("names: socket address unreadable: {e}")))?
            .port();
    }
    eprintln!(
        "vallum names: answering for .{} on {}:53 ({} peer(s))",
        data.zone,
        bind_ip,
        data.answers.len()
    );

    let mut data = data;
    let mut mtime = config_mtime(config_path);
    let mut buf = [0u8; MAX_PACKET];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((len, from)) => {
                let request = &buf[..len];
                if let Some(query) = parse_query(request) {
                    let response = data.answer(&query, request);
                    let _ = sock.send_to(&response, from);
                }
                // An unparseable datagram is dropped: never answered.
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                // The poll timeout — fall through to the reload check.
            }
            Err(e) => return Err(Error::Usage(format!("names: socket error: {e}"))),
        }

        let now = config_mtime(config_path);
        if now != mtime {
            if let Ok(fresh) = vallum_config::Config::load(config_path) {
                data = ZoneData::from_config(&fresh);
                mtime = now;
                eprintln!(
                    "vallum names: reloaded — {} peer(s) in zone .{}",
                    data.answers.len(),
                    data.zone
                );
            }
            // A config that fails to load mid-edit keeps the previous zone —
            // serving slightly stale truth beats serving nothing.
        }
    }
}

/// The address the resolver binds: the host part of `[interface] address`.
fn overlay_address(config: &vallum_config::Config) -> Result<Ipv4Addr, Error> {
    let addr = config.interface.address.as_deref().unwrap_or("");
    let host = addr.split('/').next().unwrap_or("");
    host.parse::<Ipv4Addr>().map_err(|_| {
        Error::Usage(format!(
            "names: [interface] address `{addr}` is not an IPv4 host/prefix the resolver can bind"
        ))
    })
}

/// Bind UDP port 53 on the overlay address. The tunnel interface may not be
/// up yet when the unit starts — after all, boot order between this service
/// and the daemon is deliberately not a dependency — so a missing address is
/// retried rather than fatal. Anything else (port taken) is fatal: silent
/// contention for port 53 is how split-brain DNS happens.
fn bind_overlay(ip: Ipv4Addr) -> Result<std::net::UdpSocket, Error> {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        match std::net::UdpSocket::bind((ip, 53)) {
            Ok(sock) => return Ok(sock),
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                if std::time::Instant::now() > deadline {
                    return Err(Error::Usage(format!(
                        "names: {ip} never appeared on the host — is the tunnel daemon up?"
                    )));
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            Err(e) => {
                return Err(Error::Usage(format!(
                    "names: cannot bind {ip}:53 — {e}. Another resolver on this address?"
                )))
            }
        }
    }
}

fn config_mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// Build a minimal but real query datagram for `name`.
    fn query_packet(tx: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&tx.to_be_bytes());
        p.extend_from_slice(&0x0100u16.to_be_bytes()); // RD set, as stubs do
        p.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            p.push(u8::try_from(label.len()).unwrap());
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p
    }

    fn test_config(zone: Option<&str>) -> vallum_config::Config {
        let zone_line = zone.map_or_else(String::new, |z| format!("zone = \"{z}\"\n"));
        let toml = format!(
            "[interface]\nname = \"vallum0\"\naddress = \"10.7.0.1/24\"\n\
             listen = \"0.0.0.0:51820\"\n\
             private_key = \"vallum1:0003:x:y:-\"\n\
             [names]\n{zone_line}\
             [[peer]]\nname = \"laptop\"\npublic_key = \"vallum1:0003:x:y:-\"\n\
             allowed_ips = [\"10.7.0.4/32\"]\n\
             [[peer]]\nname = \"nas\"\npublic_key = \"vallum1:0003:x:y:-\"\n\
             allowed_ips = [\"10.7.0.9/32\"]\n\
             [[peer]]\nname = \"Bad_Name\"\npublic_key = \"vallum1:0003:x:y:-\"\n\
             allowed_ips = [\"10.7.0.20/32\"]\n\
             [[peer]]\nname = \"range\"\npublic_key = \"vallum1:0003:x:y:-\"\n\
             allowed_ips = [\"10.8.0.0/24\"]\n"
        );
        toml::from_str(&toml).expect("test config parses")
    }

    #[test]
    fn parses_a_real_query() {
        let packet = query_packet(0x1234, "laptop.vallum", TYPE_A);
        let q = parse_query(&packet).expect("parses");
        assert_eq!(q.tx_id, 0x1234);
        assert_eq!(q.qname, "laptop.vallum");
        assert_eq!(q.qtype, TYPE_A);
    }

    #[test]
    fn rejects_compression_in_the_question() {
        let mut packet = query_packet(1, "laptop.vallum", TYPE_A);
        // Overwrite the first label length with a compression pointer.
        packet[12] = 0xc0;
        packet[13] = 0x0c;
        assert!(parse_query(&packet).is_none());
    }

    #[test]
    fn rejects_a_response() {
        let mut packet = query_packet(1, "laptop.vallum", TYPE_A);
        packet[2] |= 0x80;
        assert!(parse_query(&packet).is_none());
    }

    #[test]
    fn answers_the_peer_a_record() {
        let data = ZoneData::from_config(&test_config(None));
        let packet = query_packet(0x99, "laptop.vallum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        let response = data.answer(&query, &packet);
        assert_eq!(&response[0..2], &0x99u16.to_be_bytes(), "tx id echoed");
        assert_eq!(&response[6..8], &1u16.to_be_bytes(), "one answer");
        let rdata = &response[response.len() - 4..];
        assert_eq!(
            rdata,
            &[10, 7, 0, 4],
            "laptop resolves to its overlay address"
        );
        assert!(response[2] & 0x04 != 0, "authoritative bit set");
    }

    #[test]
    fn case_insensitive_matching() {
        let data = ZoneData::from_config(&test_config(None));
        let packet = query_packet(1, "LapTop.ValLum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        let response = data.answer(&query, &packet);
        assert_eq!(
            &response[6..8],
            &1u16.to_be_bytes(),
            "mixed case still answers"
        );
    }

    #[test]
    fn unknown_in_zone_is_nxdomain() {
        let data = ZoneData::from_config(&test_config(None));
        let packet = query_packet(1, "ghost.vallum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        let response = data.answer(&query, &packet);
        assert_eq!(response[3] & 0x0f, RCODE_NXDOMAIN as u8);
        assert_eq!(&response[6..8], &0u16.to_be_bytes(), "no answers");
    }

    #[test]
    fn known_name_wrong_type_is_nodata() {
        let data = ZoneData::from_config(&test_config(None));
        let packet = query_packet(1, "laptop.vallum", 28); // AAAA
        let query = parse_query(&packet).unwrap();
        let response = data.answer(&query, &packet);
        assert_eq!(response[3] & 0x0f, 0, "NOERROR");
        assert_eq!(&response[6..8], &0u16.to_be_bytes(), "but no answers");
    }

    #[test]
    fn out_of_zone_is_refused() {
        let data = ZoneData::from_config(&test_config(None));
        let packet = query_packet(1, "example.com", TYPE_A);
        let query = parse_query(&packet).unwrap();
        let response = data.answer(&query, &packet);
        assert_eq!(response[3] & 0x0f, RCODE_REFUSED as u8);
        assert!(response[2] & 0x04 == 0, "not authoritative out-of-zone");
    }

    #[test]
    fn invalid_labels_and_ranges_are_skipped() {
        let data = ZoneData::from_config(&test_config(None));
        // Bad_Name has an underscore — never served, not even as-is.
        let packet = query_packet(1, "bad_name.vallum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(
            data.answer(&query, &packet)[3] & 0x0f,
            RCODE_NXDOMAIN as u8,
            "an invalid label does not resolve"
        );
        // The range peer produces no answer either.
        let packet = query_packet(1, "range.vallum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(data.answer(&query, &packet)[3] & 0x0f, RCODE_NXDOMAIN as u8);
    }

    #[test]
    fn a_custom_zone_is_honoured() {
        let data = ZoneData::from_config(&test_config(Some("tailnet")));
        let packet = query_packet(1, "laptop.tailnet", TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(&data.answer(&query, &packet)[6..8], &1u16.to_be_bytes());
        let packet = query_packet(1, "laptop.vallum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(
            data.answer(&query, &packet)[3] & 0x0f,
            RCODE_REFUSED as u8,
            "the default zone is foreign when a custom one is set"
        );
    }

    #[test]
    fn the_bare_zone_is_nxdomain_not_a_crash() {
        let data = ZoneData::from_config(&test_config(None));
        let packet = query_packet(1, "vallum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(data.answer(&query, &packet)[3] & 0x0f, RCODE_NXDOMAIN as u8);
    }

    #[test]
    fn deeper_in_zone_names_are_nxdomain() {
        let data = ZoneData::from_config(&test_config(None));
        let packet = query_packet(1, "www.laptop.vallum", TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(data.answer(&query, &packet)[3] & 0x0f, RCODE_NXDOMAIN as u8);
    }

    #[test]
    fn valid_label_rules() {
        assert!(valid_label("laptop"));
        assert!(valid_label("nas-2"));
        assert!(!valid_label(""));
        assert!(!valid_label("Bad_Name"));
        assert!(!valid_label("has space"));
        assert!(!valid_label(&"x".repeat(64)));
    }
}
