// SPDX-License-Identifier: Apache-2.0

//! Tier 3 PQConnect pure-Rust RFC 1035 UDP DNS TXT client for `_vallum.<domain>`.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use vallum_protocol::reach::{parse_dns_txt, DnsReachRecord};

use crate::Error;

const DNS_QTYPE_TXT: u16 = 16;
const DNS_QCLASS_IN: u16 = 1;

/// Query `_vallum.<domain>` `TXT` records from `resolver` (or system `/etc/resolv.conf`)
/// and parse the `v=vallum1 fp=<hex> ep=<host:port>` payload.
pub fn resolve_vallum_txt(
    domain: &str,
    resolver: Option<SocketAddr>,
) -> Result<DnsReachRecord, Error> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 240 {
        return Err(Error::Usage("invalid DNS target domain".to_owned()));
    }
    let qname = format!("_vallum.{clean}");
    let servers = match resolver {
        Some(addr) => vec![addr],
        None => system_resolvers()?,
    };

    let txid: u16 = 0x5652; // "VR"
    let query = encode_txt_query(txid, &qname)?;

    for server in servers {
        let bind_ip = if server.is_ipv4() {
            IpAddr::from([0, 0, 0, 0])
        } else {
            IpAddr::from([0u8; 16])
        };
        let Ok(sock) = UdpSocket::bind((bind_ip, 0)) else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        if sock.send_to(&query, server).is_err() {
            continue;
        }
        let mut buf = [0u8; 2048];
        let Ok((n, src)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if src != server {
            continue;
        }
        if let Some(txt) = parse_txt_response(&buf[..n], txid)? {
            return parse_dns_txt(&txt)
                .map_err(|e| Error::Usage(format!("malformed _vallum TXT record: {e}")));
        }
    }

    Err(Error::Usage(format!(
        "no _vallum TXT record found for `{clean}`"
    )))
}

fn system_resolvers() -> Result<Vec<SocketAddr>, Error> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                out.push(SocketAddr::new(ip, 53));
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(IpAddr::from([1, 1, 1, 1]), 53));
    }
    Ok(out)
}

fn encode_txt_query(txid: u16, qname: &str) -> Result<Vec<u8>, Error> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in qname.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(Error::Usage(format!("invalid DNS label in `{qname}`")));
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&DNS_QTYPE_TXT.to_be_bytes());
    pkt.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
    Ok(pkt)
}

fn parse_txt_response(buf: &[u8], expected_txid: u16) -> Result<Option<String>, Error> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != expected_txid {
        return Ok(None);
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 || (flags & 0x000F) != 0 {
        return Ok(None);
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12usize;

    for _ in 0..qdcount {
        skip_dns_name(buf, &mut off)?;
        off = off
            .checked_add(4)
            .filter(|&e| e <= buf.len())
            .ok_or_else(|| Error::Usage("truncated DNS question".to_owned()))?;
    }

    for _ in 0..ancount {
        skip_dns_name(buf, &mut off)?;
        if off + 10 > buf.len() {
            return Err(Error::Usage("truncated DNS answer header".to_owned()));
        }
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rclass = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let rdlength = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        let rdata_end = off + rdlength;
        if rdata_end > buf.len() {
            return Err(Error::Usage("truncated DNS RDATA".to_owned()));
        }
        if rtype == DNS_QTYPE_TXT && rclass == DNS_QCLASS_IN {
            let mut pos = off;
            let mut joined = String::new();
            while pos < rdata_end {
                let seg_len = buf[pos] as usize;
                pos += 1;
                if pos + seg_len > rdata_end {
                    return Err(Error::Usage("malformed DNS TXT string".to_owned()));
                }
                if let Ok(s) = std::str::from_utf8(&buf[pos..pos + seg_len]) {
                    joined.push_str(s);
                }
                pos += seg_len;
            }
            if joined.contains("v=vallum1") {
                return Ok(Some(joined));
            }
        }
        off = rdata_end;
    }

    Ok(None)
}

fn skip_dns_name(buf: &[u8], off: &mut usize) -> Result<(), Error> {
    let mut hops = 0usize;
    while *off < buf.len() {
        let len = buf[*off];
        if len == 0 {
            *off += 1;
            return Ok(());
        }
        if (len & 0xC0) == 0xC0 {
            if *off + 2 > buf.len() {
                return Err(Error::Usage("truncated DNS pointer".to_owned()));
            }
            *off += 2;
            return Ok(());
        }
        *off += 1 + usize::from(len);
        hops += 1;
        if hops > 64 {
            return Err(Error::Usage("DNS name pointer loop".to_owned()));
        }
    }
    Err(Error::Usage("unterminated DNS name".to_owned()))
}
