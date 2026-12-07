// SPDX-License-Identifier: Apache-2.0

//! Synchronous RFC 8489 STUN client/codec and safe local interface enumeration.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use vallum_protocol::sans_io::crypto::Randomness;

/// RFC 8489 STUN magic cookie.
pub const STUN_MAGIC: u32 = 0x2112_A442;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const RETRIES: usize = 3;

/// Encode a 20-byte STUN Binding Request.
#[must_use]
pub fn encode_binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC.to_be_bytes());
    out[8..20].copy_from_slice(txid);
    out
}

/// Encode a STUN Binding Success Response carrying `XOR-MAPPED-ADDRESS`.
#[must_use]
pub fn encode_binding_response(txid: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let mut value = Vec::with_capacity(20);
    value.push(0x00);
    value.push(if mapped.is_ipv4() { 0x01 } else { 0x02 });
    let xport = mapped.port() ^ ((STUN_MAGIC >> 16) as u16);
    value.extend_from_slice(&xport.to_be_bytes());
    match mapped.ip() {
        IpAddr::V4(v4) => {
            value.extend_from_slice(&(u32::from(v4) ^ STUN_MAGIC).to_be_bytes());
        }
        IpAddr::V6(v6) => {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&STUN_MAGIC.to_be_bytes());
            key[4..].copy_from_slice(txid);
            for (i, b) in v6.octets().iter().enumerate() {
                value.push(b ^ key[i]);
            }
        }
    }
    let attr_len = 4 + value.len();
    let mut out = Vec::with_capacity(20 + attr_len);
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(attr_len as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC.to_be_bytes());
    out.extend_from_slice(txid);
    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(&value);
    out
}

/// Check if an inbound packet is a STUN Binding Request and return its 12-byte `txid`.
#[must_use]
pub fn parse_binding_request(buf: &[u8]) -> Option<[u8; 12]> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != BINDING_REQUEST || cookie != STUN_MAGIC {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&buf[8..20]);
    Some(txid)
}

/// Parse a STUN Binding Success Response and verify magic cookie + transaction ID.
#[must_use]
pub fn parse_binding_response(buf: &[u8], expected_txid: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != BINDING_SUCCESS || cookie != STUN_MAGIC || &buf[8..20] != expected_txid {
        return None;
    }
    let attrs_end = 20usize.saturating_add(msg_len).min(buf.len());
    let mut off = 20usize;
    let mut fallback_mapped = None;

    while off + 4 <= attrs_end {
        let attr_type = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([buf[off + 2], buf[off + 3]]));
        let val_start = off + 4;
        let val_end = val_start.saturating_add(attr_len);
        if val_end > attrs_end {
            break;
        }
        let val = &buf[val_start..val_end];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS {
            if let Some(addr) = decode_addr_attr(val, expected_txid, true) {
                return Some(addr);
            }
        } else if attr_type == ATTR_MAPPED_ADDRESS && fallback_mapped.is_none() {
            fallback_mapped = decode_addr_attr(val, expected_txid, false);
        }
        let padded = (attr_len + 3) & !3;
        off = val_start.saturating_add(padded);
    }
    fallback_mapped
}

fn decode_addr_attr(val: &[u8], txid: &[u8; 12], xor: bool) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ ((STUN_MAGIC >> 16) as u16)
    } else {
        raw_port
    };
    match family {
        0x01 if val.len() >= 8 => {
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = if xor { raw_ip ^ STUN_MAGIC } else { raw_ip };
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&STUN_MAGIC.to_be_bytes());
            key[4..].copy_from_slice(txid);
            let mut octets = [0u8; 16];
            for (i, &b) in val[4..20].iter().enumerate() {
                octets[i] = if xor { b ^ key[i] } else { b };
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// Query `server` on an already-bound `socket` so the mapped port matches the
/// socket used for subsequent UDP hole punching. Best-effort: returns `None` on timeout.
pub fn query_mapped_addr(
    socket: &UdpSocket,
    server: SocketAddr,
    rng: &mut dyn Randomness,
    timeout: Duration,
) -> Option<SocketAddr> {
    let mut txid = [0u8; 12];
    rng.fill(&mut txid);
    let req = encode_binding_request(&txid);

    let prev_timeout = socket.read_timeout().ok().flatten();
    let _ = socket.set_read_timeout(Some(timeout));
    let mut buf = [0u8; 512];
    let mut result = None;

    for _ in 0..RETRIES {
        if socket.send_to(&req, server).is_err() {
            break;
        }
        if let Ok((n, src)) = socket.recv_from(&mut buf) {
            if src == server {
                if let Some(mapped) = parse_binding_response(&buf[..n], &txid) {
                    result = Some(mapped);
                    break;
                }
            }
        }
    }

    let _ = socket.set_read_timeout(prev_timeout);
    result
}

/// Collect deduplicated usable interface candidate addresses bound to `bound.port()`
/// using safe `nix::ifaddrs::getifaddrs` (zero `unsafe`).
#[must_use]
pub fn collect_local_candidates(bound: SocketAddr, mapped: Option<SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if !bound.ip().is_unspecified() && is_usable_ip(&bound.ip()) && seen.insert(bound) {
        out.push(bound);
    }
    if let Ok(addrs) = nix::ifaddrs::getifaddrs() {
        for ifaddr in addrs {
            let Some(storage) = ifaddr.address else {
                continue;
            };
            let ip = if let Some(v4) = storage.as_sockaddr_in() {
                Some(IpAddr::V4(v4.ip()))
            } else {
                storage.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip()))
            };
            if let Some(ip) = ip {
                if is_usable_ip(&ip) {
                    let cand = SocketAddr::new(ip, bound.port());
                    if seen.insert(cand) {
                        out.push(cand);
                    }
                }
            }
        }
    }
    if let Some(ext) = mapped {
        if is_usable_ip(&ext.ip()) && seen.insert(ext) {
            out.push(ext);
        }
    }
    out
}

fn is_usable_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
                && !v6.is_multicast()
        }
    }
}
