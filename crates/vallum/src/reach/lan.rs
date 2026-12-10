// SPDX-License-Identifier: Apache-2.0

//! Tier 1 Same-LAN encrypted presence beacons (`239.255.73.17:51822`).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use vallum_protocol::reach::{
    decode_mailbox_request, encode_mailbox_request, MailboxRequest, MAX_MAILBOX_PACKET,
};

/// Multicast group reserved for same-LAN Vallum Reach discovery.
pub const LAN_MULTICAST_ADDR: SocketAddrV4 =
    SocketAddrV4::new(Ipv4Addr::new(239, 255, 73, 17), 51822);

/// Best-effort single multicast beacon carrying an encrypted `M1` payload for `slot_id`.
/// Silently ignored if multicast is unavailable (containers, loopback-only hosts).
pub fn announce_m1(slot_id: &[u8; 32], m1: &[u8]) {
    let Ok(pkt) = encode_mailbox_request(&MailboxRequest::Put {
        slot_id: *slot_id,
        stage: 1,
        payload: m1.to_vec(),
    }) else {
        return;
    };
    if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        let _ = sock.set_multicast_ttl_v4(1);
        let _ = sock.send_to(&pkt, SocketAddr::V4(LAN_MULTICAST_ADDR));
    }
}

/// Listen briefly for a matching LAN multicast `M1` beacon for `slot_id`.
/// Returns `None` cleanly if multicast cannot bind or no beacon arrives within `timeout`.
#[must_use]
pub fn poll_lan_m1(slot_id: &[u8; 32], timeout: Duration) -> Option<Vec<u8>> {
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(
        Ipv4Addr::UNSPECIFIED,
        LAN_MULTICAST_ADDR.port(),
    )) else {
        return None;
    };
    if sock
        .join_multicast_v4(LAN_MULTICAST_ADDR.ip(), &Ipv4Addr::UNSPECIFIED)
        .is_err()
    {
        return None;
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; MAX_MAILBOX_PACKET];

    while Instant::now() < deadline {
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if let Ok(MailboxRequest::Put {
                slot_id: got_slot,
                stage: 1,
                payload,
            }) = decode_mailbox_request(&buf[..n])
            {
                if &got_slot == slot_id {
                    return Some(payload);
                }
            }
        }
    }
    None
}

/// Pick the IPv4 address the kernel would use for an internet destination.
///
/// A UDP `connect` does not send a packet; it only asks the routing table for
/// a source selection. If there is no default route, fall back to the first
/// usable interface address so same-LAN use can still be attempted. Shared by
/// the reach pairing socket bind and the migration composition's exact-local
/// substitution — both need the same answer to "which address of mine would a
/// peer actually see".
#[must_use]
pub fn primary_ipv4() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    if probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).is_ok() {
        if let Ok(local) = probe.local_addr() {
            if let std::net::IpAddr::V4(ip) = local.ip() {
                if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                    return Some(ip);
                }
            }
        }
    }
    first_interface_ipv4()
}

fn first_interface_ipv4() -> Option<Ipv4Addr> {
    let addrs = nix::ifaddrs::getifaddrs().ok()?;
    for ifaddr in addrs {
        let Some(storage) = ifaddr.address else {
            continue;
        };
        if let Some(v4) = storage.as_sockaddr_in() {
            let ip = v4.ip();
            if !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_link_local()
                && !ip.is_multicast()
            {
                return Some(ip);
            }
        }
    }
    None
}
