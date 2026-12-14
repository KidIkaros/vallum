// SPDX-License-Identifier: Apache-2.0

//! Tier 1 Same-LAN encrypted presence beacons (`239.255.73.17:51822`).
//!
//! The beacon is more than discovery: because it leaves from the pairing
//! socket itself, its source address *is* the offerer's direct mailbox
//! address. A same-LAN joiner learns everything it needs to speak to the
//! offerer with no third party involved — the zero-infrastructure shape of
//! `vallum reach`.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use vallum_protocol::reach::{
    decode_mailbox_request, encode_mailbox_request, MailboxRequest, MAX_MAILBOX_PACKET,
};

/// Multicast group reserved for same-LAN Vallum Reach discovery.
pub const LAN_MULTICAST_ADDR: SocketAddrV4 =
    SocketAddrV4::new(Ipv4Addr::new(239, 255, 73, 17), 51822);

/// Configure a pairing socket as a beacon sender.
///
/// TTL 1 confines the beacon to the local network segment — the tier's whole
/// premise. The multicast egress interface follows the socket's bound
/// address, so the beacon's source (which the joiner will treat as the direct
/// mailbox address) is the address the pairing socket actually serves.
/// Loopback stays on so two processes on one machine pair exactly like two
/// machines on one LAN.
pub fn prepare_beacon_sender(sock: &UdpSocket) {
    let _ = sock.set_multicast_ttl_v4(1);
    let _ = sock.set_multicast_loop_v4(true);
}

/// Best-effort single multicast beacon carrying an encrypted `M1` payload for
/// `slot_id`, sent from the pairing socket so the source address doubles as
/// the offerer's direct mailbox endpoint. Silently ignored if the send fails.
pub fn announce_m1(sock: &UdpSocket, slot_id: &[u8; 32], m1: &[u8]) {
    let Ok(pkt) = encode_mailbox_request(&MailboxRequest::Put {
        slot_id: *slot_id,
        stage: 1,
        payload: m1.to_vec(),
    }) else {
        return;
    };
    let _ = sock.send_to(&pkt, SocketAddr::V4(LAN_MULTICAST_ADDR));
}

/// A persistent listener on the LAN discovery group.
///
/// One socket for the whole pairing wait rather than a rebind per poll:
/// nothing is missed between polls, and `SO_REUSEADDR` (set before bind, the
/// multicast-listener idiom std cannot express) lets co-hosted listeners — a
/// second pairing, a local rendezvous — coexist instead of failing silently.
pub struct LanM1Listener {
    sock: UdpSocket,
}

impl std::fmt::Debug for LanM1Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanM1Listener").finish_non_exhaustive()
    }
}

impl LanM1Listener {
    /// Bind the discovery port and join the group. Returns `None` when the
    /// host cannot multicast-listen at all (containers, loopback-only hosts) —
    /// LAN discovery then degrades to the rendezvous tier exactly as before.
    #[must_use]
    pub fn bind() -> Option<Self> {
        use nix::sys::socket::{
            bind as nix_bind, setsockopt, socket, sockopt, AddressFamily, SockFlag, SockType,
            SockaddrIn,
        };
        use std::os::fd::AsRawFd;

        let fd = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::empty(),
            None,
        )
        .ok()?;
        if setsockopt(&fd, sockopt::ReuseAddr, &true).is_err() {
            return None;
        }
        let any = SockaddrIn::new(0, 0, 0, 0, LAN_MULTICAST_ADDR.port());
        if nix_bind(fd.as_raw_fd(), &any).is_err() {
            return None;
        }
        let sock = UdpSocket::from(fd);
        if sock
            .join_multicast_v4(LAN_MULTICAST_ADDR.ip(), &Ipv4Addr::UNSPECIFIED)
            .is_err()
        {
            return None;
        }
        Some(Self { sock })
    }

    /// Listen briefly for a matching LAN multicast `M1` beacon for `slot_id`.
    ///
    /// On a match returns the encrypted payload and the beacon's source
    /// address — the offerer's direct mailbox endpoint, by the construction
    /// in [`announce_m1`].
    #[must_use]
    pub fn poll(&self, slot_id: &[u8; 32], timeout: Duration) -> Option<(Vec<u8>, SocketAddr)> {
        let _ = self.sock.set_read_timeout(Some(Duration::from_millis(120)));
        let deadline = Instant::now() + timeout;
        let mut buf = vec![0u8; MAX_MAILBOX_PACKET];

        while Instant::now() < deadline {
            if let Ok((n, src)) = self.sock.recv_from(&mut buf) {
                if let Ok(MailboxRequest::Put {
                    slot_id: got_slot,
                    stage: 1,
                    payload,
                }) = decode_mailbox_request(&buf[..n])
                {
                    if &got_slot == slot_id {
                        return Some((payload, src));
                    }
                }
            }
        }
        None
    }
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
