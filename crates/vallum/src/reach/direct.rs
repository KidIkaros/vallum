// SPDX-License-Identifier: Apache-2.0

//! Direct peer-to-peer `VRM1` mailbox transport for same-LAN pairing.
//!
//! When both workstations share a LAN the blind rendezvous is pure
//! indirection: the offerer can serve the tiny single-slot mailbox itself,
//! and the joiner speaks to it at the beacon's source address. The wire codec
//! is the rendezvous server's own (`VRM1`); only the transport differs —
//! direct unicast UDP instead of length-prefixed TCP to a third party.
//!
//! UDP here carries the same frames the multicast beacon tier already carries
//! (which can exceed the 1500-byte path MTU on the larger suites and fragment
//! in flight). On a LAN fragment delivery is reliable in practice, and every
//! exchange below is retry-looped, so a lost datagram costs one round trip of
//! a one-shot human-timescale ceremony. Hostile or lossy paths are what the
//! rendezvous tier remains for.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use vallum_protocol::reach::{
    decode_mailbox_request, decode_mailbox_response, encode_mailbox_request,
    encode_mailbox_response, MailboxRequest, MailboxResponse, MAX_MAILBOX_PACKET,
};

use crate::Error;

/// Per-attempt response wait for direct mailbox requests.
const ATTEMPT_WAIT: Duration = Duration::from_millis(400);
/// Total budget for a direct write.
///
/// The peer's serving loop can be interleaved with a slow rendezvous poll on
/// the other transport, so a write must keep trying long past a single round
/// trip — while still bounding itself well inside the human-timescale
/// pairing timeout.
const PUT_BUDGET: Duration = Duration::from_secs(10);

/// The offerer's single-slot mailbox state for one pairing.
///
/// First-write-wins with idempotent retry, exactly like the rendezvous
/// server: a retransmitted `Put` is acked again, a conflicting one is refused.
/// Requests naming any other slot than the pairing's own are not the
/// pairing's business and are dropped without an answer.
#[derive(Debug)]
pub struct DirectMailbox {
    slot_id: [u8; 32],
    stages: [Option<Vec<u8>>; 3],
}

impl DirectMailbox {
    pub fn new(slot_id: &[u8; 32]) -> Self {
        Self {
            slot_id: *slot_id,
            stages: [None, None, None],
        }
    }

    /// Stage-1 payload seeding — the offerer's own `M1`, so a `Get` for it can
    /// be answered like any other stage.
    pub fn seed_m1(&mut self, m1: &[u8]) {
        self.stages[0] = Some(m1.to_vec());
    }

    /// Whether stage 2 (the join answer) has arrived.
    pub fn has_m2(&self) -> bool {
        self.stages[1].is_some()
    }

    /// The recorded stage-2 payload, when present.
    pub fn m2(&self) -> Option<&[u8]> {
        self.stages[1].as_deref()
    }

    /// Stage-3 payload seeding — the confirmation the joiner polls for.
    pub fn seed_m3(&mut self, m3: &[u8]) {
        self.stages[2] = Some(m3.to_vec());
    }

    /// Handle one request, returning the response to send back — or `None`
    /// when the request names a foreign slot and deserves no answer at all.
    pub fn handle(&mut self, req: &MailboxRequest) -> Option<MailboxResponse> {
        let (slot_id, stage) = match req {
            MailboxRequest::Put { slot_id, stage, .. } => (slot_id, stage),
            MailboxRequest::Get { slot_id, stage } => (slot_id, stage),
            _ => return None,
        };
        if slot_id != &self.slot_id {
            return None;
        }
        if !(1..=3).contains(stage) {
            return Some(MailboxResponse::Error(2));
        }
        let cell = &mut self.stages[usize::from(stage - 1)];
        match req {
            MailboxRequest::Put { payload, .. } => match cell {
                None => {
                    *cell = Some(payload.clone());
                    Some(MailboxResponse::Ok)
                }
                Some(existing) if *existing == *payload => Some(MailboxResponse::Ok),
                Some(_) => Some(MailboxResponse::Conflict),
            },
            MailboxRequest::Get { .. } => match cell {
                Some(data) => Some(MailboxResponse::Payload(data.clone())),
                None => Some(MailboxResponse::NotFound),
            },
            _ => None,
        }
    }
}

/// Serve one inbound datagram against the mailbox, answering the source when
/// the store produced a response. Returns what the store decided so the
/// caller can observe stage-2 arrival and stage-3 delivery.
pub fn serve_datagram(
    sock: &UdpSocket,
    mailbox: &mut DirectMailbox,
    datagram: &[u8],
    source: SocketAddr,
) -> Option<MailboxResponse> {
    let req = decode_mailbox_request(datagram).ok()?;
    let resp = mailbox.handle(&req)?;
    if let Ok(bytes) = encode_mailbox_response(&resp) {
        let _ = sock.send_to(&bytes, source);
    }
    Some(resp)
}

/// Read any pending datagrams the way the serving loops do: a bounded recv
/// that reports `(datagram, source)` or nothing when the wait expires.
pub fn recv_bounded(
    sock: &UdpSocket,
    wait: Duration,
    buf: &mut [u8],
) -> Option<(usize, SocketAddr)> {
    let _ = sock.set_read_timeout(Some(wait));
    match sock.recv_from(buf) {
        Ok((n, src)) => Some((n, src)),
        Err(_) => None,
    }
}

/// Receive the next mailbox response that actually comes from `server`,
/// ignoring stray datagrams and foreign sources, or `None` when `wait`
/// expires first.
fn await_response(sock: &UdpSocket, server: SocketAddr, wait: Duration) -> Option<MailboxResponse> {
    let deadline = Instant::now() + wait;
    let mut buf = vec![0u8; MAX_MAILBOX_PACKET];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let (n, src) = recv_bounded(sock, remaining, &mut buf)?;
        if src != server {
            continue;
        }
        if let Ok(resp) = decode_mailbox_response(&buf[..n]) {
            return Some(resp);
        }
    }
}

/// Store a mailbox stage payload directly on the serving peer over unicast UDP.
///
/// The direct analogue of [`crate::reach::rendezvous::mailbox_put`]: same
/// wire codec, same first-write-wins semantics, no third party. Retries cover
/// datagram loss; a conflicting occupation of the slot fails immediately.
pub fn mailbox_put_direct(
    sock: &UdpSocket,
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

    let deadline = Instant::now() + PUT_BUDGET;
    while Instant::now() < deadline {
        if sock.send_to(&pkt, server).is_err() {
            continue;
        }
        match await_response(sock, server, ATTEMPT_WAIT) {
            Some(MailboxResponse::Ok) => return Ok(()),
            Some(MailboxResponse::Conflict) => {
                return Err(Error::Usage(
                    "peer mailbox slot is occupied by a different payload".to_owned(),
                ));
            }
            _ => {}
        }
    }
    Err(Error::Usage(format!(
        "peer at {server} did not acknowledge the direct mailbox write"
    )))
}

/// Poll `(slot_id, stage)` on the serving peer over unicast UDP until bytes
/// arrive or `timeout` elapses — the direct analogue of
/// [`crate::reach::rendezvous::mailbox_get`].
pub fn mailbox_get_direct(
    sock: &UdpSocket,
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
        if sock.send_to(&pkt, server).is_err() {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Some(MailboxResponse::Payload(bytes)) =
            await_response(sock, server, remaining.min(ATTEMPT_WAIT))
        {
            return Ok(bytes);
        }
    }
    Err(Error::Usage(format!(
        "timed out waiting for peer message stage {stage} from {server}"
    )))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn put(slot: [u8; 32], stage: u8, payload: &[u8]) -> MailboxRequest {
        MailboxRequest::Put {
            slot_id: slot,
            stage,
            payload: payload.to_vec(),
        }
    }

    fn get(slot: [u8; 32], stage: u8) -> MailboxRequest {
        MailboxRequest::Get {
            slot_id: slot,
            stage,
        }
    }

    #[test]
    fn direct_mailbox_is_first_write_wins_with_idempotent_retry() {
        let slot = [3u8; 32];
        let mut mb = DirectMailbox::new(&slot);
        assert!(matches!(
            mb.handle(&put(slot, 2, b"join")),
            Some(MailboxResponse::Ok)
        ));
        assert!(matches!(
            mb.handle(&put(slot, 2, b"join")),
            Some(MailboxResponse::Ok),
        ));
        assert!(matches!(
            mb.handle(&put(slot, 2, b"impostor")),
            Some(MailboxResponse::Conflict)
        ));
        assert!(mb.has_m2());
        assert_eq!(mb.m2(), Some(&b"join"[..]));
    }

    #[test]
    fn direct_mailbox_gets_reflect_seeded_and_missing_stages() {
        let slot = [4u8; 32];
        let mut mb = DirectMailbox::new(&slot);
        mb.seed_m1(b"offer");
        match mb.handle(&get(slot, 1)) {
            Some(MailboxResponse::Payload(bytes)) => assert_eq!(bytes, b"offer"),
            other => panic!("stage 1 must be served after seeding: {other:?}"),
        }
        assert!(matches!(
            mb.handle(&get(slot, 3)),
            Some(MailboxResponse::NotFound)
        ));
        mb.seed_m3(b"confirm");
        match mb.handle(&get(slot, 3)) {
            Some(MailboxResponse::Payload(bytes)) => assert_eq!(bytes, b"confirm"),
            other => panic!("stage 3 must be served after seeding: {other:?}"),
        }
    }

    #[test]
    fn direct_mailbox_ignores_foreign_slots_and_bad_stages() {
        let slot = [5u8; 32];
        let foreign = [9u8; 32];
        let mut mb = DirectMailbox::new(&slot);
        assert!(mb.handle(&put(foreign, 2, b"join")).is_none());
        assert!(mb.handle(&get(foreign, 1)).is_none());
        assert!(!mb.has_m2(), "a foreign write must not fill the slot");
        assert!(matches!(
            mb.handle(&put(slot, 4, b"out of range")),
            Some(MailboxResponse::Error(2))
        ));
    }

    #[test]
    fn direct_udp_round_trip_put_then_get() {
        // The serving half and the client halves meeting on loopback: a put
        // is acknowledged, and a polling get rides over the moment the
        // offerer seeds stage 3 — the real pairing's choreography, where the
        // joiner is already polling while the confirmation is computed.
        let server_sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let slot = [6u8; 32];

        let server = std::thread::spawn(move || {
            let mut mb = DirectMailbox::new(&slot);
            let mut buf = vec![0u8; MAX_MAILBOX_PACKET];
            // Serve the put plus the stream of polling gets; stage 3 does not
            // exist for the first polls, then the seed lands and the answer
            // changes to the payload — exactly the offerer's timeline.
            let mut datagrams = 0;
            while datagrams < 4 {
                let Some((n, src)) = recv_bounded(&server_sock, Duration::from_secs(3), &mut buf)
                else {
                    break;
                };
                datagrams += 1;
                serve_datagram(&server_sock, &mut mb, &buf[..n], src);
                if datagrams == 3 {
                    mb.seed_m3(b"m3-bytes");
                }
            }
            mb
        });

        mailbox_put_direct(&client_sock, server_addr, &slot, 2, b"the-join".to_vec()).unwrap();
        let bytes = mailbox_get_direct(&client_sock, server_addr, &slot, 3, Duration::from_secs(3))
            .unwrap();
        assert_eq!(bytes, b"m3-bytes");
        let mb = server.join().unwrap();
        assert_eq!(mb.m2(), Some(&b"the-join"[..]));
    }
}
