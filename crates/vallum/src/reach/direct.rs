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

use crate::reach::{MailboxCallError, MailboxClient, STAGE_CONFIRM, STAGE_JOIN, STAGE_OFFER};

/// Per-attempt response wait for direct mailbox requests.
const ATTEMPT_WAIT: Duration = Duration::from_millis(400);
/// Total budget for a direct write.
///
/// The peer's serving loop can be interleaved with a slow rendezvous poll on
/// the other transport, so a write must keep trying long past a single round
/// trip — while still bounding itself well inside the human-timescale
/// pairing timeout.
const PUT_BUDGET: Duration = Duration::from_secs(10);
/// Serving-loop recv cadence and the quiet window after a stage-3 delivery.
const SERVE_TICK: Duration = Duration::from_millis(150);
const QUIET_AFTER_DELIVERY: Duration = Duration::from_secs(2);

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
        self.stages[usize::from(STAGE_OFFER - 1)] = Some(m1.to_vec());
    }

    /// The recorded stage-2 payload, removing it — the caller observes the
    /// arrival exactly once and owns the bytes. Taking rather than
    /// peek-then-fetch removes the temporal coupling of asking "has it
    /// arrived?" and "what is it?" as two separate calls.
    fn take_m2(&mut self) -> Option<Vec<u8>> {
        self.stages[usize::from(STAGE_JOIN - 1)].take()
    }

    /// Stage-3 payload seeding — the confirmation the joiner polls for.
    pub fn seed_m3(&mut self, m3: &[u8]) {
        self.stages[usize::from(STAGE_CONFIRM - 1)] = Some(m3.to_vec());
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
        if !(STAGE_OFFER..=STAGE_CONFIRM).contains(stage) {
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

    /// Serve one pending inbound datagram, answering the source. Returns
    /// `(source, stage2)`, where `stage2` is `Some(payload)` when the
    /// datagram delivered the join answer — and `source` is then the joiner's
    /// mailbox endpoint, exactly where it will poll stage 3. An answered
    /// request without stage 2 (a poll, an idempotent retry) returns
    /// `(source, None)`; nothing pending, or a foreign/garbage datagram, is
    /// `None`.
    pub fn serve_pending(
        &mut self,
        sock: &UdpSocket,
        wait: Duration,
    ) -> Option<(SocketAddr, Option<Vec<u8>>)> {
        let mut buf = vec![0u8; MAX_MAILBOX_PACKET];
        let (n, src) = recv_bounded(sock, wait, &mut buf)?;
        serve_datagram(sock, self, &buf[..n], src)?;
        Some((src, self.take_m2()))
    }

    /// Serve stage 3 until the joiner goes quiet, a probe proves it has moved
    /// on to path validation, or the deadline expires.
    ///
    /// The joiner polls stage 3 continuously and stops the moment it has the
    /// payload, so silence after a delivery is the delivery confirmation UDP
    /// does not provide: every further retransmitted `Get` is answered again
    /// until then. The deadline is the failure-or-success backstop — a joiner
    /// that never asks at all must not hold the offerer forever, and a joiner
    /// that gave up already failed its own side.
    ///
    /// One exit is sharper than silence: a datagram that is not a mailbox
    /// frame at all can only be a `VRP2` probe — which the joiner cannot send
    /// before it holds stage 3. After the first delivery, its arrival is proof
    /// the mailbox phase is over, and serving any longer would only eat probes
    /// the path validation is waiting for. One datagram is sacrificed to learn
    /// that; the rest of the probe stream reaches `establish_path` intact.
    pub fn serve_until_delivered(&mut self, sock: &UdpSocket, timeout: Duration) {
        let deadline = Instant::now() + timeout.min(Duration::from_secs(20));
        let mut delivered = false;
        let mut last_get: Option<Instant> = None;
        let mut buf = vec![0u8; MAX_MAILBOX_PACKET];

        while Instant::now() < deadline {
            if delivered && last_get.is_some_and(|at| at.elapsed() >= QUIET_AFTER_DELIVERY) {
                return;
            }
            let Some((n, src)) = recv_bounded(sock, SERVE_TICK, &mut buf) else {
                continue;
            };
            let Ok(req) = decode_mailbox_request(&buf[..n]) else {
                if delivered {
                    return;
                }
                // Before the first delivery a non-mailbox datagram cannot be
                // a probe — the joiner has nothing to probe with yet — so it
                // is noise, and serving continues.
                continue;
            };
            // Answer anything the mailbox recognizes, but only stage-3 polls
            // drive the delivery bookkeeping — a retransmitted stage-2 write
            // is just the ack-loss retry and says nothing about stage 3.
            if let MailboxRequest::Get { stage, .. } = req {
                if stage == STAGE_CONFIRM {
                    last_get = Some(Instant::now());
                }
            }
            if let Some(MailboxResponse::Payload(_)) = serve_datagram(sock, self, &buf[..n], src) {
                delivered = true;
            }
        }
    }
}

/// Read any pending datagram with a bounded wait, or nothing.
fn recv_bounded(sock: &UdpSocket, wait: Duration, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
    let _ = sock.set_read_timeout(Some(wait));
    match sock.recv_from(buf) {
        Ok((n, src)) => Some((n, src)),
        Err(_) => None,
    }
}

/// Serve one inbound datagram against `mailbox`, answering the source when
/// the store produced a response.
fn serve_datagram(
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

/// The direct transport as a [`MailboxClient`]: a pairing socket plus the
/// peer's mailbox address, learned from the beacon source.
#[derive(Debug)]
pub struct DirectClient<'a> {
    /// The pairing socket the exchange shares with path validation.
    pub sock: &'a UdpSocket,
    /// The serving peer's mailbox address (the beacon source).
    pub server: SocketAddr,
}

impl MailboxClient for DirectClient<'_> {
    fn put(&self, slot_id: &[u8; 32], stage: u8, payload: Vec<u8>) -> Result<(), MailboxCallError> {
        let pkt = encode_mailbox_request(&MailboxRequest::Put {
            slot_id: *slot_id,
            stage,
            payload,
        })
        .map_err(|e| MailboxCallError::Refused(format!("mailbox encode: {e}")))?;

        let deadline = Instant::now() + PUT_BUDGET;
        while Instant::now() < deadline {
            if self.sock.send_to(&pkt, self.server).is_err() {
                continue;
            }
            match await_response(self.sock, self.server, ATTEMPT_WAIT) {
                Some(MailboxResponse::Ok) => return Ok(()),
                Some(MailboxResponse::Conflict) => {
                    return Err(MailboxCallError::Refused(
                        "peer mailbox slot is occupied by a different payload".to_owned(),
                    ));
                }
                _ => {}
            }
        }
        Err(MailboxCallError::Unreachable(format!(
            "peer at {} did not acknowledge the direct mailbox write",
            self.server
        )))
    }

    fn get_once(
        &self,
        slot_id: &[u8; 32],
        stage: u8,
        wait: Duration,
    ) -> Result<Option<Vec<u8>>, MailboxCallError> {
        let pkt = encode_mailbox_request(&MailboxRequest::Get {
            slot_id: *slot_id,
            stage,
        })
        .map_err(|e| MailboxCallError::Refused(format!("mailbox encode: {e}")))?;

        if self.sock.send_to(&pkt, self.server).is_err() {
            std::thread::sleep(Duration::from_millis(50));
            return Ok(None);
        }
        match await_response(self.sock, self.server, wait) {
            Some(MailboxResponse::Payload(bytes)) => Ok(Some(bytes)),
            _ => Ok(None),
        }
    }
}

/// Poll `(slot_id, stage)` through any [`MailboxClient`] until bytes arrive
/// or `timeout` elapses. Not-found is normal until the peer publishes; a
/// refused request fails immediately; silence retries to the deadline.
pub fn get_until<C: MailboxClient + ?Sized>(
    client: &C,
    slot_id: &[u8; 32],
    stage: u8,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, MailboxCallError> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(payload) = client.get_once(slot_id, stage, timeout.min(ATTEMPT_WAIT))? {
            return Ok(Some(payload));
        }
    }
    Ok(None)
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
        assert!(mb.take_m2().is_some());
        assert!(mb.take_m2().is_none(), "take observes the arrival once");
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
        assert!(
            mb.take_m2().is_none(),
            "a foreign write must not fill the slot"
        );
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
            // Serve the put plus the stream of polling gets; stage 3 does not
            // exist for the first polls, then the seed lands and the answer
            // changes to the payload — exactly the offerer's timeline. The
            // put arrives first and brings the join payload with it.
            let mut served_m2 = None;
            for served in 0..4 {
                let Some((_, m2)) = mb.serve_pending(&server_sock, Duration::from_secs(3)) else {
                    break;
                };
                if let Some(m2) = m2 {
                    served_m2 = Some(m2);
                }
                if served == 2 {
                    mb.seed_m3(b"m3-bytes");
                }
            }
            served_m2
        });

        let client = DirectClient {
            sock: &client_sock,
            server: server_addr,
        };
        client.put(&slot, 2, b"the-join".to_vec()).unwrap();
        let bytes = get_until(&client, &slot, 3, Duration::from_secs(3))
            .unwrap()
            .expect("stage 3 arrives within the poll budget");
        assert_eq!(bytes, b"m3-bytes");
        let served_m2 = server.join().unwrap();
        assert_eq!(served_m2.as_deref(), Some(&b"the-join"[..]));
    }

    #[test]
    fn get_until_returns_none_when_the_stage_never_arrives() {
        let server_sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client_sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = DirectClient {
            sock: &client_sock,
            server: server_sock.local_addr().unwrap(),
        };
        assert!(
            get_until(&client, &[8u8; 32], 3, Duration::from_millis(300))
                .unwrap()
                .is_none()
        );
    }

    /// The serve loop must stop eating probes the moment the joiner proves it
    /// holds stage 3. A datagram that is not a mailbox frame after the first
    /// delivery can only be a VRP2 probe, and exiting there keeps the rest of
    /// the validation stream intact — the near-simultaneous-start race.
    #[test]
    fn serve_until_delivered_exits_on_the_first_probe_after_delivery() {
        let server_sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let slot = [7u8; 32];

        let server = std::thread::spawn(move || {
            let mut mailbox = DirectMailbox::new(&slot);
            mailbox.seed_m3(b"m3");
            mailbox.serve_until_delivered(&server_sock, Duration::from_secs(5));
        });

        // One stage-3 poll: the delivery the loop watches for.
        let poll = encode_mailbox_request(&MailboxRequest::Get {
            slot_id: slot,
            stage: STAGE_CONFIRM,
        })
        .unwrap();
        let started = Instant::now();
        client_sock.send_to(&poll, server_addr).unwrap();
        let mut buf = vec![0u8; MAX_MAILBOX_PACKET];
        let (n, _) = client_sock.recv_from(&mut buf).expect("delivered payload");
        assert!(matches!(
            decode_mailbox_response(&buf[..n]),
            Ok(MailboxResponse::Payload(_))
        ));

        // A non-mailbox datagram afterward is the probe proof. The loop must
        // exit on it; a serve loop that instead kept draining would sit in
        // recv until its 5s deadline, so the join timing is the assertion —
        // a silent recv timeout on the client side could not distinguish
        // "exited" from "consumed and ignored".
        client_sock
            .send_to(b"VRP2-probe-not-mailbox", server_addr)
            .unwrap();
        server.join().unwrap();
        let exited_in = started.elapsed();
        assert!(
            exited_in < Duration::from_secs(2),
            "the serve loop kept consuming for {exited_in:?} instead of exiting on the probe"
        );
    }
}
