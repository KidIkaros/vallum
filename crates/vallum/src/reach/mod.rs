// SPDX-License-Identifier: Apache-2.0

//! Vallum Reach network drivers (`ADR-0061`):
//!
//! 1. Tier 1 (`lan`): encrypted same-LAN UDP multicast presence.
//! 2. Tier 2 (`stun`, `punch`): STUN-mapped candidate discovery and authenticated
//!    `VRP2` direct-path validation.
//! 3. Tier 3 (`dns`): PQConnect-style `_vallum.<domain>` self-certifying DNS TXT lookup.
//! 4. Rendezvous (`rendezvous`): blind `VRM1` mailbox and built-in STUN responder.
//!    Data-plane relaying is outside the Vallum protocol boundary; if no direct
//!    candidate pair validates, Reach fails explicitly.

pub mod direct;
pub mod dns;
pub mod lan;
pub mod migration;
pub mod punch;
pub mod rendezvous;
pub mod state;
pub mod stun;

/// The three `VRM1` mailbox stages of a pairing exchange, in wire order.
pub const STAGE_OFFER: u8 = 1;
pub const STAGE_JOIN: u8 = 2;
pub const STAGE_CONFIRM: u8 = 3;

/// Where a pairing's mailbox lives. The pairing protocol is transport-
/// agnostic `VRM1`; the only question per transport is who answers a
/// `(slot, stage)` request. Naming that boundary once lets the exchange
/// choreography read as one algorithm over two transports instead of
/// duplicating the request/poll loops per transport.
pub trait MailboxClient {
    /// Store `payload` at `(slot_id, stage)`.
    fn put(&self, slot_id: &[u8; 32], stage: u8, payload: Vec<u8>) -> Result<(), MailboxCallError>;

    /// Fetch `(slot_id, stage)` once; `Ok(None)` means "not there yet".
    fn get_once(
        &self,
        slot_id: &[u8; 32],
        stage: u8,
        wait: std::time::Duration,
    ) -> Result<Option<Vec<u8>>, MailboxCallError>;
}

/// Transport-level failure, named after the boundary it crosses so the
/// choreography can translate it into the exchange's user-facing error.
#[derive(Debug)]
pub enum MailboxCallError {
    /// Transient: the peer did not answer this attempt, a rate limit asked
    /// for back-off, or the transport dropped the request. Polling continues
    /// until the ceremony deadline.
    Retry(String),
    /// The peer refused the request itself — a conflicting mailbox write or
    /// a rejected payload. Retrying cannot change the answer, so the
    /// exchange fails immediately with the reason.
    Refused(String),
}

impl std::fmt::Display for MailboxCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retry(why) | Self::Refused(why) => f.write_str(why),
        }
    }
}

impl From<MailboxCallError> for crate::Error {
    fn from(error: MailboxCallError) -> Self {
        crate::Error::Usage(error.to_string())
    }
}
