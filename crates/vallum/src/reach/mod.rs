// SPDX-License-Identifier: Apache-2.0

//! Vallum Reach network drivers (`ADR-0061`):
//!
//! 1. Tier 1 (`lan`): encrypted same-LAN UDP multicast presence.
//! 2. Tier 2 (`stun`, `punch`): STUN-mapped candidate discovery and simultaneous
//!    authenticated `VRP1` UDP hole punching.
//! 3. Tier 3 (`dns`): PQConnect-style `_vallum.<domain>` self-certifying DNS TXT lookup.
//! 4. Tier 4 (`relay`): blind `VRM1` rendezvous mailbox, built-in STUN responder, and
//!    opaque `VRR1` UDP datagram forwarder with zero key visibility.

pub mod dns;
pub mod lan;
pub mod punch;
pub mod relay;
pub mod stun;
