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
