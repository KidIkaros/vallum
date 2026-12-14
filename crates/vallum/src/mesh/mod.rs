// SPDX-License-Identifier: Apache-2.0

//! The enrolled-peer mesh (product ADR-0069).
//!
//! The daemon stays a tunnel. Everything here is coordination: a bulletin
//! board on the server's overlay address, self-signed presence descriptors,
//! fingerprint pinning, and — in later increments — the relay allocations,
//! key exchange, and migration wiring that take client-to-client traffic
//! end-to-end encrypted and then direct.
//!
//! The worst-case adversary is the server itself at distribution time, and
//! the posture is detection-by-default: fingerprints are pinned on first
//! sight and changes are loud. Nothing in this module is trusted merely
//! because the board said it.

pub mod agent;
pub mod board;
pub mod descriptor;
pub mod fingerprint;
pub mod pins;
pub mod proto;
pub mod serve;

pub use agent::run as run_agent;
