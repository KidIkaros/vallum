# ADR-0064: Tunnel migration-validation composition — reach-paired roaming in two phases

**Date:** 2026-12-10
**Status:** agent default — pending operator ratification (implementation proceeding per in-session operator direction; D1 and D4 explicitly flagged below for the operator's ruling)
**Deciders**: agent design; operator direction in-session to attempt full implementation
**Builds on:** ADR-0063 (the v0.4.0 pin-forward that made passive roaming fail-closed), vallum-protocol ADR-0064/0065 (validation state machine, composition boundary)

## Context

Since the v0.4.0 pin-forward (ADR-0063), endpoint migration is deliberately fail-closed: authenticated payload traffic arriving from a new outer tuple produces an `EndpointValidationRequired` action, the daemon logs it once per tuple, and nothing migrates. A laptop that changes networks mid-session stays reachable only because handshakes re-establish; passive roaming — the property WireGuard users expect — is gone.

Protocol `v0.4.0` ships the machinery to restore it honestly: `MigrationValidator` (sans-IO state machine) and `MigrationProbeDriver` (wire encoder/decoder) in `vallum-reach`, plus an explicit `EndpointValidated` tunnel event as the only data-plane commit path. Protocol ADR-0065 §4 assigns the composition layer — this product — ownership of:

- Reach path keys and exchange roles;
- validation epochs;
- exact local destination metadata;
- migration driver instances;
- anti-amplification byte accounting;
- mapping Reach success back to the correct tunnel peer.

None of that exists in the product today. This ADR is the composition design; implementation follows in the increments set out at the end.

### Facts established during design (verified against the v0.4.0 sources and this tree)

1. **The path key is pairing-scoped and currently dropped.** `vallum reach` derives `vallum:reach:pathkey:v3` from the CPace exchange, uses it for the `VRP2` path validation, and then discards it. Enrolment writes identity keys and an endpoint — nothing else. Migration validation after pairing therefore has no key material at all today.
2. **Exact-path identifiers are directional and challenger-owned.** `exact_path_id(suite, epoch, local, remote)` is a public hash of the tuple in one side's perspective; the probe's unpredictability lives in the AEAD under the path key, not in the identifier. The responding side echoes the identifier it received rather than recomputing a mirror image. Consequence: the two sides do **not** need to agree on each other's local tuples, and validation epochs do **not** need bilateral continuity across restarts — each validation transaction is self-contained in the challenger's perspective. (This reading must be pinned by an integration test, not trusted as prose.)
3. **The reach pairing socket binds a specific interface address** (`primary_ipv4_addr`), so pairing-time exact tuples are already precise. The tunnel daemon, by contrast, binds a wildcard or configured address and reports `socket.local_addr()` as `local` — for a wildcard bind that is `0.0.0.0:port`, which is *not* the exact receiving tuple on a multihomed host.
4. **`recvmsg`/`recvmmsg` are deliberately absent from the seccomp profile.** `sandbox.rs` documents that nothing in the crate calls them and none is allowed. Capturing per-packet local destination addresses on Linux requires `IP_PKTINFO` ancillary data, which only `recvmsg`-family calls deliver.
5. **Statically configured peers have no path key and no pairing role.** They can never participate in reach-derived migration validation.
6. **`EndpointValidated` commits exist in the tunnel API today**; `pin_endpoint` peers are exempt from validation triggers entirely, and the tunnel already rate-limits trigger emission per peer.

## Decision

### D1 — The pairing path key becomes a persisted per-peer secret, scoped and labelled as migration-only

After a successful reach pairing, both sides persist the 32-byte path key plus their pairing role in a root-owned `0600` state file beside the config (e.g. `/etc/vallum/<iface>.reach-state` on clients; one record per enrolled peer on servers, inside the existing enrolment flow). The file format carries a schema version and the peer's public-line fingerprint as the lookup key — **not** the tuple or epoch, which are runtime state (see D3).

The key is symmetric and shared: either side's copy can forge migration evidence for the pair. That is exactly the trust a pairing peer already has — the alternative (deriving migration keys from tunnel session keys) requires a protocol change v0.4.0 does not offer. Rotation happens naturally on re-pairing; `reach`-state is revoked when the peer is removed.

**This is the decision the operator must ratify**: it is the first time pairing material outlives pairing. The secrecy bar is the same as the tunnel private keys it sits beside, and the file inherits the same backup/exclusion treatment (`vallum-desk-backup` and the `.key` handling are the precedent).

### D2 — Roaming is restored for reach-paired peers only; static peers stay fail-closed by design

A per-peer `MigrationProbeDriver` instance is created lazily in the daemon's composition layer the first time a validation trigger fires for a peer whose reach-state exists. Statically configured peers (hand-written configs, `peer add` bundles, site-to-site) have no path key: their triggers keep logging fail-closed, and the operator's mobility answer is either `pin_endpoint` plus reconfiguration or re-pairing via reach. This is a deliberate narrowing, not a regression to be papered over: passive first-packet roaming was the insecure default the protocol removed, and reach pairing is the product's key-agreement ceremony for exactly this material.

### D3 — Validators instantiate against the tunnel's committed endpoint, not pairing history

The pairing-validated path belongs to the temporary pairing socket (the ephemeral tuple the reach exchange punched), not to the long-lived tunnel socket. The composition therefore does **not** carry pairing tuples forward. Instead: when the tunnel reports a peer `Established` (handshake complete), that handshake is the initial endpoint-establishment evidence (protocol ADR-0065 §3), and the composition initialises the validator's active path as `(daemon local tuple, committed remote endpoint)` at epoch 0. Migrations increment the epoch unilaterally per direction; because identifiers are challenger-owned echoes (fact 2), restart desync is not a coherence failure — at worst a validation transaction times out and is retried on the next trigger.

### D4 — Phase 1 ships with wildcard-degraded local metadata; phase 2 adds `IP_PKTINFO` exactness behind the seccomp expansion

Phase 1 accepts `socket.local_addr()` as `local`. On a single-homed host this is precise in practice (one egress interface, so the wildcard form names the same path). On a multihomed validator — typically a server — the proof is weaker than the exact-path ideal: validation binds `(wildcard, candidate)` rather than the true 4-tuple, so a migration could in principle commit a path whose reverse direction egresses a different interface than the probe used. The failure mode is availability (a committed path that doesn't carry traffic), not endpoint redirection toward a victim — the candidate still proved control of the remote tuple by answering an unpredictable challenge.

Phase 2 closes that gap: `IP_PKTINFO` via `recvmsg` on the UDP carrier, which requires:

- adding `recvmsg` (and only `recvmsg`) to the seccomp profile — the first expansion of the datagram-carrier syscall set since the profile was pinned, requiring a fresh `seccomp-trace` run and review;
- a `DatagramSocket` trait extension so the UDP carrier can report ancillary local destinations while stream carriers keep reporting their connected tuple;
- measuring the per-packet cost on the hottest path in the system; if `recvmsg` proves materially slower than `recvfrom` at rate, `recvmmsg` batching is the follow-on, itself a second syscall admission.

**This is the second decision the operator must ratify**: widening the sandbox syscall surface for precision, versus accepting the phase-1 degradation permanently.

> **Update (reconciling #70):** Commit `6778b8a` (`fix(carrier): reply from the address the peer wrote to — IP_PKTINFO echo`) subsequently introduced `recvmsg` and `sendmsg` on the UDP carrier hot path for `IP_PKTINFO`/`IPV6_PKTINFO` source-address echo, ahead of migration phase 2. `sandbox.rs` and `scripts/seccomp-expected.txt` now permit `recvmsg` and `sendmsg` (verified live by `scripts/seccomp-trace.sh`) so `seccomp = "enforce"` stays functional. What remains deferred to phase 2 is extending `DatagramSocket` to pass the captured local destination up into `MigrationComposition` for multihomed validation exactness (plus any `recvmmsg` batching study).

### D5 — Probe demultiplexing is by exact wire magic, then outstanding-transaction ownership

`VRP2` migration datagrams arriving on the tunnel socket are not tunnel wire format. The UDP reader classifies them by magic before the device sees them and routes them to the composition layer, which owns a driver-per-peer map. An inbound probe is offered to the driver whose outstanding transaction or validated tuple matches its source; probes that match nothing are dropped within the validator's own rate-limited echo policy. Anti-amplification byte accounting is the validator's internal three-times-received ceiling, fed by the composition with `bytes_received` from the trigger — the host never implements its own accounting.

Outbound `VRP2` probes share the tunnel UDP socket (they must — the tuple under validation *is* the tunnel socket's tuple) and are exempt from the admission-control buckets only to the same extent ordinary peer traffic is.

## Alternatives considered

### A. Derive migration keys from tunnel session keys instead of persisting the path key
- **Pros**: nothing new at rest; key lifetime bound to session lifetime.
- **Cons**: requires a protocol change — v0.4.0 exposes no such derivation, and bolting one on in the product would fork the key schedule. Also weakens exactly where it matters: a migration challenge must remain valid across the rekey epochs that NAT rebinding often coincides with.
- **Why not**: out of scope for a product-side composition; may become a protocol proposal later, in which case D1's file format versions forward.

### B. Wait and implement only phase 2 (pktinfo from day one)
- **Pros**: no degraded-precision window ever ships.
- **Cons**: couples roaming restoration to a seccomp expansion, a hot-path performance study, and a trait redesign — months of additional fail-closed roaming for the common case to protect a precision property only multihomed validators can observe.
- **Why not**: the degradation is availability-flavoured, not redirection-flavoured (D4); phasing is honest.

### C. Restore passive first-packet roaming for statically configured peers only
- **Pros**: site-to-site links keep pre-0.4 behaviour without pairing.
- **Cons**: recreates exactly the victim-consent failure protocol ADR-0064/0065 removed — a malicious or compromised peer could redirect endpoint traffic toward a third party that never consented. Static configuration is not evidence of path control.
- **Why not**: rejected by the protocol layer already; the product does not get to re-litigate it.

## Rollout

1. **Design ratification** (this ADR) — operator ruling on D1 and D4.
2. **Increment 1 — persistence and plumbing**: reach-state write/read at pairing and enrolment, schema test, no behavioural change yet.
3. **Increment 2 — the composition loop**: driver-per-peer map, magic demultiplexing, probe send/receive on the tunnel socket, `EndpointValidated` injection. Restores roaming for reach-paired pairs in the degraded-precision form. Integration test: a netns pair where one side's source port is re-mapped mid-session must migrate; a spoofed-tuple flood must not.
4. **Increment 3 — observability**: validation success/failure counters in `vallum show`, migration log lines replacing the current fail-closed warning for paired peers.
5. **Increment 4 (phase 2, separately gated) — pktinfo**: seccomp trace + profile expansion, trait extension, exact local capture, multihomed precision. Only after a performance measurement on the UDP hot path.

## Consequences

Positive:

- roaming returns for the pairing-centric cohort (the enrolment path the product steers toward anyway) without re-opening the victim-consent hole;
- the wildcard-precision limitation is scoped, named, and bounded to availability rather than redirection;
- every piece of composition ownership protocol ADR-0065 assigned to the host has a named home in this tree.

Negative / costs:

- the path key becomes the first pairing artifact persisted at rest — a new secret class with backup/rotation implications (D1);
- static peers lose pre-0.4 roaming permanently unless re-paired — a genuine product regression for hand-configured site-to-site links, accepted explicitly rather than accidentally;
- the daemon's UDP reader grows wire-format demultiplexing, a small but permanent complexity cost on the hottest path;
- phase 2 is a seccomp expansion — the profile's minimalism is one of the product's audited properties, and widening it is a real cost even when justified.
