# ADR-0056: Account tenancy as desk-owned address slices compiled to host forwarding rules

**Date**: 2026-12-05
**Status**: agent default — pending operator ratification
**Deciders**: agent (no operator decision in-session)

## Context

Issue #51 asks for service tenancy: devices enrolled under one desk account
reach each other through the hub, devices of different accounts do not, and
client↔server plus client→WAN forwarding is never disturbed. Until now the
only tenancy primitive was ADR-0047's `client_isolation`: a global on/off
that drops *all* tunnel-to-tunnel forwarding — a flat network, or a fully
isolated one, with nothing in between. The service deployment needs the
middle shape: per-account connectivity.

Three constraints bound the design:

1. **ADR-0044 holds.** The daemon does not learn what an account is. Account
   membership is desk knowledge; the daemon enforces peer `allowed_ips` and
   nothing else. Any tenancy model that required the daemon or the wire
   protocol to carry account identity would weaken that boundary.
2. **The mesh is not here yet.** ADR-0027's peer-to-peer mesh is
   proposed-but-unimplemented. Today all client↔client traffic already
   hairpins through the hub, so per-account reachability is purely a
   *forwarding-permission* question on the server host — no client changes,
   no wire changes.
3. **Existing flat networks must migrate without re-enrolment.** A server
   that already enrolled peers before tenancy was enabled cannot tell those
   users to rejoin; the peers' addresses are fixed in their configs.

## Decision

Tenancy is a three-layer split, each layer owned by the component that
already owns the knowledge:

1. **The desk owns accounts and therefore owns the slices.** When an
   account's first device is enrolled on a tenancy-enabled server, the desk
   carves a contiguous host range (a slice, sized to the account's device
   allowance) out of the service prefix, records it in a new `account_slices` table (schema
   v9), and passes it to the enrolment as an opaque allocation pool. The
   enrolment responder and the CLI treat pools as opaque strings — they
   never learn that a pool means "account α". Peers enrolled before tenancy
   was enabled are *adopted* in place: the desk sizes a slice around the
   peer's existing configured address so the peer keeps its address and no
   re-enrolment happens.
2. **The CLI owns the host convergence surface.** The desk writes a JSON
   tenancy map (`<config-stem>.tenancy.json` beside the server config)
   naming each account group and its ranges. `vallum tenancy apply`
   validates the map against the server config — every range inside an
   interface network, no overlaps, no cover of the server's own address —
   and compiles it into Vallum's own `inet vallum` nftables table: a
   same-range accept rule per slice *before* the blanket same-interface
   forward drop. `vallum tenancy inspect` reports the static topology as
   JSON. The daemon is untouched by all of this.
3. **The server config owns the mode.** `[interface] account_tenancy` is an
   opt-in bool; absent means flat (ADR-0047's personal default unchanged).
   It conflicts with `client_isolation` — they are different tenancy models,
   and `server init` refuses both at once. On re-run the config is the
   source of truth, exactly as with isolation. An empty tenancy map fails
   closed: tunnel-to-tunnel traffic drops while server input and WAN
   masquerade forwarding are preserved.

The nft ordering is the whole enforcement semantics:

```
iifname "vallum0" oifname "vallum0" ip saddr 10.77.0.2-10.77.0.6 ip daddr 10.77.0.2-10.77.0.6 accept
iifname "vallum0" oifname "vallum0" ip saddr 10.77.0.7-10.77.0.11 ip daddr 10.77.0.7-10.77.0.11 accept
iifname "vallum0" oifname "vallum0" drop
```

Intra-slice traffic matches its slice's accept before the drop;
cross-slice traffic matches no accept and dies at the drop. Packets to or
from the server itself never traverse the forward hook, and masqueraded WAN
traffic egresses a different interface, so neither is affected.

## Alternatives Considered

### Alternative 1: teach the daemon accounts
- **Pros**: enforcement exactly at the crypto boundary; no host firewall
  dependency.
- **Cons**: violates ADR-0044 outright — account identity would enter the
  wire protocol, the peer table, and every client. A daemon compromise or
  bug would become an account-isolation compromise.
- **Why not**: the boundary is the architecture. Tenancy is a deployment
  policy, and policy belongs to the control plane (the desk), not the data
  plane.

### Alternative 2: one subnet per account (routed isolation)
- **Pros**: isolation falls out of routing rather than firewall rules.
- **Cons**: the tunnel interface carries one prefix in the existing design;
  per-account subnets mean either multiple interfaces per server (a config,
  key, and listen socket each) or prefix surgery that ADR-0020's gateway
  model does not admit. Enrolment, NAT, and quick-config all assume one
  service prefix.
- **Why not**: a much larger change for the same forwarding semantics,
  throwing away the existing single-prefix enrolment and NAT convergence
  that already works.

### Alternative 3: per-peer pairwise rules instead of ranges
- **Pros**: exact least-privilege — only enrolled peers are ever accepted.
- **Cons**: the rule set scales as O(peers²) inside each account and must be
  rewritten on every single enrolment; the accept side becomes as much of a
  bookkeeping surface as the desk's own database.
- **Why not**: ranges are the unit the allocator already hands out. A slice
  accept rule covers exactly the addresses the desk will ever allocate to
  that account — addresses outside enrolled peers are unrouted anyway, so
  no extra exposure exists in practice.

## Consequences

### Positive
- Accounts are a desk-only concept end to end: the wire, the daemon, and the
  enrolment responder are unchanged in what they know.
- Enrolment pools are opaque strings, so the same mechanism serves future
  allocation policy (per-role pools, quarantine pools) without new plumbing.
- Migration is in-place: flat deployments adopt their existing peers into
  slices around their live addresses, with collisions (two legacy peers too
  close to fit disjoint slices) reported as errors rather than silently
  renumbered.
- Convergence is total and idempotent: Vallum wholesale-replaces its own
  nft table on every apply, so both enabling and emptying tenancy converge —
  there is no residue direction.
- The netns acceptance gate (`scripts/accept-tenancy.sh`) exercises the
  real chain — desk signup, pinned ticket, join, handshake, intra-account
  reachability, cross-account silence, WAN preservation, and convergence
  both ways — with no docker and no VPS.

### Negative
- Enforcement lives in the host firewall, not the crypto boundary. A peer
  that could spoof another same-account address would be indistinguishable
  — but the daemon's `allowed_ips` binding already ties each tunnel source
  address to exactly one peer key, so spoofing across peers is dropped
  before forwarding regardless.
- The tenancy map is a second writer-adjacent state file beside the config.
  If it is deleted, the next apply fails closed (safe) but static; recovery
  is the desk rewriting the map, which it does on every mutation.
- Slice capacity follows the account's device allowance. An operator who
  raises an allowance after the fact triggers a further carve at the next
  enrolment (the desk tops up capacity then), but an allowance is never
  shrunk back: slice rows persist as audit even when accounts expire.
