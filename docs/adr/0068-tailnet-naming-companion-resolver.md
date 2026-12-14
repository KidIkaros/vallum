# ADR-0068: Tailnet naming as a companion resolver, not a daemon feature

**Date**: 2026-12-14
**Status**: agent default — pending operator ratification
**Deciders**: Devin (agent), implementing the in-session operator direction of 2026-12-14 ("do all, not or" — naming was item 3 of the ratified replication programme); operator ratification of the design specifics pending

## Context

Enrolled peers have stable names (`peer add laptop`) and stable overlay
addresses, but nothing joins them: operators connect by memorised IP. That is
the last piece of IP-address friction in daily tailnet use, and it hits
strangers harder than the operator — `ssh laptop` versus `ssh 10.7.0.4` is
the difference between a product and a tool.

The data for a naming service already exists: the server config's `[[peer]]`
entries carry `name` and `allowed_ips`, the allocation is stable, and peers
are added or removed by editing that config through the CLI. What does not
exist is anything that answers the question "where is laptop".

Three frames were available:

1. **Inside the tunnel daemon.** The daemon is the one process that already
   knows the peer table live. It is also the most hardened surface in the
   system — privilege-dropped, seccomp-filtered, minimal — and a DNS parser
   is exactly the kind of input surface that hardening exists to keep out.
2. **A companion service on the server host.** Tunnel traffic to the server's
   own overlay address is delivered by the host network stack like any local
   traffic, so a process bound to `<overlay-ip>:53` is reachable from every
   peer without the daemon knowing it exists. The config file is a complete,
   authoritative data source; no control-plane coupling is needed.
3. **Client-side generated `/etc/hosts`.** Trivial, and wrong: it is static
   state copied to every device, stale the moment a peer is added, and it
   cannot answer reverse lookups.

## Decision

Tailnet naming is frame 2: a companion resolver, `vallum names`, running as
its own systemd instance (`vallum-names@<interface>`) beside the server
daemon.

- **Data source.** The server config file, re-read when its mtime changes
  (polled every few seconds). A peer's answer is its first single-host
  `allowed_ips` address; entries without one are skipped. No UAPI, no
  control-socket dependency, no daemon change at all.
- **Zone.** Default `vallum`, configurable as `[names] zone` in the server
  config. The TLD is not publicly delegated; the resolver only ever receives
  the zone's queries because clients route exactly those queries to it, so
  the collision exposure is operational confusion, not query leakage. Client
  configs generated at enrolment carry `[names] zone` and `[names] server`
  (the server's overlay address) so the client side needs no derivation.
- **Wire behaviour.** UDP only. Authoritative answers for `A` in-zone;
  `NXDOMAIN` for unknown in-zone names, `NODATA` for known names at other
  types, `REFUSED` for anything out of zone. Answers are a single record and
  fit any datagram, so the truncation/TCP path genuinely never fires — its
  absence is documented, not latent.
- **Client integration.** `vallum-quick`'s loopback DNS proxy already chooses
  upstreams per query; queries inside the configured zone are routed to the
  naming service address instead of the public upstreams. Clients without
  the proxy (split tunnel) are unchanged: the manual split-DNS path is
  documented, and automatic systemd-resolved integration is explicitly
  deferred.
- **Names.** Peer names are validated as DNS labels at answer time
  (lowercase alphanumeric and hyphens, 63 characters); a name that is not a
  valid label simply does not resolve — it is never mangled into a different
  name, because a silent rename is a permanent surprise.

## Alternatives Considered

### Alternative 1: in-daemon resolver
- **Pros**: live peer table; nothing new to operate; no config polling.
- **Cons**: a DNS parser inside the privilege-dropped, seccomp-hardened
  data-plane process; the daemon's threat model exists precisely to keep
  such surfaces out.
- **Why not**: the host stack already delivers overlay-destined traffic to
  local sockets — the daemon feature buys nothing the architecture does not
  provide for free, and costs the daemon's minimality.

### Alternative 2: generated /etc/hosts on clients
- **Pros**: nothing runs anywhere; works with every resolver stack including
  the dumbest.
- **Cons**: static copies, stale on every peer change; no reverse lookups;
  pushes a distribution problem onto every device instead of answering it
  once at the server.
- **Why not**: staleness is the default outcome, and silent staleness in
  naming reads as random connectivity failure — the worst failure shape in
  a product whose pitch is reliability.

### Alternative 3: `.internal` or an operator-owned domain as the zone
- **Pros**: `.internal` is on a standards track for private-use reservation;
  an owned domain has zero collision semantics.
- **Cons**: `laptop.vallum.internal` is enough typing friction that users
  will not; requiring domain ownership contradicts the replication goal.
- **Why not**: the zone is configurable — an operator who cares sets it.
  The default optimises for the common case, and the exposure analysis
  (clients route only in-zone queries) bounds the risk either way.

## Consequences

### Positive
- `ssh laptop` works for any full-tunnel client with zero client-side setup
  beyond the enrolment config it already receives.
- The daemon's attack surface is unchanged — the feature is entirely
  additive, and disabling it is stopping a unit.
- The config file remains the single source of truth; the resolver cannot
  disagree with it for longer than one poll interval.

### Negative
- Split-tunnel clients get no automatic integration in this slice — they
  keep resolving by IP or adopt the documented systemd-resolved fragment.
- A second always-on service exists per server; one more unit to be down
  when someone needs it. The failure mode is benign (names stop resolving,
  IPs keep working) but it is a new operational fact.
- TCP DNS is unserved. No real query in this design can produce a truncated
  answer, but a client that insists on TCP for doctrinal reasons gets nothing.
