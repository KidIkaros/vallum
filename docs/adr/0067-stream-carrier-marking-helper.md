# ADR-0067: A tiny marking helper holds CAP_NET_ADMIN for stream-carrier dials

**Date**: 2026-12-13
**Status**: agent default — pending operator ratification
**Deciders**: Devin (agent), under the standing delegation of 2026-12-13; operator ratification pending

## Context

ADR-0065 fixed the rebind side of the privilege-drop fwmark problem by moving
socket activation to the invoker. Issue #78 records the half that design
cannot reach: TCP/TLS-carrier peers dial outbound connections at runtime,
inside the already privilege-dropped daemon, and those dial sockets need
`SO_MARK` for the same policy-routing exemption the listener carries.
`setsockopt(SO_MARK)` requires `CAP_NET_ADMIN`, so the marked dial EPERMs
silently per connection.

The structural truth underneath: unlike the datagram carriers — one socket,
marked once, activation covers it forever — a stream carrier's need for
marking never ends, because connections happen at unpredictable times for
the daemon's whole life. Therefore exactly one of these is possible:

1. some agent adjacent to the daemon keeps `CAP_NET_ADMIN` forever,
2. stream carriers in fwmark postures do not work after the drop.

Accepted connections are unaffected: Linux copies the listener's `SO_MARK`
to accepted sockets, and the listener itself is marked pre-drop (or arrives
marked through ADR-0065 activation). The dial is the only exposed surface —
but every peering needs a dialing side, so the exposure is total within the
posture.

## Decision

**A tiny helper process, forked before the drop, keeps exactly
`CAP_NET_ADMIN` and does nothing but mark sockets on request.**

Lifecycle and shape:

- At startup, before any thread exists and before `drop_to`, the daemon
  creates a `socketpair` and forks. The child performs the keep-caps dance —
  `PR_SET_KEEPCAPS` before the uid/gid drop, then `capset` to retain only
  `CAP_NET_ADMIN` in permitted+effective — so it lands in the same
  unprivileged uid as the daemon, carrying the single capability and nothing
  else. It installs its own syscall filter — not the daemon's but the
  smallest the work admits: `recvmsg` for the fd, `setsockopt` for the
  mark, `write` for the verdict (which carries no ancillary data, so
  `sendmsg` never enters the table), `close`, `sched_yield`, the
  allocator's memory management, and `exit`/`exit_group`. No `socket`, no
  `connect`, no filesystem — a compromise of the helper buys the one
  capability it holds and nothing to spend it on beyond the mark itself.
  The table is pinned by test in `sandbox.rs`.
- The protocol is the smallest that works: the daemon passes a socket fd
  over the socketpair with `SCM_RIGHTS`; the helper applies the mark — fixed
  once at fork time, so the steady-state protocol carries no data to parse
  beyond the fd itself — answers a four-byte errno-valued ack, and closes
  its copy of the fd. The daemon waits for the ack before connecting, so a
  dead helper fails the dial loudly at the point of use rather than
  silently unmarking it.
- Only the stream-carrier dial path uses the channel, and only when the
  fwmark is nonzero. Datagram carriers, unmarked deployments, and
  unprivileged-posture deployments never fork the helper at all.

## Why not the alternatives

- **Daemon retains `CAP_NET_ADMIN`** (rejected in ADR-0065, reconsidered
  here because dials are forever): the capability would live in the large
  network-facing process for its whole life. The helper pays a one-time
  complexity cost to shrink that exposure to a small process with no
  parser, no network, and no filesystem access.
- **Document stream+fwmark as unsupported**: honest, and cheap, but a
  capability regression by silence in exactly the deployments stream
  carriers exist for — censorship-resistant transport behind policy
  routing.
- **Exempt by uid instead of fwmark** (`ip rule uidrange`): genuinely
  simpler and worth documenting as a deployment alternative, but it does
  not fix existing fwmark postures, which are both the documented shape
  and the wireguard-ecosystem convention.

## Consequences

### Positive
- Stream carriers work end-to-end in fwmark policy-routing postures after
  the privilege drop — closing #78.
- The post-drop daemon still holds zero capabilities; the capability lives
  in a process whose entire behavior fits in one small function.
- The helper subsumes any future runtime-marking need rather than
  re-opening the question per feature.

### Negative / cost
- A second process per daemon (stream carriers with fwmark only), a new —
  small — trust boundary, and the keep-caps dance, which is subtle:
  `PR_SET_KEEPCAPS` ordering, the effective-set restore after setuid, and
  the zombie/reaping lifecycle all want care.
- The dial gains a synchronous round trip on first connect per peer.
  Amortized: connections are cached per peer, so the cost is once per
  connection lifetime, not per packet.

### Verification record
- `scripts/accept-stream-mark.sh`: two daemons in network namespaces on a
  real-root host, peered over a direct veth pair, both with the TCP carrier,
  fwmark 7, and the drop to `nobody`. The assertion is twofold: the tunnel
  carries, and each helper's `/proc` CapEff reads exactly `0x1000` —
  `CAP_NET_ADMIN` alone. It runs on the VPS rather than in the local
  rootless-netns harness because a rootless user namespace maps exactly one
  uid, so the uid drop it exists to test cannot be expressed there; the
  control run against the pre-fix binary fails as the bug predicts, with
  the dial-time `SO_MARK` EPERMs visible in the strace.
- Unit shape: the helper protocol round trip exercised over a real
  socketpair in-process; mis-marked and dead-helper failure modes asserted.
