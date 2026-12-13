# ADR-0065: Runtime rebind sockets are activated by the invoker, not the daemon

**Date**: 2026-12-13
**Status**: agent default — pending operator ratification
**Deciders**: Devin (agent), implementing the standing delegation of 2026-12-13 ("stop asking just do it"); operator ratification pending

## Context

A runtime listen-port or fwmark change is applied through the control plane
inside the already privilege-dropped daemon. `drop_to` is a plain setuid with
zero retained capabilities — deliberate, and hardened further by the enforce-mode
seccomp filter — so the rebind's `setsockopt(SO_MARK)` EPERMs and the rebind
fails on every deployed host that uses an fwmark (#56). Startup binds escape
this only because they happen before the drop. No test harness ever reproduced
the failure because harnesses never exercise the privileged posture: the
in-process tests never drop, and the namespace e2e's rebind leg runs without
an fwmark, where `SO_MARK` is never attempted and no privilege is needed.

The forces at play:

- The post-drop daemon holding `CAP_NET_ADMIN` permanently is exactly the
  attack surface the privilege architecture exists to eliminate. A
  network-facing tunnel daemon that strangers' packets reach must end the
  drop with nothing.
- Only the `setsockopt(SO_MARK)` is privileged. The bind itself, PMTUD, and
  the packet-info options are all unprivileged operations.
- The operator who rebinds is already privileged in fact: the rebind is an
  administrative act invoked through `sudo vallum …` or by a control-group
  member. The authority exists at the invocation site — it simply never
  reaches the socket.
- The control plane is a unix socket, and unix sockets carry file
  descriptors (`SCM_RIGHTS`). `nix` is already a dependency and already
  performs the `SO_MARK` call at startup.

## Decision

**The invoker activates the rebind socket.** When a control-plane client
applies a configuration that implies a rebind (listen-port or fwmark change
against the daemon's current state, determined by querying first), the client
binds the replacement socket itself — same `bind_udp_socket` / listener
construction the daemon would have used, including `SO_MARK`, which succeeds
because the client is privileged — and passes the ready file descriptor to
the daemon over the control socket with the apply request. The daemon adopts
the fd into the appropriate carrier transport and swaps it in, exactly as a
self-bound socket would be.

If no fd accompanies a rebind-needing apply, the daemon falls back to the
pre-existing behavior: attempt the bind in-process. That path still succeeds
whenever no privilege is needed (fwmark 0) and still fails loudly otherwise —
but now the failure message names the remedy: re-run the apply through a
privileged client so the socket can be activated at the invocation site.

No persistent privileged helper exists at any point: nothing root-owned
survives past the drop, no capability is retained in any thread, and the
seccomp filter needs no new admissions.

## Alternatives Considered

### Alternative 1: Retain `CAP_NET_ADMIN` through the drop
- **Pros**: smallest possible diff — a few lines in `drop_to`; preserves the
  exact current UX for unprivileged control-group invokers.
- **Cons**: the daemon runs network-admin-capable for its entire lifetime;
  any code execution in any thread inherits a network-configuration
  capability. Directly contradicts the posture the seccomp enforce-mode work
  just hardened, and the filter would gain nothing because the capability,
  not the syscall, is the power.
- **Why not**: the whole point of the drop is that post-compromise the daemon
  is a nobody process. This alternative quietly un-drops it.

### Alternative 2: A persistent privileged bind helper (fork before the drop)
- **Pros**: preserves the current UX exactly — any control-group invoker can
  rebind regardless of their own privilege.
- **Cons**: a permanent root process exists for the daemon's lifetime;
  fork-before-drop must happen before threads spawn and before key material
  is loaded or the helper carries it; the helper is new trusted code with a
  request channel that is itself an attack surface; adoption paths are still
  needed, so the cost is strictly additive over the chosen design.
- **Why not**: the same activation is achievable with zero persistent
  privilege by moving it to the invocation site, where the authority already
  exists.

### Alternative 3: systemd socket activation
- **Pros**: well-trodden, no new daemon machinery.
- **Cons**: socket activation is a startup mechanism — systemd cannot bind an
  operator-chosen port mid-session on demand; a runtime rebind would devolve
  to a service restart, killing the seamless-rebind premise of ADR-0003 and
  forcing sessions to re-establish from scratch.
- **Why not**: does not implement the operation it is meant to fix.

## Consequences

### Positive
- The post-drop daemon's privilege surface does not grow by one byte: no
  capability, no helper, no new seccomp admission. #56 closes with the
  security posture *improved* rather than traded away.
- Privilege use becomes explicit and auditable: the root that marks the
  socket is the root who asked for the rebind, in the invoking process,
  visible in the invoking shell.
- Failure moves to the right place: an unprivileged invoker's failure
  surfaces at their own bind attempt with a clear remedy, instead of an
  EPERM deep inside the daemon's control thread.
- Every degradation direction is safe: no fd falls back to today's behavior;
  a stale query races harmlessly (an unneeded fd is closed, a missing fd
  falls back).

### Negative
- An unprivileged control-group member can no longer complete a fwmark
  rebind alone — they need sudo for the marking step. This is honest
  semantics, not a regression: today the same invocation EPERMs inside the
  daemon; nothing worked before that stops working now.
- The uapi apply path grows a two-party subtlety (query-then-apply with fd
  attachment) that must be documented for third-party control-plane clients;
  the built-in CLI implements it transparently.
- Carrier constructors grow fd-adoption variants — mechanical but real
  surface, one per transport family.

## Implementation record (2026-12-13)

Implemented as decided, with these refinements discovered in the building:

- **The wire order is datagram-first, then listener**, matching the adoption
  expectation `ActivatedSockets::expected_for`. Only `auto` ever carries two.
- **The activation decision is body-anchored, not config-anchored.** The
  client inspects the uapi body it is about to send: a rebind is implied
  exactly when the body carries a `listen_port` or `fwmark` line that differs
  from the daemon's current values. Flows that never emit device lines
  (`setconf` without `replace`) therefore never activate, whatever the config
  file says — which is correct, because no rebind will happen.
- **Activation is uniform, not conditional on the fwmark being nonzero.**
  The client activates whenever a rebind is implied even when no privilege
  would be needed, so exactly one socket-installation path is exercised in
  every test and every deployment rather than two paths split by a
  configuration bit.
- **Adoption validates before swapping**: socket shape (datagram vs stream,
  via `getsockopt(SO_TYPE)`), carrier-appropriate fd count, and — the check
  that makes client bugs loud — the passed socket's bound port must equal the
  rebind target (any port passes when the target is ephemeral). A mismatch
  fails the apply with the socket untouched.
- **The fwmark-only rebind remains impossible by construction**: the port is
  still held by the running socket, so the activation bind fails
  `EADDRINUSE` in the client — the same outcome the in-process path always
  produced, now with the failure at the right end. Lifting it would require
  reverse fd-passing (the daemon lending its live socket out for marking),
  deliberately out of scope.
- **The seccomp filter needed no admissions**, as predicted: `recvmsg`,
  `sendmsg`, `getsockopt` and `getsockname` were already in the allowlist.
- **The wire protocol is unchanged byte-for-byte**: the fds ride as
  ancillary data on the first byte-chunk of the same plaintext request. A
  pre-activation daemon reads the identical bytes and simply never collects
  the ancillary payload (the kernel closes it), falling back to the
  in-process path exactly as the decision's degradation analysis requires.

A latent bug found during implementation is filed separately as #78:
stream-carrier (tcp/tls) *outbound* dials need the fwmark too and cannot be
covered by rebind-time activation, because they happen per-connection at
unpredictable times.
