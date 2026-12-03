# ADR-0052: Enrolment wire versioned suite negotiation

**Date**: 2026-12-03
**Status**: accepted — operator ratified in-session 2026-12-04, including the four implementation deltas recorded below
**Deciders**: operator (design proposed by agent; implementation deltas ratified knowingly)

## Context

ADR-0051 made Suite `0x0004` the default for new keys but deliberately kept
the enrolment *ceremony channel* at tri-hybrid (`0x0003`), because the two
ends must agree on a suite before any key material exists — a wire-versioning
problem, tracked as issue #47. The ceremony channel is the last place a
power-of-two cyclotomic appears anywhere in the product; Tailscale's
ML-KEM-768 mesh handshakes (v1.106.3, 2026-12-02) make "fully post-cyclotomic
mesh" the differentiator nobody can copy quickly.

Constraints discovered while designing (each shapes the decision):

1. **The admission tag already authenticates the HELLO contents.** The
   enrolment token — transported out-of-band in the join ticket — keys an
   admission MAC covering the entire HELLO up to the tag. Any field placed in
   the tagged region cannot be stripped or rewritten by a middlebox without
   breaking the tag. Downgrade protection for the offer list therefore does
   not need a new mechanism; it needs correct *placement*. This is the
   combiner-layer analogue of arXiv:2609.21273's proof — except here the
   transcript authentication predates the negotiation, because the token
   exists before the ceremony does.
2. **The wire is already size-agnostic.** HELLO length-prefixes the ephemeral
   public key; the tri-hybrid assumption lives in *interpretation*, not
   framing. Versioning is by magic bump (`VEN2` exists); unknown flag bits are
   hard rejections (a fuzzer-found lesson: parsers must agree byte-for-byte or
   be made to disagree).
3. **Ticket size is a hard UX constraint.** Research note 15 (vault) measured
   the channel budgets: tickets travel through QR-class out-of-band channels.
   The capability hint must cost single-digit characters, not a suite table.
4. **0x0003 and 0x0004 share their X25519+sntrup761 legs but differ in the
   third (ML-KEM vs HQC).** Exploiting leg-sharing to avoid a retry round trip
   was considered and rejected: the SDK exposes suites monolithically, and
   reaching inside the composition for a ceremony that runs once per peer is
   exactly the kind of cleverness consensus code cannot afford. The retry
   costs one round trip in a fifteen-minute ceremony.

## Decision

### VEN3 wire format

`MAGIC` bumps to `VEN3`. HELLO v3 is HELLO v2 with one added field in the
**tagged region**, immediately after the flags byte semantics permit:

```
offers_len(1) ‖ offers(offers_len × u16 suite ids, client preference order)
```

- The client offers its supported ceremony suites in preference order,
  typically `[0x0004, 0x0003]` (new) or `[0x0003]` (legacy-only client config).
- `ephemeral_pk` corresponds to the **first** offered suite — the optimistic
  case, zero extra round trips when the server supports it.
- Servers parse VEN2 and VEN3. VEN2 datagrams are legacy implicit-`[0x0003]`
  offers — old clients keep working against new servers unchanged.

### Negotiated rejection

If the server supports none of the client's offers above the first — i.e. the
first-choice ephemeral cannot be used — it replies `TYPE_SUITE_REJECT`
carrying the server's own supported-suite set, **authenticated with the same
token-keyed admission MAC** (the rejection exists before any shared secret,
so the token is the only available key — and it suffices, because a middlebox
forging a rejection is precisely the downgrade attack, and the token holder
is already trusted with the ceremony). The client re-issues HELLO with the
highest mutually supported suite and a fresh ephemeral of that suite. The
final ceremony transcript binds the negotiated suite id (the keyschedule
already frames `suite_id` into the transcript hash — verified in
`vallum-crypto/src/kem.rs`).

Downgrade analysis, honestly stated: stripping offers breaks the HELLO tag;
forging REJECT requires the token; a token holder can downgrade the ceremony
but can already break its confidentiality — no capability is added. What the
attacker *can* still do is drop datagrams and force failure — availability,
not downgrade, and indistinguishable from noise.

### Ticket capability hint

`vallum2-join:` extends the ticket with a sixth field: hex bitmask of
server-supported ceremony suites (4 chars for the foreseeable space).
Version dispatch is by prefix; new clients parse both, preferring 0x0004 when
the hint says the server speaks it and falling back to offer-list negotiation
when the hint is absent (v1 tickets) or stale. Tickets remain QR-friendly
(≤ 6 added characters). Old clients reject v2 tickets with a parse error —
accepted: the operator controls both ends in mixed deployments, and the
*required* direction (new client, old server) is served by v1 tickets minted
on old servers.

### Server posture

New servers answer ceremony in both `0x0004` and `0x0003` indefinitely —
tri-hybrid is the legacy-interop floor, not the posture. `enroll-serve`
prefers the client's first mutually supported offer. Removal of the 0x0003
ceremony floor is a future posture decision, explicitly out of scope.

### Implementation deltas ratified with this ADR (2026-12-04)

The implementation (`4fcf514`) refined four points beyond the original text;
the operator ratified the ADR with these deltas stated explicitly:

1. **The narrowing invariant.** The retried HELLO after a `TYPE_SUITE_REJECT`
   offers *exactly* the negotiated suite, not the original list — the
   ephemeral must belong to `offers[0]`, and re-sending the full list with a
   re-keyed ephemeral would violate that wire invariant.
2. **Front-channel parity.** The TLS/HTTP front enrolment path negotiates
   identically to the UDP ceremony — a scope addition the original text did
   not mention, required for the post-cyclotomic claim to hold for
   front-enrolled peers.
3. **Client-side intersection.** The client intersects the server's
   supported set with its own offers rather than blindly taking the first —
   converges in one retry even under partial-overlap mismatch.
4. **Sharpened fallback defense.** A client holding a v2 ticket (which
   declares the server VEN3-capable) that meets silence on VEN3 refuses the
   VEN2 fallback as a downgrade symptom; the legacy fallback survives only
   for v1 tickets, where server capability is genuinely unknown.

## Alternatives considered

1. **Client sends ephemeral keys for every offered suite in one HELLO.**
   Pro: single round trip always. Con: doubles-to-triples the largest message
   the ceremony ever sends (an HQC ephemeral is kilobytes), wastes server
   decapsulation work on discarded candidates, and complicates the admission
   proof-of-possession story. Rejected: the retry costs one round trip in a
   fifteen-minute ceremony.
2. **Exploit shared X25519+sntrup761 legs across 0x0003/0x0004 so one
   ephemeral serves both.** Rejected per constraint 4 — monolithic suite
   composition is a load-bearing invariant.
3. **No negotiation: ceremony follows the key's suite.** This is a category
   error — the ceremony exists to *deliver* key material; nothing exists yet
   to follow. It is how we got here.
4. **Versionless suites-first dispatch (sniff the pk length).** Rejected:
   length-collisions are not impossible across future suites, and implicit
   dispatch is exactly the byte-for-byte disagreement class the fuzzer already
   taught us to refuse.

## Consequences

- ML-KEM leaves the product for clients and servers that both speak VEN3 —
  the fully post-cyclotomic mesh claim becomes available once shipped.
- Old clients enrol against new servers unchanged (VEN2 implicit `[0x0003]`);
  new clients enrol against old servers via offer-list fallback — no opaque
  crypto failure in either direction, satisfying the issue's interop clause.
- The freeze surface grows by one versioned wire format; this ADR is the
  scoping input for the freeze declaration and the audit package.
- Implementation order: wire codec + parse strictness first (fuzz target
  shape unchanged), then server negotiation, then client offer logic, then
  ticket v2, then the interop test matrix (old/new × old/new).
