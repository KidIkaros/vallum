# ADR-0062: Reach Pairing Authentication — CPace over decaf448, Phrase-as-Password, Mandatory Confirmation Spark

**Date**: 2026-12-08
**Status**: direction ratified by operator in-session 2026-12-08; implementation detail agent-drafted, pending operator review
**Deciders**: operator (direction, in-session), agent (research synthesis and drafting)
**Builds on**: ADR-0061 (Vallum Reach), ADR-0055 (vault root secret / Auto-Reach), ADR-0059 (protocol vs product boundary)
**Research basis**: `Post-RSA Architecture/Vallum Reach — Pairing & NAT-Traversal Research Report.md` (Obsidian)

> **2026-12-10 amendment:** the CPace and mandatory-spark direction remains. Implementation references to `VRC2`, `VRR1`, relay allocation, and unchanged punch/relay key derivation are superseded by [ADR-0063](0063-v0-4-0-pin-forward-reach-and-endpoint-validation.md) and protocol `v0.4.0`: the shipped wire format is `VRC3`, relay allocation is removed, and path keys feed direct-only `VRP2` validation.

## Context

ADR-0061's mitigation requirement for the 3-word pairing path was explicit: *"PAKE/ephemeral KEM with strict per-slot attempt limits … rather than offline-crackable hashes."* The shipped implementation (`vallum-reach` v0.2.x, wire format `VRC1`) took the ephemeral-KEM half of that requirement but not the PAKE half: the human phrase (`<channel>-<word1>-<word2>`, ~22.6 bits of entropy, modulo-biased channel) is fed directly into a KDF producing `bootstrap_key`, which AEAD-seals `M1`. Any observer of `M1` — the rendezvous operator, a LAN neighbor receiving the multicast beacon, or a network attacker — can enumerate the ~6.5-million phrase space offline and test each candidate by trial AEAD open. The phrase is acting as a low-entropy password in a construction that is offline-crackable *today, classically, in seconds-to-minutes*. This contradicts ADR-0061's stated threat model.

The research synthesis (report cited above) established:

1. **Magic Wormhole is the reference production system** for this exact shape (human-sized code + blind mailbox rendezvous). It ships 16-bit codes — *less* entropy than Reach's phrase — and is safe because SPAKE2 converts offline brute force into one noisy online guess per attempt (~32,000 detectable failures before 50% attacker success). Its own attack analysis confirms first-write-wins mailbox semantics and an optional human verifier as necessary companion controls.
2. **PAKE authentication is a live-interaction property** with no harvest-now-decrypt-later exposure: session confidentiality continues to rest entirely on Vallum's hybrid PQ-KEM layer. A classical PAKE is therefore a strict improvement over the status quo even though no mature post-quantum PAKE exists.
3. **CPace** (`draft-irtf-cfrg-cpace-21`, CFRG-selected balanced PAKE, in the RFC Editor queue as of late 2026) is specified natively over X25519, X448, ristretto255, and **decaf448** — the exact classical groups Vallum's suites already carry — is designed for composition into larger protocols, ships test vectors, and its security considerations explicitly treat quantum adversaries. SPAKE2 (RFC 9382) is standardized but its cipher suites are P-curves/edwards25519, none of which Vallum carries.
4. **Dragonblood** (Vanhoef & Ronen 2019) maps the PAKE failure classes: password-dependent iteration side-channels, downgrade attacks, implementation timing leaks. CPace's hash-to-curve generator derivation is constant-time-by-construction per the draft cipher suites, but implementation discipline (constant-time, no negotiation downgrade, pinned suite) is part of the security assumption, not decoration.

## Decision

**Adopt CPace over decaf448 as the authentication layer for 3-word phrase pairing, replacing the raw phrase-KDF bootstrap. Auto-Reach vault mode is unchanged. The confirmation spark becomes a mandatory human gate for phrase pairing. Wire format advances to `VRC2`.**

### Orthogonal planes

The PAKE does not enter the crypto suites (`0x0006`/`0x0007`/…). It replaces exactly one derivation:

```
VRC1 (current):  bootstrap_key = KDF(phrase, slot_context)          — offline-crackable
VRC2 (decided):  bootstrap_key = KDF(cpace_shared ‖ transcript ‖ slot_context)
```

Everything downstream — hybrid ephemeral KEM operations, staged keys, sealed payloads, punch/relay key derivation, suite negotiation in payload — is unchanged. The suites' confidentiality story is untouched.

### Message flow (3 messages, same mailbox stages)

CPace is a simultaneous one-value-each protocol; no additional round trip is added:

```
M1 offerer→joiner:  cpace_Ya ‖ offerer_hybrid_kem_pk            (plaintext; KEM public
                                                                 keys are not secret)
M2 joiner→offerer:  cpace_Yb ‖ joiner_kem_material ‖ conf_B ‖ AEAD(k2, joiner_payload)
M3 offerer→joiner:  conf_A ‖ AEAD(k3, offerer_payload)
```

Cryptographic weld: session keys derive as

```
root = KDF(cpace_shared ‖ pq_hybrid_kem_shared ‖ transcript_hash(M1 ‖ M2) ‖ suite_id ‖ "vallum:reach:v2")
```

so tampering with either the PAKE values or the PQ-KEM material desynchronizes both layers. Authentication no longer depends on encrypting M1; it comes from transcript binding plus mandatory key confirmation (`conf_A`/`conf_B` verified before any payload trust — mirroring RFC 9382's MUST-not-complete rule).

### CPace parameter binding

- Pin `draft-irtf-cfrg-cpace-21` (or its RFC successor) cipher suite for **decaf448** in the ADR; track publication and bump deliberately.
- CPace session-id / party-identifier handling (the RGLC UKS-attack discussion) is resolved by deriving the session identifier from the blinded `slot_id` and binding roles (`offerer`/`joiner`), suite id, and the domain separator `vallum:reach:v2` into the transcript — no optional fields left ambiguous.
- Password input is the canonical lowercase phrase string exactly as transcribed (`NN-word1-word2`). Phrase generation loses its modulo bias (rejection sampling or widening).

### Mandatory confirmation spark

For phrase-mode pairing, both sides print the spark and **at least one side must affirmatively confirm a match** before any enrollment, config write, UAPI peer insertion, or relay allocation proceeds. Auto-Reach (vault-root) mode skips the human gate because the 256-bit root already supplies mutual high-entropy authentication — no PAKE needed, and none is added.

### Threat model after this change

| Attacker | Result |
|---|---|
| Passive classical observer (incl. rendezvous operator, LAN) | Nothing — offline dictionary attack eliminated by construction |
| Active classical attacker | One online phrase guess per pairing window; failures are noisy and detectable by both peers (wormhole-proven economics) |
| Harvest-now-decrypt-later quantum | Nothing — ML-KEM hybrid layer still protects session keys; PAKE output has no long-term confidentiality role |
| Live quantum-capable active MitM inside the pairing window | Can defeat the classical PAKE authentication layer — the honest residual risk, accepted because (a) no mature PQ PAKE exists, (b) the mandatory spark is a non-cryptographic detection layer, (c) the window is minutes long |
| Auto-Reach vault mode | Unchanged — no PAKE, no offline dictionary surface (256-bit root) |

## Alternatives Considered

### Alternative 1: SPAKE2 over edwards25519 (RFC 9382)
- **Pros**: Full RFC status with security proof; most production evidence (Magic Wormhole); test vectors in RFC.
- **Cons**: edwards25519 is not in Vallum's primitive tree — importing it violates the no-new-primitives discipline without an audit finding; wormhole's M/N nothing-up-my-sleeve pitfall is a real implementation trap.
- **Why not**: CPace gives the same security theorem over a group already audited into the tree, with composability design intent and quantum-adversary analysis. SPAKE2 remains the documented fallback if CPace's publication stalls or the draft changes substantively.

### Alternative 2: SAS-only (phrase as pure rendezvous hint, no PAKE)
- **Pros**: No new cryptographic protocol; simplest implementation; spark entropy is the whole game.
- **Cons**: Leaves the online-guess window unprotected — an active attacker gets unlimited *unauthenticated* MitM attempts whose only detection is a human step users can skip; ZTNA doctrine and wormhole's design both say the verifier is a backstop, not the primary control.
- **Why not**: Wormhole ships PAKE *plus* verifier; the evidence says layered, not either/or.

### Alternative 3: High-entropy pairing codes (6+ words, no PAKE)
- **Pros**: No new protocol; offline brute force becomes impractical at ~66+ bits.
- **Cons**: UX regression against the ADR-0061 north star; still structurally wrong (secret-derived key encrypting the exchange); marginal because observers include the rendezvous and LAN tier by design.
- **Why not**: Solves the wrong problem — the construction, not the entropy, was the flaw.

### Alternative 4: Status quo / document as accepted risk
- **Why not**: Breakable offline today with classical hardware by exactly the adversaries the rendezvous blindness was designed to distrust. Directly contradicts ADR-0061's own mitigation text.

### Alternative 5: Wait for a post-quantum PAKE
- **Why not**: No mature candidate exists at any standardization level; authentication has no harvest-now-decrypt-later exposure, so classical PAKE is not a quantum regression for the confidentiality mission.

## Consequences

### Positive
- Offline dictionary attack on phrase pairing eliminated by construction; attacker economics become one noisy online guess per window (wormhole-proven).
- Zero new primitives in the tree: CPace-decaf448 reuses the RFC 9496 group already audited into the dual suites.
- Wire shape preserved: 3 messages, same mailbox stages, `VRM1`/`VRR1` codecs untouched (payloads are opaque).
- Boundary architecture preserved: `vallum-crypto` grows one small `PakeGroup` trait (`base_mul`/`mul`/`add`/`sub`/`encode`/`decode` plus hash-to-curve per the cipher suite), implemented once in `vallum-crypto-sdk`; `vallum-reach` stays sans-IO with no implementation dependencies.
- Verification path exists from day one: draft test vectors → KAT files matching the workspace's frozen-vector discipline.
- The mandatory spark converts a decorative printout into an enforced control, closing the human-verification gap independent of the PAKE.

### Negative / costs
- `VRC1`→`VRC2` is a wire-incompatible change; mixed-version pairing fails cleanly by version byte (acceptable — Reach is pre-ratification and outside the frozen audit snapshot).
- New security-critical protocol surface in `vallum-reach` raises the bar on the pending audit-scope decision: Reach now needs its own spec document, KAT vectors, and ideally Tamarin treatment before external audit.
- Implementation discipline is part of the security proof: constant-time scalar ops, no mode negotiation, pinned draft version (Dragonblood lessons).
- CPace's RFC is still in the editor queue; pinning a draft version carries a small tracking obligation.

### Follow-ups explicitly out of scope here
- ICE-lite path manager on the tunnel socket (ADR forthcoming — the UNSAF brittleness statement belongs there).
- Mailbox first-write-wins / burn-after-read / allocation quotas (independent hardening slice, but note wormhole's attack analysis makes first-write-wins a security control that interacts with this ADR's one-guess economics).
- Service-port enforcement and the policy object (ZTNA admission slice).

## Implementation notes

1. `vallum-crypto`: add `PakeGroup` boundary trait. `vallum-crypto-sdk`: implement over decaf448 using the group operations already exposed for decapsulation, plus the draft cipher suite's hash-to-curve.
2. `vallum-reach`: `exchange.rs` reshaped to the VRC2 flow above; phrase module loses modulo bias; wire version byte bumped; `VRC1` decoding retained only to produce a clean "peer uses incompatible Reach version" error.
3. Product driver (`vallum`): spark confirmation gate before enrollment/config write; `--yes` escape hatch is explicit, logged, and absent from the GUI path.
4. Tests: CPace KAT from draft vectors; VRC2 round-trip; offline-oracle regression test proving ciphertexts leak no password verifier (wrong-guess indistinguishability); mixed-version rejection; spark-gate integration test.
