# ADR-0055: Deterministic seed import as the sole external key-custody ingress

**Date**: 2026-12-05
**Status**: accepted — operator ratified in-session
**Deciders**: operator (ratified in-session 2026-12-05); agent (drafting)

## Context

ADR-0054 froze the cryptographic suite and enrolment-wire surface for external
audit: `0x0006` is the default, strict suite matching is intentional, migration
is explicit rekey, and `0x0005` is permanently dead. That freeze governs what
keys *are* on the wire. It deliberately does not say where key material may
*come from* — every key today is minted by `vallum keygen` from OS randomness
(`entropy::seed()` → `OsRng`).

The Origin ecosystem (`origin-envelope`) is building an agent-facing command
center in which a vault derives domain-separated subkeys deterministically
(`SubkeyDomain::Vallum` already exists in `origin-identity`). The Track-1
operations bridge (read-only tunnel awareness over MCP) shipped without
touching vallum. The Track-2 custody question — may a vault-derived seed become
a real vallum key? — is a key-custody evolution and therefore requires this ADR
before any implementation.

Two facts shape the decision:

1. **Vallum keys are already seed-expanded.** The key file format is
   `{version, suite, seed (32 bytes hex), signing}`; all keypairs (X25519,
   sntrup761, HQC-128 for `0x0006`) are expanded deterministically from that
   seed by `origin-crypto-sdk`. Randomness enters exactly once, at seed minting.
   There is no second crypto path.
2. **A seed-import ingress therefore changes no cryptography at all.** A key
   imported from externally supplied seed bytes is byte-for-byte
   indistinguishable in form, expansion path, and wire behavior from a key
   minted from OS randomness. The suites, the wire, strict matching, and the
   enrolment ceremony are all untouched.

The naive alternative — having the vault write vallum key files itself — is
rejected: it duplicates format knowledge across repositories, bypasses
`save_secret`'s permission discipline, and creates a second writer of a
security-critical file that must be maintained in lockstep forever.

## Decision

Introduce exactly one external key-material ingress: `vallum keygen` gains an
explicit opt-in `--seed-stdin` flag that reads exactly 32 seed bytes (raw or
64 hex characters) from standard input instead of calling `entropy::seed()`.
Everything downstream — suite expansion, identity derivation, `save_secret`,
permission enforcement, public-line encoding — is the unchanged existing path.

Invariants:

1. **Opt-in and explicit.** Without `--seed-stdin`, behavior is byte-identical
   to today. The flag never combines with `--json` quietness to hide what
   happened: stderr always states that a deterministic seed was imported.
2. **Exact length or refusal.** Anything other than 32 bytes / 64 hex chars is
   a hard error. No padding, no truncation, no interpretation.
3. **No format duplication.** The vault (or any external caller) supplies seed
   bytes only. Vallum remains the sole writer of its own key file format.
4. **No wire change.** Imported keys are ordinary keys. Strict suite matching,
   enrolment negotiation, and anti-replay all apply unchanged. Nothing about a
   key's origin is visible on the wire, and nothing needs to be.
5. **Not a recovery backdoor.** This does not weaken the existing protections
   exercised in production migration: overwrite refusal, invite-binding, and
   suite strictness are unaffected. A caller importing a weak or reused seed
   produces a weak or colliding identity — that is operator error, surfaced in
   documentation, not a defect the tool can prevent.
6. **Freeze compliance.** This ADR does not amend ADR-0054 because it does not
   change suite semantics or enrolment wire behavior. It is recorded as its
   own ADR because key custody is freeze-adjacent and deserves the same
   change-control discipline.

## Consequences

- Origin's vault can provision a vallum peer identity end-to-end: derive
  domain-separated seed → `vallum keygen --seed-stdin` → native key file with
  correct permissions → ordinary enrolment. The `origin-vallum-peer-v1` bundle
  format gains a real consumer, aligned to `0x0006` rather than the `0x0004`-era
  model it was drafted against.
- Disaster-recovery and key-backup restoration become expressible for free: a
  sealed seed backup can reconstitute the identical identity.
- New operational hazard, documented in `--help` and the manual: seed reuse
  across two devices mints colliding peer identities, and weak seeds mint weak
  identities. The flag is an expert ingress; the default path stays random.
- The audit surface grows by one flag on one verb — a few dozen lines — with no
  cryptographic content. This is precisely the class of change the freeze was
  designed to make visible rather than forbid.

## Alternatives considered

- **Vault writes key files directly**: rejected above (format duplication,
  permission bypass, second writer).
- **Deterministic HD-style derivation inside vallum itself**: rejected; vallum
  is not in the business of master-seed custody. Origin owns that discipline.
- **Do nothing (agents never hold identity)**: rejected by the operator's
  architectural direction — the command center requires agents to operate real
  tunnel identity under vault custody, with approval-gated use.
