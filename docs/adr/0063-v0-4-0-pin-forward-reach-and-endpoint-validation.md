# ADR-0063: vallum-protocol v0.4.0 pin-forward — direct-only Reach and the endpoint-validation boundary

**Date:** 2026-12-10
**Status:** agent default — pending operator ratification
**Deciders:** agent
**Builds on:** ADR-0061 (Vallum Reach), ADR-0062 (CPace pairing and mandatory confirmation), vallum-protocol ADR-0063/0064/0065/0067 as shipped in protocol `v0.4.0`

## Context

The product pins `vallum-protocol` by exact release tag. Protocol `v0.4.0` deliberately changed three product-visible security boundaries at once:

1. Reach pairing moved to wire format `VRC3`; `VRC2` peers are rejected rather than compatibility-parsed.
2. The experimental `VRR1` opaque data relay, relay hints, and relay tokens were removed from the protocol. Direct-path validation is now typed, role/pair-bound `VRP2` machinery with anti-amplification budgets.
3. Tunnel authenticated payload traffic no longer commits a new outer endpoint by itself. The tunnel emits an exact endpoint-validation trigger; only an explicit validated-endpoint event commits that tuple.

These are not rolling-compatible changes. Continuing to float the old product behaviour across them would either fail to compile or, worse, silently recreate the semantics the protocol removed.

## Decision

**Adopt protocol `v0.4.0` as a lockstep product migration. Reach becomes direct-only, phrase pairing gains an affirmative confirmation gate, and passive first-packet data-plane endpoint migration remains fail-closed until a real validation composition exists.**

Specifically:

1. **Exact pin and lockstep deployment.** The product pins `vallum-protocol` to tag `v0.4.0` (commit `92eb92897a21d0bab4c445d991bfa94f08330940`). `VRC3` is not wire-compatible with `VRC2`; pairing peers must upgrade together. The public rendezvous host is upgraded before clients during deployment validation.
2. **Relay excision.** The product's experimental `VRR1` UDP forwarding server, relay allocation client, relay payload fields, relay-port CLI surface, and silent relay fallback are removed. `vallum reach rendezvous` is only the blind `VRM1` mailbox plus STUN mapping service. If no candidate pair validates, pairing fails explicitly rather than degrading to a relay.
3. **Confirmation before use.** Phrase pairing displays the confirmation spark and requires an affirmative terminal answer before the outcome is consumed for peer insertion or config writes. Auto-Reach confirms immediately because vault-root slot derivation already supplies high-entropy mutual authentication. `--yes` is an explicit, logged automation escape hatch, not a default. Non-interactive phrase pairing without `--yes` rejects the outcome.
4. **Protocol path machinery, not product hole punching.** Product punch logic is deleted in favour of the sans-IO `PathChecklist`/`PathProbeDriver`: typed candidates, canonical pair identifiers, probe-seed budgets, triggered checks, nomination, and terminal selected/no-direct-path outcomes stay in the protocol crate; the product owns only sockets, time, randomness, and I/O.
5. **Human-skew-aware probe pacing.** Because the mandatory spark comparison means the two sides can begin validation seconds apart, the product stretches one checklist transaction to 25 seconds with eight paced transmissions inside a 30-second outer validation budget. Eight 69-byte `VRP2` datagrams are exactly the protocol driver's default 552-byte per-tuple seed allowance, so this adaptation absorbs ordinary human confirmation skew without raising the protocol's anti-amplification budget.
6. **Endpoint validation is not faked.** The daemon supplies the best available local receive tuple its socket abstraction reports and logs rate-limited endpoint-validation triggers. For a concretely bound socket that tuple is exact; for a wildcard-bound socket it is the bound wildcard tuple. This pin-forward deliberately does not add packet-info capture or expand the daemon's seccomp surface for `recvmsg`; the protocol explicitly permits that less precise tuple rather than guessing. The daemon does **not** inject `EndpointValidated` merely because a packet authenticated. A future host composition must use real Reach migration validation before committing a new data-plane tuple. Completed tunnel handshakes retain the protocol's existing endpoint-establishment semantics; passive payload traffic alone is no longer proof of migration consent.
7. **Deferred composition.** Statically configured tunnel peers do not currently carry the Reach path key, exchange role, and selected exact-path context needed for migration validation. Wiring that composition — including production `IP_PKTINFO`/`IPV6_PKTINFO` capture and the seccomp impact of permitting `recvmsg` — is follow-up architecture, not a mechanical part of this pin-forward.

## Alternatives Considered

### Alternative 1: Keep the opaque relay as product-only machinery
- **Pros**: preserves some double-NAT connectivity that direct hole punching cannot establish.
- **Cons**: reimplements exactly the half-specified relay surface the protocol removed; consumes bandwidth on the rendezvous host; hides topology; creates a second data-plane indirection system outside the protocol's tested boundary.
- **Why not**: the operator topology is bastion-centric, with a publicly reachable server; relaying belongs in a deliberately designed external system if measurement later proves it necessary.

### Alternative 2: Preserve the old decorative spark flow
- **Pros**: no user-interface interruption; automation keeps working unchanged.
- **Cons**: a low-entropy human pairing ceremony whose verification nobody affirmatively performs is not a verification ceremony; `UnconfirmedReachOutcome` exists precisely to make that ambiguity unrepresentable.
- **Why not**: enrollment before confirmation would defeat the CPace/spark layering ratified in ADR-0062.

### Alternative 3: Treat authentication as endpoint validation
- **Pros**: preserves instant passive roaming.
- **Cons**: proves only possession of session keys, not that the outer tuple consents to receive ordinary traffic or is safe to migrate toward; reopens endpoint-redirection abuse the protocol boundary was designed to close.
- **Why not**: fail-closed is preferable to silently insecure migration.

## Consequences

### Positive
- Mixed-version Reach pairing fails at the version boundary instead of silently downgrade-parsing.
- The rendezvous host is smaller and safer: mailbox plus STUN only, no opaque bandwidth-forwarding allocation.
- Spark confirmation is now a control rather than a decorative printout.
- Direct-path validation uses tested protocol machinery with anti-amplification budgets rather than hand-rolled product probes.
- Authenticated payload traffic can no longer redirect endpoints by itself.

### Negative
- Peers that cannot establish any direct candidate pair now fail to pair; there is no relayed connectivity fallback.
- Passive data-plane roaming is slower or absent until rekey/handshake semantics or a future exact-validation composition re-establishes the endpoint. This is a deliberate security regression in convenience, not an oversight.
- ~~The GUI/`vallum-ops` Reach path is non-interactive today.~~ *(Resolved 2026-12-10, same pin-forward series: `--confirm-stdin` gives the console a line-oriented driver protocol and the desktop now runs a genuine two-stage comparison — the human transcribes the four digits as shown on the other device, checked programmatically, while the words are compared visually. `vallum-ops` never answers the ceremony itself.)*
- Static peers lack the Reach-specific state needed for migration validation, so composing `SelectedPathDriver` with the tunnel is new architecture rather than a small patch.
- Initial Reach validation still runs on the temporary pairing socket. It proves a direct pairing path, not by itself the exact long-lived tunnel socket tuple; server enrolment deliberately relies on the durable server endpoint and subsequent tunnel handshake, while full same-socket path-manager composition remains future work.

### Risks
- **Deployment split-brain:** `VRC2` and `VRC3` peers cannot pair. Mitigation: upgrade the rendezvous/server side first, keep a `v0.3.1`-era rollback build, and treat client rollout as lockstep.
- **NAT success regression:** real hole-punch success cannot be faithfully proven in CI. Mitigation: validate on the wingman VPS deployment and record direct-path failure rather than reintroducing silent relaying.
- **Confirmation fatigue:** users may reflexively type yes. Mitigation *(implemented 2026-12-10)*: the desktop ceremony requires transcribing the four digits as shown on the other device — programmatically checked, so a mismatch is surfaced as a possible man-in-the-middle rather than clicking through — with the two words verified visually.
