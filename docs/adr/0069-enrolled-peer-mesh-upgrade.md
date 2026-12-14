# ADR-0069: Enrolled-peer mesh upgrade — end-to-end encryption with the hub as the floor

**Date**: 2026-12-14
**Status**: partially ratified — operator ruled in-session 2026-12-14 on the trust-ceremony posture (D7): fingerprint pinning with change alerts as the default, CA-verified documents optional. Ruled after first ratifying mandatory-CA and then re-examining it against the personal-tailnet threat model — the revision is the ratified position, recorded so the reasoning is not lost. Remaining specifics are agent default — pending operator ratification
**Deciders**: the operator (D7 posture); Devin (agent) for the remainder, pending ratification
**Builds on**: ADR-0027 (mesh as external coordination, not datapath), ADR-0064 (validation-gated migration composition), ADR-0068 (the overlay-service pattern this design reuses twice)

## Context

The personal-tailnet deployment — one VPS hub, N enrolled clients — is the
product's steering path. Its trust architecture has a property the marketing
never mentions because the mechanics hide it: **clients peer only with the
server**. Client-to-client traffic is decrypted at the hub and re-encrypted
onward, because that is what cryptokey routing means when the hub is the only
peer both sides share. The server is a mandatory plaintext intermediary for
every byte two clients exchange. This is not a bug; it is the topology. It is
also strictly worse than what Tailscale's architecture achieves, where the
relay forwards ciphertext it cannot read and direct paths remove it entirely.

ADR-0027 saw this in November and laid out the correct frame: the mesh is a
coordination problem, the datapath already has the primitives, and the relay
is a transparent port-allocating forwarder — *"on success it writes the
punched endpoint; on failure it writes the relay endpoint. The daemon does
not know or care which it got."* What ADR-0027 did not have was the amended
world: passive roaming is dead (ADR-0063), migration is validation-gated
(ADR-0064), and the validation machinery is keyed by pairing secrets that
enrolled peers — defined precisely by never having paired — do not possess.

The worst-case adversary of this design is named at the outset, because
every layer is evaluated against it: **the server itself, malicious or
compromised at distribution time.** It is already trusted — it is the
enrolment authority and today's plaintext intermediary — but a design that
claims to reduce trust in the server must say precisely how far that
reduction goes, and a distribution channel the server speaks through is a
channel it can lie in unless the cryptography says otherwise.

Three gaps therefore stand between the enrolled tailnet and the mesh:

1. **Clients do not know each other exist.** Enrolment is one-shot: the
   answer carries the server's peer entry and nothing else. There is no
   post-enrolment channel, no peer-set distribution, no presence.
2. **Clients hold no pairwise path keys.** ADR-0064 D2 is explicit:
   statically configured peers — which includes every enrolment — "can never
   participate in reach-derived migration validation." The machinery in
   `reach/migration.rs` is unreachable for them, deliberately.
3. **There is no transparent relay.** The only client-to-client path is
   cryptokey forwarding, which terminates encryption at the hub. A relay
   endpoint cannot be written into a peer entry because no relay exists to
   receive it.

### Facts established during design (verified against the tree)

1. **Enrolled clients are full-tunnel** (`client_config` emits
   `allowed_ips = ["0.0.0.0/0"]` on the server peer). A direct peer entry for
   another client carrying its overlay `/32` wins by longest-prefix match —
   the routing composition needs no invention.
2. **The overlay-service pattern is proven**: `vallum names` (ADR-0068) binds
   the server's overlay address and is reachable from every peer through the
   tunnel while being invisible to the public internet. Tunnel delivery
   authenticates the source by cryptokey binding — a datagram from
   `10.7.0.4` can only come from whoever holds that address's key.
3. **`vallum-core` exposes no key-export primitive.** ADR-0064 Alternative A
   already traced this: deriving migration keys from session keys "requires
   a protocol change — v0.4.0 exposes no such derivation."
4. **The migration composition is peer-agnostic in structure.**
   `reach/migration.rs` owns drivers keyed by path keys plus roles, looks
   them up in the reach-state file, and validates tuples. Nothing in it is
   intrinsically reach-shaped; the reach-state file is simply the only
   path-key source that exists today.
5. **The UAPI applies peer entries live** — `public_key`, `allowed_ips`,
   `endpoint`, `persistent_keepalive` — with the daemon's live-apply path
   proven by enrolment itself.
6. **STUN, candidate checklists, and hole punching exist** in `reach/` for
   the pairing path — sans-IO in the protocol crate, IO glue in this one.

## Decision

### D1 — The coordination plane is an overlay service, not a public one

The server runs a small companion service — `vallum-mesh@<interface>`, the
same deployment shape as `vallum-names@` — bound to the server's overlay
address. It is reachable only through the tunnel, so it inherits the
tunnel's authentication: a request's source overlay address is cryptokey-bound
to a key the server itself issued. The service is a bulletin board, nothing
more: clients **publish** their presence as a self-signed descriptor — an
opaque blob covering public line, overlay address, current candidate
endpoints, and a monotonic serial, signed with the client's own signing
half — and **poll** the board for the peer set: every other enrolled
client's descriptor blob, its identity document, its relay allocation, and a
monotonic board serial. The board stores and forwards blobs verbatim; it
composes nothing, because anything it composes is something it could
falsify (D7).

Three rules are load-bearing from the first increment:

- **One canonical peer reference.** Board rows, descriptors, key-exchange
  state, and migration state all key on the existing
  `vallum/peer/fingerprint/v1` hash of the public line — never the overlay
  address, never the peer name, both of which are operator-meaningful but
  not identity. Cross-layer ambiguity about which peer a record concerns is
  a class of bug this forecloses for free.
- **The signed body is the exact transmitted bytes.** The descriptor signs
  its wire serialization verbatim and verifiers hash the bytes as received.
  Nothing is ever reconstructed-then-verified: reserialization drift is the
  classic failure of signed-fragment designs, and every load path — cache,
  state file, restart — verifies before use or refuses the data regardless
  of how fresh it looks.
- **The schema carries IPv6 from day one** even when v4 is all that is
  published: candidate lists are address-family-tagged. Retrofitting a
  family onto a deployed schema is a flag day; reserving it is free.

No TLS, no tokens, no new authentication layer: the tunnel is the channel,
and the cryptokey binding is the identity. What the board must not do is
speak for a client it cannot verify — a publish is accepted only for the
source address the datagram actually carries, which the tunnel guarantees.

The trust consequence deserves plain statement: the server already knows the
peer table (it is the enrolment authority) and already sees flow metadata
(it forwards the traffic). The board adds candidate endpoints — WAN
addresses — to what the server holds. That is a real but small addition to
an already-concentrated knowledge position, and it is the same position
Tailscale's coordination plane occupies.

### D2 — The relay is a transparent port-allocating UDP forwarder (ADR-0027's design, built at last)

A second companion service, `vallum-relay@<interface>`, binds the server's
public address. For each ordered pair of enrolled peers it allocates a UDP
port; datagrams arriving on it are forwarded verbatim to the other end's
last-seen endpoint. It never parses, decrypts, or re-keys anything — it is a
NAT in miniature, and the byte it forwards is the byte it received. The
board distributes the allocations: client A learns that reaching client B
means sending to `server-wan:relay-port-AB`.

Two obligations are part of the service, not polish: it **never answers
a non-forwarding datagram** — an open UDP forwarder that responds is a
fingerprint and a reflector, one that never responds is a hole in the
network — and it **rate-limits per allocation** from the first increment it
ships in. The abuse shape is peer-targeted flooding (junk forwarded to a
real client, dropped by the tunnel but costly on the link), and because the
relay only ever sends to enrolled peers' endpoints it is not a general
reflection amplifier — but the flooding bound is the operator's bandwidth
bill, so the limits are configurable.

The relay is what makes everything else in this design honest, because it
establishes the **floor**: from the moment two clients configure each other,
they have a working end-to-end encrypted path — encrypted with each other's
keys, opaque to the server relaying it. Compare what it replaces: cryptokey
forwarding, where the server is the plaintext intermediary. The floor is not
a degraded mode of the mesh; it is the mesh's permanent guarantee, and it is
strictly better than today's only mode.

### D3 — Path keys are exchanged inside the floor tunnel, and the server never sees them

This is the decision the operator must ratify, and the one the design work
turned up that the prior records do not anticipate.

The obvious sources are all defective. Server-mediated generation (the
server picks the pairwise key and distributes it) leaves the server holding
a latent hijack capability forever — tolerable only because today is worse,
and a poor thing to carve into stone. Reach re-pairing is a user ceremony
per pair — the opposite of zero-touch. A protocol key exporter is the
cryptographically correct long-term answer and a cross-repository protocol
change — months, not weeks.

The exchange that is neither defective nor deferred: once the floor tunnel
exists, it *is* an authenticated, encrypted channel between the two peers —
its existence proves key control mutually, which is exactly what a key
exchange needs. So the path key is born inside it. Each peer's composition
layer generates 32 random bytes per counterpart, exchanges them over the
floor tunnel as ordinary overlay traffic (a small UDP protocol between the
peers' own mesh agents, bound to their overlay addresses), and XORs the two
halves. Neither side unilaterally determines the result; the server relaying
the exchange sees ciphertext it cannot read; no user is interrupted; no
protocol version moves.

The exchange rides the overlay, not the wire format: there is no new magic
datagram on the tunnel socket, no demux addition on the hot path, no change
to anything `vallum-core` owns. The cost is a small always-on listener per
client — the mesh agent itself, which the next decision already conjures.

The protocol is fixed-layout, versioned, and **idempotent**: a wiped or
reinstalled agent simply re-exchanges — re-running the ceremony must never
be an error state, because key loss by operator action is a normal event,
not an attack signal. Exchange state keys on the peer's fingerprint (D1).
One analysis recorded so nobody "fixes" it later: the XOR combination is
sequential, so the second mover can bias the result. This does not matter —
the path key defends against *third parties*, and the peer inherently knows
whatever key is established, so biasing buys a peer nothing it does not
already possess. No commit-reveal round is needed.

A protocol exporter remains the better long-term answer if the protocol
grows one for other reasons; the key-exchange protocol versions forward
either way, and the migration machinery does not care where the key came
from — that is already its design (fact 4).

### D4 — The mesh agent is a per-client companion process driving the daemon over its own control socket

ADR-0027's structural decision survives intact: the daemon stays a tunnel.
The new logic — polling the board, publishing presence, running the key
exchange, feeding candidate endpoints, driving validation — lives in a
client-side agent, `vallum-mesh`, running beside the daemon on every
enrolled device. It writes peer entries to the local daemon over the same
control socket enrolment already uses: for each board peer, a `[[peer]]`
entry with its public line, its overlay `/32` in `allowed_ips`,
`persistent_keepalive`, and the relay allocation as its initial endpoint.
The daemon does not know or care that the endpoint is a relay.

The agent's privilege is the deepest trust addition in the design — it
writes peer entries to the daemon's control socket, so its compromise is a
tailnet-membership compromise. The mitigation direction — *agent default,
pending operator ratification* — is a **scoped control credential**: the
control socket learns a capability that may add and update mesh-shaped peer
entries (public line, overlay `/32`, endpoint, keepalive) but may not alter
the interface, remove peers, or read secrets. This is a small change in the
most-audited component, and it is justified because the alternative —
hardening-only — leaves the full socket in the agent's blast radius, while
the filtered-proxy alternative adds a moving part for the same containment.

The migration composition extends rather than forks: the driver lookup in
`reach/migration.rs` gains a second path-key source (the agent's key-exchange
state file, same secrecy posture as the reach-state file ADR-0064 D1
created), and roles are assigned deterministically — the lexicographically
smaller public line challenges first — since enrolment carries no pairing
role. Validation then works exactly as it does for paired peers: a validated
candidate replaces the relay endpoint; a lost path revalidates or the agent
writes the relay endpoint back. The hub is the floor in both directions of
the migration lifecycle.

### D5 — Candidate exchange rides the board; punching reuses the reach machinery

Each client publishes its candidate endpoints (lan, stun-mapped, port-forward
where configured — the same checklist `reach` uses) to the board on a refresh
cadence; the board redistributes them in the peer set. When a pair's key
exchange completes, both agents already hold each other's current candidates
and can begin validation immediately — no per-pair exchange round trips
through the server, no new message types.

STUN discovery runs in the agent using the existing `reach/stun.rs` glue.
Hole punching is deliberately *not* the first increment's concern: the
relay floor means a failed punch costs nothing — the path simply stays
relayed, which is where it started. The punch machinery from `reach/` is
reused when direct validation begins, because the failure mode it exists
for is already harmless.

### D6 — Cryptokey forwarding stays, scoped as the legacy floor

The server's intra-account forwarding is not removed: clients enrolled
before this work, and peers that for any reason never complete the mesh
setup, keep the path they have today. It is strictly dominated — plaintext
at the hub, no migration — but removing it would strand every deployment
mid-upgrade. It becomes the floor beneath the floor, visible in `vallum
show` output as what it is, and documented as the migration path's starting
point rather than a supported end state.

### D7 — Trust verification is pinned fingerprints by default, CA documents optional (operator-ratified)

The worst-case adversary named in the context — the server substituting keys
at distribution time — is real but narrow, and the honest analysis sizes it:
an attacker who owns the server already owns enrolment going forward, so the
achievable ceiling for established relationships is *detection*, not
prevention. The design therefore buys detection cheaply instead of
prevention expensively.

**Default posture — pinning with change alerts.** Every client agent pins
each mesh peer's fingerprint the first time the board distributes it, in a
root-owned state file beside the reach-state. A later distribution whose
fingerprint for the same overlay identity differs is a loud event: the peer
is not configured, the change is logged and surfaced in `vallum show`, and
operator intervention is required to accept it. Substitution must persist to
be useful, and persistence is exactly what pinning exposes. This costs the
operator nothing — no ceremony, no offline key — and it covers the bulk of
the realistic attack volume.

**Optional posture — CA-verified documents.** Operators who want prevention
rather than detection can run the existing identity-document machinery as a
mesh-wide policy: enrolment then includes a CA-signed document binding the
public line to the peer name, the board distributes document alongside
descriptor, and agents verify the issuer signature against a CA public line
pinned at enrolment before admitting any peer. The server cannot substitute
what it cannot sign. This is the correct posture for multi-user tenancy —
if the desk's future materializes, documents become mandatory *there* — and
it is available to a personal operator who wants it. It is deliberately not
the personal default: the threat it closes is narrow, the ceremony is real,
and matching cryptography to the threat model is the discipline this
decision records. (The operator first ratified mandatory-CA and revised it
to this posture in the same session, reasoning that the mandatory form
answers a network shape — strangers enrolling — that a personal tailnet
does not have.)

**Whichever posture, transparency is constant.** Peer fingerprints,
verification state, and pinning status are visible in machine-readable form
in the `--json` envelope — agents, including the operator's own automation,
must be able to *check* the network rather than assume it.

### D8 — Distribution is scoped by tenancy policy

Client isolation today is enforced at the server's forwarding plane: clients
cannot reach each other because the hub will not forward. Direct mesh paths
bypass the hub entirely, so naive mesh distribution would silently dismantle
the isolation boundary of any deployment that relies on it. The board
therefore computes peer sets per-client under the tenancy policy: flat
tenancy meshes freely; isolated clients receive no peer entries (or only
those the policy permits); service-tenancy deployments mesh within whatever
the account structure allows. A client that receives no entries is not in a
failure state — it simply has no mesh, which is exactly what its operator
configured. The same mechanism is the natural future home of narrower
least-privilege scoping: peer entries whose `allowed_ips` cover less than
the host's full `/32`, for agent-shaped clients that should reach some
services and not the whole machine.

### D9 — `mesh_required`: fail visible is an operator choice

The legacy floor (D6) is also a downgrade surface: an attacker who cannot
break the mesh can still attack its availability — flood the relay, starve
the board — and traffic falls back to the cryptokey-forwarded path where
the hub sees plaintext. Availability attacks become confidentiality attacks
through the fallback. The default remains fail-available, because a backup
that stalls when the relay dies is worse for most operators than one that
completes hub-visible — but clients whose operators set `mesh_required` in
the agent's posture *refuse* the legacy fallback for meshed destinations:
no validated or relayed mesh path means no traffic, loudly. The setting is
per-client, never distributed, because fallback posture is the operator's
sovereign decision and never the server's.

## Alternatives considered

### A. Server-mediated path keys
- **Pros**: no key-exchange protocol at all; the board simply distributes
  pairwise keys with the peer set.
- **Cons**: the server holds every pairwise key in perpetuity — a latent
  endpoint-hijack capability against every direct path, forever. Tolerable
  only in comparison to today's full-MITM floor, and it never decays.
- **Why not**: the floor-tunnel exchange (D3) achieves strictly better
  secrecy with a small UDP protocol the agent already needs a listener for.
  The server's knowledge should shrink as the mesh matures, not crystallize.

### B. Wait for a protocol key exporter
- **Pros**: the cryptographically canonical source; no application-layer key
  protocol at all.
- **Cons**: a vallum-core change, a protocol ADR, a version interaction with
  mixed-version peers, and the enrolled tailnet stays plaintext-at-the-hub
  for the duration — months, for a property the floor-tunnel exchange
  already provides.
- **Why not**: not rejected — deferred. If the protocol grows an exporter,
  the key source swaps underneath machinery that is already source-agnostic.

### C. Reach re-pairing for enrolled peers
- **Pros**: pairing-grade keys today; every piece of machinery already
  exists, including persistence.
- **Cons**: a 3-word ceremony per pair of devices — O(n²) user interaction
  for a feature whose entire purpose is to be invisible. The personal
  tailnet is supposed to be *less* ceremonial than ad-hoc pairing, not more.
- **Why not**: the ceremony exists for strangers; enrolled devices already
  share a trust root and, once the floor exists, a secure channel. Using it
  is the correct minimization.

### D. A public control plane (TLS, tokens, the Tailscale shape)
- **Pros**: reachable before the tunnel is up; no bootstrap dependency on
  the floor.
- **Cons**: a new public attack surface on the one host the tailnet cannot
  afford to expose further; an authentication layer duplicating what the
  tunnel already proves; TLS certificate machinery for a problem the
  cryptokey binding already solves.
- **Why not**: the bootstrap dependency is illusory — enrolment itself
  delivers the initial configuration over the floor's prerequisite, and a
  client whose tunnel is down has no use for peer endpoints anyway.

### E. Teach the daemon the mesh (rejecting ADR-0027)
- **Pros**: one process, no companion units, no control-socket choreography.
- **Cons**: everything ADR-0027 said, plus two years of hardening since:
  the daemon is the most-verified component in the system, and every line
  of coordination logic added to it is a line the verification surface
  grows by.
- **Why not**: ADR-0027's reading is still correct; the intervening years
  strengthened it. The daemon stays a tunnel.

## Consequences

### Positive

- **The server's data-plane visibility collapses.** Client-to-client traffic
  becomes end-to-end encrypted on every path the mesh manages — relayed or
  direct. The hub goes from mandatory plaintext intermediary to blind
  forwarder to absent, with each step a strict improvement and no step ever
  worse than today.
- **Bandwidth and latency stop transiting the hub** for pairs that validate
  direct paths — the backup-to-the-NAS case that motivated the workstream.
- **Nothing in the protocol or the daemon's wire format changes.** The
  protocol pin does not move; the daemon gains exactly one scoped-credential
  mechanism on its control socket (D4) — no datapath code, no wire change —
  and the verification surface otherwise grows only in the companions.
- **Every piece of machinery the design consumes already exists** and is
  gate-tested in its own context: migration validation, STUN, candidate
  checklists, control-socket live apply, the overlay-service pattern, the
  hardened companion-unit shape.
- **Hard-NAT pairs degrade gracefully** because degradation is the floor,
  and the floor is already good — the property Tailscale's DERP design has,
  achieved here by construction rather than by fallback logic.
- **Distribution-time substitution is detectable from increment 1** —
  pinning makes a persistent attack visible without costing the operator a
  ceremony, and the document path exists for networks whose shape justifies
  prevention (D7).

### Negative

- **Three new companion services** (`vallum-mesh@` on server and clients,
  `vallum-relay@` on the server) — units, hardening, failure stories, and a
  supervision surface the operator must understand. The naming service is
  the template, but three is three.
- **The relay is public-facing** by necessity — it must be reachable from
  arbitrary networks. It forwards ciphertext blindly, which bounds its
  abuse surface, but an open UDP forwarder is a reflection-amplification
  shape and must be rate-limited and pair-scoped from the first increment.
- **The board concentrates WAN metadata** — candidate endpoints of every
  client — in addition to what the server already holds. Documented in D1;
  not hidden.
- **The agent is a writer to the control socket** — the trust boundary
  ADR-0027 warned about, now realized: it can add peers. It runs root-adjacent
  by necessity and its compromise is a tailnet compromise. The hardening bar
  is the daemon's, not a typical companion's.
- **The key exchange is a novel application-layer protocol** — small, but
  novel. It carries no authentication machinery of its own (the tunnel is
  the authentication), and that fact must be enforced in review, because
  the temptation to "strengthen" it will reappear.

## Implementation sequence

Each increment is independently shippable, independently useful, and ordered
so that every step ends with the system strictly better than before it.

1. **The board**: `vallum-mesh@` server-side service — publish/poll, serial
   monotonicity, cryptokey-bound writes, tenancy-scoped distribution (D8).
   Client agent with polling only; peer entries written with relay endpoints
   *disabled* (config surface complete, traffic path unchanged). Fingerprint
   pinning with change alerts lands here (D7 default) — it is cheap, and the
   pin file must exist before any traffic decision ever depends on the
   board. Verification discipline is an increment-1 requirement, not a later
   hardening: exact-wire-byte verification, verify-on-every-load, refusal of
   unverified data regardless of freshness. Agent-consumable identity state
   rides the `--json` envelope from the start. Proves the control plane
   end-to-end with zero data-plane consequence.
2. **The relay**: `vallum-relay@` — allocation, forwarding, rate limiting.
   Agents write relay endpoints into peer entries. **The tailnet becomes
   end-to-end encrypted at this increment** — the security deliverable of
   the whole program lands here, before any direct path exists.
3. **The key exchange** between agents over the floor tunnel; path-key
   persistence; migration-composition source extension. Still no traffic
   change — validation machinery armed but endpoints untouched.
4. **Candidate publication, validation, and migration**: direct paths come
   live. Integration test: netns pair relayed, then validated direct, then
   the direct path blackholed and the endpoint observed returning to the
   relay.
5. **Observability**: relayed-vs-direct per peer in `vallum show`, migration
   counters, the topology honesty ADR-0016 demanded.

## Open questions

1. **Board serial synchronization across server restarts** — the serial must
   survive restarts or rollback detection fires spuriously. Leaning: persist
   with the peer table the server already owns.
2. **Relay port exhaustion and reclamation** — ports per pair are cheap at
   personal-tailnet scale and a real resource at desk scale. The allocation
   policy (per-pair persistent vs pooled) is deferred to increment 2's
   implementation notes.
3. **Scoped credential mechanics** — the direction is decided (D4): the
   control socket learns a mesh-scoped capability. What remains open is the
   exact shape — a second socket with narrowed verbs, or a credential
   presented on the existing socket — and it lands in increment 1's
   implementation notes.
4. **Mixed-version peer behaviour** — a client whose agent is older than its
   peers' must degrade to relayed-only, never fail closed. The board's
   schema versioning carries this; exact semantics in increment 1.
