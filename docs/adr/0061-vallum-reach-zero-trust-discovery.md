# ADR-0061: Vallum Reach — Zero-Trust Peer Discovery, Pairing, and Seamless Connection

**Date**: 2026-12-07
**Status**: agent default — pending operator ratification
**Deciders**: agent (drafting from operator design dialogue; pending operator ratification)
**Builds on**: ADR-0014 (identity documents & timed validity), ADR-0016 & ADR-0027 (mesh external agent over UAPI, roaming endpoints, opaque relay), ADR-0049 (seamless device enrolment — human is not a courier), ADR-0055 (deterministic seed import / vault custody), ADR-0058 (WebKit-free console), ADR-0059 (Vallum is the protocol; the VPN is a product), ADR-0060 (SSH enrolment leaves the product)

> **2026-12-10 amendment:** [ADR-0063](0063-v0-4-0-pin-forward-reach-and-endpoint-validation.md) supersedes this record's Tier 4 relay fallback, opaque relay client responsibility, and `VRP1`-era hole-punch implementation. The Reach problem statement, zero-trust capability model, blind rendezvous/STUN/DNS direction, and product/protocol split remain; the current implementation is direct-only `VRP2`.

## Context

Following the protocol/product split ([ADR-0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md)), a clean-slate end-to-end UX dogfood walkthrough was conducted on 2026-12-07 from a freshly uninstalled host. It surfaced both immediate implementation friction and a deeper architectural gap in how two Vallum nodes find and trust each other.

### Live dogfood evidence (2026-12-07)

1. **WebKitGTK desktop shell failure:** `vallum-gui` hung at 99.7% CPU in `WebKitWebProcess` on `libwebkit2gtk-4.1 2.52.6` with an Intel + NVIDIA hybrid GPU, rendering a blank black window even with `WEBKIT_DISABLE_DMABUF_RENDERER=1`. The fallback binary `vallum-console` ([ADR-0058](0058-the-console-core-is-a-crate-and-its-webkit-free-transport-a-binary.md)) required manual port discovery when `7317` was occupied and returned `403 Forbidden` if opened without its terminal-printed `?token=` query string.
2. **Runtime directory permission clobbering:** `scripts/install.sh` added the user to the `vallum` group and ran `chgrp vallum /run/vallum`, then ran `systemd-tmpfiles --create` on `packaging/vallum-tmpfiles.conf` (which specifies `root:root`), reverting `/run/vallum` to `root:root` mode `1770` and locking non-root consoles out of control sockets.
3. **Ghost units and stale copy:** After `install.sh --uninstall --purge` removed `/etc/vallum`, systemd still listed stopped units (`vallum@vallum0.service`, `vallum@vallum-cleanup.service`) that `service_targets()` surfaced as selectable VPNs. Both `vallum tui` and `FirstRun.tsx` still displayed stale `0x0003` suite copy (default is `0x0006` per ADR-0053), `FirstRun.tsx` still mentioned SSH enrolment (removed in ADR-0060), and `vallum uninstall` omitted `/usr/bin/vallum-console` and `vallum-console.8`.
4. **The human-as-courier problem:** Even with a working UI, connecting a laptop to an operator's own agent-managed VPS—or connecting two friends in a peer-to-peer mesh—still treats the human as a manual transport for internal machinery: pasting `vallum1-join:` URIs containing 6 fields, opening UDP `51821`, answering server-vs-client quizzes, or shuffling `.toml` and `.vallum-bundle` files.

The operator framed the true product north star as **"The Creation of Adam"** (*"You only have to reach out, Adam!"*): connecting a client to a VPS and connecting two peers in a P2P mesh are the **same problem**. Both hands reach out and meet directly without another communication channel, manual key copying, or raw IP entry.

## Synthesis of Prior Art & Ecosystem Foundations

Three existing foundations in the workspace and library converge on one solution:

1. **STOA (`/home/ikaaros/Coding/Gold/stoa`):**
   - **Self-sovereign identity (`SPEC.md §5.3`, `src/meshid.rs`):** Identity is a cryptographic hash of public keys (`BLAKE3`), never an IP address or DNS hostname.
   - **Non-authoritative rendezvous (`src/rendezvous.rs`, `SPEC.md §5.3`):** *"Address books, not authorities."* Nodes register under a namespace and peers authenticate each other end-to-end by signature; public dial keys (`BLAKE3(meshid)`) bootstrap first contact, while private dial keys hide who is meeting whom.
   - **Resolution ladder (`src/stun.rs`, `src/punch.rs`, `RELAY.md`):** Ordered path selection `direct (LAN / public IP) → STUN + hole-punch → trust-preserving relay → upgrade-to-direct`, where relays forward opaque ciphertext and cannot impersonate or decrypt endpoints.
   - **Zero-trust peer vouchers (`src/invitation.rs`):** Signed, short-lived, bounded invitations tie trust to cryptographic keys rather than directories.
2. **PQConnect (Bernstein, Lange, Levin & Yang, 2024):**
   - **Self-certifying fingerprint advertisements:** A compact post-quantum public-key hash rides in DNS (`CNAME` / `TXT`); the client fetches the full multi-kilobyte PQ key directly and verifies `hash(pk) == advertised_fingerprint` before trusting it—giving zero-ticket discovery for named servers without bloating DNS packets with ~2.4 KB keys.
3. **Zero Trust Access (ZTNA):**
   - **Identity is the perimeter:** Network location confers no trust. Every connection authenticates identity and posture per session.
   - **Least-privilege capability roles:** Peers are never granted blanket network trust by accident; explicit roles (`exit`, `mesh-only`, `service-port`) compile cleanly to Vallum's `allowed_ips` enforcement (matching [ADR-0027](0027-mesh-topology-and-control-plane.md)).
   - **Continuous verification and transparent UX:** Vallum's epoch ratchet (PCS) and timed `IdentityDocument` ([ADR-0014](0014-wireguard-gaps.md)) already re-verify sessions continuously; the user surface should ask *"Who am I reaching?"*, not *"Configure an interface."*

## Decision

**Introduce "Vallum Reach" — a unified, 4-tier zero-trust peer discovery, pairing, and NAT-traversal architecture built around one primary action (`vallum reach`), preserving `vallum-core` and `vallum-tunnel` untouched.**

### The 4-Tier Reach Resolution Ladder

Every connection attempt resolves in order from zero-infrastructure local discovery to relayed fallback, upgrading to a direct path whenever possible:

1. **Tier 1 — Same-LAN mDNS (Zero infrastructure):**
   - Encrypted presence beacons on the local network let devices on the same Wi-Fi/LAN find each other with zero internet dependency and zero rendezvous metadata.
2. **Tier 2 — Private-Dial Rendezvous + STUN / Hole-Punch:**
   - **Own-device Auto-Reach (Tailscale-style):** Devices sharing a root vault/account secret ([ADR-0055](0055-deterministic-seed-import-for-vault-custody.md)) derive a rotating blinded rendezvous slot `HKDF(root_secret, "vallum:reach:v1" || epoch_window)`. Both the laptop and an agent-managed VPS advertise and query the same blinded slot, mutually authenticate with hybrid PQ keys, exchange local + STUN-mapped `IP:port` candidates, and hole-punch directly. No tickets, IPs, or enrolment ports are touched by the user.
   - **3-Word Reach (Friend-to-Friend P2P & Agent-to-Human VPS):** When two parties do not yet share a root secret, one side runs `vallum reach` and receives an ephemeral 3-word spark (e.g. `7-amber-falcon`); the other runs `vallum reach 7-amber-falcon`. Both meet at a blinded mailbox slot derived from the phrase (the rendezvous never learns the words), run a rate-limited PAKE or ephemeral PQ-KEM + short visual confirmation spark, exchange their full `vallum1:` public lines, candidate endpoints, and offered capability roles inside that sealed channel, and hole-punch directly.
3. **Tier 3 — Self-Certifying Name / DNS Reach (PQConnect pattern):**
   - Running `vallum reach vpn.example.com` queries a compact PQ key fingerprint from DNS (`TXT`/`CNAME`), fetches the server's full `vallum1:` identity directly, verifies `BLAKE3(pk) == fingerprint`, and establishes the session without a separate out-of-band ticket.
4. **Tier 4 — Opaque UDP Relay Fallback + Upgrade-to-Direct:**
   - When symmetric NAT or restrictive firewalls block direct hole-punching, peers fall back to a transparent port-allocating UDP forwarder ([ADR-0027](0027-mesh-topology-and-control-plane.md) / STOA `RELAY.md` R5). The relay forwards already-sealed Vallum datagrams with zero key access and zero wire-format changes, and peers probe for upgrade-to-direct whenever network conditions allow.

### ZTNA Policy Compilation

- Pairing/discovery exchanges an explicit **capability offer** (`exit` for full-tunnel internet egress, `mesh-only` for peer-to-peer subnet reachability, or `service-port` for scoped application endpoints) rather than implicit blanket access.
- Local policy compiles the accepted capability directly into per-peer `allowed_ips` and guard posture, enforced in the data plane by `vallum-tunnel` cryptokey routing.

### Protocol vs. Product Boundary (honoring ADR-0059 & ADR-0027)

| Layer | Repository | Responsibility |
|---|---|---|
| Tunnel datapath | `vallum-protocol` (`vallum-core`, `vallum-tunnel`) | **Untouched.** Roaming endpoints, UAPI live peer updates, keepalive dialing, and epoch erasure already exist ([ADR-0027](0027-mesh-topology-and-control-plane.md)). |
| Reach pairing & candidate codec | `vallum-protocol` (new pure sans-I/O module) | Pure state machine and wire codecs for blinded slot derivation, PAKE/ephemeral PQ-KEM spark, `vallum1:` + candidate + capability exchange, and confirmation verification. Reusable by VPNs, P2P meshes, STOA-style agent networks, and mobile clients. |
| Reach I/O driver & policy | `vallum` (VPN product repo) | `vallum reach` CLI, mDNS/STUN/rendezvous/DNS-PQConnect network I/O, UDP hole-punch pacing, opaque relay client, ZTNA role → `allowed_ips` compiler, and UAPI driver. |
| Desktop UX | `vallum` (VPN product repo) | Lightweight, non-WebKitGTK GUI built around **Reach + Connect** (5-year-old primary surface, with advanced operator/telemetry views tucked behind an explicit toggle). |

## Alternatives Considered

### Alternative 1: Keep ticket strings (`vallum1-join:`) and patch WebKitGTK/TUI around them
- **Pros:** Minimal protocol work.
- **Cons:** Leaves the human as courier for 6-field URIs, requires port `51821` firewall choreography on every VPS, does not generalize to peer-to-peer NAT traversal, and fails the "both hands reach out" UX bar.
- **Why not:** Ticket-passing is an implementation-model leak ([ADR-0049](0049-seamless-device-enrolment.md)), not a user goal.

### Alternative 2: Build NAT traversal and discovery inside `vallum-core` / `vallum-tunnel`
- **Pros:** Single monolithic daemon.
- **Cons:** Couples network I/O, DNS, STUN, and pairing UX into the ~10k-line audited cryptographic core, violating [ADR-0027](0027-mesh-topology-and-control-plane.md) and [ADR-0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md).
- **Why not:** Keeping the I/O driver external over UAPI preserves the minimal audited protocol core while giving both VPN and P2P products a reusable sans-I/O Reach state machine.

## Consequences

### Positive
- **One mental model for every topology:** Connecting laptop ↔ agent-managed VPS and friend ↔ friend P2P use the exact same `vallum reach` interaction.
- **Eliminates out-of-band key/IP choreography:** Zero manual 2.4 KB key copying, zero UDP `51821` opening for normal pairing, and resilient to IP changes via roaming + rotating private rendezvous slots.
- **Reuses proven primitives:** Builds directly on `vallum-tunnel` roaming/UAPI, [ADR-0055](0055-deterministic-seed-import-for-vault-custody.md) vault seeds, and STOA's tested STUN/punch/relay design.
- **Honest ZTNA posture:** Capability roles compile to `allowed_ips` and sessions re-verify continuously via epoch ratchets and timed identity documents.

### Negative
- **Two moving layers:** Requires coordinating a pure sans-I/O Reach module in `vallum-protocol` with the I/O driver in `vallum`.
- **Rendezvous availability & metadata:** Public/3-word Reach requires either a community/self-hosted blind mailbox or DHT bootstrap, and a relay fallback requires bandwidth accounting (mitigated by blinded slot hashes, rate-limiting/PoW from STOA `RELAY.md`, and direct upgrade).

### Risks & Mitigations
- **Brute-force on short 3-word phrases:** Mitigated by using PAKE/ephemeral KEM with strict per-slot attempt limits (one/few tries before slot burn) rather than offline-crackable hashes.
- **Symmetric NAT blocking hole-punching:** Mitigated by Tier 4 opaque UDP relay fallback, surfaced transparently as `relayed` vs `direct` in status/doctor ([ADR-0016](0016-nat-traversal.md) / [ADR-0027](0027-mesh-topology-and-control-plane.md)).
- **UI transport fragility:** Mitigated by abandoning the broken WebKitGTK shell dependency in favor of a native/WebKit-free primary UI centered on Reach + Connect.

## Implementation Sequence

1. **Phase 1 — Clean-slate UX & install hygiene (immediate):** Fix `/run/vallum` group clobbering in `scripts/install.sh`, filter ghost systemd units in `vallum-console`, add `vallum-console` port fallback and automatic authenticated browser launch, fix `vallum uninstall` manifest and stale `0x0003`/SSH copy, and design the lightweight non-WebKitGTK GUI around Reach + Connect.
2. **Phase 2 — `vallum reach` 3-word pairing + STUN/hole-punch:** Add the sans-I/O Reach state machine to `vallum-protocol`, wire a minimal blind rendezvous + STUN + simultaneous UDP punch driver in `vallum`, and validate live laptop ↔ agent-managed VPS enrolment.
3. **Phase 3 — Auto-Reach, PQConnect DNS, and Opaque Relay:** Add [ADR-0055](0055-deterministic-seed-import-for-vault-custody.md) root-secret rotating rendezvous slots for zero-prompt own-device Auto-Reach, DNS fingerprint resolution (`vallum reach <domain>`), mDNS LAN discovery, and the opaque UDP relay fallback with upgrade-to-direct.
