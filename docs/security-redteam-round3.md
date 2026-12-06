# Red team, round three: the two trust topologies

Follows `security-redteam-round2.md`. Round one broke admission. Round two broke
the things a user is asked to trust. Round three asks a question neither round
could: **trust whom, in which product?** Vallum is one protocol carrying two
products with different trust topologies, and this round attacks the boundary
assumptions of each — plus the places the two bleed into each other.

Method: read the code, not the documentation. Every claim below was verified
against the tree at this commit, and the positive verifications (attacks that
failed) are recorded at the end — an audit that only lists wounds is hiding
where the armor is.

---

## The frame: one protocol, two trust topologies

**Mode A — personal infrastructure.** One trust domain: the operator owns the
server and every client. All adversaries are outside the perimeter. Security
questions are perimeter questions: who may enrol, who may connect, how fast
can the operator revoke.

**Mode B — provider service.** Three parties in partial trust. The client does
not fully trust the provider; the provider does not fully trust the client;
both face the internet. Security questions are boundary questions *in both
directions at once*.

A mechanism correct in one mode is a vulnerability pattern in the other. The
canonical example: `setup --remote` borrows the operator's SSH authority and
extends it onto a client machine. In Mode A that is merely redundant (the
operator already owns both ends — the ticket is strictly narrower). In Mode B
it is catastrophic as a pattern: the client machine, potentially hostile,
arrives carrying root-equivalent authority over the server. **Enrolment
authority must be narrow; shell authority must never be the mechanism.**

What the two modes share — correctly — is the wire: the enrolment responder,
the ticket format, the sealed exchange. What differs is only *who may mint*
and *what the mint represents*. That separation already exists in the
architecture (ADR-0044/0045/0047/0049); this audit tests whether it survives
contact with the implementation.

---

## Findings

### R3-1 — The desk is a root process with an internet-adjacent HTTP surface (high, Mode B)

`packaging/vallum-desk@.service` runs the desk as root because the daemon's
control socket is `0600` and peer operations mutate `/etc/vallum` and `/etc/ufw`
(the unit's own comments say so). The desk binds loopback — but the documented,
intended deployment is behind a TLS reverse proxy, which makes it effectively
internet-facing. So the service-mode architecture is: **a Python HTTP server,
exposed to the internet through a proxy, running as root on the tunnel server.**

The mitigations are real: `NoNewPrivileges`, `ProtectSystem=strict` with bounded
`ReadWritePaths`, `PrivateTmp`; parameterized SQL throughout; constant-time
admin-token comparison (`secrets.compare_digest`); account tokens stored as
SHA-256 digests; subprocesses in list-argv form, never shell; public lines
canonically validated before they reach argv; authentication checked *before*
the expensive daemon call (`_add_device_impl`); reservations race-safe under
the lock; tombstones instead of deletes. The code inside the boundary is the
most careful Python in the tree.

None of that changes what a single memory-corruption or logic bug buys: root on
the tunnel server, plus — because `peer invite` opens the enrolment port through
ufw — write influence over the host firewall. The blast radius of one desk
compromise is the whole server, every tenant's tunnel access, and the firewall.

Compare Mullvad's published architecture (X41 audit, Jan 2026): the API and the
relays are separate machines with separate compromise domains; relays hold only
 WireGuard keys and cannot link them to accounts; even the anti-abuse service
sees only obfuscated keys. Vallum matches the daemon side of this (ADR-0044:
the daemon is account-ignorant — verified: the desk reaches it only through the
CLI, and traffic/counters carry no account data). What vallum does **not** yet
match is the inverse separation: the account layer holding *less* privilege
than the tunnel's owner. Today it holds *the same* privilege — root.

#### Blue

The desk never needs root directly — it needs exactly four operations: mint a
pinned invite, remove a peer, rotate a peer, read `show --json`. A narrow
privileged helper (the server-side analogue of `vallum-ops`, a few hundred
lines of auditable bash/python, socket-activated or sudoers-scoped) exposes
exactly those verbs; the desk process itself drops to an unprivileged user.
Cost: one new trust artifact to audit, and the CLI contract gains a boundary
process. This is the highest-value hardening item in this audit. The X41
finding class it closes is not hypothetical — their audit found exactly this
shape of authorization bypass in Mullvad's relay-facing service (Peerkaboo),
on a much smaller exposed surface.

### R3-2 — NOPASSWD `vallum-ops` makes user-level code root-capable — including enroling the machine into a hostile network (medium-high, Mode A)

`/etc/sudoers.d/vallum-ops` grants the operator user passwordless root over the
entire dispatcher verb set: `service stop`, `remove` (config destruction),
`update` (fetch and run a release installer as root), `setup-server`, `join`.

The dispatcher's input validation is genuinely careful — charset-checked names,
leading-dash rejection, signed-artifact verification for self-update, no
baked-in paths. Injection is not the issue. **The issue is that no exploit is
required at all**: any process running as the user — a malicious npm postinstall,
a compromised Electron app, anything — can invoke root operations by executing
a file in `/usr/local/sbin`.

The sharpest version: `vallum-ops join` with a ticket for an attacker-controlled
server enrols the machine into the attacker's network. The attack persists
across the process's death (a systemd unit), routes the system's traffic —
including root's — through the attacker's exit, and looks exactly like a
legitimate enrolment in every log. User-level malware already owns the user's
browser traffic, so the marginal gain is system-level capture and persistence —
but that marginal gain is real, and it costs the attacker zero exploits.

The honest defense of the current design: this is the standard desktop-VPN
tradeoff (the console must be operable), and Mullvad's management interface is
similarly reachable. But Mullvad's surface is *one daemon's* control socket —
not a verb set that includes installing software and enrolling into new
networks. Vallum's dispatcher is wider.

#### Blue

Not a fix so much as a scoping decision that must be made consciously, per
verb: (a) read-only/discovery verbs (`list`, `status`, `journal`) stay
NOPASSWD; (b) state-changing verbs on the *existing* enrolment
(`service`, `enable/disable`) stay or move to polkit with cached auth;
(c) *authority-crossing* verbs — `join`, `setup-remote` while it lives,
`setup-server`, `remove`, `update` — should require polkit interactive
authorization or root, because they cross trust boundaries rather than operate
within one. Cost: the console's seamless join flow gains one authorization
prompt — which is, not incidentally, what every platform's installer already
trains users to expect at a trust-boundary crossing.

### R3-3 — SSH enrolment is authority laundering (medium, both modes)

Verified in the tree: `vallum-ops setup-remote` → `vallum setup --remote` → an
ssh subprocess running `sudo vallum peer enroll` on the server, driven by the
*client-side* machine's SSH access. The console's join dialog exposes this as a
first-class path beside tickets.

The mechanism's existence teaches users the wrong security model: that giving
a client machine shell-derived authority over the server is a normal thing to
do. In Mode A it is unnecessary (the ticket is narrower and already works —
the enrolment responder is cookie-gated, rate-limited, and battle-tested in
this same tree). In Mode B it is a category error. Every competitor audited in
the enrolment research (Tailscale, NetBird, headscale, Mullvad, wg-easy,
PiVPN, innernet) converged on mint-then-redeem tokens; none of them enrols
devices through shell access. The market evidence and the blast-radius logic
point the same way.

#### Blue

Remove as a product path: console first, then deprecation in the CLI, per the
user's in-session direction. Operators who genuinely want ssh-mediated peer
addition keep the primitives (`peer add --public-key-file` over their own ssh)
— what dies is the product's *blessing* of the pattern, not the capability.
Requires an ADR reversing the enrolment half of ADR-0035 (whose mesh half is
unaffected — signed peer sets distributed over SSH are operator-to-operator,
authority stays inside one trust domain).

### R3-4 — A compromised or malicious desk enroles phantom devices; detection is transparency-only (medium, Mode B)

The desk mints invites. Nothing cryptographically binds a mint to the account
holder's consent beyond possession of the bearer token at request time — so a
compromised desk (or a malicious provider, or a provider compelled) can enrol
devices onto accounts silently. The same is true of Mullvad and of Tailscale
without tailnet lock; this is the industry-standard residual risk, not a
vallum-specific defect.

What vallum has today: the desk SQLite keeps tombstone audit rows; the client
can read its device inventory (`vallum account`); device names are
human-readable. What vallum does not have: any *proactive* surfacing — a new
device appears only when the user happens to look.

The threat-shape asymmetry matters and is easy to get wrong:

- **Service mode with client isolation** (`client_isolation = true`, the
  alpha's ratified posture): a phantom device can abuse the exit — free-riding,
  attack sourcing — but cannot reach other tenants' devices or read their
  traffic. Blast radius: abuse and liability, not confidentiality.
- **Personal mode, flat topology** (peers reach each other — a feature per
  ADR-0047): an inserted peer *can* reach every other device in the network.
  Blast radius includes the other machines. But in personal mode the minting
  authority is the operator's own root — the phantom-device scenario requires
  server compromise, at which point nothing was going to save you anyway.

Tailscale's answer to the equivalent problem is tailnet lock: node keys must
carry a signature from user-controlled signing keys, so a compromised control
plane cannot insert nodes undetected. The mesh-MITM motivation does not
transfer to vallum's hub-and-spoke — but the *consent-binding* idea does, in a
cheaper form.

#### Blue

Cheap version first: enrolment notifications — the desk emails/webhooks nothing
today (no PII by design), but the *client* can surface it: `vallum account`
already lists devices; the console can diff it against known-local devices and
surface "a device you don't recognize appeared on your account." Deeper
version, if ever warranted: operator-configured mint approval for sensitive
deployments. Do not build tailnet lock — the threat it solves is a mesh
threat.

### R3-5 — The join path writes server-controlled bytes verbatim, and the schema carries root hooks (HIGH — corrected)

*Correction, same-day: this finding was initially written as medium-low with
the claim "there are no command-execution hook fields anywhere in the schema."
That was wrong. `[quick]` carries `pre_up`, `post_up` and `post_down` — shell
commands `vallum-quick` executes as root when the tunnel comes up
(`crates/vallum-quick/src/hooks.rs`; R2-2's own `HooksFromBundle` finding is
the proof they are live schema). The correction raises this from a silence
issue to the audit's most severe finding.*

The join path writes a server-supplied `config_text` verbatim to
`/etc/vallum/<name>.toml` (`setup.rs:1146`). The honest server renders it from
a fixed template (`client_config()` in `peer.rs`) — but nothing constrains a
**hostile or compromised** server, because the client never parses, filters,
or re-renders: whatever valid-schema TOML the server sends is what the root
daemon and `vallum-quick` consume.

The injection space is bounded by schema (`deny_unknown_fields` on every
table) — but the schema itself contains the dangerous fields:

- **`pre_up`/`post_up`/`post_down` hooks — root command execution on every
  joining client.** A compromised provider server in Mode B is root on every
  device that enrols or re-enrols. This is the client-protection direction of
  the Mode B boundary failing in the worst possible shape, through the
  intended enrolment path, needing no exploit anywhere.
- `[quick] dns` — resolver control (largely inherent: the provider is the
  exit), but silent.
- address families / `allowed_ips` derivation — a v4-only answer is a silent
  IPv6 leak the user "consented" to without knowing.
- shaping preset, endpoint — server-legitimate fields.

The one honest mitigation already present: the systemd unit hardening and the
seccomp/user interlock bound what the *daemon* process can do — but hooks run
in `vallum-quick`, a root shell-out context, where neither helps.

#### Blue

**The client never writes server bytes.** Parse the reply, extract exactly
the values enrolment legitimately carries (addresses, server public line,
endpoint, psk, shaping, dns), re-render the config locally from the client's
own template, and refuse — loudly — when the server's answer carries hooks or
anything outside the extractable set: a server that offers hooks is not a
server to join. Display the effective-policy block (address families, DNS,
shaping) before writing, extending R2-2's treatment. The fingerprint check
against the ticket stays as-is. Extraction rather than filtering, because a
filter's job is to notice everything dangerous forever, while extraction's
job is the small fixed list of what enrolment needs — the list that cannot
quietly grow.

### R3-6 — The desk's HTTP layer trusts the proxy that documentation says to run (low, Mode B)

`ThreadingHTTPServer` spawns an unbounded thread per connection; the desk's
own auth and body caps are solid, but connection-level resource exhaustion
(slowloris-style) is unmitigated at the desk itself. The documented deployment
— TLS reverse proxy in front — mitigates this in practice. Nothing enforces
that deployment: the unit binds loopback, the proxy is the operator's problem.

#### Blue

Document as load-bearing, not optional: the desk's threat model assumes the
proxy. A `--behind-proxy` assertion or a warning when binding anything but
loopback. Not urgent.

---

## What the competitor research says (with sources)

**Mullvad's production architecture validates vallum's core separation.**
The X41 audit (January 2026) describes: relays hold only WireGuard public keys
and cannot map them to accounts; the API never sees VPN traffic; the
anti-abuse service sees only *obfuscated* keys. Vallum's ADR-0044/0047 spine —
daemon account-ignorant, desk reaching it only through the CLI — is the same
separation, verified in this tree. Where Mullvad runs it across machine
boundaries, vallum runs it across process boundaries on one host — which is
why R3-1 (privilege, not network, is the separation mechanism available) is
the right top finding. The same audit found an authorization bypass in
Mullvad's relay-facing service and the earlier Assured audit found shared
credentials across relays — evidence that the account-layer↔tunnel-layer
channel is exactly where production systems get hurt, even well-run ones.
([X41 report](https://www.x41-dsec.de/static/reports/X41-Mullvad-Audit-Public-Report-2026-01-20.pdf),
[Assured relay audit](https://www.assured.se/publications/Assured_Mullvad_relay_server_audit_report_2022.pdf))

**Tailnet lock is the control-plane-compromise precedent — and mostly does
not transfer.** Tailscale's mesh means a control-plane-inserted node can MITM
peer traffic, so node keys require user-controlled signatures. Vallum's
hub-and-spoke with service-mode isolation does not admit the MITM half of that
threat; what transfers is only the consent-binding idea, in the cheap
notification form (R3-4). Building a signature lattice for vallum would be
solving a mesh problem the product does not have.
([whitepaper](https://tailscale.com/docs/concepts/tailnet-lock-whitepaper),
[docs](https://tailscale.com/docs/features/tailnet-lock))

**Mint-then-redeem is universal; shell enrolment exists nowhere.** Tailscale
auth keys (1–90 day expiry), NetBird setup keys (default 7 days), headscale
preauthkeys (default *one hour*, single use — essentially vallum's ticket with
a shorter fuse), wg-easy five-minute one-time links. Every successful product
reached the same primitive vallum already has. The enrolment responder in this
tree is not a risky novelty — it is the convergent design, with a better
cryptographic pedigree than most (cookie-gated, forward-secret reply keys,
pinned single-use).
([tailscale auth keys](https://tailscale.com/docs/features/access-control/auth-keys),
[headscale registration](https://github.com/juanfont/headscale/blob/main/docs/ref/registration.md),
[netbird setup keys](https://docs.netbird.io/manage/peers/register-machines-using-setup-keys),
[wg-easy clients](https://github.com/wg-easy/wg-easy/blob/master/docs/content/guides/clients.md))

---

## Attacks that failed — the positive ledger

An honest audit records where the armor held. Verified in the tree:

**The enrolment responder.** Cookie gate runs *before* invite lookup, token
verification, or any KEM work — an unauthenticated flood costs the server a
constant-time MAC check and nothing else. The reply budget is global because
source addresses are claims; the per-source budget applies only post-cookie
because before that it would be spoofable into a lockout oracle; a full source
table clears rather than refuses, because refusing once turned the table into
the lockout. These are not default implementations — they are scars from
attacks someone already thought through. Pinned invites compare public lines
in constant time; a spent invite retransmits to the same key (UDP loss is not
a burned credential) and refuses a different one; invite ids are hex-validated
before they ever touch a path; reply keys are forward-secret (ephemeral shared
secret + token, nonces as salt); `enroll_report` is idempotent for the same
key and refuses key substitution, so the retry path cannot be weaponized into
peer replacement.

**The desk.** Parameterized SQL everywhere (the f-strings splice only internal
constant column names); admin token compared with `secrets.compare_digest` and
never matches empty; account tokens stored as SHA-256 digests — a stolen
database yields nothing presentable; subprocesses in list-argv form with
canonically validated inputs; authentication checked before the daemon
subprocess, so unauthenticated requests cannot spend the expensive call; the
device cap counts daemon truth (ADR-0047), not desk claims; failed mints
tombstone rather than delete, preserving the audit trail.

**The daemon.** Drops privileges with correct ordering (setgroups → setgid →
setuid), seccomp filter installed in the same breath; memory locked against
swap; control socket never reachable under a provisional mode (0600 in a 0700
staging dir, hard-linked into place); the group-writable runtime dir is sticky
specifically because a non-sticky one let any group member replace another's
socket with an impostor — the console would have handed its `private_key` to
the impostor. `Restart=always` because R2-1 proved a clean stop was permanent
while a crash was not.

**`vallum-ops`.** Leading-dash injection rejected explicitly; interface names
charset-and-length bounded; self-update refuses non-root-owned candidates and
verifies a signature against the key embedded in the dispatcher itself;
credentials ride stdin, never argv; no baked-in paths a checkout owner could
weaponize.

---

## Recommendations, ranked

For operator decision — nothing in this audit is acted on yet.

1. **The client never writes server bytes** (R3-5) — extraction-based
   re-rendering on join. Highest severity: a compromised server is root on
   every enroling client through the intended path. Also the smallest,
   most self-contained fix in the list.
2. **Privilege-separate the desk** (R3-1) — the narrow-helper design.
   Retrofit cost grows with every endpoint added.
3. **Kill SSH enrolment as a product path** (R3-3) — ADR reversing the
   enrolment half of ADR-0035; console and CLI deprecation. Direction already
   set by operator in-session; this audit supplies the written case.
4. **Re-scope the NOPASSWD verbs by trust-boundary crossing** (R3-2) —
   polkit or root for authority-crossing verbs; the decision is a product
   decision about what a console may do unauthenticated-by-the-user.
5. **Phantom-device surfacing** (R3-4) — client-side device-inventory diff,
   cheap version only.
6. **Ratify ADR-0049's open decisions** — the abuse cost gate for open signup
   is still unratified; the audit confirms every other gate holds, which makes
   this the residual abuse axis.
7. **Document the proxy as load-bearing** (R3-6) — one paragraph in the desk
   deployment docs.
