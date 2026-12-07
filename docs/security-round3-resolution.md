# Resolution design: the round-three findings

Companion to [`security-redteam-round3.md`](security-redteam-round3.md). This
is the design, not the work: each resolution names the mechanism, the exact
surfaces it changes, the migration story, and the tests that prove it.
Ordering is dependency-aware, not just severity-ranked — the cheap critical
fix lands first, and the subtraction (SSH) lands before the construction it
unblocks.

The design rule the findings share: **every resolution narrows what one side
of a trust boundary can make the other do.** None of them adds a mechanism
where subtraction or extraction works.

---

## R1 — The client renders its own config (fixes R3-5, highest severity)

> **Status: implemented 2026-12-09** — extraction, refusal, re-render and the
> effective-policy display all live in `crates/vallum/src/commands/setup.rs`
> (`extract_enrolment_facts`, `refuse_off_template_answer`,
> `render_enrolment_config`, `display_enrolment_policy`), wired once into
> `place_config_in` so every enrolment path passes through it. Eleven unit
> tests cover the round-trip and each refusal; `accept-pair` (88 assertions)
> and `accept-agent-enrol` pass. One scoping decision taken during
> implementation: `--client-config` (the file path) is *not* extracted — it is
> the operator's own trust domain, where hand-customized configs are
> legitimate; extraction is for bytes a remote server sent. Also implemented
> beyond the letter of the design: extracted addresses are validated as CIDRs,
> and a second [[peer]] in the answer refuses the join outright.

### Mechanism

The join path stops writing the server's `config_text`. Instead:

1. Parse the server's reply TOML with the same `vallum_config::Config` parser
   everything else uses — a malformed answer fails here, loudly.
2. **Extract** exactly six things, the complete list of what enrolment
   legitimately carries:
   - the peer's allocated `addresses` (validated as CIDRs)
   - the server's public line (`[[peer]] public_key` of the server peer)
   - the `endpoint`
   - the optional `preshared_key` (validated hex, correct length)
   - the optional `[quick] dns` list (validated as IP addresses)
   - the optional `[[peer.shaping]]` preset
3. **Inspect before extract**: if the server's answer contains
   `quick.pre_up`, `quick.post_up`, or `quick.post_down`, refuse the join
   entirely — not a warning, a refusal. A server that offers hooks is not a
   server to join, full stop. The error names what was offered and says the
   server may be compromised or hostile. Same refusal for any field outside
   the known-benign template surface (`seccomp`, `user`, `control`,
   `[enroll]`, extra `[[peer]]` entries, carrier changes): the answer must be
   the template's shape or the join does not happen.
4. **Re-render locally** — the client builds its config from the extracted
   values using its own copy of the template logic. `client_config()` moves
   from `commands/peer.rs` into a shared location both server and client use
   (`vallum-config` or a small render module), so there is exactly one
   template in the world and it is the *client's* write that uses it.
5. **Display the effective-policy block before writing**, extending R2-2:
   address families claimed (the v6-in-tunnel truth), DNS servers or
   "system default", shaping or none. On the console this is a confirmation
   screen; on the CLI it prints before the write and `--strict` refuses any
   divergence from full-tunnel expectations.
6. The ticket fingerprint check is unchanged — it now runs against the
   extracted server public line.

### Why extraction, not filtering

A filter must enumerate everything dangerous forever — a list that grows
every time the schema gains a field, and fails silently the day someone
forgets. Extraction enumerates what enrolment *needs* — six items, fixed by
the protocol's purpose. A schema addition is then safe by default: the new
field simply is not extracted. This is the difference between a deny-list
(decays) and an allow-list (cannot decay).

### Compatibility

Honest servers today send exactly the template's shape, so extraction is a
no-op for them — full backward compatibility with every deployed server.
Servers running older vallum likewise. The only joins that newly fail are
ones a hostile or hand-hacked server produces — which is the point.

### Surfaces changed

- `crates/vallum/src/commands/setup.rs` — `as_join` rewritten around
  parse-extract-render; policy block display; `--strict` flag.
- `crates/vallum/src/commands/peer.rs` + `vallum-config` — `client_config()`
  moves to shared ground; both the server's mint path and the client's render
  path use it.
- Tests: fixture replies — one honest template (must join), one with injected
  hooks (must refuse), one with `seccomp`/`user` smuggling (must refuse), one
  v4-only (must display v6 absence); a golden test pinning the rendered
  template byte-for-byte.

### Verification

`accept-pair.sh` enrols through this path — it stays green. New unit tests
for extraction and refusal. A netns or two-host test enroling against a
fixture-hostile server proves the refusal end-to-end.

---

## R2 — The desk drops root (fixes R3-1)

> **Status: implemented 2026-12-06** — implemented compiled Rust helper `vallum-desk-ops` (`crates/vallum/src/desk_ops.rs` + `src/bin/vallum-desk-ops.rs`) enforcing the closed 7-subcommand surface (`mint`, `remove`, `rotate`, `finalize`, `show`, `tenancy-inspect`, `tenancy-apply`), `O_NOFOLLOW` + canonicalized `/etc/vallum` and `/run/vallum/desk` / `/var/lib/vallum/desk` boundaries, strict `#[serde(deny_unknown_fields)]` schema check + `0600` root-owned temp re-serialization on `tenancy-apply`, wired into `service/vallum-desk` `DaemonCli --ops-helper` (`--tenancy-map /run/vallum/desk/%i.tenancy.json`), switched `packaging/vallum-desk@.service` to `User=vallum-desk`, and shipped `packaging/vallum-desk-ops-sudoers`.

### Mechanism

The desk never needs root — it needs six operations, exactly:

| operation | today | through the helper |
|---|---|---|
| mint a (sealed, pinned) invite | `vallum peer invite …` | `vallum-desk-ops mint …` |
| remove a peer | `vallum peer remove` | `vallum-desk-ops remove` |
| rotate / finalize | `vallum peer rotate/finalize` | `vallum-desk-ops rotate/finalize` |
| read state | `vallum show --json` | `vallum-desk-ops show` |
| tenancy read/apply | `vallum tenancy inspect/apply` | `vallum-desk-ops tenancy-*` |

1. **A new system user `vallum-desk`** owns the process and its SQLite
   database; nothing else.
2. **`/usr/local/sbin/vallum-desk-ops`** — a root-owned dispatcher in the
   `vallum-ops` genre (bash, ~200 lines, same validation discipline:
   charset-checked names, leading-dash refusal, argv-never-shell). Its verb
   set is exactly the table above — no `join`, no `update`, no
   `setup-server`, nothing the desk has no business asking for. Every verb
   validates inputs and execs the real `vallum` CLI, preserving ADR-0044 (the
   CLI is the contract — the helper is a *narrowing proxy* over it, not a new
   interface).
3. **sudoers**: `vallum-desk ALL=(root) NOPASSWD: /usr/local/sbin/vallum-desk-ops`
   — the desk user can run the helper and nothing else.
4. **`tenancy-apply` is the one content-sensitive verb**: the map file is
   desk-written, so the helper treats it as hostile input — validates path
   (must live under `/run/vallum/desk/` or `/var/lib/vallum/desk/`, no
   symlinks out), validates structure (strict JSON schema: account ids,
   CIDRs — nothing else), then invokes the compile. Worst case under a
   compromised desk stays bounded to tenancy-map manipulation — nuisance
   isolation changes, not host compromise.
5. The desk unit changes: `User=vallum-desk`, `Group=vallum-desk`,
   `AmbientCapabilities=` (none), and the `ReadWritePaths` shrinks to the
   desk's own state — `/etc/vallum` and `/etc/ufw` write access disappear
   from the desk process entirely.

### What this does and does not buy

It does not make desk compromise impossible — the helper is still a path to
powerful operations. It changes what a bug in the HTTP-facing Python *is*:
today, root directly; after, an unprivileged process whose only route to
privilege is a small, audited, input-validating verb set — no software
installation, no enrolment into new networks, no filesystem writes outside
its own state. The attacker must additionally defeat the helper's validation
to achieve anything beyond the six operations, and the six operations are
themselves damage-bounded (mint/remove/rotate peers — visible, reversible,
logged). This is the standard privilege-separation argument, applied where
the audit showed the concentration.

### Migration

- `install.sh` creates the user, installs helper + sudoers, chowns
  `desk.sqlite` and `/var/lib/vallum` desk state.
- Upgrade path: unit file replaces; the db chown is a one-line migration
  step; a desk that starts without the migration fails loudly on database
  open, not silently.
- The fake-`Daemon` test port is untouched — `DaemonCli` becomes a thin
  wrapper shelling to the helper instead of the bare CLI; the tests never
  know.

### Tests

Helper validation tests in the `test_vallum_ops_join.sh` genre (shell-driven:
injection attempts, bad paths, bad names — all refused). Desk tests unchanged
(the port absorbs the change). One integration test: the helper verbs round-
trip against a real CLI in a container.

---

## R3 — SSH enrolment leaves the product (fixes R3-3, and unblocks the funnel)

> **Status: implemented 2026-12-06 (ADR-0060)** — removed `--remote` / `--remote-config` from `SetupArgs` and shell completions and intercepted them at CLI entry (`crates/vallum/src/main.rs` + `setup::removed_remote_signpost`) with a signpost error pointing to `vallum peer invite` / `vallum join` and primitives `keygen`, `peer add --public-key-file`, `setup --client-config`, deleted `as_remote` / `ssh_failure` / `shell_quote`, removed `setup-remote` from `packaging/vallum-ops` and re-signed `packaging/vallum-ops.sig`, removed TUI/console/GUI SSH modes (`validate_ssh_target`, `invite_remote`, `invite_via_ssh`, SSH `close_enrollment` variant, React SSH forms), dropped `ssh` from `scripts/verify-remote.sh`, and recorded ADR-0060 partially superseding ADR-0035.

### Mechanism

Subtraction, in three places, plus the replacement flow it demands:

1. **Console**: the join dialog loses the SSH mode entirely. The funnel
   becomes two questions — *join a network* (paste ticket / scan QR / sign in
   with an account) or *host a server*. `validate_ssh_target` and the
   `close_enrollment` ssh variant leave the console crate.
2. **`vallum-ops`**: the `setup-remote` verb is removed. Removal, not
   deprecation-with-flag: the operator's in-session direction is unambiguous,
   the product is pre-1.0-shaped, and a deprecated-but-present verb is the
   finding still standing. The changelog entry names the replacement.
3. **CLI `vallum setup --remote`**: same removal. What stays — deliberately —
   are the *primitives*: `peer add --public-key-file`, `keygen`, `pubkey`.
   An operator who wants ssh-mediated enrolment composes it themselves over
   their own ssh, inside their own trust domain, with their own eyes open.
   What dies is the product's blessing of the pattern, not the capability.
4. **The ADR**: one ADR reversing the enrolment half of ADR-0035 (the mesh
   half stands — signed peer sets over ssh are operator-to-operator, one
   trust domain). Status `agent default — pending operator ratification` per
   repo rules, since the direction came from the operator in-session but the
   ADR text is agent-authored.

### The replacement it requires (the enrolment funnel)

Killing SSH is subtraction; the funnel is what makes the subtraction
painless. Two motions, both already half-built:

- **Server side — "invite a device" as one act**: console on the server
  mints a pinned invite and immediately presents it as QR + copyable ticket +
  a one-line instruction. The pieces exist (`invite` verb, `qr_frame`); the
  work is the single-motion UI.
- **Client side — first-run as redemption**: paste ticket, scan QR, or enter
  an account (the desk device-pull). No connection picker over an empty list,
  no SSH fields anywhere.

This funnel work is where the console overhaul meets the security model:
the picker-of-mystery-configs dies because enrolment produces connections
with stories attached.

### Tests

`accept-pair.sh` never used ssh — stays green. Console e2e fixtures cover the
new funnel states. CLI tests asserting `--remote` is gone with a signpost
error.

---

## R4 — `vallum-ops` verbs tiered by trust-boundary crossing (fixes R3-2)

> **Status: implemented 2026-12-06**
>
> - [`packaging/vallum-ops-sudoers`](../packaging/vallum-ops-sudoers) is argument-scoped to Tier-1 boundary-internal verbs (`list`, `status`, `journal`, `service start|stop|restart`, `enable`, `disable`, `revert`, `full-tunnel`, `trace`, `enroll-off`, `invite *`, `sync`, `sync --check`, `update --check`, `help`/`-h`/`--help`). Tier-2 authority-crossing verbs (`join`, `remove`, `setup-server`, `update`, `update <tag>`, `self-update`) have no `NOPASSWD` rule, so `sudo -n` refuses and [`vallum-console`](../crates/vallum-console/src/lib.rs) falls back to `pkexec` / interactive `sudo`.
> - [`service/vallum-uri`](../service/vallum-uri) probes `sudo -n -l /usr/local/sbin/vallum-ops join` rather than the bare binary path so the URI handler's join path reflects the Tier-2 policy.
> - [`packaging/debian/postinst`](../packaging/debian/postinst), [`crates/vallum/Cargo.toml`](../crates/vallum/Cargo.toml), and [`scripts/install.sh`](../scripts/install.sh) no longer suggest a wildcard `NOPASSWD: /usr/local/sbin/vallum-ops` fallback.
> - Verified in [`scripts/accept-ops.sh`](../scripts/accept-ops.sh) against real `sudo`/`visudo` in Ubuntu 24.04 for all Tier-1 allow shapes, all Tier-2 refusal shapes, and `vallum-desk` isolation.

### Mechanism

The insight that makes this cheap: **the console already falls back to
pkexec.** `run_ops_with_stdin` tries `sudo -n` and falls back to `pkexec`,
which prompts. So the entire resolution is in the sudoers file and the verb
taxonomy — no new mechanism at all.

**Tier 1 — boundary-internal, stays NOPASSWD.** These operate within the
machine's existing trust domain; they cannot enrol it anywhere new, install
anything, or destroy anything:

`list`, `status`, `journal`, `service`, `enable`, `disable`, `revert`,
`full-tunnel`, `trace`, `enroll-off`, `invite`, `sync`

**Tier 2 — authority-crossing, requires interactive authorization.** These
cross a trust boundary or destroy state:

`join` — enrols the machine into an external network (the R3-2 attack)
`remove` — destroys configs and keys
`setup-server` — converts the machine's role
`update`, `self-update` — installs software as root

Implementation: the sudoers file becomes argument-scoped — NOPASSWD for
tier-1 verb invocations only. sudoers argument matching is exact-string per
verb-with-fixed-args plus carefully ordered wildcards for parameterized ones;
the file ships commented, verb by verb, because this is the one file where a
mistake is a silent privilege grant. `visudo -cf` validation stays in the
installer. Tier-2 verbs fail `sudo -n`, the console falls back to `pkexec`,
the user sees a real authorization prompt *at the moment authority crosses a
boundary* — which is precisely when a prompt is meaningful rather than habit
-forming noise.

### Honest cost

`pkexec` prompting depends on a polkit agent running in the desktop session
— headless users lose the passwordless path for tier-2 verbs entirely and
must sudo interactively. That is the correct outcome for a headless box
(there is no console there anyway), but the docs must say it. Also: sudoers
argument matching is brittle across edits — mitigated by keeping verbs
fixed-arity where possible and testing the exact file in CI
(`visudo -cf` plus a sudo -n emulation test in a container).

### Tests

Container test: install the sudoers file, assert `sudo -n` succeeds for each
tier-1 verb shape and refuses each tier-2 shape. Console behavior tests
already fixture the ops boundary.

---

## R5 — The client surfaces devices it does not recognize (fixes R3-4, cheap version only)

### Mechanism

No cryptography — tailnet lock is a mesh defense and vallum is not a mesh.
The cheap correct version:

1. `vallum account` output gains a device-inventory section with a verdict
   line: *"3 devices on this account — this machine is `u0007-laptop`; the
   others are not this machine."* A device list containing a peer this
   machine has no config for is surfaced, not merely listed.
2. The console's account view does the same comparison visually — recognized
   (matches a local config) vs unrecognized. One quiet line when all is well;
   a visible state when something is not.
3. Nothing phones home, nothing new is stored — the comparison is
   local-configs against desk-reported devices, computed at read time.

### Tests

Desk tests already fixture the account endpoint; CLI rendering tests with
fixture device lists.

---

## R6 — The proxy is documented as load-bearing (fixes R3-6)

One paragraph in the desk deployment docs: the TLS reverse proxy is not a
deployment suggestion but part of the threat model — connection-level
exhaustion, TLS termination, and request smuggling defenses all live there.
Plus a startup warning when the desk binds anything but loopback without an
explicit `--i-know-the-proxy-is-load-bearing` flag.

---

## Sequencing

| phase | item | why this position |
|---|---|---|
| 1 | R1 join-render | highest severity, smallest blast radius, zero dependencies — a compromised server is root on clients *today* |
| 2 | R3 kill SSH + funnel | subtraction; the funnel it forces is the UX gap fix the console work already needs |
| 3 | R2 desk helper | construction; benefits from R1's extraction discipline being settled |
| 4 | R4 verb tiering | independent, small; after R3 so `setup-remote` isn't tiered then deleted |
| 5 | R5 + R6 | cheap closures |

Each phase is independently shippable and independently testable — no big
bang. The verify gate (`scripts/verify.sh`) plus the shell/CLI/desk test
layers named per item are the proof standard; nothing ships as "should work."

## Explicit non-goals

- **No tailnet lock, no signature lattice** — mesh defenses for a mesh threat
  vallum does not have (R3-4 reasoning).
- **No control plane for personal mode** — the market research settled this;
  the enrolment responder plus operator minting is the correct personal-mode
  shape.
- **No changes to the enrolment wire protocol** — R1 is client-side only; the
  responder needs nothing. The wire was never the problem; what the client
  did with the answer was.
