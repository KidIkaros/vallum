# Operations

How to install, upgrade, roll back, and — the case that matters — what to do
when `vallum status` says `LEAKING`.

---

## The one command to know

```sh
vallum status --config /etc/vallum/vallum0.toml
```

It answers the question no other command answers: **is traffic in the tunnel,
blocked, or leaving in the clear?** It works when the daemon is dead, which is
exactly when you need it.

| Verdict | Meaning | Exit |
|---|---|---|
| `up` | tunnel carrying traffic | 0 |
| `degraded` | handshaking, but sending datagrams and not being answered | 0 |
| `stale` | **daemon alive, but its last handshake is past the 180 s reject window — the session is dead** | 0 |
| `starting` | daemon running, no handshake yet | 0 |
| `blocked` | **daemon dead, guard holds — nothing leaks** | 0 |
| `down` | daemon dead, split tunnel, nothing to block | 0 |
| `LEAKING` | **daemon dead and nothing blocks** | **1** |
| `unknown` | cannot read the guard (not root) | 0 |

`blocked` and `leaking` both mean the tunnel is down. Only one of them is safe.
The distinction is the reason this command exists, and `unknown` is deliberately
not `LEAKING` — not being able to look is not evidence that nothing is there.

`stale` is the one that keeps an idle host honest. The daemon answers the
socket, so every older version of this command called it `up`; but at
`REJECT_AFTER_TIME` (180 s) the protocol stops using the key, so a handshake
that old is the daemon's own statement that the session is dead. It is not
`blocked` (the process is running), and it is not `LEAKING` (packets still enter
the tunnel and are dropped there) — so it gets its own word, and the alert that
pages on it is `VallumClientStale`.

---

## Ordering rule

**Remove the block before removing the daemon.**

The guard is deliberately not `PartOf=` the tunnel, so stopping or removing
`vallum@` leaves the block standing. That is correct during a failure and
inconvenient during a rollback: remove the daemon first and the host is blocked
with no tunnel to carry anything.

```sh
# right
sudo vallum policy off --config /etc/vallum/vallum0.toml
sudo systemctl disable --now vallum@vallum0 vallum-guard@vallum0

# wrong — leaves the host blocked
sudo systemctl disable --now vallum@vallum0
```

---

## Install

```sh
sudo apt install ./vallum_<version>_amd64.deb
sudo vallum server init --config /etc/vallum/vallum0.toml
sudo systemctl enable --now vallum@vallum0 vallum-guard@vallum0
```

`server init` provisions both address families by default:
`10.7.0.1/20` and `fd00:7::1/64`.

**Platform floor: glibc 2.39** — Ubuntu 24.04 or newer. Not Debian 12, not
Ubuntu 22.04. This is a `cargo-deb` artifact of the build host, not a choice.

## Upgrade

```sh
sudo vallum policy off --config /etc/vallum/vallum0.toml   # only if the guard is on
sudo apt install ./vallum_<new>_amd64.deb
sudo systemctl restart vallum@vallum0 vallum-guard@vallum0
vallum status --config /etc/vallum/vallum0.toml
```

Every config write leaves a `.bak` beside the file. `peer add`, `setconf` and
the TUI all write one, so the previous state is always recoverable by hand.

### The vallum-protocol v0.5 migration (FN-DSA) — who must re-pin

v1.16.0 moves the tunnel protocol to vallum-protocol v0.5.1, whose hybrid
signatures use the FN-DSA fixed-size format instead of round-3 Falcon
(upstream ADR-0071). **Most deployments have nothing to do**: the entire KEM
wire surface is byte-identical across the migration, so kem-only (unsigned)
peers interoperate across v0.4/v0.5 in any mixture, in either upgrade order.
Reach enrolment mints kem-only identities — if every tunnel you run was
enrolled through `vallum reach` (the default), stop reading here.

You are affected only if a tunnel uses **signing** identities. Check each
machine:

```sh
sudo grep -l 'signing = true' /etc/vallum/*.key 2>/dev/null
sudo grep -l '^identity' /etc/vallum/*.toml 2>/dev/null   # document-enrolled peers
```

If both come back empty everywhere, the migration does not touch you. If a
signing key or an identity document is in play:

1. **Upgrade the whole mesh in one window.** FN-DSA neither produces nor
   accepts the round-3 format, so a mixed pair of *signing* peers fails the
   handshake at identity verification. The failure is silent by design — the
   tunnel just stops establishing, and `vallum status` drifts to `stale`. If
   tunnels die in the upgrade window and signing identities are involved,
   this is why.
2. **Re-distribute public lines.** The same seed now derives a mathematically
   different Falcon public key, so every signing peer's `vallum1:` line
   changes at upgrade (KEM and Ed25519/Ed448 legs are unchanged). Collect the
   new line on each machine with `sudo vallum keys pubkey --private-key
   /etc/vallum/<name>.key` and update the pinning peer configs — over a
   verified out-of-band channel, exactly as at initial enrolment. Tooling
   that auto-accepts new lines would defeat the point of pinning; this is a
   forced re-pinning event, treat it as one.
3. **Re-issue identity documents.** Documents signed under the old format do
   not verify. Re-issue with `vallum identity issue` (or `self-sign`) after
   the CA itself is upgraded, and update `identity` / `identity_file` peer
   entries.

Unsigned peers in the same mesh carry on working through the whole window —
only the signing pairs partition.

## Roll back

```sh
sudo vallum policy off --config /etc/vallum/vallum0.toml
sudo systemctl disable --now vallum@vallum0 vallum-guard@vallum0
sudo dpkg -i vallum_<previous>_amd64.deb
sudo systemctl enable --now vallum@vallum0
```

There is no repository yet, so a rollback means keeping the previous `.deb`.
Keep it. Installing a kept package with `dpkg -i` is a local, deliberate act
and bypasses `install.sh`'s downgrade guard by design; `install.sh
--from-release <older>` refuses unless you pass `--allow-downgrade`.

---

## Alert thresholds

`docs/operations/vallum-alerts.yml` carries one threshold per alert, each
derived from a daemon timer rather than chosen for looking round:

| Alert | Threshold | Basis |
|---|---|---|
| `VallumTunnelDown` | `vallum_up == 0` for 3m | 180 s reject window |
| `VallumHandshakeStale` | handshake age > 180 s for 1m | 120 s rekey, one missed rekey |
| `VallumHandshakeRefused` | rate > 0.1/s for 5m | well above retry noise |
| `VallumFragmentsDropped` | rate > 1/s for 5m | past what reassembly absorbs |
| `VallumAtCapacity` | `vallum_peers_total > 2000` | stated target, ceiling 2,211 |

**Not covered by metrics: whether a client is leaking.** Guard state is a
property of the client host, not of the daemon, so poll it:

```sh
vallum status --config <path> --json   # exits 1 when verdict is LEAKING
```

That gap is worth naming: the server can tell you its own health and cannot tell
you a client's safety. A future exporter on the client side would close it.

---

## When `vallum status` says `LEAKING`

Traffic is leaving outside the tunnel right now.

```sh
sudo vallum policy on --config /etc/vallum/vallum0.toml   # block first
sudo systemctl start vallum-guard@vallum0                 # then make it stick
sudo systemctl start vallum@vallum0                       # then the tunnel
```

If `policy on` refuses because the endpoint does not resolve, that is the guard
protecting you from a worse outcome: a block with no permitted destination
blocks the handshake too. Fix DNS or the endpoint first.

To take the machine off the network entirely instead:

```sh
sudo ip link set <uplink> down
```

---

## Restart behaviour

## Restarting a server is a seconds-long blip for clients

When a client learns mid-tunnel that its server has restarted, the outage is a
few seconds: every datagram from a still-running client names a session the
restarted server no longer holds, and the server answers that signal (rate-limited,
per ADR-0019) with a fresh handshake to the client's address. The old behaviour —
a silent drop and a wait for the client's own rekey timer, **120 s** measured on a
live deployment — is fixed.

The recovery is visible: `vallum_peer_reinit_offered_total` in the metrics output
counts offers, and a fresh `vallum status` shows the handshake age reset.

What still costs real seconds: a stopped server that is *not* running cannot
answer anything, so clients recover only when the server is back. A restart that
stops and never starts is an outage, not a blip.

`vallum@` carries `StartLimitBurst=3` in `StartLimitIntervalSec=60`, so a config
that cannot start fails after three attempts instead of the 259 restarts a
missing `/run/vallum` used to produce. If a unit is in `failed`:

```sh
systemctl status vallum@vallum0
sudo systemctl reset-failed vallum@vallum0
```

`reset-failed` is required before `start` will try again — the limit counts
across restarts by design.

---

## What is not built

Stated here so it is not discovered during an incident:

- **No push-based client telemetry.** A client's `vallum_client_verdict` is
  scraped by its own `vallum-metrics.timer` into whatever collector collects it
  (see `docs/deployment/monitoring.md`), but nothing pushes from a host that
  cannot reach the collector — a client with no network connection to the
  monitoring system at all is dark from there.
- **No package repository.** Upgrades and rollbacks are manual `.deb` handling.
- **No independent crypto audit.** Recorded in the README.
- **No automatic transport fallback.** UDP is the default and cannot detect that
  it is being dropped. A path that drops it — a hotel, a campus, a locked-down
  egress — needs `carrier = "tcp"` on both ends, which carries the same packets
  framed over one connection per peer (about 1 % larger, one order, no roaming).
  Shaping raises the cost of *analysing* the traffic and does nothing about
  blocking it; that boundary is
  [ADR-0026](adr/0026-censorship-resistance.md), and the symptom and its test are
  in [troubleshooting](deployment/troubleshooting.md#handshake-never-completes).
  Open the TCP port as well when you use it: `ufw allow 51820/tcp`.
