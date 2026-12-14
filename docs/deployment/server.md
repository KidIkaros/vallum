# Setting up a Vallum server

This is the server half of a Vallum deployment: one Linux host with a public
address that clients connect to. It is the equivalent of the WireGuard
walkthrough — install, key, config, forwarding, firewall, service — collapsed
into two commands.

If you have not installed Vallum yet, start with [install](#1-install).

## What you need

- A Linux host with systemd (Debian/Ubuntu, Fedora/RHEL, Arch).
- Root, or the ability to run `sudo`.
- A reachable address: a public IPv4, a public IPv6, or a DNS name that resolves
  to one.
- One UDP port, `51820` by default. Open it in any cloud security group as well
  as on the host — `vallum server init` only manages the host firewall.

## 1. Install

From a release:

```sh
curl -fsSL -o /tmp/vallum-install.sh https://raw.githubusercontent.com/KidIkaros/vallum/main/scripts/install.sh \
  && sudo bash /tmp/vallum-install.sh --from-release --install-only
```

The release assets are public, so this needs nothing but `curl`. Installing from
a private fork is the only case that wants a token: set `GH_TOKEN` (or
`GITHUB_TOKEN`) and the installer falls back to `gh`.

Prefer the `.deb`/`.rpm`? Route it through the installer so the package gets the
same signature check as the tarball — `dpkg -i`/`rpm -i` verify nothing on their
own:

```sh
... | sudo bash -s -- --from-release --package deb    # or rpm; bare --package autodetects
```

From a checkout:

```sh
cargo build --release -p vallum -p vallum-quick
sudo ./scripts/install.sh --local --install-only
```

Both install `vallum` and `vallum-quick` into `/usr/bin`, the two systemd units
into `/etc/systemd/system`, and the man pages and completion into `/usr/share`.

## 2. Prepare the server

```sh
sudo vallum server init \
    --endpoint vpn.example.com \
    --address 10.7.0.1/20 \
    --listen 0.0.0.0:51820
```

That single command:

| Step | What it does | Where |
|---|---|---|
| key | generates a dual post-lattice (0x0006) key, or reuses the existing one | `/etc/vallum/server.key` (0600) |
| config | writes the interface, control socket and `[quick]` table | `/etc/vallum/vallum0.toml` (0600) |
| forwarding | enables IPv4/IPv6 forwarding and persists it | `/etc/sysctl.d/90-vallum.conf` |
| firewall | opens the UDP port in ufw, firewalld, or nftables — whichever is active; a manager that is installed but switched off still gets its rule, stored for the day it is enabled | the host's own rules |
| NAT | masquerades the tunnel subnet, v4 and v6 | `inet vallum` table |
| service | installs `vallum@.service` and `vallum-quick@.service`, enables and starts both | systemd |

The key is **never regenerated**: re-running setup on a live server does not
invalidate every client's configuration. The config is not rewritten either
unless you pass `--force`.

### Options

| Flag | Meaning |
|---|---|
| `--endpoint HOST:PORT` | the address clients dial. Detected from the default route if omitted |
| `--address CIDR` | repeatable; one v4 and one v6 address makes a dual-stack tunnel |
| `--listen ADDR:PORT` | default `0.0.0.0:51820` |
| `--dns ADDR` | repeatable; written to `[quick] dns` and pushed to clients |
| `--user USER` | drop to this user after the interface and socket are open |
| `--no-nat` / `--no-firewall` / `--no-forward` | skip that host change |
| `--client-isolation` | service tenancy: drop tunnel-to-tunnel forwarding so peers cannot reach each other (both still reach the internet). Persisted as `[interface] client_isolation`; default is flat (personal tenancy, ADR-0047) |
| `--control PATH` | the control socket; default `/run/vallum/<name>.sock` |
| `--no-host` | skip all three (config and service only) |
| `--no-service` | write the config, do not touch systemd |
| `--dry-run` | print every step and change nothing |
| `--force` | rewrite an existing config, keeping a timestamped `.bak` |

### Expected output

```
ready: server `vallum0`
   config    /etc/vallum/vallum0.toml
   key       /etc/vallum/server.key (new)
   listen    0.0.0.0:51820
   endpoint  vpn.example.com:51820
   address   10.7.0.1/20
   firewall  ufw
   service   installed and started

add a client:
   vallum peer add laptop --config /etc/vallum/vallum0.toml --ship-key --bundle-out laptop.vallum-bundle
```

### Service tenancy: isolating strangers' devices

The default is **personal**: every peer can reach every other peer through the
server — a feature for your own devices. A server offered to strangers wants
the opposite. Set `client_isolation = true` under `[interface]` (or pass
`--client-isolation` at creation) and re-run `vallum server init`: the host
plan converges, adding a drop rule for traffic that enters and leaves the
tunnel interface in Vallum's own `inet vallum` table. Peers then cannot reach
each other, while both still reach the internet and the server itself. Set it
back to `false` (or remove the line) and re-run to return to flat. The config
is the source of truth: on a re-run the flag is refused if it disagrees with
the preserved config. `scripts/accept-isolation.sh` proves both directions
and the preserved egress in namespaces, with no container runtime required.

## 3. Verify

```sh
sudo vallum doctor --config /etc/vallum/vallum0.toml
sudo vallum show   --config /etc/vallum/vallum0.toml
systemctl status vallum@vallum0 vallum-quick@vallum0
```

`doctor` checks the config, the control socket, forwarding, the firewall port,
the unit state, and the config's permissions. A healthy server:

```
PASS  platform   linux (Linux is the supported tier this release)
PASS  config     /etc/vallum/vallum0.toml parsed and resolved
PASS  control    interface `vallum0`, listen 51820, suite 0x0006, 0 peer(s)
PASS  forwarding IP forwarding is enabled for every address family the tunnel uses
PASS  firewall   ufw allows UDP 51820
PASS  service    vallum@vallum0 is active
PASS  config mode 0600 (owner only)
```

## 4. Add a client

Two models, and the difference is who generates the client's private key.

### A. The device generates its own key (recommended)

On the device (the default shown here is `0x0006`; when joining an existing
`0x0004`/`0x0003` server, pass the server's suite explicitly instead):

```sh
sudo vallum keygen --output /etc/vallum/laptop.key > laptop.pub
```

Copy `laptop.pub` to the server, then:

```sh
sudo vallum peer add laptop \
    --public-key-file laptop.pub \
    --client-config-out laptop.toml \
    --shaping balanced
```

The server allocated `10.7.0.2/32`, wrote the peer, applied it to the running
daemon, and wrote `laptop.toml` — the device's config, with no private key in it.
`--shaping balanced` adds the [shaping preset](../shaping.md#presets) to that
config instead of leaving the blocks to be copied by hand; `opening` is the other
one, and omitting the flag shapes nothing.
Copy `laptop.toml` to the device as `/etc/vallum/laptop.toml`, next to
`laptop.key`, then see [the client guide](client.md).

### B. The server generates the key and hands over a bundle

```sh
sudo vallum peer add laptop --ship-key --bundle-out laptop.vallum-bundle --forget-key
```

One command, but the server generated the private key. `--forget-key` deletes
its copy immediately; without it the key stays in `/etc/vallum/clients/` so the
bundle can be re-issued. The bundle contains the private key: treat it as one.

### Pairing a device with Vallum Reach

Reach is the zero-copy pairing path when both devices are in front of you:

```sh
# on the server
sudo vallum reach --server --endpoint vpn.example.com:51820

# on the joining device, using the phrase the server printed
vallum reach 42-amber-falcon --name laptop
```

Both sides print the same confirmation spark. Compare it over the trusted
channel — the terminal in front of you, a call, or another verified path — and
answer `yes` only when it matches exactly. Enrolment and config writes wait for
that affirmative answer. Non-interactive phrase pairing refuses by design;
`--yes` is a blind automation escape hatch, not a substitute for comparison.

Reach is direct-only. The rendezvous service is a blind mailbox plus STUN
mapping server, not a data relay; the mailbox client uses the matching TCP
port and STUN uses UDP. If no candidate pair validates, pairing fails
honestly. The Reach wire format is `VRC3` and does not interoperate
with `VRC2`: upgrade the rendezvous/server side first, keep a rollback build,
and treat client rollout as lockstep.

On an internet-facing server, consider `--strict-egress` on the pairing
command: it drops non-global scopes (RFC1918, CGNAT, link-local, ULA) from
the *peer's* advertised candidates before any probe destination is derived,
so an authenticated peer cannot steer even bounded, consent-checked probes
at your internal address space (protocol ADR-0070). A peer advertising only
private candidates then pairs into an honest no-direct-path failure instead
of probing your LAN. Leave the flag off for LAN/mesh pairing — probing
RFC1918 candidates is exactly what a mesh needs.

## 5. Manage peers

```sh
sudo vallum peer list    --config /etc/vallum/vallum0.toml
sudo vallum peer show    laptop --config /etc/vallum/vallum0.toml
sudo vallum peer remove  laptop --config /etc/vallum/vallum0.toml
```

`list` prints a fingerprint, not the 4.7 KB public line. `show --full` prints the
whole line. Addresses are allocated from the interface's own subnets, skipping
the server's address and anything already routed to a peer; an overlap is
refused, because two peers cannot claim the same addresses.

Edits preserve the file's comments and ordering, and every write leaves a
timestamped backup.

## 6. Rotate a key

A key swap normally means a window where the device cannot connect. Vallum keeps
the old key as a *previous* identity, so the server can install the new one
first:

```sh
# on the device: generate the new key and send its public line
# (default 0x0006; pass --suite post-lattice/tri-hybrid for an older server)
sudo vallum keygen --output /etc/vallum/new.key > new.pub

# on the server: the new key becomes current, the old one stays accepted
sudo vallum peer rotate laptop --public-key-file new.pub
```

Nothing breaks: the device still presents the old key and the server still
accepts it. Move `new.key` to the device, restart the tunnel, then retire the old
key:

```sh
sudo vallum peer finalize laptop
```

`peer list` shows `ROT yes` while a rotation is open, and `doctor` warns until it
is finalized. A rotation is only zero-downtime in the direction that matters: the
**responder** accepts the previous key, so rotate the key of the peer that dials
*you*. For a server-generated key, `peer rotate … --ship-key --bundle-out FILE --forget-key`
writes a bundle instead.

## 7. Identity documents

A public key is a key forever. A document binds the key to a label and a
validity window, so a credential can expire:

```sh
# once: a CA key with a signing half
sudo vallum keygen --output /etc/vallum/ca.key --signing > ca.pub

# trust that CA in the interface — its public line is what keygen printed
#   identity_issuer = "vallum1:0006:..."

# per device: issue a 90-day document over its public line
sudo vallum identity issue --ca-key /etc/vallum/ca.key \
    --peer-public-file laptop.pub --label laptop --days 90 \
    --output laptop.identity

sudo vallum peer add laptop --identity laptop.identity
```

The document is verified at load and at every handshake; an expired one fails
closed, and `peer list` shows `EXPIRED`. With no `identity_issuer`, a document
must be self-signed — a key binding with a window, not an authorisation. `vallum
identity verify` checks one by hand.

## 8. Pin an endpoint

A peer is unpinned by default: a completed authenticated handshake may establish
or replace its endpoint when the device genuinely moves networks. Since the
v0.4.0 protocol migration, authenticated payload traffic by itself no longer
moves the endpoint on the first packet; exact data-plane migration requires
validated path evidence. That boundary is also the one place an active man in
the middle would otherwise redirect a tunnel.

```sh
sudo vallum peer add laptop --public-key-file laptop.pub \
    --endpoint 203.0.113.7:51820 --pin-endpoint
```

A pinned peer refuses a handshake from any other address. It also stops even
handshake-based NAT rebinding, which is why it is opt-in and per peer.

## Naming: `ssh laptop` instead of `ssh 10.7.0.4`

Every enrolled peer already has a stable name and a stable overlay address —
the config file is a directory waiting to be served. The naming companion
(ADR-0068) is a small authoritative-only DNS resolver that answers exactly the
tailnet's names, on the server's overlay address, port 53. It is not a general
DNS server: inside the zone it answers or says NXDOMAIN with authority,
outside the zone it refuses. There is no recursion to abuse, no cache to
poison, and nothing to amplify with.

On the server:

```bash
sudo systemctl enable --now vallum-names@vallum0
```

That is the whole setup. The zone is `vallum` by default; to change it, set
`zone` in a `[names]` section of the server's config. The resolver reads the
same config the daemon does — peers appear in DNS the moment `peer add`
writes them, no restart needed — and it binds the server's overlay address, so
it is unreachable from the public internet by construction.

New enrolments carry the `[names]` section in the generated client config
automatically: the client's loopback DNS proxy routes `<name>.vallum` queries
to the naming service and everything else where it always went. For clients
enrolled before naming existed, add the section at the top level of the client
config:

```toml
[names]
server = "10.7.0.1"    # the server's overlay address
```

Naming resolves through the tunnel's DNS path, so it is the full-tunnel
clients that get it for free; a split-tunnel client can still query the server
directly (`dig @10.7.0.1 laptop.vallum`) or point its own resolver at it.

Verify from any client (or on the server itself):

```bash
dig @10.7.0.1 laptop.vallum +short    # the peer's overlay address
dig @10.7.0.1 ghost.vallum            # NXDOMAIN — authoritative, immediate
```

A NXDOMAIN from this resolver means the peer does not exist, full stop —
there is no fallback that might answer differently, so scripts can trust it.
Names come from the `name` you gave `peer add`, lowercased, with invalid DNS
characters simply not served; the address is the peer's first `allowed_ips`
entry, and only single-host entries are answered.

## The mesh: presence, pinning, and what it is not yet

ADR-0069 lays out the enrolled-peer mesh — the path toward client-to-client
traffic that is end-to-end encrypted and, eventually, direct rather than
hubbed. What is deployed today is its first increment: **the coordination
board and the client agents**. Read this section's last paragraph before
deciding what it means for you.

On the server, add `[mesh]` to the config and start the board:

```toml
[mesh]
serve = true
```

```bash
sudo systemctl enable --now vallum-mesh@vallum0
```

Two things follow from the flag. The board listens on the server's overlay
address (TCP 51821, inside the tunnel only — it is unreachable from the
public internet by construction), accepting signed presence publications and
answering peer-set polls. And enrolments change shape: because mesh presence
is *signed* presence, peers enrolled while the server meshes receive
signing-capable keys, and their generated configs carry `[mesh] board`
pointing at the server. On each client, the agent is one unit:

```bash
sudo systemctl enable --now vallum-mesh-agent@<client-interface>
```

The agent publishes its signed presence, polls the peer set, and pins every
peer fingerprint it has ever seen in `<config>.mesh-pins` beside the config.
Its current view of the mesh — every peer's fingerprint, overlay addresses,
whether their descriptor verified — is machine-consumable JSON in
`<config>.mesh-agent`, for your own tooling and agents to read without
scraping human output.

**What the pinning is for.** Membership truth comes from the server — it is
the enrolment authority, full stop. The threat that matters is a compromised
or hostile server substituting keys at distribution time, and the defense is
memory: the first fingerprint seen for a peer line is pinned, and anything
that contradicts memory — a pin-file mismatch, a descriptor that fails
verification as distributed, a board serial that retreats — becomes a loud
alarm in the agent's journal output and its state file. Detection, not
prevention, and deliberately so: for a personal tailnet that is the
proportionate posture, and it is documented honestly in ADR-0069.

**What this increment is not.** No traffic path has changed. Client-to-client
traffic still flows through the hub exactly as before, encrypted and
re-encrypted there — the board distributes presence and knowledge, nothing
more. The relay, the path keys, and the migration to direct paths are later
increments of the same ADR; when they land, this substrate is what they land
on. One boundary worth knowing now: if you enable `client_isolation` for a
service tenancy, isolated clients mesh with no one — the board distributes
empty peer sets rather than silently dismantling the boundary the forwarding
plane enforces.

## How the pieces fit

```
client ── UDP 51820 ──▶ [ vallum0 ] ──▶ forwarding ──▶ masquerade ──▶ internet
                          ▲
             vallum@vallum0.service      the tunnel
             vallum-quick@vallum0.service routes, DNS, hooks
```

The daemon owns the interface and the socket and nothing else. The second unit
applies the `[quick]` table — routes, DNS, and your hooks — once the interface
exists, which is why it is a separate unit: the daemon's sandbox is not widened
to let it write `/etc/resolv.conf` or run a shell.

## What this does not do

- **No DNS resolver.** `--dns` pushes a resolver to clients; it does not run one
  (ADR-0013). Point it at a resolver your peers can reach through the tunnel —
  a public one, or an unbound/dnsmasq on this host if you want to run one.
  Clients route their queries through the tunnel, so a pushed resolver is
  reached from inside it, not around it.
- **No high availability.** One host, one interface. Two servers with the same
  subnet is a routing problem, not a supported configuration.
- **No control plane.** There is no API that issues configs. See
  [automation.md](automation.md) for the machine interface a service can wrap.
- **No cloud firewall changes.** Open the UDP port in the provider's security
  group yourself.
- **No mobile clients.** Linux only this release.

## Uninstall

```sh
sudo vallum uninstall --dry-run   # the plan: units, firewall, files, secrets
sudo vallum uninstall             # everything except /etc/vallum
sudo vallum uninstall --purge     # including /etc/vallum — keys are gone for good
```

`install.sh --uninstall` runs the same command. `apt remove vallum` /
`rpm -e vallum` stop the units first (maintainer scripts); `apt purge` also
clears `/etc/vallum`.

## File ownership rule

Every file the daemon reads must be **owned by the user it runs as** — normally
root for the config and key. The unit's capability bounding set has no
`CAP_DAC_OVERRIDE`, so root is only root for files it owns: a config copied in as
another user fails with `Permission denied` even though the operator can read it
in a shell. `install.sh` sets this up; anything hand-placed should be
`chown root:root` and `chmod 600`.

## Enrolment: open the second port only while you are enrolling

The enrolment responder listens on `listen + 1` (51821) and is **not enabled at
boot** — and that is now the code's behaviour, not just a convention:
`vallum peer invite` *starts* the responder for the enrolment but never
*enables* it, and prints the teardown commands below where it mints the
invite. Every peer you already have lives in the server's config and needs only
51820, so the second port is only needed during the seconds a new device joins.
Keeping it open to the world between enrolments is a standing surface with no
reason to be open (ADR-0034).

To enrol a device:

```bash
# on the server
sudo -S -p '' ufw allow 51821/udp
sudo -S -p '' systemctl start vallum-enroll@vallum0
# ... the device joins: vallum join <ticket>
# and afterwards:
sudo -S -p '' systemctl stop vallum-enroll@vallum0
sudo -S -p '' ufw delete allow 51821/udp
```

`sudo ufw status numbered` should show **no** rule for 51821 between enrolments.
If it does, the responder is still running or the rule was left behind — both are
worth checking, because a listener on 51821 is a second service to harden.

### The always-on desk: keep the responder armed, and verify after any restart

The open-only-while-enrolling posture above is for a manually-operated server. The
**desk** (the account/signup front) is different: strangers join by ticket at any
time, so its responder must stay armed — `[enroll] enabled = true` in the config and
`vallum-enroll@vallum0` active. A daemon restart, a redeploy, or a gate run can leave
it down, and a down responder means every new signup silently times out.

After any restart/deploy/gate, check it:

```bash
curl -s http://127.0.0.1:8400/healthz   # want "enrolment": "active"
```

If it reads `inactive` or `failed`, re-arm:

```bash
sudo vallum server enroll --enable --config /etc/vallum/vallum0.toml
sudo systemctl reset-failed vallum-enroll@vallum0   # clear a rate-limited failed state
sudo systemctl start vallum-enroll@vallum0
```

`scripts/verify-remote.sh` now captures the responder's prior state and restores it in
cleanup, so a gate run no longer leaves it down; the check above is still the habit
after a manual restart or redeploy.

The alternative, and the primary path as of ADR-0034, needs no second port at
all: the device generates its keypair, sends its **public line** to the server
operator however you already talk, and the server records it and generates the
client's config:

```bash
# on the server
sudo vallum peer add phone --config /etc/vallum/vallum0.toml \
    --public-key-file phone.pub --client-config-out phone.toml
```

`phone.toml` is the whole client configuration — the same three values
WireGuard's `[Peer]` stanza carries — and the device's private key never leaves
the device.

