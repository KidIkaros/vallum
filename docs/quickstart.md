# Quickstart

One page from nothing to a working tunnel: what to have ready, the three shapes
a deployment takes, and how to tell it worked. Every section links the guide
that owns the detail.

Why post-quantum: traffic encrypted today can be recorded and decrypted later by
a quantum computer ("harvest now, decrypt later"); Vallum's handshake mixes
classical and post-quantum keys so a future quantum break alone does not expose
the session.

## Before you start

| Requirement | Why | Detail |
|---|---|---|
| Linux with systemd (Debian/Ubuntu, Fedora/RHEL, Arch) | the daemon, units and privileges are Linux-only this release | [`proof/platforms.md`](proof/platforms.md) |
| Root, or `sudo` | the installer, `setup`, and the units need it; the daemon drops privileges itself | [`proof/privileges.md`](proof/privileges.md) |
| One reachable address, for a server | public IPv4, public IPv6, or a DNS name resolving to one | [`deployment/server.md`](deployment/server.md) |
| One UDP port, `51820` by default | open it on the host **and** in the cloud security group — `vallum server init` only manages the host firewall | [`deployment/server.md`](deployment/server.md) |
| A second UDP port, `51821`, **only if you enrol by ticket** | the token path answers on `listen + 1`; open it for the enrolment and close it again afterwards — a ticket's join times out with `no answer from <host>:51821` if it is filtered upstream of the host | [`deployment/server.md`](deployment/server.md#enrolment-open-the-second-port-only-while-you-are-enrolling) |
| A decision: full or split tunnel | full carries everything (`0.0.0.0/0`, `::/0`); split carries the prefixes you name | [`deployment/client.md`](deployment/client.md#full-tunnel-vs-split-tunnel) |
| A DNS answer | systemd-resolved, resolvconf, or deliberately left to the host | [`deployment/client.md`](deployment/client.md#dns) |
| UDP that actually gets through | the tunnel speaks UDP by default; a path that drops it — hotel, campus, some mobile carriers — needs `carrier = "tcp"` on **both** ends and the TCP port opened, which is reachability at a measured cost rather than vapour | [`adr/0026`](adr/0026-censorship-resistance.md) |

New here? [`guide.md`](guide.md) is the task-oriented companion to this page:
one line per job, with `--help` and `vallum doctor` as the two built-in
assistants.

Read the crypto posture before trusting this with something that matters: the
post-quantum primitives come from `origin-crypto-sdk`, which labels itself
`EXPERIMENTAL — NOT FOR PRODUCTION USE` and has had no external audit. That
sentence is in the [README](../README.md), and the non-claims are in
[`security-model.md`](security-model.md).

## Install

On Debian/Ubuntu, the APT repository is the recommended path — installs *and
upgrades* become ordinary system operations:

```sh
curl -fsSL https://kidikaros.github.io/vallum-apt/vallum-archive-key.gpg \
    | sudo tee /usr/share/keyrings/vallum-archive-key.gpg
echo "deb [signed-by=/usr/share/keyrings/vallum-archive-key.gpg] https://kidikaros.github.io/vallum-apt stable main" \
    | sudo tee /etc/apt/sources.list.d/vallum.list
sudo apt update && sudo apt install vallum
```

`vallum-desktop` (the cockpit) is in the same repository. On other
distributions, or to install a specific release, use the installer — the
assets are public, so this needs nothing but `curl` (a private fork is the
only case that wants `GH_TOKEN`):

```sh
curl -fsSL -o /tmp/vallum-install.sh https://github.com/KidIkaros/vallum/releases/latest/download/install.sh \
  && sudo bash /tmp/vallum-install.sh --from-release --install-only
```

From a checkout:

```sh
cargo build --release -p vallum -p vallum-quick
sudo ./scripts/install.sh --local --install-only
```

A source build needs `git` and a Rust toolchain; with rustup, the repository's
`rust-toolchain.toml` selects the pinned toolchain automatically. The two
packages above install the CLI, daemon and TUI. The desktop cockpit is optional
on a source install: build it separately after installing the WebKitGTK
development packages listed in [`gui.md`](gui.md#building-from-source), or use
the release installer, which already carries the cockpit.

`--install-only` puts the binaries, units, man pages and completions in place and
stops. Without it the installer goes on to prepare the host as a server. Either
way the release signature is verified before anything is installed; `--package
deb|rpm` routes a package through the same check, because `dpkg -i` and `rpm -i`
verify nothing themselves.

## The three topologies

| You have | You want | Go to |
|---|---|---|
| two machines on one network, no server at all | a direct tunnel between them, pair with a phrase | [0 — a direct pair](#0--a-direct-pair-no-server-needed) |
| a server someone else runs | this machine out through their tunnel | [A — a client](#a--a-client-of-an-existing-server) |
| a reachable host, no server yet | your own server, plus its first client | [B — your own server](#b--your-own-server-then-a-client) |
| two networks to join | two LANs over one tunnel, no roaming clients | [C — site-to-site](#c--site-to-site) |

### 0 — a direct pair (no server needed)

The shortest path from nothing to a tunnel, when both machines are on the
same network (or one is reachable directly). No rendezvous server, no
account, no third party anywhere: the pairing exchange travels over the
local network and only the two machines ever hold a key.

On the first machine:

```sh
sudo vallum reach -o host.toml
```

It prints a 3-word phrase. On the second:

```sh
sudo vallum reach <phrase> -o laptop.toml
```

Compare the confirmation spark both sides print before accepting, then
bring the tunnel up on each machine:

```sh
sudo vallum-quick up host.toml      # first machine
sudo vallum-quick up laptop.toml    # second machine

sudo vallum status --config /etc/vallum/host.toml
ping 10.77.0.2                       # the other machine
```

The first machine is `10.77.0.1` and the second gets `10.77.0.2`. To scope
what the pair may do, pass `--role mesh` (default), `--role service --ports
8000`, or `--role exit` when pairing.

### A — a client of an existing server

The file path, and the one the product leads with. The device makes its own
key; the server records the public line and writes a config; the device
installs that config with one command. **The private key never leaves the
device**, and no second port is open.

On the device:

```sh
sudo vallum keygen --output laptop.key
sudo vallum pubkey --private-key laptop.key    # send this line to the server operator
```

On the server, with that public line:

```sh
sudo vallum peer add laptop --public-key-file laptop.pub \
    --client-config-out laptop.toml             # the config names laptop.key
```

Copy `laptop.toml` to the device, beside `laptop.key`, and on the device:

```sh
sudo vallum setup --client-config laptop.toml  # installs it and proves the tunnel
```

If the config travelled by email, USB or a chat, check whose key it names
before you install it. The server prints its fingerprint; the receiver refuses
anything else, and writes nothing when it refuses:

```sh
sudo vallum setup --client-config laptop.toml --expect-server 9f2c...
```

Where there is no systemd - a container, a namespace, or a machine whose units
are managed by something else - add `--no-service`: the files are placed and
the command says how to run the daemon, and no unit is installed.

```sh
sudo vallum setup --client-config laptop.toml --no-service
```

Then, to know whether it is working:

```sh
sudo vallum status --config /etc/vallum/laptop.toml
```

The other three paths reach the same place, and `vallum setup` with no flags
prints all four in this order:

```sh
# It cannot SSH to the server: mint a single-use ticket on the server
# (or press `v` in `vallum tui`), then redeem it here. One use, fingerprint
# pinned, no private key on the wire. The responder answers on UDP 51821, so
# that port must be open in the cloud security group as well as on the host -
# for the enrolment only.
sudo vallum peer invite laptop
sudo vallum join -    # paste the ticket on stdin; do not put it in argv/history
# The desk's `vallum://join?ticket=…&account=…&desk=…` URI unwraps the same
# way — paste the whole link instead of extracting the ticket by hand.

# Or over SSH: the key is generated here, only the public line crosses.
sudo vallum setup --remote you@vpn.example.com

# Or from a bundle file - which carries the client's private key from the
# server, and is refused unless you say you accept that.
sudo vallum setup --client <file>.vallum-bundle
```

### B — your own server, then a client

```sh
sudo vallum setup --server
```

That one command writes the key and config, turns on forwarding, installs the
firewall and NAT rules, and installs the unit. It asks before changing the host;
`--yes` takes the defaults. State the values instead of letting them be detected:

```sh
sudo vallum setup --server \
    --endpoint vpn.example.com \
    --address 10.7.0.1/20 \
    --listen 0.0.0.0:51820
```

Then enrol the first client with any path in [A](#a--a-client-of-an-existing-server).
`vallum server init` is the same preparation without the interview, and
`--no-nat` is for a host that routes real addresses rather than masquerading
([C](#c--site-to-site)). A server never runs the egress guard — its job is to
accept traffic, and [`adr/0018`](adr/0018-fail-closed-egress.md) explains why
the guard is client-side only.

### C — site-to-site

Two hosts, both prepared with `vallum server init --no-nat`, each holding the
other as a peer, neither masquerading the other's traffic:

```sh
# On B, generate a key; only the public line travels.
sudo vallum keygen --output /etc/vallum/server.key > b.pub

# On A, enrol B and route B's LAN into the tunnel.
sudo vallum peer add host-b \
    --public-key-file b.pub \
    --address 10.7.0.2/32 \
    --allowed-ips 10.7.0.2/32,192.168.20.0/24 \
    --endpoint 198.51.100.20:51820
```

Mirror it on B with A's tunnel address and LAN. Then let the LANs through the
forward chain, and tell the LAN routers that the far subnet is behind A. Vallum
does not speak a routing protocol; it moves packets for the prefixes you name.
The full walkthrough, including the NAT and forward rules, is
[`deployment/site-to-site.md`](deployment/site-to-site.md).

## Verify it worked

```sh
sudo vallum doctor --config /etc/vallum/<name>.toml --probe-mtu 1.1.1.1
sudo vallum show   --config /etc/vallum/<name>.toml   # handshake age, rx/tx per peer
sudo vallum status --config /etc/vallum/<name>.toml   # in the tunnel, blocked, or leaking
ping -c 3 10.7.0.1
```

A connected client shows a peer with a recent handshake; `handshake never` means
the two ends have not agreed on a session yet, and
[`deployment/troubleshooting.md`](deployment/troubleshooting.md) walks the
reasons in order. To see the host changes before they are made:

```sh
sudo vallum-quick attach /etc/vallum/<name>.toml --dry-run   # routes, DNS backend, hooks
sudo vallum tui                                              # the operations cockpit
```

For a host whose only path out should be the tunnel — a full-tunnel client that
roams, not a server — one more unit is opt-in:

```sh
sudo systemctl enable --now vallum-guard@<name>         # block egress outside the tunnel, before it starts
vallum policy status --config /etc/vallum/<name>.toml   # what the config asks for, what the host has
```

`vallum-quick-watch@` is already running from `setup`: it takes the routes back
out when the peer stops answering, so a dead server behind a live interface does
not leave the host with no internet. `vallum-guard@` is the fail-closed half of
[`adr/0018`](adr/0018-fail-closed-egress.md): the block goes in before the tunnel
comes up and stays when it dies, because a dead tunnel that restores the physical
default route is a leak nobody sees. `vallum policy off` removes it, works with
no daemon, and is the escape hatch when the block is what locked you out.

Set `[quick] dns` as well: on a full tunnel, systemd-resolved gets the `~.`
routing domain, so a query cannot reach the local resolver behind the tunnel's
back.

## Remove it

```sh
sudo vallum client teardown --name laptop      # one client tunnel, config kept
sudo vallum server teardown --dry-run          # show the plan, then run it
sudo vallum uninstall --purge                  # everything, including /etc/vallum keys
```

Without `--purge`, `uninstall` leaves `/etc/vallum` in place so a reinstall
brings the same tunnels back up.

## Where the detail lives

[server](deployment/server.md) · [client](deployment/client.md) ·
[site-to-site](deployment/site-to-site.md) ·
[automation](deployment/automation.md) · [upgrades](deployment/upgrades.md) ·
[monitoring](deployment/monitoring.md) · [backup](deployment/backup.md) ·
[troubleshooting](deployment/troubleshooting.md) ·
[security model](security-model.md) · [shaping](shaping.md) · [TUI](tui.md) ·
[roadmap](roadmap.md)
