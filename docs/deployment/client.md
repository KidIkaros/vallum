# Connecting a Linux client

A Vallum client is the same daemon as the server: one config, one key, one
service. What differs is the config — it dials an endpoint and routes traffic
into the tunnel instead of accepting it.

This guide assumes a server is already up. If not, start with
[server.md](server.md).

## What you need

- Linux with systemd.
- Root, or `sudo`.
- The client's config and key, from one of the four enrolment paths below. The
  first is the one the product leads with; all four end in the same place:
  `/etc/vallum/<name>.toml` and `/etc/vallum/<name>.key`, both `0600`, with
  the units installed.
- Outbound UDP to the server's port (default `51820`), or TCP to it if the path
  drops UDP ([below](#if-the-path-blocks-udp)).

## Path A — the server wrote you a config

The path the product leads with, and the one with the best custody: **the
private key never leaves the device.**

On the device, the key is made first:

```sh
sudo vallum keygen --output laptop.key
sudo vallum pubkey --private-key laptop.key     # send this line to the server
```

On the server, that public line becomes a peer, and a config that **names**
`laptop.key`:

```sh
sudo vallum peer add laptop --public-key-file laptop.pub \
    --client-config-out laptop.toml
```

Copy `laptop.toml` to the device, beside `laptop.key`, and install it:

```sh
sudo vallum setup --client-config laptop.toml
```

That writes `/etc/vallum/laptop.toml` and `/etc/vallum/laptop.key` (both
`0600`), installs the units, starts `vallum@laptop` and `vallum-quick@laptop`,
proves the tunnel, and prints the `status` command to check it.

The config names its key as a bare file name (`private_key = "laptop.key"`),
and a relative path resolves against the config's own directory — so the pair
works wherever the two files sit together. The name matters: the server names
the key after the **peer**, so `peer add laptop` expects `laptop.key`, and a
keyfile called anything else is renamed into place when the config is
installed.

If the key is not beside the config, the command says so and tells you the
command that creates it — the key never has to come from anywhere else.

If the config travelled by email, USB or a chat, check whose key it names
before you install it. The server prints its fingerprint, and the receiver
refuses anything else — before it writes a single file:

```sh
sudo vallum setup --client-config laptop.toml --expect-server 9f2c...
```

The token path ([Path C](#path-c--with-a-token)) checks the same thing on its
own, because the token is bound to the server's key. The file path has no
token, so this is the only check it has: without it, the config's own contents
are the only trust anchor, and a config you cannot check is a config you
cannot verify.

## Path B — over SSH

```sh
sudo vallum setup --remote you@vpn.example.com
```

The key is generated here and only the public line crosses. The server must
have `vallum` installed and passwordless sudo for that user; the error names
which of those is missing.

**The trust anchor here is the SSH host key.** The enrolment runs over the
SSH connection, so the server you enrol with is the one you connected to —
the one whose host key ssh already checked against your `known_hosts`. There
is no second fingerprint to check here and none to check it against, which
is why `--expect` belongs to the ticket path and not to this one.

## Path C — a one-time ticket

For a device that cannot reach the server over SSH. The server mints a ticket
and the device redeems it:

```sh
sudo vallum peer invite laptop          # on the server
sudo vallum join vallum1-join:…          # on the device
```

The responder answers on UDP `51821`, which must be open in the cloud security
group as well as on the host — for the enrolment only. One use, fingerprint
pinned, no private key on the wire.

## Path D — the server handed you a bundle

A `.vallum-bundle` is a JSON file containing the config **and the client's
private key**. The key was generated on the server and travelled in the file,
so anyone holding the file holds the key — which is why this import is
**refused by default**:

```sh
sudo vallum import-bundle laptop.vallum-bundle --install
```

```
vallum: refusing this bundle: it carries this client's PRIVATE KEY.
...
Generate the key on the device instead - it never has to leave:
   vallum keygen --output <name>.key
   vallum pubkey --private-key <name>.key   # send this line to the server
```

If you understand and accept that, `--allow-shipped-key` says so explicitly.
The other three paths never need it, because they never move the key.

## Verify

```sh
sudo vallum doctor --config /etc/vallum/laptop.toml
sudo vallum show   --config /etc/vallum/laptop.toml
ping -c 3 10.7.0.1
```

`doctor` checks the config, the control socket, the unit state, and the config's
permissions. A connected client shows a peer with a recent handshake:

```
peer "server"  10.7.0.1/32  endpoint 203.0.113.5:51820  handshake 12s  rx 1.2K tx 980
```

If the handshake stays at `never`, see [troubleshooting.md](troubleshooting.md).

### What the doctor returns

`doctor` exits **0 when the client is protected** and **1 when it is not**. The
two cases that used to be warnings, and are now failures:

- **the daemon is not running** — nothing is moving this client's traffic into
  a tunnel, so every byte goes out in the clear;
- **the client is dialling and has never been answered** — the tunnel has never
  come up.

Both say `NOT protected` in the report. With `--probe-path`, a server that
answers on the wire but refuses the handshake is named as a *refusal* rather
than left for you to guess at: that is usually a client key the server no
longer has, and the fix is to re-enrol, not to chase a firewall.

## Full tunnel vs split tunnel

The server writes `allowed_ips = ["0.0.0.0/0", "::/0"]`, which routes everything
through the tunnel. For a split tunnel, narrow it to the networks the server
should carry:

```toml
[[peer]]
name = "server"
public_key = "vallum1:0003:…"
endpoint = "203.0.113.5:51820"
allowed_ips = ["10.7.0.0/20", "192.168.50.0/24"]
persistent_keepalive = 25
```

`vallum-quick` adds one route per prefix on `up`, and removes them on `down`.

### Which families the tunnel covers

A full tunnel is only as wide as its enrolment. What transits is decided by
the claim in `allowed_ips` *and* an interface address in that family — both
halves, per family. When one family is missing, its traffic never transits
the tunnel: under the bare guard it exits the physical network directly, and
under an installed egress policy (`vallum policy on`) it is dropped instead.

Which enrolment you used decides what you got:

- **`vallum peer add` / bundle / ticket enrolment** assigns one address per
  family the server's overlay has. On a dual-stack server (the default:
  `10.7.0.0/20` plus `fd00:7::/64`) the client carries both families and
  claims both default routes — full coverage.
- **reach pairing** carries exactly one assigned address on the wire today,
  so a reach-enrolled exit tunnel is single-family — in practice IPv4-only:
  IPv6 traffic is outside the tunnel whatever the guard posture. Dual-stack
  reach enrolment is a wire-format evolution, not a flag.

The boundary is visible rather than silent. Pairing prints the notice at
enrolment time, `vallum status` annotates a one-sided full tunnel with a
`coverage` row, `vallum doctor` warns on it (and says whether this host's
IPv6 exits the host right now), the metrics exposition carries it as
`vallum_client_coverage`, and a leak-check verdict that verified only one
family says the other was not probed.

### The egress guard

Routing alone cannot keep a full tunnel sealed. Any process that binds a
socket to the physical interface — `curl --interface`, `ping -I`, anything
deliberate — falls through the policy rules and leaves in the clear, and no
routing table can stop it, because the bypass is a routing decision made
upstream of them. A full-tunnel attach therefore also installs a small
nftables table (`inet vallum-quick-guard`, one output chain) that drops what
routing cannot:

- traffic egressing `lo` or the tunnel interface is accepted, as is any
  packet carrying a nonzero fwmark. The mark is the system's exemption
  mechanism — the daemon marks its own encrypted egress, other overlays mark
  theirs, and forging one takes `CAP_NET_ADMIN`, a privilege that could
  delete the table anyway;
- traffic to destinations that cannot transit the public internet — RFC1918,
  link-local, multicast, broadcast, CGNAT — is accepted, so LANs, DHCP and
  local services keep working;
- everything else, in the address families the tunnel actually claims, is
  dropped.

Families the tunnel does not claim are untouched: a v4-only tunnel does not
drop IPv6, because v6 was never inside the posture to begin with (that
coverage question is its own decision). `table = "off"` opts out of the
guard along with the managed routes, on the same reasoning: an operator who
takes routing into their own hands owns the enforcement too.

The guard rides the routes' lifecycle — attach installs it, every teardown
and fallback withdraw removes it, and the watchdog re-applies it if it ever
drifts while the session is live. The active leak probe in the watchdog is
what verifies it keeps working: a probe that escapes means the guard has
failed open, and the verdict says so.

## DNS

```toml
[quick]
dns = ["1.1.1.1"]
table = "auto"
```

`vallum-quick` picks the backend the host actually has:

- **systemd-resolved**, detected by `resolvectl` being present *and*
  `/run/systemd/resolve` existing — installed but disabled is a real state, and
  calling `resolvectl` there fails. It runs `resolvectl dns` and, on a full
  tunnel, claims the `~.` routing domain so no query leaks to the local resolver.
  `detach` runs `resolvectl revert`.
- **resolvconf**, otherwise, through `resolvconf -a`.

If neither exists, DNS is left to the host and `vallum-quick` says so.
`vallum-quick attach <config> --dry-run` prints the commands the chosen backend
would run, which is the fastest way to see which path you are on.

### Loopback DNS proxy

```toml
[quick]
dns = ["1.1.1.1"]
dns_proxy = true
```

Instead of pointing the resolver straight at the tunnel's servers, `attach`
starts a small UDP forwarder bound to `127.0.0.1:53` (as a child of
`vallum-quick@<stem>.service`) and points the resolver at that. Queries still
travel through the tunnel — the forwarder relays them to `[quick] dns` — but
the proxy can answer on the host's behalf when the tunnel cannot: while the
session is dead past the watchdog window, every `A` query is answered with
`198.51.100.1`, the captive-portal address, so applications fail fast instead
of hanging on a resolver that never replies. `AAAA` is answered `NODATA` while
the tunnel is IPv4-only, and (with `[quick] allow_lan`) `.lan`/`.local` names
still go to LAN resolvers.

`detach` and `systemctl stop vallum-quick@<stem>` kill the proxy and restore
the real resolver. Off by default: it claims loopback port 53, which a host
running its own resolver (dnsmasq, bind) must not spare — if the port is
taken, `attach` refuses and rolls back.

### Tailnet names

```toml
[names]
server = "10.7.0.1"
```

When the server runs the naming companion (`docs/deployment/server.md`), an
enrolment writes this section itself, and the proxy then answers the question
"where does `laptop.vallum` go" without any further setup: queries inside the
zone (default `vallum`) route to the server's naming service, everything else
routes exactly as before. A name that does not resolve comes back NXDOMAIN
immediately and means the peer does not exist — the resolver is authoritative
for the zone, so there is no other answer it could have. The section is
optional everywhere; a config without it behaves exactly as before.

### Mesh presence

```toml
[mesh]
board = "10.7.0.1"
```

When the server runs the mesh board (`docs/deployment/server.md`), enrolment
writes this section itself and the key you enrol with is signing-capable —
mesh presence is signed presence, and a KEM-only key cannot publish at all.
The client side is one unit:

```bash
sudo systemctl enable --now vallum-mesh-agent@<interface>
```

The agent publishes your signed presence, polls the peer set, and pins every
peer fingerprint it has ever seen. Its alarms — a pin contradiction, a
descriptor that fails verification as distributed, a board serial that
retreats — are loud in the journal (`journalctl -u vallum-mesh-agent@<interface>`)
and its full view is machine-consumable JSON beside your config in
`<config>.mesh-agent`: every peer's fingerprint, overlay addresses, and
verification state, written for tooling and agents to parse rather than
scrape. Nothing about your traffic path changes in this increment — the mesh
substrate is being laid, and the encrypted-then-direct paths are the ADR's
later increments.

## Expiring a credential without a CA

If you generated your own key, you can still attach a validity window:

```sh
sudo vallum identity self-sign --key /etc/vallum/laptop.key \
    --label laptop --days 90 --output laptop.identity
```

Give the document to the server (`vallum peer add laptop --identity
laptop.identity`) on an interface with no `identity_issuer`. Anyone can mint a
self-signed document, so this is a rotation aid, not an authorisation — for that,
the server needs a CA key.

## MTU

The default inner MTU is 1500. On a path that cannot carry that — PPPoE at 1492,
an IPsec or WireGuard outer tunnel — set the outer MTU so the daemon segments
instead of letting the kernel fragment:

```toml
[interface]
outer_mtu = 1400
```

## If the path blocks UDP

A config the server writes says nothing about the transport, so both ends use the
default: UDP. Where that is dropped — a hotel, a campus, some mobile carriers —
both ends need the stream carrier, because one side speaking TCP to a UDP listener
is silence rather than an error ([ADR-0026](../adr/0026-censorship-resistance.md)):

```toml
[interface]
carrier = "tcp"
```

Open the TCP port instead of the UDP one, and restart both daemons: the config is
read at start. The same packets then travel inside one connection per peer,
framed and about 1 % larger, delivered in one order, and the peer cannot roam.
`vallum doctor` prints the carrier it is using, and `--probe-path` dials each
peer's endpoint — the one check that separates a blocked port from a server that is
not listening. What the carrier costs on a lossy path is measured in
[`proof/transport.md`](../proof/transport.md#28-a-stream-carrier-and-what-it-would-cost).

## If the server shaped the config

`vallum peer add <you> --shaping balanced` (or `opening`) writes `[[peer.shaping]]`
blocks into the config it hands you, so nothing needs copying by hand. Those blocks
are this device's own policy — they shape what *this* end sends — and the server's
config is separate, because shaping is local and never negotiated. A config with no
such blocks shapes nothing, which is the default; what each preset does, and what
it costs, is in [`shaping.md`](../shaping.md#presets).

## Keeping the path open

`persistent_keepalive = 25` sends an empty packet every 25 seconds when idle, so
a NAT binding on the client side does not expire. It is written by default in
server-generated configs; keep it on any client behind NAT.

## Operate it

```sh
sudo systemctl status vallum@laptop
sudo journalctl -u vallum@laptop -f
sudo vallum tui --config /etc/vallum/laptop.toml
```

The terminal cockpit reads the control socket; day-to-day monitoring does not
need root if the socket's owner is your user.

## Remove it

```sh
sudo systemctl disable --now vallum-quick@laptop vallum@laptop
sudo rm -f /etc/vallum/laptop.toml /etc/vallum/laptop.key
```

On the server, `vallum peer remove laptop` stops routing the address to this
device. The client's key files are left in place on the server by design — delete
them by hand if the device is gone for good.

## File ownership rule

Every file the daemon reads must be **owned by the user it runs as** — normally
root for the config and key. The unit's capability bounding set has no
`CAP_DAC_OVERRIDE`, so root is only root for files it owns: a config copied in as
another user fails with `Permission denied` even though the operator can read it
in a shell. `install.sh` sets this up; anything hand-placed should be
`chown root:root` and `chmod 600`.
