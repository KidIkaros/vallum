# Using Vallum

A task-oriented guide. Every command here has `--help`, and `vallum doctor`
answers "is this machine ready?" — run them whenever you are unsure.

## Two machines, no server

The shortest path. Both machines must be on the same network (or one must be
reachable directly). Nothing else is needed: no account, no rendezvous server,
no third party. Pairing traffic stays on the local network.

**1. On the first machine:**

```sh
sudo vallum reach -o host.toml
```

It prints a 3-word phrase like `42-amber-falcon`.

**2. On the second machine, type that phrase:**

```sh
sudo vallum reach 42-amber-falcon -o laptop.toml
```

**3. Compare the confirmation spark.** Both machines print a number and two
words (`Confirmation spark: 7005 (harbor iris)`). Read them to each other and
accept only if they match. This is what proves the two machines paired with
each other and not with someone else on the network.

**4. Bring the tunnel up on each machine:**

```sh
sudo vallum-quick up host.toml      # first machine
sudo vallum-quick up laptop.toml    # second machine
```

The first machine is `10.77.0.1`, the second is `10.77.0.2`. They can now reach
each other by those addresses. Check with:

```sh
sudo vallum status --config host.toml       # on the first machine
sudo vallum status --config laptop.toml     # on the second
ping 10.77.0.2                              # from the first machine
```

To scope what the pair may do, pass a role while pairing:

| Flag | Meaning |
|---|---|
| `--role mesh` (default) | reach the other machine's overlay address |
| `--role service --ports 8000,8080` | only those TCP/UDP ports |
| `--role exit` | route the other machine's internet traffic |

## A server and its clients

When one machine is reachable from the internet and several others should
connect through it:

```sh
# On the reachable host
sudo vallum setup --server

# Enrol a client: generate its key on the client, send the public line to
# the server, then install the config the server writes.
# Client:
sudo vallum keygen --output laptop.key
sudo vallum pubkey --private-key laptop.key
# Server:
sudo vallum peer add laptop --public-key-file laptop.pub --client-config-out laptop.toml
# Client (with laptop.toml and laptop.key side by side):
sudo vallum setup --client-config laptop.toml
```

Other enrolment paths (one-time ticket, bundle, SSH) are in the
[quickstart](quickstart.md#a--a-client-of-an-existing-server).

## Is this machine ready?

Run the doctor. It checks the platform, config, control socket and helper
tools, and prints one line per check:

```sh
sudo vallum doctor
```

- `PASS` — that check is satisfied.
- `WARN` — worth knowing, not blocking.
- `FAIL` — fix this first; the command exits non-zero.

With a config, it also checks that config:

```sh
sudo vallum doctor --config /etc/vallum/host.toml
```

Useful when something is wrong:

```sh
sudo vallum doctor --config /etc/vallum/host.toml --probe-path  # does each peer endpoint answer?
sudo vallum doctor --config /etc/vallum/host.toml --tune-mtu    # MTU sweep + live counters
sudo vallum doctor --json                                      # for scripts
```

`--probe-path` and `--probe-mtu` actively send traffic; without them doctor
only reads the host.

## What each command is for

Run `vallum --help` for the full list. The ones a new operator needs:

| Command | What it does |
|---|---|
| `vallum reach` | pair two machines with a 3-word phrase |
| `vallum setup` | prepare this machine as a server or a client |
| `vallum join` | enrol with a one-time ticket |
| `vallum status` | is traffic in the tunnel, blocked, or leaking? |
| `vallum doctor` | is this machine ready? |
| `vallum show` | the running daemon's device and peers |
| `vallum peer` | add, list, inspect, rotate, remove peers |
| `vallum tui` | the terminal dashboard |
| `vallum panic` | emergency brake: drop the kill switch and restore normal internet |
| `vallum-quick up/down` | bring a config's tunnel up or down |

Every command takes `--help`:

```sh
vallum reach --help
vallum-quick up --help
```

## When something is wrong

1. `sudo vallum doctor --config <file>` — the first thing to run.
2. `sudo vallum status --config <file>` — protection state and the next step.
3. `sudo vallum show --control /run/vallum/reach-host.sock` — what the daemon
   actually has. The socket path is the `control =` line in your config.
4. [`if-it-breaks.md`](if-it-breaks.md) — the failure paths and undo.
5. [`deployment/troubleshooting.md`](deployment/troubleshooting.md) — why a
   handshake has not completed, in order of likelihood.

## Next steps

- [Quickstart](quickstart.md) — install, the three deployment topologies, removal.
- [Operations](operations.md) — day-2: rotation, metrics, backup, uninstall.
- [Security model](security-model.md) — what Vallum does and does not claim.
