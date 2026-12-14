# Vallum

<p align="center">
  <img src="assets/vallum-gui-cockpit.png" alt="Vallum Cyberpunk Operations Cockpit" width="100%">
</p>

<p align="center">
  <a href="https://github.com/KidIkaros/vallum/releases"><img src="https://img.shields.io/github/v/release/KidIkaros/vallum?color=39c5cf&style=flat-square" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-3fb950.svg?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-orange.svg?style=flat-square" alt="Rust 1.95+"></a>
  <a href="https://github.com/KidIkaros/vallum"><img src="https://img.shields.io/badge/suite-0x0006%20Dual--Post--Lattice-bc8cff.svg?style=flat-square" alt="Dual Post-Lattice Suite"></a>
  <a href="docs/gui.md"><img src="https://img.shields.io/badge/cockpit-desktop%20%2B%20web-39c5cf.svg?style=flat-square" alt="Cockpit"></a>
</p>

<p align="center">
  <a href="https://github.com/KidIkaros/vallum/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/KidIkaros/vallum/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white" alt="CI"></a>
  <img src="https://img.shields.io/badge/platform-Linux-24292f.svg?style=flat-square&logo=linux&logoColor=white" alt="Linux">
  <img src="https://img.shields.io/badge/unsafe-forbidden-3fb950.svg?style=flat-square" alt="forbid(unsafe_code)">
  <img src="https://img.shields.io/badge/post--quantum-HQC--128%20%2B%20sntrup761-bc8cff.svg?style=flat-square" alt="Post-quantum">
  <img src="https://img.shields.io/badge/status-alpha--experimental--pq-f0883e.svg?style=flat-square" alt="Status: alpha, experimental PQ">
</p>

<p align="center">
  <a href="docs/guide.md"><b>Guide</b></a> &nbsp;·&nbsp;
  <a href="docs/quickstart.md"><b>Quickstart</b></a> &nbsp;·&nbsp;
  <a href="docs/gui.md"><b>GUI Cockpit</b></a> &nbsp;·&nbsp;
  <a href="docs/tui.md"><b>TUI</b></a> &nbsp;·&nbsp;
  <a href="docs/roadmap.md"><b>Roadmap</b></a> &nbsp;·&nbsp;
  <a href="docs/adr"><b>ADRs</b></a> &nbsp;·&nbsp;
  <a href="SECURITY.md"><b>Security</b></a>
</p>

<p align="center">
  <b>A deployable, hybrid post-quantum layer-3 tunnel for Linux</b>
  <br>
  <em>An alpha hybrid post-quantum client and gateway VPN with real-time operations telemetry, live cockpits (TUI & Desktop GUI), and zero private-key exposure.</em>
  <br>
  <sub>Developed in joint engineering partnership between <b>Ikaros Digital</b> and <b>Atomguard</b>.</sub>
</p>

> **Status — alpha, built to validate the idea, not a hosted service.** The CLI, TUI and UTCP
> enrolment path is alpha-verified end-to-end (signed release, two-host gate, clean-container
> install). The desktop GUI ships in the release tarball and as `vallum-desktop`
deb, and stays **beta** ([ADR-0050](docs/adr/0050-the-cockpit-ships-in-the-alpha-tarball.md)).
> The post-quantum primitives come from `origin-crypto-sdk`, which is **experimental and unaudited** —
> read [SECURITY.md](SECURITY.md) before trusting this with anything that matters.

**Why post-quantum?** Encrypted traffic can be recorded today and decrypted later, once a large
quantum computer exists — "harvest now, decrypt later." Vallum's tri-hybrid handshake mixes a
classical key with two post-quantum keys drawn from independent mathematical families, so a
future quantum break alone does not expose the session. That is the reason to prefer it over a classical-only tunnel for anything you want to
stay private for years. A plain-language overview lives on [the project site](site/index.html).

---

## Run your own tailnet

Vallum is what you run when you want your own Tailscale — your devices, your
server, no third party in the loop — with a post-quantum handshake underneath.
One cheap VPS becomes the hub; every Linux machine you own enrols with a
one-time ticket and reaches the others on stable overlay addresses. The path:

1. **Try it in five minutes.** Two machines on one network pair directly —
   no server, no account (below).
2. **Commit when the value is proven.** `sudo vallum setup --server` on any
   VPS makes it the hub; a ticket and `sudo vallum join` enrols each device.
3. **Operate it forever.** Upgrades, backups, monitoring and incident response
   are documented [operator procedures](docs/deployment/), not research projects.

**Scope, honestly:** Linux only — there is no macOS, Windows, iOS or Android
client today. Non-Linux devices at a fixed location can ride in through a
Linux gateway on that network ([site-to-site](docs/deployment/site-to-site.md)).

**Why trust it?** Every release ships signed evidence of what was verified —
the acceptance-gate verdicts, the two-host gate, the fuzz runs — and what a
release shipped *without* re-proving is written down in public
([docs/qa/gate-skips.md](docs/qa/gate-skips.md)). The cryptographic caveats are
just as plain, in [SECURITY.md](SECURITY.md). Evidence, not adjectives.

---

## Try it in two commands

Two Linux machines on one network can pair directly — no server, no account, no
third party. The first prints a 3-word phrase; the second uses it:

```sh
# machine 1
sudo vallum reach -o host.toml

# machine 2, with the phrase from machine 1
sudo vallum reach <phrase> -o laptop.toml

# then, on each machine
sudo vallum-quick up host.toml      # or laptop.toml
```

Both sides print a confirmation spark — compare them before accepting. Machine 1
is `10.77.0.1`, machine 2 is `10.77.0.2`, and either can reach the other's
services over the tunnel. Build from source with `cargo build --release -p
vallum -p vallum-quick`; the [quickstart](docs/quickstart.md) covers install,
server setup, and every enrolment path.

---

## At a Glance

| 🔐 Crypto | 🌐 Transport | 🖥️ Operations | 🛡️ Safety |
|:---|:---|:---|:---|
| X25519 + sntrup761 + HQC-128 | `udp` · `lwo` · `auto` · `tcp` · `ss` · `tls` · `quic` + HTTP `101` upgrade | Desktop/Web GUI + TUI + Prometheus | Fail-closed guard, leak doctor |
| Hybrid signatures, timed identities | LWO v2 masking, jittered timers | Zero-downtime key rotation | Loopback DNS proxy, captive-portal spoof |
| Epoch erasure & PCS | Happy-eyeballs UDP→TCP race | Adaptive MTU tuning | `#![forbid(unsafe_code)]` (one audited `mlockall`) |

---

## Highlights

- 🛡️ **Dual-Combiner Post-Lattice Cryptography (`Suite 0x0006`)**
  Combines classical **X25519** with **sntrup761** (a non-cyclotomic lattice) and **HQC-128** (code-based), then derives the session secret through independent HKDF-SHA3-512 and HKDF-BLAKE3 channels — no power-of-two cyclotomic leg, and no single hash construction at the combiner funnel. The hybrid combination still requires all three KEM legs, and the combiner funnel remains robust if either independent hash channel stands. Suites `0x0004` (SHA-3-only post-lattice) and `0x0003` (ML-KEM-768 hybrid) remain supported for compatibility; see [ADR-0053](docs/adr/0053-dual-kdf-suite-default.md).
- ⚡ **Zero-Custody Enrolment & Key Rotation**  
  Clients generate their own private keys locally. Servers exchange short-lived, pinned join tickets or animated `VALLUM1` QR codes without private keys ever leaving the client device. Zero-downtime key rotation (`peer rotate` ➔ `peer finalize`) eliminates rekey outages.
- 🖥️ **Dual Operations Cockpits (TUI + Cyberpunk GUI)**  
  Real-time telemetry, spline throughput charts, animated packet-pipeline tracking, live topology flow lanes, scannable QR generation, inline TOML configuration editor with diffs, and structured `VAL-E*` diagnostics.
- 🔒 **Fail-Closed Guard & CVE-2019-14899 Hardening**  
  Automatic detection and mitigation of IPv6, routing, and DNS egress leaks (`vallum doctor`), raw input-chain anti-spoofing + `src_valid_mark=1` / `arp_ignore=2`, systemd deadman switch, and full-tunnel rollback trials.
- 🌐 **Adaptive Carriers (`udp`, `lwo`, `auto`, `tcp`, `ss`, `tls`, `quic`) & Proxy Upgrade**  
  Zero-overhead SplitMix64 UDP header masking with handshake length jitter (`carrier = "lwo"`), happy-eyeballs 500ms LWO-to-TCP racing (`carrier = "auto"` — currently across lwo/tcp), framed TCP fallback (`carrier = "tcp"`) with HTTP/1.1 `101 Switching Protocols` reverse-proxy upgrade (`/_vallum` for Caddy/Nginx TLS `:443`), plus Shadowsocks-style (`ss`), TLS 1.3 (`tls`), and QUIC DATAGRAM (`quic`) carriers with per-carrier wire-overhead accounting in MTU derivation — proven end-to-end by a netns acceptance gate (ADR-0057) — and closed-loop adaptive MTU tuning (`vallum doctor --tune-mtu`). `auto` validates handshake TLV/index/`mac1` before locking a carrier and replays up to 100 initial packets onto TCP.
- 🧭 **Loopback DNS Proxy (`vallum-quick dns-proxy`)**  
  Bounded-concurrency forwarder with RFC1918 LAN vs in-tunnel resolver split, `AAAA` suppression on IPv4-only tunnels, and `198.51.100.1` captive-portal spoofing while blocked.
- 🔌 **Clean Decoupled Architecture**  
  Built on a clean `CryptoSuite` boundary trait (`vallum-crypto`) with zero hardcoded SDK locks. Protocol framing, key schedule, and sans-I/O datapath remain isolated from the underlying crypto engine.

---

## Operations Cockpits

Vallum ships two synchronized, zero-compromise operations cockpits with feature parity:

### 1. Cyberpunk GUI Cockpit (`vallum-gui`)
Runs either as a native desktop application (via Tauri) or as a secure local web console: `vallum-console` serves the same UI over loopback HTTP with no webview linked, so it still starts on machines whose WebKitGTK cannot.

- **Real-Time Animated Telemetry:** Spline RX/TX throughput charts with dynamic leading-edge beacons, 4-stage connection progress ladder (`Leak Guard` ➔ `Carrier Bind` ➔ `PQ Handshake` ➔ `Tunnel Verified`), live payload-vs-cover packet stream, streaming egress lanes (`FlowLane`), and live packet pipeline stage monitors.
- **User Identity & Key Management:** Local operator profiles, scannable public key QR codes (`qrFrame`), offline ML-KEM keypair generation studio, and config backup downloads.
- **Everyday QoL:** Next-available subnet IP suggestions (`10.7.0.x/32`), carrier transport chips (`udp`, `lwo`, `auto`, `tcp`, `ss`, `tls`, `quic`), one-click DNS presets (Cloudflare `1.1.1.1`, Quad9 `9.9.9.9`, Mullvad), live **Probe Live Path** Adaptive MTU optimizer (`1280` / `1340` / `1380` / `1420`), and auto-clipboard invite tickets.
- **Doctor & Diagnostic Modal (`d`):** Integrated `VAL-E*` error codes, host preflight verification, and systemd service lifecycle controls.

<p align="center">
  <img src="assets/vallum-gui-onboarding.jpg" alt="Vallum GUI: Doctor, error catalog and guided onboarding" width="70%">
</p>
<p align="center"><sub>Doctor modal with the role-based <b>Start &amp; Onboarding</b> workflow and live host-readiness score.</sub></p>

*Learn more in the [`vallum-gui` Documentation](docs/gui.md).*

### 2. Terminal Operations Cockpit (`vallum tui`)
High-density, low-overhead TUI designed for remote servers, headless gateways, and terminal power users.

<p align="center">
  <img src="assets/vallum-demo.gif" alt="Vallum TUI Operations Cockpit" width="100%">
</p>
<p align="center">
  <a href="assets/vallum-demo.mp4"><b>▶ Download HD Video Capture (.mp4)</b></a> · <a href="assets/vallum-cockpit.svg"><b>View Vector SVG</b></a>
</p>

| Peer Selection & Detail | Command Palette (`:`) |
|:---:|:---:|
| <img src="assets/vallum-peer-macbook.png" alt="Peer Selection & Details" width="100%"> | <img src="assets/vallum-palette.png" alt="Interactive Command Palette" width="100%"> |
| **Peer Ping Connectivity Probe (`p`)** | **One-Time Enrolment QR (`v`)** |
| <img src="assets/vallum-ping.png" alt="Ping Probe" width="100%"> | <img src="assets/vallum-qr.png" alt="One-Time Invite QR" width="100%"> |
| **Semantic Journald Logs (`l`)** | **Brand & Visual Language** |
| <img src="assets/vallum-logs.png" alt="Semantic Logs" width="100%"> | <img src="assets/vallum-brandkit.png" alt="Brand & Visual System" width="100%"> |

*Learn more in the [`vallum tui` Documentation](docs/tui.md).*

---

## Why Vallum?

PQ-WireGuard (Hülsing–Ning–Weber–Schwabe–Zimmermann, 2023) proved a KEM-only handshake can replace WireGuard's non-interactive DH. Vallum takes that foundation into a deployable alpha:

| Vector | WireGuard / PQ-WireGuard | Vallum |
|---|---|---|
| **Hybrid KEM** | Classical only or single PQ leg | **Post-lattice tri-hybrid**: `X25519 + sntrup761 + HQC-128` with dual HKDF-SHA3-512/HKDF-BLAKE3 combining |
| **Hybrid Auth** | Static keys only, no expiry | Transcript signatures, CA-issued identity docs, timed validity ([ADR-0014](docs/adr/0014-wireguard-gaps.md)) |
| **Key Independence** | Key reuse between KEM and signing | **Rejected by design**: master seed derives strictly separate KEM and signing keys |
| **Epoch & PCS** | No epoch or erasure discipline | Re-key initiates fresh hybrid handshake; superseded epochs erased after `REJECT_AFTER_TIME` |
| **Traffic Analysis** | None | Maybenot-style packet shaping and padding inside AEAD |
| **Client Key Custody** | Manual copy or server-minted keys | Client retains private keys; uses `--join` (enrolment v2) or `--remote` (SSH) ([ADR-0015](docs/adr/0015-enrolment-v2.md)) |
| **Key Rotation** | Outage required | **Zero-downtime**: dual acceptance during rotation until `peer finalize` |
| **Observability & Ops** | Basic counters, manual teardown | Native Prometheus metrics, MTU probes, clean teardown, `systemd` guard, interactive UI |

---

## Architectural Boundary

```mermaid
flowchart TD
    P["protocol<br/>handshake · key schedule · framing · data plane"]
    C["vallum-crypto<br/>CryptoSuite trait + combiners (zero deps)"]
    S["vallum-crypto-sdk<br/>origin-crypto-sdk adapter"]
    F["future adapter<br/>same trait, new suite id"]
    P -- "bytes only; no provider type crosses" --> C
    S --> C
    F -.-> C
```

- **`vallum-crypto`**: Pure Rust `CryptoSuite` trait, protocol combiner, and transcript hash. Zero external dependencies.
- **`vallum-crypto-sdk`**: The sole crate binding to `origin-crypto-sdk`.
- **`vallum-crypto-contract`**: Suite-agnostic verification suite testing KEM round-trips, tamper resistance, combiners, and AEAD encryption.

---

## Handshake & Suite Registry

Three messages, three hybrid-KEM operations, one round trip:

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder
    I->>R: InitHello (STATIC_CT A, EPHEMERAL_PK, TIMESTAMP, mac1)
    R-->>I: RespHello (EPHEMERAL_CT B, STATIC_CT C, conf_r, PRE_TAG)
    I->>R: InitConf (conf_i)
    Note over I,R: Mutual explicit key confirmation, one round trip
```

Both static operations are **MEX-bound** (`KDF1(σ, r)`) with mutual explicit key confirmation ([proof details](docs/proof/eck-pfs-psk.md)).

| Suite ID | Cryptographic Legs | Status | Profile |
|:---:|---|:---:|---|
| `0x0001` | X25519 + sntrup761 | Supported | Non-NIST fallback |
| `0x0002` | X25519 + ML-KEM-768 | Supported | Fast profile |
| `0x0003` | X25519 + sntrup761 + ML-KEM-768 | Supported | Legacy tri-hybrid (pre-ADR-0051 keys) |
| **`0x0006`** | **X25519 + sntrup761 + HQC-128, dual-KDF combiner** | **Default** | **Dual Post-Lattice** |
| `0x0004` | X25519 + sntrup761 + HQC-128 | Supported | Post-Lattice compatibility |

---

## Deployment & Quickstart

See the comprehensive **[Quickstart Guide](docs/quickstart.md)** for prerequisites and topology scenarios.

### Installation

```sh
# Debian/Ubuntu — the APT repository makes upgrades ordinary system operations:
curl -fsSL https://kidikaros.github.io/vallum-apt/vallum-archive-key.gpg | sudo tee /usr/share/keyrings/vallum-archive-key.gpg
echo "deb [signed-by=/usr/share/keyrings/vallum-archive-key.gpg] https://kidikaros.github.io/vallum-apt stable main" | sudo tee /etc/apt/sources.list.d/vallum.list
sudo apt update && sudo apt install vallum

# Any distribution — the signed release installer:
sudo ./scripts/install.sh --from-release
```

### 1. Server Setup (Gateway)
Initializes keys, config, IP forwarding, firewall NAT rules, and systemd units:
```sh
sudo vallum setup --server
```

### 2. Client Enrolment

#### Method A: Join via One-Time Invite Ticket (Recommended)
```sh
# On the server (or press 'v' in TUI / click '+ Invite Device' in GUI):
sudo vallum peer invite laptop

# On the client device:
sudo vallum join vallum1-join:<host>:<port>/<name>/<id>/<token>/<fp>
```

#### Method B: Local Key Generation (Zero-Custody File Exchange)
```sh
# On the client:
sudo vallum keygen --output laptop.key
sudo vallum pubkey --private-key laptop.key     # Share this line with the server

# On the server:
sudo vallum peer add laptop --public-key-file laptop.pub --client-config-out laptop.toml

# On the client:
sudo vallum setup --client-config laptop.toml
```

#### Method C: Automated Setup via SSH
```sh
sudo vallum setup --remote you@vpn.example.com
```

### 3. Launching the Cockpit
```sh
# Launch the desktop UI (or start the localhost web console):
vallum-gui
# Or headless web server:
vallum-console  # the same console over loopback HTTP — no WebKit needed

# Or launch the terminal cockpit:
vallum tui
```

---

## Operational Commands

```sh
# Diagnostics, closed-loop MTU sweep & health probe
vallum doctor --config /etc/vallum/vallum0.toml --tune-mtu

# Explicit target MTU sweep
vallum doctor --config /etc/vallum/vallum0.toml --probe-mtu 1.1.1.1

# Prometheus telemetry export
vallum metrics --config /etc/vallum/vallum0.toml

# Zero-downtime key rotation
sudo vallum peer rotate laptop --public-key <new-line>
sudo vallum peer finalize laptop

# Teardown
sudo vallum server teardown --dry-run
sudo vallum client teardown --name laptop
```

---

## Repository Structure

```
crates/
  vallum-crypto/            CryptoSuite trait + combiners (zero deps)
  vallum-crypto-sdk/        origin-crypto-sdk adapter + DudeCT harnesses
  vallum-crypto-contract/   Suite-agnostic contract tests
  vallum-core/              Handshake, key schedule, wire framing, AEAD, shaping
  vallum-tunnel/            Sans-IO transport: routing, state, cookies, reassembly
  vallum-config/            TOML configuration parser & validation
  vallum-quick/             Routing, policy routing (fwmark), DNS, firewall hooks
  vallum/                   Daemon, CLI, enrolment responder, UAPI socket, TUI
  vallum-gui/               Tauri desktop app & localhost web console (React + Vite)
docs/
  adr/                      Architectural Decision Records
  deployment/               Server, client, site-to-site, automation, troubleshooting
  proof/                    Cryptographic proofs, DoS models, fuzzing reports
scripts/
  verify.sh                 fmt + clippy + workspace tests + netns E2E gate
  verify-remote.sh          Two-host acceptance harness across all transports
  gui-smoke.sh              End-to-end GUI backend and RPC smoke test suite
```

---

## Roadmap

| Wave | Status | Delivered |
|:---:|:---:|---|
| 4 | ✅ | NDP firewall rules, `lockdown` policy, early-boot guard, content-blocker resolvers |
| 5 | ✅ | Client `tcp_upgrade` dial, envelope `HandshakeFilter`, keepalive jitter |
| 6 | ✅ | Handshake TLV/`mac1` filter, daemon-seeded timer jitter, 100-packet burst replay, loopback DNS proxy |
| Next | 🚧 | `auto` fanout across tls/quic/ss, active leak traceroute, multihop |

Full detail in [`docs/roadmap.md`](docs/roadmap.md).

---

## Security & Cryptographic Posture

- **Post-Lattice Tri-Hybrid KEM**: Combines classical `X25519` with post-quantum `sntrup761` (non-cyclotomic lattice) and `HQC-128` (code-based). Breaking confidentiality requires compromising all three algorithms — across three independent mathematical families.
- **Reachability & Transport**: `udp` by default alongside zero-overhead LWO obfuscation + handshake length jitter (`carrier = "lwo"`), happy-eyeballs 500ms LWO-to-TCP racing (`carrier = "auto"`), framed TCP fallback (`carrier = "tcp"`) supporting HTTP/1.1 `101 Switching Protocols` reverse-proxy upgrades (`/_vallum` behind Caddy/Nginx TLS `:443`), and Shadowsocks-style/TLS 1.3/QUIC-DATAGRAM carriers (`ss`/`tls`/`quic`) with per-carrier MTU accounting, paired with AEAD padding and Maybenot-style traffic shaping ([ADR-0026](docs/adr/0026-censorship-resistance.md), [ADR-0042](docs/adr/0042-layer4-tls-and-adaptive-mtu.md)).
- **Audit Status**: Post-quantum algorithms utilize `origin-crypto-sdk` (`EXPERIMENTAL — NOT FOR PRODUCTION USE`). No external audit has been performed; deployers should evaluate threat models accordingly ([security model](docs/security-model.md)).

### Reverse-Proxy TLS `:443` Example (Caddy)
```caddyfile
vpn.example.com {
    reverse_proxy /_vallum 127.0.0.1:51820
}
```

---

## Development & Verification

```sh
# Run full verification suite (fmt, clippy, unit tests, netns E2E)
E2E=1 ./scripts/verify.sh

# Run GUI smoke tests
./scripts/gui-smoke.sh

# Run benchmarks
vallum bench
```

---

## Partnership & License

Vallum is developed under the [Apache-2.0 License](LICENSE) through a joint engineering partnership between **Ikaros Digital** and **Atomguard**. Release procedures are documented in [`docs/releasing.md`](docs/releasing.md).

