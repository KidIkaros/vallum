# Architecture Decision Records

| ADR | Title | Status | Date |
|-----|-------|--------|------|
| [0001](0001-configured-psk.md) | Mix a configured PSK after the UKS psk, and keep it out of the identity | accepted | 2026-10-19 |
| [0002](0002-wireguard-uapi.md) | WireGuard-style UAPI over a 0600 Unix socket | accepted | 2026-10-19 |
| [0003](0003-runtime-socket-rebind.md) | Runtime socket rebind with a generation-checked SharedSocket | accepted | 2026-10-19 |
| [0004](0004-vallum-config.md) | Extract the TOML schema into vallum-config | accepted | 2026-10-19 |
| [0005](0005-linux-only-platform-scope.md) | Linux-only platform scope for this release | accepted | 2026-10-19 |
| [0006](0006-udp-batching.md) | Batch UDP sends with sendmmsg; defer GSO/GRO | accepted | 2026-10-19 |
| [0007](0007-psk-init-tag.md) | Authenticate InitHello with a configured-PSK admission tag | accepted | 2026-10-19 |
| [0008](0008-tui.md) | A feature-gated `vallum tui` operations console | accepted | 2026-10-19 |
| [0009](0009-client-bundle-qr.md) | A versioned client bundle and animated multi-frame QR | accepted | 2026-10-19 |
| [0010](0010-default-suite.md) | Keep the tri-hybrid default and document a fast profile | superseded by [0051](0051-post-lattice-suite-default.md) | 2026-10-19 |
| [0011](0011-macos-out-of-scope.md) | macOS is out of scope for v0.1 | accepted | 2026-10-19 |
| [0012](0012-code-based-kem-roadmap.md) | Defer a code-based KEM; prefer HQC or provisioned McEliece later | accepted | 2026-10-19 |
| [0013](0013-server-provisioning.md) | Server provisioning is a CLI, not a control plane | accepted | 2026-10-20 |
| [0014](0014-wireguard-gaps.md) | Close the WireGuard gaps Vallum can win | accepted | 2026-10-20 |
| [0015](0015-enrolment-v2.md) | Enrolment v2 — the PQ-WireGuard shape, applied to provisioning | accepted | 2026-10-21 |
| [0016](0016-nat-traversal.md) | NAT traversal and relay — what we will and will not do | superseded by [0027](0027-mesh-topology-and-control-plane.md) | 2026-10-21 |
| [0017](0017-runtime-directory-ownership.md) | The runtime directory is a machine resource, not a service's private state | accepted | 2026-10-21 |
| [0018](0018-fail-closed-egress.md) | A packet leaves only through the tunnel, or to the endpoint | accepted | 2026-10-22 |
| [0019](0019-passive-side-reinitiates.md) | The passive side re-initiates, so a restart costs seconds not 120 s | implemented | 2026-10-22 |
| [0020](0020-gateway-forwarding-source-policy.md) | Forwarded replies mix sources; the egress check must not eat them | accepted | 2026-10-22 |
| [0021](0021-live-rotation-syncconf.md) | A live `set` names the rotation window, not a replacement peer | accepted | 2026-10-23 |
| [0022](0022-shaping-policy-in-core.md) | Traffic shaping is a passive policy machine in `vallum-core`; the `Device` is its single driver | accepted | 2026-10-23 |
| [0023](0023-per-app-split-tunnelling.md) | Per-app split tunnelling rides the tunnel's mark tables, with launch-bound membership | implemented (classifier only; exclusive path deferred — 2026-10-28 amendment) | 2026-10-23 |
| [0024](0024-desktop-ui.md) | A Tauri v2 desktop UI that reuses the Rust control client; x86_64 only | accepted | 2026-11-05 |
| [0025](0025-moor-techniques-not-code.md) | Take MOOR's padding and scheduling techniques as bounded shapes, not its code | proposed | 2026-11-06 |
| [0026](0026-censorship-resistance.md) | Censorship resistance is a separate surface from traffic shaping | proposed | 2026-11-06 |
| [0027](0027-mesh-topology-and-control-plane.md) | Mesh topology as an external agent — vallum-core stays a tunnel | proposed | 2026-11-07 |
| [0028](0028-seccomp-filter.md) | A seccomp filter, derived from the daemon's own syscall surface | accepted (log mode) | 2026-11-08 |
| [0029](0029-ops-trust-model.md) | Ops trust model — dev dispatcher vs production pinning | accepted for development | 2026-11-10 |
| [0030](0030-fragment-admission-control.md) | Admission control on the fragment path, before reassembly | proposed | 2026-11-11 |
| [0031](0031-stale-timestamp-scope.md) | A stale initiation is refused only while a session exists | accepted | 2026-11-11 |
| [0032](0032-reader-thread-admission.md) | The admission allowance belongs in the socket reader | accepted | 2026-11-11 |
| [0033](0033-bundle-policy-report.md) | An imported bundle states its policy, and a weak one is refused | proposed | 2026-11-11 |
| [0034](0034-file-enrolment.md) | The file is the enrolment; the token protocol is a convenience | proposed | 2026-11-12 |
| [0035](0035-ssh-as-the-control-plane.md) | SSH is the control plane — the mesh's coordination plane is not a new service | proposed | 2026-11-12 |
| [0036](0036-rekey-spread.md) | A session's rekey is spread, so a fleet does not rekey in lockstep | proposed | 2026-11-12 |
| [0037](0037-guard-table-per-interface.md) | The egress guard has one table per interface | proposed | 2026-11-12 |
| [0038](0038-rotation-window-expires.md) | A runtime rotation's replaced identity expires after 15 minutes | proposed | 2026-11-12 |
| [0039](0039-alpha-distribution-surface.md) | The alpha ships the CLI, TUI and UTCP manual — the console stays a dev surface | accepted | 2026-11-13 |
| [0040](0040-the-guidance-engine.md) | One facts-driven guidance engine, rendered by both consoles | accepted | 2026-11-13 |
| [0041](0041-the-host-boundary.md) | OS knowledge lives under `host/` — the portability seam, named | accepted | 2026-11-13 |
| [0042](0042-layer4-tls-and-adaptive-mtu.md) | Layer-4 stream conduit, TLS 1.3 outer carrier, JA4T normalization, and adaptive MTU optimization | proposed | 2026-11-13 |
| [0043](0043-operator-library-split.md) | Split the operator-facing library from the Linux daemon | steps 1-3 deferred; step 4 is the Android prerequisite | 2026-11-14 |
| [0044](0044-service-layer-is-a-third-party.md) | The service layer is a third party that calls the CLI | accepted | 2026-11-16 |
| [0045](0045-the-desk-is-the-account-layer-keys-only.md) | The desk is the account layer — keys-only, Mullvad-shaped | accepted | 2026-11-16 |
| [0046](0046-the-client-reads-its-account-from-the-desk.md) | The client reads its account from the desk | accepted | 2026-11-18 |
| [0047](0047-the-account-is-not-the-device.md) | The account is not the device; the daemon owns the physical truth | accepted | 2026-11-19 |
| [0048](0048-the-console-reads-via-the-control-group.md) | The desktop console reads the daemon through a dedicated control group | accepted | 2026-11-20 |
| [0049](0049-seamless-device-enrolment.md) | Seamless device enrolment — the device pulls its ticket, the human carries nothing | accepted | 2026-11-20 |
| [0050](0050-the-cockpit-ships-in-the-alpha-tarball.md) | The cockpit ships in the alpha tarball | accepted | 2026-11-21 |
| [0051](0051-post-lattice-suite-default.md) | Post-lattice suite 0x0004 becomes the default for new keys | superseded by [0053](0053-dual-kdf-suite-default.md) | 2026-12-03 |
| [0052](0052-enrolment-wire-versioned-suite-negotiation.md) | Enrolment wire versioned suite negotiation | accepted | 2026-12-03 |
| [0053](0053-dual-kdf-suite-default.md) | Dual-KDF suite 0x0006 becomes the default for new keys | accepted | 2026-12-04 |
| [0054](0054-cryptographic-suite-freeze.md) | Cryptographic suite and enrolment-wire freeze for external audit | accepted — operator ratified in-session | 2026-12-04 |
| [0055](0055-deterministic-seed-import-for-vault-custody.md) | Deterministic seed import as the sole external key-custody ingress | accepted — operator ratified in-session | 2026-12-05 |
| [0056](0056-account-tenancy-as-desk-owned-address-slices.md) | Account tenancy as desk-owned address slices compiled to host forwarding rules | agent default — pending operator ratification | 2026-12-05 |
| [0057](0057-carrier-wire-overhead-and-the-auto-fanout-contract.md) | Carrier wire overhead in the outer budget, and the auto fanout contract | agent default — pending operator ratification | 2026-12-05 |
| [0058](0058-the-console-core-is-a-crate-and-its-webkit-free-transport-a-binary.md) | The console core is a crate, and its WebKit-free transport is a binary | agent default — pending operator ratification | 2026-12-05 |
| [0059](0059-vallum-is-the-protocol-the-vpn-is-a-product.md) | Vallum is the protocol; the VPN is a product | agent default — pending operator ratification | 2026-12-09 |
| [0060](0060-ssh-enrolment-leaves-the-product.md) | SSH enrolment leaves the product (reverses enrolment half of ADR-0035) | agent default — pending operator ratification | 2026-12-06 |
| [0061](0061-vallum-reach-zero-trust-discovery.md) | Vallum Reach — zero-trust peer discovery, pairing, and seamless connection | agent default — pending operator ratification | 2026-12-07 |
| [0062](0062-reach-pairing-authentication-cpace.md) | Reach pairing authentication — CPace, phrase-as-password, mandatory confirmation spark | direction ratified; implementation detail pending review | 2026-12-08 |
| [0063](0063-v0-4-0-pin-forward-reach-and-endpoint-validation.md) | vallum-protocol v0.4.0 pin-forward — direct-only Reach and the endpoint-validation boundary | agent default — pending operator ratification | 2026-12-10 |
| [0064](0064-tunnel-migration-validation-composition.md) | Tunnel migration-validation composition — reach-paired roaming in two phases | agent default — pending operator ratification | 2026-12-10 |
