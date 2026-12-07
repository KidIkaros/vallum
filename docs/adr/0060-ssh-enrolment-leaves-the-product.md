# ADR-0060: SSH enrolment leaves the product

**Date:** 2026-12-06
**Status:** agent default — pending operator ratification
**Relates to:** ADR-0035 (partially supersedes the enrolment half; the mesh half stands), `docs/security-round3-resolution.md` (R3)

## Context

`vallum setup --remote` (and its console/dispatcher wrappers `vallum-ops setup-remote`, console `invite_remote` / `close_enrollment` over SSH, and TUI/GUI SSH modes) shell-invoked `ssh` from the client to execute `sudo vallum peer enroll` on a server and accept the server's rendered config text.

As documented in Round 3 review (`docs/security-redteam-round3.md`, finding R3-3, and `docs/security-round3-resolution.md`, §R3), keeping SSH enrolment inside the product:

1. Crosses trust boundaries in both directions over remote shells and root-level `sudo`, expanding the attack surface inside privileged dispatchers (`vallum-ops`) and UI forms (`vallum-console`, `vallum-gui`, TUI).
2. Preserved an implicit assumption that an unprivileged or partially trusted device operator holds interactive or passwordless root SSH access on the VPN server — even though the product already provides zero-custody token enrolment (`vallum peer invite` + `vallum join`) and file/config primitives.

## Decision

**Remove SSH enrolment from the product while keeping the underlying CLI primitives intact.**

Specifically:

1. **CLI (`vallum setup --remote` / `--remote-config`):**
   - Removed from `SetupArgs` and shell completions completely; CLI entry intercepts `--remote` and `--remote-config` under `setup` and returns a clear signpost error naming `ADR-0060`, `vallum peer invite` + `vallum join`, and the standalone primitives.
   - `as_remote`, `ssh_failure`, and `shell_quote` are removed from `crates/vallum/src/commands/setup.rs`; `guidance_text()` and interactive setup no longer offer SSH enrolment.
2. **Privileged dispatcher (`packaging/vallum-ops`):**
   - Removed the `setup-remote` verb outright and re-signed `packaging/vallum-ops.sig`.
3. **Consoles (`crates/vallum`, `crates/vallum-console`, `crates/vallum-gui`):**
   - Removed SSH enrolment modes, `validate_ssh_target`, `invite_remote`, `invite_via_ssh`, and remote-SSH `close_enrollment` paths from TUI, console HTTP/IPC backend, and React dialogs.
4. **What remains intact:**
   - All composable primitives stay: `vallum keygen`, `vallum pubkey`, `vallum peer add --public-key-file`, and `vallum setup --client-config`. An operator who administers both machines in a single trust domain can still script their own SSH composition outside the product's blessed flows.
   - **ADR-0035's mesh half stands:** operator-to-operator signed peer set distribution over SSH (`ssh-keygen -Y verify` + `allowed_signers`) is unaffected; only the enrolment half of ADR-0035 (§Decision item 3) is superseded.

## Replacement paths

- **One-time invite tickets:** `vallum peer invite <name>` on the server, `sudo vallum join <ticket>` (or GUI/TUI ticket paste / QR scan) on the client.
- **Account-linked desk enrolment:** `vallum://join` deep links or desk `/api/devices` pinned tickets.
- **Offline / operator-managed files:** `.vallum-bundle` (`import-bundle`) or `vallum peer add --client-config-out` + `vallum setup --client-config`.
