# Agent notes

## Agent skills

### Issue tracker

Issues and specs are tracked as GitHub issues on this repository (`gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` at the repo root is the glossary; `docs/adr/` holds decisions. See `docs/agents/domain.md`.

### ADR authority

An ADR names the operator as decider only when the operator made the decision
in-session. Agent-proposed decisions that ship unreviewed record
`Status: agent default — pending operator ratification`, with the agent as
decider. Recording shared authorship that did not happen is a record
integrity bug, not a style choice (see the ADR-0039 correction).

## Gates

`scripts/verify.sh` is the gate of record ("green" = its PASS). `scripts/verify-remote.sh <host>` is the two-host release gate; its stamp is commit-bound. Desk tests: `python3 -m unittest service/test_vallum_desk.py -v` (no daemon needed — the `Desk` tests against a fake `Daemon` port).

### wingman-vps is sanctioned infrastructure

`wingman-vps` (ssh config alias, passwordless key auth, passwordless sudo) is
the standing test fixture and is yours to use without asking: the release
pipeline's acceptance gates (`scripts/accept-*.sh`) expect its standing
server deployment at `/etc/vallum/vallum0.toml`, and `verify-remote.sh` runs
scratch deployments there. If the deployment is missing or broken, rebuild it
with the release binaries and `vallum server init --address 10.7.0.1/24
--enroll` — that is maintenance of the fixture, not a decision to escalate.
(Operator, 2026-12-13: "there's no excuse".)

Gates that enrol peers on the *live* deployment (`accept-many`,
`accept-full-tunnel`, `accept-isolation`, `accept-tenancy` — anything using
`wingman-vps` with `/etc/vallum/vallum0.toml`) must run **serially**, never
in parallel with each other: they share one peer table, and a concurrent
gate's enrolment lands inside another gate's measurement window (v1.16.0
release: accept-full-tunnel's client was the 11th peer that failed
accept-many's exact-count assertion). Gates with their own scratch server
(accept-connect-link, verify-remote) parallelize safely.


## Lockfiles

Never regenerate `Cargo.lock` from scratch — a from-scratch resolution lets every semver-compatible transitive dependency float forward, and the workspace's `-D warnings` clippy gate means unrelated drift (a deprecation surfacing in a newer rustls, say) breaks the build for reasons unrelated to the change at hand. For a dependency pin bump, edit the manifest and let cargo update the lock minimally; reach for `cargo update -p <crate>` when resolution needs a nudge. The same rule covers `fuzz/Cargo.lock`, which is a separate workspace with its own lock. After any post-gate mutation of the lock or the manifest, re-run at least the clippy leg before pushing — the gate's PASS describes the tree it ran against, not the tree you mutated it into.

## Metrics audit

`scripts/metrics.sh` runs the periodic quality audit — duplication (unclebob/dryer) and complexity×coverage CRAP scores (unclebob/crapper) — writing artifacts to `crates/vallum/.metrics/` (gitignored, regenerated per run). This is a deliberate-review instrument, **not a CI gate**: gating a legacy-shape codebase on these numbers trains red-blindness. `--quick` reuses existing coverage for a fast re-read; the full run re-instruments the suite under cargo-llvm-cov (10–20 min).

Reading the CRAP table honestly: llvm-cov sees only what the instrumented `cargo test` suite executes in-process. Coverage that arrives through other harnesses is invisible to it — the fuzz targets exercise `uapi::parse` adversarially, and the namespace e2e exercises the QUIC transport (`tls_quic`) end-to-end; both can read as 0%-covered in the table while being genuinely exercised. Triage the numbers as a starting point, then check what harness actually covers the function before concluding risk.

Mutation testing (unclebob/mutator) is a targeted exercise, not part of the sweep — it costs one `cargo test` per mutation site. Point it at one high-value file when a test-suite-strength question is live: `cd crates/vallum && ~/.cache/vallum-bob-tools/mutator/mutator src/reach/migration.rs`.

## Target-dir hygiene

`target/` accumulates ~5 GB/day at this project's iteration rate: cargo keys build artifacts by configuration hash and never garbage-collects, so every toolchain/feature/instrumentation permutation leaves a generation of freshly-linked test binaries behind. When disk tightens — or weekly, whichever comes first — run `scripts/clean-target.sh`: it cleans only the workspace's own packages, keeping the third-party dependency cache (the gtk/tauri chain) hot. Never `cargo clean` outright unless a full dependency rebuild is acceptable. Agents should run `scripts/clean-target.sh --report` before disk-heavy work (mutation testing, coverage runs) and clean proactively when free space drops below ~10 GB.
