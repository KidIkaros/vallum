# ADR-0066: The rustls provider migrates to aws-lc-rs wholesale

**Date**: 2026-12-13
**Status**: agent default — pending operator ratification
**Deciders**: Devin (agent), under the standing delegation of 2026-12-13; operator ratification pending

## Context

rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider()` because
ring does not support post-quantum algorithms (#74). The lockfile pins
0.23.46, before the deprecation fires, so nothing is broken today — but the
next semver-compatible dependabot bump turns CI red, and the deprecation is
upstream's unambiguous signal of direction. Three call sites pinned ring:
the QUIC/TLS carriers in `tls_quic.rs` (transport camouflage, ephemeral
self-signed certs) and the desk client in `commands/account.rs` (real TLS
against the system trust store, protecting bearer tokens and enrolment
material).

The forces at play:

- ring is not being removed — upstream preserves it as a supported provider —
  so "stay and allow the deprecation" is a real option, not a dead end.
- The QUIC carrier's TLS is camouflage: confidentiality of the payload is
  already provided by the tunnel's own post-quantum hybrid handshake inside,
  so a harvest-now-decrypt-later adversary who one day breaks the classical
  outer key exchange meets PQ-protected ciphertext. Post-quantum key
  exchange at that layer adds no confidentiality the inner layer lacks.
- The desk TLS is different: it is the confidentiality layer of record for
  bearer tokens and enrolment material crossing to the desk, and some of
  what it carries has long-term sensitivity. There, post-quantum key
  exchange has genuine value.
- aws-lc-rs is the heaviest build dependency in the rustls ecosystem, and
  the release pipeline cross-compiles aarch64 — the migration's real cost
  was always the build system, not the code.

## Decision

**Migrate all three providers to aws-lc-rs.** ring leaves the dependency
tree entirely: rustls, quinn-proto and rcgen all move to their
`aws_lc_rs`/`rustls-aws-lc-rs` feature sets in one sweep rather than a
mixed provider composition, which would carry both build costs for a
distinction the threat model does not need.

## Why not the alternatives

- **Stay on ring with documented allows**: cheaper today, but the migration
  is when-not-if — upstream's ecosystem investment is entirely on aws-lc-rs,
  and each dependabot cycle would re-litigate the question. The build-cost
  premise turned out false anyway (below).
- **Mixed composition (ring for the carrier, aws-lc-rs for the desk)**:
  the threat model supports it — the carrier needs no PQ — but it pays the
  aws-lc-rs build cost regardless and adds a permanent which-provider-where
  subtlety. Uniformity is cheaper than precision here.

## Consequences

### Positive
- The deprecation treadmill ends: no `#[allow(deprecated)]` time bombs, no
  surprise red CI on the next rustls bump.
- The desk's TLS layer — the one place transport confidentiality is the
  layer of record — negotiates `X25519MLKEM768` hybrid key exchange by
  default. Enrolment material gains harvest-now-decrypt-later resistance
  at the transport layer too.
- The product's post-quantum positioning stops making an exception of its
  own TLS stack.

### Negative / cost
- Build times grow (aws-lc-sys is a large C build). Measured: the aarch64
  cross-build completed in 2m20s on the release host — the feared
  cross-compile breakage did not materialize, because cargo-zigbuild's cc
  shim handles the aws-lc-sys cc-rs build exactly as it already handled
  zstd-sys.
- `Cargo.lock` movement, audited line by line: aws-lc-rs 1.19.0 and
  aws-lc-sys 0.47.0 enter with their build chain (cmake, fs_extra, and the
  `untrusted` input wrapper — used by aws-lc-rs itself, not a ring remnant);
  rustls floats 0.23.46 to 0.23.49 deliberately, as the migration's proof:
  the version whose deprecations broke CI now compiles with zero warnings
  under clippy. ring's lockfile *entry* survives but is dead weight on every
  shipping target — `cargo tree -i ring` prints nothing for
  x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu. The entry exists
  only because quinn-proto carries a target-specific ring dependency for
  `wasm32-unknown-unknown` (where aws-lc-rs cannot build) — upstream's own
  portability shim, in a target vallum never compiles.

### Verification before commit
- Native lib tests pass, including the TLS/QUIC carrier tests.
- The aarch64 cross-build produces a working ARM artifact with aws-lc-sys
  compiled into it.
- `accept-carriers` re-runs green against the migrated build — the carriers
  exercised end-to-end, QUIC included.
