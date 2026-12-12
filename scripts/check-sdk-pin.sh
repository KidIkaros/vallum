#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The crypto dependency must appear exactly once in the lockfile, and it must
# be the pinned git tag.
#
# Why this needs its own check. `deny.toml` sets `multiple-versions = "warn"`
# (the workspace legitimately carries duplicates - zstd, ring, and others), so
# cargo-deny cannot fail on a duplicate of one specific crate. That leaves the
# one dependency where a duplicate would be genuinely dangerous - the SDK
# itself - unenforced, and unenforced is where the one-way door sits:
#
#   * The SDK is pinned to an exact git tag, never a registry version. Moving
#     a tree between pins is a SOURCE swap, not a version bump. (Written when
#     the registry carried only 0.7.2; the pin has since moved through many
#     tags - v0.19.0 at the v1.16 protocol bump - and the argument has only
#     gotten stronger.)
#   * Vallum cannot move backwards at all: the adapter uses APIs the older
#     copies lack, so a silent downgrade would not compile - but a second,
#     NEWER copy coexistence compiles fine, and cargo-deny would only warn.
#
# One entry means one SDK in the binary. It is three lines of arithmetic over
# the lockfile, and it is the difference between "the pinning policy" and the
# pinning policy being enforced.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LOCK="$ROOT/Cargo.lock"

[ -f "$LOCK" ] || { echo "no Cargo.lock at $LOCK" >&2; exit 1; }

count=$(grep -c '^name = "origin-crypto-sdk"$' "$LOCK" || true)
if [ "$count" != "1" ]; then
    echo "the lockfile names origin-crypto-sdk $count times; it must name it once." >&2
    echo "Two copies would mean two SDKs in one binary, from two different sources," >&2
    echo "and the supply-chain gate only warns about that." >&2
    echo "" >&2
    grep -A2 '^name = "origin-crypto-sdk"$' "$LOCK" >&2
    exit 1
fi

# And it must be the pinned tag, not a registry version.
source_line=$(grep -A2 '^name = "origin-crypto-sdk"$' "$LOCK" | grep '^source = ' || true)
case "$source_line" in
    *OriginSDK*) ;;
    *)
        echo "origin-crypto-sdk does not come from the pinned git source:" >&2
        echo "  ${source_line:-<no source line>}" >&2
        echo "The pin exists so the binary's only crypto comes from one reviewed source." >&2
        exit 1
        ;;
esac

echo "ok    one origin-crypto-sdk, from the pinned source: ${source_line#source = }"
