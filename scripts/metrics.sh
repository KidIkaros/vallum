#!/bin/sh
# Periodic quality audit: duplication (dryer) + complexity×coverage CRAP
# scores (crapper), from unclebob's tools. This is NOT a CI gate — gating a
# legacy-shape codebase on these numbers trains red-blindness. The artifacts
# land in crates/vallum/.metrics/ (gitignored) and are reviewed deliberately.
#
# Usage:
#   scripts/metrics.sh           full audit — crapper re-runs the suite under
#                                cargo llvm-cov (10–20 min), then dryer
#   scripts/metrics.sh --quick   complexity only, reuse existing coverage
#                                if a previous full run left it behind
#
# Mutation testing is deliberately not part of this audit: it costs one
# `cargo test` per mutation site and is a targeted exercise, not a sweep.
#
# KNOWN LIMITATION (2026-12-13): cargo-llvm-cov's lcov output under-reports
# coverage for this project — verifiably so. The feature-gated tui module's
# lines read zero hits in the report even though 104 unit tests exercise
# them in the same instrumented binary: merging the very profraws the run
# collects by hand (llvm-profdata merge + llvm-cov export) shows input.rs
# at 323 hit lines where the tool's own export shows 0. control.rs and
# uapi.rs in the same report do record hits, so the loss is file-selective,
# not a total pipeline failure; the mechanism is upstream's, unreproduced
# in a minimal crate so far. Consequence: treat the coverage leg of CRAP
# here as a floor, not a measurement — the complexity leg is exact.
# NOTE: mutator currently cannot overlay a workspace-member crate at all
# (upstream: https://github.com/unclebob/mutator/issues/58) — the worker
# copy breaks cargo's workspace discovery and `workspace = true` inheritance.
# Each worker additionally needs a private full build of the package's test
# tree (~2–3 GB of disk). Once the upstream design supports workspace roots,
# the intended shape is:
#   "$BOB_TOOLS_DIR/mutator/mutator" crates/vallum/src/<file> --root . --max-workers 2
#
# Tool provenance: clones of unclebob/{dryer,crapper,mutator}, pinned to the
# fix-language-pack-pin commits of the KidIkaros forks. Upstream masters are
# currently broken for fresh installs (tree-sitter-language-pack 2.x removed
# the API the tools were written against); the pin branches are upstream
# master + exactly that one dependency pin. When unclebob merges
# dryer#38 / crapper#59 / mutator#57, repin to upstream master here.

set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
CRATE="$REPO_ROOT/crates/vallum"
BOB_TOOLS_DIR="${BOB_TOOLS_DIR:-$HOME/.cache/vallum-bob-tools}"

DRYER_COMMIT=8376836fc534d91ea56c638c55eea465a3fea171
CRAPPER_COMMIT=099e60e5f8c1efa2d6482e54d65d67a633b9a6ac
MUTATOR_COMMIT=77c4de5aeabe5d343d83a1aed05d7053d6d75dff

quick=0
[ "${1:-}" = "--quick" ] && quick=1

fetch_tool() {
  name=$1 commit=$2
  dest="$BOB_TOOLS_DIR/$name"
  if [ ! -d "$dest/.git" ]; then
    mkdir -p "$BOB_TOOLS_DIR"
    # mutator locates crapper as a sibling checkout (../crapper) — keep the flat layout
    git clone --quiet "https://github.com/KidIkaros/$name.git" "$dest"
  fi
  current=$(git -C "$dest" rev-parse HEAD)
  if [ "$current" != "$commit" ]; then
    git -C "$dest" fetch --quiet origin "$commit"
    git -C "$dest" checkout --quiet "$commit"
  fi
}

echo "== metrics: fetching tools into $BOB_TOOLS_DIR"
fetch_tool dryer "$DRYER_COMMIT"
fetch_tool crapper "$CRAPPER_COMMIT"
fetch_tool mutator "$MUTATOR_COMMIT"

if [ "$quick" -eq 0 ] && ! cargo llvm-cov --version >/dev/null 2>&1; then
  echo "error: cargo-llvm-cov is required for the coverage-backed CRAP run." >&2
  echo "  cargo install cargo-llvm-cov   (or rerun with --quick for complexity only)" >&2
  exit 1
fi

cd "$CRATE"

if [ "$quick" -eq 1 ]; then
  if [ -d target/coverage ]; then
    echo "== metrics: crapper (reusing existing coverage from a prior full run)"
    "$BOB_TOOLS_DIR/crapper/crapper" src --use-existing-coverage
  else
    echo "== metrics: crapper (complexity only — no prior coverage found)"
    "$BOB_TOOLS_DIR/crapper/crapper" src --no-coverage
  fi
else
  echo "== metrics: crapper (coverage-backed — reruns the suite under llvm-cov)"
  "$BOB_TOOLS_DIR/crapper/crapper" src
fi

echo "== metrics: dryer (structural duplication)"
"$BOB_TOOLS_DIR/dryer/dryer" src

echo "== metrics: artifacts in $CRATE/.metrics/ — review deliberately, do not gate"
