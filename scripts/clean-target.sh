#!/bin/sh
# Reclaim the target/ accumulation fire without killing the dependency cache.
#
# cargo keys build artifacts by configuration hash and never garbage-collects:
# every toolchain/feature/instrumentation permutation spawns a fresh generation
# of freshly-linked test binaries (~170 MB each for this crate), and at this
# project's iteration rate that is ~5 GB/day. `cargo clean` outright would also
# evict the third-party dependency cache (the gtk/tauri chain — hours to
# rebuild), so this cleans only the workspace's own packages: the fire is in
# our crates, the deps are stable across iterations.
#
# Cost of a run: the next build recompiles the workspace crates (minutes).
# Nothing here is ever data — worst case is compile time.
#
# Usage:
#   scripts/clean-target.sh           report sizes, then clean workspace packages
#   scripts/clean-target.sh --report  report only, clean nothing

set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT"

PACKAGES="vallum vallum-console vallum-config vallum-quick vallum-gui"

report() {
  echo "disk free: $(df -h / | tail -1 | awk '{print $4}')"
  du -sh target 2>/dev/null | awk '{print "target total: " $1}'
  du -sh target/debug/build 2>/dev/null | awk '{print "  of which build generations: " $1}'
}

if [ "${1:-}" = "--report" ]; then
  report
  exit 0
fi

echo "== before"
report
# shellcheck disable=SC2086
set --
for pkg in $PACKAGES; do
  set -- "$@" -p "$pkg"
done
# shellcheck disable=SC2086
cargo clean "$@" 2>&1 | tail -1
echo "== after"
report
echo "note: fuzz/target is a separate workspace — cargo clean --manifest-path fuzz/Cargo.toml if it grows"
