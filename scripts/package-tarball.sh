#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Assemble the release tarball's contents.
#
# One list, used by the release and by the gate that checks it, so the two
# cannot drift. The release used to carry its own copy list, and a copy line
# edited in the wrong place shipped a tarball without the enrolment unit;
# nobody noticed until it was installed on a host.
#
# Usage: scripts/package-tarball.sh <staging-directory>
#
# Prints the member names it copied, one per line, so a caller can assert
# that the archive contains exactly what was staged.
set -euo pipefail

STAGE=${1:?usage: package-tarball.sh <staging-directory>}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

BINDIR=${BINDIR:-target/release}

# The canonical list. Everything the product needs to be installed and to run:
# the binaries, the man pages, the completions, EVERY unit (the guard, the
# cleanup floor and the dead-man included - a fail-closed guard without them
# is a machine that can lose its internet and need a human to fix it), the
# tmpfiles rule, and the executables those units run.
#
# The executables are the part that was missing: `vallum@.service` runs
# `ExecStartPre=+/usr/local/sbin/vallum-heal-runtime-dir`, and ExecStartPre
# failure is fatal, so a tarball without it cannot start a tunnel at all.
UNITS=(
    vallum@.service
    vallum-guard@.service
    vallum-quick@.service
    vallum-quick-watch@.service
    vallum-enroll@.service
    vallum-names@.service
    vallum-mesh@.service
    vallum-mesh-agent@.service
    vallum-cleanup.service
    vallum-desk@.service
    vallum-desk-backup.service
    vallum-desk-backup.timer
    vallum-metrics.service
    vallum-metrics.timer
    vallum-deadman@.service
    vallum-deadman@.timer
)

EXECUTABLES=(
    vallum-panic
    vallum-guard-deadman
    vallum-cleanup
    vallum-heal-runtime-dir
    vallum-ops
)

DOCS=(
    vallum.8
    vallum-quick.8
    vallum.toml.5
    vallum.bash
    vallum.zsh
    vallum.fish
    vallum-alerts.yml
    vallum-tmpfiles.conf
)

mkdir -p "$STAGE"

copied=()
copy_one() {
    local src=$1
    [ -f "$src" ] || { echo "package-tarball: missing $src" >&2; exit 1; }
    cp "$src" "$STAGE/"
    copied+=("$(basename "$src")")
}

copy_one "$BINDIR/vallum"
copy_one "$BINDIR/vallum-quick"
copy_one "$BINDIR/vallum-desk-ops"
copy_one LICENSE
copy_one README.md
for f in "${UNITS[@]}" "${DOCS[@]}" "${EXECUTABLES[@]}"; do
    copy_one "packaging/$f"
done
# The enrolment desk lives beside its tests and docs in service/, not in
# packaging/. It ships flat like every other executable, because install.sh
# reads a release tarball from one directory.
copy_one "service/vallum-desk"
copy_one "service/vallum-desk-admin"
copy_one "service/vallum-desk-backup"
copy_one "service/vallum-uri"
copy_one "packaging/vallum-uri.desktop"
# The click surface: the cockpit binary with its UI embedded by the tauri
# build, the .desktop that owns the vallum:// scheme when it is installed,
# and the icon the entry references. Headless hosts simply never launch it —
# the webkit link only matters at exec. The aarch64 leg can't cross-build
# the GUI (webkit2gtk needs a real sysroot, zigbuild has none), so that
# tarball ships headless — install.sh already guards on the binary.
# The WebKit-free console transport ships whenever it built — unlike the
# cockpit it has no webview sysroot problem, but the aarch64 leg does not
# cross-build it yet either, so it guards on presence the same way.
if [ -f "$BINDIR/vallum-console" ]; then
    copy_one "$BINDIR/vallum-console"
fi
if [ -f "$BINDIR/vallum-gui" ]; then
    copy_one "$BINDIR/vallum-gui"
    copy_one "packaging/vallum-gui.desktop"
    # The .desktop names `Icon=vallum-gui` — the icon file must land under
    # that name, so it stages renamed rather than via copy_one.
    [ -f "crates/vallum-gui/icons/128x128.png" ] \
        || { echo "package-tarball: missing crates/vallum-gui/icons/128x128.png" >&2; exit 1; }
    cp "crates/vallum-gui/icons/128x128.png" "$STAGE/vallum-gui.png"
    copied+=("vallum-gui.png")
fi
# vallum-ops without its sudoers template is a dispatcher nobody can invoke
# passwordless — the Connect flow's whole point — and without the deploy
# scripts `full-tunnel` execs nothing. They ship flat like the dispatcher
# itself so install.sh reads one directory.
copy_one "packaging/vallum-ops-sudoers"
copy_one "packaging/vallum-desk-ops-sudoers"
copy_one "scripts/trial.sh"
copy_one "scripts/go-full-tunnel.sh"

# The completions are generated from the release binary and are gitignored, so
# they are build artifacts: an empty one ships a shell that completes nothing.
for shell in bash zsh fish; do
    [ -s "packaging/vallum.$shell" ] || {
        echo "package-tarball: packaging/vallum.$shell is empty or missing;" \
             "gen-completions.sh produced nothing" >&2
        exit 1
    }
done

printf '%s\n' "${copied[@]}"
