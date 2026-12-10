#!/usr/bin/env bash
#
# The gate of record. `.github/workflows/ci.yml` runs the same checks on every
# push, but this script is what "green" means: it carries the checks that need
# this machine (the standalone-clone build, the release-signature round trip),
# and `scripts/release.sh` re-runs it with E2E=1 before a tag is published.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

# The desktop console links the system WebView, so `--workspace` needs its
# development files. Say that here rather than let it surface as a `-sys` build
# failure halfway through clippy.
if ! pkg-config --exists webkit2gtk-4.1 gtk+-3.0 libsoup-3.0; then
    echo "vallum-gui needs the WebKitGTK development files:" >&2
    echo "  sudo apt install -y --no-install-recommends \\" >&2
    echo "    libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev \\" >&2
    echo "    libjavascriptcoregtk-4.1-dev libxdo-dev librsvg2-dev \\" >&2
    echo "    libayatana-appindicator3-dev patchelf" >&2
    exit 1
fi

echo "== fmt"
cargo fmt --all -- --check
echo "== clippy (all features)"
cargo clippy --workspace --all-targets --all-features -- -D warnings
echo "== tests"
cargo test --workspace
echo "== lean daemon tests"
cargo test -p vallum --no-default-features
echo "== desk service tests (account/device, URI handler, join dispatcher)"
# The desk is a core alpha component; its Python suite runs against a fake
# Daemon port (no daemon needed). The join-dispatcher shell test pins the
# sudo-safe stdin channels (#32): ticket/token/desk-origin on lines 1/2/3.
python3 -m unittest discover -s service -p 'test_*.py'
sh service/test_vallum_ops_join.sh
sh service/test_vallum_ops_reach.sh
echo "== shell syntax"
bash -n scripts/install.sh scripts/release.sh scripts/e2e-netns.sh scripts/seccomp-trace.sh scripts/seccomp-enforce.sh scripts/seccomp-log.sh scripts/verify-remote.sh scripts/check-zstd-ignores.sh scripts/check-state-coverage.sh scripts/accept-desk-restore.sh scripts/accept-deployment-backup.sh scripts/accept-isolation.sh scripts/accept-agent-enrol.sh scripts/accept-tenancy.sh scripts/accept-carriers.sh scripts/backup-deployment.sh scripts/check-trust-anchor.sh scripts/check-doc-addresses.sh service/test_vallum_ops_join.sh service/test_vallum_ops_reach.sh
echo "== zstd ignore guard"
scripts/check-zstd-ignores.sh
echo "== durable state coverage"
# A new state store that the backup document does not name is a silent data
# loss on restore, and 1.8.0's desk was exactly that. The check is a grep
# against the document, so it costs nothing and fires on the next component
# that keeps state rather than on the incident.
scripts/check-state-coverage.sh
echo "== documents do not describe the test harness as production"
# A published verdict recorded the two-host test's addresses as the live
# deployment's, and two later readers built wrong stories on top of it before
# anyone checked the host. The check is mechanical because the mistake is: a doc
# talking about production, using an address the harness owns.
scripts/check-doc-addresses.sh
echo "== desk database copy/restore"
# The account database is the only state in the product that cannot be
# rebuilt, so the copy-and-restore path is a gate rather than a paragraph in
# the operator docs. Stdlib only: no daemon, no root, no network.
scripts/accept-desk-restore.sh
echo "== deployment copy/restore"
# verify-remote's --clean-remote deletes a live deployment and now refuses
# unless this backup path works, so the path is a gate rather than a promise.
scripts/accept-deployment-backup.sh
echo "== trust anchor (one key set in three places)"
# install.sh pins the release key independently of packaging/, so a rotation
# that updates one and not the other makes every fresh install refuse the next
# release. This is the only check that reads all three.
scripts/check-trust-anchor.sh
echo "== supply chain"
cargo deny check
echo "== standalone source build"
# A release tarball and a bare `git clone` must build without a sibling
# OriginSDK checkout: the SDK is a git dependency, and this clones the
# committed state, which is exactly what a contributor receives. Only
# `cargo metadata` runs — the dep graph is what used to need the sibling.
clone_dir=$(mktemp -d)
git clone --quiet "file://$root" "$clone_dir/vallum"
( cd "$clone_dir/vallum" && cargo metadata --format-version 1 >/dev/null )
rm -rf "$clone_dir"
echo "== TUI snapshot"
cargo build -p vallum
cargo run -q -p vallum -- tui --snapshot --width 120 --height 30 > /tmp/vallum-tui.txt
grep -q Vallum /tmp/vallum-tui.txt
if [ "${E2E:-0}" = "1" ]; then
    # Both binaries, not just the daemon: the full-tunnel phase installs the
    # product's own route plan with `vallum-quick`, and `scripts/e2e-netns.sh`
    # refuses to start without it. Neither the TUI step above (`cargo build -p
    # vallum`) nor `cargo test` leaves a plain `target/debug/vallum-quick`, so
    # this gate failed on every clean checkout — which is what `release.sh`
    # runs before it builds anything.
    echo "== e2e (netns): both binaries"
    cargo build -p vallum -p vallum-quick
    echo "== e2e (netns)"
    bash scripts/e2e-netns.sh
    echo "== client isolation (netns, ADR-0047 service tenancy)"
    bash scripts/accept-isolation.sh
    echo "== headless agent enrolment (netns, ADR-0047 account/device)"
    bash scripts/accept-agent-enrol.sh
    echo "== account tenancy (netns, ADR-0056 per-account slices)"
    bash scripts/accept-tenancy.sh
    echo "== carriers ss/tls/quic (netns, ADR-0057 overhead + ceiling)"
    bash scripts/accept-carriers.sh
    echo "== syscall allow-list (ADR-0028)"
    bash scripts/seccomp-trace.sh
fi
echo "== release signature round trip"
# install.sh's trust decision, exercised offline: sign a fake SHA256SUMS with
# a throwaway key, verify it, and prove a tampered checksum file is rejected.
sig_dir=$(mktemp -d)
ssh-keygen -t ed25519 -f "$sig_dir/key" -N '' -C vallum-release -q
echo "vallum-release $(cut -d' ' -f1-2 "$sig_dir/key.pub")" > "$sig_dir/allowed_signers"
printf 'abc123  vallum-v0.0.0-x86_64-linux.tar.gz\n' > "$sig_dir/SHA256SUMS"
ssh-keygen -Y sign -f "$sig_dir/key" -n file "$sig_dir/SHA256SUMS" 2>/dev/null
ssh-keygen -Y verify -f "$sig_dir/allowed_signers" -n file \
    -s "$sig_dir/SHA256SUMS.sig" -I vallum-release < "$sig_dir/SHA256SUMS" >/dev/null
printf 'tamper  vallum-v0.0.0-x86_64-linux.tar.gz\n' > "$sig_dir/SHA256SUMS"
if ssh-keygen -Y verify -f "$sig_dir/allowed_signers" -n file \
    -s "$sig_dir/SHA256SUMS.sig" -I vallum-release < "$sig_dir/SHA256SUMS" >/dev/null 2>&1; then
    echo "a tampered SHA256SUMS verified — the signature gate is broken" >&2
    exit 1
fi
rm -rf "$sig_dir"

echo "== GUI version tracks the workspace (#33)"
# The desktop bundle name is built from the workspace version, but tauri.conf.json
# carries its own; a stale one produced a bundle the stager could not find (1.9.0).
ws_version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
gui_version=$(sed -n 's/.*"version": "\([^"]*\)".*/\1/p' crates/vallum-gui/tauri.conf.json | head -1)
if [ "$ws_version" != "$gui_version" ]; then
    echo "   fail  tauri.conf.json version $gui_version != workspace $ws_version (package-desktop.sh syncs it; bump together)" >&2
    exit 1
fi
echo "   ok    GUI version $gui_version matches the workspace"

echo "== release parity (HEAD vs the latest tag)"
# A verdict on main is not a verdict on what a stranger downloads. Warn when the
# tree is ahead of the latest release tag, so "verified" cannot quietly stand in
# for an artifact that was never cut (premortem 2026-11-19, mode 2). A warning,
# not a refusal: development legitimately runs ahead of the last release.
latest_tag=$(git describe --tags --abbrev=0 2>/dev/null || echo "")
if [ -n "$latest_tag" ]; then
    ahead=$(git rev-list --count "$latest_tag..HEAD" 2>/dev/null || echo 0)
    if [ "$ahead" -gt 0 ]; then
        echo "   warn  HEAD is $ahead commit(s) ahead of $latest_tag — a stranger installing --from-release gets $latest_tag, not this tree; cut a release before the cohort installs"
    else
        echo "   ok    HEAD is at $latest_tag"
    fi
else
    echo "   warn  no release tag found"
fi
echo "PASS"
