#!/usr/bin/env bash
#
# Install Vallum, then prepare this host as a tunnel server.
#
#   scripts/install.sh                     # install, then `vallum server init`
#   scripts/install.sh --install-only      # binaries, units, man pages only
#   scripts/install.sh --from-release      # download the latest release first
#   scripts/install.sh --from-release v0.1.4
#   scripts/install.sh --local             # install target/release, no download
#   scripts/install.sh --add-client NAME   # enrol a client (writes a bundle)
#   scripts/install.sh --remove-client NAME
#   scripts/install.sh --uninstall           # keeps /etc/vallum (configs+keys)
#   scripts/install.sh --uninstall --purge   # removes /etc/vallum too
#   scripts/install.sh --root DIR           # stage into DIR; touch nothing
#   scripts/install.sh --from-release --no-verify-signature   # skip sig check
#   scripts/install.sh --from-release --require-signature     # fail if unsigned
#   scripts/install.sh --from-release --package deb|rpm       # verified dpkg/rpm install
#   scripts/install.sh --from-release --allow-downgrade       # permit an older release
#
# A release older than the installed version is refused: a signature proves
# who built a release, never when. `--allow-downgrade` is the deliberate
# rollback switch.
#
# `--package` routes the package through the same signature check as the
# tarball: `dpkg -i`/`rpm -i` verify nothing themselves, so install.sh
# verifies SHA256SUMS.sig and the package's checksum *before* handing the
# file to the package manager. Bare `--package` auto-detects deb vs rpm.
#
# Release downloads are verified before use: the release signs SHA256SUMS with
# an SSH key (`ssh-keygen -Y`); install.sh downloads SHA256SUMS.sig and
# verifies it against the release public key embedded below (the same key as
# packaging/vallum-release.pub — this script is the trust anchor, the
# checksum file then authenticates the tarball). Releases before v1.6.1 have
# no signature and install with a warning unless --require-signature is passed.
#
# Everything after `--` is passed to `vallum server init`, so the full set of
# setup flags (`--endpoint`, `--address`, `--no-nat`, `--dry-run`, ...) works
# here without being repeated in this script.
#
# `--from-release` tries the public download URL first, which needs nothing but
# curl. Installing from a private fork falls back to `gh` (run as the invoking
# user, not root) or to `GH_TOKEN`/`GITHUB_TOKEN`.
set -euo pipefail

# Refuse to run from a pipe. Two reasons, both found by trying it:
#
#   - `curl -fsSL <url> | sudo bash -s -- ...` masks curl's failure. A 404
#     (a private repository, a moved file) delivers an EMPTY script, and
#     `bash -s` on empty input exits 0 - so the install reports SUCCESS while
#     installing nothing at all. The stranger sees a green install and no
#     binary.
#   - piped, this script has no file to read itself from ($0 is `bash`), so
#     `--help` would print bash's source instead of this usage.
#
# Download it, read it, then run it.
if [ -z "${BASH_SOURCE[0]:-}" ]; then
    echo "install.sh: refusing to run from a pipe." >&2
    echo "  A failed download piped into bash exits 0 and installs nothing." >&2
    echo "  Download it first:" >&2
    echo "    curl -fsSL -o /tmp/vallum-install.sh https://github.com/KidIkaros/vallum/releases/latest/download/install.sh" >&2
    echo "    sudo bash /tmp/vallum-install.sh --install-only" >&2
    exit 1
fi

REPO="KidIkaros/vallum"
ROOT=""
dest() { printf '%s%s' "$ROOT" "$1"; }

BIN_DIR="/usr/bin"
CONFIG_DIR="/etc/vallum"
RUNTIME_DIR="/run/vallum"
UNIT_DIR="/etc/systemd/system"
TMPFILES_DIR="/etc/tmpfiles.d"
SYSCTL_FILE="/etc/sysctl.d/90-vallum.conf"

MODE="local"
VERSION=""
UNINSTALL=0
UNINSTALL_ARGS=()
INSTALL_ONLY=0
DRY=0
NO_VERIFY_SIG=0
REQUIRE_SIG=0
ALLOW_DOWNGRADE=0
ADD_CLIENT=""
REMOVE_CLIENT=""
PACKAGE=""
ENDPOINT=""
PASSTHRU=()

say() { printf '\n== %s\n' "$*"; }
run() {
    if [ "$DRY" -eq 1 ]; then
        printf '   would run: %s\n' "$*"
    else
        "$@"
    fi
}
need_root() {
    # A staged install writes into a directory and touches nothing else, so it
    # does not need root - which is the point: the layout can then be checked
    # on any machine, including a CI runner with no sudo.
    if [ -n "$ROOT" ]; then
        return 0
    fi
    if [ "$DRY" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
        echo "this installer must run as root (or use --dry-run)" >&2
        exit 1
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --from-release)
            MODE="release"
            if [ $# -gt 1 ] && [ "${2#-}" = "$2" ]; then
                VERSION=$2
                shift
            fi
            ;;
        --local) MODE="local" ;;
        --package)
            if [ $# -gt 1 ] && [ "${2#-}" = "$2" ]; then
                PACKAGE=$2
                shift
            else
                PACKAGE="auto"
            fi
            ;;
        --install-only) INSTALL_ONLY=1 ;;
        --no-verify-signature) NO_VERIFY_SIG=1 ;;
        --require-signature) REQUIRE_SIG=1 ;;
        --allow-downgrade) ALLOW_DOWNGRADE=1 ;;
        --add-client) shift; ADD_CLIENT=${1:-} ;;
        --remove-client) shift; REMOVE_CLIENT=${1:-} ;;
        --endpoint) shift; ENDPOINT=${1:-}; PASSTHRU+=(--endpoint "$ENDPOINT") ;;
        --uninstall) UNINSTALL=1 ;;
        --purge) UNINSTALL_ARGS+=(--purge) ;;
        --dry-run) DRY=1; PASSTHRU+=(--dry-run); UNINSTALL_ARGS+=(--dry-run) ;;
        --root) shift; ROOT=${1:-} ;;
        --root=*) ROOT=${1#--root=} ;;
        --help|-h)
            sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        --) shift; PASSTHRU+=("$@"); break ;;
        *) PASSTHRU+=("$1") ;;
    esac
    shift
done

# ── release download ────────────────────────────────────────────────

if [ -n "$ROOT" ]; then
    case "$ROOT" in
        /*) ;;
        *) ROOT="$(cd "$(dirname "$ROOT")" 2>/dev/null && pwd)/$(basename "$ROOT")" ;;
    esac
    mkdir -p "$ROOT"
    BIN_DIR="$(dest /usr/bin)"
    CONFIG_DIR="$(dest /etc/vallum)"
    RUNTIME_DIR="$(dest /run/vallum)"
    UNIT_DIR="$(dest /etc/systemd/system)"
    TMPFILES_DIR="$(dest /etc/tmpfiles.d)"
    SYSCTL_FILE="$(dest /etc/sysctl.d/90-vallum.conf)"
fi

arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
}

# OpenSSH >= 8.0 is needed for `ssh-keygen -Y sign/verify`. ssh and ssh-keygen
# ship together, so the ssh version banner is the reliable probe.
ssh_signing_supported() {
    local v
    v=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9][0-9]*\).*/\1/p' | head -1)
    [ -n "$v" ] && [ "$v" -ge 8 ]
}

# The release signing key, pinned here AND in packaging/vallum-release.pub.
# It is embedded in this script rather than fetched from the release: the
# repository is the trust anchor, and an allowed_signers file downloaded
# alongside the signature could be swapped for an attacker's key. Release
# assets also ship allowed_signers for manual verification — it must contain
# exactly these keys.
#
# More than one line is allowed, and that is the key-rotation mechanism: a
# rotation that replaced the pin outright would make this script refuse the
# *current* release the moment it landed on main, because that release is still
# signed with the old key and a failed verification here is a hard refusal, not
# a warning. So the old key stays listed for one release after the new one
# starts signing, and is removed in the next change. See "Break glass: the
# signing key" in docs/releasing.md, and scripts/check-trust-anchor.sh, which
# keeps this list equal to packaging/allowed_signers.
RELEASE_SIGNING_PUBKEY="vallum-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOcys6KuFRBEnzkhjmC5OvVQDUNCOl39qxrFcQO05dwQ"

# Verify the SSH signature over SHA256SUMS before trusting any checksum in it.
# allowed_signers is written from the pinned key above — never downloaded.
# Releases built before signing (<= v1.6.0) have no .sig and are accepted
# with a warning unless --require-signature is passed.
verify_release_signature() {
    local tag=$1 work=$2
    [ "$NO_VERIFY_SIG" -eq 0 ] || { echo "   warn  signature verification disabled (--no-verify-signature)"; return; }
    if ! download_asset "$tag" "SHA256SUMS.sig" "$work/SHA256SUMS.sig" 2>/dev/null; then
        if [ "$REQUIRE_SIG" -eq 1 ]; then
            echo "refusing: $tag carries no signature (--require-signature)" >&2
            exit 1
        fi
        echo "   warn  $tag is unsigned; trusting SHA256SUMS only"
        return
    fi
    ssh_signing_supported || {
        echo "refusing: OpenSSH >= 8.0 is required to verify the release signature" >&2
        echo "         upgrade openssh-client, or bypass with --no-verify-signature" >&2
        exit 1
    }
    # Multiple pinned keys, one per line: ssh-keygen accepts any principal line
    # that verifies, which is what lets a rotation cross a release boundary.
    printf '%s\n' "$RELEASE_SIGNING_PUBKEY" > "$work/allowed_signers"
    if ssh-keygen -Y verify -f "$work/allowed_signers" -n file \
        -s "$work/SHA256SUMS.sig" -I vallum-release < "$work/SHA256SUMS" >/dev/null 2>&1; then
        echo "   ok    release signature verified (vallum-release)"
    else
        echo "refusing: SHA256SUMS.sig does not verify against allowed_signers — do not trust this download" >&2
        exit 1
    fi
}

# ── release freshness ───────────────────────────────────────────────

# Installed version, or empty when vallum is not installed yet.
installed_version() {
    local out
    out=$("$BIN_DIR/vallum" --version 2>/dev/null) || return 0
    # "vallum 1.6.2 (linux-only)"
    echo "$out" | awk '{print $2}'
}

# Strictly newer? `sort -V` is coreutils and orders semver correctly.
version_gt() {
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]
}

# A release older than what is installed is refused. A signature proves who
# built a release, never when: a replayed older release — validly signed,
# checksums intact — is exactly what this catches, and it is the one thing the
# signature chain cannot see. The installed binary IS the floor: no state file
# to forget, corrupt, or point at the wrong directory, and no floor an attacker
# could rewrite without already owning the host.
guard_downgrade() {
    local tag=$1 target installed
    target=${tag#v}
    installed=$(installed_version)
    [ -n "$installed" ] || return 0
    if version_gt "$installed" "$target"; then
        if [ "$ALLOW_DOWNGRADE" -eq 1 ]; then
            echo "   warn  downgrade: installed $installed -> installing $target (--allow-downgrade)"
            return 0
        fi
        echo "refusing: $target is older than the installed $installed." >&2
        echo "         A valid signature proves who built a release, not when it was built." >&2
        echo "         Pass --allow-downgrade to roll back deliberately." >&2
        exit 1
    fi
    echo "   ok    version: installed $installed, installing $target"
}

auth_header() {
    local token="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
    if [ -n "$token" ]; then
        printf 'Authorization: token %s' "$token"
    fi
}

# gh reads the *caller's* config; run under sudo and it opens root's empty
# one. Delegate to the invoking user's session so their `gh auth login`
# applies (the repo is private) — the same fix verify-remote.sh needed.
gh_as_user() {
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        sudo -u "$SUDO_USER" gh "$@"
    else
        gh "$@"
    fi
}

# Resolution order matters for DX: the anonymous public path is first
# because it is the end state — anyone can `curl | bash` a public release
# with zero tooling. gh is the *fallback* for a private repo where the
# invoking user happens to have a login, not a prerequisite.
latest_version() {
    local header out
    header=$(auth_header)
    out=$( { if [ -n "$header" ]; then
        curl -fsSL -H "$header" "https://api.github.com/repos/$REPO/releases/latest"
    else
        curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null
    fi; } | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1 )
    [ -n "$out" ] && { echo "$out"; return; }
    # Private repo and no anonymous answer: the user's gh session is the
    # last resort.
    command -v gh >/dev/null 2>&1 || return 0
    gh_as_user release view --repo "$REPO" --json tagName -q .tagName
}

download_asset() {
    local tag=$1 name=$2 out=$3
    local url="https://github.com/$REPO/releases/download/$tag/$name"
    local header token asset_id
    header=$(auth_header)
    token=${GH_TOKEN:-${GITHUB_TOKEN:-}}
    # Explicit token: private repo, authenticated API path.
    if [ -n "$token" ]; then
        if curl -fsSL -H "$header" -o "$out" "$url" 2>/dev/null; then
            return
        fi
        asset_id=$(curl -fsSL -H "$header" \
            "https://api.github.com/repos/$REPO/releases/tags/$tag" \
            | awk -v want="$name" '
                /"id":/ { line = $0; sub(/.*"id": */, "", line); sub(/,.*/, "", line); last = line }
                $0 ~ "\"name\": \"" want "\"" { print last; exit }
            ')
        [ -n "$asset_id" ] && curl -fsSL -H "$header" -H "Accept: application/octet-stream" \
            -o "$out" "https://api.github.com/repos/$REPO/releases/assets/$asset_id"
        return
    fi
    # Public repo: the release download URL answers anonymously — no gh,
    # no login, works for anyone.
    if curl -fsSL -o "$out" "$url" 2>/dev/null; then
        return
    fi
    # A private fork (or an anonymous-download outage): the user's gh login is
    # the fallback, never a gate.
    if command -v gh >/dev/null 2>&1; then
        gh_as_user release download "$tag" --repo "$REPO" --pattern "$name" --dir "$(dirname "$out")" --clobber
        return
    fi
    echo "cannot download $name — for a private fork, set GH_TOKEN or run gh auth login" >&2
    return 1
}

install_from_release() {
    local tag=$1 work=$2 target sums A
    A=$(arch)
    target="vallum-$tag-$A-linux.tar.gz"
    say "downloading $tag ($A)"
    download_asset "$tag" "$target" "$work/$target"
    download_asset "$tag" "SHA256SUMS" "$work/SHA256SUMS"
    verify_release_signature "$tag" "$work"
    if ( cd "$work" && grep " $target\$" SHA256SUMS | sha256sum -c - >/dev/null ); then
        echo "   ok    tarball checksum verified"
    else
        echo "refusing: $target failed its SHA256SUMS check — do not trust this download" >&2
        exit 1
    fi
    tar -C "$work" -xzf "$work/$target"
    SOURCE_DIR="$work/vallum-$tag-$A-linux"
}

# Package asset names follow the builders' conventions: cargo-deb emits
# `vallum_<ver>-<rev>_<deb-arch>.deb` (amd64/arm64), cargo-generate-rpm emits
# `vallum-<ver>-<rev>.<rpm-arch>.rpm` (x86_64/aarch64). The tag carries a
# leading `v` the package version does not.
package_asset_name() {
    local tag=$1 ver
    ver=${tag#v}
    case "$PACKAGE" in
        deb) case "$(arch)" in
            x86_64)  echo "vallum_${ver}-1_amd64.deb" ;;
            aarch64) echo "vallum_${ver}-1_arm64.deb" ;;
        esac ;;
        rpm) echo "vallum-${ver}-1.$(arch).rpm" ;;
    esac
}

# The package path exists because `dpkg -i`/`rpm -i` verify nothing: the
# signature + checksum check here is what makes a package install as
# trustworthy as the tarball path, not the package format.
install_package() {
    local tag=$1 work=$2 target
    target=$(package_asset_name "$tag")
    say "downloading $tag ($PACKAGE)"
    download_asset "$tag" "$target" "$work/$target"
    download_asset "$tag" "SHA256SUMS" "$work/SHA256SUMS"
    verify_release_signature "$tag" "$work"
    if ( cd "$work" && grep " $target\$" SHA256SUMS | sha256sum -c - >/dev/null ); then
        echo "   ok    package checksum verified"
    else
        echo "refusing: $target failed its SHA256SUMS check — do not trust this download" >&2
        exit 1
    fi
    case "$PACKAGE" in
        deb) run dpkg -i "$work/$target" ;;
        rpm)
            if command -v dnf >/dev/null 2>&1; then
                run dnf install -y "$work/$target"
            else
                run rpm -Uvh "$work/$target"
            fi
            ;;
    esac
    echo "   ok    $target installed ($PACKAGE)"
}

# ── local build ─────────────────────────────────────────────────────

install_from_local() {
    local candidate
    for candidate in target/release target/debug; do
        if [ -x "$candidate/vallum" ] && [ -x "$candidate/vallum-quick" ]; then
            SOURCE_DIR=$candidate
            return
        fi
    done
    echo "no local build found; run 'cargo build --release -p vallum -p vallum-quick'" >&2
    echo "or pass --from-release to download one" >&2
    exit 1
}

# ── install ─────────────────────────────────────────────────────────

install_binaries() {
    run install -d -m 0755 "$BIN_DIR" "$CONFIG_DIR" "$RUNTIME_DIR" "$UNIT_DIR" "$TMPFILES_DIR"
    run install -m 0755 "$SOURCE_DIR/vallum" "$BIN_DIR/vallum"
    run install -m 0755 "$SOURCE_DIR/vallum-quick" "$BIN_DIR/vallum-quick"
    if [ -f "$SOURCE_DIR/vallum-desk-ops" ]; then
        run install -d -m 0755 "$(dest /usr/local/sbin)"
        run install -m 0755 "$SOURCE_DIR/vallum-desk-ops" "$(dest /usr/local/sbin/vallum-desk-ops)"
    fi
    # The cockpit ships in the tarball and lands beside them when present —
    # optional, because a release can be GUI-less. It links WebKitGTK/GTK at
    # exec: the click surface needs a desktop, so a missing libwebkit is a
    # named warning, never a failed install (the CLI halves do not care).
    # The console's WebKit-free transport: the same UI over loopback HTTP,
    # no webview linked. This is the cockpit's answer on a host whose
    # WebKitGTK is absent or broken — it needs no library note because
    # there is nothing missing that it links.
    if [ -f "$SOURCE_DIR/vallum-console" ]; then
        run install -m 0755 "$SOURCE_DIR/vallum-console" "$BIN_DIR/vallum-console"
    fi
    if [ -f "$SOURCE_DIR/vallum-gui" ]; then
        run install -m 0755 "$SOURCE_DIR/vallum-gui" "$BIN_DIR/vallum-gui"
        # grep -c, not -q: -q exits on the first match, ldconfig dies on
        # SIGPIPE, and pipefail reads that as "library absent" — a warning
        # that fires precisely when the lib is present.
        if ! ldconfig -p 2>/dev/null | grep -c 'libwebkit2gtk-4\.1\.so\.0' >/dev/null; then
            echo "note: vallum-gui needs libwebkit2gtk-4.1 — the cockpit will" >&2
            echo "  not launch without it (apt install libwebkit2gtk-4.1-0 on" >&2
            echo "  Debian/Ubuntu, dnf install webkit2gtk4.1 on Fedora)." >&2
            echo "  vallum-console serves the same console over loopback HTTP" >&2
            echo "  and needs no webview: run it and open http://127.0.0.1:7317." >&2
        fi
    fi
    # #35 (ADR-0048): the desktop console reads a system daemon's control socket
    # via the dedicated `vallum` group. Create it if absent, add the invoking user
    # so the console can see the daemon, and put the runtime dir in that group so
    # it is traversable. Fail-soft: a host without group management keeps the
    # owner-only socket — the daemon still runs, the console just elevates. The
    # daemon widens the socket to 0660 only when it is root or in this group, so a
    # personal client dropped to its login user is unaffected. A staged install
    # (--root) touches no live system: there is no /etc/group to edit and the
    # caller is not root, so the whole block is skipped there.
    if [ -z "${ROOT:-}" ] && command -v groupadd >/dev/null 2>&1; then
        getent group vallum >/dev/null 2>&1 || run groupadd --system vallum
        if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && command -v usermod >/dev/null 2>&1; then
            run usermod -aG vallum "$SUDO_USER" \
                && echo "   ok    $SUDO_USER added to the vallum group (cockpit sees the daemon)"
        fi
        if getent group vallum >/dev/null 2>&1; then
            run chgrp vallum "$RUNTIME_DIR"
            # Sticky: a group member must not unlink a socket it does not own
            # — socket replacement hands every console's set/setconf bodies
            # (private keys, peer PSKs) to an impostor (ADR-0048).
            run chmod 1770 "$RUNTIME_DIR"
        fi
    fi
    if [ -z "${ROOT:-}" ]; then
        if command -v useradd >/dev/null 2>&1; then
            getent passwd vallum-desk >/dev/null 2>&1 || run useradd --system --no-create-home --shell /usr/sbin/nologin vallum-desk
        fi
        run install -d -m 1770 /var/lib/vallum
        run install -d -m 0750 /var/lib/vallum/desk
        run install -d -m 0750 "$RUNTIME_DIR/desk"
        if getent passwd vallum-desk >/dev/null 2>&1; then
            run chgrp vallum-desk /var/lib/vallum
            run chown -R vallum-desk:vallum-desk /var/lib/vallum/desk "$RUNTIME_DIR/desk"
            [ -f /var/lib/vallum/desk.sqlite ] && run chown vallum-desk:vallum-desk /var/lib/vallum/desk.sqlite
            if [ -f "$CONFIG_DIR/desk-admin-token" ] && [ ! -f /var/lib/vallum/desk/admin-token ]; then
                run install -m 0600 -o vallum-desk -g vallum-desk "$CONFIG_DIR/desk-admin-token" /var/lib/vallum/desk/admin-token
            fi
        fi
    fi
}

install_docs() {
    local unit
    for unit in vallum@.service vallum-guard@.service vallum-quick@.service \
        vallum-quick-watch@.service vallum-enroll@.service \
        vallum-names@.service vallum-mesh@.service vallum-mesh-agent@.service \
        vallum-cleanup.service \
        vallum-desk@.service \
        vallum-desk-backup.service vallum-desk-backup.timer \
        vallum-metrics.service vallum-metrics.timer; do
        if [ -f "$SOURCE_DIR/$unit" ]; then
            run install -m 0644 "$SOURCE_DIR/$unit" "$UNIT_DIR/$unit"
        elif [ -f "packaging/$unit" ]; then
            run install -m 0644 "packaging/$unit" "$UNIT_DIR/$unit"
        fi
    done
    # /run/vallum is a machine resource, not a unit's RuntimeDirectory: it must
    # exist before any unit starts and outlive any unit stopping, because every
    # daemon's control socket lives in it. See ADR-0017.
    if [ -f "$SOURCE_DIR/vallum-tmpfiles.conf" ]; then
        run install -D -m 0644 "$SOURCE_DIR/vallum-tmpfiles.conf" "$TMPFILES_DIR/vallum-tmpfiles.conf"
    elif [ -f "packaging/vallum-tmpfiles.conf" ]; then
        run install -D -m 0644 "packaging/vallum-tmpfiles.conf" "$TMPFILES_DIR/vallum-tmpfiles.conf"
    fi
    # Create the directory now rather than at the next boot: a unit started in
    # between would fail with 226/NAMESPACE, because ReadWritePaths needs the
    # path to already exist.
    # The recovery path ships with the product: an escape hatch that restores
    # egress, and a dead-man that removes the block when the tunnel stops
    # carrying. Installing a fail-closed guard without these is a machine that
    # can lose its internet and need a human to fix it.
    for tool in vallum-panic vallum-guard-deadman vallum-cleanup vallum-heal-runtime-dir; do
        if [ -f "packaging/$tool" ]; then
            run install -D -m 0755 "packaging/$tool" "$(dest /usr/local/sbin/$tool)"
        elif [ -f "$SOURCE_DIR/$tool" ]; then
            run install -D -m 0755 "$SOURCE_DIR/$tool" "$(dest /usr/local/sbin/$tool)"
        fi
    done
    # The enrolment desk: the self-service layer (service/README.md). It is
    # optional at runtime — nothing starts it until the operator enables it —
    # but it ships with the product so an operator never has to assemble it.
    # Three layouts are real: a release tarball flattens it beside the
    # binaries, a checkout keeps it in service/, and older trees kept it in
    # packaging/. Try them in that order so `--from-release` and `--local`
    # install the same program.
    desk_source=""
    for candidate in "$SOURCE_DIR/vallum-desk" "$(dirname "$0")/../service/vallum-desk" \
        "service/vallum-desk" "packaging/vallum-desk"; do
        if [ -f "$candidate" ]; then
            desk_source=$candidate
            break
        fi
    done
    if [ -n "$desk_source" ]; then
        run install -D -m 0755 "$desk_source" "$(dest /usr/local/lib/vallum/vallum-desk)"
    fi
    desk_admin_source=""
    for candidate in "$SOURCE_DIR/vallum-desk-admin" \
        "$(dirname "$0")/../service/vallum-desk-admin" \
        "service/vallum-desk-admin" "packaging/vallum-desk-admin"; do
        if [ -f "$candidate" ]; then
            desk_admin_source=$candidate
            break
        fi
    done
    if [ -n "$desk_admin_source" ]; then
        run install -D -m 0755 "$desk_admin_source" \
            "$(dest /usr/local/lib/vallum/vallum-desk-admin)"
        run ln -sf /usr/local/lib/vallum/vallum-desk-admin "$(dest /usr/local/sbin/vallum-desk-admin)"
    fi
    # The desk's account database is the one thing in the product that cannot
    # be rebuilt — the account number is the only credential, and recovery is
    # an operator-mediated reset-token flow rather than self-service reset.
    # The backup timer ships with it and is enabled below; the
    # service's ConditionPathExists keeps it inert on a host with no desk.
    desk_backup_source=""
    for candidate in "$SOURCE_DIR/vallum-desk-backup" \
        "$(dirname "$0")/../service/vallum-desk-backup" \
        "service/vallum-desk-backup" "packaging/vallum-desk-backup"; do
        if [ -f "$candidate" ]; then
            desk_backup_source=$candidate
            break
        fi
    done
    if [ -n "$desk_backup_source" ]; then
        run install -D -m 0755 "$desk_backup_source" \
            "$(dest /usr/local/lib/vallum/vallum-desk-backup)"
    fi
    # The vallum:// scheme handler: a browser Connect click becomes a
    # `vallum join` with the ticket on stdin and the account number in the
    # environment — nothing secret on a command line.
    uri_source=""
    for candidate in "$SOURCE_DIR/vallum-uri" "$(dirname "$0")/../service/vallum-uri" \
        "service/vallum-uri" "packaging/vallum-uri"; do
        if [ -f "$candidate" ]; then
            uri_source=$candidate
            break
        fi
    done
    if [ -n "$uri_source" ]; then
        run install -D -m 0755 "$uri_source" "$(dest /usr/local/lib/vallum/vallum-uri)"
    fi
    # Flat in a release tarball, under packaging/ in a checkout — without the
    # .desktop the Connect link has no scheme handler and the button is dead.
    desktop_src=""
    for candidate in "$SOURCE_DIR/vallum-uri.desktop" "packaging/vallum-uri.desktop"; do
        [ -f "$candidate" ] && { desktop_src=$candidate; break; }
    done
    if [ -n "$desktop_src" ]; then
        run install -D -m 0644 "$desktop_src" \
            "$(dest /usr/share/applications/vallum-uri.desktop)"
    fi
    # The cockpit: its .desktop also claims x-scheme-handler/vallum — when the
    # GUI is installed it owns the link (the in-app confirm IS the click
    # surface); vallum-uri stays the headless handler. The icon the entry
    # names ships flat as vallum-gui.png.
    gui_desktop=""
    for candidate in "$SOURCE_DIR/vallum-gui.desktop" "packaging/vallum-gui.desktop"; do
        [ -f "$candidate" ] && { gui_desktop=$candidate; break; }
    done
    if [ -n "$gui_desktop" ]; then
        run install -D -m 0644 "$gui_desktop" \
            "$(dest /usr/share/applications/vallum-gui.desktop)"
    fi
    for candidate in "$SOURCE_DIR/vallum-gui.png" "crates/vallum-gui/icons/128x128.png"; do
        [ -f "$candidate" ] && {
            run install -D -m 0644 "$candidate" \
                "$(dest /usr/share/icons/hicolor/128x128/apps/vallum-gui.png)"
            break
        }
    done
    if [ -n "$desktop_src" ] || [ -n "$gui_desktop" ]; then
        run update-desktop-database "$(dest /usr/share/applications)" 2>/dev/null || true
        # The GUI handler wins when it exists — its in-app confirm is the
        # product surface; the URI script is the console fallback.
        handler=vallum-uri.desktop
        [ -n "$gui_desktop" ] && handler=vallum-gui.desktop
        # System-level default first: /usr/share/applications/mimeapps.list is
        # the lowest-precedence layer in the spec — every per-user choice still
        # overrides it, and it arms Connect for accounts no install shell can
        # reach (a root-shell install otherwise leaves the Connect button dead
        # until somebody runs xdg-mime by hand — validation premortem A3).
        mimeapps="$(dest /usr/share/applications/mimeapps.list)"
        entry="x-scheme-handler/vallum=$handler"
        bind_system_default() {
            if [ -f "$mimeapps" ] && grep -q '^x-scheme-handler/vallum=' "$mimeapps"; then
                sed -i "s|^x-scheme-handler/vallum=.*|$entry|" "$mimeapps"
            elif [ -f "$mimeapps" ] && grep -q '^\[Default Applications\]' "$mimeapps"; then
                sed -i "/^\[Default Applications\]/a $entry" "$mimeapps"
            else
                printf '[Default Applications]\n%s\n' "$entry" >> "$mimeapps"
            fi
        }
        run bind_system_default
        # Per-user binding too when the invoking account is reachable: it wins
        # over the system default and — just as important — it is reported, so
        # nobody runs a redundant xdg-mime because the install stayed silent.
        if [ -z "$ROOT" ] && [ -n "${SUDO_USER:-}" ]; then
            if run su - "$SUDO_USER" -c \
                "xdg-mime default $handler x-scheme-handler/vallum" \
                2>/dev/null; then
                echo "   ok    Connect links open with $handler for $SUDO_USER"
            else
                echo "note: could not bind Connect links for $SUDO_USER — the" >&2
                echo "  system default covers them; to pick a handler, that user" >&2
                echo "  can run: xdg-mime default $handler x-scheme-handler/vallum" >&2
            fi
        else
            echo "   ok    Connect links default to $handler (system-wide)"
        fi
    fi
    # The console's privileged path and the full-tunnel deploy scripts ship
    # with the product: without them the plan-before-apply panel is a button
    # that prints a sudo error (see the premortem, 2026-11-11).
    # vallum-quick shells out to `ip` for its interface gate; a machine
    # without iproute2 would fail attach with a message blaming the interface.
    # And the full-tunnel egress guard is nftables: a machine without `nft`
    # fails every full-tunnel attach, by design — better said here than there.
    if [ -z "$ROOT" ]; then
        run sh -c 'command -v ip >/dev/null || { echo "iproute2 is required (command ip not found)" >&2; exit 1; }'
        run sh -c 'command -v nft >/dev/null || { echo "nftables is required for the full-tunnel egress guard (command nft not found)" >&2; exit 1; }'
    fi
    run install -d -m 0755 "$(dest /usr/local/lib/vallum)"
    for lib in trial.sh go-full-tunnel.sh; do
        # Flat in a release tarball, under scripts/ in a checkout.
        if [ -f "$SOURCE_DIR/$lib" ]; then
            run install -m 0755 "$SOURCE_DIR/$lib" "$(dest /usr/local/lib/vallum/$lib)"
        elif [ -f "scripts/$lib" ]; then
            run install -m 0755 "scripts/$lib" "$(dest /usr/local/lib/vallum/$lib)"
        fi
    done
    # Same two layouts for the dispatcher and its sudoers template: without
    # both the Connect flow has no passwordless join to hand the ticket to.
    ops_src=""
    for candidate in "$SOURCE_DIR/vallum-ops" "packaging/vallum-ops"; do
        [ -f "$candidate" ] && { ops_src=$candidate; break; }
    done
    [ -n "$ops_src" ] && run install -m 0755 "$ops_src" "$(dest /usr/local/sbin/vallum-ops)"
    sudoers_src=""
    for candidate in "$SOURCE_DIR/vallum-ops-sudoers" "packaging/vallum-ops-sudoers"; do
        [ -f "$candidate" ] && { sudoers_src=$candidate; break; }
    done
    if [ -n "$sudoers_src" ]; then
        ops_user=${SUDO_USER:-$(id -un 2>/dev/null || echo root)}
        run mkdir -p "$(dest /etc/sudoers.d)"
        run sh -c "sed 's/@USER@/$ops_user/' '$sudoers_src' > $(dest /etc/sudoers.d)/vallum-ops"
        run chmod 440 "$(dest /etc/sudoers.d)/vallum-ops"
        # visudo's "parsed OK" is bookkeeping, not something the user asked
        # to see — check quietly, and let the failure branch do the talking.
        if run visudo -cf "$(dest /etc/sudoers.d)/vallum-ops" >/dev/null 2>&1; then
            echo "   ok    passwordless ops rule installed for $ops_user"
        else
            run rm -f "$(dest /etc/sudoers.d)/vallum-ops"
            echo "note: sudoers validation failed — ops rule not installed" >&2
        fi
    elif [ -n "$ops_src" ]; then
        # A dispatcher nobody can invoke passwordless leaves Tier-1 console
        # actions falling back to pkexec/sudo — say so rather than letting the
        # fallback look like a broken install.
        echo "note: vallum-ops installed without its Tier-1 NOPASSWD rule (this release" >&2
        echo "  ships no sudoers template). Re-run scripts/install.sh from a release" >&2
        echo "  bundle or render packaging/vallum-ops-sudoers to /etc/sudoers.d/vallum-ops." >&2
    fi
    desk_sudoers_src=""
    for candidate in "$SOURCE_DIR/vallum-desk-ops-sudoers" "packaging/vallum-desk-ops-sudoers"; do
        [ -f "$candidate" ] && { desk_sudoers_src=$candidate; break; }
    done
    if [ -n "$desk_sudoers_src" ]; then
        run mkdir -p "$(dest /etc/sudoers.d)"
        run install -m 0440 "$desk_sudoers_src" "$(dest /etc/sudoers.d)/vallum-desk-ops"
        if run visudo -cf "$(dest /etc/sudoers.d)/vallum-desk-ops" >/dev/null 2>&1; then
            echo "   ok    vallum-desk sudoers rule installed for vallum-desk-ops"
        else
            run rm -f "$(dest /etc/sudoers.d)/vallum-desk-ops"
            echo "note: sudoers validation failed — vallum-desk-ops rule not installed" >&2
        fi
    fi
    for unit in vallum-deadman@.service vallum-deadman@.timer; do
        if [ -f "$SOURCE_DIR/$unit" ]; then
            run install -D -m 0644 "$SOURCE_DIR/$unit" "$UNIT_DIR/$unit"
        elif [ -f "packaging/$unit" ]; then
            run install -D -m 0644 "packaging/$unit" "$UNIT_DIR/$unit"
        fi
    done
    # The restore floor is the installer's single deliberate enable (Phase 0.5):
    # every other unit starts only on explicit choice, but "a power cycle
    # restores the network" has to be true on machines where nobody ever
    # enables a tunnel at all.
    # A staged tree has no systemd to talk to.
    if [ -z "$ROOT" ]; then
    if [ -f "$UNIT_DIR/vallum-cleanup.service" ]; then
        run systemctl enable vallum-cleanup >/dev/null 2>&1 || true
    fi
    # The desk backup timer joins the restore floor: enabling it costs nothing
    # on a host with no desk (the service is conditioned on the database
    # existing) and it is the only thing that makes a copy happen without
    # someone remembering to run a command.
    if [ -f "$UNIT_DIR/vallum-desk-backup.timer" ]; then
        run systemctl enable --now vallum-desk-backup.timer >/dev/null 2>&1 || true
    fi
    run systemctl daemon-reload >/dev/null 2>&1 || true

    if [ -f "$TMPFILES_DIR/vallum-tmpfiles.conf" ]; then
        run systemd-tmpfiles --create "$TMPFILES_DIR/vallum-tmpfiles.conf" >/dev/null 2>&1 || true
        # vallum-tmpfiles.conf creates /run/vallum as root:root for hosts
        # without a vallum group, which clobbers the chgrp above; restore it.
        if getent group vallum >/dev/null 2>&1; then
            run chgrp vallum "$RUNTIME_DIR"
            run chmod 1770 "$RUNTIME_DIR"
        fi
    fi
    # The metrics timer is opt-in: it only earns an `enable` when this host
    # already runs node_exporter's textfile collector, which is what it feeds.
    if [ -z "$ROOT" ] && [ -d /var/lib/node_exporter/textfile_collector ]; then
        run systemctl daemon-reload >/dev/null 2>&1 || true
        run systemctl enable --now vallum-metrics.timer >/dev/null 2>&1 || true
    fi
    fi
    local man
    for man in vallum.8 vallum-quick.8 vallum-console.8 vallum.toml.5; do
        if [ -f "$SOURCE_DIR/$man" ]; then
            run install -D -m 0644 "$SOURCE_DIR/$man" "$(dest /usr/share/man/man${man##*.}/$man)"
        elif [ -f "packaging/$man" ]; then
            run install -D -m 0644 "packaging/$man" "$(dest /usr/share/man/man${man##*.}/$man)"
        fi
    done
    for shell in bash zsh fish; do
        local dest
        case "$shell" in
            bash) destpath=/usr/share/bash-completion/completions/vallum ;;
            zsh)  destpath=/usr/share/zsh/site-functions/_vallum ;;
            fish) destpath=/usr/share/fish/vendor_completions.d/vallum.fish ;;
        esac
        if [ -f "$SOURCE_DIR/vallum.$shell" ]; then
            run install -D -m 0644 "$SOURCE_DIR/vallum.$shell" "$(dest "$destpath")"
        elif [ -f "packaging/vallum.$shell" ]; then
            run install -D -m 0644 "packaging/vallum.$shell" "$(dest "$destpath")"
        fi
    done
}

# ── client shims ────────────────────────────────────────────────────

add_client() {
    local name=$1 bundle
    [ -n "$name" ] || { echo "--add-client needs a name" >&2; exit 1; }
    bundle="$name.vallum-bundle"
    local args=(peer add "$name" --ship-key --bundle-out "$bundle" --forget-key)
    if [ -n "$ENDPOINT" ]; then
        args+=(--endpoint "$ENDPOINT")
    fi
    if [ "$DRY" -eq 1 ]; then
        echo "   would run: vallum ${args[*]}"
        return
    fi
    /usr/bin/vallum "${args[@]}"
    echo
    echo "hand $bundle to the device, then there:"
    echo "   sudo vallum import-bundle $bundle --install"
}

remove_client() {
    local name=$1
    [ -n "$name" ] || { echo "--remove-client needs a name" >&2; exit 1; }
    if [ "$DRY" -eq 1 ]; then
        echo "   would run: vallum peer remove $name"
        return
    fi
    /usr/bin/vallum peer remove "$name"
}

uninstall() {
    # The binary owns the install manifest — delegate to it so this list
    # cannot drift behind it. Only binaries from before `vallum uninstall`
    # existed (pre-1.6.2) take the inline fallback below.
    if [ "$DRY" -eq 0 ] && /usr/bin/vallum uninstall --help >/dev/null 2>&1; then
        exec /usr/bin/vallum uninstall "$@"
    fi
    say "uninstalling (vallum uninstall not available on this binary — legacy path)"
    local instance
    for instance in $(systemctl list-units --all --plain --no-legend 'vallum*@*' 2>/dev/null \
        | awk '{print $1}' | sed 's/\.service$//;s/\.timer$//' | sort -u); do
        run systemctl disable --now "$instance"
    done
    run systemctl disable --now vallum-metrics.timer 2>/dev/null || true
    run systemctl disable --now vallum-desk-backup.timer 2>/dev/null || true
    run rm -f /usr/local/sbin/vallum-panic /usr/local/sbin/vallum-guard-deadman \
        /usr/local/sbin/vallum-cleanup /usr/local/sbin/vallum-heal-runtime-dir \
        /usr/local/sbin/vallum-ops /usr/local/sbin/vallum-desk-ops \
        /etc/sudoers.d/vallum-ops /etc/sudoers.d/vallum-desk-ops
    run rm -f /usr/local/lib/vallum/vallum-desk /usr/local/lib/vallum/vallum-desk-admin \
        /usr/local/lib/vallum/vallum-desk-backup \
        /usr/local/lib/vallum/vallum-uri /usr/local/lib/vallum/trial.sh \
        /usr/local/lib/vallum/go-full-tunnel.sh \
        /usr/local/sbin/vallum-desk-admin \
        /usr/share/applications/vallum-uri.desktop \
        /usr/share/applications/vallum-gui.desktop \
        /usr/share/icons/hicolor/128x128/apps/vallum-gui.png
    # mimeapps.list is a merge target: remove our line, never the file.
    if [ -f /usr/share/applications/mimeapps.list ]; then
        run sed -i '/^x-scheme-handler\/vallum=/d' /usr/share/applications/mimeapps.list
    fi
    run systemctl disable vallum-cleanup 2>/dev/null || true
    run rm -f "$UNIT_DIR/vallum-cleanup.service"
    run rm -f "$UNIT_DIR/vallum-deadman@.service" "$UNIT_DIR/vallum-deadman@.timer"
    run rm -f "$UNIT_DIR/vallum@.service" "$UNIT_DIR/vallum-guard@.service" \
        "$UNIT_DIR/vallum-quick@.service" "$UNIT_DIR/vallum-desk@.service" \
        "$UNIT_DIR/vallum-quick-watch@.service" \
        "$UNIT_DIR/vallum-enroll@.service" "$UNIT_DIR/vallum-metrics.service" \
        "$UNIT_DIR/vallum-metrics.timer" \
        "$UNIT_DIR/vallum-names@.service" \
        "$UNIT_DIR/vallum-mesh@.service" "$UNIT_DIR/vallum-mesh-agent@.service" \
        "$UNIT_DIR/vallum-desk-backup.service" "$UNIT_DIR/vallum-desk-backup.timer"
    # The tmpfiles entry goes with the package; the directory it creates is
    # /run, which is cleared at boot, so there is nothing else to remove.
    run rm -f "$TMPFILES_DIR/vallum-tmpfiles.conf"
    run rm -f /usr/share/man/man8/vallum.8 /usr/share/man/man8/vallum-quick.8 \
        /usr/share/man/man8/vallum-console.8 \
        /usr/share/man/man5/vallum.toml.5 \
        /usr/share/bash-completion/completions/vallum \
        /usr/share/zsh/site-functions/_vallum \
        /usr/share/fish/vendor_completions.d/vallum.fish
    run systemctl daemon-reload
    run rm -rf "$RUNTIME_DIR"
    # /etc/vallum holds private keys: kept by default, removed only by --purge.
    if printf '%s\n' "$@" | grep -qx -- '--purge'; then
        run rm -rf "$CONFIG_DIR"
    else
        echo "   kept  $CONFIG_DIR (pass --purge to remove configs and keys)"
    fi
    run rm -f "$BIN_DIR/vallum" "$BIN_DIR/vallum-quick" "$BIN_DIR/vallum-gui" "$BIN_DIR/vallum-console"
    if [ "$DRY" -eq 0 ]; then
        nft delete table inet vallum 2>/dev/null || true
        rm -f "$SYSCTL_FILE"
        sysctl --system >/dev/null 2>&1 || true
    fi
}

# ── main ────────────────────────────────────────────────────────────

need_root

if [ "$UNINSTALL" -eq 1 ]; then
    uninstall "${UNINSTALL_ARGS[@]}"
    exit 0
fi

WORK=""
if [ "$DRY" -eq 0 ]; then
    WORK=$(mktemp -d)
    trap 'rm -rf "$WORK"' EXIT
    # gh runs as the invoking user, so the download dir must be writable by
    # them — mktemp -d under sudo lands 0700 root.
    chown "${SUDO_USER:-root}" "$WORK" 2>/dev/null || true
fi

if [ -n "$PACKAGE" ]; then
    if [ "$MODE" != "release" ]; then
        echo "--package only makes sense with --from-release (local builds have no package)" >&2
        exit 1
    fi
    if [ "$PACKAGE" = "auto" ]; then
        if command -v dpkg >/dev/null 2>&1; then PACKAGE=deb
        elif command -v rpm >/dev/null 2>&1 || command -v dnf >/dev/null 2>&1; then PACKAGE=rpm
        else echo "could not detect a package manager; pass --package deb|rpm" >&2; exit 1; fi
    fi
    case "$PACKAGE" in
        deb) command -v dpkg >/dev/null 2>&1 || { echo "dpkg not found on this host" >&2; exit 1; } ;;
        rpm) ;;
        *) echo "--package must be deb or rpm" >&2; exit 1 ;;
    esac
fi

SOURCE_DIR=""
if [ "$MODE" = "release" ]; then
    if [ -z "$VERSION" ]; then
        VERSION=$(latest_version)
    fi
    [ -n "$VERSION" ] || { echo "could not determine the latest release" >&2; exit 1; }
    # One call site, before anything is downloaded or printed: a dry run has to
    # report the refusal too, or it is a plan the real run will not follow.
    guard_downgrade "$VERSION"
    if [ "$DRY" -eq 1 ]; then
        if [ -n "$PACKAGE" ]; then
            say "would download $(package_asset_name "$VERSION"), verify the signature, and $PACKAGE-install it"
        else
            say "would download $VERSION and install it to $BIN_DIR"
        fi
    elif [ -n "$PACKAGE" ]; then
        install_package "$VERSION" "$WORK"
    else
        install_from_release "$VERSION" "$WORK"
    fi
else
    install_from_local
fi

# A package's own maintainer scripts lay down and reload everything; manual
# file installation is only for the tarball/local paths.
if [ -z "$PACKAGE" ] && { [ "$DRY" -eq 0 ] || [ -n "$SOURCE_DIR" ]; }; then
    say "installing"
    install_binaries
    install_docs
    # A staged tree has no systemd to reload, and the operator staging it is
    # not root.
    if [ -z "$ROOT" ]; then
        run systemctl daemon-reload
    fi
fi

if [ -n "$ADD_CLIENT" ]; then
    add_client "$ADD_CLIENT"
    exit 0
fi
if [ -n "$REMOVE_CLIENT" ]; then
    remove_client "$REMOVE_CLIENT"
    exit 0
fi

# Installing is not the same as becoming a server. Only prepare the host when
# the operator actually said something about the server (`--endpoint`,
# `--address`, `--listen`, …); otherwise a plain install on a laptop would
# silently start a daemon, open a port and add NAT rules.
# `--dry-run` lands in PASSTHRU too, so count only arguments that actually say
# something about the server.
substantive=0
for arg in "${PASSTHRU[@]:-}"; do
    case "$arg" in
        --dry-run | "") ;;
        *) substantive=1 ;;
    esac
done
if [ "$INSTALL_ONLY" -eq 1 ] || [ "$substantive" -eq 0 ]; then
    if [ "$DRY" -eq 1 ]; then say "would install, and stop here"; exit 0; fi
    ver=$(installed_version)
    say "installed${ver:+ — vallum $ver}"
    # Ordered by how often each goal lands here: most installs join a network
    # somebody else runs. `setup --remote` deploys a server *onto* a remote
    # host — naming it "join" was the lie a first-run user acted on.
    echo "  open the console  vallum-console   (or vallum-gui on desktop)"
    echo "  join a network    open the invite link (vallum://…), or: sudo vallum-ops join"
    echo "  run a server      sudo vallum setup --server"
    echo "  check it works    vallum doctor"
    echo "  remove it later   sudo $(basename "$0") --uninstall"
    exit 0
fi

say "preparing this host as a tunnel server"
if [ "$DRY" -eq 1 ]; then
    echo "   would run: vallum server init ${PASSTHRU[*]:-}"
    exit 0
fi
exec /usr/bin/vallum server init "${PASSTHRU[@]}"
