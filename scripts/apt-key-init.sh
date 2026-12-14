#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# apt-key-init.sh — generate the APT repository signing key, once.
#
# The key lives in an isolated GPG home under ~/.config/vallum/apt-signing/,
# not in the user's everyday keyring: nothing signs with it by accident, and
# `gpg --list-keys` stays clean. Custody matches the release signing key
# (~/.config/vallum/release-signing-key) — the operator's workstation is the
# trust root for everything users install, so both keys live there with the
# same permissions. Rotation means re-running this script with ROTATE=1,
# re-running apt-repo.sh, and users refreshing their keyring copy.
set -euo pipefail

KEYRING_DIR="$HOME/.config/vallum/apt-signing"
GNUPG_HOME="$KEYRING_DIR/gnupg"
FPR_FILE="$KEYRING_DIR/fingerprint"

say() { echo "[apt-key] $*"; }
die() { echo "[apt-key] FAIL: $*" >&2; exit 1; }

command -v gpg >/dev/null || die "gpg missing"

if [ -f "$FPR_FILE" ] && [ "${ROTATE:-0}" != 1 ]; then
    say "key already initialised (fingerprint: $(cat "$FPR_FILE"))"
    say "rotation is a deliberate act: ROTATE=1 $0"
    exit 0
fi

if [ "${ROTATE:-0}" = 1 ]; then
    say "ROTATE=1 — the old key is retired; published trees must be re-signed"
    rm -rf "$GNUPG_HOME" "$FPR_FILE"
fi

mkdir -p "$GNUPG_HOME"
chmod 700 "$KEYRING_DIR" "$GNUPG_HOME"

# ed25519 signing-only, no expiry, no passphrase. Passphrase protection on a
# key whose only purpose is scripted repo signing buys nothing an attacker
# with filesystem read access cannot bypass; the control is the file
# permission, same as the SSH release key.
export GNUPGHOME="$GNUPG_HOME"
gpg --batch --pinentry-mode loopback --gen-key <<'EOF'
%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Name-Real: Vallum APT Repository Signing
Expire-Date: 0
%commit
EOF

fpr=$(gpg --batch --list-secret-keys --with-colons \
    | awk -F: '/^fpr:/ {print $10; exit}')
[ -n "$fpr" ] || die "key generation produced no fingerprint"
printf '%s\n' "$fpr" > "$FPR_FILE"
chmod 600 "$FPR_FILE"

say "generated ed25519 signing key: $fpr"
say "private key: $GNUPG_HOME (mode 700)"
say "publish the public half with the repo — scripts/apt-repo.sh does this"
