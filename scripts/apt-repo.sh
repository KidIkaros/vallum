#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# apt-repo.sh — build the signed APT repository tree from a directory of debs.
#
# The whole tree is rebuilt deterministically on every run: what is published
# is exactly the debs in the input directory, no more and no less. Pruning an
# old version means deleting its deb and re-running; there is no database or
# hidden state to drift from what a reader sees in the output tree.
#
#   scripts/apt-repo.sh [debs-dir] [out-dir]
#
# Defaults: debs from dist/, tree into apt-repo/. The tree is what gets
# published — see docs/deployment/apt-repository.md.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)

DEBS=${1:-"$REPO/dist"}
OUT=${2:-"$REPO/apt-repo"}
KEYRING_DIR="$HOME/.config/vallum/apt-signing"
KEY_FPR_FILE="$KEYRING_DIR/fingerprint"
SUITE=stable
COMPONENT=main
ARCH=amd64

say() { echo "[apt-repo] $*"; }
die() { echo "[apt-repo] FAIL: $*" >&2; exit 1; }

command -v dpkg-scanpackages >/dev/null || die "dpkg-scanpackages missing (dpkg-dev)"
command -v apt-ftparchive  >/dev/null || die "apt-ftparchive missing (apt-utils)"
command -v gpg             >/dev/null || die "gpg missing"
[ -f "$KEY_FPR_FILE" ] || die "no repo-signing key — run scripts/apt-key-init.sh first"
FPR=$(tr -d '[:space:]' < "$KEY_FPR_FILE")

# The signing key lives in its own GPG home (see apt-key-init.sh); pointing
# gpg at it here is what keeps the key out of the everyday keyring.
export GNUPGHOME="$KEYRING_DIR/gnupg"
[ -d "$GNUPGHOME" ] || die "no keyring at $GNUPGHOME — run scripts/apt-key-init.sh first"

mkdir -p "$DEBS"
shopt -s nullglob
debs=( "$DEBS"/*.deb )
[ "${#debs[@]}" -gt 0 ] || die "no .deb files in $DEBS"

# The tree is rebuilt from scratch so the output never carries a previous run's
# leftovers: a removed deb must disappear from the published index, not linger.
rm -rf "$OUT"
mkdir -p "$OUT/pool/$COMPONENT" "$OUT/dists/$SUITE/$COMPONENT/binary-$ARCH"

for deb in "${debs[@]}"; do
    cp "$deb" "$OUT/pool/$COMPONENT/"
    say "pool: $(basename "$deb")"
done

# Indexes. dpkg-scanpackages is run from the tree root so the Filename fields
# are correct paths relative to the repository root — apt resolves them against
# the repo URL, and a wrong prefix reads as a 404 at install time.
cd "$OUT"
dpkg-scanpackages --multiversion "pool/$COMPONENT" /dev/null \
    > "dists/$SUITE/$COMPONENT/binary-$ARCH/Packages" 2>/dev/null
gzip -9c "dists/$SUITE/$COMPONENT/binary-$ARCH/Packages" \
    > "dists/$SUITE/$COMPONENT/binary-$ARCH/Packages.gz"

# The Release file is what apt actually trusts: checksums of every index file.
# apt-ftparchive walks the suite directory; the fields it stamps are what
# `apt-cache policy` shows the user.
apt-ftparchive \
    -o "APT::FTPArchive::Release::Origin=Vallum" \
    -o "APT::FTPArchive::Release::Label=Vallum" \
    -o "APT::FTPArchive::Release::Suite=$SUITE" \
    -o "APT::FTPArchive::Release::Codename=$SUITE" \
    -o "APT::FTPArchive::Release::Architectures=$ARCH" \
    -o "APT::FTPArchive::Release::Components=$COMPONENT" \
    -o "APT::FTPArchive::Release::Description=Vallum post-quantum VPN — signed APT repository" \
    release "dists/$SUITE" > "dists/$SUITE/Release"

# Two signatures, because apt clients differ: InRelease is the signed file
# itself, Release.gpg is the detached signature over Release.
gpg --batch --yes --local-user "$FPR" \
    --clearsign --output "dists/$SUITE/InRelease" "dists/$SUITE/Release"
gpg --batch --yes --local-user "$FPR" \
    --detach-sign --output "dists/$SUITE/Release.gpg" "dists/$SUITE/Release"

# The public half travels with the repo so key installation is one fetch from
# the same host the packages come from.
gpg --batch --yes --export "$FPR" > "$OUT/vallum-archive-key.gpg"

count=$(grep -c '^Package:' "dists/$SUITE/$COMPONENT/binary-$ARCH/Packages")
say "PASS — $count package version(s) indexed, signed with ${FPR: -16}"
say "tree: $OUT"
