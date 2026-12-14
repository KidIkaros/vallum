#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# apt-publish.sh — rebuild the APT repo tree and publish it to vallum-apt.
#
# The published repository (github.com/KidIkaros/vallum-apt, served by GitHub
# Pages) holds exactly the debs in the input directory. The flow is the same
# for the first publish and every release after:
#
#   1. drop the release's .deb files into dist/ (release.sh already does)
#   2. scripts/apt-publish.sh
#
# The clone of the publishing repository is kept out of the product tree at
# ~/.local/share/vallum/vallum-apt/ — it is infrastructure state, not source.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)

DEBS=${1:-"$REPO/dist"}
REMOTE=${APT_REMOTE:-"https://github.com/KidIkaros/vallum-apt.git"}
CLONE="$HOME/.local/share/vallum/vallum-apt"

say() { echo "[apt-publish] $*"; }
die() { echo "[apt-publish] FAIL: $*" >&2; exit 1; }

say "rebuilding the tree from $DEBS"
"$REPO/scripts/apt-repo.sh" "$DEBS" "$REPO/apt-repo" >/dev/null

if [ ! -d "$CLONE/.git" ]; then
    mkdir -p "$(dirname "$CLONE")"
    git clone "$REMOTE" "$CLONE" 2>/dev/null || die \
        "cannot clone $REMOTE — does the repository exist and can this key push?"
fi
cd "$CLONE"
git fetch origin -q
git checkout -q main 2>/dev/null || git checkout -q -b main origin/main
git reset --hard -q origin/main 2>/dev/null || true

# The clone ends up identical to the fresh tree — deletions included, so a
# pruned version really disappears from the published repository.
rm -rf dists pool vallum-archive-key.gpg
cp -r "$REPO/apt-repo/dists" "$REPO/apt-repo/pool" "$REPO/apt-repo/vallum-archive-key.gpg" .

git add -A
if git diff --cached --quiet; then
    say "nothing changed — the published repo already matches $DEBS"
    exit 0
fi

shopt -s nullglob
names=( "$DEBS"/*.deb )
listing=$(printf '%s\n' "${names[@]##*/}" | paste -sd' ' -)
[ -n "$listing" ] || listing="(no debs)"
git -c user.name="vallum-release" -c user.email="release@vallum.invalid" \
    commit -q -m "publish: $listing"
git push origin main -q
say "pushed — Pages serves it at https://kidikaros.github.io/vallum-apt/ within a minute"
