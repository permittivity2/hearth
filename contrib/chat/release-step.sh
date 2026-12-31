#!/bin/bash
# contrib/chat/release-step.sh [OUTDIR] [REPREPRO_BASE] [DIST] -- hearthd's release script calls this after
# dpkg-buildpackage and lintian, BEFORE its reprepro/rsync step: the package hearth-chat (the chat core's terminal
# program, Rust, amd64) is never built here; hearth-chat-core's CI builds it reproducibly and attaches it to the GitHub
# release of the tag pinned in contrib/chat/hearth-chat.pin.
#
#   1. fetch-hearth-chat-deb.sh downloads that release's .deb + SHA256SUMS (gh, access to the private core repo) and
#      checks the .deb against both the release's SHA256SUMS and the pinned sha256; the .deb lands in OUTDIR
#   2. lintian --fail-on error,warning on it (CI ran it too; this is the release box's own check)
#   3. reprepro includedeb DIST: skipped when the repository already holds that exact version (each hearthd release
#      after the first one with a new pin finds it there); a different file under the same version is refused by
#      reprepro itself, which is what is wanted
#
# Defaults: OUTDIR = the directory dpkg-buildpackage wrote hearthd's .debs to (the parent of the repo), REPREPRO_BASE =
# ~/apt-repo-hearth, DIST = unstable. It does not rsync: the release script's existing rsync publishes the repository.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$(cd "$HERE/../../.." && pwd)}
BASE=${2:-$HOME/apt-repo-hearth}
DIST=${3:-unstable}
log() { echo "release-step: $*"; }

"$HERE/fetch-hearth-chat-deb.sh" "$OUT" >/dev/null
read -r TAG PINNED < <(grep -v '^#' "$HERE/hearth-chat.pin" | head -1)
VER=${TAG#hearth-chat-v}
DEB="$OUT/hearth-chat_${VER}_amd64.deb"
[ -f "$DEB" ] || { echo "release-step: $DEB is missing after the fetch" >&2; exit 1; }
[ "$(sha256sum "$DEB" | cut -d' ' -f1)" = "$PINNED" ] || { echo "release-step: $DEB is not the pinned file" >&2; exit 1; }
[ "$(dpkg-deb -f "$DEB" Version)" = "$VER" ] || { echo "release-step: $DEB's version is not $VER (the pin's tag)" >&2; exit 1; }
log "hearth-chat $VER fetched, sha256 $PINNED (as pinned)"

lintian --fail-on error,warning "$DEB" >/dev/null || { echo "release-step: lintian refuses $DEB" >&2; lintian "$DEB" >&2 || true; exit 1; }
log "lintian clean"

have=$(reprepro -b "$BASE" -A amd64 list "$DIST" hearth-chat 2>/dev/null | awk '{print $3}' | head -1)
if [ "$have" = "$VER" ]; then
  log "the repository holds hearth-chat $VER already: nothing to add"
else
  reprepro -b "$BASE" includedeb "$DIST" "$DEB"
  log "hearth-chat $VER added to $DIST (was: ${have:-none})"
fi
