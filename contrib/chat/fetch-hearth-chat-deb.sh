#!/bin/bash
# contrib/chat/fetch-hearth-chat-deb.sh [OUTDIR] -- the release script's step for the package hearth-chat (the chat
# core's terminal program, Rust): it is NOT built here. hearth-chat-core's CI builds hearth-chat_<ver>_amd64.deb from
# rust-toolchain.toml's pinned toolchain, twice on two runners with equal hashes (the `build` and `compare` jobs), checks
# it with lintian (the `deb` job) and attaches it with its SHA256SUMS to the GitHub release of the tag
# hearth-chat-v<ver>. This script downloads that release (gh, with access to the private core repository), checks the
# .deb's sha256 against the release's SHA256SUMS AND against the value pinned in contrib/chat/hearth-chat.pin (so a
# release that changed after the pin is refused), and leaves it in OUTDIR (default ..) beside hearthd's .debs for
#   reprepro -b ~/apt-repo-hearth includedeb unstable OUTDIR/hearth-chat_<ver>_amd64.deb
# It publishes nothing itself.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../../..}
# the pin: one line "TAG SHA256", e.g. "hearth-chat-v0.1.1 1880...87be"
read -r TAG PINNED < <(grep -v '^#' "$HERE/hearth-chat.pin" | head -1)
[ -n "${TAG:-}" ] && [ -n "${PINNED:-}" ] || { echo "contrib/chat/hearth-chat.pin: one line 'TAG SHA256'" >&2; exit 2; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
gh release download "$TAG" -R permittivity2/hearth-chat-core -D "$W" -p 'hearth-chat_*_amd64.deb' -p SHA256SUMS
DEB=$(cd "$W" && ls hearth-chat_*_amd64.deb)
(cd "$W" && sha256sum -c --ignore-missing SHA256SUMS) || { echo "$DEB: does not match the release's SHA256SUMS" >&2; exit 1; }
GOT=$(sha256sum "$W/$DEB" | cut -d' ' -f1)
[ "$GOT" = "$PINNED" ] || { echo "$DEB: sha256 $GOT is not the pinned $PINNED (contrib/chat/hearth-chat.pin)" >&2; exit 1; }
dpkg-deb -f "$W/$DEB" Package Version Architecture
cp "$W/$DEB" "$OUT/"
echo "$OUT/$DEB (sha256 $GOT, as pinned): reprepro -b ~/apt-repo-hearth includedeb unstable $OUT/$DEB"
