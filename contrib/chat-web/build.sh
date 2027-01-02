#!/bin/bash
# Lay out the chat web client for the chat daemon (docs/chat.md "The web client's files"): the page's modules and
# stylesheet from src/, hearth-chat-core's browser build from core/ (as import-core.sh checked it in), a VERSION line,
# and the manifest chat-web.sha256 that names every file the daemon may serve, with its sha256 (the daemon refuses
# a file that does not match; the page's "Verify this page" recomputes them in the browser).
#
#   contrib/chat-web/build.sh <destination>        # debian/rules: debian/hearthd/usr/share/hearth/chat-web
#
# No network, no compiler: plain copies, so the package build is reproducible.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dst=${1:?the destination directory}
WEB_VERSION=3
core_version=$(awk '$1 == "core_version" {print $2}' "$here/core/CORE")
core_commit=$(awk '$1 == "core_commit" {print $2}' "$here/core/CORE")
[ -n "$core_version" ] && [ -n "$core_commit" ] || { echo "core/CORE names no core version or commit: run import-core.sh" >&2; exit 1; }
# the core files must still be what import-core.sh recorded
while read -r tag sum file; do
  [ "$tag" = sha256 ] || continue
  echo "$sum  $here/core/$file" | sha256sum -c --quiet - || { echo "core/$file is not what core/CORE records" >&2; exit 1; }
done < "$here/core/CORE"
rm -rf "$dst"
install -d -m 0755 "$dst"
for f in app.js app.css worker.js engine.js idb.js ui.js passcode.js animals.js qr.js alpha.js live.js words.js vault-enrolment.js; do install -m 0644 "$here/src/$f" "$dst/$f"; done
for f in hearth_chat_wasm.js hearth_chat_wasm_bg.wasm CORE LICENSE-MIT LICENSE-APACHE; do install -m 0644 "$here/core/$f" "$dst/$f"; done
echo "chat-web $WEB_VERSION, core $core_version (${core_commit:0:12})" > "$dst/VERSION"
chmod 0644 "$dst/VERSION"
( cd "$dst" && find . -type f ! -name chat-web.sha256 -printf '%P\n' | LC_ALL=C sort | xargs sha256sum > chat-web.sha256 )
chmod 0644 "$dst/chat-web.sha256"
