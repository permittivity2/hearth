#!/bin/bash
# Take hearth-chat-core's browser build into the web client: the two files of `wasm-bindgen --target web` that CI built
# (twice, on two runners, with equal sha256: the core's reproducible build) for one commit of the core.
#
#   gh run download <run id> -R permittivity2/hearth-chat-core -D /tmp/core-ci     # the run of that commit, conclusion success
#   contrib/chat-web/import-core.sh /tmp/core-ci <core commit sha> <run id> <core version, Cargo.toml's>
#
# Checks that both runners' SHA256SUMS agree and that each file matches them, then copies the files to
# contrib/chat-web/core/ and records the commit, the run and the hashes in core/CORE. Nothing is built here: hearthd
# stays Architecture: all and needs no Rust (plan 3.3).
#
# Local mode (a core release candidate whose CI run does not exist yet): build `wasm-bindgen --target web` of the core
# at <core commit> yourself and point this at the output directory:
#   contrib/chat-web/import-core.sh --local <dir with hearth_chat_wasm.js and hearth_chat_wasm_bg.wasm> <core commit> <version>
# CORE then says `ci_run local-build`: NOT the reproducible CI build. Re-import from the core's CI run before a release.
set -euo pipefail
local_mode=0
if [ "${1:-}" = "--local" ]; then local_mode=1; shift; fi
src=${1:?the directory gh run download wrote (build-a/ and build-b/ in it), or with --local the wasm-bindgen output}
commit=${2:?the core commit the run built}
if [ $local_mode = 1 ]; then run=local-build; version=${3:?the core version (the workspace version in its Cargo.toml)}
else run=${3:?the CI run id}; version=${4:?the core version (the workspace version in its Cargo.toml)}; fi
here=$(cd "$(dirname "$0")" && pwd)
dst="$here/core"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "the commit is 40 hex digits" >&2; exit 1; }
if [ $local_mode = 1 ]; then
  mkdir -p "$src/build-a/out"
  for f in hearth_chat_wasm.js hearth_chat_wasm_bg.wasm; do [ -f "$src/$f" ] || { echo "no $f in $src" >&2; exit 1; }; [ "$src/$f" -ef "$src/build-a/out/$f" ] || cp "$src/$f" "$src/build-a/out/$f"; done
  a="$src/build-a/SHA256SUMS-a"
  ( cd "$src/build-a/out" && sha256sum hearth_chat_wasm.js hearth_chat_wasm_bg.wasm ) > "$a"
else
  a="$src/build-a/SHA256SUMS-a"; b="$src/build-b/SHA256SUMS-b"
  [ -f "$a" ] && [ -f "$b" ] || { echo "no SHA256SUMS-a/-b under $src: not a core CI download" >&2; exit 1; }
  diff -q "$a" "$b" >/dev/null || { echo "the two runners' builds differ: not reproducible, refused" >&2; exit 1; }
fi
mkdir -p "$dst"
{
  echo "# hearth-chat-core's browser build in this web client (written by import-core.sh; do not edit)"
  echo "core_commit $commit"
  echo "core_repo https://github.com/permittivity2/hearth-chat-core"
  echo "core_version $version"
  echo "ci_run $run"
} > "$dst/CORE.new"
for f in hearth_chat_wasm.js hearth_chat_wasm_bg.wasm; do
  want=$(awk -v f="$f" '$2 == f {print $1}' "$a")
  [ -n "$want" ] || { echo "$f is not in SHA256SUMS" >&2; exit 1; }
  got=$(sha256sum "$src/build-a/out/$f" | cut -d' ' -f1)
  [ "$got" = "$want" ] || { echo "$f: $got is not $want" >&2; exit 1; }
  install -m 0644 "$src/build-a/out/$f" "$dst/$f"
  echo "sha256 $want $f" >> "$dst/CORE.new"
done
mv "$dst/CORE.new" "$dst/CORE"
cat "$dst/CORE"
