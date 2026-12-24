#!/usr/bin/env bash
# Packages a built Worker (crates/instant-worker/build, from
# `worker-build --emscripten --release`) as the release asset that
# deploy/cloudflare/scripts/fetch-worker.mjs downloads:
#   <out-dir>/instant-worker-wasm.tar.gz
#   <out-dir>/instant-worker-wasm.tar.gz.sha256   (sha256sum format)
# Usage: scripts/package-worker.sh <out-dir>
set -euo pipefail
OUT="${1:?usage: package-worker.sh <out-dir>}"
BUILD="$(cd "$(dirname "$0")/.." && pwd)/crates/instant-worker/build"
NAME=instant-worker-wasm.tar.gz

for f in index.js index_bg.wasm; do
  if [ ! -s "$BUILD/$f" ]; then
    echo "missing $BUILD/$f: run worker-build --emscripten --release in crates/instant-worker first" >&2
    exit 1
  fi
done

mkdir -p "$OUT"
# ustar and fixed metadata: the unpacker is a few lines of Node, and the same
# build always gives the same archive.
tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
  -C "$BUILD" -cf - . | gzip -9n > "$OUT/$NAME"
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256" && cat "$NAME.sha256")
tar -tzvf "$OUT/$NAME"
