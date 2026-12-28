#!/bin/bash
# Builds static ento binaries that run on any Linux. Usage: build-static.sh OUTPUT_DIR [x86_64|aarch64|armv7]...
# Default: x86_64, written as OUTPUT_DIR/ento; the others as OUTPUT_DIR/ento-ARCH. SRC=DIR builds another source folder.
# Works on a copy in a container with official Alpine and Rust packages only; does not touch target/.
set -e
HERE=$(cd "$(dirname "$0")" && pwd); SRC=$(cd "${SRC:-$HERE/..}" && pwd); mkdir -p "$1"; OUT=$(realpath "$1"); shift
[ $# = 0 ] && set -- x86_64
pids=; for a in "$@"; do
docker run --rm -v "$SRC":/in:ro -v "$OUT":/out -v "$HERE/build-in-container.sh":/build.sh:ro rust:alpine sh /build.sh $a $(id -u):$(id -g) & pids="$pids $!"; done
for p in $pids; do wait $p; done
