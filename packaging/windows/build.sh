#!/bin/bash
# Builds the installer for Windows on 64-bit x86. Usage: packaging/windows/build.sh OUTPUT.msi
# It holds ento.exe, which is built here in a container, and the Wintun driver as its authors signed it.
# ENTO_BUILD_CACHE=DIR keeps the compiled crates and the driver there for the next build. Needs Docker, curl and unzip.
set -euo pipefail
WINTUN=0.14.1 WINTUN_SHA256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
out=$(realpath -m "${1:?usage: packaging/windows/build.sh OUTPUT.msi}")
here=$(cd "$(dirname "$0")" && pwd); root=$(realpath "$here/../..")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; mkdir "$tmp/msi" "$tmp/wintun"
cache=${ENTO_BUILD_CACHE:-$tmp/cache}/windows; mkdir -p "$cache/target"; cache=$(realpath "$cache"); zip=$cache/wintun-$WINTUN.zip
sum() { echo "$WINTUN_SHA256  $zip" | sha256sum -c --quiet; }
[ -e "$zip" ] || curl -fsSLo "$zip" "https://www.wintun.net/builds/wintun-$WINTUN.zip"
sum || { rm -f "$zip"; exit 1; }
unzip -q "$zip" -d "$tmp/wintun"
cp "$tmp/wintun/wintun/bin/amd64/wintun.dll" "$here/ento.wxs" "$here/WINTUN-PERMISSION.txt" "$root/LICENSE" "$root/NOTICES" "$tmp/msi/"
cp "$tmp/wintun/wintun/LICENSE.txt" "$tmp/msi/wintun-LICENSE.txt"
. "$root/packaging/pkg.env"
v=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' "$root/Cargo.toml")
docker run --rm -v "$root":/in:ro -v "$cache/target":/src/target -v "$tmp/msi":/msi -v "$here/build-in-container.sh":/build.sh:ro \
  rust:slim bash /build.sh "$(id -u):$(id -g)" "$v" "${MAINTAINER% <*}" "$DESCRIPTION" "$HOMEPAGE"
mkdir -p "$(dirname "$out")"; cp "$tmp/msi/ento.msi" "$out"; echo "$out"
