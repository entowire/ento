#!/bin/bash
# Builds the release of the version in Cargo.toml, from a clean commit, into dist/VERSION/ and tags it:
# static binaries, .deb and .rpm packages, the files that add their repositories, container images, the installer for Windows, the Android app, the source, SHA256SUMS, and
# ento-VERSION.release, which names them all and is signed with a release key: the SSH agents in
# ENTO_RELEASE_AGENTS (colon-separated) must hold both keys of one pair; the FIDO2 key needs a touch.
# The app's signing key must be in the environment, as android/build.sh describes.
# Usage: packaging/release.sh [DIR_WITH_BINARIES]   (binaries that check/build-static.sh already made from this source)
set -euo pipefail
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || { echo "commit the changes first" >&2; exit 1; }
v=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' Cargo.toml); out=dist/$v
! git rev-parse -q --verify "refs/tags/v$v" >/dev/null || { echo "v$v is already tagged" >&2; exit 1; }
[ ! -e "$out" ] || { echo "$out already exists" >&2; exit 1; }
packaging/notices.py --check
[ -s packaging/ento.asc ] || { echo "packaging/ento.asc, the keys of the package repositories, is missing" >&2; exit 1; }
[ -n "${ENTO_ANDROID_KEYSTORE_B64:-}" ] || { echo "the key that signs the Android app is missing (see android/build.sh)" >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
bin=${1:-$tmp}; [ $# = 1 ] || check/build-static.sh "$bin" x86_64 aarch64 armv7
[ "$("$bin/ento" --version)" = "ento $v" ] || { echo "the binary is not version $v" >&2; exit 1; }
# A release that is not finished, for example not signed, leaves nothing behind.
trap 'rm -rf "$tmp" "$out"' EXIT
mkdir -p "$out"
install -m 0755 "$bin/ento" "$out/ento-linux-amd64"
install -m 0755 "$bin/ento-aarch64" "$out/ento-linux-arm64"
install -m 0755 "$bin/ento-armv7" "$out/ento-linux-armv7"
for a in amd64 arm64 armv7; do packaging/build-packages.sh --arch $a --binary "$out/ento-linux-$a" --out "$out" >/dev/null; done
for a in amd64 arm64; do
  packaging/container/build-image.sh --arch $a --binary "$out/ento-linux-$a" >/dev/null
  docker tag "ento:$v" ento:latest
  docker save "ento:$v" ento:latest | gzip -9n >"$out/ento-container-$v-$a.tar.gz"
done
packaging/repo-files.sh "$out"
packaging/windows/build.sh "$out/ento-$v-windows-amd64.msi" >/dev/null
android/build.sh "$out/ento-$v.apk" >/dev/null
cp LICENSE NOTICES "$out/"
git archive --format=tar.gz --prefix="ento-$v/" -o "$out/ento-$v-source.tar.gz" HEAD
files=("$out"/*)
"$out/ento-linux-amd64" release make --version "$v" --out "$tmp/release" "${files[@]}"
mv "$tmp/release" "$out/ento-$v.release"
"$out/ento-linux-amd64" release verify --version "$v" "$out/ento-$v.release" "${files[@]}" >/dev/null
(cd "$out" && sha256sum -- * >"$tmp/SHA256SUMS" && mv "$tmp/SHA256SUMS" . && sha256sum -c --quiet SHA256SUMS)
git tag -a "v$v" -m "ento $v"
trap 'rm -rf "$tmp"' EXIT
echo "$out is ready and tagged v$v"
