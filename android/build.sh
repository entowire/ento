#!/bin/bash
# Builds the Android app. Usage: android/build.sh OUTPUT.apk [--debug]
# Release: for 64-bit ARM phones, with the version of Cargo.toml, signed with the key in ENTO_ANDROID_KEYSTORE_B64
# (a PKCS#12 keystore with the key "ento") and ENTO_ANDROID_KEYSTORE_PASSWORD. The certificate must be the one in
# android/signing.sha256. Without these variables the output is not signed, and Android does not install it.
# --debug: also for the x86_64 emulator, signed with Gradle's debug key.
# ENTO_BUILD_CACHE=DIR keeps the compiled crates there for the next build.
# Needs Docker, and in ANDROID_TOOLCHAIN (default ~/opt/android) a JDK (jdk/), the SDK (sdk/) and Gradle.
set -euo pipefail
GRADLE=9.8.0 TOOLS=36.0.0 NDK=28.2.13676358 API=29
out=$(realpath -m "${1:?usage: android/build.sh OUTPUT.apk [--debug]}"); debug=${2:-}
here=$(cd "$(dirname "$0")" && pwd); root=$(dirname "$here")
dir=${ANDROID_TOOLCHAIN:-$HOME/opt/android}; export JAVA_HOME=$dir/jdk ANDROID_HOME=$dir/sdk PATH=$dir/jdk/bin:$PATH
for p in "$JAVA_HOME/bin/java" "$dir/gradle-$GRADLE/bin/gradle" "$ANDROID_HOME/build-tools/$TOOLS/apksigner" "$ANDROID_HOME/ndk/$NDK"; do
  [ -e "$p" ] || { echo "missing: $p" >&2; exit 1; }
done
v=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' "$root/Cargo.toml"); IFS=. read -r a b c <<<"$v"
abis="arm64-v8a"; [ -z "$debug" ] || abis="arm64-v8a x86_64"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; mkdir "$tmp/libs" "$tmp/assets"
pids=; for abi in $abis; do
  cache=(); [ -z "${ENTO_BUILD_CACHE:-}" ] || { mkdir -p "$ENTO_BUILD_CACHE/$abi"; cache=(-v "$(realpath "$ENTO_BUILD_CACHE/$abi")":/src/target); }
  docker run --rm "${cache[@]}" -v "$root":/in:ro -v "$ANDROID_HOME/ndk/$NDK":/ndk:ro -v "$tmp/libs":/out -v "$here/build-in-container.sh":/build.sh:ro \
    rust:slim bash /build.sh $abi $API "$(id -u):$(id -g)" & pids="$pids $!"
done
for p in $pids; do wait $p; done
cp "$root/LICENSE" "$root/NOTICES" "$tmp/assets/"
# Gradle works on a copy, so nothing is written next to the source.
mkdir "$tmp/app"; (cd "$here" && cp -r app build.gradle settings.gradle gradle.properties "$tmp/app/")
export ENTO_VERSION=$v ENTO_VERSION_CODE=$((a * 1000000 + b * 1000 + c)) ENTO_JNI_LIBS=$tmp/libs ENTO_ASSETS=$tmp/assets
gradle() { "$dir/gradle-$GRADLE/bin/gradle" -p "$tmp/app" --quiet --offline --no-daemon "$1"; }
apks=$tmp/app/app/build/outputs/apk; bin=$ANDROID_HOME/build-tools/$TOOLS
if [ -n "$debug" ]; then gradle assembleDebug; cp "$apks/debug/app-debug.apk" "$out"; echo "$out (debug key)"; exit; fi
gradle assembleRelease
"$bin/zipalign" -f -P 16 4 "$apks/release/app-release-unsigned.apk" "$tmp/aligned.apk"
if [ -z "${ENTO_ANDROID_KEYSTORE_B64:-}" ]; then cp "$tmp/aligned.apk" "$out"; echo "$out (NOT signed)"; exit; fi
keys=$(mktemp -d /dev/shm/ento-android.XXXXXX); trap 'rm -rf "$tmp" "$keys"' EXIT
base64 -d <<<"$ENTO_ANDROID_KEYSTORE_B64" >"$keys/release.p12"
"$bin/apksigner" sign --ks "$keys/release.p12" --ks-key-alias ento --ks-pass env:ENTO_ANDROID_KEYSTORE_PASSWORD \
  --v4-signing-enabled false --out "$tmp/signed.apk" "$tmp/aligned.apk"
got=$("$bin/apksigner" verify --print-certs "$tmp/signed.apk" | sed -n 's/.*certificate SHA-256 digest: //p' | head -1)
[ "$got" = "$(cat "$here/signing.sha256")" ] || { echo "signed by $got, which is not the key in signing.sha256" >&2; exit 1; }
cp "$tmp/signed.apk" "$out"; echo "$out (signed)"
