#!/bin/sh
# Builds the container image from a prebuilt static binary.
# Usage: build-image.sh --arch amd64|arm64 --binary FILE [--tag TAG]
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ARCH="" BINARY="" TAG=""
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || { echo "error: missing value for $1" >&2; exit 2; }
    case "$1" in
        --arch) ARCH=$2 ;;
        --binary) BINARY=$2 ;;
        --tag) TAG=$2 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
    shift 2
done
case "$ARCH" in
    amd64) MACHINE=62 ;;
    arm64) MACHINE=183 ;;
    *) echo "error: --arch must be amd64 or arm64" >&2; exit 2 ;;
esac
# shellcheck source=../pkg.env
. "$HERE/../pkg.env"
[ -f "$BINARY" ] || { echo "error: binary not found: $BINARY" >&2; exit 2; }
if [ "$(od -An -tx1 -N4 "$BINARY" | tr -d ' \n')" != 7f454c46 ] ||
    [ "$(od -An -tu2 -j18 -N2 "$BINARY" | tr -d ' \n')" != "$MACHINE" ]; then
    echo "error: $BINARY is not a Linux binary for $ARCH" >&2
    exit 1
fi
VERSION=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' "$HERE/../../Cargo.toml")
[ -n "$TAG" ] || TAG="$NAME:$VERSION"
CTX=$(mktemp -d "${TMPDIR:-/tmp}/ento-image.XXXXXX")
trap 'rm -rf "$CTX"' EXIT
install -m 0755 "$BINARY" "$CTX/$NAME-$ARCH"
install -m 0644 "$HERE/../../LICENSE" "$HERE/../../NOTICES" "$CTX/"
sed "s|ento|$NAME|g" "$HERE/Dockerfile" >"$CTX/Dockerfile"
docker build -q --network none --platform "linux/$ARCH" --build-arg "TARGETARCH=$ARCH" \
    --label "org.opencontainers.image.title=$NAME" \
    --label "org.opencontainers.image.version=$VERSION" \
    --label "org.opencontainers.image.licenses=$LICENSE" \
    --label "org.opencontainers.image.url=$HOMEPAGE" \
    -t "$TAG" "$CTX" >/dev/null
echo "$TAG"
