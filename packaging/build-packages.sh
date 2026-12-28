#!/bin/sh
# Builds .deb and .rpm packages from a prebuilt static binary using nfpm in a container.
# Usage: build-packages.sh --arch ARCH --binary FILE --out DIR [--version VER] [--release REL]
#
# ARCH accepts: x86_64|amd64, aarch64|arm64, armv7|armhf|armv7hl
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

# shellcheck source=pkg.env
. "$SCRIPT_DIR/pkg.env"

ARCH=""
BINARY=""
OUT_DIR=""
VERSION=""
RELEASE="1"

usage() {
    cat >&2 <<EOF
Usage: $0 --arch ARCH --binary FILE --out DIR [--version VER] [--release REL]

Options:
  --arch ARCH       Target architecture: x86_64|amd64, aarch64|arm64, armv7|armhf|armv7hl
  --binary FILE     Path to prebuilt static binary for ARCH
  --out DIR         Directory where .deb and .rpm packages will be written
  --version VER     Package version (default: version from Cargo.toml)
  --release REL     Package release/iteration number (default: 1)
EOF
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --arch)
            [ $# -ge 2 ] || usage
            ARCH=$2
            shift 2
            ;;
        --binary)
            [ $# -ge 2 ] || usage
            BINARY=$2
            shift 2
            ;;
        --out)
            [ $# -ge 2 ] || usage
            OUT_DIR=$2
            shift 2
            ;;
        --version)
            [ $# -ge 2 ] || usage
            VERSION=$2
            shift 2
            ;;
        --release)
            [ $# -ge 2 ] || usage
            RELEASE=$2
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage
            ;;
    esac
done

[ -n "$ARCH" ] && [ -n "$BINARY" ] && [ -n "$OUT_DIR" ] || usage
[ -f "$BINARY" ] || { echo "error: binary not found: $BINARY" >&2; exit 1; }

if [ -z "$VERSION" ]; then
    VERSION=$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' "$ROOT_DIR/Cargo.toml")
    [ -n "$VERSION" ] || { echo "error: could not read version from $ROOT_DIR/Cargo.toml" >&2; exit 1; }
fi

case "$ARCH" in
    x86_64|amd64)
        NFPM_ARCH="amd64"
        EXPECT_ELF_MACHINE="62"
        ;;
    aarch64|arm64)
        NFPM_ARCH="arm64"
        EXPECT_ELF_MACHINE="183"
        ;;
    armv7|armhf|armv7hl)
        NFPM_ARCH="arm7"
        EXPECT_ELF_MACHINE="40"
        ;;
    *)
        echo "error: unsupported arch '$ARCH' (expected x86_64|amd64, aarch64|arm64, or armv7|armhf|armv7hl)" >&2
        exit 1
        ;;
esac

# Verify ELF magic and e_machine match the requested architecture.
if command -v od >/dev/null 2>&1; then
    MAGIC=$(od -An -tx1 -N4 "$BINARY" | tr -d ' \n')
    if [ "$MAGIC" != "7f454c46" ]; then
        echo "error: $BINARY is not an ELF binary" >&2
        exit 1
    fi
    ELF_MACHINE=$(od -An -tu2 -j18 -N2 "$BINARY" | tr -d ' \n')
    if [ "$ELF_MACHINE" != "$EXPECT_ELF_MACHINE" ]; then
        echo "error: $BINARY has ELF machine $ELF_MACHINE, expected $EXPECT_ELF_MACHINE for $ARCH" >&2
        exit 1
    fi
fi

mkdir -p "$OUT_DIR"
OUT_ABS=$(CDPATH= cd -- "$OUT_DIR" && pwd)

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/ento-pkg.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/scripts" "$STAGE/units" "$STAGE/out"

cp "$BINARY" "$STAGE/$NAME"
chmod 0755 "$STAGE/$NAME"

# The packaged units are systemd/ento*.service with the packaged path.
sed -e "s|/usr/local/bin/ento|/usr/bin/${NAME}|g" \
    -e "s|ento|${NAME}|g" \
    "$ROOT_DIR/systemd/ento.service" > "$STAGE/units/${NAME}.service"

sed -e "s|/usr/local/bin/ento|/usr/bin/${NAME}|g" \
    -e "s|ento|${NAME}|g" \
    "$ROOT_DIR/systemd/ento@.service" > "$STAGE/units/${NAME}@.service"

sed -e "s|@NAME@|${NAME}|g" "$SCRIPT_DIR/README.md.in" > "$STAGE/README.md"
cp "$ROOT_DIR/LICENSE" "$ROOT_DIR/NOTICES" "$STAGE/"

for s in preinstall postinstall preremove postremove; do
    sed -e "s|@NAME@|${NAME}|g" "$SCRIPT_DIR/scripts/${s}.sh.in" > "$STAGE/scripts/${s}.sh"
    chmod 0755 "$STAGE/scripts/${s}.sh"
done

cat > "$STAGE/nfpm.yaml" <<EOF
name: "${NAME}"
arch: "${NFPM_ARCH}"
platform: "linux"
version: "${VERSION}"
release: "${RELEASE}"
section: "${SECTION}"
priority: "${PRIORITY}"
maintainer: "${MAINTAINER}"
description: "${DESCRIPTION}"
homepage: "${HOMEPAGE}"
license: "${LICENSE}"
contents:
  - src: "/work/${NAME}"
    dst: "/usr/bin/${NAME}"
    file_info:
      mode: 0755
      owner: root
      group: root
  - src: "/work/units/${NAME}.service"
    dst: "/usr/lib/systemd/system/${NAME}.service"
    file_info:
      mode: 0644
      owner: root
      group: root
  - src: "/work/units/${NAME}@.service"
    dst: "/usr/lib/systemd/system/${NAME}@.service"
    file_info:
      mode: 0644
      owner: root
      group: root
  - dst: "/usr/share/doc/${NAME}"
    type: dir
    file_info:
      mode: 0755
      owner: root
      group: root
  - src: "/work/README.md"
    dst: "/usr/share/doc/${NAME}/README.md"
    file_info:
      mode: 0644
      owner: root
      group: root
  - src: "/work/LICENSE"
    dst: "/usr/share/doc/${NAME}/LICENSE"
    file_info:
      mode: 0644
      owner: root
      group: root
  - src: "/work/NOTICES"
    dst: "/usr/share/doc/${NAME}/NOTICES"
    file_info:
      mode: 0644
      owner: root
      group: root
scripts:
  preinstall: "/work/scripts/preinstall.sh"
  postinstall: "/work/scripts/postinstall.sh"
  preremove: "/work/scripts/preremove.sh"
  postremove: "/work/scripts/postremove.sh"
EOF

for pkg in deb rpm; do
    docker run --rm --network none \
        -u "$(id -u):$(id -g)" \
        -v "$STAGE:/work" \
        -w /work \
        "$NFPM_IMAGE" \
        package -p "$pkg" -f /work/nfpm.yaml -t /work/out
done

for f in "$STAGE"/out/*; do
    base=$(basename "$f")
    mv -f "$f" "$OUT_ABS/$base"
    echo "$OUT_ABS/$base"
done
