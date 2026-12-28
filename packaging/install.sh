#!/bin/sh
# Installs ento on Linux (amd64, arm64, armv7) from its newest release:
#   curl -fsSL https://entowire.com/dist/install.sh | sh
# It installs the .deb or .rpm package, or the plain binary as /usr/local/bin/ento on other
# distributions, after checking the SHA-256 that the release lists. It starts nothing.
set -eu
main() {
    base=${ENTO_RELEASES:-https://entowire.com/dist}
    die() { echo "ento: $*" >&2; exit 1; }
    [ "$(uname -s)" = Linux ] || die "this program runs on Linux only"
    case "$(uname -m)" in
        x86_64 | amd64) arch=amd64 deb=amd64 rpm=x86_64 ;;
        aarch64 | arm64) arch=arm64 deb=arm64 rpm=aarch64 ;;
        armv7* | armv8l) arch=armv7 deb=armhf rpm=armv7hl ;;
        *) die "there is no release for $(uname -m)" ;;
    esac
    as_root=
    [ "$(id -u)" = 0 ] || as_root=sudo

    version=$(curl -fsSL "$base/latest.txt")
    case "$version" in
        '' | *[!0-9.]*) die "$base/latest.txt does not hold a version" ;;
    esac
    # A different program of the same name is left alone.
    kind=binary to=/usr/local/bin/ento file=ento-linux-$arch
    if command -v dpkg >/dev/null 2>&1; then
        kind=deb file=ento_$version-1_$deb.deb
    elif command -v rpm >/dev/null 2>&1; then
        kind=rpm file=ento-$version-1.$rpm.rpm
    fi
    for path in /usr/bin/ento /usr/local/bin/ento; do
        [ -e "$path" ] || continue
        case "$kind" in
            deb) dpkg -S "$path" >/dev/null 2>&1 && continue ;;
            rpm) rpm -qf "$path" >/dev/null 2>&1 && continue ;;
            binary) [ "$path" = "$to" ] && [ -e "$to.version" ] && continue ;;
        esac
        die "$path exists and was not installed by this installer or its packages; nothing was changed"
    done

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    echo "Downloading ento $version ($file)"
    curl -fsSL -o "$tmp/SHA256SUMS" "$base/$version/SHA256SUMS"
    curl -fsSL -o "$tmp/$file" "$base/$version/$file"
    want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
    got=$(sha256sum "$tmp/$file" | awk '{ print $1 }')
    [ -n "$want" ] && [ "$want" = "$got" ] || die "the SHA-256 of $file is wrong; nothing was installed"

    case "$kind" in
        deb) $as_root dpkg -i "$tmp/$file" ;;
        rpm) $as_root rpm -U "$tmp/$file" ;;
        binary)
            $as_root install -m 0755 "$tmp/$file" "$to.new"
            $as_root mv -f "$to.new" "$to"
            echo "$version" | $as_root tee "$to.version" >/dev/null
            ;;
    esac
    echo
    echo "ento $version is installed. Nothing has been started."
    echo "  New network:       sudo ento init --address PUBLIC_HOST:7777 --name NAME"
    echo "  Existing network:  sudo ento join --name NAME 'ento://...'"
    [ "$kind" = binary ] && echo "Then:                sudo ento up" ||
        echo "  Then:              sudo systemctl enable --now ento"
}
main
