#!/bin/sh
# Installs ento on Linux (amd64, arm64, armv7) from its newest release:
#   curl -fsSL https://entowire.com/dist/install.sh | sh
# It installs the .deb or .rpm package, or the plain binary as /usr/local/bin/ento on other
# distributions, after checking the release's signature. With a package it also adds the repository that
# updates come from, unless ENTO_NO_REPO is set. An ento that is already installed checks it
# with the release keys it knows. On a first installation the downloaded ento checks itself, which finds
# a damaged or mixed-up download but cannot protect from a false site. It starts nothing.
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

    if command -v ento >/dev/null 2>&1; then
        old=$(ento --version | awk '{ print $2 }')
        [ "$old" != "$version" ] || { echo "ento $version is already installed."; exit 0; }
        newest=$(printf '%s\n' "$old" "$version" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n1)
        [ "$newest" = "$version" ] || die "ento $old is installed, which is newer than $version; nothing was changed"
    fi

    # The first folder where a downloaded program may run (/tmp is sometimes mounted noexec).
    tmp=
    for dir in "${TMPDIR:-/tmp}" /var/tmp "$HOME"; do
        tmp=$(mktemp -d "$dir/ento-install.XXXXXX" 2>/dev/null) || continue
        printf '#!/bin/sh\n' >"$tmp/try" && chmod +x "$tmp/try"
        "$tmp/try" 2>/dev/null && break
        rm -rf "$tmp"
        tmp=
    done
    [ -n "$tmp" ] || die "no folder here lets a downloaded program run; set TMPDIR to one that does"
    trap 'rm -rf "$tmp"' EXIT
    echo "Downloading ento $version ($file)"
    curl -fsSL -o "$tmp/ento.release" "$base/$version/ento-$version.release"
    curl -fsSL -o "$tmp/$file" "$base/$version/$file"
    check=ento
    if ! ento release --help 2>/dev/null | grep 'ento release verify' >/dev/null; then
        check=$tmp/ento-linux-$arch
        [ -e "$check" ] || curl -fsSL -o "$check" "$base/$version/ento-linux-$arch"
        chmod +x "$check"
    fi
    # Updates come from the package repository: apt before 2.3.10 cannot read a source with its keys in it.
    repo=
    if [ -z "${ENTO_NO_REPO:-}" ]; then
        if [ "$kind" = deb ] && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' apt 2>/dev/null || echo 0)" ge 2.3.10; then
            repo=ento.sources
        elif [ "$kind" = rpm ] && [ -d /etc/yum.repos.d ]; then
            repo="ento.repo ento.asc"
        fi
    fi
    set -- "$tmp/$file"
    for f in $repo; do
        curl -fsSL -o "$tmp/$f" "$base/$version/$f"
        set -- "$@" "$tmp/$f"
    done
    if [ "$kind" = binary ]; then
        for f in LICENSE NOTICES; do
            curl -fsSL -o "$tmp/$f" "$base/$version/$f"
            set -- "$@" "$tmp/$f"
        done
    fi
    "$check" release verify --version "$version" "$tmp/ento.release" "$@" ||
        die "the release's signature is not valid; nothing was installed"

    case "$kind" in
        deb) $as_root dpkg -i "$tmp/$file" ;;
        # The release's signature, checked above, covers the package. It has none of its own, which rpm 6.1 asks for.
        rpm) $as_root rpm -U --nosignature "$tmp/$file" ;;
        binary)
            $as_root install -m 0755 "$tmp/$file" "$to.new"
            $as_root mv -f "$to.new" "$to"
            echo "$version" | $as_root tee "$to.version" >/dev/null
            $as_root mkdir -p /usr/local/share/doc/ento
            $as_root install -m 0644 "$tmp/LICENSE" "$tmp/NOTICES" /usr/local/share/doc/ento/
            ;;
    esac
    # One that is there stays as it is: it may have been changed or turned off.
    add() { [ -e "$2" ] || { $as_root mkdir -p "${2%/*}" && $as_root install -m 0644 "$tmp/$1" "$2" && echo "Added $2"; }; }
    case "$repo" in
        ento.sources) add ento.sources /etc/apt/sources.list.d/ento.sources ;;
        ento.repo*)
            add ento.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-ento
            add ento.repo /etc/yum.repos.d/ento.repo
            ;;
    esac
    echo
    echo "ento $version is installed. Nothing has been started."
    echo "  New network:       sudo ento init --address PUBLIC_HOST:7777 --name NAME"
    echo "  Existing network:  sudo ento join --name NAME 'ento://...'"
    [ "$kind" = binary ] && echo "  Then:              sudo ento up" ||
        echo "  Then:              sudo systemctl enable --now ento"
}
main
