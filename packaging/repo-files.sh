#!/bin/sh
# Writes into DIR what points a system at the package repositories: ento.sources for apt, with the keys in
# it, and ento.repo for dnf, with the keys in ento.asc. ento.repo names a local copy of that file, because dnf
# with -y takes any key from an address, also when someone else has replaced it there.
# Usage: packaging/repo-files.sh DIR [CERTIFICATES] [URL]
set -eu
certs=${2:-$(dirname "$0")/ento.asc}; url=${3:-https://entowire.com/dist}
{
    printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By:\n' "$url"
    sed 's/^$/./; s/^/ /' "$certs"
} >"$1/ento.sources"
cat >"$1/ento.repo" <<EOF
[ento]
name=ento
baseurl=$url
enabled=1
# The signed index holds the SHA-256 of every package.
repo_gpgcheck=1
gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-ento
EOF
cp "$certs" "$1/ento.asc"
