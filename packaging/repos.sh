#!/bin/bash
# Makes DIR, which holds the packages of a version in DIR/VERSION/, an apt and a dnf repository of that
# version: DIR/dists/, DIR/repodata/, and ento.sources and ento.repo, which point a system at them. The
# indexes are signed with a package key in the SSH agents of ENTO_RELEASE_AGENTS (packaging/openpgp.py).
# The packages stay where they are; the signed indexes hold their SHA-256.
# Usage: packaging/repos.sh DIR VERSION [CERTIFICATES] [URL]   (needs apt-ftparchive and Docker)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=$(realpath "$1"); v=$2; certs=$(realpath "${3:-$here/ento.asc}"); url=${4:-https://entowire.com/dist}
[ -d "$dir/$v" ] || { echo "$dir/$v does not exist" >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# apt
for a in amd64 arm64 armhf; do
  mkdir -p "$tmp/dists/stable/main/binary-$a"
  (cd "$dir" && apt-ftparchive -a "$a" packages "$v") >"$tmp/dists/stable/main/binary-$a/Packages"
  grep -q "^Filename: $v/ento_$v-1_$a.deb\$" "$tmp/dists/stable/main/binary-$a/Packages" || { echo "no package for $a" >&2; exit 1; }
  gzip -9nk "$tmp/dists/stable/main/binary-$a/Packages"
done
(cd "$tmp/dists/stable" && apt-ftparchive -o APT::FTPArchive::Release::Origin=ento -o APT::FTPArchive::Release::Label=ento \
  -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
  -o "APT::FTPArchive::Release::Architectures=amd64 arm64 armhf" -o APT::FTPArchive::Release::Components=main release .) >"$tmp/Release"
"$here/openpgp.py" clearsign "$certs" "$tmp/Release" >"$tmp/dists/stable/InRelease"

# dnf
docker image inspect ento-createrepo:2 >/dev/null 2>&1 ||
  printf 'FROM debian:12-slim\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends createrepo-c rpm-common >/dev/null\n' |
  docker build -q -t ento-createrepo:2 - >/dev/null
(cd "$dir" && ls "$v"/*.rpm) >"$tmp/rpms"
mkdir "$tmp/rpm"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$dir:/in:ro" -v "$tmp:/tmp/out" ento-createrepo:2 \
  createrepo_c -q --no-database --general-compress-type gz -i /tmp/out/rpms -o /tmp/out/rpm /in
"$here/openpgp.py" detach "$certs" "$tmp/rpm/repodata/repomd.xml" >"$tmp/rpm/repodata/repomd.xml.asc"

rm -rf "$dir/dists" "$dir/repodata"
mv "$tmp/dists" "$tmp/rpm/repodata" "$dir/"
"$here/repo-files.sh" "$dir" "$certs" "$url"
