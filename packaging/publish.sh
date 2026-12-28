#!/bin/bash
# Publishes the newest release, dist/VERSION/, at https://entowire.com/dist/, which is also an apt and a dnf
# repository of it. ENTO_SITE is the checkout of the site. ENTO_REPO_KEY holds the key that signs its indexes.
# Usage: ENTO_SITE=DIR packaging/publish.sh VERSION
set -euo pipefail
cd "$(dirname "$0")/.."
v=${1:?usage: packaging/publish.sh VERSION}; site=${ENTO_SITE:?set ENTO_SITE to the checkout of the site}
[ -n "${ENTO_REPO_KEY:-}" ] || { echo "set ENTO_REPO_KEY to the key of the package repositories" >&2; exit 1; }
[ -x "$site/scripts/publish-site.sh" ] || { echo "$site is not the site's checkout" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/v$v" >/dev/null || { echo "there is no tag v$v" >&2; exit 1; }
(cd "dist/$v" && sha256sum -c --quiet SHA256SUMS &&
  ./ento-linux-amd64 release verify --version "$v" "ento-$v.release" $(awk '$2 !~ /[.]release$/ { print $2 }' SHA256SUMS) >/dev/null)
to=$site/site/dist; mkdir -p "$to"
cp -r "dist/$v" "$to/"
packaging/repos.sh "$to" "$v" "dist/$v/ento.asc"
unset ENTO_REPO_KEY
git show "v$v:packaging/install.sh" >"$to/install.sh"
echo "$v" >"$to/latest.txt"
git show "v$v:protocol/protocol.md" >"$site/site/protocol.md"
git show "v$v:protocol/protocol.html" >"$site/site/protocol.html"
exec "$site/scripts/publish-site.sh"
