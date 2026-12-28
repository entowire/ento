#!/bin/bash
# Publishes the newest release, dist/VERSION/, at https://entowire.com/dist/. ENTO_SITE is the checkout of the site.
# Usage: ENTO_SITE=DIR packaging/publish.sh VERSION
set -euo pipefail
cd "$(dirname "$0")/.."
v=${1:?usage: packaging/publish.sh VERSION}; site=${ENTO_SITE:?set ENTO_SITE to the checkout of the site}
[ -x "$site/scripts/publish-site.sh" ] || { echo "$site is not the site's checkout" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/v$v" >/dev/null || { echo "there is no tag v$v" >&2; exit 1; }
(cd "dist/$v" && sha256sum -c --quiet SHA256SUMS &&
  ./ento-linux-amd64 release verify --version "$v" "ento-$v.release" $(awk '$2 !~ /[.]release$/ { print $2 }' SHA256SUMS) >/dev/null)
to=$site/site/dist; mkdir -p "$to"
cp -r "dist/$v" "$to/"
git show "v$v:packaging/install.sh" >"$to/install.sh"
echo "$v" >"$to/latest.txt"
git show "v$v:protocol/protocol.md" >"$site/site/protocol.md"
git show "v$v:protocol/protocol.html" >"$site/site/protocol.html"
exec "$site/scripts/publish-site.sh"
