#!/bin/bash
# Installs and upgrades ento from the apt and dnf repositories that packaging/repos.sh makes, with throwaway
# keys, in containers of ten systems, five at a time. Usage: repos.sh DIR_WITH_BINARIES (from build-static.sh)   Takes about 90 s.
# The first index is signed with one key and the next with the other. A changed index and one signed with an
# unknown key must be refused.
cd "$(dirname "$0")/.."; B=$(realpath $1); W=$(mktemp -d /tmp/entorepo.XXXX); IP=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'); PORT=8099
trap 'kill $(cat $W/pids) 2>/dev/null; rm -rf $W' EXIT
for k in 1 2 3; do ssh-keygen -q -t ed25519 -N '' -C '' -f $W/k$k; ssh-agent -a $W/ag$k | grep -oP 'PID=\K[0-9]+' >>$W/pids; SSH_AUTH_SOCK=$W/ag$k ssh-add -q $W/k$k
ENTO_RELEASE_AGENTS=$W/ag$k packaging/openpgp.py cert $W/k$k.pub "lab key $k" 1766900000 >$W/k$k.asc; done; cat $W/k1.asc $W/k2.asc >$W/keys.asc
mkdir -p $W/www/{old,new,changed,unknown}
make() { local d=$W/www/$1 v=$2 key=$3 certs=$4 a; mkdir -p $d/$v; for a in amd64: arm64:-aarch64 armv7:-armv7; do packaging/build-packages.sh --arch ${a%:*} --binary $B/ento${a#*:} --out $d/$v --version $v >/dev/null; done
ENTO_RELEASE_AGENTS=$W/ag$key packaging/repos.sh $d $v $certs http://$IP:$PORT/now >$W/log 2>&1 || { cat $W/log; exit 1; }; }
make old 0.1.0 1 $W/keys.asc & a=$!; make new 0.2.0 2 $W/keys.asc & b=$!; make unknown 0.3.0 3 $W/k3.asc & wait $a && wait $b && wait $! || exit 1
cp -r $W/www/new/. $W/www/changed/; mv $W/www/changed/0.2.0 $W/www/changed/0.4.0
sed -i 's/^Label: ento/Label: other/' $W/www/changed/dists/stable/InRelease; sed -i 's/<revision>.*</<revision>4000000000</' $W/www/changed/repodata/repomd.xml
# The path says which one a container sees: /now/SYSTEM/... would need a URL for each, so each has its own link.
python3 - $W/www $IP $PORT >/dev/null 2>&1 <<'P' &
import http.server, sys, os
root, ip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
stage = {}
class H(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        return os.path.join(root, stage.get(self.client_address[0], "old"), path.split("?")[0].split("/now/", 1)[-1].lstrip("/"))
    def do_GET(self):
        if self.path.startswith("/stage/"):
            stage[self.client_address[0]] = self.path[7:]; self.send_response(204); self.end_headers(); return
        super().do_GET()
http.server.ThreadingHTTPServer((ip, port), H).serve_forever()
P
echo $! >>$W/pids; sleep 1
cat >$W/in.sh <<S
U=http://$IP:$PORT; stage() { exec 3<>/dev/tcp/$IP/$PORT; printf 'GET /stage/%s HTTP/1.0\r\n\r\n' \$1 >&3; cat <&3 >/dev/null; exec 3>&-; }
ok() { local m=\$1; shift; if "\$@" >/tmp/o 2>&1; then echo "ok    \$m"; else echo "FAIL  \$m: \$(tail -4 /tmp/o | tr '\n' ' ' | cut -c1-400)"; bad=1; fi; }
version() { [ "\$( (dpkg-query -W -f '\${Version}' ento || rpm -q --qf '%{VERSION}-%{RELEASE}' ento) 2>/dev/null)" = \$1-1 ]; }
if command -v apt-get >/dev/null; then cp /f/ento.sources /etc/apt/sources.list.d/; rm -f /etc/apt/sources.list.d/{debian,ubuntu}.sources /etc/apt/sources.list
export DEBIAN_FRONTEND=noninteractive; up() { apt-get update 2>&1 | tee /tmp/u; ! grep -qE '^(W|E|Err)' /tmp/u; }; in="apt-get install -y"; upg="apt-get upgrade -y"
else cp /f/ento.repo /etc/yum.repos.d/; mkdir -p /etc/pki/rpm-gpg; cp /f/ento.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-ento; D="dnf -y --disablerepo=* --enablerepo=ento"; up() { \$D clean all && \$D makecache --setopt=ento.skip_if_unavailable=0 2>&1 | tee /tmp/u; [ \${PIPESTATUS[0]} = 0 ]; }; in="\$D install"; upg="\$D upgrade"; fi
bad=0; stage old; ok "read the index" up; ok "install" \$in ento; ok "it is the old version" version 0.1.0
stage changed; if up >/dev/null 2>&1; then echo "FAIL  a changed index is accepted: \$(tail -5 /tmp/u)"; bad=1; else echo "ok    a changed index is refused"; fi; \$upg >/dev/null 2>&1; ok "nothing changed" version 0.1.0
stage unknown; if up >/dev/null 2>&1; then echo "FAIL  an unknown key is accepted: \$(tail -5 /tmp/u)"; bad=1; else echo "ok    an unknown key is refused"; fi; \$upg >/dev/null 2>&1; ok "nothing changed" version 0.1.0
stage new; ok "read the new index, signed with the other key" up; ok "upgrade" \$upg; ok "it is the new version" version 0.2.0
[ \$bad = 0 ] && echo "ALL OK"
S
run() { local n=${1//[:\/]/-}; docker run --rm -v $W/www/old:/f:ro -v $W/in.sh:/in.sh:ro $1 bash /in.sh >$W/out-$n 2>&1; }
S="debian:12-slim debian:13-slim ubuntu:22.04 ubuntu:24.04 fedora:44 almalinux:8 almalinux:9 almalinux:10 rockylinux/rockylinux:9 rockylinux/rockylinux:10"
for i in $S; do docker image inspect $i >/dev/null 2>&1 || docker pull -q $i >/dev/null & done; wait $(jobs -p | tail -n +2) 2>/dev/null
set -- $S; while [ $# -gt 0 ]; do p=; for i in "${@:1:5}"; do run $i & p="$p $!"; done; wait $p; shift $(($#<5?$#:5)); done
for i in $S; do n=${i//[:\/]/-}; if grep -q "ALL OK" $W/out-$n; then echo "ALL OK $i"; else echo "== $i"; cat $W/out-$n; fi; done
