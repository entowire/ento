#!/bin/bash
# Device names (up --name-as) with systemd-resolved, /etc/hosts and broken setups, in two containers.
# Usage: names.sh STATIC_BINARY (needs images entolab:resolved = systemd + systemd-resolved + dnsutils, entolab:debian12). Takes about 1 min.
B=$(realpath $1); R=entonm-r; L=entonm-l; F=0; trap "docker rm -f $R $L >/dev/null 2>&1" EXIT; docker rm -f $R $L >/dev/null 2>&1
O="--cgroupns private --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt apparmor=unconfined --security-opt seccomp=unconfined --device /dev/net/tun -v $B:/usr/local/bin/ento:ro -e ENTO_PASSPHRASE=lab"
docker run -d --name $R $O --tmpfs /run --tmpfs /tmp entolab:resolved sh -c 'mount -o remount,rw /sys/fs/cgroup; exec /lib/systemd/systemd' >/dev/null || exit 1
docker run -d --name $L $O entolab:resolved sleep 600 >/dev/null || exit 1
r() { docker exec $R "$@"; }; l() { docker exec $L "$@"; }
ok() { local n=$1; shift; if "$@" >/tmp/names.out 2>&1; then echo "ok    $n"; else echo "FAIL  $n: $(head -c 300 /tmp/names.out)"; F=1; fi; }
has() { grep -qE -- "$1" <<<"$2" || { echo "$2"; return 1; }; }
hasnt() { ! has "$1" "$2" >/dev/null || { echo "$2"; return 1; }; }
for i in $(seq 40); do r systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 0.3; done
r sh -c 'mkdir -p /etc/systemd/resolved.conf.d; printf "[Resolve]\nDNSSEC=yes\nDNSOverTLS=yes\n" > /etc/systemd/resolved.conf.d/strict.conf; systemctl restart systemd-resolved; echo "nameserver 127.0.0.53" > /etc/resolv.conf'
A=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $R)
r ento -d /h init --name server --address $A:7777 --ipv4 100.111.0.0/24 --admin-key /a --recovery-key /ra >/dev/null; r ento -d /w init --name box --address $A:7778 --ipv4 100.112.0.0/24 --admin-key /b --recovery-key /rb >/dev/null
up() { docker exec -d $1 sh -c "exec ento -d $2 up $3 >$4 2>&1"; }
up $R /h "--name-as home" /tmp/h.log; up $R /w "--name-as work" /tmp/w.log; sleep 3
ok "bad label refused" has 'abel|invalid' "$(r ento -d /h up --name-as 'Bad_Name' 2>&1)"
ok "--hosts alone refused" has 'requires --name-as' "$(r ento -d /h up --hosts 2>&1)"
echo "== systemd-resolved, machine enforces DNSSEC and DNS over TLS, two networks"
ok "uses resolved" has 'home.internal via systemd-resolved' "$(r cat /tmp/h.log)"
ok "own name, network 1" has '100.111.0.1' "$(r getent ahostsv4 server.home.internal)"
ok "own name, network 2" has '100.112.0.1' "$(r getent ahostsv4 box.work.internal)"
ok "IPv6" has '^fd' "$(r dig +short +time=2 +tries=1 @127.0.0.53 AAAA server.home.internal)"
ok "names stay in their network" has NXDOMAIN "$(r dig +time=2 +tries=1 @100.111.0.1 box.home.internal)"
ok "reverse" has 'server.home.internal' "$(r dig +short +time=2 +tries=1 @100.111.0.1 -x 100.111.0.1)"
ok "not used for other names" has 'Default Route: no|-DefaultRoute' "$(r resolvectl status ento0)"
ok "hosts file untouched" hasnt 'ento:' "$(r cat /etc/hosts)"
echo "== a new device appears; its machine has no resolved"
I=$(r ento -d /h -k /a invite | grep -o 'ento://[^ ]*' | head -1); l sh -c 'cp /etc/hosts /h.before'
l ento -d /h join --name laptop "$I" >/tmp/names.join 2>&1 || cat /tmp/names.join
up $L /h "--name-as home" /tmp/h.log; sleep 5
ok "server sees laptop" has '100.111.0.2' "$(r getent ahostsv4 laptop.home.internal)"
ok "falls back to hosts" has 'via /etc/hosts' "$(l cat /tmp/h.log)"
ok "laptop sees server" has '100.111.0.1' "$(l getent ahostsv4 server.home.internal)"
ok "ping by name" l ping -c2 -W3 server.home.internal
ok "peers cannot query our DNS" has 'timed out|no servers|refused' "$(l dig +time=2 +tries=1 @100.111.0.1 server.home.internal)"
l pkill -TERM ento; sleep 1; ok "hosts file as before after stop" l cmp /etc/hosts /h.before
echo "== hosts file problems must not stop the network"
l mount -o remount,ro,bind /etc/hosts; up $L /h "--name-as home --hosts" /tmp/ro.log; sleep 4
ok "read-only: warning" has 'without names|failed' "$(l cat /tmp/ro.log)"; ok "read-only: network works" l ping -c2 -W3 100.111.0.1
l pkill -TERM ento; sleep 1; l mount -o remount,rw,bind /etc/hosts; l sh -c 'echo "# ento:start home.internal" >> /etc/hosts; cp /etc/hosts /h.bad'; up $L /h "--name-as home --hosts" /tmp/bad.log; sleep 4
ok "damaged block: warning" has 'damaged' "$(l cat /tmp/bad.log)"; ok "damaged block: file untouched" l cmp /etc/hosts /h.bad; ok "damaged block: network works" l ping -c2 -W3 100.111.0.1
l pkill -TERM ento; sleep 1; l sh -c 'cat /h.before > /etc/hosts'
echo "== killed hard, then started again"
up $L /h "--name-as home --hosts" /tmp/k.log; sleep 3; l pkill -KILL ento; sleep 1; up $L /h "--name-as home --hosts" /tmp/k.log; sleep 3
ok "one block only" [ "$(l grep -c 'ento:start' /etc/hosts)" = 1 ]
l pkill -TERM ento; sleep 1; ok "clean after stop" l cmp /etc/hosts /h.before
echo "== resolved restarted, then stop"
r systemctl restart systemd-resolved; sleep 1; ok "names still work" has '100.111.0.1' "$(r getent ahostsv4 server.home.internal)"
r pkill -TERM ento; sleep 1; ok "nothing left" hasnt 'home.internal' "$(r resolvectl domain)"
[ $F = 0 ] && echo "ALL OK" || { echo "--- server log"; r cat /tmp/h.log; echo "--- laptop log"; l cat /tmp/h.log /tmp/ro.log /tmp/bad.log; r ento --help | grep -A3 Usage; }
exit $F
