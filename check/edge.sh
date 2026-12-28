#!/bin/bash
# Lab: rules, packet loss and awkward setups. Usage: edge.sh PATH_TO_STATIC_BINARY (needs entolab:debian12, entolab:alpine)
B=$(realpath "$1"); N=entoedge; E=ento
clean() { docker ps -aq --filter "name=^$N-" | xargs -r docker rm -f >/dev/null; docker network rm $N >/dev/null 2>&1; }
clean; trap clean EXIT; docker network create --subnet 172.30.78.0/24 $N >/dev/null || exit 1
run() { docker run -d -e ENTO_PASSPHRASE=lab -e ENTO_KEY=/var/lib/ento/admin.key --name $N-$1 --network $N --ip 172.30.78.$3 --cap-add NET_ADMIN --device /dev/net/tun -v "$B":/usr/local/bin/$E:ro $2 sleep 3600 >/dev/null; }
x() { local c=$1; shift; docker exec $N-$c "$@"; }
up() { docker exec -d $N-$1 sh -c "$E up >>/tmp/log 2>&1"; }
p() { x $1 ping -c${3:-1} -W2 -i0.3 $2 >/dev/null 2>&1 && echo "  ping $1 -> $2: yes" || echo "  ping $1 -> $2: NO"; }
join() { timeout 25 docker exec $N-$1 $E join --name $1 "$2" 2>&1 | tail -1 | cut -c1-150; }
run a entolab:debian12 10; run b entolab:alpine 11; run c entolab:debian12 12; run bare debian:12-slim 13
echo "== messages for common mistakes"
echo "up before init:    $(x a timeout 3 $E up 2>&1 | tail -1)"
echo "status, no daemon: $(x a timeout 3 $E status 2>&1 | tail -1)"
echo "unknown command:   $(x a timeout 3 $E foo 2>&1 | head -1)"
echo "bad address:       $(x a timeout 3 $E init --address nonsense --ipv4 100.111.0.0/24 2>&1 | head -1)"
echo "bad invite:        $(x b timeout 3 $E join --name b 'ento://1.2.3.4:5/abc' 2>&1 | head -1)"
x a $E init --address 172.30.78.10:7777 --ipv4 100.111.0.0/24 --name a >/dev/null
echo "init twice:        $(x a timeout 3 $E init --address 172.30.78.10:7777 --ipv4 100.111.0.0/24 --name a 2>&1 | tail -1)"
echo "up as non-root:    $(docker exec -u 1000 $N-a timeout 3 $E up 2>&1 | tail -1)"
up a; sleep 1; echo "up twice:          $(x a timeout 3 $E up 2>&1 | tail -1)"
echo "== join with 10% packet loss"
x c tc qdisc add dev eth0 root netem loss 10% delay 30ms; s=$(date +%s); I=$(x a $E invite); I2=$(x a $E invite); I3=$(x a $E invite)
join b "$I"; up b; join c "$I2"; echo "  took $(($(date +%s)-s)) s"; up c; sleep 5; p c 100.111.0.1 10; p b 100.111.0.3 10; x c tc qdisc del dev eth0 root
echo "== no iproute2 installed"; join bare "$I3"; echo "  up: $(x bare timeout 3 $E up 2>&1 | tail -1)"
echo "== same invite again"; docker exec $N-bare rm -rf /tmp/z; s=$(date +%s); timeout 25 docker exec $N-bare $E -d /tmp/z join --name z "$I" 2>&1 | tail -1 | cut -c1-150; echo "  took $(($(date +%s)-s)) s"
echo "== rules: clear, then allow only b -> c tcp:5201"; x a $E policy clear | tail -1; sleep 1; p a 100.111.0.2; p b 100.111.0.3
x a $E allow --from device:2 --to device:3 --ports tcp:5201 | tail -1; sleep 2; x a $E policy | tail -4
docker exec -d $N-c iperf3 -s; docker exec -d $N-b iperf3 -s; sleep 0.5; p b 100.111.0.3
echo "  tcp b -> c:5201 (allowed): $(timeout 8 docker exec $N-b iperf3 -c 100.111.0.3 -t 1 2>&1 | grep -E 'receiver|error' | tail -1)"
echo "  tcp c -> b:5201 (denied):  $(timeout 5 docker exec $N-c iperf3 -c 100.111.0.2 -t 1 --connect-timeout 2000 2>&1 | grep -E 'receiver|error' | tail -1)"
echo "== idle load over 5 s"; for c in a b c; do i=$(x $c sh -c 'cat /sys/class/net/eth0/statistics/tx_bytes; for f in /proc/[0-9]*/stat; do grep -s "(ento)" $f; done' | awk 'NR==1{t=$1}/ento/{c+=$14+$15}END{print t,c}'); eval "i$c='$i'"; done; sleep 5
for c in a b c; do j=$(x $c sh -c 'cat /sys/class/net/eth0/statistics/tx_bytes; for f in /proc/[0-9]*/stat; do grep -s "(ento)" $f; done' | awk 'NR==1{t=$1}/ento/{c+=$14+$15}END{print t,c}'); eval "echo \$i$c $j" | awk -v n=$c '{printf "  %s: %.1f%% CPU, %.1f KB/s sent\n",n,($4-$2)/5,($3-$1)/5120}'; done
echo "== stop with SIGTERM"; x b sh -c 'kill $(pidof ento); sleep 1; ip link show ento0 2>&1 | head -1; pidof ento || echo "  stopped"'
echo "== files"; x a sh -c 'ls -la /var/lib/ento'
for c in a c; do echo "-- log $c"; x $c tail -4 /tmp/log | cut -c1-150; done
