#!/bin/bash
# Lab: one node and five devices, each on another Linux distribution, in Docker.
# Usage: distros.sh PATH_TO_STATIC_BINARY   (needs the entolab:* images, see distros-images.sh)
B=$(realpath "$1"); N=entolab
run() { docker run -d -e ENTO_PASSPHRASE=lab -e ENTO_KEY=/var/lib/ento/admin.key --name $N-$1 --hostname $1 --network $N --ip 172.30.77.$3 --cap-add NET_ADMIN --device /dev/net/tun \
        --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$B":/usr/local/bin/ento:ro entolab:$2 sleep 3600 >/dev/null; }
x() { local c=$1; shift; docker exec $N-$c "$@"; }
clean() { docker ps -aq --filter "name=^$N-[nd]" | xargs -r docker rm -f >/dev/null; docker network rm $N >/dev/null 2>&1; }
clean; trap clean EXIT
docker network create --subnet 172.30.77.0/24 $N >/dev/null || exit 1
D="debian12 ubuntu22 alpine fedora rocky9 arch"; i=10
for d in $D; do run d-$d $d $i; i=$((i+1)); done
echo "== start"
x d-debian12 ento init --address 172.30.77.10:7777 --ipv4 100.111.0.0/24 --name debian12 | tail -1
docker exec -d $N-d-debian12 sh -c 'ento up >/tmp/log 2>&1'; sleep 1
for d in ${D#* }; do
  U=$(x d-debian12 ento invite); s=$(date +%s%N)
  timeout 20 docker exec $N-d-$d ento join --name $d "$U" >/tmp/lab/join 2>&1; r=$?
  echo "$d join rc=$r $((($(date +%s%N)-s)/1000000)) ms $([ $r = 0 ] || tail -1 /tmp/lab/join)"
  docker exec -d $N-d-$d sh -c 'ento up >/tmp/log 2>&1'
done
sleep 4; echo "== ping, every pair (IPv4 and IPv6)"
P=$(x d-debian12 ento status | grep -oE 'fd[0-9a-f:]+::1\b' | head -1); P=${P%::1}
n=0; bad=0; for d in $D; do for t in 1 2 3 4 5 6; do
  for a in 100.111.0.$t $P::$t; do n=$((n+1)); x d-$d ping -c1 -W3 $a >/dev/null 2>&1 || { bad=$((bad+1)); echo "FAIL $d -> $a"; }; done; done; done
echo "$n pings, $bad failed"
echo "== status on fedora"; x d-fedora ento status
echo "== speed fedora -> arch"; docker exec -d $N-d-arch iperf3 -s; sleep 0.5
x d-fedora iperf3 -c 100.111.0.6 -t 4 2>&1 | grep -E 'sender|receiver|error'
x d-fedora iperf3 -c 100.111.0.6 -t 4 -R 2>&1 | grep -E 'receiver|error'
echo "== last log lines"; for d in $D; do echo "-- $d"; x d-$d tail -3 /tmp/log; done
