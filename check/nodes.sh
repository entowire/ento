#!/usr/bin/env bash
# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash nodes.sh PATH_TO_BINARY
# 3-node Paxos + device failover test in isolated network namespaces (all state in tmpfs).
set -uo pipefail
B="$1"
mount -t tmpfs t /run
mkdir -p /run/netns /run/w
W=/run/w
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/m1/admin.key

ip link add br0 type bridge
ip link set br0 up

for i in 1 2 3 4; do
    ns="m$i"
    ip netns add "$ns"
    ip link add "v$i" type veth peer name "eth0" netns "$ns"
    ip link set "v$i" master br0 up
    ip -n "$ns" link set lo up
    ip -n "$ns" link set eth0 up
    ip -n "$ns" addr add "192.0.2.$i/24" dev eth0
done

up() {
    local idx="$1"
    ip netns exec "m$idx" "$B" up --dir "$W/m$idx" --iface lt0 >>"$W/m$idx.log" 2>&1 &
    eval "P$idx=$!"
}

wait_ping() {
    local ns="$1" addr="$2" secs="$3"
    local s; s=$(date +%s%N)
    for _ in $(seq $((secs * 2))); do
        if ip netns exec "$ns" ping -c1 -W0.5 "$addr" >/dev/null 2>&1; then
            echo "$ns -> $addr OK after $(( ($(date +%s%N) - s) / 1000000 )) ms"
            return 0
        fi
    done
    echo "$ns -> $addr FAILED within ${secs}s"
    return 1
}

echo "== 1. init node-1"
ip netns exec m1 "$B" init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 --name node-1 --dir "$W/m1"
up 1; sleep 1

echo "== 2. join node-2 and promote to node (1->2 nodes)"
U2=$(ip netns exec m1 "$B" invite --dir "$W/m1")
ip netns exec m2 timeout 15 "$B" join --name node-2 --dir "$W/m2" "$U2"
up 2; sleep 1
ip netns exec m1 "$B" add-node --dir "$W/m1" 2 192.0.2.2:7777
sleep 2

echo "== 3. join node-3 and promote to node (2->3 nodes via 2-node Paxos)"
U3=$(ip netns exec m1 "$B" invite --dir "$W/m1")
ip netns exec m3 timeout 15 "$B" join --name node-3 --dir "$W/m3" "$U3"
up 3; sleep 1
ip netns exec m1 "$B" add-node --dir "$W/m1" 3 192.0.2.3:7777
sleep 2

echo "== 4. join device-4 via 3-node Paxos"
U4=$(ip netns exec m1 "$B" invite --dir "$W/m1")
ip netns exec m4 timeout 15 "$B" join --name dev-4 --dir "$W/m4" "$U4"
up 4
wait_ping m4 100.111.0.1 10
wait_ping m1 100.111.0.2 10
wait_ping m2 100.111.0.3 10

echo "== 5. check status on all 3 nodes & zero TCP listeners"
for i in 1 2 3; do
    echo "--- status m$i ---"
    ip netns exec "m$i" "$B" status --dir "$W/m$i"
    tcp=$(ip netns exec "m$i" ss -Hltn)
    if [ -n "$tcp" ]; then
        echo "FAIL: m$i has open TCP listener: $tcp"
        exit 1
    fi
done

echo "== 6. kill node-1 and commit on 2-of-3 quorum (node-2 + node-3)"
kill -9 "$P1"
sleep 1
U5=$(ip netns exec m2 timeout 12 "$B" invite --dir "$W/m2")
echo "committed invite while node-1 dead: ${U5:0:45}..."
echo "--- status m2 & m3 after commit ---"
ip netns exec m2 "$B" status --dir "$W/m2" | head -1
ip netns exec m3 "$B" status --dir "$W/m3" | head -1

echo "== 7. device-4 failover ping to node-2 while node-1 is dead"
wait_ping m4 100.111.0.2 25

h() { for i in $1; do echo -n "m$i: "; ip netns exec m$i "$B" status --dir $W/m$i 2>&1 | head -1; done; }
echo "== 8. node-1 back, must catch up"
up 1; sleep 3; h "1 2 3"
echo "== 9. two commits at once from different nodes"
ip netns exec m2 timeout 12 "$B" invite --dir $W/m2 >$W/x2 2>&1 & X=$!
ip netns exec m3 timeout 12 "$B" invite --dir $W/m3 >$W/x3 2>&1; wait $X
cut -c1-60 $W/x2 $W/x3; h "1 2 3"
echo "== 10. nodes 1 and 3 dead: a commit must fail"
kill -9 $P1 $P3; sleep 0.5
ip netns exec m2 timeout 6 "$B" invite --dir $W/m2 2>&1 | cut -c1-60; h 2
echo "== 11. both back: heads must agree"
up 1; up 3; sleep 8; h "1 2 3"
for i in 1 2 3 4; do echo "-- log m$i"; tail -4 $W/m$i.log | cut -c1-160; done
