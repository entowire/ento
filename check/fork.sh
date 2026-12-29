#!/usr/bin/env bash
# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash fork.sh PATH_TO_BINARY
# Two operators recover the same network apart from each other (x and y). A device that meets both stops. One more
# recovery (z), from one of the two ledgers, ends that, and the device runs again. Takes about 25 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; cd $W; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; N="ip netns exec"
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b x y z; do i=$((i+1)); ip netns add $n; ip link add if$n type veth peer name eth0 netns $n; ip link set if$n master br0 up; ip -n $n link set lo up; ip -n $n addr add 192.0.2.$i/24 dev eth0; ip -n $n link set eth0 up; done
e() { local n=$1; shift; timeout 40 $N $n $B -d $W/$n "$@" </dev/null 2>&1; }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $N a $B -d a up >a.log 2>&1 & sleep 1
U=$(e a invite | grep -oE 'ento:[^ ]+'); e b join --name b "$U" | head -1; sleep 1; cp a/chain.bin old.bin; cp a/recovery.key r.key; pkill -f "d a up"; sleep .5
bad=0; ok() { local t=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok    $t"; else echo "FAIL  $t"; bad=1; fi; }
rec() { e $1 recover --key r.key --chain $2 --new-node $1=$3:7777 >$1.rec; $N $1 $B -d $1 up >$1.log 2>&1 & sleep 2; }
use() { e b node use $(grep -oE "[0-9.]+:7777/[0-9a-f]{64}" $1.rec | head -1); }
runs() { timeout 5 $N b $B -d b up >b.log 2>&1; grep -q 'is up' b.log; }
rec x old.bin 192.0.2.3; rec y old.bin 192.0.2.4
ok "b moves to x" use x; ok "b runs" runs
no() { ! "$@"; }
ok "at y it finds the fork" no use y; ok "and does not run" no runs
rec z x/chain.bin 192.0.2.5
ok "b moves to z" use z; ok "and runs again" runs
[ $bad = 0 ] && echo "ALL OK" || cat b.log
