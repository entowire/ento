# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash mtu.sh BINARY
# b's network interface has a smaller MTU than direct paths need. Does ento say so, does traffic use the relay, and are
# there direct paths soon after the MTU is raised? About 20 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; bad=0; i=0
ip link add br0 type bridge; ip link set br0 up
for n in a b c; do i=$((i+1)); ip netns add $n; ip link add v$n type veth peer name eth0 netns $n; ip link set v$n master br0 up; ip -n $n link set lo up; ip -n $n link set eth0 up; ip -n $n addr add 192.0.2.$i/24 dev eth0; done
ip -n b link set eth0 mtu 1339
up() { ip netns exec $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & }; A="ip netns exec a $B -d $W/a"; S="ip netns exec b $B -d $W/b status"
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; bad=1; fi; }
$A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c; do U=$($A invite 2>/dev/null | grep -oE 'ento:[^ ]+' | head -1); ip netns exec $n $B -d $W/$n join --name $n "$U" >/dev/null 2>&1; up $n; done; sleep 6
T='Warning: eth0 has an MTU of 1339, but direct paths need 1340'
check "status says it" '$S | grep -q "$T"'
check "the log says it once" '[ $(grep -c "$T" $W/b.log) = 1 ]'
check "others say nothing" '! ip netns exec c $B -d $W/c status | grep -q MTU'
check "no direct path" '! $S | grep -q "\[direct"'
check "full packets through the relay" 'ip netns exec b ping -c2 -W3 -M do -s 1252 100.111.0.3 >/dev/null'
ip -n b link set eth0 mtu 1340; s=$(date +%s); while [ $(($(date +%s)-s)) -lt 10 ] && [ $($S | grep -c "\[direct") -lt 2 ]; do sleep 0.3; done
check "direct to both $(($(date +%s)-s)) s after the MTU was raised" '[ $($S | grep -c "\[direct") = 2 ]'
sleep 1.5; check "status says nothing any more" '! $S | grep -q MTU'
check "full packets on the direct path" 'ip netns exec b ping -c2 -W3 -M do -s 1252 100.111.0.3 >/dev/null'
[ $bad = 0 ] && echo "ALL OK" || cat $W/b.log
