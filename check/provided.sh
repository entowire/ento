# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash provided.sh BINARY PROVIDED_TUN_EXAMPLE
# Device b runs ento as a library on a tunnel created by "the system", as on Android (examples/provided_tun.rs).
# Device c has a network behind it (10.50.0.0/24): its route appears and disappears while b runs. About 30 s.
B=$1; X=$2; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c; do i=$((i+1)); ip netns add $n; ip link add h$n type veth peer name v$n netns $n; ip link set h$n master br0 up
ip -n $n link set lo up; ip -n $n link set v$n up; ip -n $n addr add 192.0.2.$i/24 dev v$n; done
ip -n c link add lan type dummy; ip -n c addr add 10.50.0.1/24 dev lan; ip -n c link set lan up
bad=0; ok() { local m=$1; shift; "$@" >/dev/null 2>&1 && echo "ok    $m" || { echo "FAIL  $m"; bad=1; }; }; no() { local m=$1; shift; "$@" >/dev/null 2>&1 && { echo "FAIL  $m"; bad=1; } || echo "ok    $m"; }
N="ip netns exec"; A="$N a $B -d $W/a"; pb() { $N b ping -c1 -W1 $1; }; retry() { for k in $(seq 12); do "$@" >/dev/null 2>&1 && return; sleep 0.5; done; return 1; }
$A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
for n in b c; do U=$($A invite | grep -oE 'ento:[^ ]+'); ok "join $n" $N $n $B -d $W/$n join --name $n "$U"; done
$N c $B -d $W/c up >$W/c.log 2>&1 & $N b $X $W/b >$W/b.log 2>&1 & p=$!; 
ok "b reaches the node" retry pb 100.111.0.1; ok "b reaches c" retry pb 100.111.0.3; ok "a reaches b" $N a ping -c2 -i0.2 -W1 100.111.0.2
ok "direct path" retry sh -c "$N b $B -d $W/b status | grep -q '#3.*direct'"
no "10.50.0.1 before the route" pb 10.50.0.1
$N b ping -i0.05 -W1 100.111.0.1 >$W/long 2>&1 & q=$!; sleep 0.5
ok "allow the network behind c" $A allow --from any --to prefix:10.50.0.0/24 --ports all
ok "add the route" $A route set 3 10.50.0.0/24; ok "10.50.0.1 after the route" retry pb 10.50.0.1
ok "add a second route" $A route set 3 10.50.0.0/24,10.51.0.0/24; sleep 1; ok "10.50.0.1 still works" pb 10.50.0.1
ok "clear the routes" $A route clear 3; sleep 1.5; no "10.50.0.1 without the route" pb 10.50.0.1
kill -INT $q; wait $q 2>/dev/null; tail -2 $W/long | head -1
ok "only one interface is left" sh -c "[ \$(ip -n b -br link | grep -c ^sys) = 1 ]"
echo "interfaces created: $(grep -c 'system creates' $W/b.log)"; ip -n b -br addr | grep sys; grep -v "system creates" $W/b.log | tail -8
[ $bad = 0 ] && echo "ALL OK"
