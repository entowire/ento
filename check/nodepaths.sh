# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash nodepaths.sh BINARY
# Three nodes (a b c) and three devices (d e f), each connected to another node. Devices restart, and connect to any node.
# Does everyone soon have a direct path to everyone again? A node must not pass on what comes for a device that left. 45 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; N="ip netns exec"
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c d e f; do i=$((i+1)); ip netns add $n; ip link add if$n type veth peer name eth0 netns $n; ip link set if$n master br0 up; ip -n $n link set lo up; ip -n $n addr add 192.0.2.$i/24 dev eth0; ip -n $n link set eth0 up; done
e() { local n=$1; shift; timeout 25 $N $n $B -d $W/$n "$@" </dev/null 2>&1; }
up() { $N $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & echo $! >$W/$1.pid; }
down() { kill $(cat $W/$1.pid); sleep 0.5; }
only() { down $1; local x; for x in $2; do $N $1 iptables -I OUTPUT -p udp --dport 7777 -d 192.0.2.$x -j DROP; done; up $1; sleep 9; for x in $2; do $N $1 iptables -D OUTPUT -p udp --dport 7777 -d 192.0.2.$x -j DROP; done; }
all() { local s=$(date +%s) n k; while :; do k=0; for n in a b c d e f; do [ $(e $n status | grep -c direct) = 5 ] && k=$((k+1)); done
[ $k = 6 ] && { echo "ok    $1: all direct after $(($(date +%s)-s)) s"; return; }; [ $(($(date +%s)-s)) -ge 12 ] && { echo "FAIL  $1: only $k of 6 have all paths"; bad=1; return; }; sleep 0.5; done; }; bad=0
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c d e f; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; up $n; sleep 0.5; done; sleep 2; all "one node"
e a node add b 192.0.2.2:7777 >/dev/null; e a node add c 192.0.2.3:7777 >/dev/null; sleep 3; all "three nodes"
only d "2 3" & only e "1 3" & only f "1 2" & wait $(jobs -p | tail -3); all "each device on another node"
for n in e d f; do down $n; up $n; sleep 1; all "$n restarted"; done
[ $bad = 0 ] && echo "ALL OK"
