# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash l2path.sh BINARY gretap|vxlan [BINARY_OF_C]
# b and c join the LANs behind them at layer 2 over ento, so each has an address in the LAN that the other one reaches,
# but only through ento. While they cannot reach each other over the internet, that must never become their direct path.
# Frames are full-size, except that VXLAN itself tells the LAN hosts to send smaller ones. The LANs have to stay joined over the relay, also when c restarts then, and the direct path to come back. About 1.5 min.
B=$1; KIND=$2; BC=${3:-$1}; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; i=0; bad=0; N="ip netns exec"
bin() { [ $1 = c ] && echo $BC || echo $B; }
ok() { local m=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok    $m"; else echo "FAIL  $m"; bad=1; fi; }
ip link add br0 type bridge; ip link set br0 up
for n in a b c; do i=$((i+1)); ip netns add $n; ip link add out-$n type veth peer name eth0 netns $n; ip link set out-$n master br0 up; ip -n $n link set lo up; ip -n $n link set eth0 up
ip -n $n addr add 192.0.2.$i/24 dev eth0; tc -n $n qdisc add dev eth0 root netem delay 2ms; done
A="$N a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
up() { $N $1 $(bin $1) -d $W/$1 up >>$W/$1.log 2>&1 & echo $! >$W/$1.pid; }
for n in b c; do $N $n $(bin $n) -d $W/$n join --name $n "$($A invite 2>/dev/null | grep -oE 'ento:[^ ]+' | head -1)" >/dev/null 2>&1; up $n; done
for x in "b 2 3 h1" "c 3 2 h2"; do set -- $x; ip netns add $4; ip link add lan netns $1 type veth peer name eth0 netns $4; ip -n $1 link add br1 type bridge
[ $KIND = gretap ] && how="type gretap nopmtudisc ignore-df" || how="type vxlan id 7 dstport 4789"
ip -n $1 link add l2 $how local 100.111.0.$2 remote 100.111.0.$3; ip -n $1 link set l2 mtu 1500
for l in lan l2; do ip -n $1 link set $l master br1; ip -n $1 link set $l up; done; ip -n $1 link set br1 up; ip -n $1 addr add 10.77.0.1$2/24 dev br1
ip -n $4 link set eth0 up; ip -n $4 addr add 10.77.0.$2/24 dev eth0; done
path() { $N $1 $(bin $1) -d $W/$1 status 2>/dev/null | grep -E "#$2 " | grep -oE 'direct [0-9.]+' || echo relay; }
lans() { local r; r=$($N h1 ping -c10 -i.1 -W1 $([ $KIND = gretap ] && echo -M do -s 1472) 10.77.0.3 | grep -oE '[0-9]+ received'); echo "      $1: $r of 10, path $(path b 3)"; ok "$1" [ ${r%% *} -ge 9 ]; }
internet() { for x in "b 3" "c 2"; do set -- $1 $x; $N $2 iptables $1 INPUT -i eth0 -s 192.0.2.$3 -j DROP; done; }
for k in $(seq 20); do $N h1 ping -c1 -W1 10.77.0.3 >/dev/null; [ "$(path b 3)" = "direct 192.0.2.3" ] && break; sleep 0.5; done
lans "the LANs are joined"; internet -A; sleep 8; lans "still joined without the internet path"
kill $(cat $W/c.pid); sleep 0.3; up c; sleep 8; lans "and when c restarts then"
internet -D; for k in $(seq 60); do $N h1 ping -c1 -W1 10.77.0.3 >/dev/null; [ "$(path b 3)" = "direct 192.0.2.3" ] && break; sleep 1; done
echo "      direct again after about $k s"; lans "joined with the internet path back"; ok "direct again" [ "$(path b 3)" = "direct 192.0.2.3" ]
ok "never a direct path through the tunnel" [ "$(cat $W/b.log $W/c.log | grep -c 'via 10.77')" = 0 ]
[ $bad = 0 ] && echo "ALL OK" || grep "#[23]" $W/b.log | tail -12
