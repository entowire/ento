# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash nats.sh BINARY MODE_B MODE_C [SECONDS] [BINARY_OF_C]
# RESTARTS=N: afterwards c restarts N times and then b, soon after each other, so that the node is often the first to
# send to the new port. Each time the direct path has to come back.
# IDLE=SECONDS: then no traffic for so long, more than 120, and one packet: how soon is there a direct path again?
# b and c are behind their own NAT, two routers apart (NEAR=1: next to each other). When is there a direct path?
# What a NAT does with packets that nobody asked for:
#   drop: nothing   open: refuses them itself, which occupies the port for a while: then the first packet decides
#   none: there is no NAT   random: like drop, and every connection gets another port
# Packets take 2 ms from b to c, but 60 ms to the node, so that the first probes come before the other side sends its own.
B=$1; MB=$2; MC=$3; T=${4:-30}; BC=${5:-$1}; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
N="ip netns exec"; for n in a x y rb rc b c; do ip netns add $n; ip -n $n link set lo up; $N $n sysctl -qw net.ipv4.ip_forward=1; done
l() { ip link add $2 netns $1 type veth peer name $5 netns $4; ip -n $1 addr add $3 dev $2; ip -n $4 addr add $6 dev $5; ip -n $1 link set $2 up; ip -n $4 link set $5 up; tc -n $4 qdisc add dev $5 root netem delay ${7:-1}ms; }
l x va 192.0.2.254/24 a wan 192.0.2.1/24 60; ip -n a route add default via 192.0.2.254
y=y; [ -n "$NEAR" ] && y=x || { l x xy 10.99.0.1/30 y yx 10.99.0.2/30; ip -n x route add 203.0.113.0/24 via 10.99.0.2; ip -n y route add default via 10.99.0.1; }
side() { local n=$1 x=$2 net=$3 m=$4 r=r$1; if [ $m = none ]; then l $x v$n $net.254/24 $n wan $net.2/24; ip -n $n route add default via $net.254; return; fi
l $x v$n $net.254/24 $r wan $net.2/24; ip -n $r route add default via $net.254; l $r lan 10.0.0.1/24 $n e 10.0.0.2/24 0; ip -n $n route add default via 10.0.0.1
local o=; [ $m = random ] && o=--random-fully; $N $r iptables -t nat -A POSTROUTING -o wan -j MASQUERADE $o
[ $m = open ] || for ch in INPUT FORWARD; do $N $r iptables -A $ch -i wan -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP; done; }
side b x 198.51.100 $MB; side c $y 203.0.113 $MC
A="$N a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
bin() { [ $1 = c ] && echo $BC || echo $B; }
for n in b c; do U=$($A invite | grep -oE 'ento:[^ ]+'); $N $n $(bin $n) -d $W/$n join --name $n "$U" >/dev/null; $N $n $(bin $n) -d $W/$n up >$W/$n.log 2>&1 & echo $! >$W/$n.pid; sleep 1.5; done
direct() { local s=$(date +%s); while [ $(($(date +%s)-s)) -lt $T ]; do
$N b $B -d $W/b status 2>/dev/null | grep -q "#3.*direct" && $N c $BC -d $W/c status 2>/dev/null | grep -q "#2.*direct" && { echo "$(($(date +%s)-s)) s"; return; }; sleep 0.5; done; return 1; }
t=$(direct) && r="ok    direct after $t" || r="FAIL  no direct path in $T s"
for n in c b; do for i in $(seq ${RESTARTS:-0}); do kill $(cat $W/$n.pid); sleep 0.3; $N $n $(bin $n) -d $W/$n up >>$W/$n.log 2>&1 & echo $! >$W/$n.pid
sleep 1.5; t=$(direct) && r="$r, $n again after $t" || r="$r, FAIL $n restarted: not in $T s"; done; done
if [ -n "$IDLE" ]; then sleep $IDLE; $N b $B -d $W/b status | grep -q "#3.*idle" || r="$r, FAIL not idle"; f=$($N b ping -c1 -W9 100.111.0.3 | grep -oE 'time=.*'); s=$(date +%s%N)
while ! $N b $B -d $W/b status | grep -q "#3.*direct"; do [ $(($(date +%s%N)-s)) -gt 12000000000 ] && { r="$r, FAIL not direct again"; break; }; $N b ping -c1 -W1 100.111.0.3 >/dev/null; sleep 0.1; done
r="$r, after $IDLE s idle: first packet ${f:-FAIL lost}, direct after $((($(date +%s%N)-s)/1000000)) ms"; fi
$N b ping -c3 -i.3 -W2 100.111.0.3 >/dev/null || r="$r, FAIL no ping"
echo "$r: $MB - $MC${NEAR:+, near}"; [ -z "$V" ] || for n in b c; do echo "-- $n"; tail -5 $W/$n.log; done
