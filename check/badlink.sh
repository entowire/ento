# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash badlink.sh BINARY DELAY_MS_EACH_WAY LOSS_PERCENT
# Stability on slow or lossy links: path changes, ping loss, ledger updates, idle traffic.
# The loss starts after the join. Takes about 75 s.
B=$1; DELAY=$2; LOSS=$3
mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; ip netns add a; ip netns add b
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip link add va netns a type veth peer name vb netns b
for n in a b; do
  ip -n $n link set lo up; ip -n $n link set v$n up
  ip netns exec $n tc qdisc add dev v$n root netem delay ${DELAY}ms limit 10000
done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
A="ip netns exec a $B -d $W/a"; C="ip netns exec b $B -d $W/b"
$A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null
$A up >$W/a.log 2>&1 &
sleep 1
U=$($A invite | grep -oE 'ento:[^ ]+')
$C join --name b "$U" | cut -c1-40
$C up >$W/b.log 2>&1 &
sleep 8
for n in a b; do ip netns exec $n tc qdisc change dev v$n root netem delay ${DELAY}ms loss ${LOSS}% limit 10000; done
lost() { echo "paths lost: a $(grep -c lost $W/a.log), b $(grep -c lost $W/b.log)"; }
stat() { ip netns exec b cat /sys/class/net/vb/statistics/$1; }
ip netns exec b ping -i0.2 -c150 -W3 100.111.0.1 | grep loss
echo "after 30 s of traffic, $(lost)"
s=$(date +%s%N); $A invite >/dev/null
for i in $(seq 100); do $C status 2>/dev/null | grep -q height=3 && break; sleep 0.1; done
e=$(date +%s%N); echo "ledger change seen after $(( (e - s) / 1000000 )) ms"
b0=$(stat tx_bytes); p0=$(stat tx_packets); r0=$(stat rx_bytes); sleep 20
b1=$(stat tx_bytes); p1=$(stat tx_packets); r1=$(stat rx_bytes)
echo "idle 20 s: device sent $(( (b1 - b0) / 20 )) B/s, $(( p1 - p0 )) packets, received $(( (r1 - r0) / 20 )) B/s"
echo "in total, $(lost)"
