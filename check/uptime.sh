# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash uptime.sh BINARY LOSS_PERCENT ROUNDS
# time from starting `up` on a device to its first ping reply, 40 ms delay each way, given packet loss each way
B=$1; LOSS=$2; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; ip netns add a; ip netns add b
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip link add va netns a type veth peer name vb netns b
for n in a b; do ip -n $n link set lo up; ip -n $n link set v$n up; done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
U=$($A invite | grep -oE 'ento:[^ ]+'); ip netns exec b $B -d $W/b join --name b "$U" >/dev/null 2>&1 || echo "join failed"
for n in a b; do tc -n $n qdisc add dev v$n root netem delay 40ms loss $LOSS%; done
for i in $(seq $3); do
s=$(date +%s%N); ip netns exec b $B -d $W/b up >$W/b.log 2>&1 & p=$!
r=none; while [ $((($(date +%s%N)-s)/1000000)) -lt 20000 ]; do
ip netns exec b ping -c1 -W0.2 100.111.0.1 >/dev/null 2>&1 && { r=$((($(date +%s%N)-s)/1000000)); break; }; sleep 0.05; done
echo "first reply ms: $r"; kill $p; wait $p 2>/dev/null; sleep 0.5; done
