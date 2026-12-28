# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash relay.sh BINARY
# Two devices that can reach the node but not each other: their traffic must go through the node. Then the block
# is removed and they must find the direct path. Takes about 60 s.
B=$1
mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
for n in r a b c; do ip netns add $n; ip -n $n link set lo up; done
i=0
for n in a b c; do
  i=$((i + 1))
  ip link add to$n netns r type veth peer name e netns $n
  ip -n r addr add 192.0.$i.254/24 dev to$n; ip -n r link set to$n up
  ip -n $n addr add 192.0.$i.1/24 dev e; ip -n $n link set e up; ip -n $n route add default via 192.0.$i.254
done
ip netns exec r sysctl -qw net.ipv4.ip_forward=1
ip netns exec r iptables -A FORWARD -i tob -o toc -j DROP
ip netns exec r iptables -A FORWARD -i toc -o tob -j DROP
x() { local n=$1; shift; ip netns exec $n $B -d $W/$n "$@"; }
x a init --address 192.0.1.1:7777 --ipv4 100.111.0.0/24 >/dev/null
ip netns exec a $B -d $W/a up >$W/a.log 2>&1 &
sleep 1
for n in b c; do
  U=$(x a invite | grep -oE 'ento:[^ ]+'); x $n join --name $n "$U"
  ip netns exec $n $B -d $W/$n up >$W/$n.log 2>&1 &
done
sleep 4
echo "== b and c can't reach each other directly"
ip netns exec b ping -c1 -W1 192.0.3.1 | grep loss
ip netns exec b ping -c25 -i0.2 -W1 100.111.0.3 | tail -2
x b status | grep '#3'
ip netns exec c timeout 12 iperf3 -s -1 >/dev/null 2>&1 &
sleep 0.5
ip netns exec b timeout 10 iperf3 -c 100.111.0.3 -t 4 | grep receiver
echo "== the block is removed"
ip netns exec r iptables -F FORWARD
for i in $(seq 25); do ip netns exec b ping -c1 -W1 100.111.0.3 >/dev/null; x b status | grep '#3' | grep -q direct && break; sleep 1; done
echo "after about $i s:"; x b status | grep '#3'
