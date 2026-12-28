# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash twopaths.sh BINARY
# Node a and device b (behind NAT) also share a second network (another VPN, MTU 1420). The direct path must not flap,
# must survive the loss of that VPN, and an idle device must stay connected. Takes about 80 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; for n in a r b; do ip netns add $n; ip -n $n link set lo up; done
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip link add e netns a type veth peer name wan netns r; ip link add lan netns r type veth peer name e netns b; ip link add vpn netns a mtu 1420 type veth peer name vpn netns b mtu 1420
ip -n a addr add 192.0.2.1/24 dev e; ip -n r addr add 192.0.2.9/24 dev wan; ip -n r addr add 10.0.0.1/24 dev lan; ip -n b addr add 10.0.0.2/24 dev e; ip -n a addr add 10.9.0.1/24 dev vpn; ip -n b addr add 10.9.0.2/24 dev vpn
for x in "a e" "a vpn" "r wan" "r lan" "b e" "b vpn"; do set -- $x; ip -n $1 link set $2 up; done
ip -n b route add default via 10.0.0.1; ip netns exec r sysctl -qw net.ipv4.ip_forward=1; ip netns exec r iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
U=$($A invite | grep -oE 'ento:[^ ]+'); C="ip netns exec b $B -d $W/b"; $C join --name b "$U"; $C up >$W/b.log 2>&1 &
sleep 2; echo "== 30 s with traffic"; ip netns exec b ping -i0.2 -c150 -W1 100.111.0.1 | grep loss
echo "paths lost: a $(grep -c lost $W/a.log), b $(grep -c lost $W/b.log)"; $A status | grep '#2'; $C status | grep '#1'
echo "== the other VPN goes down"; ip -n a link set vpn down; ip netns exec b ping -i0.2 -c75 -W1 100.111.0.1 | grep loss; $A status | grep '#2'; $C status | grep '#1'
echo "== idle 25 s, then a ledger change"; n=$(wc -l <$W/a.log); sleep 25; $A invite >/dev/null; sleep 1; $C status | head -1; ip netns exec b ping -c3 -i.3 -W1 100.111.0.1 | grep loss
echo "-- a"; cat $W/a.log; echo "-- b"; cat $W/b.log
