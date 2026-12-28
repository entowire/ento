# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash deadrelay.sh BINARY [none|dead|dns]
# A blind relay that never answers (dns: whose name lookup never answers) is in the ledger: traffic between two devices must not stall. Takes about 30 s.
B=$1; MODE=${2:-dead}
mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; ip netns add a; ip netns add b
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip link add va netns a type veth peer name vb netns b
for n in a b; do ip -n $n link set lo up; ip -n $n link set v$n up; done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
for n in a b; do ip -n $n route add default dev v$n; ip netns exec $n iptables -A OUTPUT -d 198.51.100.9 -j DROP; done
R=; [ $MODE = dead ] && R="--relay 198.51.100.9:7443"
[ $MODE = dns ] && { echo "nameserver 198.51.100.9" >$W/resolv; T=$(realpath -m /etc/resolv.conf); mkdir -p ${T%/*}; [ -e $T ] || : >$T; mount --bind $W/resolv $T; R="--relay relay.example.com:7443"; }
A="ip netns exec a $B -d $W/a"; C="ip netns exec b $B -d $W/b"
$A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 $R >/dev/null || exit 1
$A up >$W/a.log 2>&1 & sleep 3
for i in 1 2 3 4 5; do U=$($A invite 2>/dev/null | grep -oE 'ento:[^ ]+'); [ -n "$U" ] && break; sleep 1; done
timeout 40 $C join --name b "$U" | cut -c1-60
$C up >$W/b.log 2>&1 & sleep 6
ip netns exec b ping -D -i0.05 -c300 -W2 100.111.0.1 >$W/ping
grep -E 'loss|rtt' $W/ping
grep -oE 'time=[0-9.]+' $W/ping | cut -d= -f2 | sort -n | awk '{v[NR]=$1; if ($1>300) s++} END {printf "slowest reply %d ms, replies over 300 ms: %d of %d\n", v[NR], s, NR}'
ip netns exec b $B -d $W/b status | tail -2
