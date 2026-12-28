# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash many.sh BINARY N GAP_SECONDS [DELAY_MS]
# N joins in a row, no loss, nothing killed. GAP seconds between them
B=$1; N=$2; GAP=$3; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; ip netns add a; ip netns add b
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip link add va netns a type veth peer name vb netns b
for n in a b; do ip -n $n link set lo up; ip -n $n link set v$n up; ip netns exec $n tc qdisc add dev v$n root netem delay ${4:-40}ms; done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1; t0=$(date +%s)
for i in $(seq $N); do [ $(($(date +%s)-t0)) -gt 60 ] && break; U=$($A invite | grep -oE 'ento:[^ ]+'); s=$(date +%s%N); o=$(ip netns exec b $B -d $W/b$i join --name b$i "$U" 2>&1 | tail -1); echo "t=$(($(date +%s)-t0)) #$i $((($(date +%s%N)-s)/1000000)) ms ${o:0:60}"; sleep $GAP; done
