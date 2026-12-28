# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash restart.sh BINARY [ROUNDS] [DELAY_MS] [SECONDS_BETWEEN]
# Kills a device (kill -9), starts it again 0.5 s later and prints the ms from the start to its first answered ping, to about 10 ms; then the same for the node.
B=$1; N=${2:-10}; D=${3:-0}; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns
export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
ip netns add a; ip netns add b; ip link add va netns a type veth peer name vb netns b
for n in a b; do ip -n $n link set lo up; ip -n $n link set v$n up; [ $D = 0 ] || tc -n $n qdisc add dev v$n root netem delay ${D}ms; done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
declare -A P; up() { ip netns exec $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & P[$1]=$!; }
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
U=$($A invite | grep -oE 'ento:[^ ]+'); ip netns exec b $B -d $W/b join --name b "$U" >/dev/null 2>&1 || echo "join failed"; up b; sleep 3
# first answered ping, from pings sent every 10 ms; the interface may not exist yet, so ping is retried until it starts
first() { local s=$(date +%s%N) e t; while :; do t=$(ip netns exec b timeout 6 ping -D -n -i0.01 -c600 -W1 100.111.0.1 2>/dev/null | grep -m1 -oE '^\[[0-9.]+' | tr -d '['); [ -n "$t" ] && break
[ $((($(date +%s%N)-s)/1000000)) -gt 15000 ] && { printf ' none'; return; }; sleep 0.01; done; printf ' %s' $(awk -v t=$t -v s=$s 'BEGIN{printf "%d",t*1000-s/1e6}'); }
for n in b a; do [ $n = b ] && printf 'device restart:' || printf 'node restart:'; for i in $(seq $N); do kill -9 ${P[$n]}; wait ${P[$n]} 2>/dev/null; sleep 0.5; up $n; first; sleep ${4:-1}; done; echo; done
