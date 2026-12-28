# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash idle.sh BINARY [SECONDS]
# CPU use of one node and two devices, as percent of one core: first without traffic, then with 5 pings a second b->a. 20 ms delay each way.
B=$1; S=${2:-20}; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; mount -t proc proc /proc
export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c; do i=$((i+1)); ip netns add $n; ip link add h$n type veth peer name v$n netns $n; ip link set h$n master br0 up
ip -n $n link set lo up; ip -n $n link set v$n up; ip -n $n addr add 192.0.2.$i/24 dev v$n; tc -n $n qdisc add dev v$n root netem delay 20ms; done
declare -A P T; up() { ip netns exec $1 $B -d $W/$1 up >$W/$1.log 2>&1 & P[$1]=$!; }
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c; do U=$($A invite | grep -oE 'ento:[^ ]+'); ip netns exec $n $B -d $W/$n join --name $n "$U" >/dev/null 2>&1 || echo "join $n failed"; up $n; done; sleep 8
use() { for n in a b c; do T[$n]=$(awk '{print $1}' /proc/${P[$n]}/schedstat); done; sleep $S
printf '%s:' "$1"; for n in a b c; do printf ' %s %s%%' $n $(awk -v o=${T[$n]} -v s=$S '{printf "%.2f",($1-o)/s/1e7}' /proc/${P[$n]}/task/${P[$n]}/schedstat); done; echo; }
use "no traffic"; ip netns exec b ping -q -i0.2 100.111.0.1 >$W/ping & sleep 1; use "5 pings/s"
