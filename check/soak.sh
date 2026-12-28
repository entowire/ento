# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child timeout 3d bash soak.sh BINARY OUTPUT_DIR [MINUTES_BETWEEN_RESTARTS]
# Long run: one node and two devices on a link with 20 ms delay and 0.5% loss each way, one ping a second b->a and b->c.
# stats.csv gets one line a minute: replies out of 60 and, per process, memory (KiB), CPU ms used that minute, open files and state size (KiB).
# Device c restarts every hour by default; b and a are never restarted. A process that ends is written to events.log.
B=$1; O=$(realpath $2); R=${3:-60}; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; mount -t proc proc /proc
export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c; do i=$((i+1)); ip netns add $n; ip link add h$n type veth peer name v$n netns $n; ip link set h$n master br0 up
ip -n $n link set lo up; ip -n $n link set v$n up; ip -n $n addr add 192.0.2.$i/24 dev v$n; done
declare -A P C; ev() { echo "$(date '+%F %T') $*" >>$O/events.log; }
up() { ip netns exec $1 $B -d $W/$1 up >>$O/$1.log 2>&1 & P[$1]=$!; C[$1]=0; }
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null || exit 1; up a; sleep 1
for n in b c; do U=$($A invite | grep -oE 'ento:[^ ]+'); ip netns exec $n $B -d $W/$n join --name $n "$U" >/dev/null 2>&1 || { ev "join $n failed"; exit 1; }; up $n; done
for n in a b c; do tc -n $n qdisc add dev v$n root netem delay 20ms loss 0.5%; done; sleep 5; ev "start $($B --version)"
echo "time,b_a,b_c,$(for n in a b c; do printf "${n}_rss,${n}_cpu,${n}_fd,${n}_state,"; done)" >$O/stats.csv
p() { ip netns exec b ping -q -c60 -i1 -W2 $1 2>/dev/null | grep -oE '[0-9]+ received' | cut -d' ' -f1; }
m=0; while :; do m=$((m+1))
p 100.111.0.1 >$W/r1 & x=$!; p 100.111.0.3 >$W/r2 & wait $x $!
l="$(date '+%F %T'),$(cat $W/r1),$(cat $W/r2)"
for n in a b c; do q=${P[$n]}; if [ -d /proc/$q ]; then t=$(awk '{print ($14+$15)*10}' /proc/$q/stat)
l="$l,$(awk '/VmRSS/{print $2}' /proc/$q/status),$((t-${C[$n]})),$(ls /proc/$q/fd | wc -l),$(du -sk $W/$n | cut -f1)"; C[$n]=$t
else ev "$n ended"; l="$l,,,,"; up $n; fi; done; echo "$l" >>$O/stats.csv
[ $((m%R)) = 0 ] && { kill ${P[c]}; wait ${P[c]} 2>/dev/null; up c; ev "restarted c"; }
done
