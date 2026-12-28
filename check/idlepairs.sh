# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash idlepairs.sh BINARY [DEVICES] [SECONDS] [SEED]
# Devices that were silent for a while must reach each other at once. After more than 200 s (sessions have
# expired and keepalives open new ones), random pairs get 22 pings each; at most one may be lost.
B=$1; N=${2:-9}; T=${3:-420}; RANDOM=${4:-1}; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/1/admin.key; : >$W/out
ip netns add i; ip -n i link add br0 type bridge; ip -n i link set br0 up
for k in $(seq $N); do ip netns add n$k; ip -n n$k link set lo up; ip link add v$k netns i type veth peer name e netns n$k; ip -n i link set v$k master br0 up; ip -n n$k link set e up; ip -n n$k addr add 192.0.2.$k/24 dev e; tc -n n$k qdisc add dev e root netem delay $((5+k*3))ms
# even ones have no direct path to anybody: only the node may reach them
[ $((k%2)) = 0 ] && ip netns exec n$k iptables -A INPUT -i e -p udp ! -s 192.0.2.1 -j DROP; done
e() { local k=$1; shift; ip netns exec n$k $B -d $W/$k "$@"; }
e 1 init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; e 1 up >$W/1.log 2>&1 & sleep 1
for k in $(seq 2 $N); do U=$(e 1 invite | grep -oE 'ento:[^ ]+'); e $k join --name d$k "$U" >/dev/null; e $k up >$W/$k.log 2>&1 & done; sleep 5
s=$SECONDS; declare -A last; n=0
while [ $((SECONDS-s)) -lt $T ]; do sleep 1.5; a=$((RANDOM%N+1)); b=$((RANDOM%N+1)); [ $a = $b ] && continue; [ $a -lt $b ] && p=$a-$b || p=$b-$a
idle=$((SECONDS-${last[$p]:-$s})); [ $idle -lt 40 ] && continue; last[$p]=$((SECONDS+22)); n=$((n+1)); t=$((SECONDS-s))
(o=$(ip netns exec n$a ping -n -c22 -i1 -W3 100.111.0.$b); f=$(echo "$o" | grep -oP 'icmp_seq=\K[0-9]+' | head -1); r=$(echo "$o" | grep -oP '[0-9]+(?= received)'); ms=$(echo "$o" | grep -oP 'time=\K[0-9.]+' | head -1)
echo "t=$t $a->$b idle=$idle first=${f:-none} received=$r firstms=$ms" >>$W/out) & done; wait $(jobs -p | tail -n +$((N+1))) 2>/dev/null
b=$(awk '{split($5,r,"="); if (r[2]<21) n++} END {print n+0}' $W/out); echo "contacts: $(wc -l <$W/out), with loss: $b"; awk '{split($5,r,"="); if (r[2]<21) print "  "$0}' $W/out
[ $b = 0 ] && [ -s $W/out ] && echo "ALL OK"
