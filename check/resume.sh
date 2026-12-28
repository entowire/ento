# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash resume.sh BINARY LOSS_PERCENT "KILL_TIMES"
# join killed at various moments, then the same command again
B=$1; LOSS=$2; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; ip netns add a; ip netns add b
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip link add va netns a type veth peer name vb netns b
for n in a b; do ip -n $n link set lo up; ip -n $n link set v$n up; ip netns exec $n tc qdisc add dev v$n root netem delay 40ms loss $LOSS%; done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
i=0; for t in $3; do i=$((i+1)); U=$($A invite | grep -oE 'ento:[^ ]+')
ip netns exec b timeout -s KILL $t $B -d $W/b$i join --name b$i "$U" >$W/o 2>&1; r1=$?; id=$(grep -o '"device_id": *[0-9]*' $W/b$i/identity.json 2>/dev/null); h=$($A status | head -1 | grep -o 'devices.*')
s=$(date +%s%N); o=$(ip netns exec b timeout 95 $B -d $W/b$i join --name b$i "$U" 2>&1 | tail -1)
echo "kill at ${t}s rc=$r1 [${id:-no identity}] node: $h | again $((($(date +%s%N)-s)/1000000)) ms: ${o:0:110}"; done
$A status
ip netns exec b $B -d $W/b1 up >$W/b.log 2>&1 &
s=$(date +%s%N); r=none; for i in $(seq 100); do ip netns exec b ping -c1 -W0.2 100.111.0.1 >/dev/null 2>&1 && { r=$((($(date +%s%N)-s)/1000000)); break; }; done; echo "first reply after start, ms: $r"
