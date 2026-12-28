# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash loss.sh PATH_TO_BINARY LOSS_PERCENT
# 8 joins over a lossy link (loss both ways, 60 ms round trip).
B=$1; mount -t tmpfs t /run; mkdir -p /run/netns /run/w; W=/run/w; ip netns add a; ip netns add b
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip link add va netns a type veth peer name vb netns b; for n in a b; do ip -n $n link set lo up; ip -n $n link set v$n up; ip netns exec $n tc qdisc add dev v$n root netem loss $2% delay 30ms; done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
ip netns exec a $B -d $W/a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; ip netns exec a $B -d $W/a up --iface lt0 >$W/a.log 2>&1 & sleep 1
for i in $(seq 8); do U=$(ip netns exec a $B -d $W/a invite); s=$(date +%s%N); r=$(ip netns exec b timeout 25 $B -d $W/b$i join --name b$i "$U" 2>&1 | tail -1); echo "$((($(date +%s%N)-s)/1000000)) ms: ${r:0:60}"; done
ip netns exec a $B -d $W/a status | head -1
