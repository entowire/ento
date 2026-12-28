# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash slowrelay.sh BINARY
# b floods c through the node, and c has a slow link (5 Mbit/s). c must stay connected and delay must stay sane. About 45 s.
B=$1
mount -t proc proc /proc; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns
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
ip netns exec r iptables -A FORWARD -i tob -o toc -j DROP; ip netns exec r iptables -A FORWARD -i toc -o tob -j DROP
x() { local n=$1; shift; ip netns exec $n $B -d $W/$n "$@"; }
x a init --address 192.0.1.1:7777 --ipv4 100.111.0.0/24 >/dev/null
ip netns exec a $B -d $W/a up >$W/a.log 2>&1 & NP=$!
sleep 1
for n in b c; do
  U=$(x a invite | grep -oE 'ento:[^ ]+'); x $n join --name $n "$U" | cut -c1-50
  ip netns exec $n $B -d $W/$n up >$W/$n.log 2>&1 &
done
sleep 4
ip netns exec b ping -c10 -i0.1 -W1 100.111.0.3 | grep loss
ip netns exec r tc qdisc add dev toc root tbf rate 5mbit burst 16k latency 50ms
rss() { ps -o rss= -p $NP | awk '{print int($1/1024) " MB"}'; }
echo "node memory before: $(rss)"
ip netns exec b python3 -I -c '
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); e=time.time()+14; n=0; t=time.time()
while time.time()<e:
    for _ in range(5): s.sendto(b"x"*1200,("100.111.0.3",9)); n+=1
    time.sleep(max(0,t+n*1200*8/40e6-time.time()))
print("sent",n*1200//1000000,"MB")' &
F=$!
ip netns exec b ping -c60 -i0.25 -W20 100.111.0.3 >$W/ping; grep -E "loss|rtt" $W/ping; echo "answered (of 60, 4 a second): $(grep -oE "icmp_seq=[0-9]+" $W/ping | cut -d= -f2 | tr "\n" " ")"
wait $F; echo "node memory after: $(rss)"
s=$(date +%s%N); for i in $(seq 100); do ip netns exec b ping -c1 -W0.3 100.111.0.3 >/dev/null && break; done
echo "c answers again $(( ($(date +%s%N) - s) / 1000000 )) ms after the flood"
echo "-- log a"; tail -5 $W/a.log; echo "-- log c"; tail -n +2 $W/c.log | tail -12
