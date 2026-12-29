# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash otherport.sh BINARY
# b's router gives the connection to d another port, and then the same one to every new connection, as Linux does. The
# node still sees the old port. c is behind a router that drops what nobody asked for: do b and c find each other? 45 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; N="ip netns exec"; bad=0
ip link add br0 type bridge; ip link set br0 up
for n in a b c d rb rc; do ip netns add $n; ip -n $n link set lo up; $N $n sysctl -qw net.ipv4.ip_forward=1; done
wan() { ip link add v$1 type veth peer name wan netns $1; ip link set v$1 master br0 up; ip -n $1 addr add 192.0.2.$2/24 dev wan; ip -n $1 link set wan up; }
wan a 1; wan d 4; wan rb 2; wan rc 3
for n in b c; do ip link add lan netns r$n type veth peer name e netns $n; ip -n r$n addr add 10.0.0.1/24 dev lan; ip -n $n addr add 10.0.0.2/24 dev e; ip -n r$n link set lan up; ip -n $n link set e up; ip -n $n route add default via 10.0.0.1; done
$N rb iptables -t nat -A POSTROUTING -o wan -p udp -d 192.0.2.4 -j SNAT --to-source 192.0.2.2:33333
for r in rb rc; do $N $r iptables -t nat -A POSTROUTING -o wan -j MASQUERADE; for ch in INPUT FORWARD; do $N $r iptables -A $ch -i wan -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP; done; done
up() { $N $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & echo $! >$W/$1.pid; }
A="$N a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
join() { U=$($A invite 2>/dev/null | grep -oE 'ento:[^ ]+' | head -1); $N $1 $B -d $W/$1 join --name $1 "$U" >/dev/null 2>&1; up $1; }
has() { $N $1 $B -d $W/$1 status 2>/dev/null | grep -q " $2 .*direct"; }
both() { local s=$(date +%s); while [ $(($(date +%s)-s)) -lt $4 ]; do has $1 $2 && has $2 $1 && { echo "ok    $3: direct after $(($(date +%s)-s)) s"; return; }; sleep 0.5; done; echo "FAIL  $3: no direct path in $4 s"; bad=1; }
join b; sleep 1; join d; both b d "b and d" 10
$N d $B -d $W/d status | grep -q '#2.*192.0.2.2:33333' || { echo "FAIL  d does not see b at the other port"; bad=1; }
join c; both b c "b and c, which came later" 15
for i in 1 2; do kill $(cat $W/c.pid); sleep 0.5; up c; sleep 1; both b c "c restarted" 15; done
[ $bad = 0 ] && echo "ALL OK" || { [ -z "$V" ] || tail -8 $W/[bc].log; }
