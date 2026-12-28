# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash nodenat.sh BINARY
# Nodes whose address is not simply that of the machine: c is behind a router that forwards the port, and a is
# reached at its second address, while b only lets in answers from the address that it asked. Takes about 30 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; bad=0
ok() { local m=$1; shift; if "$@" >$W/out 2>&1; then echo "ok    $m"; else echo "FAIL  $m: $(tail -2 $W/out)"; bad=1; fi; }
for n in i a b r c; do ip netns add $n; ip -n $n link set lo up; done
ip -n i link add br0 type bridge; ip -n i link set br0 up
for n in a b r; do ip link add v$n netns i type veth peer name e netns $n; ip -n i link set v$n master br0 up; ip -n $n link set e up; done
ip -n a addr add 192.0.2.10/24 dev e; ip -n a addr add 192.0.2.1/24 dev e; ip -n b addr add 192.0.2.2/24 dev e; ip -n r addr add 192.0.2.3/24 dev e
ip link add lan netns r type veth peer name e netns c; ip -n r addr add 10.0.0.1/24 dev lan; ip -n r link set lan up; ip -n c addr add 10.0.0.2/24 dev e; ip -n c link set e up; ip -n c route add default via 10.0.0.1
R="ip netns exec r iptables"; ip netns exec r sysctl -qw net.ipv4.ip_forward=1; $R -t nat -A POSTROUTING -o e -j MASQUERADE
for p in 7777 7778; do $R -t nat -A PREROUTING -i e -p udp --dport $p -j DNAT --to 10.0.0.2; done
$R -A FORWARD -i e -p udp --dport 7777:7778 -j ACCEPT; $R -A FORWARD -i e -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
ip netns exec b iptables -A INPUT -i e -p udp ! --dport 7777 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
e() { local n=$1; shift; timeout 20 ip netns exec $n $B -d $W/$n "$@" </dev/null 2>&1; }
up() { ip netns exec $1 $B -d $W/$1 up >$W/$1.log 2>&1 & eval "p$1=$!"; }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c; do U=$(e a invite | grep -oE 'ento:[^ ]+'); ok "$n joins at the second address of a" e $n join --name $n "$U"; up $n; sleep 1; done; sleep 2
ok "b becomes a node" e a node add 2 192.0.2.2:7777; sleep 2
ok "c becomes a node, at the address of its router" e a node add 3 192.0.2.3:7777; sleep 4
ok "c still runs" kill -0 $pc; ok "c listens" grep "control UDP listening" $W/c.log
kill $pa; sleep 6
ok "b and c decide without a" e b invite; ok "c and b decide without a" e c invite
ok "c moves to another port" e b node add 3 192.0.2.3:7778; sleep 6
ok "c listens there" ip netns exec c sh -c "ss -Huln 'sport = 7778' | grep ."; ok "and no longer at the old one" sh -c "! ip netns exec c ss -Huln 'sport = 7777' | grep ."
ok "b and c still decide" e b invite; ok "b reaches c" ip netns exec b ping -c3 -i.3 -W2 100.111.0.3
[ $bad = 0 ] && echo "ALL OK" || for n in a b c; do echo "-- $n"; tail -8 $W/$n.log; done
