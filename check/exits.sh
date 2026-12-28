# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash exits.sh PATH_TO_BINARY
# What happens to a client's own network when it uses an exit or a subnet route. About 45 s.
B=$1; mount -t tmpfs t /run; mkdir -p /run/netns /run/w; W=/run/w
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/1/admin.key
ip link add br0 type bridge; ip link set br0 up
for i in 1 2 3 9; do ip netns add n$i; ip link add v$i type veth peer name eth0 netns n$i; ip link set v$i master br0 up
  ip -n n$i link set lo up; ip -n n$i link set eth0 up; ip -n n$i addr add 192.0.2.$i/24 dev eth0; ip -n n$i -6 addr add 2001:db8:1::$i/64 dev eth0 nodad; done
# n9 = the client's normal internet router; it also owns the test addresses 198.51.100.99 and 2606:4700::99
ip -n n9 addr add 198.51.100.99/32 dev lo; ip -n n9 -6 addr add 2606:4700::99/128 dev lo nodad
for i in 2 3; do ip -n n$i route add default via 192.0.2.9; ip -n n$i -6 route add default via 2001:db8:1::9; done
ip netns exec n2 sysctl -qw net.ipv4.ip_forward=1
printf 'table ip nat { chain p { type nat hook postrouting priority srcnat; oifname "eth0" masquerade; }; }\n' | ip netns exec n2 nft -f -
# the client also has a home LAN 10.55.0.0/24 with a printer
ip netns add n5; ip link add lan0 netns n3 type veth peer name eth0 netns n5; ip -n n3 link set lan0 up; ip -n n5 link set eth0 up; ip -n n5 link set lo up
ip -n n3 addr add 10.55.0.1/24 dev lan0; ip -n n5 addr add 10.55.0.50/24 dev eth0
x() { local n=$1; shift; ip netns exec n$n "$@"; }
p() { x 3 ping -c1 -W1 $1 >/dev/null 2>&1 && echo yes || echo NO; }
# which way does a packet leave: compare counters of the router's view by source address
via() { x 9 timeout 2 tcpdump -lnni eth0 "(icmp or icmp6) and host $1" 2>/dev/null >$W/cap & sleep 0.6; x 3 ping -c2 -i0.3 -W1 $1 >/dev/null 2>&1; wait $!
  grep -m1 -oE '(IP|IP6) [^ ]+ > ' $W/cap | awk -v e=192.0.2.2 '{print ($2==e)?"through the exit":"DIRECTLY from the client ("$2")"}' | grep . || echo "nothing sent outside"; }
x 1 $B -d $W/1 init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 --name node >/dev/null; x 1 $B -d $W/1 up --iface lt0 >$W/1.log 2>&1 & sleep 1
for i in 2 3; do U=$(x 1 $B -d $W/1 invite); x $i timeout 15 $B -d $W/$i join --name d$i "$U" | tail -1; done
x 1 $B -d $W/1 allow --from any --to internet --ports all | tail -1
ip netns exec n2 $B -d $W/2 up --iface lt0 >$W/2.log 2>&1 & P2=$!
ip -n n3 route show | sort >$W/r0
ip netns exec n3 $B -d $W/3 up --iface lt0 --exit 2 >$W/3.log 2>&1 & P3=$!; sleep 2
echo "== 1. local LAN when a peer advertises the same subnet"; echo "printer before: $(p 10.55.0.50)"
x 1 $B -d $W/1 route set 2 10.55.0.0/24,0.0.0.0/0 | tail -1; sleep 2; echo "printer after:  $(p 10.55.0.50)"; ip -n n3 route show 10.55.0.0/24
echo "== 2. exit with an IPv4 default route only"; echo "IPv4 goes: $(via 198.51.100.99)"; echo "IPv6 goes: $(via 2606:4700::99)"
echo "== 3. exit process dies"; kill -9 $P2; sleep 0.5; echo "IPv4 goes: $(via 198.51.100.99)"
x 2 $B -d $W/2 up --iface lt0 >>$W/2.log 2>&1 & sleep 7; echo "back up, IPv4 goes: $(via 198.51.100.99)"
echo "== 4. exit is revoked"; x 1 $B -d $W/1 revoke 2 | tail -1; sleep 2; echo "IPv4 goes: $(via 198.51.100.99)"
echo "== 5. routes left behind after a normal stop"; kill -TERM $P3; sleep 1; ip -n n3 route show | sort | diff $W/r0 - | grep '^[<>]' || echo none
tail -5 $W/3.log | cut -c1-140
