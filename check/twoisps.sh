# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash twoisps.sh BINARY MODE
# Device b sits behind a home router with two ISPs, c behind another NAT, node a is public. An ISP drops packets with the other's address.
# MODE  down:  ISP 1 fails, 20 s later it is back        route: the router moves to ISP 2 and forgets old NAT entries, later back
#       split: the node is reached over ISP 1, c over ISP 2   flap: like route, every 8 s
#       balance: connections are spread over both ISPs; ISP 2 fails after 15 s, and is back 15 s later
#       stale, staleflap: like route and flap, but old connections keep the old ISP's address, so that ISP 2 drops them
B=$1; M=$2; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
for n in i a r b s c; do ip netns add $n; ip netns exec $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; ip -n $n link set lo up; done
ip netns exec i sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1
l() { ip link add $2 netns $1 type veth peer name $5 netns $4; ip -n $1 addr add $3 dev $2; ip -n $4 addr add $6 dev $5; ip -n $1 link set $2 up; ip -n $4 link set $5 up; }
l i ia 192.0.2.254/24 a e 192.0.2.1/24; l i i1 198.51.100.254/24 r isp1 198.51.100.2/24; l i i2 203.0.113.254/24 r isp2 203.0.113.2/24; l i is 192.0.3.254/24 s wan 192.0.3.9/24
l r lan 10.0.0.1/24 b e 10.0.0.2/24; l s lan 10.1.0.1/24 c e 10.1.0.2/24
ip -n a route add default via 192.0.2.254; ip -n s route add default via 192.0.3.254; ip -n b route add default via 10.0.0.1; ip -n c route add default via 10.1.0.1
case $M in stale*) ip netns exec s iptables -t nat -A POSTROUTING -o wan -j MASQUERADE   # SNAT rules keep old entries when the route changes
  for x in 1:198.51.100.2 2:203.0.113.2; do ip netns exec r iptables -t nat -A POSTROUTING -o isp${x%:*} -j SNAT --to-source ${x#*:}; done;;
*) for x in "r isp1" "r isp2" "s wan"; do set -- $x; ip netns exec $1 iptables -t nat -A POSTROUTING -o $2 -j MASQUERADE; done;; esac
# only answers get in, as on a home router
for x in "r isp1" "r isp2" "s wan"; do set -- $x; for ch in INPUT FORWARD; do ip netns exec $1 iptables -A $ch -i $2 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP; done; done
isp() { local g=198.51.100.254; [ $1 = 2 ] && g=203.0.113.254; ip -n r route replace default via $g; echo "$(date +%s%N) ISP $1" >>$W/events; }
both() { ip -n r route replace default nexthop via 198.51.100.254 nexthop via 203.0.113.254; echo "$(date +%s%N) ISP both" >>$W/events; }
ip netns exec r sysctl -qw net.ipv4.fib_multipath_hash_policy=1 net.ipv4.conf.all.arp_announce=2;  # ask for a gateway with the address of its own side
 if [ $M = balance ]; then both; else isp 1; fi; [ $M = split ] && ip -n r route add 192.0.3.0/24 via 203.0.113.254
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
for n in b c; do U=$($A invite | grep -oE 'ento:[^ ]+'); ip netns exec $n $B -d $W/$n join --name $n "$U" >/dev/null; ip netns exec $n $B -d $W/$n up >$W/$n.log 2>&1 & sleep 1; done; sleep 6
st() { echo "  $1: b sees $(ip netns exec b $B -d $W/b status | grep '#[13] ' | sed 's/fd[^ ]* *//' | tr '\n' ' ')"; }
st start; ip netns exec b ping -D -i0.2 -W1 -c290 100.111.0.1 >$W/pa & X=$!; ip netns exec b ping -D -i0.2 -W1 -c290 100.111.0.3 >$W/pc & Y=$!; sleep 4
case $M in
balance) sleep 15; ip -n r link set isp2 down; isp 1; sleep 15; st "ISP 1 only"; ip -n r link set isp2 up; both;;
down) ip -n r link set isp1 down; isp 2; sleep 20; st "ISP 2"; ip -n r link set isp1 up; isp 1;;
route|stale) isp 2; sleep 25; st "ISP 2"; isp 1;;
flap|staleflap) for k in 2 1 2 1 2; do isp $k; sleep 8; done;;
esac
sleep 3; $A invite >/dev/null; sleep 1; echo "  ledger: $(ip netns exec b $B -d $W/b status | head -1 | grep -o 'height=[0-9]*'), node $($A status | head -1 | grep -o 'height=[0-9]*')"
wait $X $Y; st end
for p in a:node c:device-c; do awk -v n=${p#*:} -v ev=$W/events 'BEGIN{while((getline l<ev)>0){split(l,f," ");t0=t0?t0:0;e[++m]=f[1]/1e9;k[m]=f[3]}} /bytes from/{t=substr($1,2)+0;if(!s)s=t;if(p&&t-p>0.45){for(j=m;j>1&&e[j]>p+0.45;j--);printf "  %s: silent %.1f s (last switch: to ISP %s, %.1f s before)\n",n,t-p,k[j],p-e[j]};p=t;c++} END{printf "  %s: %d of 290 answered\n",n,c}' $W/p${p%%:*}; done
echo "-- b"; tail -n +3 $W/b.log | tail -14
