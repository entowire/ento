# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash noipv6.sh BINARY
# IPv6 is off  b: for new interfaces, as on many servers: ento's own interface has it anyway, and no other one changes
#              c: for new interfaces, and ento may not turn it on (read-only /proc/sys, as in a container)
#              d: for the whole system: ento leaves it off
# c and d say so, work over IPv4, have names with IPv4 addresses only, and refuse IPv6 connections at once. About 15 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; bad=0
ok() { local m=$1; shift; if "$@" >$W/out 2>&1; then echo "ok    $m"; else echo "FAIL  $m: $(tail -2 $W/out)"; bad=1; fi; }
i=1; ip netns add i; ip -n i link add br0 type bridge; ip -n i link set br0 up
for n in a b c d; do ip netns add $n; ip -n $n link set lo up
case $n in b|c) ip netns exec $n sysctl -qw net.ipv6.conf.default.disable_ipv6=1;; d) ip netns exec $n sysctl -qw net.ipv6.conf.all.disable_ipv6=1;; esac
ip link add v$n netns i type veth peer name e netns $n; ip -n i link set v$n master br0 up; ip -n $n link set e up; ip -n $n addr add 192.0.2.$i/24 dev e; echo "127.0.0.1 localhost" >$W/hosts-$n; i=$((i+1)); done
e() { local n=$1; shift; timeout 20 ip netns exec $n $B -d $W/$n "$@" </dev/null 2>&1; }
up() { ip netns exec $1 unshare -m sh -c "mount --bind $W/hosts-$1 /etc/hosts; $2 exec $B -d $W/$1 up --name-as home" >$W/$1.log 2>&1 & }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c d; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; done
up b; up c "mount --bind /proc/sys /proc/sys; mount -o remount,ro,bind /proc/sys;"; up d; sleep 4; P=$(grep -oE 'fd[0-9a-f:]+::1\b' $W/a.log | head -1); P=${P%1}
off() { [ "$(ip netns exec $1 cat /proc/sys/net/ipv6/conf/$2/disable_ipv6)" = 1 ]; }
ok "b has its IPv6 address" sh -c "ip -n b -6 addr show dev ento0 | grep 'inet6 fd'"; ok "b says that it turned IPv6 on" grep "turned it on for ento0 only" $W/b.log
ok "b reaches a over IPv6" ip netns exec b ping -6 -c2 -i.3 -W2 ${P}1; ok "the other interface of b still has none" off b e; ok "nor do new ones" off b default
ok "names on b have IPv6 addresses" grep "^fd.* node-1.home.internal" $W/hosts-b
ok "d leaves IPv6 off" off d ento0
cat >$W/connect.py <<'P'
import socket,sys,time
s=socket.socket(socket.AF_INET6); s.settimeout(5); t=time.time()
try: s.connect((sys.argv[1],22)); r="connected"
except OSError as e: r=repr(e)
print(r,"after %.2f s"%(time.time()-t)); sys.exit(not("refused" in r and time.time()-t<0.5))
P
for x in c:3 d:4; do n=${x%:*}; num=${x#*:}
ok "$n says that it has no IPv6" grep "warning: IPv6 is off on this system, so ento0 has only" $W/$n.log
ok "$n reaches a over IPv4" ip netns exec $n ping -c2 -i.3 -W2 100.111.0.1
ok "names on $n have IPv4 addresses" grep "^100.* node-1.home.internal" $W/hosts-$n; ok "and no others" sh -c "! grep '^fd' $W/hosts-$n"
ok "$n refuses an IPv6 connection from a at once" ip netns exec a python3 -I $W/connect.py $P$num; ok "and from b" ip netns exec b python3 -I $W/connect.py $P$num; done
[ $bad = 0 ] && echo "ALL OK" || for n in a b c d; do echo "-- $n"; tail -8 $W/$n.log; done
