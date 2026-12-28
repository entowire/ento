# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash noipv6.sh BINARY
# Device b turns IPv6 off for new interfaces, as many servers do: ento's own interface has it anyway, and no other
# one changes. Device c may not turn it on (read-only /proc/sys, as in a container): it says so, and IPv4 works. About 10 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; bad=0
ok() { local m=$1; shift; if "$@" >$W/out 2>&1; then echo "ok    $m"; else echo "FAIL  $m: $(tail -2 $W/out)"; bad=1; fi; }
i=1; ip netns add i; ip -n i link add br0 type bridge; ip -n i link set br0 up
for n in a b c; do ip netns add $n; ip -n $n link set lo up; [ $n = a ] || ip netns exec $n sysctl -qw net.ipv6.conf.default.disable_ipv6=1
ip link add v$n netns i type veth peer name e netns $n; ip -n i link set v$n master br0 up; ip -n $n link set e up; ip -n $n addr add 192.0.2.$i/24 dev e; i=$((i+1)); done
e() { local n=$1; shift; timeout 20 ip netns exec $n $B -d $W/$n "$@" </dev/null 2>&1; }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; ip netns exec a $B -d $W/a up >$W/a.log 2>&1 & sleep 1
for n in b c; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; done
ip netns exec b $B -d $W/b up >$W/b.log 2>&1 &
ip netns exec c unshare -m sh -c "mount --bind /proc/sys /proc/sys; mount -o remount,ro,bind /proc/sys; exec $B -d $W/c up" >$W/c.log 2>&1 &
sleep 3; A6=$(grep -oE 'fd[0-9a-f:]+::1\b' $W/a.log | head -1)
ok "b has its IPv6 address" sh -c "ip -n b -6 addr show dev ento0 | grep 'inet6 fd'"
ok "b reaches a over IPv6" ip netns exec b ping -6 -c2 -i.3 -W2 $A6
ok "the other interface of b still has none" sh -c "[ \$(ip netns exec b cat /proc/sys/net/ipv6/conf/e/disable_ipv6) = 1 ]"
ok "c says that it has no IPv6" grep "warning: ento0 has no IPv6 address" $W/c.log
ok "c reaches a over IPv4" ip netns exec c ping -c2 -i.3 -W2 100.111.0.1
[ $bad = 0 ] && echo "ALL OK" || for n in a b c; do echo "-- $n"; tail -8 $W/$n.log; done
