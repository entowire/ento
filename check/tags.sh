# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash tags.sh BINARY
# Tags of a joined device decide at once what it may do; single rules can be removed; `status` shows tags. About 15 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; bad=0
ok() { local m=$1; shift; if "$@" >$W/out 2>&1; then echo "ok    $m"; else echo "FAIL  $m: $(tail -2 $W/out)"; bad=1; fi; }
no() { local m=$1; shift; if "$@" >$W/out 2>&1; then echo "FAIL  $m: $(tail -2 $W/out)"; bad=1; else echo "ok    $m"; fi; }
i=1; ip netns add i; ip -n i link add br0 type bridge; ip -n i link set br0 up
for n in a b c; do ip netns add $n; ip -n $n link set lo up; ip link add v$n netns i type veth peer name e netns $n; ip -n i link set v$n master br0 up; ip -n $n link set e up; ip -n $n addr add 192.0.2.$i/24 dev e; i=$((i+1)); done
ip netns exec c sysctl -qw net.ipv6.conf.all.disable_ipv6=1
e() { local n=$1; shift; timeout 20 ip netns exec $n $B -d $W/$n "$@" </dev/null 2>&1; }
has() { local p=$1; shift; "$@" >$W/has; cat $W/has; grep -qE -- "$p" $W/has; }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 --default-deny >/dev/null; ip netns exec a $B -d $W/a up >$W/a.log 2>&1 & sleep 1
for n in b c; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; ip netns exec $n $B -d $W/$n up >$W/$n.log 2>&1 & sleep 1; done
P="ip netns exec b ping -c1 -W1 100.111.0.3"; try() { for k in 1 2 3 4 5 6 7 8; do $P && return; sleep 0.5; done; return 1; }
gone() { for k in 1 2 3 4 5 6 7 8; do $P || return 0; sleep 0.5; done; return 1; }
ok "a rule for a tag" e a allow --from tag:staff --to any --ports all; ok "another rule" e a allow --from tag:guest --to device:1 --ports tcp:22,icmp; sleep 1
no "b without the tag has no access" $P
ok "b gets tags" e a tag set 2 staff,infra,staff; ok "b has access" try
ok "status shows the tags" has '#2 b .*\[tags infra,staff\]' e a status; ok "also as JSON" sh -c "ip netns exec a $B -d $W/a status --json | tr -d ' \n' | grep '\"tags\":\[\"infra\",\"staff\"\]'"
ok "c without IPv6 shows none for itself" has '#3 c 100.111.0.3$' e c status; ok "but for others" has '#1 .* fd[0-9a-f:]+::1' e c status; ok "null in JSON" has '"ipv6": null' e c status --json
ok "the same rule again is refused, not a crash" sh -c "ip netns exec a $B -d $W/a allow --from tag:staff --to any --ports all 2>&1 | grep 'exists already'"
ok "rules are readable" has '\[[01]\] tag:guest -> device:1 \[tcp:22,icmp\]' e a policy
no "no tags are refused" e a tag set 2 ,; no "a wrong tag is refused" e a tag set 2 'a b'; no "an unknown device is refused" e a tag set 9 x; no "an unknown rule is refused" e a policy remove 2; no "a word too much is refused" e a policy clear 1
ok "b loses its tags" e a tag clear 2; ok "b has no access any more" gone; no "status shows no tags" has '\[tags' e a status
ok "b gets its tag back" e a tag set 2 staff; ok "b has access again" try
ok "the rule for guests is removed" e a policy remove $(e a policy | grep -oP "\[\K[0-9]+(?=\] tag:guest)"); ok "the other one is left" has '\[0\] tag:staff -> any \[all\]' e a policy; ok "b still has access" $P
ok "the last rule is removed" e a policy remove 0; ok "b has no access any more" gone
[ $bad = 0 ] && echo "ALL OK" || for n in a b c; do echo "-- $n"; tail -8 $W/$n.log; done
