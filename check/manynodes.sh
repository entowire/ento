#!/usr/bin/env bash
# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash manynodes.sh PATH_TO_BINARY
# Three nodes (a b c) and three devices (d e f), each connected to another node, without direct paths. Do they reach
# each other and the nodes? Does a device ask the other nodes in time? What if a node is out of reach, or stops?
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; N="ip netns exec"; bad=0
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c d e f g; do i=$((i+1)); ip netns add $n; ip link add if$n type veth peer name eth0 netns $n; ip link set if$n master br0 up; ip -n $n link set lo up; ip -n $n addr add 192.0.2.$i/24 dev eth0; ip -n $n link set eth0 up
# No direct paths: only the nodes' port gets through.
for o in dport sport; do $N $n iptables -A INPUT -p udp --$o 7777 -j ACCEPT; done; $N $n iptables -A INPUT -i eth0 -p udp -j DROP; done
ok() { local t=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok    $t"; else echo "FAIL  $t"; bad=1; fi; }
e() { local n=$1; shift; timeout 25 $N $n $B -d $W/$n "$@" </dev/null 2>&1; }
up() { $N $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & echo $! >$W/$1.pid; }
down() { kill $(cat $W/$1.pid); sleep 0.5; }
p() { $N $1 ping -c${3:-3} -i.4 -W2 100.111.0.$2; }
no() { ! "$@"; }
# Restarts device $1 while the nodes in $2 are out of its reach, so that it connects to another one.
only() { down $1; local x; for x in $2; do $N $1 iptables -I OUTPUT -d 192.0.2.$x -j DROP; done; up $1; sleep 9; for x in $2; do $N $1 iptables -D OUTPUT -d 192.0.2.$x -j DROP; done; }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c d e f g; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; up $n; sleep 0.5; done; sleep 1
e a node add b 192.0.2.2:7777 >$W/add; ok "the new node is reported to answer" grep "new node answers" $W/add; e a node add c 192.0.2.3:7777 >/dev/null; sleep 1
only d "2 3" & only e "1 3" & only f "1 2" & wait $(jobs -p | tail -3); sleep 10
[ -z "$V" ] || for n in d e f; do e $n status; done
for x in "d 5" "d 6" "e 4" "e 6" "f 4" "f 5" "d 2" "d 3" "e 1" "f 1" "a 5" "b 6" "c 4"; do set -- $x; ok "$1 reaches #$2" p $1 $2; done
# The last confirmation of the ledger was almost an hour ago: only answers of two nodes help.
for n in d e; do down $n; sed -i -E "s/(\"last_current\": *)[0-9]+/\1$(($(date +%s)-3592))/" $W/$n/aux.json; up $n; done; sleep 14
ok "d is current again, and reaches e" p d 5; ok "no warning" no sh -c "$N d $B -d $W/d status | grep -E 'Warning|No traffic'"
# A fourth node whose port is blocked
$N g iptables -I INPUT -p udp --dport 7777 -j DROP; e a node add g 192.0.2.7:7777 >$W/add
ok "the new node is reported not to answer" grep "does not answer" $W/add
ok "the status says so" sh -c "$N d $B -d $W/d status | grep '#7.*no answer'"; ok "d reaches f" p d 6
down b; sleep 12; ok "d reaches e, which was connected to b" p d 5 12
for n in d; do down $n; sed -i -E "s/(\"last_current\": *)[0-9]+/\1$(($(date +%s)-2400))/" $W/$n/aux.json; up $n; done; sleep 5
ok "d warns before traffic stops" sh -c "$N d $B -d $W/d status | grep 'Warning: too few nodes'"
up b; sleep 34; ok "the warning is gone" no sh -c "$N d $B -d $W/d status | grep -E 'Warning|No traffic'"; ok "d still reaches f" p d 6
[ $bad = 0 ] && echo "ALL OK" || for n in d e f; do echo "-- $n"; tail -6 $W/$n.log | cut -c1-160; done
