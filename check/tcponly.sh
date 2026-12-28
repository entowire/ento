#!/usr/bin/env bash
# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash tcponly.sh PATH_TO_BINARY
# Three nodes (a b c), a relay (r), and two devices (d e) that lose UDP, as in a strict network: everything goes over
# the relay's TCP port. They still have to ask more than half of the nodes in time. Then UDP is back. About 75 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; N="ip netns exec"; bad=0
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c d e r; do i=$((i+1)); ip netns add $n; ip link add if$n type veth peer name eth0 netns $n; ip link set if$n master br0 up; ip -n $n link set lo up; ip -n $n addr add 192.0.2.$i/24 dev eth0; ip -n $n link set eth0 up; done
ok() { local t=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok    $t"; else echo "FAIL  $t"; bad=1; fi; }
e() { local n=$1; shift; timeout 25 $N $n $B -d $W/$n "$@" </dev/null 2>&1; }
up() { $N $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & echo $! >$W/$1.pid; }
down() { kill $(cat $W/$1.pid); sleep 0.5; }
p() { $N $1 ping -c3 -i.4 -W2 100.111.0.$2; }
$N r $B relay --listen 192.0.2.6:7443 >$W/r.log 2>&1 & sleep 0.5
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 --relay 192.0.2.6:7443 >/dev/null; up a; sleep 1
for n in b c d e; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; up $n; sleep 0.5; done; sleep 1
e a node add b 192.0.2.2:7777 >/dev/null; e a node add c 192.0.2.3:7777 >/dev/null; sleep 2; ok "d reaches e" p d 5
# The last confirmation of the ledger was almost an hour ago.
for n in d e; do $N $n iptables -I OUTPUT -o eth0 -p udp -j DROP; down $n; sed -i -E "s/(\"last_current\": *)[0-9]+/\1$(($(date +%s)-3570))/" $W/$n/aux.json; up $n; done; sleep 20
for t in "" ", and still does"; do ok "without UDP, d reaches e$t" p d 5; ok "d reaches node a$t" p d 1; ok "d reaches node c$t" p d 3; sleep 8; done
for n in d e; do $N $n iptables -D OUTPUT -o eth0 -p udp -j DROP; down $n; up $n; done; sleep 15
ok "with UDP again, d reaches e" p d 5; ok "directly" sh -c "$N d $B -d $W/d status | grep '#5.*direct'"
[ $bad = 0 ] && echo "ALL OK" || for n in d e; do echo "-- $n"; $N $n $B -d $W/$n status; tail -6 $W/$n.log | cut -c1-160; done
