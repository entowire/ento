#!/usr/bin/env bash
# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash farnodes.sh PATH_TO_BINARY [DELAY_MS_EACH_WAY]
# Three nodes far apart, by default with a round trip of 700 ms, still have to agree on changes. Takes about 40 s.
B=$1; D=${2:-350}; bad=0; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; N="ip netns exec"
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c; do i=$((i+1)); ip netns add $n; ip link add if$n type veth peer name eth0 netns $n; ip link set if$n master br0 up; ip -n $n link set lo up; ip -n $n addr add 192.0.2.$i/24 dev eth0; ip -n $n link set eth0 up; done
e() { local n=$1; shift; timeout 40 $N $n $B -d $W/$n "$@" </dev/null 2>&1; }
up() { $N $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; up $n; sleep .5; done; sleep 1
e a node add b 192.0.2.2:7777 >/dev/null; e a node add c 192.0.2.3:7777 >/dev/null; sleep 3
for n in a b c; do tc -n $n qdisc add dev eth0 root netem delay ${D}ms; done; sleep 8
for k in 1 2 3 4 5; do t=$(date +%s%N); o=$(e a tag set c t$k | tail -1); ms=$((($(date +%s%N)-t)/1000000))
case $o in *committed*) echo "ok    $ms ms: $o";; *) echo "FAIL  $ms ms: $o"; bad=1;; esac; done
[ $bad = 0 ] && echo "ALL OK"
