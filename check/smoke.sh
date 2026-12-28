# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash smoke.sh PATH_TO_BINARY
# Two devices in private network namespaces; all state is in memory. Takes about 40 s.
B=$1; mount -t tmpfs t /run; mkdir -p /run/netns /run/w; W=/run/w
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
ip netns add a; ip netns add b
ip link add va netns a type veth peer name vb netns b
for n in a b; do ip -n $n link set lo up; ip -n $n link set v$n up; done
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
A="ip netns exec a"; C="ip netns exec b"
up() { ip netns exec $1 $B up --dir $W/$1 --iface lt0 >>$W/$1.log 2>&1 & eval P$1=$!; }
# wait_ping NS ADDR SECONDS: time until the first reply
wait_ping() { local s=$(date +%s%N); while [ $((($(date +%s%N)-s)/1000000000)) -lt $3 ]; do ip netns exec $1 ping -c1 -W0.5 $2 >/dev/null 2>&1 && { echo "$1 -> $2 OK after $((($(date +%s%N)-s)/1000000)) ms"; return; }; sleep 0.02; done; echo "$1 -> $2 FAILED within $3 s"; }
echo "== init, up, invite, join"
$A $B init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 --name node-1 --dir $W/a
up a; sleep 1; U=$($A $B invite --dir $W/a)
$C timeout 20 $B join --name lap --dir $W/b "$U" 2>&1; echo "join rc $?"
up b
echo "== ping"; wait_ping b 100.111.0.1 8; wait_ping a 100.111.0.2 4
$C ping -c20 -i0.05 -W1 -s1200 100.111.0.1 | tail -2
echo "== TCP listeners (must be none)"; $A ss -Hltn
echo "== restart device"; kill -9 $Pb; sleep 0.5; up b; wait_ping b 100.111.0.1 8
echo "== restart node"; kill -9 $Pa; sleep 0.5; up a; wait_ping b 100.111.0.1 25
echo "== invite used twice (must fail)"; $C timeout 5 $B join --name lap2 --dir $W/b2 "$U" 2>&1; echo "join rc $?"
echo "== revoke"; $A $B revoke --dir $W/a 2; sleep 0.5; $C ping -c3 -i0.3 -W1 100.111.0.1 | tail -2 | head -1
$A $B status --dir $W/a
for n in a b; do echo "== log $n"; tail -8 $W/$n.log | cut -c1-200; done
