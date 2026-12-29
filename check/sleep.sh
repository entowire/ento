# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash sleep.sh BINARY PROVIDED_TUN_EXAMPLE
# Device b runs ento as on a phone (examples/provided_tun.rs), and e too, on external power. c and d are ordinary devices.
# After two minutes without traffic: does b send nothing, does DNS leave it asleep, and how soon does its first packet
# arrive? Do c and d stop looking after their path, and get it back? About 3.5 min, most of it waiting.
B=$1; X=$2; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; i=0; bad=0
D=$(cd "$(dirname "$0")" && pwd); N="ip netns exec"
ip link add br0 type bridge; ip link set br0 up
for n in a b c d e; do i=$((i+1)); ip netns add $n; ip link add out-$n type veth peer name eth0 netns $n; ip link set out-$n master br0 up
ip -n $n link set lo up; ip -n $n link set eth0 up; ip -n $n addr add 192.0.2.$i/24 dev eth0; tc -n $n qdisc add dev eth0 root netem delay 20ms; done
ok() { local m=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok    $m"; else echo "FAIL  $m"; bad=1; fi; }; no() { local m=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL  $m"; bad=1; else echo "ok    $m"; fi; }
A="$N a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
inv() { $A invite 2>/dev/null | grep -oE 'ento:[^ ]+' | head -1; }
$N c python3 $D/dns_server.py 192.0.2.3 >/dev/null 2>&1 &
for n in b c d e; do case $n in b|e) $N $n $X $W/$n join $n "$(inv)";; *) $N $n $B -d $W/$n join --name $n "$(inv)";; esac >/dev/null 2>&1 || echo "FAIL  join $n"; done   # a 1, b 2, c 3, d 4, e 5
touch $W/power; $N b $X $W/b home 192.0.2.3:53 >$W/b.log 2>&1 & pb=$!; ENTO_POWER=$W/power $N e $X $W/e >$W/e.log 2>&1 &
for n in c d; do $N $n $B -d $W/$n up >$W/$n.log 2>&1 & done
st() { $N $1 $B -d $W/$1 status; }; ping1() { $N $1 ping -c1 -W${3:-2} 100.111.0.$2; }
dns() { $N b python3 $D/dns_server.py ask "$($N b $B -d $W/b status --json | sed -n 's/.*"ipv6": "\(fd.*\)::1",.*/\1:1::53/p')" $1 | grep -qx "$2"; }
sleep 5; ping1 b 3 >/dev/null; ping1 c 4 >/dev/null; ok "direct at first" sh -c "$N b $B -d $W/b status | grep -q '#3.*direct'"
seen() { timeout 30 tcpdump -l -nn -i out-$1 "$2" 2>/dev/null | grep -c " IP "; }
sleep 135; seen b ip >$W/nb & seen c "udp and host 192.0.2.4" >$W/nc; sleep 0.5; read nb <$W/nb; read nc <$W/nc
echo "      in 30 s without use: the phone $nb packets, c and d $nc between them"
ok "the phone is silent" [ $nb = 0 ]; ok "c and d are silent" [ $nc -le 2 ]
ok "its status says so" sh -c "$N b $B -d $W/b status | grep -q 'silent until'"; ok "c shows d as idle" sh -c "$N c $B -d $W/c status | grep -q '#4.*idle'"
ok "a phone on external power is still there" ping1 c 5
ok "DNS works asleep" dns example.com 198.51.100.7; ok "still asleep" sh -c "$N b $B -d $W/b status | grep -q 'silent until'"
$N c ping -c8 -i0.5 -W1 100.111.0.2 >/dev/null 2>&1; ok "asleep even when others call" sh -c "$N b $B -d $W/b status | grep -q 'silent until'"
$N b ping -c1 -W10 100.111.0.3 >$W/first; echo "      first packet after the sleep: $(grep -oE 'time=.*' $W/first || echo lost)"
ok "the first packet arrives within 2 s" awk -F'time=' '/time=/{split($2,t," "); f=(t[1]<2000)} END{exit !f}' $W/first
t=$(date +%s%N); while ! st b | grep -q '#3.*direct' && [ $(($(date +%s%N)-t)) -lt 9000000000 ]; do ping1 b 3 >/dev/null; sleep 0.1; done
echo "      direct again after $((($(date +%s%N)-t)/1000000)) ms"; ok "direct again" sh -c "$N b $B -d $W/b status | grep -q '#3.*direct'"
ok "c reaches the phone again" ping1 c 2; ping1 c 4 >/dev/null; sleep 2.5; ok "c and d have a direct path again" sh -c "$N c $B -d $W/c status | grep -q '#4.*direct'"
[ $bad = 0 ] && echo "ALL OK" || tail -15 $W/b.log
