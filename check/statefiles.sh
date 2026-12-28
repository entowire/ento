# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash statefiles.sh BINARY [OLD_BINARY]
# State files: upgrade from an older build, damaged files, hard kills during ledger changes. Takes about 40 s.
B=$1; OLD=${2:-$1}; mount -t tmpfs t /run; W=/run/w; mkdir -p $W; ip link set lo up
export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key; bad=0
ok() { if [ "$1" = 0 ]; then echo "ok    $2"; else echo "FAIL  $2"; bad=1; fi; }
up() { "$1" -d $W/a up >$W/log 2>&1 & P=$!; for i in $(seq 40); do "$1" -d $W/a status >/dev/null 2>&1 && return 0; kill -0 $P 2>/dev/null || return 1; sleep 0.1; done; return 1; }
h() { $B -d $W/a status | grep -o 'height=[0-9]*' | cut -d= -f2; }
$OLD -d $W/a init --address 127.0.0.1:7777 --ipv4 100.111.0.0/24 >/dev/null
up $OLD; $OLD -d $W/a invite >/dev/null; kill $P; wait $P 2>/dev/null
up $B; ok $? "starts on state from the old build"; [ "$(h)" = 1 ]; ok $? "ledger kept"
$B -d $W/a invite >/dev/null; [ "$(h)" = 2 ]; ok $? "ledger still grows"; kill $P; wait $P 2>/dev/null
ls -A $W/a | tr '\n' ' '; echo; cp -a $W/a $W/good
for f in paxos_acceptor.bin paxos_proposer.bin chain.bin aux.json; do for how in cut empty junk dir; do
  rm -rf $W/a; cp -a $W/good $W/a; [ -e $W/a/$f ] || { echo "skip  $f does not exist"; continue; }
  case $how in cut) truncate -s -1 $W/a/$f;; empty) : >$W/a/$f;; junk) printf 'x' >>$W/a/$f;; dir) rm $W/a/$f; mkdir $W/a/$f;; esac
  if up $B; then ok 1 "$f $how: must not start"; kill $P; else grep -q "$f" $W/log; ok $? "$f $how: $(tail -1 $W/log | cut -c1-150)"; fi; wait $P 2>/dev/null
done; done
rm -rf $W/a; cp -a $W/good $W/a; n=0
for i in $(seq 25); do up $B || { n=$((n + 1)); cat $W/log; continue; }; ($B -d $W/a invite >/dev/null 2>&1 &) ; sleep 0.$(printf %03d $((RANDOM % 250))); kill -9 $P; wait $P 2>/dev/null; done
ok $n "25 hard kills during changes, failed starts: $n"
up $B; ok $? "starts afterwards at height $(h)"; echo "temp files left: $(ls -A $W/a | grep -c tmp)"
[ $bad = 0 ] && echo "ALL OK" || echo "PROBLEMS"
