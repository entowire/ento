# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash keys.sh PATH_TO_BINARY
# Admin and recovery keys outside the node: files, passphrases, several admins, proposals, recovery. All state is in memory.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W/k /run/netns; cd $W/k; export ENTO_PASSPHRASE=lab
for n in a b c; do ip netns add $n; ip -n $n link set lo up; done
ip -n a link add br0 type bridge; ip -n a link set br0 up; ip -n a addr add 192.0.2.1/24 dev br0
i=2; for n in b c; do ip link add v$n netns a type veth peer name e0 netns $n; ip -n a link set v$n master br0 up; ip -n $n link set e0 up; ip -n $n addr add 192.0.2.$i/24 dev e0; i=$((i+1)); done
e() { local n=$1; shift; timeout 25 ip netns exec $n $B -d $W/$n "$@" </dev/null 2>&1; }
up() { ip netns exec $1 $B -d $W/$1 up --iface lt0 >>$W/$1.log 2>&1 & eval P$1=$!; }
# ok TEXT CMD...: must succeed; no TEXT CMD...: must be refused
ok() { local t=$1 o; shift; if o=$("$@"); then echo "PASS  $t"; else echo "FAIL  $t: $(echo "$o" | tail -2 | cut -c1-260)"; fi; }
no() { local t=$1 o; shift; if o=$("$@"); then echo "FAIL  $t was accepted: $(echo "$o" | tail -1 | cut -c1-200)"; else echo "PASS  $t refused: $(echo "$o" | tail -1 | cut -c1-200)"; fi; }
# png NS ADDR SECONDS: ping until the first reply (one ping with -w can give up early)
png() { local s=$(date +%s%N) i; for i in $(seq $((${3:-8}*2))); do ip netns exec $1 ping -c1 -W0.5 $2 >/dev/null 2>&1 && { echo "      $1 -> $2 after $((($(date +%s%N)-s)/1000000)) ms"; return; }; done; return 1; }
prop() { python3 -I - "$@" <<'P'
import json,sys
f,k,v=sys.argv[1:4]; d=json.load(open(f))
if k=='flip': i=int(v); h=d['entry_hex']; d['entry_hex']=h[:i]+('0' if h[i]!='0' else '1')+h[i+1:]
else: d[k]=v
json.dump(d,open(f,'w'))
P
}
echo "== files"
ok "init" e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 --admin-key a1.key --recovery-key r1.key
grep -Eo '"(admin|recovery)_key[^,]*' $W/a/identity.json; echo "modes: $(stat -c '%n %a' a1.key r1.key $W/a/identity.json | tr '\n' ' ')"
no "init, new key over an existing one" e b init --address 192.0.2.2:7777 --no-passphrase --admin-key a1.key --recovery-key rx.key; ls $W/b rx.key 2>&1 | head -3
up a; sleep 1.5
no "invite without key" e a invite
ENTO_PASSPHRASE=bad no "invite with wrong passphrase" e a -k a1.key invite
no "invite with recovery key" e a -k r1.key invite
U=$(e a -k a1.key invite); ok "join" e b join --name b "$U"; up b
U=$(e a -k a1.key invite); ok "join" e c join --name c "$U"; up c; sleep 2
ok "invite from a non-node device" e b -k a1.key invite
echo "== admins"
for k in a2 a3 a4; do e a admin keygen $k.key >/dev/null; done; e a admin keygen r2.key --role recovery >/dev/null
for k in a2 a3; do ok "add $k" e a -k a1.key admin add $k.key; sleep 0.5; done
ok "threshold 2" e a -k a1.key admin threshold 2; sleep 1; e a admin list | cut -c1-160
no "one signature of two" e a -k a1.key route set 3 10.9.0.0/24
ok "two keys at once" e a -k a1.key -k a2.key route set 3 10.9.0.0/24; sleep 0.5
G=$(e a -k a1.key -k a2.key invite)
echo "-- proposals"
ok "proposal" e a -k a1.key route set --out p1 3 10.8.0.0/24; ls -l p1 | cut -c1-10
no "submit with one signature" e a submit p1
cp p1 p2; prop p2 description "Harmless rename"; e a -k a2.key sign p2 | cut -c1-240
cp p1 p3; prop p3 flip 400; no "changed body: sign" e a -k a2.key sign p3; no "changed body: submit" e a submit p3
cp p1 p4; no "extra signature by a stranger" e a -k a4.key sign p4
ok "sign on another device" e b -k a2.key sign p1; ok "submit from another device" e b submit p1; sleep 0.5
no "submit again" e a submit p1
ok "invite proposal" e a -k a1.key invite --out p5; e a -k a3.key sign p5 >/dev/null; grep -c 'ento:' p5; ok "submit invite" e a submit p5
echo "-- removal"
ok "remove a2" e a -k a1.key -k a3.key admin remove a2.key; sleep 1
no "removed admin signs" e a -k a1.key -k a2.key route set 3 10.7.0.0/24
no "invite made with the removed admin" timeout 15 ip netns exec b $B -d $W/z join --name z "$G"
no "threshold above admins" e a -k a1.key -k a3.key admin remove a3.key
echo "== recovery"
cp $W/a/chain.bin backup.bin
no "recover with admin key" e a -k a1.key recover --node 1=192.0.2.1:7777
ok "live recover, new admin and recovery key" e a -k r1.key recover --node 1=192.0.2.1:7777 --admin a4.key --threshold 1 --new-recovery r2.key; sleep 3
e a admin list | cut -c1-160
no "old admin" e a -k a1.key -k a3.key route set 3 10.6.0.0/24; ok "new admin" e a -k a4.key route set 3 10.6.0.0/24
no "old recovery key" e a -k r1.key recover --node 1=192.0.2.1:7777
png b 100.111.0.1 10 && echo "PASS  b reaches a after recovery" || echo "FAIL  b does not reach a after recovery"
echo "-- node lost, new server from backup"
cp $W/a/chain.bin backup.bin; kill -9 $Pa; sleep 0.5
n() { timeout 25 ip netns exec a $B -d $W/n "$@" </dev/null 2>&1; }
ok "recover on a new server, --out" n recover --chain backup.bin --new-node n1=192.0.2.1:7777 --out p6; stat -c '%n %a' $W/n/*
no "sign p6 with an admin key" e b -k a4.key sign p6
ok "sign p6 elsewhere" e b -k r2.key sign p6; O=$(n recover --apply p6); echo "$O" | cut -c1-160
ip netns exec a $B -d $W/n up --iface lt0 >$W/n.log 2>&1 & sleep 1.5
L=$(echo "$O" | grep -o '192.0.2.1:7777/[0-9a-f]*' | head -1); echo "address and key: $L"
echo "-- node use"
bad=$(echo $L | sed 's/.$//')$(echo $L | grep -q '0$' && echo 1 || echo 0)
s=$(date +%s); no "wrong key" e b node use $bad; echo "  took $(($(date +%s)-s)) s"
no "cut-off key" e b node use ${L%??}
ok "b switches while running" e b node use $L
kill -9 $Pc; sleep 0.3; ok "c switches while stopped" e c node use $L; up c
png b 100.111.0.4 15 && echo "PASS  b reaches the new node" || echo "FAIL  b does not reach the new node"
png c 100.111.0.4 15 && echo "PASS  c reaches the new node" || echo "FAIL  c does not reach the new node"
png c 100.111.0.2 15 && echo "PASS  c reaches b" || echo "FAIL  c does not reach b"
ok "b again (nothing to do)" e b node use $L; s=$(date +%s%N)
ok "change after recovery" n -k a4.key route set 3 10.5.0.0/24
for i in $(seq 60); do e b status | grep -q 10.5.0.0 && break; sleep 0.25; done; echo "b has the change $((($(date +%s%N)-s)/1000000)) ms after the needless node use"
echo "== log b"; tail -5 $W/b.log | cut -c1-200; echo "== log n"; tail -5 $W/n.log | cut -c1-200
