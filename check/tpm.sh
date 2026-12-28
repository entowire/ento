# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash tpm.sh PATH_TO_BINARY   (needs swtpm and tpm2-tools)
# Device keys sealed in software TPMs, never the machine's own. All state is in memory. Takes about 45 s. (AppArmor lets swtpm use only /tmp.)
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W/k /run/netns; T=$(mktemp -d /tmp/entotpm.XXXX); trap "rm -rf $T" EXIT; mkdir $T/t1 $T/t2; cd $W/k; export ENTO_PASSPHRASE=lab
for n in a b; do ip netns add $n; ip -n $n link set lo up; done
ip link add va netns a type veth peer name vb netns b; for n in a b; do ip -n $n link set v$n up; done; ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
# tpm N [KEEP]: start software TPM N on a socket; it exits with its client, so it is restarted in a loop
tpm() { while :; do swtpm socket --tpm2 --tpmstate dir=$T/t$1 --server type=unixio,path=$T/tpm$1 --ctrl type=unixio,path=$T/ctl$1 --flags ${2:-not-need-init,startup-clear} >/dev/null 2>&1; done & eval T$1=$!; for i in $(seq 30); do [ -S $T/tpm$1 ] && break; sleep 0.1; done; }
tpm 1; tpm 2
e() { local n=$1 t=$2; shift 2; ENTO_TPM_DEVICE=$T/tpm$t timeout 25 ip netns exec $n $B -d $W/$n "$@" </dev/null 2>&1; local r=$?; sleep 0.3; return $r; }
up() { ENTO_TPM_DEVICE=$T/tpm$2 ip netns exec $1 $B -d $W/$1 up --iface lt0 >>$W/$1.log 2>&1 & eval P$1=$!; }
ok() { local t=$1 o; shift; if o=$("$@"); then echo "PASS  $t"; else echo "FAIL  $t: $(echo "$o" | tail -2 | cut -c1-260)"; fi; }
no() { local t=$1 o; shift; if o=$("$@"); then echo "FAIL  $t was accepted: $(echo "$o" | tail -1 | cut -c1-200)"; else echo "PASS  $t refused: $(echo "$o" | tail -1 | cut -c1-230)"; fi; }
png() { local i; for i in $(seq 20); do ip netns exec $1 ping -c1 -W0.5 $2 >/dev/null 2>&1 && { echo "PASS  $1 reaches $2"; return; }; done; echo "FAIL  $1 does not reach $2"; }
# change one hex digit of a field in the sealed part
flip() { python3 -I - "$@" <<'P'
import json,sys
f,k=sys.argv[1:3]; d=json.load(open(f)); s=d['tpm_sealed']
if k=='pcrs': s['pcrs']=[int(x) for x in sys.argv[3].split(',') if x]
else: h=s[k]; i=len(h)//2; s[k]=h[:i]+('0' if h[i]!='0' else '1')+h[i+1:]
json.dump(d,open(f,'w'))
P
}
echo "== init and join"
ok "init --tpm" e a 1 init --tpm --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 --admin-key a.key --recovery-key r.key
echo "fields: $(python3 -I -c "import json;d=json.load(open('$W/a/identity.json'));print({k:(v if not isinstance(v,dict) else sorted(v)) for k,v in d.items()})" | cut -c1-260)"
up a 1; sleep 1.5; U=$(e a 1 -k a.key invite)
no "join with a missing TPM" e b 9 join --tpm --name b "$U"; ls $W/b 2>/dev/null
ok "join --tpm, same invite" e b 2 join --tpm --name b "$U"; up b 2; png b 100.111.0.1
echo "== stolen or damaged files"; kill $Pb; sleep 0.5
no "up with another TPM" e b 1 up; cp $W/b/identity.json good
for f in tpm_private_hex tpm_public_hex ciphertext_hex nonce_hex key_hash_hex wg_pub_hex; do flip $W/b/identity.json $f; no "changed $f" e b 2 up; cp good $W/b/identity.json; done
flip $W/b/identity.json pcrs 7; no "added PCR list" e b 2 up; cp good $W/b/identity.json
echo "== TPM restarted (reboot)"; swtpm_ioctl --unix $T/ctl2 -s 2>/dev/null; sleep 0.5; up b 2; png b 100.111.0.1; kill $Pb; sleep 0.5
echo "== unseal, seal"
ok unseal e b 2 keys unseal; no "unseal twice" e b 2 keys unseal; no "seal, missing TPM" e b 9 keys seal; cmp -s <(python3 -I -c "import json;print(bool(json.load(open('$W/b/identity.json')).get('wg_priv_hex')))") <(echo True) && echo "PASS  keys kept after a failed seal" || echo "FAIL  keys lost after a failed seal"
no "seal with empty PCR list" e b 2 keys seal --tpm-pcrs ""; grep -q tpm_private $W/b/identity.json && e b 2 keys unseal >/dev/null
no "seal with PCR 24" e b 2 keys seal --tpm-pcrs 24
ok "seal to PCR 7,15" e b 2 keys seal --tpm-pcrs 7,15; ok "unseal with unchanged PCRs" e b 2 keys unseal; ok "seal again" e b 2 keys seal --tpm-pcrs 7,15; stat -c '%a %n' $W/b/identity.json; up b 2; png b 100.111.0.1; kill $Pb
for i in $(seq 12); do e b 2 keys unseal >/dev/null && e b 2 keys seal >/dev/null || { echo "FAIL  handle leak at round $i"; break; }; done; echo "12 rounds of unseal and seal done"
grep -c . $W/b.log; tail -3 $W/b.log | cut -c1-160
