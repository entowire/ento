# Usage: bash fido.sh PATH_TO_BINARY     admin keys protected by a software FIDO2 key (fidokey.py); no real key is touched. Takes about 20 s.
B=$(realpath $1); K=$(dirname $(realpath $0)); D=$(mktemp -d /tmp/entofido.XXXX); cd $D; trap 'kill $P1 $P2 2>/dev/null; rm -rf $D' EXIT
unset ENTO_PASSPHRASE ENTO_FIDO2_PIN ENTO_PASSPHRASE_FILE ENTO_ADMIN_PASSPHRASE
s() { echo "$2" >$1.json.t; mv $1.json.t $1.json; }
s k1 '{}'; s k2 '{}'; python3 $K/fidokey.py k1 k1.json 2>k1.err & P1=$!; python3 $K/fidokey.py k2 k2.json 2>k2.err & P2=$!; for i in $(seq 30); do [ -e k1 ] && [ -e k2 ] && break; sleep 0.1; done
# no terminal for prompts; the extra shell keeps the software key's own terminal from becoming one
e() { timeout 20 setsid -w bash -c '"$@"; exit $?' - $B -d $D/n "$@" </dev/null 2>&1; }
ok() { local t=$1 o; shift; if o=$("$@"); then echo "PASS  $t"; else echo "FAIL  $t: $(echo "$o" | tail -2 | cut -c1-260)"; fi; }
no() { local t=$1 o; shift; if o=$("$@"); then echo "FAIL  $t was accepted: $(echo "$o" | tail -1 | cut -c1-200)"; else echo "PASS  $t refused: $(echo "$o" | tail -1 | cut -c1-230)"; fi; }
gen() { e --fido2-device $1 admin keygen $2 --fido2; }
use() { e --fido2-device $1 --key $2 sign p.prop; }          # opening the key file is what is tested
pin() { ENTO_FIDO2_PIN=$1 "${@:2}"; }
reset() { cp p0.prop p.prop; }
export ENTO_PASSPHRASE=lab; e init --address 192.0.2.1:7777 --admin-key a.key --recovery-key r.key >/dev/null; unset ENTO_PASSPHRASE
ok "check" e --fido2-device k1 fido2 check; e --fido2-device k1 fido2 check | sed -n '3,20p'
# a proposal that introduces the new key, so that the new key may sign it
prop() { ENTO_PASSPHRASE=lab e --key a.key admin add --out p.prop $1 >/dev/null; cp p.prop p0.prop; }
for pr in 2 1; do echo "== PIN protocol $pr"
s k1 "{\"protocols\":[$pr]}"; rm -f n$pr.key p$pr.key; ok "create without PIN" gen k1 n$pr.key; gen k1 x$pr.key | grep -c 'has no PIN'; prop n$pr.key; ok "sign" use k1 n$pr.key; reset
s k1 "{\"protocols\":[$pr],\"always_uv\":true,\"pin\":\"1234\"}"; no "no-PIN file, key now always asks" pin 1234 use k1 n$pr.key
s k1 "{\"protocols\":[$pr],\"pin\":\"1234\"}"; ok "no-PIN file, key has a PIN but does not insist" use k1 n$pr.key; reset
ok "create with PIN" pin 1234 gen k1 p$pr.key; prop p$pr.key; ok "sign with PIN" pin 1234 use k1 p$pr.key; reset
no "sign without PIN" use k1 p$pr.key
s k1 "{\"protocols\":[$pr],\"always_uv\":true,\"pin\":\"1234\"}"; ok "PIN file, key now always asks" pin 1234 use k1 p$pr.key; reset; done
echo "== wrong things"
s k1 '{"pin":"1234"}'; no "wrong PIN" pin 9999 use k1 p2.key; echo "  PIN tries left: $(python3 -I -c "import json;print(json.load(open('k1.json'))['retries'])") of 8"
s k1 '{"pin":"1234"}'; ENTO_PASSPHRASE=lab use k1 p2.key >/dev/null; echo "  tries left after running with ENTO_PASSPHRASE set for another key: $(python3 -I -c "import json;print(json.load(open('k1.json')).get('retries',8))") of 8"
s k1 '{"pin":"1234","touch":false}'; no "nobody touches" pin 1234 use k1 p2.key
s k1 '{"pin":"1234","lie_uv":true}'; no "wrong PIN flag in the answer" pin 1234 use k1 p2.key; no "wrong PIN flag when creating" pin 1234 gen k1 z.key; ls z.key 2>/dev/null
s k2 '{"pin":"1234"}'; no "another key" pin 1234 use k2 p2.key
s k1 '{"pin":"1234"}'; python3 -I -c "
import json;d=json.load(open('p2.key'));print('  modes:',d['fido2']);d['fido2']['uv']=False;json.dump(d,open('f.key','w'))"; no "uv changed in the file" pin 1234 use k1 f.key
python3 -I -c "
import json;print('  odd requests seen:',[x for f in('k1','k2') for x in json.load(open(f+'.json.log')) if x[3]])"; cat k?.err
