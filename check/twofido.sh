# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash twofido.sh PATH_TO_BINARY
# Two software FIDO2 keys of the same model plugged in at once, found by ento itself. /dev and /sys are private copies here.
B=$(realpath $1); K=$(dirname $(realpath $0)); mount -t tmpfs t /run; D=/run/d; mkdir -p $D /run/dev/pts /run/h; mount --rbind /dev/pts /run/dev/pts
for x in "null 1 3" "zero 1 5" "random 1 8" "urandom 1 9" "tty 5 0" "ptmx 5 2"; do set -- $x; mknod -m 666 /run/dev/$1 c $2 $3; done
mount --rbind /run/dev /dev; mount -t tmpfs t /sys/class || exit 1; mkdir /sys/class/hidraw; cd $D; export HOME=$D
unset ENTO_PASSPHRASE ENTO_FIDO2_PIN ENTO_PASSPHRASE_FILE
s() { echo "$2" >$1.json.t; mv $1.json.t $1.json; }
plug() { mkdir -p /sys/class/hidraw/hidraw$1/device; printf '\x06\xd0\xf1\x09\x01' >/sys/class/hidraw/hidraw$1/device/report_descriptor; echo "HID_NAME=Test Key" >/sys/class/hidraw/hidraw$1/device/uevent; }
unplug() { rm -r /sys/class/hidraw/hidraw$1; }
s k0 '{"pin":"0000"}'; s k1 '{"pin":"1111"}'
for i in 0 1; do python3 $K/fidokey.py /dev/hidraw$i k$i.json 2>k$i.err & done; for i in $(seq 40); do [ -e /dev/hidraw0 ] && [ -e /dev/hidraw1 ] && break; sleep 0.1; done
e() { timeout 20 setsid -w bash -c '"$@"; exit $?' - $B -d $D/n "$@" </dev/null 2>&1; }
ok() { local t=$1 o; shift; if o=$("$@"); then echo "PASS  $t"; else echo "FAIL  $t: $(echo "$o" | tail -2 | cut -c1-260)"; fi; }
no() { local t=$1 o; shift; if o=$("$@"); then echo "FAIL  $t was accepted"; else echo "PASS  $t refused: $(echo "$o" | tail -1 | cut -c1-230)"; fi; }
pin() { ENTO_FIDO2_PIN=$1 "${@:2}"; }
use() { cp $1.prop p.prop; e "${@:2}" --key $1.key sign p.prop; }
tries() { python3 -I -c "
import json
for k in 'k0','k1': print('  tries left on',k,json.load(open(k+'.json')).get('retries',8))"; }
touches() { python3 -I -c "
import json;print('  requests to k$1:',[(x[0],x[2]) for x in json.load(open('k$1.json.log'))][-$2:])"; }
export ENTO_PASSPHRASE=lab; e init --address 192.0.2.1:7777 --admin-key a.key --recovery-key r.key >/dev/null; unset ENTO_PASSPHRASE
plug 0; ok "create on key 0" pin 0000 e admin keygen f0.key --fido2; unplug 0; plug 1; ok "create on key 1" pin 1111 e admin keygen f1.key --fido2;
for f in f0 f1; do ENTO_PASSPHRASE=lab e --key a.key admin add --out $f.prop $f.key >/dev/null; done; plug 0
no "create with two keys plugged in" pin 0000 e admin keygen z.key --fido2
echo "== both plugged in"; ok "file of key 0" pin 0000 use f0; ok "file of key 1" pin 1111 use f1; tries; touches 0 1
echo "== only the wrong key"; unplug 1; no "file of key 1" pin 1111 use f1; tries; plug 1
echo "== a key that answers oddly (0x27)"; s k0 '{"pin":"0000","probe_error":39}'; ok "file of key 1, which answers properly" pin 1111 use f1; no "file of key 0" pin 0000 use f0; ok "file of key 0, --fido2-device" pin 0000 use f0 --fido2-device /dev/hidraw0
unplug 1; ok "file of key 0, alone" pin 0000 use f0; plug 1; tries
echo "== no PIN available"; s k0 '{"pin":"0000"}'; ENTO_PASSPHRASE=lab no "only ENTO_PASSPHRASE set" use f0; echo lab >pf; no "only --passphrase-file" use f0 --passphrase-file pf; tries
cat k?.err; python3 -I -c "
import json;print('odd requests:',[x for f in('k0','k1') for x in json.load(open(f+'.json.log')) if x[3]])"; ls -l /dev/hidraw* | wc -l
