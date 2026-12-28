#!/bin/bash
# Admin and recovery key files: init with existing keys, no passphrase, and adding, changing and removing one.
# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash adminkeys.sh BINARY. About 20 s.
B=$(realpath "$1"); mount -t tmpfs t /run; W=/run/w; mkdir -p $W; cd $W; bad=0
unset ENTO_PASSPHRASE ENTO_KEY ENTO_ADMIN_PASSPHRASE ENTO_RECOVERY_PASSPHRASE ENTO_NEW_PASSPHRASE ENTO_PASSPHRASE_FILE
ip link set lo up; ip link add d0 type dummy; ip addr add 192.0.2.1/24 dev d0; ip link set d0 up
ok() { local m=$1 o; shift; if o=$(setsid "$@" 2>&1 </dev/null); then echo "ok    $m"; else echo "FAIL  $m: $(echo "$o" | tail -2)"; bad=1; fi; }
no() { local m=$1 w=$2 o; shift 2; if o=$(setsid "$@" 2>&1 </dev/null); then echo "FAIL  $m: accepted"; bad=1; elif echo "$o" | grep -q -- "$w"; then echo "ok    $m: $(echo "$o" | tail -1 | cut -c1-120)"; else echo "FAIL  $m: $o"; bad=1; fi; }
is() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: '$2', expected '$3'"; bad=1; fi; }
hash() { grep -o '"key_hash_hex": "[0-9a-f]*' "$1" | cut -d'"' -f4; }
A="--address 192.0.2.1:7777 --ipv4 100.111.0.0/24"

echo "== keys made before the network"
ok "admin key" env ENTO_PASSPHRASE=one $B admin keygen a.key
ok "recovery key" env ENTO_PASSPHRASE=two $B admin keygen r.key --role recovery
s=$(sha256sum a.key r.key)
no "init, wrong passphrase" "wrong passphrase" env ENTO_ADMIN_PASSPHRASE=bad ENTO_RECOVERY_PASSPHRASE=two $B -d n1 init $A --admin-key a.key --recovery-key r.key
no "init, roles swapped" "for the role" env ENTO_PASSPHRASE=one $B -d n1 init $A --admin-key r.key --recovery-key a.key
no "init, --no-passphrase for an existing key" "for a new admin key" env ENTO_PASSPHRASE=one $B -d n1 init $A --admin-key a.key --no-passphrase
is "refused inits leave nothing" "$(ls n1 2>/dev/null)" ""
ok "init with both" env ENTO_ADMIN_PASSPHRASE=one ENTO_RECOVERY_PASSPHRASE=two $B -d n1 init $A --admin-key a.key --recovery-key r.key
is "key files unchanged" "$(sha256sum a.key r.key)" "$s"
is "they are the network's keys" "$($B -d n1 admin list | grep -oE '[0-9a-f]{96}' | xargs)" "$(hash a.key) $(hash r.key)"
is "no copies in the state directory" "$(ls n1 | grep -c '\.key$')" 0
mkdir n2; cp a.key n2/admin.key
no "a key in the default place is not used unasked" "already exists" env ENTO_PASSPHRASE=one $B -d n2 init $A
ok "one existing, one new" env ENTO_ADMIN_PASSPHRASE=one ENTO_RECOVERY_PASSPHRASE=x $B -d n3 init $A --admin-key a.key --recovery-key new-r.key
is "the new one was made" "$(grep -c recovery new-r.key)" 1

echo "== no passphrase"
ok "init" env ENTO_RECOVERY_PASSPHRASE=two $B -d n4 init $A --no-passphrase
is "mode of the admin key" "$(stat -c %a n4/admin.key)" 600
is "the recovery key is encrypted" "$(grep -c '"backend": "passphrase"' n4/recovery.key)" 1
no "init without a recovery passphrase" "cannot read passphrase for New passphrase for recovery key" $B -d n5 init $A --no-passphrase
no "recovery key without one" "only an admin key" $B admin keygen q.key --role recovery --no-passphrase
$B -d n4 up --iface lt0 >up.log 2>&1 & for i in $(seq 50); do $B -d n4 status >/dev/null 2>&1 && break; sleep 0.2; done
ok "invite without asking" $B -d n4 invite --key n4/admin.key
chmod 644 n4/admin.key; is "warning when others can read it" "$($B -d n4 invite --key n4/admin.key 2>&1 >/dev/null </dev/null | grep -c 'other users can read')" 1

echo "== add, change, remove"
k=$(hash n4/admin.key); ln -s n4/admin.key link.key; chown 1234:1234 n4/admin.key
no "add without a terminal or variable" "cannot read the new passphrase" $B admin passphrase link.key
ok "add" env ENTO_NEW_PASSPHRASE=three $B admin passphrase link.key
is "same key, own file, private, owner kept" "$(hash n4/admin.key) $(test -L link.key && echo link) $(stat -c '%a %u' n4/admin.key)" "$k link 600 1234"
is "the secret is gone from the file" "$(grep -c secret_hex n4/admin.key)" 0
no "invite needs it now" "cannot read passphrase" $B -d n4 invite --key n4/admin.key
ok "invite with it" env ENTO_PASSPHRASE=three $B -d n4 invite --key n4/admin.key
s=$(sha256sum n4/admin.key)
no "change with the wrong old one" "wrong passphrase" env ENTO_PASSPHRASE=bad ENTO_NEW_PASSPHRASE=four $B admin passphrase n4/admin.key
is "file untouched" "$(sha256sum n4/admin.key)" "$s"
echo four >p4; ok "change, from a file" env ENTO_PASSPHRASE=three $B admin passphrase n4/admin.key --new-passphrase-file p4
no "the old one is refused" "wrong passphrase" env ENTO_PASSPHRASE=three $B -d n4 invite --key n4/admin.key
ok "the new one works" env ENTO_PASSPHRASE=four $B -d n4 invite --key n4/admin.key
ok "remove" env ENTO_PASSPHRASE=four $B admin passphrase n4/admin.key --no-passphrase
ok "invite without asking again" $B -d n4 invite --key n4/admin.key
ok "recovery key: change" env ENTO_PASSPHRASE=two ENTO_NEW_PASSPHRASE=five $B admin passphrase r.key
no "recovery key: remove" "only an admin key" env ENTO_PASSPHRASE=five $B admin passphrase r.key --no-passphrase
sed 's/"role": "admin"/"role": "recovery"/' n4/admin.key >forged.key
no "unencrypted recovery file" "only an admin key" $B -d n4 recover --key forged.key --node 1=192.0.2.1:7777
is "no temporary files left" "$(ls -A . n4 | grep -c tmp)" 0
printf 'typed\ntyped\n' | timeout 20 script -qec "$B admin passphrase n4/admin.key" /dev/null >tty.log 2>&1
ok "add at a terminal" env ENTO_PASSPHRASE=typed $B -d n4 invite --key n4/admin.key
is "it is not shown" "$(tail -c +12 tty.log | grep -c 'typed.*typed')" 0
kill %1; wait 2>/dev/null; [ $bad = 0 ] && echo "ALL OK"; exit $bad
