#!/bin/bash
# Installs, upgrades and removes the deb and rpm packages in containers that run systemd.
# Usage: packages.sh OLD_PACKAGE_DIR NEW_PACKAGE_DIR (x86-64 packages of two versions). Images are built once.
# Debian, Ubuntu, Fedora, AlmaLinux and Rocky Linux, three at a time. Takes about 150 s.
O=$(realpath $1); W=$(realpath $2); T=$(mktemp -d /tmp/entopkg.XXXX)
APT='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv iproute2 >/dev/null'
DNF='dnf install -y -q --setopt=install_weak_deps=False systemd iproute findutils >/dev/null'
img() { docker image inspect entolab:pkg-$1 >/dev/null 2>&1 || printf 'FROM %s\nRUN %s\n' "$2" "$3" | docker build -q -t entolab:pkg-$1 - >/dev/null; }
run() { local d=$1 t=$2 N=entopkg-$1 bad=0
x() { docker exec -e ENTO_PASSPHRASE=lab $N "$@" 2>&1; }
ok() { local m=$1 o; shift; if o=$("$@"); then echo "ok    $m"; else echo "FAIL  $m: $(echo "$o" | tail -3 | tr '\n' ' ' | cut -c1-300)"; bad=1; fi; }
is() { local m=$1 w=$2 o; shift 2; o=$("$@"); if [ "$o" = "$w" ]; then echo "ok    $m"; else echo "FAIL  $m: '$o', expected '$w'"; bad=1; fi; }
docker rm -f $N >/dev/null 2>&1
docker run -d --name $N --cgroupns private --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt apparmor=unconfined --security-opt seccomp=unconfined --tmpfs /run --tmpfs /tmp --device /dev/net/tun -v $O:/old:ro -v $W:/new:ro entolab:pkg-$d \
  sh -c 'mount -o remount,rw /sys/fs/cgroup; exec $(ls /lib/systemd/systemd /usr/lib/systemd/systemd 2>/dev/null | head -1)' >/dev/null || return
for i in $(seq 60); do x systemctl is-system-running | grep -qE 'running|degraded' && break; sleep 0.3; done
if [ $t = deb ]; then I="dpkg -i"; R="dpkg -r ento"; P='*amd64.deb'; else I="rpm -U"; R="rpm -e ento"; P='*x86_64.rpm'; fi
pid() { x systemctl show -p MainPID --value $1; }
ok "install" x sh -c "$I /old/$P"
V=$(x ento --version); echo "      $V"
is "not enabled after the install" "disabled disabled" x sh -c 'echo $(systemctl is-enabled ento) $(systemctl is-enabled ento@x)'
is "not started after the install" "inactive" x systemctl is-active ento
is "only expected files" "/usr/bin/ento /usr/lib/systemd/system/ento.service /usr/lib/systemd/system/ento@.service" x sh -c "(dpkg -L ento 2>/dev/null || rpm -ql ento) | grep -v share | while read f; do [ -f \$f ] && echo \$f; done | sort | xargs"
is "owner and mode" "root:root 755 root:root 644" x sh -c 'echo $(stat -c "%U:%G %a" /usr/bin/ento /usr/lib/systemd/system/ento.service)'
is "units are valid" "" x sh -c 'systemd-analyze verify ento.service ento@home.service 2>&1 | grep -i ento'
A=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $N)
n=7777; for s in "" -home -idle; do ok "init ento$s" x ento -d /var/lib/ento$s init --address $A:$n --ipv4 100.$((n-7666)).0.0/24 --admin-key /root/a$n --recovery-key /root/r$n; n=$((n+1)); done
ok "enable and start two of three" x systemctl enable --now ento ento@home; ok "enable the third only" x systemctl enable ento@idle; sleep 2
is "both run" "active active inactive" x sh -c 'echo $(systemctl is-active ento ento@home ento@idle)'
p1=$(pid ento); p2=$(pid ento@home); K=$(x sh -c 'sha256sum /var/lib/ento*/identity.json | sha256sum')
x sh -c 'mkdir -p /etc/systemd/system; sed s/x/x/ /usr/lib/systemd/system/ento@.service >/etc/systemd/system/ento@.service; systemctl daemon-reload'
o=$(x sh -c "$I /new/$P"); r=$?; [ $r = 0 ] && echo "ok    upgrade" || { echo "FAIL  upgrade: $o"; bad=1; }
echo "$o" | grep -q "notice.*ento@.service" && echo "ok    notice about the unit in /etc" || { echo "FAIL  no notice about the unit in /etc"; bad=1; }
x rm /etc/systemd/system/ento@.service; x systemctl daemon-reload; sleep 2
echo "      $(x ento --version)"; [ "$(x ento --version)" != "$V" ] || { echo "FAIL  same version after the upgrade"; bad=1; }
is "same services run after the upgrade" "active active inactive" x sh -c 'echo $(systemctl is-active ento ento@home ento@idle)'
[ "$(pid ento)" != "$p1" ] && [ "$(pid ento@home)" != "$p2" ] && echo "ok    running services were restarted" || { echo "FAIL  not restarted"; bad=1; }
is "no old binary still runs" "" x sh -c 'ls -l /proc/[0-9]*/exe 2>/dev/null | grep "ento.*deleted"'
is "keys unchanged" "$K" x sh -c 'sha256sum /var/lib/ento*/identity.json | sha256sum'
ok "still enabled" x systemctl is-enabled ento ento@home ento@idle
ok "remove" x sh -c "$R"; sleep 1
is "nothing runs or stays enabled" "0" x sh -c 'echo $(( $(ls -l /proc/[0-9]*/exe 2>/dev/null | grep -c ento) + $(find /etc/systemd/system -name "ento*" | wc -l) + $(ip -br link | grep -c ento) ))'
is "no program files left" "" x sh -c 'ls -d /usr/bin/ento* /usr/lib/systemd/system/ento* /usr/share/doc/ento* 2>/dev/null'
is "keys kept" "$K" x sh -c 'sha256sum /var/lib/ento*/identity.json | sha256sum'
if [ $t = deb ]; then o=$(x dpkg -P ento); echo "$o" | grep -q "NOT removed" && echo "ok    purge says where the keys are" || { echo "FAIL  purge: $o"; bad=1; }; is "keys kept after purge" "$K" x sh -c 'sha256sum /var/lib/ento*/identity.json | sha256sum'; fi
ok "install again" x sh -c "$I /new/$P"; ok "old keys work" x sh -c 'systemctl start ento; sleep 1.5; ento status'
[ $bad = 0 ] && echo "ALL OK $d"; docker rm -f $N >/dev/null; }
img debian12 debian:12-slim "$APT" & img ubuntu22 ubuntu:22.04 "$APT" & img fedora44 fedora:44 "$DNF" & wait
for v in 8 9 10; do img alma$v almalinux:$v "$DNF" & img rocky$v rockylinux/rockylinux:$v "$DNF" & done; wait
for g in "debian12:deb ubuntu22:deb fedora44:rpm" "alma8:rpm alma9:rpm alma10:rpm" "rocky8:rpm rocky9:rpm rocky10:rpm"; do
for d in $g; do run ${d%:*} ${d#*:} >$T/${d%:*} & done; wait
for d in $g; do echo "== ${d%:*}"; cat $T/${d%:*}; done; done; rm -rf $T
