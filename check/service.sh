#!/bin/bash
# The systemd units in a container that runs systemd. Usage: service.sh STATIC_BINARY UNIT_DIR (needs image entolab:systemd). Takes about 35 s.
B=$(realpath $1); D=$(realpath $2); N=entosvc; trap "docker rm -f $N >/dev/null 2>&1" EXIT; docker rm -f $N >/dev/null 2>&1
docker run -d --name $N --cgroupns private --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt apparmor=unconfined --security-opt seccomp=unconfined --tmpfs /run --tmpfs /tmp --device /dev/net/tun -v $B:/usr/local/bin/ento:ro -v $D:/units:ro entolab:systemd \
  sh -c 'mount -o remount,rw /sys/fs/cgroup; exec /lib/systemd/systemd' >/dev/null || exit 1
x() { docker exec -e ENTO_PASSPHRASE=lab $N "$@"; }
for i in $(seq 40); do x systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 0.3; done; echo "systemd: $(x systemctl is-system-running)"
x sh -c 'cp /units/*.service /etc/systemd/system/; systemctl daemon-reload; systemd-analyze verify /etc/systemd/system/ento.service /etc/systemd/system/ento@home.service' 2>&1 | grep -i ento
st() { echo "$1: $(x systemctl is-active $1), restarts $(x systemctl show -p NRestarts --value $1)"; }
echo "== not set up yet"; x systemctl start ento; sleep 6; st ento; x journalctl -u ento -o cat -n 3 | cut -c1-160; x systemctl stop ento; x systemctl reset-failed ento 2>/dev/null
A=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $N)
x ento init --address $A:7777 --ipv4 100.111.0.0/24 --admin-key /root/a.key --recovery-key /root/r.key >/dev/null; x ento -d /var/lib/ento-home init --address $A:7778 --ipv4 100.112.0.0/24 --admin-key /root/a2.key --recovery-key /root/r2.key >/dev/null
x sh -c 'mkdir -p /etc/default; echo "ENTO_UP_ARGS=\"--name-as work --hosts\"" > /etc/default/ento-home'  # only the second network gets options
echo "== enable and start both"; x systemctl enable --now ento ento@home 2>&1 | grep -v Created; sleep 3; st ento; st ento@home; x ip -br addr | grep ento
x ento -k /root/a.key invite | cut -c1-40; x ento -d /var/lib/ento-home -k /root/a2.key invite | cut -c1-40
echo "== options from /etc/default: names for work only"; x grep -E "ento:|internal" /etc/hosts
echo "== killed: must come back"; x systemctl kill -s KILL ento; sleep 4; st ento; x ento status | head -1
echo "== stop"; s=$(date +%s%N); x systemctl stop ento ento@home; echo "stopped in $((($(date +%s%N)-s)/1000000)) ms"; st ento; x ip -br link | grep ento || echo "no interface left"
echo "== after a restart of the machine"; docker restart -t 3 $N >/dev/null; sleep 7; st ento; st ento@home; x systemd-analyze security ento 2>/dev/null | tail -1
