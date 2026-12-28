# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash l2.sh BINARY gretap|vxlan
# Two sites, each with a LAN host behind a bridge, joined at layer 2 by gretap or VXLAN over ento. Takes about 40 s.
B=$1; KIND=$2
mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
for n in a b ha hb; do ip netns add $n; ip -n $n link set lo up; done
ip link add wan netns a type veth peer name wan netns b
ip -n a addr add 192.0.2.1/24 dev wan; ip -n b addr add 192.0.2.2/24 dev wan
ip -n a link set wan up; ip -n b link set wan up
x() { local n=$1; shift; ip netns exec $n "$@"; }
x a $B -d $W/a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null
x a $B -d $W/a up >$W/a.log 2>&1 &
sleep 1
U=$(x a $B -d $W/a invite | grep -oE 'ento:[^ ]+'); x b $B -d $W/b join --name b "$U"
x b $B -d $W/b up >$W/b.log 2>&1 &
sleep 4
site() { # NS LOCAL REMOTE LANHOST LANIP
  if [ $KIND = gretap ]; then
    ip -n $1 link add l2 type gretap local $2 remote $3 nopmtudisc ignore-df
  else
    ip -n $1 link add l2 type vxlan id 7 local $2 remote $3 dstport 4789
  fi
  ip -n $1 link set l2 mtu 1500 || echo "cannot set MTU 1500"
  ip -n $1 link add br0 type bridge; ip link add lan netns $1 type veth peer name eth0 netns $4
  ip -n $1 link set l2 master br0; ip -n $1 link set lan master br0
  for i in l2 lan br0; do ip -n $1 link set $i up; done
  ip -n $4 link set eth0 up; ip -n $4 addr add $5/24 dev eth0
}
site a 100.111.0.1 100.111.0.2 ha 10.77.0.1
site b 100.111.0.2 100.111.0.1 hb 10.77.0.2
sleep 2
echo "== $KIND: hosts behind the two sites"
x ha ping -c5 -i0.2 -W1 10.77.0.2 | tail -2
echo "neighbour: $(ip -n ha neigh show 10.77.0.2)"; echo "hb MAC:    $(ip -n hb -br link show eth0)"
echo "== full-size frames (1500, no fragments inside)"; x ha ping -M do -s 1472 -c10 -i0.1 -W1 10.77.0.2 | grep loss
echo "== broadcast and multicast"
x hb sysctl -qw net.ipv4.icmp_echo_ignore_broadcasts=0
x ha ping -b -c3 -i0.3 -W1 10.77.0.255 2>/dev/null | grep loss
x ha ping -c3 -i0.3 -W1 -I eth0 224.0.0.1 | grep loss
x ha ping -c2 -i0.3 -W1 -I eth0 ff02::1 | grep -c 'bytes from'
echo "== TCP, 5 s, full-size frames"
cat >$W/t.py <<'E'
import socket, sys, time
if sys.argv[1] == 's':
    s = socket.create_server(('', 5001)); c, _ = s.accept(); n = 0; t = time.time()
    while d := c.recv(1 << 18): n += len(d)
    print('%.0f Mbit/s' % (n * 8e-6 / (time.time() - t)), flush=True)
else:
    c = socket.create_connection((sys.argv[2], 5001), 5); t = time.time(); b = bytes(1 << 17)
    while time.time() - t < 5: c.sendall(b)
E
x hb timeout 15 python3 -I $W/t.py s & S=$!
sleep 0.5; x ha timeout 12 python3 -I $W/t.py c 10.77.0.2; wait $S
echo "direct over ento, for comparison:"
x b timeout 15 python3 -I $W/t.py s & S=$!
sleep 0.5; x a timeout 12 python3 -I $W/t.py c 100.111.0.2; wait $S
