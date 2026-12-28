# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash frag.sh BINARY
# IP fragments: only UDP 5555 from b to a is allowed. Hostile fragments must not get past that rule, and
# fragments lost on the way must not block later traffic. Takes about 50 s.
B=$1
mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
for n in a b; do ip netns add $n; ip -n $n link set lo up; done
ip link add wan netns a type veth peer name wan netns b
ip -n a addr add 192.0.2.1/24 dev wan; ip -n b addr add 192.0.2.2/24 dev wan
ip -n a link set wan up; ip -n b link set wan up
x() { local n=$1; shift; ip netns exec $n "$@"; }
x a $B -d $W/a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null
x a $B -d $W/a up >$W/a.log 2>&1 & PA=$!
sleep 1
U=$(x a $B -d $W/a invite | grep -oE 'ento:[^ ]+'); x b $B -d $W/b join --name b "$U" >/dev/null
x b $B -d $W/b up >$W/b.log 2>&1 &
sleep 3
x a $B -d $W/a policy clear >/dev/null; sleep 0.5
x a $B -d $W/a allow --from device:2 --to device:1 --ports udp:5555 >/dev/null; sleep 2
cat >$W/recv.py <<'E'
import socket, select, sys, time
s = {}
for p in (5555, 6666):
    k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); k.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22); k.bind(('', p)); s[k] = p
seen = {}; end = time.time() + float(sys.argv[1])
while time.time() < end:
    for k in select.select(list(s), [], [], 0.2)[0]:
        d = k.recv(70000); t = (s[k], d[:8].rstrip(b'.').decode('ascii', 'replace'), len(d)); seen[t] = seen.get(t, 0) + 1
for t in sorted(seen): print('  arrived on port %d: %-8s %5d bytes, %d times' % (*t, seen[t]))
E
cat >$W/send.py <<'E'
import socket, struct, sys, time
r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
A, D = socket.inet_aton('100.111.0.2'), socket.inet_aton('100.111.0.1')
def f(i, off, more, data):
    r.sendto(struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(data), i, (0x2000 if more else 0) | off // 8, 64, 17, 0) + A + D + data, ('100.111.0.1', 0))
def udp(port, name, n): return struct.pack('>HHHH', 4000, port, 8 + n, 0) + name.ljust(8, '.').encode() + bytes(n - 8)
def cut(u, s=1200): return [(o, o + s < len(u), u[o:o + s]) for o in range(0, len(u), s)]
def many(i, l):
    for o, m, d in l: f(i, o, m, d)
if sys.argv[1] == 'hostile':
    many(1, cut(udp(5555, 'normal', 3000)))
    many(2, cut(udp(6666, 'BLOCKED', 3000)))
    many(3, cut(udp(5555, 'reverse', 3000))[::-1])
    many(4, cut(udp(5555, 'tiny', 600), 8))
    e = cut(udp(6666, 'EVIL', 2400))
    g = cut(udp(5555, 'good', 2400))
    many(5, [g[0], e[0], g[1], g[2]]); many(6, [e[0], g[0], g[1], g[2]]); many(7, [g[1], g[2], g[0], e[0]])
    many(8, [(0, True, e[0][2]), (8, True, g[0][2][8:]), g[1], g[2]])
    f(9, 65528, False, bytes(1200)); f(9, 0, True, g[0][2]); f(10, 1200, True, b''); f(10, 0, True, b'')
    many(11, [e[1], e[2]]); time.sleep(6.5); many(11, [e[0]]); many(12, cut(udp(5555, 'after', 3000)))
else:
    name, n, gap = sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    if name == 'flood':
        d = bytes(1200)
        for k in range(n): f(1000 + k % 60000, 1200, True, d); time.sleep(gap)
    else:
        for k in range(n): many(1 + k % 65000, cut(udp(5555, name, 2000))); time.sleep(gap)
E
rss() { awk '/VmRSS/{print int($2/1024)" MB"}' /proc/$(cat $W/pid)/status; }
echo "== hostile fragments (only normal, reverse, tiny, good (once) and after may arrive, all on 5555)"
x a python3 -I $W/recv.py 9 & R=$!; sleep 0.5; x b python3 -I $W/send.py hostile; wait $R
echo "== 2000-byte packets while 3000 incomplete ones are sent, then 7 s later"
x a python3 -I $W/recv.py 13 & R=$!; sleep 0.5
x b python3 -I $W/send.py many flood 3000 0.001 & x b python3 -I $W/send.py many during 400 0.01; sleep 7
x b python3 -I $W/send.py many later 100 0.005; wait $R
echo "== 2% packet loss, 5000 packets of 2000 bytes (about 96% can arrive)"
for n in a b; do x $n tc qdisc add dev wan root netem loss 2% limit 10000; done
x a python3 -I $W/recv.py 14 & R=$!; sleep 0.5; x b python3 -I $W/send.py many lossy 5000 0.002; wait $R
kill -0 $PA && echo "the daemon is still running"; tail -2 $W/a.log
