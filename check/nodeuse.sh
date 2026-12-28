# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash nodeuse.sh BINARY
# `node use NAME` while DNS takes 3 s, never answers, or does not know the name: traffic between two devices must not stall. Takes about 75 s.
B=$1; HERE=$(cd "$(dirname "$0")" && pwd); mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
ip netns add a; ip -n a link set lo up; ip -n a link add br0 type bridge; ip -n a link set br0 up; ip -n a addr add 192.0.2.1/24 dev br0
i=2; for n in b c; do ip netns add $n; ip -n $n link set lo up; ip link add v$n netns a type veth peer name e0 netns $n; ip -n a link set v$n master br0 up; ip -n $n link set e0 up; ip -n $n addr add 192.0.2.$i/24 dev e0; i=$((i+1)); done
echo "nameserver 192.0.2.1" >$W/resolv; T=$(realpath -m /etc/resolv.conf); mkdir -p ${T%/*}; [ -e $T ] || : >$T; mount --bind $W/resolv $T
cat >$W/dns.py <<'P'
import socket,struct,threading,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("192.0.2.1",53))
def answer(q,a):
    n=q[12:].split(b"\0")[0]; end=12+len(n)+1+4; typ=struct.unpack(">H",q[end-4:end-2])[0]
    if b"silent" in n: return
    time.sleep(3 if b"slow" in n else 0)
    ok=b"slow" in n; rr=b"\xc0\x0c"+struct.pack(">HHIH",1,1,1,4)+bytes([192,0,2,3]) if ok and typ==1 else b""
    s.sendto(q[:2]+(b"\x81\x80" if ok else b"\x81\x83")+struct.pack(">HHHH",1,1 if rr else 0,0,0)+q[12:end]+rr,a)
while 1: threading.Thread(target=answer,args=s.recvfrom(512),daemon=True).start()
P
ip netns exec a python3 -I $W/dns.py & sleep 0.3
e() { local n=$1; shift; timeout 40 ip netns exec $n $B -d $W/$n "$@" </dev/null 2>&1; }
e a init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null
up() { ip netns exec $1 $B -d $W/$1 up --iface lt0 >$W/$1.log 2>&1 & }
up a; sleep 1; for n in b c; do U=$(e a invite | grep -oE 'ento:[^ ]+'); e $n join --name $n "$U" >/dev/null; up $n; sleep 1; done
e a node add 3 192.0.2.3:7777 | tail -1; sleep 3
key() { python3 -I - $W/$1/identity.json <<'P'
import json,sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as K
from cryptography.hazmat.primitives.serialization import Encoding as E,PublicFormat as F
d=json.load(open(sys.argv[1])); k=next(v for n,v in d.items() if n.startswith(("wg_priv","wireguard_priv")) and isinstance(v,str))
print(K.from_private_bytes(bytes.fromhex(k)).public_key().public_bytes(E.Raw,F.Raw).hex())
P
}
KA=$(key a); K=$(key c); [ ${#K} = 64 ] || { echo "FAIL no key of c"; exit 1; }
for name in unknown silent slow; do
e b node use 192.0.2.1:7777/$KA | tail -1; sleep 1; echo "-- $name" >>$W/b.log
ip netns exec b ping -i0.05 -c400 -W2 100.111.0.1 >$W/ping & p=$!; sleep 1
s=$(date +%s%N); o=$(e b node use $name.example.com:7777/$K | tail -1); echo "$name: after $((($(date +%s%N)-s)/1000000)) ms: ${o:0:130}"; wait $p
grep -oE 'time=[0-9.]+' $W/ping | cut -d= -f2 | sort -n | awk '{v[NR]=$1; if ($1>300) s++} END {printf "  slowest reply %d ms, over 300 ms: %d, answered: %d of 400\n", v[NR], s, NR}'; done
sleep 1; ip netns exec b ping -c2 -i.2 -W1 100.111.0.1 | grep loss
echo "-- log b"; cat $W/b.log
