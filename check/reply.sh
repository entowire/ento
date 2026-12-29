# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash reply.sh BINARY
# The rules let b reach c, but not c reach b. What happens to a connection from b to c when ento restarts on b: if it is
# idle, and if the reply to a request arrives just then? About 15 s.
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; export ENTO_PASSPHRASE=lab ENTO_KEY=$W/a/admin.key
ip link add br0 type bridge; ip link set br0 up; i=0
for n in a b c; do i=$((i+1)); ip netns add $n; ip link add v$n type veth peer name eth0 netns $n; ip link set v$n master br0 up; ip -n $n link set lo up; ip -n $n link set eth0 up; ip -n $n addr add 192.0.2.$i/24 dev eth0; done
declare -A P; up() { ip netns exec $1 $B -d $W/$1 up >>$W/$1.log 2>&1 & P[$1]=$!; }; A="ip netns exec a $B -d $W/a"
$A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; up a; sleep 1
for n in b c; do U=$($A invite 2>/dev/null | grep -oE 'ento:[^ ]+' | head -1); ip netns exec $n $B -d $W/$n join --name $n "$U" >/dev/null 2>&1 || echo join $n failed; up $n; sleep 1; done
$A policy clear >/dev/null 2>&1; $A allow --from device:b --to any --ports all >/dev/null; sleep 2
cat >$W/s.py <<'P'
import socket,time
l=socket.create_server(('',5000))
while True:
    c,_=l.accept()
    while True:
        d=c.recv(9)
        if not d: break
        time.sleep(float(d.decode())); c.sendall(b'reply')
P
cat >$W/c.py <<'P'
import socket,sys,time
c=socket.create_connection(('100.111.0.3',5000),5)
def ask(w,what):
    t=time.time(); c.sendall(b'%09.3f'%w); c.settimeout(20)
    try: r=c.recv(9); print(f'ok    {what}: reply after {time.time()-t:.1f} s',flush=True)
    except OSError as e: print(f'FAIL  {what}: no reply in {time.time()-t:.0f} s: {e}',flush=True)
ask(0.0,'before'); time.sleep(4); ask(0.0,'an idle connection after the restart')
open(sys.argv[1],'w').close(); ask(1.5,'a reply that comes during the restart')
ask(0.0,'the next request')
P
ip netns exec c python3 -I $W/s.py & sleep 0.5
ip netns exec b timeout 100 python3 -I $W/c.py $W/flag & C=$!
sleep 2; kill ${P[b]}; wait ${P[b]}; up b; while [ ! -e $W/flag ]; do sleep 0.05; done; sleep 0.5; kill ${P[b]}; wait ${P[b]}; sleep 0.3; up b; wait $C
