# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash relaylimits.sh BINARY [HARD_FILE_LIMIT]
# Blind relay: silent clients, too many from one address, running out of file handles. Takes about 25 s.
mount -t proc proc /proc; ip link set lo up; ulimit -Sn 256; H=${2:-}
( [ -n "$H" ] && ulimit -Hn $H; exec "$1" relay --listen 0.0.0.0:7443 >/tmp/relaylimits.$$ 2>&1 ) & P=$!; sleep 1
python3 -I - $P <<'P'
import socket,os,sys,time,resource; h=resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE,(h,h))
p=sys.argv[1]; clk=os.sysconf('SC_CLK_TCK')
fds=lambda: len(os.listdir(f'/proc/{p}/fd'))
cpu=lambda: sum(map(int,open(f'/proc/{p}/stat').read().rsplit(')',1)[1].split()[11:13]))/clk
def conn(src): return socket.create_connection(('127.0.0.1',7443),source_address=(src,0),timeout=3)
base=fds(); a=[conn('127.0.0.1') for _ in range(100)]; time.sleep(2); print('100 from one address: accepted',fds()-base)
time.sleep(10); print('after 12 s:',fds()-base,'left')
c0=cpu(); b=[]
for i in range(9):
    for _ in range(40): b.append(conn(f'127.0.1.{i+1}'))
print('soft file limit of relay:',[l.split()[3] for l in open(f'/proc/{p}/limits') if 'open files' in l][0])
time.sleep(1); c0=cpu(); t=time.time(); time.sleep(4); print('360 more: open',fds(),'cpu %.0f%%'%(100*(cpu()-c0)/(time.time()-t)))
P
kill $P
