"""A small DNS server and client for the lab.
dns_server.py ADDRESS          every A question gets 198.51.100.7; names with "long" get 100 records, only over TCP
dns_server.py ask SERVER NAME  prints the address, the number of records if there are more, or the error code"""
import socket, struct, sys, threading

def answer(q, tcp):
    long = b'\x04long' in q
    end = q.index(b'\0', 12) + 5
    if long and not tcp: return q[:2] + b'\x83\x80' + q[4:6] + bytes(6) + q[12:end]
    n = 100 if long else 1
    return q[:2] + b'\x81\x80' + q[4:6] + struct.pack('>3H', n, 0, 0) + q[12:end] + \
        b'\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc6\x33\x64\x07' * n

if sys.argv[1] == 'ask':
    q = b'\x12\x34\x01\0\0\x01' + bytes(6) + b''.join(bytes([len(p)]) + p.encode() for p in sys.argv[3].split('.')) + b'\0\0\x01\0\x01'
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(4); s.connect((sys.argv[2], 53)); s.send(q)
    r = s.recv(65535); n = r[7]
    print(f'rcode={r[3] & 15}' if r[3] & 15 else socket.inet_ntoa(r[-4:]) if n == 1 else n)
else:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((sys.argv[1], 53))
    t = socket.create_server((sys.argv[1], 53))
    def tcp():
        while True:
            c, _ = t.accept(); f = c.makefile('rb'); q = f.read(struct.unpack('>H', f.read(2))[0])
            a = answer(q, True); c.sendall(struct.pack('>H', len(a)) + a); c.close()
    threading.Thread(target=tcp, daemon=True).start()
    while True:
        q, who = u.recvfrom(1500); u.sendto(answer(q, False), who)
