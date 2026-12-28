"""protocol.md 1.1 and 1.2: one encoding per value. A type is a pair (encode, decode)."""
import hashlib, ipaddress, re
class Bad(Exception): pass
def need(ok, why):
    if not ok: raise Bad(why)
class R:
    def __init__(s, b): s.b, s.i = b, 0
    def take(s, n):
        need(s.i + n <= len(s.b), 'too short'); s.i += n; return s.b[s.i - n:s.i]
# Conventions of vectors made before 1.1 was written can be selected with old().
TAG, RECTAG, SEP, NAMES = 1, False, ' ', {}
def old():
    global TAG, RECTAG, SEP, NAMES
    TAG, RECTAG, SEP, NAMES = 2, True, '/', {'body': 'entry-body'}

def num(n, signed=False):
    return (lambda v: v.to_bytes(n, 'big', signed=signed), lambda r: int.from_bytes(r.take(n), 'big', signed=signed))
u8, u16, u32, u64, i64 = num(1), num(2), num(4), num(8), num(8, True)
def fixed(n):
    def e(v): b = bytes.fromhex(v); need(len(b) == n, 'length'); return b
    return e, lambda r: r.take(n).hex()
hash_ = fixed(48)
def check(t, ok, why):
    def d(r): v = t[1](r); need(ok(v), why); return v
    def e(v): need(ok(v), why); return t[0](v)
    return e, d
boolean = (lambda v: bytes([v]), lambda r: bool(check(u8, lambda x: x < 2, 'bool')[1](r)))
def option(t): return (lambda v: b'\0' if v is None else b'\1' + t[0](v)), (lambda r: t[1](r) if boolean[1](r) else None)
def count(r): n = u32[1](r); need(n <= 65536, 'count'); return n
def list_(t): return (lambda v: u32[0](len(v)) + b''.join(map(t[0], v))), (lambda r: [t[1](r) for _ in range(count(r))])
def ascending(r, n, item, key):
    last, out = None, []
    for _ in range(n):
        i = r.i; k = key(r); b = r.b[i:r.i]; need(last is None or last < b, 'order'); last = b; out.append(item(r, k))
    return out
def set_(t, make=set):
    return (lambda v: u32[0](len(v)) + b''.join(sorted(map(t[0], v)))), (lambda r: make(ascending(r, count(r), lambda r, k: k, t[1])))
def struct(**f):
    return (lambda v: b''.join(t[0](v[n]) for n, t in f.items())), (lambda r: {n: t[1](r) for n, t in f.items()})
def tag(): return num(TAG)
def variant(**f):
    """name=(tag, payload type or None); a value is (name,) or (name, payload)"""
    names = {t: n for n, (t, _) in f.items()}
    def e(v): t, p = f[v[0]]; return tag()[0](t) + (p[0](v[1]) if p else b'')
    def d(r):
        n = names.get(tag()[1](r)); need(n, 'tag'); p = f[n][1]; return (n, p[1](r)) if p else (n,)
    return e, d
def _s(r): return r.take(u32[1](r)).decode()
string = (lambda v: u32[0](len(v.encode())) + v.encode(), _s)
LABEL = r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
label = check(string, lambda s: re.fullmatch(LABEL, s), 'label')
name = check(string, lambda s: len(s) <= 253 and re.fullmatch(rf'{LABEL}(\.{LABEL})*', s) and not s.split('.')[-1].isdigit(), 'host name')
port = check(u16, lambda p: p, 'port')
address = variant(IPv4=(1, struct(ip=fixed(4), port=port)), IPv6=(2, struct(ip=fixed(16), port=port)), Name=(3, struct(host=name, port=port)))
def _pe(v): n = ipaddress.ip_network(v); return tag()[0](n.version) + n.network_address.packed + bytes([n.prefixlen])
def _pd(r):
    v = tag()[1](r); need(v in (4, 6), 'tag'); ip = ipaddress.ip_address(r.take(4 if v == 4 else 16)); l = r.take(1)[0]
    need(l <= ip.max_prefixlen, 'prefix length')
    try: return str(ipaddress.ip_network((ip, l)))
    except ValueError: raise Bad('host bits')
prefix = (_pe, _pd)
span = check(struct(low=port, high=port), lambda p: p['low'] <= p['high'], 'port range')
ports = variant(All=(1, None), Tcp=(2, span), Udp=(3, span), Icmp=(4, None))
selector = variant(Any=(1, None), Device=(2, u32), Tag=(3, label), Prefix=(4, prefix), Internet=(5, None))
P = 2**255 - 19; D = -121665 * pow(121666, -1, P) % P
def good_ed(b):
    """canonical, on the curve, and not of small order"""
    y = int.from_bytes(b, 'little'); sign = y >> 255; y &= 2**255 - 1
    if y >= P: return False
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P; x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P: x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P or (x == 0 and sign): return False
    for _ in range(3):                                   # doubling three times: 8 * point
        k = D * x * x * y * y % P
        x, y = 2 * x * y * pow(1 + k, -1, P) % P, (y * y + x * x) * pow(1 - k, -1, P) % P
    return (x, y) != (0, 1)
def good_x(b):
    """canonical, and not of small order: 0, 1, -1, and the two u with u's double at 0"""
    u = int.from_bytes(b, 'little')
    if u >= P: return False
    for _ in range(3):                                   # doubling on u alone
        if u == 0: return False
        z = 4 * u * (u * u + 486662 * u + 1) % P
        if z == 0: return False
        u = (u * u - 1) ** 2 * pow(z, -1, P) % P
    return True
pubkey = check(fixed(1984), lambda k: good_ed(bytes.fromhex(k)[1952:]), 'Ed25519 key'); sig = fixed(3373)
wgkey = check(fixed(32), lambda k: good_x(bytes.fromhex(k)), 'X25519 key')
REC = {
 'Root': struct(protocol=u16, admins=set_(pubkey), threshold=u8, nodes=set_(struct(device=u32, address=address), list),
                recovery=pubkey, ipv4=check(prefix, lambda v: '.' in v, 'prefix4'), max_stale=u32, relays=set_(address, list)),
 'Policy': struct(rules=set_(struct(**{'from': set_(selector, list), 'to': set_(selector, list), 'ports': set_(ports, list)}), list)),
 'Grant': struct(key=pubkey, wireguard=wgkey, pin=fixed(32), tags=set_(label), expires=i64),
 'Device': struct(key=pubkey, wireguard=wgkey, name=label, tags=set_(label), routes=set_(prefix))}
recid = variant(Root=(1, None), Policy=(2, None), Grant=(3, hash_), Device=(4, u32))
KIND = {'Root': 1, 'Policy': 2, 'Grant': 3, 'Device': 4}
def _rt(k): return tag()[0](KIND[k]) if RECTAG else b''
def _put_e(c): return recid[0](c['id']) + option(hash_)[0](c['was']) + _rt(c['id'][0]) + REC[c['id'][0]][0](c['record'])
def _put_d(r):
    i, w = recid[1](r), option(hash_)[1](r); need(r.take(len(_rt(i[0]))) == _rt(i[0]), 'record tag')
    return {'id': i, 'was': w, 'record': REC[i[0]][1](r)}
_ch = variant(Put=(1, (_put_e, _put_d)), Delete=(2, struct(id=recid, was=hash_)), Recover=(3, struct(after=hash_, root=REC['Root'])))
change = (lambda c: _ch[0]((c['op'], c)), lambda r: (lambda v: {'op': v[0], **v[1]})(_ch[1](r)))
body = struct(network=hash_, time=i64, expires=i64, changes=list_(change))
signed = (lambda v: hash_[0](v[0]) + sig[0](v[1]), lambda r: (hash_[1](r), sig[1](r)))
_en = struct(body=body, signatures=list_(signed))
def _entry(r): i = r.i; v = _en[1](r); need(r.i - i <= 1 << 20, 'entry over 1 MiB'); return v
entry = (_en[0], _entry)
header = struct(height=u64, prev=hash_, time=i64, entry=hash_)
block = struct(header=header, entry=entry)
ballot = struct(round=u32, node=u32)
certificate = struct(ballot=ballot, votes=list_(struct(node=u32, sig=sig)))
vote = struct(network=hash_, height=u64, ballot=ballot, block=hash_, node=u32)
record = (lambda v: (b'' if RECTAG else recid[0](v[0])) + _rt(v[0][0]) + REC[v[0][0]][0](v[1]), None)
TYPES = {'key': pubkey, 'record': record, 'body': body, 'entry': entry, 'block': header, 'vote': vote}
def raw(lab, b): return hashlib.sha384(f'ento{SEP}{NAMES.get(lab, lab)}'.encode() + b'\0' + b).hexdigest()
def H(lab, v): return raw(lab, TYPES[lab][0](v))
def decode(t, b):
    r = R(b); v = t[1](r); need(r.i == len(b), 'bytes left over'); need(t[0](v) == b, 'does not re-encode'); return v
