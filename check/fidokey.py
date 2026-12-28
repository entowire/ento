"""A software FIDO2 key (CTAP 2.1, PIN protocols 1 and 2, hmac-secret) on a pseudo terminal, for tests only.
Usage: fidokey.py LINK STATE.json     LINK becomes a path usable with --fido2-device.
STATE keys, read again for every request: pin (string or null), always_uv, protocols ([2,1]), touch (false = nobody touches),
retries, lie_uv (answers with the wrong PIN flag). The key also writes log: a list of the requests it saw."""
import os,sys,json,pty,tty,struct,hashlib,hmac,select
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
def enc(v):
    def h(m,n):
        for a,c,f in((24,None,None),(1<<8,24,'>B'),(1<<16,25,'>H'),(1<<32,26,'>I')):
            if n<a: return bytes([m<<5|(n if c is None else c)])+(struct.pack(f,n) if f else b'')
    if v is True: return b'\xf5'
    if v is False: return b'\xf4'
    if isinstance(v,int): return h(0,v) if v>=0 else h(1,-1-v)
    if isinstance(v,bytes): return h(2,len(v))+v
    if isinstance(v,str): return h(3,len(v.encode()))+v.encode()
    if isinstance(v,list): return h(4,len(v))+b''.join(map(enc,v))
    return h(5,len(v))+b''.join(k+x for k,x in sorted(((enc(k),enc(x)) for k,x in v.items()),key=lambda p:(p[0][0]>>5,len(p[0]),p[0])))
def dec(b,i=0):
    m,a=b[i]>>5,b[i]&31; i+=1
    if m==7: return {20:False,21:True}[a],i
    if a>=24: n=1<<(a-24); v=int.from_bytes(b[i:i+n],'big'); i+=n
    else: v=a
    if m==0: return v,i
    if m==1: return -1-v,i
    if m in(2,3): s=b[i:i+v]; assert len(s)==v; return (s if m==2 else s.decode()),i+v
    if m==4:
        o=[]
        for _ in range(v): x,i=dec(b,i); o.append(x)
        return o,i
    o={}; last=None
    for _ in range(v):
        j=i; k,i=dec(b,i); s=(b[j]>>5,i-j,b[j:i]); assert last is None or s>last,'map keys not in canonical order'; last=s; o[k],i=dec(b,i)
    return o,i
link,statef=sys.argv[1:3]; master=os.urandom(32); ka=ec.generate_private_key(ec.SECP256R1()); tokens={}
AAG=bytes.fromhex('00112233445566778899aabbccddeeff'); log=[]
def st(): return json.load(open(statef))
def put(s): json.dump(s,open(statef+'.t','w')); os.replace(statef+'.t',statef)
def cose(k): n=k.public_key().public_numbers(); return {1:2,3:-25,-1:1,-2:n.x.to_bytes(32,'big'),-3:n.y.to_bytes(32,'big')}
def shared(c,p):
    assert c[1]==2 and c[3]==-25 and c[-1]==1
    z=ka.exchange(ec.ECDH(),ec.EllipticCurvePublicNumbers(int.from_bytes(c[-2],'big'),int.from_bytes(c[-3],'big'),ec.SECP256R1()).public_key())
    if p==1: k=hashlib.sha256(z).digest(); return k,k
    return tuple(HKDF(hashes.SHA256(),32,bytes(32),i).derive(z) for i in(b'CTAP2 HMAC key',b'CTAP2 AES key'))
def aes(k,iv,d,e): c=Cipher(algorithms.AES(k),modes.CBC(iv)); c=c.encryptor() if e else c.decryptor(); return c.update(d)+c.finalize()
def E(k,p,d): iv=os.urandom(16) if p==2 else bytes(16); return (iv if p==2 else b'')+aes(k,iv,d,True)
def D(k,p,d): return aes(k,d[:16],d[16:],False) if p==2 else aes(k,bytes(16),d,False)
def mac(k,p,d): t=hmac.digest(k,d,'sha256'); return t if p==2 else t[:16]
def uvcheck(s,param,proto,cdh,perm,rp):
    """-> (error, uv)"""
    if param is None: return (0x36 if s.get('always_uv') else 0),False
    t=tokens.get(proto)
    if not t or not hmac.compare_digest(mac(t[0],proto,cdh),param): return 0x33,False
    if not t[1]&perm or t[2] not in(None,rp): return 0x33,False
    return 0,True
def cred(rp,cid): return len(cid)==48 and hmac.compare_digest(cid[16:],hmac.digest(master,rp.encode()+cid[:16],'sha256'))
def handle(cmd,q,s,touch):
    if cmd==4:
        o={'rk':True,'up':True,'clientPin':bool(s.get('pin')),'pinUvAuthToken':True}
        if 'always_uv' in s: o['alwaysUv']=bool(s['always_uv'])
        return 0,{1:['U2F_V2','FIDO_2_0','FIDO_2_1'],2:['credProtect','hmac-secret'],3:AAG,4:o,5:1200,6:s.get('protocols',[2,1])}
    if cmd==6:
        p,sub=q[1],q[2]
        if p not in s.get('protocols',[2,1]): return 2,None
        if sub==2: return 0,{1:cose(ka)}
        if sub not in(5,9): return 0x3e,None
        if not s.get('pin'): return 0x35,None
        if s.get('retries',8)<=0: return 0x32,None
        hk,ek=shared(q[3],p)
        if D(ek,p,q[6])!=hashlib.sha256(s['pin'].encode()).digest()[:16]: s['retries']=s.get('retries',8)-1; put(s); return (0x31 if s['retries'] else 0x32),None
        s['retries']=8; put(s); t=os.urandom(32); tokens.clear(); tokens[p]=(t,q.get(9,3),q.get(10)); return 0,{2:E(ek,p,t)}
    if cmd==1:
        rp=q[2]['id']; assert q[7].get('rk') is False,'asked for a stored credential'; assert 'up' not in q[7]
        e,uv=uvcheck(s,q.get(8),q.get(9),q[1],1,rp)
        if e: return e,None
        if s.get('pin') and not uv: return 0x36,None
        if not touch(): return 0x2f,None
        r=os.urandom(16); cid=r+hmac.digest(master,rp.encode()+r,'sha256'); k=ec.generate_private_key(ec.SECP256R1()); c=cose(k); c[3]=-7
        f=0x41|(4 if uv!=bool(s.get('lie_uv')) else 0); x=b''
        if q.get(6,{}).get('hmac-secret'): f|=0x80; x=enc({'hmac-secret':True})
        return 0,{1:'none',2:hashlib.sha256(rp.encode()).digest()+bytes([f])+bytes(4)+AAG+struct.pack('>H',48)+cid+enc(c)+x,3:{}}
    if cmd==2:
        rp=q[1]; e,uv=uvcheck(s,q.get(6),q.get(7),q[2],2,rp)
        if e and q.get(5,{}).get('up') is not False: return e,None
        ok=[c['id'] for c in q[3] if cred(rp,c['id'])]
        if q.get(5,{}).get('up') is False:   # touch-free question: is this credential yours?
            assert 4 not in q and 6 not in q,'extension or PIN in a touch-free request'
            if s.get('probe_error'): return s['probe_error'],None
            return (0,{1:{'id':ok[0],'type':'public-key'},2:hashlib.sha256(rp.encode()).digest()+bytes(5),3:b'sig'}) if ok else (0x2e,None)
        if not touch(): return 0x2f,None
        if not ok: return 0x2e,None
        hs=q[4]['hmac-secret']; p=hs.get(4,1); hk,ek=shared(hs[1],p)
        if not hmac.compare_digest(mac(hk,p,hs[2]),hs[3]): return 0x33,None
        salt=D(ek,p,hs[2]); assert len(salt)==32
        out=hmac.digest(hmac.digest(master,ok[0]+(b'uv' if uv else b'no'),'sha256'),salt,'sha256')
        f=0x81|(4 if uv!=bool(s.get('lie_uv')) else 0)
        return 0,{1:{'id':ok[0],'type':'public-key'},2:hashlib.sha256(rp.encode()).digest()+bytes([f])+bytes(4)+enc({'hmac-secret':E(ek,p,out)}),3:b'sig'}
    return 1,None
m,sl=pty.openpty(); tty.setraw(sl); tty.setraw(m)
if os.path.islink(link): os.unlink(link)
os.symlink(os.ttyname(sl),link)
def rd(n):
    b=b''
    while len(b)<n: b+=os.read(m,n-len(b))
    return b
def send(cid,cmd,d):
    os.write(m,(cid+bytes([cmd])+struct.pack('>H',len(d))+d[:57]).ljust(64,b'\0')); d=d[57:]; n=0
    while d: os.write(m,(cid+bytes([n])+d[:59]).ljust(64,b'\0')); d=d[59:]; n+=1
while True:
    pk=rd(65); assert pk[0]==0; pk=pk[1:]; cid,cmd,n=pk[:4],pk[4],struct.unpack('>H',pk[5:7])[0]; d=pk[7:7+n]
    while len(d)<n: x=rd(65)[1:]; assert x[:4]==cid; d+=x[5:5+n-len(d)]
    if cmd==0x86: send(cid,0x86,d+os.urandom(4)+bytes([2,1,8,0,5])); continue
    if cmd!=0x90: send(cid,0xbf,b'\x01'); continue
    s=st()
    def touch():
        import time
        send(cid,0xbb,b'\x02'); time.sleep(0.1); return s.get('touch',True)
    try:
        q={}
        if n>1: q,e=dec(d,1); assert e==n
        r,b=handle(d[0],q,s,touch); note=None
    except Exception as x: r,b,note=0x12,None,repr(x)
    log.append([d[0],q.get(2) if d[0]==6 else None,r,note]); json.dump(log,open(statef+'.log','w'))
    send(cid,0x90,bytes([r])+(enc(b) if b is not None else b''))
