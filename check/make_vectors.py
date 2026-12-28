"""Writes vectors.json from protocol.md alone: a chain of really signed blocks with certificates,
and single blocks to accept or refuse on top of one of them (`after` is a height, null for none).
Usage: make_vectors.py <built sig tool>. Key n comes from the 32-byte seed n n n ... (1.2)."""
import json, os, subprocess, sys
import codec, ledger
from codec import H
T = 1_800_000_000; Z = ledger.ZERO; SEED = lambda n: bytes([n] * 32).hex()
def tool(jobs): return json.loads(subprocess.run([sys.argv[1], 'sign'], input=json.dumps(jobs), capture_output=True, text=True, check=True).stdout)
REC, ADM, ADM2, N1, N2, N3, GR, LAP, NEWN, X, REC2, GR2 = range(1, 13)
PK = {n: x['pk'] for n, x in enumerate(tool([{'Msg': '', 'Seed': SEED(n)} for n in range(1, 13)]), 1)}
ID = {n: H('key', k) for n, k in PK.items()}
ledger.H, ledger.keyid, ledger.verify = codec.H, lambda k: H('key', k), lambda k, b, s: s in good.get((k, H('body', b)), ())
good = {}
def sign(purpose, v, who):
    m = (f'ento sign {purpose}\0'.encode() + bytes.fromhex(H(purpose, v))).hex()
    return [x['sig'] for x in tool([{'Msg': m, 'Seed': SEED(n)} for n in who])]
def make(st, ch, who, dt=1, life=600, edit=lambda b: b, sigs=lambda s: s, head={}):
    t = (st['time'] if st else T) + dt
    b = edit({'network': st['network'] if st else Z, 'time': t, 'expires': t + life, 'changes': ch})
    ss = sign('body', b, who)
    for n, s in zip(who, ss): good.setdefault((PK[n], H('body', b)), set()).add(s)
    e = {'body': b, 'signatures': sigs(sorted((ID[n], s) for n, s in zip(who, ss)))}
    return {'header': {'height': st['height'] + 1 if st else 0, 'prev': st['head'] if st else Z, 'time': t, 'entry': H('entry', e), **head}, 'entry': e}
def hx(t, v): return t[0](v).hex()
name = lambda h, p=51820: ('Name', {'host': h, 'port': p})
def wg(n): return bytes([n] * 32).hex()                    # any canonical point will do
def dev(n, nm, tags=(), routes=()): return {'key': PK[n], 'wireguard': wg(n), 'name': nm, 'tags': set(tags), 'routes': set(routes)}
def new(r): return {'op': 'Put', 'id': ('Device', 0), 'was': None, 'record': r}
def was(st, id): return H('record', (id, ledger.get(st, id)))
def put(st, id, **a): return {'op': 'Put', 'id': id, 'was': was(st, id), 'record': {**ledger.get(st, id), **a}}
def dele(st, id): return {'op': 'Delete', 'id': id, 'was': was(st, id)}
def grant(n, st, tags=('laptop',)): return {'op': 'Put', 'id': ('Grant', ID[n]), 'was': None, 'record':
    {'key': PK[n], 'wireguard': wg(n + 100), 'pin': wg(7), 'tags': set(tags), 'expires': st['time'] + 9999}}
R, P = ('Root',), ('Policy',)
root = {'protocol': 1, 'admins': {PK[ADM], PK[ADM2]}, 'threshold': 1, 'recovery': PK[REC], 'ipv4': '100.64.0.0/16', 'max_stale': 86400,
        'nodes': [{'device': 1, 'address': name('n1.example')}, {'device': 2, 'address': ('IPv4', {'ip': 'cb007102', 'port': 51820})},
                  {'device': 3, 'address': ('IPv6', {'ip': '20010db8' + '0' * 23 + '3', 'port': 51820})}], 'relays': [name('relay.example', 443)]}
rule = lambda f, t, p=(('All',),): {'from': list(f), 'to': list(t), 'ports': list(p)}
policy = {'rules': [rule([('Tag', 'laptop')], [('Tag', 'server'), ('Prefix', '10.1.0.0/16')], [('Tcp', {'low': 22, 'high': 22}), ('Icmp',)])]}
chain, S = [], []
def add(desc, st, b, ballot=(1, 1), voters=(N1, N2)):
    s = ledger.apply(st, b); c = None
    if voters:
        num_ = {N1: 1, N2: 2, N3: 3}; bal = dict(round=ballot[0], node=ballot[1])
        v = lambda n: dict(network=st['network'], height=s['height'], ballot=bal, block=s['head'], node=num_[n])
        c = {'ballot': bal, 'votes': [{'node': num_[n], 'sig': sign('vote', v(n), [n])[0]} for n in voters]}
        ledger.certificate(st, b, c, lambda *a: True)
    d = codec.decode(codec.block, codec.block[0](b)); assert H('entry', d['entry']) == H('entry', b['entry'])
    chain.append(dict(height=s['height'], desc=desc, block_hex=hx(codec.block, b), entry_id=H('body', b['entry']['body']),
                      entry_hash=b['header']['entry'], block_id=s['head'], cert_hex=hx(codec.certificate, c) if c else None))
    S.append(s); return s
s = add('genesis', None, make(None, [{'op': 'Put', 'id': R, 'was': None, 'record': root}, {'op': 'Put', 'id': P, 'was': None, 'record': policy},
        new(dev(N1, 'n1', ['server'])), new(dev(N2, 'n2', ['server'])), new(dev(N3, 'n3', ['server'], ['10.1.0.0/16']))], [REC, ADM, ADM2, N1, N2, N3], dt=0), voters=())
s = add('two grants', s, make(s, [grant(GR, s), grant(GR2, s)], [ADM, GR, GR2]))
s = add('join', s, make(s, [new(dev(LAP, 'laptop', ['laptop'])), dele(s, ('Grant', ID[GR]))], [GR, LAP]), (2, 3), (N2, N3))
s = add('policy change', s, make(s, [put(s, P, rules=policy['rules'] + [rule([('Device', 4)], [('Internet',)])])], [ADM2]), voters=(N1, N2, N3))
s = add('remove an admin, which drops the open grant', s, make(s, [put(s, R, admins={PK[ADM]})], [ADM]))
assert not s['grants'] and s['next_device'] == 5
s = add('recover onto a new node, with a new recovery key', s, make(s, [new(dev(NEWN, 'n5')), {'op': 'Recover', 'after': s['head'], 'root':
        {**s['root'], 'nodes': [{'device': 5, 'address': name('n5.example')}], 'recovery': PK[REC2]}}], [REC, REC2, NEWN], life=0), voters=())
J, A = S[1], S[3]; L = ('Device', 4); cases = []                    # J: grants open; A: laptop joined, both admins
def case(nm, st, ch, who, ok=False, **k):
    b = make(st, ch, who, **k); why = None
    try: ledger.apply(st, codec.decode(codec.block, codec.block[0](b)))
    except (ledger.Refused, codec.Bad) as x: why = str(x)
    if (why is None) != ok: raise SystemExit(f'{nm}: expected ok={ok}, got {why}')
    cases.append(dict(name=nm, after=st['height'], ok=ok, why=why, block_hex=hx(codec.block, b)))
ren = put(A, L, name='renamed'); jn = lambda **a: new({**dev(X, 'joiner', ['laptop']), **a}); dg = dele(J, ('Grant', ID[GR]))
rec = lambda **a: {'op': 'Recover', 'after': A['head'], 'root': {**A['root'], **a}}; rt = lambda **a: put(A, R, **a)
only5 = [{'device': 5, 'address': name('n5.example')}]
case('rename', A, [ren], [ADM], True); case('two admins sign', A, [ren], [ADM, ADM2], True); case('join', J, [jn(), dg], [GR, X], True)
case('private route and exit', A, [put(A, L, routes={'192.168.77.0/24', '0.0.0.0/0', '::/0'})], [ADM], True); case('recover', A, [rec()], [REC], True, life=0)
case('recover onto a new node', A, [new(dev(NEWN, 'n5')), rec(nodes=only5)], [REC, NEWN], True, life=0)
case('no authority', A, [ren], [N1]); case('no signature', A, [ren], []); case('extra signer', A, [ren], [ADM, LAP]); case('unknown signer', A, [ren], [ADM, X])
case('same signer twice', A, [ren], [ADM], sigs=lambda s: s * 2); case('signers out of order', A, [ren], [ADM, ADM2], sigs=lambda s: s[::-1])
case('changed Ed25519 half', A, [ren], [ADM], sigs=lambda s: [(s[0][0], s[0][1][:-120] + '%02x' % (int(s[0][1][-120:-118], 16) ^ 1) + s[0][1][-118:])])
case('changed ML-DSA half', A, [ren], [ADM], sigs=lambda s: [(s[0][0], '%02x' % (int(s[0][1][:2], 16) ^ 1) + s[0][1][2:])])
case('entry hash', A, [ren], [ADM], head={'entry': '11' * 48}); case('prev', A, [ren], [ADM], head={'prev': '11' * 48}); case('height', A, [ren], [ADM], head={'height': 9})
case('time does not advance', A, [ren], [ADM], dt=0); case('after expires', A, [ren], [ADM], head={'time': A['time'] + 602}); case('lives over 24 h', A, [ren], [ADM], life=86401)
case('other network', A, [ren], [ADM], edit=lambda b: {**b, 'network': '11' * 48}); case('no changes', A, [], [ADM])
case('join keeps the grant', J, [jn()], [GR, X]); case('join deletes the other grant', J, [jn(), dele(J, ('Grant', ID[GR2]))], [GR, X])
case('join deletes the grant first', J, [dg, jn()], [GR, X]); case('join without the new key', J, [jn(), dg], [GR]); case('join with another tag', J, [jn(tags={'laptop', 'server'}), dg], [GR, X]); case('join with a route', J, [jn(routes={'10.9.0.0/16'}), dg], [GR, X])
case('join beside an admin', J, [jn(), dg], [GR, X, ADM]); case('expired grant', J, [jn(), dele(J, ('Grant', ID[GR]))], [GR, X], dt=10005)
case('new signing key', A, [put(A, L, key=PK[X])], [ADM, X]); case('new WireGuard key', A, [put(A, L, wireguard=wg(77))], [ADM])
case('old was', A, [{**ren, 'was': '11' * 48}], [ADM]); case('no was', A, [{**ren, 'was': None}], [ADM]); case('record changed twice', A, [ren, {**ren, 'was': H('record', (L, ren['record']))}], [ADM])
case('chosen number', A, [{**new(dev(X, 'nine')), 'id': ('Device', 9)}], [ADM, X]); case('grant id', A, [{**grant(X, A), 'id': ('Grant', '11' * 48)}], [ADM, X]); case('grant key did not sign', A, [grant(X, A)], [ADM])
case('delete Root', A, [dele(A, R)], [ADM]); case('delete Policy', A, [dele(A, P)], [ADM]); case('delete a node', A, [dele(A, ('Device', 1))], [ADM])
for k, v in dict(threshold=0, max_stale=599, ipv4='100.65.0.0/16', protocol=2, nodes=[]).items(): case(f'Root {k} {v}', A, [rt(**{k: v})], [ADM])
case('threshold above admins', A, [rt(threshold=3)], [ADM]); case('nine relays', A, [rt(relays=[name(f'r{i}.example') for i in range(9)])], [ADM]); case('node is no device', A, [rt(nodes=only5)], [ADM])
case('node listed twice', A, [rt(nodes=[A['root']['nodes'][0], {'device': 1, 'address': name('other.example')}])], [ADM])
case('admin changes the recovery key', A, [rt(recovery=PK[X])], [ADM, X]); case('new admin did not sign', A, [rt(admins=A['root']['admins'] | {PK[X]})], [ADM])
case('admin key is a device key', A, [rt(admins=A['root']['admins'] | {PK[LAP]})], [ADM])
case('WireGuard key used twice', A, [new({**dev(X, 'x'), 'wireguard': wg(LAP)})], [ADM, X]); case('WireGuard key of a grant', A, [new({**dev(X, 'x'), 'wireguard': wg(GR2 + 100)})], [ADM, X])
case('name used twice', A, [put(A, L, name='n1')], [ADM])
for r in ('127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/8', '10.0.0.0/7', 'fe80::/64', '2000::/15', '100.64.9.0/24', '10.1.2.0/24', '0.0.0.0/8'): case('route ' + r, A, [put(A, L, routes={r})], [ADM])
pol = lambda *a: put(A, P, rules=[rule(*a)])
case('Internet in from', A, [pol([('Internet',)], [('Any',)])], [ADM]); case('empty to', A, [pol([('Any',)], [])], [ADM]); case('rule names no device', A, [pol([('Any',)], [('Device', 99)])], [ADM])
case('recover by an admin', A, [rec()], [ADM], life=0); case('recover beside an admin', A, [rec()], [REC, ADM], life=0); case('recovery key edits', A, [ren], [REC])
case('recover after another block', A, [{**rec(), 'after': '11' * 48}], [REC], life=0); case('recover at another time', A, [rec()], [REC], head={'time': A['time'] + 3})
case('recover not last', A, [rec(nodes=only5), new(dev(NEWN, 'n5'))], [REC, NEWN], life=0); case('recover, new node unlisted', A, [new(dev(NEWN, 'n5')), rec()], [REC, NEWN], life=0)
case('recover, new node has a tag', A, [new(dev(NEWN, 'n5', ['server'])), rec(nodes=only5)], [REC, NEWN], life=0); case('recover, new node did not sign', A, [new(dev(NEWN, 'n5')), rec(nodes=only5)], [REC], life=0)
certs = []                                                         # for the policy change, block 3, voted by the nodes of block 2
B = codec.decode(codec.block, bytes.fromhex(chain[3]['block_hex'])); V = S[2]; NUM = {N1: 1, N2: 2, N3: 3, LAP: 4}
def cert(nm, who, ok=False, bal=(1, 1), edit=lambda c: c, purpose='vote', at=3, **lie):
    ballot = dict(round=bal[0], node=bal[1]); votes = []
    for n in who:
        v = {**dict(network=V['network'], height=3, ballot=ballot, block=chain[3]['block_id'], node=NUM[n]), **lie}
        m = (f'ento sign {purpose}\0'.encode() + bytes.fromhex(H('vote', v))).hex(); votes.append({'node': NUM[n], 'sig': tool([{'Msg': m, 'Seed': SEED(n)}])[0]['sig']})
        truth.add((PK[n], H('vote', v), votes[-1]['sig'])) if purpose == 'vote' else None
    c = edit({'ballot': ballot, 'votes': votes}); why = None; b = codec.decode(codec.block, bytes.fromhex(chain[at]['block_hex']))
    try: ledger.certificate(S[at - 1] if at else None, b, c, lambda k, v, s: (k, H('vote', v), s) in truth)
    except ledger.Refused as x: why = str(x)
    if (why is None) != ok: raise SystemExit(f'certificate {nm}: expected ok={ok}, got {why}')
    certs.append(dict(name=nm, block=at, ok=ok, why=why, cert_hex=hx(codec.certificate, c) if c else None))
truth = set(); two = [N1, N2]
cert('two of three', two, True); cert('all three', [N1, N2, N3], True); cert('later round, another node', [N2, N3], True, bal=(7, 3))
cert('one of three', [N1]); cert('no votes', []); cert('missing', two, edit=lambda c: None); cert('descending', [N2, N1]); cert('same vote twice', [N1, N1])
cert('round 0', two, bal=(0, 1)); cert('ballot of a device', two, bal=(1, 4)); cert('voter is no node', [N1, LAP]); cert('good majority and one bad vote', [N1, N2, N3], edit=lambda c: {**c, 'votes': c['votes'][:2] + [{'node': 3, 'sig': c['votes'][0]['sig']}]})
cert('vote claimed by another node', two, edit=lambda c: {**c, 'votes': [c['votes'][0], {'node': 3, 'sig': c['votes'][1]['sig']}]})
cert('votes for another ballot', two, edit=lambda c: {**c, 'ballot': {'round': 2, 'node': 1}}); cert('votes for another height', two, height=4)
cert('votes for another block', two, block='11' * 48); cert('votes in another network', two, network='11' * 48); cert('signed for another purpose', two, purpose='body')
cert('on a Recover', two, at=5); cert('on genesis', two, at=0)
json.dump(dict(blocks=chain, cases=cases, certs=certs, keys={n: dict(seed=SEED(n), key_hash=ID[n]) for n in PK}), open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../protocol/vectors/vectors.json'), 'w'), indent=1)
print(len(certs), 'certificates,', sum(c['ok'] for c in certs), 'to accept;', len(chain), 'blocks,', sum(c['ok'] for c in cases), 'to accept,', sum(not c['ok'] for c in cases), 'to refuse')
for c in cases:
    if not c['ok']: print(f"  {c['name']}: {c['why']}")
