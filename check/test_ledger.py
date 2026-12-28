import copy
from ledger import *
T = 1_800_000_000
def dev(k, **a): return {'key': k, 'wireguard': 'wg-' + k, 'name': k, 'tags': {'srv'}, 'routes': set(), **a}
def put(id, r, was=None): return {'op': 'Put', 'id': id, 'was': was, 'record': r}
def rule(f=(('Any',),), t=(('Tag', 'srv'),)): return {'from': list(f), 'to': list(t), 'ports': ['All']}
root = {'protocol': 1, 'admins': {'ann', 'bob'}, 'threshold': 1, 'recovery': 'rec', 'ipv4': '100.64.0.0/24',
        'nodes': [{'device': 1, 'address': 'n1:443'}], 'max_stale': 86400, 'relays': []}
def mk(st, ch, *keys, t=None, life=600, **kw):
    t = t or st['time'] + 1
    return block(st, entry({'network': st['network'], 'time': t, 'expires': t + life, 'changes': ch, **kw}, *keys), t)
g0 = {'network': ZERO, 'time': T, 'expires': T, 'changes': [put(('Root',), root), put(('Policy',), {'rules': [rule()]}),
      put(('Device', 0), dev('d1')), put(('Device', 0), dev('d2'))]}
S0 = apply(None, block(None, entry(g0, 'ann', 'bob', 'rec', 'd1', 'd2'), T))
G = lambda k, **a: {'key': k, 'wireguard': 'wg-' + k, 'pin': 0, 'tags': {'lap'}, 'expires': T + 5000, **a}
gid = lambda k: ('Grant', H('key', k))
S = apply(S0, mk(S0, [put(gid('g'), G('g')), put(gid('r'), G('r'))], 'ann', 'g', 'r'))
W = lambda id, st=None: H('record', (id, get(st or S, id)))
D2 = ('Device', 2)
def upd(id, **a): return put(id, {**get(S, id), **a}, W(id))
def dele(id): return {'op': 'Delete', 'id': id, 'was': W(id)}
lap = dev('new', tags={'lap'}); R = lambda **a: upd(('Root',), **a)
rec = lambda **a: {'op': 'Recover', 'after': S['head'], 'root': {**root, **a}}
join = [put(('Device', 0), lap), dele(gid('g'))]
good = {
 'join': (join, 'g', 'new'), 'two admins': ([upd(D2, name='x')], 'ann', 'bob'),
 'rename': ([upd(D2, name='x')], 'ann'),
 'private route': ([upd(D2, routes={'192.168.1.0/24', '0.0.0.0/0'})], 'bob'),
 'remove admin': ([R(admins={'ann'})], 'ann'), 'delete device': ([dele(D2)], 'ann'),
}
bad = {
 'no authority': ([upd(D2, name='x')], 'd1'), 'unknown signer': ([upd(D2, name='x')], 'ann', 'zed'),
 'join keeps grant': (join[:1], 'g', 'new'), 'join wrong grant': ([join[0], dele(gid('r'))], 'g', 'new'),
 'join over device': ([upd(D2, key='new', tags={'lap'}), join[1]], 'g', 'new'),
 'join more tags': ([put(('Device', 0), {**lap, 'tags': {'lap', 'srv'}}), join[1]], 'g', 'new'),
 'join with route': ([put(('Device', 0), {**lap, 'routes': {'10.0.0.0/24'}}), join[1]], 'g', 'new'),
 'join unsigned key': (join, 'g'), 'stale was': ([put(D2, dev('d2', name='x'), 'f' * 96)], 'ann'),
 'own tags': ([upd(D2, tags={'admin'})], 'd2'), 'node own key': ([upd(('Device', 1), key='k')], 'd1', 'k'),
 'delete Root': ([dele(('Root',))], 'ann'), 'delete Policy': ([dele(('Policy',))], 'ann'),
 'delete node': ([dele(('Device', 1))], 'ann'), 'threshold 0': ([R(threshold=0)], 'ann'),
 'threshold 3': ([R(threshold=3)], 'ann'), 'max_stale 0': ([R(max_stale=0)], 'ann'),
 'ipv4 moved': ([R(ipv4='10.0.0.0/24')], 'ann'), 'recovery moved': ([R(recovery='new')], 'ann', 'new'), 'protocol': ([R(protocol=2)], 'ann'), 'nine relays': ([R(relays=list(range(9)))], 'ann'),
 'no nodes': ([R(nodes=[])], 'ann'), 'own keys': ([upd(D2, key='k', wireguard='w')], 'd2', 'k'), 'new key by admin': ([upd(D2, key='k')], 'ann', 'k'),
 'new wireguard': ([upd(D2, wireguard='w')], 'ann'), 'extra signer': ([upd(D2, name='x')], 'ann', 'd2'), 'key twice': ([put(('Device', 0), dev('n', key='ann'))], 'ann'),
 'wireguard twice': ([put(('Device', 0), dev('n', wireguard='wg-g'))], 'ann', 'n'), 'name twice': ([upd(D2, name='d1')], 'ann'),
 'route loopback': ([upd(D2, routes={'127.0.0.0/8'})], 'ann'), 'route wide': ([upd(D2, routes={'10.0.0.0/7'})], 'ann'),
 'route own net': ([upd(D2, routes={'100.64.0.0/25'})], 'ann'),
 'route overlap': ([upd(D2, routes={'10.0.0.0/16'}), upd(('Device', 1), routes={'10.0.1.0/24'})], 'ann'),
 'Internet from': ([put(('Policy',), {'rules': [rule(f=[('Internet',)])]}, W(('Policy',)))], 'ann'),
 'rule ghost': ([put(('Policy',), {'rules': [rule(t=[('Device', 9)])]}, W(('Policy',)))], 'ann'),
 'number chosen': ([put(('Device', 9), dev('k'))], 'ann', 'k'), 'twice': ([upd(D2, name='x'), upd(D2, name='x')], 'ann'),
 'recover by admin': ([rec()], 'ann'), 'recovery key edits': ([upd(D2, name='x')], 'rec'),
}
fails = 0
def expect(name, st, b, ok):
    global fails
    snap = H('state', st)
    try: out, why = apply(st, b), None
    except Refused as x: out, why = None, str(x)
    if (why is None) != ok or H('state', st) != snap: fails += 1; print('FAIL', name, why)
    else: print(f'{"ok" if ok else "refused":8}{name}' + (f': {why}' if why else ''))
    return out
out = {n: expect(n, S, mk(S, c, *k), True) for n, (c, *k) in good.items()}
for n, (c, *k) in bad.items(): expect(n, S, mk(S, c, *k), False)
r = mk(S, [rec(admins={'eve'}, threshold=1)], 'rec', 'eve', life=0); s = expect('recover', S, r, True)
assert s['root']['admins'] == {'eve'} and not s['grants']
assert not out['remove admin']['grants'] and out['join']['devices'][3] == lap and gid('g')[1] not in out['join']['grants']
b = mk(S, [upd(D2, name='x')], 'ann'); s = apply(S, b)
expect('replay', s, block(s, b['entry'], s['time'] + 1), False)
expect('expired', S, block(S, b['entry'], S['time'] + 9999), False)
expect('grant expired', S, mk(S, join, 'g', 'new', t=T + 6000), False)
expect('time stands still', S, mk(S, [upd(D2, name='x')], 'ann', t=S['time']), False)
expect('other network', S, mk(S, [upd(D2, name='x')], 'ann', network=ZERO), False)
expect('no changes', S, mk(S, [], 'ann'), False)
late = mk(S, [rec()], 'rec')['entry']; expect('recover, other time', S, block(S, late, S['time'] + 2), False)
dup = copy.deepcopy(b); dup['entry']['signatures'] *= 2; dup['header']['entry'] = H('entry', dup['entry']); expect('signed twice', S, dup, False)
b2 = copy.deepcopy(b); b2['entry']['signatures'] = []; expect('stripped signatures', S, b2, False)
a = apply(S, mk(S, [put(('Device', 0), lap), dele(gid('g'))], 'g', 'new'))
two = mk(S, [put(('Device', 0), dev('n2', tags={'lap'})), dele(gid('r'))], 'r', 'n2')['entry']; a = expect('second joiner, same moment', a, block(a, two, a['time'] + 1), True)
assert set(a['devices']) == {1, 2, 3, 4}
bare = lambda **a: put(('Device', 0), dev('n3', **{'tags': set(), **a})); N3 = [{'device': 3, 'address': 'n3:443'}]
def recover(name, ch, *k, ok=False): return expect(name, S, mk(S, ch, *k, life=0), ok)
z = recover('recover onto a new node', [bare(), rec(nodes=N3)], 'rec', 'n3', ok=True); assert 3 in z['devices']
recover('recover changes recovery key', [rec(recovery='r2')], 'rec', 'r2', ok=True)
recover('new node not listed', [bare(), rec()], 'rec', 'n3'); recover('new node with tags', [bare(tags={'srv'}), rec(nodes=N3)], 'rec', 'n3')
recover('new node did not sign', [bare(), rec(nodes=N3)], 'rec'); recover('recover beside admin', [rec()], 'rec', 'ann')
recover('recover not last', [rec(nodes=N3), bare()], 'rec', 'n3')
print('FAILED' if fails else 'all passed', fails)
