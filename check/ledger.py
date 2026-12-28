"""protocol.md section 2.1, step by step: apply(state, block) -> new state, or Refused.
Records are plain dicts. Hashing uses a stand-in encoding and signatures are stubs, until
the wire encoding is fixed; the rules do not depend on either."""
import copy, hashlib, ipaddress, json
ZERO = '0' * 96
class Refused(Exception): pass
def need(ok, why):
    if not ok: raise Refused(why)
def norm(v):
    if isinstance(v, dict): return {str(k): norm(x) for k, x in v.items()}
    if isinstance(v, (set, frozenset)): return sorted((norm(x) for x in v), key=json.dumps)
    if isinstance(v, (list, tuple)): return [norm(x) for x in v]
    return v
def H(kind, v): return hashlib.sha384((kind + json.dumps(norm(v), sort_keys=True)).encode()).hexdigest()
def keyid(k): return k            # stand-ins: vectors.py swaps in the real H, keyid and verify
def verify(key, body, sig): return (key, sig) == sign(key, body)
def sign(key, body): return (key, H('sig' + key, body))
def entry(body, *keys): return {'body': body, 'signatures': [sign(k, body) for k in sorted(set(keys))]}
def block(st, e, time):
    return {'header': {'height': st['height'] + 1 if st else 0, 'prev': st['head'] if st else ZERO,
                       'time': time, 'entry': H('entry', e)}, 'entry': e}

TABLE = {'Grant': 'grants', 'Device': 'devices'}
def get(st, id):
    if id[0] in ('Root', 'Policy'): return st[id[0].lower()]
    return st[TABLE[id[0]]].get(id[1])
def holders(st):
    """signing key -> holder"""
    out = []
    if st['root']:
        out += [(k, ('admin', k)) for k in st['root']['admins']] + [(st['root']['recovery'], ('recovery',))]
    out += [(g['key'], ('grant', k)) for k, g in st['grants'].items()]
    out += [(d['key'], ('device', n)) for n, d in st['devices'].items()]
    return out
BAD4 = [ipaddress.ip_network(x) for x in ('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3')]
BAD6 = [ipaddress.ip_network(x) for x in ('::/80', 'fe80::/10', 'ff00::/8')]
def ula(network):
    return ipaddress.ip_network((b'\xfd' + hashlib.sha384(b'ento ula' + bytes.fromhex(network)).digest()[:5]
                                 + bytes(10), 48))

def authority(st, body, signers, new):
    ch, root = body['changes'], st['root']
    if any(c['op'] == 'Recover' for c in ch):
        need([c['op'] for c in ch].count('Recover') == 1 and ch[-1]['op'] == 'Recover', 'Recover is not last')
        listed = {n['device'] for n in ch[-1]['root']['nodes']}
        for i, c in enumerate(ch[:-1]):
            need(c['op'] == 'Put' and c['id'] == ('Device', 0) and not c['record']['tags'] and not c['record']['routes'], 'before Recover: only bare new devices')
            need(st['next_device'] + i in listed, 'new device is not a node of the new Root')
        return need(signers == new | {root['recovery']}, 'Recover signers')
    need(root['recovery'] not in signers, 'the recovery key signs only Recover')
    p = ch[0]
    for gid, g in st['grants'].items():                                      # joining
        if g['key'] not in signers: continue
        need(p['op'] == 'Put' and p['id'] == ('Device', 0) and p['was'] is None, 'join over an existing device')
        need(len(ch) == 2 and ch[1]['op'] == 'Delete' and ch[1]['id'] == ('Grant', gid), 'join must delete exactly its Grant')
        need(p['record']['tags'] == g['tags'] and not p['record']['routes'], 'join beyond its Grant')
        return need(signers == {g['key'], p['record']['key']}, 'join signers')
    need(len(signers & root['admins']) >= root['threshold'], 'not authorised')
    need(signers <= root['admins'] | new, 'a signer with no part in it')

def integrity(st, network):
    root, devs = st['root'], st['devices']
    need(root and st['policy'], 'Root or Policy missing')
    need(1 <= root['threshold'] <= len(root['admins']), 'threshold')
    need(1 <= len(root['nodes']) <= 7 and len({n['device'] for n in root['nodes']}) == len(root['nodes']), 'nodes')
    need(600 <= root['max_stale'] <= 2592000, 'max_stale')
    for n in root['nodes']:
        need(n['device'] in devs, 'node is not a device')
    ks = [k for k, _ in holders(st)]
    need(len(ks) == len(set(ks)), 'signing key with two holders')
    need(root['protocol'] == 1 and len(root['relays']) <= 8, 'protocol or relays')
    need(len({d['name'] for d in devs.values()}) == len(devs), 'name used twice')
    wg = [x['wireguard'] for x in [*devs.values(), *st['grants'].values()]]; need(len(wg) == len(set(wg)), 'wireguard used twice')
    v4 = ipaddress.ip_network(root['ipv4'])
    need(8 <= v4.prefixlen <= 30 and not any(v4.overlaps(b) for b in BAD4), 'ipv4 range'); seen = [(v4, 0), (ula(network), 0)]
    need(all(1 <= n < v4.num_addresses - 1 for n in devs), 'device number does not fit')
    for n, d in devs.items():
        for r in map(ipaddress.ip_network, d['routes']):
            if r.prefixlen == 0: continue
            need(r.prefixlen >= (8 if r.version == 4 else 16), 'route too wide')
            need(not any(r.overlaps(b) for b in (BAD4 if r.version == 4 else BAD6)), 'route in a refused range')
            need(not any(r.version == s.version and r.overlaps(s) and n != m for s, m in seen), 'route overlaps')
            seen.append((r, n))
    for rule in st['policy']['rules']:
        need(rule['from'] and rule['to'] and rule['ports'], 'empty rule')
        need(('Internet',) not in rule['from'], 'Internet in from')
        need(all(s[1] in devs for s in rule['from'] + rule['to'] if s[0] == 'Device'), 'rule names no device')

def apply(st, b):
    h, e = b['header'], b['entry']; body = e['body']; eid = H('body', body); gen = st is None
    # 1 frame
    need(h['height'] == (0 if gen else st['height'] + 1) and h['prev'] == (ZERO if gen else st['head']), 'height or prev')
    need(h['entry'] == H('entry', e), 'entry hash')
    need(body['time'] <= h['time'] <= body['expires'] <= body['time'] + 86400, 'time')
    need(body['network'] == (ZERO if gen else st['network']), 'network')
    need(1 <= len(body['changes']) <= 64, 'number of changes')
    if gen:
        need(h['time'] == body['time'], 'genesis time')
        need(all(c['op'] == 'Put' and c['id'] in (('Root',), ('Policy',), ('Device', 0)) for c in body['changes']), 'genesis holds Root, Policy and new devices')
    if gen: st = {'network': eid, 'root': None, 'root_block': ZERO, 'grants': {}, 'devices': {}, 'policy': None,
                  'next_device': 1, 'recent': {}, 'height': -1, 'head': ZERO, 'time': 0}
    else:
        need(h['time'] > st['time'], 'time does not advance'); need(eid not in st['recent'], 'replay')
    s = copy.deepcopy(st)
    # 2 expiry
    s['grants'] = {k: g for k, g in s['grants'].items() if g['expires'] >= h['time']}
    s['recent'] = {k: x for k, x in s['recent'].items() if x >= h['time']}
    # 3 signatures
    ks = [k for k, _ in e['signatures']]
    need(ks == sorted(set(ks)), 'signatures out of order')
    held = {k for k, _ in holders(s)}; new = set()
    for c in body['changes']:
        r = c.get('record') if c['op'] == 'Put' else c.get('root')
        if r and 'key' in r: new.add(r['key'])
        if r and 'admins' in r: new |= r['admins'] | {r['recovery']}
    new -= held
    known = {keyid(k): k for k in held | new}
    need(set(ks) <= set(known), 'unknown signer'); signers = {known[k] for k in ks}
    need(new <= signers, 'new key did not sign')
    need(all(verify(known[k], body, x) for k, x in e['signatures']), 'bad signature')
    # 4 authority
    if not gen: authority(s, body, signers, new)
    # 5 changes
    ids = [c['id'] for c in body['changes'] if 'id' in c and c['id'] != ('Device', 0)]
    need(len(ids) == len(set(ids)), 'record changed twice')
    rooted = False; made = set()
    for c in body['changes']:
        op = c['op']
        if op == 'Recover':
            need(not gen and c['after'] == st['head'] and h['time'] == body['time'], 'Recover position or time')
            kind, r, old = 'Root', c['root'], s['root']
        else:
            kind = c['id'][0]; old = get(s, c['id']); need(c['id'] not in made, 'record changed twice')
            need(c['was'] == (H('record', (c['id'], old)) if old else None), 'was does not match')
            if op == 'Delete':
                need(kind in TABLE and old, 'cannot delete'); del s[TABLE[kind]][c['id'][1]]; continue
            r = c['record']
        if kind == 'Root':
            if old:
                need(r['ipv4'] == old['ipv4'] and r['protocol'] >= old['protocol'], 'ipv4 or protocol')
                need(op == 'Recover' or r['recovery'] == old['recovery'], 'only Recover changes the recovery key')
                if old['admins'] - r['admins']: s['grants'] = {}
            s['root'] = r; rooted = True
        elif kind == 'Policy': s['policy'] = r
        elif kind == 'Grant':
            need(c['id'][1] == H('key', r['key']), 'Grant id'); s['grants'][c['id'][1]] = r
        else:
            n = c['id'][1]
            if n == 0: n = s['next_device']; s['next_device'] += 1; made.add(('Device', n))
            else: need(old and all(r[f] == old[f] for f in ('key', 'wireguard')), 'no such device, or its keys change')
            s['devices'][n] = r
    # 6 integrity
    integrity(s, s['network'])
    s['head'] = H('block', h); s['recent'][eid] = body['expires']; s['height'] = h['height']; s['time'] = h['time']
    if rooted: s['root_block'] = s['head']
    return s

def certificate(st, b, cert, verify_vote):
    """2.2: st is the state before block b; verify_vote(key, vote, sig) checks one signature"""
    if st is None or any(c['op'] == 'Recover' for c in b['entry']['body']['changes']):
        return need(cert is None, 'genesis and Recover take no certificate')
    need(cert is not None, 'no certificate')
    nodes = {n['device']: st['devices'][n['device']]['key'] for n in st['root']['nodes']}; ids = [v['node'] for v in cert['votes']]
    need(ids == sorted(set(ids)), 'votes out of order or repeated')
    need(set(ids) <= set(nodes), 'vote from a device that is not a node')
    need(2 * len(ids) > len(nodes), 'no majority')
    need(cert['ballot']['round'] >= 1 and cert['ballot']['node'] in nodes, 'ballot')
    for v in cert['votes']:
        vote = {'network': st['network'], 'height': b['header']['height'], 'ballot': cert['ballot'], 'block': H('block', b['header']), 'node': v['node']}
        need(verify_vote(nodes[v['node']], vote, v['sig']), 'bad vote signature')
