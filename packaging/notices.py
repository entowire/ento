#!/usr/bin/env python3
"""Writes NOTICES: the licenses of what the ento binary and the Android app contain, from the local cargo
registry. Usage: packaging/notices.py [--check]   (--check only compares, and fails if it is old)"""
import json, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGETS = (('ento', 'x86_64-unknown-linux-musl'), ('ento', 'aarch64-unknown-linux-musl'),
           ('ento', 'armv7-unknown-linux-musleabihf'),
           ('ento', 'x86_64-pc-windows-gnu'), ('ento-android', 'aarch64-linux-android'))
FILES = ('LICENSE', 'LICENCE', 'COPYING', 'NOTICE', 'COPYRIGHT', 'UNLICENSE')
COMMON = {n: pathlib.Path('/usr/share/common-licenses') / n for n in ('MPL-2.0', 'Apache-2.0')}  # for what ships no license file

crates = {}
for name, target in TARGETS:
    m = json.loads(subprocess.check_output(['cargo', 'metadata', '--offline', '--locked', '--format-version', '1',
                                            '--filter-platform', target], cwd=ROOT))
    packages, nodes = {p['id']: p for p in m['packages']}, {n['id']: n for n in m['resolve']['nodes']}
    todo, seen = [i for i in m['workspace_members'] if packages[i]['name'] == name], set()
    while todo:
        i = todo.pop()
        if i in seen: continue
        seen.add(i)
        # what is linked in: neither build nor development dependencies
        todo += [d['pkg'] for d in nodes[i]['deps'] if any(k['kind'] is None for k in d['dep_kinds'])]
    for i in seen - set(m['workspace_members']):
        crates[packages[i]['name'], packages[i]['version']] = packages[i]

# The app's QR code reader is a Java library.
gradle = (ROOT / 'android/app/build.gradle').read_text()
ZXING = 'com.google.zxing:core', re.search(r'"com.google.zxing:core:([^"]+)"', gradle)[1]
crates[ZXING] = {'license': 'Apache-2.0'}

texts, order = {}, []
for key, p in sorted(crates.items()):
    files = []
    if 'manifest_path' in p:
        folder = pathlib.Path(p['manifest_path']).parent
        files = sorted(f for f in folder.iterdir() if f.is_file() and f.name.upper().startswith(FILES))
    found = [f.read_text(errors='replace') for f in files]
    if not found and p['license'] == 'MIT':  # the license is the comment at the top of the source
        found = re.match(r'/\*(.*?Permission is hereby granted.*?)\*/', (folder / 'src/lib.rs').read_text(), re.S).groups()
    if not found:
        found = [next(COMMON[n] for n in p['license'].split(' OR ') if n in COMMON).read_text()]
    for t in map(str.strip, found):
        if t not in texts: texts[t] = []; order.append(t)
        if key not in texts[t]: texts[t].append(key)

out = ['ento and its Android app contain the following third-party software. The source of the crates is at',
       'https://crates.io/crates/NAME/VERSION, and of ZXing (com.google.zxing) at https://github.com/zxing/zxing.', '']
out += [f"  {n} {v}: {crates[n, v]['license']}" for n, v in sorted(crates)]
for t in order:
    out += ['', '=' * 100, 'For ' + ', '.join(f'{n} {v}' for n, v in texts[t]) + ':', '', t]
text = '\n'.join(out) + '\n'
file = ROOT / 'NOTICES'
if '--check' in sys.argv[1:]:
    if not file.exists() or file.read_text() != text: sys.exit('NOTICES is out of date: run packaging/notices.py')
else:
    file.write_text(text); print(f'{len(crates)} parts, {len(order)} texts')
