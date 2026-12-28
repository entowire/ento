#!/usr/bin/env python3
"""Writes NOTICES: the licenses of the crates that the ento binary contains, from the local cargo
registry. Usage: packaging/notices.py [--check]   (--check only compares, and fails if it is old)"""
import json, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGETS = ('x86_64-unknown-linux-musl', 'aarch64-unknown-linux-musl', 'armv7-unknown-linux-musleabihf')
FILES = ('LICENSE', 'LICENCE', 'COPYING', 'NOTICE', 'COPYRIGHT', 'UNLICENSE')
COMMON = {'MPL-2.0': pathlib.Path('/usr/share/common-licenses/MPL-2.0')}  # for crates that ship no license file

crates = {}
for target in TARGETS:
    m = json.loads(subprocess.check_output(['cargo', 'metadata', '--offline', '--locked', '--format-version', '1',
                                            '--filter-platform', target], cwd=ROOT))
    packages, nodes = {p['id']: p for p in m['packages']}, {n['id']: n for n in m['resolve']['nodes']}
    todo, seen = [m['resolve']['root']], set()
    while todo:
        i = todo.pop()
        if i in seen: continue
        seen.add(i)
        # what is linked in: neither build nor development dependencies
        todo += [d['pkg'] for d in nodes[i]['deps'] if any(k['kind'] is None for k in d['dep_kinds'])]
    for i in seen - {m['resolve']['root']}:
        crates[packages[i]['name'], packages[i]['version']] = packages[i]

texts, order = {}, []
for key, p in sorted(crates.items()):
    folder = pathlib.Path(p['manifest_path']).parent
    files = sorted(f for f in folder.iterdir() if f.is_file() and f.name.upper().startswith(FILES))
    if not files:
        files = [COMMON[p['license']]]
    for f in files:
        t = f.read_text(errors='replace').strip()
        if t not in texts: texts[t] = []; order.append(t)
        if key not in texts[t]: texts[t].append(key)

out = ['ento contains the following third-party crates. Their source is at https://crates.io/crates/NAME/VERSION.', '']
out += [f"  {n} {v}: {crates[n, v]['license']}" for n, v in sorted(crates)]
for t in order:
    out += ['', '=' * 100, 'For ' + ', '.join(f'{n} {v}' for n, v in texts[t]) + ':', '', t]
text = '\n'.join(out) + '\n'
file = ROOT / 'NOTICES'
if '--check' in sys.argv[1:]:
    if not file.exists() or file.read_text() != text: sys.exit('NOTICES is out of date: run packaging/notices.py')
else:
    file.write_text(text); print(f'{len(crates)} crates, {len(order)} texts')
