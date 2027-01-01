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

meta = json.loads(subprocess.check_output(['cargo', 'metadata', '--offline', '--locked', '--format-version', '1'], cwd=ROOT))
packages = {(p['name'], p['version']): p for p in meta['packages']}
workspace = {(p['name'], p['version']) for p in meta['packages'] if p['id'] in meta['workspace_members']}

crates = {}
for name, target in TARGETS:
    # cargo tree resolves target-specific features accurately (unlike cargo metadata --filter-platform).
    out = subprocess.check_output(['cargo', 'tree', '--offline', '--locked', '--edges', 'normal',
                                   '--target', target, '-p', name, '--prefix', 'none', '--format', '{p}'],
                                  cwd=ROOT, text=True)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith('v'):
            key = (parts[0], parts[1][1:])
            if key not in workspace:
                crates[key] = packages[key]

# The app's QR code reader is a Java library.
gradle = (ROOT / 'android/app/build.gradle').read_text()
ZXING = 'com.google.zxing:core', re.search(r'"com.google.zxing:core:([^"]+)"', gradle)[1]
crates[ZXING] = {'license': 'Apache-2.0'}

# Static C runtimes linked into the Linux and Windows binaries.
for key, lic, path in (
    (('musl', '(static Linux binaries)'), 'MIT', ROOT / 'packaging/notices/musl-COPYRIGHT'),
    (('mingw-w64', '(Windows binary)'), 'ZPL-2.1 and runtime notices', ROOT / 'packaging/notices/mingw-w64-COPYING.txt'),
):
    crates[key] = {'license': lic, 'notice_file': path}


def source_copyrights(folder):
    lines = set()
    src = folder / 'src'
    if not src.is_dir(): return []
    for rs in src.rglob('*.rs'):
        for line in rs.read_text(errors='replace').splitlines()[:30]:
            m = re.match(r'^\s*(?:///?|\*)\s*(Copyright\b.+)$', line)
            if m: lines.add(m.group(1).strip())
    return sorted(lines)


texts, order = {}, []
for key, p in sorted(crates.items()):
    if 'notice_file' in p:
        found = [p['notice_file'].read_text(errors='replace')]
    else:
        files = []
        if 'manifest_path' in p:
            folder = pathlib.Path(p['manifest_path']).parent
            files = sorted(f for f in folder.iterdir() if f.is_file() and f.name.upper().startswith(FILES))
        found = [f.read_text(errors='replace') for f in files]
        if not found and p['license'] == 'MIT':  # the license is the comment at the top of the source
            found = re.match(r'/\*(.*?Permission is hereby granted.*?)\*/', (folder / 'src/lib.rs').read_text(), re.S).groups()
        if not found:
            lic_text = next(COMMON[n] for n in p['license'].split(' OR ') if n in COMMON).read_text()
            copys = source_copyrights(folder) if 'manifest_path' in p else []
            found = [('\n'.join(copys) + '\n\n' if copys else '') + lic_text]
    for t in map(str.strip, found):
        if t not in texts: texts[t] = []; order.append(t)
        if key not in texts[t]: texts[t].append(key)

out = ['ento, its Windows installer and its Android app contain the following third-party software.',
       'Sources: Rust crates at https://crates.io/crates/NAME/VERSION, ZXing (com.google.zxing) at',
       'https://github.com/zxing/zxing, musl at https://musl.libc.org/, and mingw-w64 at https://www.mingw-w64.org/.', '']
out += [f"  {n} {v}: {crates[n, v]['license']}" for n, v in sorted(crates)]
for t in order:
    out += ['', '=' * 100, 'For ' + ', '.join(f'{n} {v}' for n, v in texts[t]) + ':', '', t]
text = '\n'.join(out) + '\n'
file = ROOT / 'NOTICES'
if '--check' in sys.argv[1:]:
    if not file.exists() or file.read_text() != text: sys.exit('NOTICES is out of date: run packaging/notices.py')
else:
    file.write_text(text); print(f'{len(crates)} parts, {len(order)} texts')
