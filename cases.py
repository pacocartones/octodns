'''One line per case: the real octodns-sync and octodns-dump, YAML to YAML.'''

import subprocess
from concurrent.futures import ThreadPoolExecutor
from os import makedirs, walk
from os.path import dirname, join, relpath
from tempfile import TemporaryDirectory

from octodns.yaml import safe_load

A = '  type: A\n  value: 1.2.3.4\n'
B = '  type: A\n  value: 5.6.7.8\n'
NS = '  type: NS\n  value: ns1.example.com.\n'
TXT = '  type: TXT\n  value: hello\n'
Z = 'example.com.'


def rec(*names, d=A):
    return ''.join(f"'{n}':\n{d}" for n in names)


def write(root, files):
    for name, text in files.items():
        path = join(root, name)
        makedirs(dirname(path), exist_ok=True)
        with open(path, 'w') as fh:
            fh.write(f'---\n{text}')


def tree(root):
    out = []
    for d, _, files in walk(root):
        out += [relpath(join(d, f), root) for f in files]
    return ' '.join(sorted(out)) or '(no files)'


def last(p):
    lines = [l for l in p.stderr.splitlines() if l.strip()]
    err = [l for l in lines if 'Error' in l or 'Exception' in l]
    return (err or lines or ['?'])[-1]


def run(case):
    '''label, zone, before (files of the target), wanted (the source), options'''
    label, zone, before, wanted, opt = case
    with TemporaryDirectory() as td:
        write(join(td, 'src'), wanted)
        makedirs(join(td, 'src'), exist_ok=True)
        write(join(td, 'out'), before)
        if not opt.get('nodir'):
            makedirs(join(td, 'out'), exist_ok=True)
        klass = opt.get('klass', 'YamlProvider')
        target = opt.get('target', 'split_extension: .zone')
        procs = opt.get('processors', '')
        names = opt.get('processors_used', '[]')
        back = 'split_extension: .' if opt.get('dump') == ['--split'] else target
        with open(join(td, 'c.yaml'), 'w') as fh:
            fh.write(f'''---
providers:
  src:
    class: octodns.provider.yaml.YamlProvider
    directory: {td}/src
    enforce_order: false
    escaped_semicolons: false
  out:
    class: octodns.provider.yaml.{klass}
    directory: {td}/out
    enforce_order: false
    escaped_semicolons: false
    {back}
{procs}
zones:
  '{opt.get('cfgzone', zone)}':
    sources: [src]
    targets: [out]
    processors: {names}
''')
        cfg = ['--config-file', f'{td}/c.yaml']
        if opt.get('dump') is not None:
            cmd = ['octodns-dump', *cfg, '--output-dir', f'{td}/out']
            cmd += [*opt['dump'], zone, 'src']
        else:
            cmd = ['octodns-sync', *cfg, '--doit', '--force']
        p = subprocess.run(cmd, capture_output=True, text=True)
        said = 'ok' if p.returncode == 0 else f'exit {p.returncode}, {last(p)}'
        after = tree(join(td, 'out'))
        # what is read back, and whether a second sync has something to do
        makedirs(f'{td}/back/0')
        cmd = ['octodns-dump', *cfg, '--lenient', '--output-dir', f'{td}/back']
        if opt.get('dump') is not None and '--split' not in opt['dump']:
            again = 'n/a'
        else:
            b = subprocess.run([*cmd, zone, 'out'], capture_output=True, text=True)
            if b.returncode:
                again = f'read back: exit {b.returncode}, {last(b)}'
            else:
                with open(f'{td}/back/{zone}yaml') as fh:
                    data = safe_load(fh, enforce_order=False) or {}
                got = [
                    f'{name or "(root)"} {d["type"]}'
                    for name, ds in data.items()
                    for d in (ds if isinstance(ds, list) else [ds])
                ]
                again = f'read back: {", ".join(got) or "no records"}'
            if opt.get('dump') is None:
                s = subprocess.run(
                    ['octodns-sync', *cfg], capture_output=True, text=True
                )
                if s.returncode:
                    again += f' | next sync: exit {s.returncode}, {last(s)}'
                elif 'No changes were planned' in s.stdout + s.stderr:
                    again += ' | next sync: nothing to do'
                else:
                    again += ' | next sync: has changes'
        line = f'{label}\t{said} | files: {after} | {again}'
        return line.replace(td, '<tmp>')


def main(cases):
    with ThreadPoolExecutor(4) as pool:
        for line in pool.map(run, cases):
            print(line)


P = '2.0.192.in-addr.arpa.'
C = '0/25.2.0.192.in-addr.arpa.'
NOCATCH = 'split_extension: .zone\n    split_catchall: false'
S = {}


def src(zone, text):
    return {f'{zone}yaml': text}


HIDE = '''processors:
  hide:
    class: octodns.processor.filter.NameRejectlistFilter
    rejectlist: ['0-25']
'''

U = '0/25.déjà.com.'
UI = '0/25.xn--dj-kia8a.com.'
SHARED = 'split_extension: .zone\n    shared_filename: shared.yaml'
NOTXT = '''processors:
  no-txt:
    class: octodns.processor.filter.TypeRejectlistFilter
    rejectlist: [TXT]
'''


def two(name):
    return f"'{name}':\n- type: A\n  value: 1.2.3.4\n- type: TXT\n  value: t\n"


CASES = (
    # everyday
    ('plain names, root and wildcard', Z, S, src(Z, rec('', '*', 'www', '*.sub', '_sip._tcp')), {}),
    ('the same, split_catchall false', Z, S, src(Z, rec('', '*', 'www')), {'target': NOCATCH}),
    ('the same, extension .', Z, S, src(Z, rec('', 'www')), {'target': 'split_extension: .'}),
    ('the same, SplitYamlProvider', Z, S, src(Z, rec('', 'www')), {'klass': 'SplitYamlProvider', 'target': 'extension: .zone'}),
    ('the same, one file', Z, S, src(Z, rec('', 'www')), {'target': ''}),
    ('utf-8 name', Z, S, src(Z, rec('', 'déjà')), {}),
    ('two types on a name', Z, S, src(Z, "'www':\n- type: A\n  value: 1.2.3.4\n- type: TXT\n  value: a\n"), {}),
    ('name with - only', P, S, src(P, rec('0-25', d=NS)), {}),
    # the piece
    ('record 0/25', P, S, src(P, rec('0/25', d=NS) + rec('www')), {}),
    ('record 0/25, split_catchall false', P, S, src(P, rec('', '0/25', d=NS)), {'target': NOCATCH}),
    ('record 0/25, one file', P, S, src(P, rec('0/25', d=NS)), {'target': ''}),
    ('records 0/25 and 0-25', P, S, src(P, rec('0-25', '0/25', d=NS)), {}),
    ('records 0/25 and 0%2f25', P, S, src(P, rec('0%2f25', '0/25', d=NS)), {}),
    ('record 1.0/25', P, S, src(P, rec('1.0/25', d='  type: PTR\n  value: a.example.com.\n')), {}),
    ('records a/b/c and a/', Z, S, src(Z, rec('a/', 'a/b/c')), {}),
    ('twenty names with a slash', P, S, src(P, rec(*[f'{i}/28' for i in range(20)], d=NS)), {}),
    ('zone 0/25, root and PTR', C, S, src(C, rec('', d=NS) + rec('1', d='  type: PTR\n  value: a.example.com.\n')), {}),
    ('zone 0/25, PTR only', C, S, src(C, rec('1', d='  type: PTR\n  value: a.example.com.\n')), {}),
    ('zone 0/25, one file', C, S, src(C, rec('1', d='  type: PTR\n  value: a.example.com.\n')), {'target': ''}),
    ('zone 0/25, one file, folder 0 is there', C, {'0/keep.txt': ''}, src(C, rec('1', d='  type: PTR\n  value: a.example.com.\n')), {'target': ''}),
    # octodns-dump
    ('dump --split, record 0/25', P, S, src(P, rec('0/25', d=NS)), {'dump': ['--split']}),
    ('dump, zone 0/25', C, S, src(C, rec('1', d='  type: PTR\n  value: a.example.com.\n')), {'dump': []}),
    # folders that hold files
    ('subfolder 0 made by hand', P, {f'{P[:-1]}.zone/0/keep.txt': ''}, src(P, rec('0/25', d=NS)), {}),
    ('subfolder 0 with an old 25.yaml', P, {f'{P[:-1]}.zone/0/25.yaml': rec('0/25', d=NS)}, src(P, rec('0/25', d=NS)), {}),
    ('0/25 by hand in 0%2F25.yaml, www added', P, {f'{P[:-1]}.zone/0%2F25.yaml': rec('0/25', d=NS)}, src(P, rec('0/25', d=NS) + rec('www')), {}),
    ('0/25 by hand in 0_25.yaml, www added', P, {f'{P[:-1]}.zone/0_25.yaml': rec('0/25', d=NS)}, src(P, rec('0/25', d=NS) + rec('www')), {}),
    ('for comparison: a by hand in b.yaml, www added', Z, {'example.com.zone/b.yaml': rec('a')}, src(Z, rec('a', 'www')), {}),
    ('0/25 added, a processor hides 0-25', P, {f'{P[:-1]}.zone/0-25.yaml': rec('0-25', d=NS)}, src(P, rec('0/25', d=NS)), {'processors': HIDE, 'processors_used': '[hide]'}),
    ('dump --split, zone 0/25', C, S, src(C, rec('', d=NS)), {'dump': ['--split']}),
    ('0/25 deleted, 0-25 stays', P, {f'{P[:-1]}.zone/0-25.yaml': rec('0-25', '0/25', d=NS)}, src(P, rec('0-25', d=NS)), {}),
    ('0/25 changed', P, {f'{P[:-1]}.zone/0%2F25.yaml': rec('0/25', d=NS)}, src(P, rec('0/25', d=NS.replace('ns1', 'ns2'))), {}),
    ('record named $example.com and the root', Z, S, src(Z, rec('', '$example.com')), {}),
    # review
    ('r: * zone config, source has the file of zone 0/25', C, S, src(C, rec('1')), {'target': '', 'cfgzone': '*'}),
    ('r: * zone config, plain zone', Z, S, src(Z, rec('www')), {'target': '', 'cfgzone': '*'}),
    ('r: wildcard below 0/25', P, S, src(P, rec('*.0/25', d='  type: PTR\n  value: a.example.com.\n')), {}),
    ('r: names with %', Z, S, src(Z, rec('a%b', '50%')), {}),
    ('r: utf-8 zone with a slash, split', U, S, src(U, rec('', 'www')), {}),
    ('r: utf-8 zone with a slash, one file', U, S, src(U, rec('', 'www')), {'target': ''}),
    ('r: utf-8 zone with a slash, folder has the idna name', U, {f'{UI[:-1]}.zone/www.yaml': rec('www', d=B)}, src(U, rec('', 'www')), {}),
    ('r: 0/25 in the shared file, www added', P, {'shared.yaml': rec('0/25', d=NS)}, src(P, rec('0/25', d=NS) + rec('www')), {'target': SHARED}),
    ('r: for comparison, a in the shared file, www added', Z, {'shared.yaml': rec('a')}, src(Z, rec('a', 'www')), {'target': SHARED}),
    ('r: a processor hides the TXT of 0/25', P, {f'{P[:-1]}.zone/0%2F25.yaml': two('0/25')}, src(P, rec('0/25', d=B)), {'processors': NOTXT, 'processors_used': '[no-txt]'}),
    ('r: for comparison, the TXT of a', P, {f'{P[:-1]}.zone/a.yaml': two('a')}, src(P, rec('a', d=B)), {'processors': NOTXT, 'processors_used': '[no-txt]'}),
    ('r: 0/25 by hand in 0_25.yaml, no change', P, {f'{P[:-1]}.zone/0_25.yaml': rec('0/25', d=NS)}, src(P, rec('0/25', d=NS)), {}),
    ('r: 0/25 only in the zone file next to the folder, www added', P, {f'{P}yaml': rec('0/25', d=NS)}, src(P, rec('0/25', d=NS) + rec('www')), {}),
    ('r: folder of the provider is missing, zone 0/25, one file', C, S, src(C, rec('1')), {'target': '', 'nodir': True}),
    ('r: folder of the provider is missing, plain zone, one file', Z, S, src(Z, rec('www')), {'target': '', 'nodir': True}),
    ('r: disable_zonefile, 0/25', P, S, src(P, rec('0/25', d=NS)), {'target': 'split_extension: .zone\n    disable_zonefile: true'}),
    ('r: 0/25 deleted, its own file', P, {f'{P[:-1]}.zone/0%2F25.yaml': rec('0/25', d=NS), f'{P[:-1]}.zone/www.yaml': rec('www')}, src(P, rec('www')), {}),
)

main(CASES)
