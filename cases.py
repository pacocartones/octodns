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
  '{zone}':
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


D = 'example.com.zone/'
DO = {f'{D}$example.com.yaml': rec('', '*'), f'{D}a.yaml': rec('a'), f'{D}b.yaml': rec('b')}
NOCATCH = 'split_extension: .zone\n    split_catchall: false'


def src(*names, more=''):
    return {f'{Z}yaml': rec(*names) + more if names or more else '{}\n'}


REJECT_TXT = '''processors:
  no-txt:
    class: octodns.processor.filter.TypeRejectlistFilter
    rejectlist: [TXT]
'''
REJECT_NAME = '''processors:
  no-x:
    class: octodns.processor.filter.NameRejectlistFilter
    rejectlist: [x]
'''

HIDE_VALUE = '''processors:
  no-old:
    class: octodns.processor.filter.ValueRejectlistFilter
    rejectlist: [5.6.7.8]
'''

CASES = (
    # everyday
    ('nothing deleted', Z, DO, src('', '*', 'a', 'b'), {}),
    ('one added', Z, DO, src('', '*', 'a', 'b', 'c'), {}),
    ('one changed', Z, DO, src('', '*', 'a', more=rec('b', d=B)), {}),
    ('one type of two deleted', Z, {f'{D}a.yaml': "'a':\n- type: A\n  value: 1.2.3.4\n- type: TXT\n  value: t\n"}, src('a'), {}),
    ('one file, one deleted', Z, {f'{Z}yaml': rec('a', 'b')}, src('a'), {'target': ''}),
    # the piece
    ('one deleted', Z, DO, src('', '*', 'a'), {}),
    ('one deleted, SplitYamlProvider', Z, DO, src('', '*', 'a'), {'klass': 'SplitYamlProvider', 'target': 'extension: .zone'}),
    ('one deleted, one added, one changed', Z, DO, src('', '*', 'c', more=rec('b', d=B)), {}),
    ('root deleted, wildcard stays', Z, DO, src('*', 'a', 'b'), {}),
    ('root and wildcard deleted', Z, DO, src('a', 'b'), {}),
    ('root deleted, split_catchall false', Z, {f'{D}.yaml': rec(''), f'{D}a.yaml': rec('a')}, src('a'), {'target': NOCATCH}),
    ('everything deleted', Z, DO, src(), {}),
    ('everything deleted, split_catchall false', Z, {f'{D}a.yaml': rec('a')}, src(), {'target': NOCATCH}),
    ('twenty deleted', Z, {f'{D}r{i}.yaml': rec(f'r{i}') for i in range(21)}, src('r0'), {}),
    ('utf-8 name deleted', Z, {f'{D}déjà.yaml': rec('déjà'), f'{D}a.yaml': rec('a')}, src('a'), {}),
    ('0/25 deleted', Z, {f'{D}0%2F25.yaml': rec('0/25'), f'{D}a.yaml': rec('a')}, src('a'), {}),
    ('0/25 deleted, 0-25 stays', Z, {f'{D}0%2F25.yaml': rec('0-25', '0/25')}, src('0-25'), {}),
    ('comment in the file of the deleted one', Z, {f'{D}a.yaml': rec('a'), f'{D}b.yaml': '# why b\n' + rec('b')}, src('a'), {}),
    ('dump --split over a folder with one record more', Z, {k.replace('.zone/', './'): v for k, v in DO.items()}, src('', '*', 'a'), {'dump': ['--split']}),
    ('dump, one file, over one record more', Z, {f'{Z}yaml': rec('a', 'b')}, src('a'), {'dump': []}),
    # files that must stay
    ('processor hides TXT of the same name', Z, {f'{D}a.yaml': rec('a'), f'{D}b.yaml': "'b':\n- type: A\n  value: 1.2.3.4\n- type: TXT\n  value: t\n"}, src('a'), {'processors': REJECT_TXT, 'processors_used': '[no-txt]'}),
    ('processor hides another name in the file', Z, {f'{D}a.yaml': rec('a'), f'{D}b.yaml': rec('b', 'x')}, src('a'), {'processors': REJECT_NAME, 'processors_used': '[no-x]'}),
    ('root A deleted, root NS not in the source', Z, {f'{D}a.yaml': rec('a'), f'{D}$example.com.yaml': "'':\n- type: A\n  value: 1.2.3.4\n- type: NS\n  value: ns1.example.com.\n"}, src('a'), {}),
    ('README next to the files, everything deleted', Z, {f'{D}a.yaml': rec('a'), f'{D}README.md': ''}, src(), {}),
    ('processor hides a value of c, c is created with another', Z, {f'{D}misc.yaml': rec('b') + rec('c', d=B)}, src('c'), {'processors': HIDE_VALUE, 'processors_used': '[no-old]'}),
    # records in other places
    ('misc.yaml has b (deleted) and c (kept)', Z, {f'{D}misc.yaml': rec('b', 'c')}, src('c'), {}),
    ('misc.yaml has two types of b, one deleted', Z, {f'{D}misc.yaml': "'b':\n- type: A\n  value: 1.2.3.4\n- type: TXT\n  value: t\n"}, src('b'), {}),
    ('nothing deleted, a by hand in misc.yaml, c added', Z, {f'{D}misc.yaml': rec('a')}, src('a', 'c'), {}),
    ('b deleted, a by hand in misc.yaml', Z, {f'{D}b.yaml': rec('b'), f'{D}misc.yaml': rec('a')}, src('a'), {}),
    ('b in two files, populate_should_replace', Z, {f'{D}b.yaml': rec('b'), f'{D}0-old.yaml': rec('b', d=B), f'{D}a.yaml': rec('a')}, src('a'), {'target': 'split_extension: .zone\n    populate_should_replace: true'}),
    ('deleted one lives in a file with another name', Z, {f'{D}a.yaml': rec('a'), f'{D}misc.yaml': rec('b')}, src('a'), {}),
    ('deleted one shares a file named after it', Z, {f'{D}a.yaml': rec('a'), f'{D}b.yaml': rec('b', 'c')}, src('a'), {}),
    ('b.yaml has b (deleted) and c (kept)', Z, {f'{D}b.yaml': rec('b', 'c')}, src('c'), {}),
    ('deleted one lives in the zone file next to the folder', Z, {f'{D}a.yaml': rec('a'), f'{Z}yaml': rec('b')}, src('a'), {}),
    ('file with the idna name', Z, {f'{D}a.yaml': rec('a'), f'{D}xn--dj-kia8a.yaml': rec('déjà')}, src('a'), {}),
    ('deleted one lives elsewhere, b.yaml only has a comment', Z, {f'{D}a.yaml': rec('a'), f'{D}b.yaml': '# note\n', f'{D}misc.yaml': rec('b')}, src('a'), {}),
)

main(CASES)
