'''One line per case: octodns-dump and octodns-sync, the real commands, on TinyDNS files.

caza-169's table, then the cases of review-147. The rows of the old head 5e573a50 are gone.'''

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from os import makedirs
from os.path import isfile, join
from tempfile import TemporaryDirectory

from octodns.yaml import safe_load

V4 = '3.2.10.in-addr.arpa.'
P6 = '0.d.5.d.c.7.1.0.8.4.3.1.2.0.a.2'
V6 = f'{P6}.ip6.arpa.'
H = '.'.join('0' * 15)
ONE = f'1.{H}.{P6}.ip6.arpa'
OK4 = '^10.3.2.10.in-addr.arpa:ok.example.com'
OK6 = f'^f.{H}.{P6}.ip6.arpa:ok.example.com'
HEX = '2a021348017cd5d0002419fffef35743'

CASES = (
    # everyday inputs
    ('v4 ^ no dot', V4, [OK4]),
    ('v4 ^ no dot, ttl', V4, [f'{OK4}:30']),
    ('v4 ^ two targets', V4, [OK4, '^10.3.2.10.in-addr.arpa:b.example.com']),
    ('v4 = line', V4, ['=www.example.com:10.2.3.4']),
    ('v4 = line, dot', V4, ['=www.example.com.:10.2.3.4']),
    ('v4 = line of another net', V4, ['=www.example.com:10.9.9.4', OK4]),
    ('v6 6 line', V6, [f'6www.example.com:{HEX}']),
    ('v6 ^ dot', V6, [f'^{ONE}.:a.example.com']),
    ('v4 ^ RFC 2317 name', V4, ['^5.0/25.3.2.10.in-addr.arpa:a.example.com']),
    ('forward zone', 'example.com.', ['+www.example.com:10.2.3.4', OK4]),
    # the piece
    ('v6 ^ no dot', V6, [f'^{ONE}:a.example.com']),
    ('v4 ^ dot', V4, ['^9.3.2.10.in-addr.arpa.:a.example.com.']),
    ('v6 ^ dot and no dot, one name', V6, [f'^{ONE}:a.example.com', f'^{ONE}.:b.example.com']),
    ('v4 zone next to v6 ^ no dot', V4, [OK4, f'^{ONE}:a.example.com']),
    ('v6 zone next to v4 ^ dot', V6, [OK6, '^9.3.2.10.in-addr.arpa.:a.example.com']),
    ('v6 ^ upper case', V6, [f'^{ONE.upper()}:a.example.com']),
    ('v4 ^ upper case', V4, ['^9.3.2.10.IN-ADDR.ARPA:a.example.com']),
    ('v4 zone next to service PTR', V4, [OK4, '^_http._tcp.example.com:w._http._tcp.example.com']),
    ('twenty v6 ^ no dot', V6, [f'^{a}.{b}.{H[2:]}.{P6}.ip6.arpa:h{a}{b}.example.com' for a in '0123456789' for b in '01']),
    # other ways in, broken input
    ('v4 = host named in ip6.arpa, no dot', V4, [f'=ns.{P6}.ip6.arpa:10.2.3.4']),
    ('v6 = host named in ip6.arpa, no dot', V6, [OK6, f'=ns.{P6}.ip6.arpa:10.2.3.4']),
    ('v4 = host named in in-addr.arpa', V4, ['=ns.3.2.10.in-addr.arpa:10.2.3.4']),
    ('v4 ^ host and address', V4, [OK4, '^www.example.com:10.2.3.4']),
    ('v4 = bad address', V4, [OK4, '=www.example.com:nope.example.com']),
    ('v4 ^ empty target', V4, [OK4, '^9.3.2.10.in-addr.arpa:']),
    ('v4 ^ no target field', V4, [OK4, '^9.3.2.10.in-addr.arpa']),
    ('v4 ^ empty target of another zone', V4, [OK4, '^9.9.9.10.in-addr.arpa:']),
    ('v4 ^ empty name', V4, [OK4, '^:a.example.com']),
    ('v4 ^ misspelled arpa', V4, [OK4, '^9.3.2.10.in-addr.arp:a.example.com']),
    ('v4 ^ address as the name', V4, [OK4, '^10.2.3.9:a.example.com']),
    ('v4 ^ bad ttl', V4, [OK4, '^9.3.2.10.in-addr.arpa:a.example.com:x']),
    ('v4 ^ bad ttl of another zone', V4, [OK4, '^9.9.9.10.in-addr.arpa:a.example.com:x']),
    ('v4 comments only', V4, ['# nothing']),
    # review-147
    ('v6 ^ host and address', V6, [f'^www.example.com:{HEX}']),
    ('v4 ^ host and two addresses', V4, ['^www.example.com:10.2.3.4', '^www.example.com:10.2.3.5']),
    ('v4 ^ host in capitals and address', V4, ['^WWW.example.com:10.2.3.4']),
    ('v4 ^ and = for one address', V4, ['^4.3.2.10.in-addr.arpa:a.example.com', '=www.example.com:10.2.3.4']),
    ('v4 ^ arpa name and address', V4, ['^9.3.2.10.in-addr.arpa:10.2.3.4']),
    ('v4 ^ arpa name, dot, and address', V4, ['^9.3.2.10.in-addr.arpa.:10.2.3.4']),
    ('v4 ^ arpa name in capitals and address', V4, ['^9.3.2.10.IN-ADDR.ARPA:10.2.3.4']),
    ('v4 ^ host named in ip6.arpa and address', V4, [f'^ns.{P6}.ip6.arpa:10.2.3.4']),
    ('v6 ^ host named in ip6.arpa and v4 address', V6, [f'^ns.{P6}.ip6.arpa:10.2.3.4']),
    ('v6 6 host named in in-addr.arpa', V6, [f'6ns.3.2.10.in-addr.arpa:{HEX}']),
    ('v4 6 host named in in-addr.arpa', V4, [OK4, f'6ns.3.2.10.in-addr.arpa:{HEX}']),
    ('v6 6 host named in ip6.arpa, dot', V6, [f'6ns.{P6}.ip6.arpa.:{HEX}']),
    ('v4 = host with two addresses', V4, ['=www.example.com:10.2.3.4', '=www.example.com:10.2.3.5']),
    ('v4 ^ host with in-addr.arpa inside, and address', V4, ['^x.in-addr.arpa.example.com:10.2.3.4']),
    ('v4 ^ host named in another arpa zone, dot, and address', V4, [OK4, '^ns.1.168.192.in-addr.arpa.:10.2.3.4']),
    ('v4 ^ host named in in-addr.arpa, no dot, and address', V4, ['^ns.3.2.10.in-addr.arpa:10.2.3.4']),
    ('v4 ^ to localhost', V4, ['^9.3.2.10.in-addr.arpa:localhost']),
    ('v4 = arpa name and host, swapped', V4, ['=9.3.2.10.in-addr.arpa:a.example.com']),
    ('v4 = arpa name, dot, and host, swapped', V4, ['=9.3.2.10.in-addr.arpa.:a.example.com']),
    ('v4 = host in arpa, dot, address with a zero', V4, ['=ns.3.2.10.in-addr.arpa.:10.2.3.014']),
    ('v4 = host in arpa, no dot, address with a zero', V4, ['=ns.3.2.10.in-addr.arpa:10.2.3.014']),
    ('v4 ^ dot missing inside the name, no dot at the end', V4, [OK4, '^9.3.2.10in-addr.arpa:a.example.com']),
    ('v4 ^ dot missing inside the name, dot at the end', V4, [OK4, '^9.3.2.10in-addr.arpa.:a.example.com']),
    ('v4 ^ wrong digits, no dot', V4, [OK4, '^9.3.2.11.in-addr.arpa:a.example.com']),
    ('v4 ^ wrong digits, dot', V4, [OK4, '^9.3.2.11.in-addr.arpa.:a.example.com']),
    ('v4 ^ misspelled in-adr.arpa', V4, [OK4, '^9.3.2.10.in-adr.arpa:a.example.com']),
    ('v6 ^ one name in two cases', V6, [f'^A.{H}.{P6}.ip6.arpa.:a.example.com', f'^a.{H}.{P6}.ip6.arpa.:b.example.com']),
    ('v4 ^ the zone itself', V4, ['^3.2.10.in-addr.arpa.:a.example.com']),
    ('v4 ^ name with two dots at the end', V4, ['^9.3.2.10.in-addr.arpa..:a.example.com']),
    ('v4 ^ empty ttl and a timestamp', V4, [OK4 + '::4000000038af1379']),
    ('v4 ^ empty ttl and a timestamp, another zone', V4, [OK4, '^9.9.9.10.in-addr.arpa:a.example.com::4000000038af1379']),
    # piezas-1
    ('v6 6 host in in-addr.arpa, dot, address with colons', V6, [OK6, '6ns.3.2.10.in-addr.arpa.:2a02:1348:17c:d5d0:24:19ff:fef3:5744']),
    ('v4 6 host in in-addr.arpa, dot, address with colons', V4, [OK4, '6ns.3.2.10.in-addr.arpa.:2a02:1348:17c:d5d0:24:19ff:fef3:5744']),
    ('v6 6 host in in-addr.arpa, no dot, address with colons', V6, [OK6, '6ns.3.2.10.in-addr.arpa:2a02:1348:17c:d5d0:24:19ff:fef3:5744']),
    ('v6 6 host outside of arpa, address with colons', V6, [OK6, '6www.example.com:2a02:1348:17c:d5d0:24:19ff:fef3:5744']),
    ('v6 = host in in-addr.arpa, dot, address with a zero', V6, [OK6, '=ns.3.2.10.in-addr.arpa.:10.2.3.014']),
    ('v4 ^ to a name of 32 hex digits', V4, [OK4, '^9.3.2.10.in-addr.arpa:d41d8cd98f00b204e9800998ecf8427e']),
    ('v4 ^ dot missing inside the name, ip6, no dot at the end', V4, [OK4, f'^1.{H}.{P6}ip6.arpa:a.example.com']),
    ('+ empty ttl and a timestamp', 'example.com.', ['+www.example.com:10.2.3.4::4000000038af1379']),
)


def run(case):
    label, zone, lines = case
    with TemporaryDirectory() as td:
        makedirs(join(td, 'in'))
        makedirs(join(td, 'out'))
        with open(join(td, 'in', 'data'), 'w') as fh:
            fh.write('\n'.join(lines) + '\n')
        with open(join(td, 'c.yaml'), 'w') as fh:
            fh.write(
                'providers:\n'
                '  tiny:\n'
                '    class: octodns.source.tinydns.TinyDnsFileSource\n'
                f'    directory: {join(td, "in")}\n'
                'zones:\n'
                f'  {zone}:\n'
                '    sources: [tiny]\n'
                '    targets: []\n'
            )
        got = subprocess.run(
            [
                sys.executable,
                '-c',
                'from octodns.cmds.dump import main; main()',
                f'--config-file={join(td, "c.yaml")}',
                f'--output-dir={join(td, "out")}',
                zone,
                'tiny',
            ],
            capture_output=True,
            text=True,
        )
        if got.returncode:
            return label, got.stderr.strip().split('\n')[-1]
        filename = join(td, 'out', f'{zone}yaml')
        if not isfile(filename):
            return label, 'no file'
        with open(filename) as fh:
            data = safe_load(fh, enforce_order=False) or {}
        out = []
        for name, d in data.items():
            values = d.get('values') or [d.get('value')]
            ttl = f' ttl={d["ttl"]}' if 'ttl' in d else ''
            out.append(f'{name} {d["type"]} {",".join(sorted(values))}{ttl}')
        return label, f'{len(out)} records: ' + '; '.join(sorted(out))


LIVE = ''.join(
    f"'{n}':\n  type: PTR\n  value: live-{n}.example.com.\n"
    for n in range(20, 31)
)
KEEP = [f'^{n}.3.2.10.in-addr.arpa:live-{n}.example.com' for n in range(20, 31)]
LIVE6 = f'f.{H}:\n  type: PTR\n  value: ok.example.com.\n'


def nine(n, target):
    return f"'{n}':\n  type: PTR\n  value: {target}\n"


# a data file with the line types of the tinydns-data page
PAGE = f"""# our name servers
.example.com:10.2.3.1:a:259200
.3.2.10.in-addr.arpa:10.2.3.1:a:259200
.{P6}.ip6.arpa:10.2.3.1:a:259200
&sub.example.com:10.2.3.2:a:259200

=www.example.com:10.2.3.4:86400
+ftp.example.com:10.2.3.4
-old.example.com:10.2.3.6
@example.com:10.2.3.5:mail:10:86400
'example.com:v=spf1 -all:300
^20.3.2.10.in-addr.arpa:legacy.example.com:3600
Cshort.example.com:www.example.com:300
%in:10
+office.example.com:10.2.3.7:300::in
6www.example.com:{HEX}
""".split('\n')

# label, zone, what the target has, lines
SYNC = (
    ('^ host and address', V4, LIVE + nine(4, 'www.example.com.'), KEEP + ['^www.example.com:10.2.3.4']),
    ('^ misspelled in-addr.arp', V4, LIVE + nine(9, 'a.example.com.'), KEEP + ['^9.3.2.10.in-addr.arp:a.example.com']),
    ('^ service PTR next to it', V4, LIVE, KEEP + ['^_http._tcp.example.com:w._http._tcp.example.com']),
    ('v6 ^ no dot', V6, LIVE6, [OK6]),
    ('v4 next to v6 ^ no dot', V4, LIVE, KEEP + [OK6]),
    ('page, forward', 'example.com.', None, PAGE),
    ('page, v4', V4, None, PAGE),
    ('page, v6', V6, None, PAGE),
    ('page and v6 ^ no dot, v4', V4, None, PAGE + [f'^{ONE}:legacy6.example.com']),
    ('page and v6 ^ no dot, v6', V6, None, PAGE + [f'^{ONE}:legacy6.example.com']),
    ('page and ^ host and address, v4', V4, None, PAGE + ['^extra.example.com:10.2.3.30']),
)


def names(path):
    if not isfile(path):
        return 'no file'
    with open(path) as fh:
        data = safe_load(fh, enforce_order=False) or {}
    return f'{len(data)} names'


def sync(args):
    label, zone, live, lines = args
    with TemporaryDirectory() as td:
        for d in ('in', 'live'):
            makedirs(join(td, d))
        with open(join(td, 'in', 'data'), 'w') as fh:
            fh.write('\n'.join(lines) + '\n')
        target = join(td, 'live', f'{zone}yaml')
        if live:
            with open(target, 'w') as fh:
                fh.write('---\n' + live)
        with open(join(td, 'c.yaml'), 'w') as fh:
            fh.write(
                'providers:\n'
                '  tiny:\n'
                f'    class: octodns.source.tinydns.TinyDnsFileSource\n'
                f'    directory: {join(td, "in")}\n'
                '  live:\n'
                '    class: octodns.provider.yaml.YamlProvider\n'
                f'    directory: {join(td, "live")}\n'
                '    enforce_order: false\n'
                'zones:\n'
                f'  {zone}:\n'
                '    sources: [tiny]\n'
                '    targets: [live]\n'
            )
        out = []
        for extra in ([], ['--doit']):
            got = subprocess.run(
                ['octodns-sync', f'--config-file={join(td, "c.yaml")}', *extra],
                capture_output=True,
                text=True,
                env={**os.environ, 'PYTHONPATH': f'{td}:{os.getcwd()}'},
            )
            text = got.stdout + got.stderr
            step = 'doit' if extra else 'plan'
            if got.returncode:
                res = f'exit {got.returncode} {text.strip().splitlines()[-1]}'
            else:
                acts = re.findall(r'^\*\s+(Create|Update|Delete) <?(.*)$', text, re.M)
                res = f'exit 0 {len(acts)} changes'
                res += ''.join(f' [{a} {t[:90]}]' for a, t in acts)
                warn = re.findall(r' (?:WARNING|ERROR)\s+(.*)', text)
                res += f' warnings={len(warn)}'
            out.append(f'{step}: {res}')
        out.append(f'target after: {names(target)}')
        return f'sync {label}', ' | '.join(out)


MUTANTS = (
    ('skip what is not recognised', '                    raise\n', '                    continue\n'),
    ('no lower()', 'line[0].lower()', 'line[0]'),
    ("no removesuffix('.')", "name.removesuffix('.')", 'name'),
    ('no ip6.arpa', "('in-addr.arpa', 'ip6.arpa')", "('in-addr.arpa',)"),
    ('no in-addr.arpa', "('in-addr.arpa', 'ip6.arpa')", "('ip6.arpa',)"),
    ('any name in arpa', "('in-addr.arpa', 'ip6.arpa')", "('arpa',)"),
    ('address keeps the 2nd item as the value', "reverse_pointer\n                value = line[0]\n", "reverse_pointer\n"),
    ('no colons in a v6 address', "addr = u':'.join(textwrap.wrap(addr, 4))", 'pass'),
)
SOURCE = 'octodns/source/tinydns.py'


def mutants():
    with open(SOURCE) as fh:
        code = fh.read()
    if 'removesuffix' not in code:
        for label, _, _ in MUTANTS:
            yield f'mutant {label}', 'not on this side'
        return
    try:
        for label, a, b in MUTANTS:
            if code.count(a) != 1:
                yield f'mutant {label}', f'NOT APPLIED, {code.count(a)} places'
                continue
            with open(SOURCE, 'w') as fh:
                fh.write(code.replace(a, b))
            got = subprocess.run(
                [sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider', 'tests/test_octodns_source_tinydns.py'],
                capture_output=True,
                text=True,
            )
            failed = re.findall(r'^FAILED \S+::(\S+)', got.stdout, re.M)
            yield f'mutant {label}', f'{len(failed)} failed: {", ".join(failed)}; {got.stdout.strip().splitlines()[-1].split(" in ")[0]}'
    finally:
        with open(SOURCE, 'w') as fh:
            fh.write(code)


with ThreadPoolExecutor(4) as pool:
    for label, result in pool.map(run, CASES):
        print(f'{label}\t{result}')
    for label, result in pool.map(sync, SYNC):
        print(f'{label}\t{result}')
for label, result in mutants():
    print(f'{label}\t{result}', flush=True)
