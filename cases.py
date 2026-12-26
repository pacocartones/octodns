'''Real syncs (Manager.sync) between YAML files and zone files read and written by octodns-bind.'''
import logging
import os
import tempfile

import octodns
from octodns.manager import Manager
from octodns.zone import Zone

logging.disable(logging.CRITICAL)
assert os.path.dirname(os.path.dirname(octodns.__file__)) == os.getcwd(), octodns.__file__
HEAD = '''$ORIGIN unit.tests.
@ 3600 IN SOA ns.unit.tests. host.unit.tests. 1 3600 600 604800 3600
@ 3600 IN NS ns.unit.tests.
'''
CONFIG = '''manager:
  plan_outputs: {{}}
providers:
  config: {{class: octodns.provider.yaml.YamlProvider, directory: {d}/config, escaped_semicolons: false, enforce_order: false}}
  zone: {{class: octodns_bind.ZoneFileProvider, directory: {d}/zone, file_extension: ., read_existing: true}}
  dump: {{class: octodns.provider.yaml.YamlProvider, directory: {d}/dump, escaped_semicolons: false}}
zones:
  unit.tests.: {{sources: [{s}], targets: [{t}]}}
'''


def setup(source, target):
    d = tempfile.mkdtemp()
    for x in ('config', 'zone', 'dump'):
        os.mkdir(f'{d}/{x}')
    with open(f'{d}/config.yaml', 'w') as fh:
        fh.write(CONFIG.format(d=d, s=source, t=target))
    return d


def write(path, text):
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write(text)


def sync(d):
    return Manager(f'{d}/config.yaml').sync(dry_run=False, force=True)


def error(e):
    return f'{type(e).__name__}: {e}'.replace('\n', ' ')


def case(name, func, *args):
    try:
        result = func(*args)
    except Exception as e:
        result = error(e)
    print(f'{name}\t{result}', flush=True)


def lines(d, _type):
    with open(f'{d}/zone/unit.tests.', encoding='utf-8') as fh:
        return ' | '.join(' '.join(l.split()) for l in fh if f' {_type} ' in f' {" ".join(l.split())} ')


NS = "'':\n  type: NS\n  value: ns.unit.tests.\n"

from octodns.record import Record
from octodns.record.rr import Rrset

FULL = '{lat_degrees: 42, lat_minutes: 21, lat_seconds: 54, lat_direction: N, long_degrees: 71, long_minutes: 6, long_seconds: 18, long_direction: W, altitude: -24, size: %s, precision_horz: %s, precision_vert: %s}'


def from_zone(rdata, extra=''):
    'zone file to YAML'
    d = setup('zone', 'dump')
    write(f'{d}/zone/unit.tests.', HEAD + f'loc 3600 IN LOC {rdata}\n{extra}')
    sync(d)
    with open(f'{d}/dump/unit.tests.yaml', encoding='utf-8') as fh:
        return ' '.join(l.strip() for l in fh if l.strip() not in ('---', 'value:', 'type: LOC', 'loc:', "'':", 'type: NS', 'value: ns.unit.tests.'))


def twice(size, horz, vert):
    'YAML to a zone file, twice'
    d = setup('config', 'zone')
    write(f'{d}/config/unit.tests.yaml', NS + f'loc:\n  type: LOC\n  value: {FULL % (size, horz, vert)}\n')
    first = sync(d)
    try:
        second = sync(d)
    except Exception as e:
        second = error(e)
    return f'{first} changes, {lines(d, "LOC")} ; second sync: {second}'


def direct(rdata, lenient=False):
    'Record.from_rrset, what a provider calls'
    zone = Zone('unit.tests.', [])
    return Record.from_rrset(zone, Rrset('loc.unit.tests.', 'LOC', 60, [rdata]), lenient=lenient).to_rrset().rdatas[0]


for r in (
    '42 21 54 N 71 06 18 W -24m 30m 20m 5m',
    '42 21 54.123 S 71 06 18.5 E 10.25m 1m 1000m 10m',
    '42 21 54 N 71 06 18 W -24m 1m 10000m 10m',
    '42 21 54 N 71 06 18 W -24m 30m',
    '42 21 54 N 71 06 18 W -24m',
    '42 N 71 W 0',
):
    case(f'zone file to yaml: {r}', from_zone, r)
case('zone file to yaml: LOC with defaults and an A', from_zone, '42 21 54 N 71 06 18 W -24m', 'www 3600 IN A 1.2.3.4\n')
case('yaml to zone file: 30 20 5', twice, 30, 20, 5)
case('yaml to zone file: 1 10000 10', twice, 1, 10000, 10)
for r in (
    '42 21 54 N 71 06 18 W -24m 30m 20m 5m',
    '42 21 54 "N" 71 06 18 "W" "-24m" "30m" "20m" "5m"',
    '42 21 54 N 71 06 18 W -24m 30m',
    '42 21 54 N 71 06 18 W -24m 30m 20m',
    '42 21 54 N 71 06 18 W -24m',
    '42 21 54 N 71 06 18 W -24',
    '42 N 71 W -24m',
    '42 21 N 71 W -24m',
    '42 N 71 06 W -24m 30m',
    '42 21 54 N 71 06 18 W',
    '42 21 54 N 71 06 18 W -24m 30m 20m 5m 1m',
    '42 21 54 n 71 06 18 w -24m',
    '91 21 54 N 71 06 18 W -24m',
    '42 E 71 N -24m',
    '42 21 54 N 71 06 18 W  -24m',
    'N 71 06 18 W -24m',
    '42',
    '',
):
    case(f'rdata: {r}', direct, r)
for r in ('42 21 54 n 71 06 18 w -24m', '42 21 54 N 71 06 18 W  -24m', '42 21 54 N 71 06 18 W -24m  30m', '42 21 54 n 71 06 18 w -24m 1m 1m 1m'):
    case(f'rdata, lenient: {r}', direct, r, True)

for r in (
    '42 21 54 71 06 18 W -24m 30m',
    '42 21 54 N 71 06 18 W 30m 20m 5m',
    '42  54 N 71 06 18 W -24m 1m 10000m 10m',
    '42 21 54 N 71 06 18 W  30m 20m 5m',
    '42 21 54 71 06 18 W -24m 30m 20m 10m',
    '42 21 54 N 71 06 18 -24m 30m',
    '42 E 71 N -24m',
    '42 21 54 N 71 06 18 W m 1m 10000m 10m',
    '42 21 54 N 71 06 18 W  1m 10000m 10m',
    '42 21 54 N 71 06 18 W -24m  20m 5m',
    '42 21 54 N 71 06 18 W -24 m',
):
    for lenient in (False, True):
        case(f'rdata, lenient={lenient}: {r}', direct, r, lenient)

"""Each mutant of the send head against the new test alone, three times. The base has no fix to break."""
import subprocess
FILE, TEST = 'octodns/record/loc.py', ['tests/test_octodns_record_loc.py', '-k', 'optional_fields']
MUTANTS = {'no NE': ("('NE', 'NW', 'SE', 'SW')", "('NW', 'SE', 'SW')"), 'no SW': ("('NE', 'NW', 'SE', 'SW')", "('NE', 'NW', 'SE')"), 'one space only': ('value.split()', "value.split(' ')"), 'no minutes or seconds': ("words.insert(i, '0')", 'pass'), 'no defaults': ("words += ['1', '10000', '10'][len(words) - 9 :]", 'pass'), 'directions not checked': ("if directions not in ('NE', 'NW', 'SE', 'SW'):", 'if not directions:'), 'm removed before the split': ("[w.replace('m', '') for w in value.split()]", "value.replace('m', '').split()"), 'no IndexError': ('except (IndexError, ValueError):', 'except ValueError:'), 'wrong size': ("['1', '10000', '10']", "['2', '10000', '10']"), 'only the latitude direction': ('unquote(words[3]) + unquote(words[7])', "unquote(words[3]) + 'W'")}
def run():
    p = subprocess.run(['python', '-m', 'pytest', '-q', '--disable-socket', *TEST], capture_output=True, text=True)
    return 'pass' if p.returncode == 0 else 'fail: ' + next((x.strip()[:200] for x in p.stdout.splitlines() if x.startswith('E  ')), f'exit {p.returncode}')
src = open(FILE, encoding='utf-8').read()
def show(name, results):
    print(f"{name}\t{len(results)}x " + ' | '.join(dict.fromkeys(results)), flush=True)
fixed = all(src.count(a) == 1 for a, _ in MUTANTS.values())
show('no mutant', [run()] if fixed else ['no fix here'])
for name, (a, b) in MUTANTS.items():
    if fixed:
        open(FILE, 'w', encoding='utf-8').write(src.replace(a, b))
    show(name, [run() for _ in range(3)] if fixed else ['no fix here'])
open(FILE, 'w', encoding='utf-8').write(src)
