'''Real syncs (Manager.sync) between YAML files and zone files read and written by octodns-bind.'''
import logging
import os
import tempfile

import octodns
from octodns.manager import Manager
from octodns.record import Record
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


def from_yaml(target):
    'YAML to a zone file, then what the file has and what a second sync changes'
    d = setup('config', 'zone')
    write(f'{d}/config/unit.tests.yaml', NS + f'_u._tcp:\n  type: URI\n  value: {{priority: 1, weight: 2, target: "{target}"}}\n')
    sync(d)
    first = lines(d, 'URI')
    return f'{first} ; second sync: {sync(d)} changes'


def from_zone(target):
    'zone file to YAML'
    d = setup('zone', 'dump')
    write(f'{d}/zone/unit.tests.', HEAD + f'_u._tcp 3600 IN URI 1 2 "{target}"\n')
    sync(d)
    with open(f'{d}/dump/unit.tests.yaml', encoding='utf-8') as fh:
        return [l.strip() for l in fh if 'target:' in l]


def edit(live, wanted):
    'the zone file has one target and the YAML another'
    d = setup('config', 'zone')
    write(f'{d}/zone/unit.tests.', HEAD + f'_u._tcp 3600 IN URI 1 2 "{live}"\n')
    write(f'{d}/config/unit.tests.yaml', NS + f'_u._tcp:\n  type: URI\n  value: {{priority: 1, weight: 2, target: "{wanted}"}}\n')
    n = sync(d)
    return f'{n} changes ; {lines(d, "URI")}'


for t in (
    'https://www.unit.tests/some/path',
    'tel:123-123-1234',
    'ftp://ftp1.example.com/public',
    'krb5srv:m:udp:kdc1.example.com',
    'https://www.zajęzyk.pl/some/path',
    'https://www.unit.tests/Some/Path?Token=AbC#Top',
    'https://WWW.Unit.Tests/Path',
    'HTTPS://www.unit.tests/',
    'mailto:Some.One@unit.tests',
    'https://www.Zajęzyk.PL/Some/Path',
    'https://zajęzyk.pl/some/path',
    'https://www.unit.tests/ścieżka',
    'https://www.unit.tests/a.Ś',
    '',
    'https://WWW.Unit.Tests:8080/Path',
    'https://WWW.Unit.Tests?Q=A',
    'ftp://Some.One@FTP.Unit.Tests/Dir',
    'https://[2001:DB8::1]/Path',
    'MAILTO:Some.One@unit.tests',
    'KRB5SRV:M:udp:KDC1.Example.com',
    'krb5srv:m:udp:kdc1.zajęzyk.pl',
    'file:///Some/Path',
    '/Some/Path',
    'WWW.Unit.Tests/Some/Path',
    'https://WWW.Unit.Tests/Some/@User:X',
    'https://WWW.Unit.Tests#Top',
    'https://Zajęzyk.pl',
    'ftp://Some.One@Zajęzyk.pl/Dir',
    'https://рф:8080/a',
    'krb5srv:m:udp:KDC1.Example.com',
    'https://www.unit.tests/Some/../Path/%2F?u=http://A.B/C',
):
    case(f'yaml to zone file: {t!r}', from_yaml, t)
for t in ('https://www.unit.tests/some/path', 'https://www.unit.tests/Some/Path?Token=AbC'):
    case(f'zone file to yaml: {t!r}', from_zone, t)
A, B = 'https://www.unit.tests/Some/Path', 'https://www.unit.tests/some/path'
case('live right, yaml right', edit, A, A)
case('live lower case, yaml mixed case', edit, B, A)
case('live mixed case, yaml lower case', edit, A, B)
case('live and yaml differ in the case of the host', edit, 'https://www.unit.tests/', 'https://WWW.unit.tests/')
case('live host lower case, yaml mixed case, right path', edit, 'https://www.unit.tests/Some', 'HTTPS://WWW.Unit.Tests/Some')
case('live host mixed case, yaml lower case', edit, 'https://WWW.Unit.Tests/Some', 'https://www.unit.tests/Some')


def ttl(live, wanted):
    'only the ttl differs besides the case'
    d = setup('config', 'zone')
    write(f'{d}/zone/unit.tests.', HEAD + f'_u._tcp 60 IN URI 1 2 "{live}"\n')
    write(f'{d}/config/unit.tests.yaml', NS + f'_u._tcp:\n  ttl: 3600\n  type: URI\n  value: {{priority: 1, weight: 2, target: "{wanted}"}}\n')
    n = sync(d)
    return f'{n} changes ; {lines(d, "URI")}'


case('live mixed case, yaml lower case, another ttl', ttl, A, B)
case('live mixed case, yaml mixed case, another ttl', ttl, A, A)


def template(target):
    zone = Zone('unit.tests.', [])
    value = {'priority': 1, 'weight': 2, 'target': target}
    record = Record.new(zone, '_u._tcp', {'type': 'URI', 'ttl': 60, 'value': value})
    return record.values[0].template({'zone_name': 'unit.tests.'}).target


case('template', template, 'https://www.{zone_name}/Some/{zone_name}')
case('template, placeholder in mixed case in the path', template, 'https://www.unit.tests/{Zone_Name}')
case('template, placeholder in mixed case in the host', template, 'https://{Zone_Name}/a')
