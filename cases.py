'''One line per case: the real octodns-report against DNS servers on loopback.'''

import socketserver
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from os import environ
from os.path import join
from tempfile import TemporaryDirectory

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

# resolvers are always asked on port 53
subprocess.run(
    ['sudo', 'sysctl', '-qw', 'net.ipv4.ip_unprivileged_port_start=53'],
    check=True,
)

U = 'unit.tests.'
IDN = 'xn--dj-kia8a'

# a source with a type of its own, as octodns-route53 and others register
PLUGIN = '''
from octodns.provider.yaml import YamlProvider
from octodns.record import Record
from octodns.record.alias import AliasRecord, AliasValue
from octodns.record.base import ValueMixin


class OwnTypeRecord(ValueMixin, Record):
    _type = 'Own/ALIAS'
    _value_type = AliasValue


Record.register_type(OwnTypeRecord)


class OwnTypeProvider(YamlProvider):
    pass
'''


def serve(ip, data):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            wire, sock = self.request
            query = dns.message.from_wire(wire)
            question = query.question[0]
            name = question.name.to_text()
            kind = dns.rdatatype.to_text(question.rdtype)
            reply = dns.message.make_response(query)
            answer = data.get((name, kind))
            if answer == 'silent':
                return
            if isinstance(answer, str):
                reply.set_rcode(dns.rcode.from_text(answer))
            elif answer:
                reply.answer.append(
                    dns.rrset.from_text_list(
                        question.name, 60, 'IN', kind, answer
                    )
                )
            sock.sendto(reply.to_wire(), self.client_address)

    server = socketserver.ThreadingUDPServer((ip, 53), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def run(numbered):
    n, (label, zone, yaml, data, opt) = numbered
    fmt = opt.get('fmt', 'csv')
    ips = [f'127.0.{n + 1}.{i + 1}' for i in range(len(data))]
    servers = [serve(ip, d) for ip, d in zip(ips, data)]
    with TemporaryDirectory() as td:
        with open(join(td, 'plugin214.py'), 'w') as fh:
            fh.write(PLUGIN)
        with open(join(td, f'{zone}yaml'), 'w', encoding='utf-8') as fh:
            fh.write(f'---\n{yaml}')
        klass = opt.get('klass', 'octodns.provider.yaml.YamlProvider')
        with open(join(td, 'c.yaml'), 'w', encoding='utf-8') as fh:
            fh.write(f'''---
providers:
  config:
    class: {klass}
    directory: {td}
    enforce_order: false
zones:
  '{zone}':
    sources: [config]
    targets: [config]
''')
        cmd = [sys.executable, '-W', 'ignore', '-m', 'octodns.cmds.report']
        cmd += ['--config-file', join(td, 'c.yaml'), '--zone', zone]
        cmd += ['--source', 'config', '--output-format', fmt, '--lenient', *ips]
        env = {**environ, 'PYTHONPATH': f'.:{td}', 'PYTHONIOENCODING': 'utf-8'}
        p = subprocess.run(cmd, env=env, capture_output=True, encoding='utf-8')
    for server in servers:
        server.shutdown()
        server.server_close()
    out = ' / '.join(p.stdout.strip().splitlines()[0 if fmt == 'json' else 1 :])
    if p.returncode:
        out = f'exit {p.returncode}: {p.stderr.strip().splitlines()[-1]} {out}'
    for i, ip in enumerate(ips):
        out = out.replace(ip, f's{i + 1}')
    return f'{label} ({fmt})\t{out}'


ALIAS = "'':\n  type: ALIAS\n  value: www.unit.tests.\n"
WWW = 'www:\n  type: A\n  value: 1.2.3.4\n'
URLFWD = '''fwd:
  type: URLFWD
  value: {code: 302, masking: 2, path: /, query: 0, target: http://a.b/}
'''
a = {('www.unit.tests.', 'A'): ['1.2.3.4']}
b = {('www.unit.tests.', 'A'): ['5.6.7.8']}
ia = {(f'{IDN}.unit.tests.', 'A'): ['1.2.3.4']}
ib = {(f'{IDN}.unit.tests.', 'A'): ['5.6.7.8']}
DEJA = 'd\u00e9j\u00e0:\n  type: A\n  value: 1.2.3.4\n'
J = {'fmt': 'json'}

KINDS = [
    ('A', '1.2.3.4', '1.2.3.4'),
    ('AAAA', '2001:db8::1', '2001:db8::1'),
    ('CAA', '{flags: 0, tag: issue, value: ca.unit.tests}', '0 issue "ca.unit.tests"'),
    ('CNAME', 'www.unit.tests.', 'www.unit.tests.'),
    ('DNAME', 'www.unit.tests.', 'www.unit.tests.'),
    ('DS', '{algorithm: 8, digest: ' + 'ab' * 32 + ', digest_type: 2, key_tag: 1}', '1 8 2 ' + 'ab' * 32),
    ('HTTPS', '{svcpriority: 1, targetname: .}', '1 .'),
    ('LOC', '{altitude: 20, lat_degrees: 31, lat_direction: S, lat_minutes: 58, lat_seconds: 52.1, long_degrees: 115, long_direction: E, long_minutes: 49, long_seconds: 11.7, precision_horz: 10, precision_vert: 2, size: 10}', '31 58 52.1 S 115 49 11.7 E 20m 10m 10m 2m'),
    ('MX', '{exchange: mx.unit.tests., preference: 10}', '10 mx.unit.tests.'),
    ('NAPTR', '{flags: U, order: 1, preference: 1, regexp: "!^.*$!x!", replacement: ., service: S}', '1 1 "U" "S" "!^.*$!x!" .'),
    ('NS', 'ns1.unit.tests.', 'ns1.unit.tests.'),
    ('OPENPGPKEY', 'aGVsbG8=', 'aGVsbG8='),
    ('PTR', 'www.unit.tests.', 'www.unit.tests.'),
    ('SPF', 'v=spf1 -all', '"v=spf1 -all"'),
    ('SRV', '{port: 1, priority: 1, target: www.unit.tests., weight: 1}', '1 1 1 www.unit.tests.'),
    ('SSHFP', '{algorithm: 1, fingerprint: ' + 'ab' * 20 + ', fingerprint_type: 1}', '1 1 ' + 'ab' * 20),
    ('SVCB', '{svcpriority: 1, targetname: .}', '1 .'),
    ('TLSA', '{certificate_association_data: ' + 'ab' * 32 + ', certificate_usage: 3, matching_type: 1, selector: 1}', '3 1 1 ' + 'ab' * 32),
    ('TXT', 'hello', '"hello"'),
    ('URI', '{priority: 1, target: "http://a.b/", weight: 1}', '1 1 "http://a.b/"'),
]

CASES = [
    # RA1, what works today
    *[
        (f'RA1 type {k}', U, f'_x._tcp:\n  type: {k}\n  value: {v}\n', [{('_x._tcp.unit.tests.', k): [t]}], {})
        for k, v, t in KINDS
    ],
    ('RA1 no answer', U, WWW, [{}], {}),
    ('RA1 NXDOMAIN', U, WWW, [{('www.unit.tests.', 'A'): 'NXDOMAIN'}], {}),
    ('RA1 SERVFAIL', U, WWW, [{('www.unit.tests.', 'A'): 'SERVFAIL'}], {}),
    ('RA1 timeout', U, WWW, [{('www.unit.tests.', 'A'): 'silent'}], {}),
    ('RA1 two resolvers differ', U, WWW, [a, b], {}),
    # RA1, the fault
    ('RA1 ALIAS alone', U, ALIAS, [a], {}),
    ('RA1 ALIAS alone', U, ALIAS, [a], J),
    ('RA1 ALIAS next to A', U, ALIAS + WWW, [a], {}),
    ('RA1 ALIAS next to A', U, ALIAS + WWW, [a], J),
    ('RA1 ALIAS next to A, resolvers differ', U, ALIAS + WWW, [a, b], {}),
    ('RA1 ALIAS, resolver silent for A', U, ALIAS + WWW, [{('www.unit.tests.', 'A'): 'silent'}], {}),
    ('RA1 URLFWD next to A', U, URLFWD + WWW, [a], {}),
    ('RA1 own type of a provider next to A', U, "'':\n  type: Own/ALIAS\n  value: www.unit.tests.\n" + WWW, [a], {'klass': 'plugin214.OwnTypeProvider'}),
    ('RA1 twenty ALIAS and A', U, ''.join(f'a{i:02}:\n  type: ALIAS\n  value: www.unit.tests.\n' for i in range(20)) + WWW, [a], {}),
    ('RA1 empty zone', U, '{}\n', [a], {}),
    # RJ1
    ('RJ1 plain name', U, WWW, [a], J),
    ('RJ1 plain name, resolvers differ', U, WWW, [a, b], J),
    ('RJ1 wildcard and root', U, "'':\n  type: A\n  value: 1.2.3.4\n'*':\n  type: A\n  value: 1.2.3.4\n", [{('unit.tests.', 'A'): ['1.2.3.4'], ('*.unit.tests.', 'A'): ['1.2.3.4']}], J),
    ('RJ1 IDN name', U, DEJA, [ia], J),
    ('RJ1 IDN name', U, DEJA, [ia], {}),
    ('RJ1 IDN name written as xn--', U, DEJA.replace('d\u00e9j\u00e0', IDN), [ia], J),
    ('RJ1 IDN name in capitals', U, DEJA.replace('d\u00e9j\u00e0', 'D\u00c9J\u00c0'), [ia], J),
    ('RJ1 IDN name, resolvers agree', U, DEJA, [ia, ia], J),
    ('RJ1 IDN name, resolvers differ', U, DEJA, [ia, ib], J),
    ('RJ1 IDN name, no answer', U, DEJA, [{}], J),
    ('RJ1 IDN name next to a plain one', U, DEJA + WWW, [{**ia, **a}], J),
    ('RJ1 IDN name with two types', U, 'd\u00e9j\u00e0:\n- type: A\n  value: 1.2.3.4\n- type: TXT\n  value: hello\n', [{**ia, (f'{IDN}.unit.tests.', 'TXT'): ['"hello"']}], J),
    ('RJ1 wildcard below an IDN name', U, "'*.d\u00e9j\u00e0':\n  type: A\n  value: 1.2.3.4\n", [{(f'*.{IDN}.unit.tests.', 'A'): ['1.2.3.4']}], J),
    ('RJ1 IDN zone', 'd\u00e9j\u00e0.tests.', WWW, [{(f'www.{IDN}.tests.', 'A'): ['1.2.3.4']}], J),
    ('RJ1 twenty IDN names', U, ''.join(f'\u00e9{i:02}:\n  type: A\n  value: 1.2.3.4\n' for i in range(20)), [{}], J),
]

with ThreadPoolExecutor(4) as pool:
    sys.stdout.reconfigure(encoding='utf-8')
    for line in pool.map(run, enumerate(CASES)):
        print(line)
