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

LIBS = {}
for key, packages in (
    ('old', ['dnspython==2.2.1']),
    ('r53', ['octodns-route53']),
    ('pdns', ['octodns-powerdns']),
):
    LIBS[key] = f'/tmp/r199-{key}'
    subprocess.run(
        [sys.executable, '-m', 'pip', 'install', '-q', '--no-deps', '--target', LIBS[key], *packages],
        check=True,
    )
subprocess.run([sys.executable, '-m', 'pip', 'install', '-q', '--target', '/tmp/r199-boto', 'boto3', 'requests'], check=True)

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
REAL = '''
import {module}
from octodns.provider.yaml import YamlProvider


class RealProvider(YamlProvider):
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
    ips = [f'127.1.{n + 1}.{i + 1}' for i in range(len(data))]
    servers = [serve(ip, d) for ip, d in zip(ips, data)]
    with TemporaryDirectory() as td:
        with open(join(td, 'plugin214.py'), 'w') as fh:
            fh.write(PLUGIN)
        for m in ('octodns_route53', 'octodns_powerdns'):
            with open(join(td, f'real_{m}.py'), 'w') as fh:
                fh.write(REAL.format(module=m))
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
        cmd += ['--source', 'config', '--output-format', fmt, *opt.get('args', []), *ips]
        env = {**environ, 'PYTHONPATH': ':'.join(['.', *opt.get('path', []), td]), 'PYTHONIOENCODING': 'utf-8'}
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

IA = {**a, **ia}
IB = {**a, **ib}
APEX = "'':\n- type: ALIAS\n  value: www.unit.tests.\n- type: MX\n  value: {exchange: mx.unit.tests., preference: 10}\n"
MX = {('unit.tests.', 'MX'): ['10 mx.unit.tests.']}
R53 = "'':\n  type: Route53Provider/ALIAS\n  value: {type: A, name: www}\n"
LUA = "lua:\n  type: PowerDnsProvider/LUA\n  value: {type: A, script: \"ifportup(443, {'1.2.3.4'})\"}\n"
BOTO = '/tmp/r199-boto'
CASES = []
for fmt in ('csv', 'json'):
    f = {'fmt': fmt}
    CASES += [
        ('only ALIAS and URLFWD', U, ALIAS + URLFWD, [a], f),
        ('ALIAS and MX at the root, A below, two resolvers', U, APEX + WWW, [{**a, **MX}, {**a, **MX}], f),
        ('ALIAS at an IDN name, IDN A and plain A', U, 'd\u00e9:\n  type: ALIAS\n  value: www.unit.tests.\n' + DEJA + WWW, [IA, IB], f),
        ('root, wildcard, plain and IDN', U, "'':\n  type: MX\n  value: {exchange: mx.unit.tests., preference: 10}\n'*':\n  type: A\n  value: 1.2.3.4\n" + DEJA + WWW, [{**IA, **MX}, IB], f),
        ('type nobody registered', U, WWW + 'x:\n  type: NOPE\n  value: 1.2.3.4\n', [a], f),
        ('real Route53Provider/ALIAS and A', U, R53 + WWW, [a], {**f, 'klass': 'real_octodns_route53.RealProvider', 'path': [LIBS['r53'], BOTO]}),
        ('real PowerDnsProvider/LUA and A', U, LUA + WWW, [a], {**f, 'klass': 'real_octodns_powerdns.RealProvider', 'path': [LIBS['pdns'], BOTO]}),
        ('dnspython 2.2.1, A', U, WWW, [a], {**f, 'path': [LIBS['old']]}),
        ('dnspython 2.2.1, ALIAS and A', U, ALIAS + WWW, [a], {**f, 'path': [LIBS['old']]}),
        ('dnspython 2.2.1, IDN and A', U, DEJA + WWW, [IA], {**f, 'path': [LIBS['old']]}),
        ('empty zone', U, '{}\n', [a], f),
    ]

with ThreadPoolExecutor(4) as pool:
    sys.stdout.reconfigure(encoding='utf-8')
    for line in pool.map(run, enumerate(CASES)):
        print(line)
