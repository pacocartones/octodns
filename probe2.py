import csv, os, subprocess, sys, tempfile, socketserver, threading, textwrap
import dns.message, dns.rrset, dns.rdatatype
W = os.getcwd()
def run(side, mod, *a):
    return subprocess.run([sys.executable, '-W', 'ignore', '-m', f'octodns.cmds.{mod}', *a], env={**os.environ, 'PYTHONPATH': f'{W}/{side}'}, cwd=f'{W}/{side}', capture_output=True, text=True)
def w(p, s):
    with open(p, 'w') as fh: fh.write(textwrap.dedent(s))
A = lambda n, ip: f"'{n}': {{type: A, value: {ip}}}\n"
def later(title, zone, lenient_after=True, force=False):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(f'{d}/in'); os.mkdir(f'{d}/out')
        w(f'{d}/in/unit.tests.yaml', zone)
        def conf(l): w(f'{d}/c.yaml', f'''\
        manager: {{auto_arpa: true}}
        providers:
          config: {{class: octodns.provider.yaml.YamlProvider, directory: {d}/in}}
          out: {{class: octodns.provider.yaml.YamlProvider, directory: {d}/out}}
        zones:
          unit.tests.: {{sources: [config], targets: [out]}}
          3.2.1.in-addr.arpa.: {{sources: [auto-arpa], targets: [out], lenient: {str(l).lower()}}}
        ''')
        def show(t):
            p = f'{d}/out/3.2.1.in-addr.arpa.yaml'
            print('  ', t, '|', ' / '.join(l.strip() for l in open(p) if l.strip() != '---') if os.path.exists(p) else 'no file')
        conf(True); p = run('base', 'sync', '--config-file', f'{d}/c.yaml', '--doit', '--force'); print('AR1 |', title, '| base exit', p.returncode); show('published by base')
        conf(lenient_after); p = run('ar1', 'sync', '--config-file', f'{d}/c.yaml', '--doit', *(['--force'] if force else []))
        print('   fix exit', p.returncode, '|', (p.stderr.strip().splitlines() or [''])[-1] if p.returncode else ''); 
        for l in (p.stderr + p.stdout).splitlines():
            if any(x in l for x in ('Create <', 'Update', 'Delete <', '->', 'Summary')): print('     ', l.strip())
        show('after the fix')
later('*.sub and www share an address', A('*.sub', '1.2.3.4') + A('www', '1.2.3.4'))
later('*.sub has its own address', A('*.sub', '1.2.3.4') + A('www', '1.2.3.5'))
later('*.sub alone, arpa zone no longer lenient', A('*.sub', '1.2.3.4') + A('www', '1.2.3.5'), False)
many = ''.join(A(f'*.s{i:02}', f'1.2.3.{i}') for i in range(10, 16)) + ''.join(A(f'w{i:02}', f'1.2.3.{i}') for i in range(20, 26))
later('6 of 12 PTR records have only a wildcard', many)
later('the same with --force', many, force=True)

DATA = {}
class H(socketserver.BaseRequestHandler):
    def handle(self):
        data, s = self.request
        q = dns.message.from_wire(data); r = dns.message.make_response(q)
        n = q.question[0]; key = (n.name.to_text(), dns.rdatatype.to_text(n.rdtype))
        ans = DATA.get((*key, self.server.server_address[0]), DATA.get(key))
        if ans: r.answer.append(dns.rrset.from_text_list(n.name, 60, 'IN', key[1], ans))
        s.sendto(r.to_wire(), self.client_address)
for ip in ('127.0.0.1', '127.0.0.2'):
    threading.Thread(target=socketserver.ThreadingUDPServer((ip, 53), H).serve_forever, daemon=True).start()
def report(title, zone, data, servers=('127.0.0.1',), fmt='csv'):
    DATA.clear(); DATA.update(data); out = {}
    for side in ('base', 'esc', 'rp1'):
        with tempfile.TemporaryDirectory() as d:
            w(f'{d}/unit.tests.yaml', zone)
            w(f'{d}/c.yaml', f'''\
            providers:
              config: {{class: octodns.provider.yaml.YamlProvider, directory: {d}, escaped_semicolons: true}}
            zones:
              unit.tests.: {{sources: [config], targets: [config]}}
            ''')
            p = run(side, 'report', '--config-file', f'{d}/c.yaml', '--zone', 'unit.tests.', '--source', 'config', '--output-format', fmt, '--lenient', *servers)
        out[side] = p.stdout
        print(f'RP1 | {title} | {fmt} | {side} exit {p.returncode}', '' if not p.returncode else p.stderr.strip().splitlines()[-1])
        if fmt == 'csv':
            for l in p.stdout.strip().splitlines()[1:]:
                r = next(csv.reader([l])); print('    ', l); print(f'       csv.reader: {len(r)} columns of {4 + len(servers)}, answers {r[3:-1]}')
    print('   base and rp1 byte for byte:', 'same' if out['base'] == out['rp1'] else 'different')
T = lambda n, v='x': f"{n}: {{type: TXT, value: '{v}'}}\n"
W1 = "www: {type: A, value: 1.2.3.4}\n"
D = '"v=DMARC1; p=none; rua=mailto:a@unit.tests,mailto:b@unit.tests"'
everyday = "'':\n  - {type: CAA, value: {flags: 0, tag: issue, value: ca.unit.tests}}\n  - {type: MX, value: {exchange: mx.unit.tests., preference: 10}}\n  - {type: TXT, values: [v=spf1 -all, other]}\n" + T('b') + T('q') + W1
ed = {('unit.tests.', 'CAA'): ['0 issue "ca.unit.tests"'], ('unit.tests.', 'MX'): ['10 mx.unit.tests.'], ('unit.tests.', 'TXT'): ['"v=spf1 -all"', '"other"'], ('www.unit.tests.', 'A'): ['1.2.3.4', '1.2.3.5'], ('q.unit.tests.', 'TXT'): ['"say \\"hi\\""'], ('b.unit.tests.', 'TXT'): ['"a\\\\b"']}
report('everyday rows, no comma', everyday, ed)
report('everyday rows, two resolvers', everyday, ed, ('127.0.0.1', '127.0.0.2'))
report('no answer', W1, {})
report('DMARC next to an A record', T('_dmarc') + W1, {('_dmarc.unit.tests.', 'TXT'): [D], ('www.unit.tests.', 'A'): ['1.2.3.4']})
report('HTTPS alpn', "www: {type: HTTPS, value: {svcparams: {alpn: [h2, h3]}, svcpriority: 1, targetname: .}}\n", {('www.unit.tests.', 'HTTPS'): ['1 . alpn="h2,h3"']})
report('two TXT values with commas', T('t'), {('t.unit.tests.', 'TXT'): ['"a, b"', '"c, d"']})
report('comma and quotes', T('t'), {('t.unit.tests.', 'TXT'): ['"a, \\"b\\""']})
report('NAPTR', "n: {type: NAPTR, value: {flags: U, order: 1, preference: 1, regexp: '!^.*$!x!', replacement: ., service: S}}\n", {('n.unit.tests.', 'NAPTR'): ['1 1 "U" "S" "!^.{1,3}$!x!" .']})
report('comma at one resolver only', T('t'), {('t.unit.tests.', 'TXT'): ['"a"'], ('t.unit.tests.', 'TXT', '127.0.0.2'): ['"a, b"']}, ('127.0.0.1', '127.0.0.2'))
report('DMARC', T('_dmarc'), {('_dmarc.unit.tests.', 'TXT'): [D]}, fmt='json')
