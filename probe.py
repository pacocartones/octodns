"""End to end cases: octodns-sync/validate for auto-arpa, octodns-report against a local DNS server."""
import os, subprocess, sys, tempfile, socketserver, threading, textwrap
import dns.message, dns.rrset, dns.flags
ROOT = sys.argv[1]
env = {**os.environ, 'PYTHONPATH': ROOT}

def run(mod, *a):
    p = subprocess.run([sys.executable, '-W', 'ignore', '-m', f'octodns.cmds.{mod}', *a], env=env, cwd=ROOT, capture_output=True, text=True)
    return p

def w(path, s):
    with open(path, 'w') as fh: fh.write(textwrap.dedent(s))

def arpa(title, zone, opts='true', lenient=False):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(f'{d}/in'); os.mkdir(f'{d}/out')
        w(f'{d}/in/unit.tests.yaml', zone)
        w(f'{d}/c.yaml', f'''\
        manager:
          auto_arpa: {opts}
        providers:
          config: {{class: octodns.provider.yaml.YamlProvider, directory: {d}/in, escaped_semicolons: true}}
          out: {{class: octodns.provider.yaml.YamlProvider, directory: {d}/out, escaped_semicolons: true}}
        zones:
          unit.tests.: {{sources: [config], targets: [out]}}
          3.2.1.in-addr.arpa.: {{sources: [auto-arpa], targets: [out], lenient: {str(lenient).lower()}}}
        ''')
        p = run('sync', '--config-file', f'{d}/c.yaml', '--doit', '--force')
        print(f'AR1 | {title} | exit {p.returncode}')
        for f in ('unit.tests.yaml', '3.2.1.in-addr.arpa.yaml'):
            if os.path.exists(f'{d}/out/{f}'):
                print(f'   {f}:', ' / '.join(l.strip() for l in open(f'{d}/out/{f}') if l.strip() != '---'))
        if p.returncode: print('   ', ' / '.join(p.stderr.strip().splitlines()[-2:]))

A = lambda n, ip='1.2.3.4': f"'{n}': {{type: A, value: {ip}}}\n"
arpa('plain names', A('app') + A('www'))
arpa('root record', A(''))
arpa('wildcard at the root and a name', A('*') + A('www'))
arpa('inherit_ttl', "www: {ttl: 60, type: A, value: 1.2.3.4}\n", '{inherit_ttl: true}')
arpa('wildcard at the root, replacement', A('*') + A('www'), '{wildcard_replacement: any}')
arpa('wildcard below a name, replacement', A('*.sub') + A('www'), '{wildcard_replacement: any}')
arpa('wildcard below a name', A('*.sub') + A('www'))
arpa('wildcard below a name, alone', A('*.sub'))
arpa('wildcard below a name, lenient arpa zone', A('*.sub') + A('www'), lenient=True)
arpa('wildcard below a name, lenient, max_auto_arpa 1', A('*.sub') + A('www'), '{max_auto_arpa: 1}', True)
arpa('asterisk inside a name', A('a.*.b') + A('www'))
arpa('asterisk inside a name, lenient', A('a.*.b') + A('www'), lenient=True)

DATA = {}
class H(socketserver.BaseRequestHandler):
    def handle(self):
        data, s = self.request
        q = dns.message.from_wire(data); r = dns.message.make_response(q)
        n = q.question[0]; key = (n.name.to_text(), dns.rdatatype.to_text(n.rdtype))
        if key in DATA: r.answer.append(dns.rrset.from_text_list(n.name, 60, 'IN', key[1], DATA[key]))
        s.sendto(r.to_wire(), self.client_address)
srv = socketserver.ThreadingUDPServer(('127.0.0.1', 53), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()

def report(title, zone, data, fmt='csv'):
    DATA.clear(); DATA.update(data)
    with tempfile.TemporaryDirectory() as d:
        w(f'{d}/unit.tests.yaml', zone)
        w(f'{d}/c.yaml', f'''\
        providers:
          config: {{class: octodns.provider.yaml.YamlProvider, directory: {d}, escaped_semicolons: true}}
        zones:
          unit.tests.: {{sources: [config], targets: [config]}}
        ''')
        p = run('report', '--config-file', f'{d}/c.yaml', '--zone', 'unit.tests.', '--source', 'config', '--output-format', fmt, '--lenient', '127.0.0.1')
        print(f'RP1 | {title} | {fmt} | exit {p.returncode}')
        for l in p.stdout.strip().splitlines()[0 if fmt == 'json' else 1:]: print('   ', l)
        if p.returncode: print('   ', p.stderr.strip().splitlines()[-1])

report('A, two values', "www: {type: A, values: [1.2.3.4, 1.2.3.5]}\n", {('www.unit.tests.', 'A'): ['1.2.3.4', '1.2.3.5']})
report('MX', "'': {type: MX, value: {exchange: mx.unit.tests., preference: 10}}\n", {('unit.tests.', 'MX'): ['10 mx.unit.tests.']})
report('SPF in TXT', "'': {type: TXT, value: v=spf1 -all}\n", {('unit.tests.', 'TXT'): ['"v=spf1 -all"']})
report('CAA', "'': {type: CAA, value: {flags: 0, tag: issue, value: ca.unit.tests}}\n", {('unit.tests.', 'CAA'): ['0 issue "ca.unit.tests"']})
report('no answer', "www: {type: A, value: 1.2.3.4}\n", {})
dm = "_dmarc: {type: TXT, value: 'v=DMARC1\\; p=none\\; rua=mailto:a@unit.tests,mailto:b@unit.tests'}\n"
dd = {('_dmarc.unit.tests.', 'TXT'): ['"v=DMARC1; p=none; rua=mailto:a@unit.tests,mailto:b@unit.tests"']}
report('DMARC with two rua', dm, dd)
report('DMARC with two rua', dm, dd, 'json')
report('DMARC with two rua next to an A record', dm + "www: {type: A, value: 1.2.3.4}\n", {**dd, ('www.unit.tests.', 'A'): ['1.2.3.4']})
report('HTTPS alpn', "www: {type: HTTPS, value: {svcparams: {alpn: [h2, h3]}, svcpriority: 1, targetname: .}}\n", {('www.unit.tests.', 'HTTPS'): ['1 . alpn="h2,h3"']})
report('TXT with double quotes', "q: {type: TXT, value: 'say \"hi\"'}\n", {('q.unit.tests.', 'TXT'): ['"say \\"hi\\""']})
report('TXT with a backslash', "q: {type: TXT, value: 'a'}\n", {('q.unit.tests.', 'TXT'): ['"a\\\\b"']})
report('NAPTR with a comma in the regexp', "n: {type: NAPTR, value: {flags: U, order: 1, preference: 1, regexp: '!^.*$!x!', replacement: ., service: S}}\n", {('n.unit.tests.', 'NAPTR'): ['1 1 "U" "S" "!^.{1,3}$!x!" .']})

report('lead: IDN name', "d\u00e9j\u00e0: {type: A, value: 1.2.3.4}\n", {('xn--dj-kia8a.unit.tests.', 'A'): ['1.2.3.4']}, 'json')
report('lead: ALIAS next to an A record', "'': {type: ALIAS, value: www.unit.tests.}\nwww: {type: A, value: 1.2.3.4}\n", {('www.unit.tests.', 'A'): ['1.2.3.4']})
