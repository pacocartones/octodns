"""octodns-RP1: octodns-report with the real command against a DNS server in this process, one line per zone."""
import os, socketserver, subprocess, sys, tempfile, threading
import dns.message, dns.rdatatype, dns.rrset

DATA = {}


class H(socketserver.BaseRequestHandler):
    def handle(self):
        data, s = self.request
        q = dns.message.from_wire(data)
        r = dns.message.make_response(q)
        n = q.question[0]
        key = (n.name.to_text(), dns.rdatatype.to_text(n.rdtype))
        if key in DATA:
            r.answer.append(dns.rrset.from_text_list(n.name, 60, 'IN', key[1], DATA[key]))
        s.sendto(r.to_wire(), self.client_address)


threading.Thread(target=socketserver.ThreadingUDPServer(('127.0.0.1', 53), H).serve_forever, daemon=True).start()


def report(title, zone, data, fmt='csv'):
    DATA.clear()
    DATA.update(data)
    with tempfile.TemporaryDirectory() as d:
        open(f'{d}/unit.tests.yaml', 'w').write(zone)
        open(f'{d}/c.yaml', 'w').write(
            f'providers:\n  config: {{class: octodns.provider.yaml.YamlProvider, directory: {d}, escaped_semicolons: true}}\n'
            'zones:\n  unit.tests.: {sources: [config], targets: [config]}\n')
        p = subprocess.run([sys.executable, '-W', 'ignore', '-m', 'octodns.cmds.report', '--config-file', f'{d}/c.yaml', '--zone', 'unit.tests.',
                            '--source', 'config', '--output-format', fmt, '--lenient', '127.0.0.1'],
                           env={**os.environ, 'PYTHONPATH': os.getcwd()}, capture_output=True, text=True)
    out = p.stdout.split() if fmt == 'json' else p.stdout.strip().splitlines()[1:]
    print(f'{title}, {fmt}\texit {p.returncode}: ' + (p.stderr.strip().splitlines()[-1] if p.returncode else ' / '.join(out)))


dm = "_dmarc: {type: TXT, value: 'v=DMARC1\\; p=none\\; rua=mailto:a@unit.tests,mailto:b@unit.tests'}\n"
dd = {('_dmarc.unit.tests.', 'TXT'): ['"v=DMARC1; p=none; rua=mailto:a@unit.tests,mailto:b@unit.tests"']}
report('A, two values', 'www: {type: A, values: [1.2.3.4, 1.2.3.5]}\n', {('www.unit.tests.', 'A'): ['1.2.3.4', '1.2.3.5']})
report('MX', "'': {type: MX, value: {exchange: mx.unit.tests., preference: 10}}\n", {('unit.tests.', 'MX'): ['10 mx.unit.tests.']})
report('SPF in TXT', "'': {type: TXT, value: v=spf1 -all}\n", {('unit.tests.', 'TXT'): ['"v=spf1 -all"']})
report('CAA', "'': {type: CAA, value: {flags: 0, tag: issue, value: ca.unit.tests}}\n", {('unit.tests.', 'CAA'): ['0 issue "ca.unit.tests"']})
report('no answer', 'www: {type: A, value: 1.2.3.4}\n', {})
report('DMARC with two rua', dm, dd)
report('DMARC with two rua', dm, dd, 'json')
report('DMARC with two rua next to an A record', dm + 'www: {type: A, value: 1.2.3.4}\n', {**dd, ('www.unit.tests.', 'A'): ['1.2.3.4']})
report('HTTPS alpn', 'www: {type: HTTPS, value: {svcparams: {alpn: [h2, h3]}, svcpriority: 1, targetname: .}}\n', {('www.unit.tests.', 'HTTPS'): ['1 . alpn="h2,h3"']})
report('TXT with double quotes', "q: {type: TXT, value: 'say \"hi\"'}\n", {('q.unit.tests.', 'TXT'): ['"say \\"hi\\""']})
report('TXT with a backslash', "q: {type: TXT, value: 'a'}\n", {('q.unit.tests.', 'TXT'): ['"a\\\\b"']})
report('NAPTR with a comma in the regexp', "n: {type: NAPTR, value: {flags: U, order: 1, preference: 1, regexp: '!^.*$!x!', replacement: ., service: S}}\n",
       {('n.unit.tests.', 'NAPTR'): ['1 1 "U" "S" "!^.{1,3}$!x!" .']})
