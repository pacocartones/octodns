"""Each mutant of the send head against the new test alone, three times. The base has no fix to break."""
import subprocess
FILE, TEST = 'octodns/record/uri.py', ['tests/test_octodns_record_uri.py', '-k', 'test_uri_target_case']
MUTANTS = {'scheme not lowered': ('m[1].lower()', 'm[1]'), 'host not normalised': ('idna_encode(m[3] or "")', '(m[3] or "")'), 'userinfo taken as host': ('(?:[^/?#]*@)?', ''), 'labels not encoded': ('p if p.isascii() else idna_encode(p) for p', 'p for p'), 'scheme may hold a slash': ('([^:/?#]+:)', '([^:]+:)'), 'userinfo may hold a slash': ('(?:[^/?#]*@)?', '(?:.*@)?'), 'host may hold a hash': ("([^/?#]*))?'", "([^/?]*))?'"), 'host may hold a question mark': ("([^/?#]*))?'", "([^/#]*))?'")}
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
