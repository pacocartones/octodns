"""Each mutant of the send head against the new test alone, three times. The base has no fix to break."""
import subprocess
FILE, TEST = 'octodns/record/loc.py', ['tests/test_octodns_record_loc.py', '-k', 'optional_fields']
MUTANTS = {'one space only': ('value.split()', "value.split(' ')"), 'no minutes or seconds': ("words.insert(i, '0')", 'pass'), 'no defaults': ("words += ['1', '10000', '10'][len(words) - 9 :]", 'pass'), 'directions not checked': ("if directions not in ('NE', 'NW', 'SE', 'SW'):", 'if not directions:'), 'm removed before the split': ("[w.replace('m', '') for w in value.split()]", "value.replace('m', '').split()"), 'no IndexError': ('except (IndexError, ValueError):', 'except ValueError:'), 'wrong size': ("['1', '10000', '10']", "['2', '10000', '10']"), 'only the latitude direction': ('unquote(words[3]) + unquote(words[7])', "unquote(words[3]) + 'W'")}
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
