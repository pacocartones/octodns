'''Break one line of the fix in the checkout: python mut.py <name>'''
import sys

P = 'octodns/provider/yaml.py'
M = {
    'record': ("filename = record.replace('/', '%2F')", 'filename = record'),
    'catchall': ("filename = decoded_name.replace('/', '%2F')", 'filename = decoded_name'),
    'folder': ('            makedirs(split(filename)[0], exist_ok=True)\n', ''),
    'dash': ("filename = record.replace('/', '%2F')", "filename = record.replace('/', '-')"),
}
s = open(P, encoding='utf8').read()
a, b = M[sys.argv[1]]
assert s.count(a) == 1, a
open(P, 'w', encoding='utf8', newline='\n').write(s.replace(a, b))
