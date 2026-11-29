"""Checks that catch the mistakes one shared namespace makes easy. Run: python tools/lint.py

Every script in js/ shares one global scope, and every action name one dispatcher, so:
  1. a top-level function, const, let or class defined in two files — the later one silently wins;
  2. an action name defined in two *_ACTS tables — one of the two buttons does the wrong thing;
  3. an *_ACTS table missing from ACT_GET in app.js — its buttons do nothing;
  4. a script in js/ that index.html does not load, or a tag for a file that is not there;
  5. the version in package.json differing from js/brand.js.
Exit code 1 when any is found, so it can run before a commit.
"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

root = Path(__file__).resolve().parent.parent
problems = []
js = sorted((root / 'js').glob('*.js')) + sorted((root / 'js' / 'data').glob('*.js'))

# 1. top-level names
defs = defaultdict(list)
for f in js:
    text = f.read_text(encoding='utf-8')
    # a module written as `const E = (() => { … return {…}; })();` keeps its inner names private
    text = re.sub(r'^(const \w+ = \(\(\) => \{)\n.*?^(return \{)', r'\1\n\2', text, flags=re.M | re.S)
    for m in re.finditer(r'^(?:async\s+)?(?:function\s*\*?\s*(\w+)|(?:const|let|var|class)\s+(\w+))', text, re.M):
        defs[m.group(1) or m.group(2)].append(f.relative_to(root).as_posix())
for name, files in sorted(defs.items()):
    if len(set(files)) > 1:
        problems.append(f'"{name}" is defined at the top of {len(set(files))} files: {", ".join(sorted(set(files)))}')

# 2 and 3. actions
app = (root / 'js' / 'app.js').read_text(encoding='utf-8')
listed = set(re.findall(r'(\w+_ACTS):\(\)', app))
acts = defaultdict(list)
for f in js:
    t = f.read_text(encoding='utf-8')
    for m in re.finditer(r'^const (\w+_ACTS) = \{', t, re.M):
        table = m.group(1)
        if table not in listed:
            problems.append(f'{table} ({f.name}) is not in ACT_GET in app.js — its buttons do nothing')
        depth, i, body = 0, m.end() - 1, []
        while i < len(t):
            c = t[i]
            depth += c == '{'
            depth -= c == '}'
            body.append(c)
            i += 1
            if depth == 0:
                break
        # the table's own keys: names at the start of a line, two spaces in, followed by a colon
        for k in re.findall(r'^\s{2}(\w+)\s*:', ''.join(body), re.M):
            acts[k].append(table)
for k, tables in sorted(acts.items()):
    if len(set(tables)) > 1:
        problems.append(f'action "{k}" is defined in {", ".join(sorted(set(tables)))} — only one of them runs')

# 4. scripts (a data pack named in a script is loaded when its area opens: that counts)
html = (root / 'index.html').read_text(encoding='utf-8')
alltext = html + ''.join(f.read_text(encoding='utf-8') for f in js)
tags = set(re.findall(r'<script src="(js/[^"?]+\.js)', html))
for f in js:
    p = f.relative_to(root).as_posix()
    lazy = p.startswith('js/data/') and (re.search(re.escape(f.stem) + r"(?:\.js|['\"`])", alltext) or f.stem.endswith('-pack'))
    if p not in tags and not lazy and not p.startswith('js/data/blackbook-pack'):
        problems.append(f'{p} is not loaded by index.html')
for p in sorted(tags):
    if not (root / p).is_file():
        problems.append(f'index.html loads {p}, which does not exist')

# 5. versions
brand = re.search(r"version:'v([\d.]+)'", (root / 'js' / 'brand.js').read_text(encoding='utf-8'))
pkg = json.loads((root / 'package.json').read_text(encoding='utf-8')).get('version', '')
if brand and pkg not in (brand.group(1), brand.group(1) + '.0'):
    problems.append(f'package.json says {pkg}, js/brand.js says v{brand.group(1)} — run tools/stamp.py')

for p in problems:
    print('•', p)
print(f'{len(problems)} problem{"s" if len(problems) != 1 else ""}' if problems else 'No problems found.')
sys.exit(1 if problems else 0)
