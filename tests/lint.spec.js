// tools/lint.py: one global namespace and one action dispatcher make some mistakes silent; the script finds them.
const { test, expect } = require('@playwright/test');
const { execFileSync } = require('child_process');
const path = require('path');
test('no name defined twice, no action shadowed or unregistered, every script loaded, versions in step', () => {
  const root = path.join(__dirname, '..'), run = py => execFileSync(py, ['tools/lint.py'], { cwd: root, encoding: 'utf8' });
  let out; try { out = run('python3'); } catch (e) { out = e.code === 'ENOENT' ? (() => { try { return run('python'); } catch (x) { return x.stdout || String(x); } })() : (e.stdout || String(e)); }
  expect(out.trim()).toBe('No problems found.');
});
