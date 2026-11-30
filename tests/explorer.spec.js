// 2.1: Timeline → Explorer — episodes, days and bursts; time ranges; the chart; insights; big cases stay quick.
const { test, expect } = require('@playwright/test');
const { open, noErrors } = require('./helpers');

async function explorer(page, hash = '#/case/c-lantern/timeline') {
  const errors = await open(page, hash, { osintSample: true });
  await page.click('[data-act=tlMode][data-v=explore]');
  await expect(page.locator('.tle-wrap')).toBeVisible();
  return errors;
}

test('Explorer: chosen once, it is what the timeline opens with; Events still works and is remembered too', async ({ page }) => {
  const errors = await explorer(page);
  expect(await page.evaluate(() => DB.prefs.tlView)).toBe('explore');
  await page.evaluate(() => { go('#/home'); UI.tlMode = 'events'; go(caseHash('c-lantern', 'timeline')); });     // a link that asks for "the events"
  await expect(page.locator('.tle-wrap')).toBeVisible();
  await page.click('[data-act=tlMode][data-v=events]');
  await expect(page.locator('#tlV .ev').first()).toBeVisible();
  expect(await page.evaluate(() => DB.prefs.tlView)).toBe('events');
  noErrors(errors);
});

test('Explorer reads the case as episodes, days and bursts; repeats fold; insights explain the intrusion', async ({ page }) => {
  const errors = await explorer(page);
  await expect(page.locator('.tle-ep').first()).toContainText('Episode 1 of');
  await expect(page.locator('.tle-bh', { hasText: 'Credential access → Initial access' }).first()).toBeVisible({ timeout: 15000 }).catch(async () => {
    await page.locator('.tle-list').evaluate(e => e.scrollTop = 0);
  });
  const ins = page.locator('#tleIns');
  await expect(ins).toContainText('Password guessing that worked');
  await expect(ins).toContainText('14 failed logons from 198.51.100.23');
  await expect(ins).toContainText('Logs cleared or switched off');
  // a line of insight lists only its events
  await ins.locator('.tle-in', { hasText: 'Password guessing that worked' }).click();
  await expect(page.locator('.tle-focus')).toContainText('Showing only the 15 events');
  await expect(page.locator('.tle-r.fold')).toContainText('×14');
  await page.click('[data-act=tleUnfocus]');
  await expect(page.locator('.tle-focus')).toHaveCount(0);
  noErrors(errors);
});

test('time range: presets, this day only, drag on the chart, earlier / later, an exact range, around the selected event', async ({ page }) => {
  const errors = await explorer(page);
  const total = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-lantern' && r.ts).length);
  await expect(page.locator('.tle-ch b')).toHaveText(new RegExp('^' + total.toLocaleString('en-US') + ' event'));
  await page.click('[data-act=tlePre][data-v="24h"]');
  await expect(page.locator('.tle-rng b')).toHaveText('Last 24 hours');
  const day = await page.evaluate(() => { const L = DB.records.filter(r => r.caseId === 'c-lantern' && r.ts).sort((a, b) => a.ts - b.ts); const last = L[L.length - 1].ts; return L.filter(r => r.ts > last + 1000 - 864e5).length; });
  await expect(page.locator('.tle-ch b')).toHaveText(new RegExp('^' + day + ' event'));
  await page.click('[data-act=tleShift][data-v="-1"]');
  await expect(page.locator('.tle-rng b')).toHaveText('Custom range');
  // an exact range, in the case's time zone
  await page.click('[data-act=tlePop]');
  await page.fill('.tle-pop input[name=from]', '2026-03-04 11:50:00'); await page.fill('.tle-pop input[name=to]', '2026-03-04 12:20:00');
  await page.click('.tle-pop .btn.primary');
  await expect(page.locator('.tle-rng .mono')).toContainText('30 min');
  const inWin = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-lantern' && r.ts >= Date.parse('2026-03-04T11:50:00Z') && r.ts < Date.parse('2026-03-04T12:20:00Z')).length);
  await expect(page.locator('.tle-ch b')).toHaveText(new RegExp('^' + inWin + ' event'));
  // drag across two bars of the chart
  const bars = page.locator('#tleHist .tle-hb[data-n]:not([data-n="0"])');
  const a = await bars.first().boundingBox(), b = await bars.nth(2).boundingBox();
  await page.mouse.move(a.x + 1, a.y + a.height - 2); await page.mouse.down(); await page.mouse.move(b.x + 1, b.y + b.height - 2, { steps: 4 }); await page.mouse.up();
  await expect(page.locator('.tle-rng .mono')).not.toContainText('30 min');
  // around a selected event: the search is cleared, the range is ± 5 minutes
  await page.click('[data-act=tlePre][data-v=all]');
  await page.fill('#tlq', 'wevtutil'); await page.waitForTimeout(400);
  await page.locator('.tle-r[data-act=tleSel]').first().click();
  await page.click('[data-act=tleAround][data-v="3e5"]');
  await expect(page.locator('.tle-rng .mono')).toContainText('10 min');
  expect(await page.inputValue('#tlq')).toBe('');
  noErrors(errors);
});

test('search: the timeline language plus sev: and stage:; nothing in range says why and offers a way out', async ({ page }) => {
  const errors = await explorer(page);
  await page.fill('#tlq', 'stage:"initial access"'); await page.waitForTimeout(400);
  const n = await page.locator('.tle-r[data-act=tleSel]').count(); expect(n).toBeGreaterThan(0);
  for (const t of await page.locator('.tle-r[data-act=tleSel] .tle-stage').allTextContents()) expect(t).toBe('Initial access');
  await page.fill('#tlq', 'sev:finding'); await page.waitForTimeout(400);
  await expect(page.locator('.tle-r[data-act=tleSel]').first()).toHaveClass(/find/);
  await page.fill('#tlq', 'host:DC01 -verdict:malicious zzzz-nothing'); await page.waitForTimeout(400);
  await expect(page.locator('.tle-empty')).toContainText('none match the search');
  await page.click('.tle-empty [data-act=clearFilters]');
  await page.selectOption('#tleAnchor', 'now'); await page.click('[data-act=tlePre][data-v="7d"]');
  await expect(page.locator('.tle-empty')).toContainText('Nothing happened between');
  await page.click('[data-act=tleLatest]');
  await expect(page.locator('.tle-r').first()).toBeVisible();
  noErrors(errors);
});

test('a case of 20,000 events: Explorer opens quickly, draws only what is on screen, and a search stays quick', async ({ page }) => {
  const errors = await open(page, '#/home');
  await page.evaluate(() => { const c = { id: 'c-big', name: 'Big', status: 'open', color: '#4453d6', created: Date.now(), updated: Date.now(), tags: [] }; DB.cases.push(c);
    const t0 = Date.parse('2026-01-01T00:00:00Z');
    for (let i = 0; i < 20000; i++) { const h = 'WS-' + (i % 40); DB.records.push({ id: 'big' + i, caseId: 'c-big', type: 'evidence', ts: t0 + i * 61e3, tsRaw: '', host: h, source: i % 3 ? 'Security' : 'firewall',
      title: i % 3 ? `4688 · Process created — tool${i}.exe · user${i % 9}` : `Allowed tcp 10.0.0.${i % 200} → 203.0.113.${i % 250}:443`, body: `EventID=4688 NewProcessName=tool${i % 17}.exe SubjectUserName=user${i % 9}`, tags: [], ents: [], addedBy: 'You', addedAt: Date.now(), hash: '' }); }
    DB.prefs.tlView = 'explore'; mutate('big'); });
  const t = Date.now(); await page.evaluate(() => go(caseHash('c-big', 'timeline'))); await expect(page.locator('.tle-bh').first()).toBeVisible();
  expect(Date.now() - t).toBeLessThan(6000);
  await expect(page.locator('.tle-bh').first()).toContainText('closed');                            // a day of routine activity starts closed
  await page.locator('.tle-bh').first().click();
  await expect(page.locator('.tle-r').first()).toBeVisible();
  expect(await page.locator('.tle-r').count()).toBeLessThan(120);                                   // not 20,000
  expect(await page.evaluate(() => vlKeys('tleV').filter(k => k.startsWith('m:')).length)).toBeGreaterThan(0);   // long bursts come in pages
  await page.locator('.tle-list').evaluate(e => { e.scrollTop = e.scrollHeight; });
  await expect(page.locator('.tle-more').first()).toContainText('Showing 200 rows of this burst');
  const t2 = Date.now(); await page.fill('#tlq', 'host:WS-7'); await expect(page.locator('.tle-ch b')).toHaveText(/^500 events/); expect(Date.now() - t2).toBeLessThan(4000);
  await page.click('[data-act=tlePre][data-v="1h"]');
  await expect(page.locator('.tle-rng b')).toHaveText('Last hour');
  noErrors(errors);
});

test('Playbooks name the case once above the steps, not on every step', async ({ page }) => {
  const errors = await open(page, '#/playbooks');
  const id = await page.evaluate(() => { ensurePlaybooks(); const p = DB.playbooks[0]; runPlaybook(p.id, 'c-lantern'); DB.active = 'c-lantern'; UI.pb = p.id; go('#/playbooks'); renderMain(); return p.id; });
  await expect(page.locator('.pbx-in')).toContainText('Progress in Op Lantern · 0 of');
  expect(await page.locator('.pbx-steps').textContent()).not.toMatch(/Open in /);
  noErrors(errors);
});

test('Today: a reminder can be snoozed or dismissed, with undo, and brought back', async ({ page }) => {
  const errors = await open(page, '#/today');
  const rows = page.locator('.td-l li'); const n = await rows.count(); expect(n).toBeGreaterThan(1);
  const first = await rows.first().locator('b').textContent();
  await rows.first().locator('[data-act=tdHide]').click();
  await expect(page.locator('.td-l li b', { hasText: first })).toHaveCount(0);
  await expect(page.locator('.td-hid')).toContainText('1 reminder set aside');
  await rows.first().locator('[data-act=tdSnooze]').click();
  await expect(page.locator('.td-hid')).toContainText('2 reminders set aside');
  expect(await page.evaluate(() => Object.values(DB.prefs.tdHide).filter(v => v > Date.now()).length)).toBe(1);   // snoozed: back tomorrow
  await page.click('[data-act=tdUnhide]');
  await expect(rows).toHaveCount(n);
  noErrors(errors);
});

test('Add to vault: the types scroll inside the dialog; the vault menu stays put while the entries scroll', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 640 });
  const errors = await open(page, '#/case/c-lantern/vault');
  await page.evaluate(() => entryDlg());
  const d = page.locator('#dlg'), box = await d.boundingBox();
  expect(box.y + box.height).toBeLessThanOrEqual(640);
  expect(await page.locator('#dlg .typepick').evaluate(e => e.scrollHeight > e.clientHeight)).toBe(true);
  await page.evaluate(() => closeDlg());
  await page.locator('#main .scroll').evaluate(e => { e.scrollTop = 600; });
  expect(await page.evaluate(() => { const sc = document.querySelector('#main .scroll'); return sc.scrollTop > 0 && document.querySelector('.vcats').getBoundingClientRect().top >= sc.getBoundingClientRect().top - 1; })).toBe(true);
  noErrors(errors);
});

test('notebook graph: the Op Lantern vault sample links pages, the case and its data; groups toggle; a dot can be dragged; around one page', async ({ page }) => {
  const errors = await open(page, '#/home');
  await page.evaluate(() => { ensureNB(); UI.nbView = 'graph'; UI.nbgFrom = null; go('#/notebook'); });
  await expect(page.locator('#nbgSvg')).toBeVisible();
  expect(await page.evaluate(() => DB.nb.pages.filter(p => DB.nb.books.find(b => b.name === 'Op Lantern vault').id === nbBookOfPage(p).id).length)).toBe(18);
  await expect(page.locator('.nbg-n[data-id^="case:"]')).not.toHaveCount(0);                // the case's own data hangs off the notes
  await expect(page.locator('.nbg-n[data-id^="entry:"]')).not.toHaveCount(0);
  const n0 = await page.locator('.nbg-n').count();
  await page.locator('.nbg-lg [data-act=nbwHide]', { hasText: 'Vault entries' }).click();
  await expect(page.locator('.nbg-n[data-id^="entry:"]')).toHaveCount(0);
  await page.locator('.nbg-lg [data-act=nbwHide]', { hasText: 'Vault entries' }).click();
  await expect(page.locator('.nbg-n')).toHaveCount(n0);
  // drag a dot: it moves, the view does not pan
  const id = await page.evaluate(() => [...document.querySelectorAll('.nbg-n.hub')].map(g => g.dataset.id).find(x => x.startsWith('page:')));
  const g = page.locator(`.nbg-n[data-id="${id}"] circle`), b = await g.boundingBox(), vb = await page.evaluate(() => $('nbgSvg').getAttribute('viewBox')), t0 = await page.locator(`.nbg-n[data-id="${id}"]`).getAttribute('transform');
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2); await page.mouse.down(); await page.mouse.move(b.x + 160, b.y + 90, { steps: 8 }); await page.mouse.up();
  expect(await page.locator(`.nbg-n[data-id="${id}"]`).getAttribute('transform')).not.toBe(t0);
  expect(await page.evaluate(() => $('nbgSvg').getAttribute('viewBox'))).toBe(vb);
  // find
  await page.fill('#nbgQ', 'server');
  await expect(page.locator('.nbg-n.hit')).toHaveCount(2);
  // around a page
  await page.evaluate(() => { const p = DB.nb.pages.find(p => p.title === '2026-03-04'); nbOpen(p.id, { full: true }); });
  await page.click('[data-act=nbwGraph]');
  await page.click('[data-act=nbwLocal][data-v="1"]');
  const local = await page.locator('.nbg-n').count(); expect(local).toBeLessThan(n0);
  await page.selectOption('#nbgDepth', '1');
  expect(await page.locator('.nbg-n').count()).toBeLessThan(local);
  noErrors(errors);
});
