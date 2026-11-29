// In short (1.96): the top of every Infrastructure area says what it found, in sentences marked strong or moderate,
// each leading to its detail; one click keeps them in the report as a finding, updated rather than duplicated.
const { test, expect } = require('@playwright/test');
const { open, noErrors } = require('./helpers');
const area = async (page, v) => { await page.evaluate(v => { DB.active = 'c-lantern'; UI.ivView = v; go(caseHash('c-lantern', 'infra')); renderMain(); }, v); await expect(page.locator('.bf')).toBeVisible(); return page.locator('.bf .bf-l'); };

test('every Infrastructure area opens with what it found, strongest first', async ({ page }) => {
  const errors = await open(page, '#/home', { legacy: false, osintSample: true });
  let L = await area(page, 'dom');
  await expect(L.locator('li').first()).toContainText('harbour-line-portal.test and hl-invoices.test share 3 things: registrant phone, registrant email and site verification — one owner is likely.');
  await expect(L).toContainText('4 names resolve to 203.0.113.80 (seen 2024-02-28 to 2024-03-10)');
  await expect(L.locator('li', { hasText: '198.51.100.23 is also in' })).toContainText(/also in \d+ other records of this case/);
  L = await area(page, 'money');
  await expect(L.locator('li').first()).toContainText('(in this case): 6 different payers into one owner — collection point');
  await expect(L.locator('li').first().locator('.bf-str')).toHaveText('strong');
  await expect(L).toContainText('peel chain: 3 hops');
  L = await area(page, 'acc');
  await expect(L).toContainText('harbour_deals, harbourline_support, hlportal@mastodon.social, cloud-sync-tools were made within 5 days of each other.');
  await expect(L).toContainText('harbour_deals was called hl_giveaways before.');
  L = await area(page, 'hours');
  await expect(L.locator('li').first()).toContainText('@harbour_deals and u/north_wind_77 keep the same hours and the same weekend');
  await expect(L).toContainText('newsbot_24 posts at every hour of the day');
  L = await area(page, 'chats');
  await expect(L.locator('li').first()).toContainText('8 of the 9 posts of the channel Harbourline Refund Desk turn up in HL desk staff a minute later');
  noErrors(errors);
});

test('a finding leads to its detail: an owner, a person, a list of records', async ({ page }) => {
  const errors = await open(page, '#/home', { legacy: false, osintSample: true });
  let L = await area(page, 'money');
  await L.locator('li').first().getByRole('button', { name: 'show it' }).click();
  expect(await page.evaluate(() => !!UI.wlOwner)).toBe(true);
  L = await area(page, 'hours');
  await L.locator('li', { hasText: 'jake_nyc' }).getByRole('button', { name: 'see below' }).click();
  await expect(page.locator('.hr-p', { hasText: 'jake_nyc' })).toBeInViewport();
  L = await area(page, 'dom');
  await L.locator('li', { hasText: '198.51.100.23 is also in' }).getByRole('button', { name: 'list them' }).click();
  await expect(page.locator('.chip.accent', { hasText: 'records that hold it' })).toBeVisible();
  expect(await page.evaluate(() => derive().recs.filter(passes).every(r => r.ents.some(e => e.v === '198.51.100.23')))).toBe(true);
  noErrors(errors);
});

test('“Add to the report” keeps the sentences as one finding, and updates it instead of adding a second', async ({ page }) => {
  const errors = await open(page, '#/home', { legacy: false, osintSample: true });
  await area(page, 'hours');
  await page.locator('.bf').getByRole('button', { name: 'Add to the report' }).click();
  await expect(page.locator('.bf').getByRole('button', { name: 'Update in the report' })).toBeVisible();
  const r = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-lantern' && (r.tags || []).includes('brief:hours')).map(r => ({type:r.type, title:r.title, body:r.body})));
  expect(r.length).toBe(1); expect(r[0].type).toBe('finding'); expect(r[0].title).toBe('Active hours — in short');
  expect(r[0].body).toMatch(/^1\. @harbour_deals and u\/north_wind_77 keep the same hours and the same weekend — one person behind two names, or a team on one shift\. \[moderate · 85 % alike\]/);
  expect(r[0].body).not.toMatch(/<[a-z]/);
  await page.locator('.bf').getByRole('button', { name: 'Update in the report' }).click();
  expect(await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-lantern' && (r.tags || []).includes('brief:hours')).length)).toBe(1);
  await page.evaluate(() => go(caseHash('c-lantern', 'report')));
  await expect(page.locator('#main')).toContainText('Active hours — in short');
  noErrors(errors);
});

test('@phone In short fits a phone', async ({ page }) => {
  const errors = await open(page, '#/home', { legacy: false, osintSample: true });
  for (const v of ['dom', 'money', 'hours']) { await area(page, v);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0); }
  noErrors(errors);
});
