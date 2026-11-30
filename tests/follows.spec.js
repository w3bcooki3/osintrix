// 2.0: follower lists from Instagram, TikTok and X data downloads (Accounts → Follower overlap), the capture bookmark
// (Settings → Capture from any page), and changed payment details in Changes over time.
// The follower fixtures are built by tests/fixtures/make_follows.py — every account in them is fictional.
const { test, expect } = require('@playwright/test');
const { open, noErrors } = require('./helpers');
const fs = require('fs'), path = require('path');
const FX = f => fs.readFileSync(path.join(__dirname, 'fixtures', 'follows', f), 'utf8');

async function addLists(page, files, owner, caseId = 'c-story') {
  await page.evaluate(async ([F, cid]) => { DB.active = cid; await attachFiles(F.map(([t, n]) => new File([t], n))); }, [files, caseId]);
  await expect(page.locator('#fwOwner')).toBeVisible();
  if (owner != null) await page.fill('#fwOwner', owner);
  await page.click('form[data-form=fwOwner] button[type=submit]');
  await expect(page.locator('#fwOwner')).toHaveCount(0);
}

test('follower lists of two Instagram accounts: who follows whom, the shared circle, and an account set up to watch both', async ({ page }) => {
  const errors = await open(page, '#/case/c-story/vault');
  await addLists(page, [[FX('ig-anna/followers_1.json'), 'followers_1.json'], [FX('ig-anna/following.json'), 'following.json']], '@Anna_Harbour');
  await addLists(page, [[FX('ig-ben/followers_1.json'), 'followers_1.json'], [FX('ig-ben/following.json'), 'following.json']], 'ben_harbour');
  const R = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-story' && r.follows).map(r => ({ title: r.title, body: r.body, f: r.follows })));
  expect(R.map(r => r.title)).toEqual(['Follower lists — anna_harbour (Instagram)', 'Follower lists — ben_harbour (Instagram)']);
  expect(R[0].body).toContain('Followers: 8\nFollowing: 6');
  expect(R[0].f.following.map(x => x[0])).toContain('travel_daily');                     // newer exports: the name is in "title"
  await page.evaluate(() => { UI.ivView = 'acc'; go(caseHash('c-story', 'infra')); });
  const sec = page.locator('#ftFollow');
  await expect(sec).toContainText('anna_harbour · ben_harbour');
  await expect(sec).toContainText('Follow each other. 5 accounts in both circles (42 % overlap).');
  await expect(sec.locator('tr.fw-hot')).toContainText('watcher_77');                     // started following both within hours
  const bf = page.locator('#bf-acc');
  await expect(bf).toContainText('anna_harbour and ben_harbour follow each other on Instagram.');
  await expect(bf).toContainText('watcher_77 started following anna_harbour and ben_harbour within a day of each other');
  await expect(bf).toContainText('harbour_mutual_1, harbour_mutual_2 and dock_friend are mutuals of anna_harbour and ben_harbour');
  noErrors(errors);
});

test('TikTok and X exports: the account name is read where the export has it; X lists account numbers', async ({ page }) => {
  const errors = await open(page, '#/case/c-story/vault');
  await addLists(page, [[FX('tiktok-user_data.json'), 'user_data.json']], null);
  await addLists(page, [[FX('x-follower.js'), 'follower.js'], [FX('x-following.js'), 'following.js'], [FX('x-account.js'), 'account.js']], null);
  const R = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-story' && r.follows).map(r => r.follows));
  expect(R[0]).toMatchObject({ platform: 'TikTok', owner: 'carl_tk' });
  expect(R[0].followers.map(x => x[0])).toEqual(['fan_one', 'fan_two']);
  expect(R[0].followers[0][1]).toBe(Date.parse('2026-08-01T10:00:00Z'));
  expect(R[1]).toMatchObject({ platform: 'X', owner: 'dana_x' });
  expect(R[1].followers.map(x => x[0])).toEqual(['id:1001', 'id:1002']);
  // an ordinary JSON file is not taken for a follower list
  expect(await page.evaluate(async () => isFollowFile(new File(['{"name":"x","items":[1,2]}'], 'data.json')))).toBe(false);
  noErrors(errors);
});

test('a page saved twice whose bank account changed: shown first in Changes over time, and said in In short', async ({ page }) => {
  const errors = await open(page, '#/case/c-story/vault');
  const shop = iban => `<html><head><title>Harbour Supplies — pay</title><link rel="canonical" href="https://harbour-supplies.example/pay"></head><body><h1>Pay by bank</h1><p>Account holder: Harbour Supplies</p><p>IBAN ${iban}</p><p>Questions: help@harbour-supplies.example</p></body></html>`;
  await page.evaluate(async ([a, b]) => { DB.active = 'c-story';
    await importWebPages([new File([a], 'pay-1.html', { lastModified: Date.parse('2026-09-01T10:00:00Z') })]);
    await importWebPages([new File([b], 'pay-2.html', { lastModified: Date.parse('2026-09-20T10:00:00Z') })]); }, [shop('NL91 ABNA 0417 1643 00'), shop('GB33 BUKB 2020 1555 5555 55')]);
  await page.evaluate(() => { UI.ivView = 'acc'; go(caseHash('c-story', 'infra')); });
  const pay = page.locator('#pcChanges .pc-pay');
  await expect(pay).toContainText('Where money or messages go changed');
  await expect(pay).toContainText('− bank account NL91ABNA0417164300');
  await expect(pay).toContainText('+ bank account GB33BUKB20201555555555');
  await expect(page.locator('#bf-acc')).toContainText('the bank account changed from NL91ABNA0417164300 to GB33BUKB20201555555555 between two captures — payments now go somewhere else.');
  noErrors(errors);
});

test('the capture bookmark: opening #/capture? fills Capture with the page; a bad address is dropped; nothing is saved by itself', async ({ page }) => {
  const errors = await open(page, '#/settings');
  await expect(page.locator('#bmkCode')).toHaveValue(/^javascript:/);                     // offered as text to copy; the page holds no javascript: link
  expect(await page.locator('a[href^="javascript:"]').count()).toBe(0);
  const n0 = await page.evaluate(() => DB.records.length);
  const q = new URLSearchParams({ u: 'https://forum.example/t/lamp-loader', t: 'Lamp loader for sale', s: 'contact @n1ghtlamp, 2 BTC', at: '2026-11-30T09:00:00.000Z' }).toString();
  await page.evaluate(h => { location.hash = h; }, '#/capture?' + q);
  await expect(page.locator('#capBody')).toHaveValue('Lamp loader for sale\nhttps://forum.example/t/lamp-loader\nSeen 2026-11-30T09:00:00.000Z\n\ncontact @n1ghtlamp, 2 BTC');
  await expect(page.locator('#capSrc')).toHaveValue('web page · forum.example');
  expect(await page.evaluate(() => location.hash)).toBe('#/home');
  expect(await page.evaluate(() => DB.records.length)).toBe(n0);
  await page.evaluate(() => closeDlg());
  // a javascript: or file: address is not carried over; markup stays text
  const bad = new URLSearchParams({ u: 'javascript:alert(1)', t: '<img src=x onerror=window.__pwned=1>', s: 'hello' }).toString();
  await page.evaluate(h => { location.hash = h; }, '#/capture?' + bad);
  await expect(page.locator('#capBody')).toHaveValue('<img src=x onerror=window.__pwned=1>\n\nhello');
  expect(await page.evaluate(() => window.__pwned)).toBeUndefined();
  noErrors(errors);
});
