// Chat exports: a Telegram Desktop result.json and a DiscordChatExporter JSON become one record per author, with the
// account's permanent number; post times go to Active hours; a Discord ID gives its creation date; the same Telegram
// account in another case makes a persona. Plus the playbooks and the Tradecraft chapter for chat platforms.
const { test, expect } = require('@playwright/test');
const { open, capture, noErrors } = require('./helpers');
const fs = require('fs'), path = require('path');
const FX = f => fs.readFileSync(path.join(__dirname, 'fixtures', 'chat', f), 'utf8');

test('chat exports: one record per author with the permanent account number, post times, IDs dated, and a persona across cases', async ({ page }) => {
  const errors = await open(page, '#/case/c-lantern/vault');
  const tg = FX('telegram-result.json'), dc = FX('discord-export.json');
  await page.evaluate(async ([a, b]) => { DB.active = 'c-lantern'; await attachFiles([new File([a], 'result.json', { type: 'application/json' }), new File([b], 'general.json', { type: 'application/json' })]); }, [tg, dc]);
  await expect(page.locator('.toast').last()).toContainText('messages read');
  const R = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-lantern' && ((r.tags || []).includes('chat') || (r.tags || []).includes('post-times'))).map(r => ({ t: r.title, b: r.body, k: (r.ents || []).map(e => e.k + ' ' + e.v), h: r.hours ? r.hours.who : null })));
  const sup = R.find(r => r.t === 'Telegram posts by Lamp Support — Lamp Market Support');
  expect(sup).toBeTruthy(); expect(sup.b).toContain('Telegram user ID: 5550001'); expect(sup.b).toContain('Messages: 3');
  expect(sup.k).toEqual(expect.arrayContaining(['tgid 5550001', 'handle @lamp_ops'])); expect(sup.k.some(k => /^xmr /.test(k))).toBe(true);
  expect(R.find(r => r.t.startsWith('Telegram posts by Buyer Bob')).b).toContain('Telegram user ID: 5550002');
  expect(R.find(r => r.t.startsWith('Telegram posts by Lamp Market News')).b).toContain('Posted as the channel');   // a channel post has no person behind it in the export
  expect(R.some(r => /service|create_group/.test(r.b))).toBe(false);                                                // service messages are not posts
  const dcr = R.find(r => r.t === 'Discord posts by Support — Drainer Hub #general');
  expect(dcr.b).toContain('Discord user ID: 1023456789012345678'); expect(dcr.k).toContain('dcid 1023456789012345678');
  const hrs = R.filter(r => r.h); expect(hrs.length).toBe(2); expect(hrs[0].h).toEqual(expect.arrayContaining(['Lamp Support', 'Buyer Bob']));
  // a Discord ID is dated from itself
  await page.evaluate(() => select('ent', 'dcid:1023456789012345678'));
  await expect(page.locator('#insp .ipf')).toContainText('Created2022-09-25 04:51:53 UTC');
  // the same Telegram account named in another case ties the two
  await capture(page, 'Seller on the forum gave his Telegram ID: 5550001 and asked for payment to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', 'c-portal');
  const P = await page.evaluate(() => personas().find(p => p.ties.includes('tgid:5550001')));
  expect(P).toBeTruthy(); expect(P.cases.sort()).toEqual(['c-lantern', 'c-portal']);
  expect(P.names).not.toContain('handle:@lamp_ops');                                                               // a handle the author mentioned is someone else
  noErrors(errors);
});

test('playbooks for scammers, Discord, chat-platform actors and bot C2, and the Tradecraft chapter on chats', async ({ page }) => {
  const errors = await open(page, '#/tradecraft');
  await expect(page.locator('.tc-ch')).toHaveCount(10);
  await expect(page.locator('#tc-chat')).toContainText('The user ID is the identity'); await expect(page.locator('#tc-chat')).toContainText('Do not use credentials you find');
  await page.evaluate(async () => { await lazyNeed('pb'); ensurePlaybooks(); });
  const P = await page.evaluate(() => ['pb-chat-scam', 'pb-discord', 'pb-chat-actor', 'pb-bot-c2'].map(id => { const p = DB.playbooks.find(x => x.id === id); return p ? [p.name, p.steps.length] : null; }));
  expect(P.every(Boolean)).toBe(true); expect(P.every(([, n]) => n >= 7)).toBe(true);
  // the Discord date rule the playbook states is the one the app uses
  expect(await page.evaluate(() => Number(BigInt('1023456789012345678') / 4194304n) + 1420070400000)).toBe(1664081513408);
  noErrors(errors);
});

// three chats in one case and one in another, built like Telegram Desktop exports
const T0 = 1757844000;
const tgExport = (name, id, msgs) => JSON.stringify({ name, type: 'public_supergroup', id, messages: msgs.map((m, i) => ({ id: i + 1, type: 'message', date_unixtime: String(T0 + m.at), from: m.from, from_id: m.fid, text: m.text, ...(m.fw ? { forwarded_from: m.fw[1], forwarded_from_id: 'channel' + m.fw[0] } : {}) })) });
const PUSH = 'URGENT: the old Lamp Market link is dead, the only working mirror is in our pinned post — do not trust any other link';
const PASTE = 'I bought from this vendor three times, always fast and stealth, best on the market, highly recommend to everyone here';
const A = tgExport('Lamp Buyers EU', 101, [
  { at: 0, from: 'Lamp Support', fid: 'user5550001', text: 'Welcome to the EU buyers chat, read the rules before asking anything please' },
  { at: 600, from: 'Lamp Market News', fid: 'channel777', text: PUSH, fw: [777, 'Lamp Market News'] },
  { at: 900, from: 'acc_one', fid: 'user6000001', text: PASTE }, { at: 960, from: 'acc_two', fid: 'user6000002', text: PASTE },
  { at: 1200, from: 'Drop Alerts', fid: 'channel888', text: 'New drop locations for this week are up, check the bot for your region now', fw: [888, 'Drop Alerts'] }]);
const B = tgExport('Lamp Buyers US', 102, [
  { at: 780, from: 'Lamp Market News', fid: 'channel777', text: PUSH, fw: [777, 'Lamp Market News'] },
  { at: 1000, from: 'acc_three', fid: 'user6000003', text: PASTE },
  { at: 1300, from: 'Drop Alerts', fid: 'channel888', text: 'Drop locations for US are delayed by a day because of the courier problem', fw: [888, 'Drop Alerts'] },
  { at: 86400 * 40, from: 'LampHelp', fid: 'user5550001', text: 'Support moved to the new bot, the old one is gone, use the link in the pinned post' }]);
const C = tgExport('Lamp Reviews', 103, [
  { at: 1020, from: 'Lamp Market News', fid: 'channel777', text: PUSH, fw: [777, 'Lamp Market News'] },
  { at: 2000, from: 'Someone', fid: 'user7000001', text: 'Has anyone tested the new batch yet, I want to know before I order a lot' }]);
const D = tgExport('Other market chat', 201, [{ at: 5000, from: 'Lamp Market News', fid: 'channel777', text: 'Lamp Market News reposted in another market chat today for everyone', fw: [777, 'Lamp Market News'] }]);

test('chats & forwards: sources across chats and cases, a push within minutes and who had it first, copy-paste accounts, clusters, and names over time', async ({ page }) => {
  const errors = await open(page, '#/case/c-lantern/vault');
  await page.evaluate(async ([a, b, c, d]) => { DB.active = 'c-portal'; await attachFiles([new File([d], 'other.json', { type: 'application/json' })]);
    DB.active = 'c-lantern'; await attachFiles([new File([a], 'eu.json', { type: 'application/json' }), new File([b], 'us.json', { type: 'application/json' }), new File([c], 'reviews.json', { type: 'application/json' })]); }, [A, B, C, D]);
  await page.evaluate(() => { UI.ivView = 'chats'; go(caseHash('c-lantern', 'infra')); });
  const V = page.locator('.cn');
  await expect(V.locator('.cn-k')).toContainText('3 chats');
  // what stands out, in plain sentences: the push's path, the pasting accounts, the shared sources
  const F = V.locator('.cn-fl');
  await expect(F).toContainText('A post took the same path: Lamp Buyers EU → Lamp Buyers US (+3 min) → Lamp Reviews (+7 min), forwarded from Lamp Market News.');
  await expect(F).toContainText('acc_one, acc_two and acc_three posted the same words, typed or pasted rather than forwarded.');
  await expect(F).toContainText('Lamp Market News also feeds chats in Customer portal');
  await expect(F).toContainText('Lamp Buyers EU, Lamp Buyers US and Lamp Reviews draw on the same sources (Lamp Market News, Drop Alerts)');
  // how it travelled: the words themselves, who posted each copy, when, and how
  const R = V.locator('#cnRoutes .cn-r').first();
  await expect(R.locator('summary')).toContainText('Lamp Buyers EU→ +3 minLamp Buyers US→ +7 minLamp Reviews');
  await expect(R.locator('.cn-q')).toHaveText(PUSH);
  await expect(R.locator('.cn-hits')).toContainText('Lamp Market News in Lamp Buyers US · +3 min · forwarded from Lamp Market News');
  const P = V.locator('#cnRoutes .cn-r', { hasText: 'acc_three' });
  await expect(P.locator('.cn-q')).toHaveText(PASTE); await expect(P.locator('.cn-hits')).toContainText('acc_two in Lamp Buyers EU · +1 min · pasted, not forwarded');
  // accounts: the pasting ones carry the signal; sources: News reached all three chats
  await expect(V.locator('#cnAccs tr', { hasText: 'acc_one' })).toContainText('same words as 2 others');
  await expect(V.locator('#cnAccs tr', { hasText: 'Lamp Market News' })).toContainText('first with 1 shared post');
  const news = V.locator('#cnSrc tr', { hasText: 'Lamp Market News' });
  await expect(news.locator('td').nth(2)).toContainText('Lamp Buyers EU'); await expect(news.locator('td').nth(2)).toContainText('Lamp Reviews'); await expect(news).toContainText('also in Customer portal');
  // a finding leads to its detail
  await F.getByRole('button', { name: 'See the accounts' }).first().click();
  await expect(V.locator('#cnAccs')).toBeInViewport();
  // the support account renamed: same number, two names, in order
  await expect(V).toContainText('Lamp Support → LampHelp');
  await page.evaluate(() => select('ent', 'tgid:5550001'));
  const nh = page.locator('#insp .cn-nh li');
  await expect(nh).toHaveCount(2); await expect(nh.nth(0)).toContainText('Lamp Support'); await expect(nh.nth(1)).toContainText('LampHelp');
  noErrors(errors);
});

test('the chat network says what it is, and leads to the messages themselves', async ({ page }) => {
  const errors = await open(page, '#/home', { legacy: false, osintSample: true });
  await page.evaluate(() => { DB.active = 'c-lantern'; UI.ivView = 'chats'; go(caseHash('c-lantern', 'infra')); });
  await expect(page.getByRole('button', { name: 'Chat network' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.cn-intro')).toContainText('the messages themselves are evidence');
  const n = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-lantern' && r.chatAuthor).length);
  expect(n).toBeGreaterThan(0);
  await page.locator('.cn-head').getByRole('button', { name: 'Read the messages' }).click();
  await expect(page.locator('.chip.accent', { hasText: 'chat records, one per author' })).toContainText(String(n));
  expect(await page.evaluate(() => derive().recs.filter(passes).every(r => r.chatAuthor))).toBe(true);
  noErrors(errors);
});

test('@phone the chat network fits a phone: paths, words and account signals readable without sideways scrolling', async ({ page }) => {
  const errors = await open(page, '#/home', { legacy: false, osintSample: true });
  await page.evaluate(() => { DB.active = 'c-lantern'; UI.ivView = 'chats'; go(caseHash('c-lantern', 'infra')); });
  await expect(page.locator('#cnRoutes .cn-q').first()).toBeVisible();
  const box = await page.locator('#cnAccs tr', { hasText: 'quickfix' }).locator('.chip').first().boundingBox();
  expect(box.x + box.width).toBeLessThanOrEqual(page.viewportSize().width);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  noErrors(errors);
});
