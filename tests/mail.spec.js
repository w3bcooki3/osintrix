// Mail: an .mbox mailbox and single .eml messages become one record per message plus a mailbox index; Infrastructure → Mail
// reads them together (the same lure to many people, mail written as the organisation from elsewhere, one server behind two
// domains, replies diverted, disguised links and attachments, a first payment-change request); send times go to Active hours.
// The fixture is built by tests/fixtures/make_mail.py — every name, domain and address in it is fictional.
const { test, expect } = require('@playwright/test');
const { open, noErrors } = require('./helpers');
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const FX = f => fs.readFileSync(path.join(__dirname, 'fixtures', 'mail', f), 'utf8');

async function drop(page, files, caseId = 'c-lantern') {
  await page.evaluate(async ([F, cid]) => { DB.active = cid; await attachFiles(F.map(([t, n]) => new File([t], n))); }, [files, caseId]);
}
const mailRecs = (page, cid = 'c-lantern') => page.evaluate(c => DB.records.filter(r => r.caseId === c && ((r.tags || []).includes('mail') || r.mailbox))
  .map(r => ({ id: r.id, title: r.title, body: r.body, ts: r.ts, src: r.source, ents: (r.ents || []).map(e => e.k + ' ' + e.v), mailbox: !!r.mailbox, hours: !!r.hours, att: (r.att || []).length })), cid);

test('a mailbox: one record per message with sender checks, reply-to, sending server, attachment fingerprints and decoded text', async ({ page }) => {
  const errors = await open(page, '#/case/c-lantern/vault');
  const mbox = FX('inbox.mbox');
  await drop(page, [[mbox, 'inbox.mbox']]);
  const R = await mailRecs(page);
  const msgs = R.filter(r => !r.mailbox), box = R.find(r => r.mailbox);
  expect(msgs).toHaveLength(10);
  expect(box.title).toBe('Mailbox — inbox.mbox');
  expect(box.body).toContain('10 messages from 7 senders, 2026-09-11 to 2026-09-15');
  expect(box.body).toContain('File SHA-256: ' + crypto.createHash('sha256').update(mbox).digest('hex'));
  const lure = msgs.find(r => r.title === 'Mail: Invoice 4471 overdue — from billing@lantern-invoice.example');
  expect(lure.body).toContain('From: Harbourline Accounts <billing@lantern-invoice.example>');
  expect(lure.body).toContain('Reply-To: payments@lantern-pay.example');
  expect(lure.body).toContain('Sent from: 198.51.100.23');
  expect(lure.body).toContain('Sender checks: SPF fail · DKIM none · DMARC fail');
  // the attachment is not kept, only its fingerprint — the same as the bytes in the mailbox
  const b64 = mbox.match(/filename="Invoice_4471\.pdf\.lnk"\n\n([A-Za-z0-9+/=]+)/)[1];
  expect(lure.body).toContain('Invoice_4471.pdf.lnk — application/octet-stream, ' + Buffer.from(b64, 'base64').length + ' bytes, SHA-256 ' + crypto.createHash('sha256').update(Buffer.from(b64, 'base64')).digest('hex'));
  expect(lure.body).toContain('shows portal.harbourline-marine.example, goes to http://update-lamp.test/s.ps1');
  expect(lure.body).not.toMatch(/<p>|<a\b/);                                                    // the text, not the html
  expect(lure.ents).toEqual(expect.arrayContaining(['email payments@lantern-pay.example', 'ipv4 198.51.100.23']));
  expect(lure.ts).toBe(Date.parse('2026-09-14T08:12:05Z'));
  // an encoded subject is decoded; a body line saved as ">From " comes back as "From "
  const news = msgs.find(r => r.title.startsWith('Mail: Port news — week 37'));
  expect(news.body).toContain('\nFrom the editor: hello.');
  expect(news.body).not.toContain('>From');
  // internal mail passes its checks and has no outside server
  const rota = msgs.find(r => r.title === 'Mail: Rota for next week — from m.lind@harbourline-marine.example');
  expect(rota.body).toContain('Sender checks: SPF pass · DKIM pass · DMARC pass');
  expect(rota.body).not.toContain('Sent from:');
  // the same mailbox again adds nothing
  await drop(page, [[mbox, 'inbox-copy.mbox']]);
  expect((await mailRecs(page)).length).toBe(R.length);
  noErrors(errors);
});

test('Infrastructure → Mail: the lure, the look-alike sender, one server behind two domains, diverted replies and a payment request — and In short goes to the report', async ({ page }) => {
  const errors = await open(page, '#/case/c-lantern/vault');
  await drop(page, [[FX('inbox.mbox'), 'inbox.mbox']]);
  await page.evaluate(() => { UI.ivView = 'mail'; go(caseHash('c-lantern', 'infra')); });
  const bf = page.locator('#bf-mail');
  await expect(bf).toContainText('Invoice 4471 overdue went to 5 people from 2 addresses within 1.5 h — the same message each time, with Invoice_4471.pdf.lnk (a file dressed as a document) and a link that shows portal.harbourline-marine.example but opens update-lamp.test.');
  await expect(bf).toContainText('Mail that writes as harbourline-marine.example came from lantern-invoice.example and harbourline-billing.test — harbourline-billing.test is made to look like it.');
  await expect(bf).toContainText('j.harbour@proton.me wrote for the first time asking for payment to a new account (to f.lund@harbourline-marine.example).');
  await expect(bf).toContainText('lantern-invoice.example and harbourline-billing.test were sent from the same server, 198.51.100.23');
  await expect(bf).toContainText('go to payments@lantern-pay.example, another domain');
  await expect(bf).toContainText('RE: Invoice 4471 overdue from notices@harbourline-billing.test answers nothing here — no reply header and no earlier message');
  await expect(bf.locator('li')).toHaveCount(6);                                           // six at most: failed sender checks are in Senders below
  // first contact, in order; the conversation that is a real one
  await expect(page.locator('#mlFirst .ml-m b')).toHaveText([/^news@shipping-weekly\.example/, /^billing@lantern-invoice\.example · 4 messages in all/, /^notices@harbourline-billing\.test/, /^j\.harbour@proton\.me/]);
  await expect(page.locator('#mlFirst li').nth(2)).toContainText('reply to nothing');
  await expect(page.locator('#mlThreads li')).toHaveCount(1);
  await expect(page.locator('#mlThreads')).toContainText('Rota for next week · 2 messages');
  // nothing from inside the organisation is reported as suspicious
  await expect(bf).not.toContainText('m.lind@');
  // the sections
  await expect(page.locator('#mlCamp .ml-camp')).toHaveCount(1);
  await expect(page.locator('#mlCamp')).toContainText('5 messages to 5 people');
  const first = page.locator('#mlSend tbody tr').first();
  await expect(first).toContainText('billing@lantern-invoice.example');
  await expect(first).toContainText('writes as harbourline-marine.example');
  await expect(page.locator('#mlSend')).toContainText('asks for payment to a new account');
  await expect(page.locator('#mlPairs tbody tr')).toHaveCount(10);
  // a message opens its record; the search box narrows the list and keeps focus
  await page.fill('#mlQ', 'bank');
  await expect(page.locator('#mlMsgs .ml-list > li')).toHaveCount(1);
  await expect(page.locator('#mlQ')).toBeFocused();
  await page.click('#mlMsgs .ml-list button.ml-m');
  await expect.poll(() => page.evaluate(() => UI.sel && recById(UI.sel.id).title)).toBe('Mail: Updated bank details for this month — from j.harbour@proton.me');
  // the lure's messages open together on the timeline
  await page.fill('#mlQ', '');
  await page.click('#mlCamp button:has-text("open the 5 messages")');
  await expect.poll(() => page.evaluate(() => UI.facet.ids.length)).toBe(5);
  // In short into the report
  await page.evaluate(() => { UI.ivView = 'mail'; go(caseHash('c-lantern', 'infra')); });
  await page.click('#bf-mail [data-act=bfRep]');
  const f = await page.evaluate(() => DB.records.find(r => r.caseId === 'c-lantern' && (r.tags || []).includes('brief:mail')));
  expect(f.title).toBe('Mail — in short');
  expect(f.body).toContain('1. Invoice 4471 overdue went to 5 people');
  noErrors(errors);
});

test('a single .eml keeps its original file; send times reach Active hours; Import mail is offered when the case has none', async ({ page }) => {
  const errors = await open(page, '#/case/c-story/infra');
  await page.evaluate(() => { UI.ivView = 'mail'; renderMain(); });
  await expect(page.locator('.empty')).toContainText('No mail in this case');
  await expect(page.locator('.empty [data-act=mlFile]')).toBeVisible();
  await drop(page, [[FX('forwarded.eml'), 'forwarded.eml']], 'c-story');
  const R = await mailRecs(page, 'c-story');
  expect(R.filter(r => !r.mailbox)).toHaveLength(1);
  expect(R.find(r => !r.mailbox).att).toBe(1);                                        // the original .eml, as an attachment of its record
  expect(R.find(r => r.mailbox).title).toBe('Mail file — forwarded.eml');
  // Active hours lists the sender of the mailbox
  await drop(page, [[FX('inbox.mbox'), 'inbox.mbox']], 'c-story');
  const hrs = await page.evaluate(() => DB.records.filter(r => r.caseId === 'c-story' && r.hours && r.mailbox).flatMap(r => r.hours.who));
  expect(hrs).toEqual(expect.arrayContaining(['billing@lantern-invoice.example', 'j.harbour@proton.me']));
  noErrors(errors);
});

test('an Outlook .msg: headers, recipients, sender checks, diverted replies and the attachment fingerprint; the original file kept', async ({ page }) => {
  const errors = await open(page, '#/case/c-story/vault');
  const b64 = fs.readFileSync(path.join(__dirname, 'fixtures', 'docs', 'remittance.msg')).toString('base64');
  await page.evaluate(async b => { DB.active = 'c-story'; await attachFiles([new File([Uint8Array.from(atob(b), c => c.charCodeAt(0))], 'remittance.msg')]); }, b64);
  const R = await mailRecs(page, 'c-story'), m = R.find(r => !r.mailbox);
  expect(m.title).toBe('Mail: Payment remittance advice — 12 March — from no-reply@microsoft.com');
  for (const t of ['To: m.jones@corp.example', 'Reply-To: billing@invoice-portal.example', 'Sent from: 203.0.113.88', 'Sender checks: SPF softfail · DKIM not recorded · DMARC fail', 'Remittance-Advice.html — text/html', 'Open the attachment and sign in to view it.'])
    expect(m.body).toContain(t);
  expect(m.att).toBe(1);
  expect(R.find(r => r.mailbox).src).toBe('mail:msg');
  noErrors(errors);
});

test('hostile mail: markup in a subject, a sender name or the body is shown as text and never runs', async ({ page }) => {
  const errors = await open(page, '#/case/c-lantern/vault');
  const evil = ['From: "<img src=x onerror=window.__pwned=1>" <a@evil.test>', 'To: m.lind@harbourline-marine.example', 'Subject: <script>window.__pwned=2</script> hello',
    'Date: Wed, 16 Sep 2026 10:00:00 +0000', 'Message-ID: <evil1@evil.test>', 'MIME-Version: 1.0', 'Content-Type: text/html; charset=utf-8', '',
    '<p>Hi</p><img src=x onerror="window.__pwned=3"><script>window.__pwned=4</script><a href="javascript:window.__pwned=5">https://good.example</a>', ''].join('\n');
  await drop(page, [[evil, 'evil.eml']]);
  await page.evaluate(() => { UI.ivView = 'mail'; go(caseHash('c-lantern', 'infra')); });
  await expect(page.locator('#mlMsgs')).toContainText('<script>window.__pwned=2</script> hello');
  const r = await page.evaluate(() => DB.records.find(r => r.title.includes('__pwned=2')));
  await page.evaluate(id => select('rec', id), r.id); await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.__pwned)).toBeUndefined();
  const text = r.body.slice(r.body.indexOf('\n\n'));                                    // the message text, after the headers
  expect(text).not.toMatch(/<script|onerror|<img|javascript:/);                        // the html body is reduced to its text
  expect(text).toContain('Hi');
  noErrors(errors);
});

test('Mail fits a phone @phone', async ({ page }) => {
  const errors = await open(page, '#/case/c-lantern/vault');
  await drop(page, [[FX('inbox.mbox'), 'inbox.mbox']]);
  await page.evaluate(() => { UI.ivView = 'mail'; go(caseHash('c-lantern', 'infra')); });
  await expect(page.locator('#bf-mail')).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  noErrors(errors);
});

test('a sample case offers the sample mailbox; a case of your own never does', async ({ page }) => {
  const errors = await open(page, '#/case/c-lantern/infra');
  await page.evaluate(() => { UI.ivView = 'mail'; renderMain(); });
  await page.click('[data-act=mlSample]');
  await expect(page.locator('#bf-mail')).toContainText('Invoice 4471 overdue went to 5 people');
  await expect(page.locator('[data-act=mlSample]')).toHaveCount(0);                               // it has mail now
  const id = await page.evaluate(() => { const c = { id: 'c-mine', name: 'Mine', code: 'X-1', status: 'active', owner: 'You', created: Date.now(), updated: Date.now(), color: '#4f46e5', icon: 'folder', scope: '' };
    DB.cases.push(c); mutate('test case'); return c.id; });
  await page.evaluate(i => { UI.ivView = 'mail'; go(caseHash(i, 'infra')); }, id);
  await expect(page.locator('.empty [data-act=mlFile]')).toBeVisible();
  await expect(page.locator('[data-act=mlSample]')).toHaveCount(0);
  noErrors(errors);
});
