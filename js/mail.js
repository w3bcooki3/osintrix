/* ==========================================================================
   Mail — mailboxes (.mbox, as Thunderbird, Apple Mail and Google Takeout save
   them) and single messages (.eml), read into the case.

   Each message becomes a record: who sent it, to whom, when, the sender checks
   the receiving server recorded (SPF, DKIM, DMARC), where replies go, the
   server it came from, its links and its attachments (name, type, size and
   SHA-256 — the files themselves are not kept), then the text. Addresses,
   domains, links and wallets in it are picked out as in any record.

   Every message also goes into a compact index (the mailbox record), so a
   mailbox with thousands of messages can be read as a whole in
   Infrastructure → Mail: the same lure sent to many people, mail that writes
   as your own organisation from someone else's domain, several sender domains
   sent from one server, replies diverted elsewhere, failed sender checks,
   disguised attachments, links that show one address and go to another, and a
   first message asking to change where money goes. Send times go to Active
   hours. Nothing is looked up and nothing leaves the browser.
   ========================================================================== */
const MAIL_MAX_RECS = 2000, MAIL_MAX_INDEX = 20000, MAIL_BODY = 20000, MAIL_MAX_FILE = 300 * 1048576;
const isMailFile = f => /\.(mbox|mbx|eml|msg)$/i.test(f.name || '') || /^message\/rfc822$/i.test(f.type || '');
const mailAddrs = s => [...new Set([...String(s || '').matchAll(/[\w.+'-]+@[\w-]+(?:\.[\w-]+)+/g)].map(m => m[0].toLowerCase()))];
const mailDom = a => (String(a || '').split('@')[1] || '').toLowerCase();
const mailOrg = d => String(d || '').toLowerCase().split('.').slice(-2).join('.');
const mailFail = v => /fail|softfail|permerror|temperror/i.test(String(v || ''));
const mailNorm = s => String(s || '').toLowerCase().replace(/^\s*((re|fw|fwd|aw|sv|tr|wg)\s*(\[\d+\])?\s*:\s*)+/i, '').replace(/\s+/g, ' ').trim();
/* the shown name, decoded; a "name" that is only an address is no name */
const mailName = s => { const v = (typeof dxWord === 'function' ? dxWord(s) : String(s || '')).replace(/<[^>]*>/g, '').replace(/["']/g, '').trim(); return /^[^\s]+@[^\s]+$/.test(v) ? '' : v.slice(0, 80); };
/* html to readable text — never put into the page as html */
const mailStrip = h => String(h).replace(/<(script|style|head)\b[\s\S]*?<\/\1>/gi, ' ').replace(/<br\s*\/?>|<\/(p|div|tr|li|h\d)>/gi, '\n').replace(/<[^>]+>/g, ' ')
  .replace(/&nbsp;/gi, ' ').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/&quot;/gi, '"').replace(/&#39;/g, "'").replace(/&amp;/gi, '&')
  .replace(/[ \t]+/g, ' ').replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n').trim();
/* attachments that are rarely legitimate by mail, and names with two extensions (invoice.pdf.lnk) */
const MAIL_RISKY = /\.(lnk|iso|img|vhdx?|js|jse|vbs|vbe|wsf|wsh|hta|scr|exe|msi|com|pif|bat|cmd|ps1|jar|cpl|one|html?|svg|xll|docm|xlsm|pptm)$/i;
const mailDouble = n => /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|rtf|csv)\.[a-z0-9]{2,4}$/i.test(String(n || ''));
/* a request to send money somewhere new */
const MAIL_MONEY = /\b(iban|swift|bic|sort code|routing number|account (number|details)|bank (details|account)|wire transfer|payment details|beneficiary)\b/i;
const MAIL_CHANGE = /\b(new|changed?|updated?|different|switch(ed)?)\b/i;

/* a mailbox is messages one after another, each starting with a line "From <sender> <date>";
   a line in a message that starts with "From " was saved as ">From " and is put back */
function mailSplit(text){
  const s = String(text || '').replace(/^\ufeff/, '');
  if(!/^From \S[^\r\n]*\d/.test(s)) return [s];
  return s.split(/\r?\n\r?\n(?=From \S[^\r\n]*\d[^\r\n]*\r?\n)/).map(m => m.replace(/^From [^\r\n]*\r?\n/, '').replace(/^>(>*From )/gm, '$1')).filter(m => m.trim());
}

async function mailParse(raw){
  if(typeof analyseEmail !== 'function') return null;
  const A = analyseEmail(raw); if(!A || !A.from) return null;
  const get = n => { const h = A.H.find(x => x[0].toLowerCase() === n.toLowerCase()); return h ? (typeof dxWord === 'function' ? dxWord(h[1]) : h[1]).trim() : ''; };
  const M = typeof dxMime === 'function' ? dxMime(raw) : {atts:[], bodies:[]};
  const plain = M.bodies.find(b => /plain/i.test(b.type)), html = M.bodies.find(b => /html/i.test(b.type));
  const text = (plain ? plain.text : html ? mailStrip(html.text) : '').replace(/\r/g, '').trim();
  let t = Date.parse(String(A.date).replace(/\s*\([^)]*\)\s*$/, ''));
  if(!isFinite(t)){ const h = [...A.hops].reverse().find(x => x.ts); t = h ? h.ts : NaN; }
  const links = new Set(), mis = [];
  for(const b of M.bodies) for(const m of b.text.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) if(links.size < 40) links.add(m[0].replace(/&amp;/g, '&').replace(/[.,;:!?]+$/, ''));
  if(html) for(const m of html.text.matchAll(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]{0,300}?)<\/a>/gi)){
    const shown = mailStrip(m[2]), go = m[1].replace(/&amp;/g, '&');
    if(/^(https?:\/\/)?[\w-]+(\.[\w-]+)+/i.test(shown) && /^https?:/i.test(go) && slHost(shown) && slHost(shown) !== slHost(go) && mis.length < 10) mis.push([slHost(shown), slHost(go), go.slice(0, 300)]); }
  const atts = [];
  for(const a of M.atts.slice(0, 30)){ let sha = ''; try{ sha = await sha256Hex(a.bytes); }catch(e){} atts.push({name:String(a.name || 'attachment').slice(0, 160), type:a.type || '', size:a.bytes ? a.bytes.length : 0, sha}); }
  return {t:isFinite(t) ? t : null, from:A.from, name:mailName(get('From')), to:mailAddrs(get('To')), cc:mailAddrs(get('Cc')), subject:get('Subject').slice(0, 300),
    reply:A.reply, ret:A.ret, msgid:String(A.msgid || '').replace(/[<>\s]/g, '').slice(0, 200), irt:get('In-Reply-To').replace(/[<>\s]/g, '').slice(0, 200),
    spf:A.spf, dkim:A.dkim, dmarc:A.dmarc, ip:A.originIP || '', hops:A.hops.length, mailer:String(A.mailer || '').slice(0, 100), flags:A.flags.map(f => f[1]).slice(0, 10),
    text, links:[...links], mis, atts, money:MAIL_MONEY.test(text) && MAIL_CHANGE.test(text)};
}

/* an Outlook .msg: its transport headers (when it was received) or its own properties (when it was not), its text and attachments */
async function mailParseMsg(bytes){
  if(typeof dxMsg !== 'function') return null; let X; try{ X = dxMsg(bytes); }catch(e){ return null; } if(!X) return null;
  const head = (X.head ? X.head.replace(/\r?\n?$/, '').split(/\r?\n(?![ \t])/).filter(l => !/^content-(type|transfer-encoding):/i.test(l)).join('\r\n')
    : [X.from && 'From: ' + X.from, X.to && 'To: ' + X.to, X.cc && 'Cc: ' + X.cc, X.subject && 'Subject: ' + X.subject].filter(Boolean).join('\r\n'));
  const m = await mailParse(head + '\r\n\r\n'); if(!m) return null;
  if(!m.to.length) m.to = mailAddrs([X.to, ...(X.recips || []).map(r => r[1])].join(' '));   // Outlook keeps the recipients as properties too
  m.subject = m.subject || String(X.subject || '').slice(0, 300); m.text = String(X.text || (X.html ? mailStrip(X.html) : '')).replace(/\r/g, '').trim();
  m.links = (X.links || []).slice(0, 40); m.mis = (X.mismatch || []).slice(0, 10).map(([shown, go]) => [slHost(shown), slHost(go), String(go).slice(0, 300)]);
  m.atts = []; for(const a of (X.atts || []).slice(0, 30)){ let sha = ''; try{ if(a.bytes && a.bytes.length) sha = await sha256Hex(a.bytes); }catch(e){} m.atts.push({name:String(a.name || 'attachment').slice(0, 160), type:a.type || '', size:a.bytes ? a.bytes.length : 0, sha}); }
  m.money = MAIL_MONEY.test(m.text) && MAIL_CHANGE.test(m.text);
  return m;
}
/* one file: a mailbox, an .eml or an Outlook .msg */
async function mailReadFile(f){
  if(/\.msg$/i.test(f.name || '')){ const b = new Uint8Array(await f.arrayBuffer()), m = await mailParseMsg(b); return {ms:m ? [m] : [], raws:1, unread:m ? 0 : 1, sha:await sha256Hex(b)}; }
  const text = await f.text(), raws = mailSplit(text), ms = []; let unread = 0;
  const n = Math.min(raws.length, MAIL_MAX_INDEX), shown = n > 400;
  for(let i = 0; i < n; i++){ const m = await mailParse(raws[i]); if(m) ms.push(m); else unread++;
    /* a big mailbox: let the page breathe every 200 messages, and say how far it is */
    if(shown && i % 200 === 199){ toast(`Reading ${f.name} — ${(i + 1).toLocaleString()} of ${n.toLocaleString()} messages…`); await new Promise(r => setTimeout(r, 0)); } }
  return {ms, raws:raws.length, unread, sha:await sha256Hex(new TextEncoder().encode(text))};
}
const mailWhen = t => t ? new Date(t).toISOString().slice(0, 19).replace('T', ' ') + ' UTC' : 'not given';
function mailRecord(m, cid, fname, now){
  const head = [
    `From: ${m.name ? m.name + ' <' + m.from + '>' : m.from}`, `To: ${m.to.join(', ') || '—'}`, m.cc.length ? `Cc: ${m.cc.join(', ')}` : '',
    `Date: ${mailWhen(m.t)}`, `Subject: ${m.subject || '(no subject)'}`, m.reply ? `Reply-To: ${m.reply}` : '', m.ret ? `Return-Path: ${m.ret}` : '',
    m.msgid ? `Message-ID: ${m.msgid}` : '', m.ip ? `Sent from: ${m.ip}` : '',
    `Sender checks: SPF ${m.spf || 'not recorded'} · DKIM ${m.dkim || 'not recorded'} · DMARC ${m.dmarc || 'not recorded'}`, m.mailer ? `Mailer: ${m.mailer}` : '',
    m.atts.length ? 'Attachments (not kept, only their fingerprints):\n' + m.atts.map(a => `  ${a.name} — ${a.type || 'file'}, ${a.size.toLocaleString()} bytes, SHA-256 ${a.sha}`).join('\n') : '',
    m.mis.length ? 'Links that show one address and go to another:\n' + m.mis.map(x => `  shows ${x[0]}, goes to ${x[2]}`).join('\n') : '',
    m.flags.length ? 'Worth checking:\n' + m.flags.map(f => '  ' + f).join('\n') : '', fname ? `File: ${fname}` : ''].filter(Boolean).join('\n');
  const body = head + '\n\n' + (m.text.length > MAIL_BODY ? m.text.slice(0, MAIL_BODY) + '\n\n… the rest of the message is not kept here' : m.text || '(no text)');
  return {id:uid('r'), caseId:cid, type:'evidence', title:`Mail: ${(m.subject || '(no subject)').slice(0, 140)} — from ${m.from}`, body, tsRaw:m.t ? new Date(m.t).toISOString() : '', tsZone:'explicit', ts:m.t,
    source:'mail', host:'', tags:['mail'], ents:extractRich(body), answer:'', addedBy:'You', addedAt:now, hash:''};
}
/* how much a message matters, so that when a mailbox is too big to keep every message as a record, the telling ones are kept */
const mailWeight = m => (mailFail(m.spf) || mailFail(m.dmarc) ? 4 : 0) + (m.atts.some(a => MAIL_RISKY.test(a.name) || mailDouble(a.name)) ? 6 : 0) + (m.mis.length ? 5 : 0) + (m.money ? 5 : 0)
  + (m.reply && mailOrg(mailDom(m.reply)) !== mailOrg(mailDom(m.from)) ? 3 : 0) + (m.atts.length ? 1 : 0) + (m.links.length ? 1 : 0);

/* the compact form of a message in the mailbox index */
function mailRow(m, ai, recId){
  const at = a => { let i = ai.get(a); if(i == null){ i = ai.size; ai.set(a, i); } return i; };
  return {t:m.t, f:at(m.from), nm:m.name, to:[...m.to, ...m.cc].slice(0, 50).map(at), s:m.subject.slice(0, 160), fp:chatFp(m.text), spf:m.spf, dkim:m.dkim, dmarc:m.dmarc, ip:m.ip,
    rt:m.reply, rp:m.ret, mid:m.msgid, irt:m.irt, ml:m.mailer, hosts:[...new Set(m.links.map(slHost).filter(Boolean))].slice(0, 12), mis:m.mis.map(x => [x[0], x[1]]),
    at:m.atts.map(a => [a.name, a.sha, a.type]), $:m.money ? 1 : 0, r:recId || ''};
}

async function importMail(files){
  const cid = capCase(), now = Date.now(), made = [];
  const known = new Set(); for(const r of DB.records) if(r.caseId === cid && r.mailbox) for(const x of r.mailbox.msgs) if(x.mid) known.add(x.mid);
  let read = 0, dup = 0, unread = 0, notKept = 0;
  for(const f of files){
    if(f.size > MAIL_MAX_FILE){ toast(`${f.name} is over 300 MB — split the mailbox and import the parts`); continue; }
    const got = await mailReadFile(f), ms = []; unread += got.unread;
    for(const m of got.ms){ if(m.msgid && known.has(m.msgid)){ dup++; continue; } if(m.msgid) known.add(m.msgid); ms.push(m); }
    if(got.raws > MAIL_MAX_INDEX) toast(`${f.name}: the first ${MAIL_MAX_INDEX.toLocaleString()} of ${got.raws.toLocaleString()} messages were read`);
    if(!ms.length){ if(!dup) toast('No messages could be read from ' + f.name); continue; }
    ms.sort((a, b) => (a.t || 0) - (b.t || 0)); read += ms.length;
    /* records: every message when the mailbox is small, otherwise the telling ones first */
    const keep = new Set(ms.length <= MAIL_MAX_RECS ? ms : [...ms].sort((a, b) => mailWeight(b) - mailWeight(a) || (b.t || 0) - (a.t || 0)).slice(0, MAIL_MAX_RECS));
    notKept += ms.length - keep.size;
    const recs = new Map(); let k = 0;
    for(const m of ms) if(keep.has(m)){ const r = mailRecord(m, cid, f.name, now); recs.set(m, r); made.push(r);
      if(keep.size > 400 && ++k % 200 === 0){ toast(`Filing ${f.name} — ${k.toLocaleString()} of ${keep.size.toLocaleString()} messages…`); await new Promise(r2 => setTimeout(r2, 0)); } }
    /* a single message keeps its original file, as any attachment would */
    if(ms.length === 1 && got.raws === 1 && f.size < 50e6 && STORE.idb){ try{ const meta = await storeFile(f); recs.get(ms[0]).att = [meta]; }catch(e){} }
    const ai = new Map(), rows = ms.map(m => mailRow(m, ai, recs.has(m) ? recs.get(m).id : '')), addrs = [...ai.keys()];
    const who = [], wi = new Map(), times = []; for(const m of ms){ if(!m.t) continue; let i = wi.get(m.from); if(i == null){ i = who.length; who.push(m.from); wi.set(m.from, i); } times.push([i, m.t]); }
    const ts = ms.filter(m => m.t).map(m => m.t), t0 = ts.length ? ts[0] : null, t1 = ts.length ? ts[ts.length - 1] : null;
    const sha = got.sha;
    const body = `${ms.length === 1 ? 'Message' : 'Mailbox'}: ${f.name}\n${ms.length.toLocaleString()} message${ms.length === 1 ? '' : 's'} from ${who.length || new Set(ms.map(m => m.from)).size} sender${who.length === 1 ? '' : 's'}${t0 ? ', ' + mailWhen(t0).slice(0, 10) + (t1 && t1 !== t0 ? ' to ' + mailWhen(t1).slice(0, 10) : '') : ''}.\nFile SHA-256: ${sha}\n${keep.size < ms.length ? `${keep.size.toLocaleString()} messages kept as records (the ones with failed sender checks, risky attachments, disguised links or payment requests first); all ${ms.length.toLocaleString()} are in Infrastructure → Mail.` : 'Every message is a record of its own; read together in Infrastructure → Mail.'}`;
    made.push({id:uid('r'), caseId:cid, type:'evidence', title:`${ms.length === 1 ? 'Mail file' : 'Mailbox'} — ${f.name}`.slice(0, 200), body, tsRaw:t0 ? new Date(t0).toISOString() : '', tsZone:'explicit', ts:t0,
      source:'mail:' + (/\.msg$/i.test(f.name) ? 'msg' : ms.length === 1 ? 'eml' : 'mbox'), host:'', tags:['mailbox'], ents:[], answer:'', addedBy:'You', addedAt:now, hash:'',
      hours:times.length ? {fmt:'Mailbox', who, t:times, unzoned:0} : undefined, mailbox:{file:f.name, sha, n:ms.length, addrs, msgs:rows}});
  }
  if(!made.length){ if(dup) toast(`Those ${dup} message${dup === 1 ? ' is' : 's are'} already in this case`); return; }
  const size = made.reduce((s, r) => s + r.body.length * 2 + (r.mailbox ? JSON.stringify(r.mailbox).length * 2 : 0), 0);
  if(!await stoGuard(size, 'import this mail')) return;
  DB.records.push(...made); mutate('imported mail'); if(typeof hashRecords === 'function') await hashRecords(); closeDlg(); afterCapture(cid, made.map(r => r.id));
  const extra = [dup ? `${dup} already here` : '', unread ? `${unread} not readable` : '', notKept ? `${notKept.toLocaleString()} only in the index` : ''].filter(Boolean).join(', ');
  toast(`${read.toLocaleString()} message${read === 1 ? '' : 's'} read${extra ? ' (' + extra + ')' : ''}`, 'Open Mail', () => { UI.ivView = 'mail'; go(caseHash(cid, 'infra')); });
}

/* ---------- reading the mail of a case together ---------- */
const ML = {key:'', v:null};
const mailRecs = caseId => DB.records.filter(r => r.mailbox && r.caseId === caseId);
function mailIndex(caseId){
  const R = mailRecs(caseId), key = caseId + ':' + R.map(r => r.id).join(',') + ':' + DB.records.length;
  if(ML.key === key) return ML.v;
  const msgs = [], seen = new Set();
  for(const r of R){ const A = r.mailbox.addrs; for(const x of r.mailbox.msgs){ const k = x.mid || [x.t, A[x.f], x.s].join('|'); if(seen.has(k)) continue; seen.add(k);
    msgs.push({...x, from:A[x.f], to:x.to.map(i => A[i]), box:r.id}); } }
  msgs.sort((a, b) => (a.t || 0) - (b.t || 0));
  ML.key = key; ML.v = {boxes:R, msgs}; return ML.v;
}
const mailLabel = d => d.split('.')[0];
const mailToks = d => mailLabel(d).split(/[-_]/).filter(t => t.length >= 5);
function mailStory(caseId){
  const X = mailIndex(caseId), M = X.msgs;
  /* whose mailbox it is: the domain most mail is addressed to */
  const rc = new Map(); for(const m of M) for(const a of m.to) { const o = mailOrg(mailDom(a)); rc.set(o, (rc.get(o) || 0) + 1); }
  const own = [...rc.entries()].sort((a, b) => b[1] - a[1])[0]; const home = own && own[1] >= Math.max(2, M.length * .3) ? own[0] : '';
  const snd = new Map();
  for(const m of M){ let s = snd.get(m.from); if(!s){ s = {addr:m.from, dom:mailDom(m.from), names:new Set(), n:0, to:new Set(), t0:m.t, t1:m.t, fail:0, ips:new Set(), rt:new Set(), ml:new Set(), msgs:[]}; snd.set(m.from, s); }
    s.n++; s.msgs.push(m); if(m.nm) s.names.add(m.nm); m.to.forEach(a => s.to.add(a)); if(m.t){ s.t0 = Math.min(s.t0 || m.t, m.t); s.t1 = Math.max(s.t1 || m.t, m.t); }
    if(mailFail(m.spf) || mailFail(m.dmarc) || mailFail(m.dkim)) s.fail++; if(m.ip) s.ips.add(m.ip); if(m.rt) s.rt.add(m.rt); if(m.ml) s.ml.add(m.ml); }
  const outside = s => !home || mailOrg(s.dom) !== home;
  /* the same message to many people: the same words (or, failing that, the same subject to three or more) */
  const grp = new Map(); for(const m of M){ const k = m.fp ? 'fp:' + m.fp : ''; if(!k) continue; const g = grp.get(k) || []; g.push(m); grp.set(k, g); }
  const bySub = new Map(); for(const m of M.filter(m => !m.fp && mailNorm(m.s).length > 6)){ const k = 's:' + mailNorm(m.s); const g = bySub.get(k) || []; g.push(m); bySub.set(k, g); }
  const camps = [...grp.values(), ...bySub.values()].map(L => { const to = new Set(L.flatMap(m => m.to)), from = new Set(L.map(m => m.from)), ts = L.map(m => m.t).filter(Boolean);
      return {L, to, from, t0:ts.length ? Math.min(...ts) : null, t1:ts.length ? Math.max(...ts) : null, subj:L[0].s || '(no subject)', hosts:[...new Set(L.flatMap(m => m.hosts))], atts:[...new Map(L.flatMap(m => m.at).map(a => [a[1] || a[0], a])).values()],
        fail:L.filter(m => mailFail(m.spf) || mailFail(m.dmarc)).length, mis:L.filter(m => m.mis.length).length}; })
    .filter(c => c.L.length >= 2 && (c.to.size >= 3 || c.from.size >= 2) && (!home || [...c.from].some(a => mailOrg(mailDom(a)) !== home)))
    .sort((a, b) => b.to.size - a.to.size || b.L.length - a.L.length);
  /* writes as us from somewhere else: a shown name with our name in it, or a domain made to look like ours */
  const hTok = home ? mailToks(home) : [];
  const looks = d => { if(!home || mailOrg(d) === home) return false; const l = mailLabel(mailOrg(d)), h = mailLabel(home);
    return lev(l, h) <= 2 || mailToks(mailOrg(d)).some(t => hTok.includes(t)); };
  const imp = [...snd.values()].filter(s => outside(s) && ([...s.names].some(n => hTok.some(t => n.toLowerCase().includes(t))) || looks(s.dom)));
  /* several sender domains from one server */
  const byIp = new Map(); for(const s of snd.values()) if(outside(s)) for(const ip of s.ips){ const D = byIp.get(ip) || new Set(); D.add(mailOrg(s.dom)); byIp.set(ip, D); }
  const shared = [...byIp.entries()].filter(([, D]) => D.size >= 2).map(([ip, D]) => ({ip, doms:[...D]}));
  /* replies that go somewhere else than the sender */
  const div = new Map(); for(const m of M) if(m.rt && mailOrg(mailDom(m.rt)) !== mailOrg(mailDom(m.from))){ const d = div.get(m.rt) || {rt:m.rt, L:[], from:new Set()}; d.L.push(m); d.from.add(m.from); div.set(m.rt, d); }
  /* sender checks that failed, by sending domain */
  const auth = new Map(); for(const m of M){ const o = mailOrg(mailDom(m.from)), a = auth.get(o) || {dom:o, n:0, fail:0}; a.n++; if(mailFail(m.spf) || mailFail(m.dmarc)) a.fail++; auth.set(o, a); }
  const failed = [...auth.values()].filter(a => a.fail).sort((a, b) => b.fail - a.fail);
  /* attachments */
  const atts = new Map(); for(const m of M) for(const [name, sha, type] of m.at){ const k = sha || name; const a = atts.get(k) || {name, sha, type, L:[]}; a.L.push(m); atts.set(k, a); }
  const risky = [...atts.values()].filter(a => MAIL_RISKY.test(a.name) || mailDouble(a.name)).sort((a, b) => b.L.length - a.L.length);
  const mis = M.filter(m => m.mis.length);
  /* a first message from an outside address asking to send money somewhere new */
  const money = M.filter(m => m.$ && (snd.get(m.from).msgs[0] === m) && outside(snd.get(m.from)));
  /* who writes to whom */
  const pairs = new Map(); for(const m of M) for(const a of m.to){ const k = m.from + '\u0000' + a; const p = pairs.get(k) || {a:m.from, b:a, n:0, t0:m.t, t1:m.t}; p.n++; if(m.t){ p.t0 = Math.min(p.t0 || m.t, m.t); p.t1 = Math.max(p.t1 || m.t, m.t); } pairs.set(k, p); }
  /* conversations: a reply joins the message it answers (In-Reply-To), or — without that header — the earlier message with the
     same subject between the same people */
  const byMid = new Map(M.filter(m => m.mid).map(m => [m.mid, m])), up = new Map(), root = m => { while(up.has(m)) m = up.get(m); return m; };
  const join = (a, b) => { const x = root(a), y = root(b); if(x !== y) up.set(y, x); };
  const isRe = m => /^\s*(re|aw|sv|antw)\s*(\[\d+\])?\s*:/i.test(m.s || '');
  const bySubj = new Map(); for(const m of M){ const k = mailNorm(m.s); if(k.length > 3){ const L = bySubj.get(k) || []; L.push(m); bySubj.set(k, L); } }
  for(const m of M){ if(m.irt && byMid.has(m.irt)) join(byMid.get(m.irt), m);
    else if(isRe(m)){ const q = (bySubj.get(mailNorm(m.s)) || []).filter(x => x !== m && (x.t || 0) <= (m.t || 0) && (x.to.includes(m.from) || m.to.includes(x.from))).pop(); if(q) join(q, m); } }
  const tg = new Map(); for(const m of M){ const r = root(m); const L = tg.get(r) || []; L.push(m); tg.set(r, L); }
  const threads = [...tg.values()].filter(L => L.length >= 2).map(L => { const who = new Set(L.flatMap(m => [m.from, ...m.to])), out = [...who].filter(a => home && mailOrg(mailDom(a)) !== home), ts = L.map(m => m.t).filter(Boolean);
      return {L, subj:L[0].s || '(no subject)', who, out, t0:ts.length ? Math.min(...ts) : null, t1:ts.length ? Math.max(...ts) : null, rt:L.some(m => m.rt && mailOrg(mailDom(m.rt)) !== mailOrg(mailDom(m.from)))}; })
    .sort((a, b) => (b.t1 || 0) - (a.t1 || 0));
  /* a "RE:" from outside that answers nothing: no In-Reply-To and no earlier message — made to look like an ongoing conversation */
  const fake = M.filter(m => isRe(m) && !m.irt && tg.get(root(m)).length === 1 && outside(snd.get(m.from)));
  /* when each outside sender first wrote, and to whom */
  const first = [...snd.values()].filter(outside).map(s => s.msgs[0]).sort((a, b) => (a.t || 0) - (b.t || 0));
  const ts = M.map(m => m.t).filter(Boolean);
  return {X, M, home, snd, camps, imp, shared, threads, fake, first, div:[...div.values()].sort((a, b) => b.L.length - a.L.length), failed, risky, mis, money,
    pairs:[...pairs.values()].sort((a, b) => b.n - a.n), t0:ts.length ? Math.min(...ts) : null, t1:ts.length ? Math.max(...ts) : null};
}
const mlB = t => '<b>' + esc(t) + '</b>';
const mlList = L => L.length < 3 ? L.join(' and ') : L.slice(0, -1).join(', ') + ' and ' + L[L.length - 1];
const mlN = (n, w) => n + ' ' + (n === 1 ? w : w === 'person' ? 'people' : w + 's');
/* the In short sentences, strongest first. A lure's disguised link and attachment are told with the lure, so the
   six sentences have room for what else stands out */
function mailFindings(S){
  const F = [], told = new Set(), inL = L => L.every(m => told.has(m));
  for(const c of S.camps.slice(0, 2)){
    const bad = c.atts.filter(a => MAIL_RISKY.test(a[0]) || mailDouble(a[0])), lk = c.L.find(m => m.mis.length), with_ = [];
    if(bad.length) with_.push(`${mlB(bad[0][0])}${mailDouble(bad[0][0]) ? ' (a file dressed as a document)' : ''}${bad.length > 1 ? ' and ' + (bad.length - 1) + ' more risky files' : ''}`);
    if(lk) with_.push(`a link that shows ${mlB(lk.mis[0][0])} but opens ${mlB(lk.mis[0][1])}`);
    c.L.forEach(m => told.add(m));
    F.push({str:'strong', jump:'mlCamp', ev:mlN(c.L.length, 'message') + (bad[0] && bad[0][1] ? ' · SHA-256 ' + bad[0][1].slice(0, 12) + '…' : ''),
      t:`${mlB(mailNorm(c.subj) ? c.subj : '(no subject)')} went to ${mlN(c.to.size, 'person')}${c.from.size > 1 ? ' from ' + c.from.size + ' addresses' : ' from ' + mlB([...c.from][0])}${c.t0 && c.t1 > c.t0 ? ' within ' + esc(cnDur(c.t1 - c.t0)) : ''} — the same message each time${with_.length ? ', with ' + with_.join(' and ') : ''}.`}); }
  if(S.imp.length){ const look = S.imp.filter(s => mailOrg(s.dom) !== S.home && mailToks(mailOrg(s.dom)).some(t => mailToks(S.home).includes(t)) || lev(mailLabel(mailOrg(s.dom)), mailLabel(S.home)) <= 2);
    F.push({str:'strong', jump:'mlSend', ev:mlN(S.imp.reduce((n, x) => n + x.n, 0), 'message'),
      t:`Mail that writes as ${mlB(S.home)} came from ${mlList(S.imp.slice(0, 3).map(x => mlB(x.dom)))}${S.imp.length > 3 ? ' and ' + (S.imp.length - 3) + ' more' : ''}${look.length ? ' — ' + mlList(look.slice(0, 2).map(x => mlB(mailOrg(x.dom)))) + (look.length === 1 ? ' is' : ' are') + ' made to look like it' : ''}.`}); }
  for(const m of S.money.slice(0, 1)) F.push({str:'strong', jump:'mlMsgs', ev:'first message from this address',
    t:`${mlB(m.from)} wrote for the first time asking for payment to a new account${m.to.length ? ' (to ' + mlB(m.to[0]) + ')' : ''}.`});
  for(const x of S.shared.slice(0, 1)) F.push({str:'strong', jump:'mlSend', ev:'same sending server',
    t:`${mlList(x.doms.slice(0, 4).map(mlB))} were sent from the same server, ${mlB(x.ip)} — one sender is likely behind ${x.doms.length === 2 ? 'both' : 'all of them'}.`});
  for(const d of S.div.slice(0, 1)) F.push({str:d.L.length > 1 ? 'strong' : 'moderate', jump:'mlSend', ev:mlN(d.L.length, 'message'),
    t:`Replies to ${mlN(d.L.length, 'message')} from ${mlList([...d.from].slice(0, 2).map(mlB))} go to ${mlB(d.rt)}, another domain — whoever reads that mailbox gets the answers.`});
  for(const a of S.risky.filter(a => !inL(a.L)).slice(0, 1)) F.push({str:'strong', jump:'mlMsgs', ev:a.sha ? 'SHA-256 ' + a.sha.slice(0, 12) + '…' : 'same name',
    t:`${mlB(a.name)}${mailDouble(a.name) ? ' — a file dressed as a document —' : ''} arrived ${a.L.length === 1 ? 'once' : a.L.length + ' times, the same file each time'}.`});
  const mis = S.mis.filter(m => !told.has(m));
  if(mis.length){ const p = mis[0].mis[0]; F.push({str:'strong', jump:'mlMsgs', ev:mlN(mis.length, 'message'),
    t:`${mlN(mis.length, 'message')} show${mis.length === 1 ? 's' : ''} one link and go${mis.length === 1 ? 'es' : ''} to another: the text says ${mlB(p[0])}, the link opens ${mlB(p[1])}.`}); }
  if(S.fake.length){ const m = S.fake[0]; F.push({str:'moderate', jump:'mlFirst', ev:'no earlier message in this mail',
    t:`${mlB(m.s)} from ${mlB(m.from)} answers nothing here — no reply header and no earlier message${S.fake.length > 1 ? ', like ' + (S.fake.length - 1) + ' more' : ''}: a reply made up to look like an ongoing conversation, unless the first message is in a folder not imported.`}); }
  if(S.failed.length) F.push({str:'moderate', jump:'mlSend', ev:S.failed.slice(0, 2).map(a => a.dom + ' ' + a.fail + ' of ' + a.n).join(', '),
    t:`The receiving server could not confirm the sender of ${mlN(S.failed.reduce((n, a) => n + a.fail, 0), 'message')} (SPF or DMARC failed) from ${mlList(S.failed.slice(0, 3).map(a => mlB(a.dom)))}.`});
  return F;
}

const ML_UI = {q:'', only:''};
function mailView(c){
  const S = mailStory(c.id), M = S.M, day = t => t ? esc(E.fmtDate(t, tz())) : '—', full = t => t ? esc(E.fmtFull(t, tz()).slice(0, 16)) : '—';
  const pick = `<button class="btn" data-act="mlFile">${ico('upload','sm')}Import mail</button>`, demo = c.sample ? `<button class="btn primary" data-act="mlSample">${ico('mail','sm')}Try the sample mailbox</button>` : '';
  if(!M.length) return empty('mail', 'No mail in this case', 'Import an .mbox mailbox (Thunderbird, Apple Mail and Google Takeout save them) or .eml messages, or drop them into Capture. Each message becomes a record, and the mailbox is read here as a whole: the same lure sent to many people, mail written as your organisation from somewhere else, replies diverted, failed sender checks, disguised attachments and links.', pick + demo);
  const sig = s => [S.imp.includes(s) ? '<span class="chip red sq">writes as ' + esc(S.home) + '</span>' : '', s.fail ? `<span class="chip amber sq">checks failed ${s.fail}/${s.n}</span>` : '',
    s.rt.size && [...s.rt].some(r => mailOrg(mailDom(r)) !== mailOrg(s.dom)) ? '<span class="chip amber sq">replies elsewhere</span>' : '', S.shared.some(x => [...s.ips].includes(x.ip)) ? '<span class="chip sq">shared server</span>' : '', S.money.some(m => m.from === s.addr) ? '<span class="chip red sq">asks for payment to a new account</span>' : ''].join('');
  const asks = s => S.money.some(m => m.from === s.addr) ? 1 : 0;
  const senders = [...S.snd.values()].sort((a, b) => (S.imp.includes(b) - S.imp.includes(a)) || (asks(b) - asks(a)) || (b.fail - a.fail) || (b.n - a.n));
  const q = ML_UI.q.toLowerCase(), list = M.filter(m => !q || [m.s, m.from, ...m.to].some(v => String(v).toLowerCase().includes(q))).slice(-200).reverse();
  const flagged = m => [mailFail(m.spf) || mailFail(m.dmarc) ? 'checks failed' : '', m.mis.length ? 'disguised link' : '', m.at.some(a => MAIL_RISKY.test(a[0]) || mailDouble(a[0])) ? 'risky attachment' : '', m.$ ? 'payment request' : '',
    m.rt && mailOrg(mailDom(m.rt)) !== mailOrg(mailDom(m.from)) ? 'replies elsewhere' : ''].filter(Boolean);
  return `<div class="cn ml">
    <div class="cn-head"><div><h2>What the mail shows</h2><p class="t3">Read from ${mlN(S.X.boxes.length, 'file')} — ${M.length.toLocaleString()} messages from ${mlN(S.snd.size, 'sender')}${S.t0 ? ', ' + day(S.t0) + (day(S.t1) !== day(S.t0) ? ' to ' + day(S.t1) : '') : ''}${S.home ? ', mostly to ' + esc(S.home) : ''}. Worked out by rules from the messages; nothing is looked up.</p></div>${pick}</div>
    ${typeof bfCard === 'function' ? bfCard('mail', c) : ''}
    ${S.camps.length ? `<section class="card cn-sec" id="mlCamp"><header><h3>Sent to many</h3><span class="t3 small">the same message to several people</span></header><div class="body ml-camps">${S.camps.slice(0, 8).map(g => `
      <article class="ml-camp"><h4>${esc(g.subj)}</h4><p class="t3">${mlN(g.L.length, 'message')} to ${mlN(g.to.size, 'person')} from ${esc(mlList([...g.from].slice(0, 3)))}${g.from.size > 3 ? ' and ' + (g.from.size - 3) + ' more' : ''} · ${full(g.t0)}${g.t1 && g.t1 !== g.t0 ? ' to ' + full(g.t1) : ''}</p>
        <dl>${g.fail ? `<dt>Sender checks</dt><dd>failed on ${g.fail} of ${g.L.length}</dd>` : ''}${g.hosts.length ? `<dt>Links to</dt><dd>${g.hosts.slice(0, 6).map(h => `<code>${esc(h)}</code>`).join(' ')}</dd>` : ''}${g.mis ? `<dt>Disguised links</dt><dd>in ${g.mis} of ${g.L.length}</dd>` : ''}
          ${g.atts.length ? `<dt>Attachments</dt><dd>${g.atts.slice(0, 4).map(a => `<code${MAIL_RISKY.test(a[0]) || mailDouble(a[0]) ? ' class="ml-bad"' : ''}>${esc(a[0])}</code>${a[1] ? ` <small class="t3 mono">${esc(a[1].slice(0, 12))}…</small>` : ''}`).join('<br>')}</dd>` : ''}
          <dt>To</dt><dd>${esc([...g.to].slice(0, 8).join(', '))}${g.to.size > 8 ? ' and ' + (g.to.size - 8) + ' more' : ''}</dd></dl>
        ${g.L.some(m => m.r) ? `<button class="lnk small" data-act="bfRecs" data-v="${esc(g.L.map(m => m.r).filter(Boolean).join(','))}">open the ${mlN(g.L.filter(m => m.r).length, 'message')}</button>` : ''}</article>`).join('')}</div></section>` : ''}
    <section class="card cn-sec" id="mlSend"><header><h3>Senders</h3><span class="t3 small">outside senders with something to check first</span></header><div class="body flush cn-tw"><table class="tbl ml-t"><thead><tr><th>Sender</th><th>Messages</th><th>To</th><th>Sent from</th><th>Replies go to</th><th>Between</th></tr></thead><tbody>
      ${senders.slice(0, 60).map(s => `<tr><td><b>${esc(s.addr)}</b>${s.names.size ? `<small>as ${esc([...s.names].slice(0, 3).join(', '))}</small>` : ''}<div class="ml-sig">${sig(s)}</div></td><td>${s.n}</td><td>${s.to.size}</td>
        <td class="mono">${esc([...s.ips].slice(0, 3).join(', ') || '—')}</td><td>${esc([...s.rt].slice(0, 2).join(', ') || '—')}</td><td class="t3">${day(s.t0)}${s.t1 && day(s.t1) !== day(s.t0) ? ' – ' + day(s.t1) : ''}</td></tr>`).join('')}</tbody></table></div>
      ${senders.length > 60 ? `<p class="t3 small" style="padding:0 16px 12px">${senders.length - 60} more senders with nothing to check first.</p>` : ''}</section>
    ${S.first.length ? `<section class="card cn-sec" id="mlFirst"><header><h3>First contact</h3><span class="t3 small">when each outside sender first wrote, and to whom — in order</span></header>
      <div class="body flush"><ul class="ml-list">${S.first.slice(0, 60).map(m => { const fl = flagged(m), s = S.snd.get(m.from), fk = S.fake.includes(m);
        return `<li>${m.r ? `<button class="ml-m" data-act="selRec" data-id="${esc(m.r)}">` : '<div class="ml-m">'}<span class="mono t3">${full(m.t)}</span><b>${esc(m.from)}${s.n > 1 ? ` <span class="t3">· ${s.n} messages in all</span>` : ''}</b><small>to ${esc(m.to.slice(0, 3).join(', ') || '—')} · ${esc(m.s || '(no subject)')}</small>${fl.length || fk ? `<span class="ml-fl">${fk ? '<span class="chip amber sq">reply to nothing</span>' : ''}${fl.map(f => `<span class="chip amber sq">${esc(f)}</span>`).join('')}</span>` : ''}${m.r ? '</button>' : '</div>'}</li>`; }).join('')}</ul></div></section>` : ''}
    <section class="card cn-sec" id="mlPairs"><header><h3>Who writes to whom</h3><span class="t3 small">most often first</span></header><div class="body flush cn-tw"><table class="tbl ml-t"><thead><tr><th>From</th><th>To</th><th>Messages</th><th>Between</th></tr></thead><tbody>
      ${S.pairs.slice(0, 30).map(p => `<tr><td>${esc(p.a)}</td><td>${esc(p.b)}</td><td>${p.n}</td><td class="t3">${day(p.t0)}${p.t1 && day(p.t1) !== day(p.t0) ? ' – ' + day(p.t1) : ''}</td></tr>`).join('')}</tbody></table></div></section>
    ${S.threads.length ? `<section class="card cn-sec" id="mlThreads"><header><h3>Conversations</h3><span class="t3 small">messages that answer each other, latest first</span></header><div class="body flush"><ul class="ml-list">
      ${S.threads.slice(0, 30).map(t => `<li><div class="ml-m ml-th"><span class="mono t3">${full(t.t1)}</span><b>${esc(t.subj)} <span class="t3">· ${mlN(t.L.length, 'message')}</span></b><small>${esc([...t.who].slice(0, 5).join(', '))}${t.who.size > 5 ? ' +' + (t.who.size - 5) : ''} · since ${full(t.t0)}</small>${t.out.length || t.rt ? `<span class="ml-fl">${t.out.length ? `<span class="chip sq">outside: ${esc(t.out.slice(0, 2).join(', '))}</span>` : ''}${t.rt ? '<span class="chip amber sq">replies elsewhere</span>' : ''}</span>` : ''}
        ${t.L.some(m => m.r) ? `<button class="lnk small" data-act="bfRecs" data-v="${esc(t.L.map(m => m.r).filter(Boolean).join(','))}">open the conversation</button>` : ''}</div></li>`).join('')}</ul></div></section>` : ''}
    <section class="card cn-sec" id="mlMsgs"><header><h3>Messages</h3><span class="t3 small">newest first${list.length === 200 ? ', the latest 200' : ''}</span><span class="sp"></span>
        <label class="sr" for="mlQ">Find a message</label><input id="mlQ" class="inp sm ml-q" type="search" placeholder="Subject or address" value="${esc(ML_UI.q)}" autocomplete="off"></header>
      <div class="body flush"><ul class="ml-list">${list.map(m => { const fl = flagged(m); return `<li>${m.r ? `<button class="ml-m" data-act="selRec" data-id="${esc(m.r)}">` : '<div class="ml-m">'}<span class="mono t3">${full(m.t)}</span><b>${esc(m.s || '(no subject)')}</b><small>${esc(m.from)} → ${esc(m.to.slice(0, 3).join(', '))}${m.to.length > 3 ? ' +' + (m.to.length - 3) : ''}</small>${fl.length ? `<span class="ml-fl">${fl.map(f => `<span class="chip amber sq">${esc(f)}</span>`).join('')}</span>` : ''}${m.r ? '</button>' : '</div>'}</li>`; }).join('') || '<li class="t3" style="padding:12px 16px">No message matches.</li>'}</ul></div></section>
    <p class="cn-lim"><b>How this was read.</b> Sender checks are what the receiving server wrote into the headers, not checked again here. “Sent from” is the first public address in the delivery route, which a sender can only add to, not remove. Same words means the same text after spacing and case are ignored. These are leads: mailing services send for many companies from one server, and a reply-to on another domain is normal for them. Open the messages.</p></div>`;
}
document.addEventListener('input', ev => { if(ev.target && ev.target.id === 'mlQ'){ ML_UI.q = ev.target.value; clearTimeout(ML_UI.t); ML_UI.t = setTimeout(() => { const at = ev.target.selectionStart; renderMain(); const i = document.getElementById('mlQ'); if(i){ i.focus(); try{ i.setSelectionRange(at, at); }catch(e){} } }, 180); } });

const MAIL_ACTS = {
  mlSample:async () => { const c = theCase(); if(!c || !c.sample) return;
    if(!(await lazyNeed('mailsample')) || typeof SAMPLE_MAIL === 'undefined') return toast('The sample mailbox could not be loaded');
    await importMail([new File([SAMPLE_MAIL.text], SAMPLE_MAIL.name)]); UI.ivView = 'mail'; renderMain(); },
  mlFile:() => { const i = document.createElement('input'); i.type = 'file'; i.multiple = true; i.accept = '.mbox,.mbx,.eml,.msg,message/rfc822';
    i.onchange = async () => { if(i.files.length) await importMail([...i.files]); }; i.click(); },
};
