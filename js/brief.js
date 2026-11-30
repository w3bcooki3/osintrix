/* ===========================================================================
   In short — the top of every Infrastructure area (Domains & addresses, Money,
   Accounts, Active hours, Chat network, Mail): a few plain sentences, strongest first,
   each marked strong or moderate and leading to its detail. They are worked out
   by rules from what the area already found; nothing is looked up.
   “Add to the report” keeps them as one finding in the case (updated, not
   duplicated, when added again), so they appear in the report.
   =========================================================================== */
const BF_AREA = {dom:'Domains & addresses', money:'Money', acc:'Accounts', hours:'Active hours', chats:'Chat network', mail:'Mail'};
const bfB = t => '<b>' + esc(t) + '</b>';
const bfList = L => L.length < 3 ? L.join(' and ') : L.slice(0, -1).join(', ') + ' and ' + L[L.length - 1];
const bfLc = s => /^[A-Z][a-z]/.test(s) ? s[0].toLowerCase() + s.slice(1) : s;
const bfDay = ms => ms ? E.fmtFull(ms, tz()).slice(0, 10) : '';

/* how many other records of the case hold a value, leaving out the ones the area was built from */
function bfElse(caseId, v, skip){
  const G = typeof globalEnts === 'function' ? globalEnts() : new Map(), lc = String(v).toLowerCase(), R = new Map();
  for(const g of G.values()) if(String(g.v).toLowerCase() === lc) for(const r of g.recs) if(r.caseId === caseId && !(skip && skip.has(r.id))) R.set(r.id, r);
  const src = new Map(); for(const r of R.values()){ const s = String(r.source || r.type || 'record').slice(0, 28); src.set(s, (src.get(s) || 0) + 1); }
  return {n:R.size, ids:[...R.keys()], srcs:[...src.entries()].sort((a, b) => b[1] - a[1]).map(([s]) => s)};
}
const bfElseT = (x, what) => `${what} is also in ${x.n} other record${x.n === 1 ? '' : 's'} of this case`;

/* ---------- Domains & addresses ---------- */
/* the reason a link matters, without repeating what it is: “The same TLS certificate — whoever holds its key runs both” gives “whoever holds its key runs both” */
const bfWhy = L => { if(L.length > 1) return 'one owner is likely'; for(const g of L){ const w = String(g.why || ''); if(w.includes(' — ')) return w.split(' — ').slice(1).join(' — '); } return L.length > 1 ? 'one owner is likely' : ''; };
const BF_REL = {'resolves to':'resolve to', 'name server':'use the name server', 'registrar':'use the registrar', 'network':'sit in network', 'hosting':'are hosted by', 'registrant name':'give the registrant name', 'SOA contact':'list the SOA contact', 'registrant org':'give the registrant organisation', 'mail server':'use the mail server'};
function bfDom(c){
  const X = infraIndex(c.id); if(!X.facts.length) return [];
  const F = [], real = X.shared.filter(g => g.strength === 'strong' || g.strength === 'medium'), name = s => s.v;
  /* the same set of names tied by several strong things: one sentence */
  const bySet = new Map(); for(const g of real.filter(g => g.strength === 'strong')){ const k = g.subs.map(name).sort().join('|'); const L = bySet.get(k) || []; L.push(g); bySet.set(k, L); }
  for(const L of [...bySet.values()].sort((a, b) => b.length - a.length || b[0].subs.length - a[0].subs.length).slice(0, 3)){
    const subs = L[0].subs.map(name), rels = [...new Set(L.map(g => g.rel))];
    F.push({str:'strong', act:'ifSub', v:subs[0], label:'show ' + subs[0],
      t:`${bfList(subs.slice(0, 4).map(bfB))}${subs.length > 4 ? ' and ' + (subs.length - 4) + ' more' : ''} share ${rels.length === 1 ? 'the same ' + esc(rels[0]) : rels.length + ' things: ' + bfList(rels.map(esc))}${bfWhy(L) ? ' — ' + esc(bfWhy(L)) : ''}.`, ev:L.length > 1 ? L.length + ' strong links' : 'strong link'}); }
  for(const g of real.filter(g => g.strength === 'medium').sort((a, b) => b.subs.length - a.subs.length).slice(0, 2)){
    const subs = g.subs.map(name), verb = BF_REL[g.rel] || 'share the ' + g.rel;
    F.push({str:'moderate', act:'ifSub', v:g.v, label:'show ' + g.v, ev:(g.caveat ? g.caveat : g.why || '').slice(0, 90),
      t:`${subs.length} ${g.subs.every(s => s.k === 'ip') ? 'addresses' : 'names'} ${esc(verb)} ${bfB(g.v)}${g.first ? ` <span class="t3">(seen ${esc(bfDay(g.first))}${g.last && g.last !== g.first ? ' to ' + esc(bfDay(g.last)) : ''})</span>` : ''}: ${bfList(subs.slice(0, 4).map(s => esc(s)))}${subs.length > 4 ? ' and ' + (subs.length - 4) + ' more' : ''}.`}); }
  /* a name or address the rest of the case also holds */
  const skip = new Set(X.srcs.map(s => s.r.id)), out = [];
  for(const s of X.subjects){ const x = bfElse(c.id, s.v, skip); if(x.n) out.push({s, x}); }
  for(const {s, x} of out.sort((a, b) => b.x.n - a.x.n).slice(0, 2))
    F.push({str:'strong', act:'bfRecs', v:x.ids.join(','), label:'list them', ev:x.srcs.slice(0, 3).join(', '), t:`<span class="ioc">${esc(s.v)}</span> ${bfElseT(x, '').trim()}.`});
  return F;
}
/* ---------- Money ---------- */
function bfMoney(c){
  const X = walletIndex(c.id); if(!X.txs.length) return [];
  const F = [], nm = o => wlOwnerName(X, o), mine = o => X.focus.has(o) ? ' <span class="t3">(in this case)</span>' : '';
  for(const [a, cs] of X.other) F.push({str:'strong', act:'wlOwner', v:X.find ? X.find(a) : a, label:'show it', ev:'same address',
    t:`<span class="ioc">${esc(a.length > 20 ? a.slice(0, 8) + '…' + a.slice(-6) : a)}</span> also turns up in ${bfList(cs.map(id => theCase(id)).filter(Boolean).map(k => bfB(caseNm(k, 30))))}.`});
  const order = {'fan-in':0, peel:1, 'pass-through':2, 'fan-out':3, coinjoin:4}, seen = new Map();
  for(const n of [...X.notes].sort((a, b) => order[a.kind] - order[b.kind])){ const k = seen.get(n.kind) || 0; if(k >= (n.kind === 'pass-through' ? 2 : 1)) continue; seen.set(n.kind, k + 1);
    F.push({str:n.kind === 'fan-in' && X.focus.has(n.o) && n.n >= 5 ? 'strong' : 'moderate', act:n.o ? 'wlOwner' : '', v:n.o || '', label:'show it', ev:{'fan-in':'collection point', 'fan-out':'distribution', 'pass-through':'pass-through', peel:'peel chain', coinjoin:'CoinJoin'}[n.kind],
      t:n.o ? `${bfB(nm(n.o))}${mine(n.o)}: ${esc(bfLc(n.t))}.` : esc(n.t) + '.'}); }
  const groups = [...X.owners.values()].filter(g => g.addrs.length > 1);
  if(groups.length) F.push({str:'strong', act:'wlOwner', v:groups[0].id, label:'show it', ev:'common-input rule',
    t:`${groups.length === 1 ? groups[0].addrs.length + ' addresses were spent together in one transaction' : groups.length + ' groups of addresses were spent together'} — each group is almost certainly one wallet.`});
  /* the case's own wallets that the rest of the case also holds (victim reports, chats) */
  const skip = new Set((X.srcs || []).map(s => s && s.r ? s.r.id : s && s.id ? s.id : s)), out = [];
  for(const w of X.wallets){ if(!X.focus.has(X.find ? X.find(w.a || w.addr || w) : w)) continue; const a = w.a || w.addr || w; const x = bfElse(c.id, a, skip); if(x.n) out.push({a, x}); }
  for(const {a, x} of out.sort((p, q) => q.x.n - p.x.n).slice(0, 1)) F.push({str:'strong', act:'bfRecs', v:x.ids.join(','), label:'list them', ev:x.srcs.slice(0, 3).join(', '), t:`<span class="ioc">${esc(a.length > 20 ? a.slice(0, 8) + '…' + a.slice(-6) : a)}</span> ${bfElseT(x, '').trim()}.`});
  return F;
}
/* ---------- Accounts ---------- */
function bfAcc(c){
  const W = typeof fwIndex === 'function' ? fwIndex(c.id) : null, FWF = W && W.S.length ? fwFindings(W) : [];
  /* a saved page whose bank account or wallet changed between two captures */
  if(typeof chIndex === 'function') for(const g of chIndex(c.id).groups) for(const st of g.steps){ const p = st.d.pay; if(!p) continue; const money = x => !/^(phone|email)$/.test(x.k);
    const add = p.add.filter(money), del = p.del.filter(money); if(!add.length) continue;
    FWF.push({str:'strong', act:'cnJump', v:'pcChanges', label:'see below', ev:(st.a.ts ? E.fmtFull(st.a.ts, tz()).slice(0, 10) : '') + ' → ' + (st.b.ts ? E.fmtFull(st.b.ts, tz()).slice(0, 10) : ''),
      t:`On ${bfB(g.label)} the ${esc(chPayKind(add[0].k))} changed${del.length ? ' from ' + bfB(del[0].v) : ''} to ${bfB(add[0].v)} between two captures — payments now go somewhere else.`}); break; }
  const X = footIndex(c.id); if(!X.accounts.length) return FWF;
  const rank = {together:0, new:1, renamed:2};
  return [...FWF, ...[...X.notes].sort((a, b) => rank[a.kind] - rank[b.kind]).slice(0, 5).map(n => ({str:n.kind === 'renamed' ? 'strong' : 'moderate', act:'cnJump', v:'ftNotes', label:'see below',
    ev:{new:'made just before it shows up', renamed:'earlier name on record', together:'creation dates'}[n.kind], t:esc(n.t) + '.'}))];
}
/* ---------- Active hours ---------- */
function bfHours(c){
  const X = hrIndex(c.id); if(!X.people.length) return [];
  const F = [], P = X.people, idx = x => P.indexOf(x), sure = {high:'strong', medium:'moderate'};
  for(const q of X.pairs.filter(q => q.s >= .82).slice(0, 2)) F.push({str:'moderate', act:'cnJump', v:'hrPairs', label:'see below', ev:Math.round(q.s * 100) + ' % alike',
    t:`${bfB(q.a.who)} and ${bfB(q.b.who)} keep the same hours and the same weekend — one person behind two names, or a team on one shift.`});
  const byTz = new Map(); for(const x of P){ const p = x.prof; if(p.flat || !sure[p.conf]) continue; const k = p.offs.join(',') + (p.winter ? 'w' : ''); const L = byTz.get(k) || []; L.push(x); byTz.set(k, L); }
  for(const L of [...byTz.values()].sort((a, b) => b.length - a.length).slice(0, 2)){ const p = L[0].prof, z = 'UTC' + p.offs.map(hrOff).join(' or ') + (p.winter ? ' in winter' : '');
    F.push({str:L.some(x => x.prof.conf === 'high') ? 'strong' : 'moderate', act:'cnJump', v:'hrP' + idx(L[0]), label:'see below', ev:'the six quietest hours',
      t:`${bfList(L.slice(0, 4).map(x => bfB(x.who)))}${L.length > 4 ? ' and ' + (L.length - 4) + ' more' : ''} ${L.length === 1 ? 'sleeps' : 'sleep'} on ${esc(z)}${p.dst && p.dst.sim > .75 ? p.dst.k === 0 ? ', with no daylight saving' : ', with summer time' : ''}.`}); }
  for(const x of P.filter(x => x.prof.flat).slice(0, 1)) F.push({str:'moderate', act:'cnJump', v:'hrP' + idx(x), label:'see below', ev:'no quiet hours', t:`${bfB(x.who)} posts at every hour of the day — automated, shared by several people, or shift work.`});
  for(const x of P.filter(x => !x.prof.flat && x.prof.work > .55).slice(0, 1)) F.push({str:'moderate', act:'cnJump', v:'hrP' + idx(x), label:'see below', ev:Math.round(x.prof.work * 100) + ' % in working hours', t:`${bfB(x.who)} posts mostly in weekday working hours — posting looks like part of a job.`});
  return F;
}
/* ---------- Chat network: its own rules, in chatnet.js ---------- */
function bfChats(c){
  if(typeof cnStory !== 'function' || !cnIndex(c.id).chats.length) return [];
  const S = cnStory(c.id);
  return cnFindings(S).map(f => ({str:f.str, t:f.t, ev:f.ev, act:f.jump ? 'cnJump' : S.acc.has(f.sel) ? 'cnSel' : '', v:f.jump || f.sel, jump:!f.jump, label:f.jump ? 'see below' : S.acc.has(f.sel) ? 'show ' + S.acc.get(f.sel).name : ''}));
}
/* ---------- Mail: its own rules, in mail.js ---------- */
function bfMail(c){
  if(typeof mailStory !== 'function' || !mailRecs(c.id).length) return [];
  return mailFindings(mailStory(c.id)).map(f => ({str:f.str, t:f.t, ev:f.ev, act:'cnJump', v:f.jump, label:'see below'}));
}
const BF_RULES = {dom:bfDom, money:bfMoney, acc:bfAcc, hours:bfHours, chats:bfChats, mail:bfMail};
function bfFind(area, c){ try{ return (BF_RULES[area] ? BF_RULES[area](c) : []).slice(0, 6); }catch(e){ console.error(e); return []; } }
const bfRecOf = (area, cid) => DB.records.find(r => r.caseId === cid && r.type === 'finding' && (r.tags || []).includes('brief:' + area));

/* the card */
function bfCard(area, c, F){
  F = F || bfFind(area, c); if(!F.length) return '';
  const have = bfRecOf(area, c.id);
  return `<section class="card bf" id="bf-${area}"><header><h3>In short</h3><span class="t3 small">worked out by rules from what is below</span><span class="sp"></span>
      <button class="btn sm" data-act="bfRep" data-v="${area}">${ico(have ? 'pencil' : 'file-plus','sm')}${have ? 'Update in the report' : 'Add to the report'}</button></header>
    <div class="body"><ol class="bf-l">${F.map(f => `<li><span>${f.t}</span><span class="bf-ev"><span class="bf-str ${f.str}">${f.str}</span>${esc(f.ev || '')}${f.act && f.label ? ` · <button class="lnk" data-act="${f.act}" data-v="${esc(f.v)}"${f.jump ? ' data-jump="1"' : ''}>${esc(f.label)}</button>` : ''}</span></li>`).join('')}</ol></div></section>`;
}
/* plain text for the report: the sentences without their markup */
function bfText(h){ const d = new DOMParser().parseFromString('<body>' + h + '</body>', 'text/html'); return d.body.textContent.replace(/\s+/g, ' ').trim(); }
function bfToReport(area){
  const c = theCase(); if(!c) return; const F = bfFind(area, c); if(!F.length) return toast('Nothing to add yet');
  const title = BF_AREA[area] + ' — in short', body = F.map((f, i) => `${i + 1}. ${bfText(f.t)} [${f.str}${f.ev ? ' · ' + f.ev : ''}]`).join('\n') + '\n\nWorked out by rules from the case (Infrastructure → ' + BF_AREA[area] + '); leads to check, not conclusions.';
  let r = bfRecOf(area, c.id); const was = !!r;
  if(r){ r.title = title; r.body = body; r.ents = E.extract(title + '\n' + body); r.ts = Date.now(); }
  else { r = {id:uid('r'), caseId:c.id, type:'finding', title, body, tsRaw:'', tsZone:'explicit', ts:Date.now(), source:'in short', host:'', tags:['brief:' + area, 'in-short'], ents:E.extract(title + '\n' + body), answer:'', addedBy:'You', addedAt:Date.now(), hash:'', pv:1, att:[]}; DB.records.push(r); }
  mutate((was ? 'updated' : 'added') + ' the ' + BF_AREA[area] + ' summary in ' + caseNm(c)); hashRecords().then(renderAll);
  toast(was ? 'Updated in the report' : 'Added to the report', 'Open the report', () => go(caseHash(c.id, 'report')));
}
const BF_ACTS = {
  bfRep:(id, v) => bfToReport(String(v)),
  bfRecs:(id, v) => { UI.facet.ids = String(v).split(',').filter(Boolean); UI.facet.idsLabel = 'records that hold it'; UI.tlMode = 'events'; UI.q = ''; go(caseHash(DB.active, 'timeline')); },
};
