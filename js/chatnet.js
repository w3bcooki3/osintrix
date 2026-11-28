/* ==========================================================================
   Chat network — how posts travel between the Telegram and Discord chats you
   imported, and who moves them (case → Infrastructure → Chat network)
     · what stands out: a few plain sentences, each leading to its detail
     · how posts travelled: the same text in several chats, or from several
       accounts, with its words, grouped by the path it took (which chat had it
       first, how long the others took), forwarded or pasted
     · accounts: one row per account across the chats, with its signals —
       made just before posting, renamed, first with shared posts, the same
       words as other accounts
     · chats and sources: what each chat holds, and the channels forwarded from
   And for every account number (Telegram or Discord): the names it went by, when.
   Built from what the exports recorded; nothing is looked up.
   ========================================================================== */
const CN = {key:'', v:null}, CN_PUSH_MIN = 15;
const cnRecs = caseId => DB.records.filter(r => r.chatnet && (!caseId || r.caseId === caseId) && theCase(r.caseId) && !theCase(r.caseId).stash);
const cnSrcKey = s => s[0] ? 'id:' + s[0] : 'name:' + String(s[1]).toLowerCase();
function cnIndex(caseId){
  const key = caseId + ':' + rev; if(CN.key === key) return CN.v;
  const R = cnRecs(caseId), chats = R.map(r => ({r, name:r.chatnet.chat, app:r.chatnet.app, n:r.chatnet.msgs.length}));
  /* sources */
  const S = new Map();
  R.forEach((r, ci) => { const N = r.chatnet; for(const m of N.msgs){ if(m[2] < 0) continue; const s = N.srcs[m[2]], k = cnSrcKey(s); let x = S.get(k);
    if(!x){ x = {k, id:s[0], name:s[1], n:0, chats:new Map(), first:m[0], last:m[0]}; S.set(k, x); } x.n++; x.chats.set(ci, (x.chats.get(ci) || 0) + 1); x.first = Math.min(x.first, m[0]); x.last = Math.max(x.last, m[0]); } });
  /* the same sources in other cases */
  const elsewhere = new Map(); for(const r of cnRecs('')) if(r.caseId !== caseId) for(const s of r.chatnet.srcs){ const k = cnSrcKey(s); if(!elsewhere.has(k)) elsewhere.set(k, new Set()); elsewhere.get(k).add(r.caseId); }
  const sources = [...S.values()].map(x => ({...x, other:[...(elsewhere.get(x.k) || [])]})).sort((a, b) => b.chats.size - a.chats.size || b.n - a.n);
  /* coordinated pushes: one text in two or more chats, first appearances close together */
  const byFp = new Map();
  R.forEach((r, ci) => { const N = r.chatnet; for(const m of N.msgs){ if(!m[3]) continue; let x = byFp.get(m[3]); if(!x){ x = []; byFp.set(m[3], x); } x.push({ci, t:m[0], a:N.authors[m[1]], src:m[2] >= 0 ? N.srcs[m[2]][1] : ''}); } });
  const pushes = [], copy = [];
  for(const [fp, L] of byFp){
    const firstIn = new Map(); for(const x of L) if(!firstIn.has(x.ci) || x.t < firstIn.get(x.ci).t) firstIn.set(x.ci, x);
    if(firstIn.size >= 2){ const F = [...firstIn.values()].sort((a, b) => a.t - b.t), spread = F[F.length - 1].t - F[0].t, src = F.find(x => x.src);
      pushes.push({fp, chats:F, spread, fast:spread <= CN_PUSH_MIN * 60000, src:src ? src.src : '', forwarded:F.filter(x => x.src).length, copied:F.filter(x => !x.src).length, rec:R[F[0].ci]}); }
    const by = new Map(); for(const x of L) if(!x.src){ const ak = x.a[0] || 'name:' + x.a[1]; if(!by.has(ak)) by.set(ak, x); }
    if(by.size >= 2) copy.push({fp, accounts:[...by.values()].sort((a, b) => a.t - b.t), chats:new Set([...by.values()].map(x => x.ci)).size, spread:Math.max(...[...by.values()].map(x => x.t)) - Math.min(...[...by.values()].map(x => x.t))});
  }
  pushes.sort((a, b) => b.fast - a.fast || b.chats.length - a.chats.length || a.spread - b.spread);
  copy.sort((a, b) => b.accounts.length - a.accounts.length || a.spread - b.spread);
  /* who posts first: for each chat, how often it had a shared post before the others */
  const leads = new Map(); for(const p of pushes) leads.set(p.chats[0].ci, (leads.get(p.chats[0].ci) || 0) + 1);
  /* clusters: chats that share at least a third of their sources */
  const setOf = ci => new Set(sources.filter(s => s.chats.has(ci)).map(s => s.k)), sets = chats.map((c, i) => setOf(i)), par = chats.map((c, i) => i), find = i => par[i] === i ? i : (par[i] = find(par[i]));
  const pairs = []; for(let i = 0; i < chats.length; i++) for(let j = i + 1; j < chats.length; j++){ const A = sets[i], B = sets[j]; if(!A.size || !B.size) continue; let inter = 0; for(const k of A) if(B.has(k)) inter++; const jac = inter / (A.size + B.size - inter); if(jac >= 1 / 3){ par[find(i)] = find(j); pairs.push([i, j, jac, inter]); } }
  const groups = new Map(); chats.forEach((c, i) => { const g = find(i); if(!groups.has(g)) groups.set(g, []); groups.get(g).push(i); });
  const clusters = [...groups.values()].filter(g => g.length >= 2).map(g => ({chats:g, shared:sources.filter(s => g.filter(i => s.chats.has(i)).length >= 2).slice(0, 8)}));
  return CN.key = key, CN.v = {chats, sources, pushes, copy, leads, clusters, pairs};
}
/* ---------- names over time, for one account number ---------- */
function cnNames(k){
  const {k:kind, v} = entSplit(k); if(!/^(tgid|dcid)$/.test(kind)) return [];
  const app = kind === 'tgid' ? 'Telegram' : 'Discord', out = [];
  for(const r of DB.records){ const A = r.chatAuthor; if(!A || A.app !== app || A.id !== v) continue;
    for(const n of A.names || []) out.push({name:n.name, uname:n.uname, first:n.first, last:n.last, chat:A.chat, caseId:r.caseId, rec:r.id}); }
  /* one row per name: its whole span, and where it was seen */
  const by = new Map(); for(const x of out){ const key = x.name + '\u0000' + (x.uname || ''); const y = by.get(key); if(!y) by.set(key, {...x, chats:new Set([x.chat]), cases:new Set([x.caseId])}); else { y.first = Math.min(y.first, x.first); y.last = Math.max(y.last, x.last); y.chats.add(x.chat); y.cases.add(x.caseId); } }
  return [...by.values()].sort((a, b) => a.first - b.first);
}
function cnNamesHtml(k){
  const L = cnNames(k); if(!L.length) return '';
  const d = t => esc(E.fmtDate(t, tz()));
  return `<div class="isec"><h4>Names over time <span class="t3">${L.length > 1 ? L.length + ' names — the account number stayed the same' : 'one name seen'}</span></h4><ol class="cn-nh">${L.map((x, i) => `<li${i === L.length - 1 ? ' class="now"' : ''}><b>${esc(x.name)}</b>${x.uname && x.uname !== x.name ? ` <span class="t3">(${esc(x.uname)})</span>` : ''}<small>${d(x.first)}${x.last > x.first ? ' – ' + d(x.last) : ''} · ${esc([...x.chats].slice(0, 2).join(', '))}${x.chats.size > 2 ? ' +' + (x.chats.size - 2) : ''}${x.cases.size > 1 ? ' · ' + x.cases.size + ' cases' : ''}</small></li>`).join('')}</ol>
    ${L.length > 1 ? '<p class="t3 small" style="margin:6px 0 0">Names come from the exports you imported, as each recorded them; a rename between two exports shows here.</p>' : ''}</div>`;
}
/* every account number in a case that went by more than one name */
function cnRenamed(caseId){ const ids = new Map(); for(const r of DB.records){ if(r.caseId !== caseId || !r.chatAuthor || !r.chatAuthor.id) continue; const k = (r.chatAuthor.app === 'Telegram' ? 'tgid:' : 'dcid:') + r.chatAuthor.id; ids.set(k, 1); }
  return [...ids.keys()].map(k => ({k, L:cnNames(k)})).filter(x => x.L.length > 1).sort((a, b) => b.L.length - a.L.length); }

/* ---------- the brief and the connections ----------
   Everything below is worked out by rules from the exports: who forwards whom, who pastes whose words, how fast,
   which accounts are new or renamed, and what each account names — and where those names turn up elsewhere. */
const CN2 = {key:'', v:null}, CN_KINDS = new Set(['ipv4','ipv6','hostport','domain','url','email','handle','social','phone','btc','eth','trx','xmr','ltc','sol','doge','iban','onion']);
const cnAk = (app, a) => a && a[0] ? app + ':' + a[0] : app + ':name:' + String(a ? a[1] : '?').toLowerCase();
const cnDur = ms => ms < 60000 ? Math.max(1, Math.round(ms / 1000)) + ' s' : ms < 3600000 ? Math.round(ms / 60000) + ' min' : ms < 864e5 ? (ms / 3600000).toFixed(1).replace(/\.0$/, '') + ' h' : Math.round(ms / 864e5) + ' days';
const cnMed = L => { const s = [...L].sort((a, b) => a - b); return s.length ? s[(s.length - 1) >> 1] : 0; };
const cnSpan = L => { if(!L.length) return ''; const a = cnDur(Math.min(...L)), b = cnDur(Math.max(...L)); if(a === b) return a; const [na, ua] = a.split(' '), [nb, ub] = b.split(' '); return ua === ub ? na + '–' + nb + ' ' + ub : a + '–' + b; };
const cnKl = (k, n) => { const l = E.LABEL[k] || k, w = /^[A-Z][a-z]/.test(l) ? l[0].toLowerCase() + l.slice(1) : l; return n > 1 && !/s$/.test(w) ? w + 's' : w; };
const cnKind = k => /guild/i.test(k || '') ? 'server channel' : String(k || '');
const cnPublic = k => /public|guild|channel/i.test(k || '') && !/private/i.test(k || '');
/* the messages, read back from an author's record */
function cnMsgsOf(r){
  const out = [];
  for(const part of String(r.body || '').replace(/\n+… [\d,.\s]+more messages not kept[\s\S]*$/, '').split(/\n(?=\[\d{4}-\d\d-\d\d \d\d:\d\d UTC\])/)){
    const m = /^\[(\d{4}-\d\d-\d\d \d\d:\d\d) UTC\](?: \(forwarded from ([^\n]*?)\))? ([\s\S]*)$/.exec(part.trim());
    if(m) out.push({t:Date.parse(m[1].replace(' ', 'T') + ':00Z'), fwd:m[2] || '', text:m[3].trim()}); }
  return out;
}
function cnStory(caseId){
  const key = caseId + ':' + rev; if(CN2.key === key) return CN2.v;
  const X = cnIndex(caseId), R = X.chats.map(c => c.r), ciOf = new Map(X.chats.map((c, i) => [c.name, i]));
  /* accounts, across the chats */
  const acc = new Map();
  R.forEach((r, ci) => { const N = r.chatnet; for(const m of N.msgs){ const a = N.authors[m[1]] || ['', '?'], k = cnAk(N.app, a); let x = acc.get(k);
    if(!x){ x = {k, app:N.app, id:a[0] || '', name:a[1], chats:new Map(), n:0, first:m[0], last:m[0], recs:[], msgs:[], ents:new Map()}; acc.set(k, x); }
    x.n++; x.chats.set(ci, (x.chats.get(ci) || 0) + 1); if(m[0] >= x.last){ x.last = m[0]; x.name = a[1]; } if(m[0] < x.first) x.first = m[0]; } });
  for(const x of acc.values()){ x.home = [...x.chats.entries()].sort((a, b) => b[1] - a[1])[0][0]; x.chan = !x.id && cnPublic(X.chats[x.home].r.chatnet.kind) && x.name.toLowerCase() === X.chats[x.home].name.toLowerCase(); }
  for(const r of DB.records){ const A = r.chatAuthor; if(r.caseId !== caseId || !A) continue;
    const x = A.id ? acc.get(A.app + ':' + A.id) : (A.names || []).map(n => acc.get(A.app + ':name:' + String(n.name).toLowerCase())).find(Boolean); if(!x) continue;
    x.recs.push(r); const ci = ciOf.has(A.chat) ? ciOf.get(A.chat) : x.home; for(const m of cnMsgsOf(r)) x.msgs.push({...m, ci, fp:chatFp(m.text), a:x.k});
    for(const e of r.ents) if(CN_KINDS.has(e.k)) x.ents.set(e.k + ':' + e.v, e); }
  /* shared posts: one text in two or more chats, or from two or more accounts */
  const byFp = new Map();
  R.forEach((r, ci) => { const N = r.chatnet; for(const m of N.msgs){ if(!m[3]) continue; const a = N.authors[m[1]] || ['', '?']; let L = byFp.get(m[3]); if(!L) byFp.set(m[3], L = []);
    L.push({ci, t:m[0], ak:cnAk(N.app, a), src:m[2] >= 0 ? N.srcs[m[2]][1] : ''}); } });
  const posts = [];
  for(const [fp, L] of byFp){ L.sort((a, b) => a.t - b.t); const nc = new Set(L.map(x => x.ci)).size, na = new Set(L.map(x => x.ak)).size; if(nc >= 2 || na >= 2) posts.push({fp, hits:L, chats:nc}); }
  const shared = new Map(posts.map(p => [p.fp, p]));
  for(const x of acc.values()) for(const m of x.msgs){ const p = m.fp && shared.get(m.fp); m.copy = !!m.fwd || !!(p && p.hits[0].ak !== x.k); }
  /* who a forward comes from: the channel's own account when its chat was imported, or the source by name */
  const srcNode = (name, app) => { const lc = String(name).toLowerCase(); for(const x of acc.values()) if(!x.id && x.app === app && x.name.toLowerCase() === lc) return x.k; return 'src:' + lc; };
  const ext = new Map(), L = new Map(), link = (from, to, k, ci, lag) => { if(from === to) return; const id = from + '>' + to + '>' + k; let l = L.get(id); if(!l) L.set(id, l = {from, to, k, ci, n:0, lags:[]}); l.n++; if(lag != null && lag >= 0) l.lags.push(lag); };
  R.forEach((r, ci) => { const N = r.chatnet; for(const m of N.msgs){ if(m[2] < 0) continue; const sn = N.srcs[m[2]][1], from = srcNode(sn, N.app), to = cnAk(N.app, N.authors[m[1]] || ['', '?']);
    if(from.startsWith('src:')){ let e = ext.get(from); if(!e) ext.set(from, e = {k:from, name:sn, ext:true, n:0}); e.n++; }
    const p = m[3] && shared.get(m[3]), o = p && p.hits.find(h => h.ak === from); link(from, to, 'fw', ci, o ? m[0] - o.t : null); } });
  for(const p of posts){ const h0 = p.hits[0], origin = h0.src ? srcNode(h0.src, X.chats[h0.ci].app) : h0.ak, pasters = [];
    for(const h of p.hits.slice(1)) if(!h.src && h.ak !== origin && h.ak !== h0.ak){ link(origin, h.ak, 'cp', h.ci, h.t - h0.t); pasters.push(h); }
    for(let i = 1; i < pasters.length; i++){ const a = pasters[i - 1], b = pasters[i]; if(a.ak !== b.ak) link(a.ak < b.ak ? a.ak : b.ak, a.ak < b.ak ? b.ak : a.ak, 'pair', b.ci, b.t - a.t); } }
  const links = [...L.values()].filter(l => l.k !== 'pair' || l.n >= 1).sort((a, b) => b.n - a.n);
  /* signals */
  const fresh = new Map((typeof cnFresh === 'function' ? cnFresh(caseId) : []).map(x => ['Discord:' + x.A.id, x]));
  const renamed = new Map(cnRenamed(caseId).map(x => [(x.k.startsWith('tgid:') ? 'Telegram:' : 'Discord:') + entSplit(x.k).v, x.L]));
  for(const x of acc.values()){ x.fresh = fresh.get(x.k) || null; x.renamed = renamed.get(x.k) || null; if(x.renamed) x.name = x.renamed[x.renamed.length - 1].name; x.ent = x.id ? (x.app === 'Telegram' ? 'tgid:' : 'dcid:') + x.id : '';
    x.own = x.msgs.filter(m => !m.copy).sort((a, b) => a.t - b.t); x.ln = links.filter(l => l.from === x.k || l.to === x.k).length;
    x.score = x.ln * 3 + (x.fresh ? 3 : 0) + (x.renamed ? 2 : 0) + Math.min(3, x.ents.size) + (x.chan ? 2 : 0); }
  /* what the chats name: who said it first, in their own words, and where else it turns up */
  const G = typeof globalEnts === 'function' ? globalEnts() : new Map(), named = new Map();
  for(const x of acc.values()) for(const [id, e] of x.ents){ const lc = String(e.v).toLowerCase(); const m = x.own.find(m => m.text.toLowerCase().includes(lc)) || x.msgs.find(m => m.text.toLowerCase().includes(lc)); if(!m) continue;
    const y = named.get(id); if(!y || m.t < y.m.t) named.set(id, {id, e, x, m}); }
  for(const y of named.values()){ const g = G.get(y.id), recs = g ? g.recs.filter(r => r.caseId === caseId && !r.chatAuthor && !r.chatnet) : [];
    const src = new Map(); for(const r of recs){ const s = String(r.source || r.type || 'record').replace(/^posts:.*/, 'chat').slice(0, 28); src.set(s, (src.get(s) || 0) + 1); }
    y.recs = recs; y.srcs = [...src.entries()].sort((a, b) => b[1] - a[1]); y.cases = g ? [...g.cases].filter(c => c !== caseId && theCase(c)) : []; }
  const names = [...named.values()].sort((a, b) => a.m.t - b.m.t);
  const accounts = [...acc.values()].sort((a, b) => b.score - a.score || b.n - a.n);
  let t0 = Infinity, t1 = -Infinity; for(const x of acc.values()){ t0 = Math.min(t0, x.first); t1 = Math.max(t1, x.last); }
  return CN2.key = key, CN2.v = {X, acc, accounts, posts, links, ext:[...ext.values()], names, t0, t1};
}
const cnNm = (S, k) => { const x = S.acc.get(k); if(x) return x.name; const e = S.ext.find(e => e.k === k); return e ? e.name : k.replace(/^src:/, ''); };
const cnChat = (S, ci) => S.X.chats[ci].name;
const srcOf = (S, h) => { const lc = String(h.src).toLowerCase(); for(const x of S.acc.values()) if(!x.id && x.name.toLowerCase() === lc) return x.k; return 'src:' + lc; };
const cnLag = l => !l.lags.length ? '' : Math.max(...l.lags) <= 90000 ? 'each within ' + cnDur(Math.max(60000, Math.max(...l.lags))) : cnSpan(l.lags) + ' later';
/* the findings: a few sentences, each with how sure it is and where to look */
function cnFindings(S){
  const F = [], X = S.X, b = t => '<b>' + esc(t) + '</b>', A = k => S.acc.get(k), list = L => L.length < 3 ? L.join(' and ') : L.slice(0, -1).join(', ') + ' and ' + L[L.length - 1];
  for(const l of S.links.filter(l => l.k === 'fw' && A(l.from) && A(l.from).chan)){ const src = A(l.from), of = src.n, med = cnMed(l.lags), r = l.n / of;
    if(l.n < 3 || r < .6 || !l.lags.length || med > 600000) continue;
    F.push({str:r >= .8 && l.n >= 5 ? 'strong' : 'moderate', sel:l.to, ev:`${l.n} of ${of} posts · ${cnLag(l)}`,
      t:`${r >= .99 ? 'Every post' : l.n + ' of the ' + of + ' posts'} of the channel ${b(src.name)} turn${r >= .99 ? 's' : ''} up in ${b(cnChat(S, l.ci))} ${med <= 90000 ? 'a minute later' : 'within ' + cnDur(med)}, forwarded by ${b(cnNm(S, l.to))} — the group sees the channel as it goes out, a sign the same people run both.`}); }
  const byOrigin = new Map(); for(const l of S.links.filter(l => l.k === 'cp')){ const g = byOrigin.get(l.from) || []; g.push(l); byOrigin.set(l.from, g); }
  for(const g of byOrigin.values()){ if(g.length < 2 && !(g[0] && A(g[0].to) && A(g[0].to).fresh)) continue; const P = g.map(l => A(l.to)).filter(Boolean), fr = P.filter(x => x.fresh), n = Math.max(...g.map(l => l.n));
    F.push({str:fr.length === P.length && P.length >= 2 && n >= 2 ? 'strong' : 'moderate', sel:g[0].to, ev:`${n} post${n === 1 ? '' : 's'} · ${cnSpan(g.flatMap(l => l.lags))} after the original`,
      t:`${list(P.map(x => b(x.name)))} paste${P.length === 1 ? 's' : ''} ${b(cnNm(S, g[0].from))}’s posts into ${list([...new Set(g.map(l => l.ci))].map(ci => b(cnChat(S, ci))))} word for word${P.length > 1 ? ', minutes apart' : ''}${fr.length ? `; ${fr.length === P.length && P.length > 1 ? 'both accounts were' : list(fr.map(x => esc(x.name))) + (fr.length === 1 ? ' was' : ' were')} made days before posting (${fr.map(x => fxAgo(x.fresh.gap)).join(' and ')})` : ''}.`}); }
  const wide = [...S.posts].sort((a, b) => b.chats - a.chats || b.hits.length - a.hits.length)[0];
  if(wide && wide.chats >= 3){ const R = []; for(const h of wide.hits) if(!R.some(r => r.ci === h.ci)) R.push(h);
    F.push({str:'strong', jump:'cnSpread', sel:wide.hits[0].ak, ev:`${wide.hits.length} copies`, t:`A post from ${b(cnNm(S, wide.hits[0].src ? srcOf(S, wide.hits[0]) : wide.hits[0].ak))} reached ${wide.chats} chats in ${cnDur(Math.max(60000, R[R.length - 1].t - R[0].t))}: ${R.map((h, i) => b(cnChat(S, h.ci)) + (i ? ` <span class="t3">(+${cnDur(h.t - R[0].t)})</span>` : '')).join(' → ')}.`}); }
  const pv = new Map(); for(const y of S.names){ if(cnPublic(S.X.chats[y.m.ci].r.chatnet.kind) || y.m.copy) continue; const g = pv.get(y.m.ci) || []; g.push(y); pv.set(y.m.ci, g); }
  for(const [ci, Y] of pv){ const kinds = new Map(); for(const y of Y) kinds.set(y.e.k, (kinds.get(y.e.k) || 0) + 1); const also = Y.filter(y => y.recs.length);
    F.push({str:'strong', sel:Y[0].x.k, jump:'cnNames', ev:'their own words', t:`The private group ${b(cnChat(S, +ci))} names ${list([...kinds].map(([k, n]) => n + ' ' + cnKl(k, n)))}${also.length ? ` — ${also.length === 1 ? '1 of them turns' : also.length + ' of them turn'} up elsewhere in this case` : ''}.`}); }
  for(const y of S.names.filter(y => y.recs.length).sort((a, b) => b.recs.length - a.recs.length).slice(0, 2))
    F.push({str:'strong', sel:y.x.k, jump:'cnNames', ev:y.srcs.slice(0, 3).map(([s]) => s).join(', '), t:`<span class="ioc">${esc(y.e.v)}</span>, named ${y.x.chan ? 'in the channel ' + b(y.x.name) : 'by ' + b(y.x.name) + ' in ' + b(cnChat(S, y.m.ci))}, is also in ${y.recs.length} other record${y.recs.length === 1 ? '' : 's'} of this case${y.cases.length ? ' and in ' + y.cases.length + ' other case' + (y.cases.length > 1 ? 's' : '') : ''}.`});
  const inF = new Set(F.map(f => f.sel));
  for(const x of S.accounts.filter(x => x.fresh && !inF.has(x.k)).slice(0, 2)) F.push({str:'moderate', sel:x.k, ev:'date inside the Discord ID', t:`${b(x.name)} was made ${fxAgo(x.fresh.gap)} before its first message here.`});
  for(const x of S.accounts.filter(x => x.renamed).slice(0, 2)) F.push({str:'strong', sel:x.k, ev:'same account number', t:`${x.renamed.map(n => b(n.name)).join(' → ')}: one account, ${x.renamed.length} names.`});
  return F.slice(0, 6);
}
/* what an account does here, in sentences */
function cnDoes(S, x){
  const D = [], b = t => '<b>' + esc(t) + '</b>', out = S.links.filter(l => l.from === x.k), inn = S.links.filter(l => l.to === x.k), d = t => esc(E.fmtDate(t, tz()));
  if(x.chan) D.push(['radio', `Posts as a channel: ${x.n} post${x.n === 1 ? '' : 's'}, ${d(x.first)}${d(x.last) !== d(x.first) ? ' to ' + d(x.last) : ''}.`]);
  for(const l of out){ if(l.k === 'fw') D.push(['share-2', `${l.n} of its posts were forwarded into ${b(cnChat(S, l.ci))} by ${b(cnNm(S, l.to))}${l.lags.length ? ', ' + cnLag(l) : ''}.`]);
    else if(l.k === 'cp') D.push(['copy', `${b(cnNm(S, l.to))} pasted ${l.n} of its posts into ${b(cnChat(S, l.ci))}, ${cnSpan(l.lags)} later.`]); }
  for(const l of inn){ if(l.k === 'fw'){ const src = S.acc.get(l.from); D.push(['share-2', `Forwarded ${src ? l.n + ' of ' + b(src.name) + '’s ' + src.n + ' posts' : l.n + ' posts from ' + b(cnNm(S, l.from))} into ${b(cnChat(S, l.ci))}${l.lags.length ? ', ' + cnLag(l) : ''}.`]); }
    else if(l.k === 'cp') D.push(['copy', `Pasted ${l.n} of ${b(cnNm(S, l.from))}’s posts into ${b(cnChat(S, l.ci))} word for word, ${cnSpan(l.lags)} later — not forwarded.`]); }
  for(const l of S.links.filter(l => l.k === 'pair' && (l.from === x.k || l.to === x.k))) D.push(['users', `Posted the same ${l.n === 1 ? 'post' : l.n + ' posts'} as ${b(cnNm(S, l.from === x.k ? l.to : l.from))}, ${cnSpan(l.lags)} apart.`]);
  if(x.fresh) D.push(['triangle-alert', `Account made ${esc(E.fmtDate(x.fresh.t, tz()))}, ${fxAgo(x.fresh.gap)} before its first message here.`]);
  if(x.renamed) D.push(['user', `Went by ${x.renamed.map(n => b(n.name)).join(' → ')}; the account number stayed <span class="mono">${esc(x.id)}</span>.`]);
  if(!out.length && !inn.length && !S.links.some(l => l.k === 'pair' && (l.from === x.k || l.to === x.k))) D.push(['info', 'No link to another account: their words appear nowhere else in these chats.']);
  return D;
}
/* the one line on a card */
function cnRole(S, x){
  const inn = S.links.filter(l => l.to === x.k), out = S.links.filter(l => l.from === x.k && l.k !== 'pair'), P = [];
  if(out.length){ const n = new Set(out.map(l => l.to)).size; P.push(`Repeated by ${n} account${n === 1 ? '' : 's'}`); }
  const fw = inn.find(l => l.k === 'fw'), cp = inn.find(l => l.k === 'cp');
  if(fw) P.push(`Forwards ${cnNm(S, fw.from)} (${fw.n})`); if(cp) P.push(`Pastes ${cnNm(S, cp.from)}’s posts (${cp.n})`);
  if(P.length < 2 && x.ents.size){ const k = new Map(); for(const e of x.ents.values()) k.set(e.k, (k.get(e.k) || 0) + 1); P.push('Names ' + [...k].slice(0, 2).map(([kk, n]) => n + ' ' + cnKl(kk, n)).join(', ')); }
  return P.slice(0, 2).join('; ') || (x.own.length ? `${x.own.length} message${x.own.length === 1 ? '' : 's'} in their own words` : `Only forwards and copies (${x.n})`);
}
const cnSig = x => [x.chan ? '<span class="chip sq">channel</span>' : '', x.fresh ? `<span class="chip amber sq">new account · ${fxAgo(x.fresh.gap)}</span>` : '', x.renamed ? '<span class="chip sq">renamed</span>' : ''].join('');

/* ---------- the view ---------- */
const CN_UI = {sel:'', all:new Set(), seen:''};
function cnDossier(S, k){
  const x = S.acc.get(k); if(!x) return '<p class="t3" style="padding:16px;margin:0">Pick an account in the picture to see what it does here.</p>';
  const ties = S.links.filter(l => l.from === k || l.to === k), d = t => esc(E.fmtFull(t, tz()).slice(0, 16)), mine = x.own;
  return `<div class="cn-dh"><h3>${esc(x.name)}</h3><div class="cn-ds">${cnSig(x)}</div><div class="t3 small">${esc(x.app)}${x.chan ? ' channel' : x.id ? ' · account <span class="mono">' + esc(x.id) + '</span>' : ''} · ${x.n} message${x.n === 1 ? '' : 's'} in ${[...x.chats.keys()].map(ci => `<span class="cn-cd cn-k${ci % 6}"></span>${esc(cnChat(S, ci))}`).join(', ')}</div>
      <div class="cn-da">${x.ent ? `<button class="btn sm" data-act="selEnt" data-id="${esc(x.ent)}">${ico('user','sm')}The account</button>` : ''}${x.recs[0] ? `<button class="btn sm ghost" data-act="selRec" data-id="${esc(x.recs[0].id)}">${ico('file-text','sm')}Their messages</button>` : ''}</div></div>
    <section><h4>What they do here</h4><ul class="cn-does">${cnDoes(S, x).map(([i, t]) => `<li>${ico(i,'sm')}<span>${t}</span></li>`).join('')}</ul></section>
    ${ties.length ? `<section><h4>Tied to</h4>${ties.map(l => { const o = l.from === k ? l.to : l.from; return `<button class="cn-tie" ${S.acc.has(o) ? `data-act="cnSel" data-v="${esc(o)}"` : 'disabled'}><span class="cn-ln ${l.k}"></span><b>${esc(cnNm(S, o))}</b><small>${l.k === 'fw' ? (l.from === k ? 'forwarded its posts' : 'forwarded from') : l.k === 'cp' ? (l.from === k ? 'pasted its words' : 'pasted from') : 'same words'} · ${l.n} post${l.n === 1 ? '' : 's'}${l.lags.length ? ' · ' + (l.k === 'fw' ? cnLag(l) : cnSpan(l.lags) + (l.k === 'pair' ? ' apart' : ' later')) : ''}</small></button>`; }).join('')}</section>` : ''}
    ${x.ents.size ? `<section><h4>What they name</h4><div class="cn-nm">${[...x.ents.values()].map(e => `<button class="ioc" data-act="selEnt" data-id="${esc(e.k + ':' + e.v)}" title="${esc(E.LABEL[e.k] || e.k)}">${esc(e.v)}</button>`).join('')}</div></section>` : ''}
    <section><h4>In their own words <span>· ${mine.length} of ${x.n}${mine.length < x.n ? ', copies left out' : ''}</span></h4><div class="cn-said">${mine.slice(0, 12).map(m => `<div class="cn-q"><span>${cnHl(m.text, x)}</span><small>${d(m.t)} · ${esc(cnChat(S, m.ci))}</small></div>`).join('') || '<span class="t3">Only copies of other posts.</span>'}${mine.length > 12 ? `<p class="t3 small" style="margin:4px 0 0">${mine.length - 12} more in their record.</p>` : ''}</div></section>`;
}
/* the names an account's messages hold, marked in its text */
function cnHl(t, x){ let h = esc(t); const V = [...(x ? x.ents.values() : [])].map(e => esc(e.v)).filter(v => v.length > 3).sort((a, b) => b.length - a.length);
  for(const v of V){ const i = h.toLowerCase().indexOf(v.toLowerCase()); if(i >= 0 && !/<[^>]*$/.test(h.slice(0, i))) h = h.slice(0, i) + '<span class="ioc">' + h.slice(i, i + v.length) + '</span>' + h.slice(i + v.length); }
  return h; }
function cnGraph(S){
  const X = S.X, hubs = new Map(); for(const l of S.links) if(l.k !== 'pair'){ const f = S.acc.get(l.from); const ci = f ? f.home : -1; hubs.set(ci, (hubs.get(ci) || 0) + l.n); }
  const order = X.chats.map((c, i) => i).sort((a, b) => (hubs.get(b) || 0) - (hubs.get(a) || 0)), hub = order[0], rest = order.slice(1);
  const cols = X.chats.length === 3 ? [rest[0], hub, rest[1]] : X.chats.length === 2 ? [hub, rest[0]] : order;
  const room = ci => { const all = S.accounts.filter(x => x.home === ci), show = CN_UI.all.has(ci) ? all : all.filter((x, i) => i < 6 || x.ln);
    const pairs = S.links.filter(l => l.k === 'pair');
    return `<div class="cn-room${ci === hub && cols.length === 3 ? ' mid' : ''} cn-k${ci % 6}"><h4><span class="cn-cd"></span>${esc(X.chats[ci].name)}</h4><div class="cn-rk">${esc(X.chats[ci].app)} ${esc(cnKind(X.chats[ci].r.chatnet.kind))} · ${X.chats[ci].n.toLocaleString()} messages</div>
      ${show.map(x => { const same = S.links.filter(l => l.to === x.k && S.acc.get(l.from) && S.acc.get(l.from).home === x.home && l.k !== 'pair'), pr = pairs.filter(l => l.from === x.k && S.acc.get(l.to) && S.acc.get(l.to).home === x.home), xr = S.links.filter(l => l.to === x.k && l.k !== 'pair' && !(S.acc.get(l.from) && S.acc.get(l.from).home === x.home));
        return `<button class="cn-pp${x.k === CN_UI.sel ? ' sel' : ''}" data-act="cnSel" data-v="${esc(x.k)}" data-k="${esc(x.k)}"><b>${esc(x.name)}</b><span class="cn-role">${esc(cnRole(S, x))}</span><small>${esc(x.app)}${x.chan ? ' channel' : ''} · ${x.n} message${x.n === 1 ? '' : 's'}${x.chats.size > 1 ? ' · also in ' + [...x.chats.keys()].filter(c => c !== x.home).map(c => esc(X.chats[c].name)).join(', ') : ''}</small>${cnSig(x) ? `<span class="cn-sg">${cnSig(x)}</span>` : ''}
          ${xr.map(l => `<span class="cn-xr"><span class="cn-ln ${l.k}"></span>${l.k === 'fw' ? 'forwards' : 'pastes'} ${esc(cnNm(S, l.from))} · ${l.n}</span>`).join('')}</button>
          ${[...same.map(l => `<div class="cn-pair"><b>${l.k === 'fw' ? 'forwards' : 'pastes'} ${esc(cnNm(S, l.from))}</b>${l.n} post${l.n === 1 ? '' : 's'}${l.lags.length ? ', ' + cnSpan(l.lags) + ' later' : ''}</div>`), ...pr.map(l => `<div class="cn-pair" data-pair="${esc(l.from)} ${esc(l.to)}"><b>same ${l.n === 1 ? 'post' : l.n + ' posts'} as ${esc(cnNm(S, l.to))}</b>${cnSpan(l.lags)} apart, both pasted</div>`)].join('')}`; }).join('')}
      ${all.length > show.length ? `<button class="lnk cn-more" data-act="cnAll" data-v="${ci}">${all.length - show.length} more with no links</button>` : ''}</div>`; };
  const ext = S.ext.length ? `<div class="cn-room cn-ext"><h4>Forwarded from</h4><div class="cn-rk">sources not imported</div>${S.ext.map(e => `<div class="cn-pp" data-k="${esc(e.k)}"><b>${esc(e.name)}</b><small>${e.n} forward${e.n === 1 ? '' : 's'} into your chats</small></div>`).join('')}</div>` : '';
  const n = cols.length + (ext ? 1 : 0);
  return `<div class="cn-g" id="cnG"><svg class="cn-w" id="cnW" aria-hidden="true"></svg><div class="cn-rooms" style="--n:${Math.min(n, 4)}">${ext}${cols.map(room).join('')}</div></div>`;
}
/* the lines between rooms: drawn once the rooms are laid out */
function cnWire(){
  const g = document.getElementById('cnG'), S = CN2.v; if(!g || !S) return; const W = document.getElementById('cnW'), R = g.getBoundingClientRect();
  g.querySelectorAll('.cn-wl').forEach(n => n.remove()); if(getComputedStyle(W).display === 'none'){ W.innerHTML = ''; return; }
  const card = k => g.querySelector(`.cn-pp[data-k="${CSS.escape(k)}"]`), sel = CN_UI.sel, placed = [], paths = [];
  for(const l of S.links){ const a = card(l.from), b = card(l.to); if(!a || !b || a.parentElement === b.parentElement) continue;
    const A = a.getBoundingClientRect(), B = b.getBoundingClientRect(), on = !sel || l.from === sel || l.to === sel, left = B.left < A.left;
    const x1 = (left ? A.left : A.right) - R.left, x2 = (left ? B.right : B.left) - R.left, y1 = A.top + Math.min(A.height / 2, 30) - R.top, y2 = B.top + Math.min(B.height / 2, 30) - R.top, c = (x1 + x2) / 2;
    paths.push(`<path class="cn-wp ${l.k}${on ? '' : ' dim'}" d="M${x1},${y1} C${c},${y1} ${c},${y2} ${x2},${y2}"/>`);
    const lab = document.createElement('div'); lab.className = 'cn-wl' + (on ? '' : ' dim'); lab.innerHTML = `<b>${l.k === 'fw' ? 'forwards' : l.k === 'cp' ? 'pastes' : 'same words'} ${l.n === 1 ? '1 post' : l.n + ' posts'}</b>${l.lags.length ? (l.k === 'fw' ? cnLag(l) : cnSpan(l.lags) + (l.k === 'pair' ? ' apart' : ' later')) : ''}`;
    g.appendChild(lab); let y = (y1 + y2) / 2; const h = lab.offsetHeight + 6, w = lab.offsetWidth;
    for(let i = 0; i < 8 && placed.some(p => Math.abs(p.x - c) < (p.w + w) / 2 && Math.abs(p.y - y) < h); i++) y += h;
    placed.push({x:c, y, w}); lab.style.left = c + 'px'; lab.style.top = y + 'px'; }
  W.innerHTML = paths.join('');
  g.querySelectorAll('.cn-pp[data-k]').forEach(n => { const k = n.dataset.k, tie = !sel || k === sel || S.links.some(l => (l.from === sel && l.to === k) || (l.to === sel && l.from === k)); n.classList.toggle('sel', k === sel); n.classList.toggle('dim', !tie); });
  g.querySelectorAll('.cn-pair[data-pair]').forEach(n => n.classList.toggle('dim', !!sel && !n.dataset.pair.split(' ').includes(sel)));
}
if(typeof window !== 'undefined' && !window.__cnWire){ window.__cnWire = 1; window.addEventListener('resize', () => requestAnimationFrame(cnWire)); }
function cnSpread(S){
  const p = [...S.posts].sort((a, b) => b.chats - a.chats || b.hits.length - a.hits.length)[0]; if(!p || p.chats < 2) return '';
  const H = p.hits.slice(0, 6), x0 = S.acc.get(H[0].ak), txt = [...S.acc.values()].map(x => (x.msgs.find(m => m.fp === p.fp) || {}).text).find(Boolean) || '', same = S.posts.filter(q => q !== p && q.chats >= 2 && q.hits.map(h => h.ci).join() === p.hits.map(h => h.ci).join()).length;
  const others = S.posts.filter(q => q !== p && q.chats >= 2).length - same;
  return `<section class="card cn-sec" id="cnSpread"><header><h3>How a post spread</h3><span class="t3 small">the widest one</span></header><div class="body">
    ${txt ? `<p class="cn-sq">“${cnHl(txt, x0)}”</p>` : ''}<div class="cn-axis"><div class="cn-al"></div>${H.map((h, i) => `<div class="cn-pt cn-k${h.ci % 6}" style="left:${H.length === 1 ? 50 : 12 + 76 * i / (H.length - 1)}%"><em>${i ? '+' + cnDur(h.t - H[0].t) : esc(E.fmtFull(h.t, tz()).slice(0, 16))}</em><i></i><b>${esc(cnNm(S, h.ak))}</b><small>${S.acc.get(h.ak) && S.acc.get(h.ak).chan ? 'the channel' : esc(cnChat(S, h.ci))} · ${i === 0 ? 'original' : h.src ? 'forwarded' : 'pasted'}</small></div>`).join('')}</div>
    <p class="t3 small cn-af">${same ? `${same} other post${same === 1 ? '' : 's'} took the same path. ` : ''}${others > 0 ? `${others} other shared post${others === 1 ? '' : 's'} took a shorter path.` : ''}${p.hits.length > 6 ? ` ${p.hits.length - 6} more copies of this one.` : ''}</p></div></section>`;
}
function cnView(c){
  const X = cnIndex(c.id);
  if(!X.chats.length) return empty('message-square', 'No chat exports in this case', 'Drop a Telegram Desktop export (result.json) or a DiscordChatExporter JSON into Capture. Each author becomes a record, and who forwards or pastes whose posts is worked out here.');
  const S = cnStory(c.id), F = cnFindings(S), day = t => esc(E.fmtDate(t, tz())), nAuth = DB.records.filter(r => r.caseId === c.id && r.chatAuthor).length;
  if(CN_UI.seen !== c.id){ CN_UI.seen = c.id; CN_UI.all = new Set(); CN_UI.sel = (F[0] && S.acc.has(F[0].sel)) ? F[0].sel : (S.accounts[0] || {}).k || ''; }
  if(!S.acc.has(CN_UI.sel)) CN_UI.sel = (S.accounts[0] || {}).k || '';
  const pvt = [...S.acc.values()].flatMap(x => x.own.filter(m => !cnPublic(X.chats[m.ci].r.chatnet.kind)).map(m => ({m, x}))).sort((a, b) => a.m.t - b.m.t);
  const words = pvt.length > 14 ? pvt.filter(y => y.x.ents.size && [...y.x.ents.values()].some(e => y.m.text.toLowerCase().includes(String(e.v).toLowerCase()))).slice(0, 14) : pvt;
  requestAnimationFrame(cnWire);
  return `<div class="cn">
    <div class="cn-head"><div><h2>What the chats show</h2><p class="t3">Read from ${X.chats.length} chat export${X.chats.length === 1 ? '' : 's'} — ${X.chats.reduce((s, x) => s + x.n, 0).toLocaleString()} messages, ${S.accounts.length} accounts${isFinite(S.t0) ? ', ' + day(S.t0) + (day(S.t1) !== day(S.t0) ? ' to ' + day(S.t1) : '') : ''}. Worked out by rules from the exports; nothing is looked up.</p></div>
      ${nAuth ? `<button class="btn" data-act="cnMsgs">${ico('message-square','sm')}Read the messages</button>` : ''}</div>
    <section class="card cn-sec"><header><h3>In short</h3></header><div class="body">${F.length ? `<ol class="cn-blf">${F.map(f => `<li><span>${f.t}</span><span class="cn-ev"><span class="cn-str ${f.str}">${f.str}</span>${esc(f.ev)}${f.jump ? ` · <button class="lnk" data-act="cnJump" data-v="${f.jump}">see below</button>` : S.acc.has(f.sel) ? ` · <button class="lnk" data-act="cnSel" data-v="${esc(f.sel)}" data-jump="1">show ${esc(S.acc.get(f.sel).name)}</button>` : ''}</span></li>`).join('')}</ol>` : '<p class="t3" style="margin:0">Nothing stands out: no account forwards or pastes another’s posts, and none is new or renamed.</p>'}</div></section>
    <section class="card cn-sec" id="cnCast"><header><h3>Who is connected to whom</h3><span class="t3 small">a line means one account repeated another’s words — pick anyone</span></header>
      <div class="cn-cast"><div class="cn-gw">${cnGraph(S)}<div class="cn-leg"><span><i class="fw"></i>forwarded</span><span><i class="cp"></i>same words, pasted — not forwarded</span><span><span class="chip amber sq">new account</span> made days before posting</span></div></div>
        <aside class="cn-dos" id="cnDos">${cnDossier(S, CN_UI.sel)}</aside></div></section>
    ${cnSpread(S)}
    ${S.names.length ? `<section class="card cn-sec" id="cnNames"><header><h3>What they name</h3><span class="t3 small">who said it first, and where else it turns up</span></header><div class="body flush cn-tw"><table class="tbl cn-nt"><tbody>
      ${S.names.slice(0, 40).map(y => `<tr><td><button class="ioc" data-act="selEnt" data-id="${esc(y.id)}">${esc(y.e.v)}</button><small>${esc(E.LABEL[y.e.k] || y.e.k)}</small></td><td class="cn-qt">“${esc(y.m.text.length > 140 ? y.m.text.slice(0, 138) + '…' : y.m.text)}”<small>${y.x.chan ? 'the channel' : esc(y.x.name)} · ${esc(cnChat(S, y.m.ci))} · ${esc(E.fmtFull(y.m.t, tz()).slice(0, 16))}${y.m.copy ? ' · a copy' : ''}</small></td>
        <td class="cn-else">${y.recs.length ? `<button class="lnk" data-act="cnElse" data-v="${esc(y.recs.map(r => r.id).join(','))}">${y.recs.length} other record${y.recs.length === 1 ? '' : 's'} here</button><small>${y.srcs.slice(0, 3).map(([s, n]) => esc(s) + ' ' + n).join(' · ')}</small>` : '<span class="t3">only in the chats</span>'}${y.cases.length ? `<small class="cn-o">also in ${y.cases.map(id => esc(caseNm(theCase(id), 22))).join(', ')}</small>` : ''}</td></tr>`).join('')}</tbody></table></div></section>` : ''}
    ${words.length ? `<section class="card cn-sec"><header><h3>The private chat${new Set(words.map(y => y.m.ci)).size > 1 ? 's' : ''} in their own words</h3><span class="t3 small">${words.length < pvt.length ? 'the messages that name something, ' : ''}in order — copies left out</span></header><div class="body"><ol class="cn-kt">${words.map(({m, x}) => `<li><small>${esc(E.fmtFull(m.t, tz()).slice(0, 16))} · <button class="lnk" data-act="cnSel" data-v="${esc(x.k)}" data-jump="1">${esc(x.name)}</button> · ${esc(cnChat(S, m.ci))}</small><blockquote>${cnHl(m.text, x)}</blockquote></li>`).join('')}</ol></div></section>` : ''}
    <p class="cn-lim"><b>How this was read.</b> Links come from behaviour in these exports — a forward is recorded by the app; “pasted” means the same words with no forward. Account dates come from Discord IDs themselves. These are leads, not identification: news channels forward the same post, and people paste the same announcement. Read the messages.</p></div>`;
}
