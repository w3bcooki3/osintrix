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

/* ---------- the story: accounts, the paths posts took, what stands out ---------- */
const CN2 = {key:'', v:null};
const cnAk = (app, a) => a && a[0] ? app + ':' + a[0] : app + ':name:' + String(a ? a[1] : '?').toLowerCase();
const cnDur = ms => ms < 60000 ? Math.max(1, Math.round(ms / 1000)) + ' s' : ms < 3600000 ? Math.round(ms / 60000) + ' min' : ms < 864e5 ? (ms / 3600000).toFixed(1).replace(/\.0$/, '') + ' h' : Math.round(ms / 864e5) + ' days';
const cnMed = L => { const s = [...L].sort((a, b) => a - b); return s.length ? s[(s.length - 1) >> 1] : 0; };
/* the words of a shared post: the net keeps only fingerprints, so they are read back from the authors' records */
function cnTexts(caseId, want){
  const out = new Map(); if(!want.size) return out;
  for(const r of DB.records){ if(r.caseId !== caseId || !r.chatAuthor || !r.body) continue;
    for(const part of String(r.body).replace(/\n+… [\d,.\s]+more messages not kept[\s\S]*$/, '').split(/\n(?=\[\d{4}-\d\d-\d\d \d\d:\d\d UTC\])/)){
      const m = /^\[\d{4}-\d\d-\d\d \d\d:\d\d UTC\](?: \(forwarded from [^\n]*?\))? ([\s\S]*)$/.exec(part.trim()); if(!m) continue;
      const fp = chatFp(m[1]); if(fp && want.has(fp) && !out.has(fp)) out.set(fp, m[1].trim().slice(0, 400)); }
    if(out.size === want.size) break; }
  return out;
}
function cnStory(caseId){
  const key = caseId + ':' + rev; if(CN2.key === key) return CN2.v;
  const X = cnIndex(caseId), R = X.chats.map(c => c.r);
  /* each author's record, to open from a row */
  const recOf = new Map(); for(const r of DB.records){ const A = r.chatAuthor; if(r.caseId !== caseId || !A) continue;
    for(const k of A.id ? [A.app + ':' + A.id] : (A.names || []).map(n => A.app + ':name:' + String(n.name).toLowerCase())) recOf.set(A.chat + '\u0000' + k, r); }
  /* accounts, across the chats */
  const acc = new Map();
  R.forEach((r, ci) => { const N = r.chatnet; for(const m of N.msgs){ const a = N.authors[m[1]] || ['', '?'], k = cnAk(N.app, a); let x = acc.get(k);
    if(!x){ x = {k, app:N.app, id:a[0] || '', name:a[1], chats:new Map(), n:0, first:m[0], last:m[0], fwd:new Map(), lead:0, same:new Set(), rec:null}; acc.set(k, x); }
    x.n++; x.chats.set(ci, (x.chats.get(ci) || 0) + 1); if(m[0] >= x.last){ x.last = m[0]; x.name = a[1]; } if(m[0] < x.first) x.first = m[0];
    if(m[2] >= 0){ const sn = N.srcs[m[2]][1]; x.fwd.set(sn, (x.fwd.get(sn) || 0) + 1); }
    if(!x.rec) x.rec = recOf.get(N.chat + '\u0000' + k) || null; } });
  /* shared posts: one text in two or more chats, or from two or more accounts */
  const byFp = new Map();
  R.forEach((r, ci) => { const N = r.chatnet; for(const m of N.msgs){ if(!m[3]) continue; const a = N.authors[m[1]] || ['', '?']; let L = byFp.get(m[3]); if(!L) byFp.set(m[3], L = []);
    L.push({ci, t:m[0], a, ak:cnAk(N.app, a), src:m[2] >= 0 ? N.srcs[m[2]][1] : ''}); } });
  const posts = [];
  for(const [fp, L] of byFp){ L.sort((a, b) => a.t - b.t); const nc = new Set(L.map(x => x.ci)).size, na = new Set(L.map(x => x.ak)).size; if(nc < 2 && na < 2) continue;
    const firstIn = new Map(); for(const x of L) if(!firstIn.has(x.ci)) firstIn.set(x.ci, x);
    posts.push({fp, hits:L, route:[...firstIn.values()], chats:nc, accs:na, t:L[0].t});
    if(nc >= 2) acc.get(L[0].ak).lead++;
    const pasters = [...new Set(L.filter(x => !x.src).map(x => x.ak))]; if(pasters.length >= 2) for(const p of pasters) for(const q of pasters) if(p !== q) acc.get(p).same.add(q); }
  /* grouped by the path they took: the chats in the order they had it */
  const G = new Map(); for(const p of posts){ const multi = p.chats >= 2, k = multi ? p.route.map(x => x.ci).join('>') : 'in:' + p.route[0].ci; let g = G.get(k);
    if(!g) G.set(k, g = {k, multi, chats:p.route.map(x => x.ci), posts:[]}); g.posts.push(p); }
  const routes = [...G.values()].map(g => ({...g, delays:g.chats.slice(1).map((ci, i) => cnMed(g.posts.map(p => p.route[i + 1].t - p.route[0].t))),
      via:[...new Set(g.posts.flatMap(p => p.hits.filter(h => h.src).map(h => h.src)))].filter(v => v.toLowerCase() !== String(X.chats[g.chats[0]].name).toLowerCase()), start:Math.min(...g.posts.map(p => p.t)), end:Math.max(...g.posts.map(p => p.t))}))
    .sort((a, b) => b.multi - a.multi || b.posts.length - a.posts.length || b.chats.length - a.chats.length);
  routes.forEach(g => g.posts.sort((a, b) => a.t - b.t));
  const texts = cnTexts(caseId, new Set(routes.flatMap(g => g.posts.slice(0, 25).map(p => p.fp))));
  /* signals on each account */
  const fresh = new Map((typeof cnFresh === 'function' ? cnFresh(caseId) : []).map(x => ['Discord:' + x.A.id, x]));
  const renamed = new Map(cnRenamed(caseId).map(x => [(x.k.startsWith('tgid:') ? 'Telegram:' : 'Discord:') + entSplit(x.k).v, x.L]));
  for(const x of acc.values()){ x.fresh = fresh.get(x.k) || null; x.renamed = renamed.get(x.k) || null; x.ent = x.id ? (x.app === 'Telegram' ? 'tgid:' : 'dcid:') + x.id : '';
    x.score = (x.fresh ? 3 : 0) + (x.renamed ? 2 : 0) + (x.same.size ? 2 : 0) + (x.lead ? 1 + Math.min(2, x.lead / 4) : 0) + (x.chats.size > 1 ? 1 : 0); }
  const accounts = [...acc.values()].sort((a, b) => b.score - a.score || b.n - a.n);
  /* accounts that post the same words: connected groups */
  const seen = new Set(), rings = [];
  for(const x of accounts){ if(!x.same.size || seen.has(x.k)) continue; const ring = [], st = [x.k];
    while(st.length){ const k = st.pop(); if(seen.has(k)) continue; seen.add(k); const y = acc.get(k); ring.push(y); for(const q of y.same) st.push(q); }
    const ks = new Set(ring.map(y => y.k)), n = posts.filter(p => new Set(p.hits.filter(h => !h.src && ks.has(h.ak)).map(h => h.ak)).size >= 2).length;
    rings.push({accs:ring.sort((a, b) => a.first - b.first), n}); }
  let t0 = Infinity, t1 = -Infinity; for(const x of acc.values()){ t0 = Math.min(t0, x.first); t1 = Math.max(t1, x.last); }
  return CN2.key = key, CN2.v = {X, accounts, acc, posts, routes, texts, rings, t0, t1};
}
/* a few plain sentences, strongest first; each leads to where it is shown */
function cnFindings(c, S){
  const X = S.X, nm = i => '<b>' + esc(X.chats[i].name) + '</b>', who = x => '<b>' + esc(x.name) + '</b>', F = [], list = L => L.length < 3 ? L.join(' and ') : L.slice(0, -1).join(', ') + ' and ' + L[L.length - 1];
  for(const g of S.routes.filter(g => g.multi).slice(0, 2)){
    F.push([`${g.posts.length === 1 ? 'A post' : g.posts.length + ' posts'} took the same path: ${g.chats.map((ci, i) => nm(ci) + (i ? ` <span class="t3">(+${cnDur(g.delays[i - 1])})</span>` : '')).join(' → ')}${g.via.length ? ', forwarded from ' + list(g.via.slice(0, 2).map(v => '<b>' + esc(v) + '</b>')) : ''}.`, 'cnRoutes', 'See the posts']); }
  for(const r of S.rings.slice(0, 2)) F.push([`${list(r.accs.slice(0, 4).map(who))}${r.accs.length > 4 ? ' and ' + (r.accs.length - 4) + ' more' : ''} posted the same words${r.n > 1 ? ' ' + r.n + ' times' : ''}, typed or pasted rather than forwarded.`, 'cnRoutes', 'See the posts']);
  const fr = S.accounts.filter(x => x.fresh).sort((a, b) => a.fresh.gap - b.fresh.gap);
  if(fr.length) F.push([`${list(fr.slice(0, 3).map(x => who(x) + ` <span class="t3">(${fxAgo(x.fresh.gap)})</span>`))}${fr.length > 3 ? ' and ' + (fr.length - 3) + ' more' : ''} ${fr.length === 1 ? 'was' : 'were'} made shortly before ${fr.length === 1 ? 'its' : 'their'} first message — the date is inside the Discord account ID.`, 'cnAccs', 'See the accounts']);
  for(const x of S.accounts.filter(x => x.renamed).slice(0, 2)) F.push([`${x.renamed.map(n => '<b>' + esc(n.name) + '</b>').join(' → ')}: one account number, ${x.renamed.length} names.`, 'cnAccs', 'See the accounts']);
  for(const s of X.sources.filter(s => s.other.length).slice(0, 2)) F.push([`<b>${esc(s.name)}</b> also feeds chats in ${list(s.other.map(id => '<b>' + esc(caseNm(theCase(id), 30)) + '</b>'))}.`, 'cnSrc', 'See the sources']);
  for(const g of X.clusters.slice(0, 1)) F.push([`${list(g.chats.map(nm))} draw on the same sources${g.shared.length ? ' (' + g.shared.slice(0, 3).map(s => esc(s.name)).join(', ') + ')' : ''}.`, 'cnSrc', 'See the sources']);
  return F.slice(0, 6);
}

/* ---------- the view ---------- */
function cnView(c){
  const X = cnIndex(c.id);
  if(!X.chats.length) return empty('message-square', 'No chat exports in this case', 'Drop a Telegram Desktop export (result.json) or a DiscordChatExporter JSON into Capture. Each author becomes a record, and the chat’s forwards, shared posts and copy-paste are mapped here.');
  const S = cnStory(c.id), nm = i => esc(X.chats[i].name), day = t => esc(E.fmtDate(t, tz())), at = t => esc(E.fmtFull(t, tz()).slice(0, 16));
  const nMsg = X.chats.reduce((s, x) => s + x.n, 0), nAuth = DB.records.filter(r => r.caseId === c.id && r.chatAuthor).length, F = cnFindings(c, S);
  const open = x => x.ent ? `data-act="selEnt" data-id="${esc(x.ent)}"` : x.rec ? `data-act="selRec" data-id="${esc(x.rec.id)}"` : '';
  const recFor = h => { const x = S.acc.get(h.ak); return x && x.rec ? x.rec.id : ''; };
  const how = (h, i) => h.src ? 'forwarded from ' + esc(h.src) : i ? 'pasted, not forwarded' : 'posted';
  const post = p => { const t = S.texts.get(p.fp), H = p.hits, r = recFor(H[0]);
    return `<li class="cn-m"><${r ? `button data-act="selRec" data-id="${esc(r)}"` : 'div'} class="cn-mb"><span class="cn-q${t ? '' : ' t3'}">${t ? esc(t) : 'The words are not in the records (past the size kept per author).'}</span>
      <span class="cn-hits">${H.slice(0, 6).map((h, i) => `<span><b>${esc(h.a[1])}</b> in ${nm(h.ci)} · ${i ? '+' + cnDur(h.t - H[0].t) : at(h.t)} · <span class="t3">${how(h, i)}</span></span>`).join('')}${H.length > 6 ? `<span class="t3">and ${H.length - 6} more</span>` : ''}</span></${r ? 'button' : 'div'}></li>`; };
  const route = (g, i) => `<details class="cn-r"${i === 0 ? ' open' : ''}><summary><span class="cn-path">${g.multi ? g.chats.map((ci, j) => `${j ? `<span class="cn-arr">→${g.delays[j - 1] ? ' +' + cnDur(g.delays[j - 1]) : ''}</span>` : ''}<span class="cn-ch">${nm(ci)}</span>`).join('') : `<span class="t3">Inside</span> <span class="cn-ch">${nm(g.chats[0])}</span> <span class="t3">from several accounts</span>`}</span>
      <span class="cn-rm">${g.posts.length} post${g.posts.length === 1 ? '' : 's'} · ${day(g.start)}${day(g.end) !== day(g.start) ? ' – ' + day(g.end) : ''}${g.via.length ? ' · via ' + g.via.slice(0, 2).map(esc).join(', ') : ''}</span></summary>
    <ol class="cn-ms">${g.posts.slice(0, 25).map(post).join('')}</ol>${g.posts.length > 25 ? `<p class="t3 small cn-more">${g.posts.length - 25} more on this path.</p>` : ''}</details>`;
  const sig = x => [x.fresh ? `<span class="chip amber sq">made ${fxAgo(x.fresh.gap)} before posting</span>` : '', x.renamed ? `<span class="chip sq">renamed ${x.renamed.length}×</span>` : '',
    x.same.size ? `<span class="chip sq">same words as ${x.same.size} other${x.same.size === 1 ? '' : 's'}</span>` : '', x.lead ? `<span class="chip sq">first with ${x.lead} shared post${x.lead === 1 ? '' : 's'}</span>` : '',
    x.fwd.size ? `<span class="t3 cn-fw">forwards from ${[...x.fwd.entries()].sort((a, b) => b[1] - a[1]).slice(0, 2).map(([n]) => esc(n)).join(', ')}</span>` : ''].join('');
  const A = S.accounts.slice(0, 60), lead = ci => X.leads.get(ci) || 0, accIn = ci => S.accounts.filter(x => x.chats.has(ci)).length;
  return `<div class="cn">
    <div class="cn-head"><div><p class="cn-k"><b>${X.chats.length} chat${X.chats.length === 1 ? '' : 's'}</b> · ${nMsg.toLocaleString()} messages · ${S.accounts.length} accounts${isFinite(S.t0) ? ' · ' + day(S.t0) + (day(S.t1) !== day(S.t0) ? ' – ' + day(S.t1) : '') : ''}</p>
      <p class="cn-intro t3">How posts travel between the chats you imported, and who moves them. Read from the exports only; the messages themselves are evidence, one record per author.</p></div>
      ${nAuth ? `<button class="btn" data-act="cnMsgs">${ico('message-square','sm')}Read the messages</button>` : ''}</div>
    <section class="card cn-f"><header><h3>What stands out</h3></header><div class="body">${F.length ? `<ul class="cn-fl">${F.map(([t, to, l]) => `<li><span>${t}</span> <button class="lnk" data-act="cnJump" data-v="${to}">${l}</button></li>`).join('')}</ul>` : '<p class="t3" style="margin:0">Nothing stands out: no post turns up in more than one chat or from more than one account, and no account is new or renamed.</p>'}</div></section>
    <section class="card" id="cnRoutes"><header><h3>How posts travelled</h3><span class="t3 small">the same words in several chats, or from several accounts, by the path they took</span></header><div class="body flush">${S.routes.length ? S.routes.slice(0, 15).map(route).join('') : '<p class="t3" style="padding:12px 16px;margin:0">No post appears in more than one chat or from more than one account. Very short messages (“ok”, “thanks”) are not compared.</p>'}</div></section>
    <section class="card" id="cnAccs"><header><h3>Accounts</h3><span class="t3 small">everyone who posted, across the chats — the ones with signals first</span></header><div class="body flush cn-tw"><table class="tbl cn-t cn-at"><thead><tr><th>Account</th><th>Chats</th><th class="n">Messages</th><th>Active</th><th>Signals</th></tr></thead><tbody>
      ${A.map(x => `<tr ${open(x)}><td><b>${esc(x.name)}</b><small class="t3">${esc(x.app)}${x.id ? ' · <span class="mono">' + esc(x.id) + '</span>' : ''}</small></td><td>${[...x.chats.keys()].map(ci => `<span class="cn-c">${nm(ci)}</span>`).join('')}</td><td class="n">${x.n}<span class="cn-u"> message${x.n === 1 ? '' : 's'}</span></td><td class="w">${day(x.first)}${day(x.last) !== day(x.first) ? '<br>' + day(x.last) : ''}</td><td><div class="cn-sg">${sig(x) || '<span class="t3 cn-none">—</span>'}</div></td></tr>`).join('')}</tbody></table>
      ${S.accounts.length > A.length ? `<p class="t3 small cn-more">${S.accounts.length - A.length} more accounts, none with signals.</p>` : ''}</div></section>
    <div class="cn-two" id="cnSrc">
      <section class="card"><header><h3>Chats</h3></header><div class="body flush cn-tw"><table class="tbl cn-t"><thead><tr><th>Chat</th><th class="n">Messages</th><th class="n">Accounts</th><th class="n">First with</th></tr></thead><tbody>
        ${X.chats.map((x, i) => `<tr><td><b>${nm(i)}</b><small class="t3">${esc(x.app)}${x.r.chatnet.kind ? ' ' + esc(x.r.chatnet.kind) : ''}</small></td><td class="n">${x.n.toLocaleString()}</td><td class="n">${accIn(i)}</td><td class="n">${lead(i) || '—'}</td></tr>`).join('')}</tbody></table>
        <p class="t3 small cn-more">“First with”: shared posts this chat had before the others.</p></div></section>
      <section class="card"><header><h3>Sources</h3><span class="t3 small">channels forwarded from</span></header><div class="body flush cn-tw">${X.sources.length ? `<table class="tbl cn-t"><thead><tr><th>Source</th><th class="n">Forwards</th><th>Into</th><th>Seen</th></tr></thead><tbody>${X.sources.slice(0, 40).map(s => `<tr><td><b>${esc(s.name)}</b>${s.id ? `<small class="mono t3">${esc(s.id)}</small>` : ''}${s.other.length ? `<small class="cn-o">also in ${s.other.map(id => esc(caseNm(theCase(id), 22))).join(', ')}</small>` : ''}</td><td class="n">${s.n}</td><td>${[...s.chats.entries()].sort((a, b) => b[1] - a[1]).map(([ci, n]) => `${nm(ci)} <span class="t3">${n}</span>`).join('<br>')}</td><td class="w">${day(s.first)}${day(s.last) !== day(s.first) ? '<br>' + day(s.last) : ''}</td></tr>`).join('')}</tbody></table>` : '<p class="t3" style="padding:12px 16px;margin:0">Nothing in these chats was forwarded from a channel.</p>'}</div></section>
    </div>
    <p class="t3 small">The same post in several chats within minutes, and the same words from different accounts, are signs of coordination — not proof: news channels forward the same breaking post, and people paste the same announcement. Read the messages.</p></div>`;
}
