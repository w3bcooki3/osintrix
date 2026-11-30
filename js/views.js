/* ==========================================================================
   Screens
   ========================================================================== */
function renderNav(){
  if(DB && !SEC.locked) trashPurge();   // expired trash items leave before they are counted
  const r = UI.route, cur = a => r.area === a ? ' aria-current="page"' : '';
  const nv = (a, icon, label, cnt) => `<a class="nv" href="#/${a}"${cur(a)} title="${label}">${ico(icon)}<span class="lbl">${label}</span>${cnt != null ? `<span class="cnt">${cnt}</span>` : ''}</a>`;
  $('sidenav').innerHTML = layoutNav(nv, cur);
  const b = $('bbar');
  b.innerHTML = `<a href="#/home"${cur('home')}>${ico('layout-dashboard')}Home</a><a href="#/cases"${r.area === 'cases' || r.area === 'case' ? ' aria-current="page"' : ''}>${ico('folder-open')}Cases</a>
    <button class="cap" data-act="capture" aria-label="Capture"><span class="b">${ico('plus')}</span></button>
    <a href="${DB.active && theCase() ? caseHash(DB.active, 'graph') : '#/cases'}"${r.tab === 'graph' ? ' aria-current="page"' : ''}>${ico('waypoints')}Graph</a><a href="#/toolbox"${cur('toolbox')}>${ico('wrench')}Tools</a>`;
}

/* ---------- Dashboard ---------- */
function feedMatches(){ const g = globalEnts(); return DB.feed.map(f => ({f, hits:E.extract(f.title + ' ' + f.body).map(entKey).filter(id => g.has(id))})).filter(x => x.hits.length); }
function stat(icon, color, n, label, sub, act, spark){
  const tone = /red/.test(color) && +String(n).split('/')[0] > 0 ? ' bad' : '';
  const inner = `<span class="st-ic" style="--c:${color}" aria-hidden="true">${ico(icon,'sm')}</span><span class="st-l">${label}</span><b class="st-n${tone}">${n}</b>${sub ? `<small>${sub}</small>` : ''}`;
  return act.startsWith('#') ? `<a class="stat" href="${act}">${inner}</a>` : `<button class="stat" data-act="${act}">${inner}</button>`;
}
/* the last `days` days up to today — or, while only the sample cases are here, up to their last record, so the demo is not a flat line */
function actEnd(){ const d = new Date(); d.setHours(0, 0, 0, 0); if(DB.sample && DB.cases.every(c => c.sample)){ const last = Math.max(0, ...DB.records.map(r => r.ts || 0)); if(last){ const l = new Date(last); l.setHours(0, 0, 0, 0); return l.getTime(); } } return d.getTime(); }
function perDay(list, f, days = 8){ const end = actEnd(), since = end - (days - 1) * 864e5, b = new Array(days).fill(0); for(const x of list){ const t = f(x); if(t >= since){ const i = Math.floor((t - since) / 864e5); if(i < days) b[i]++; } } return b; }
const perDayLabels = (days = 8) => { const end = actEnd(); return Array.from({length:days}, (_, i) => { const d = new Date(end - (days - 1 - i) * 864e5); return d.toLocaleDateString(undefined, {weekday:'short'}) + ' ' + d.getDate(); }); };
function viewHome(){
  const active = DB.cases.filter(c => c.status !== 'closed'), g = globalEnts();
  const mal = [...g.values()].filter(e => verdictOf(e.id) === 'malicious').length;
  const openQ = DB.records.filter(r => r.type === 'lead' && !r.answer);
  const cross = [...g.values()].filter(e => e.cases.size > 1 && verdictOf(e.id) !== 'benign');
  const fm = feedMatches(), top = active.slice().sort((a, b) => derive(b.id).entries.length - derive(a.id).entries.length)[0];
  const buckets = perDay(DB.records, r => r.ts), mx = Math.max(1, ...buckets);
  const recSpark = perDay(DB.records, r => r.ts), entSpark = perDay(DB.entries, e => e.created);
  return `<div class="scroll"><div class="page">
    ${sampleBanner()}${backupBanner()}${typeof setupBanner === 'function' ? setupBanner() : ''}
    <header class="brief">
      <div><span class="ix">${esc(new Date().toLocaleDateString(undefined, {weekday:'long', day:'numeric', month:'long', year:'numeric'}))}</span><h1>Dashboard</h1>
        <p>${top && derive(top.id).entries.length ? `Most active: <a href="${caseHash(top.id)}">${esc(top.name.split(' — ')[0])}</a> — ${openQ.filter(r => r.caseId === top.id).length} open questions, ${derive(top.id).entries.filter(e => entryVerdict(e) === 'malicious').length} malicious entries.` : top ? `Your case <a href="${caseHash(top.id)}">${esc(top.name.split(' — ')[0])}</a> is empty — capture evidence or add a vault entry to get started.` : 'No investigations yet. Create a case or capture your first piece of evidence.'}${cross.length ? ` <span class="mono">${esc(cross[0].v)}</span> appears in ${cross[0].cases.size} cases.` : ''}${fm.length ? ` ${fm.length} feed item${fm.length > 1 ? 's mention' : ' mentions'} your entities.` : ''}</p></div>
      <div class="brief-a">${top ? `<a class="btn" href="${caseHash(top.id, 'graph')}">${ico('waypoints','sm')}Open graph</a>` : ''}<button class="btn" data-act="newCase">${ico('folder-open','sm')}New case</button><button class="btn primary" data-act="capture">${ico('plus','sm')}Capture evidence<kbd>N</kbd></button></div>
    </header>
    <div class="stats">
      ${stat('folder-open','var(--accent)', active.length, 'Open cases', DB.cases.filter(c => c.status === 'review').length + ' in review', '#/cases')}
      ${stat('layers','var(--t-identity)', DB.entries.length, 'Vault entries', 'across all cases', '#/cases', entSpark)}
      ${stat('shield-alert','var(--red)', mal, 'Malicious', 'entities judged', 'goMal')}
      ${stat('clock','var(--amber)', DB.records.length, 'Evidence records', 'captured so far', (DB.active && theCase() ? caseHash(DB.active, 'timeline') : '#/cases'), recSpark)}
    </div>
    <div class="grid cols-main" style="margin-top:18px">
      <div class="stack">
        <section class="card"><header><h3>Open investigations</h3><a class="btn sm ghost" href="#/cases">All cases ${ico('chevron-right','sm')}</a></header><div class="body flush">
          ${active.map(c => { const D = derive(c.id), q = D.recs.filter(r => r.type === 'lead' && !r.answer).length, done = D.recs.filter(r => r.type === 'lead').length;
            const pct = done ? Math.round((done - q) / done * 100) : 0;
            return `<a class="li" href="${caseHash(c.id)}"><span class="cmark" style="--cc:${esc(c.color)}"></span>
              <div class="main2"><b>${esc(c.name)}</b><small>${esc(c.scope || 'No scope written yet')}</small>
                ${done ? `<span class="prog" title="${pct}% of questions answered"><i style="width:${pct}%;background:${esc(c.color)}"></i></span>` : ''}</div>
              <div class="end hide-m">${statusTag(c.status)}<span class="chip sq">${D.entries.length} entries</span>${q ? `<span class="chip amber sq">${q} open</span>` : ''}</div></a>`; }).join('')}
        </div></section>
        <section class="card"><header><h3>Activity</h3><span class="t3">evidence captured per day</span></header><div class="body">${buckets.some(Boolean) ? '' : `<p class="t3 small act-none">Nothing captured in the last ${buckets.length} days. Press <b>Capture</b> to add evidence — a paste, a file or a screenshot.</p>`}
          ${buckets.filter(Boolean).length && buckets.filter(Boolean).length < 3 ? `<p class="act-few">${buckets.map((v, i) => v ? `<b>${v}</b> record${v === 1 ? '' : 's'} ${i === buckets.length - 1 ? 'today' : i === buckets.length - 2 ? 'yesterday' : (buckets.length - 1 - i) + ' days ago'}` : '').filter(Boolean).join(', ')}; nothing else in the last ${buckets.length} days. The chart appears once there are a few days to compare.</p>` : ''}
          <div class="bars${buckets.filter(Boolean).length && buckets.filter(Boolean).length < 3 ? ' act-hide' : ''}">${buckets.map((v, i) => `<div style="--h:${Math.round(v / mx * 100)}%" title="${v} records"><span>${v || ''}</span></div>`).join('')}</div>
          <div class="axis${buckets.filter(Boolean).length && buckets.filter(Boolean).length < 3 ? ' act-hide' : ''}">${perDayLabels(buckets.length).map(l => `<span>${esc(l)}</span>`).join('')}</div></div></section>
      </div>
      <div class="stack">
        ${watchCard()}
        <section class="card"><header><h3>Feed items about your entities</h3>${DB.sample && DB.cases.some(c => c.sample) ? impl('mock') : ''}</header><div class="body flush">
          ${fm.map(({f, hits}) => `<button class="li" data-act="selFeed" data-id="${f.id}" style="align-items:flex-start"><span class="tb sm" style="--c:var(--red)">${ico('rss')}</span>
            <div class="main2"><b style="white-space:normal">${esc(f.title)}</b><small>${esc(f.source)} · ${hits.length} match${hits.length > 1 ? 'es' : ''}</small></div></button>`).join('') || empty('rss', 'No matches', 'No feed item mentions an entity from your cases.')}</div></section>
        <section class="card"><header><h3>Seen in more than one case</h3></header><div class="body">
          ${cross.map(e => `<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">${entPill(e.id)}<span class="t3" style="font-size:calc(13px * var(--ts,1))">${[...e.cases].map(id => theCase(id) && esc(caseNm(theCase(id)))).filter(Boolean).join(' · ')}</span></div>`).join('') || '<span class="t3">Nothing shared yet.</span>'}
          <p class="heur">An exact match on the normalised value. A lead, not an attribution.</p></div></section>
        ${(DB.notes || []).some(n => n.pinned) ? `<section class="card"><header><h3>Pinned notes</h3><a class="btn sm ghost" href="#/notes">All notes ${ico('chevron-right','sm')}</a></header><div class="body"><div class="board mini">${DB.notes.filter(n => n.pinned).slice(0, 3).map(n => noteCard(n)).join('')}</div></div></section>` : ''}
        <section class="card"><header><h3>Open questions</h3><span class="t3">${openQ.length}</span></header><div class="body flush">
          ${openQ.slice(0, 5).map(r => `<button class="li" data-act="selRec" data-id="${r.id}"><span class="t3">${ico('circle-dot','sm')}</span><div class="main2"><b style="font-weight:520">${esc(r.title)}</b></div><span class="end mono">${theCase(r.caseId) ? esc(caseNm(theCase(r.caseId))) : ''}</span></button>`).join('')}</div></section>
      </div></div>
  </div></div>`;
}

/* ---------- Cases (the multi-vault) ---------- */
/* ---------- Cases: board cards (default) or a ledger list ---------- */
const CASE_SORT = {updated:'Last activity', name:'Name', mal:'Most malicious', entries:'Most entries', created:'Newest'};
const casesView = () => (UI.casesView || DB.prefs.casesView) === 'ledger' ? 'ledger' : 'board';
function caseFacts(c){
  const memo = caseFacts.m || (caseFacts.m = new Map()), k = c.id + ':' + rev + ':' + c.updated, hit = memo.get(c.id);
  if(hit && hit.k === k) return hit.f;
  const D = derive(c.id), leads = D.recs.filter(r => r.type === 'lead'), done = leads.filter(r => r.answer).length;
  const verdict = new Map(D.entries.map(e => [e.id, entryVerdict(e)])), mal = D.entries.filter(e => verdict.get(e.id) === 'malicious');
  /* activity: records added in each of the last 12 weeks */
  const W = 7 * 864e5, now = Date.now(), weeks = new Array(12).fill(0);
  for(const r of D.recs){ const t = r.addedAt || r.ts; if(!t) continue; const i = 11 - Math.floor((now - t) / W); if(i >= 0 && i < 12) weeks[i]++; }
  /* indicators: malicious first, then the most mentioned */
  const ind = D.entries.slice().sort((a, b) => (verdict.get(b.id) === 'malicious') - (verdict.get(a.id) === 'malicious') || entryMentions(b).length - entryMentions(a).length)
    .slice(0, 3).map(e => ({v:primary(e), m:verdict.get(e.id) === 'malicious', t:e.type}));
  /* a small picture of the case's own graph: the best-connected entries, laid out once */
  const deg = new Map(); for(const l of D.links){ deg.set(l.a, (deg.get(l.a) || 0) + 1); deg.set(l.b, (deg.get(l.b) || 0) + 1); }
  const pick = D.entries.slice().sort((a, b) => (deg.get(b.id) || 0) - (deg.get(a.id) || 0) || (verdict.get(b.id) === 'malicious') - (verdict.get(a.id) === 'malicious')).slice(0, 14);
  const ids = pick.map(e => e.id), on = new Set(ids), edges = D.links.filter(l => on.has(l.a) && on.has(l.b)).map(l => [l.a, l.b]);
  let nodes = [];
  if(ids.length){
    const P = typeof fastLayout === 'function' && ids.length > 1 ? fastLayout(ids, edges, {iters:120}) : new Map(ids.map((id, i) => [id, {x:i * 100, y:0}]));
    const xs = ids.map(id => P.get(id).x), ys = ids.map(id => P.get(id).y), x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
    /* fit inside the strip, clear of the status chip (top right) and the count chips (bottom left) */
    const sx = x1 - x0 || 1, sy = y1 - y0 || 1, one = ids.length < 2;
    nodes = pick.map(e => { const p = P.get(e.id); return {id:e.id, x:one ? 50 : 10 + (p.x - x0) / sx * 80, y:one ? 42 : 16 + (p.y - y0) / sy * 52,
      c:(TYPES[e.type] || {}).color || '--text-3', m:verdict.get(e.id) === 'malicious'}; });
  }
  const f = {D, leads:leads.length, done, mal:mal.length, weeks, ind, nodes, edges, created:c.created || 0};
  memo.set(c.id, {k, f}); return f;
}
function caseSpark(w, cc){
  const top = Math.max(1, ...w);
  return `<span class="cs2-spark" style="--cc:${esc(cc)}" role="img" aria-label="${w.reduce((a, b) => a + b, 0)} records added in the last 12 weeks">${w.map(v => `<i class="${v ? '' : 'z'}" style="height:${v ? Math.max(18, v / top * 100) : 0}%"></i>`).join('')}</span>`;
}
const caseAgo = c => esc(E.fmtAgo(Math.max(0, Date.now() - c.updated)));
const caseSq = c => `<span class="cs2-sq" style="--cc:${esc(c.color)}" aria-hidden="true"></span>`;
const caseActs = c => `<span class="cs2-acts"><button class="iconbtn case-pin${c.pinned ? ' on' : ''}" data-act="casePin" data-id="${c.id}" aria-label="${c.pinned ? 'Unpin' : 'Pin'} ${esc(c.name)}" aria-pressed="${!!c.pinned}" title="${c.pinned ? 'Unpin from sidebar' : 'Pin to sidebar'}">${ico('pin','sm')}</button><button class="iconbtn case-more" data-act="caseMenu" data-id="${c.id}" aria-label="More actions for ${esc(c.name)}" title="More">${ico('ellipsis','sm')}</button></span>`;
function caseListRows(){
  const f = UI.cf || 'all', q = (UI.cq || '').trim().toLowerCase(), so = CASE_SORT[UI.csort] ? UI.csort : 'updated';
  const hay = c => (c.name + ' ' + c.code + ' ' + (c.scope || '') + ' ' + (c.owner || '')).toLowerCase();
  const L = DB.cases.filter(c => (f === 'all' || c.status === f) && (!q || hay(c).includes(q)));
  const key = {updated:c => -c.updated, name:c => 0, mal:c => -caseFacts(c).mal, entries:c => -caseFacts(c).D.entries.length, created:c => -(c.created || 0)}[so];
  return L.sort((a, b) => (!!b.pinned - !!a.pinned) || (so === 'name' ? a.name.localeCompare(b.name) : key(a) - key(b) || b.updated - a.updated));
}
function viewCases(){
  const f = UI.cf || 'all', counts = {all:DB.cases.length, active:0, review:0, closed:0}, v = casesView(), so = CASE_SORT[UI.csort] ? UI.csort : 'updated';
  for(const c of DB.cases) counts[c.status] = (counts[c.status] || 0) + 1;
  return `<div class="scroll"><div class="page cs2-page">
    ${pageHead('folder-open','var(--accent)','Cases','Every investigation is its own vault — entries, evidence, timeline, graph and report.',
      `<button class="btn" data-act="importCase">${ico('upload','sm')}Import case</button><button class="btn primary" data-act="newCase">${ico('plus','sm')}New case</button>`)}
    <div class="cs2-bar">
      <div class="seg" role="group" aria-label="Show cases">${[['all','All'],['active','Active'],['review','In review'],['closed','Archived']].map(([k, l]) => `<button data-act="cf" data-v="${k}" aria-pressed="${f === k}">${l} <span class="segn">${counts[k] || 0}</span></button>`).join('')}</div>
      <div class="cs2-q">${ico('search','sm')}<label class="sr" for="cs2Q">Find a case</label><input id="cs2Q" type="search" placeholder="Find a case — name, scope, owner…" value="${esc(UI.cq || '')}" autocomplete="off" spellcheck="false"></div>
      <span class="cs2-sp"></span>
      <label class="cs2-sort">${ico('arrow-down-up','sm')}<span class="sr">Sort cases by</span><select id="cs2Sort" class="inp">${Object.entries(CASE_SORT).map(([k, l]) => `<option value="${k}"${so === k ? ' selected' : ''}>${l}</option>`).join('')}</select></label>
      <div class="seg cs2-view" role="group" aria-label="Layout"><button data-act="casesView" data-v="board" aria-pressed="${v === 'board'}" title="Board cards" aria-label="Board cards">${ico('layout-grid','sm')}<span class="bl">Board</span></button><button data-act="casesView" data-v="ledger" aria-pressed="${v === 'ledger'}" title="List" aria-label="List">${ico('list','sm')}<span class="bl">List</span></button></div>
    </div>
    <div id="cs2List" aria-live="polite">${caseListBody()}</div>
  </div></div>`;
}
function caseListBody(){
  const L = caseListRows(), v = casesView(), q = (UI.cq || '').trim();
  if(!L.length && DB.cases.length) return `<div class="cs2-empty">${ico('search')}<b>No case matches${q ? ' “' + esc(q) + '”' : ''}</b><span>Try another word or show every status.</span><button class="btn sm" data-act="caseFindClear">Clear the filters</button></div>`;
  return v === 'ledger' ? caseLedger(L) : `<div class="cs2-board">${L.map(caseCard).join('')}
    <button class="case-card case-new cs2-new" data-act="newCase"><span class="nw">${ico('plus','lg')}</span><b>New case</b><span>Name it, write the scope, then capture evidence</span></button></div>`;
}
/* C — board card: a thumbnail of the case's own graph on top */
function caseCard(c){
  if(c.stash) return stashCard(c);
  const F = caseFacts(c), n = F.D.entries.length, pct = F.leads ? Math.round(F.done / F.leads * 100) : 0, N = F.nodes, at = new Map(N.map(p => [p.id, p]));
  const map = N.length ? `<svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">${F.edges.map(([a, b]) => `<line x1="${at.get(a).x.toFixed(1)}" y1="${at.get(a).y.toFixed(1)}" x2="${at.get(b).x.toFixed(1)}" y2="${at.get(b).y.toFixed(1)}"/>`).join('')}</svg>${N.map(p => `<i class="nd${p.m ? ' m' : ''}" style="left:${p.x.toFixed(1)}%;top:${p.y.toFixed(1)}%;--nc:var(${p.c})"></i>`).join('')}`
    : `<span class="cs2-nomap">${ico('waypoints','sm')}No entries yet</span>`;
  return `<article class="case-card cs2-card${c.status === 'closed' ? ' archived' : ''}" style="--cc:${esc(c.color)}">
    <a class="case-hit" href="${caseHash(c.id)}" aria-label="Open ${esc(c.name)}"></a>
    <div class="cs2-map">${map}
      <div class="cs2-ov"><span>${ico('git-branch','sm')}${n} ${n === 1 ? 'entry' : 'entries'}</span>${F.mal ? `<span class="r">${ico('shield-alert','sm')}${F.mal} malicious</span>` : ''}</div>
      <span class="cs2-st">${statusTag(c.status)}</span></div>
    <div class="cs2-b"><div class="cs2-code">${caseSq(c)}<span class="cs2-sp"></span>${caseActs(c)}</div>
      <h3>${esc(c.name)}</h3>
      <p class="${c.scope ? '' : 'none'}">${esc(c.scope || 'No scope written yet.')}</p>
      ${F.ind.length ? `<div class="cs2-ind" aria-label="Top entries">${F.ind.map(x => `<span class="${x.m ? 'm' : ''}" title="${esc(x.v)}">${x.m ? '<i></i>' : ''}${esc(x.v)}</span>`).join('')}</div>` : ''}
      <div class="cs2-f">${F.leads ? `<span class="q">${F.done}/${F.leads} questions<span class="b" role="img" aria-label="${pct}% answered"><i style="width:${pct}%"></i></span></span>` : `<span class="q">${F.D.recs.length} record${F.D.recs.length === 1 ? '' : 's'}</span>`}<span class="t">${ico('clock','sm')}${caseAgo(c)}</span></div>
    </div></article>`;
}
/* A — ledger: a list built for scanning, grouped by status */
function caseLedger(L){
  const row = c => { const F = caseFacts(c), pct = F.leads ? Math.round(F.done / F.leads * 100) : 0;
    return `<div class="cs2-r${c.status === 'closed' ? ' archived' : ''}" role="row" style="--cc:${esc(c.color)}"><a class="case-hit" href="${caseHash(c.id)}" aria-label="Open ${esc(c.name)}"></a>
      <div class="cs2-n" role="cell">${caseSq(c)}<div><b>${esc(c.name)}</b><small>${c.scope ? esc(c.scope) : '<i>No scope written yet</i>'}</small></div></div>
      <div role="cell">${c.stash ? `<span class="chip sq" title="${esc(c.stash.file)}">${ico('archive','sm')}In a file</span>` : statusTag(c.status)}</div>
      <div class="cs2-lq" role="cell">${F.leads ? `<span>${F.done} of ${F.leads} answered</span><span class="b"><i style="width:${pct}%"></i></span>` : '<span class="none">No questions</span>'}</div>
      <div class="num" role="cell">${c.stash ? (c.stash.n || {}).entries || 0 : F.D.entries.length}</div><div class="num" role="cell">${c.stash ? (c.stash.n || {}).records || 0 : F.D.recs.length}</div><div class="num${F.mal ? ' r' : ''}" role="cell">${F.mal}</div>
      <div role="cell" class="cs2-lsp">${caseSpark(F.weeks, c.color)}</div><div class="up" role="cell">${caseAgo(c)}</div><div role="cell" class="cs2-la">${caseActs(c)}</div></div>`; };
  const groups = [['pin', 'Pinned', L.filter(c => c.pinned)], ['', 'Active', L.filter(c => !c.pinned && c.status === 'active')], ['', 'In review', L.filter(c => !c.pinned && c.status === 'review')], ['', 'Archived', L.filter(c => !c.pinned && c.status === 'closed')]];
  return `<div class="cs2-led" role="table" aria-label="Cases"><div class="cs2-h" role="row"><span role="columnheader">Case</span><span role="columnheader">Status</span><span role="columnheader">Questions</span><span class="num" role="columnheader">Entries</span><span class="num" role="columnheader">Records</span><span class="num" role="columnheader">Malicious</span><span role="columnheader">Activity · 12 weeks</span><span class="num" role="columnheader">Updated</span><span role="columnheader"><span class="sr">Actions</span></span></div>
    ${groups.filter(g => g[2].length).map(([i, l, R]) => `<div class="cs2-g" role="row"><span role="cell">${i ? ico(i,'sm') : ''}${l}<small>${R.length}</small></span></div>${R.map(row).join('')}`).join('')}
    <button class="cs2-addrow" data-act="newCase">${ico('plus','sm')}New case</button></div>`;
}
function caseListRepaint(){ const l = $('cs2List'); if(l) l.innerHTML = caseListBody(); }
function bindCases(){
  const q = $('cs2Q'), s = $('cs2Sort');
  if(q) q.oninput = () => { UI.cq = q.value; clearTimeout(bindCases.t); bindCases.t = setTimeout(caseListRepaint, 100); };
  if(s) s.onchange = () => { UI.csort = s.value; caseListRepaint(); };
}
function viewCase(tab){
  const c = theCase(), D = derive();
  const counts = {vault:D.entries.length, entities:caseEntList(c.id).length, timeline:D.recs.filter(r => r.ts).length, questions:D.recs.filter(r => r.type === 'lead' && !r.answer).length || null, media:D.recs.reduce((n, r) => n + (r.att ? r.att.length : 0) + (r.big ? 1 : 0), 0) || null};
  const body = {map:caseMapView, media:caseMedia, overview:caseOverview, vault:caseVault, entities:caseEntities, timeline:caseTimeline, graph:caseGraph, questions:caseQuestions, infra:caseInfra, report:caseReport, story:typeof caseStory === 'function' ? caseStory : caseOverview}[tab] || caseOverview;
  return `<div class="chead${tab === 'graph' ? ' g' : ''}" style="--cc:${esc(c.color)}">
    <div class="row1"><span class="cicon" style="--cc:${esc(c.color)}">${ico(c.icon)}</span>
      <div style="flex:1;min-width:0"><h1>${esc(c.name)}</h1><div class="meta">${statusTag(c.status)}<span>${ico('calendar','sm')}Opened ${esc(E.fmtDate(c.created, tz()))}</span><span>${ico('user','sm')}${esc(c.owner)}</span></div></div>
      <div class="acts"><button class="iconbtn" data-act="caseMenu" data-id="${c.id}" aria-label="More for this case" title="Snapshots, export, archive…">${ico('ellipsis','sm')}</button><button class="btn" data-act="editCase" aria-label="Edit case">${ico('pencil','sm')}<span class="bl">Edit</span></button><button class="btn" data-act="addEntry">${ico('plus','sm')}<span class="bl">Add entry</span><span class="bm">Entry</span></button><button class="btn primary" data-act="capture">${ico('plus','sm')}Capture</button></div></div>
    <nav class="tabs" role="tablist">${caseTabs().map(([k, l, i]) => `<a class="tab" role="tab" href="${caseHash(c.id, k)}" aria-selected="${tab === k}">${ico(i,'sm')}${l}${counts[k] ? `<span class="cnt">${counts[k]}</span>` : ''}</a>`).join('')}</nav></div>
  ${body(c, D)}`;
}

function caseOverview(c, D){
  if(!D.recs.length && !D.entries.length) return `<div class="scroll">${empty('folder-open','This case is empty','Add a vault entry for anything you know — a person, a handle, a wallet — or press <kbd>N</kbd> and paste raw evidence. Entities come out on their own.',
    `<button class="btn primary" data-act="addEntry">${ico('plus','sm')}Add entry</button><button class="btn" data-act="capture">Capture evidence</button>`)}</div>`;
  const obs = []; for(const r of D.recs) for(const o of E.observations(r)) if(o.hot) obs.push({r, o});
  const byTag = new Map(); for(const x of obs){ if(!byTag.has(x.o.tag)) byTag.set(x.o.tag, []); byTag.get(x.o.tag).push(x); }
  const leads = D.recs.filter(r => r.type === 'lead'), done = leads.filter(r => r.answer).length;
  const byGroup = countBy(D.entries, e => TYPES[e.type].group);
  const key = D.entries.filter(e => e.starred || e.priority === 'critical').slice(0, 6);
  const beacon = [...D.ents.values()].map(e => ({e, b:E.beaconOf(e.recs.map(r => r.ts))})).find(x => x.b && x.b.regular && x.e.k === 'hostport');
  return `<div class="scroll"><div class="page">
    ${c.scope ? `<p style="margin:0 0 20px;max-width:880px;color:var(--text-2);font-size:calc(16px * var(--ts,1));line-height:1.65">${esc(c.scope)}</p>` : ''}
    ${typeof activityCard === 'function' ? activityCard(c) : ''}
    <div class="stats" style="margin-bottom:18px">
      ${stat('layers','var(--accent)', D.entries.length, 'Vault entries', byGroup.slice(0, 2).map(([g, n]) => n + ' ' + GROUPS.find(x => x[0] === g)[1].toLowerCase()).join(' · '), caseHash(c.id,'vault'))}
      ${stat('clock','var(--amber)', D.recs.length, 'Evidence records', D.recs.filter(r => r.ts).length + ' on the timeline', caseHash(c.id,'timeline'))}
      ${stat('shield-alert','var(--red)', D.entries.filter(e => entryVerdict(e) === 'malicious').length, 'Malicious', 'judged in this case', caseHash(c.id,'vault'))}
      ${stat('list-checks','var(--green)', done + '/' + leads.length, 'Questions answered', leads.length - done + ' still open', caseHash(c.id,'questions'))}
    </div>
    ${typeof cpCard === 'function' ? cpCard(c) : ''}
    ${(l => l ? `<div style="margin-top:18px">${l}</div>` : '')(typeof linksCard === 'function' ? linksCard(c) : '')}
    <div class="grid cols-main" style="margin-top:18px">
      <div class="stack">
        <a class="card mapcard" href="${caseHash(c.id,'graph')}"><header><h3>Case map</h3><span class="t3">${D.entries.length} entries · ${D.links.length} relationships</span><span class="btn sm ghost" style="margin-left:auto">Open graph ${ico('chevron-right','sm')}</span></header><div class="body">${caseMap(c.id, 720, 260)}</div></a>
        <section class="card"><header><h3>Key entries</h3><a class="btn sm ghost" href="${caseHash(c.id,'vault')}">Open vault ${ico('chevron-right','sm')}</a></header><div class="kel">${key.map(keyRow).join('')}</div></section>
        <section class="card"><header><h3>What the evidence adds up to</h3><span class="t3">heuristic</span></header><div class="body">
          ${[...byTag.entries()].map(([tag, l]) => `<div class="note amber obs"><span class="ic">${ico('triangle-alert','sm')}</span><div><b>${esc(tag[0].toUpperCase() + tag.slice(1))}</b> — ${esc(l[0].o.t)} <button class="btn xs" data-act="selRec" data-id="${l[0].r.id}" style="margin-left:6px">Open</button>${l.length > 1 ? ` <span class="t3" style="font-size:calc(13px * var(--ts,1))">+${l.length - 1} more</span>` : ''}</div></div>`).join('') || '<span class="t3">Nothing combined yet.</span>'}
          <p class="heur">These point at combinations worth a look. They never set a verdict.</p></div></section>
      </div>
      <div class="stack">
        ${beacon ? `<div class="note accent"><span class="ic">${ico('radar','sm')}</span><div><b>Regular beacon</b> — <span class="mono">${esc(beacon.e.v)}</span> every ${esc(E.fmtGap(beacon.b.mean))}, jitter ${Math.round(beacon.b.jitter * 100)}% across ${beacon.b.n} sightings.</div></div>` : ''}
        <section class="card"><header><h3>Questions</h3><span class="t3">${done} of ${leads.length}</span></header><div class="body flush">
          ${leads.map(l => `<button class="li" data-act="selRec" data-id="${l.id}"><span style="color:${l.answer ? 'var(--green)' : 'var(--text-3)'}">${ico(l.answer ? 'check' : 'circle-dot','sm')}</span><div class="main2"><b style="font-weight:520${l.answer ? ';color:var(--text-2)' : ''}">${esc(l.title)}</b></div></button>`).join('')}</div></section>
        <section class="card"><header><h3>Notes</h3><a class="btn sm ghost" href="#/notes" data-act="nf" data-v="${c.id}">All ${ico('chevron-right','sm')}</a></header><div class="body">
          ${quickNote(c.id)}<div class="board mini">${(DB.notes || []).filter(n => n.caseId === c.id).sort((a, b) => (b.pinned - a.pinned) || b.updated - a.updated).slice(0, 4).map(n => noteCard(n, true)).join('')}</div></div></section>
        <section class="card"><header><h3>Vault composition</h3></header><div class="body"><div class="compo">${donut(GROUPS.map(([g, l,, col]) => ({label:l, n:D.entries.filter(e => TYPES[e.type].group === g).length, color:'var(' + col + ')'})).filter(p => p.n))}
          <div class="legend">${GROUPS.map(([g, l,, col]) => { const n = D.entries.filter(e => TYPES[e.type].group === g).length; return n ? `<button data-act="vcat" data-v="${g}"><i style="background:var(${col})"></i>${l}<b>${n}</b></button>` : ''; }).join('')}</div></div></div></section>
      </div></div></div></div>`;
}

/* ---------- vault ---------- */
function keyRow(e){
  const t = TYPES[e.type], v = entryVerdict(e), m = entryMentions(e).length, f = t.fields.slice(1).find(([n]) => e.fields[n] && e.fields[n] !== '—');
  return `<button class="kel-r" data-act="selEntry" data-id="${e.id}" aria-current="${!!(UI.sel && UI.sel.id === e.id)}">
    <span class="kel-t">${ico(t.icon,'sm')}${esc(t.label)}</span>
    <span class="kel-v"><b class="${MONO_TYPES.has(e.type) ? 'mono' : ''}" title="${esc(primary(e))}">${esc(primary(e))}</b>${f ? `<small>${esc(f[1])}: ${esc(e.fields[f[0]])}</small>` : ''}</span>
    <span class="kel-s">${v ? `<span class="kel-vd ${v}">${esc(v[0].toUpperCase() + v.slice(1))}</span>` : '<span class="kel-vd">No verdict</span>'}<span class="kel-p ${e.priority}">${esc(e.priority[0].toUpperCase() + e.priority.slice(1))}</span></span>
    <span class="kel-m" title="Records that mention it">${m ? m + ' rec' : ''}</span>${e.starred ? `<span class="kel-star" role="img" aria-label="Starred">${ico('star','sm')}</span>` : '<span></span>'}</button>`;
}
/* everything a vault card or row says about an entry, worked out once per change */
const ECTX = {rev:-1, m:new Map()};
function entryCtx(e){
  if(ECTX.rev !== rev){ ECTX.rev = rev; ECTX.m.clear(); }
  let x = ECTX.m.get(e.id); if(x) return x;
  const k = entryKey(e), recs = entryMentions(e), ts = recs.map(r => r.ts).filter(Boolean).sort((a, b) => a - b), t = TYPES[e.type];
  const links = DB.links.filter(l => l.a === e.id || l.b === e.id).map(l => entryById(l.a === e.id ? l.b : l.a)).filter(Boolean);
  const g = k && typeof globalEnts === 'function' ? globalEnts().get(k) : null;
  const other = [...new Set([...(g ? g.recs.map(r => r.caseId) : []), ...(k ? DB.entries.filter(z => z.caseId !== e.caseId && entryKey(z) === k).map(z => z.caseId) : [])])].filter(id => id !== e.caseId).map(theCase).filter(Boolean);
  const look = k ? (((DB.intel && DB.intel.lookHist) || []).find(h => h.k + ':' + h.v === k)) : null;
  const open = k ? DB.records.filter(r => r.caseId === e.caseId && r.type === 'lead' && !r.answer && r.ents.some(z => entKey(z) === k)).length : 0;
  const facts = t.fields.slice(1).filter(([n]) => e.fields[n] && String(e.fields[n]).trim() && e.fields[n] !== '—').slice(0, 3);
  const src = recById(e.src), pic = src && (src.att || []).find(a => /^image\//.test(a.type) || /^video\//.test(a.type));
  x = {k, recs, first:ts[0], last:ts[ts.length - 1], links, other, look, open, facts, pic, watched:!!(k && DB.watch && DB.watch[k]), note:(e.notes || '').split('\n').find(l => l.trim()) || ''};
  ECTX.m.set(e.id, x); return x;
}
const shortDay = ts => ts ? new Date(ts).toISOString().slice(5, 10) : '';
function entryCard(e){
  const t = TYPES[e.type], v = entryVerdict(e), X = entryCtx(e), mono = MONO_TYPES.has(e.type);
  const seen = X.recs.length ? `${X.recs.length} record${X.recs.length > 1 ? 's' : ''}${X.first ? ' · ' + shortDay(X.first) + (X.last && shortDay(X.last) !== shortDay(X.first) ? '–' + shortDay(X.last) : '') : ''}` : '';
  return `<div class="ecard ec2${v === 'malicious' ? ' bad' : v === 'suspicious' ? ' sus' : ''}" data-id="${e.id}" aria-current="${!!(UI.sel && UI.sel.id === e.id)}"><button class="gcard-hit" data-act="selEntry" data-id="${e.id}" aria-label="${esc(t.label + ': ' + primary(e))}"></button>
    ${typeof vbPickBtn === 'function' ? vbPickBtn(e) : ''}<div class="h">${X.pic ? `<span class="ec-pic"><img data-pid="${esc(X.pic.id)}" data-pk="${/^video/.test(X.pic.type) ? 'video' : 'image'}" alt=""></span>` : tbadge(e.type)}<div class="tt"><div class="kind">${esc(t.label)}${X.other.length ? ` <span class="ec-also" title="Also in ${esc(X.other.map(c => c.name).join(', '))}">${ico('git-compare-arrows','sm')}${X.other.length === 1 ? esc(caseNm(X.other[0])) : X.other.length + ' cases'}</span>` : ''}</div>
      <div class="val${mono ? ' mono' : ''}" title="${esc(primary(e))}">${esc(primary(e))}</div></div>
      ${X.watched ? `<span class="ec-w" title="Watched — you hear when it shows up again">${ico('eye','sm')}</span>` : ''}<span class="star${e.starred ? ' on' : ''}" data-act="star" data-id="${e.id}" role="button" tabindex="0" aria-label="${e.starred ? 'Unstar' : 'Star'}">${ico('star','sm')}</span></div>
    ${X.facts.length ? `<dl>${X.facts.map(([n, l]) => `<dt>${esc(l)}</dt><dd title="${esc(e.fields[n])}">${esc(e.fields[n])}</dd>`).join('')}</dl>` : ''}
    ${X.note ? `<p class="ec-note">${esc(X.note)}</p>` : ''}
    <ul class="ec-sig">${(f => f ? `<li class="pf" title="${esc(f.why)}">${ico('shield-alert','sm')}<span>${esc(f.t)}</span></li>` : '')(typeof ipfEntryFlag === 'function' ? ipfEntryFlag(e) : null)}${v || X.look ? `<li class="${v || ''}">${ico(v === 'malicious' ? 'shield-alert' : v === 'benign' ? 'shield-check' : 'shield','sm')}<span>${v ? esc(v[0].toUpperCase() + v.slice(1)) : 'No verdict'}${X.look ? ` · lookup ${esc(X.look.band || '')}${X.look.score != null ? ' ' + X.look.score : ''}` : ''}</span></li>` : ''}
      ${seen ? `<li>${ico('file-text','sm')}<span>${esc(seen)}</span></li>` : ''}
      ${X.links.length ? `<li title="${esc(X.links.map(primary).join(', '))}">${ico('link','sm')}<span>${X.links.length} link${X.links.length > 1 ? 's' : ''}: ${esc(X.links.slice(0, 2).map(primary).join(', '))}${X.links.length > 2 ? ' …' : ''}</span></li>` : ''}
      ${X.open ? `<li class="q">${ico('circle-help','sm')}<span>${X.open} open question${X.open > 1 ? 's' : ''}</span></li>` : ''}</ul>
    <div class="f">${prioLabel(e.priority)}<span class="ec-tags">${e.tags.slice(0, 2).map(tg => `<span class="chip sq">#${esc(tg)}</span>`).join('')}${e.tags.length > 2 ? `<span class="t3">+${e.tags.length - 2}</span>` : ''}</span><span class="sp"></span>
      <span class="ec-act">${X.k ? `<button class="iconbtn" data-act="ecCopy" data-id="${e.id}" aria-label="Copy ${esc(primary(e))}" title="Copy">${ico('copy','sm')}</button>` : ''}${X.k && X.recs.length ? `<button class="iconbtn" data-act="pivot" data-id="${esc(X.k)}" aria-label="Its events in the timeline" title="Its events in the timeline">${ico('clock','sm')}</button>` : ''}<button class="iconbtn" data-act="showInGraph" data-id="${e.id}" aria-label="Show in the graph" title="Show in the graph">${ico('waypoints','sm')}</button></span></div></div>`;
}
/* the dense list: one row per entry, sortable */
/* the list's column sort, applied to the whole filtered list before it is cut into pages */
function entryRowsSort(list){
  const sk = UI.vsk || '', sd = UI.vsd || 'desc', val = e => { const X = entryCtx(e); return sk === 'value' ? primary(e).toLowerCase() : sk === 'type' ? TYPES[e.type].label : sk === 'verdict' ? ({malicious:3, suspicious:2, benign:0}[entryVerdict(e)] ?? 1) : sk === 'prio' ? {critical:3, high:2, medium:1, low:0}[e.priority] : sk === 'recs' ? X.recs.length : sk === 'last' ? X.last || 0 : sk === 'links' ? X.links.length : 0; };
  return sk ? list.slice().sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * (sd === 'asc' ? 1 : -1); }) : list; }
function entryRows(list, pick){
  const sk = UI.vsk || '', sd = UI.vsd || 'desc';
  const L = pick ? list : entryRowsSort(list);
  const th = (k, l, c) => `<th class="${c || ''}"${sk === k ? ` aria-sort="${sd === 'asc' ? 'ascending' : 'descending'}"` : ''}><button data-act="vSort" data-v="${k}">${l}${sk === k ? ico(sd === 'asc' ? 'chevron-up' : 'chevron-down','sm') : ''}</button></th>`;
  return `<div class="card ev-list" style="overflow:auto"><table class="tbl vl-t"><thead><tr>${pick ? '<th class="c-pk"><span class="sr">Select</span></th>' : ''}<th class="c-st"><span class="sr">Star</span></th>${th('value', 'Entry')}${th('type', 'Type', 'hide-m')}<th class="hide-m">Details</th>${th('verdict', 'Verdict')}${th('prio', 'Priority', 'hide-m')}${th('recs', 'Records', 'n')}${th('last', 'Last seen', 'hide-m')}${th('links', 'Links', 'n hide-m')}</tr></thead><tbody>
    ${L.map(e => { const X = entryCtx(e), v = entryVerdict(e), t = TYPES[e.type];
      return `<tr data-act="selEntry" data-id="${e.id}" tabindex="0" aria-current="${!!(UI.sel && UI.sel.id === e.id)}">${pick ? `<td class="c-pk">${vbPickBtn(e)}</td>` : ''}<td class="c-st"><span class="star${e.starred ? ' on' : ''}" data-act="star" data-id="${e.id}" role="button" tabindex="0" aria-label="${e.starred ? 'Unstar' : 'Star'}">${ico('star','sm')}</span></td>
        <td><div class="vl-v">${tbadge(e.type)}<span class="${MONO_TYPES.has(e.type) ? 'mono' : ''}" title="${esc(primary(e))}">${esc(primary(e))}</span>${(f => f ? `<span class="vflag" title="${esc(f.why)}">${ico('shield-alert','sm')}${esc(f.t)}</span>` : '')(typeof ipfEntryFlag === 'function' ? ipfEntryFlag(e) : null)}${X.watched ? `<span class="ec-w" title="Watched">${ico('eye','sm')}</span>` : ''}${X.other.length ? `<span class="ec-also">${ico('git-compare-arrows','sm')}${esc(X.other.map(c => caseNm(c)).join(', '))}</span>` : ''}</div></td>
        <td class="hide-m t2">${esc(t.label)}</td><td class="hide-m t2 vl-d">${esc(X.facts.map(([n]) => e.fields[n]).join(' · '))}</td><td>${v ? vdLabel(v) : '<span class="t3">—</span>'}</td><td class="hide-m">${prioLabel(e.priority)}</td>
        <td class="n">${X.recs.length || '<span class="t3">0</span>'}</td><td class="hide-m t2 mono">${X.last ? esc(E.fmtFull(X.last, tz()).slice(5, 16)) : '<span class="t3">—</span>'}</td><td class="n hide-m">${X.links.length || '<span class="t3">0</span>'}</td></tr>`; }).join('')}</tbody></table></div>`;
}
function caseVault(c, D){
  const q = UI.vq.toLowerCase(), cat = UI.vcat, F = vbF(c.id);
  const base = D.entries.filter(e => (cat === 'all' || (cat === 'starred' ? e.starred : cat === 'priority' ? /high|critical/.test(e.priority) : TYPES[e.type].group === cat)) &&
    (!q || (Object.values(e.fields).join(' ') + ' ' + e.tags.join(' ') + ' ' + e.notes + ' ' + TYPES[e.type].label).toLowerCase().includes(q)));
  const asList0 = DB.prefs.vLay === 'list', list = (asList0 && UI.vsk ? entryRowsSort : x => x)(vbSort(vbFilter(base, F), F.sort));
  if(UI.vPick && UI.vPick.size){ const have = new Set(D.entries.map(e => e.id)); for(const i of [...UI.vPick]) if(!have.has(i)) UI.vPick.delete(i); }
  const asList = DB.prefs.vLay === 'list', lim = (asList ? VB_LIM.list : VB_LIM.cards) * ((UI.vLim || 0) + 1), byGroup = cat === 'all' && F.sort === 'prio' && !asList;
  /* draw only the first few hundred; the rest come with "show more" */
  const shown = byGroup ? GROUPS.flatMap(([g]) => list.filter(e => TYPES[e.type].group === g)) : list;   /* the order on screen, for ranges and pages */
  const drawn = shown.slice(0, lim); UI.vShown = shown.map(e => e.id);
  const more = list.length > drawn.length ? `<div class="vb-more"><span class="t3">Showing ${drawn.length.toLocaleString()} of ${list.length.toLocaleString()}</span><button class="btn sm" data-act="vbMore">Show ${Math.min(asList ? VB_LIM.list : VB_LIM.cards, list.length - drawn.length).toLocaleString()} more</button>${list.length - drawn.length > (asList ? VB_LIM.list : VB_LIM.cards) ? `<button class="btn sm ghost" data-act="vbMore" data-v="all">Show all</button>` : ''}</div>` : '';
  const auto = [...D.ents.values()].filter(x => KIND_TO_TYPE[x.k] && x.k !== 'hostport' && !D.byKey.has(x.id) && verdictOf(x.id) !== 'benign' && (cat === 'all' || TYPES[KIND_TO_TYPE[x.k]].group === cat) && (!q || x.v.toLowerCase().includes(q)));
  const catBtn = (id, label, n, col) => `<button class="vcat" data-act="vcat" data-v="${id}" aria-pressed="${cat === id}">${col ? `<span class="sw" style="--c:var(${col})"></span>` : ''}${label}<span class="cnt">${n}</span></button>`;
  const groups = byGroup ? GROUPS.filter(([g]) => drawn.some(e => TYPES[e.type].group === g)) : null;
  return `<div class="scroll"><div class="vault${UI.vPick && UI.vPick.size ? ' picking' : ''}">
    <aside class="vcats"><div class="caps" style="padding:0 10px 8px">Views</div>
      ${catBtn('all','All entries', D.entries.length)}${catBtn('starred','Starred', D.entries.filter(e => e.starred).length)}${catBtn('priority','High priority', D.entries.filter(e => /high|critical/.test(e.priority)).length)}${typeof svVaultList === 'function' ? svVaultList(c.id) : ''}
      <div class="caps" style="padding:18px 10px 8px">Categories</div>
      ${GROUPS.map(([g, l,, col]) => catBtn(g, l, D.entries.filter(e => TYPES[e.type].group === g).length, col)).join('')}</aside>
    <div class="vmain">
      <div class="toolbar"><div class="search-in">${ico('search')}<label class="sr" for="vq">Search this vault</label><input id="vq" class="inp" placeholder="Search entries, fields, tags…" value="${esc(UI.vq)}"></div>
        <span class="t3" style="font-size:calc(14px * var(--ts,1))">${list.length === D.entries.length ? list.length.toLocaleString() + ' entries' : list.length.toLocaleString() + ' of ' + D.entries.length.toLocaleString() + ' entries'}</span><span style="flex:1"></span>${(n => n ? `<button class="btn sm" data-act="dupOpen" title="Possible duplicates, look-alike domains and one name on several accounts — review">${ico('merge','sm')}${n} to review</button>` : '')(typeof dupReviewCount === 'function' ? dupReviewCount(c.id) : 0)}${layoutSeg('vLay', DB.prefs.vLay || 'cards', [['cards','layout-grid','Cards'],['list','rows-3','List']])}
        ${DB.entries.some(e => e.type === 'person' || e.type === 'organization') ? `<button class="btn sm" data-act="idpList" title="Identity profiles — everything known about each person or organisation">${ico('users','sm')}Profiles</button>` : ''}<button class="btn" data-act="vimOpen" title="Bring in a Maltego graph, GraphML, a SpiderFoot scan or a CSV">${ico('upload','sm')}Import</button><button class="btn primary" data-act="addEntry">${ico('plus','sm')}Add entry</button></div>
      ${D.entries.length ? vbBar(D.entries, F) : ''}${vbBulk(list)}
      ${drawn.length && asList ? entryRows(drawn, true) : drawn.length ? (groups ? groups.map(([g, l, i, col]) => { const gl = drawn.filter(e => TYPES[e.type].group === g), all = list.filter(e => TYPES[e.type].group === g).length;
          return `<div class="vgroup"><span class="tb sm" style="--c:var(${col})">${ico(i)}</span><h3>${l}</h3><span class="t3">${all.toLocaleString()}</span></div><div class="egrid">${gl.map(entryCard).join('')}</div>`; }).join('')
        : `<div class="egrid">${drawn.map(entryCard).join('')}</div>`) + more
        : D.entries.length ? empty('filter', 'Nothing matches', 'Clear a filter or change the search.', `<button class="btn" data-act="vbClear">Clear filters</button>`)
        : auto.length ? empty('layers','Nothing in the vault yet', `Your evidence already names ${auto.length} indicator${auto.length === 1 ? '' : 's'} — they are just below. Add the ones that matter to the vault, add an entry by hand, or import earlier work.`, `<button class="btn primary" data-act="vbJumpAuto">${ico('chevron-down','sm')}See the ${auto.length} found</button><button class="btn" data-act="addEntry">${ico('plus','sm')}Add entry</button><button class="btn" data-act="vimOpen">${ico('upload','sm')}Import</button>`)
        : empty('layers','Nothing here yet','Add an entry by hand, capture evidence and promote what it finds, or import earlier work from Maltego, SpiderFoot or a CSV.', `<button class="btn primary" data-act="addEntry">${ico('plus','sm')}Add entry</button><button class="btn" data-act="vimOpen">${ico('upload','sm')}Import</button>`)}
      ${auto.length ? `<div class="vgroup" id="vAuto" style="margin-top:34px"><span class="tb sm" style="--c:var(--accent)">${ico('scan')}</span><h3>Found in evidence, not in the vault yet</h3><span class="t3">${auto.length}</span></div>
        <p class="t2" style="margin:-4px 0 14px;font-size:calc(14px * var(--ts,1))">Extracted automatically from captured records. Promote one to give it fields, a priority and a place on the graph.</p>
        <div class="egrid">${auto.slice(0, 12).map(x => { const t = TYPES[KIND_TO_TYPE[x.k]];
          return `<div class="ecard auto"><div class="h">${tbadge(t.id)}<div class="tt"><div class="kind">${esc(t.label)} · in ${x.recs.length} record${x.recs.length > 1 ? 's' : ''}</div><div class="val mono">${esc(x.v)}</div></div></div>
            <div class="f"><button class="btn xs" data-act="selEnt" data-id="${esc(x.id)}">Details</button><span class="sp"></span><button class="btn xs primary" data-act="promote" data-id="${esc(x.id)}">${ico('plus','sm')}Add to vault</button></div></div>`; }).join('')}</div>` : ''}
    </div></div></div>`;
}

/* ---------- timeline ---------- */
/* day headings, read once per quarter hour (every real time zone offset is a multiple of 15 minutes) */
const DAY_C = new Map();
function dayOf(ts){ const z = tz(), k = z + '|' + Math.floor(ts / 9e5); let v = DAY_C.get(k); if(v === undefined){ if(DAY_C.size > 60000) DAY_C.clear(); v = E.fmtDay(Math.floor(ts / 9e5) * 9e5, z); DAY_C.set(k, v); } return v; }
function caseTimeline(c, D){
  /* Explorer (2.1) replaces the event list for those who chose it; links that open "the events" open it too */
  if(UI.tlMode === 'events' && DB.prefs.tlView === 'explore' && typeof tleView === 'function') UI.tlMode = 'explore';
  if(UI.tlMode === 'explore' && typeof tleView !== 'function') UI.tlMode = 'events';
  const list = UI.tlMode === 'events' ? D.recs.filter(passes) : [];
  const hosts = countBy(D.recs, r => r.host);
  const bar = `<div class="tlbar"><div class="seg" role="group" aria-label="View">${typeof tleView === 'function' ? `<button data-act="tlMode" data-v="explore" aria-pressed="${UI.tlMode === 'explore'}" title="Time ranges, a chart you can drag across, bursts and insights">${ico('radar','sm')}Explorer</button>` : ''}<button data-act="tlMode" data-v="events" aria-pressed="${UI.tlMode === 'events'}">${ico('clock','sm')}Events</button><button data-act="tlMode" data-v="story" aria-pressed="${UI.tlMode === 'story'}">${ico('book-open','sm')}Story</button><button data-act="tlMode" data-v="patterns" aria-pressed="${UI.tlMode === 'patterns'}">${ico('activity','sm')}Patterns</button><button data-act="tlMode" data-v="chain" aria-pressed="${UI.tlMode === 'chain'}">${ico('route','sm')}Attack chain</button><button data-act="tlMode" data-v="procs" aria-pressed="${UI.tlMode === 'procs'}">${ico('git-branch','sm')}Processes</button><button data-act="tlMode" data-v="moves" aria-pressed="${UI.tlMode === 'moves'}">${ico('waypoints','sm')}Movement</button><button data-act="tlMode" data-v="rules" aria-pressed="${UI.tlMode === 'rules'}">${ico('shield-check','sm')}Rules</button></div>
    ${UI.tlMode === 'events' ? `<div class="search-in tlq">${ico('filter')}<label class="sr" for="tlq">Filter the timeline</label><input id="tlq" class="inp" placeholder="Filter — host:DC01 verdict:malicious 4624" value="${esc(UI.q || '')}" autocomplete="off" spellcheck="false"></div>${UI.q && typeof HU_ACTS !== 'undefined' ? `<button class="iconbtn" data-act="huSave" aria-label="Save this filter as a hunt across all cases" title="Save as a hunt across all cases">${ico('crosshair','sm')}</button>` : ''}<span class="t3" style="font-size:calc(14px * var(--ts,1))">${list.length} of ${D.recs.length}</span>
    ${hosts.slice(0, 5).map(([h, n]) => `<button class="chip" data-act="facet" data-f="host" data-v="${esc(h)}" aria-pressed="${UI.facet.host === h}">${esc(h)}<span class="n">${n}</span></button>`).join('')}
    ${UI.pivot ? `<span class="chip accent">Pivot: ${esc(entSplit(UI.pivot).v)} <button data-act="pivotOff" aria-label="Exit pivot">${ico('x','sm')}</button></span>` : ''}
    ${UI.facet.slot ? `<span class="chip accent">${esc(UI.facet.slot.day != null ? UI.facet.slot.day.replace(/^\w+,?\s*/, '') : WD[UI.facet.slot.wd])} ${String(UI.facet.slot.h).padStart(2, '0')}:00 <button data-act="slotOff" aria-label="Clear time filter">${ico('x','sm')}</button></span>` : ''}
    ${UI.facet.win ? `<span class="chip accent">${UI.facet.win.label ? esc(UI.facet.win.label) : '±5 min of ' + esc(E.fmtClock(UI.facet.win.at, tz()))} <button data-act="winOff" aria-label="Clear time window">${ico('x','sm')}</button></span>` : ''}
    ${UI.facet.ids ? `<span class="chip accent">${UI.facet.ids.length} ${esc(UI.facet.idsLabel || 'events a note cites')} <button data-act="idsOff" aria-label="Show all events">${ico('x','sm')}</button></span>` : ''}
    ${UI.facet.host || UI.pivot || UI.q || UI.facet.slot || UI.facet.win || UI.facet.ids ? `<button class="btn xs ghost" data-act="clearFilters">Clear</button>` : ''}
    <span class="sp"></span><button class="btn xs${UI.tlSel ? ' on' : ''}" data-act="tlSel" aria-pressed="${!!UI.tlSel}">${ico('square-check','sm')}Select</button><button class="btn xs${UI.tlHeat ? ' on' : ''}" data-act="tlHeat" aria-pressed="${!!UI.tlHeat}">${ico('grid-3x3','sm')}Heatmap</button>` : ''}</div>`;
  if(UI.tlMode === 'explore') return tleView(c, D, bar);
  if(UI.tlMode === 'story') return `<div class="scroll">${bar}${storyHTML(D)}</div>`;
  if(UI.tlMode === 'patterns') return `<div class="scroll">${bar}${tlxView(D)}</div>`;
  if(UI.tlMode === 'chain') return `<div class="scroll">${bar}${chainView(c, D)}</div>`;
  if(UI.tlMode === 'rules') return `<div class="scroll">${bar}${caseRulesView(c)}</div>`;
  if(UI.tlMode === 'procs') return `<div class="scroll">${bar}${procView(c, D)}</div>`;
  if(UI.tlMode === 'moves') return `<div class="scroll">${bar}${moveView(c, D)}</div>`;
  /* every matching event is in the list; only the ones near the screen are drawn (vlist.js) */
  const items = [], dayN = new Map(); let lastDay = null, prev = null;
  for(const r of list) if(r.ts){ const d = dayOf(r.ts); dayN.set(d, (dayN.get(d) || 0) + 1); }
  for(const r of list){
    if(r.ts){ const d = dayOf(r.ts);
      if(d !== lastDay){ const n = dayN.get(d) || 0; items.push({k:'d:' + d, h:58, sticky:true, r:() => `<div class="day"><b>${esc(d)}</b><span>${n} event${n > 1 ? 's' : ''} · ${esc(tz())}</span></div>`}); lastDay = d; prev = null; }
      if(prev !== null){ const g = r.ts - prev; if(g > 1000){ const px = Math.max(10, Math.min(56, Math.round(5 * Math.log2(g / 1000)))); items.push({k:'g:' + r.id, h:px, r:() => `<div class="gap${g > 36e5 ? ' wide' : ''}" style="--h:${px}px" aria-hidden="true"><em>${g > 36e5 ? ico('clock','sm') : ''}${esc(E.fmtGap(g))}${g > 36e5 ? ' gap' : ''}</em></div>`}); } }
      prev = r.ts;
    } else if(lastDay !== '-'){ items.push({k:'d:-', h:58, sticky:true, r:() => `<div class="day">No timestamp</div>`}); lastDay = '-'; prev = null; }
    items.push({k:r.id, h:r.body && r.body !== r.title ? 112 : 70, r:() => evWrap(r, evHTML(r, D, c))});
  }
  const h = vlist('tlV', items, {focus:UI.sel && UI.sel.kind === 'rec' ? UI.sel.id : null});
  if(UI.evPick){ const have = new Set(D.recs.map(r => r.id)); for(const i of [...UI.evPick]) if(!have.has(i)) UI.evPick.delete(i); }
  return `<div class="scroll">${bar}${UI.tlHeat ? heatHTML(D) : ''}<div class="tl${UI.tlSel || (UI.evPick && UI.evPick.size) ? ' picking' : ''}">${evBulkHTML(list)}${list.length ? h : !D.recs.length ? empty('clock','No events yet','Every timestamped record lands here — captured evidence, imported logs and dated vault entries.', `<button class="btn primary" data-act="capture">${ico('plus','sm')}Capture evidence</button>`) : empty('filter','Nothing matches','Clear the filters or change the search.', `<button class="btn" data-act="clearFilters">Clear filters</button>`)}</div></div>`;
}
const EVTYPE = {evidence:['file-text','var(--t-infra)','Evidence'], finding:['target','var(--amber)','Finding'], lead:['circle-help','var(--t-identity)','Question'], note:['notebook-pen','var(--text-3)','Note']};
function evHTML(r, D, c){
  const [ic, col, tl] = EVTYPE[r.type] || EVTYPE.note;
  const mal = r.ents.filter(e => verdictOf(entKey(e)) === 'malicious'), ob = E.observations(r).filter(o => o.hot), rel = r.ts ? E.relClock(r.ts, D.t0) : null;
  const ents = [...new Set(r.ents.map(entKey))].filter(id => { const k = entSplit(id).k; return !['eventid','file','path','regkey','hostport'].includes(k) && verdictOf(id) !== 'benign'; }).slice(0, 4);
  const meta = [r.host ? `<span>${ico('cpu','sm')}${esc(r.host)}</span>` : '', r.source ? `<span>${ico('scroll-text','sm')}${esc(r.source)}</span>` : '', r.ents.length ? `<span>${ico('fingerprint','sm')}${r.ents.length} entities</span>` : ''].filter(Boolean).join('');
  const badges = [mal.length ? `<span class="chip red sq">${ico('shield-alert','sm')}${mal.length} malicious</span>` : '', ob.length ? `<span class="chip amber sq" title="${esc(ob.map(o => o.t).join(' · '))}">${esc(ob[0].tag[0].toUpperCase() + ob[0].tag.slice(1))}${ob.length > 1 ? ' +' + (ob.length - 1) : ''}</span>` : '', r.type !== 'evidence' ? `<span class="chip sq">${tl}</span>` : '', r.tags.includes('key-evidence') ? `<span class="chip accent sq">${ico('star','sm')}Key</span>` : '', (r.att || []).length ? `<span class="chip sq">${ico('paperclip','sm')}${r.att.length}</span>` : ''].join('');
  return `<button class="ev${c.t0 === r.id ? ' t0' : ''}${mal.length ? ' mal' : ''}" data-act="selRec" data-id="${r.id}" aria-current="${!!(UI.sel && UI.sel.id === r.id)}">
    <span class="when"><span class="clk">${r.ts ? esc(E.fmtClock(r.ts, tz())) : '—'}${typeof tsShifted === 'function' && tsShifted(r) ? `<span class="tshift" title="${esc(tsShiftNote(r))}" aria-label="${esc(tsShiftNote(r))}">${ico('clock-alert','sm')}</span>` : ''}</span>${rel ? `<span class="rl">${rel}</span>` : ''}</span>
    <span class="mk" style="--c:${col}">${c.t0 === r.id ? ico('crosshair','sm') : ico(ic,'sm')}</span>
    <span class="bd"><span class="ttl">${esc(r.title)}</span>${meta ? `<span class="meta">${meta}</span>` : ''}
      ${r.body && r.body !== r.title ? `<span class="raw">${markEnts(r.body, r.ents)}</span>` : ''}
      ${ents.length ? `<span class="ents">${ents.map(id => { const {k, v} = entSplit(id); return `<span class="ent xs" data-v="${verdictOf(id)}">${kindBadge(k)}<span class="v">${esc(v)}</span></span>`; }).join('')}</span>` : ''}
      ${(r.det || []).length ? `<span class="evdet">${ico('file-code','sm')}${r.det.slice(0, 3).map(d => `<span class="sevt" style="--c:${sevOf(d.sev)[1]}">${esc(d.title)}</span>`).join('')}${r.det.length > 3 ? `<span class="t3">+${r.det.length - 3}</span>` : ''}</span>` : ''}</span>
    <span class="bdg">${badges}</span></button>`;
}
function storyHTML(D){
  const timed = D.recs.filter(r => r.ts && r.type !== 'lead');
  if(timed.length < 2) return empty('book-open','No story yet','Chapters appear once at least two records have a time.');
  const chs = E.chapters(timed), seen = new Set();
  return `<div class="tl" style="max-width:860px;padding-top:24px"><p class="t2" style="margin:0 0 26px;font-size:calc(15px * var(--ts,1));line-height:1.7">${timed.length} records, cut into <b style="color:var(--text)">${chs.length} chapters</b> wherever the pause is unusually long for this case. Everything is read back from the evidence; nothing is invented.</p>
    ${chs.map((items, i) => { const hosts = [...new Set(items.map(x => x.host).filter(Boolean))], fresh = [];
      for(const r of items) for(const e of r.ents){ const id = entKey(e); if(!seen.has(id)){ seen.add(id); if(verdictOf(id) === 'malicious') fresh.push(id); } }
      const title = (items.find(x => x.type === 'finding') || {}).title || (items.every(x => /^osint/.test(x.source)) ? 'Open-source research' : hosts.length === 1 ? 'Activity on ' + hosts[0] : 'Activity across ' + hosts.length + ' hosts');
      const a = items[0].ts, b = items[items.length - 1].ts;
      return `<div class="chap"><span class="num">${i + 1}</span><h3>${esc(title)}</h3><time>${esc(E.fmtFull(a, tz()).slice(5, 16))} – ${esc(E.fmtClock(b, tz()).slice(0, 5))} · ${esc(E.fmtGap(b - a))}</time>
        <p><b>${items.length}</b> records${hosts.length ? ' on <b>' + esc(hosts.join(', ')) + '</b>' : ''}. ${fresh.length ? '<b>' + fresh.length + '</b> malicious entities appear for the first time.' : ''}</p>
        ${fresh.length ? `<div class="wrap" style="margin-bottom:10px">${fresh.slice(0, 6).map(id => entPill(id)).join('')}</div>` : ''}
        <div class="card"><div class="body flush">${items.slice(0, 8).map(r => `<button class="li" data-act="selRec" data-id="${r.id}" style="padding:8px 16px"><span class="mono t3" style="font-size:calc(13px * var(--ts,1));width:62px">${esc(E.fmtClock(r.ts, tz()))}</span><div class="main2"><b style="font-weight:520;font-size:calc(14px * var(--ts,1))">${esc(r.title)}</b></div></button>`).join('')}${items.length > 8 ? `<div class="t3" style="padding:8px 16px;font-size:calc(13px * var(--ts,1))">+${items.length - 8} more</div>` : ''}</div></div></div>`; }).join('')}</div>`;
}

/* ---------- questions ---------- */
/* Infrastructure: what the case pivots on — domains and addresses, money, accounts, hours, chats and mail */
function caseInfra(c, D){
  const v = ['dom', 'money', 'acc', 'hours', 'chats', 'mail'].includes(UI.ivView) ? UI.ivView : 'dom';
  const seg = `<div class="seg qseg" role="group" aria-label="View"><button data-act="ivView" data-v="dom" aria-pressed="${v === 'dom'}">${ico('network','sm')}Domains &amp; addresses</button><button data-act="ivView" data-v="money" aria-pressed="${v === 'money'}">${ico('bitcoin','sm')}Money</button><button data-act="ivView" data-v="acc" aria-pressed="${v === 'acc'}">${ico('history','sm')}Accounts</button><button data-act="ivView" data-v="hours" aria-pressed="${v === 'hours'}">${ico('clock-3','sm')}Active hours</button><button data-act="ivView" data-v="chats" aria-pressed="${v === 'chats'}">${ico('message-square','sm')}Chat network</button><button data-act="ivView" data-v="mail" aria-pressed="${v === 'mail'}">${ico('mail','sm')}Mail</button></div>`;
  const body = v === 'money' ? walletView(c) : v === 'acc' ? footView(c) : v === 'hours' ? hrView(c) : v === 'chats' && typeof cnView === 'function' ? cnView(c) : v === 'mail' && typeof mailView === 'function' ? mailView(c) : infraView(c);
  return `<div class="scroll"><div class="page wide">${seg}${body}</div></div>`;
}
function caseQuestions(c, D){
  ensurePlaybooks();
  const leads = D.recs.filter(r => r.type === 'lead'), pbOf = r => ((r.tags || []).find(t => t.startsWith('playbook:')) || '').slice(9);
  const done = leads.filter(l => l.answer).length, pct = leads.length ? Math.round(done / leads.length * 100) : 0;
  const row = l => `<button class="li qrow" data-act="selRec" data-id="${l.id}"><span class="qchk${l.answer ? ' on' : ''}">${ico(l.answer ? 'check' : 'circle-dot','sm')}</span>
    <div class="main2"><b>${esc(l.title)}</b>${l.answer ? `<small class="ans">${esc(l.answer)}</small>` : l.body ? `<small>${esc(l.body)}</small>` : `<small>Open — select to answer</small>`}</div></button>`;
  const groups = [{id:'', name:'Case questions', icon:'circle-help', items:leads.filter(l => !pbOf(l))}];
  for(const l of leads){ const k = pbOf(l); if(!k) continue; let g = groups.find(x => x.id === k); if(!g){ const p = DB.playbooks.find(x => x.id === k); g = {id:k, name:p ? p.name : 'Playbook', icon:p ? p.icon : 'list-checks', items:[], pb:true}; groups.push(g); } g.items.push(l); }
  const sec = g => { const d = g.items.filter(l => l.answer).length; return `<section class="card qsec"><header><span class="qsec-ic">${ico(g.icon,'sm')}</span><h3>${esc(g.name)}${g.pb ? ' <span class="pill" style="--c:#8b5cf6">Playbook</span>' : ''}</h3><span style="flex:1"></span><span class="pb-prog"><i style="width:${g.items.length ? Math.round(d / g.items.length * 100) : 0}%"></i></span><span class="t3 mono">${d}/${g.items.length}</span></header>
    <div class="body flush">${g.items.map(row).join('')}</div></section>`; };
  const qv = ['hyp', 'src'].includes(UI.qView) ? UI.qView : 'q', A = c.ach || {hyps:[]};
  const seg = `<div class="seg qseg" role="group" aria-label="Show"><button data-act="qView" data-v="q" aria-pressed="${qv === 'q'}">${ico('list-checks','sm')}Open questions <span class="segn">${leads.length - done}</span></button><button data-act="qView" data-v="hyp" aria-pressed="${qv === 'hyp'}">${ico('scale','sm')}Hypotheses <span class="segn">${A.hyps.length}</span></button>${typeof srcView === 'function' ? `<button data-act="qView" data-v="src" aria-pressed="${qv === 'src'}">${ico('badge-check','sm')}Sources</button>` : ''}</div>`;
  if(qv === 'hyp') return `<div class="scroll"><div class="page">${seg}${achHTML(c, D)}</div></div>`;
  if(qv === 'src') return `<div class="scroll"><div class="page wide">${seg}${srcView(c)}</div></div>`;
  return `<div class="scroll"><div class="page narrow">${seg}
    <div class="qtop card"><div class="qring" style="--p:${pct}"><b>${pct}%</b></div><div style="flex:1;min-width:0"><h3>${done} of ${leads.length} questions answered</h3><p class="t3">Every open question is something the case does not know yet.</p></div>
      <button class="btn" data-act="pbMenu">${ico('list-checks','sm')}Run a playbook</button></div>
    <form class="card qadd" data-form="addQ"><label class="sr" for="newQ">New question</label><input id="newQ" class="inp" placeholder="What do you still need to find out?" autocomplete="off"><button class="btn primary" type="submit">${ico('plus','sm')}Add</button></form>
    ${leads.length ? groups.filter(g => g.items.length).map(sec).join('') : empty('list-checks','No questions yet','Add what you still need to find out — or run a playbook to start from a proven checklist.', `<button class="btn primary" data-act="pbMenu">${ico('list-checks','sm')}Run a playbook</button>`)}
  </div></div>`;
}
