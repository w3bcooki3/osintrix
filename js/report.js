/* ==========================================================================
   Case report — templates, redaction, embedded relationship map.
   One section model renders to HTML (screen / print) and Markdown.
   ========================================================================== */
const REP_T = [['full','Full','file-text'],['exec','Executive','briefcase'],['tech','Technical','cpu'],['ctf','CTF write-up','flag']];
/* redaction: emails, phone numbers, IPv4/IPv6, @handles and names of Person entries */
function redactor(D, on){
  if(!on) return s => String(s == null ? '' : s);
  const names = D.entries.filter(e => e.type === 'person').map(primary).filter(n => n && n.length > 2).sort((a, b) => b.length - a.length), alias = new Map(names.map((n, i) => [n.toLowerCase(), 'Person ' + String.fromCharCode(65 + i % 26) + (i >= 26 ? Math.floor(i / 26) : '')]));
  const nameRe = names.length ? new RegExp('\\b(' + names.map(n => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')\\b', 'gi') : null;
  return s => { s = String(s == null ? '' : s);
    s = s.replace(/(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/g, (m, a) => a + '•••@' + '•••.' + m.split('.').pop());
    s = s.replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, '$1.$2.x.x');
    s = s.replace(/\b([0-9a-f]{1,4}:[0-9a-f]{1,4}):[0-9a-f:]{2,}\b/gi, '$1:…');
    s = s.replace(/(\+?\d[\d ().-]{7,}\d)/g, m => /^\d{4}-\d\d-\d\d|^\d{1,2}:\d\d|^(\d{1,3}\.){3}\d{1,3}$/.test(m.trim()) ? m : m.replace(/\d(?=[\d ().-]{4})/g, '•'));          /* dates, times and IPs are not phone numbers */
    s = s.replace(/(^|[\s(])@([A-Za-z0-9_.]{2,})/g, (m, p, h) => p + '@' + h[0] + '•••');
    if(nameRe) s = s.replace(nameRe, m => alias.get(m.toLowerCase()) || '[name]');
    return s; };
}
function reportMap(c, D, red, w = 760, h = 380){
  const ents = D.entries.filter(e => e.pos), byId = new Map(ents.map(e => [e.id, e]));
  if(ents.length < 2) return '';
  const xs = ents.map(e => e.pos.x), ys = ents.map(e => e.pos.y), pad = 56;
  const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
  const k = Math.min((w - pad * 2) / Math.max(1, x1 - x0), (h - pad * 2) / Math.max(1, y1 - y0)), ox = (w - (x1 - x0) * k) / 2, oy = (h - (y1 - y0) * k) / 2;
  const P = e => [ox + (e.pos.x - x0) * k, oy + (e.pos.y - y0) * k];
  let s = `<svg class="repmap" viewBox="0 0 ${w} ${h}" role="img" aria-label="Relationship map: ${ents.length} entries, ${D.links.length} relationships" xmlns="http://www.w3.org/2000/svg">`;
  for(const l of D.links){ const a = byId.get(l.a), b = byId.get(l.b); if(!a || !b) continue; const [ax, ay] = P(a), [bx, by] = P(b);
    s += `<line x1="${ax.toFixed(1)}" y1="${ay.toFixed(1)}" x2="${bx.toFixed(1)}" y2="${by.toFixed(1)}" stroke="#8a93a6" stroke-opacity=".6" stroke-width="${l.conf >= 3 ? 1.8 : 1.1}"${l.conf <= 1 ? ' stroke-dasharray="4 3"' : ''}/>`; }
  for(const e of ents){ const [x, y] = P(e), v = entryVerdict(e), col = getComputedStyle(document.documentElement).getPropertyValue(TYPES[e.type].color).trim() || '#5b6cff', lab = red(primary(e)); const t = lab.length > 26 ? lab.slice(0, 25) + '…' : lab;
    s += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="7" fill="${col}" stroke="${v === 'malicious' ? '#e03131' : '#fff'}" stroke-width="2"/><text x="${x.toFixed(1)}" y="${(y + 20).toFixed(1)}" text-anchor="middle" font-size="10.5" font-family="Inter,sans-serif" fill="#4a5163">${esc(t)}</text>`; }
  return s + '</svg>';
}
function reportModel(c, D, tpl, redact){
  const red = redactor(D, redact), cites = [], S = [];
  const cite = id => { if(!id || !recById(id)) return ''; let i = cites.indexOf(id); if(i < 0){ cites.push(id); i = cites.length - 1; } return {n:i + 1, id}; };
  const f = D.recs.filter(r => r.type === 'finding'), ans = D.recs.filter(r => r.type === 'lead' && r.answer), open = D.recs.filter(r => r.type === 'lead' && !r.answer);
  const mal = D.entries.filter(e => entryVerdict(e) === 'malicious'), key = D.recs.filter(r => r.tags.includes('key-evidence'));
  const timed = D.recs.filter(r => r.ts && r.type !== 'lead');
  const para = (b, t, c2) => ({k:'p', b, t, c:c2});
  const row = (l, t, c2, mono) => ({k:'row', l, t, c:c2, mono});
  const add = (h, items, extra) => { if(items && items.length) S.push(Object.assign({h, items}, extra || {})); };
  const scale = `${D.recs.length} records, ${D.entries.length} vault entries (${mal.length} malicious), ${D.links.length} relationships${timed.length > 1 ? ', spanning ' + E.fmtGap(timed[timed.length - 1].ts - timed[0].ts) : ''}.`;
  if(tpl === 'ctf'){
    const flags = [...new Set(D.recs.flatMap(r => findFlags(r.title + '\n' + r.body + '\n' + (r.answer || ''))))].filter(x => !/\{\s*(\.\.\.|…|x+|flag)?\s*\}$/i.test(x));
    add('Challenge', [para('', red(c.scope || c.name))]);
    add('Flags', flags.map(x => row('Flag', red(x), null, true)));
    add('Answers', ans.map(a => para(red(a.title), red(a.answer), cite(a.id))));
    add('Solve path', D.recs.filter(r => r.type !== 'lead').map((r, i) => ({k:'step', n:i + 1, t:red(r.title), body:red(r.body).slice(0, 600), src:r.source, c:cite(r.id)})));
    add('Tools and sources used', [...new Set(D.recs.map(r => r.source).filter(Boolean))].map(s => row('Source', red(s))));
    add('Still open', open.map(a => para('', '☐ ' + red(a.title))));
  } else {
    const W = typeof rwSections === 'function' ? rwSections(c, D, red, tpl) : null;
    if(W) add('Bottom line', [{k:'bl', t:red(W.bl), level:W.C.level, edited:W.edited}]);
    add('Summary', [para('', red(c.scope || 'No scope written yet.')), para('Scale. ', scale)]);
    add('Findings', f.length ? f.map(x => para(red(x.title) + '. ', red(x.body), cite(x.id))) : [para('', 'None recorded.')]);
    /* the In short of every Infrastructure area, strongest first — the ones already in Findings (Add to the report) are not repeated */
    if((tpl === 'exec' || tpl === 'full') && typeof bfFind === 'function'){ const out = [];
      for(const area of Object.keys(BF_AREA)){ if(bfRecOf(area, c.id)) continue; const F = bfFind(area, c).filter(x => x.str === 'strong' || tpl === 'full').slice(0, tpl === 'exec' ? 2 : 4);
        for(const x of F) out.push(para(BF_AREA[area] + '. ', red(bfText(x.t)) + ' (' + x.str + ')')); }
      add('What the analysis found', out.slice(0, tpl === 'exec' ? 8 : 20)); }
    if(W) add('Attack path', W.path.map(p => row(p.tac, (p.r.ts ? rwDay(p.r.ts) + ' — ' : '') + red(p.what) + ' — ' + red(p.r.title), cite(p.r.id))), {cols:['Tactic', 'First seen in the evidence']});
    if(tpl !== 'exec' || key.length) add('Key evidence', key.map(r => row(r.ts ? E.fmtFull(r.ts, tz()).slice(0, 16) : '—', red(r.title), cite(r.id))));
    add('Answers', ans.map(a => para(red(a.title) + ' — ', red(a.answer), cite(a.id))));
    add('Still open', open.map(a => para('', '☐ ' + red(a.title))));
    if(tpl !== 'exec'){
      add('Relationship map', [{k:'map'}]);
      add('Malicious entities', mal.map(e => row(TYPES[e.type].label, red(primary(e)), cite(e.src), true)));
      add('Key relationships', D.links.filter(l => l.conf >= 2).slice(0, tpl === 'tech' ? 60 : 12).map(l => row(l.label, red(primary(entryById(l.a))) + ' → ' + red(primary(entryById(l.b))), cite(l.src))));
    }
    if(tpl === 'exec' && timed.length) add('Timeline at a glance', [timed[0], ...E.chapters(timed).map(ch => ch[0]).slice(1, 6), timed[timed.length - 1]].filter((r, i, a) => a.indexOf(r) === i).map(r => row(E.fmtFull(r.ts, tz()).slice(0, 16), red(r.title), cite(r.id))));
    if(tpl === 'full') add('Chronology', timed.slice(0, 40).map(r => row(E.fmtFull(r.ts, tz()), red(r.title), cite(r.id), true)), {cols:['Time', 'Event']});
    if(tpl === 'full'){ const H = typeof cpHist === 'function' ? cpHist() : new Map(); add('Indicators', caseIOCs(c.id).filter(x => x.verdict === 'malicious' || x.verdict === 'suspicious' || (H.get(x.id) && /malicious|suspicious/.test(H.get(x.id).band))).slice(0, 60)
      .map(x => { const h = H.get(x.id); return row((E.LABEL[x.k] || x.k) + ' · ' + (x.verdict || 'no verdict') + (h ? ' · live ' + h.score : ''), red(x.v), null, true); }), {cols:['Kind · verdict', 'Indicator']}); }
    if(W){ add('Recommendations', W.recs.map(r => ({k:'rec', key:r.key, when:r.when, t:red(r.t), why:red(r.why), items:r.items.map(red)})), {hidden:W.hidden});
      add('Confidence and limitations', [para('Confidence: ', W.C.level[0].toUpperCase() + W.C.level.slice(1) + (W.C.why.length ? ', based on ' + rwList(W.C.why, 6) : '') + '.'), ...W.C.lim.map(l => para('', '• ' + red(l)))]); }
    if(tpl === 'tech'){
      add('Chronology', timed.map(r => row(E.fmtFull(r.ts, tz()), red(r.title) + (r.host ? ' · ' + red(r.host) : ''), cite(r.id), true)));
      add('Indicators', caseIOCs(c.id).filter(x => x.verdict !== 'benign').slice(0, 200).map(x => row((E.LABEL[x.k] || x.k) + (x.verdict ? ' · ' + x.verdict : ''), red(x.v), null, true)));
      const rules = (DB.rules || []).filter(r => r.type === 'sigma' || (r.type === 'yara' && D.recs.length <= 2000)), hits = [];
      for(const r of rules){ const t = testRule(r, c.id); if(t.hits && t.hits.length) hits.push(row(r.type.toUpperCase(), r.title + ' — ' + t.hits.length + ' record' + (t.hits.length > 1 ? 's' : ''), cite(t.hits[0].id))); }
      add('Detection rules that match', hits);
      add('Files', D.recs.flatMap(r => (r.att || []).map(a => row(fmtBytes(a.size), red(a.name) + ' · sha256 ' + a.sha256, cite(r.id), true))));
    }
  }
  if(c.ach && c.ach.hyps.length && tpl !== 'ctf'){ const S = achScore(c.ach); add('Competing hypotheses', S.rank.map((s, i) => row(s.h.status === 'rejected' ? 'Rejected' : '#' + (i + 1), red(s.h.t) + ' — ' + s.inc.toFixed(1) + ' against, ' + s.con.toFixed(1) + ' for' + (s.h.note ? ' (' + red(s.h.note) + ')' : '')))
    .concat([para('', 'Ranked by weighted evidence against each hypothesis (analysis of competing hypotheses), across ' + c.ach.ev.length + ' pieces of evidence and assumptions.')])); }
  add('Evidence cited', cites.map((id, i) => { const r = recById(id); return {k:'src', n:i + 1, t:red(r.title), s:red(r.source || ''), h:(r.hash || '').slice(0, 16)}; }));
  return {S, cites, red};
}
function reportHTML(c, D, M){
  const ci = x => x && x.n ? ` <sup><a data-act="selRec" data-id="${x.id}">[${x.n}]</a></sup>` : '';
  const item = it => it.k === 'p' ? `<p>${it.b ? `<b style="color:var(--text)">${esc(it.b)}</b>` : ''}${esc(it.t)}${ci(it.c)}</p>`
    : it.k === 'row' ? `<div class="ev2"><span class="${it.mono ? 'mono ' : ''}t3" style="font-size:13px">${esc(it.l)}</span><span${it.mono ? ' class="mono" style="font-size:14px;overflow-wrap:anywhere"' : ''}>${esc(it.t)}${ci(it.c)}</span></div>`
    : it.k === 'step' ? `<div class="rstep"><span class="n">${it.n}</span><div><b>${esc(it.t)}</b>${ci(it.c)}${it.src ? ` <span class="t3" style="font-size:13px">· ${esc(it.src)}</span>` : ''}${it.body && it.body !== it.t ? `<pre>${esc(it.body)}</pre>` : ''}</div></div>`
    : it.k === 'map' ? `<figure class="repfig">${reportMap(c, D, M.red)}<figcaption>Entries from the vault and the relationships you drew. Solid lines are medium/high confidence, dashed are low; a red ring marks malicious.</figcaption></figure>`
    : it.k === 'bl' ? `<div class="rw-bl"><div class="rw-bh"><span class="rw-cf ${it.level}">${esc(RW_CONF[it.level])}</span>${it.edited ? '<span class="t3">edited by you</span>' : '<span class="t3">drafted from the case</span>'}<button class="btn xs ghost noprint" data-act="repEdit">${ico('pencil','sm')}Edit</button></div><p>${esc(it.t)}</p></div>`
    : it.k === 'rec' ? `<div class="rw-rec"><span class="rw-w ${it.when}">${esc(RW_WHEN[it.when])}</span><div><b>${esc(it.t)}</b><p>${esc(it.why)}</p>${it.items.length ? `<p class="mono t3">${esc(rwList(it.items, 6))}</p>` : ''}</div><button class="iconbtn noprint" data-act="repRecOff" data-id="${esc(it.key)}" aria-label="Drop this recommendation" title="Drop">${ico('x','sm')}</button></div>`
    : it.k === 'src' ? `<p style="font-size:14px">[${it.n}] ${esc(it.t)} · ${esc(it.s)} <span class="mono t3">sha256 ${esc(it.h)}…</span></p>` : '';
  return M.S.map(s => `<h2>${esc(s.h)}${s.hidden ? ` <button class="btn xs ghost noprint" data-act="repRecAll">Show ${s.hidden} dropped</button>` : ''}</h2>${s.items.map(item).join('')}`).join('');
}
function reportMdText(c, D, M, tplName){
  const ci = x => x && x.n ? ' [' + x.n + ']' : '', L = ['# ' + M.red(c.name), '', '_' + tplName + ' report · ' + tz() + (UI.redact ? ' · redacted' : '') + '_', ''];
  for(const s of M.S){ L.push('## ' + s.h, '');
    for(const it of s.items){
      if(it.k === 'p') L.push((it.b ? '**' + it.b.trim() + '** ' : '') + it.t + ci(it.c), '');
      else if(it.k === 'row') L.push('- ' + (it.mono ? '`' + it.l + '`' : it.l) + ' — ' + (it.mono ? '`' + it.t + '`' : it.t) + ci(it.c));
      else if(it.k === 'step') L.push(it.n + '. **' + it.t + '**' + ci(it.c) + (it.src ? ' _(' + it.src + ')_' : ''), ...(it.body && it.body !== it.t ? ['', '   ```', ...it.body.split('\n').map(l => '   ' + l), '   ```', ''] : []));
      else if(it.k === 'map') L.push('_Relationship map: open the case graph in OSINTrix, or print this report to PDF to include it._');
      else if(it.k === 'bl') L.push('> **Bottom line (' + RW_CONF[it.level] + ').** ' + it.t, '');
      else if(it.k === 'rec') L.push('- **' + RW_WHEN[it.when] + ': ' + it.t + '** — ' + it.why + (it.items.length ? ' (`' + it.items.slice(0, 8).join('`, `') + '`)' : ''));
      else if(it.k === 'src') L.push('[' + it.n + '] ' + it.t + ' · ' + it.s + ' · sha256 `' + it.h + '…`');
    }
    L.push(''); }
  return L.join('\n').replace(/\n{3,}/g, '\n\n');
}
function caseReport(c, D){
  const tpl = DB.prefs.repT || (c.id === 'c-lab' || /ctf/i.test(c.name) ? 'ctf' : 'full'), M = reportModel(c, D, tpl, !!UI.redact);
  return `<div class="scroll"><div class="page">
    <div class="toolbar rep-tb"><div class="seg" role="group" aria-label="Template">${REP_T.map(([v, l, i]) => `<button data-act="repT" data-v="${v}" aria-pressed="${tpl === v}">${ico(i,'sm')}${l}</button>`).join('')}</div>
      <label class="chk swl"><span class="sw"><input type="checkbox" data-act="repRedact"${UI.redact ? ' checked' : ''}><span></span></span>Redact personal data</label>
      <span class="sp"></span><button class="btn primary" data-act="shareDlg">${ico('share-2','sm')}Share…</button><button class="btn" data-act="exportMd">${ico('download','sm')}Markdown</button><button class="btn" data-act="exportDocx">${ico('download','sm')}Word</button><button class="btn" data-act="printReport">${ico('file-text','sm')}Print / PDF</button><button class="btn" data-act="iocMenu">${ico('fingerprint','sm')}IOCs &amp; case data${ico('chevron-down','sm')}</button></div>
    ${UI.redact ? `<p class="note" style="margin:0 0 14px"><span class="ic">${ico('eye-off','sm')}</span><span>Emails, phone numbers, IP addresses, @handles and the names of Person entries are masked in this view, the Markdown and the PDF. Check it before sharing — free-text can still hold personal details.</span></p>` : ''}
    <article class="doc"><h1>${esc(M.red(c.name))}</h1><p class="mono t3" style="font-size:13px">${esc(REP_T.find(x => x[0] === tpl)[1])} report · generated from ${D.recs.length} records and ${D.entries.length} vault entries · ${esc(tz())}${UI.redact ? ' · redacted' : ''}</p>
      ${reportHTML(c, D, M)}</article></div></div>`;
}
function reportMd(){ const c = theCase(), D = derive(), tpl = DB.prefs.repT || (c.id === 'c-lab' ? 'ctf' : 'full'); return reportMdText(c, D, reportModel(c, D, tpl, !!UI.redact), REP_T.find(x => x[0] === tpl)[1]); }
const REP_ACTS = {
  repT:(id, v) => { DB.prefs.repT = v; save(); renderMain(); },
  repRedact:(id, v, t) => { UI.redact = t.checked; renderMain(); }
};
