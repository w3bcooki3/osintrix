/* ==========================================================================
   Timeline · Explorer (2.1)
   The case's timed records read as a story and as a log at once: episodes
   (long silences split them), days, bursts of activity named by what happens
   in them, and every event in one line. A time range — presets, an exact
   From / To, or dragged on the chart — drives the list, the chart, the counts
   and the insights. The search is the timeline's own (host:, verdict:, field
   names…) plus sev: and stage:.

   Built for big cases: records are labelled once per change to the case,
   the range is found by halving the sorted list, repeats fold into one line,
   long bursts come 200 rows at a time and only the rows near the screen are
   drawn (vlist.js). Insights are worked out after the list is on screen.
   Nothing here changes a record; the labels live beside them.
   ========================================================================== */
const TLE = {prep:new WeakMap(), obs:new WeakMap(), ins:new Map(), job:0, sig:'', y:0};
function tleS(){
  if(!UI.tle) UI.tle = {caseId:null, from:null, to:null, preset:'all', anchor:'last', dens:'all', stage:null, focus:null, off:new Set(), open:new Set(), toggled:new Set(), pages:new Map(), pop:false};
  const S = UI.tle;
  if(S.caseId !== DB.active){ Object.assign(S, {caseId:DB.active, from:null, to:null, preset:'all', stage:null, focus:null, pop:false}); S.off.clear(); S.open.clear(); S.toggled.clear(); S.pages.clear(); TLE.y = 0; }
  return S;
}

/* ---------- what each record is, worked out once per change to the case ---------- */
const TLE_KINDS = [
  ['win', 'Windows logs', 'monitor', /^(security|sysmon|powershell|system|application|evtx|windows|microsoft-windows)/i],
  ['cloud', 'Cloud audit', 'cloud', /^(s3|iam|sts|cloudtrail|signin|azure|entra|gcp|aws|okta|m365|microsoft 365)/i],
  ['net', 'Network', 'shield', /^(firewall|mail-gateway|pcap|zeek|proxy|dns|netflow|ids|suricata|vpn)/i],
  ['web', 'Browser', 'app-window', /^(google chrome|chrome|firefox|edge|safari|brave|browser)/i],
  ['mail', 'Mail', 'mail', /^(mail|e-?mail|eml|mbox|outlook)/i],
  ['chat', 'Chats & posts', 'message-square', /(export$|^posts:|^telegram|^discord|^whatsapp|^signal|^slack)/i],
  ['osint', 'OSINT', 'search', /^(osint|profile|paste|web page|whois|rdap|archive)/i],
  ['file', 'Files', 'file', /^(attachment|file|image|photo|media|document)/i],
  ['victim', 'Reports', 'user', /^(victim|report|interview|witness|complaint)/i],
  ['analyst', 'Analyst', 'flag', /^(analyst|manual|note)/i],
  ['other', 'Other', 'layers', /.*/]];
const TLE_KIND = Object.fromEntries(TLE_KINDS.map(k => [k[0], {k:k[0], label:k[1], icon:k[2]}]));
const tleKind = r => { const s = String(r.source || ''); if(!s) return r.type === 'finding' || r.type === 'note' ? 'analyst' : 'other'; return (TLE_KINDS.find(k => k[3].test(s)) || TLE_KINDS[TLE_KINDS.length - 1])[0]; };
const tleObs = r => { let o = TLE.obs.get(r); if(!o){ try{ o = E.observations(r) || []; }catch(e){ o = []; } TLE.obs.set(r, o); } return o; };
const TLE_EXT = /\b(?!(?:10|127)\.)(?!192\.168\.)(?!172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}\b/;
function tleSev(r){
  if(r.type === 'finding') return 'find';
  const tags = r.tags || [], ob = tleObs(r);
  if((r.det || []).length || tags.includes('sigma-match') || ob.some(o => o.hot) || r.ents.some(e => verdictOf(entKey(e)) === 'malicious')) return 'high';
  if(ob.length || r.type === 'lead' || tags.some(t => /^(money|finance|victim|key-evidence)$/.test(t)) || r.ents.some(e => verdictOf(entKey(e)) === 'suspicious')) return 'note';
  return 'info';
}
const TLE_STAGES = ['Initial access', 'Execution', 'Persistence', 'Privilege escalation', 'Defense evasion', 'Credential access', 'Discovery', 'Lateral movement', 'Collection', 'Command and control', 'Exfiltration', 'Impact'];
const TLE_TAG_STAGE = {'initial-access':'Initial access', execution:'Execution', payload:'Execution', persistence:'Persistence', account:'Persistence', privilege:'Privilege escalation', 'anti-forensics':'Defense evasion', 'defenses off':'Defense evasion', 'proxy execution':'Defense evasion',
  credentials:'Credential access', discovery:'Discovery', 'lateral-movement':'Lateral movement', 'lateral movement':'Lateral movement', staging:'Collection', c2:'Command and control', download:'Command and control', exfiltration:'Exfiltration', impact:'Impact'};
function tleStage(r){
  if(r.type === 'finding' || r.type === 'note' || r.type === 'lead') return '';
  const t = r.title || '', ext = TLE_EXT.test(t) || TLE_EXT.test(r.host || '');
  if(/^4625\b/.test(t)) return 'Credential access';
  if(/^4624\b.*logon type 10/i.test(t) && ext) return 'Initial access';
  if(/wevtutil(?:\.exe)?\s+cl|StopLogging|DeleteTrail|log (?:was )?cleared/i.test(t)) return 'Defense evasion';
  if(/^4672\b/.test(t) && ext) return 'Privilege escalation';
  if(/CreateAccessKey|CreateUser|AttachUserPolicy/.test(t)) return 'Persistence';
  if(/whoami|get-caller-identity|\bs3 ls\b|^GetCallerIdentity|^ListObjects/i.test(t) && (ext || /^4688\b/.test(t))) return 'Discovery';
  if(/^GetObject\b/.test(t) && ext) return 'Exfiltration';
  for(const g of r.tags || []) if(TLE_TAG_STAGE[g]) return TLE_TAG_STAGE[g];
  for(const o of tleObs(r)) if(TLE_TAG_STAGE[o.tag]) return TLE_TAG_STAGE[o.tag];
  if(/^4688\b/.test(t) && ext) return 'Execution';
  return '';
}
const tleRoutine = r => /^4624\b[^—]*— \S+\$ ·/.test(r.title || '');
const tleHostS = h => { h = String(h || ''); return /^\d/.test(h) ? h : h.split('.')[0]; };
function tlePrep(D){
  let P = TLE.prep.get(D); if(P) return P;
  const t0 = performance.now(), M = [], byId = new Map();
  for(const r of D.recs){ if(!r.ts) continue; const m = {r, ts:r.ts, kind:tleKind(r), sev:tleSev(r), stage:tleStage(r), dk:dayOf(r.ts), bg:tleRoutine(r)}; m.i = M.length; M.push(m); byId.set(r.id, m); }
  M.sort((a, b) => a.ts - b.ts); M.forEach((m, i) => m.i = i);
  const EPS = []; let ep = null;
  for(const m of M){ if(!ep || m.ts - ep.last > 14 * 864e5){ ep = {k:EPS.length, first:m.ts, last:m.ts, n:0}; EPS.push(ep); } ep.last = m.ts; ep.n++; m.ep = ep.k; }
  const BU = []; let b = null;
  for(const m of M){ if(m.bg) continue; if(!b || m.ts - b.last > 30 * 6e4 || m.dk !== b.dk || m.ep !== b.ep){ b = {id:'b' + BU.length, ev:[], first:m.ts, last:m.ts, dk:m.dk, ep:m.ep}; BU.push(b); } b.ev.push(m); b.last = m.ts; m.burst = b; }
  BU.forEach(tleName);
  P = {M, byId, EPS, BU, first:M.length ? M[0].ts : 0, last:M.length ? M[M.length - 1].ts : 0, untimed:D.recs.length - M.length, ms:performance.now() - t0};
  TLE.prep.set(D, P); return P;
}
const TLE_PHRASE = {win:'Windows activity', cloud:'Cloud API calls', net:'Network traffic', web:'Browsing', mail:'Mail', chat:'Chats and posts', osint:'OSINT lookups', file:'Files added', victim:'Reports', analyst:'Analyst notes', other:'Activity'};
function tleName(b){
  const L = b.ev, st = [], kc = {}, hosts = new Set();
  for(const m of L){ if(m.stage && !st.includes(m.stage)) st.push(m.stage); kc[m.kind] = (kc[m.kind] || 0) + 1; const h = tleHostS(m.r.host); if(h && !/^\d/.test(h) && hosts.size < 8) hosts.add(h); }
  const kinds = Object.entries(kc).sort((a, z) => z[1] - a[1]).map(x => x[0]);
  b.stages = st; b.hosts = [...hosts];
  b.flag = L.filter(m => m.sev === 'high' || m.sev === 'find').length;
  b.sev = L.some(m => m.sev === 'find') ? 'find' : b.flag ? 'high' : L.some(m => m.sev === 'note') ? 'note' : 'info';
  b.name = st.length ? (st.length > 4 ? st.slice(0, 2).concat('…', st.slice(-1)) : st).join(' → ') : L.length === 1 ? L[0].r.title : kinds.slice(0, kc[kinds[0]] / L.length > .7 ? 1 : 2).map(k => TLE_PHRASE[k]).join(' & ');
  b.where = b.hosts.length ? b.hosts.slice(0, 2).join(', ') + (b.hosts.length > 2 ? ' +' + (b.hosts.length - 2) : '') : '';
}

/* ---------- the time range ---------- */
const TLE_PRE = {'15m':9e5, '1h':36e5, '4h':144e5, '24h':864e5, '7d':6048e5, '30d':2592e6, '90d':7776e6, '1y':31536e6};
const TLE_PRE_NAME = {all:'All time', '15m':'Last 15 minutes', '1h':'Last hour', '4h':'Last 4 hours', '24h':'Last 24 hours', '7d':'Last 7 days', '30d':'Last 30 days', '90d':'Last 90 days', '1y':'Last year', day:'One day', custom:'Custom range'};
const tleA = P => UI.tle.from != null ? UI.tle.from : P.first, tleZ = P => UI.tle.to != null ? UI.tle.to : P.last + 1000;
function tleLower(M, ts){ let lo = 0, hi = M.length; while(lo < hi){ const m = (lo + hi) >> 1; if(M[m].ts < ts) lo = m + 1; else hi = m; } return lo; }
const tleOff = ts => { const z = tz(); if(z === 'UTC') return 0; const v = Date.parse(E.fmtFull(ts, z).replace(' ', 'T') + 'Z'); return isFinite(v) ? v - ts : 0; };
const tleWhen = (ts, P) => { const z = tz(), d = E.fmtFull(ts, z), y = d.slice(0, 4), same = P && P.last && E.fmtFull(P.last, z).slice(0, 4) === y;
  const [Y, Mo, Da] = d.slice(0, 10).split('-'); const mon = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][+Mo - 1];
  return `${+Da} ${mon}${same ? '' : ' ' + Y} ${d.slice(11, 19).replace(/:00$/, '')}`; };
const tleDur = ms => { const s = Math.round(ms / 1000); if(s < 60) return s + ' s'; const m = Math.round(s / 60); if(m < 60) return m + ' min'; const h = Math.round(m / 60); if(h < 48) return h + ' h'; const d = Math.round(h / 24); if(d < 60) return d + ' days'; return Math.round(d / 30.4) + ' months'; };
function tleSetRange(a, z, preset){ const S = UI.tle; if(z - a < 1000) z = a + 1000; S.from = Math.round(a); S.to = Math.round(z); S.preset = preset || 'custom'; S.focus = null; TLE.y = 0; renderMain(); }
function tlePreset(p){
  const S = UI.tle, P = tlePrep(derive()); S.focus = null; TLE.y = 0;
  if(p === 'all'){ S.from = S.to = null; S.preset = 'all'; return renderMain(); }
  const end = S.anchor === 'now' ? Date.now() : S.anchor === 'sel' && UI.sel && UI.sel.kind === 'rec' && P.byId.has(UI.sel.id) ? P.byId.get(UI.sel.id).ts + 1000 : P.last + 1000;
  S.to = end; S.from = end - TLE_PRE[p]; S.preset = p; renderMain();
}

/* ---------- filtering: the timeline's own search, plus sev: and stage:, the range, the kinds ---------- */
const TLE_SEV = {finding:'find', findings:'find', find:'find', flagged:'high', high:'high', note:'note', notable:'note', context:'info', info:'info'};
function tleFilter(P){
  const S = UI.tle, t0 = performance.now(), M = P.M;
  const a = S.from == null ? 0 : tleLower(M, S.from), z = S.to == null ? M.length : tleLower(M, S.to);
  /* sev: and stage: are read here; the rest of the search goes through the usual filter */
  let extra = null, ast = UI.ast;
  if(ast && ast.some(g => g.f.some(f => f.field === 'fld' && (f.name === 'sev' || f.name === 'stage')))){
    extra = ast.map(g => g.f.filter(f => f.field === 'fld' && (f.name === 'sev' || f.name === 'stage')));
    ast = ast.map(g => Object.assign({}, g, {f:g.f.filter(f => !(f.field === 'fld' && (f.name === 'sev' || f.name === 'stage')))}));
  }
  const keep = UI.ast; UI.ast = ast;
  const extraOk = (m, gi) => !extra || extra[gi].every(f => { const ok = f.name === 'sev' ? m.sev === (TLE_SEV[f.val] || f.val) : m.stage.toLowerCase().includes(f.val); return ok !== f.neg; });
  const out = [];
  try{
    for(let i = a; i < z; i++){ const m = M[i]; if(S.off.size && S.off.has(m.kind)) continue;
      if(extra){ let ok = false; for(let g = 0; g < extra.length && !ok; g++){ UI.ast = [ast[g]]; ok = passes(m.r) && extraOk(m, g); } UI.ast = ast; if(!ok) continue; }
      else if(!passes(m.r)) continue;
      out.push(m); }
  } finally { UI.ast = keep; }
  const base = out, vis = S.focus ? out.filter(m => S.focus.ids.has(m.r.id)) : S.stage ? out.filter(m => m.stage === S.stage) : out;
  return {base, vis, inRange:z - a, ms:performance.now() - t0};
}

/* ---------- the list: episodes → days → bursts → events, as rows for the virtual list ---------- */
const tleKey = m => m.sev === 'high' || m.sev === 'find';
const tleRun = m => (m.r.source || '') + '|' + (/^(4624|4625|4634)\b/.test(m.r.title) ? m.r.title.replace(/ — [^·]+/, '') : m.r.title).replace(/(\d+\.\d+\.\d+)\.\d+/g, '$1.x');
function tleEvery(ts){ if(ts.length < 3) return ''; const g = ts.slice(1).map((t, i) => t - ts[i]).sort((a, b) => a - b), md = g[g.length >> 1]; return (g[g.length - 1] - g[0]) / Math.max(md, 1) < .35 ? 'every ' + tleDur(md) : ''; }
function tleRows(P, V, c){
  const S = UI.tle, items = [], push = x => items.push(x);
  let prev = null, lastEp = null;
  const gapOf = ts => prev ? ts - prev : null;
  const ev = (m, extra) => { const g = gapOf(m.ts); prev = m.ts; push({k:m.r.id, h:58, r:() => tleEvHTML(m, g, extra, c)}); };
  const fold = (g, routine) => { const gp = gapOf(g[0].ts); prev = g[0].ts; const open = S.open.has(g[0].r.id);
    push({k:'f:' + g[0].r.id, h:58, r:() => tleFoldHTML(g, gp, routine, open)});
    if(open) g.forEach((m, j) => push({k:m.r.id, h:58, r:() => tleEvHTML(m, j ? m.ts - g[j - 1].ts : null, 'child', c)})); };
  const epS = new Map(), dayS = new Map();
  for(const m of V){ let s = epS.get(m.ep); if(!s) epS.set(m.ep, s = {n:0, fl:0, kc:{}, hosts:new Set(), st:new Set()}); s.n++; if(tleKey(m)) s.fl++; s.kc[m.kind] = (s.kc[m.kind] || 0) + 1; const h = tleHostS(m.r.host); if(h && !/^\d/.test(h) && s.hosts.size < 8) s.hosts.add(h); if(m.stage) s.st.add(m.stage);
    let d = dayS.get(m.dk); if(!d) dayS.set(m.dk, d = {n:0, fl:0}); d.n++; if(tleKey(m)) d.fl++; }
  let i = 0;
  while(i < V.length){
    const epk = V[i].ep;
    if(epk !== lastEp){ if(lastEp != null){ const gap = P.EPS[epk].first - P.EPS[lastEp].last; push({k:'q:' + epk, h:46, r:() => `<div class="tle-quiet">Nothing recorded for <b>${tleDur(gap)}</b></div>`}); }
      const s = epS.get(epk), e0 = P.EPS[epk]; push({k:'ep:' + epk, h:112, r:() => tleEpHTML(P, e0, s)}); lastEp = epk; }
    const dk = V[i].dk, D = []; while(i < V.length && V[i].dk === dk && V[i].ep === epk) D.push(V[i++]);
    const ds = dayS.get(dk), dts = D[0].ts, quiet = prev && dts - prev > 2 * 864e5 ? dts - prev : 0;
    push({k:'d:' + dk + ':' + epk, h:36, sticky:true, r:() => `<div class="tle-day"><b>${esc(dk)}</b><span>${ds.n.toLocaleString()} event${ds.n > 1 ? 's' : ''}${ds.fl ? ` · ${ds.fl} flagged` : ''}</span><span class="r">${quiet ? tleDur(quiet) + ' after the last event · ' : ''}<button class="lnk" data-act="tleDay" data-v="${dts}">this day only</button></span></div>`});
    const bg = S.dens === 'key' ? [] : D.filter(m => m.bg); let bgDone = !bg.length;
    const flushBg = () => { if(bgDone) return; bgDone = true; if(bg.length >= 3) fold(bg, true); else bg.forEach(m => ev(m)); };
    const NB = D.filter(m => !m.bg); let j = 0;
    while(j < NB.length){
      const b = NB[j].burst, L = []; while(j < NB.length && NB[j].burst === b) L.push(NB[j++]);
      if(!bgDone && bg[0].ts <= L[0].ts) flushBg();
      const hasKey = L.some(tleKey);
      if(S.dens === 'key' && !hasKey) continue;
      if(b.ev.length === 1){ ev(L[0]); continue; }
      const dflt = L.length > 12 && !hasKey && !UI.q && !S.focus && !S.stage, coll = S.toggled.has(b.id) ? !dflt : dflt;
      const fl = L.filter(tleKey).length, kc = coll ? L.reduce((a, m) => (a[m.kind] = (a[m.kind] || 0) + 1, a), {}) : null;
      push({k:'b:' + b.id, h:44, r:() => tleBurstHTML(b, L.length, fl, coll, kc)});
      if(coll) continue;
      const by = new Map(); for(const m of L){ const k = tleRun(m); let g = by.get(k); if(!g) by.set(k, g = []); g.push(m); }
      const done = new Set(), limit = S.pages.get(b.id) || 200; let shown = 0, rest = 0, hid = 0;
      for(const m of L){
        if(done.has(m)) continue; const g = by.get(tleRun(m));
        if(shown >= limit){ if(g.length >= 4){ g.forEach(x => done.add(x)); rest += g.length; } else rest++; continue; }
        if(g.length >= 4){ g.forEach(x => done.add(x)); if(S.dens === 'key' && !g.some(tleKey)){ hid += g.length; continue; } fold(g); shown++; continue; }
        if(S.dens === 'key' && !tleKey(m)){ hid++; continue; }
        ev(m); shown++;
      }
      if(rest) push({k:'m:' + b.id, h:40, r:() => `<div class="tle-more">Showing ${shown.toLocaleString()} rows of this burst · ${rest.toLocaleString()} more <button class="lnk" data-act="tlePage" data-id="${b.id}" data-v="500">Next 500</button><button class="lnk" data-act="tlePage" data-id="${b.id}" data-v="all">All</button><button class="lnk" data-act="tleBurstRange" data-id="${b.id}">Open the burst as its own range</button></div>`});
      if(hid) push({k:'h:' + b.id, h:40, r:() => `<div class="tle-more">${hid.toLocaleString()} routine event${hid > 1 ? 's' : ''} hidden in this burst <button class="lnk" data-act="tleDens" data-v="all">Show everything</button></div>`});
    }
    flushBg();
  }
  return items;
}
const tleGap = g => `<span class="tle-gap${g > 36e5 ? ' big' : ''}" title="since the event above">${g != null ? '+' + E.fmtGap(g).replace(/ 0s$/, '').replace(/ 0m$/, '') : ''}</span>`;
const TLE_SEV_NAME = {find:'Finding', high:'Flagged', note:'Worth a look', info:'Context'};
function tleLine(r){
  const P = typeof parseLog === 'function' && r.body && r.body.length < 4000 ? parseLog(r.body) : null;
  if(P){ const n = P.norm || {}, f = P.fields || {}, out = [];
    for(const k of ['command', 'cmd', 'process', 'user', 'src.ip', 'dst.ip', 'dst.port', 'action', 'domain', 'url', 'status']) if(n[k] && out.length < 3) out.push(k.replace('.', ' ') + ' ' + n[k]);
    if(out.length < 2) for(const [k, v] of Object.entries(f)) if(out.length < 3 && v && !/^(RecordID|Level|Channel|Provider|UserID|\w*LogonId|\w*Sid|Keywords|Opcode|Task|Version|Computer|EventID|ProcessId|summary|artifact|event)$/i.test(k)) out.push(k + ' ' + String(v).slice(0, 80));
    if(out.length) return out.join('  ·  '); }
  return String(r.body || '').replace(/\s+/g, ' ').slice(0, 180);
}
function tleEvHTML(m, g, extra, c){
  const r = m.r, ents = [...new Set(r.ents.map(entKey))].filter(id => { const k = entSplit(id).k; return !['eventid', 'path', 'regkey', 'sid'].includes(k) && verdictOf(id) !== 'benign'; }).slice(0, 2);
  const line = r.body && r.body !== r.title ? tleLine(r) : '';
  return `<button class="tle-r sv-${m.sev}${extra ? ' ' + extra : ''}" data-act="tleSel" data-id="${esc(r.id)}" aria-current="${!!(UI.sel && UI.sel.id === r.id)}">
    <span class="tle-sev" title="${TLE_SEV_NAME[m.sev]}"></span><span class="tle-t mono">${esc(E.fmtClock(r.ts, tz()))}</span>${tleGap(g)}
    <span class="tle-src">${ico(TLE_KIND[m.kind].icon, 'sm')}<span title="${esc(r.source || '')}">${esc(r.source || TLE_KIND[m.kind].label)}</span></span>
    <span class="tle-host mono" title="${esc(r.host || '')}">${esc(tleHostS(r.host) || '—')}</span>
    <span class="tle-ev"><span class="ttl"><span>${esc(r.title)}</span>${m.stage ? `<em class="tle-stage">${esc(m.stage)}</em>` : ''}${c && c.t0 === r.id ? `<em class="tle-stage">T0</em>` : ''}</span>${line ? `<span class="ln mono">${esc(line)}</span>` : ''}</span>
    <span class="tle-ents">${ents.map(id => { const {k, v} = entSplit(id); return `<span class="ent xs" data-v="${verdictOf(id)}">${kindBadge(k)}<span class="v">${esc(v)}</span></span>`; }).join('')}</span></button>`;
}
function tleFoldHTML(g, gp, routine, open){
  const m = g[0], r = m.r, last = g[g.length - 1], evr = tleEvery(g.map(x => x.ts));
  const users = routine ? [] : [...new Set(g.map(x => (x.r.title.match(/ — ([^·]+?) ·/) || [])[1]).filter(Boolean))];
  const span = last.ts - m.ts < 36e5 ? `${E.fmtClock(m.ts, tz())} → ${E.fmtClock(last.ts, tz())} (${tleDur(last.ts - m.ts)})` : `${E.fmtClock(m.ts, tz()).slice(0, 5)} → ${E.fmtClock(last.ts, tz()).slice(0, 5)}`;
  const title = routine ? `machine-account logons${r.host ? ' on ' + tleHostS(r.host) : ''} — routine` : r.title.replace(/ — [^·]+?(·|$)/, ' $1').replace(/\s+·/, ' ·').trim();
  const sev = routine ? 'info' : g.some(x => x.sev === 'find') ? 'find' : g.some(x => x.sev === 'high') ? 'high' : g.some(x => x.sev === 'note') ? 'note' : 'info';
  return `<button class="tle-r sv-${sev} fold${routine ? ' routine' : ''}" data-act="tleFold" data-id="${esc(r.id)}" aria-expanded="${open}">
    <span class="tle-sev"></span><span class="tle-t mono">${esc(E.fmtClock(m.ts, tz()))}</span>${tleGap(gp)}
    <span class="tle-src">${ico(TLE_KIND[m.kind].icon, 'sm')}<span>${esc(r.source || '')}</span></span><span class="tle-host mono">${esc(tleHostS(r.host) || '—')}</span>
    <span class="tle-ev"><span class="ttl"><i class="tle-x">×${g.length.toLocaleString()}</i><span>${esc(title)}</span>${m.stage && !routine ? `<em class="tle-stage">${esc(m.stage)}</em>` : ''}${ico(open ? 'chevron-down' : 'chevron-right', 'sm')}</span>
      <span class="ln mono">${esc([span, evr, users.length > 1 ? 'accounts ' + users.slice(0, 6).join(', ') : ''].filter(Boolean).join('  ·  '))}</span></span><span class="tle-ents"></span></button>`;
}
function tleBurstHTML(b, n, fl, coll, kc){
  const z = tz(), a = E.fmtClock(b.first, z).slice(0, 5), e = E.fmtClock(b.last, z).slice(0, 5);
  return `<button class="tle-bh sv-${b.sev}" data-act="tleBurst" data-id="${b.id}" aria-expanded="${!coll}">
    <span class="tm mono">${ico(coll ? 'chevron-right' : 'chevron-down', 'sm')}${a}–${e}${b.last - b.first >= 6e4 ? `<small>${tleDur(b.last - b.first)}</small>` : ''}</span>
    <span class="nm">${esc(b.name)}${coll ? ` <span class="t3">— ${Object.entries(kc).map(([k, x]) => `${x.toLocaleString()} ${TLE_KIND[k].label.toLowerCase()}`).join(', ')} · closed</span>` : ''}</span>
    <span class="tg">${n.toLocaleString()} event${n > 1 ? 's' : ''}${n !== b.ev.length ? ` of ${b.ev.length.toLocaleString()}` : ''}${fl ? ` · <b class="fl">${fl} flagged</b>` : ''}${b.where ? ` · <span class="mono">${esc(b.where)}</span>` : ''}</span></button>`;
}
function tleEpHTML(P, e0, s){
  const st = TLE_STAGES.filter(x => s.st.has(x));
  const sum = st.length ? `Attack activity${s.hosts.size ? ' on <b>' + [...s.hosts].slice(0, 4).map(esc).join(', ') + '</b>' : ''}: ${st.map(x => x.toLowerCase()).join(', ')}.` : `No attack activity — ${Object.keys(s.kc).map(x => TLE_KIND[x].label.toLowerCase()).join(', ')} only.`;
  const z = tz(), d0 = dayOf(e0.first), d1 = dayOf(e0.last);
  return `<section class="tle-ep"><div class="n mono">Episode ${e0.k + 1} of ${P.EPS.length}</div><h3>${esc(d0.replace(/^\w+,?\s*/, ''))}${d0 !== d1 ? ' – ' + esc(d1.replace(/^\w+,?\s*/, '')) : ''}<small class="mono">${s.n.toLocaleString()}${s.n !== e0.n ? ' of ' + e0.n.toLocaleString() : ''} events · ${s.fl} flagged · ${tleDur(Math.max(e0.last - e0.first, 6e4))}</small></h3>
    <p>${sum}</p><div class="mix">${Object.entries(s.kc).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<span>${ico(TLE_KIND[k].icon, 'sm')}${TLE_KIND[k].label} ${n.toLocaleString()}</span>`).join('')}</div></section>`;
}

/* ---------- the chart: bars of the right size for the range; long empty stretches squeezed ---------- */
const TLE_STEPS = [1e3, 5e3, 1e4, 3e4, 6e4, 3e5, 6e5, 9e5, 18e5, 36e5, 108e5, 216e5, 432e5, 864e5, 6048e5, 2592e6];
function tleBuckets(L, a, z, maxB){
  const step = TLE_STEPS.find(s => (z - a) / s <= maxB) || 2592e6, off = step >= 36e5 ? tleOff(a) : 0;
  const a0 = Math.floor((a + off) / step) * step - off, n = Math.max(1, Math.ceil((z - a0) / step));
  const C = {info:new Int32Array(n), note:new Int32Array(n), high:new Int32Array(n), find:new Int32Array(n)}, tot = new Int32Array(n);
  for(const m of L){ const k = Math.floor((m.ts - a0) / step); if(k >= 0 && k < n){ C[m.sev][k]++; tot[k]++; } }
  return {step, a0, n, C, tot};
}
function tleBars(B, o = {}){
  const {step, a0, n, C, tot} = B; let max = 1; for(let k = 0; k < n; k++) if(tot[k] > max) max = tot[k];
  const minRun = Math.max(4, Math.round(n * .06)), cols = [], bars = [], H = o.h || 50;
  let k = 0;
  while(k < n){
    if(!tot[k]){ let j = k; while(j < n && !tot[j]) j++; if(j - k >= minRun && k > 0 && j < n){ cols.push('42px'); bars.push(`<span class="tle-hgap" title="Nothing for ${tleDur((j - k) * step)}">${E.fmtGap((j - k) * step).replace(/ 0[a-z]$/, '')}</span>`); k = j; continue; } }
    const ta = a0 + k * step, tz2 = ta + step, h = tot[k] ? Math.max(2, H * Math.sqrt(tot[k] / max)) : 0, out = o.inA != null && (tz2 <= o.inA || ta >= o.inZ);
    cols.push('minmax(2px,1fr)');
    bars.push(`<span class="tle-hb${out ? ' out' : ''}" data-a="${ta}" data-z="${tz2}" data-n="${tot[k]}" data-h="${C.high[k] + C.find[k]}"><span class="stk" style="height:${h.toFixed(1)}px">${tot[k] ? ['info', 'note', 'high', 'find'].map(s => C[s][k] ? `<i class="s-${s}" style="height:${(C[s][k] / tot[k] * h).toFixed(1)}px"></i>` : '').join('') : ''}</span></span>`);
    k++;
  }
  return {cols:cols.join(' '), bars:bars.join('')};
}
const tleStepName = s => s >= 2592e6 ? '30 days' : s >= 6048e5 ? '7 days' : s >= 864e5 ? 'day' : tleDur(s);

/* ---------- insights, from what is in the range and the search ---------- */
function tleInsights(V, P){
  const out = [], ipOf = m => (m.r.title.match(/(\d+\.\d+\.\d+\.\d+)/) || [])[1], userOf = m => (m.r.title.match(/ — ([^·]+?) ·/) || [])[1], W = m => tleWhen(m.ts, P);
  const fails = new Map(), wins = new Map();
  for(const m of V){ const t = m.r.title; if(/^4625\b/.test(t)){ const ip = ipOf(m); if(ip) (fails.get(ip) || fails.set(ip, []).get(ip)).push(m); } else if(/^4624\b/.test(t) && !m.bg){ const ip = ipOf(m); if(ip) (wins.get(ip) || wins.set(ip, []).get(ip)).push(m); } }
  for(const [ip, L] of fails){ let run = [L[0]];
    const close = () => { if(run.length < 5) return; const last = run[run.length - 1], ok = (wins.get(ip) || []).find(m => m.ts > last.ts && m.ts - last.ts < 36e5), users = [...new Set(run.map(userOf).filter(Boolean))];
      out.push({sev:'high', t:ok ? 'Password guessing that worked' : 'Password guessing', when:run[0].ts, ids:run.concat(ok ? [ok] : []),
        p:`<b>${run.length} failed logons</b> from <code>${esc(ip)}</code> against ${users.length} account${users.length === 1 ? '' : 's'}${users.length ? ' (' + users.slice(0, 5).map(esc).join(', ') + ')' : ''} in ${tleDur(last.ts - run[0].ts)}${ok ? `, then a successful ${/type 10/.test(ok.r.title) ? 'remote desktop ' : ''}logon${userOf(ok) ? ' as <b>' + esc(userOf(ok)) + '</b>' : ''} ${tleDur(ok.ts - last.ts)} later.` : '. None succeeded.'}`}); };
    for(let k = 1; k < L.length; k++){ if(L[k].ts - L[k - 1].ts <= 12e4) run.push(L[k]); else { close(); run = [L[k]]; } } close(); }
  const seen = new Set(); for(const m of V) if(m.burst) seen.add(m.burst);
  [...seen].filter(b => b.stages.length >= 3).slice(0, 6).forEach(b => { const ac = b.ev.filter(m => m.stage), a = ac[0], z = ac[ac.length - 1];
    out.push({sev:'high', t:`Attacker active for ${tleDur(Math.max(z.ts - a.ts, 1000))}${b.where ? ' on ' + b.where : ''}`, when:a.ts, ids:b.ev, p:`${esc(W(a))}–${esc(E.fmtClock(z.ts, tz()).slice(0, 5))}: ${b.stages.map(s => `<b>${s.toLowerCase()}</b>`).join(' → ')}. ${b.flag} of ${b.ev.length} events flagged.`}); });
  const evd = V.filter(m => m.stage === 'Defense evasion');
  if(evd.length) out.push({sev:'high', t:'Logs cleared or switched off', when:evd[0].ts, ids:evd, p:evd.slice(0, 6).map(m => { const ia = V.filter(x => x.ep === m.ep && x.stage === 'Initial access' && x.ts <= m.ts).pop(), what = m.r.title.replace(/^\d{4} · Process created — /, '').replace(/ · .*$/, ''), where = m.kind === 'cloud' ? 'the cloud audit log' : tleHostS(m.r.host) || m.r.source;
    return `<code>${esc(what)}</code>${what.includes(where) ? '' : ' on ' + esc(where)}${ia ? ` (${tleDur(m.ts - ia.ts)} after getting in)` : ''}`; }).join('; ') + '. Expect gaps in those logs after these times.'});
  const ex = V.filter(m => m.stage === 'Exfiltration');
  if(ex.length){ const by = {}; ex.forEach(m => (by[ipOf(m) || m.r.host] = by[ipOf(m) || m.r.host] || []).push(m));
    out.push({sev:'high', t:`${ex.length} file${ex.length > 1 ? 's' : ''} taken`, when:ex[0].ts, ids:ex, p:Object.entries(by).map(([ip, L]) => `<code>${esc(ip)}</code> took ${L.slice(0, 4).map(m => `<code>${esc(((m.r.title.match(/· ([^·]+\.\w{2,4}) ·/) || [, ''])[1] || m.r.title).split('/').pop())}</code>`).join(', ')}${L.length > 4 ? ' +' + (L.length - 4) : ''}`).join('. ') + '.' + (Object.keys(by).length > 1 ? ` <b>${Object.keys(by).length} different addresses</b> — the access was used again.` : '')}); }
  const pe = V.filter(m => m.stage === 'Persistence');
  if(pe.length) out.push({sev:'high', t:'Ways back in left behind', when:pe[0].ts, ids:pe, p:pe.slice(0, 6).map(m => `${esc(m.r.title.replace(/ · .*$/, ''))} <span class="t3">(${esc(W(m).replace(/ \d.*$/, ''))}, ${esc(tleHostS(m.r.host) || m.r.source || '')})</span>`).join('; ') + '. Check each was removed.'});
  const runs = new Map(); for(const m of V) if(m.stage === 'Command and control'){ const k = tleRun(m); (runs.get(k) || runs.set(k, []).get(k)).push(m); }
  for(const L of runs.values()){ if(L.length < 3) continue; const ev = tleEvery(L.map(m => m.ts)); if(!ev) continue; const hp = (L[0].r.ents.filter(e => e.k === 'hostport' && TLE_EXT.test(e.v)).pop() || {}).v || L[0].r.title;
    out.push({sev:'high', t:'Regular call-home traffic', when:L[0].ts, ids:L, p:`${L.length} connections to <code>${esc(hp)}</code> <b>${ev}</b> — the rhythm of an implant, not a person.`}); }
  if(P.EPS.length > 1){ const XK = new Set(['ipv4', 'domain', 'handle', 'btc', 'eth', 'trx', 'email', 'sha256', 'hostport', 'iban', 'phone']), idx = new Map();
    for(const m of V) for(const e of m.r.ents){ if(!XK.has(e.k) || verdictOf(entKey(e)) === 'benign' || /^(10|127|192\.168)\./.test(e.v) || /(^|\.)(google|reddit|github|x|twitter|microsoft|apple|amazonaws|cloudflare|mastodon\.social|telegram|discord)\.(com|org|net|social)$/i.test(e.v)) continue;
      const id = entKey(e); let x = idx.get(id); if(!x) idx.set(id, x = {e, ms:[], eps:new Set()}); if(x.ms[x.ms.length - 1] !== m) x.ms.push(m); x.eps.add(m.ep); }
    [...idx.values()].filter(x => x.eps.size > 1).sort((a, b) => b.eps.size - a.eps.size || b.ms.length - a.ms.length).slice(0, 3).forEach(x =>
      out.push({sev:'find', lv:'Link', t:'Seen again, episodes apart', when:x.ms[0].ts, ids:x.ms, p:`<code>${esc(x.e.v)}</code> turns up in ${[...x.eps].map(k => 'episode ' + (k + 1)).join(' and ')} — ${x.ms.length} events, ${esc(W(x.ms[0]).replace(/ \d.*$/, ''))} to ${esc(W(x.ms[x.ms.length - 1]).replace(/ \d.*$/, ''))}.`})); }
  const money = V.filter(m => (m.r.tags || []).some(t => t === 'money' || t === 'finance' || t === 'victim'));
  if(money.length){ const wal = new Set(money.flatMap(m => m.r.ents.filter(e => /^(btc|eth|trx|iban)$/.test(e.k)).map(e => e.v))), vr = money.filter(m => m.r.tags.includes('victim')).length;
    out.push({sev:'note', t:'Money trail', when:money[0].ts, ids:money, p:`${money.length} events about payments, with <b>${wal.size} wallet${wal.size === 1 ? '' : 's'} or account${wal.size === 1 ? '' : 's'}</b>.${vr ? ` ${vr} victim report${vr > 1 ? 's' : ''} among them.` : ''}`}); }
  V.filter(m => m.sev === 'find').slice(0, 10).forEach(m => out.push({sev:'find', lv:'Analyst finding', t:m.r.title, when:m.ts, ids:[m], p:esc(String(m.r.body || '').slice(0, 220))}));
  return out.map((x, i) => Object.assign(x, {i, key:x.t + '|' + x.when, idSet:new Set(x.ids.map(m => m.r.id))}));
}
function tleInsHTML(V, P, ins){
  const S = UI.tle;
  if(!V.length) return `<h4>Insights</h4><p class="t3">Nothing in this range to work from.</p>`;
  const fl = V.filter(m => m.sev === 'high').length, fd = V.filter(m => m.sev === 'find').length, hosts = new Set(), ext = new Set(), stF = new Map(), eps = new Set();
  let quiet = 0;
  V.forEach((m, k) => { const h = tleHostS(m.r.host); if(h && !/^\d/.test(h)) hosts.add(h); if(TLE_EXT.test(m.r.host || '')) ext.add(m.r.host); if(m.stage){ const s = stF.get(m.stage); if(!s) stF.set(m.stage, {n:1, first:m.ts}); else s.n++; } eps.add(m.ep); if(k) quiet = Math.max(quiet, m.ts - V[k - 1].ts); });
  const stc = [...stF.entries()].sort((a, b) => a[1].first - b[1].first), all = S.from == null && !UI.q && !S.off.size;
  return `<h4>In ${all ? 'the whole case' : 'this range and search'}</h4>
    <p class="tle-lead"><b>${V.length.toLocaleString()} events</b> over ${tleDur(Math.max(V[V.length - 1].ts - V[0].ts, 1000))}, in <b>${eps.size} episode${eps.size > 1 ? 's' : ''}</b>${stc.length ? `. Attack activity from <b>${esc(tleWhen(stc[0][1].first, P))}</b>` : '. No attack steps seen'}${hosts.size ? `, ${hosts.size} host${hosts.size > 1 ? 's' : ''}` : ''}${ext.size ? ` and ${ext.size} outside address${ext.size > 1 ? 'es' : ''}` : ''}.</p>
    <div class="tle-kpi"><div class="acc"><b>${fd}</b><span>findings</span></div><div class="red"><b>${fl.toLocaleString()}</b><span>flagged</span></div><div><b>${stc.length}</b><span>attack steps</span></div><div><b>${hosts.size}</b><span>hosts</span></div><div><b>${ext.size}</b><span>outside IPs</span></div><div><b>${tleDur(quiet).replace(' ', '&nbsp;')}</b><span>longest quiet</span></div></div>
    <h4>What was found${ins ? `<span class="mono">${ins.length}</span>` : ''}</h4>
    ${!ins ? `<p class="t3 tle-busy">Working it out…</p>` : ins.length ? `<div class="tle-ins">${ins.map(x => { const on = S.focus && S.focus.key === x.key;
      return `<button class="tle-in sv-${x.sev}${on ? ' on' : ''}" data-act="tleFocus" data-v="${x.i}" aria-pressed="${!!on}"><span class="h"><b>${esc(x.t)}</b><span class="mono">${esc(tleWhen(x.when, P).replace(/:\d\d$/, ''))}</span></span><span class="p">${x.p}</span><span class="m mono"><span class="lv">${x.lv || (x.sev === 'high' ? 'High' : 'Note')}</span><span>${x.ids.length.toLocaleString()} event${x.ids.length === 1 ? '' : 's'}</span><span class="go">${on ? 'Showing — click to clear' : 'Show events'}</span></span></button>`; }).join('')}</div>` : `<p class="t3">Nothing stands out here. Widen the range or clear the search.</p>`}
    ${stc.length ? `<h4>Attack steps, in the order first seen</h4><div class="tle-chain">${stc.map(([s, x], i) => `<button data-act="tleStage" data-v="${esc(s)}" aria-pressed="${S.stage === s}"><span class="n mono">${i + 1}</span><span>${esc(s)}</span><span class="c mono">${x.n}</span><span class="w mono">${esc(tleWhen(x.first, P).replace(/:\d\d$/, ''))}</span></button>`).join('')}</div>` : ''}
    <p class="t3 tle-foot">Everything here follows the time range and the search. Click a line to list only its events.</p>`;
}

/* ---------- the view ---------- */
function tleView(c, D, bar){
  const S = tleS(), P = tlePrep(D);
  if(!P.M.length) return `<div class="scroll">${bar}${D.recs.length ? empty('clock', 'No times to place', `${D.recs.length} record${D.recs.length > 1 ? 's have' : ' has'} no time yet — they are in Events.`, `<button class="btn" data-act="tlMode" data-v="events">Open Events</button>`) : empty('clock', 'No events yet', 'Every timestamped record lands here — captured evidence, imported logs and dated vault entries.', `<button class="btn primary" data-act="capture">${ico('plus','sm')}Capture evidence</button>`)}</div>`;
  const F = tleFilter(P), V = F.vis, a = tleA(P), z = tleZ(P), t1 = performance.now();
  const items = V.length ? tleRows(P, V, c) : [];
  const tRows = performance.now() - t1;
  const sig = [DB.active, S.from, S.to, UI.q, [...S.off].join(), S.dens, S.stage, S.focus && S.focus.key, P.M.length, tz()].join('|');
  const same = sig === TLE.sig; TLE.sig = sig;
  const ik = [DB.active, S.from, S.to, UI.q, [...S.off].join(), P.M.length, D.recs.length, tz()].join('|'), ins = TLE.ins.get(ik);
  TLE.view = {F, P, ik, same};
  const W = Math.max(400, (document.getElementById('main') || {clientWidth:1200}).clientWidth - (UI.inspOpen ? 760 : 420));
  const B = tleBuckets(F.base, a, z, Math.max(24, Math.min(260, Math.floor(W / 4)))), h = tleBars(B, {h:innerWidth <= 760 ? 30 : 38});
  const M2 = tleBuckets(P.M, P.first, P.last + 1000, 300), mh = tleBars(M2, {h:14, inA:S.from == null ? null : a, inZ:z});
  const name = S.preset === 'custom' && z - a === 864e5 && (a + tleOff(a)) % 864e5 === 0 ? 'One day' : TLE_PRE_NAME[S.preset] || 'Custom range';
  const kc = new Map(); { const i0 = S.from == null ? 0 : tleLower(P.M, S.from), i1 = S.to == null ? P.M.length : tleLower(P.M, S.to); for(let i = i0; i < i1; i++) kc.set(P.M[i].kind, (kc.get(P.M[i].kind) || 0) + 1); }
  const sel = UI.sel && UI.sel.kind === 'rec' && P.byId.get(UI.sel.id);
  const facets = [UI.pivot ? `<span class="chip accent">Pivot: ${esc(entSplit(UI.pivot).v)} <button data-act="pivotOff" aria-label="Exit pivot">${ico('x','sm')}</button></span>` : '',
    UI.facet.host ? `<span class="chip accent">Host ${esc(UI.facet.host)} <button data-act="facet" data-f="host" data-v="${esc(UI.facet.host)}" aria-label="Clear host">${ico('x','sm')}</button></span>` : '',
    UI.facet.win ? `<span class="chip accent">${UI.facet.win.label ? esc(UI.facet.win.label) : '±5 min'} <button data-act="winOff" aria-label="Clear time window">${ico('x','sm')}</button></span>` : '',
    UI.facet.slot ? `<span class="chip accent">${String(UI.facet.slot.h).padStart(2, '0')}:00 <button data-act="slotOff" aria-label="Clear time filter">${ico('x','sm')}</button></span>` : '',
    UI.facet.ids ? `<span class="chip accent">${UI.facet.ids.length} ${esc(UI.facet.idsLabel || 'chosen events')} <button data-act="idsOff" aria-label="Show all events">${ico('x','sm')}</button></span>` : ''].join('');
  const list = vlist('tleV', items, {label:'Timeline events', focus:!same && sel ? sel.r.id : null});
  setTimeout(() => tleAfter(same), 0);
  return `<div class="scroll tle-wrap${UI.inspOpen ? ' tle-io' : ''}">${bar}
    <div class="tle-tools">
      <div class="search-in tlq">${ico('filter')}<label class="sr" for="tlq">Search the timeline</label><input id="tlq" class="inp" placeholder="Search — host:DC01  verdict:malicious  sev:flagged  stage:discovery  -source:chrome" value="${esc(UI.q || '')}" autocomplete="off" spellcheck="false"></div>
      <button class="iconbtn" data-act="tleHelp" aria-label="How to search" aria-expanded="${!!S.help}" title="How to search">${ico('circle-help','sm')}</button>
      ${UI.q && typeof HU_ACTS !== 'undefined' ? `<button class="iconbtn" data-act="huSave" aria-label="Save this search as a hunt across all cases" title="Save as a hunt across all cases">${ico('crosshair','sm')}</button>` : ''}
      ${facets}${UI.q || facets ? `<button class="btn xs ghost" data-act="clearFilters">Clear</button>` : ''}
      <span class="sp"></span>
      <div class="seg" role="group" aria-label="Show"><button data-act="tleDens" data-v="key" aria-pressed="${S.dens === 'key'}" title="Findings, rule matches and attack steps">Key events</button><button data-act="tleDens" data-v="all" aria-pressed="${S.dens === 'all'}">Everything</button></div>
      ${UI.inspOpen ? `<button class="btn xs" data-act="inspToggle">${ico('sparkles','sm')}Insights</button>` : ''}
    </div>
    ${S.help ? `<div class="tle-help"><b>Words</b> match anywhere · <code>-word</code> leaves out · <code>OR</code> between alternatives · <code>"two words"</code> together.
      <b>Fields</b> <code>host:</code> <code>source:</code> <code>tag:</code> <code>type:finding</code> <code>kind:ipv4</code> <code>ent:</code> <code>verdict:malicious</code> <code>after:2026-03-04</code> <code>before:</code> <code>sev:flagged</code> <code>stage:"initial access"</code> — and any log field, such as <code>EventID:4625</code> or <code>dst.port:443</code>.</div>` : ''}
    <div class="tle-range">
      <button class="iconbtn" data-act="tleShift" data-v="-1" aria-label="Earlier, same length" title="Earlier — same length  [">${ico('chevron-left','sm')}</button>
      <button class="tle-rng" data-act="tlePop" aria-expanded="${!!S.pop}">${ico('clock','sm')}<b>${name}</b><span class="mono">${esc(tleWhen(a, P))} → ${esc(tleWhen(z, P))} · ${tleDur(z - a)}</span></button>
      <button class="iconbtn" data-act="tleShift" data-v="1" aria-label="Later, same length" title="Later — same length  ]">${ico('chevron-right','sm')}</button>
      <button class="iconbtn" data-act="tleOut" aria-label="Zoom out" title="Zoom out  −">${ico('zoom-out','sm')}</button>
      <div class="seg" role="group" aria-label="Range">${['all', '1h', '24h', '7d', '30d'].map(p => `<button data-act="tlePre" data-v="${p}" aria-pressed="${S.preset === p}">${p === 'all' ? 'All' : p}</button>`).join('')}</div>
      <label class="t3 tle-anc">ending at <select id="tleAnchor" class="inp" aria-label="The range ends at"><option value="last"${S.anchor === 'last' ? ' selected' : ''}>the case’s latest event</option><option value="now"${S.anchor === 'now' ? ' selected' : ''}>now</option><option value="sel"${S.anchor === 'sel' ? ' selected' : ''}>the selected event</option></select></label>
      <span class="sp"></span><span class="t3 tle-tz mono">${esc(tz())}</span>
      ${S.pop ? `<form class="tle-pop" data-form="tleRange"><div class="caps">Last…</div><div class="g">${['15m', '1h', '4h', '24h', '7d', '30d', '90d', '1y'].map(p => `<button type="button" class="btn sm" data-act="tlePre" data-v="${p}">${p}</button>`).join('')}</div>
        <div class="caps">Exact range · ${esc(tz())}</div><div class="r2"><label>From<input class="inp mono" name="from" value="${esc(E.fmtFull(a, tz()))}" placeholder="2026-03-04 11:40:00"></label><label>To<input class="inp mono" name="to" value="${esc(E.fmtFull(z, tz()))}"></label></div>
        <p class="t3">Or drag across the chart; click a bar to zoom into it.</p><div class="acts"><button type="button" class="btn" data-act="tlePop">Cancel</button><button class="btn primary">Apply</button></div></form>` : ''}
    </div>
    <div class="tle-chart">
      <div class="tle-mini" title="The whole case — click a bar to jump there"><div class="tle-bars" id="tleMini" style="--cols:${mh.cols}">${mh.bars}</div></div>
      <div class="tle-ch"><b>${F.base.length.toLocaleString()} event${F.base.length === 1 ? '' : 's'}</b><span class="t3">one bar = ${tleStepName(B.step)} · drag to pick a range, click a bar to zoom in</span>
        <span class="lg"><span><i class="tle-dot sv-find"></i>Finding</span><span><i class="tle-dot sv-high"></i>Flagged</span><span><i class="tle-dot sv-note"></i>Worth a look</span><span><i class="tle-dot"></i>Context</span></span></div>
      <div class="tle-bars big" id="tleHist" style="--cols:${h.cols}">${h.bars}</div><div class="tle-ax" id="tleAx" style="--cols:${h.cols}"></div>
    </div>
    <div class="tle-kinds">${TLE_KINDS.filter(k => kc.get(k[0]) || S.off.has(k[0])).map(k => `<button class="tle-k" data-act="tleKind" data-v="${k[0]}" aria-pressed="${!S.off.has(k[0])}" title="Hide or show · Alt-click: only this">${ico(k[2], 'sm')}${k[1]}<span class="n mono">${(kc.get(k[0]) || 0).toLocaleString()}</span></button>`).join('')}
      <span class="t3 tle-cnt">${F.inRange.toLocaleString()} in range${P.untimed ? ` · ${P.untimed} without a time are in Events` : ''}</span></div>
    ${S.focus || S.stage ? `<div class="tle-focus">${ico('layers','sm')}<span>Showing only the ${V.length.toLocaleString()} events behind ${S.focus ? `<b>${esc(S.focus.t)}</b>` : `the attack step <b>${esc(S.stage)}</b>`}.</span><button class="btn xs" data-act="tleUnfocus">${ico('x','sm')}Show everything</button></div>` : ''}
    ${sel ? `<div class="tle-selbar"><span class="t3">Selected</span><span class="mono">${esc(tleWhen(sel.ts, P))}</span><span class="tt">${esc(sel.r.title)}</span><span class="sp"></span><span class="t3">What happened around it:</span><button class="btn xs" data-act="tleAround" data-v="3e5">± 5 min</button><button class="btn xs" data-act="tleAround" data-v="36e5">± 1 h</button><button class="btn xs" data-act="tleAround" data-v="864e5">± 1 day</button></div>` : ''}
    <div class="tle-body">
      <div class="tle-list" data-vlsc>
        <div class="tle-head" aria-hidden="true"><span></span><span>Time</span><span class="r">Gap</span><span>Source</span><span>Host</span><span>Event</span><span>Entities</span></div>
        ${V.length ? list : tleEmpty(F, P)}
      </div>
      <aside class="tle-side" id="tleIns" aria-label="Insights">${tleInsHTML(F.base, P, ins)}</aside>
    </div>
    <div class="tle-hud mono" title="filter ${F.ms.toFixed(1)} ms · rows ${tRows.toFixed(1)} ms · labelled once in ${P.ms.toFixed(0)} ms">${V.length.toLocaleString()} shown · ${items.length.toLocaleString()} rows</div>
  </div>`;
}
function tleEmpty(F, P){
  return `<div class="tle-empty"><b>No events to show</b><p>${F.inRange === 0 ? `Nothing happened between ${esc(tleWhen(tleA(P), P))} and ${esc(tleWhen(tleZ(P), P))}. The case runs ${esc(tleWhen(P.first, P))} – ${esc(tleWhen(P.last, P))}.` : `${F.inRange.toLocaleString()} events are in this range, but none match the search or filters.`}</p>
    <div class="acts">${F.inRange === 0 ? `<button class="btn" data-act="tlePre" data-v="all">Show all time</button><button class="btn" data-act="tleLatest">Jump to the latest activity</button>` : `<button class="btn" data-act="clearFilters">Clear search and filters</button>`}</div></div>`;
}
/* after the view is on the page: scroll position, axis labels, insights */
function tleAfter(same){
  const L = document.querySelector('.tle-list'); if(!L || !TLE.view) return;
  if(same && TLE.y) L.scrollTop = TLE.y; else if(!same && !(UI.sel && UI.sel.kind === 'rec')) L.scrollTop = 0;
  if(!L.dataset.tleOn){ L.dataset.tleOn = '1'; L.addEventListener('scroll', () => { TLE.y = L.scrollTop; }, {passive:true}); }
  const ax = document.getElementById('tleAx'), hist = document.getElementById('tleHist');
  if(ax && hist){ const bars = [...hist.children], r0 = hist.getBoundingClientRect().left; let lastX = -1e9, prev = null; const step = bars.length > 1 ? (+bars.find(b => b.dataset.z).dataset.z - +bars.find(b => b.dataset.a).dataset.a) : 864e5;
    ax.innerHTML = bars.map(b => { if(!b.dataset.a) return '<span></span>'; const x = b.getBoundingClientRect().left - r0; if(x - lastX < 78) return '<span></span>'; lastX = x; const t = +b.dataset.a, d = dayOf(t), lab = step >= 864e5 ? d.replace(/^\w+,?\s*/, '').replace(/ \d{4}$/, '') : (prev == null || dayOf(prev) !== d ? d.replace(/^\w+,?\s*/, '').replace(/ \d{4}$/, '') + ' ' : '') + E.fmtClock(t, tz()).slice(0, step < 6e4 ? 8 : 5); prev = t; return `<span>${esc(lab)}</span>`; }).join(''); }
  const {F, P, ik} = TLE.view;
  if(!TLE.ins.has(ik)){ const job = ++TLE.job;
    setTimeout(() => { if(job !== TLE.job) return; const r = tleInsights(F.base, P); if(TLE.ins.size > 30) TLE.ins.clear(); TLE.ins.set(ik, r); const el = document.getElementById('tleIns'); if(el && TLE.view && TLE.view.ik === ik) el.innerHTML = tleInsHTML(F.base, P, r); }, 30); }
}

/* ---------- actions ---------- */
const TLE_ACTS = {
  tleSel:id => { select('rec', id); document.querySelectorAll('.tle-r[aria-current=true]').forEach(x => x.setAttribute('aria-current', 'false')); const b = document.querySelector(`.tle-r[data-id="${CSS.escape(id)}"]`); if(b) b.setAttribute('aria-current', 'true'); const w = document.querySelector('.tle-wrap'); if(w) w.classList.add('tle-io'); renderMain(); },
  tleFold:id => { const S = UI.tle; S.open.has(id) ? S.open.delete(id) : S.open.add(id); renderMain(); },
  tleBurst:id => { const S = UI.tle; S.toggled.has(id) ? S.toggled.delete(id) : S.toggled.add(id); renderMain(); },
  tlePage:(id, v) => { const S = UI.tle; S.pages.set(id, v === 'all' ? 1e9 : (S.pages.get(id) || 200) + 500); renderMain(); },
  tleBurstRange:id => { const P = tlePrep(derive()), b = P.BU.find(x => x.id === id); if(b) tleSetRange(b.first, b.last + 1000); },
  tleDay:(id, v) => { const t = +v, off = tleOff(t), a = Math.floor((t + off) / 864e5) * 864e5 - off; tleSetRange(a, a + 864e5, 'custom'); },
  tleDens:(id, v) => { UI.tle.dens = v; renderMain(); },
  tleKind:(id, v, t, ev) => { const S = UI.tle; if(ev && ev.altKey) S.off = new Set(TLE_KINDS.map(k => k[0]).filter(k => k !== v)); else S.off.has(v) ? S.off.delete(v) : S.off.add(v); S.focus = null; renderMain(); },
  tlePre:(id, v) => { UI.tle.pop = false; tlePreset(v); },
  tlePop:() => { UI.tle.pop = !UI.tle.pop; renderMain(); if(UI.tle.pop){ const i = document.querySelector('.tle-pop input'); if(i) i.focus(); } },
  tleShift:(id, v) => { const P = tlePrep(derive()), a = tleA(P), z = tleZ(P), w = (z - a) * +v; tleSetRange(a + w, z + w); },
  tleOut:() => { const S = UI.tle, P = tlePrep(derive()); if(S.from == null) return toast('Already showing all time'); const a = tleA(P), z = tleZ(P), w = z - a, c = (a + z) / 2; if(c - w * 1.5 <= P.first && c + w * 1.5 >= P.last) return tlePreset('all'); tleSetRange(c - w * 1.5, c + w * 1.5); },
  tleLatest:() => { UI.tle.anchor = 'last'; tlePreset('7d'); },
  tleAround:(id, v) => { const P = tlePrep(derive()), m = UI.sel && P.byId.get(UI.sel.id); if(!m) return; const w = +v; UI.q = ''; UI.ast = null; UI.facet = {}; UI.pivot = null; UI.tle.off.clear(); UI.tle.stage = null; tleSetRange(m.ts - w, m.ts + w, 'custom'); toast('Everything within ' + tleDur(w) + ' of the selected event'); },
  tleFocus:(id, v) => { const S = UI.tle, x = TLE.view && TLE.ins.get(TLE.view.ik) && TLE.ins.get(TLE.view.ik)[+v]; if(!x) return; S.focus = S.focus && S.focus.key === x.key ? null : {key:x.key, t:x.t, ids:x.idSet}; S.stage = null; TLE.y = 0; renderMain(); },
  tleStage:(id, v) => { const S = UI.tle; S.stage = S.stage === v ? null : v; S.focus = null; TLE.y = 0; renderMain(); },
  tleUnfocus:() => { UI.tle.focus = null; UI.tle.stage = null; renderMain(); },
  tleHelp:() => { UI.tle.help = !UI.tle.help; renderMain(); },
};
function tleRangeSubmit(form){
  const f = new FormData(form), a = E.parseTime(String(f.get('from') || '').trim(), tz()), z = E.parseTime(String(f.get('to') || '').trim(), tz());
  if(!a || !z || z <= a) return toast('“To” has to be a time after “From”');
  UI.tle.pop = false; tleSetRange(a, z, 'custom');
}
const tleOn = () => UI.route && UI.route.area === 'case' && UI.route.tab === 'timeline' && document.querySelector('.tle-wrap');
/* the range ends at… */
document.addEventListener('change', ev => { if(ev.target && ev.target.id === 'tleAnchor'){ const S = UI.tle; S.anchor = ev.target.value; if(S.anchor === 'sel' && !(UI.sel && UI.sel.kind === 'rec')){ S.anchor = 'last'; toast('Pick an event first'); } if(S.preset !== 'all' && TLE_PRE[S.preset]) tlePreset(S.preset); else renderMain(); } });
/* the chart: drag to pick a range, click a bar to zoom in; the whole-case strip jumps */
(function(){
  let drag = null, tip = null;
  const barAt = ev => { const h = document.getElementById('tleHist'); if(!h) return null; const r = h.getBoundingClientRect(), el = document.elementFromPoint(ev.clientX, Math.min(Math.max(ev.clientY, r.top + 2), r.bottom - 2)); return el && el.closest && el.closest('#tleHist .tle-hb'); };
  const paint = () => { const bars = document.querySelectorAll('#tleHist .tle-hb'); if(!drag){ bars.forEach(b => b.classList.remove('br')); return; } const A = Math.min(+drag.a.dataset.a, +drag.z.dataset.a), Z = Math.max(+drag.a.dataset.a, +drag.z.dataset.a); bars.forEach(b => b.classList.toggle('br', +b.dataset.a >= A && +b.dataset.a <= Z)); };
  const tipEl = () => tip || (tip = Object.assign(document.createElement('div'), {className:'tle-tip', role:'tooltip'}), document.body.appendChild(tip), tip);
  document.addEventListener('pointerdown', ev => { if(!ev.target.closest || !ev.target.closest('#tleHist') || ev.button) return; const b = barAt(ev); if(!b) return; ev.preventDefault(); drag = {a:b, z:b}; paint(); });
  document.addEventListener('pointermove', ev => {
    const inH = ev.target.closest && ev.target.closest('#tleHist'); if(!drag && !inH){ if(tip) tip.classList.remove('on'); return; }
    const b = barAt(ev); if(drag && b){ drag.z = b; paint(); }
    if(b){ const P = TLE.view && TLE.view.P, a = +b.dataset.a, z = +b.dataset.z, t = tipEl();
      t.innerHTML = drag && drag.a !== drag.z ? `<b>${esc(tleWhen(Math.min(+drag.a.dataset.a, a), P))} → ${esc(tleWhen(Math.max(+drag.z.dataset.z, z, +drag.a.dataset.z), P))}</b>` : `<span class="mono">${esc(tleWhen(a, P))} → ${esc(tleWhen(z, P))}</span><br><b>${(+b.dataset.n).toLocaleString()} events</b>${+b.dataset.h ? ` · ${b.dataset.h} flagged` : ''}`;
      t.classList.add('on'); t.style.left = Math.min(ev.clientX + 12, innerWidth - 280) + 'px'; t.style.top = (ev.clientY + 16) + 'px'; } });
  document.addEventListener('pointerup', () => { if(!drag) return; const xs = [drag.a, drag.z].sort((p, q) => +p.dataset.a - +q.dataset.a); drag = null; paint(); if(tip) tip.classList.remove('on'); tleSetRange(+xs[0].dataset.a, +xs[1].dataset.z); });
  document.addEventListener('pointercancel', () => { drag = null; paint(); });
  document.addEventListener('click', ev => { const b = ev.target.closest && ev.target.closest('#tleMini .tle-hb'); if(b && +b.dataset.n) tleSetRange(+b.dataset.a, +b.dataset.z); });
})();
/* keys: j / k move, [ ] earlier / later, - zoom out */
document.addEventListener('keydown', ev => {
  if(!tleOn() || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  const t = ev.target; if(t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
  if(document.querySelector('#scrim:not([hidden])')) return;
  if(ev.key === '[' || ev.key === ']'){ ev.preventDefault(); return TLE_ACTS.tleShift(null, ev.key === '[' ? -1 : 1); }
  if(ev.key === '-'){ ev.preventDefault(); return TLE_ACTS.tleOut(); }
  if(ev.key === 'j' || ev.key === 'k'){
    const ids = vlKeys('tleV').filter(k => !/^(ep|q|d|b|m|h):/.test(k)).map(k => k.replace(/^f:/, '')); if(!ids.length) return; ev.preventDefault(); ev.stopImmediatePropagation();
    const i = UI.sel && UI.sel.kind === 'rec' ? ids.indexOf(UI.sel.id) : -1, id = ids[i < 0 ? 0 : Math.max(0, Math.min(ids.length - 1, i + (ev.key === 'j' ? 1 : -1)))];
    select('rec', id); renderMain(); vlScrollTo('tleV', id); const b = document.querySelector(`.tle-r[data-id="${CSS.escape(id)}"]`); if(b) b.focus({preventScroll:true});
  }
}, true);
