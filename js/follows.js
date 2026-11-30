/* ==========================================================================
   Follower overlap — follower and following lists from the data an account
   holder downloads from Instagram, TikTok or X (a victim, a consenting
   subject, or your own research account hands them over; nothing is fetched).

   Each export becomes one record: whose account it is (the files do not say,
   so it is asked once), the platform, and its two lists. Infrastructure →
   Accounts → Follower overlap then sets the lists of the case side by side:
   who sits in the circle of two or more subjects, subjects who follow each
   other, accounts that started following several subjects within days of
   each other, and how much two circles overlap.
   ========================================================================== */
const FW_MAX = 200000;
const fwName = s => String(s || '').trim().replace(/^@/, '').replace(/^https?:\/\/(www\.)?(instagram|tiktok|twitter|x)\.com\/(@)?/i, '').replace(/[/?#].*$/, '').slice(0, 64).toLowerCase();
const fwT = v => { if(v == null || v === '') return 0; if(typeof v === 'number') return v < 1e12 ? v * 1000 : v; const t = Date.parse(String(v).replace(' ', 'T') + (/[zZ]|[+-]\d\d:?\d\d$/.test(String(v)) ? '' : 'Z')); return isFinite(t) ? t : 0; };
/* one file → {platform, kind:'followers'|'following', list:[[name, ms]], owner?} or null */
function fwParse(name, text){
  const s = String(text || '').replace(/^\ufeff/, '');
  /* X / Twitter archive: window.YTD.follower.part0 = [ {follower:{accountId, userLink}} ] — account numbers only */
  const yt = /^\s*window\.YTD\.(follower|following|account)\.part\d+\s*=\s*/.exec(s);
  if(yt){ let a; try{ a = JSON.parse(s.slice(yt[0].length)); }catch(e){ return null; } if(!Array.isArray(a)) return null;
    if(yt[1] === 'account'){ const u = a[0] && a[0].account; return u && u.username ? {platform:'X', kind:'account', owner:fwName(u.username), list:[]} : null; }
    return {platform:'X', kind:yt[1] === 'follower' ? 'followers' : 'following', list:a.map(x => x && x[yt[1]]).filter(x => x && x.accountId).slice(0, FW_MAX).map(x => ['id:' + String(x.accountId).slice(0, 20), 0])}; }
  let j; try{ j = JSON.parse(s); }catch(e){ return null; }
  /* Instagram: followers_1.json is a list; following.json holds relationships_following */
  const ig = L => L.filter(x => x && Array.isArray(x.string_list_data)).slice(0, FW_MAX).map(x => { const d = x.string_list_data[0] || {}; return [fwName(d.value || x.title || d.href), fwT(d.timestamp)]; }).filter(x => x[0]);
  if(Array.isArray(j) && j.some(x => x && Array.isArray(x.string_list_data))) return {platform:'Instagram', kind:'followers', list:ig(j)};
  if(j && typeof j === 'object' && !Array.isArray(j)){
    for(const [k, kind] of [['relationships_following', 'following'], ['relationships_followers', 'followers']]) if(Array.isArray(j[k])) return {platform:'Instagram', kind, list:ig(j[k])};
    /* TikTok: user_data.json — Activity (or Your Activity) → Follower List / Following List, each a list of {UserName, Date} */
    const lists = []; const walk = (o, path, depth) => { if(!o || typeof o !== 'object' || depth > 6) return;
      if(Array.isArray(o)){ if(o.length && o.every(x => x && typeof x === 'object' && 'UserName' in x)) lists.push([path, o]); return; }
      for(const [k, v] of Object.entries(o)) walk(v, path + '/' + k, depth + 1); };
    walk(j, '', 0);
    const fol = lists.find(([p]) => /fans|follower/i.test(p) && !/following/i.test(p)), fng = lists.find(([p]) => /following/i.test(p));
    const tk = L => L.slice(0, FW_MAX).map(x => [fwName(x.UserName), fwT(x.Date)]).filter(x => x[0]);
    const prof = (() => { let u = ''; const w = (o, d) => { if(u || !o || typeof o !== 'object' || d > 6) return; for(const [k, v] of Object.entries(o)){ if(/^user ?name$/i.test(k) && typeof v === 'string' && !Array.isArray(o)) { u = v; return; } w(v, d + 1); } }; w(j['Profile'] || j['Profile And Settings'] || {}, 0); return u; })();
    if(fol || fng) return {platform:'TikTok', kind:'both', owner:prof ? fwName(prof) : '', followers:fol ? tk(fol[1]) : [], following:fng ? tk(fng[1]) : []};
  }
  return null;
}
const isFollowFile = async f => { if(!/\.(json|js)$/i.test(f.name || '') || f.size > 100 * 1048576) return false; const h = await f.slice(0, 4000).text();
  return /window\.YTD\.(follower|following|account)\.part\d/.test(h) || /"string_list_data"|"relationships_follow(ing|ers)"/.test(h) || /"(Follower List|Following List|FansList)"/.test(h); };

/* files of one export → asked whose account it is → one record per export */
async function importFollows(files){
  const got = { X:{}, Instagram:{}, TikTok:{} }; let owner = '';
  for(const f of files){ const P = fwParse(f.name, await f.text()); if(!P){ toast('No follower list could be read from ' + f.name); continue; }
    const G = got[P.platform]; if(P.owner) owner = owner || P.owner;
    if(P.kind === 'both'){ G.followers = P.followers; G.following = P.following; } else if(P.kind !== 'account') G[P.kind] = P.list; }
  const ready = Object.entries(got).filter(([, G]) => G.followers || G.following);
  if(!ready.length) return toast('No follower or following list in ' + (files.length === 1 ? files[0].name : 'these files') + ' — an X archive keeps them in follower.js and following.js');
  fwAsk(ready, owner);
}
let FW_PENDING = null;
function fwAsk(ready, owner){
  FW_PENDING = ready;
  const sum = ready.map(([p, G]) => `${esc(p)}: ${G.followers ? (G.followers.length).toLocaleString() + ' followers' : ''}${G.followers && G.following ? ' and ' : ''}${G.following ? (G.following.length).toLocaleString() + ' accounts followed' : ''}`).join('<br>');
  openDlg(dhead('Whose follower lists are these?') + `<form data-form="fwOwner"><div class="in"><p class="t2" style="margin:0 0 12px">${sum}</p>
    <p class="t3 small" style="margin:0 0 12px">The files do not say whose account they come from. Give the account name, as it appears on the platform.</p>
    <div class="field"><label for="fwOwner">Account</label><input id="fwOwner" class="inp" value="${esc(owner)}" placeholder="the account holder's name on ${esc(ready[0][0])}" autocomplete="off" required maxlength="64"></div></div>
    <div class="foot"><button type="button" class="btn" data-act="closeDlg">Cancel</button><button class="btn primary" type="submit">Add to the case</button></div></form>`);
  setTimeout(() => { const i = $('fwOwner'); if(i) i.focus(); }, 30);
}
async function fwOwnerSubmit(){
  const owner = fwName(($('fwOwner') || {}).value || ''); if(!owner || !FW_PENDING) return;
  const cid = capCase(), now = Date.now(), made = [];
  for(const [platform, G] of FW_PENDING){ const fol = G.followers || [], fng = G.following || [], all = [...fol, ...fng].map(x => x[1]).filter(Boolean);
    const t0 = all.length ? Math.min(...all.slice(0, 50000)) : null;
    const body = `Follower lists — ${platform} account ${owner}\nFollowers: ${fol.length.toLocaleString()}${G.followers ? '' : ' (not in this export)'}\nFollowing: ${fng.length.toLocaleString()}${G.following ? '' : ' (not in this export)'}\n` +
      `Read together in Infrastructure → Accounts → Follower overlap.${platform === 'X' ? '\nX archives list account numbers only, not names.' : ''}\n\nFollowers:\n${fol.slice(0, 3000).map(x => x[0]).join(', ')}${fol.length > 3000 ? ' …' : ''}\n\nFollowing:\n${fng.slice(0, 3000).map(x => x[0]).join(', ')}${fng.length > 3000 ? ' …' : ''}`;
    made.push({id:uid('r'), caseId:cid, type:'evidence', title:`Follower lists — ${owner} (${platform})`, body, tsRaw:t0 ? new Date(t0).toISOString() : '', tsZone:'explicit', ts:t0,
      source:'follows:' + platform, host:'', tags:['follows'], ents:[], answer:'', addedBy:'You', addedAt:now, hash:'', follows:{platform, owner, followers:G.followers ? fol : null, following:G.following ? fng : null}}); }
  FW_PENDING = null;
  const size = made.reduce((s, r) => s + r.body.length * 2 + JSON.stringify(r.follows).length * 2, 0);
  if(!await stoGuard(size, 'import these lists')) return;
  DB.records.push(...made); mutate('imported follower lists'); if(typeof hashRecords === 'function') await hashRecords(); closeDlg(); afterCapture(cid, made.map(r => r.id));
  toast(`Follower lists of ${owner} added`, 'Open', () => { UI.ivView = 'acc'; go(caseHash(cid, 'infra')); setTimeout(() => { const n = $('ftFollow'); if(n) n.scrollIntoView({block:'start'}); }, 120); });
}

/* ---------- the lists of a case, side by side ---------- */
const FW_C = {key:'', v:null};
function fwIndex(caseId){
  const R = DB.records.filter(r => r.follows && r.caseId === caseId), key = caseId + ':' + R.map(r => r.id).join(',');
  if(FW_C.key === key) return FW_C.v;
  /* one subject per platform and account; a later export of the same account replaces the earlier one */
  const subj = new Map(); for(const r of R.slice().sort((a, b) => (a.addedAt || 0) - (b.addedAt || 0))) subj.set(r.follows.platform + ':' + r.follows.owner, {r, ...r.follows});
  const S = [...subj.values()].map(s => ({...s, k:s.platform + ':' + s.owner, fol:new Map((s.followers || []).map(([n, t]) => [n, t])), fng:new Map((s.following || []).map(([n, t]) => [n, t]))}));
  for(const s of S){ s.mut = [...s.fol.keys()].filter(n => s.fng.has(n)); }
  /* everyone in more than one subject's circle (same platform: names are per platform) */
  const acc = new Map();
  for(const s of S) for(const [rel, M] of [['follows', s.fol], ['followed', s.fng]]) for(const [n, t] of M){ if(n === s.owner) continue;
    const k = s.platform + ':' + n; let a = acc.get(k); if(!a){ a = {k, name:n, platform:s.platform, by:new Map()}; acc.set(k, a); }
    const b = a.by.get(s.k) || {follows:0, followed:0}; b[rel] = t || 1; a.by.set(s.k, b); }
  const shared = [...acc.values()].filter(a => a.by.size >= 2 && !S.some(s => s.k === a.k)).map(a => { const ts = [...a.by.values()].map(b => b.follows).filter(t => t > 1);
      return {...a, n:a.by.size, mutual:[...a.by.values()].filter(b => b.follows && b.followed).length, span:ts.length >= 2 ? Math.max(...ts) - Math.min(...ts) : null}; })
    .sort((x, y) => y.n - x.n || y.mutual - x.mutual || (x.span ?? 9e15) - (y.span ?? 9e15));
  /* subjects that follow each other */
  const pairs = []; for(let i = 0; i < S.length; i++) for(let j = i + 1; j < S.length; j++){ const a = S[i], b = S[j]; if(a.platform !== b.platform) continue;
    const ab = a.fng.has(b.owner) || b.fol.has(a.owner), ba = b.fng.has(a.owner) || a.fol.has(b.owner);
    const ca = new Set([...a.fol.keys(), ...a.fng.keys()]), cb = new Set([...b.fol.keys(), ...b.fng.keys()]); let inter = 0; for(const x of ca) if(cb.has(x)) inter++;
    const jac = ca.size + cb.size - inter ? inter / (ca.size + cb.size - inter) : 0; pairs.push({a, b, ab, ba, inter, jac}); }
  /* started following several subjects within two days of each other */
  /* one-way followers first: an account made to watch people follows them and is not followed back */
  const together = shared.filter(x => x.span != null && x.span <= 2 * 864e5 && [...x.by.values()].filter(b => b.follows > 1).length >= 2).sort((x, y) => (x.mutual - y.mutual) || (x.span - y.span));
  const v = {S, shared, pairs, together}; FW_C.key = key; FW_C.v = v; return v;
}
const fwWho = (X, k) => { const s = X.S.find(s => s.k === k); return s ? s.owner : k.split(':').slice(1).join(':'); };
const fwShow = n => /^id:/.test(n) ? 'account ' + n.slice(3) : n;
function fwFindings(X){
  const F = [], B = t => '<b>' + esc(t) + '</b>', list = L => L.length < 3 ? L.join(' and ') : L.slice(0, -1).join(', ') + ' and ' + L[L.length - 1];
  for(const p of X.pairs.filter(p => p.ab && p.ba).slice(0, 1)) F.push({str:'strong', act:'cnJump', v:'ftFollow', label:'see below', ev:p.a.platform, t:`${B(p.a.owner)} and ${B(p.b.owner)} follow each other on ${esc(p.a.platform)}.`});
  for(const x of X.together.slice(0, 1)) F.push({str:'strong', act:'cnJump', v:'ftFollow', label:'see below', ev:'within ' + Math.max(1, Math.round(x.span / 36e5)) + ' h',
    t:`${B(fwShow(x.name))} started following ${list([...x.by.keys()].map(k => B(fwWho(X, k))))} within ${x.span < 864e5 ? 'a day' : 'two days'} of each other — set up to watch them, or one of their own accounts.`});
  const top = X.shared.filter(x => x.mutual >= 2).slice(0, 3);
  if(top.length) F.push({str:'moderate', act:'cnJump', v:'ftFollow', label:'see below', ev:X.shared.length + ' shared',
    t:`${list(top.map(x => B(fwShow(x.name))))} ${top.length === 1 ? 'is a mutual of' : 'are mutuals of'} ${list([...new Set(top.flatMap(x => [...x.by.keys()]))].slice(0, 3).map(k => B(fwWho(X, k))))} — the closest shared circle.`});
  const hi = X.pairs.filter(p => p.jac >= .2).sort((a, b) => b.jac - a.jac)[0];
  if(hi) F.push({str:'moderate', act:'cnJump', v:'ftFollow', label:'see below', ev:hi.inter + ' accounts in common', t:`${B(hi.a.owner)} and ${B(hi.b.owner)} share ${Math.round(hi.jac * 100)} % of their circles — far more than strangers do.`});
  return F;
}
function fwView(c){
  const X = fwIndex(c.id); if(!X.S.length) return '';
  const day = t => t > 1 ? esc(E.fmtFull(t, tz()).slice(0, 10)) : '';
  const rel = b => b.follows && b.followed ? 'mutual' : b.follows ? 'follows' : 'followed';
  return `<section class="card if-c" id="ftFollow"><h3>Follower overlap</h3>
    <p class="t3 small" style="margin:0 0 10px">From the follower lists of ${X.S.length === 1 ? '1 account' : X.S.length + ' accounts'} given to you (${esc([...new Set(X.S.map(s => s.platform))].join(', '))}). Nothing is looked up; a list is as complete as the export it came from.</p>
    <div class="if-tw"><table class="if-t"><thead><tr><th scope="col">Account</th><th scope="col">Followers</th><th scope="col">Follows</th><th scope="col">Mutuals</th></tr></thead><tbody>
      ${X.S.map(s => `<tr><td><b class="mono">${esc(s.owner)}</b><div class="t3 small">${esc(s.platform)} · <button class="lnk small" data-act="tlxRec" data-id="${esc(s.r.id)}">the export</button></div></td><td>${s.followers ? s.fol.size.toLocaleString() : '<span class="t3">not given</span>'}</td><td>${s.following ? s.fng.size.toLocaleString() : '<span class="t3">not given</span>'}</td><td>${s.followers && s.following ? s.mut.length.toLocaleString() : '—'}</td></tr>`).join('')}</tbody></table></div>
    ${X.pairs.length ? `<h4 class="fw-h">Between the accounts</h4><ul class="if-l0">${X.pairs.map(p => `<li class="if-g"><div class="if-gh"><b class="mono">${esc(p.a.owner)}</b> · <b class="mono">${esc(p.b.owner)}</b> <span class="t3 small">${esc(p.a.platform)}</span></div>
      <div class="t2 small">${p.ab && p.ba ? 'Follow each other.' : p.ab ? esc(p.a.owner) + ' follows ' + esc(p.b.owner) + '.' : p.ba ? esc(p.b.owner) + ' follows ' + esc(p.a.owner) + '.' : 'Do not follow each other.'} ${p.inter.toLocaleString()} account${p.inter === 1 ? '' : 's'} in both circles (${Math.round(p.jac * 100)} % overlap).</div></li>`).join('')}</ul>` : ''}
    ${X.shared.length ? `<h4 class="fw-h">In more than one circle <span class="t3 small">${X.shared.length.toLocaleString()} account${X.shared.length === 1 ? '' : 's'}, closest first</span></h4><div class="if-tw"><table class="if-t"><thead><tr><th scope="col">Account</th>${X.S.map(s => `<th scope="col">${esc(s.owner)}</th>`).join('')}<th scope="col">Started following</th></tr></thead><tbody>
      ${X.shared.slice(0, 80).map(x => `<tr${X.together.includes(x) ? ' class="fw-hot"' : ''}><td><b class="mono">${esc(fwShow(x.name))}</b><div class="t3 small">${esc(x.platform)}</div></td>${X.S.map(s => { const b = x.by.get(s.k); return `<td>${b ? `<span class="chip sq${rel(b) === 'mutual' ? ' amber' : ''}">${rel(b)}</span>` : '<span class="t3">—</span>'}</td>`; }).join('')}
        <td class="mono t3">${[...x.by.entries()].filter(([, b]) => b.follows > 1).map(([k, b]) => esc(fwWho(X, k)) + ' ' + day(b.follows)).join('<br>') || '—'}</td></tr>`).join('')}</tbody></table></div>
      ${X.shared.length > 80 ? `<p class="t3 small">${(X.shared.length - 80).toLocaleString()} more.</p>` : ''}` : X.S.length > 1 ? '<p class="t3 small">No account is in more than one of these circles.</p>' : '<p class="t3 small">Add the lists of a second account to see who they share.</p>'}
    <p class="t3 small fw-lim">“Follows” means the account follows that subject, “followed” that the subject follows it; amber marks a mutual. Shared accounts are leads: big accounts (news, brands, celebrities) sit in many circles.</p></section>`;
}
const FW_ACTS = {};
