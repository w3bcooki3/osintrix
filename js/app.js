/* ==========================================================================
   Render loop, events, keyboard, boot
   ========================================================================== */
function applyPrefs(){ const h = document.documentElement, p = DB.prefs; h.dataset.theme = p.theme; try{ localStorage.setItem('osintrix:theme', p.theme); }catch(e){} h.dataset.size = p.size; h.dataset.density = p.density; applyLayout();
  const t = $('themeBtn'); if(t) t.innerHTML = ico(p.theme === 'dark' ? 'sun' : 'moon'); }
const isNarrow = () => window.innerWidth < 1440;
/* ---------- small things that make every screen read better ---------- */
/* text cut off with … shows in full when you point at it */
document.addEventListener('mouseover', ev => { let e = ev.target; for(let k = 0; e && e.nodeType === 1 && k < 3; k++, e = e.parentElement){
    if(e.title || e.dataset.tip || e.matches('input, textarea, select, svg, svg *')) return;
    const s = getComputedStyle(e), cut = (s.textOverflow === 'ellipsis' && e.scrollWidth > e.clientWidth + 1) || (s.webkitLineClamp && s.webkitLineClamp !== 'none' && e.scrollHeight > e.clientHeight + 2);
    if(cut){ const t = e.textContent.replace(/\s+/g, ' ').trim(); if(t) e.title = t.length > 600 ? t.slice(0, 600) + '…' : t; return; } } }, {passive:true});
/* strips of tabs or buttons wider than their box scroll sideways with a soft edge */
const X_STRIPS = '[role=tablist], .tabs, .seg, .tsets, .tchp, .hx2-pop, [class$="-tabs"], [class*="-tabs "]';
function markStrips(root){ for(const e of (root || document).querySelectorAll(X_STRIPS)){ const over = e.scrollWidth > e.clientWidth + 4 && e.clientHeight < 90;
    e.classList.toggle('x-more', over); if(over){ e.classList.toggle('x-left', e.scrollLeft > 4 && e.scrollLeft + e.clientWidth < e.scrollWidth - 4); e.classList.toggle('x-end', e.scrollLeft + e.clientWidth >= e.scrollWidth - 4); if(!e._xs){ e._xs = 1; e.addEventListener('scroll', () => markStrips(e.parentElement), {passive:true}); } } } }
let markT = 0; const markSoon = () => { cancelAnimationFrame(markT); markT = requestAnimationFrame(() => markStrips($('main'))); };
addEventListener('resize', markSoon);
document.addEventListener('DOMContentLoaded', () => { const m = $('main'); if(m && 'MutationObserver' in window) new MutationObserver(markSoon).observe(m, {childList:true, subtree:true}); markSoon(); });
function renderMain(){
  if(typeof workHydrate === 'function') workHydrate();
  const r = UI.route, el = $('main');
  const V = {today:viewToday, security:viewSecurity, watch:viewWatch, trash:viewTrash, ctf:viewCTF, lab:viewLab, help:viewHelp, home:viewHome, cases:viewCases, toolbox:viewToolbox, entities:viewEntities, feeds:viewIntel, decoder:viewDecoder, reference:viewReference, settings:viewSettings,
    detections:viewDetections, queries:viewQueries, notes:viewNotes, playbooks:viewPlaybooks, cloud:viewCloud, whatsnew:viewWhatsNew, pad:viewPad, notebook:viewNotebook, certs:viewCerts, regex:viewRegex, tradecraft:viewTradecraft, blackbook:viewBlackbook};
  if(cy && !(r.area === 'case' && r.tab === 'graph')){ cy.destroy(); cy = null; }
  const key = r.area + '/' + (r.tab || ''), sc = el.querySelector('.scroll'), keepY = renderMain.key === key && sc ? sc.scrollTop : 0; renderMain.key = key;
  try{ el.innerHTML = r.area === 'case' ? viewCase(r.tab) : (V[r.area] || viewHome)(); }
  catch(err){ console.error(err); el.innerHTML = `<div class="page"><div class="note red"><span class="ic">${ico('triangle-alert','sm')}</span><div><b>This screen failed to draw.</b> Your data is safe. <code class="mono">${esc(err.message)}</code></div></div></div>`; }
  if(keepY){ const s2 = el.querySelector('.scroll'); if(s2) s2.scrollTop = keepY; }
  if(typeof vlMount === 'function') vlMount();
  if(r.area === 'case' && r.tab === 'graph') requestAnimationFrame(mountGraph);
  if(r.area === 'case' && r.tab === 'map') requestAnimationFrame(mountMap);
  requestAnimationFrame(() => scrollHints($('main')));
  { const at = el.querySelector('.tabs [aria-selected=true]'); if(at && at.parentElement.scrollWidth > at.parentElement.clientWidth) at.parentElement.scrollLeft = at.getBoundingClientRect().left - at.parentElement.getBoundingClientRect().left + at.parentElement.scrollLeft - 16; }
  if(r.area === 'toolbox') paintBulk();
  if(r.area === 'queries') bindQueryPanel();
  if(r.area === 'case' && r.tab === 'vault' && typeof bindVaultBar === 'function') bindVaultBar();
  if(r.area === 'case' && r.tab === 'graph' && typeof bindGraphView === 'function') bindGraphView();
  if(r.area === 'case' && typeof bindSavedViews === 'function') bindSavedViews();
  if(r.area === 'decoder') bindDecoder();
  if(r.area === 'lab') bindLab();
  if(r.area === 'regex' && UI.patTab === 'logs') bindParse();
  if(r.area === 'cloud') bindCloud();
  if(r.area === 'whatsnew') bindWhatsNew();
  if(r.area === 'cases') bindCases();
  if(r.area === 'feeds' && typeof bindIntel === 'function') bindIntel();
  if(r.area === 'pad') bindPad();
  if(r.area === 'notebook') bindNotebook();
  if(r.area === 'certs') bindCerts();
  if(r.area === 'settings') storageRefresh();
  if(r.area === 'detections') bindRuleEditor();
  if(r.area === 'case' && r.tab === 'entities') bindCaseEnts();
  if(r.area === 'security') paintFp();
  el.classList.toggle('lock', !!el.querySelector('.drw'));
  radialHide(); layoutFocus(); ctWrap(el); if(typeof placeInsp === 'function') requestAnimationFrame(placeInsp);
  if(typeof workSync === 'function') workSync();
}
function renderAll(){ document.documentElement.dataset.area = UI.route.area; renderNav(); renderMain(); renderInsp(); paintLock(); $('inspBtn').classList.toggle('on', UI.inspOpen); placeInsp(); if(typeof paintBackupFoot === 'function') paintBackupFoot(); }
/* the floating details card starts below the page's own toolbars (graph tools, case tabs), so it never covers them */
function placeInsp(){ const t = document.querySelector('.gtools') || document.querySelector('.chead .tabs, .ctabs'); let y = 0;
  if(t){ const r = t.getBoundingClientRect(); if(r.height) y = Math.round(r.bottom + 10); }
  document.documentElement.style.setProperty('--insp-top', y ? y + 'px' : ''); }
window.addEventListener('resize', () => { clearTimeout(placeInsp.t); placeInsp.t = setTimeout(placeInsp, 120); });
const TITLES = {today:'Today', security:'Security', watch:'Watchlist', trash:'Trash', ctf:'CTF', lab:'Forensics kit', help:'Help', home:'Dashboard', cases:'Cases', toolbox:'Toolbox', entities:'Entities', feeds:'Threat Intel', decoder:'Decoder', reference:'Reference', settings:'Settings', detections:'Detections', queries:'Query library', notes:'Notes', playbooks:'Playbooks', library:'Library', cloud:'Cloud', whatsnew:"What's new", pad:"Scratchpad", notebook:'Notebook', certs:'Certificates', tradecraft:'Tradecraft', regex:'Regex', blackbook:'Blackbook'};
function onRoute(){
  if(/^#\/capture\?/.test(location.hash) && typeof bmArrive === 'function') bmArrive();   /* from the capture bookmark: Capture opens filled in, the address goes back to the Dashboard */
  UI.route = parseHash(); $('side').classList.remove('open'); if(typeof hideMenu === 'function') hideMenu(); if(typeof menClose === 'function') menClose(); if(typeof S !== 'undefined' && S.open && S.from !== location.hash && typeof srchClose === 'function') srchClose();   /* menus, the @ list and search belong to the page they were opened on (Back, a link) */
  document.title = (UI.route.area === 'case' ? (DB.prefs.discreet ? 'Case' : theCase().name.split(' — ')[0]) + ' · ' + CASE_TABS.find(t => t[0] === UI.route.tab)[1] : TITLES[UI.route.area] || 'OSINTrix') + ' — OSINTrix';   /* discreet: no case name in the tab, the taskbar or history */
  const m = $('main'); m.classList.add('enter'); clearTimeout(onRoute.t); onRoute.t = setTimeout(() => m.classList.remove('enter'), 320);
  if(UI.route.area !== 'case' || UI.route.tab !== 'graph'){ UI.graph.mode = null; UI.graph.first = null; }
  if(UI.sel && UI.sel.kind === 'entry'){ const e = entryById(UI.sel.id); if(!e || e.caseId !== DB.active) UI.sel = null; }
  { const where = UI.route.area === 'case' ? 'case:' + DB.active + ':' + UI.route.tab : UI.route.area;   // a new page or case tab closes the details panel
    if(onRoute.where && onRoute.where !== where && UI.sel === UI.shownSel){ UI.sel = null; UI.inspOpen = false; } onRoute.where = where; }   // a selection made just before navigating (Open in timeline…) is kept
  if(typeof seenRoute === 'function') seenRoute();
  renderAll(); const s = $('main').querySelector('.scroll'); if(s) s.scrollTop = 0;
  /* opening a record from elsewhere brings it into view in the timeline */
  if(UI.route.area === 'case' && UI.route.tab === 'timeline' && UI.sel && UI.sel.kind === 'rec' && typeof vlScrollTo === 'function') vlScrollTo('tlV', UI.sel.id);
}
function animInsp(){ const i = $('insp'); i.classList.add('enter'); setTimeout(() => i.classList.remove('enter'), 440); }
function selectEntry(id, fromGraph){
  if(!UI.inspOpen) animInsp(); UI.sel = {kind:'entry', id}; UI.inspOpen = true; renderInsp(); $('inspBtn').classList.add('on');
  document.querySelectorAll('.ecard[aria-current=true]').forEach(x => x.setAttribute('aria-current', 'false'));
  const c = document.querySelector(`.ecard[data-id="${CSS.escape(id)}"]`); if(c) c.setAttribute('aria-current', 'true');
  if(fromGraph) refreshGraphTools();
}
/* the target case changes: it becomes the current case, and every “… to <case>” button on screen says so — nothing else is redrawn, so what you were working on stays as it is */
/* a save button and its ▾ are drawn as one control */
function ctWrap(root){ (root || document).querySelectorAll('.ctpick').forEach(b => { const p = b.previousElementSibling; if(!p || (b.parentElement && b.parentElement.classList.contains('ctsplit'))) return; const w = document.createElement('span'); w.className = 'ctsplit'; p.before(w); w.append(p, b); }); }
function casePickTo(id, was){
  const c = theCase(id); if(!c || (was && was.id === id)) return; const from = was ? caseNm(was) : '';
  DB.active = id; save(); renderNav();
  document.querySelectorAll('.ctpick').forEach(b => { const p = b.previousElementSibling; if(!p) return; const w = document.createTreeWalker(p, NodeFilter.SHOW_TEXT); let n; while((n = w.nextNode())) if(from && n.nodeValue.includes(from)) n.nodeValue = n.nodeValue.split(from).join(caseNm(c)); });
  toast('Saving to ' + caseNm(c) + ' from now on');
}
function select(kind, id){
  if(!UI.inspOpen) animInsp(); UI.sel = {kind, id}; UI.inspOpen = true; renderInsp(); $('inspBtn').classList.add('on');
  document.querySelectorAll('.ev[aria-current=true]').forEach(x => x.setAttribute('aria-current', 'false'));
  const ev = document.querySelector(`.ev[data-id="${CSS.escape(id)}"]`); if(ev) ev.setAttribute('aria-current', 'true');
  layoutFocus();
}
function promote(entId){
  const {k, v} = entSplit(entId), type = KIND_TO_TYPE[k]; if(!type) return;
  const t = TYPES[type], g = globalEnts().get(entId), src = g && g.recs.find(r => r.caseId === DB.active);
  entryDlg(null, {type, fields:{[t.fields[0][0]]:k === 'handle' ? v : v}, src:src ? src.id : ''});
}
function slug(s){ return (s || 'case').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40); }

/* Every feature's actions, in one registry. Built on the first click (all scripts have loaded by then) in this order; the first
   map to define a name wins, as the old chain of checks did. actConflicts() lists names defined twice — a test keeps it empty. */
const ACT_GET = {FW_ACTS:() => typeof FW_ACTS !== 'undefined' ? FW_ACTS : null, BM_ACTS:() => typeof BM_ACTS !== 'undefined' ? BM_ACTS : null, MAIL_ACTS:() => typeof MAIL_ACTS !== 'undefined' ? MAIL_ACTS : null, CT_ACTS:() => typeof CT_ACTS !== 'undefined' ? CT_ACTS : null, STORY_ACTS:() => typeof STORY_ACTS !== 'undefined' ? STORY_ACTS : null, LAB_HIST_ACTS:() => typeof LAB_HIST_ACTS !== 'undefined' ? LAB_HIST_ACTS : null, CL_ACTS:() => typeof CL_ACTS !== 'undefined' ? CL_ACTS : null, BR_ACTS:() => typeof BR_ACTS !== 'undefined' ? BR_ACTS : null, NBW_ACTS:() => typeof NBW_ACTS !== 'undefined' ? NBW_ACTS : null, DX_ACTS:() => typeof DX_ACTS !== 'undefined' ? DX_ACTS : null, FP_ACTS:() => typeof FP_ACTS !== 'undefined' ? FP_ACTS : null, FX_ACTS:() => typeof FX_ACTS !== 'undefined' ? FX_ACTS : null, LAYOUT_ACTS:() => typeof LAYOUT_ACTS !== 'undefined' ? LAYOUT_ACTS : null, SAFE_ACTS:() => typeof SAFE_ACTS !== 'undefined' ? SAFE_ACTS : null, TL_ACTS:() => typeof TL_ACTS !== 'undefined' ? TL_ACTS : null, REP_ACTS:() => typeof REP_ACTS !== 'undefined' ? REP_ACTS : null, CE_ACTS:() => typeof CE_ACTS !== 'undefined' ? CE_ACTS : null, REL_ACTS:() => typeof REL_ACTS !== 'undefined' ? REL_ACTS : null, WATCH_ACTS:() => typeof WATCH_ACTS !== 'undefined' ? WATCH_ACTS : null, PARSE_ACTS:() => typeof PARSE_ACTS !== 'undefined' ? PARSE_ACTS : null, MAP_ACTS:() => typeof MAP_ACTS !== 'undefined' ? MAP_ACTS : null, CTF2_ACTS:() => typeof CTF2_ACTS !== 'undefined' ? CTF2_ACTS : null, RS_ACTS:() => typeof RS_ACTS !== 'undefined' ? RS_ACTS : null, ACH_ACTS:() => typeof ACH_ACTS !== 'undefined' ? ACH_ACTS : null, PCAP_ACTS:() => typeof PCAP_ACTS !== 'undefined' ? PCAP_ACTS : null, SQL_ACTS:() => typeof SQL_ACTS !== 'undefined' ? SQL_ACTS : null, SEC_ACTS:() => typeof SEC_ACTS !== 'undefined' ? SEC_ACTS : null, CLOUD_ACTS:() => typeof CLOUD_ACTS !== 'undefined' ? CLOUD_ACTS : null, WN_ACTS:() => typeof WN_ACTS !== 'undefined' ? WN_ACTS : null, PAD_ACTS:() => typeof PAD_ACTS !== 'undefined' ? PAD_ACTS : null, NB_ACTS:() => typeof NB_ACTS !== 'undefined' ? NB_ACTS : null, STO_ACTS:() => typeof STO_ACTS !== 'undefined' ? STO_ACTS : null, FB_ACTS:() => typeof FB_ACTS !== 'undefined' ? FB_ACTS : null, CX_ACTS:() => typeof CX_ACTS !== 'undefined' ? CX_ACTS : null, RC_ACTS:() => typeof RC_ACTS !== 'undefined' ? RC_ACTS : null, CTI_ACTS:() => typeof CTI_ACTS !== 'undefined' ? CTI_ACTS : null, TIO_ACTS:() => typeof TIO_ACTS !== 'undefined' ? TIO_ACTS : null, STASH_ACTS:() => typeof STASH_ACTS !== 'undefined' ? STASH_ACTS : null, PS_ACTS:() => typeof PS_ACTS !== 'undefined' ? PS_ACTS : null, TC_ACTS:() => typeof TC_ACTS !== 'undefined' ? TC_ACTS : null, OP_ACTS:() => typeof OP_ACTS !== 'undefined' ? OP_ACTS : null, ST_ACTS:() => typeof ST_ACTS !== 'undefined' ? ST_ACTS : null, LK_ACTS:() => typeof LK_ACTS !== 'undefined' ? LK_ACTS : null, CP_ACTS:() => typeof CP_ACTS !== 'undefined' ? CP_ACTS : null, RW_ACTS:() => typeof RW_ACTS !== 'undefined' ? RW_ACTS : null, OS_ACTS:() => typeof OS_ACTS !== 'undefined' ? OS_ACTS : null, DQ_ACTS:() => typeof DQ_ACTS !== 'undefined' ? DQ_ACTS : null, TRI_ACTS:() => typeof TRI_ACTS !== 'undefined' ? TRI_ACTS : null, SH_ACTS:() => typeof SH_ACTS !== 'undefined' ? SH_ACTS : null, SU_ACTS:() => typeof SU_ACTS !== 'undefined' ? SU_ACTS : null, MD_ACTS:() => typeof MD_ACTS !== 'undefined' ? MD_ACTS : null, TLX_ACTS:() => typeof TLX_ACTS !== 'undefined' ? TLX_ACTS : null, PIC_ACTS:() => typeof PIC_ACTS !== 'undefined' ? PIC_ACTS : null, ACT_ACTS:() => typeof ACT_ACTS !== 'undefined' ? ACT_ACTS : null, AU_ACTS:() => typeof AU_ACTS !== 'undefined' ? AU_ACTS : null, TOUR_ACTS:() => typeof TOUR_ACTS !== 'undefined' ? TOUR_ACTS : null, DL_ACTS:() => typeof DL_ACTS !== 'undefined' ? DL_ACTS : null, CH_ACTS:() => typeof CH_ACTS !== 'undefined' ? CH_ACTS : null, TD_ACTS:() => typeof TD_ACTS !== 'undefined' ? TD_ACTS : null, DUP_ACTS:() => typeof DUP_ACTS !== 'undefined' ? DUP_ACTS : null, RB_ACTS:() => typeof RB_ACTS !== 'undefined' ? RB_ACTS : null, CR_ACTS:() => typeof CR_ACTS !== 'undefined' ? CR_ACTS : null, TX2_ACTS:() => typeof TX2_ACTS !== 'undefined' ? TX2_ACTS : null, CLK_ACTS:() => typeof CLK_ACTS !== 'undefined' ? CLK_ACTS : null, RV_ACTS:() => typeof RV_ACTS !== 'undefined' ? RV_ACTS : null, RP_ACTS:() => typeof RP_ACTS !== 'undefined' ? RP_ACTS : null, HU_ACTS:() => typeof HU_ACTS !== 'undefined' ? HU_ACTS : null, EVN_ACTS:() => typeof EVN_ACTS !== 'undefined' ? EVN_ACTS : null, EP_ACTS:() => typeof EP_ACTS !== 'undefined' ? EP_ACTS : null, MT_ACTS:() => typeof MT_ACTS !== 'undefined' ? MT_ACTS : null, GEO_ACTS:() => typeof GEO_ACTS !== 'undefined' ? GEO_ACTS : null, IF_ACTS:() => typeof IF_ACTS !== 'undefined' ? IF_ACTS : null, SR_ACTS:() => typeof SR_ACTS !== 'undefined' ? SR_ACTS : null, PH_ACTS:() => typeof PH_ACTS !== 'undefined' ? PH_ACTS : null, WL_ACTS:() => typeof WL_ACTS !== 'undefined' ? WL_ACTS : null, FT_ACTS:() => typeof FT_ACTS !== 'undefined' ? FT_ACTS : null, GEN_ACTS:() => typeof GEN_ACTS !== 'undefined' ? GEN_ACTS : null, HR_ACTS:() => typeof HR_ACTS !== 'undefined' ? HR_ACTS : null, CK_ACTS:() => typeof CK_ACTS !== 'undefined' ? CK_ACTS : null, PC_ACTS:() => typeof PC_ACTS !== 'undefined' ? PC_ACTS : null, IDP_ACTS:() => typeof IDP_ACTS !== 'undefined' ? IDP_ACTS : null, RX_ACTS:() => typeof RX_ACTS !== 'undefined' ? RX_ACTS : null, RXL_ACTS:() => typeof RXL_ACTS !== 'undefined' ? RXL_ACTS : null, RXB_ACTS:() => typeof RXB_ACTS !== 'undefined' ? RXB_ACTS : null, NBX_ACTS:() => typeof NBX_ACTS !== 'undefined' ? NBX_ACTS : null, MASK_ACTS:() => typeof MASK_ACTS !== 'undefined' ? MASK_ACTS : null, QB_ACTS:() => typeof QB_ACTS !== 'undefined' ? QB_ACTS : null, VB_ACTS:() => typeof VB_ACTS !== 'undefined' ? VB_ACTS : null, GV_ACTS:() => typeof GV_ACTS !== 'undefined' ? GV_ACTS : null, VIM_ACTS:() => typeof VIM_ACTS !== 'undefined' ? VIM_ACTS : null, SNC_ACTS:() => typeof SNC_ACTS !== 'undefined' ? SNC_ACTS : null, SV_ACTS:() => typeof SV_ACTS !== 'undefined' ? SV_ACTS : null, MEN_ACTS:() => typeof MEN_ACTS !== 'undefined' ? MEN_ACTS : null, SIGHT_ACTS:() => typeof SIGHT_ACTS !== 'undefined' ? SIGHT_ACTS : null, CHAIN_ACTS:() => typeof CHAIN_ACTS !== 'undefined' ? CHAIN_ACTS : null, KEYS_ACTS:() => typeof KEYS_ACTS !== 'undefined' ? KEYS_ACTS : null, BB_ACTS:() => typeof BB_ACTS !== 'undefined' ? BB_ACTS : null, GSEL_ACTS:() => typeof GSEL_ACTS !== 'undefined' ? GSEL_ACTS : null, BF_ACTS:() => typeof BF_ACTS !== 'undefined' ? BF_ACTS : null, TLE_ACTS:() => typeof TLE_ACTS !== 'undefined' ? TLE_ACTS : null};
/* every action map, in order: a new map needs only its line in ACT_GET (the typeof guard lets a lazily loaded file be missing) */
const ACT_MAPS = Object.keys(ACT_GET);
let ACT_IDX = null;
function actIndex(){ if(ACT_IDX) return ACT_IDX; ACT_IDX = new Map(); for(const n of ACT_MAPS){ const m = ACT_GET[n](); if(m) for(const k of Object.keys(m)) if(!ACT_IDX.has(k)) ACT_IDX.set(k, m[k]); } return ACT_IDX; }
const actFor = a => actIndex().get(a) || null;
function actConflicts(){ const seen = new Map(), out = []; for(const n of ACT_MAPS){ const m = ACT_GET[n](); if(m) for(const k of Object.keys(m)){ if(seen.has(k)) out.push(k + ' in ' + seen.get(k) + ' and ' + n); else seen.set(k, n); } } return out; }
document.addEventListener('click', ev => {
  if($('side').classList.contains('open') && !ev.target.closest('#side') && !ev.target.closest('[data-act=navToggle]')){ $('side').classList.remove('open'); return; }
  const t = ev.target.closest('[data-act]'); if(!t) return;
  const a = t.dataset.act, id = t.dataset.id, v = t.dataset.v;
  const needs = ['caseMenu','qDelAsk','rMenu','nMenu','nEdit','nColor','nColorPick','qStar','qEng','rStar','deleteCaseDlg','gLegend','gHide','star','toolPin','casePin','toolStar','toolEdit','pickType','pickColor','pickIcon','gExport','flagToChal','chStatus','pbIcon','pbMenu','iocMenu','printReport','linkFrom','gZoom','gFit','gConnect','gEdit','gDelete','gCo','gPng'];
  if(needs.includes(a)) ev.preventDefault();
  const fn = actFor(a); if(fn) return fn(id, v, t, ev);
  if(a === 'toolRun') return toolRunDlg(id);
  if(a === 'trPick'){ $('trV').value = v; return $('trV').focus(); }
  switch(a){
    case 'navToggle': return $('side').classList.toggle('open');
    case 'helpGo': { const el = $(v); if(el) el.scrollIntoView({behavior:'smooth', block:'start'}); return; }
    case 'helpWelcome': return showWelcome();
    case 'helpQ': { const i = $('hxq'); if(!i) return; i.value = v; i.dispatchEvent(new Event('input', {bubbles:true})); i.focus(); return; }
    case 'helpReset': { const r0 = t.getBoundingClientRect(); return showMenu(Math.max(8, r0.right - 240), r0.bottom + 6, [
      ...(DB.sample ? [{label:'Remove sample data', icon:'box', fn:() => clickAct('removeSample')}] : []),
      {label:'Reset to demo', icon:'undo-2', fn:() => clickAct('resetDemo')},
      {label:'Trash & restore points', icon:'trash-2', fn:() => go('#/trash')},
      {sep:true}, {label:'Start fresh — delete everything…', icon:'triangle-alert', danger:true, fn:() => clickAct('freshStart')}], 'A restore point is saved first'); }
    case 'pbGo': return pbGo(v);
    case 'refGrp': UI.refGrp = UI.refGrp === v && v !== 'all' && UI.refCat === 'all' ? 'all' : v; UI.refCat = 'all'; UI.refRow = null; UI.refLim = 0; return renderMain();
    case 'refCat': UI.refCat = v; if(v !== 'all' && refAll().secs[v]) UI.refGrp = refAll().secs[v].group; UI.refRow = null; UI.refLim = 0; return renderMain();
    case 'refRow': return refSelect(v, true);
    case 'refRowX': { UI.refOpen = false; const d = $('refDet'); if(d) d.classList.remove('open'); document.querySelectorAll('.rf2-scrim').forEach(x => x.remove()); return; }
    case 'refClear': UI.refQ = ''; return renderMain();
    case 'refHot': UI.refHot = !UI.refHot; return renderMain();
    case 'refMore': UI.refLim = (UI.refLim || 300) + 400; return renderMain();
    case 'refAka': UI.refQ = v; UI.refRow = null; UI.refLim = 0; renderMain(); return refocus('refQ');
    case 'refFind': return srchOpen(v);
    case 'welcomeDemo': closeWelcome(); return go(caseHash('c-lantern', 'overview'));
    case 'welcomeClose': closeWelcome(); return go('#/home');
    case 'welcomeEmpty': closeWelcome(); return DB.sample ? removeSample() : renderAll();
    case 'welcomeSetup': closeWelcome(); go('#/home'); return setTimeout(() => setupOpen(0), 60);
    case 'showWelcome': return showWelcome();
    case 'palette': return srchOpen();
    case 'srClose': return srchClose();
    case 'srDropF': { S.q = S.q.split(/\s+/).filter(t => t.toLowerCase() !== String(v).toLowerCase() && t.toLowerCase().replace(/#/, '') !== String(v).toLowerCase()).join(' ').trim(); S.q = S.q ? S.q + ' ' : ''; S.at = 0; if($('srQ')){ $('srQ').value = S.q; $('srQ').focus(); } return srchPaint(); }
    case 'srAct': { const a = (S.acts || [])[+v]; return a ? srRunAct(a) : null; }
    case 'srScope': S.scope = v; S.at = 0; S.q = srStripScope(S.q); if($('srQ')){ $('srQ').value = S.q; $('srQ').focus(); } return srchPaint();
    case 'srRecent': S.q = v; S.at = 0; $('srQ').value = v; $('srQ').focus(); return srchPaint();
    case 'srClearRecent': DB.prefs.recentQ = []; save(); $('srQ').focus(); return srchPaint();
    case 'srForget': DB.prefs.recentQ = (DB.prefs.recentQ || []).filter(x => x !== v); save(); $('srQ').focus(); return srchPaint();
    case 'theme': DB.prefs.theme = DB.prefs.theme === 'dark' ? 'light' : 'dark'; applyPrefs(); save(); return renderAll();
    case 'inspToggle': UI.inspOpen = !UI.inspOpen; return renderAll();
    case 'closeInsp': UI.inspOpen = false; UI.sel = null; renderInsp(); $('inspBtn').classList.remove('on'); layoutFocus(); return refreshGraphTools();
    case 'capture': return openCapture();
    case 'capSave': return capSave(false);
    case 'capSplit': return capSave(true);
    case 'capPara': return capSave('para');
    case 'sampleLine': $('capBody').value = '2026-09-14T09:03:15Z EventID 3 Image=C:\\Users\\Public\\svchost.exe DestinationIp=203.0.113.47 -> 203.0.113.47:4444'; $('capSrc').value = 'sysmon'; $('capHost').value = 'WS-FIN-07'; return capPreview();
    case 'dclose': return closeDlg();
    case 'newCase': return caseDlg();
    case 'editCase': return caseDlg(true);
    case 'archiveCase': { const c = theCase(); c.status = c.status === 'closed' ? 'active' : 'closed'; mutate((c.status === 'closed' ? 'archived ' : 'reopened ') + caseNm(c)); closeDlg(); renderAll(); return toast(c.status === 'closed' ? 'Case archived — find it under Cases' : 'Case reopened'); }
    case 'cf': UI.cf = v; return renderMain();
    case 'casesView': UI.casesView = v; DB.prefs.casesView = v; save(); return caseListRepaint(), document.querySelectorAll('.cs2-view button').forEach(b => b.setAttribute('aria-pressed', b.dataset.v === v));
    case 'caseFindClear': UI.cq = ''; UI.cf = 'all'; return renderMain();
    case 'caseMenu': { const c = theCase(id), r0 = t.getBoundingClientRect(); if(!c) return; return showMenu(Math.max(8, r0.right - 220), r0.bottom + 6, [
      {label:'Open case', icon:'folder-open', fn:() => go(caseHash(c.id))},
      {label:'Edit details…', icon:'pencil', fn:() => { DB.active = c.id; caseDlg(true); }},
      {label:c.pinned ? 'Unpin from sidebar' : 'Pin to sidebar', icon:'pin', fn:() => clickAct('casePin', c.id)},
      {label:c.status === 'closed' ? 'Reopen' : 'Archive', icon:c.status === 'closed' ? 'archive-restore' : 'archive', fn:() => { const was = c.status; c.status = c.status === 'closed' ? 'active' : 'closed'; c.updated = Date.now(); mutate((c.status === 'closed' ? 'archived ' : 'reopened ') + caseNm(c)); renderAll(); toast(c.status === 'closed' ? caseNm(c) + ' archived' : caseNm(c) + ' reopened', 'Undo', () => { c.status = was; mutate('undid ' + (was === 'closed' ? 'reopening ' : 'archiving ') + caseNm(c)); renderAll(); }); }},
      ...(c.stash ? [{label:'Bring it back — pick the file…', icon:'archive-restore', fn:() => stashBack(c.id)}] : [{label:'Export as JSON', icon:'download', fn:() => clickAct('exportCase', c.id)}, {label:'Move to a file — free the space…', icon:'archive', fn:() => stashDlg(c.id)}]),
      {label:'Save as a template…', icon:'layout-template', fn:() => { DB.active = c.id; ctSaveDlg(c.id); }},
      {label:'Save a snapshot to your computer…', icon:'history', fn:() => { DB.active = c.id; sncSaveDlg(); }},
      {label:'Compare with a snapshot…', icon:'git-compare', fn:() => { DB.active = c.id; if(UI.route.area !== 'case') go(caseHash(c.id)); sncLoad(); }},
      {sep:true}, {label:'Delete case…', icon:'trash-2', danger:true, fn:() => deleteCaseDlg(c.id)}], caseNm(c)); }
    case 'casePin': { const c = theCase(id); if(!c) return; c.pinned = !c.pinned; mutate((c.pinned ? 'pinned ' : 'unpinned ') + caseNm(c)); renderAll(); return toast(c.pinned ? caseNm(c) + ' pinned to the sidebar' : caseNm(c) + ' unpinned'); }
    case 'confirmOk': { const fn = UI.confirmFn; UI.confirmFn = null; closeDlg(); if(fn) fn(); return; }
    case 'deleteCaseDlg': return deleteCaseDlg(id || DB.active);
    case 'deleteCase': { const c = theCase(id); if(!c || $('delConfirm').value.trim() !== caseNm(c)) return;
      const snap = {c, entries:DB.entries.filter(e => e.caseId === c.id), links:DB.links.filter(l => l.caseId === c.id), records:DB.records.filter(r => r.caseId === c.id), notes:(DB.notes || []).filter(n => n.caseId === c.id), idx:DB.cases.indexOf(c)};
      DB.cases = DB.cases.filter(x => x !== c); DB.entries = DB.entries.filter(e => e.caseId !== c.id); DB.links = DB.links.filter(l => l.caseId !== c.id); DB.records = DB.records.filter(r => r.caseId !== c.id);
      if(DB.notes) DB.notes = DB.notes.filter(n => n.caseId !== c.id);
      const tx = trashPut('case', c.name, {c:snap.c, entries:snap.entries, links:snap.links, records:snap.records, notes:snap.notes}, c.id);
      if(DB.active === c.id) DB.active = DB.cases.length ? DB.cases[0].id : null; UI.sel = null; mutate('deleted case ' + caseNm(c)); closeDlg(); go('#/cases');
      return toast('Deleted ' + c.name + ' — it is in the trash', 'Undo', () => { DB.trash = DB.trash.filter(x => x !== tx); DB.cases.splice(snap.idx, 0, snap.c); DB.entries.push(...snap.entries); DB.links.push(...snap.links); DB.records.push(...snap.records); if(DB.notes) DB.notes.push(...snap.notes); mutate('restored case ' + caseNm(c)); renderAll(); }); }
    case 'pickColor': window.__caseDraft.color = v; document.querySelectorAll('#sw button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.v === v))); return;
    case 'pickIcon': window.__caseDraft.icon = v; document.querySelectorAll('#ip button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.v === v))); return;
    case 'addEntry': return entryDlg();
    case 'pickType': entryDraft.type = v || null; entryDraft.fields = {}; return paintEntryDlg();
    case 'editEntry': return entryDlg(id);
    case 'selEntry': return selectEntry(id);
    case 'star': { ev.stopPropagation(); const e = entryById(id); e.starred = !e.starred; mutate((e.starred ? 'starred ' : 'unstarred ') + primary(e)); renderMain(); return renderInsp(); }
    case 'entryVerdict': { const e = entryById(id); setEntryVerdict(e, v); mutate('verdict ' + (v || 'cleared') + ' on ' + primary(e)); renderMain(); return renderInsp(); }
    case 'entryPrio': { const e = entryById(id); e.priority = v; mutate('priority ' + v + ' on ' + primary(e)); renderMain(); return renderInsp(); }
    case 'delEntry': { const e = entryById(id), gone = DB.links.filter(l => l.a === id || l.b === id);
      DB.entries = DB.entries.filter(x => x.id !== id); DB.links = DB.links.filter(l => !gone.includes(l)); UI.sel = null; const tx = trashPut('entry', primary(e), {e, links:gone}, e.caseId); mutate('deleted ' + primary(e)); renderAll();
      return toast('Deleted ' + primary(e), 'Undo', () => { DB.trash = DB.trash.filter(x => x !== tx); DB.entries.push(e); DB.links.push(...gone); mutate('restored ' + primary(e)); renderAll(); }); }
    case 'linkFrom': return linkDlg({a:id});
    case 'selLink': return select('link', id);
    case 'editLink': return linkDlg({id});
    case 'delLink': { const l = DB.links.find(x => x.id === id); DB.links = DB.links.filter(x => x.id !== id); UI.sel = null; const ea = entryById(l.a), eb = entryById(l.b), tx = trashPut('link', (ea ? primary(ea) : '?') + ' — ' + l.label + ' → ' + (eb ? primary(eb) : '?'), {l}, l.caseId); mutate('deleted relationship'); renderAll();
      return toast('Relationship deleted', 'Undo', () => { DB.trash = DB.trash.filter(x => x !== tx); DB.links.push(l); mutate('restored relationship'); renderAll(); }); }
    case 'showInGraph': { const e = entryById(id); if(!e) return; UI.sel = {kind:'entry', id}; UI.inspOpen = true; UI.gFocus = id; if(t.tagName === 'A') return; ev.preventDefault(); return go(caseHash(e.caseId, 'graph')); }   // a link navigates by itself; a button has to
    case 'promote': return promote(id);
    case 'vcat': UI.vcat = v; if(UI.route.tab !== 'vault') return go(caseHash(DB.active, 'vault')); return renderMain();
    case 'selRec': { const r = recById(id); if(!r) return; if(r.caseId !== DB.active){ DB.active = r.caseId; UI.sel = {kind:'rec', id}; UI.inspOpen = true; return go(caseHash(r.caseId, 'timeline')); } return select('rec', id); }
    case 'selEnt': return select('ent', id);
    case 'selFeed': return select('feed', id);
    case 'entVerdict': if(v) DB.verdicts[id] = v; else delete DB.verdicts[id]; mutate('verdict on ' + entSplit(id).v); renderMain(); return renderInsp();
    case 'setT0': { const c = theCase(); c.t0 = c.t0 === id ? null : id; mutate('T0 changed'); return renderAll(); }
    case 'ecCopy': { const e = entryById(id); return e && copyText(primary(e)); }
    case 'vLay': DB.prefs.vLay = v; save(); return renderMain();
    case 'vSort': UI.vsd = UI.vsk === v && UI.vsd === 'desc' ? 'asc' : 'desc'; UI.vsk = v; return renderMain();
    case 'pivot': UI.pivot = id; UI.tlMode = 'events'; return go(caseHash(DB.active, 'timeline'));
    case 'pivotOff': UI.pivot = null; return renderMain();
    case 'facet': UI.facet[t.dataset.f] = UI.facet[t.dataset.f] === v ? null : v; return renderMain();
    case 'clearFilters': UI.facet = {}; UI.pivot = null; UI.q = ''; UI.ast = null; $('gq').value = ''; return renderMain();
    case 'tlMode': UI.tlMode = v; if((v === 'events' || v === 'explore') && DB.prefs.tlView !== v){ DB.prefs.tlView = v; save(); } return renderMain();
    case 'goMal': UI.entKind = 'malicious'; return go('#/entities');
    case 'goCross': UI.entKind = 'cross'; return go('#/entities');
    case 'entKind': UI.entKind = v || null; return renderMain();
    case 'feedToCase': { const f = DB.feed.find(x => x.id === id); DB.records.push({id:uid('r'), caseId:DB.active, type:'evidence', title:f.title, body:f.body + (f.link ? '\n\nSource: ' + f.link : ''), tsRaw:'', tsZone:'explicit', ts:f.ts, source:'feed:' + f.source, host:'', tags:['intel'], ents:E.extract(f.title + ' ' + f.body), answer:'', addedBy:'You', addedAt:Date.now(), hash:''});
      mutate('added feed item'); hashRecords(); { const r0 = DB.records[DB.records.length - 1]; afterCapture(DB.active, [r0.id]); } renderAll(); return toast('Added to ' + caseNm(theCase())); }
    case 'feedImport': return importFeedFile();
    case 'feedRefresh': return refreshFeeds();
    case 'intelOn': DB.prefs.liveFeeds = true; save(); closeDlg(); return refreshFeeds();
    case 'intelOff': DB.prefs.liveFeeds = false; mutate('feeds offline'); closeDlg(); renderAll(); return toast('Live feeds off — nothing will be fetched');
    case 'srcToggle': { const s = DB.feedSources.find(x => x.id === id); s.on = t.checked; mutate('source ' + s.name); return; }
    case 'srcDel': DB.feedSources = DB.feedSources.filter(x => x.id !== id); mutate('removed source'); return sourcesDlg();
    case 'srcReset': DB.feedSources = [...DEFAULT_SOURCES.map(s => ({...s})), ...MORE_NEWS.map(([name, url]) => ({id:uid('s'), name, url, on:false, status:'', last:0}))]; mutate('reset sources'); return sourcesDlg('news');
    case 'icat': UI.icat = v; return renderMain();
    case 'imatch': UI.imatch = !UI.imatch; return renderMain();
    /* toolbox */
    case 'tcat': UI.tcat = v; UI.tsub = null; return renderMain();
    case 'tset': UI.tset = v; UI.tsort = null; UI.tsel = null; return renderMain();
    case 'toolSel': { if(ev.target.closest('.tpk')) return; UI.tsel = UI.tsel === id ? null : id; renderMain(); const d = document.querySelector('.tdet .btn'); if(d && matchMedia('(max-width:1100px)').matches) d.focus({preventScroll:true}); return; }
    case 'toolSelX': UI.tsel = null; return renderMain();
    case 'toolCopy': { const x = DB.tools.find(z => z.id === id); return x && copyText(x.url); }
    case 'tsortBy': UI.tsort = v; return renderMain();
    case 'bulkAllT': { const s = UI.tpick || (UI.tpick = new Set()), ids = [...document.querySelectorAll('#tlist [data-act=toolPick]')].map(i => i.dataset.id); if(t.checked) ids.forEach(i => s.add(i)); else ids.forEach(i => s.delete(i)); return renderMain(); }
    case 'toolMenu': { const x = DB.tools.find(z => z.id === id), r0 = t.getBoundingClientRect(); if(!x) return; return showMenu(Math.max(8, r0.right - 220), r0.bottom + 6, [
      ...(x.tpl ? [{label:'Look up a value…', icon:'play', fn:() => clickAct('toolRun', x.id)}] : []),
      {label:'Copy link', icon:'copy', fn:() => copyText(x.url)},
      {label:x.pinned ? 'Remove from quick launch' : 'Add to quick launch', icon:'pin', fn:() => clickAct('toolPin', x.id)},
      {label:'Edit…', icon:'pencil', fn:() => toolDlg(x.id)},
      {sep:true}, {label:'Delete…', icon:'trash-2', danger:true, fn:() => clickAct('toolDelAsk', x.id)}], x.name); }
    case 'tview': UI.tview = v; DB.prefs.tview = v; if(v !== 'list') UI.tsel = null; save(); return renderMain();
    case 'tsub': UI.tsub = UI.tsub === v ? null : v; return renderMain();
    case 'toolPin': { const x = DB.tools.find(z => z.id === id); x.pinned = !x.pinned; mutate((x.pinned ? 'pinned ' : 'unpinned ') + x.name); return renderMain(); }
    case 'toolStar': { const x = DB.tools.find(z => z.id === id); x.starred = !x.starred; mutate((x.starred ? 'starred ' : 'unstarred ') + x.name); return renderMain(); }
    case 'toolEdit': return toolDlg(id);
    case 'toolAdd': return toolDlg();
    case 'toolDel': { const x = DB.tools.find(z => z.id === id); if(!x) return; DB.tools = DB.tools.filter(z => z.id !== id); if(x.seed) (DB.deletedSeed || (DB.deletedSeed = [])).push(x.url); if(UI.tpick) UI.tpick.delete(id); const tx = trashPut('tool', x.name, {t:x}); closeDlg(); mutate('deleted tool ' + x.name); renderAll();
      return toast('Deleted ' + x.name + ' — it is in the trash', 'Undo', () => { trashUndo(tx); DB.tools.push(x); if(DB.deletedSeed) DB.deletedSeed = DB.deletedSeed.filter(u => u !== x.url); mutate('restored tool'); renderAll(); }); }
    case 'toolDelAsk': { const x = DB.tools.find(z => z.id === id); return confirmDlg('Delete ' + x.name + '?', x.seed ? 'It is a pre-added tool. It stays deleted, even when the app updates its tool list. You can undo right after.' : 'It will be removed from your toolbox. You can undo right after.', 'Delete tool', () => clickAct('toolDel', id)); }
    case 'toolPick': { const s = UI.tpick || (UI.tpick = new Set()); t.checked ? s.add(id) : s.delete(id); const c = t.closest('[data-pick]'); if(c) c.classList.toggle(c.tagName === 'TR' ? 'sel' : 'picked', t.checked); return paintBulk(); }
    case 'tqClear': UI.tq = ''; return renderMain();
    case 'toolTag': UI.tq = v; UI.tcat = 'all'; UI.tsub = null; return renderMain();
    case 'bulkAll': { const s = UI.tpick || (UI.tpick = new Set()); document.querySelectorAll('[data-act=toolPick]').forEach(i => { i.checked = true; s.add(i.dataset.id); const c = i.closest('[data-pick]'); if(c) c.classList.add(c.tagName === 'TR' ? 'sel' : 'picked'); }); return paintBulk(); }
    case 'bulkClear': UI.tpick = new Set(); return renderMain();
    case 'bulkStar': case 'bulkPin': { const k = a === 'bulkStar' ? 'starred' : 'pinned', xs = DB.tools.filter(z => UI.tpick.has(z.id)), on = !xs.every(z => z[k]); xs.forEach(z => z[k] = on); mutate((on ? '' : 'un') + k + ' ' + xs.length + ' tools'); renderAll(); return toast(xs.length + ' tool' + (xs.length > 1 ? 's ' : ' ') + (on ? (k === 'starred' ? 'starred' : 'added to quick launch') : (k === 'starred' ? 'unstarred' : 'removed from quick launch'))); }
    case 'bulkExport': { const xs = DB.tools.filter(z => UI.tpick.has(z.id)); return download('osintrix-tools.json', JSON.stringify(xs.map(z => ({name:z.name, url:z.url, parentCategory:z.cat, childCategory:z.sub, description:z.desc, tags:z.tags})), null, 2), 'application/json'); }
    case 'bulkDel': { const xs = DB.tools.filter(z => UI.tpick.has(z.id)); return confirmDlg('Delete ' + xs.length + ' tool' + (xs.length > 1 ? 's' : '') + '?', 'They will be removed from your toolbox. You can undo right after.', 'Delete ' + xs.length, () => {
      const prev = DB.tools.slice(), prevGone = (DB.deletedSeed || []).slice(); DB.tools = DB.tools.filter(z => !UI.tpick.has(z.id)); DB.deletedSeed = prevGone.concat(xs.filter(z => z.seed).map(z => z.url)); UI.tpick = new Set(); const txs = xs.map(z => trashPut('tool', z.name, {t:z})); mutate('deleted ' + xs.length + ' tools'); renderAll();
      toast(xs.length + ' tools deleted — they are in the trash', 'Undo', () => { txs.forEach(trashUndo); DB.tools = prev; DB.deletedSeed = prevGone; mutate('restored tools'); renderAll(); }); }); }
    case 'importAll': return pickFile('.json,application/json', raw => maybeDecrypt(raw, txt => { let d; try{ d = JSON.parse(txt); }catch(e){ return toast('That file is not JSON'); }
      if(!d || !Array.isArray(d.cases) || !Array.isArray(d.entries) || !Array.isArray(d.records)) return toast('Not an OSINTrix backup — use a file from “Export everything”');
      { const errs = checkImport(d, 'backup'); if(errs.length) return importRefused('The backup', errs); }
      confirmDlg('Replace everything with this backup?', 'Your current cases, notes, tools and rules in this browser are replaced by the ' + d.cases.length + ' case' + (d.cases.length === 1 ? '' : 's') + ' in the file. You can undo right after.', 'Import backup', async () => {
        if(!await stoGuard(txt.length * 2, 'restore this backup (a restore point of what is here now is kept too)')) return;
        await snapshot('Before importing a backup'); if(d.files){ await rekeyFiles(d.files, d.records, d.trash); delete d.files; } const nbfiles = d.nbfiles; delete d.nbfiles;
        normStored(d); d.records.forEach(normRecord); d.entries.forEach(normEntry); d.cases.forEach(normCase); (d.links || []).forEach(normLink); d.verdicts = normVerdicts(d.verdicts); d.autos = normAutos(d.autos); (d.rules || []).forEach(r => { if(r && typeof r === 'object') r.tests = normRuleTests(r.tests); }); d.autoDone = {}; d.autoLog = [];
        if(typeof ctiLoad === 'function') await ctiLoad(); const prevIocs = typeof CTI !== 'undefined' && CTI.iocs ? CTI.iocs.slice() : null;
        const noFiles = d.filesLeftOut === true; delete d.filesLeftOut;
        const prev = DB, inIocs = Array.isArray(d.ctiIocs) ? d.ctiIocs.slice(0, CTI_IOC_MAX) : null; delete d.ctiIocs; DB = d; DB.recent = prev.recent; DB.work = prev.work; if(DB.intel && prev.intel) (DB.intel.sources || []).forEach(s => { const o = (prev.intel.sources || []).find(x => x.id === s.id); s.key = o ? o.key || '' : ''; }); importSafeIntel(prev); DB.security = prev.security;          /* trusted keys, signing key and auto-lock stay this browser's own */ if(inIocs){ await ctiLoad(); CTI.iocs = []; ctiIocIndex(); const iso = t => { const z = new Date(t); return t && !isNaN(z) ? z.toISOString() : ''; }; ctiAddIocs(inIocs.filter(x => x && typeof x === 'object').map(x => ({v:x.v, type:x.k, tags:x.tags, threat:x.threat, desc:x.desc, ref:x.ref, tlp:x.tlp, conf:x.conf, srcs:x.srcs, first:iso(x.first), last:iso(x.last), exp:iso(x.exp)})), 'Backup'); await ctiSaveIocs(); } DB.prefs = Object.assign({}, prev.prefs, d.prefs || {}); ensureTools(); ensurePlaybooks(); ensureIntel(); ensureQueries(); ensureRules(); ensureNotes(); if(DB.nb){ nbSanitize(); await nbRestoreFiles(nbfiles); } else ensureNB(); UI.nbView = 'lib'; UI.nbRev = null; if(!DB.cases.some(c => c.id === DB.active)) DB.active = DB.cases[0] && DB.cases[0].id;
        await hashRecords(); ensurePositions(); mutate('imported backup'); UI.sel = null; applyPrefs(); renderAll(); toast(noFiles ? 'Backup imported — it was made without files, so attachments and pictures are not in it' : 'Backup imported', 'Undo', async () => { DB = prev; if(inIocs && prevIocs){ CTI.iocs = prevIocs; ctiIocIndex(); await ctiSaveIocs(); } mutate('undo import'); applyPrefs(); renderAll(); }); }); }));
    case 'freshStart': return confirmDlg('Start fresh?', 'Deletes every case, vault entry, evidence record and note in this browser. Tools, queries, rules and settings stay. Export first if you might need them. You can undo right after.', 'Delete my cases', async () => {
      await snapshot('Before starting fresh'); const prev = JSON.parse(JSON.stringify(DB)); const c = {id:uid('c'), name:'My first case', placeholder:true, code:'TN-2026-001', status:'active', owner:'You', created:Date.now(), updated:Date.now(), scope:'', color:CASE_COLORS[0], icon:'briefcase'};
      Object.assign(DB, {cases:[c], entries:[], links:[], records:[], notes:[], verdicts:{}, active:c.id}); UI.sel = null; mutate('started fresh'); go('#/home'); renderAll();
      toast('All cases deleted', 'Undo', () => { DB = prev; mutate('undo fresh start'); renderAll(); }); });
    case 'toolOpen': { const x = DB.tools.find(z => z.id === id); if(x){ x.uses = (x.uses || 0) + 1; x.last = Date.now(); save(); } return; }
    case 'toolImport': return pickFile('.json,application/json', txt => { let d; try{ d = JSON.parse(txt); }catch(e){ return toast('Not a JSON file'); }
      if(!Array.isArray(d)) return toast('Expected a list of tools, like tools.json'); { const errs = checkImport(d, 'tools'); if(errs.length) return importRefused('The tool list', errs); } let n = 0;
      for(const t of d){ if(!t || !t.name || !E.safeUrl(t.url) || DB.tools.some(x => x.url === t.url)) continue;
        DB.tools.push({id:uid('t'), name:String(t.name).slice(0, 80), url:t.url, cat:TOOL_CATS[t.parentCategory] ? t.parentCategory : 'osint', sub:t.childCategory || '', desc:String(t.description || '').slice(0, 400), tags:Array.isArray(t.tags) ? t.tags.slice(0, 8).map(String) : [], pinned:false, starred:false, added:Date.now(), uses:0}); n++; }
      mutate('imported ' + n + ' tools'); renderAll(); toast(n + ' tools imported'); });

    /* query library */
    case 'qcat': UI.qcat = v; return renderMain();
    case 'qRunDel': DB.queryLog = (DB.queryLog || []).filter(l => l.at !== +v); save(); return renderMain();
    case 'qStar': { const x = DB.queries.find(z => z.id === id); x.starred = !x.starred; mutate('star query'); return renderMain(); }
    case 'qLay': DB.prefs.qlay = v; save(); return renderMain();
    case 'rLay': if(ruleDirty()) return confirmDlg('Discard unsaved changes?', 'You have edits to this rule that are not saved yet.', 'Discard changes', () => clickAct('rLay2', v), true); DB.prefs.rlay = v; save(); return renderMain();
    case 'rLay2': DB.prefs.rlay = id; save(); return renderMain();
    case 'qSort': UI.qsd = UI.qsk === v ? -(UI.qsd || 1) : 1; UI.qsk = v; return renderMain();
    case 'rSort': UI.rsd = UI.rsk === v ? -(UI.rsd || -1) : (v === 'title' || v === 'technique' || v === 'type' ? 1 : -1); UI.rsk = v; return renderMain();
    case 'qClose': UI.qopen = false; return renderMain();
    case 'rClose': if(ruleDirty()) return confirmDlg('Discard unsaved changes?', 'You have edits to this rule that are not saved yet.', 'Discard changes', () => clickAct('rClose'), true); UI.ropen = false; return renderMain();
    case 'dtree': { const [tv, cv] = v.split('|'); UI.dtype = tv; UI.dcat = cv; return renderMain(); }
    case 'qRun': case 'qSel': UI.qsel = id; UI.qopen = true; renderMain(); { const m = document.querySelector('.wb-main'); if(m && window.innerWidth <= 1180) m.scrollIntoView({block:'start', behavior:'smooth'}); } return;
    case 'qDelAsk': return confirmDlg('Delete this query?', 'It will be removed from your library. You can undo right after.', 'Delete query', () => clickAct('qDel', id));
    case 'qNew': return queryDlg();
    case 'qEdit': { const x = DB.queries.find(z => z.id === id); return x && x.b && typeof qbOpen === 'function' ? qbOpen(id) : queryDlg(id); }
    case 'qDel': { const x = DB.queries.find(z => z.id === id); if(!x) return; DB.queries = DB.queries.filter(z => z.id !== id); const tx = trashPut('query', x.name, {q:x}); closeDlg(); mutate('deleted query'); renderAll(); return toast('Deleted “' + x.name + '” — it is in the trash', 'Undo', () => { trashUndo(tx); DB.queries.push(x); mutate('restored query'); renderAll(); }); }
    case 'qEng': UI.runEng = v; { const x = DB.queries.find(z => z.id === UI.qsel); if(x && x.b){ renderMain(); const b = document.querySelector(`.eng[data-v="${v}"]`); if(b) b.focus(); return; } } document.querySelectorAll('.eng').forEach(b => { b.classList.toggle('on', b.dataset.v === v); b.setAttribute('aria-pressed', String(b.dataset.v === v)); }); return syncRun();
    case 'qCopy': return copyText($('qPrev').value);
    case 'qGo': { if(t.getAttribute('aria-disabled') === 'true' || !t.href){ ev.preventDefault(); return toast($('qRunHint').textContent || 'Fill the blanks first'); }
      const x = DB.queries.find(z => z.id === id), q = $('qPrev').value.trim(); x.uses++;
      (DB.queryLog || (DB.queryLog = [])).unshift({at:Date.now(), name:x.name, q, engine:UI.runEng, caseId:DB.active}); DB.queryLog.length = Math.min(DB.queryLog.length, 100);
      const logTo = qLogTo(); if(logTo && theCase(logTo)) DB.records.push({id:uid('r'), caseId:logTo, type:'note', title:'Searched ' + ENGINES[UI.runEng][0] + ': ' + x.name, body:q, tsRaw:new Date().toISOString(), tsZone:'explicit', ts:Date.now(), source:'query:' + UI.runEng, host:'', tags:['research'], ents:E.extract(q), answer:'', addedBy:'You', addedAt:Date.now(), hash:''});
      mutate('ran query ' + x.name); hashRecords(); setTimeout(() => { renderNav(); renderMain(); }, 50); return toast('Opened in ' + ENGINES[UI.runEng][0] + (logTo && theCase(logTo) ? ' · recorded in ' + caseNm(theCase(logTo)) : ' · not recorded')); }
    case 'qExport': return download('osintrix-queries.json', JSON.stringify(DB.queries.map(({id, uses, ...r}) => r), null, 2), 'application/json');
    case 'qImport': return pickFile('.json,application/json', txt => { let d; try{ d = JSON.parse(txt); }catch(e){ return toast('Not a JSON file'); } if(!Array.isArray(d)) return toast('Expected a list of queries'); { const errs = checkImport(d, 'tools'); if(errs.length) return importRefused('The query list', errs); } let n = 0;
      for(const r of d){ const query = String(r.query || '').slice(0, 2000); if(!query || DB.queries.some(z => z.query === query)) continue;
        DB.queries.push({id:uid('q'), name:importName(String(r.name || 'Imported query').slice(0, 110), DB.queries.map(x => x.name)), desc:String(r.description || r.desc || '').slice(0, 400), query, cat:QCATS[r.category || r.cat] ? (r.category || r.cat) : 'custom', engines:(Array.isArray(r.engines) ? r.engines : ['google']).filter(e => ENGINES[e]).slice(0, 9).concat([]).filter((e, i, a) => a.indexOf(e) === i).length ? (r.engines || []).filter(e => ENGINES[e]) : ['google'], tags:Array.isArray(r.tags) ? r.tags.map(String).slice(0, 10) : [], starred:false, uses:0, custom:true}); n++; }
      mutate('imported ' + n + ' queries'); renderAll(); toast(n + ' queries imported'); });
    /* detections */
    case 'dtype': UI.dtype = v; UI.dcat = ''; UI.dlim = 0; return renderMain();
    case 'rSel': if(ev.target.closest('.tpk')) return; if(id === UI.rule && (UI.ropen || rLay() === 'ide')) return; if(ruleDirty()) return confirmDlg('Discard unsaved changes?', 'You have edits to this rule that are not saved yet.', 'Discard changes', () => clickAct('rSel', id), true); UI.rule = id; UI.ropen = true; UI.dview = 'rules'; renderMain(); { const r = document.querySelector('.wb-main'); if(r && window.innerWidth <= 1180) r.scrollIntoView({block:'start'}); } return;
    case 'rNew': { const r0 = t.getBoundingClientRect(); return showMenu(r0.left, r0.bottom + 6, [
      {label:'Sigma rule (log detection)', icon:'file-code', fn:() => newRule('sigma')}, {label:'YARA rule (file / memory)', icon:'binary', fn:() => newRule('yara')}], 'New rule'); }
    case 'rTest': { const r = DB.rules.find(z => z.id === id), code = $('rCode') ? $('rCode').value : r.code, res = testRule({...r, code}, DB.active), out = $('rTestOut');
      if(res.error){ out.innerHTML = `<div class="note amber"><span class="ic">${ico('triangle-alert','sm')}</span><div><b>Could not run this rule here.</b> ${esc(res.error)}</div></div>`; return; }
      out.innerHTML = `<div class="rtres"><b>${res.hits.length ? res.hits.length + ' of ' + res.total + ' records would trigger this rule' : 'No record in ' + esc((caseNm(theCase()) || 'this case')) + ' matches'}</b>${res.hits.slice(0, 20).map(x => `<button class="li" data-act="selRec" data-id="${x.id}"><span class="mono t3">${x.ts ? esc(E.fmtClock(x.ts, tz())) : '—'}</span><div class="main2"><b>${esc(x.title)}</b><small>${esc(x.host || x.source)}</small></div></button>`).join('')}
        <p class="t3" style="font-size:calc(12px * var(--ts,1));margin:8px 0 0">${r.type === 'sigma' ? 'Sigma fields are read from key=value pairs in the evidence text (Image=…, CommandLine=…, EventID …). A subset of Sigma: selections, lists, modifiers contains / startswith / endswith / re / all, and / or / not, “1 of” and “all of”.' : 'YARA runs on each record’s text.'}</p></div>`; return; }
    case 'rTestFile': { const r = DB.rules.find(z => z.id === id), code = $('rCode') ? $('rCode').value : r.code; const i = document.createElement('input'); i.type = 'file';
      i.onchange = async () => { const f = i.files[0]; if(!f) return; if(f.size > 60 * 1048576) return toast('Up to 60 MB in the browser'); const res = yaraScan(code, new Uint8Array(await f.arrayBuffer())), out = $('rTestOut'); if(!out) return;
        out.innerHTML = `<div class="rtres"><b>${esc(f.name)}</b>${res.map(x => x.error ? `<div class="t3">${esc(x.rule)} — ${esc(x.error)}</div>` : `<div class="yhit" style="${x.match ? '' : 'background:var(--surface-2);color:var(--text-2)'}">${ico(x.match ? 'shield-alert' : 'check','sm')}<b>${esc(x.rule)}: ${x.match ? 'match' : 'no match'}</b><span class="mono t3">${Object.entries(x.strings).map(([n, v]) => esc(n) + '×' + v.hits.length).join('  ')}</span></div>`).join('')}</div>`; };
      i.click(); return; }
    case 'rRevert': if(!ruleDirty()) return; { const f = document.querySelector('form.rx'); if(f) f.classList.remove('dirty'); } renderMain(); return toast('Unsaved changes discarded');
    case 'rMenu': { const r = DB.rules.find(z => z.id === id), r0 = t.getBoundingClientRect(); if(!r) return; return showMenu(Math.max(8, r0.right - 220), r0.bottom + 6, [
      {label:'Duplicate', icon:'copy', fn:() => clickAct('rDup', id)},
      {label:'Copy rule text', icon:'file-code', fn:() => clickAct('rCopy', id)},
      {label:'Download .' + (r.type === 'sigma' ? 'yml' : 'yar'), icon:'download', fn:() => clickAct('rExport', id)},
      {sep:true}, {label:'Delete rule', icon:'trash-2', danger:true, fn:() => confirmDlg('Delete “' + r.title + '”?', 'The rule is removed from your library. You can undo right after.', 'Delete rule', () => clickAct('rDel', id))}], 'Rule'); }
    case 'dMore': UI.dlim = (UI.dlim || 120) + 200; return renderMain();
    case 'rStar': { const r = DB.rules.find(z => z.id === id); r.starred = !r.starred; mutate('star rule'); return renderMain(); }
    case 'rDel': { const r = DB.rules.find(z => z.id === id); if(!r) return; DB.rules = DB.rules.filter(z => z.id !== id); if(r.builtin) DB.deletedRules = [...new Set([...(DB.deletedRules || []), r.id])]; const tx = trashPut('rule', r.title, {r}); UI.rule = null; mutate('deleted rule'); renderAll();
      return toast('Deleted “' + r.title + '” — it is in the trash', 'Undo', () => { trashUndo(tx); DB.rules.unshift(r); if(DB.deletedRules) DB.deletedRules = DB.deletedRules.filter(x => x !== r.id); UI.rule = r.id; mutate('restored rule'); renderAll(); }); }
    case 'rDup': { const r = DB.rules.find(z => z.id === id); const c2 = {...r, builtin:false, id:uid('r'), title:copyName(r.title, DB.rules.map(x => x.title)), created:Date.now(), modified:Date.now(), starred:false}; DB.rules.unshift(c2); UI.rule = c2.id; UI.ropen = true; UI.dview = 'rules'; mutate('duplicated rule'); return renderMain(); }
    case 'rCopy': { const r = DB.rules.find(z => z.id === id); return copyText(ruleText(r, $('rCode') ? $('rCode').value : r.code)); }
    case 'rExport': { const r = DB.rules.find(z => z.id === id); return download(slug(r.title) + (r.type === 'sigma' ? '.yml' : '.yar'), ruleText(r, $('rCode') ? $('rCode').value : r.code), 'text/plain'); }
    case 'rExportAll': return download('osintrix-detections.json', JSON.stringify(DB.rules.map(ruleExportObj), null, 2), 'application/json');
    case 'rImport': return importRules();
    case 'rFromCase': return ruleFromCase();
    /* notes */
    case 'nf': UI.nf = v; if(UI.route.area !== 'notes'){ if(String(v).startsWith('h:')) go('#/notes'); return; } return renderMain();
    case 'nTick': { const n = DB.notes.find(z => z.id === id); const L = n.text.split('\n'); L[+v] = L[+v].replace(/\[( |x|X)\]/, m => m === '[ ]' ? '[x]' : '[ ]'); n.text = L.join('\n'); n.updated = Date.now(); mutate('ticked a to-do'); renderNav(); const card = t.closest('.ntask'); if(card) card.classList.toggle('done', t.checked);
      const art = t.closest('.note-card'); if(art){ const tk = noteTasks(n), dn = tk.filter(x => x.done).length, pr = art.querySelector('.nprog i'), lab = art.querySelector('.nprog + span'); if(pr) pr.style.width = Math.round(dn / tk.length * 100) + '%'; if(lab) lab.textContent = dn + '/' + tk.length; } return; }
    case 'nEdit': return noteDlg(id);
    case 'nMenu': { const n = DB.notes.find(z => z.id === id), r0 = t.getBoundingClientRect(); return showMenu(r0.left - 180, r0.bottom + 4, [
      {label:n.pinned ? 'Unpin' : 'Pin', icon:'pin', fn:() => { n.pinned = !n.pinned; mutate('pin note'); renderAll(); }},
      {label:'Edit…', icon:'pencil', fn:() => noteDlg(id)},
      {label:'Colour', seg:NOTE_COLORS.map(([k]) => ({label:k[0].toUpperCase() + k.slice(1), on:n.color === k, fn:() => { n.color = k; mutate('note colour'); renderAll(); }}))},
      {label:'Duplicate', icon:'copy', fn:() => { if(noteTitle(n)){ const c2 = {...n, id:uid('n'), pinned:false, created:Date.now(), updated:Date.now(), title:copyName(noteTitle(n), DB.notes.map(noteTitle).filter(Boolean)).slice(0, NT_MAX), copyOf:n.id}; DB.notes.splice(DB.notes.indexOf(n) + 1, 0, c2); mutate('duplicated note'); renderAll(); return toast('Duplicated as “' + c2.title.slice(0, 60) + '”'); } const first = (n.text.split('\n')[0] || '').trim(), rest = n.text.slice(n.text.indexOf('\n') < 0 ? n.text.length : n.text.indexOf('\n')), c2 = {...n, id:uid('n'), pinned:false, created:Date.now(), updated:Date.now(), text:(copyName(first.slice(0, 200) || 'Note', DB.notes.map(x => (x.text.split('\n')[0] || '').trim())) + rest).slice(0, 4000), copyOf:n.id}; DB.notes.splice(DB.notes.indexOf(n) + 1, 0, c2); mutate('duplicated note'); renderAll(); toast('Duplicated as “' + c2.text.split('\n')[0].slice(0, 60) + '”'); }},
      {sep:true}, {label:'Delete', icon:'trash-2', danger:true, fn:() => clickAct('nDel', id)}]); }
    case 'nDel': { const n = DB.notes.find(z => z.id === id); DB.notes = DB.notes.filter(z => z.id !== id); const tx = trashPut('note', noteLabel(n), {n}, n.caseId); closeDlg(); mutate('deleted note'); renderAll(); return toast('Note deleted', 'Undo', () => { DB.trash = DB.trash.filter(x => x !== tx); DB.notes.push(n); mutate('restored note'); renderAll(); }); }
    case 'nColor': document.querySelectorAll('.ncolors.big button').forEach(b => b.setAttribute('aria-pressed', String(b === t))); UI.noteColorEdit = v; return;
    case 'nFmt': return noteFmt($(id), v);
    case 'nColorPick': UI.ncolor = v; t.parentElement.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b === t))); return;
    /* graph */
    case 'gConnect': UI.graph.mode = UI.graph.mode === 'connect' ? null : 'connect'; UI.graph.first = null; return renderMain();
    case 'gEdit': if(UI.sel && UI.sel.kind === 'entry') return entryDlg(UI.sel.id); if(UI.sel && UI.sel.kind === 'link') return linkDlg({id:UI.sel.id}); return;
    case 'gDelete': if(!UI.sel) return; { const b = document.createElement('button'); b.dataset.act = UI.sel.kind === 'entry' ? 'delEntry' : 'delLink'; b.dataset.id = UI.sel.id; document.body.appendChild(b); b.click(); b.remove(); } return;
    case 'gFit': return cy && cy.animate({fit:{padding:50}, duration:250});
    case 'gZoom': return cy && cy.animate({zoom:{level:cy.zoom() * +v, renderedPosition:{x:cy.width() / 2, y:cy.height() / 2}}, duration:150});
    case 'gLegend': UI.graph.legendMin = !UI.graph.legendMin; { const l = document.querySelector('.glegend'); if(l){ l.classList.toggle('min', UI.graph.legendMin); t.setAttribute('aria-expanded', String(!UI.graph.legendMin)); t.innerHTML = ico(UI.graph.legendMin ? 'chevron-right' : 'chevron-down','sm') + 'Legend &amp; filters'; } } return;
    case 'gFindM': UI.graph.findOpen = !UI.graph.findOpen; renderMain(); if(UI.graph.findOpen) setTimeout(() => { const f = $('gFind'); if(f) f.focus(); }, 60); return;
    case 'gMore': { const r0 = t.getBoundingClientRect(), g = UI.graph, lay = k => () => runLayout(k);
      return showMenu(r0.left, r0.bottom + 6, [{label:'Add from evidence…', icon:'list-plus', fn:() => clickAct('gPick')}, {label:'Build from evidence…', icon:'sparkles', fn:() => clickAct('gBuild')},
        {label:(g.panel === 'sugg' ? 'Hide' : 'Show') + ' suggested links', icon:'link-2', fn:() => { g.panel = g.panel === 'sugg' ? null : 'sugg'; renderMain(); }}, {label:(g.panel === 'ins' ? 'Hide' : 'Show') + ' insights', icon:'radar', fn:() => { g.panel = g.panel === 'ins' ? null : 'ins'; renderMain(); }},
        {sep:true}, {label:'Arrange', seg:[{label:'Force', fn:lay('cose')}, {label:'Rank', fn:lay('concentric')}, {label:'Tree', fn:lay('breadthfirst')}, {label:'Circle', fn:lay('circle')}]},
        {label:(g.co ? 'Hide' : 'Show') + ' co-occurrence', icon:'eye', fn:() => clickAct('gCo')}, {label:'Export…', icon:'download', fn:() => clickAct('gExport')}], 'Graph'); }
    case 'gCo': UI.graph.co = !UI.graph.co; return renderMain();
    case 'gHide': { const h = UI.graph.hide || (UI.graph.hide = new Set()); h.has(v) ? h.delete(v) : h.add(v); return renderMain(); }
    case 'gPathOff': UI.graph.mode = null; UI.graph.first = null; UI.graph.path = null; return renderMain();
    case 'gExport': { const r0 = t.getBoundingClientRect(); return showMenu(Math.max(8, r0.right - 280), r0.bottom + 6, [{label:'PNG image', icon:'image', fn:() => clickAct('gPng')}, {label:'GraphML — Gephi, yEd, Maltego', icon:'share-2', fn:() => exportGraph('graphml')}, {label:'CSV — nodes and edges', icon:'file-text', fn:() => exportGraph('csv')}], 'Export graph'); }
    case 'gPng': if(!cy) return; { const b64 = cy.png({full:true, scale:2, bg:getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()}); const a2 = document.createElement('a'); a2.href = b64; a2.download = slug(theCase().name) + '-graph.png'; a2.click(); return toast('Graph saved as PNG'); }
    /* misc */
    case 'decSample': UI.txOp = 'auto'; UI.decIn = 'powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA'; return renderMain();
    case 'decSave': { draft.source = 'decoder'; return openCapture(UI.txOut || UI.decIn || ''); }
    case 'txOp': return txPick(v);
    case 'txMenu': { const r0 = t.getBoundingClientRect(), ks = TX_GROUPS[v] || []; return showMenu(r0.left, r0.bottom + 6, ks.filter(k => TX[k] && k !== 'auto').map(k => ({label:TX[k][0] + (UI.txOp === k ? '  ✓' : ''), icon:TX[k][1], fn:() => txPick(k)})), v); }
    case 'txClear': $('decIn').value = ''; $('decIn').focus(); return paintTx();
    case 'txCopy': return UI.txOut ? copyText(UI.txOut) : toast('Nothing to copy yet');
    case 'txChain': if(!UI.txOut) return toast('Nothing to chain yet'); $('decIn').value = UI.txOut; return paintTx();
    case 'copyDefang': return copyText(defang(v));
    case 'printReport': return printReport();
    case 'iocMenu': return iocMenu(t);
    case 'importCase': return importCase();
    case 'removeSample': return removeSample();
    case 'flagCopy': return v ? copyText(v) : toast('Nothing to copy');
    case 'flagToChal': { ensureCTF(); const open = DB.ctf.chals.filter(c => c.status !== 'solved'), r0 = t.getBoundingClientRect();
      if(!open.length) return toast('No open challenges — add one in CTF');
      return showMenu(Math.max(8, Math.min(r0.left, innerWidth - 300)), r0.bottom + 6, open.slice(0, 14).map(c => ({label:c.name + ' · ' + ctfCat(c.cat)[0], icon:ctfCat(c.cat)[2], fn:() => { c.flag = v; c.status = 'solved'; c.solvedAt = Date.now(); mutate('flag saved to ' + c.name); renderNav(); toast('Saved to “' + c.name + '” and marked solved', 'Open', () => { UI.ctfSel = c.id; go('#/ctf'); }); }})), 'Save flag to…'); }
    /* ctf */
    case 'ctfSel': UI.ctfSel = id; UI.ctfTab = 'board'; UI.ctfEdit = false; return renderMain();
    case 'ctfClose': if(UI.ctfEdit) UI.ctfEdit = false; else UI.ctfSel = null; return renderMain();
    case 'ctfCat': UI.ctfCat = v; return renderMain();
    case 'ctfNew': { ensureCTF(); let ev = DB.ctf.events.find(e => e.id === UI.ctfEv) || DB.ctf.events[0]; if(!ev){ ev = {id:uid('ev'), name:'My CTF', flagRe:'', url:'', created:Date.now()}; DB.ctf.events.push(ev); }
      const c = {id:uid('ch'), eventId:ev.id, name:nextName('New challenge', DB.ctf.chals.filter(x => x.eventId === ev.id).map(x => x.name)), cat:'osint', points:100, status:'todo', flag:'', notes:'', caseId:null, created:Date.now(), solvedAt:0}; DB.ctf.chals.unshift(c); UI.ctfSel = c.id; UI.ctfTab = 'board'; UI.ctfEdit = true; c.log = []; c.firstDone = []; mutate('new challenge'); renderAll();
      setTimeout(() => { const x = $('chN'); if(x){ x.focus(); x.select(); } }, 60); return; }
    case 'ctfEvNew': return ctfEventDlg();
    case 'ctfEvEdit': return ctfEventDlg(id);
    case 'ctfEvDel': { const ev = DB.ctf.events.find(e => e.id === id), n = DB.ctf.chals.filter(c => c.eventId === id).length; return confirmDlg('Delete “' + ev.name + '”?', `Its ${n} challenge${n === 1 ? '' : 's'} and their notes go too. You can undo right after.`, 'Delete event', () => {
      const prev = JSON.parse(JSON.stringify(DB.ctf)); DB.ctf.events = DB.ctf.events.filter(e => e.id !== id); DB.ctf.chals = DB.ctf.chals.filter(c => c.eventId !== id); UI.ctfEv = 'all'; mutate('deleted event'); renderAll();
      toast('Event deleted', 'Undo', () => { DB.ctf = prev; mutate('restored event'); renderAll(); }); }); }
    case 'ctfExport': return ctfWriteups();
    case 'chStatus': { const f = t.closest('form'); f.dataset.status = v; f.querySelectorAll('[data-act=chStatus]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.v === v))); return; }
    case 'chCase': { const c = DB.ctf.chals.find(x => x.id === id), ev = DB.ctf.events.find(e => e.id === c.eventId);
      const k = {id:uid('c'), name:nextName('CTF — ' + c.name, DB.cases.map(x => x.name)), code:nextName('LAB-' + new Date().getFullYear() + '-' + String(DB.cases.length + 1).padStart(2, '0'), DB.cases.map(x => x.code)).replace(/ (\d+)$/, '-$1'), status:'active', owner:'You', created:Date.now(), updated:Date.now(), scope:(ev ? ev.name + ' · ' : '') + ctfCat(c.cat)[0] + ' challenge, ' + (c.points || 0) + ' pts.', color:CTF_CATS[c.cat] ? CTF_CATS[c.cat][1] : CASE_COLORS[0], icon:'flag'};
      DB.cases.push(k); c.caseId = k.id; DB.active = k.id; mutate('created case for ' + c.name); UI.ctfSel = null; renderAll(); return toast('Case ' + caseNm(k) + ' created and linked', 'Open', () => go(caseHash(k.id))); }
    case 'chDelAsk': { const c = DB.ctf.chals.find(x => x.id === id); return confirmDlg('Delete “' + c.name + '”?', 'Its flag and notes go too. You can undo right after.', 'Delete challenge', () => {
      const i = DB.ctf.chals.indexOf(c); DB.ctf.chals.splice(i, 1); UI.ctfSel = null; mutate('deleted challenge'); renderAll(); toast('Challenge deleted', 'Undo', () => { DB.ctf.chals.splice(i, 0, c); mutate('restored challenge'); renderAll(); }); }); }
    /* forensics kit */
    case 'labTab': if(v === 'logs'){ UI.ltOpen = null; UI.patTab = 'logs'; return go('#/regex'); }   // an old link to the kit's Log parser tab: log parsers live on the Regex page
      UI.labTab = v; UI.ltOpen = null; return renderMain();
    case 'tsTry': UI.tsIn = v; return renderMain();
    case 'twTry': { const S = twSplit(v); if(!S || !S.name) return; if(UI.tw && UI.tw.sig) UI.tw.sig.stop = true; UI.tw = {d:S.name + '.' + S.tld, list:twGen(v)}; return renderMain(); }
    case 'strAll': UI.strAll = t.checked; return renderMain();
    case 'labYara': { const r = UI.labFile; if(!r) return; const rules = (DB.rules || []).filter(x => x.type === 'yara'); if(!rules.length) return toast('No YARA rules yet — add some in Detections');
      if(r.size > 60 * 1048576) return toast('YARA scanning in the browser is limited to 60 MB files');
      t.disabled = true; t.innerHTML = ico('refresh-cw','sm spin') + 'Scanning…'; return setTimeout(() => { r.yara = yaraScan(rules.map(x => x.code).join('\n\n'), r.bytes); renderMain(); }, 30); }
    case 'labToPcap': UI.labTab = 'pcap'; return pcLoad(UI.labFile.file);
    case 'labToSql': UI.labTab = 'sqlite'; return sqlLoad(UI.labFile.file);
    case 'labToImage': UI.labTab = 'image'; renderMain(); return imgLoad(UI.labFile.file);
    case 'imgClear': UI.img = null; recentSetLast('image', null); save(); return renderMain();
    case 'imgCh': UI.imgCh = v; if(v === 'rgb' || v === 'inv') UI.imgBit = 'all'; return renderMain();
    case 'imgBit': UI.imgBit = v === 'all' ? 'all' : +v; return renderMain();
    case 'imgLsb': case 'imgLsbOrder': { const I = UI.img; if(!I || !I.data) return; if(a === 'imgLsbOrder') UI.imgCol = !UI.imgCol; const ch = a === 'imgLsb' ? v : (I.lsb && I.lsb.ch) || 'rgb';
      I.lsb = {ch, ...lsbExtract(I.data, ch, UI.imgCol ? 'col' : 'row')}; return renderMain(); }
    case 'imgToDecoder': UI.decIn = v; UI.txOp = 'auto'; return go('#/decoder');
    case 'emlSample': UI.emlIn = SAMPLE_EML; return renderMain();
    case 'emlSave': { const A = analyseEmail(UI.emlIn || ''); if(!A) return; const body = (UI.emlIn || '').slice(0, 20000);
      DB.records.push({id:uid('r'), caseId:DB.active, type:'evidence', title:'Email headers: ' + (A.subject || A.from || 'message'), body, tsRaw:A.date, tsZone:'explicit', ts:Date.parse(A.date) || Date.now(), source:'email-headers', host:'', tags:['email'].concat(A.flags.some(f => f[0] === 'red') ? ['spoofing'] : []), ents:E.extract(body).filter(e => e.k !== 'handle'), answer:'', addedBy:'You', addedAt:Date.now(), hash:''});
      mutate('saved email headers'); hashRecords(); { const r0 = DB.records[DB.records.length - 1]; afterCapture(DB.active, [r0.id]); watchNotify([r0]); } renderNav(); return toast('Saved to ' + caseNm(theCase()), 'Open', () => go(caseHash(DB.active, 'timeline'))); }
    case 'labClear': UI.labFile = null; recentSetLast('labFile', null); save(); return renderMain();
    case 'labSave': { const r = UI.labFile; if(!r) return; const body = labSummary(r);
      DB.records.push({id:uid('r'), caseId:DB.active, type:'evidence', title:'File inspected: ' + r.name, body, tsRaw:new Date(r.lastModified).toISOString(), tsZone:'explicit', ts:r.lastModified, source:'forensics-kit', host:'', tags:['file'].concat(r.flags.length ? ['flag'] : []), ents:E.extract(body), answer:'', addedBy:'You', addedAt:Date.now(), hash:''});
      if(!DB.entries.some(e => e.caseId === DB.active && e.type === 'file' && e.fields.hash === r.sha256)) DB.entries.push({id:uid('v'), caseId:DB.active, type:'file', fields:{hash:r.sha256, filename:r.name, size:fmtBytes(r.size), type:r.type.name}, priority:'medium', starred:false, tags:['file'], notes:'', src:'', created:Date.now(), pos:null});
      if(r.exif && r.exif.GPS) DB.entries.push({id:uid('v'), caseId:DB.active, type:'location', fields:{address:'From EXIF of ' + r.name, coordinates:r.exif.GPS.lat + ', ' + r.exif.GPS.lon}, priority:'high', starred:false, tags:['exif','gps'], notes:'', src:'', created:Date.now(), pos:null});
      mutate('saved file ' + r.name); hashRecords(); ensurePositions(); renderNav(); return toast('Saved to ' + caseNm(theCase()) + (r.exif && r.exif.GPS ? ' with its GPS location' : ''), 'Open', () => go(caseHash(DB.active, 'timeline'))); }
    case 'labReport': { const r = UI.labFile; if(!r) return; return download(r.name.replace(/[^\w.-]+/g, '_') + '.report.txt', labSummary(r) + '\n\nStrings (first 500):\n' + r.strings.slice(0, 500).map(([o, s]) => o.toString(16).padStart(8, '0') + '  ' + s).join('\n'), 'text/plain'); }
    case 'labTrailDecode': { const r = UI.labFile; UI.decIn = r.trailPreview.replace(/[^\x20-\x7e\n]/g, '').trim(); UI.txOp = 'auto'; return go('#/decoder'); }
    case 'geoSave': { DB.entries.push({id:uid('v'), caseId:DB.active, type:'location', fields:{address:'Coordinates', coordinates:v}, priority:'medium', starred:false, tags:['geolocation'], notes:'', src:'', created:Date.now(), pos:null}); mutate('added location'); ensurePositions(); renderNav(); return toast('Location added to ' + caseNm(theCase())); }
    case 'entExport': return exportEntities(UI.entList || []);
    /* playbooks */
    case 'pbOpen': UI.pb = id; renderMain(); { const s2 = $('main').querySelector('.scroll'); if(s2) s2.scrollTop = 0; } return;
    case 'pbBack': UI.pb = null; return renderMain();
    case 'pbf': UI.pbf = v; return renderMain();
    case 'pbCat': UI.pbf = v; return renderMain();
    case 'pbLevel': UI.pbl = v; return renderMain();
    case 'pbView': UI.pbView = v; DB.prefs.pbView = v; save(); return renderMain();
    case 'pbRun': return theCase() ? runPlaybook(id, DB.active) : needCase();
    case 'pbRunSel': return $('pbCase') && theCase($('pbCase').value) ? runPlaybook(id, $('pbCase').value) : needCase();
    case 'pbNew': return pbDlg();
    case 'pbEdit': return pbDlg(id);
    case 'pbIcon': window.__pbIcon = v; document.querySelectorAll('#pbI button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.v === v))); return;
    case 'pbDup': { const p = DB.playbooks.find(x => x.id === id); const c2 = {...JSON.parse(JSON.stringify(p)), id:uid('pb'), name:copyName(p.name, DB.playbooks.map(x => x.name)), custom:true, created:Date.now()}; DB.playbooks.unshift(c2); UI.pb = c2.id; mutate('duplicated playbook'); renderAll(); return toast('Duplicated — edit it to make it yours'); }
    case 'pbDelAsk': { const p = DB.playbooks.find(x => x.id === id); return confirmDlg('Delete “' + p.name + '”?', 'Questions it already added to cases stay. You can undo right after.', 'Delete playbook', () => {
      const i = DB.playbooks.indexOf(p); DB.playbooks.splice(i, 1); if(!p.custom) (DB.deletedPb || (DB.deletedPb = [])).push(p.id); const tx = trashPut('playbook', p.name, {p}); UI.pb = null; mutate('deleted playbook'); renderAll();
      toast('Playbook deleted — it is in the trash', 'Undo', () => { trashUndo(tx); DB.playbooks.splice(i, 0, p); if(DB.deletedPb) DB.deletedPb = DB.deletedPb.filter(x => x !== p.id); mutate('restored playbook'); renderAll(); }); }); }
    case 'pbImport': return pbImport();
    case 'pbExport': return download('osintrix-playbooks.json', JSON.stringify(DB.playbooks.map(({id, custom, created, ...p}) => p), null, 2), 'application/json');
    case 'casePick': { const r0 = t.getBoundingClientRect(), now = theCase(), L = DB.cases.filter(c => c.status !== 'closed' || c.id === DB.active).sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || (b.updated || 0) - (a.updated || 0));
      return showMenu(Math.max(8, r0.right - 260), r0.bottom + 6, [...L.map(c => ({label:caseNm(c, 60), icon:c.id === DB.active ? 'check' : 'folder-open', fn:() => casePickTo(c.id, now)})), {sep:true}, {label:'New case…', icon:'folder-plus', fn:() => csNewCase(id => casePickTo(id, now))}], 'Save to which case?'); }
    case 'pbMenu': { ensurePlaybooks(); const r0 = t.getBoundingClientRect(); return showMenu(Math.max(8, Math.min(r0.left, innerWidth - 300)), r0.bottom + 6, DB.playbooks.slice(0, 12).map(p => ({label:p.name, icon:p.icon || 'list-checks', fn:() => runPlaybook(p.id, DB.active)})).concat([{sep:true}, {label:'Browse all playbooks…', icon:'arrow-right', fn:() => { UI.pb = null; go('#/playbooks'); }}]), 'Run on ' + caseNm(theCase())); }
    case 'offlineSet': { DB.prefs.noOffline = v === 'off'; save(); const sw = navigator.serviceWorker;
      if(sw && v === 'off') sw.getRegistrations().then(R => Promise.all(R.map(r => r.unregister()))).then(() => caches.keys()).then(K => Promise.all(K.filter(k => k.startsWith('osintrix-')).map(k => caches.delete(k)))).then(() => toast('Offline copy removed'));
      else if(sw) sw.register('sw.js').then(() => toast('The app will work offline after this page has loaded once'), () => toast('The browser would not install the offline helper'));
      return renderMain(); }
    case 'pref': DB.prefs[t.dataset.k] = v; applyPrefs(); save(); return renderMain();
    case 'exportMd': return download(slug(theCase().name) + '-report.md', reportMd(), 'text/markdown');
    case 'exportCase': { const c = theCase(id), recs = DB.records.filter(r => r.caseId === c.id); return filesForExport(recs).then(files => { const D = derive(c.id), keys = new Set([...D.ents.keys(), ...DB.entries.filter(e => e.caseId === c.id).map(e => typeof entryKey === 'function' ? entryKey(e) : '').filter(Boolean)]);
        const verdicts = Object.fromEntries(Object.entries(DB.verdicts || {}).filter(([k]) => keys.has(k)));   // the verdicts on this case's indicators go with it
        const o = {format:'osintrix-case', v:3, case:c, entries:DB.entries.filter(e => e.caseId === c.id), links:DB.links.filter(l => l.caseId === c.id), records:recs, notes:(DB.notes || []).filter(n => n.caseId === c.id), verdicts, files};
      if(SEC.key || v === 'enc') return downloadEncrypted(slug(c.name) + '.json', o); download(slug(c.name) + '.json', JSON.stringify(o, null, 2), 'application/json'); }); }
    case 'exportAll': return backupDlg();
    case 'resetDemo': { snapshot('Before resetting to the demo'); const prev = DB; DB = seedDB(); DB.prefs = prev.prefs; DB.recent = prev.recent; DB.work = prev.work; mutate('reset demo'); hashRecords(); UI.sel = null; renderAll(); return toast('Demo data reset', 'Undo', () => { DB = prev; mutate('undo reset'); renderAll(); }); }
  }
});
document.addEventListener('keydown', ev => { if((ev.key === 'Enter' || ev.key === ' ') && ev.target.matches('[role=button][data-act]:not(button), tr[data-act]')){ ev.preventDefault(); ev.target.click(); } });
/* tab strips: ← → Home End move between tabs and open the one reached; focus follows it through the re-render */
document.addEventListener('keydown', ev => { if(!/^(ArrowLeft|ArrowRight|Home|End)$/.test(ev.key) || ev.altKey || ev.ctrlKey || ev.metaKey) return;
  const t = ev.target.closest && ev.target.closest('[role=tab]'), L = t && t.closest('[role=tablist]'); if(!L) return;
  const tabs = [...L.querySelectorAll('[role=tab]')].filter(x => !x.disabled && x.offsetParent), i = tabs.indexOf(t); if(i < 0) return;
  const n = ev.key === 'Home' ? 0 : ev.key === 'End' ? tabs.length - 1 : (i + (ev.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length, to = tabs[n];
  ev.preventDefault(); const key = to.id ? '#' + CSS.escape(to.id) : to.dataset.act ? `[role=tab][data-act="${to.dataset.act}"]${to.dataset.v != null ? `[data-v="${CSS.escape(to.dataset.v)}"]` : ''}` : null;
  to.click(); requestAnimationFrame(() => { const f = key && document.querySelector(key); (f || to).focus && (f || to).focus(); }); });

document.addEventListener('submit', ev => {
  const f = ev.target.closest('form[data-form]'); if(!f) return; ev.preventDefault();
  const k = f.dataset.form;
  if(/^nb[A-Z]/.test(k)) return nbSubmit(f);
  if(k === 'ctSave' && typeof ctSave === 'function') return ctSave(f);
  if(/^st[A-Z]/.test(k) && typeof stSubmit === 'function') return stSubmit(f);
  if(k === 'evTag') return evTagSubmit();
  if(k === 'csNew'){ const name = $('csName').value.trim().replace(/\s+/g, ' '); if(!name) return fieldErr('csName', 'Give the case a name.'); if(!checkLen('csName', name, LIMITS.name, 'Name')) return;
    if(clash(DB.cases, name, 'name')) return fieldErr('csName', `A case called “${name}” already exists.`);
    const c = {id:uid('c'), name, code:nextCaseCode(), status:'active', owner:'You', created:Date.now(), updated:Date.now(), scope:'', color:CASE_COLORS[DB.cases.length % CASE_COLORS.length], icon:CASE_ICONS[0]};
    DB.cases.push(c); mutate('created case ' + caseNm(c)); const run = window.__csRun; window.__csRun = null; closeDlg(); if(run) run(c.id); else renderNav(); return; }
  if(k === 'parser') return parserSubmit(f);
  if(k === 'pass') return PASS_CB && PASS_CB();
  if(k === 'achHyp' || k === 'achEv') return achSubmit(k, f);
  if(k === 'alias'){ const key = $('alK').value.trim().toLowerCase(); if(!key) return fieldErr('alK', 'Field name is required.'); if(!/^[\w.@-]{1,64}$/.test(key)) return fieldErr('alK', 'Use letters, digits, dots, dashes or underscores — no spaces (max 64).'); DB.parserAliases = DB.parserAliases || {}; DB.parserAliases[key] = $('alC').value; P_CACHE.clear(); closeDlg(); mutate('mapped field ' + key); return renderMain(); }
  if(k === 'toolRun'){ const t = DB.tools.find(x => x.id === f.dataset.id), inp = f.querySelector('#trV,#tdV'), v0 = inp.value.trim(); if(!v0) return fieldErr(inp, 'Enter what to look up.'); const u = toolUrl(t, v0); if(!u) return fieldErr(inp, 'That does not make a valid address for this tool.'); t.uses = (t.uses || 0) + 1; t.last = Date.now(); save(); if(inp.id === 'trV') closeDlg(); return window.open(u, '_blank', 'noopener,noreferrer'); }
  if(k === 'entry'){
    const d = entryDraft, t = TYPES[d.type], fields = {};
    f.querySelectorAll('[data-f]').forEach(i => { const v = i.value.trim().replace(/\s+/g, ' '); if(v) fields[i.dataset.f] = v; });
    if(!fields[t.fields[0][0]] && !((d.type === 'vessel' || d.type === 'aircraft' || d.type === 'sshkey') && fields[t.fields[1][0]])) return fieldErr('ef-' + t.fields[0][0], d.type === 'vessel' ? 'Give the IMO number or the MMSI.' : d.type === 'aircraft' ? 'Give the registration or the ICAO address.' : d.type === 'sshkey' ? 'Give the fingerprint or paste the public key.' : t.fields[0][1] + ' is required.');
    if(d.type === 'sshkey' && typeof idSshFp === 'function' && !idSshFp({fields})) return fieldErr(fields.key ? 'ef-key' : 'ef-fingerprint', fields.key ? 'That is not a valid SSH public key (it starts with ssh-ed25519, ssh-rsa or ecdsa-… then AAAA…).' : 'Use the SHA256:… form, the MD5 one (16 pairs like 2b:a4:…), or the 64-character hex one.');
    if(d.type === 'daccount' && typeof idAccount === 'function' && !idAccount(fields.id)) return fieldErr('ef-id', 'Use @user@server for the fediverse, @user:server for Matrix, npub… for Nostr, or did:plc:… / did:web:… for Bluesky.');
    for(const [n, l] of t.fields){ const v = fields[n]; if(!v) continue; if(v.length > 500) return fieldErr('ef-' + n, l + ' is too long (max 500 characters).');
      const chk = FIELD_CHECK[n] && CHECK[FIELD_CHECK[n]]; const msg = chk && chk(v); if(msg) return fieldErr('ef-' + n, msg); }
    if(fields.email) fields.email = fields.email.toLowerCase(); if(fields.domain) fields.domain = fields.domain.toLowerCase().replace(/^https?:\/\//, '').replace(/[/.]+$/, '');
    if(!checkLen('ef-notes', $('ef-notes').value.trim(), LIMITS.body, 'Notes')) return;
    { const pv = normName(fields[t.fields[0][0]]), twin = DB.entries.find(x => x.caseId === DB.active && x.type === d.type && x.id !== d.id && normName(x.fields[t.fields[0][0]]) === pv);
      if(twin && !softDup(f, twin.id, 'ef-' + t.fields[0][0], `This ${t.label.toLowerCase()} is already in this case's vault.`)) return; }
    const tags = $('ef-tags').value.split(',').map(s => s.trim()).filter(Boolean), priority = $('ef-prio').value, notes = $('ef-notes').value.trim();
    const upFile = UI.entFile; UI.entFile = null;
    if(d.id){ const e = entryById(d.id); Object.assign(e, {fields, tags, priority, notes}); mutate('edited ' + primary(e)); closeDlg(); renderAll(); if(upFile) return mediaForEntry(e, [upFile]); return toast('Saved'); }
    const e = {id:uid('v'), caseId:DB.active, type:d.type, fields, priority, starred:false, tags, notes, src:d.src || '', created:Date.now(), pos:UI.graph.newPos || null};
    if(!e.pos && cy){ const ext = cy.extent(); e.pos = {x:(ext.x1 + ext.x2) / 2, y:(ext.y1 + ext.y2) / 2}; }
    UI.graph.newPos = null;
    if(!e.pos && DB.entries.some(x => x.caseId === DB.active && x.pos)){ const ps = DB.entries.filter(x => x.caseId === DB.active && x.pos).map(x => x.pos); e.pos = {x:Math.max(...ps.map(p => p.x)) + 90, y:ps.reduce((s, p) => s + p.y, 0) / ps.length}; }
    const lf = UI.graph.linkFrom; DB.entries.push(e); mutate('added ' + primary(e)); closeDlg(); UI.sel = {kind:'entry', id:e.id}; UI.inspOpen = true; renderAll();
    if(lf && entryById(lf)){ setTimeout(() => linkDlg({a:lf, b:e.id}), 60); }
    if(upFile) return mediaForEntry(e, [upFile]);
    return toast(t.label + ' added to the vault' + (UI.route.tab === 'graph' ? ' and the graph' : ''));
  }
  if(k === 'auto') return autoSave(f);
  if(k === 'case'){
    const st = window.__caseDraft, name = $('cName').value.trim().replace(/\s+/g, ' '); if(!name) return fieldErr('cName', 'Give the case a name.'); if(!checkLen('cName', name, LIMITS.name, 'Name') || !checkLen('cScope', $('cScope').value.trim(), LIMITS.desc, 'Scope')) return;
    if(clash(DB.cases, name, 'name', f.dataset.edit ? DB.active : null)) return fieldErr('cName', `A case called “${name}” already exists. Use a different name so you can tell them apart.`);
    if(f.dataset.edit){ const c = theCase(); delete c.placeholder; Object.assign(c, {name, scope:$('cScope').value.trim(), status:$('cStatus').value, color:st.color, icon:st.icon, updated:Date.now()}); mutate('edited case'); closeDlg(); return renderAll(); }
    /* the empty "My first case" made when the sample was removed gives way to the first real case, and hands over its number */
    const ph = DB.cases.find(x => x.placeholder && x.name === 'My first case' && !x.scope && !DB.entries.some(e => e.caseId === x.id) && !DB.records.some(r => r.caseId === x.id) && !(DB.notes || []).some(n => n.caseId === x.id));
    if(ph) DB.cases = DB.cases.filter(x => x !== ph);
    const c = {id:uid('c'), name, code:ph ? ph.code : nextCaseCode(), status:'active', owner:'You', created:Date.now(), updated:Date.now(), scope:$('cScope').value.trim(), color:st.color, icon:st.icon};
    DB.cases.push(c); DB.active = c.id;
    const T = f.dataset.tpl && typeof ctGet === 'function' ? ctGet(f.dataset.tpl) : null, nq = T ? ctApply(c, T, f) : 0;
    mutate('created case ' + caseNm(c) + (T && T.id !== 'blank' ? ' from the template ' + T.name : '')); closeDlg();
    if(nq) toast(nq + ' question' + (nq > 1 ? 's' : '') + ' to start with, from the ' + T.name + ' template');
    if(draft.reopen && Date.now() - draft.reopen < 180000){ draft.reopen = false; draft.caseId = c.id; go(caseHash(c.id)); return setTimeout(() => openCapture(), 60); }
    return go(caseHash(c.id, T && T.tab && CASE_TABS.some(x => x[0] === T.tab) ? T.tab : undefined));
  }
  if(k === 'tool'){
    const url = $('tUrl').value.trim(), nm = $('tName').value.trim().replace(/\s+/g, ' ');
    if(!nm) return fieldErr('tName', 'Name is required.'); if(!checkLen('tName', nm, 80, 'Name')) return;
    if(clash(DB.tools, nm, 'name', f.dataset.id || null)) return fieldErr('tName', `A tool called “${nm}” is already in the toolbox.`);
    if(!E.safeUrl(url) || !/^https?:\/\/[^/\s]+\.[^/\s]+/i.test(url)) return fieldErr('tUrl', 'Enter a full address like https://example.com.');
    { const same = DB.tools.find(x => x.id !== f.dataset.id && String(x.url).replace(/\/+$/, '').toLowerCase() === url.replace(/\/+$/, '').toLowerCase()); if(same && !softDup(f, same.id, 'tUrl', `“${same.name}” already uses this address.`)) return; }
    const vals = {name:nm, url, cat:$('tCat').value, sub:$('tSub').value, desc:$('tDesc').value.trim(), tags:$('tTags').value.split(',').map(s => s.trim()).filter(Boolean), tpl:$('tTpl').value.trim(), kinds:[...document.querySelectorAll('input[name=tKind]:checked')].map(x => x.value), kindOther:cap(($('tKindOther') ? $('tKindOther').value : '').trim().replace(/\s+/g, ' '), 40)};
    { const ko = toolKindOf(vals.kindOther); if(ko && !vals.kinds.includes(ko)) vals.kinds.push(ko); }
    if(vals.tpl && (!/\{(value|raw)\}/.test(vals.tpl) || !E.safeUrl(vals.tpl.replace(/\{(value|raw)\}/g, 'x')))) return fieldErr('tTpl', 'The lookup address needs http(s):// and a {value} placeholder.');
    if(vals.tpl && !vals.kinds.length) vals.kinds = ['any'];
    if(f.dataset.id){ Object.assign(DB.tools.find(x => x.id === f.dataset.id), vals, {edited:true}); mutate('edited tool ' + vals.name); }
    else { DB.tools.push({id:uid('t'), ...vals, pinned:false, starred:false, added:Date.now(), uses:0}); mutate('added tool ' + vals.name); }
    closeDlg(); renderAll(); return toast(f.dataset.id ? 'Tool saved' : vals.name + ' added to the toolbox');
  }
  if(k === 'link'){
    const a = $('lA').value, b = $('lB').value, label = $('lL').value.trim().replace(/\s+/g, ' '); if(!label) return fieldErr('lL', 'Describe the relationship, e.g. “uses email”.'); if(!checkLen('lL', label, 80, 'Relationship')) return; if(a === b) return fieldErr('lB', 'Pick a different entry — a relationship joins two entries.');
    if(DB.links.some(l => l.id !== f.dataset.id && l.caseId === DB.active && normName(l.label) === normName(label) && ((l.a === a && l.b === b) || (l.a === b && l.b === a)))) return fieldErr('lL', 'These two entries already have this relationship.');
    if(f.dataset.id) Object.assign(DB.links.find(l => l.id === f.dataset.id), {a, b, label, conf:+$('lC').value, src:$('lS').value});
    else DB.links.push({id:uid('l'), caseId:DB.active, a, b, label, conf:+$('lC').value, src:$('lS').value});
    mutate('relationship ' + label); closeDlg(); renderAll(); return toast('Relationship saved');
  }
  if(k === 'vbTag') return vbTagSubmit();
  if(k === 'sncSave') return sncSaveSubmit();
  if(k === 'chLabel') return chLabelSave(false);
  if(k === 'svSave') return svSaveSubmit();
  if(k === 'query'){ const engs = [...document.querySelectorAll('[data-eng]')].filter(i => i.checked).map(i => i.dataset.eng);
    if(!checkLen('qQ', $('qQ').value.trim(), 2000, 'Query') || !checkLen('qN', $('qN').value.trim(), 120, 'Name') || !checkLen('qD', $('qD').value.trim(), 400, 'Description')) return;
    const vals = {name:$('qN').value.trim().replace(/\s+/g, ' '), query:$('qQ').value.trim(), desc:$('qD').value.trim(), cat:$('qC').value, tags:$('qT').value.split(',').map(s => s.trim()).filter(Boolean), engines:engs.length ? engs : ['google']};
    if(!vals.name) return fieldErr('qN', 'Name is required.'); if(!vals.query) return fieldErr('qQ', 'Write the query itself.');
    if(clash(DB.queries, vals.name, 'name', f.dataset.id || null)) return fieldErr('qN', `A query called “${vals.name}” already exists in the library.`);
    if(f.dataset.id) Object.assign(DB.queries.find(z => z.id === f.dataset.id), vals); else DB.queries.unshift({id:uid('q'), ...vals, starred:false, uses:0, custom:true});
    mutate('saved query ' + vals.name); closeDlg(); renderAll(); return toast('Query saved'); }
  if(k === 'rule'){ const r = DB.rules.find(z => z.id === f.dataset.id); if(!r) return;
    const rt = $('rTitle').value.trim().replace(/\s+/g, ' '); if(!rt) return fieldErr('rTitle', 'Give the rule a title.'); if(!checkLen('rTitle', rt, LIMITS.title, 'Title')) return;
    if(clash(DB.rules, rt, 'title', r.id)){ const w = $('rTitleWarn'); if(w){ w.hidden = false; w.textContent = `A rule called “${rt}” already exists — rename this one before saving.`; $('rTitle').classList.add('invalid'); $('rTitle').focus(); $('rTitle').scrollIntoView({block:'nearest'}); return; } return fieldErr('rTitle', `A rule called “${rt}” already exists.`); }
    const tech = $('rTech').value.trim().toUpperCase(); if(tech && !/^(T\d{4}(\.\d{3})?)(\s*,\s*T\d{4}(\.\d{3})?)*$/.test(tech)) return fieldErr('rTech', 'Use MITRE ATT&CK IDs like T1059 or T1059.001 (comma-separated).');
    if(!$('rCode').value.trim()) return fieldErr('rCode', 'The rule body is empty.');
    if(typeof rvKeep === 'function') rvKeep(r, {title:rt, code:$('rCode').value, severity:$('rSev').value, technique:$('rTech').value.trim().toUpperCase(), desc:$('rDesc').value.trim()});
    Object.assign(r, {title:rt, severity:$('rSev').value, technique:$('rTech').value.trim().toUpperCase(), caseId:$('rCase').value || null, desc:$('rDesc').value.trim(), code:$('rCode').value,
      platform:$('rPlat').value.trim(), author:$('rAuthor').value.trim(), tags:$('rTags').value.split(',').map(x => x.trim()).filter(Boolean).slice(0, 20), modified:Date.now()});
    mutate('saved rule ' + r.title); renderAll(); if(typeof dlAfterSave === 'function' && dlAfterSave(r)) return; const iss = validateRule(r.type, r.code, r.title); return toast(iss.length ? 'Saved — with ' + iss.length + ' structure warning' + (iss.length > 1 ? 's' : '') : 'Rule saved'); }
  if(k === 'pb') return pbSubmit(f);
  if(k === 'chal') return ctfSubmit(f);
  if(k === 'wu') return wuSubmit(f);
  if(k === 'ctfEv'){ const vals = {name:$('evN').value.trim().replace(/\s+/g, ' '), flagRe:$('evR').value.trim(), url:$('evU').value.trim()}; if(!vals.name) return fieldErr('evN', 'Name is required.');
    if(!checkLen('evN', vals.name, 100, 'Name') || !checkLen('evR', vals.flagRe, 200, 'Flag format')) return; if(clash(DB.ctf.events, vals.name, 'name', f.dataset.id || null)) return fieldErr('evN', `An event called “${vals.name}” already exists.`);
    if(vals.flagRe && !checkRegex('evR', vals.flagRe)) return; if(vals.url && !E.safeUrl(vals.url)) return fieldErr('evU', 'Enter a full address starting with http:// or https://.');
    if(f.dataset.id) Object.assign(DB.ctf.events.find(e => e.id === f.dataset.id), vals); else { const ev = {id:uid('ev'), ...vals, created:Date.now()}; DB.ctf.events.push(ev); UI.ctfEv = ev.id; }
    mutate('saved event'); closeDlg(); return renderAll(); }
  if(k === 'hunt') return huntSubmit();
  if(k === 'geoClue' || k === 'geoCand') return geoSubmit(k);
  if(k === 'ifPaste') return infraSubmit();
  if(k === 'wlPaste') return walletSubmit();
  if(k === 'ftPaste') return footSubmit();
  if(k === 'hrPaste') return hrSubmit();
  if(k === 'chPick') return chPickSubmit();
  if(k === 'fwOwner') return fwOwnerSubmit();
  if(k === 'tleRange') return tleRangeSubmit(f);
  if(k === 'rxName') return rxNameSubmit();
  if(k === 'rxTestAdd') return rxTestAdd('match');
  if(k === 'rxlSave') return rxlSaveSubmit();
  if(k === 'nQuick'){ const ta = f.querySelector('textarea'), ti = f.querySelector('[data-nq=title]'), text = ta.value.trim(), title = ntClean(ti ? ti.value : ''), cid = f.dataset.case || null;
    if(!text && !title) return; if(text.length > 4000) return fieldErr(ta, `Notes can be up to 4,000 characters — this one is ${text.length.toLocaleString()}.`);
    if(title.length > NT_MAX) return fieldErr(ti, `Titles can be up to ${NT_MAX} characters — this one is ${title.length}.`);
    if(title && noteTitleTwin(title, cid) && !softDup(f, 'nt:' + normName(title), ti, `There is already a note called “${title}” ${cid ? 'in this case' : 'in General'}.`)) return;
    const qd = f.querySelector('[data-nq=due]'), qh = f.querySelector('[data-nq=time]'), qr = f.querySelector('[data-nq=remind]'), due = qd && /^\d{4}-\d{2}-\d{2}$/.test(qd.value) ? qd.value : '', dueTime = due && qh && /^\d{2}:\d{2}$/.test(qh.value) ? qh.value : '';
    if(qh && qh.value && !due) return fieldErr(qd, 'Pick a date for the time, or clear the time.');
    const remind = !!(due && qr && qr.checked); if(remind) noteAskNotify();
    DB.notes.unshift({id:uid('n'), caseId:cid, title, color:UI.ncolor || 'yellow', pinned:false, text:text.slice(0, 4000), due, dueTime, remind, reminded:0, created:Date.now(), updated:Date.now()});
    mutate('added note'); renderAll(); const x = document.querySelector('.nquick [data-nq=title]') || document.querySelector('.nquick textarea'); if(x) x.focus(); return; }
  if(k === 'note'){ const n = DB.notes.find(z => z.id === f.dataset.id); if(!n) return closeDlg(); const title = ntClean($('nTitle').value), cid = $('nCase').value || null;
    if(!$('nText').value.trim() && !title) return fieldErr('nText', 'A note cannot be empty — delete it instead if you no longer need it.'); if(!checkLen('nText', $('nText').value, 4000, 'Note')) return;
    if(title.length > NT_MAX) return fieldErr('nTitle', `Titles can be up to ${NT_MAX} characters — this one is ${title.length}.`);
    if(title && noteTitleTwin(title, cid, n.id) && !softDup(f, 'nt:' + normName(title) + ':' + cid, 'nTitle', `There is already a note called “${title}” ${cid ? 'in that case' : 'in General'}.`)) return;
    const due = $('nDue').value, dueTime = due && $('nTime') ? $('nTime').value : '', remind = !!(due && $('nRemind') && $('nRemind').checked);
    if(due !== (n.due || '') || dueTime !== (n.dueTime || '') || remind && !n.remind) n.reminded = 0; if(remind && !n.remind) noteAskNotify();
    Object.assign(n, {text:$('nText').value.slice(0, 4000), title, caseId:cid, due, dueTime, remind, pinned:$('nPin').checked, color:UI.noteColorEdit || n.color, updated:Date.now()});
    UI.noteColorEdit = null; mutate('edited note'); closeDlg(); return renderAll(); }
  if(k === 'src'){ const url = $('srcUrl').value.trim(), sn = $('srcName').value.trim().replace(/\s+/g, ' ') || hostOf(url); if(!E.safeUrl(url)) return fieldErr('srcUrl', 'Enter the feed address, starting with http:// or https://.');
    if(DB.feedSources.some(x => x.url.replace(/\/+$/, '') === url.replace(/\/+$/, ''))) return fieldErr('srcUrl', 'This feed is already in your sources.'); if(clash(DB.feedSources, sn)) return fieldErr('srcName', `A source called “${sn}” already exists.`); if(!checkLen('srcName', sn, 60, 'Name')) return;
    DB.feedSources.push({id:uid('s'), name:sn.slice(0, 80), url, on:true, status:'', last:0}); mutate('added source'); return sourcesDlg('news'); }
  if(k === 'fpGo'){ const d = $('fpD').value.trim(); if(!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d.replace(/^https?:\/\//i, '').replace(/[/:?#].*$/, '').replace(/^www\./i, ''))) return fieldErr('fpD', 'Enter a domain such as company.com'); return fpGo(d); }
  if(k === 'twGen'){ const d = $('twD').value.trim(), S = twSplit(d); if(!S || !S.name) return fieldErr('twD', 'Enter a domain such as example.com'); if(UI.tw && UI.tw.sig) UI.tw.sig.stop = true; UI.tw = {d:S.name + '.' + S.tld, list:twGen(d)}; return renderMain(); }
  if(k === 'idGo'){ UI.idq = cap($('idQ').value.trim(), 200); return renderMain(); }
  if(k === 'repBL'){ const c = theCase(), t = cap($('repBLt').value.trim(), 3000); c.rep = c.rep || {}; if(t) c.rep.bl = t; else delete c.rep.bl; closeDlg(); mutate('edited the report bottom line'); return renderMain(); }
  if(k === 'ctiLook'){ const q = $('lkQ').value.trim(), n = lkParse(q); if(!n) return fieldErr('lkQ', 'Enter an IP address, domain, URL, MD5/SHA-1/SHA-256 hash, CVE ID or ASN.'); return lookGo(n.k, n.v, !!(UI.look && UI.look.k === n.k && UI.look.v === n.v && !LKV.bulk)); }
  if(k === 'ctiStack'){ const raw = $('ctiStackIn').value.trim().replace(/\s+/g, ' ').slice(0, 160); if(!raw) return fieldErr('ctiStackIn', 'Type a vendor, or vendor / product.');
    const [vendor, product] = raw.split(/\s*\/\s*/); const known = ctiVendors().find(v => v.vendor.toLowerCase() === vendor.toLowerCase());
    const item = {vendor:known ? known.vendor : vendor.slice(0, 80), product:(product || '').slice(0, 80)};
    if(DB.intel.stack.some(s => s.vendor.toLowerCase() === item.vendor.toLowerCase() && (s.product || '').toLowerCase() === item.product.toLowerCase())) return fieldErr('ctiStackIn', 'You already watch that.');
    if(DB.intel.stack.length >= 200) return fieldErr('ctiStackIn', 'Up to 200 products.');
    DB.intel.stack.push(item); mutate('watching ' + item.vendor); renderMain(); const n = ctiVendors().find(v => v.vendor === item.vendor); return toast(known ? item.vendor + ' — ' + n.n + ' known exploited vulnerabilit' + (n.n === 1 ? 'y' : 'ies') + ' in the catalog' : 'Watching ' + item.vendor + ' — not in the KEV catalog yet; news mentions still count'); }
  if(k === 'answer'){ const r = recById(f.dataset.id); if(!checkLen('ansIn', $('ansIn').value.trim(), LIMITS.body, 'Answer')) return; r.answer = $('ansIn').value.trim(); mutate('answered a question'); renderAll(); return toast('Answer saved'); }
  if(k === 'cusTrust'){ const l = $('cusTL').value.trim(); if(!l || !UI.cusTrust) return; trustKey(UI.cusTrust, l); UI.cusTrust = null; closeDlg(); return toast('Key trusted: ' + l); }
  if(k === 'addQ'){ const q = $('newQ').value.trim().replace(/\s+/g, ' '); if(!q) return fieldErr('newQ', 'Type the question first.'); if(!checkLen('newQ', q, 300, 'Question')) return;
    if(DB.records.some(r => r.caseId === DB.active && r.type === 'lead' && normName(r.title) === normName(q))) return fieldErr('newQ', 'This question is already on the list.');
    DB.records.push({id:uid('q'), caseId:DB.active, type:'lead', title:q, body:'', tsRaw:'', ts:null, source:'checklist', host:'', tags:[], ents:E.extract(q), answer:'', addedBy:'You', addedAt:Date.now(), hash:''});
    mutate('added question'); renderAll(); $('newQ').focus(); }
});
let tq = null;
document.addEventListener('input', ev => {
  const t = ev.target, keep = id => { const x = $(id); if(x){ x.focus(); x.setSelectionRange(x.value.length, x.value.length); } };
  if(t.id === 'capBody'){ clearTimeout(tq); tq = setTimeout(capPreview, 150); return; }
  if(t.id === 'vq'){ UI.vq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('vq'); }, 160); return; }
  if(t.id === 'tq'){ UI.tq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('tq'); }, 160); return; }
  if(t.id === 'qq'){ UI.qq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('qq'); }, 160); return; }
  if(t.id === 'dq'){ UI.dq = t.value; UI.dlim = 0; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('dq'); }, 160); return; }
  if(t.id === 'ctfq'){ UI.ctfq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('ctfq'); }, 160); return; }
  if(t.id === 'pbq'){ UI.pbq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('pbq'); }, 160); return; }
  if(t.id === 'rxlq'){ UI.rxlq = t.value; clearTimeout(tq); tq = setTimeout(() => { if($('dlg').querySelector('.rxl')) $('dlg').querySelector('.in').innerHTML = rxlHtml(true); else renderMain(); keep('rxlq'); }, 160); return; }
  if(t.id === 'entq'){ UI.entq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('entq'); }, 160); return; }
  if(t.id === 'nqs'){ UI.nq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('nqs'); }, 160); return; }
  if(t.matches && t.matches('.nquick textarea')){ t.style.height = 'auto'; t.style.height = Math.min(220, t.scrollHeight) + 'px'; return; }
  if(t.id === 'hxq'){ const q = t.value.trim().toLowerCase(), root = document.querySelector('.hx2'); if(!root) return; root.classList.toggle('searching', !!q); let n = 0;
    root.querySelectorAll('.hs-i').forEach(d => { const hit = !q || d.textContent.toLowerCase().includes(q); d.hidden = !hit; if(hit && q) n++; if(d.tagName === 'DETAILS') d.open = !!(q && hit); });
    root.querySelectorAll('.hx2-sec').forEach(sec => { const items = sec.querySelectorAll('.hs-i'); sec.hidden = !!q && (!items.length || ![...items].some(i => !i.hidden)); });
    const N = $('hxqN'), E0 = $('hxqE'); N.hidden = !q; N.textContent = n + ' result' + (n === 1 ? '' : 's') + ' for “' + t.value.trim() + '”';
    E0.hidden = !q || !!n; if(q && !n) E0.textContent = 'Nothing matches “' + t.value.trim() + '”. Try fewer words — or search everything with Ctrl K.'; return; }
  if(t.id === 'iq'){ UI.iq = t.value; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('iq'); }, 160); return; }
  if(t.id === 'refQ'){ UI.refQ = t.value; UI.refRow = null; UI.refLim = 0; clearTimeout(tq); tq = setTimeout(() => { renderMain(); keep('refQ'); }, 160); return; }
  if(t.id === 'tlq'){ clearTimeout(tq); tq = setTimeout(() => { UI.q = t.value.trim(); UI.ast = E.parseQuery(UI.q); renderMain(); keep('tlq'); }, 200); return; }
  if(t.id === 'gq'){ clearTimeout(tq); tq = setTimeout(() => { UI.q = t.value.trim(); UI.ast = E.parseQuery(UI.q); if(UI.q && !(UI.route.area === 'case' && UI.route.tab === 'timeline')){ UI.tlMode = 'events'; go(caseHash(DB.active, 'timeline')); } else renderMain(); }, 200); }
});
document.addEventListener('change', ev => { if(ev.target.id === 'qLog'){ const v = ev.target.value; if(v === '+new'){ ev.target.value = qLogTo(); return csNewCase(id => { UI.qLogTo = id; renderNav(); renderMain(); }); } UI.qLogTo = v; return; }
  if(ev.target.id === 'secAuto'){ DB.security = DB.security || {}; DB.security.autolock = +ev.target.value; mutate('auto-lock ' + ev.target.value + ' min'); armAutolock(); return; } if(ev.target.id === 'entCase'){ UI.entCase = ev.target.value; return renderMain(); } if(ev.target.id === 'labSel'){ UI.labTab = ev.target.value; return renderMain(); } if(ev.target.id === 'refSel'){ UI.refCat = ev.target.value; return renderMain(); } if(ev.target.id === 'txSel'){ UI.txOp = ev.target.value; return renderMain(); } if(ev.target.id === 'pbfSel'){ UI.pbf = ev.target.value; return renderMain(); } if(ev.target.id === 'qcatSel'){ UI.qcat = ev.target.value; UI.qsel = null; return renderMain(); } if(ev.target.id === 'ctfEvSel'){ UI.ctfEv = ev.target.value; return renderMain(); } if(ev.target.id === 'tcatSel2'){ UI.tcat = ev.target.value; UI.tsub = null; return renderMain(); } if(ev.target.id === 'dsev'){ UI.dsev = ev.target.value; UI.dlim = 0; return renderMain(); } if(ev.target.id === 'dplat'){ UI.dplat = ev.target.value; UI.dlim = 0; return renderMain(); } if(ev.target.id === 'dlvl'){ UI.dlvl = ev.target.value; UI.dlim = 0; return renderMain(); } if(ev.target.id === 'isrc'){ UI.isrc = ev.target.value; return renderMain(); } if(ev.target.id === 'tSort'){ UI.tsort = ev.target.value; return renderMain(); } if(ev.target.dataset.pref){ DB.prefs[ev.target.dataset.pref] = ev.target.value; mutate('time zone'); renderAll(); } });
new MutationObserver(() => document.documentElement.classList.toggle('modal', !$('scrim').hidden || !$('welcome').hidden)).observe(document.body, {attributes:true, subtree:true, attributeFilter:['hidden']});
$('scrim').addEventListener('mousedown', ev => { if(ev.target.id === 'scrim') closeDlg(); });

document.addEventListener('keydown', ev => {
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName) || ev.target.isContentEditable, dlg = !$('scrim').hidden;
  if(ev.key === 'Escape'){ if(!$('welcome').hidden) return closeWelcome(); if(dlg) return closeDlg(); if($('side').classList.contains('open')) return $('side').classList.remove('open'); if(typing) return ev.target.blur();
    if(UI.route.area === 'queries' && UI.qopen && qLay() !== 'ide') return clickAct('qClose');
    if(UI.route.area === 'ctf' && UI.ctfSel) return clickAct('ctfClose');
    if(UI.route.area === 'detections' && UI.ropen && rLay() !== 'ide') return clickAct('rClose');
    if(UI.sel && UI.sel.kind === 'feed' && UI.inspOpen) return clickAct('closeInsp');   /* an open story (the page behind it blurred) closes, panel and all */
    if(UI.graph.mode){ UI.graph.mode = null; UI.graph.first = null; return renderMain(); } if(UI.sel){ UI.sel = null; if(isNarrow()) UI.inspOpen = false; return renderAll(); } return; }
  if((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k'){ ev.preventDefault(); return S.open ? srchClose() : srchOpen(); }
  if(S.open) return;
  if((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter' && ev.target.matches('.nquick textarea')){ ev.preventDefault(); return ev.target.form.requestSubmit(); }
  if((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter' && $('capBody')){ ev.preventDefault(); return capSave(false); }
  if(dlg){ if(ev.key === 'Tab'){ const f = [...$('dlg').querySelectorAll('button,input,select,textarea,a[href]')].filter(x => !x.disabled); if(f.length){ const i = f.indexOf(document.activeElement);
      if(ev.shiftKey && i <= 0){ ev.preventDefault(); f[f.length - 1].focus(); } else if(!ev.shiftKey && i === f.length - 1){ ev.preventDefault(); f[0].focus(); } } } return; }
  if(typing || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if(ev.key === 'n' || ev.key === 'N'){ ev.preventDefault(); return openCapture(); }
  if(ev.key === 'e'){ ev.preventDefault(); return entryDlg(); }
  if(ev.key === '/' && UI.route.area === 'regex' && UI.rx && UI.rx.lines.length) return;   /* the Regex builder uses / for its pattern */
  if(ev.key === '/'){ ev.preventDefault(); const lq = $('tq') || $('hxq') || $('refQ'); if(lq){ lq.focus(); lq.select(); return; } return srchOpen(); }
  if((ev.key === 'Delete' || ev.key === 'Backspace') && UI.route.tab === 'graph' && UI.sel){ ev.preventDefault(); document.querySelector('[data-act=gDelete]').click(); }
  if(/^[1-8]$/.test(ev.key) && UI.route.area === 'case') return go(caseHash(DB.active, caseTabs()[+ev.key - 1][0]));
  if((ev.key === 'j' || ev.key === 'k') && UI.route.area === 'case' && UI.route.tab === 'timeline'){ const ids = vlKeys('tlV').filter(k => !/^[dg]:/.test(k)); if(!ids.length) return;
    const i = UI.sel && UI.sel.kind === 'rec' ? ids.indexOf(UI.sel.id) : -1, id = ids[i < 0 ? 0 : Math.max(0, Math.min(ids.length - 1, i + (ev.key === 'j' ? 1 : -1)))]; ev.preventDefault();
    select('rec', id); vlScrollTo('tlV', id); const b = document.querySelector('#tlV [data-act=selRec][data-id="' + CSS.escape(id) + '"]'); if(b) b.focus({preventScroll:true}); }
});
function refocus(id){ const x = $(id); if(x){ x.focus(); x.setSelectionRange(x.value.length, x.value.length); } }
/* Reference: arrow keys move through the results, even while typing in the search box. */
document.addEventListener('keydown', ev => {
  if((ev.key !== 'ArrowDown' && ev.key !== 'ArrowUp') || UI.route.area !== 'reference' || !$('scrim').hidden) return;
  if(ev.target.tagName === 'INPUT' && ev.target.id !== 'refQ' || ev.target.tagName === 'TEXTAREA') return;
  const rows = [...document.querySelectorAll('.rf2-r')]; if(!rows.length) return; ev.preventDefault();
  const i = rows.findIndex(r => r.classList.contains('on')), n = rows[Math.max(0, Math.min(rows.length - 1, i + (ev.key === 'ArrowDown' ? 1 : -1)))];
  const b = refSelect(n.dataset.v, false); if(b) b.scrollIntoView({block:'nearest'});
});
window.addEventListener('hashchange', onRoute);
/* the browser keeps what is typed into forms for its own autofill — a subject's email, a phone number, a source's name —
   and offers it later on other sites, outside the workspace and its encryption. Every form the app draws turns that off. */
const noAutofill = n => { if(n.nodeType !== 1) return; if(n.tagName === 'FORM' && !n.hasAttribute('autocomplete')) n.setAttribute('autocomplete', 'off'); if(n.firstElementChild) n.querySelectorAll('form:not([autocomplete])').forEach(f => f.setAttribute('autocomplete', 'off')); };
new MutationObserver(ms => { for(const m of ms) for(const n of m.addedNodes) noAutofill(n); }).observe(document.documentElement, {childList:true, subtree:true});
let rz = null; window.addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => { if(cy) cy.resize(); if(DB) renderInsp(); }, 120); });

const WL_IMG = {'dashboard-dark':'assets/welcome/dashboard-dark.webp', 'dashboard-light':'assets/welcome/dashboard-light.webp', 'graph-dark':'assets/welcome/graph-dark.webp', 'graph-light':'assets/welcome/graph-light.webp', 'phone-dark':'assets/welcome/phone-dark.webp', 'phone-light':'assets/welcome/phone-light.webp', 'timeline-dark':'assets/welcome/timeline-dark.webp', 'timeline-light':'assets/welcome/timeline-light.webp'};
/* Welcome page: follows the app's light or dark theme; product shots match it. */
function showWelcome(){
  const w = $('welcome'); w.hidden = false; w.removeAttribute('data-v'); w.classList.remove('lockscr'); w.classList.add('wl3host');
  const pic = (n, alt) => `<img class="d" src="${WL_IMG[n + '-dark']}" alt="${alt}" decoding="async"><img class="l" src="${WL_IMG[n + '-light']}" alt="${alt}" decoding="async">`;
  const feats = [
    ['git-branch','Case board','Link people, accounts, domains and wallets, then find the path between any two.'],
    ['clock','Evidence timeline','Paste logs, posts or headers. Indicators and times are pulled out and marked.'],
    ['file-search','Forensics kit','Read PCAPs, SQLite databases, EXIF and file internals without uploading them.'],
    ['file-code','Detections','Sigma and YARA rules, tested against your own evidence.'],
    ['rss','Threat intel','Feeds and a watchlist that flag new sightings of your entities.'],
    ['cloud','Cloud & CTF','Field guides, a misconfiguration scanner, write-ups and cheatsheets.'],
    ['list-checks','Playbooks','Step-by-step checklists that become open questions on a case.'],
    ['shield-check','Custody & audit','Encryption, a sealed audit log and signed custody reports.']];
  const steps = [['Explore the demo','Op Lantern is a finished case: board, timeline, analysis and report.'],
    ['Open a case','Give it a name and a code. Everything you add stays inside it.'],
    ['Capture evidence','Press N and paste anything. OSINTrix sorts out the rest.']];
  w.innerHTML = `<div class="wl3">
    <header class="wl3-top"><div class="wl3-brand">${logoMark(28)}<span class="wl3-word">OSINT<b>rix</b></span><span class="wl3-ver">${esc(BRAND.version)}</span></div>
      <button class="btn ghost" data-act="welcomeClose">Skip to the dashboard${ico('arrow-right','sm')}</button></header>
    <section class="wl3-hero">
      <div class="wl3-copy">
        <span class="wl3-eye">${ico('lock','sm')}OSINT and DFIR workspace · runs in your browser</span>
        <h1 id="wTitle">Follow every thread.</h1>
        <p class="wl3-sub">Collect evidence, map the people and infrastructure behind it, and hand over a report you can defend. No server, no account, nothing leaves this browser unless you export it.</p>
        <div class="wl3-acts"><button class="btn primary lg" data-act="welcomeDemo">Explore the demo case${ico('arrow-right','sm')}</button><button class="btn lg" data-act="welcomeSetup">${ico('sparkles','sm')}Set up in 2 minutes</button><button class="btn lg ghost" data-act="welcomeClose">Open the dashboard</button><button class="btn lg ghost" data-act="welcomeEmpty" title="Remove the sample cases, notes and news, and start your own">Start with an empty workspace</button></div>
        <ul class="wl3-trust"><li>${ico('wifi-off','sm')}Works offline</li><li>${ico('eye-off','sm')}No account, no tracking</li><li>${ico('key-round','sm')}Optional encryption</li></ul>
      </div>
      <figure class="wl3-shot" aria-hidden="true"><div class="wl3-back">${pic('timeline', '')}</div><div class="wl3-front">${pic('graph', '')}</div></figure>
    </section>
    <section class="wl3-sec"><h2>Everything an investigation needs</h2>
      <div class="wl3-grid">${feats.map(([i, t, d]) => `<div class="wl3-f"><span class="wl3-ic">${ico(i)}</span><h3>${t}</h3><p>${d}</p></div>`).join('')}</div></section>
    <section class="wl3-sec"><h2>Start in three steps</h2>
      <ol class="wl3-steps">${steps.map(([t, d], i) => `<li><span>${i + 1}</span><div><h3>${t}</h3><p>${d}</p></div></li>`).join('')}</ol></section>
    <footer class="wl3-foot"><span>${ico('shield-check','sm')}Your data stays in this browser. Back it up from Settings whenever you like.</span><button class="btn primary" data-act="welcomeDemo">Explore the demo case${ico('arrow-right','sm')}</button></footer>
  </div>`;
  w.scrollTop = 0; const b = w.querySelector('[data-act=welcomeDemo]'); if(b) b.focus({preventScroll:true, focusVisible:false});
}
function closeWelcome(){ const w = $('welcome'); w.hidden = true; w.classList.remove('wl3host'); try{ localStorage.setItem('osintrix:welcomed', '1'); }catch(e){} }
(async function boot(){
  $('splash').innerHTML = logoMark(64); $('brand').innerHTML = logoMark(32) + `<div class="txt">${wordmark()}<small>${esc(BRAND.tagline)}</small></div>`; $('fav').href = FAVICON;
  try{ const th = localStorage.getItem('osintrix:theme'); if(th) document.documentElement.dataset.theme = th; document.documentElement.dataset.layout = 'pinboard'; document.documentElement.classList.add('ds'); document.documentElement.classList.toggle('nav-rail', localStorage.getItem('osintrix:navRail') !== '0'); }catch(e){}
  await claimWriter(false);
  const loaded = await loadAll();
  if(loaded && loaded.__locked){ $('splash').classList.add('out'); setTimeout(() => $('splash').remove(), 320); return lockScreen(loaded.env, d => { DB = normStored(d); SEC.locked = false; bootRest(true); }); }
  if(loaded && loaded.__bad){ $('splash').classList.add('out'); return recoveryScreen(loaded.copies); }
  DB = loaded ? normStored(loaded) : seedDB(); bootRest(false);
})();
async function bootRest(unlocked){
  UI.inspOpen = false; UI.graph.legendMin = window.innerWidth < 1100;
  if(window.innerWidth <= 760) $('gq').placeholder = 'Search everything';
  $('gq').addEventListener('focus', () => { $('gq').blur(); srchOpen(); }); $('gq').addEventListener('mousedown', ev => { ev.preventDefault(); srchOpen(); });
  if(typeof lazyWatch === 'function') lazyWatch();
  if(typeof vdStamp === 'function') vdStamp();
  if(typeof epScanRecords === 'function') epScanRecords();
  if(typeof metaScanFiles === 'function') metaScanFiles();             // files stored before the metadata reader: read once             // obfuscated command lines give up what they name
  if(typeof cxScanRecords === 'function') cxScanRecords();             // certificates already in cases give their thumbprints and names                       // verdict dates: what is here now is the baseline
  ensureTools(); ensureToolTpl(); ensurePlaybooks(); ensureIntel(); if(typeof ctiLoad === 'function') ctiLoad(); if(typeof watchMonitor === 'function'){ lkLoad(); watchMonitor(); } ensureQueries(); ensureRules(); ensureNotes(); ensureSample(); if(typeof sampleOsintAdd === 'function') sampleOsintAdd().then(() => typeof sampleExtrasAdd === 'function' && sampleExtrasAdd()); if(DB.sampleFresh){ delete DB.sampleFresh; save(); setTimeout(() => toast('The sample cases were updated: Op Lantern now follows the crew behind the intrusion, and Kestrel Dawn is a new journalism case. A restore point was saved first.'), 900); } ensureCTF(); ensureNB(); ensureAchDemo(); applyPrefs(); storageCheck(); await hashRecords(); migrateFieldEnts(); if(migrateHashKeys() + migrateUrlCase()) saveSoon(); ensurePositions(); flush(); onRoute(); nbFlushMedia(); fbInit();
  let seen = false; try{ seen = !!localStorage.getItem('osintrix:welcomed'); }catch(e){}
  if(!unlocked) setTimeout(() => { $('splash').classList.add('out'); setTimeout(() => $('splash').remove(), 320); if(!seen) showWelcome(); }, 350);
  /* offline helper: caches the app's own files (never your data) so repeat visits open instantly and work without a connection. Not possible when opened as a file. */
  if('serviceWorker' in navigator && /^https?:$/.test(location.protocol) && !DB.prefs.noOffline) setTimeout(() => navigator.serviceWorker.register('sw.js').catch(e => console.warn('offline helper not installed', e)), 1500);
  armAutolock(); if(typeof resealResume === 'function') setTimeout(() => resealResume().catch(() => {}), 700);   // finish a passphrase change that was cut short
  if(DB.security && DB.security.sign && DB.security.sign.priv) signingKey().catch(() => {});   // move an older in-JSON private key into this browser's key store
}

function newRule(type){ ensureRules(); const now = Date.now(); const r = {id:uid('r'), type, title:nextName(type === 'sigma' ? 'New Sigma rule' : 'New YARA rule', DB.rules.map(x => x.title)), desc:'', code:RULE_TPL[type].replace('00000000-0000-4000-8000-000000000000', crypto.randomUUID ? crypto.randomUUID() : uid('sig')), severity:'medium', category:'', technique:'', author:'You', platform:'', tags:[], refs:[], created:now, modified:now, starred:false, caseId:null};
  DB.rules.unshift(r); UI.rule = r.id; UI.ropen = true; UI.rtab = 'rule'; UI.dview = 'rules'; UI.dtype = 'all'; UI.dcat = ''; UI.dq = ''; mutate('new rule'); if(UI.route.area !== 'detections') go('#/detections'); else renderMain(); setTimeout(() => { const x = $('rTitle'); if(x){ x.focus(); x.select(); } }, 50); }
function copyText(s, msg){ if(navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(s).then(() => toast(msg || 'Copied'), () => toast('Clipboard blocked by the browser')); else toast('Clipboard not available'); }

function confirmDlg(title, body, label, fn, neutral){
  UI.confirmFn = () => { if(neutral){ const f = document.querySelector('form.rx'); if(f) f.classList.remove('dirty'); } fn(); };
  openDlg(`<div class="cdlg"><span class="cdlg-ic${neutral ? ' n' : ''}">${ico(neutral ? 'triangle-alert' : 'trash-2')}</span><h2 id="cdT">${esc(title)}</h2><p>${esc(body)}</p>
    <footer><button class="btn" data-act="dclose">Cancel</button><button class="btn ${neutral ? 'primary' : 'dangerbtn'}" data-act="confirmOk" autofocus>${esc(label)}</button></footer></div>`);
  $('dlg').classList.add('narrow'); $('dlg').setAttribute('aria-labelledby', 'cdT');
}
