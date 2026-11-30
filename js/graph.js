/* ==========================================================================
   Graph — Cytoscape.js (MIT), bundled locally so it works offline.
   Nodes are vault entries: drag to move (positions are saved), double-click
   the canvas to add one, Connect to draw a relationship, select to edit.
   ========================================================================== */
let cy = null;
/* Force layout for big graphs. Cytoscape's cose compares every pair of nodes on every step, so 2,000 nodes took
   about 40 s. This one only repels nodes in neighbouring grid cells (spatial hash), which makes a step linear:
   2,000 nodes lay out in well under a second. Starts from rings by degree so the result is stable. */
const BIG_GRAPH = 300;
function fastLayout(ids, edges, opt = {}){
  const n = ids.length, idx = new Map(ids.map((id, i) => [id, i])), E2 = edges.map(([a, b]) => [idx.get(a), idx.get(b)]).filter(([a, b]) => a != null && b != null && a !== b);
  const deg = new Array(n).fill(0); for(const [a, b] of E2){ deg[a]++; deg[b]++; }
  const L = opt.edge || 110, X = new Float64Array(n), Y = new Float64Array(n), DX = new Float64Array(n), DY = new Float64Array(n);
  const order = [...ids.keys()].sort((a, b) => deg[b] - deg[a]);
  order.forEach((i, k) => { const ring = Math.floor(Math.sqrt(k)), a = k * 2.399963; X[i] = Math.cos(a) * ring * L * .9; Y[i] = Math.sin(a) * ring * L * .9; });   // golden-angle spiral, hubs in the middle
  const cell = L * 2.2, iters = opt.iters || (n > 1500 ? 160 : 240);
  for(let it = 0; it < iters; it++){
    const t = L * 2.5 * (1 - it / iters) + 2;
    DX.fill(0); DY.fill(0);
    const grid = new Map();
    for(let i = 0; i < n; i++){ const k = Math.floor(X[i] / cell) + ',' + Math.floor(Y[i] / cell); let c = grid.get(k); if(!c) grid.set(k, c = []); c.push(i); }
    for(let i = 0; i < n; i++){ const gx = Math.floor(X[i] / cell), gy = Math.floor(Y[i] / cell);
      for(let ox = -1; ox <= 1; ox++) for(let oy = -1; oy <= 1; oy++){ const c = grid.get((gx + ox) + ',' + (gy + oy)); if(!c) continue;
        for(const j of c){ if(j <= i) continue; let dx = X[i] - X[j], dy = Y[i] - Y[j], d2 = dx * dx + dy * dy; if(d2 < .01){ dx = Math.random() - .5; dy = Math.random() - .5; d2 = .5; }
          const f = L * L / d2; DX[i] += dx * f; DY[i] += dy * f; DX[j] -= dx * f; DY[j] -= dy * f; } } }
    for(const [a, b] of E2){ const dx = X[a] - X[b], dy = Y[a] - Y[b], d = Math.sqrt(dx * dx + dy * dy) || .1, f = d / L * .6;
      DX[a] -= dx * f; DY[a] -= dy * f; DX[b] += dx * f; DY[b] += dy * f; }
    for(let i = 0; i < n; i++){ DX[i] -= X[i] * .004; DY[i] -= Y[i] * .004;   // light gravity keeps components together
      const d = Math.sqrt(DX[i] * DX[i] + DY[i] * DY[i]) || 1, m = Math.min(d, t); X[i] += DX[i] / d * m; Y[i] += DY[i] / d * m; }
  }
  const out = new Map(); ids.forEach((id, i) => out.set(id, {x:X[i], y:Y[i]})); return out;
}
const cssVar = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const nodeIcon = (icon, color) => 'data:image/svg+xml;utf8,' + encodeURIComponent(
  `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="-6 -6 36 36" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${LUCIDE[icon] || ''}</svg>`);

function caseGraph(c, D){
  if(!D.entries.length) return `<div class="scroll">${empty('waypoints','No entries to draw', D.recs.length ? `This case has ${D.recs.length} records. Build the graph from what they mention — stated relations are linked for you — or add entries by hand.` : 'The graph is built from the case vault. Add an entry, or capture evidence and build the graph from it.', `${D.recs.length ? `<button class="btn primary" data-act="gBuild">${ico('sparkles','sm')}Build from evidence</button>` : ''}<button class="btn${D.recs.length ? '' : ' primary'}" data-act="addEntry">${ico('plus','sm')}Add entry</button>`)}</div>`;
  const nSugg = suggestLinks(c.id).length, nMiss = missingCount(c.id);
  const gm = UI.graph, hide = gm.hide || (gm.hide = new Set()), sel = !!(UI.sel && (UI.sel.kind === 'entry' || UI.sel.kind === 'link')), picks = gPicks(D), np = picks.length;
  const tb = (act, icon, label, extra = '') => `<button class="gbtn" data-act="${act}" title="${label}" aria-label="${label}" ${extra}>${ico(icon,'sm')}<span>${label}</span></button>`;
  return `<div class="gwrap">
    <div class="gtools">
      <div class="gset">${tb('addEntry','plus','Add node')}${tb('gConnect', 'git-branch', gm.mode === 'connect' ? 'Connecting…' : 'Connect', gm.mode === 'connect' ? 'aria-pressed="true"' : '')}<button class="gbtn${gm.selMode ? ' on' : ''}" data-act="gSelMode" aria-pressed="${!!gm.selMode}" title="Select several: drag a box around nodes (or Shift+drag any time); Shift or Ctrl+click adds one">${ico('square-dashed-mouse-pointer','sm')}<span>Select</span></button></div>
      <div class="gset g-m"><button class="gbtn" data-act="gFindM" aria-label="Find a node">${ico('search','sm')}</button><button class="gbtn" data-act="gMore" aria-label="More graph actions">${ico('ellipsis','sm')}<span>More</span>${nSugg ? `<b class="gcount">${nSugg}</b>` : ''}</button></div>
      <div class="gset g-d">${tb('gEdit','pencil','Edit', sel && !np ? '' : 'disabled')}${np ? tb('vbDel','trash-2','Delete ' + np) : tb('gDelete','trash-2','Delete', sel ? '' : 'disabled')}</div>
      <div class="gset g-d">${tb('gPick','list-plus','Add from evidence')}${tb('gBuild','sparkles','Build from evidence')}<button class="gbtn${gm.panel === 'sugg' ? ' on' : ''}" data-act="gPanel" data-v="${gm.panel === 'sugg' ? '' : 'sugg'}" title="Suggested links" aria-pressed="${gm.panel === 'sugg'}">${ico('link-2','sm')}<span>Suggestions</span>${nSugg ? `<b class="gcount">${nSugg}</b>` : ''}</button><button class="gbtn${gm.panel === 'ins' ? ' on' : ''}" data-act="gPanel" data-v="${gm.panel === 'ins' ? '' : 'ins'}" title="Insights" aria-pressed="${gm.panel === 'ins'}">${ico('radar','sm')}<span>Insights</span></button></div>
      <div class="search-in gfind${gm.findOpen ? ' open' : ''}">${ico('search')}<label class="sr" for="gFind">Find in graph</label><input id="gFind" class="inp" placeholder="Find a node…" value="${esc(gm.find || '')}" autocomplete="off"></div>
      <span style="flex:1"></span>
      <div class="gset g-d"><label class="sr" for="gLayout">Arrange</label><select id="gLayout" class="gsel"><option value="">Arrange…</option><option value="cose">Force-directed</option><option value="concentric">By importance</option><option value="breadthfirst">Hierarchy</option><option value="circle">Circle</option><option value="grid">Grid</option></select>
        ${tb('gCo', gm.co ? 'eye' : 'eye', 'Co-occurrence', `aria-pressed="${!!gm.co}"`)}${tb('gExport','download','Export')}</div>
    </div>
    <div class="gcanvas${gm.panel ? ' haspanel' : ''}"><div id="cy" role="application" aria-label="Relationship graph for ${esc(c.name)}"></div><p id="gKeysHelp" class="sr">Arrow keys move between entries, Enter opens one, Shift+F10 its menu, plus and minus zoom, 0 fits the graph. To act on several: Ctrl+A selects all, or select one, then arrow keys and Space add others; Esc clears.</p><p id="gLive" class="sr" aria-live="polite"></p>${typeof gvBar === 'function' ? gvBar(D) : ''}
      <div id="gpanel"></div>${gBulk(D, picks)}
      ${nMiss && !(gm.noteOff && gm.noteOff.has(c.id)) && !gm.mode && !gm.path ? `<div class="gfloat gmiss">${ico('layers','sm')}<span title="The graph shows vault entries. Adding an entity puts it in the vault and on the graph."><b>${nMiss}</b> <em class="g-dt">${nMiss === 1 ? 'entity' : 'entities'} from the evidence ${nMiss === 1 ? 'is' : 'are'} not on the graph yet</em><em class="g-mt">not on the graph</em></span><button class="btn xs primary" data-act="gPick">Choose…</button><button class="btn xs g-d" data-act="gBuild">Add by rule…</button><button class="iconbtn" data-act="gNoteOff" aria-label="Hide">${ico('x','sm')}</button></div>` : ''}
      ${gm.mode === 'path' ? `<div class="gfloat gmode">${ico('route','sm')}<span>Now click the entry to find a path to</span><button class="btn xs" data-act="gPathOff">Cancel</button></div>` : ''}
      ${gm.path ? `<div class="gfloat gmode">${ico('route','sm')}<span>${gm.path.len ? `${gm.path.len} step${gm.path.len > 1 ? 's' : ''} from <b>${esc(gm.path.a)}</b> to <b>${esc(gm.path.b)}</b>` : `No path between <b>${esc(gm.path.a)}</b> and <b>${esc(gm.path.b)}</b>`}</span><button class="btn xs" data-act="gPathOff">Clear</button></div>` : ''}
      ${graphDates(D) ? `<div class="gfloat gtime"><label for="gAsof">${ico('clock','sm')}As of</label><input type="range" id="gAsof" min="0" max="1000" value="${gm.asof == null ? 1000 : gm.asof}"><span id="gAsofL">${esc(asofLabel(D))}</span></div>` : ''}
      ${gm.mode === 'connect' ? `<div class="gfloat gmode">${ico('git-branch','sm')}<span>${gm.first ? 'Now click the node to connect to' : 'Click the node to start from'}</span><button class="btn xs" data-act="gConnect">Cancel</button></div>` : ''}
      <div class="gfloat glegend${UI.graph.legendMin ? ' min' : ''}"><button class="caps lgtoggle" data-act="gLegend" aria-expanded="${!UI.graph.legendMin}">${ico(UI.graph.legendMin ? 'chevron-right' : 'chevron-down','sm')}Legend &amp; filters</button>
        <div class="gfilters" role="group" aria-label="Show categories">${GROUPS.filter(([g]) => D.entries.some(e => TYPES[e.type].group === g)).map(([g, l,, col]) =>
          `<button class="gchip" data-act="gHide" data-v="${g}" aria-pressed="${!hide.has(g)}" title="Show or hide ${l}"><i style="background:var(${col})"></i>${l}<b>${D.entries.filter(e => TYPES[e.type].group === g).length}</b></button>`).join('')}</div>
        <div class="gkey"><span><i></i>Your claim</span>${gm.co ? '<span><i class="d"></i>In the same evidence</span>' : ''}<span><b class="ringm"></b>Malicious</span></div></div>
      <div class="gfloat gzoom"><button class="iconbtn" data-act="gZoom" data-v="1.25" aria-label="Zoom in">${ico('zoom-in')}</button><button class="iconbtn" data-act="gZoom" data-v="0.8" aria-label="Zoom out">${ico('zoom-out')}</button><button class="iconbtn" data-act="gFit" aria-label="Fit to screen">${ico('maximize')}</button></div>
    </div></div>`;
}

function graphElements(D){
  const els = [];
  const hide = UI.graph.hide || new Set(), vis = new Set(), V = typeof gvVisible === 'function' ? gvVisible(D) : null, focused = !!(V && gvS().focus);
  for(const e of D.entries){
    if(hide.has(TYPES[e.type].group) || (V && !V.has(e.id))) continue; vis.add(e.id);
    const t = TYPES[e.type], col = cssVar(t.color), v = entryVerdict(e);
    els.push({group:'nodes', data:{id:e.id, label:primary(e).length > 28 ? primary(e).slice(0, 26) + '…' : primary(e), kind:t.label, col, icon:nodeIcon(t.icon, col),
      ring:v === 'malicious' ? cssVar('--red') : v === 'suspicious' ? cssVar('--amber') : col, w:e.priority === 'critical' ? 62 : e.priority === 'high' ? 54 : 46, star:e.starred ? 1 : 0},
      position:e.pos && !focused ? {...e.pos} : undefined});
  }
  for(const l of D.links) if(vis.has(l.a) && vis.has(l.b)) els.push({group:'edges', data:{id:l.id, source:l.a, target:l.b, label:l.label, w:.8 + l.conf * .7, kind:'asserted', auto:l.auto ? 1 : 0}});
  if(UI.graph.co){
    const pairs = new Map();
    for(const r of D.recs){ const es = [...new Set(r.ents.map(entKey))].map(k => D.byKey.get(k)).filter(e => e && vis.has(e.id));
      for(let i = 0; i < es.length; i++) for(let j = i + 1; j < es.length; j++){ const k = [es[i].id, es[j].id].sort().join('|'); pairs.set(k, (pairs.get(k) || 0) + 1); } }
    for(const [k, n] of pairs){ const [a, b] = k.split('|'); els.push({group:'edges', data:{id:'co-' + k, source:a, target:b, label:'', w:1, kind:'co', n}}); }
  }
  return els;
}

function mountGraph(){
  const el = $('cy'); if(!el || typeof cytoscape === 'undefined') return;
  radialHide(); const gFont = cssVar('--font') || 'Inter, sans-serif';
  const D = derive(), text = cssVar('--text'), text2 = cssVar('--text-2'), bg = cssVar('--bg'), surface = cssVar('--surface'), accent = cssVar('--accent');
  let hasPos = D.entries.every(e => e.pos);
  const V = typeof gvVisible === 'function' ? gvVisible(D) : null, focused = !!(V && gvS().focus), bigAll = D.entries.length > BIG_GRAPH, big = (V ? V.size : D.entries.length) > BIG_GRAPH;
  if(!hasPos && bigAll){ const P = fastLayout(D.entries.map(e => e.id), D.links.map(l => [l.a, l.b])); for(const e of D.entries) if(!e.pos) e.pos = P.get(e.id); hasPos = true; save(); }
  const muted = cssVar('--text-3');
  /* the same graph as last time (a re-render after a verdict, a note, a panel opening): keep the drawn graph and put it back,
     instead of building a big one again — rebuilding 2,000 nodes takes over a second */
  const els = graphElements(D), sig = [DB.active, focused, big, text, accent, bg, JSON.stringify(els)].join('|');
  if(cy && CY_SIG === sig && cy.container() === el && !cyDead()){ graphAfter(el, focused); return; }   /* two re-renders in one frame: the first already put it back */
  if(cy && CY_SIG === sig && cy.container() && !cy.container().isConnected && !cyDead()){ const old = cy.container(); cyKeep(); el.replaceWith(old); cy.resize(); graphAfter(old, focused); return; }
  if(cy){ if(CTX && CTX.graph) hideMenu(); cy.destroy(); cy = null; }   /* a menu on the old graph points at what may no longer be there */
  CY_SIG = sig;
  cy = cytoscape({container:el, elements:els, minZoom:big ? .05 : .2, maxZoom:3, boxSelectionEnabled:true, hideEdgesOnViewport:big, textureOnViewport:big, pixelRatio:big ? 1 : 'auto',
    layout:focused ? gvLayout(D) : hasPos ? {name:'preset'} : {name:'cose', animate:false, nodeRepulsion:() => 14000, idealEdgeLength:() => 95, nodeOverlap:20, padding:40, randomize:false, numIter:1500},
    style:[
      {selector:'node', style:{width:'data(w)', height:'data(w)', 'background-color':surface, 'background-image':'data(icon)', 'background-width':'62%', 'background-height':'62%',
        'border-width':2.5, 'border-color':'data(ring)', label:'data(label)', color:text, 'font-family':gFont, 'font-size':14.5, 'font-weight':600, 'min-zoomed-font-size':big ? 11 : 7,
        'text-valign':'bottom', 'text-margin-y':8, 'text-background-color':bg, 'text-background-opacity':.85, 'text-background-padding':3, 'text-background-shape':'roundrectangle',
        'overlay-opacity':0, 'transition-property':'border-width, width, height', 'transition-duration':'120ms'}},
      {selector:'node[star = 1]', style:{'border-style':'double', 'border-width':5}},
      {selector:'node:selected', style:{'border-color':accent, 'border-width':4, 'underlay-color':accent, 'underlay-opacity':.22, 'underlay-padding':8, 'underlay-shape':'ellipse'}},
      {selector:'node.src', style:{'underlay-color':accent, 'underlay-opacity':.35, 'underlay-padding':10, 'underlay-shape':'ellipse'}},
      {selector:'edge', style:{width:'data(w)', 'line-color':muted, 'target-arrow-color':muted, 'target-arrow-shape':'triangle', 'arrow-scale':.9, 'curve-style':'bezier', opacity:.75,
        label:'data(label)', 'font-size':12.5, 'min-zoomed-font-size':big ? 14 : 8, 'font-family':gFont, color:text2, 'text-rotation':'autorotate', 'text-background-color':bg, 'text-background-opacity':1,
        'text-background-padding':2, 'overlay-opacity':0}},
      {selector:'edge[kind = "co"]', style:{'line-style':'dashed', 'line-color':text2, 'target-arrow-shape':'none', opacity:.35, width:1.2}},
      {selector:'edge:selected', style:{'line-color':cssVar('--amber'), 'target-arrow-color':cssVar('--amber'), opacity:1, width:3}},
      {selector:'.faded', style:{opacity:.16}},
      {selector:'.onpath', style:{'underlay-color':cssVar('--green'), 'underlay-opacity':.45, 'underlay-padding':9, 'underlay-shape':'ellipse', opacity:1, 'line-color':cssVar('--green'), 'target-arrow-color':cssVar('--green'), width:4}},
      {selector:'.later', style:{display:'none'}},
      {selector:'edge[auto = 1]', style:{'line-style':'solid', 'line-color':cssVar('--text-3'), 'target-arrow-color':cssVar('--text-3'), opacity:.7}},
      {selector:'edge[auto = 1][w < 2]', style:{'line-style':'dashed'}},
      {selector:'node.rk1', style:{'underlay-color':cssVar('--amber'), 'underlay-opacity':.22, 'underlay-padding':8, 'underlay-shape':'ellipse'}},
      {selector:'node.rk2', style:{'underlay-color':cssVar('--amber'), 'underlay-opacity':.45, 'underlay-padding':11, 'underlay-shape':'ellipse'}},
      {selector:'node.rk3', style:{'underlay-color':cssVar('--red'), 'underlay-opacity':.45, 'underlay-padding':13, 'underlay-shape':'ellipse'}},
      {selector:'node.gvfocus', style:{'underlay-color':accent, 'underlay-opacity':.28, 'underlay-padding':12, 'underlay-shape':'ellipse', 'border-width':4}},
      {selector:'node.kfocus', style:{'outline-width':3, 'outline-color':accent, 'outline-offset':6, 'outline-opacity':.9}},
      {selector:'node.hit', style:{'underlay-color':cssVar('--amber'), 'underlay-opacity':.4, 'underlay-padding':10, 'underlay-shape':'ellipse'}},
    ]});
  cyKeep();
  if(!hasPos && !focused){ cy.nodes().forEach(n => { const e = entryById(n.id()); if(e) e.pos = {...n.position()}; }); save(); }
  /* the first view: the whole graph when it fits with readable names; otherwise names stay readable (zoom .7) and the view opens
     on where the graph is most connected — a node counts by its links squared, so hubs pull the view — with Fit (0) one click away */
  const hubCentre = () => { let sx = 0, sy = 0, sw = 0; cy.nodes(':visible').forEach(n => { const w = (n.degree(false) + 1) ** 2, q = n.position(); sx += q.x * w; sy += q.y * w; sw += w; });
    if(!sw) return cy.center(); const z = cy.zoom(); cy.pan({x:cy.width() / 2 - sx / sw * z, y:cy.height() / 2 - sy / sw * z}); };
  const fitNice = () => { cy.resize(); cy.fit(undefined, 56); if(cy.zoom() > 1.25) { cy.zoom(1.25); cy.center(); } if(cy.zoom() < .7 && !big){ cy.zoom(.7); hubCentre(); }   /* a big graph fits whole; names appear as you zoom in */ if(!UI.graph.legendMin && cy.width() > 900) cy.panBy({x:100, y:0}); if(document.querySelector('.gmiss')) cy.panBy({x:0, y:24});   /* clear of the “not on the graph yet” bar */ };
  const view = UI.graph.views && UI.graph.views[DB.active];
  let ready = !!view; const me = cy;
  if(view){ cy.zoom(view.z); cy.pan(view.p); } else { fitNice(); setTimeout(() => { if(cy === me){ fitNice(); ready = true; } }, 90); }
  cy.on('viewport', () => { radialHide(); if(!ready || cy !== me) return; (UI.graph.views || (UI.graph.views = {}))[DB.active] = {z:cy.zoom(), p:{...cy.pan()}}; });
  cy.on('grab', 'node', radialHide);
  cy.on('grab viewport', () => { if(CTX && CTX.graph) hideMenu(); });   /* a menu opened on the graph does not outlive a drag, pan or zoom */
  cy.on('dragfree', 'node', ev => { if(focused) return;   /* a focused view's places are its own; the whole graph keeps its layout */ const moved = ev.target.selected() ? cy.nodes(':selected') : ev.target; moved.forEach(n => { const e = entryById(n.id()); if(e) e.pos = {...n.position()}; }); save(); });
  /* a box drawn around nodes adds them to the selection */
  let boxT = 0; const boxHit = new Set(), boxFlush = () => { if(cy !== me) return; const P = UI.vPick || (UI.vPick = new Set()); cy.nodes(':selected').forEach(n => boxHit.add(n.id())); if(!boxHit.size) return;
    for(const id of boxHit) P.add(id); boxHit.clear(); if(UI.sel && UI.sel.kind === 'entry'){ P.add(UI.sel.id); UI.sel = null; UI.inspOpen = false; renderInsp(); } gKeep(renderMain); };
  cy.on('boxselect', 'node', ev => { boxHit.add(ev.target.id()); clearTimeout(boxT); boxT = setTimeout(boxFlush, 40); });
  cy.on('boxend', () => { clearTimeout(boxT); boxT = setTimeout(boxFlush, 40); });
  cy.on('tap', 'node', ev => {
    const id = ev.target.id();
    if(UI.graph.mode === 'path'){ const a = UI.graph.first; if(!a || a === id) return; UI.graph.mode = null; UI.graph.first = null; return findPath(a, id); }
    if(UI.graph.mode === 'connect'){
      if(!UI.graph.first){ UI.graph.first = id; ev.target.addClass('src'); renderMain(); return; }
      if(UI.graph.first === id) return;
      const a = UI.graph.first; UI.graph.first = null; UI.graph.mode = null; return linkDlg({a, b:id});
    }
    const oe = ev.originalEvent || {};
    if(oe.shiftKey || oe.ctrlKey || oe.metaKey || UI.graph.selMode) return gPickToggle(id);
    if(UI.vPick && UI.vPick.size){ UI.vPick = new Set(); selectEntry(id, true); renderMain(); return; }   /* a plain click picks one entry again */
    selectEntry(id, true); radialFor(id);
  });
  cy.on('tap', 'edge', ev => { const id = ev.target.id(); if(id.startsWith('co-')) return; UI.sel = {kind:'link', id}; UI.inspOpen = true; renderInsp(); refreshGraphTools(); });
  cy.on('tap', ev => { if(ev.target === cy){ radialHide(); const oe = ev.originalEvent || {}; if(UI.vPick && UI.vPick.size && !UI.graph.selMode && !oe.shiftKey && !oe.ctrlKey && !oe.metaKey){ UI.vPick = new Set(); renderMain(); }
    if(UI.sel){ UI.sel = null; renderInsp(); refreshGraphTools(); } cy.elements().removeClass('faded'); } });
  cy.on('dbltap', ev => { if(ev.target === cy){ UI.graph.newPos = {...ev.position}; entryDlg(); } });
  /* holding a node is how a touch screen opens its menu; with a mouse it is how a drag starts (the right button opens
     the menu), so a mouse hold no longer opens it and then leaves it behind when the node is dragged */
  const menuAt = (ev, fn) => { const oe = ev.originalEvent || {}; if(ev.type === 'taphold' && !/^touch/.test(oe.type || '')) return; const r = el.getBoundingClientRect(), rp = ev.renderedPosition || (ev.target.renderedPosition && ev.target.renderedPosition()) || {x:0, y:0};
    fn((oe.clientX != null ? oe.clientX : r.left + rp.x), (oe.clientY != null ? oe.clientY : r.top + rp.y)); if(CTX) CTX.graph = true; };
  cy.on('cxttap taphold', 'node', ev => menuAt(ev, (x, y) => UI.vPick && UI.vPick.size > 1 && UI.vPick.has(ev.target.id()) ? gPickMenu(x, y) : nodeMenu(ev.target.id(), x, y)));
  cy.on('cxttap taphold', 'edge', ev => { if(!ev.target.id().startsWith('co-')) menuAt(ev, (x, y) => edgeMenu(ev.target.id(), x, y)); });
  cy.on('cxttap taphold', ev => { if(ev.target === cy) menuAt(ev, (x, y) => canvasMenu({...ev.position}, x, y)); });
  el.oncontextmenu = e => e.preventDefault();
  /* the keyboard: Tab reaches the graph; the arrow keys move to the nearest entry that way, and its details follow; Shift+F10
     or the menu key opens its menu; + and − zoom, 0 fits it to the screen, Esc lets go. A live line says where you are. */
  el.tabIndex = 0; el.setAttribute('aria-describedby', 'gKeysHelp');
  const say = t => { const l = $('gLive'); if(l) l.textContent = t; };
  const goTo = n => { UI.gKeyAt = n.id(); if(UI.vPick && UI.vPick.size){ cy.nodes('.kfocus').removeClass('kfocus'); n.addClass('kfocus'); const r0 = el.getBoundingClientRect(), p0 = n.renderedPosition(); if(p0.x < 40 || p0.y < 40 || p0.x > r0.width - 40 || p0.y > r0.height - 40) cy.animate({center:{eles:n}}, {duration:160}); say(`${n.data('label') || n.id()}${UI.vPick.has(n.id()) ? ', selected' : ''} — Space to ${UI.vPick.has(n.id()) ? 'remove' : 'add'}`); return; }
    cy.elements().unselect(); n.select(); selectEntry(n.id(), true); const r = el.getBoundingClientRect(), p = n.renderedPosition();
    if(p.x < 40 || p.y < 40 || p.x > r.width - 40 || p.y > r.height - 40) cy.animate({center:{eles:n}}, {duration:160});
    const t = TYPES[(entryById(n.id()) || {}).type]; say(`${n.data('label') || n.id()}${t ? ', ' + t.name : ''}, ${n.connectedEdges().length} connection${n.connectedEdges().length === 1 ? '' : 's'}`); };
  el.onkeydown = e => {
    if(e.target !== el) return;
    const P = UI.vPick || (UI.vPick = new Set());
    if(e.key === 'Escape' && P.size){ e.preventDefault(); e.stopPropagation(); return GSEL_ACTS.gSelNone(); }
    if((e.ctrlKey || e.metaKey) && (e.key === 'a' || e.key === 'A')){ e.preventDefault(); GSEL_ACTS.gSelAll(); say(cy.nodes(':visible').length + ' selected'); return; }
    if((e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) && P.size > 1){ e.preventDefault(); const r = el.getBoundingClientRect(); return gPickMenu(r.left + 40, r.top + 40); }
    if(e.key === ' ' && UI.gKeyAt){ e.preventDefault(); const id = UI.gKeyAt, on = !P.has(id); gPickToggle(id); say((on ? 'Added, ' : 'Removed, ') + P.size + ' selected'); return; }
    const cur = UI.sel && UI.sel.kind === 'entry' ? cy.getElementById(UI.sel.id) : (UI.gKeyAt ? cy.getElementById(UI.gKeyAt) : null), has = cur && cur.length;
    if((e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) && has){ e.preventDefault(); const r = el.getBoundingClientRect(), p = cur.renderedPosition(); return nodeMenu(UI.sel.id, r.left + p.x, r.top + p.y); }
    const D = {ArrowRight:[1, 0], ArrowLeft:[-1, 0], ArrowDown:[0, 1], ArrowUp:[0, -1]}[e.key];
    if(D){ e.preventDefault(); const ns = cy.nodes(':visible'); if(!ns.length) return;
      if(!has){ const c = {x:el.clientWidth / 2, y:el.clientHeight / 2}; return goTo(ns.min(n => Math.hypot(n.renderedPosition().x - c.x, n.renderedPosition().y - c.y)).ele); }
      const a = cur.renderedPosition(); let best = null, bd = Infinity;
      ns.forEach(n => { if(n === cur || n.same(cur)) return; const b = n.renderedPosition(), dx = b.x - a.x, dy = b.y - a.y, along = dx * D[0] + dy * D[1]; if(along <= 0) return;
        const across = Math.abs(dx * D[1] - dy * D[0]), d = along + across * 2; if(d < bd){ bd = d; best = n; } });
      if(best) goTo(best); else say('Nothing further that way'); return; }
    if(e.key === 'Enter' && has){ e.preventDefault(); UI.inspOpen = true; renderInsp(); const f = document.querySelector('#insp button, #insp [tabindex="0"]'); if(f) f.focus(); return; }
    if(e.key === '+' || e.key === '='){ e.preventDefault(); return cy.zoom({level:Math.min(cy.maxZoom(), cy.zoom() * 1.2), renderedPosition:{x:el.clientWidth / 2, y:el.clientHeight / 2}}); }
    if(e.key === '-' || e.key === '_'){ e.preventDefault(); return cy.zoom({level:Math.max(cy.minZoom(), cy.zoom() / 1.2), renderedPosition:{x:el.clientWidth / 2, y:el.clientHeight / 2}}); }
    if(e.key === '0'){ e.preventDefault(); return cy.fit(undefined, 56); }
  };
  cy.on('mouseover', 'node', ev => { const n = ev.target, nb = n.closedNeighborhood(); cy.elements().not(nb).addClass('faded'); });
  cy.on('mouseout', 'node', () => { cy.elements().removeClass('faded'); applyFind(); });
  graphAfter(el, focused);
}
let CY_SIG = '';
/* Cytoscape watches the element its graph was first put in, and when the graph's box is taken out of it, it assumes the
   graph is gone and switches off all its mouse and touch handling. The graph stays drawn but no longer takes a click,
   drag or wheel. Putting the kept graph back after a re-render (a panel opening, a note, a verdict) moves the box out of
   that first element, so the first such re-render froze the graph until something rebuilt it. Its life is handled here
   instead: it is destroyed only when it is rebuilt. */
function cyKeep(){ const r = cy && cy.renderer(); if(r && r.removeObserver){ r.removeObserver.disconnect(); r.removeObserver = {disconnect(){}}; } }
function cyDead(){ const r = cy && cy.renderer(); return !r || !!r.destroyed; }
/* what is redone on every render, whether the graph was rebuilt or kept: selection, highlights, the controls around it */
function graphAfter(el, focused){
  /* Cytoscape remembers where its canvas is on the page and ignores any press or wheel outside that spot. When the page
     moves the graph without resizing it (a note or bar appearing above it after entities are added), the spot it
     remembers is stale and the graph stops taking the mouse. Have it measure again at the start of every press. */
  if(!el.__bbFresh){ el.__bbFresh = true; const fresh = () => { const r = cy && cy.container() === el && cy.renderer(); if(r && r.invalidateContainerClientCoordsCache) r.invalidateContainerClientCoordsCache(); };
    for(const t of ['mousedown', 'touchstart', 'wheel', 'mouseover']) el.addEventListener(t, fresh, {capture:true, passive:true});
    /* hovering a node fades the rest; the graph only undoes that when the mouse moves over its own canvas, so going
       straight from a node onto the zoom or fit buttons (which sit beside it) left everything faded */
    el.addEventListener('mouseleave', () => { if(cy && cy.container() === el && !$('radial') && cy.elements('.faded').length){ cy.elements().removeClass('faded'); if(typeof applyFind === 'function') applyFind(); } }); }
  cy.elements().unselect().removeClass('src gvfocus faded kfocus');
  if(UI.vPick && UI.vPick.size){ cy.nodes().filter(n => UI.vPick.has(n.id())).select(); if(UI.gKeyAt){ const k = cy.getElementById(UI.gKeyAt); if(k.length) k.addClass('kfocus'); } }
  cy.userPanningEnabled(!UI.graph.selMode);
  if(UI.gRefocus){ UI.gRefocus = false; el.focus({preventScroll:true}); }   /* the graph was put back after a redraw the keyboard started */
  if(UI.sel && UI.sel.kind === 'entry'){ const n = cy.getElementById(UI.sel.id); if(n.length){ n.select(); if(UI.gFocus === UI.sel.id){ UI.gFocus = null; cy.animate({center:{eles:n}, zoom:Math.max(cy.zoom(), 1.1)}, {duration:280}); } } }
  if(UI.graph.first){ const n = cy.getElementById(UI.graph.first); if(n.length) n.addClass('src'); }
  if(focused){ const n = cy.getElementById(gvS().focus); if(n.length) n.addClass('gvfocus'); }
  applyFind(); applyPath(); applyAsof();
  if(UI.graph.panel){ const gp = $('gpanel'); if(gp){ gp.innerHTML = gPanelHTML(); bindGPanel(gp); } }
  applyClusters(); if(typeof applyRisk === 'function') applyRisk();
  cy.edges('[?auto]').addClass('auto');
  const ga = $('gAsof'); if(ga) ga.oninput = () => { UI.graph.asof = +ga.value; $('gAsofL').textContent = asofLabel(derive()); applyAsof(); };
  const gf = $('gFind'); if(gf) gf.oninput = () => { UI.graph.find = gf.value; applyFind(); };
  const lay = $('gLayout'); if(lay) lay.onchange = () => { if(!lay.value) return; runLayout(lay.value); lay.value = ''; };
}
function runLayout(name){
  const opts = {name, animate:true, animationDuration:450, padding:40, fit:true};
  if(name === 'cose' && cy.nodes().length > BIG_GRAPH){ const P = fastLayout(cy.nodes().map(n => n.id()), cy.edges().filter(e => !e.id().startsWith('co-')).map(e => [e.source().id(), e.target().id()]));
    Object.assign(opts, {name:'preset', positions:n => P.get(n.id()), animate:cy.nodes().length < 1500}); }
  if(name === 'cose') Object.assign(opts, {nodeRepulsion:() => 14000, idealEdgeLength:() => 95, nodeOverlap:20, randomize:true, numIter:1500});
  if(name === 'concentric') Object.assign(opts, {concentric:n => n.degree(), levelWidth:() => 2, minNodeSpacing:30});
  if(name === 'breadthfirst') Object.assign(opts, {directed:true, spacingFactor:1.1, roots:cy.nodes().filter(n => n.indegree() === 0 && n.outdegree() > 0).slice(0, 3)});
  const l = cy.layout(opts);
  l.on('layoutstop', () => { cy.nodes().forEach(n => { const e = entryById(n.id()); if(e) e.pos = {...n.position()}; }); mutate('re-arranged graph'); });
  l.run();
}
function refreshGraphTools(){
  const can = !!(UI.sel && (UI.sel.kind === 'entry' || UI.sel.kind === 'link'));
  document.querySelectorAll('[data-act=gEdit],[data-act=gDelete]').forEach(b => b.disabled = !can);
}

function applyFind(){
  if(!cy) return; const q = (UI.graph.find || '').toLowerCase().trim();
  cy.elements().removeClass('hit faded'); if(!q) return;
  const hits = cy.nodes().filter(n => (n.data('label') + ' ' + n.data('kind')).toLowerCase().includes(q));
  if(!hits.length) return; hits.addClass('hit'); cy.elements().not(hits.closedNeighborhood()).addClass('faded');
}

/* ==========================================================================
   Context menu (right-click, or long-press on touch) — keyboard navigable
   ========================================================================== */
let CTX = null;
function showMenu(x, y, items, title){
  hideMenu();
  const m = document.createElement('div'); m.className = 'ctx'; m.setAttribute('role', 'menu'); m.id = 'ctx';
  m.innerHTML = (title ? `<div class="ctx-title">${cleanTitle(title)}</div>` : '') + items.map((it, i) => {
    if(it.sep) return '<div class="ctx-sep" role="separator"></div>';
    if(it.seg) return `<div class="ctx-seg"><span>${esc(it.label)}</span><div>${it.seg.map((s, j) => `<button role="menuitemradio" aria-checked="${!!s.on}" data-i="${i}" data-j="${j}" class="${s.cls || ''}">${esc(s.label)}</button>`).join('')}</div></div>`;
    return `<button role="menuitem" class="ctx-it${it.danger ? ' danger' : ''}" data-i="${i}" ${it.disabled ? 'disabled' : ''} title="${esc(it.label)}">${ico(it.icon || 'circle-dot','sm')}<span>${esc(it.label)}</span>${it.kbd ? `<kbd>${esc(it.kbd)}</kbd>` : ''}</button>`;
  }).join('');
  document.body.appendChild(m);
  const r = m.getBoundingClientRect(), W = window.innerWidth, H = window.innerHeight;
  m.style.left = Math.max(8, Math.min(x, W - r.width - 8)) + 'px'; m.style.top = Math.max(8, Math.min(y, H - r.height - 8)) + 'px';
  m.onclick = ev => { const b = ev.target.closest('button'); if(!b || b.disabled) return; const it = items[+b.dataset.i]; hideMenu();
    if(b.dataset.j != null) it.seg[+b.dataset.j].fn(); else it.fn(); };
  m.onkeydown = ev => { const bs = [...m.querySelectorAll('button:not([disabled])')], i = bs.indexOf(document.activeElement);
    if(ev.key === 'ArrowDown'){ ev.preventDefault(); bs[(i + 1) % bs.length].focus(); } else if(ev.key === 'ArrowUp'){ ev.preventDefault(); bs[(i - 1 + bs.length) % bs.length].focus(); }
    else if(ev.key === 'Escape' || ev.key === 'Tab'){ ev.preventDefault(); hideMenu(); } };
  const press = MENU_PRESS && Date.now() - MENU_PRESS.at < 1500 && MENU_PRESS.el && document.contains(MENU_PRESS.el) ? MENU_PRESS.el : null;
  const anchor = press || (document.activeElement && document.activeElement !== document.body && document.activeElement.closest && document.activeElement.closest('button,[data-act]')) || null;
  CTX = {m, prev:document.activeElement, anchor, ar:anchor ? anchor.getBoundingClientRect() : null};
  const f = m.querySelector('button:not([disabled])'); if(f) f.focus({preventScroll:true});
}
function hideMenu(){ if(CTX){ CTX.m.remove(); const p = CTX.prev; CTX = null; if(p && p.focus && document.contains(p)) p.focus({preventScroll:true}); } }
document.addEventListener('mousedown', ev => { if(CTX && !ev.target.closest('#ctx')) hideMenu(); }, true);
window.addEventListener('blur', hideMenu); window.addEventListener('resize', hideMenu);
/* a menu belongs to the button that opened it: when the page scrolls it moves with the button,
   and closes once the button leaves the screen. A menu opened at a point (right-click) closes on scroll. */
let MENU_PRESS = null;
document.addEventListener('pointerdown', ev => { MENU_PRESS = {el:ev.target.closest && ev.target.closest('button,[data-act],a'), at:Date.now()}; }, true);
document.addEventListener('scroll', ev => {
  if(!CTX || (ev.target instanceof Node && CTX.m.contains(ev.target))) return;
  const a = CTX.anchor; if(!a || !document.contains(a)) return hideMenu();
  const r = a.getBoundingClientRect(); if(r.bottom < 0 || r.top > window.innerHeight || !r.height) return hideMenu();
  const dx = r.left - CTX.ar.left, dy = r.top - CTX.ar.top; if(!dx && !dy) return;
  CTX.ar = r; CTX.m.style.left = (parseFloat(CTX.m.style.left) + dx) + 'px'; CTX.m.style.top = (parseFloat(CTX.m.style.top) + dy) + 'px';
}, true);

function verdictSeg(cur, set){ return [['malicious','Malicious','m'],['suspicious','Suspicious','s'],['benign','Benign','b'],['','Unknown','u']].map(([v, l, c]) => ({label:l, on:cur === v, cls:'v-' + c, fn:() => set(v)})); }
function nodeMenu(id, x, y){
  const e = entryById(id); if(!e) return; const k = entryKey(e);
  selectEntry(id, true); const n = cy && cy.getElementById(id); if(n) { cy.nodes().unselect(); n.select(); }
  showMenu(x, y, [
    {label:'Open details', icon:'panel-right', fn:() => selectEntry(id, true)},
    {label:'Edit entry…', icon:'pencil', kbd:'E', fn:() => entryDlg(id)},
    {label:'Connect from here…', icon:'git-branch', fn:() => { UI.graph.mode = 'connect'; UI.graph.first = id; renderMain(); }},
    {label:'Add a linked entry…', icon:'plus', fn:() => { UI.graph.linkFrom = id; const p = e.pos || {x:0, y:0}; UI.graph.newPos = {x:p.x + 160, y:p.y + 40}; entryDlg(); }},
    {sep:true},
    {label:'Verdict', seg:verdictSeg(entryVerdict(e), v => { setEntryVerdict(e, v); mutate('verdict on ' + primary(e)); renderAll(); })},
    {label:'Priority', seg:['low','medium','high','critical'].map(p => ({label:p[0].toUpperCase() + p.slice(1), on:e.priority === p, fn:() => { e.priority = p; mutate('priority ' + p); renderAll(); }}))},
    {label:e.starred ? 'Unstar' : 'Star', icon:'star', fn:() => { e.starred = !e.starred; mutate('star'); renderAll(); }},
    {sep:true},
    {label:'Expand from evidence', icon:'sparkles', disabled:!k, fn:() => expandNode(id)},
    {label:'Expand online', icon:'globe', disabled:!k || typeof lkFor !== 'function' || !lkFor(entSplit(k).k).length, fn:() => expandOnline(id)},
    {label:isWatched(k) ? 'Stop watching' : 'Watch for new sightings', icon:'eye', disabled:!k, fn:() => toggleWatch(k)},
    ...(typeof gvS === 'function' ? (() => { const S = gvS(), D = derive(), V = gvVisible(D), hid = gvHidden(id, D, V);
      return [S.focus === id ? {label:'Stop focusing', icon:'crosshair', fn:() => GV_ACTS.gvFocus(null, '')} : {label:'Focus here', icon:'crosshair', fn:() => GV_ACTS.gvFocus(null, id)},
        ...(V && hid ? [{label:`Expand — ${hid} more linked`, icon:'git-fork', fn:() => GV_ACTS.gvExpand(id)}] : [])]; })() : []),
    {label:'Find path to…', icon:'route', fn:() => { UI.graph.mode = 'path'; UI.graph.first = id; UI.graph.path = null; renderMain(); }},
    {label:'Highlight neighbours', icon:'waypoints', fn:() => { const nb = cy.getElementById(id).closedNeighborhood(); cy.elements().removeClass('faded').not(nb).addClass('faded'); }},
    {label:'Show evidence on timeline', icon:'clock', disabled:!k, fn:() => { UI.pivot = k; UI.tlMode = 'events'; go(caseHash(DB.active, 'timeline')); }},
    {label:'Hide ' + GROUPS.find(g => g[0] === TYPES[e.type].group)[1], icon:'eye', fn:() => { (UI.graph.hide || (UI.graph.hide = new Set())).add(TYPES[e.type].group); renderMain(); }},
    {sep:true},
    {label:'Delete entry', icon:'trash-2', danger:true, kbd:'Del', fn:() => clickAct('delEntry', id)},
  ], `${ico(TYPES[e.type].icon,'sm')}${esc(primary(e).slice(0, 34))}`);
}
function edgeMenu(id, x, y){
  const l = DB.links.find(z => z.id === id); if(!l) return;
  UI.sel = {kind:'link', id}; UI.inspOpen = true; renderInsp(); refreshGraphTools();
  showMenu(x, y, [
    {label:'Edit relationship…', icon:'pencil', fn:() => linkDlg({id})},
    {label:'Reverse direction', icon:'undo-2', fn:() => { [l.a, l.b] = [l.b, l.a]; mutate('reversed ' + l.label); renderAll(); }},
    {label:'Confidence', seg:[[1,'Low'],[2,'Medium'],[3,'High']].map(([c, lab]) => ({label:lab, on:l.conf === c, fn:() => { l.conf = c; mutate('confidence'); renderAll(); }}))},
    {label:'Open evidence', icon:'file-text', disabled:!recById(l.src), fn:() => clickAct('selRec', l.src)},
    {sep:true},
    {label:'Delete relationship', icon:'trash-2', danger:true, fn:() => clickAct('delLink', id)},
  ], `${ico('git-branch','sm')}${esc(l.label)}`);
}
function canvasMenu(pos, x, y){
  showMenu(x, y, [
    {label:'Add entry here…', icon:'plus', fn:() => { UI.graph.newPos = pos; entryDlg(); }},
    {label:'Connect two entries…', icon:'git-branch', fn:() => { UI.graph.mode = 'connect'; UI.graph.first = null; renderMain(); }},
    {sep:true},
    {label:'Fit to screen', icon:'maximize', fn:() => cy.animate({fit:{padding:50}, duration:250})},
    {label:'Arrange: force-directed', icon:'waypoints', fn:() => runLayout('cose')},
    {label:'Arrange: hierarchy', icon:'git-branch', fn:() => runLayout('breadthfirst')},
    {label:'Arrange: circle', icon:'circle-dot', fn:() => runLayout('circle')},
    {label:(UI.graph.co ? 'Hide' : 'Show') + ' co-occurrence', icon:'eye', fn:() => { UI.graph.co = !UI.graph.co; renderMain(); }},
    {label:'Show all categories', icon:'layers', disabled:!(UI.graph.hide && UI.graph.hide.size), fn:() => { UI.graph.hide = new Set(); renderMain(); }},
    {sep:true},
    {label:'Export as PNG', icon:'download', fn:() => clickAct('gPng')},
    {label:'Export GraphML (Gephi, yEd, Maltego)', icon:'download', fn:() => exportGraph('graphml')},
    {label:'Export CSV (nodes & edges)', icon:'download', fn:() => exportGraph('csv')},
  ], 'Graph');
}
function clickAct(act, id){ const b = document.createElement('button'); b.dataset.act = act; if(id) b.dataset.id = id; b.hidden = true; document.body.appendChild(b); b.click(); b.remove(); }

/* ---------- paths, time slider, export ---------- */
function findPath(a, b){
  const A = cy.getElementById(a), B = cy.getElementById(b), r = cy.elements('node, edge[kind != "co"]').aStar({root:A, goal:B, directed:false});
  UI.graph.path = {a:primary(entryById(a)), b:primary(entryById(b)), ids:r.found ? r.path.map(x => x.id()) : [], len:r.found ? r.distance : 0}; renderMain();
}
function applyPath(){ if(!cy) return; cy.elements().removeClass('onpath'); const P = UI.graph.path; if(!P || !P.ids.length) return;
  const set = cy.collection(); P.ids.forEach(id => set.merge(cy.getElementById(id))); set.addClass('onpath'); cy.elements().not(set).addClass('faded'); }
function entryDate(e){ const r = recById(e.src); return r && r.ts ? r.ts : e.created; }
function graphDates(D){ const ts = D.entries.map(entryDate).filter(Boolean); if(ts.length < 2) return null; const lo = Math.min(...ts), hi = Math.max(...ts); return hi - lo > 60000 ? [lo, hi] : null; }
function asofCut(D){ const r = graphDates(D); if(!r || UI.graph.asof == null || UI.graph.asof >= 1000) return Infinity; return r[0] + (r[1] - r[0]) * UI.graph.asof / 1000; }
function asofLabel(D){ const c = asofCut(D); return c === Infinity ? 'Everything' : E.fmtFull(c, tz()).slice(0, 16); }
function applyAsof(){ if(!cy) return; const D = derive(), cut = asofCut(D); cy.elements().removeClass('later');
  if(cut === Infinity) return; for(const e of D.entries) if(entryDate(e) > cut){ const n = cy.getElementById(e.id); n.addClass('later'); n.connectedEdges().addClass('later'); }
  for(const l of D.links){ const r = recById(l.src); if(r && r.ts > cut) cy.getElementById(l.id).addClass('later'); } }
function exportGraph(fmt){
  const c = theCase(), D = derive(), X = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;'), name = slug(c.name) + '-graph';
  if(fmt === 'csv'){ const q = csvQ;
    const nodes = ['id,label,type,verdict,priority,tags'].concat(D.entries.map(e => [e.id, primary(e), TYPES[e.type].label, entryVerdict(e) || '', e.priority, e.tags.join(' ')].map(q).join(',')));
    const edges = ['source,target,source_label,target_label,relationship,confidence'].concat(D.links.map(l => [l.a, l.b, primary(entryById(l.a)), primary(entryById(l.b)), l.label, l.conf].map(q).join(',')));
    download(name + '-nodes.csv', nodes.join('\n'), 'text/csv'); return setTimeout(() => download(name + '-edges.csv', edges.join('\n'), 'text/csv'), 400); }
  const L = ['<?xml version="1.0" encoding="UTF-8"?>', '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
    '<key id="label" for="node" attr.name="label" attr.type="string"/><key id="type" for="node" attr.name="type" attr.type="string"/><key id="verdict" for="node" attr.name="verdict" attr.type="string"/><key id="priority" for="node" attr.name="priority" attr.type="string"/>',
    '<key id="x" for="node" attr.name="x" attr.type="double"/><key id="y" for="node" attr.name="y" attr.type="double"/><key id="rel" for="edge" attr.name="label" attr.type="string"/><key id="conf" for="edge" attr.name="confidence" attr.type="int"/>',
    `<graph id="${X(c.code)}" edgedefault="directed">`];
  for(const e of D.entries) L.push(`<node id="${X(e.id)}"><data key="label">${X(primary(e))}</data><data key="type">${X(TYPES[e.type].label)}</data><data key="verdict">${X(entryVerdict(e) || '')}</data><data key="priority">${X(e.priority)}</data>${e.pos ? `<data key="x">${e.pos.x.toFixed(1)}</data><data key="y">${e.pos.y.toFixed(1)}</data>` : ''}</node>`);
  for(const l of D.links) L.push(`<edge id="${X(l.id)}" source="${X(l.a)}" target="${X(l.b)}"><data key="rel">${X(l.label)}</data><data key="conf">${l.conf}</data></edge>`);
  L.push('</graph>', '</graphml>'); download(name + '.graphml', L.join('\n'), 'application/xml');
}

/* ==========================================================================
   Many nodes at once: Shift or Ctrl+click adds a node, Shift+drag on the background draws a box (or turn on Select and
   just drag), Space adds the node in focus from the keyboard, Ctrl+A takes every node shown, Esc lets go. The picked
   nodes are the Vault's own selection, so the same bar acts on them: verdict, priority, tags, star, watch, CSV, delete —
   each with one undo — plus arranging them and dragging them together.
   ========================================================================== */
function gPicks(D){ const P = UI.vPick || (UI.vPick = new Set()), ok = new Set(D.entries.map(e => e.id)); for(const id of [...P]) if(!ok.has(id)) P.delete(id); return [...P]; }
function gBulk(D, picks){
  const n = picks.length;
  if(!n) return UI.graph.selMode ? `<div class="gfloat gbulk gbulk-hint">${ico('square-dashed-mouse-pointer','sm')}<span>Drag a box around nodes, or click them one by one</span><button class="btn xs" data-act="gSelMode">Done</button></div>` : '';
  const shown = typeof cy !== 'undefined' && cy && !cyDead() ? cy.nodes(':visible').length : D.entries.length;
  return `<div class="gfloat gbulk tbulk" role="toolbar" aria-label="${n} selected on the graph"><b>${n.toLocaleString()} selected</b>${n < shown ? `<button class="btn xs ghost" data-act="gSelAll">All ${shown.toLocaleString()}</button>` : ''}<span class="sp"></span>
    <button class="btn xs" data-act="vbVerdict">${ico('shield','sm')}Verdict</button><button class="btn xs" data-act="vbPrio">${ico('flag','sm')}Priority</button><button class="btn xs" data-act="vbTag">${ico('tag','sm')}Tag…</button>
    <button class="btn xs" data-act="vbStar">${ico('star','sm')}Star</button><button class="btn xs" data-act="vbWatch">${ico('eye','sm')}Watch</button><button class="btn xs" data-act="gArrange">${ico('layout-grid','sm')}Arrange</button>
    <button class="btn xs" data-act="vbCsv">${ico('download','sm')}CSV</button><button class="btn xs dangerbtn" data-act="vbDel">${ico('trash-2','sm')}Delete</button><button class="iconbtn" data-act="gSelNone" aria-label="Clear the selection" title="Clear the selection (Esc)">${ico('x','sm')}</button></div>`;
}
/* redraws keep the keyboard on the graph when it was there */
function gKeep(fn){ const had = document.activeElement && document.activeElement.id === 'cy'; if(had) UI.gRefocus = true; fn(); if(had){ const c = $('cy'); if(c && c.isConnected) c.focus({preventScroll:true}); } }
function gPickToggle(id){ gKeep(() => { const P = UI.vPick || (UI.vPick = new Set()); if(P.has(id)) P.delete(id); else P.add(id); if(UI.sel && UI.sel.kind === 'entry' && P.size){ P.add(UI.sel.id); UI.sel = null; UI.inspOpen = false; renderInsp(); } renderMain(); }); }
function gPickMenu(x, y){
  const n = (UI.vPick || new Set()).size, ch = (label, fn) => () => vbChange(label, fn);
  showMenu(x, y, [
    {seg:[['malicious', 'Malicious'], ['suspicious', 'Suspicious'], ['benign', 'Benign'], ['', 'None']].map(([k, l]) => ({label:l, cls:k ? 'vd-' + k : '', fn:ch(k ? 'marked ' + k : 'cleared the verdict', es => { for(const e of es) setEntryVerdict(e, k); })})), label:'Verdict'},
    {seg:['critical', 'high', 'medium', 'low'].map(p => ({label:p[0].toUpperCase() + p.slice(1), fn:ch('priority ' + p, es => { for(const e of es) e.priority = p; })})), label:'Priority'},
    {label:'Tag…', icon:'tag', fn:() => VB_ACTS.vbTag()}, {label:'Star or unstar', icon:'star', fn:() => VB_ACTS.vbStar()},
    {label:'Arrange in a circle', icon:'circle-dot', fn:() => gArrangeAs('circle')}, {label:'Arrange in a grid', icon:'layout-grid', fn:() => gArrangeAs('grid')},
    {sep:true}, {label:'Delete ' + n, icon:'trash-2', danger:true, fn:() => VB_ACTS.vbDel()}, {label:'Clear the selection', icon:'x', kbd:'Esc', fn:() => GSEL_ACTS.gSelNone()}], n + ' selected');
  if(CTX) CTX.graph = true;
}
function gArrangeAs(name){
  if(!cy || cyDead()) return; const ns = cy.nodes().filter(x => UI.vPick.has(x.id())); if(ns.length < 2) return;
  const bb = ns.boundingBox(), side = Math.max(bb.w, bb.h, ns.length * 40), cx = bb.x1 + bb.w / 2, cyy = bb.y1 + bb.h / 2;
  const l = ns.layout({name, animate:true, animationDuration:300, fit:false, avoidOverlap:true, boundingBox:{x1:cx - side / 2, y1:cyy - side / 2, w:side, h:side}});
  l.on('layoutstop', () => { ns.forEach(x => { const e = entryById(x.id()); if(e) e.pos = {...x.position()}; }); mutate('arranged ' + ns.length + ' nodes'); });
  l.run();
}
const GSEL_ACTS = {
  gSelMode:() => { UI.graph.selMode = !UI.graph.selMode; renderMain(); if(UI.graph.selMode) toast('Drag a box around nodes to select them. Shift+drag works any time, without this.'); },
  gSelAll:() => { if(!cy || cyDead()) return; UI.vPick = new Set(cy.nodes(':visible').map(x => x.id())); UI.sel = null; gKeep(() => { renderMain(); renderInsp(); }); },
  gSelNone:() => { UI.vPick = new Set(); UI.graph.selMode = false; renderMain(); const el = $('cy'); if(el) el.focus({preventScroll:true}); },
  gArrange:(id, v, t) => { const r = t.getBoundingClientRect(); showMenu(r.left, r.bottom + 6, [{label:'In a circle', icon:'circle-dot', fn:() => gArrangeAs('circle')}, {label:'In a grid', icon:'layout-grid', fn:() => gArrangeAs('grid')}], 'Arrange the selected nodes'); },
};
