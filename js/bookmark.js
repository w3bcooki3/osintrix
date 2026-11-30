/* ==========================================================================
   Capture from any page — a bookmark that sends the page you are on to
   Capture: its address, title, the text you selected and the time.

   On an installed copy (https), the bookmark opens OSINTrix at
   #/capture?u=…&t=…&s=…&at=… — the values travel in the part of the address
   after "#", which the browser never sends to any server — and Capture opens
   filled in. Nothing is saved until you press Save. A copy opened as a file
   cannot be opened from a web page (browsers forbid it), so there the
   bookmark copies the same lines for you to paste into Capture.
   ========================================================================== */
const BM_MAX = 6000;
/* the bookmark itself, built for this copy of OSINTrix */
function bmCode(){
  const app = /^https?:$/.test(location.protocol) ? (location.origin + location.pathname) : '';
  const js = `(()=>{const A=${JSON.stringify(app)},s=String(getSelection()).slice(0,${BM_MAX}),d={u:location.href,t:document.title.slice(0,300),s:s,at:new Date().toISOString()};` +
    `if(A){window.open(A+'#/capture?'+new URLSearchParams(d).toString(),'osintrix');return}` +
    `const x=d.t+'\\n'+d.u+'\\nSeen '+d.at+(s?'\\n\\n'+s:'');const p=()=>prompt('Copy this, then paste it into OSINTrix Capture:',x);` +
    `try{navigator.clipboard.writeText(x).then(()=>alert('Copied for OSINTrix: open it, press Capture and paste.'),p)}catch(e){p()}})()`;
  return 'javascript:' + encodeURIComponent(js).replace(/%20/g, ' ').replace(/%2C/g, ',').replace(/%3A/g, ':').replace(/%2F/g, '/').replace(/%3D/g, '=');
}
/* arriving from the bookmark: Capture opens filled in, the address in the bar goes back to where it was */
function bmArrive(){
  const h = location.hash; if(!/^#\/capture\?/.test(h)) return false;
  let P; try{ P = new URLSearchParams(h.slice(h.indexOf('?') + 1)); }catch(e){ P = new URLSearchParams(''); }
  const clean = (v, n) => String(v || '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, n);
  let u = clean(P.get('u'), 2000); try{ const x = new URL(u); if(!/^https?:$/.test(x.protocol)) u = ''; }catch(e){ u = ''; }
  const t = clean(P.get('t'), 300).trim(), s = clean(P.get('s'), BM_MAX).trim(), at = Date.parse(clean(P.get('at'), 40));
  try{ history.replaceState(null, '', location.pathname + location.search + '#/home'); }catch(e){ location.hash = '#/home'; }
  if(!u && !s) return false;
  const host = (() => { try{ return new URL(u).hostname.replace(/^www\./, ''); }catch(e){ return ''; } })();
  draft.source = 'web page' + (host ? ' · ' + host : ''); draft.type = 'evidence';
  const body = [t, u, isFinite(at) ? 'Seen ' + new Date(at).toISOString() : '', s ? '\n' + s : ''].filter(Boolean).join('\n');
  setTimeout(() => { if(typeof openCapture === 'function') openCapture(body); }, 60);
  return true;
}
/* the page never holds the bookmark as a link: a javascript: address in the page is exactly what the hostile-data
   tests forbid, so it is offered as text to copy (and in a read-only box), never as something to click or drag */
function bmCard(){
  const https = /^https?:$/.test(location.protocol);
  return `<section class="card bmk"><header><h3>${ico('bookmark','sm')}Capture from any page</h3></header><div class="body">
    <p class="t2">A bookmark that sends the page you are on to OSINTrix: its address, its title, the text you selected and the time. ${https ? 'OSINTrix opens with Capture filled in.' : 'They are copied for you to paste into Capture.'}</p>
    <ol class="bmk-steps"><li><button class="btn primary" data-act="bmCopy">${ico('copy','sm')}Copy the bookmark</button></li>
      <li>Make a new bookmark — right-click the bookmarks bar, then <b>Add page</b> (Chrome, Edge) or <b>New bookmark</b> (Firefox).</li>
      <li>Name it <b>Send to OSINTrix</b> and paste what you copied as its address.</li></ol>
    <details class="bmk-code"><summary>Show the bookmark’s address</summary><label class="sr" for="bmkCode">The bookmark’s address</label><textarea id="bmkCode" class="inp mono" rows="4" readonly spellcheck="false">${esc(bmCode())}</textarea></details>
    <p class="t3 small">The page’s address, title and your selection travel only to this copy of OSINTrix${https ? ', after the “#” in its address — the part a browser never sends to a server' : ''}. Nothing is saved until you press Save.${https ? '' : ' This copy is opened as a file, which a web page is not allowed to open — so the bookmark copies instead. A copy served from a website (such as GitHub Pages) opens Capture directly.'}</p></div></section>`;
}
const BM_ACTS = {
  bmCopy:async () => { const code = bmCode(); try{ await navigator.clipboard.writeText(code); toast('Copied — now make a new bookmark and paste this as its address'); }
    catch(e){ const t = $('bmkCode'); if(t){ t.closest('details').open = true; t.focus(); t.select(); } toast('Copying was blocked — the address is selected below: press Ctrl+C'); } },
};
