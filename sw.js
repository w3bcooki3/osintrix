/* OSINTrix offline helper (service worker).
   Keeps a copy of the app's own files — never your data, which stays in this browser's storage — so the app
   opens instantly on repeat visits and works with no connection.
   - The page itself (index.html) comes from the network when it can, so updates show up at once; the copy is
     used when offline or when the network takes more than 3 seconds.
   - Scripts and styles have a fingerprint in their address that changes with their content, so a cached copy
     is always the right one and is served without asking the network.
   - Nothing from other sites is ever cached.
   The list below is rewritten by tools/stamp.py on every build; a new list means a new cache and the old one
   is deleted. */
/* build:start */
const BUILD = '2.0-19ba5f00c3ee';
const FILES = [
  'css/app.css?v=2.0-66927362',
  'css/design.css?v=2.0-5da08653',
  'css/fonts.css?v=2.0-6b722f46',
  'css/theme.css?v=2.0-bfe89fb5',
  'js/ach.js?v=2.0-ee81d8ef',
  'js/activity.js?v=2.0-e422ef29',
  'js/aigen.js?v=2.0-3747efdd',
  'js/app.js?v=2.0-f1ae4660',
  'js/areas.js?v=2.0-2a0737d7',
  'js/auto.js?v=2.0-45557b5b',
  'js/blackbook.js?v=2.0-cf783862',
  'js/bookmark.js?v=2.0-8f9dd9e9',
  'js/brand.js?v=2.0-9a8c52f5',
  'js/brief.js?v=2.0-1978918d',
  'js/browserp.js?v=2.0-ff59e506',
  'js/caseents.js?v=2.0-6f4a450b',
  'js/caserules.js?v=2.0-510f59b7',
  'js/certs.js?v=2.0-d919bfb9',
  'js/chain.js?v=2.0-9d2efc8a',
  'js/changes.js?v=2.0-7c0a5351',
  'js/chat.js?v=2.0-80399505',
  'js/chatnet.js?v=2.0-c0973e25',
  'js/checklist.js?v=2.0-689352dc',
  'js/clean.js?v=2.0-ad6e4f35',
  'js/cloud.js?v=2.0-d2c36192',
  'js/cloudlogs.js?v=2.0-1cc3239b',
  'js/cloudscan.js?v=2.0-c32baedc',
  'js/company.js?v=2.0-7272ce70',
  'js/copilot.js?v=2.0-7689ed4a',
  'js/core.js?v=2.0-8c0d2d22',
  'js/ctf.js?v=2.0-b0cbbf46',
  'js/cti.js?v=2.0-0d64f394',
  'js/data/attack.js?v=2.0-c1562fb4',
  'js/data/blackbook-sealed.js?v=2.0-dd847ac3',
  'js/data/cert-guide.js?v=2.0-4398ad03',
  'js/data/cert-samples.js?v=2.0-0299cc85',
  'js/data/changelog.js?v=2.0-272bae68',
  'js/data/cloudguide-pack.js?v=2.0-2a04047d',
  'js/data/cloudguide.js?v=2.0-f4e2ee0a',
  'js/data/ctf-cheats.js?v=2.0-a94afc1e',
  'js/data/detection-rules.js?v=2.0-b4a16c10',
  'js/data/detections-pack.js?v=2.0-ad2d9629',
  'js/data/kev-snapshot.js?v=2.0-00aad734',
  'js/data/notebook-demo.js?v=2.0-d0996dc4',
  'js/data/playbooks-pack.js?v=2.0-418a4c63',
  'js/data/query-templates.js?v=2.0-40f95794',
  'js/data/reference-pack.js?v=2.0-f2040f7f',
  'js/data/reference.js?v=2.0-232bff13',
  'js/data/sample-mail.js?v=2.0-4f95e172',
  'js/data/sample-osint.js?v=2.0-81c46962',
  'js/data/tools.js?v=2.0-28eed15a',
  'js/data/tradecraft-pack.js?v=2.0-92145a03',
  'js/demo.js?v=2.0-ea693735',
  'js/detections.js?v=2.0-fffb25c1',
  'js/detiq.js?v=2.0-69f04a1f',
  'js/detlab.js?v=2.0-53b87943',
  'js/docfx.js?v=2.0-d899b635',
  'js/dupes.js?v=2.0-f8d211e0',
  'js/endpoint.js?v=2.0-c726956f',
  'js/engine.js?v=2.0-84bdf4df',
  'js/evnote.js?v=2.0-a4cec836',
  'js/evtx.js?v=2.0-4993a790',
  'js/extras.js?v=2.0-d3c13f71',
  'js/fbackup.js?v=2.0-54b3d4db',
  'js/follows.js?v=2.0-60999f14',
  'js/footprint.js?v=2.0-85bb3cd7',
  'js/forensic.js?v=2.0-84074270',
  'js/geoloc.js?v=2.0-c6d2c256',
  'js/graph.js?v=2.0-b2d49cc9',
  'js/graphiq.js?v=2.0-82531632',
  'js/graphview.js?v=2.0-7db8537c',
  'js/hours.js?v=2.0-1e5085ff',
  'js/hunts.js?v=2.0-2daafca7',
  'js/icons.js?v=2.0-1a942c10',
  'js/identity.js?v=2.0-cd8ad8b4',
  'js/idkeys.js?v=2.0-e8e3121b',
  'js/imgx.js?v=2.0-d2178a97',
  'js/infra.js?v=2.0-6655c9c3',
  'js/insp.js?v=2.0-b37b7640',
  'js/integrity.js?v=2.0-6ec52599',
  'js/intel.js?v=2.0-475c517e',
  'js/investigate.js?v=2.0-5c5cb341',
  'js/iprofile.js?v=2.0-9d74e2b7',
  'js/keys.js?v=2.0-5a5b701b',
  'js/kit.js?v=2.0-cc299683',
  'js/lab.js?v=2.0-47a0c05f',
  'js/layouts.js?v=2.0-cad58415',
  'js/lazy.js?v=2.0-4dab5bbc',
  'js/limits.js?v=2.0-00cc2dd4',
  'js/links.js?v=2.0-db45c411',
  'js/lookups.js?v=2.0-9496f4d4',
  'js/mail.js?v=2.0-7e465e38',
  'js/map.js?v=2.0-8971070b',
  'js/mask.js?v=2.0-db107ec6',
  'js/media.js?v=2.0-16bd0ea3',
  'js/mentions.js?v=2.0-108404c4',
  'js/meta.js?v=2.0-b028e95b',
  'js/model.js?v=2.0-3e4bcd39',
  'js/nbexport.js?v=2.0-4172a531',
  'js/nblinks.js?v=2.0-84be7522',
  'js/nlq.js?v=2.0-54ac5807',
  'js/notebook.js?v=2.0-2ebee365',
  'js/notes.js?v=2.0-2c676b43',
  'js/oldoffice.js?v=2.0-fa7b3a3c',
  'js/opsec.js?v=2.0-afec60c5',
  'js/osint.js?v=2.0-ae2fbb68',
  'js/pad.js?v=2.0-909dca91',
  'js/parse.js?v=2.0-c959abbf',
  'js/pcap.js?v=2.0-9ab11d7b',
  'js/persona.js?v=2.0-7b33a605',
  'js/phone.js?v=2.0-75bc4704',
  'js/picx.js?v=2.0-2d164ad7',
  'js/playbooks.js?v=2.0-66eddb74',
  'js/qbuild.js?v=2.0-4e62a10c',
  'js/queries.js?v=2.0-4bd3aadb',
  'js/recent.js?v=2.0-6d8f62da',
  'js/regexb.js?v=2.0-c1ac2b74',
  'js/relate.js?v=2.0-03ed3f02',
  'js/report.js?v=2.0-85e5ae6d',
  'js/repwriter.js?v=2.0-83a89b88',
  'js/rulepack.js?v=2.0-3cb44b16',
  'js/rulever.js?v=2.0-bab684ef',
  'js/rxbig.js?v=2.0-9335fc49',
  'js/rxengine.js?v=2.0-641afc4b',
  'js/rxlib.js?v=2.0-481ff43a',
  'js/safety.js?v=2.0-d7ab9fc4',
  'js/savedv.js?v=2.0-95c50a46',
  'js/search.js?v=2.0-f5959f1f',
  'js/security.js?v=2.0-6f206a52',
  'js/setup.js?v=2.0-215cd8c0',
  'js/share.js?v=2.0-6394b85f',
  'js/sightings.js?v=2.0-07677802',
  'js/snapcase.js?v=2.0-0e8dbeb4',
  'js/sources.js?v=2.0-96e11d79',
  'js/sqlite.js?v=2.0-33ec73c8',
  'js/stash.js?v=2.0-82ca377c',
  'js/storage.js?v=2.0-0f7940b1',
  'js/story.js?v=2.0-ce2ad0ff',
  'js/stylo.js?v=2.0-ecc2ea63',
  'js/templates.js?v=2.0-557da7c8',
  'js/textin.js?v=2.0-25c20484',
  'js/tiover.js?v=2.0-5b485888',
  'js/tl.js?v=2.0-1da49f4f',
  'js/tlx.js?v=2.0-c2675c04',
  'js/tlx2.js?v=2.0-cb2dad96',
  'js/today.js?v=2.0-5d077453',
  'js/tour.js?v=2.0-57aa8d67',
  'js/tradecraft.js?v=2.0-a2e7ab17',
  'js/trail.js?v=2.0-5d4874a3',
  'js/transport.js?v=2.0-e7fbfe5c',
  'js/triage.js?v=2.0-ef00f55a',
  'js/validate.js?v=2.0-4d5e6d00',
  'js/valmenu.js?v=2.0-b7dee91d',
  'js/vault2.js?v=2.0-69644956',
  'js/vdecay.js?v=2.0-bfca184e',
  'js/vendor/cytoscape.min.js?v=2.0-83e8c54a',
  'js/vendor/enrich-data.js?v=2.0-3c974ff3',
  'js/vendor/js-yaml.min.js?v=2.0-45dc3dd0',
  'js/vendor/jsqr.min.js?v=2.0-41fdad3e',
  'js/vendor/libphonenumber-max.js?v=2.0-49963114',
  'js/vendor/oui-vendors.js?v=2.0-c0e66aaa',
  'js/vendor/world-map.js?v=2.0-417768fe',
  'js/verdict.js?v=2.0-6c141e3c',
  'js/views.js?v=2.0-34d131d3',
  'js/vimport.js?v=2.0-57ac9464',
  'js/vin.js?v=2.0-b6129634',
  'js/vlist.js?v=2.0-fda3ee50',
  'js/wallet.js?v=2.0-20a23497',
  'js/watch.js?v=2.0-1f964c18',
  'js/webcap.js?v=2.0-9735fae5',
  'js/webpage.js?v=2.0-b20e2b51',
  'js/whatsnew.js?v=2.0-b4d4291c',
  'js/x509.js?v=2.0-0b97c484',
  'fonts/inter-variable.woff2',
  'fonts/jetbrains-mono-400.woff2',
  'fonts/jetbrains-mono-500-700.woff2'
];
/* build:end */
const CACHE = 'osintrix-' + BUILD;

self.addEventListener('install', ev => {
  ev.waitUntil(caches.open(CACHE).then(c => c.addAll(['./', ...FILES])).then(() => self.skipWaiting()));
});
self.addEventListener('activate', ev => {
  ev.waitUntil(caches.keys().then(K => Promise.all(K.filter(k => k.startsWith('osintrix-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
const timeout = (p, ms) => new Promise((res, rej) => { const t = setTimeout(() => rej(new Error('slow')), ms); p.then(v => { clearTimeout(t); res(v); }, e => { clearTimeout(t); rej(e); }); });
self.addEventListener('fetch', ev => {
  const req = ev.request, url = new URL(req.url);
  if(req.method !== 'GET' || url.origin !== self.location.origin) return;              // other sites: straight to the network
  if(req.mode === 'navigate' || /\/(index\.html)?$/.test(url.pathname)){
    ev.respondWith((async () => {
      const c = await caches.open(CACHE);
      try{ const r = await timeout(fetch(req, {cache:'no-cache'}), 3000); if(r && r.ok && r.type === 'basic') c.put('./', r.clone()); return r; }
      catch(e){ return (await c.match('./')) || (await c.match(req, {ignoreSearch:true})) || Response.error(); }
    })());
    return;
  }
  const fresh = r => { if(r && r.ok && r.type === 'basic') caches.open(CACHE).then(c => c.put(req, r.clone())); return r; };
  if(/\?v=[\d.]+-[0-9a-f]{8}$/.test(url.search)){                                      // fingerprinted: the copy is always right
    ev.respondWith(caches.match(req).then(hit => hit || fetch(req).then(fresh)));
  } else if(FILES.some(f => url.pathname.endsWith('/' + f))){                            // fonts: the copy now, a fresh one for next time
    ev.respondWith(caches.match(req).then(hit => { const net = fetch(req).then(fresh).catch(() => hit); return hit || net; }));
  }
});
