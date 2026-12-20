/* Portal do Empresário: service worker mínimo (instalação como app + tela offline).
   Não guarda dados do cliente: chamadas ao Supabase, às functions e a outros sites passam direto. */
const V='pe-app-v1';
const SHELL=['/portal/','/portal/app-192.png','/portal/app-512.png'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting()));});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==V).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});
self.addEventListener('fetch',e=>{
  const r=e.request;if(r.method!=='GET')return;
  const u=new URL(r.url);if(u.origin!==location.origin||!u.pathname.startsWith('/portal/'))return;
  if(r.mode==='navigate'){
    e.respondWith(fetch(r).then(res=>{const cp=res.clone();caches.open(V).then(c=>c.put('/portal/',cp));return res;}).catch(()=>caches.match('/portal/')));
    return;
  }
  if(/\.(png|webmanifest)$/.test(u.pathname))e.respondWith(caches.match(r).then(x=>x||fetch(r)));
});
