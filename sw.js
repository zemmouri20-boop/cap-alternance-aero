// Cap Alternance Aéro, version 36 du 19/12/2026. Fichier fabriqué par outils/construire_site.mjs : ne pas le modifier à la main.
const CACHE="cap-42351877b0";
const DEPART=["./","manifest.webmanifest","data/repertoire.json","data/lieux.json","icones/icone-192.png"];
self.addEventListener("install",e=>{self.skipWaiting();e.waitUntil(caches.open(CACHE).then(c=>c.addAll(DEPART)).catch(()=>{}));});
self.addEventListener("activate",e=>{e.waitUntil(caches.keys().then(L=>Promise.all(L.filter(k=>k.startsWith("cap-")&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});
const garder=(req,rep)=>{if(rep&&(rep.ok||rep.type==="opaque")){const copie=rep.clone();caches.open(CACHE).then(c=>c.put(req,copie)).catch(()=>{});}return rep;};
const reseauDabord=req=>fetch(req).then(rep=>garder(req,rep)).catch(()=>caches.match(req,{ignoreSearch:true}).then(r=>r||(req.mode==="navigate"?caches.match("./"):Response.error())));
const cacheDabord=req=>caches.match(req).then(r=>r||fetch(req).then(rep=>garder(req,rep)));
self.addEventListener("fetch",e=>{
  const req=e.request;if(req.method!=="GET")return;
  const u=new URL(req.url),ici=u.origin===self.location.origin;
  if(ici&&(req.mode==="navigate"||/\/(index\.html)?$/.test(u.pathname)||/\/data\/(repertoire|lieux)\.json$/.test(u.pathname)||/manifest\.webmanifest$/.test(u.pathname))){e.respondWith(reseauDabord(req));return;}
  if(ici||/^https:\/\/(fonts\.googleapis\.com|fonts\.gstatic\.com|cdnjs\.cloudflare\.com)$/.test(u.origin)){e.respondWith(cacheDabord(req));return;}
});
