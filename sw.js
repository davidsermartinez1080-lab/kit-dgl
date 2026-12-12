'use strict';
// Funciona sin internet: guarda la app en el celular. No guarda ni ve ninguna clave (eso está en IndexedDB, cifrado).
const CACHE = 'dgl-movil-v1';
const FILES = ['./', 'index.html', 'app.js', 'fonts.css', 'lib/scrypt.js', 'lib/nacl-fast.min.js', 'manifest.webmanifest', 'icon-192.png', 'icon-512.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then(r => r || fetch(e.request)));
});
