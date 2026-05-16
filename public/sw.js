const CACHE = 'kkz-v1';
const SHELL = ['/', '/manifest.json', 'https://cdn.tailwindcss.com'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL).catch(() => {})));
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys =>
    Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))
  ));
  self.clients.claim();
});

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  // Don't cache API or uploads
  if (url.pathname.startsWith('/api') || url.pathname.startsWith('/uploads')) return;

  e.respondWith(
    fetch(e.request)
      .then(res => {
        if (res.ok && (e.request.method === 'GET')) {
          const clone = res.clone();
          caches.open(CACHE).then(c => c.put(e.request, clone));
        }
        return res;
      })
      .catch(() => caches.match(e.request))
  );
});
