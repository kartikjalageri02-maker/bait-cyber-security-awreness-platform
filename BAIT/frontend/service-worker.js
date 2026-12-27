/* BAIT PWA service worker (3D Clean System).
 * Caches ONLY the static app shell (HTML, manifest, icons).
 * API calls, uploads, and authenticated requests are never intercepted. */
const VERSION = 'bait-static-v2';
const SHELL = [
  './',
  'index.html',
  'manifest.json',
  'assets/icons/icon.svg',
  'assets/icons/icon-192.png',
  'assets/icons/icon-512.png',
  'assets/icons/icon-maskable-512.png',
  'assets/icons/apple-touch-icon.png'
];
const SHELL_URLS = new Set(SHELL.map((p) => new URL(p, self.registration.scope).href));

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(VERSION)
      .then((cache) => Promise.all(SHELL.map((p) => cache.add(p).catch(() => null))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET' || req.headers.has('Authorization')) return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok && SHELL_URLS.has(url.origin + url.pathname)) {
            const copy = res.clone();
            caches.open(VERSION).then((c) => c.put(url.origin + url.pathname, copy));
          }
          return res;
        })
        .catch(() =>
          caches.match(url.origin + url.pathname).then((m) =>
            m || caches.match(new URL('index.html', self.registration.scope).href)
          )
        )
    );
    return;
  }

  if (!SHELL_URLS.has(url.origin + url.pathname)) return;
  event.respondWith(
    caches.open(VERSION).then((cache) =>
      cache.match(url.origin + url.pathname).then((cached) => {
        const network = fetch(req)
          .then((res) => {
            if (res.ok) cache.put(url.origin + url.pathname, res.clone());
            return res;
          })
          .catch(() => cached);
        return cached || network;
      })
    )
  );
});
