const CACHE_NAME = 'nivasdesk-v2';

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET' || event.request.url.includes('/api/')) {
    return;
  }

  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request).catch(() =>
        new Response(
          `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NivasDesk</title><style>body{font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#0f172a;color:#fff;text-align:center;padding:24px}button{background:#4f46e5;color:#fff;border:none;padding:12px 24px;border-radius:10px;font-size:15px;font-weight:bold;margin-top:16px;cursor:pointer}</style></head><body><div><h2>Connecting to NivasDesk...</h2><p>Server is waking up or internet is slow. Please wait a few seconds and tap Retry.</p><button onclick="location.reload()">Retry Now</button></div></body></html>`,
          { headers: { 'Content-Type': 'text/html' } }
        )
      )
    );
  }
});
