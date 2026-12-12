/* Pi-Sentinel Minimal PWA Service Worker (static assets cache only; network-first for live telemetry) */
const CACHE_NAME = "pi-sentinel-static-v12";
const STATIC_ASSETS = [
  "/static/logo.png",
  "/static/favicon.png",
  "/static/icon-192.png",
  "/static/icon-512.png",
  "/static/agent-avatar.jpg",
  "/static/avatars/avatar-idle.jpg",
  "/static/avatars/avatar-analyzing.jpg",
  "/static/avatars/avatar-speedtest.jpg",
  "/static/avatars/avatar-warning.jpg",
  "/static/avatars/avatar-anomaly.jpg",
  "/static/avatars/avatar-success.jpg",
  "/static/avatars/avatar-camera.jpg",
  "/static/fonts/manrope-latin-400-700.woff2",
  "/static/fonts/ibm-plex-mono-latin-400.woff2"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS).catch(() => {}))
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET") return;
  if (url.pathname.startsWith("/api/")) return;
  if (url.pathname.startsWith("/static/fonts/") || url.pathname.endsWith(".png") || url.pathname.endsWith(".jpg")) {
    event.respondWith(
      caches.match(event.request).then((cached) => cached || fetch(event.request))
    );
  }
});
