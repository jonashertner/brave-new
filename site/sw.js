// brave.new v2.0.4 network-first Service Worker (fresh app shell online + instant offline cache fallback + local Share Target)
// SECURITY INVARIANT:
//   - NEVER intercepts or caches /api/*, /s/*, /to/*, /p/*, /mcp, or arbitrary non-GET requests.
//   - Intercepts POST /_share-target and GET /_share-handoff/<token> 100% locally in RAM (ZERO network!).

const CACHE = "brave-new-v2.0.4-r1";
const PRECACHE = [
  "/",
  "/index.html",
  "/styles.css",
  "/views.css",
  "/app.js",
  "/guide.js",
  "/files.js",
  "/bravefs-browser.js",
  "/seal-art.js",
  "/seal-flow.js",
  "/bne2.js",
  "/argon2id.js",
  "/x448.js",
  "/xchacha20.js",
  "/frodokem1344.js",
  "/slh-dsa.js",
  "/wasm-accel.js",
  "/crypto-worker.js",
  "/crypto-accel.wasm",
  "/shamir.js",
  "/safety-auth.js",
  "/p2p.js",
  "/open.js",
  "/agents.js",
  "/pq-drop.js",
  "/qr.js",
  "/offline-envelope.js",
  "/crypto-engine.js",
  "/pivault-v2-ext.js",
  "/pivault2.js",
  "/art-seeds.avif",
  "/art-seeds-sm.avif",
  "/art-seeds.webp",
  "/art-seeds-dark.avif",
  "/art-seeds-dark-sm.avif",
  "/art-seeds-dark.webp",
  "/favicon.svg",
  "/apple-touch-icon.png",
  "/icon-192.png",
  "/icon-512.png",
  "/manifest.webmanifest",
  "/.well-known/agent.json",
  "/.well-known/integrity.json",
  "/spec/bravefs",
];
const ALLOW = new Set(PRECACHE);
const MEDIA = new Set([
  "/art-seeds.avif",
  "/art-seeds-sm.avif",
  "/art-seeds.webp",
  "/art-seeds-dark.avif",
  "/art-seeds-dark-sm.avif",
  "/art-seeds-dark.webp",
  "/crypto-accel.wasm",
  "/favicon.svg",
  "/apple-touch-icon.png",
  "/icon-192.png",
  "/icon-512.png",
]);

const SHARE_STASH = new Map();
const EXPIRED_SHARE_TOKENS = new Set();
const MAX_EXPIRED_TOKENS = 64;
const SHARE_TTL_MS = 120000;
const ENC = new TextEncoder();

function wipeShareEntry(entry) {
  if (!entry) return;
  for (const f of entry.files || []) {
    if (f.bytes instanceof Uint8Array) f.bytes.fill(0);
  }
}

function recordExpiredToken(token) {
  if (EXPIRED_SHARE_TOKENS.size >= MAX_EXPIRED_TOKENS) {
    const first = EXPIRED_SHARE_TOKENS.values().next().value;
    if (first !== undefined) EXPIRED_SHARE_TOKENS.delete(first);
  }
  EXPIRED_SHARE_TOKENS.add(token);
}

function pruneShareStash() {
  const now = Date.now();
  for (const [k, v] of SHARE_STASH.entries()) {
    if (now >= v.expiresAt) {
      wipeShareEntry(v);
      SHARE_STASH.delete(k);
      recordExpiredToken(k);
    }
  }
}

function randomShareToken() {
  const b = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(b);
  } else {
    for (let i = 0; i < 16; i++) b[i] = Math.floor(Math.random() * 256);
  }
  let hex = "";
  for (let i = 0; i < b.length; i++) hex += b[i].toString(16).padStart(2, "0");
  return hex;
}

function packShareHandoff(entry) {
  const meta = ENC.encode(
    JSON.stringify({
      title: entry.title || "",
      text: entry.text || "",
      url: entry.url || "",
      files: (entry.files || []).map((f) => ({ name: f.name, type: f.type, size: f.bytes.byteLength })),
    })
  );
  let totalFiles = 0;
  for (const f of entry.files || []) totalFiles += f.bytes.byteLength;
  const out = new Uint8Array(4 + meta.byteLength + totalFiles);
  out[0] = (meta.byteLength >>> 24) & 255;
  out[1] = (meta.byteLength >>> 16) & 255;
  out[2] = (meta.byteLength >>> 8) & 255;
  out[3] = meta.byteLength & 255;
  out.set(meta, 4);
  let off = 4 + meta.byteLength;
  for (const f of entry.files || []) {
    out.set(f.bytes, off);
    off += f.bytes.byteLength;
  }
  return out;
}

function isNeverCache(pathname) {
  return (
    pathname.startsWith("/api/") ||
    pathname === "/mcp" ||
    pathname.startsWith("/mcp/") ||
    pathname.startsWith("/s/") ||
    pathname.startsWith("/to/") ||
    pathname.startsWith("/p/")
  );
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(PRECACHE)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // 100% local PWA Web Share Target interception (NEVER touches the network!)
  if (req.method === "POST" && url.pathname === "/_share-target") {
    event.respondWith(
      (async () => {
        pruneShareStash();
        const fd = await req.formData();
        const title = typeof fd.get("title") === "string" ? fd.get("title") : "";
        const text = typeof fd.get("text") === "string" ? fd.get("text") : "";
        const sharedUrl = typeof fd.get("url") === "string" ? fd.get("url") : "";
        const files = [];
        for (const item of fd.getAll("files")) {
          if (item && typeof item.arrayBuffer === "function") {
            files.push({
              name: item.name || "shared-file.bin",
              type: item.type || "application/octet-stream",
              bytes: new Uint8Array(await item.arrayBuffer()),
            });
          }
        }
        const token = randomShareToken();
        SHARE_STASH.set(token, { title, text, url: sharedUrl, files, expiresAt: Date.now() + SHARE_TTL_MS });
        return new Response(null, {
          status: 303,
          headers: {
            Location: `/?shared=${token}`,
            "Cache-Control": "no-store",
          },
        });
      })()
    );
    return;
  }

  // One-time local SW-only handoff read (serves once from RAM and immediately wipes!)
  if (req.method === "GET" && url.pathname.startsWith("/_share-handoff/")) {
    const token = url.pathname.slice("/_share-handoff/".length);
    event.respondWith(
      (async () => {
        pruneShareStash();
        const validTok = /^[0-9a-f]{32}$/.test(token);
        const entry = validTok ? SHARE_STASH.get(token) : null;
        if (!entry) {
          if (validTok && EXPIRED_SHARE_TOKENS.has(token)) {
            EXPIRED_SHARE_TOKENS.delete(token);
            return new Response("Expired", { status: 410, headers: { "Cache-Control": "no-store" } });
          }
          return new Response("Not found", { status: 404, headers: { "Cache-Control": "no-store" } });
        }
        SHARE_STASH.delete(token);
        const body = packShareHandoff(entry);
        wipeShareEntry(entry);
        return new Response(body, {
          status: 200,
          headers: {
            "Content-Type": "application/octet-stream",
            "Cache-Control": "no-store",
          },
        });
      })()
    );
    return;
  }

  if (req.method !== "GET") return;
  if (isNeverCache(url.pathname)) return;
  if (!ALLOW.has(url.pathname)) return;

  const bypassCache =
    req.cache === "no-store" ||
    req.cache === "reload" ||
    url.searchParams.has("_verify") ||
    (typeof req.headers?.get === "function" && req.headers.get("x-brave-fresh") === "1");

  if (bypassCache) {
    event.respondWith(fetch(req, { cache: "no-store" }));
    return;
  }

  // Media & WASM: cache-first (normal loads only; no-store/reload bypass above)
  if (MEDIA.has(url.pathname)) {
    event.respondWith(
      caches.open(CACHE).then(async (cache) => {
        const hit = await cache.match(req);
        if (hit) return hit;
        const res = await fetch(req);
        if (res.ok && res.type === "basic") cache.put(req, res.clone());
        return res;
      })
    );
    return;
  }

  // Static app shell: Network-First so users always get fresh code online, with instant verified cache fallback offline
  event.respondWith(
    caches.open(CACHE).then(async (cache) => {
      try {
        const res = await fetch(req, { cache: "no-cache" });
        if (res && res.ok && res.type === "basic") cache.put(req, res.clone());
        return res;
      } catch {
        const hit = await cache.match(req);
        if (hit) return hit;
        if (req.mode === "navigate" || url.pathname === "/") {
          const idx = await cache.match("/index.html");
          if (idx) return idx;
        }
        return new Response("Offline", { status: 503, headers: { "Content-Type": "text/plain" } });
      }
    })
  );
});
