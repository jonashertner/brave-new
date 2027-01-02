import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SITE_DIR = path.join(ROOT, "site");
const DOCS_DIR = path.join(SITE_DIR, "_docs");
const OUT_PATH = path.join(SITE_DIR, ".well-known", "integrity.json");

const SPEC_SYNC = [
  ["spec/BNE2-SPEC.md", "BNE2-SPEC.md"],
  ["spec/PIVAULT2-SPEC.md", "PIVAULT2-SPEC.md"],
  ["spec/BRAVEFS-SPEC.md", "BRAVEFS-SPEC.md"],
  ["spec/CRYPTO-AGILITY-REGISTRY.md", "CRYPTO-AGILITY-REGISTRY.md"],
  ["spec/test-vectors/bne2-pivault2-golden.json", "bne2-pivault2-golden.json"],
  ["proofs/BraveNewProtocol.lean", "BraveNewProtocol.lean"],
];

function syncSpecDocs() {
  fs.mkdirSync(DOCS_DIR, { recursive: true });
  for (const [srcRel, dstName] of SPEC_SYNC) {
    const src = path.join(ROOT, srcRel);
    const dst = path.join(DOCS_DIR, dstName);
    if (fs.existsSync(src)) fs.copyFileSync(src, dst);
  }
}

const TRACKED_FILES = [
  "index.html",
  "styles.css",
  "views.css",
  "app.js",
  "guide.js",
  "files.js",
  "bravefs-browser.js",
  "seal-art.js",
  "seal-flow.js",
  "bne2.js",
  "argon2id.js",
  "x448.js",
  "xchacha20.js",
  "frodokem1344.js",
  "slh-dsa.js",
  "wasm-accel.js",
  "crypto-worker.js",
  "crypto-accel.wasm",
  "shamir.js",
  "safety-auth.js",
  "p2p.js",
  "open.js",
  "agents.js",
  "qr.js",
  "offline-envelope.js",
  "pq-drop.js",
  "crypto-engine.js",
  "pivault-v2-ext.js",
  "pivault2.js",
  "brave-new-local.html",
  "brave-cli.mjs",
  "favicon.svg",
  "apple-touch-icon.png",
  "icon-192.png",
  "icon-512.png",
  "og.jpg",
  "manifest.webmanifest",
  "sw.js",
  "art-seeds.avif",
  "art-seeds-sm.avif",
  "art-seeds.webp",
  "art-seeds-dark.avif",
  "art-seeds-dark-sm.avif",
  "art-seeds-dark.webp",
  "robots.txt",
  ".well-known/agent.json",
  ".well-known/mcp/server-card.json",
];

function computeSri(rel) {
  const bytes = fs.readFileSync(path.join(SITE_DIR, rel));
  return "sha256-" + crypto.createHash("sha256").update(bytes).digest("base64");
}

// Stamp exact Subresource Integrity (SRI) attributes onto /styles.css and /app.js in site/index.html
// and keep Early Hints Link preload headers in sync with styles.css SRI.
function syncIndexSri() {
  const idxPath = path.join(SITE_DIR, "index.html");
  let html = fs.readFileSync(idxPath, "utf8");
  const cssSri = computeSri("styles.css");
  const appSri = computeSri("app.js");
  html = html.replace(
    /<link rel="stylesheet" href="\/styles\.css"(?:\s+integrity="[^"]*")?>/,
    `<link rel="stylesheet" href="/styles.css" integrity="${cssSri}">`
  );
  html = html.replace(
    /<script type="module" src="\/app\.js"(?:\s+integrity="[^"]*")?><\/script>/,
    `<script type="module" src="/app.js" integrity="${appSri}"></script>`
  );
  fs.writeFileSync(idxPath, html, "utf8");

  const preloadTargets = [
    path.join(SITE_DIR, "_headers"),
    path.join(ROOT, "worker", "src", "index.ts"),
    path.join(ROOT, "scripts", "cli-core.mjs"),
  ];
  const preloadRe = /<\/styles\.css>; rel=preload; as=style(?:; integrity="[^"]*")?/g;
  const preloadReplacement = `</styles.css>; rel=preload; as=style; integrity="${cssSri}"`;
  for (const target of preloadTargets) {
    if (!fs.existsSync(target)) continue;
    const prev = fs.readFileSync(target, "utf8");
    const next = prev.replace(preloadRe, preloadReplacement);
    if (next !== prev) fs.writeFileSync(target, next, "utf8");
  }
  return { cssSri, appSri };
}

syncSpecDocs();
const sriOnly = process.argv.includes("--sri");
const { cssSri, appSri } = syncIndexSri();
if (sriOnly) {
  console.log(`Synced specs & stamped SRI in site/index.html (styles.css=${cssSri.slice(0, 18)}..., app.js=${appSri.slice(0, 18)}...)`);
  process.exit(0);
}

const files = {};
for (const rel of TRACKED_FILES) {
  const full = path.join(SITE_DIR, rel);
  const bytes = fs.readFileSync(full);
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  const sri = "sha256-" + crypto.createHash("sha256").update(bytes).digest("base64");
  files[`/${rel}`] = {
    bytes: bytes.byteLength,
    sha256,
    sri,
  };
}

const manifest = {
  schema: "brave.new/integrity/v3",
  algorithm: "SHA-256",
  files,
};

fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
fs.writeFileSync(OUT_PATH, JSON.stringify(manifest, null, 2) + "\n", "utf8");
console.log(`Wrote deterministic SHA-256 integrity manifest (${TRACKED_FILES.length} files, SRI stamped) -> ${OUT_PATH}`);
