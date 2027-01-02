import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const SITE = path.join(ROOT, "site");
const WORKER_DIR = path.join(ROOT, "worker");

const HOSTED_BROWSER_FILES = [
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
  "sw.js",
  "manifest.webmanifest",
  "favicon.svg",
];

// Files permitted to contact Cloudflare DoH / Google DoH (and GitHub Releases for CLI OOB checks)
const DOH_ALLOWED_FILES = new Set([
  path.join(SITE, "agents.js"),
  path.join(SITE, "_headers"),
  path.join(WORKER_DIR, "src/index.ts"),
  path.join(ROOT, "scripts/cli-core.mjs"),
  path.join(SITE, "brave-cli.mjs"),
  path.join(ROOT, "supply-chain/verify-release-oob.mjs"),
]);

const GITHUB_API_ALLOWED_FILES = new Set([
  path.join(ROOT, "scripts/cli-core.mjs"),
  path.join(SITE, "brave-cli.mjs"),
  path.join(ROOT, "supply-chain/verify-release-oob.mjs"),
]);

// Files permitted to contact strictly loopback local AI servers (Ollama / LM Studio / MLX)
const LOOPBACK_AI_ALLOWED_FILES = new Set([
  path.join(SITE, "files.js"),
]);

const ALL_PROJECT_FILES = [
  ...HOSTED_BROWSER_FILES.map((f) => path.join(SITE, f)),
  path.join(SITE, "brave-new-local.html"),
  path.join(SITE, "brave-cli.mjs"),
  path.join(SITE, "_headers"),
  path.join(SITE, ".well-known/security.txt"),
  path.join(SITE, ".well-known/mcp/server-card.json"),
  path.join(ROOT, "LICENSE"),
  path.join(ROOT, "README.md"),
  path.join(ROOT, "scripts/cli-core.mjs"),
  path.join(ROOT, "scripts/vault-cli.mjs"),
  path.join(ROOT, "scripts/build-cli.mjs"),
  path.join(ROOT, "scripts/build-offline-app.mjs"),
  path.join(ROOT, "scripts/build-wasm.mjs"),
  path.join(ROOT, "scripts/gen-integrity.mjs"),
  path.join(ROOT, "protocol/argon2id.mjs"),
  path.join(ROOT, "protocol/x448.mjs"),
  path.join(ROOT, "protocol/xchacha20.mjs"),
  path.join(ROOT, "protocol/frodokem1344.mjs"),
  path.join(ROOT, "protocol/slh-dsa.mjs"),
  path.join(ROOT, "protocol/shamir.mjs"),
  path.join(ROOT, "protocol/safety-auth.mjs"),
  path.join(ROOT, "protocol/bne2-v2.mjs"),
  path.join(ROOT, "protocol/pivault2.mjs"),
  path.join(ROOT, "protocol/bne-store.mjs"),
  path.join(ROOT, "protocol/bne-tree.mjs"),
  path.join(ROOT, "protocol/bne-sync.mjs"),
  path.join(ROOT, "protocol/bne-webdav.mjs"),
  path.join(ROOT, "spec/BNE2-SPEC.md"),
  path.join(ROOT, "spec/PIVAULT2-SPEC.md"),
  path.join(ROOT, "spec/BRAVEFS-SPEC.md"),
  path.join(ROOT, "spec/CRYPTO-AGILITY-REGISTRY.md"),
  path.join(ROOT, "proofs/BraveNewProtocol.lean"),
  path.join(ROOT, "supply-chain/release-manifest.mjs"),
  path.join(ROOT, "supply-chain/verify-release-oob.mjs"),
  path.join(ROOT, ".github/workflows/release-attestation.yml"),
  path.join(WORKER_DIR, "src/index.ts"),
  path.join(WORKER_DIR, "src/agent-docs.ts"),
  path.join(WORKER_DIR, "src/blob-do.ts"),
  path.join(WORKER_DIR, "src/pubkey-do.ts"),
  path.join(WORKER_DIR, "src/env.ts"),
  path.join(WORKER_DIR, "wrangler.jsonc"),
];

test("Initial / payload budget: index.html + styles.css + app.js < 48 KB raw and < 15 KB gzipped, AVIF/WebP art & WASM within budget", () => {
  const initial = ["index.html", "styles.css", "app.js"];
  let rawBytes = 0;
  let gzBytes = 0;
  for (const f of initial) {
    const buf = fs.readFileSync(path.join(SITE, f));
    rawBytes += buf.byteLength;
    gzBytes += zlib.gzipSync(buf, { level: 9 }).byteLength;
  }
  assert.ok(rawBytes < 48000, `Initial / uncompressed payload ${rawBytes} B exceeds 48,000 B`);
  assert.ok(gzBytes < 15000, `Initial / gzipped payload ${gzBytes} B exceeds 15,000 B`);
  for (const art of ["art-seeds.webp", "art-seeds-dark.webp"]) {
    const b = fs.readFileSync(path.join(SITE, art));
    assert.ok(b.byteLength < 97280, `${art} (${b.byteLength} B) exceeds 95 KB budget`);
  }
  for (const avif of ["art-seeds.avif", "art-seeds-dark.avif"]) {
    const b = fs.readFileSync(path.join(SITE, avif));
    assert.ok(b.byteLength > 2000 && b.byteLength < 66560, `${avif} (${b.byteLength} B) exceeds 65 KB budget`);
  }
  for (const sm of ["art-seeds-sm.avif", "art-seeds-dark-sm.avif"]) {
    const b = fs.readFileSync(path.join(SITE, sm));
    assert.ok(b.byteLength > 1000 && b.byteLength < 30720, `${sm} (${b.byteLength} B) exceeds 30 KB budget`);
  }
  for (const removed of ["art-bloom.avif", "art-bloom-sm.avif", "art-bloom.webp", "art-bud.avif", "art-bud-sm.avif", "art-bud.webp"]) {
    assert.equal(fs.existsSync(path.join(SITE, removed)), false, `Removed art plate ${removed} must not exist`);
  }
  const wasm = fs.readFileSync(path.join(SITE, "crypto-accel.wasm"));
  assert.ok(wasm.byteLength > 500 && wasm.byteLength < 12288, `crypto-accel.wasm (${wasm.byteLength} B) exceeds 12 KB budget`);
});

test("Strict CSP hygiene: 0 inline style=, 0 inline <script>, 0 on*=, scoped DoH URLs only, 0 https:// in offline app", () => {
  const html = fs.readFileSync(path.join(SITE, "index.html"), "utf8");
  assert.equal(/\sstyle\s*=/i.test(html), false, "Inline style= found in index.html");
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "Inline <script> found in index.html");
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "Inline on*= handler found in index.html");

  for (const f of HOSTED_BROWSER_FILES) {
    const full = path.join(SITE, f);
    const s = fs.readFileSync(full, "utf8");
    let scrubbed = s
      .replace(/http:\/\/www\.w3\.org\/2000\/svg/g, "")
      .replace(/https:\/\/jhertner\.com/g, "")
      .replace(/https:\/\/brave\.new(?:\/og\.jpg|\/)?/g, "")
      .replace(/https:\/\/github\.com\/jonashertner\/brave-new/g, "");
    if (DOH_ALLOWED_FILES.has(full)) {
      scrubbed = scrubbed
        .replace(/https:\/\/cloudflare-dns\.com\/dns-query/g, "")
        .replace(/https:\/\/dns\.google\/resolve/g, "");
    }
    if (LOOPBACK_AI_ALLOWED_FILES.has(full)) {
      scrubbed = scrubbed
        .replace(/http:\/\/127\.0\.0\.1(?::\d+)?/g, "")
        .replace(/http:\/\/localhost(?::\d+)?/g, "");
    }
    assert.equal(/https?:\/\//i.test(scrubbed), false, `Disallowed URL found in site/${f}`);
  }

  // Standalone air-gapped brave-new-local.html must contain ZERO https:// URLs, connect-src 'none', JSON-LD manifest, data-brave-*, split/print & zero-knowledge inspector
  const localApp = fs.readFileSync(path.join(SITE, "brave-new-local.html"), "utf8");
  assert.ok(localApp.includes("connect-src 'none'"), "brave-new-local.html must enforce connect-src 'none'");
  assert.equal(/https:\/\//i.test(localApp), false, "brave-new-local.html must contain 0 https:// URLs");
  assert.ok(localApp.includes('id="brave-offline-manifest"'), "brave-new-local.html must embed JSON-LD offline manifest");
  assert.ok(localApp.includes('data-brave-edition="offline"'), "brave-new-local.html must expose data-brave-* attributes");
  assert.ok(localApp.includes('id="pane-split"'), "brave-new-local.html must expose offline Shamir/OTP split room");
  assert.ok(localApp.includes('id="print-recovery-sheet"'), "brave-new-local.html must support printable carbon-ink paper recovery cards");
  assert.ok(localApp.includes('id="open-inspect"'), "brave-new-local.html must support zero-knowledge offline file inspection");

  for (const full of ALL_PROJECT_FILES) {
    const s = fs.readFileSync(full, "utf8");
    const urls = s.match(/https?:\/\/[A-Za-z0-9./_-]+/gi) || [];
    const allowDoh = DOH_ALLOWED_FILES.has(full);
    const allowGhApi = GITHUB_API_ALLOWED_FILES.has(full);
    for (const u of urls) {
      const host = new URL(u).hostname.toLowerCase();
      if (host === "github.com") {
        assert.ok(
          u.startsWith("https://github.com/jonashertner/brave-new"),
          `Disallowed GitHub URL ${u} in ${path.relative(ROOT, full)}`
        );
      } else if (allowDoh && /^(cloudflare-dns\.com|dns\.google)$/i.test(host)) {
        continue;
      } else if (allowGhApi && host === "api.github.com") {
        continue;
      } else if (u === "https://a2a-protocol.org/rel/agent-card") {
        continue;
      } else {
        assert.match(
          host,
          /^(brave\.new|jhertner\.com|127\.0\.0\.1|localhost|www\.w3\.org|vault-blob\.internal|vault-pubkey\.internal|vault-quota\.internal)$/i,
          `Third-party external URL ${u} found in ${path.relative(ROOT, full)}`
        );
      }
    }
  }
});

test("Zero em/en dashes, zero user-facing Dropbox trademark, and zero commercial/product strings across project", () => {
  const banned = [
    /\u2014/,
    /\u2013/,
    /Brave New Cryptography/i,
    /\bstripe\b/i,
    /\/plus\b/i,
    /\/pqc-guide\b/i,
    /\/proximity\b/i,
    /Enterprise Tools/i,
    /Consumer & Commercial/i,
    /Formal Verification Lab/i,
    /billing\/portal/i,
    /checkout\/session/i,
  ];
  const internalDoFiles = new Set([
    path.join(WORKER_DIR, "src/index.ts"),
    path.join(WORKER_DIR, "src/pubkey-do.ts"),
    path.join(WORKER_DIR, "src/env.ts"),
    path.join(WORKER_DIR, "wrangler.jsonc"),
  ]);
  for (const full of ALL_PROJECT_FILES) {
    const rel = path.relative(ROOT, full);
    const content = fs.readFileSync(full, "utf8");
    for (const rx of banned) {
      assert.equal(rx.test(content), false, `Banned pattern ${rx} found in ${rel}`);
    }
    // Zero user-facing "Dropbox" anywhere outside backward-compatible DO binding identifiers
    const scrubbedDo = internalDoFiles.has(full)
      ? content.replace(/VAULT_DROPBOX_DO|VaultDropBoxDO/g, "")
      : content;
    assert.equal(/dropbox/i.test(scrubbedDo), false, `User-facing 'Dropbox' string found in ${rel}`);
  }
});

test("v1.0.0 Swiss Optical Instrument UX invariants: single drifting-seeds identity (light + darkroom negative), zero-jargon human controls, 50 MB limit, SRI, zero legacy v5-v8/Padme UI strings", () => {
  const html = fs.readFileSync(path.join(SITE, "index.html"), "utf8");
  const css = fs.readFileSync(path.join(SITE, "styles.css"), "utf8");
  const vcss = fs.readFileSync(path.join(SITE, "views.css"), "utf8");

  assert.match(html, /data-room="send"/);
  assert.match(html, /<h1 class="hero-title">Private by math\.<\/h1>/);
  assert.match(html, /<p class="hero-sub">Send a private note or file\.<\/p>/);
  assert.equal(/Seal any file or note inside your browser/.test(html), false, "3-line subtitle must be removed from hero");
  assert.match(html, /Drop files up to 50 MB, or choose files/);
  assert.match(html, /Seal &amp; copy link/);
  assert.match(html, /Save offline \.html/);
  assert.match(html, /Encrypted in browser · Hosted \(1 open\)/);
  assert.match(html, /Verify math →/);
  assert.match(html, /Prove it came from me/);
  assert.match(html, /Send directly device-to-device/);
  assert.match(html, /rel="preload" as="image" type="image\/avif" imagesrcset="\/art-seeds-sm\.avif 768w, \/art-seeds\.avif 1344w"/);
  assert.match(html, /\/art-seeds\.avif/);
  assert.match(html, /\/art-seeds-dark\.avif/);
  assert.match(html, /\/art-seeds\.webp/);
  assert.match(html, /\/art-seeds-dark\.webp/);
  assert.equal(/art-bloom|art-bud/.test(html + css), false, "Removed art-bloom/art-bud must not appear in HTML or CSS");
  assert.equal(/filter:\s*invert/.test(css), false, "Dark mode must use bespoke art-seeds-dark negative, never CSS filter: invert()");
  // 6 rooms + unified 4-tab floating frosted segmented capsule + bare eclipse theme icon + integrated bottom seam
  for (const id of ["mode-capsule", "tab-send", "tab-open", "tab-receive", "tab-files", "tab-verify", "tab-method", "view-send", "view-open", "view-receive", "view-files", "view-verify", "view-method", "spec-seam", "theme-toggle"]) {
    assert.ok(html.includes(`id="${id}"`), `Missing Swiss instrument element id="${id}"`);
  }
  assert.match(html, /class="seg-thumb"/);
  assert.match(html, /class="eclipse-svg"/);
  assert.match(html, /class="plate-seam"/);
  assert.equal(/class="mobile-dock"/.test(html), false, "Clunky edge-to-edge mobile-dock must be replaced by unified floating #mode-capsule");
  // Simplified zero-jargon human controls (dual-cipher & 5-family PQ on by default; single merged PQ signature toggle)
  for (const id of ["pass-gen", "kdf-64", "kdf-256", "sign-toggle", "p2p-toggle", "p2p-caption", "wire-proof-dialog", "qr-dialog"]) {
    assert.ok(html.includes(`id="${id}"`), `Missing v1.0.0 control id="${id}"`);
  }
  assert.equal(html.includes('id="dual-toggle"'), false, "Dual-cipher cascade is ON by default and must not show a checkbox");
  assert.equal(html.includes('id="sign-pq-toggle"'), false, "Signature checkboxes must be merged into single #sign-toggle");
  // Zero user-facing "Padme" in human UI files
  for (const uiFile of ["index.html", "app.js", "seal-flow.js", "open.js", "pq-drop.js", "p2p.js", "guide.js", "files.js"]) {
    const uiSrc = fs.readFileSync(path.join(SITE, uiFile), "utf8");
    assert.equal(/\bPadme\b/i.test(uiSrc), false, `User-facing 'Padme' jargon found in site/${uiFile}`);
  }
  // Zero legacy v5/v6/v7/v8/Wave marketing clutter in user-facing UI & README
  for (const cleanFile of [path.join(SITE, "index.html"), path.join(SITE, "app.js"), path.join(SITE, "guide.js"), path.join(SITE, "files.js"), path.join(SITE, "pq-drop.js"), path.join(SITE, "seal-flow.js"), path.join(SITE, "open.js"), path.join(ROOT, "README.md")]) {
    const src = fs.readFileSync(cleanFile, "utf8");
    assert.equal(/\b(v[5678]|[5678]\.0\.0|Wave\s+1\d\d)\b/i.test(src), false, `Legacy version/Wave string found in ${path.relative(ROOT, cleanFile)}`);
  }
  assert.match(vcss, /\.copy-bar/);
  assert.match(vcss, /\.tool-grid/);
  // Zero unsolicited WebRTC in app.js (only lazy-loaded inside site/p2p.js)
  const appSrc = fs.readFileSync(path.join(SITE, "app.js"), "utf8");
  assert.equal(/RTCPeerConnection/.test(appSrc), false, "app.js MUST NEVER instantiate RTCPeerConnection directly");
  // Regression guard: modern Chromium/Node Blob.prototype.bytes() is a truthy Function; app.js MUST check instanceof Uint8Array
  assert.match(appSrc, /f\.bytes instanceof Uint8Array/, "app.js must guard f.bytes with instanceof Uint8Array against Blob.prototype.bytes()");
  // Full-bleed floating canvas footer links + About brave.new trigger & modal
  assert.equal(/Made with /.test(html), false, "Footer 'Made with' must be replaced by About brave.new trigger");
  assert.ok(html.includes('id="about-btn"'), 'Missing id="about-btn" in site/index.html');
  assert.match(html, /About brave\.new/);
  assert.ok(html.includes('id="about-dialog"'), 'Missing id="about-dialog" in site/index.html');
  assert.match(html, /https:\/\/github\.com\/jonashertner\/brave-new/);
  assert.match(html, /href="\/brave-new-local\.html"/);
  assert.match(html, /href="\/proofs"/);

  // Zero-scroll 100svh layout rule + pure silver-gelatin monochrome palette
  assert.match(css, /100svh/);
  for (const hex of ["#ECECEA", "#0B0B0A", "#52524F", "#0E0E0D", "#1A5C4B", "#9A2E22", "#070707", "#F0F0EC", "#9C9C97", "#EDEDEA", "#76BFA7"]) {
    assert.ok(css.includes(hex), `Missing silver-gelatin token ${hex} in site/styles.css`);
  }
  for (const old of ["#65EB8A", "#F5EC5E", "#B6A6F5", "optical-canvas", "led-display"]) {
    assert.equal(css.includes(old) || html.includes(old), false, `Obsolete element ${old} must not exist`);
  }

  assert.match(css, /:focus-visible/);
  assert.match(html, /og:image" content="https:\/\/brave\.new\/og\.jpg"/);
  assert.match(html, /twitter:card" content="summary_large_image"/);
  assert.match(html, /apple-touch-icon\.png/);
  assert.match(html, /manifest\.webmanifest/);

  // Verify exact SRI integrity="sha256-..." on /styles.css and /app.js matching integrity.json
  const manifest = JSON.parse(fs.readFileSync(path.join(SITE, ".well-known", "integrity.json"), "utf8"));
  assert.ok(html.includes(`href="/styles.css" integrity="${manifest.files["/styles.css"].sri}"`), "Missing or mismatched SRI on /styles.css");
  assert.ok(html.includes(`src="/app.js" integrity="${manifest.files["/app.js"].sri}"`), "Missing or mismatched SRI on /app.js");

  // WCAG 2.2 AAA + Print-ready safe receipts + Two-channel Link & Code split + P2P firewall fallback
  assert.match(html, /class="skip-link">Skip to composer<\/a>/);
  assert.match(css, /prefers-contrast:\s*more/);
  assert.match(css, /forced-colors:\s*active/);
  assert.match(css, /@media print/);
  assert.match(vcss, /@media print/);
  assert.match(vcss, /prefers-contrast:\s*more/);
  assert.match(vcss, /forced-colors:\s*active/);
  assert.match(appSrc, /ArrowDown/);
  assert.match(appSrc, /ArrowUp/);
  assert.match(appSrc, /Home/);
  assert.match(appSrc, /End/);
  assert.match(appSrc, /wireDlg\._ret/);
  // Verify SW controllerchange auto-reload + reg.update() in app.js
  assert.match(appSrc, /controllerchange/);
  assert.match(appSrc, /\.update\??\./);
  const sealFlowSrc = fs.readFileSync(path.join(SITE, "seal-flow.js"), "utf8");
  assert.match(sealFlowSrc, /Send link &amp; code separately/);
  assert.match(sealFlowSrc, /Copy link/);
  assert.match(sealFlowSrc, /Copy code/);
  assert.match(sealFlowSrc, /qrDlg\._ret/);
  const p2pSrc = fs.readFileSync(path.join(SITE, "p2p.js"), "utf8");
  assert.match(p2pSrc, /P2P_ICE_TIMEOUT_MS = 15000/);
  assert.match(p2pSrc, /Direct connection was blocked by a strict network firewall/);
  assert.match(p2pSrc, /iceconnectionstatechange/);
});

test("Open-source repo files (MIT LICENSE, .gitignore, README.md) and PWA / social assets are valid", () => {
  const lic = fs.readFileSync(path.join(ROOT, "LICENSE"), "utf8");
  assert.match(lic, /MIT License/);
  assert.match(lic, /Copyright \(c\) 2026 Jonas Hertner/);

  const gi = fs.readFileSync(path.join(ROOT, ".gitignore"), "utf8");
  assert.match(gi, /node_modules/);
  assert.match(gi, /\.wrangler/);

  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  assert.match(readme, /integrity\.json/);
  assert.match(readme, /brave-new-local\.html/);
  assert.match(readme, /brave-cli\.mjs/);
  assert.match(readme, /X448/);
  assert.match(readme, /Shamir/i);

  // Verify site/_headers matches strict v1.0.0 CSP (wasm-unsafe-eval + scoped DoH + loopback local AI connect-src), Early Hints & edge caching rules
  const hdrs = fs.readFileSync(path.join(SITE, "_headers"), "utf8");
  assert.match(hdrs, /default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https:\/\/cloudflare-dns\.com https:\/\/dns\.google http:\/\/127\.0\.0\.1:\* http:\/\/localhost:\*; manifest-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';/);
  assert.match(hdrs, /Link: <\/styles\.css>; rel=preload; as=style; integrity="sha256-[A-Za-z0-9+\/=]{43,44}", <\/art-seeds\.avif>; rel=preload; as=image, <\/api\/openapi\.json>; rel="service-desc", <\/llms\.txt>; rel="describedby", <\/\.well-known\/agent\.json>; rel="https:\/\/a2a-protocol\.org\/rel\/agent-card"/);
  assert.match(hdrs, /Strict-Transport-Security: max-age=31536000; includeSubDomains; preload/);
  assert.match(hdrs, /Referrer-Policy: no-referrer/);
  assert.match(hdrs, /Permissions-Policy: camera=\(\), microphone=\(\), geolocation=\(\)/);
  assert.equal(hdrs.includes("interest-cohort"), false, "Deprecated interest-cohort must be removed from Permissions-Policy");
  assert.match(hdrs, /Service-Worker-Allowed: \//);
  assert.match(hdrs, /Content-Disposition: attachment; filename="brave-new-local\.html"/);
  for (const media of ["/art-seeds.avif", "/art-seeds-sm.avif", "/art-seeds.webp", "/art-seeds-dark.avif", "/art-seeds-dark-sm.avif", "/art-seeds-dark.webp", "/crypto-accel.wasm", "/og.jpg", "/icon-192.png", "/icon-512.png", "/apple-touch-icon.png", "/favicon.svg"]) {
    assert.ok(hdrs.includes(media), `Missing ${media} cache block in site/_headers`);
  }

  // Verify security.txt zero-knowledge & opaque-ID contacts
  const secTxt = fs.readFileSync(path.join(SITE, ".well-known", "security.txt"), "utf8");
  assert.match(secTxt, /https:\/\/github\.com\/jonashertner\/brave-new\/security\/advisories/);
  assert.match(secTxt, /https:\/\/jhertner\.com/);
  assert.match(secTxt, /PIVAULT2/);

  // Verify site/guide.js 3-tab Method room + About brave.new dialog content
  const guideSrc = fs.readFileSync(path.join(SITE, "guide.js"), "utf8");
  assert.match(guideSrc, /two independent ciphers/);
  assert.match(guideSrc, /mountMethodRoom/);
  assert.match(guideSrc, /renderAboutDialog/);
  assert.match(guideSrc, /https:\/\/jhertner\.com/);

  // Validate manifest.webmanifest schema including PWA share_target & file_handlers
  const manifest = JSON.parse(fs.readFileSync(path.join(SITE, "manifest.webmanifest"), "utf8"));
  assert.equal(manifest.name, "brave.new");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.display, "standalone");
  assert.equal(manifest.background_color, "#ECECEA");
  assert.equal(manifest.theme_color, "#ECECEA");
  assert.deepEqual(manifest.icons.map((i) => i.src), ["/icon-192.png", "/icon-512.png"]);
  assert.equal(manifest.share_target.action, "/_share-target");
  assert.equal(manifest.share_target.method, "POST");
  assert.equal(manifest.share_target.enctype, "multipart/form-data");
  assert.equal(manifest.share_target.params.title, "title");
  assert.equal(manifest.share_target.params.text, "text");
  assert.equal(manifest.share_target.params.url, "url");
  assert.deepEqual(manifest.share_target.params.files, [{ name: "files", accept: ["*/*"] }]);
  assert.equal(manifest.file_handlers[0].action, "/");
  assert.deepEqual(manifest.file_handlers[0].accept["application/octet-stream"], [".bne2", ".pivault", ".bravefs"]);

  // Verify PNG IHDR dimensions for apple-touch-icon (180x180), icon-192 (192x192), icon-512 (512x512)
  for (const [fn, sz] of [["apple-touch-icon.png", 180], ["icon-192.png", 192], ["icon-512.png", 512]]) {
    const b = fs.readFileSync(path.join(SITE, fn));
    assert.deepEqual([...b.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], `${fn} invalid PNG signature`);
    assert.equal(b.readUInt32BE(16), sz, `${fn} width mismatch`);
    assert.equal(b.readUInt32BE(20), sz, `${fn} height mismatch`);
  }

  // Verify JPEG signature & SOF dimensions (1200x630) for og.jpg
  const og = fs.readFileSync(path.join(SITE, "og.jpg"));
  assert.equal(og[0], 0xff);
  assert.equal(og[1], 0xd8);
  let off = 2, ogW = 0, ogH = 0;
  while (off + 9 < og.length) {
    if (og[off] !== 0xff) break;
    const marker = og[off + 1];
    const segLen = og.readUInt16BE(off + 2);
    if (marker === 0xc0 || marker === 0xc2) {
      ogH = og.readUInt16BE(off + 5);
      ogW = og.readUInt16BE(off + 7);
      break;
    }
    off += 2 + segLen;
  }
  assert.equal(ogW, 1200, "og.jpg width must be 1200");
  assert.equal(ogH, 630, "og.jpg height must be 630");
});

test("About brave.new button & modal exist in hosted and offline editions in plain everyday English (zero jargon/buzzwords, zero offline URLs)", () => {
  const html = fs.readFileSync(path.join(SITE, "index.html"), "utf8");
  const guideSrc = fs.readFileSync(path.join(SITE, "guide.js"), "utf8");
  const localApp = fs.readFileSync(path.join(SITE, "brave-new-local.html"), "utf8");

  // Extract ONLY the About modal sections from guide.js and brave-new-local.html for strict zero-jargon / zero-buzzword checks
  const aboutFnMatch = /export function renderAboutDialog[\s\S]*?\n\}\n/.exec(guideSrc);
  assert.ok(aboutFnMatch, "renderAboutDialog must exist in site/guide.js");
  const hostedAbout = aboutFnMatch[0];
  const offlineAboutMatch = /<dialog id="about-dialog"[\s\S]*?<\/dialog>/.exec(localApp);
  assert.ok(offlineAboutMatch, "Offline #about-dialog must exist in site/brave-new-local.html");
  const offlineAbout = offlineAboutMatch[0];

  // Hosted edition: lightweight button + empty dialog in index.html; lazy content in guide.js
  assert.ok(html.includes('id="about-btn"'));
  assert.ok(html.includes('id="about-dialog"'));
  assert.equal(/Made with /.test(html), false);
  for (const rx of [
    /free tool for sending and keeping private notes and files, for people and for software/,
    /Why it exists/,
    /future quantum computers/,
    /software assistants for real work with sensitive files/,
    /Where your files go/,
    /Standard links \(Send\)/,
    /Cloudflare's servers/,
    /Cloudflare still briefly sees your network address/,
    /Offline files/,
    /Direct device-to-device/,
    /relay server used to connect them can see the network addresses/,
    /Receiving links/,
    /Private file system \(Files\)/,
    /Keeping and organizing private files/,
    /Check it yourself/,
    /MIT license/,
    /Jonas Hertner/,
    /https:\/\/jhertner\.com/,
  ]) {
    assert.match(hostedAbout, rx, `Hosted About modal in site/guide.js missing ${rx}`);
  }

  // Offline edition: About button + dialog inline, exact plain human prose, plain jhertner.com, ZERO https:// URLs
  assert.ok(localApp.includes('id="about-btn"'));
  assert.ok(localApp.includes('id="about-dialog"'));
  assert.match(localApp, /About brave\.new/);
  assert.equal(/Made with /.test(localApp), false, "Offline footer 'Made with' must be replaced by About brave.new");
  for (const rx of [
    /free tool for sending and keeping private notes and files, for people and for software/,
    /Why it exists/,
    /future quantum computers/,
    /Where your files go/,
    /Cloudflare's servers/,
    /Private file system \(Files\)/,
    /Keeping and organizing private files/,
    /Check it yourself/,
    /Made by Jonas Hertner \(jhertner\.com\) · MIT open source/,
  ]) {
    assert.match(offlineAbout, rx, `Offline About modal in site/brave-new-local.html missing ${rx}`);
  }
  assert.equal(/https:\/\//i.test(localApp), false, "Offline brave-new-local.html must contain 0 https:// URLs");

  // Strict zero-jargon / zero-buzzword / zero-mannered-prose guard inside BOTH About modals
  const forbiddenInAbout = [
    /Durable Objects/i,
    /\bR2\b/,
    /WebRTC/i,
    /\bSTUN\b/,
    /5-family/i,
    /PIVAULT/i,
    /\bMCP\b/,
    /DNSSEC/i,
    /SHA-256/i,
    /post-quantum/i,
    /sovereign/i,
    /future-proof/i,
    /effortless/i,
    /zero-knowledge/i,
    /as-secure-as-math-allows/i,
    /sealed envelope/i,
    /obscurity/i,
    /yesterday's assumptions/i,
  ];
  for (const rx of forbiddenInAbout) {
    assert.equal(rx.test(hostedAbout), false, `Jargon/buzzword ${rx} must not appear in hosted About modal`);
    assert.equal(rx.test(offlineAbout), false, `Jargon/buzzword ${rx} must not appear in offline About modal`);
  }
});

test("Service Worker site/sw.js NEVER caches /api/*, /s/*, /to/*, /p/*, /mcp; intercepts POST /_share-target 100% locally with 0 network", async () => {
  const vm = await import("node:vm");
  const swSrc = fs.readFileSync(path.join(SITE, "sw.js"), "utf8");
  const listeners = {};
  const cacheStore = new Map();
  let networkFetchCount = 0;
  const fakeCache = {
    async addAll(list) { for (const p of list) cacheStore.set(p, new Response(`cached:${p}`, { status: 200 })); },
    async match(req) { const u = typeof req === "string" ? req : new URL(req.url).pathname; return cacheStore.get(u); },
    async put(req, res) { const u = typeof req === "string" ? req : new URL(req.url).pathname; cacheStore.set(u, res); },
  };
  const sandbox = {
    URL, Response, Set, Map, Promise, Uint8Array, TextEncoder, Date, Math, JSON, crypto: globalThis.crypto,
    caches: { open: async () => fakeCache, keys: async () => [], delete: async () => true },
    fetch: async () => { networkFetchCount++; throw new Error("Offline"); },
    self: {
      location: { origin: "https://brave.new" },
      addEventListener(ev, fn) { listeners[ev] = fn; },
      skipWaiting: async () => {},
      clients: { claim: async () => {} },
    },
  };
  vm.runInNewContext(swSrc, sandbox);

  let installP = null;
  listeners.install({ waitUntil(p) { installP = p; } });
  await installP;
  assert.ok(cacheStore.has("/index.html"));
  assert.ok(cacheStore.has("/files.js"));
  assert.ok(cacheStore.has("/bravefs-browser.js"));
  assert.ok(cacheStore.has("/spec/bravefs"));
  assert.ok(cacheStore.has("/art-seeds.avif"));
  assert.ok(cacheStore.has("/art-seeds-dark.avif"));
  assert.ok(cacheStore.has("/art-seeds.webp"));
  assert.ok(cacheStore.has("/art-seeds-dark.webp"));
  assert.ok(cacheStore.has("/crypto-accel.wasm"));
  assert.ok(cacheStore.has("/frodokem1344.js"));
  assert.ok(cacheStore.has("/slh-dsa.js"));
  assert.ok(cacheStore.has("/xchacha20.js"));
  assert.ok(cacheStore.has("/x448.js"));
  assert.ok(cacheStore.has("/shamir.js"));
  assert.ok(cacheStore.has("/safety-auth.js"));
  assert.ok(cacheStore.has("/p2p.js"));
  assert.ok(cacheStore.has("/.well-known/integrity.json"));

  const forbidden = [
    ["GET", "https://brave.new/api/v1/blobs/abcdefghijkl1234/meta"],
    ["POST", "https://brave.new/api/v1/blobs"],
    ["POST", "https://brave.new/api/v1/blobs/abcdefghijkl1234/claim"],
    ["POST", "https://brave.new/api/v1/p2p"],
    ["GET", "https://brave.new/s/abcdefghijkl1234"],
    ["GET", "https://brave.new/to/abcdefghijkl1234"],
    ["GET", "https://brave.new/p/p2p_0123456789abcdef0123456789abcdef"],
    ["POST", "https://brave.new/mcp"],
    ["GET", "https://brave.new/mcp"],
    ["GET", "https://evil.example/index.html"],
  ];
  for (const [method, url] of forbidden) {
    let responded = false;
    listeners.fetch({
      request: { method, url, mode: "cors" },
      respondWith() { responded = true; },
    });
    assert.equal(responded, false, `sw.js MUST NEVER intercept ${method} ${url}`);
  }

  // 100% local POST /_share-target interception (ZERO network requests, one-time handoff & wipe!)
  const fd = new FormData();
  fd.append("title", "Shared Brief");
  fd.append("text", "Confidential paragraph");
  fd.append("url", "https://example.invalid/ref");
  fd.append("files", new File([new TextEncoder().encode("binary-attachment-bytes")], "report.bin", { type: "application/octet-stream" }));
  let shareRespP = null;
  listeners.fetch({
    request: { method: "POST", url: "https://brave.new/_share-target", formData: async () => fd },
    respondWith(p) { shareRespP = p; },
  });
  assert.ok(shareRespP, "sw.js MUST intercept POST /_share-target locally");
  const shareResp = await shareRespP;
  assert.equal(shareResp.status, 303);
  const loc = shareResp.headers.get("location");
  assert.match(loc, /^\/\?shared=[0-9a-f]{32}$/);
  assert.equal(networkFetchCount, 0, "POST /_share-target MUST make ZERO network requests");

  const token = loc.slice("/?shared=".length);
  let handoffP = null;
  listeners.fetch({
    request: { method: "GET", url: `https://brave.new/_share-handoff/${token}` },
    respondWith(p) { handoffP = p; },
  });
  assert.ok(handoffP, "sw.js MUST serve GET /_share-handoff/<token> locally");
  const handoffRes = await handoffP;
  assert.equal(handoffRes.status, 200);
  const handoffBytes = new Uint8Array(await handoffRes.arrayBuffer());
  const metaLen = ((handoffBytes[0] << 24) | (handoffBytes[1] << 16) | (handoffBytes[2] << 8) | handoffBytes[3]) >>> 0;
  const meta = JSON.parse(new TextDecoder().decode(handoffBytes.subarray(4, 4 + metaLen)));
  assert.equal(meta.title, "Shared Brief");
  assert.equal(meta.text, "Confidential paragraph");
  assert.equal(meta.url, "https://example.invalid/ref");
  assert.equal(meta.files.length, 1);
  assert.equal(meta.files[0].name, "report.bin");
  assert.equal(new TextDecoder().decode(handoffBytes.subarray(4 + metaLen)), "binary-attachment-bytes");
  assert.equal(networkFetchCount, 0, "GET /_share-handoff MUST make ZERO network requests");

  // One-time read & wipe: second read MUST return 404!
  let handoffP2 = null;
  listeners.fetch({
    request: { method: "GET", url: `https://brave.new/_share-handoff/${token}` },
    respondWith(p) { handoffP2 = p; },
  });
  assert.equal((await handoffP2).status, 404, "Share handoff MUST wipe after first read");

  let offlineResp = null;
  listeners.fetch({
    request: { method: "GET", url: "https://brave.new/", mode: "navigate" },
    respondWith(p) { offlineResp = p; },
  });
  assert.ok(offlineResp, "sw.js should handle offline GET /");
  const resolved = await offlineResp;
  assert.equal(resolved.status, 200);
  assert.match(await resolved.text(), /cached:\//);

  // Verify Network-First online fresh fetch & cache purge of legacy "brave-new-v1" on activate
  sandbox.fetch = async () => new Response("fresh-v1.0.0-html", { status: 200 });
  let onlineResp = null;
  listeners.fetch({
    request: { method: "GET", url: "https://brave.new/", mode: "navigate" },
    respondWith(p) { onlineResp = p; },
  });
  assert.equal(await (await onlineResp).text(), "fresh-v1.0.0-html", "sw.js MUST serve fresh network response when online (Network-First)");

  const deletedCaches = [];
  sandbox.caches.keys = async () => ["brave-new-v1", "brave-new-v1.0.0-r2", "brave-new-v1.0.0-r3", "brave-new-v1.0.0-r4", "brave-new-v1.0.0-r5", "brave-new-v1.0.0-r6", "brave-new-v1.0.1-r1", "brave-new-v2.0.0-r1", "brave-new-v2.0.1-r1", "brave-new-v2.0.2-r1", "brave-new-v2.0.3-r1", "brave-new-v2.0.4-r1", "brave-new-v2.0.5-r1"];
  sandbox.caches.delete = async (k) => { deletedCaches.push(k); return true; };
  let actP = null;
  listeners.activate({ waitUntil(p) { actP = p; } });
  await actP;
  assert.deepEqual(deletedCaches, ["brave-new-v1", "brave-new-v1.0.0-r2", "brave-new-v1.0.0-r3", "brave-new-v1.0.0-r4", "brave-new-v1.0.0-r5", "brave-new-v1.0.0-r6", "brave-new-v1.0.1-r1", "brave-new-v2.0.0-r1", "brave-new-v2.0.1-r1", "brave-new-v2.0.2-r1", "brave-new-v2.0.3-r1", "brave-new-v2.0.4-r1"], "sw.js activate MUST purge legacy caches");
});

test("Deterministic SHA-256 integrity manifest matches every shipped asset on disk (47/47)", () => {
  const manifestPath = path.join(SITE, ".well-known", "integrity.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.schema, "brave.new/integrity/v3");
  assert.equal(manifest.algorithm, "SHA-256");

  const expectedKeys = [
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
    "/qr.js",
    "/offline-envelope.js",
    "/pq-drop.js",
    "/crypto-engine.js",
    "/pivault-v2-ext.js",
    "/pivault2.js",
    "/brave-new-local.html",
    "/brave-cli.mjs",
    "/favicon.svg",
    "/apple-touch-icon.png",
    "/icon-192.png",
    "/icon-512.png",
    "/og.jpg",
    "/manifest.webmanifest",
    "/sw.js",
    "/art-seeds.avif",
    "/art-seeds-sm.avif",
    "/art-seeds.webp",
    "/art-seeds-dark.avif",
    "/art-seeds-dark-sm.avif",
    "/art-seeds-dark.webp",
    "/robots.txt",
    "/.well-known/agent.json",
    "/.well-known/mcp/server-card.json",
  ];
  assert.equal(Object.keys(manifest.files).length, 47);
  for (const key of expectedKeys) {
    const entry = manifest.files[key];
    assert.ok(entry, `Missing ${key} in integrity.json`);
    const bytes = fs.readFileSync(path.join(SITE, key.slice(1)));
    assert.equal(entry.bytes, bytes.byteLength);
    assert.equal(entry.sha256, crypto.createHash("sha256").update(bytes).digest("hex"));
    assert.equal(entry.sri, "sha256-" + crypto.createHash("sha256").update(bytes).digest("base64"));
  }
});

test("wrangler.jsonc preserves exact Cloudflare production bindings and targeted run_worker_first CDN offload", () => {
  const raw = fs.readFileSync(path.join(WORKER_DIR, "wrangler.jsonc"), "utf8");
  const stripped = raw.replace(/^\s*\/\/.*$/gm, "");
  const cfg = JSON.parse(stripped);
  assert.equal(cfg.name, "brave-new-vault");
  assert.deepEqual(cfg.routes, [{ pattern: "brave.new", custom_domain: true }]);
  assert.deepEqual(cfg.assets.run_worker_first, ["/", "/s/*", "/to/*", "/p/*", "/api/*", "/mcp", "/llms.txt", "/SKILL.md", "/.well-known/*", "/spec/*", "/proofs"]);
  assert.equal(cfg.r2_buckets[0].binding, "VAULT_BLOBS");
  assert.equal(cfg.r2_buckets[0].bucket_name, "brave-new-vault-blobs");
  assert.deepEqual(
    cfg.durable_objects.bindings.map((b) => [b.name, b.class_name]),
    [
      ["VAULT_BLOB_DO", "VaultBlobDO"],
      ["VAULT_DROPBOX_DO", "VaultDropBoxDO"],
      ["VAULT_QUOTA_DO", "VaultQuotaDO"],
    ]
  );
  assert.equal(cfg.observability?.redact_query_string, true);
  assert.equal(cfg.observability?.logs?.invocation_logs, false);
  assert.equal(cfg.observability?.traces?.enabled, false);
  assert.equal(cfg.kv_namespaces[0].binding, "VAULT_ACCOUNTS");
  assert.equal(cfg.kv_namespaces[0].id, "cac1eaa647c741ae9fa1fca829a9fc8f");
  assert.deepEqual(cfg.migrations.map((m) => m.tag), ["v1", "v2"]);
  assert.deepEqual(Object.keys(cfg.vars), ["MAX_BLOB_BYTES"]);
  assert.equal(cfg.vars.MAX_BLOB_BYTES, "62914560");
});
