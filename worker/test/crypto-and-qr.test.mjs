import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import {
  BNE2_HEADER_BYTES,
  PADME_MIN_BYTES,
  base64UrlEncode,
  decodeUnlockCode,
  encodeUnlockCode,
  openSymmetric,
  packEnvelope,
  padmeLength,
  parseShareFragment,
  sanitizeFilename,
  sealSymmetric,
  unpackEnvelope,
} from "../../site/bne2.js";
import { formatSealCode, renderSealSvg } from "../../site/seal-art.js";
import {
  buildOfflineHtml,
  extractOfflinePayloadFromHtml,
} from "../../site/offline-envelope.js";
import {
  QR_VERSIONS_M,
  computeFormatBitsM,
  computeVersionBits,
  encodeQrMatrix,
  renderQrSvg,
} from "../../site/qr.js";
import { runLiveSelfTest, verifyDnssecOutOfBand, verifyLiveIntegrity } from "../../site/agents.js";
import { isSafeRasterImage, looksLikeCodeOrSecret, mountOpenView, safeDownloadMime } from "../../site/open.js";
import * as engine from "../../site/crypto-engine.js";
import * as ext from "../../site/pivault-v2-ext.js";
import * as pivault2 from "../../site/pivault2.js";
import * as protoBne2 from "../../protocol/bne2-v2.mjs";
import * as x448 from "../../site/x448.js";
import * as shamir from "../../site/shamir.js";
import * as safetyAuth from "../../site/safety-auth.js";
import * as p2p from "../../site/p2p.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "../../site");
const ENC = new TextEncoder();
const DEC = new TextDecoder();

function randBytes(n) {
  const out = new Uint8Array(n);
  for (let off = 0; off < n; off += 65536) {
    crypto.getRandomValues(out.subarray(off, Math.min(n, off + 65536)));
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. Padme Padding, BNP2 Envelopes & BNE2 Chunked CMT-4 AES-256-GCM
// ---------------------------------------------------------------------------

test("Padme length-hiding buckets hide short message lengths and grow sublinearly", () => {
  const a = packEnvelope({ note: "yes" });
  const b = packEnvelope({ note: "no" });
  const c = packEnvelope({ note: "meeting at 09:00 tomorrow" });
  assert.equal(a.byteLength, PADME_MIN_BYTES);
  assert.equal(b.byteLength, PADME_MIN_BYTES);
  assert.equal(c.byteLength, PADME_MIN_BYTES);

  for (const n of [1, 10, 255, 256, 257, 1000, 4097, 65536, 200000]) {
    const p = padmeLength(n);
    assert.ok(p >= n, `padmeLength(${n}) must be >= ${n}`);
    assert.ok(p <= n * 1.15 + 16, `padmeLength(${n}) overhead unexpectedly large: ${p}`);
  }

  const tampered = new Uint8Array(a);
  tampered[tampered.byteLength - 1] = 1;
  assert.throws(() => unpackEnvelope(tampered), /padding/i);
});

test("BNE2 round-trip: multi-file multi-chunk (>140 KiB), CMT-4, and 1-bit tamper rejection", async () => {
  const f1 = randBytes(90000);
  const f2 = randBytes(55000);
  const packed = packEnvelope({
    note: "Confidential brief with Unicode: Zurich / Genf",
    files: [
      { name: "brief.pdf", type: "application/pdf", bytes: f1 },
      { name: "photo.png", type: "image/png", bytes: f2 },
    ],
  });

  const sealed = await sealSymmetric(packed);
  assert.ok(sealed.chunks >= 3, `expected >= 3 chunks, got ${sealed.chunks}`);
  assert.equal(sealed.keyBytes.byteLength, 32);

  const plain = await openSymmetric(sealed.ciphertext, { keyBytes: sealed.keyBytes });
  const unpacked = unpackEnvelope(plain);
  assert.equal(unpacked.note, "Confidential brief with Unicode: Zurich / Genf");
  assert.equal(unpacked.files.length, 2);
  assert.deepEqual(unpacked.files[0].bytes, f1);
  assert.deepEqual(unpacked.files[1].bytes, f2);

  // Wrong key rejected at CMT-4 commitment
  await assert.rejects(() => openSymmetric(sealed.ciphertext, { keyBytes: randBytes(32) }), /key/i);

  // 1-bit ciphertext tamper rejected
  const flipCt = new Uint8Array(sealed.ciphertext);
  flipCt[BNE2_HEADER_BYTES + 12] ^= 0x01;
  await assert.rejects(() => openSymmetric(flipCt, { keyBytes: sealed.keyBytes }), /Authentication failed/i);

  // 1-bit header tamper rejected
  const flipHdr = new Uint8Array(sealed.ciphertext);
  flipHdr[30] ^= 0x80;
  await assert.rejects(() => openSymmetric(flipHdr, { keyBytes: sealed.keyBytes }), /Authentication failed/i);

  // Trailing byte & truncation rejected
  const trailing = new Uint8Array(sealed.ciphertext.byteLength + 1);
  trailing.set(sealed.ciphertext, 0);
  await assert.rejects(() => openSymmetric(trailing, { keyBytes: sealed.keyBytes }), /trailing/i);
  await assert.rejects(() => openSymmetric(sealed.ciphertext.subarray(0, sealed.ciphertext.byteLength - 40), { keyBytes: sealed.keyBytes }), /Authentication failed/i);
});

test("BNE2 v2.0 passphrase protection (Argon2id Flag 0x04 + legacy PBKDF2-SHA256 read compat) and Crockford Base32 unlock codes", async () => {
  const packed = packEnvelope({ note: "Passphrase secret 2026" });
  const sealed = await sealSymmetric(packed, { passphrase: "alpha bravo charlie delta" });
  assert.equal((sealed.flags & 4) !== 0, true, "default passphrase mode must set Flag 0x04 Argon2id");
  assert.equal((sealed.flags & 8) !== 0, true, "default BNE2 mode must set Flag 0x08 Dual-Cipher Cascade");
  assert.equal(sealed.kdfProfile, 1);
  const frag = parseShareFragment(`#p.${base64UrlEncode(sealed.keyBytes)}`);
  assert.equal(frag.mode, "sym");
  assert.equal(frag.passphraseRequired, true);

  // Interop check: protocol/bne2-v2.mjs opens site/bne2.js ciphertext bit-for-bit!
  const ok = await openSymmetric(sealed.ciphertext, { keyBytes: frag.keyBytes, passphrase: "alpha bravo charlie delta" });
  assert.equal(unpackEnvelope(ok).note, "Passphrase secret 2026");
  const okProto = await protoBne2.openBne2(sealed.ciphertext, { keyBytes: frag.keyBytes, passphrase: "alpha bravo charlie delta" });
  assert.equal(unpackEnvelope(okProto).note, "Passphrase secret 2026");
  await assert.rejects(() => openSymmetric(sealed.ciphertext, { keyBytes: frag.keyBytes, passphrase: "wrong" }), /Incorrect passphrase/i);

  // Legacy PBKDF2-SHA256 backward compatibility
  const sealedPb = await sealSymmetric(packed, { passphrase: "legacy-pbkdf2-password", kdf: "pbkdf2" });
  assert.equal((sealedPb.flags & 4) === 0, true);
  const okPb = await openSymmetric(sealedPb.ciphertext, { keyBytes: sealedPb.keyBytes, passphrase: "legacy-pbkdf2-password" });
  assert.equal(unpackEnvelope(okPb).note, "Passphrase secret 2026");

  const key = randBytes(32);
  const code = encodeUnlockCode(key);
  assert.equal(code.split("-").length, 13);
  assert.deepEqual(decodeUnlockCode(code.toLowerCase().replace(/-/g, " ").replace(/0/g, "o").replace(/1/g, "l")), key);
});

// ---------------------------------------------------------------------------
// 2. Post-Quantum PIVAULT2 (0x0201 / 0x0202, CMT-4, blinded rtag, PIVSENC2) & PIVAULT1 Compat
// ---------------------------------------------------------------------------

test("Post-Quantum PIVAULT2 (0x0201 / 0x0202, CMT-4, blinded rtag, PIVSENC2) + legacy PIVAULT1 / PIVSENC1 backward compat", async () => {
  const seed = engine.randomBytes(32);
  const kp = engine.pivaultKeyGenFromSeed(seed);
  const paper = engine.formatSeedPaperKey(seed, kp.fingerprint);
  const parsed = engine.parseSeedPaperKey(paper.line);
  assert.equal(parsed.ok, true);
  const restored = engine.pivaultKeyGenFromSeed(parsed.seed);
  assert.equal(restored.fingerprint, kp.fingerprint);
  assert.deepEqual(restored.secFile, kp.secFile);

  const payload = packEnvelope({
    note: "Post-quantum confidential delivery",
    files: [{ name: "evidence.bin", type: "application/octet-stream", bytes: randBytes(4096) }],
  });

  // PIVAULT2 Suite 0x0201 (CMT-4 + blinded rtag unlinkability)
  const enc201a = await pivault2.pivault2Encrypt(kp.pubFile, payload, { cryptoEngine: engine });
  const enc201b = await pivault2.pivault2Encrypt(kp.pubFile, payload, { cryptoEngine: engine });
  assert.equal(enc201a.suiteId, 0x0201);
  assert.notEqual(enc201a.rtagHex, enc201b.rtagHex, "Blinded rtag must differ across drops to same recipient");
  const dec201 = await pivault2.pivault2Decrypt(restored.secFile, enc201a.sealedBytes, { cryptoEngine: engine });
  assert.equal(unpackEnvelope(dec201.plaintext).note, "Post-quantum confidential delivery");
  const badCmt4 = new Uint8Array(enc201a.sealedBytes);
  badCmt4[90] ^= 0x01;
  await assert.rejects(() => pivault2.pivault2Decrypt(restored.secFile, badCmt4, { cryptoEngine: engine }), /CMT-4/i);

  // PIVAULT2 Suite 0x0202 (Argon2id PSK + CMT-4 + blinded rtag)
  const enc202 = await pivault2.pivault2Encrypt(kp.pubFile, payload, {
    pskOptions: { passphrase: "verbal-code-v2" },
    cryptoEngine: engine,
  });
  assert.equal(enc202.suiteId, 0x0202);
  assert.equal(pivault2.containerRequiresPsk(enc202.sealedBytes), true);
  const dec202 = await pivault2.pivault2Decrypt(restored.secFile, enc202.sealedBytes, {
    pskOptions: { passphrase: "verbal-code-v2" },
    cryptoEngine: engine,
  });
  assert.equal(unpackEnvelope(dec202.plaintext).note, "Post-quantum confidential delivery");
  await assert.rejects(() => pivault2.pivault2Decrypt(restored.secFile, enc202.sealedBytes, {
    pskOptions: { passphrase: "wrong" },
    cryptoEngine: engine,
  }), /CMT-4/i);

  // PIVSENC2 Argon2id + CMT-4 .sec wrapping
  const wrappedV2 = await pivault2.wrapSecV2(kp.secFile, "vault-v2-pass", { cryptoEngine: engine });
  assert.equal(pivault2.isAnyWrappedSec(wrappedV2.wrappedBytes), true);
  const unwrappedV2 = await pivault2.unwrapSecV2(wrappedV2.wrappedBytes, "vault-v2-pass", { cryptoEngine: engine });
  assert.deepEqual(unwrappedV2.secBytes, kp.secFile);

  // Legacy PIVAULT1 (0x0105 / 0x0106) & PIVSENC1 backward compatibility
  const enc105 = await engine.pivaultEncrypt(kp.pubFile, payload);
  const dec105 = await pivault2.pivault2Decrypt(restored.secFile, enc105.sealedBytes, { cryptoEngine: engine });
  assert.equal(unpackEnvelope(dec105.plaintext).note, "Post-quantum confidential delivery");

  const bad105 = new Uint8Array(enc105.sealedBytes);
  bad105[bad105.byteLength - 5] ^= 0x01;
  await assert.rejects(() => engine.pivaultDecrypt(restored.secFile, bad105), /AEAD TAG/i);

  const enc106 = await ext.pivaultEncryptWithPsk(
    kp.pubFile,
    payload,
    { passphrase: "verbal-code-42", pbkdf2Iterations: 600000 },
    { cryptoEngine: engine }
  );
  const dec106 = await pivault2.pivault2Decrypt(
    restored.secFile,
    enc106.sealedBytes,
    { pskOptions: { passphrase: "verbal-code-42" }, cryptoEngine: engine, legacyV1Ext: ext }
  );
  assert.equal(unpackEnvelope(dec106.plaintext).note, "Post-quantum confidential delivery");
  await assert.rejects(() => ext.pivaultDecryptWithPsk(restored.secFile, enc106.sealedBytes, { passphrase: "wrong" }, { cryptoEngine: engine }), /AEAD|TAG|failed/i);

  const { wrappedBytes } = await engine.wrapSecWithPassphrase(kp.secFile, "vault-key-pass");
  assert.equal(engine.isPassphraseWrappedSec(wrappedBytes), true);
  assert.equal(pivault2.isAnyWrappedSec(wrappedBytes), true);
  const { secBytes: unwrapped } = await pivault2.unwrapSecV2(wrappedBytes, "vault-key-pass", { cryptoEngine: engine });
  assert.deepEqual(unwrapped, kp.secFile);
});

// ---------------------------------------------------------------------------
// 3. Deterministic Swiss Geometric SVG Seal Art (seal-art.js)
// ---------------------------------------------------------------------------

test("seal-art.js: deterministic across identical SHA-256, distinct across 1-bit flip, valid SVG, zero external refs", () => {
  const h1 = crypto.createHash("sha256").update("envelope-A").digest("hex");
  const h2 = crypto.createHash("sha256").update("envelope-B").digest("hex");

  // Determinism
  const svg1a = renderSealSvg(h1);
  const svg1b = renderSealSvg(h1);
  assert.equal(svg1a, svg1b);

  // Distinct across 1-bit flip at EVERY single byte position (0..31)
  for (let pos = 0; pos < 32; pos++) {
    const flipBuf = Buffer.from(h1, "hex");
    flipBuf[pos] ^= 0x01;
    assert.notEqual(renderSealSvg(h1), renderSealSvg(flipBuf.toString("hex")), `1-bit flip at byte ${pos} produced identical SVG`);
  }
  assert.notEqual(renderSealSvg(h1), renderSealSvg(h2));

  // Valid SVG, zero inline style=, zero external URLs (other than SVG xmlns)
  assert.ok(svg1a.startsWith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96"'));
  assert.ok(svg1a.endsWith("</svg>"));
  assert.equal(/\sstyle=/i.test(svg1a), false);
  assert.equal(/https?:\/\//i.test(svg1a.replace("http://www.w3.org/2000/svg", "")), false);

  // Broken seal variant includes fracture path & class
  const broken = renderSealSvg(h1, { broken: true });
  assert.ok(broken.includes("is-broken"));
  assert.ok(broken.includes("seal-fracture"));

  // Stamp code formatting (no em/en dash)
  const code = formatSealCode(h1);
  assert.match(code, /^SEAL #[0-9A-F]{4}·[0-9A-F]{4}$/);
  assert.throws(() => renderSealSvg("not-a-sha256"), /64-character/);
});

// ---------------------------------------------------------------------------
// 4. 20-Year Standalone Offline .html Envelope Verification
// ---------------------------------------------------------------------------

async function runOfflineHtmlHarness(html, secretValue) {
  const payloadMatch = /<script id="payload" type="text\/plain">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(payloadMatch, "Missing payload script tag");
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scriptMatches.length, 1);
  const scriptSrc = scriptMatches[0][1];
  new Function(scriptSrc);

  const makeEl = (id) => ({
    id,
    hidden: id === "out" || id === "note-wrap" || id === "files-wrap" || id === "err",
    disabled: false,
    value: id === "sec" ? secretValue : "",
    textContent: id === "payload" ? payloadMatch[1] : "",
    children: [],
    listeners: {},
    addEventListener(ev, fn) { this.listeners[ev] = fn; },
    append(...nodes) { this.children.push(...nodes); },
    click() {},
    remove() {},
  });
  const els = Object.fromEntries(
    ["lock", "out", "form", "sec", "btn", "err", "note-wrap", "note", "copy", "files-wrap", "files", "payload"].map((id) => [id, makeEl(id)])
  );
  const sandbox = {
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa, Uint8Array, Uint32Array, ArrayBuffer, Math, JSON, String, Error, RangeError, TypeError, Blob, URL, setTimeout, navigator: {},
    document: { getElementById: (id) => els[id], createElement: (tag) => makeEl(tag), body: { appendChild() {} } },
  };
  vm.runInNewContext(scriptSrc, sandbox);
  await els.form.listeners.submit({ preventDefault() {} });
  for (let i = 0; i < 200 && els.out.hidden && els.err.hidden; i++) await new Promise((r) => setTimeout(r, 25));
  return els;
}

test("20-year offline .html envelope: zero URLs, zero key leak, <14 KB dual-cipher default wrapper, real VM end-to-end decrypt", async () => {
  const secretText = "TOP SECRET 20-YEAR TEST PAYLOAD";
  const packed = packEnvelope({
    note: secretText,
    files: [{ name: "ledger.csv", type: "text/csv", bytes: ENC.encode("a,b,c\n1,2,3") }],
  });

  const sealedKey = await sealSymmetric(packed, { offline: true });
  assert.equal((sealedKey.flags & 8) !== 0, true, "Offline default must enable Dual-Cipher Cascade Flag 0x08");
  const unlockCode = encodeUnlockCode(sealedKey.keyBytes);
  const b64Key = base64UrlEncode(sealedKey.keyBytes);
  const htmlKey = buildOfflineHtml(sealedKey.ciphertext, { hasPassphrase: false });

  const b64Len = Buffer.from(sealedKey.ciphertext).toString("base64").length;
  assert.ok(Buffer.byteLength(htmlKey, "utf8") - b64Len <= 14 * 1024, `Offline dual-cipher wrapper overhead ${Buffer.byteLength(htmlKey, "utf8") - b64Len} B exceeds 14 KB`);
  // Single-cipher legacy backward-compat wrapper stays < 12 KB
  const sealedLegacy = await sealSymmetric(packed, { offline: true, dualCipher: false });
  const htmlLegacy = buildOfflineHtml(sealedLegacy.ciphertext, { hasPassphrase: false });
  assert.ok(Buffer.byteLength(htmlLegacy, "utf8") - Buffer.from(sealedLegacy.ciphertext).toString("base64").length < 12 * 1024);
  assert.equal(/https?:\/\//i.test(htmlKey), false);
  assert.ok(htmlKey.includes("connect-src 'none'"));
  assert.equal(htmlKey.includes(unlockCode), false);
  assert.equal(htmlKey.includes(b64Key), false);
  assert.equal(htmlKey.includes(secretText), false);
  assert.deepEqual(extractOfflinePayloadFromHtml(htmlKey), sealedKey.ciphertext);

  const els1 = await runOfflineHtmlHarness(htmlKey, unlockCode);
  assert.equal(els1.err.hidden, true);
  assert.equal(els1.note.textContent, secretText);
  assert.equal(els1.files.children.length, 1);

  const els1b = await runOfflineHtmlHarness(htmlKey, `brave.new/s/abc123#k.${b64Key}`);
  assert.equal(els1b.note.textContent, secretText);

  const pass = "velvet-glacier-timber-orbit";
  const sealedPass = await sealSymmetric(packed, { offline: true, passphrase: pass });
  assert.equal((sealedPass.flags & 4) !== 0, true, "Offline passphrase envelope must default to Argon2id Flag 0x04");
  const htmlPass = buildOfflineHtml(sealedPass.ciphertext, { hasPassphrase: true });
  assert.equal(htmlPass.includes(pass), false);
  assert.equal(/https?:\/\//i.test(htmlPass), false);
  const els2 = await runOfflineHtmlHarness(htmlPass, pass);
  assert.equal(els2.err.hidden, true, els2.err.textContent);
  assert.equal(els2.note.textContent, secretText);

  // Legacy PBKDF2 offline .html still opens cleanly inside VM
  const sealedPb = await sealSymmetric(packed, { offline: true, passphrase: pass, kdf: "pbkdf2" });
  const htmlPb = buildOfflineHtml(sealedPb.ciphertext, { hasPassphrase: true });
  const els3 = await runOfflineHtmlHarness(htmlPb, pass);
  assert.equal(els3.err.hidden, true, els3.err.textContent);
  assert.equal(els3.note.textContent, secretText);
});

// ---------------------------------------------------------------------------
// 5. Level 1 Standalone Air-Gapped App (site/brave-new-local.html)
// ---------------------------------------------------------------------------

test("site/brave-new-local.html executes air-gapped BNE2 + seal-art + PQ self-test inside VM", async () => {
  const html = fs.readFileSync(path.join(SITE_DIR, "brave-new-local.html"), "utf8");
  assert.ok(html.includes("connect-src 'none'"));
  assert.equal(/https?:\/\//i.test(html.replace(/http:\/\/www\.w3\.org\/2000\/svg/g, "")), false);
  const m = /<script>([\s\S]*)<\/script>\s*<\/body>/i.exec(html);
  assert.ok(m);

  const els = new Map();
  const getEl = (id) => {
    if (!els.has(id)) {
      els.set(id, {
        id, hidden: false, value: "", textContent: "", innerHTML: "", listeners: {},
        classList: { toggle() {} }, setAttribute() {},
        addEventListener(ev, fn) { this.listeners[ev] = fn; },
        append() {}, click() {},
      });
    }
    return els.get(id);
  };
  const sandbox = {
    crypto: globalThis.crypto, performance, TextEncoder, TextDecoder, atob, btoa,
    Uint8Array, Uint32Array, Int32Array, Float64Array, BigInt, Math, JSON, String, Error,
    Blob, URL, Date, Set, Array, Object, Number, Boolean, Promise, setTimeout, navigator: {},
    matchMedia: () => ({ matches: false }),
    document: { documentElement: { dataset: {} }, getElementById: getEl, createElement: () => getEl("_tmp"), addEventListener() {}, body: { appendChild() {} } },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(m[1], sandbox);
  await getEl("local-selftest-btn").listeners.click();
  const out = getEl("local-selftest-out").textContent;
  assert.match(out, /PASS\s+BNE2 v2\.0/);
  assert.match(out, /PASS\s+RFC 9106 Argon2id/);
  assert.match(out, /PASS\s+Deterministic botanical SVG seal/);
  assert.match(out, /PASS\s+PIVAULT2/);
  assert.match(out, /PASS\s+GF\(256\) Shamir/);
});

// ---------------------------------------------------------------------------
// 6. ISO/IEC 18004 QR Code Full Reed-Solomon Decoder Verification
// ---------------------------------------------------------------------------

function verifyAndDecodeQrMatrix(text) {
  const { version, size, mask, modules } = encodeQrMatrix(text);
  const spec = QR_VERSIONS_M[version];
  assert.equal(size, version * 4 + 17);

  const expectedFmt = computeFormatBitsM(mask);
  const topLeftRow = [0, 1, 2, 3, 4, 5, 7, 8];
  const topLeftCol = [7, 5, 4, 3, 2, 1, 0];
  let fmt1 = 0, fmt2 = 0;
  for (let i = 0; i < 8; i++) fmt1 = (fmt1 << 1) | modules[8 * size + topLeftRow[i]];
  for (let i = 0; i < 7; i++) fmt1 = (fmt1 << 1) | modules[topLeftCol[i] * size + 8];
  assert.equal(fmt1, expectedFmt);
  for (let i = 0; i < 7; i++) fmt2 = (fmt2 << 1) | modules[(size - 1 - i) * size + 8];
  for (let i = 0; i < 8; i++) fmt2 = (fmt2 << 1) | modules[8 * size + (size - 8 + i)];
  assert.equal(fmt2, expectedFmt);

  if (version >= 7) {
    const expVer = computeVersionBits(version);
    let v1 = 0;
    for (let i = 17; i >= 0; i--) v1 = (v1 << 1) | modules[Math.floor(i / 3) * size + (size - 11 + (i % 3))];
    assert.equal(v1, expVer);
  }

  const fn = new Uint8Array(size * size);
  const markFn = (r, c) => { if (r >= 0 && c >= 0 && r < size && c < size) fn[r * size + c] = 1; };
  for (const [tr, tc] of [[0, 0], [0, size - 7], [size - 7, 0]]) for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) markFn(tr + dr, tc + dc);
  for (let i = 8; i < size - 8; i++) { markFn(6, i); markFn(i, 6); }
  for (const r of spec[3]) for (const c of spec[3]) {
    if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) markFn(r + dr, c + dc);
  }
  for (let i = 0; i <= 8; i++) { markFn(8, i); markFn(i, 8); }
  for (let i = size - 8; i < size; i++) { markFn(8, i); markFn(i, 8); }
  markFn(4 * version + 9, 8);
  if (version >= 7) for (let i = 0; i < 18; i++) { const a = Math.floor(i / 3), b = size - 11 + (i % 3); markFn(a, b); markFn(b, a); }

  const maskBit = (r, c) => [
    (r + c) % 2 === 0, r % 2 === 0, c % 3 === 0, (r + c) % 3 === 0,
    ((r >>> 1) + Math.floor(c / 3)) % 2 === 0, ((r * c) % 2) + ((r * c) % 3) === 0,
    ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0, ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0,
  ][mask];

  const bits = [];
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx, pos = r * size + c;
        if (!fn[pos]) bits.push(modules[pos] ^ (maskBit(r, c) ? 1 : 0));
      }
    }
    upward = !upward;
  }

  const codewords = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < codewords.length; i++) {
    let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j]; codewords[i] = v;
  }

  const ecLen = spec[1], blockDefs = [];
  for (const [count, dcw] of spec[2]) for (let i = 0; i < count; i++) blockDefs.push(dcw);
  const dataBlocks = blockDefs.map((l) => new Uint8Array(l)), ecBlocks = blockDefs.map(() => new Uint8Array(ecLen));
  const maxData = Math.max(...blockDefs);
  let p = 0;
  for (let i = 0; i < maxData; i++) for (let b = 0; b < blockDefs.length; b++) if (i < blockDefs[b]) dataBlocks[b][i] = codewords[p++];
  for (let i = 0; i < ecLen; i++) for (let b = 0; b < blockDefs.length; b++) ecBlocks[b][i] = codewords[p++];

  const gfExp = new Uint8Array(512), gfLog = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) { gfExp[i] = x; gfLog[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
  for (let i = 255; i < 512; i++) gfExp[i] = gfExp[i - 255];
  const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : gfExp[gfLog[a] + gfLog[b]]);

  for (let b = 0; b < blockDefs.length; b++) {
    const full = new Uint8Array(dataBlocks[b].length + ecLen);
    full.set(dataBlocks[b], 0); full.set(ecBlocks[b], dataBlocks[b].length);
    for (let s = 0; s < ecLen; s++) {
      let ev = 0;
      for (let i = 0; i < full.length; i++) ev = gfMul(ev, gfExp[s]) ^ full[i];
      assert.equal(ev, 0, `RS syndrome ${s} non-zero in block ${b}`);
    }
  }

  const allData = new Uint8Array(blockDefs.reduce((a, b) => a + b, 0));
  for (let b = 0, off = 0; b < dataBlocks.length; off += dataBlocks[b++].length) allData.set(dataBlocks[b], off);
  let bp = 0;
  const rb = (n) => { let v = 0; for (let i = 0; i < n; i++) { v = (v << 1) | ((allData[bp >>> 3] >>> (7 - (bp & 7))) & 1); bp++; } return v; };
  assert.equal(rb(4), 0b0100);
  const len = rb(version >= 10 ? 16 : 8);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = rb(8);
  assert.equal(DEC.decode(out), text);
}

test("ISO/IEC 18004 QR SVG encoder passes RS syndrome + byte decode across V1..V11", () => {
  for (const s of [
    "brave.new",
    "https://brave.new/s/AbCdEfGhIjKlMnOpQrStUv#k.0123456789abcdef0123456789abcdef0123456789a",
    "https://brave.new/s/AbCdEfGhIjKlMnOpQrStUv#p." + "A".repeat(85),
    "https://brave.new/s/AbCdEfGhIjKlMnOpQrStUv#p." + "B".repeat(180),
  ]) {
    verifyAndDecodeQrMatrix(s);
    const svg = renderQrSvg(s);
    assert.ok(svg.startsWith("<svg "));
    assert.equal(/style=/i.test(svg), false);
  }
});

test("In-browser 10-check live self-test (BNE2 + WASM + Dual-Cipher + 5-Family PQ + SLH-DSA + OTP) and code/secret detector pass", async () => {
  const res = await runLiveSelfTest();
  assert.equal(res.ok, true);
  assert.equal(res.checks.length, 10);
  assert.equal(looksLikeCodeOrSecret("sk_test_1234567890abcdef"), true);
  assert.equal(looksLikeCodeOrSecret("API_KEY=abc\nDB_PASS=xyz"), true);
  assert.equal(looksLikeCodeOrSecret("Meet me by the lake at 17:00."), false);
});

test("v1.0.0 crypto modules: RFC 7748 X448, 4-Family PIVAULT2 (0x000F), GF(256) Shamir, Ed25519 receipts, Diceware, Wire Proof, DoH DNSSEC", async () => {
  // 1. RFC 7748 Sec 6.1 X448 Alice/Bob KAT + low-order all-zero rejection
  const aPriv = Buffer.from("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b", "hex");
  const aPubExp = "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0";
  const bPriv = Buffer.from("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d", "hex");
  const bPubExp = "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609";
  const ssExp = "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";
  const aPub = x448.x448PublicFromPrivate(aPriv);
  const bPub = x448.x448PublicFromPrivate(bPriv);
  assert.equal(Buffer.from(aPub).toString("hex"), aPubExp);
  assert.equal(Buffer.from(bPub).toString("hex"), bPubExp);
  assert.equal(Buffer.from(x448.x448SharedSecret(aPriv, bPub)).toString("hex"), ssExp);
  assert.equal(Buffer.from(x448.x448SharedSecret(bPriv, aPub)).toString("hex"), ssExp);
  assert.throws(() => x448.x448SharedSecret(aPriv, new Uint8Array(56)), /low-order|all-zero/i);

  // 2. 4-Family BSI-384+ PIVAULT2 (0x000F -> 0x0207 & 0x004F -> 0x0208) + PIVAULT-SEED-V2 + PIVSENC2(PIVSEC02)
  const kp4 = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
  assert.equal(kp4.pubFile.byteLength, 14087);
  assert.ok(kp4.paperKeyLine.startsWith("PIVAULT-SEED-V2 "));
  const restored4 = await pivault2.pivault2ParseSeedPaperKey(kp4.paperKeyLine, { cryptoEngine: engine });
  assert.equal(restored4.ok, true);
  assert.equal(restored4.fingerprint, kp4.fingerprint);
  assert.deepEqual(restored4.secBytes, kp4.secFile);

  const enc4 = await pivault2.pivault2Encrypt(kp4.pubFile, packEnvelope({ note: "bsi-384-4fam" }), { cryptoEngine: engine });
  assert.equal(enc4.suiteId, 0x0207);
  assert.deepEqual(enc4.algorithms, ["X25519", "ML-KEM-1024", "pi-HQC-256", "X448"]);
  const dec4 = await pivault2.pivault2Decrypt(restored4.secBytes, enc4.sealedBytes, { cryptoEngine: engine });
  assert.equal(unpackEnvelope(dec4.plaintext).note, "bsi-384-4fam");

  const wrapped4 = await pivault2.wrapSecV2(kp4.secFile, "archival-pass-test", { cryptoEngine: engine });
  const unwrapped4 = await pivault2.unwrapSecV2(wrapped4.wrappedBytes, "archival-pass-test", { cryptoEngine: engine });
  assert.deepEqual(unwrapped4.secBytes, kp4.secFile);

  // 3. GF(256) Shamir k-of-n split & combine + checksum tamper rejection
  const secret32 = randBytes(32);
  const shares = await shamir.splitSecret(secret32, 3, 5);
  assert.equal(shares.length, 5);
  assert.ok(shares.every((s) => s.startsWith("BNSHARE1-3of5-")));
  const combined = await shamir.combineShares([shares[0], shares[2], shares[4]]);
  assert.deepEqual(combined.secret, secret32);
  await assert.rejects(() => shamir.combineShares([shares[0], shares[1]]), /Need at least 3/);
  const tamperedShare = shares[0].slice(0, -1) + (shares[0].endsWith("A") ? "B" : "A");
  await assert.rejects(() => shamir.combineShares([tamperedShare, shares[1], shares[2]]), /checksum|corrupted|invalid/i);

  // 4. Diceware 6-word passphrase, 6-word safety numbers, Ed25519 sender auth, & Wire Proof entropy
  const dw = safetyAuth.generateDicewarePassphrase(6);
  assert.equal(dw.words.length, 6);
  assert.ok(dw.bits >= 77);
  const id = await safetyAuth.generateSenderIdentity("Alice");
  assert.equal(id.safetyWords.split(" ").length, 6);
  const authBlock = await safetyAuth.signEnvelopeAuth({ note: "signed-msg", files: [], recipientFp: kp4.fingerprint }, id);
  const packedAuth = packEnvelope({ note: "signed-msg", auth: authBlock });
  const unpackedAuth = unpackEnvelope(packedAuth);
  const vOk = await safetyAuth.verifyEnvelopeAuth(unpackedAuth, { recipientFp: kp4.fingerprint, expectSigner: id.safetyWords });
  assert.equal(vOk.verified, true);
  assert.equal(vOk.safetyWords, id.safetyWords);
  await assert.rejects(() => safetyAuth.verifyEnvelopeAuth(unpackedAuth, { recipientFp: "0".repeat(64) }), /signature verification failed/i);
  await assert.rejects(() => safetyAuth.verifyEnvelopeAuth(unpackedAuth, { recipientFp: kp4.fingerprint, expectSigner: "wrong-words" }), /mismatch/i);

  const sealedWp = await sealSymmetric(packedAuth);
  const wp = safetyAuth.inspectWireProof(sealedWp.ciphertext, { originalBytes: 10 });
  assert.equal(wp.protocol, "BNE2");
  assert.ok(wp.shannonBitsPerByte > 7.0);
  assert.equal(wp.cmt4Hex.length, 64);

  // 5. In-browser dual-DoH DNSSEC cross-check (verified, unpublished, split-view mismatch)
  const fakeRoot = "b".repeat(64);
  const dnsOk = await verifyDnssecOutOfBand(fakeRoot, async () =>
    Response.json({ Status: 0, AD: true, Answer: [{ type: 16, data: `"v=bne1; release=1.0.0; sha256=${fakeRoot}; repo=jonashertner/brave-new"` }] })
  );
  assert.equal(dnsOk.state, "verified");
  assert.equal(dnsOk.ok, true);
  assert.equal(dnsOk.adAll, true);

  const dnsUnpub = await verifyDnssecOutOfBand(fakeRoot, async () => Response.json({ Status: 3, AD: true }));
  assert.equal(dnsUnpub.state, "unpublished");
  assert.equal(dnsUnpub.ok, true);

  const dnsSplit = await verifyDnssecOutOfBand(fakeRoot, async (u) => {
    const h = String(u).includes("cloudflare-dns.com") ? fakeRoot : "c".repeat(64);
    return Response.json({ Status: 0, AD: true, Answer: [{ type: 16, data: `"v=bne1; release=1.0.0; sha256=${h}; repo=jonashertner/brave-new"` }] });
  });
  assert.equal(dnsSplit.state, "mismatch");
  assert.equal(dnsSplit.ok, false);
});

// ---------------------------------------------------------------------------
// 7. Filename Sanitization, SVG Blocking, Edge Cases, Post-Burn Retry & Live Verifier
// ---------------------------------------------------------------------------

test("sanitizeFilename & unpackEnvelope neutralize path traversal, control/BiDi chars, hidden dots, reserved names, and overlong UTF-8", () => {
  assert.equal(sanitizeFilename("../../../etc/passwd"), "passwd");
  assert.equal(sanitizeFilename("..\\..\\Windows\\System32\\evil.bat"), "evil.bat");
  assert.equal(sanitizeFilename("../../../"), "file.bin");
  assert.equal(sanitizeFilename("foo/bar/.."), "file.bin");
  assert.equal(sanitizeFilename(".bashrc"), ".bashrc");
  assert.equal(sanitizeFilename(".env"), ".env");
  assert.equal(sanitizeFilename("..env"), "env");
  assert.equal(sanitizeFilename("..."), "file.bin");
  assert.equal(sanitizeFilename("invoice\u202egnp.exe"), "invoicegnp.exe");
  assert.equal(sanitizeFilename("a\x00b\r\nc.txt"), "abc.txt");
  assert.equal(sanitizeFilename("CON.txt"), "_CON.txt");
  assert.equal(sanitizeFilename("nul"), "_nul");

  const longEmoji = "🔐".repeat(80) + ".pdf";
  const cleanedLong = sanitizeFilename(longEmoji);
  assert.ok(ENC.encode(cleanedLong).byteLength <= 200, `expected <= 200 UTF-8 bytes, got ${ENC.encode(cleanedLong).byteLength}`);
  assert.ok(cleanedLong.endsWith(".pdf"), "extension should be preserved when truncating");

  const packed = packEnvelope({
    note: "traversal-check",
    files: [{ name: "../../etc/.shadow\u202e.txt", type: "text/plain", bytes: ENC.encode("x") }],
  });
  const unpacked = unpackEnvelope(packed);
  assert.equal(unpacked.files[0].name, ".shadow.txt");
});

test("Inline image preview strictly blocks SVG & spoofed MIME types and allows only verified raster formats", () => {
  const svgBytes = ENC.encode('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>');
  assert.equal(isSafeRasterImage("image/svg+xml", svgBytes), false);
  assert.equal(isSafeRasterImage("IMAGE/SVG+XML; charset=utf-8", svgBytes), false);
  assert.equal(isSafeRasterImage("image/png", svgBytes), false, "Spoofed PNG containing SVG bytes must be rejected");
  assert.equal(isSafeRasterImage("text/html", svgBytes), false);

  const validPng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]);
  const validJpg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 16, 0x4a, 0x46, 0x49, 0x46, 0, 1]);
  const validWebp = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x45, 0x42, 0x50]);
  const validGif = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 1, 0, 1, 0, 0, 0]);
  const validAvif = new Uint8Array([0, 0, 0, 0x1c, 0x66, 0x74, 0x79, 0x70, 0x61, 0x76, 0x69, 0x66]);
  assert.equal(isSafeRasterImage("image/png", validPng), true);
  assert.equal(isSafeRasterImage("image/jpeg", validJpg), true);
  assert.equal(isSafeRasterImage("image/webp", validWebp), true);
  assert.equal(isSafeRasterImage("image/gif", validGif), true);
  assert.equal(isSafeRasterImage("image/avif", validAvif), true);

  assert.equal(safeDownloadMime("image/svg+xml"), "application/octet-stream");
  assert.equal(safeDownloadMime("text/html; charset=utf-8"), "application/octet-stream");
  assert.equal(safeDownloadMime("application/pdf"), "application/pdf");
});

test("BNE2 edge cases: 0-byte file, 6 files spanning multiple 64 KiB chunks, Unicode/emoji, and malformed fragments", async () => {
  const files = [
    { name: "empty.txt", type: "text/plain", bytes: new Uint8Array(0) },
    { name: "🔐-zürich-日本語.bin", type: "application/octet-stream", bytes: randBytes(1024) },
    { name: "c1.bin", type: "application/octet-stream", bytes: randBytes(65535) },
    { name: "c2.bin", type: "application/octet-stream", bytes: randBytes(65536) },
    { name: "c3.bin", type: "application/octet-stream", bytes: randBytes(65537) },
    { name: "tail.txt", type: "text/plain", bytes: ENC.encode("end") },
  ];
  const note = "Grüezi Zürich 🌅 日本語 🚀";
  const packed = packEnvelope({ note, files });
  const sealed = await sealSymmetric(packed);
  assert.ok(sealed.chunks >= 4);
  const pt = await openSymmetric(sealed.ciphertext, { keyBytes: sealed.keyBytes });
  const dec = unpackEnvelope(pt);
  assert.equal(dec.note, note);
  assert.equal(dec.files.length, 6);
  assert.equal(dec.files[0].bytes.byteLength, 0);
  assert.equal(dec.files[1].name, "🔐-zürich-日本語.bin");
  for (let i = 0; i < files.length; i++) assert.deepEqual(dec.files[i].bytes, files[i].bytes);

  assert.equal(parseShareFragment("").mode, "none");
  assert.throws(() => parseShareFragment("#k.short"), /length|encoding/i);
  assert.throws(() => parseShareFragment("#p.!!!invalid!!!"), /encoding/i);
  assert.throws(() => parseShareFragment("#k."), /length|encoding/i);
});

test("Post-burn in-memory password retry: wrong password on 1-read drop retains ciphertext so right password succeeds without re-claiming", async () => {
  const secretText = "RETRY-SUCCESS-AFTER-SERVER-BURN-2026";
  const packed = packEnvelope({ note: secretText });
  const sealed = await sealSymmetric(packed, { passphrase: "right-password-42" });

  function makeNode(tag) {
    return {
      tagName: tag.toUpperCase(),
      className: "",
      textContent: "",
      innerHTML: "",
      value: "",
      hidden: false,
      disabled: false,
      attrs: {},
      children: [],
      listeners: {},
      setAttribute(k, v) { this.attrs[k] = String(v); },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      append(...items) { this.children.push(...items); },
      focus() {},
      select() {},
    };
  }
  function findAll(root, pred, out = []) {
    if (!root || typeof root !== "object") return out;
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  }

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevHist = globalThis.history;
  const prevFetch = globalThis.fetch;

  let claimCount = 0;
  let replacedPath = null;
  const winListeners = {};
  globalThis.document = { createElement: makeNode };
  globalThis.window = {
    addEventListener(ev, fn) { (winListeners[ev] ||= []).push(fn); },
    removeEventListener(ev, fn) { winListeners[ev] = (winListeners[ev] || []).filter((f) => f !== fn); },
  };
  globalThis.location = { pathname: "/s/blob1234567890ab", hash: `#p.${base64UrlEncode(sealed.keyBytes)}` };
  globalThis.history = { replaceState(_s, _t, url) { replacedPath = url; } };
  globalThis.fetch = async (url, init) => {
    if (String(url).endsWith("/meta")) {
      return Response.json({
        exists: true,
        id: "blob1234567890ab",
        burnAfterRead: true,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        sizeBytes: sealed.ciphertext.byteLength,
        ciphertextSha256: sealed.ciphertextSha256,
      });
    }
    if (String(url).endsWith("/claim") && init?.method === "POST") {
      claimCount++;
      if (claimCount > 1) return Response.json({ error: "Not found" }, { status: 404 });
      return new Response(sealed.ciphertext, {
        status: 200,
        headers: { "X-Brave-Burned": "true", "X-Brave-Ciphertext-Sha256": sealed.ciphertextSha256 },
      });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };

  try {
    const mount = makeNode("div");
    const cleanup = await mountOpenView(mount, "blob1234567890ab", () => {});
    assert.equal(replacedPath, "/s/blob1234567890ab", "mountOpenView must immediately scrub #fragment from URL bar");
    assert.equal((winListeners.pagehide || []).length, 1, "mountOpenView must register pagehide zeroization handler");
    const passIn = findAll(mount, (n) => n.attrs?.["data-brave-input"] === "open-passphrase")[0];
    const claimBtn = findAll(mount, (n) => n.attrs?.["data-brave-action"] === "break-seal")[0];
    const errEl = findAll(mount, (n) => n.attrs?.role === "alert")[0];

    // Attempt #1: WRONG password (triggers server burn!)
    passIn.value = "wrong-password";
    await claimBtn.listeners.click[0]();
    assert.equal(claimCount, 1, "First attempt should claim & burn on server once");
    assert.equal(errEl.hidden, false);
    assert.match(errEl.textContent, /Wrong password.*safe/i);
    assert.equal(claimBtn.textContent, "Try unlocking again");

    // Attempt #2: RIGHT password (must unlock strictly from RAM without a 2nd /claim!)
    passIn.value = "right-password-42";
    await claimBtn.listeners.click[0]();
    assert.equal(claimCount, 1, "Retry MUST NOT call /claim a second time");
    const preNodes = findAll(mount, (n) => n.tagName === "PRE");
    assert.equal(preNodes.length, 1);
    assert.equal(preNodes[0].textContent, secretText);

    // Cleanup removes window Escape and pagehide listeners cleanly
    assert.equal((winListeners.keydown || []).length, 1);
    cleanup();
    assert.equal((winListeners.keydown || []).length, 0);
    assert.equal((winListeners.pagehide || []).length, 0);
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    globalThis.history = prevHist;
    globalThis.fetch = prevFetch;
  }
});

test("verifyLiveIntegrity hashes all active site files against integrity.json and catches 1-byte tamper", async () => {
  const diskFetch = async (url) => {
    const rel = String(url).replace(/^\/+/, "");
    const full = path.join(SITE_DIR, rel);
    if (!fs.existsSync(full)) return new Response("Not found", { status: 404 });
    return new Response(fs.readFileSync(full), { status: 200 });
  };
  const okRes = await verifyLiveIntegrity(diskFetch);
  assert.equal(okRes.ok, true);
  assert.equal(okRes.checked, 47);
  assert.equal(okRes.matched, 47);
  assert.match(okRes.releaseSeal, /^SEAL #[0-9A-F]{4}·[0-9A-F]{4}$/);
  const { buildReleaseManifest } = await import("../../supply-chain/release-manifest.mjs");
  const builtManifest = buildReleaseManifest({ integrityPath: path.join(SITE_DIR, ".well-known", "integrity.json"), release: "1.0.0" });
  assert.equal(okRes.releaseHash, builtManifest.releaseRoot, "Browser verifyLiveIntegrity releaseHash MUST equal canonical RELEASE-MANIFEST releaseRoot");

  const tamperedFetch = async (url) => {
    const r = await diskFetch(url);
    if (String(url) === "/app.js") {
      const b = new Uint8Array(await r.arrayBuffer());
      b[0] ^= 0x01;
      return new Response(b, { status: 200 });
    }
    return r;
  };
  const badRes = await verifyLiveIntegrity(tamperedFetch);
  assert.equal(badRes.ok, false);
  assert.equal(badRes.mismatches.length, 1);
  assert.equal(badRes.mismatches[0].path, "/app.js");
});

test("Constant-time crypto hardening: zero KyberSlash division in ML-KEM-1024 and X25519 scalar consistency check in pivaultParseSec", () => {
  const src = fs.readFileSync(path.join(SITE_DIR, "crypto-engine.js"), "utf8");
  assert.equal(/\/\s*MLKEM_Q\b/.test(src), false, "KyberSlash secret-dependent / MLKEM_Q division must not exist");
  assert.match(src, /function mlkemBarrettReduce\(/);
  assert.match(src, /function mlkemDivQ\(/);

  // Tampering X25519 public key inside .sec must be rejected by pivaultParseSec
  const kp = engine.pivaultKeyGen();
  const badSec = new Uint8Array(kp.secFile);
  badSec[48] ^= 0xff;
  assert.throws(() => engine.pivaultParseSec(badSec), /X25519 public key does not match/);
});

// ---------------------------------------------------------------------------
// 8. Direct P2P Zero-Knowledge Signaling & BNE2-STREAM + CMT-4 Chunk Crypto
// ---------------------------------------------------------------------------

test("site/p2p.js: zero-knowledge encrypted signaling (HKDF-SHA256 + AES-GCM) & StreamingSha256 OpenSSL parity", async () => {
  const key = randBytes(32);
  const frag = p2p.parseP2pFragment(`#p2p.${base64UrlEncode(key)}`);
  assert.equal(frag.mode, "p2p");
  assert.deepEqual(frag.keyBytes, key);
  assert.equal(p2p.parseP2pFragment("#k.abc").mode, "none");

  const sampleOffer = { type: "offer", sdp: "v=0\r\no=- 12345 2 IN IP4 203.0.113.42\r\nc=IN IP4 203.0.113.42\r\n", totalBytes: 500000000 };
  const encOffer = await p2p.encryptSignal(sampleOffer, key, "offer");
  assert.equal(Buffer.from(encOffer).includes("203.0.113.42"), false, "Signaling ciphertext must NEVER leak IP/SDP in plaintext");
  const decOffer = await p2p.decryptSignal(encOffer, key, "offer");
  assert.deepEqual(decOffer, sampleOffer);

  // Role-swap reflection attack (offer replayed as answer) MUST fail AAD verification
  await assert.rejects(() => p2p.decryptSignal(encOffer, key, "answer"), /Signal decryption failed/i);
  // Wrong key MUST fail
  await assert.rejects(() => p2p.decryptSignal(encOffer, randBytes(32), "offer"), /Signal decryption failed/i);
  // 1-bit tamper MUST fail
  const badSig = new Uint8Array(encOffer);
  badSig[badSig.byteLength - 1] ^= 0x01;
  await assert.rejects(() => p2p.decryptSignal(badSig, key, "offer"), /Signal decryption failed/i);

  // StreamingSha256 exact FIPS 180-4 parity against Node crypto across edge padding boundaries
  for (const len of [0, 1, 55, 56, 63, 64, 65, 128, 131073]) {
    const data = randBytes(len);
    const h = new p2p.StreamingSha256();
    for (let off = 0; off < data.byteLength; off += 1009) {
      h.update(data.subarray(off, Math.min(data.byteLength, off + 1009)));
    }
    const expected = crypto.createHash("sha256").update(data).digest("hex");
    assert.equal(h.digestHex(), expected, `StreamingSha256 mismatch at length ${len}`);
  }
});

test("site/p2p.js: BNE2-STREAM multi-chunk CMT-4 encrypt/decrypt, 1-bit tamper, reorder rejection & Argon2id passphrase", async () => {
  const key = randBytes(32);
  const bigFile = randBytes(150000); // > 2 x 64 KiB chunks
  const enc = await p2p.createStreamEncryptor({ keyBytes: key });
  const dec = await p2p.createStreamDecryptor(enc.header, { keyBytes: key });
  assert.equal(dec.cmt4Hex, enc.cmt4Hex);

  // Wrong key rejected immediately at CMT-4 header commitment
  await assert.rejects(() => p2p.createStreamDecryptor(enc.header, { keyBytes: randBytes(32) }), /Invalid P2P decryption key/i);

  const sendHash = new p2p.StreamingSha256();
  const recvHash = new p2p.StreamingSha256();
  const manifest = ENC.encode(JSON.stringify({ v: 1, note: "p2p-multi-chunk", files: [{ name: "video.mp4", size: bigFile.byteLength }] }));
  sendHash.update(manifest);
  const frames = [await enc.encryptFrame(p2p.FRAME_MANIFEST, manifest, 0)];
  for (let off = 0; off < bigFile.byteLength; off += p2p.BNE2_STREAM_CHUNK_SIZE) {
    const slice = bigFile.subarray(off, Math.min(bigFile.byteLength, off + p2p.BNE2_STREAM_CHUNK_SIZE));
    sendHash.update(slice);
    frames.push(await enc.encryptFrame(p2p.FRAME_DATA, slice, 0));
  }
  const trailer = ENC.encode(JSON.stringify({ v: 1, totalChunks: frames.length + 1, totalPlainBytes: bigFile.byteLength, sha256Hex: sendHash.digestHex() }));
  frames.push(await enc.encryptFrame(p2p.FRAME_TRAILER, trailer, 1));
  assert.ok(frames.length >= 5);

  // 1-bit tamper on chunk 2 MUST be rejected by AES-256-GCM AAD/tag
  const decTamper = await p2p.createStreamDecryptor(enc.header, { keyBytes: key });
  await decTamper.decryptFrame(frames[0]);
  const badFrame = new Uint8Array(frames[1]);
  badFrame[badFrame.byteLength - 3] ^= 0x01;
  await assert.rejects(() => decTamper.decryptFrame(badFrame), /Authentication failed/i);

  // Out-of-order chunk (skipping chunk 0) MUST be rejected by monotonic counter
  const decReorder = await p2p.createStreamDecryptor(enc.header, { keyBytes: key });
  await assert.rejects(() => decReorder.decryptFrame(frames[1]), /counter mismatch/i);

  // Full clean multi-chunk decrypt & running SHA-256 verification
  const rebuilt = [];
  let decodedManifest = null;
  let decodedTrailer = null;
  for (const fr of frames) {
    const r = await dec.decryptFrame(fr);
    if (r.frameType === p2p.FRAME_MANIFEST) {
      recvHash.update(r.plaintext);
      decodedManifest = JSON.parse(DEC.decode(r.plaintext));
    } else if (r.frameType === p2p.FRAME_DATA) {
      recvHash.update(r.plaintext);
      rebuilt.push(r.plaintext);
    } else if (r.frameType === p2p.FRAME_TRAILER) {
      decodedTrailer = JSON.parse(DEC.decode(r.plaintext));
    }
  }
  assert.equal(dec.isFinished(), true);
  assert.equal(decodedManifest.note, "p2p-multi-chunk");
  assert.equal(decodedTrailer.sha256Hex, recvHash.digestHex());
  assert.deepEqual(Buffer.concat(rebuilt), Buffer.from(bigFile));

  // Extra frame after fin=1 MUST fail
  await assert.rejects(() => dec.decryptFrame(frames[0]), /after stream end/i);

  // Optional Argon2id passphrase stream round-trip + wrong passphrase CMT-4 rejection
  const { argon2id } = await import("../../site/argon2id.js");
  const fastA2 = (pw, salt, _prof, ad) => argon2id({ password: pw, salt, memoryKiB: 64, timeCost: 2, parallelism: 1, tagLength: 32, associatedData: ad });
  const encPass = await p2p.createStreamEncryptor({ keyBytes: key, passphrase: "orbital-spruce-granite", argon2idOverride: fastA2 });
  assert.equal(p2p.parseStreamHeaderInfo(encPass.header).hasPassphrase, true);
  await assert.rejects(() => p2p.createStreamDecryptor(encPass.header, { keyBytes: key, passphrase: "wrong", argon2idOverride: fastA2 }), /Incorrect passphrase/i);
  const decPass = await p2p.createStreamDecryptor(encPass.header, { keyBytes: key, passphrase: "orbital-spruce-granite", argon2idOverride: fastA2 });
  const f0 = await encPass.encryptFrame(p2p.FRAME_TRAILER, ENC.encode("ok-pass"), 1);
  assert.equal(DEC.decode((await decPass.decryptFrame(f0)).plaintext), "ok-pass");
});

// ---------------------------------------------------------------------------
// 9. v1.0.0 Sovereign Maximum Crypto: 5-Family FrodoKEM-1344, SLH-DSA-SHAKE-256f,
//    XChaCha20 Dual-Cipher Cascade + Offline HTML, 2-of-2 OTP, WASM Parity & 2026 CVEs
// ---------------------------------------------------------------------------

test("v1.0.0 Sovereign Maximum: BNE2 Flag 0x08 Dual-Cipher Cascade (online + offline HTML VM), 5-Family PIVAULT2 (0x0209/0x020A), SLH-DSA V2 receipt & 2-of-2 OTP", async () => {
  // 1. BNE2 Flag 0x08 Dual-Cipher Cascade online + cross-module interop + offline .html VM decrypt!
  const msg = packEnvelope({ note: "SOVEREIGN-DUAL-CASCADE-2026" });
  const sealedDual = await sealSymmetric(msg, { offline: true, dualCipher: true });
  assert.equal((sealedDual.flags & 8) !== 0, true);
  const ptDual = await openSymmetric(sealedDual.ciphertext, { keyBytes: sealedDual.keyBytes });
  assert.equal(unpackEnvelope(ptDual).note, "SOVEREIGN-DUAL-CASCADE-2026");
  const ptProtoDual = await protoBne2.openBne2(sealedDual.ciphertext, { keyBytes: sealedDual.keyBytes });
  assert.equal(unpackEnvelope(ptProtoDual).note, "SOVEREIGN-DUAL-CASCADE-2026");
  const htmlDual = buildOfflineHtml(sealedDual.ciphertext, { hasPassphrase: false });
  assert.equal(/https?:\/\//i.test(htmlDual), false);
  const elsDual = await runOfflineHtmlHarness(htmlDual, encodeUnlockCode(sealedDual.keyBytes));
  assert.equal(elsDual.err.hidden, true, elsDual.err.textContent);
  assert.equal(elsDual.note.textContent, "SOVEREIGN-DUAL-CASCADE-2026");

  // 2. 5-Family Sovereign PIVAULT2 (0x002F -> 0x0209 & 0x006F -> 0x020A) + PIVAULT-SEED-V2S + #pq.<prekeyId>
  const kp5 = await pivault2.pivault2KeyGen({ suiteBitmap: 0x002f, cryptoEngine: engine });
  assert.equal(kp5.pubFile.byteLength, 35613);
  assert.ok(kp5.paperKeyLine.startsWith("PIVAULT-SEED-V2S "));
  assert.deepEqual(kp5.algorithms, ["X25519", "ML-KEM-1024", "pi-HQC-256", "X448", "FrodoKEM-1344-SHAKE"]);
  const enc5 = await pivault2.pivault2Encrypt(kp5.pubFile, packEnvelope({ note: "5fam-ring-free-lwe" }), { cryptoEngine: engine });
  assert.equal(enc5.suiteId, 0x0209);
  assert.equal(enc5.suiteBitmap, 0x002f);
  const dec5 = await pivault2.pivault2Decrypt(kp5.secFile, enc5.sealedBytes, { cryptoEngine: engine });
  assert.equal(unpackEnvelope(dec5.plaintext).note, "5fam-ring-free-lwe");
  const pqFrag = parseShareFragment("#pq.prekey_AbCd1234Ef");
  assert.equal(pqFrag.mode, "pq");
  assert.equal(pqFrag.prekeyId, "prekey_AbCd1234Ef");

  // 3. Hybrid Ed25519 + SLH-DSA-SHAKE-256f (PIVAULT-RECEIPT-V2)
  const pqId = await safetyAuth.generateSenderIdentity("Sovereign Signer", { pq: true });
  const authV2 = await safetyAuth.signEnvelopeAuth({ note: "pq-receipt-msg", files: [], recipientFp: kp5.fingerprint }, pqId);
  assert.equal(authV2.v, 2);
  assert.equal(authV2.alg, "Ed25519+SLH-DSA-SHAKE-256f");
  const verV2 = await safetyAuth.verifyEnvelopeAuth({ note: "pq-receipt-msg", files: [], auth: authV2 }, { recipientFp: kp5.fingerprint, expectSigner: pqId.safetyWords });
  assert.equal(verV2.verified, true);
  assert.equal(verV2.pqSigned, true);
  const tamperedSlh = { ...authV2, slhSigB64: Buffer.from(Buffer.from(authV2.slhSigB64, "base64").map((x, idx) => idx === 10 ? x ^ 1 : x)).toString("base64") };
  await assert.rejects(() => safetyAuth.verifyEnvelopeAuth({ note: "pq-receipt-msg", files: [], auth: tamperedSlh }, { recipientFp: kp5.fingerprint }), /SLH-DSA/i);

  // 4. Literal 2-of-2 Information-Theoretic One-Time Pad (<= 4 KB)
  const otpSecret = randBytes(32);
  const otpShares = await shamir.otpSplitSecret(otpSecret);
  assert.equal(otpShares.length, 2);
  assert.ok(otpShares[0].startsWith("BNOTP1-1of2-"));
  assert.ok(otpShares[1].startsWith("BNOTP1-2of2-"));
  const otpCombined = await shamir.combineShares(otpShares);
  assert.equal(otpCombined.mode, "otp");
  assert.deepEqual(otpCombined.secret, otpSecret);
  await assert.rejects(() => shamir.otpSplitSecret(randBytes(4097)), /4,096|4096|4 KB/i);

  // 5. Deterministic i64 WASM vs Pure-JS (Tor Safer mode) bit-exact parity
  const wasm = await import("../../site/wasm-accel.js");
  await wasm.initWasmAccel(path.join(SITE_DIR, "crypto-accel.wasm"));
  assert.equal(wasm.isWasmEnabled(), true);
  const sample = ENC.encode("wasm-vs-pure-js-sovereign-check");
  const wasmSha3 = Buffer.from(engine.sha3_512(sample)).toString("hex");
  wasm.setWasmDisabled(true);
  const jsSha3 = Buffer.from(engine.sha3_512(sample)).toString("hex");
  wasm.setWasmDisabled(false);
  assert.equal(wasmSha3, jsSha3);
});
