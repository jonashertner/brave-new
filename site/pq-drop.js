/**
 * Lazy-loaded Private Receiving Hub (Receive tab, /to/<id>, /s/<id>#pq, /s/<id>#pq.<prekeyId>).
 *
 * Defaults ON automatically for every new receiving link:
 *   - 5-Family Sovereign Post-Quantum suite (0x0209 / 0x020A, bitmap 0x002F / 0x006F:
 *     X25519 + X448 + NIST FIPS 203 ML-KEM-1024 + constant-time pi-HQC-256 +
 *     ring-free FrodoKEM-1344-SHAKE + SHA-512^SHA3-512 dual-hash combiner)
 *   - 32 atomic signed one-time ephemeral PQ prekeys (true zero-account forward secrecy,
 *     stored compactly as 32-byte deterministic seeds locally)
 *   - Optional shared password (PSK-Argon2id bit 0x0040) on /to/<id> drops
 *   - Optional hybrid Ed25519 + SLH-DSA-SHAKE-256f (FIPS 205) quantum-proof sender signature
 *   - 100% seamless compatibility with existing 3-Family / 4-Family PIVAULT2 & PIVAULT1 links
 */

import * as engine from "./crypto-engine.js";
import * as ext from "./pivault-v2-ext.js";
import * as pivault2 from "./pivault2.js";
import * as safetyAuth from "./safety-auth.js";
import { renderQrSvg } from "./qr.js";
import { formatSealCode, renderSealSvg } from "./seal-art.js";
import { isSafeRasterImage, safeDownloadMime } from "./open.js";
import {
  MAX_HOSTED_BYTES,
  MAX_HOSTED_PLAIN_BYTES,
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  copyText,
  formatBytes,
  packEnvelope,
  sanitizeFilename,
  triggerDownload,
  unpackEnvelope,
} from "./bne2.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const TTL_BY_MODE = { burn: 86400, "1h": 3600, "24h": 86400, "7d": 604800 };
const PREKEY_STORAGE_PREFIX = "brave-prekeys:";
const PREKEY_POOL_SIZE = 32;
const RECV_PIN_PREFIX = "BRAVE-RECV-PIN-V1:";

function groupFingerprint(hex) {
  return hex.toUpperCase().replace(/(.{8})/g, "$1 ").trim();
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hexToBytes(hex) {
  const s = String(hex || "").trim();
  const out = new Uint8Array(s.length >>> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.byteLength; }
  return out;
}

function bytesToDataUri(bytes, mime) {
  return `data:${mime};base64,${bytesToB64(bytes)}`;
}

async function sha256Hex(bytes) {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function ctBytesEq(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.byteLength !== b.byteLength) return false;
  let d = 0;
  for (let i = 0; i < a.byteLength; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export async function computeRecvPinBytes(pubSha256, signerPubHex = "") {
  const normPub = String(pubSha256 || "").trim().toLowerCase();
  const normSigner = String(signerPubHex || "").trim().toLowerCase();
  const msg = ENC.encode(`${RECV_PIN_PREFIX}${normPub}:${normSigner}`);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", msg));
}

export async function computeRecvPinB64Url(pubSha256, signerPubHex = "") {
  return base64UrlEncode(await computeRecvPinBytes(pubSha256, signerPubHex));
}

export function parseRecvPinFragment(hash) {
  const raw = String(hash || "").trim();
  if (!raw || raw === "#") return { kind: "none" };
  const s = raw.startsWith("#") ? raw.slice(1) : raw;
  if (!s.startsWith("v.")) return { kind: "invalid" };
  const b64 = s.slice(2);
  if (!/^[A-Za-z0-9_-]{43}$/.test(b64)) return { kind: "invalid" };
  try {
    const pinBytes = base64UrlDecode(b64);
    if (pinBytes.byteLength !== 32) return { kind: "invalid" };
    return { kind: "pinned", pinBytes };
  } catch {
    return { kind: "invalid" };
  }
}

function prekeySignTranscript(pubSha256, prekeyId, prekeyPubBytes) {
  return concatBytes(ENC.encode(`BRAVE-PREKEY-V1:${String(pubSha256).toLowerCase()}:${prekeyId}:`), prekeyPubBytes);
}

async function verifyPrekeySignature(signerPubHex, pubSha256, prekeyId, prekeyPubBytes, sigBytes) {
  if (!/^[0-9a-f]{64}$/i.test(signerPubHex || "")) return false;
  if (!(sigBytes instanceof Uint8Array) || sigBytes.byteLength !== 64) return false;
  try {
    const pubKey = await crypto.subtle.importKey("raw", hexToBytes(signerPubHex), { name: "Ed25519" }, false, ["verify"]);
    const msg = prekeySignTranscript(pubSha256, prekeyId, prekeyPubBytes);
    return await crypto.subtle.verify("Ed25519", pubKey, sigBytes, msg);
  } catch {
    return false;
  }
}

function isValidPrekeyEntry(entry) {
  if (typeof entry === "string") {
    try { return b64ToBytes(entry).byteLength >= 1000; } catch { return false; }
  }
  if (entry && typeof entry === "object" && typeof entry.seedB64 === "string") {
    try { return b64ToBytes(entry.seedB64).byteLength === 32; } catch { return false; }
  }
  return false;
}

async function materializePrekeyEntry(entry) {
  if (!isValidPrekeyEntry(entry)) return null;
  if (typeof entry === "string") return b64ToBytes(entry);
  if (entry && typeof entry === "object" && typeof entry.seedB64 === "string") {
    const seed = b64ToBytes(entry.seedB64);
    try {
      const suiteBitmap = Number(entry.suiteBitmap) || pivault2.PIVAULT2_CONSTANTS.BITMAP_V2_5FAM_ONLINE;
      const kp = await pivault2.pivault2KeyGenFromSeed(seed, { suiteBitmap, cryptoEngine: engine });
      return kp.secFile;
    } finally {
      seed.fill(0);
    }
  }
  return null;
}

function lookupLocalPrekey(prekeyId) {
  if (!prekeyId || typeof localStorage === "undefined") return null;
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k || !k.startsWith(PREKEY_STORAGE_PREFIX)) continue;
      const raw = localStorage.getItem(k);
      if (!raw) continue;
      const parsed = JSON.parse(raw);
      if (parsed?.keys && prekeyId in parsed.keys) {
        return { storageKey: k, entry: parsed.keys[prekeyId] };
      }
    }
  } catch {}
  return null;
}

function burnLocalPrekey(storageKey, prekeyId) {
  if (!storageKey || !prekeyId || typeof localStorage === "undefined") return;
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed?.keys && prekeyId in parsed.keys) {
      delete parsed.keys[prekeyId];
      if (Object.keys(parsed.keys).length === 0) localStorage.removeItem(storageKey);
      else localStorage.setItem(storageKey, JSON.stringify(parsed));
    }
  } catch {}
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const ch of children) if (ch !== null && ch !== undefined) node.append(ch);
  return node;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export function buildRecoverySheetHtml({ label, receiveUrl, fingerprint, safetyWords, suiteLabel, paperKeyLine, createdAt }) {
  const safeLabel = escapeHtml(label || "Private receiving link");
  const safeUrl = escapeHtml(receiveUrl);
  const safeFp = escapeHtml(groupFingerprint(fingerprint));
  const safeWords = escapeHtml(safetyWords || safetyAuth.formatSafetyPhrase(fingerprint));
  const safeSuite = escapeHtml(suiteLabel || "5-Family Sovereign (X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344-SHAKE)");
  const safeKey = escapeHtml(paperKeyLine);
  const safeDate = escapeHtml(createdAt);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>brave.new Recovery Sheet</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:36px;background:#ECECEA;color:#0B0B0A;font:14.5px/1.6 "Helvetica Neue",-apple-system,BlinkMacSystemFont,sans-serif}
main{max-width:660px;margin:0 auto;background:#FAFAFA;border:1px solid rgba(11,11,10,.12);border-radius:14px;padding:36px}
h1{margin:0 0 6px;font:400 24px/1.25 "Helvetica Neue",-apple-system,sans-serif;letter-spacing:-.025em}
.sub{margin:0 0 24px;color:#52524F;font-size:13.5px}
.sec{margin:14px 0;padding:15px 18px;border:1px solid rgba(11,11,10,.10);border-radius:10px;background:#FFFFFF}
.lbl{font-size:11.5px;font-weight:500;color:#52524F;margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em}
.mono{font:13px/1.55 ui-monospace,"SF Mono",Menlo,monospace;word-break:break-all;color:#0B0B0A}
.warn{border-color:rgba(154,46,34,.28);background:rgba(154,46,34,.06)}
.warn .lbl{color:#9A2E22}
ol{margin:8px 0 0;padding-left:20px;color:#52524F;font-size:13.5px}
@media print{body{background:#fff;padding:0}main{border:0;padding:12px}}
</style>
</head>
<body>
<main>
  <h1>brave.new · Personal Recovery Sheet</h1>
  <p class="sub">${safeLabel} · Created ${safeDate} · ${safeSuite}</p>
  <div class="sec"><div class="lbl">Your public receiving link (safe to share)</div><div class="mono">${safeUrl}</div></div>
  <div class="sec"><div class="lbl">6-word safety phrase (verify by voice)</div><div class="mono">${safeWords}</div></div>
  <div class="sec"><div class="lbl">Public key fingerprint (SHA3-256)</div><div class="mono">${safeFp}</div></div>
  <div class="sec warn"><div class="lbl">Private recovery key (keep strictly private)</div><div class="mono">${safeKey}</div></div>
  <div class="sec"><div class="lbl">How to restore and unlock drops later</div><ol>
    <li>Store this printed page or offline copy somewhere safe. Anyone with this key can open files locked to your permanent key.</li>
    <li>Use this recovery seed for timed links and saved .pivault files. Hosted 1-open deliveries use single-use keys, which require the original browser or your separate .json backup.</li>
    <li>The 4-character [XXXX] checksum catches typos automatically when restoring.</li>
  </ol></div>
</main>
</body>
</html>
`;
}

function tryUnpackOrFallback(plainBytes, defaultFilename = "decrypted.bin") {
  try {
    return unpackEnvelope(plainBytes);
  } catch {
    let asText = "";
    try {
      const decoded = DEC.decode(plainBytes);
      if (decoded.length <= 262144 && !/\x00/.test(decoded)) asText = decoded;
    } catch {}
    return {
      note: asText,
      files: [{ name: sanitizeFilename(defaultFilename, "decrypted.bin"), type: "application/octet-stream", bytes: plainBytes }],
    };
  }
}

async function resolveSecretKey({ secFileBytes, secPassphrase, paperKeyText }) {
  if (paperKeyText && paperKeyText.trim()) {
    const parsed = await pivault2.pivault2ParseSeedPaperKey(paperKeyText, { cryptoEngine: engine });
    if (!parsed.ok || !parsed.secBytes) {
      throw new Error((parsed.errors && parsed.errors[0]) || "That recovery key could not be verified. Check for typos.");
    }
    parsed.seed?.fill(0);
    return parsed.secBytes;
  }
  if (!secFileBytes) {
    throw new Error("Choose your key file (.sec) or paste your recovery key.");
  }
  if (pivault2.isAnyWrappedSec(secFileBytes)) {
    if (!secPassphrase) throw new Error("Your key file is password-protected. Enter its password.");
    return (await pivault2.unwrapSecV2(secFileBytes, secPassphrase, { cryptoEngine: engine })).secBytes;
  }
  return secFileBytes;
}

export async function decryptPivaultContainer(containerBytes, { secFileBytes, secPassphrase = "", paperKeyText = "", pskPassphrase = "" }) {
  const secBytes = await resolveSecretKey({ secFileBytes, secPassphrase, paperKeyText });
  try {
    if (containerBytes.byteLength < 128) {
      throw new Error("This file does not look like a complete sealed file.");
    }
    const needsPsk = pivault2.containerRequiresPsk(containerBytes);
    if (needsPsk && !pskPassphrase) {
      throw new Error("The sender protected this file with a shared password. Enter it to unlock.");
    }
    const dec = await pivault2.pivault2Decrypt(secBytes, containerBytes, {
      pskOptions: needsPsk ? { passphrase: pskPassphrase } : undefined,
      cryptoEngine: engine,
      legacyV1Ext: ext,
    });
    const envelope = tryUnpackOrFallback(dec.plaintext);
    return { ...envelope, envelope, recipientFingerprint: dec.recipientFingerprint || "" };
  } finally {
    if (secBytes !== secFileBytes) secBytes.fill(0);
  }
}

async function generatePrekeyBatch(wasm, count, suiteBitmap, onTick) {
  const results = [];
  const batchSize = 4;
  for (let start = 0; start < count; start += batchSize) {
    const end = Math.min(count, start + batchSize);
    const jobs = [];
    for (let i = start; i < end; i++) {
      const seed = crypto.getRandomValues(new Uint8Array(32));
      const seedForWorker = new Uint8Array(seed);
      jobs.push(
        wasm
          .runWithWorkerFallback(
            "pivault2_keygen_seed",
            { seed: seedForWorker, suiteBitmap },
            async () => {
              const kp = await pivault2.pivault2KeyGenFromSeed(seed, { suiteBitmap, cryptoEngine: engine });
              kp.secFile.fill(0);
              return { pubFile: kp.pubFile, fingerprint: kp.fingerprint };
            },
            [seedForWorker.buffer]
          )
          .then((res) => ({ seed, pubFile: res.pubFile }))
      );
    }
    const batch = await Promise.all(jobs);
    results.push(...batch);
    onTick?.(results.length, count);
    await new Promise((r) => setTimeout(r, 0));
  }
  return results;
}

function encodeLabelHeaders(rawLabel) {
  const clean = String(rawLabel || "").replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 64);
  if (!clean) return {};
  if (/[^\x20-\x7e]|%/.test(clean)) {
    return {
      "X-Brave-Label": encodeURIComponent(clean),
      "X-Brave-Label-Encoding": "uri-utf8",
    };
  }
  return { "X-Brave-Label": clean };
}

function decodeLabelResponse(headers) {
  const raw = headers.get("x-brave-label") || "";
  if (!raw) return "";
  const enc = (headers.get("x-brave-label-encoding") || "").trim().toLowerCase();
  if (enc === "uri-utf8") {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return raw;
}

export async function mountReceiveHub(mount, { focusOpen = false, focusSend = false } = {}) {
  mount.className = "paper-card pad-card";
  mount.textContent = "";

  let activeSecBytes = null;
  let activePrekeyJson = null;
  let activePaperKey = "";
  let backupDonePrimary = false;
  let backupDonePrekeys = false;
  let hasActiveSetup = false;

  const clearCreatedSetup = () => {
    activeSecBytes?.fill(0);
    activeSecBytes = null;
    activePrekeyJson = null;
    activePaperKey = "";
    backupDonePrimary = false;
    backupDonePrekeys = false;
    hasActiveSetup = false;
    createOut.textContent = "";
    createOut.hidden = true;
    genBtn.hidden = false;
  };

  const intro = el(
    "div",
    { class: "purpose" },
    el("h1", { class: "purpose-title", text: "Private receiving link" }),
    el("p", {
      class: "purpose-sub",
      text: "Share one public link so anyone can send you private notes or files that only you can open. Five-layer post-quantum encryption is on automatically.",
    })
  );

  // Panel 1: One-click Private Receiving Link (5-Family Sovereign + 32 one-time PQ prekeys ON BY DEFAULT!)
  const backupGuide = el(
    "p",
    { class: "guide-note" },
    el("strong", { text: "Save two backups before sharing: " }),
    "1) Your permanent key (.sec file or recovery sheet) opens timed links and saved .pivault files on any device. 2) Your one-time keys backup (.json) opens hosted 1-open deliveries on another device, because each 1-open delivery uses a single-use key stored only in this browser unless backed up."
  );
  const labelInput = el("input", { id: "recv-label-in", type: "text", class: "input", "aria-label": "Link name (optional)", placeholder: "e.g. Tips or Legal intake", maxlength: "64" });
  const wrapPassInput = el("input", { id: "recv-wrap-pass", type: "password", class: "input", "aria-label": "Private key password (optional)", placeholder: "Optional password to protect your .sec key file", autocomplete: "new-password" });
  const createErr = el("p", { class: "alert-err", role: "alert", hidden: true });
  const createOut = el("div", { class: "panel-card", hidden: true });
  const genBtn = el("button", { type: "button", class: "btn-primary", text: "Create receiving link" });

  genBtn.addEventListener("click", async () => {
    createErr.hidden = true;
    createOut.hidden = true;
    genBtn.disabled = true;
    genBtn.textContent = "Generating private keys...";
    try {
      const wasm = await import("./wasm-accel.js");
      await wasm.initWasmAccel().catch(() => null);

      const suiteBitmap = pivault2.PIVAULT2_CONSTANTS.BITMAP_V2_5FAM_ONLINE;
      const kp = await wasm.runWithWorkerFallback(
        "pivault2_keygen",
        { suiteBitmap },
        () => pivault2.pivault2KeyGen({ suiteBitmap, cryptoEngine: engine })
      );
      const safetyWords = safetyAuth.formatSafetyPhrase(kp.fingerprint);
      const suiteLabel = "5-Family Sovereign (X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344-SHAKE)";

      const wrapPass = wrapPassInput.value;
      const secDownloadBytes = wrapPass
        ? (await pivault2.wrapSecV2(kp.secFile, wrapPass, { cryptoEngine: engine })).wrappedBytes
        : new Uint8Array(kp.secFile);
      kp.secFile.fill(0);

      let signerKp = null;
      let signerPubHex = "";
      if (navigator.onLine !== false) {
        signerKp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
        signerPubHex = bytesToHex(new Uint8Array(await crypto.subtle.exportKey("raw", signerKp.publicKey)));
      }

      const label = labelInput.value.trim().slice(0, 64);
      let body = null;
      let offlineOnly = false;
      try {
        const res = await fetch("/api/v1/pubkeys", {
          method: "POST",
          headers: {
            "Content-Type": "application/octet-stream",
            ...encodeLabelHeaders(label),
            ...(signerPubHex ? { "X-Brave-Prekey-Signer": signerPubHex } : {}),
          },
          body: kp.pubFile,
        });
        body = await res.json().catch(() => ({}));
        if (!res.ok || !body.id) throw new Error(body.error || `Could not create receiving link (${res.status})`);
      } catch (netErr) {
        if (navigator.onLine === false) offlineOnly = true;
        else throw netErr;
      }

      let prekeysUploaded = 0;
      let prekeyBackupJson = null;
      let prekeysStored = false;
      if (!offlineOnly && signerKp && body?.prekeyToken) {
        const pubSha256 = body.pubSha256 || (await sha256Hex(kp.pubFile));
        const generated = await generatePrekeyBatch(wasm, PREKEY_POOL_SIZE, suiteBitmap, (done, total) => {
          genBtn.textContent = `Preparing one-time keys (${done}/${total})...`;
        });
        const uploadItems = [];
        const localSecrets = {};
        for (const item of generated) {
          const prekeyId = base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)));
          const transcript = prekeySignTranscript(pubSha256, prekeyId, item.pubFile);
          const sigBytes = new Uint8Array(await crypto.subtle.sign("Ed25519", signerKp.privateKey, transcript));
          uploadItems.push({
            prekeyId,
            pubkeyB64: bytesToB64(item.pubFile),
            sigB64: bytesToB64(sigBytes),
          });
          localSecrets[prekeyId] = { seedB64: bytesToB64(item.seed), suiteBitmap };
          item.seed.fill(0);
        }
        genBtn.textContent = "Finishing private link...";
        const pkRes = await fetch(`/api/v1/inbox/${encodeURIComponent(body.id)}/prekeys`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Brave-Prekey-Token": body.prekeyToken,
          },
          body: JSON.stringify({ signerPubHex, prekeys: uploadItems }),
        });
        const pkBody = await pkRes.json().catch(() => ({}));
        if (pkRes.ok && pkBody.ok) {
          prekeysUploaded = Number(pkBody.count) || uploadItems.length;
          const record = { inboxId: body.id, createdAt: new Date().toISOString(), keys: localSecrets };
          prekeyBackupJson = JSON.stringify(record, null, 2);
          try {
            localStorage.setItem(`${PREKEY_STORAGE_PREFIX}${body.id}`, JSON.stringify(record));
            prekeysStored = true;
          } catch {}
        }
      }
      signerKp = null;

      const idTag = offlineOnly ? kp.fingerprint.slice(0, 8) : body.id.slice(0, 8);
      let receiveUrl = "Offline keypair (share your public key directly)";
      if (!offlineOnly) {
        const pubSha256 = body.pubSha256 || (await sha256Hex(kp.pubFile));
        const pinB64 = await computeRecvPinB64Url(pubSha256, signerPubHex || "");
        receiveUrl = `${location.origin}/to/${body.id}#v.${pinB64}`;
      }
      const dateTag = new Date().toISOString().slice(0, 10);
      const urlField = el("input", { type: "text", class: "mono-field", readonly: true, value: receiveUrl });
      const doCopy = async () => {
        if (await copyText(receiveUrl)) {
          copyBtn.textContent = "Copied";
          setTimeout(() => { copyBtn.textContent = "Copy"; }, 1600);
        }
      };
      const copyBtn = el("button", {
        type: "button",
        class: "copy-inline-btn is-primary",
        text: "Copy",
        onclick: (e) => { e.stopPropagation(); doCopy(); },
      });
      const copyBar = offlineOnly ? null : el("div", {
        class: "copy-bar",
        title: "Click anywhere to copy",
        onclick: () => { urlField.select(); doCopy(); },
      }, urlField, copyBtn);

      activeSecBytes?.fill(0);
      activeSecBytes = secDownloadBytes;
      activePrekeyJson = prekeyBackupJson;
      activePaperKey = kp.paperKeyLine;
      backupDonePrimary = false;
      backupDonePrekeys = !prekeyBackupJson;
      hasActiveSetup = true;

      const checkPrimaryEl = el("span", { class: "caption mono", text: "[ ] 1. Permanent key (.sec or recovery sheet): opens timed links & .pivault files" });
      const checkPrekeysEl = prekeyBackupJson
        ? el("span", { class: "caption mono", text: `[ ] 2. One-time keys backup (.json): opens 1-open links on another device (${prekeysStored ? "also saved in this browser" : "browser storage unavailable, download now"})` })
        : null;
      const syncChecklist = () => {
        checkPrimaryEl.textContent = `${backupDonePrimary ? "[x]" : "[ ]"} 1. Permanent key (.sec or recovery sheet): opens timed links & .pivault files`;
        if (checkPrekeysEl) {
          checkPrekeysEl.textContent = `${backupDonePrekeys ? "[x]" : "[ ]"} 2. One-time keys backup (.json): opens 1-open links on another device (${prekeysStored ? "also saved in this browser" : "browser storage unavailable, download now"})`;
        }
      };

      const stampSlot = el("div", { class: "seal-slot", title: "Unique visual seal for this receiving address." });
      stampSlot.innerHTML = renderSealSvg(kp.fingerprint, { tone: "jade" });
      const qrBox = el("div", { class: "qr-box", hidden: offlineOnly });
      if (!offlineOnly) qrBox.innerHTML = renderQrSvg(receiveUrl);

      createOut.textContent = "";
      createOut.append(
        el("div", { class: "seal-lead" },
          stampSlot,
          el("div", { class: "seal-copy" },
            el("strong", { class: "card-h", text: offlineOnly ? "Offline keypair ready." : "Your receiving link is ready." }),
            el("p", {
              class: "caption",
              text: prekeysUploaded
                ? `Save both backups privately before sharing this link. This setup stays open if you switch tabs until you discard it.${prekeysStored ? "" : " This browser could not store one-time keys; download the .json backup now."}`
                : "Save your private key (.sec) or recovery sheet now. This setup stays open if you switch tabs until you discard it.",
            })
          )
        ),
        copyBar,
        el("div", { class: "safety-box" },
          el("span", { class: "proof-title is-jade", text: "6-word safety phrase (check by voice or in person)" }),
          el("span", { class: "safety-words", text: safetyWords }),
          el("span", { class: "caption mono", text: `${formatSealCode(kp.fingerprint)} · Key fingerprint: ${groupFingerprint(kp.fingerprint)}` })
        ),
        el("div", { class: "stack" },
          el("span", { class: "label-sm", text: "Recovery checklist" }),
          checkPrimaryEl,
          checkPrekeysEl
        ),
        el("div", { class: "row" },
          el("button", {
            type: "button",
            class: "btn-burn btn-sm",
            text: "Download private key",
            onclick: () => {
              if (!activeSecBytes) return;
              triggerDownload(activeSecBytes, `brave-receive-${idTag}.sec`);
              backupDonePrimary = true;
              syncChecklist();
            },
          }),
          offlineOnly ? el("button", { type: "button", class: "btn-primary btn-sm", text: "Download public key", onclick: () => triggerDownload(kp.pubFile, `brave-public-${idTag}.pub`) }) : null,
          el("button", {
            type: "button",
            class: "btn-outline btn-sm",
            text: "Recovery sheet",
            onclick: () => {
              const html = buildRecoverySheetHtml({ label, receiveUrl, fingerprint: kp.fingerprint, safetyWords, suiteLabel, paperKeyLine: activePaperKey || kp.paperKeyLine, createdAt: dateTag });
              triggerDownload(ENC.encode(html), `brave-recovery-${idTag}.html`, "text/html;charset=utf-8");
              backupDonePrimary = true;
              syncChecklist();
            },
          }),
          prekeyBackupJson
            ? el("button", {
                type: "button",
                class: "btn-outline btn-sm",
                text: "One-time keys backup",
                onclick: () => {
                  if (!activePrekeyJson) return;
                  triggerDownload(ENC.encode(activePrekeyJson), `brave-prekeys-${idTag}.json`, "application/json");
                  backupDonePrekeys = true;
                  syncChecklist();
                },
              })
            : null,
          el("button", {
            type: "button",
            class: "btn-burn-soft",
            text: "Done / Discard setup",
            onclick: clearCreatedSetup,
          })
        ),
        offlineOnly ? null : el("div", { class: "qr-panel" }, qrBox, el("span", { class: "caption", text: "Anyone with this QR or link can send you private files without an account." }))
      );
      createOut.hidden = false;
    } catch (err) {
      createErr.textContent = err.message || "Could not create receiving link.";
      createErr.hidden = false;
    } finally {
      genBtn.disabled = false;
      genBtn.textContent = "Create receiving link";
    }
  });

  const paneCreate = el("div", { class: "sub-panel" },
    backupGuide,
    el("div", { class: "stack" }, el("label", { class: "label-sm", for: "recv-label-in", text: "Link name (optional)" }), labelInput),
    el("div", { class: "stack" }, el("label", { class: "label-sm", for: "recv-wrap-pass", text: "Private key password (optional)" }), wrapPassInput),
    createErr, genBtn, createOut
  );

  // Panel 2: Send to someone else's receiving link
  const toInput = el("input", { id: "recv-to-url", type: "url", class: "input mono", "aria-label": "Recipient receiving link", placeholder: "https://brave.new/to/..." });
  const toErr = el("p", { class: "alert-err", role: "alert", hidden: true });
  const toBtn = el("button", { type: "button", class: "btn-primary btn-sm", text: "Open receiving link" });
  const openRecipient = async () => {
    toErr.hidden = true;
    const raw = toInput.value.trim();
    if (!raw) { toErr.textContent = "Paste a receiving link first."; toErr.hidden = false; return; }
    try {
      const u = new URL(raw, location.origin);
      const m = /^\/to\/([A-Za-z0-9_-]{12,64})\/?$/.exec(u.pathname);
      if (!m) throw new Error("Expected a brave.new/to/<id> link.");
      history.pushState(null, "", `/to/${m[1]}${u.hash || ""}`);
      await mountSendTo(mount, m[1], { hash: u.hash || "" });
    } catch (e) {
      toErr.textContent = e.message || "Invalid receiving link.";
      toErr.hidden = false;
    }
  };
  toBtn.addEventListener("click", openRecipient);
  toInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); openRecipient(); } });
  const paneSend = el("div", { class: "sub-panel", hidden: true },
    el("p", { class: "body-muted", text: "Paste someone's receiving link (/to/...) to lock a note or file so only their private key can open it." }),
    el("div", { class: "stack" }, el("label", { class: "label-sm", for: "recv-to-url", text: "Recipient link" }), toInput),
    toErr, el("div", { class: "row" }, toBtn)
  );

  // Panel 3: Open a local sealed file
  let loadedContainer = null, loadedSec = null, unlockedFiles = [];
  const ctIn = el("input", { type: "file", accept: ".pivault,application/octet-stream", "aria-label": "Choose sealed .pivault file", tabindex: "-1", class: "sr-only" });
  const ctBtn = el("button", { type: "button", class: "btn-outline btn-sm", text: "Choose sealed file" });
  const ctLbl = el("span", { class: "caption", role: "status", text: "No file chosen" });
  ctBtn.addEventListener("click", () => ctIn.click());
  const secIn = el("input", { type: "file", accept: ".sec,application/octet-stream", "aria-label": "Choose primary private key (.sec)", tabindex: "-1", class: "sr-only" });
  const secBtn = el("button", { type: "button", class: "btn-outline btn-sm", text: "Choose private key" });
  const secLbl = el("span", { class: "caption", role: "status", text: "Or paste your recovery phrase below" });
  secBtn.addEventListener("click", () => secIn.click());
  const secPassIn = el("input", { type: "password", class: "input", "aria-label": "Password for private key", placeholder: "Password for private key", hidden: true });
  const paperIn = el("input", { type: "text", class: "input", "aria-label": "Recovery phrase", placeholder: "Or paste your recovery phrase", autocomplete: "off" });
  const pskIn = el("input", { type: "password", class: "input", "aria-label": "Shared password from sender", placeholder: "Shared password from sender", hidden: true });
  const decErr = el("p", { class: "alert-err", role: "alert", hidden: true });
  const decOut = el("div", { class: "panel-card", hidden: true });
  const decBtn = el("button", { type: "button", class: "btn-primary btn-sm", text: "Unlock locally" });

  ctIn.addEventListener("change", async () => {
    const f = ctIn.files?.[0];
    if (!f) return;
    loadedContainer = new Uint8Array(await f.arrayBuffer());
    ctLbl.textContent = `${f.name} (${formatBytes(loadedContainer.byteLength)})`;
    pskIn.hidden = !pivault2.containerRequiresPsk(loadedContainer);
  });
  secIn.addEventListener("change", async () => {
    const f = secIn.files?.[0];
    if (!f) return;
    loadedSec = new Uint8Array(await f.arrayBuffer());
    secLbl.textContent = `${f.name} (${formatBytes(loadedSec.byteLength)})`;
    secPassIn.hidden = !pivault2.isAnyWrappedSec(loadedSec);
  });
  decBtn.addEventListener("click", async () => {
    decErr.hidden = true; decOut.hidden = true;
    for (const f of unlockedFiles) f.bytes.fill(0);
    unlockedFiles = [];
    if (!loadedContainer) { decErr.textContent = "Choose a sealed file first."; decErr.hidden = false; return; }
    decBtn.disabled = true; decBtn.textContent = "Unlocking...";
    try {
      const res = await decryptPivaultContainer(loadedContainer, {
        secFileBytes: loadedSec,
        secPassphrase: secPassIn.value,
        paperKeyText: paperIn.value,
        pskPassphrase: pskIn.value,
      });
      const env = res.envelope;
      let verSender = null;
      if (env.auth) verSender = await safetyAuth.verifyEnvelopeAuth(env, { recipientFp: res.recipientFingerprint });
      unlockedFiles = env.files || [];
      decOut.textContent = "";
      decOut.append(el("strong", { class: "card-h", text: "Unlocked on your device." }));
      if (verSender?.verified) {
        decOut.append(el("div", { class: "safety-box" },
          el("span", { class: "proof-title is-jade", text: verSender.pqSigned ? "Verified sender · Post-quantum signature" : "Verified sender" }),
          el("span", { class: "safety-words", text: verSender.safetyWords })
        ));
      }
      if (env.note) decOut.append(el("pre", { class: "note-out", text: env.note }));
      if (unlockedFiles.length) {
        const ul = el("ul", { class: "file-list" });
        for (const f of unlockedFiles) {
          const safeName = sanitizeFilename(f.name, "file.bin");
          const li = el("li", { class: "file-item" },
            el("div", { class: "file-top" },
              el("span", { class: "file-name", text: `${safeName} (${formatBytes(f.bytes.byteLength)})` }),
              el("button", { type: "button", class: "btn-primary btn-sm", text: "Download", onclick: () => triggerDownload(f.bytes, safeName, safeDownloadMime(f.type)) })
            )
          );
          if (isSafeRasterImage(f.type, f.bytes)) {
            li.append(el("img", { class: "preview-img", alt: safeName, src: bytesToDataUri(f.bytes, String(f.type).split(";")[0].trim().toLowerCase()) }));
          }
          ul.append(li);
        }
        decOut.append(ul);
      }
      decOut.hidden = false;
    } catch (e) {
      decErr.textContent = e.message || "Could not unlock file.";
      decErr.hidden = false;
    } finally {
      decBtn.disabled = false; decBtn.textContent = "Unlock locally";
    }
  });
  const paneUnlock = el("div", { class: "sub-panel", hidden: true },
    el("p", { class: "body-muted", text: "Unlock a saved .pivault file using your permanent private key (.sec) or recovery phrase. Everything stays on your device." }),
    el("div", { class: "row" }, ctIn, ctBtn, ctLbl),
    el("div", { class: "row" }, secIn, secBtn, secLbl),
    secPassIn, paperIn, pskIn, decErr,
    el("div", { class: "row" }, decBtn),
    decOut
  );

  const tabs = [
    ["create", "Create link", paneCreate],
    ["send", "Send to an address", paneSend],
    ["unlock", "Open file", paneUnlock],
  ];
  const tabBtns = {};
  const setSub = (id) => {
    for (const [k, , pane] of tabs) {
      pane.hidden = k !== id;
      tabBtns[k].classList.toggle("is-on", k === id);
      tabBtns[k].setAttribute("aria-selected", String(k === id));
    }
  };
  const tabBar = el("div", { class: "sub-tabs", role: "tablist" },
    ...tabs.map(([k, lbl]) => {
      const b = el("button", { type: "button", class: k === "create" ? "sub-tab is-on" : "sub-tab", role: "tab", "aria-selected": String(k === "create"), text: lbl, onclick: () => setSub(k) });
      tabBtns[k] = b;
      return b;
    })
  );

  mount.append(intro, tabBar, paneCreate, paneSend, paneUnlock);
  if (focusOpen) setSub("unlock");
  else if (focusSend) { setSub("send"); toInput.focus(); }

  const onBeforeUnload = (ev) => {
    if (hasActiveSetup && (!backupDonePrimary || !backupDonePrekeys)) {
      ev.preventDefault();
      ev.returnValue = "";
    }
  };
  window.addEventListener("beforeunload", onBeforeUnload);

  return {
    setSub,
    dispose() {
      window.removeEventListener("beforeunload", onBeforeUnload);
      clearCreatedSetup();
      loadedContainer?.fill(0);
      loadedSec?.fill(0);
      for (const f of unlockedFiles) f.bytes?.fill(0);
      unlockedFiles = [];
      labelInput.value = wrapPassInput.value = toInput.value = secPassIn.value = paperIn.value = pskIn.value = "";
      mount.textContent = "";
    },
  };
}

export async function mountSendTo(mount, pubId, opts = {}) {
  const rawHash = typeof opts.hash === "string" ? opts.hash : (typeof location !== "undefined" ? location.hash : "");
  const pinState = parseRecvPinFragment(rawHash);
  if (pinState.kind === "invalid") {
    mount.className = "paper-card pad-card";
    mount.textContent = "";
    mount.append(
      el("h1", { class: "serif-h", text: "Invalid receiving link verification pin." }),
      el("p", { class: "body-muted", text: "The #v. verification fragment on this link is incomplete or corrupted. Ask the recipient for the full link." })
    );
    return;
  }

  mount.className = "paper-card pad-card";
  mount.textContent = "";
  mount.append(el("p", { class: "body-muted", text: "Checking receiving link..." }));

  let res;
  try {
    res = await fetch(`/api/v1/pubkeys/${encodeURIComponent(pubId)}`, { cache: "no-store" });
  } catch {
    mount.textContent = "";
    mount.append(
      el("h1", { class: "serif-h", text: "Could not reach the server." }),
      el("p", { class: "body-muted", text: "Check your connection and try again." }),
      el("div", { class: "row" }, el("button", { type: "button", class: "btn-primary btn-sm", text: "Try again", onclick: () => mountSendTo(mount, pubId, opts) }))
    );
    return;
  }

  if (!res.ok) {
    mount.textContent = "";
    mount.append(
      el("h1", { class: "serif-h", text: "This receiving link is unavailable." }),
      el("p", { class: "body-muted", text: "It may have expired or the link may be incomplete." })
    );
    return;
  }

  const pubBytes = new Uint8Array(await res.arrayBuffer());
  const pubSha256 = await sha256Hex(pubBytes);
  const label = decodeLabelResponse(res.headers);
  const boundSignerHex = (res.headers.get("x-brave-prekey-signer") || "").trim().toLowerCase();
  let parsed;
  try { parsed = await pivault2.pivault2ParsePub(pubBytes, { cryptoEngine: engine }); }
  catch (err) { mount.textContent = `Could not verify recipient key: ${err.message}`; return; }

  // Authenticate recipient static key and optional prekey signer against the #v. URL fragment pin.
  // Unpinned legacy /to/<id> links never trust server-supplied prekey signers or one-time prekeys.
  let pinnedSignerHex = "";
  let pinVerified = false;
  if (pinState.kind === "pinned") {
    const validBoundSigner = /^[0-9a-f]{64}$/.test(boundSignerHex) ? boundSignerHex : "";
    const pinWithSigner = validBoundSigner ? await computeRecvPinBytes(pubSha256, validBoundSigner) : null;
    const pinStaticOnly = await computeRecvPinBytes(pubSha256, "");
    if (pinWithSigner && ctBytesEq(pinState.pinBytes, pinWithSigner)) {
      pinVerified = true;
      pinnedSignerHex = validBoundSigner;
    } else if (ctBytesEq(pinState.pinBytes, pinStaticOnly)) {
      pinVerified = true;
      pinnedSignerHex = "";
    } else {
      mount.textContent = "";
      mount.append(
        el("h1", { class: "serif-h", text: "Receiving link verification failed." }),
        el("p", { class: "body-muted", text: "The server's public key or prekey signer does not match this link's #v. verification pin. Nothing was sent." })
      );
      return;
    }
  }

  // A one-time key belongs to one explicit single-open send and requires a fragment-pinned signer.
  // Repeatable links, unpinned links, and .pivault files use the permanent recipient key.
  async function takePrekey() {
    if (!pinnedSignerHex) return null;
    const pkRes = await fetch(`/api/v1/inbox/${encodeURIComponent(pubId)}/prekey`, { method: "POST", cache: "no-store" });
    if (pkRes.status === 204) return null;
    if (pkRes.status === 429) throw new Error("Too many one-time key requests. Please wait a moment and try again.");
    if (pkRes.status !== 200) throw new Error("Could not retrieve a one-time key. Please try again.");
    const pkData = await pkRes.json();
    const pub = b64ToBytes(pkData.pubkeyB64);
    const sig = b64ToBytes(pkData.sigB64);
    if (!pkData.prekeyId || !(await verifyPrekeySignature(pinnedSignerHex, pubSha256, pkData.prekeyId, pub, sig))) {
      throw new Error("Could not verify this one-time key. Nothing was sent.");
    }
    const parsedKey = await pivault2.pivault2ParsePub(pub, { cryptoEngine: engine });
    return { prekeyId: pkData.prekeyId, pubBytes: pub, parsed: parsedKey };
  }

  const files = [];
  let selectedMode = "burn";
  let kdfProfile = 1;
  let senderIdentity = null;
  let readingFiles = 0;
  let sealingNow = false;
  let sendGen = 0;

  const noteInput = el("textarea", {
    class: "pad-input",
    rows: "4",
    "aria-label": "Private note for recipient",
    placeholder: "Write a private note or drop files for this recipient...",
    autofocus: true,
  });
  const chipsWrap = el("div", { class: "chips", hidden: true });
  const filePicker = el("input", { type: "file", multiple: true, "aria-label": "Choose files for recipient", tabindex: "-1", class: "sr-only" });
  const attachBtn = el("button", { type: "button", class: "drop-btn", text: "Drop files up to 50 MB, or choose files" });
  attachBtn.addEventListener("click", () => filePicker.click());

  let syncSendLock = () => {};

  function renderChips() {
    chipsWrap.textContent = "";
    chipsWrap.hidden = files.length === 0;
    files.forEach((f, idx) => {
      chipsWrap.append(
        el("span", { class: "chip" },
          el("span", { class: "chip-name", text: f.name }),
          el("span", { class: "chip-size", text: formatBytes(f.bytes.byteLength) }),
          el("button", { type: "button", class: "chip-rm", text: "×", onclick: () => { if (sealingNow || readingFiles > 0) return; files[idx].bytes.fill(0); files.splice(idx, 1); renderChips(); } })
        )
      );
    });
  }
  async function addFiles(list, names = null) {
    if (sealingNow) return;
    const arr = Array.from(list || []);
    if (!arr.length) return;
    const myGen = sendGen;
    readingFiles++;
    syncSendLock();
    const batch = [];
    try {
      for (let i = 0; i < arr.length; i++) {
        const f = arr[i];
        const nm = (names && names[i]) || f.name || `file-${Date.now()}.bin`;
        const b = new Uint8Array(await f.arrayBuffer());
        batch.push({ name: nm, type: f.type || "application/octet-stream", bytes: b });
      }
      if (myGen !== sendGen) {
        batch.forEach((x) => x.bytes.fill(0));
        return;
      }
      files.push(...batch);
      errLine.hidden = true;
      renderChips();
    } catch (e) {
      batch.forEach((x) => x.bytes.fill(0));
      if (myGen === sendGen) {
        errLine.textContent = e?.message || "Could not read selected file(s). None of the files in that selection were added.";
        errLine.hidden = false;
        renderChips();
      }
    } finally {
      readingFiles = Math.max(0, readingFiles - 1);
      syncSendLock();
    }
  }
  filePicker.addEventListener("change", async () => { await addFiles(filePicker.files); filePicker.value = ""; });

  // Quiet optional human-language shared password field (automatically wires PSK-Argon2id bit 0x0040 when filled!)
  const pskInput = el("input", {
    type: "password",
    class: "pass-field",
    placeholder: "Optional shared password",
    autocomplete: "new-password",
  });
  const pskGen = el("button", {
    type: "button", class: "quiet-btn", text: "Create words",
    onclick: () => {
      const r = safetyAuth.generateDicewarePassphrase(6);
      pskInput.value = r.passphrase; pskInput.type = "text";
      pskReveal.textContent = "Hide";
    },
  });
  const pskReveal = el("button", {
    type: "button", class: "quiet-btn", text: "Show",
    onclick: () => {
      const s = pskInput.type === "password";
      pskInput.type = s ? "text" : "password";
      pskReveal.textContent = s ? "Hide" : "Show";
    },
  });
  const kdf64 = el("button", { type: "button", class: "kdf-btn is-on", text: "Standard" });
  const kdf256 = el("button", { type: "button", class: "kdf-btn", text: "Maximum", title: "Maximum is best on desktop." });
  kdf64.onclick = () => { kdfProfile = 1; kdf64.classList.add("is-on"); kdf256.classList.remove("is-on"); };
  kdf256.onclick = () => { kdfProfile = 2; kdf256.classList.add("is-on"); kdf64.classList.remove("is-on"); };
  const pskBand = el("div", { class: "drawer-band" },
    el("div", { class: "pass-bar" }, pskInput, pskGen, pskReveal),
    el("div", { class: "pass-meta" },
      el("span", { class: "caption", text: "Optional extra lock: protects this drop even if all public-key math were ever broken." }),
      el("div", { class: "kdf-seg" }, kdf64, kdf256)
    )
  );

  // Single merged post-quantum signature checkbox (Ed25519 + SLH-DSA-SHAKE-256f)
  const signChk = el("input", { type: "checkbox" });
  const signWordsLbl = el("span", { class: "caption mono", hidden: true });
  signChk.addEventListener("change", async () => {
    if (signChk.checked) {
      if (!senderIdentity || !senderIdentity.pq) {
        senderIdentity = await safetyAuth.generateSenderIdentity("", { pq: true });
      }
      signWordsLbl.textContent = `Signature words: ${senderIdentity.safetyWords}`;
      signWordsLbl.hidden = false;
    } else {
      signWordsLbl.hidden = true;
    }
  });
  const signBand = el("div", { class: "drawer-band adv-bar" },
    el("label", { class: "chk-opt" },
      signChk,
      el("span", { class: "chk-copy" },
        el("span", { class: "chk-title", text: "Prove it came from me" }),
        el("span", { class: "chk-desc", text: "Adds a post-quantum signature so the recipient can confirm you sent this." })
      )
    ),
    signWordsLbl
  );

  const modeHelp = el("p", { class: "caption", role: "status" });
  const setModeHelp = () => {
    modeHelp.textContent = selectedMode === "burn"
      ? (pinnedSignerHex
          ? "Uses one of the recipient's pinned single-use keys (if available) for forward secrecy. Otherwise uses their permanent key."
          : (pinVerified
              ? "This receiving link pins the recipient's permanent key (no one-time keys registered)."
              : "This link has no #v. verification pin, so one-time keys are disabled. Uses the recipient's permanent key (confirm the 6 words above)."))
      : "Uses the recipient's permanent key so it can be opened on any device with their .sec file or recovery sheet.";
  };
  setModeHelp();
  const modeButtons = [];
  const modeDefs = [["burn", "1 open"], ["24h", "24 hours"], ["7d", "7 days"], ["offline", "Save file"]];
  const modeSeg = el("div", { class: "mode-seg", role: "radiogroup", "aria-label": "Expiration rule" },
    ...modeDefs.map(([val, lbl]) => {
      const b = el("button", {
        type: "button",
        class: val === "burn" ? "mode-seg-btn is-on" : "mode-seg-btn",
        role: "radio",
        "aria-checked": String(val === "burn"),
        text: lbl,
        onclick: () => {
          selectedMode = val;
          setModeHelp();
          for (const [mv, mb] of modeButtons) {
            mb.classList.toggle("is-on", mv === val);
            mb.setAttribute("aria-checked", String(mv === val));
          }
          syncSendLock();
        },
      });
      modeButtons.push([val, b]);
      return b;
    })
  );

  const errLine = el("p", { class: "alert-err", role: "alert", hidden: true });
  const outWrap = el("div", { class: "panel-card", hidden: true });
  const sealBtn = el("button", { type: "button", class: "btn-primary", text: "Seal & copy link" });

  syncSendLock = () => {
    const locked = sealingNow || readingFiles > 0;
    sealBtn.disabled = locked;
    if (!sealingNow) {
      sealBtn.textContent = readingFiles > 0
        ? "Preparing files..."
        : (selectedMode === "offline" ? "Save offline file" : "Seal & copy link");
    }
  };

  async function doSealTo() {
    if (sealingNow || sealBtn.disabled) return;
    if (readingFiles > 0) {
      errLine.textContent = "Wait for selected files to finish loading before sealing.";
      errLine.hidden = false;
      return;
    }
    errLine.hidden = true; outWrap.hidden = true;
    if (!noteInput.value.trim() && files.length === 0) {
      errLine.textContent = "Write a note or attach a file first.";
      errLine.hidden = false;
      return;
    }
    const controls = [noteInput, filePicker, attachBtn, pskInput, pskReveal, pskGen, signChk, kdf64, kdf256,
      ...modeButtons.map(([, b]) => b), ...chipsWrap.querySelectorAll("button")];
    controls.forEach(control => { control.disabled = true; });
    sealingNow = true;
    sealBtn.disabled = true;
    sealBtn.textContent = signChk.checked ? "Signing & sealing..." : "Sealing on your device...";
    try {
      if (signChk.checked && !senderIdentity) throw new Error("Wait for the signing key to be ready and try again.");
      const sendMode = selectedMode;
      const originalBytes = ENC.encode(noteInput.value).byteLength + files.reduce((a, f) => a + f.bytes.byteLength, 0);
      if (sendMode !== "offline" && originalBytes > MAX_HOSTED_PLAIN_BYTES) {
        throw new Error("Exceeds the 50 MB hosted limit (nothing was uploaded). Use Save file mode for larger files.");
      }
      const activePrekey = sendMode === "burn" ? await takePrekey() : null;
      const targetPub = activePrekey ? activePrekey.pubBytes : pubBytes;
      const targetFp = activePrekey ? activePrekey.parsed.fingerprint : parsed.fingerprint;
      let authMeta = null;
      if (signChk.checked && senderIdentity) {
        authMeta = await safetyAuth.signEnvelopeAuth({ note: noteInput.value, files, recipientFp: targetFp }, senderIdentity);
      }
      const plain = packEnvelope({ note: noteInput.value, files, auth: authMeta });
      const psk = pskInput.value;
      const wasm = await import("./wasm-accel.js");
      await wasm.initWasmAccel().catch(() => null);
      const plainCopy = new Uint8Array(plain);
      const pubCopy = new Uint8Array(targetPub);
      const encOpts = psk ? { pskOptions: { passphrase: psk, argon2Profile: kdfProfile } } : {};
      const enc = await wasm.runWithWorkerFallback(
        "pivault2_encrypt",
        { pubBytes: pubCopy, plain: plainCopy, opts: encOpts },
        () => pivault2.pivault2Encrypt(targetPub, plain, { ...encOpts, cryptoEngine: engine }),
        [plainCopy.buffer, pubCopy.buffer]
      );
      plain.fill(0);

      const wireBtn = el("button", {
        type: "button", class: "link-btn", text: "Inspect proof",
        onclick: async () => {
          const sf = await import("./seal-flow.js");
          await sf.openWireProofModal(enc.sealedBytes, { chunks: enc.chunks, endpoint: sendMode === "offline" ? "Offline .pivault" : "POST /api/v1/blobs" });
        },
      });

      const dateTag = new Date().toISOString().slice(0, 10);
      if (sendMode === "offline") {
        triggerDownload(enc.sealedBytes, `private-${dateTag}.pivault`);
        outWrap.textContent = "";
        outWrap.append(
          el("strong", { class: "card-h", text: "Offline sealed file saved." }),
          el("p", { class: "caption", text: "Only this recipient's permanent private key (.sec or recovery sheet) can open this file." }),
          el("div", { class: "row" }, wireBtn)
        );
        outWrap.hidden = false;
        return;
      }

      if (enc.sealedBytes.byteLength > MAX_HOSTED_BYTES) {
        enc.sealedBytes.fill(0);
        throw new Error("Encrypted payload exceeds the 60 MiB hosted limit (nothing was uploaded). Use Save file mode instead.");
      }
      const up = await fetch("/api/v1/blobs", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Brave-Burn": String(sendMode === "burn"),
          "X-Brave-Ttl": String(TTL_BY_MODE[sendMode] || 86400),
        },
        body: enc.sealedBytes,
      });
      const body = await up.json().catch(() => ({}));
      if (!up.ok || !body.id) throw new Error(body.error || `Could not upload (${up.status})`);

      const frag = activePrekey ? `#pq.${activePrekey.prekeyId}` : "#pq";
      const shareUrl = `${location.origin}/s/${body.id}${frag}`;
      await copyText(shareUrl);
      const field = el("input", { type: "text", class: "mono-field", readonly: true, value: shareUrl });
      const doCopyUrl = async () => {
        if (await copyText(shareUrl)) { copyBtn.textContent = "Copied"; setTimeout(() => { copyBtn.textContent = "Copy"; }, 1600); }
      };
      const copyBtn = el("button", {
        type: "button", class: "copy-inline-btn is-primary", text: "Copy",
        onclick: (e) => { e.stopPropagation(); doCopyUrl(); },
      });
      outWrap.textContent = "";
      outWrap.append(
        el("strong", { class: "card-h", text: "Sealed for your recipient." }),
        el("p", {
          class: "caption",
          text: activePrekey
            ? "Locked with a single-use key for forward secrecy. Only the recipient (on their setup browser or with their .json backup) can open it."
            : "Locked with the recipient's permanent key. Only their .sec file or recovery sheet can open it.",
        }),
        el("div", { class: "copy-bar", title: "Click anywhere to copy", onclick: () => { field.select(); doCopyUrl(); } }, field, copyBtn),
        el("div", { class: "row" }, wireBtn)
      );
      outWrap.hidden = false;
    } catch (err) {
      errLine.textContent = err.message || "Could not lock payload.";
      errLine.hidden = false;
    } finally {
      sealingNow = false;
      controls.forEach(control => { control.disabled = false; });
      syncSendLock();
    }
  }

  sealBtn.addEventListener("click", doSealTo);
  const onCmdEnter = (e) => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") { e.preventDefault(); doSealTo(); } };
  noteInput.addEventListener("keydown", onCmdEnter);
  pskInput.addEventListener("keydown", onCmdEnter);

  const scratch = el("div", { class: "chamber panel-card" },
    noteInput, chipsWrap, el("div", { class: "drop-strip" }, filePicker, attachBtn), pskBand, signBand
  );
  scratch.addEventListener("dragover", (e) => { e.preventDefault(); scratch.classList.add("is-drag"); });
  scratch.addEventListener("dragleave", () => scratch.classList.remove("is-drag"));
  scratch.addEventListener("drop", async (e) => {
    e.preventDefault(); scratch.classList.remove("is-drag");
    if (sealingNow) return;
    const ens = [...(e.dataTransfer?.items || [])].map((x) => x.webkitGetAsEntry?.()).filter(Boolean);
    if (ens.some((x) => x.isDirectory)) {
      const myGen = sendGen;
      readingFiles++;
      syncSendLock();
      try {
        const { readEntry } = await import("./seal-flow.js");
        const r = [];
        for (const x of ens) r.push(...(await readEntry(x)));
        if (myGen === sendGen && r.length) await addFiles(r.map((x) => x.f), r.map((x) => x.n));
      } catch (ex) {
        if (myGen === sendGen) { errLine.textContent = ex?.message || "Could not read folder."; errLine.hidden = false; }
      } finally {
        readingFiles = Math.max(0, readingFiles - 1);
        syncSendLock();
      }
      return;
    }
    if (e.dataTransfer?.files?.length) await addFiles(e.dataTransfer.files);
  });

  const stampSlot = el("div", { class: "seal-slot", title: "Unique visual seal for this receiving address." });
  stampSlot.innerHTML = renderSealSvg(parsed.fingerprint, { tone: "jade" });
  const recipientTitle = label ? `Sending to ${label}` : `Sending to ${formatSealCode(parsed.fingerprint)}`;
  const safetyWords = safetyAuth.formatSafetyPhrase(parsed.fingerprint);

  mount.textContent = "";
  mount.append(
    el("div", { class: "seal-lead" },
      stampSlot,
      el("div", { class: "seal-copy" },
        el("h1", { class: "serif-h", text: recipientTitle }),
        el("p", { class: "caption", text: "Five-layer post-quantum encryption is active. Only this recipient's private key can unlock your drop." })
      )
    ),
    el("div", { class: "safety-box" },
      el("span", { class: "proof-title is-jade", text: "Confirm these 6 words with the recipient (by voice or another channel)" }),
      el("span", { class: "safety-words", text: safetyWords })
    ),
    scratch,
    modeSeg, modeHelp,
    sealBtn, errLine, outWrap
  );
  return {
    dispose() {
      sendGen++;
      for (const f of files) f.bytes?.fill(0);
      files.length = 0;
      senderIdentity = null;
      noteInput.value = pskInput.value = "";
      mount.textContent = "";
    },
  };
}

export function mountPqClaimControls(container, { prekeyId = null } = {}) {
  let secFileBytes = null;
  let importedPrekeyEntry = null;
  let pendingPrekeyBurn = null;
  let boundDeliveryHex = null;
  const localMatch = prekeyId ? lookupLocalPrekey(prekeyId) : null;

  const secInput = el("input", { type: "file", accept: ".sec,.json,application/octet-stream,application/json", "aria-label": prekeyId ? "Choose one-time keys backup (.json)" : "Choose primary private key (.sec)", tabindex: "-1", class: "sr-only" });
  const secBtn = el("button", { type: "button", class: "btn-outline btn-sm", text: prekeyId ? "Choose private key or backup" : "Choose private key" });
  const secStatus = el("span", { class: "caption", role: "status", text: localMatch ? "One-time key matched on this device" : "Or paste your recovery phrase below" });
  const secPass = el("input", { type: "password", class: "input", "aria-label": "Password for private key", placeholder: "Password for private key", hidden: true });
  const paperInput = el("input", { type: "text", class: "input", "aria-label": "Recovery phrase", placeholder: "Or paste your recovery phrase", autocomplete: "off", hidden: Boolean(localMatch) });
  const pskInput = el("input", { type: "password", class: "input", "aria-label": "Shared password (if the sender set one)", placeholder: "Shared password (if the sender set one)", autocomplete: "off" });

  secBtn.addEventListener("click", () => secInput.click());
  secInput.addEventListener("change", async () => {
    const f = secInput.files?.[0];
    if (!f) return;
    if (prekeyId) {
      importedPrekeyEntry = null;
      let parsed;
      try { parsed = JSON.parse(await f.text()); }
      catch {
        secStatus.textContent = "Choose your one-time keys backup (.json).";
        return;
      }
      if (parsed?.keys && prekeyId in parsed.keys) {
        const entry = parsed.keys[prekeyId];
        if (!isValidPrekeyEntry(entry)) {
          secStatus.textContent = "Matching one-time key entry in that backup is incomplete or damaged.";
          return;
        }
        importedPrekeyEntry = entry;
        secStatus.textContent = "Loaded one-time key from backup";
        secPass.hidden = true;
        return;
      }
      secStatus.textContent = "Matching one-time key not found in that backup";
      return;
    }
    secFileBytes?.fill(0);
    secFileBytes = new Uint8Array(await f.arrayBuffer());
    secStatus.textContent = `${f.name} (${formatBytes(secFileBytes.byteLength)})`;
    secPass.hidden = !pivault2.isAnyWrappedSec(secFileBytes);
  });

  container.textContent = "";
  if (localMatch) {
    container.append(
      el("div", { class: "seal-pills" },
        el("span", { class: "pill-verd" },
          el("span", { class: "dot-verd", "aria-hidden": "true" }),
          el("span", { text: "Single-use key found on this device (erased here once unlocked)" })
        )
      ),
      pskInput
    );
  } else {
    if (prekeyId) {
      secInput.accept = ".json,application/json";
      secBtn.textContent = "Choose one-time keys backup";
      secStatus.textContent = "This 1-open delivery used a single-use key. Import your one-time keys backup (.json); your permanent .sec file or recovery sheet cannot open it.";
      paperInput.hidden = true;
    }
    container.append(
      el("span", { class: "label-sm", text: prekeyId ? "One-time keys backup (.json)" : "Your permanent private key (stays on your device)" }),
      el("div", { class: "row" }, secInput, secBtn, secStatus),
      secPass, paperInput, pskInput
    );
  }

  return {
    consumeOneTimeKey() {
      if (!pendingPrekeyBurn) return false;
      if (pendingPrekeyBurn.storageKey && pendingPrekeyBurn.prekeyId) {
        burnLocalPrekey(pendingPrekeyBurn.storageKey, pendingPrekeyBurn.prekeyId);
      }
      pendingPrekeyBurn = null;
      importedPrekeyEntry = null;
      if (localMatch) localMatch.entry = null;
      return true;
    },
    clear({ burnPending = false } = {}) {
      if (burnPending && pendingPrekeyBurn) {
        this.consumeOneTimeKey();
      }
      secFileBytes?.fill(0);
      secFileBytes = null;
      importedPrekeyEntry = null;
      pendingPrekeyBurn = null;
      boundDeliveryHex = null;
      if (localMatch) localMatch.entry = null;
      secInput.value = secPass.value = paperInput.value = pskInput.value = "";
    },
    async checkReady() {
      if (prekeyId) {
        const activeEntry = importedPrekeyEntry || localMatch?.entry;
        if (!activeEntry) {
          throw new Error("Choose the matching one-time keys backup before opening. Nothing was claimed.");
        }
        if (!isValidPrekeyEntry(activeEntry)) {
          throw new Error("That one-time key backup entry is incomplete or damaged. Nothing was claimed.");
        }
        const checkSec = await materializePrekeyEntry(activeEntry);
        if (!checkSec) {
          throw new Error("Could not restore the matching one-time key from that backup. Nothing was claimed.");
        }
        try {
          await pivault2.pivault2ParseSec(checkSec, { cryptoEngine: engine });
        } catch {
          throw new Error("The matching one-time key in that backup is invalid. Nothing was claimed.");
        } finally {
          checkSec.fill(0);
        }
        return;
      }
      if (paperInput.value.trim()) {
        const parsed = await pivault2.pivault2ParseSeedPaperKey(paperInput.value, { cryptoEngine: engine });
        parsed.seed?.fill(0);
        parsed.secBytes?.fill(0);
        if (!parsed.ok) {
          throw new Error(((parsed.errors && parsed.errors[0]) || "That recovery phrase is incomplete or invalid.") + " Nothing was claimed.");
        }
        return;
      }
      if (!secFileBytes) {
        throw new Error("Choose your private key or paste your recovery key before opening.");
      }
      if (pivault2.isAnyWrappedSec(secFileBytes)) {
        if (!secPass.value) throw new Error("Enter the password for your private key.");
        const unwrapped = await pivault2.unwrapSecV2(secFileBytes, secPass.value, { cryptoEngine: engine });
        try {
          await pivault2.pivault2ParseSec(unwrapped.secBytes, { cryptoEngine: engine });
        } finally {
          unwrapped.secBytes.fill(0);
        }
        return;
      }
      try {
        await pivault2.pivault2ParseSec(secFileBytes, { cryptoEngine: engine });
      } catch {
        throw new Error("That file is not a valid private key (.sec). Nothing was claimed.");
      }
    },
    async decryptClaimed(ciphertextBytes) {
      const deliveryHex = await sha256Hex(ciphertextBytes);
      const activeEntry = importedPrekeyEntry || localMatch?.entry;
      if (activeEntry) {
        if (boundDeliveryHex && boundDeliveryHex !== deliveryHex) {
          throw new Error("This one-time key is already bound to another delivery.");
        }
        const useSec = await materializePrekeyEntry(activeEntry);
        if (!useSec) throw new Error("Could not restore one-time key");
        try {
          const res = await decryptPivaultContainer(ciphertextBytes, {
            secFileBytes: useSec,
            pskPassphrase: pskInput.value,
          });
          // C2: Bind to this delivery only; caller burns local one-time key ONLY after sender verification and display succeed.
          boundDeliveryHex = deliveryHex;
          pendingPrekeyBurn = { storageKey: localMatch?.storageKey || null, prekeyId };
          return res;
        } finally {
          useSec.fill(0);
        }
      }
      return await decryptPivaultContainer(ciphertextBytes, {
        secFileBytes,
        secPassphrase: secPass.value,
        paperKeyText: paperInput.value,
        pskPassphrase: pskInput.value,
      });
    },
  };
}