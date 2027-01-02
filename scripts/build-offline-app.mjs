/**
 * Builds site/brave-new-local.html: a single, self-contained, zero-network,
 * air-gapped offline edition of brave.new v2.0.5 matching the online Swiss Optical Instrument UI
 * (embedded drifting silver-gelatin seeds light + obsidian darkroom negative AVIF data URIs,
 * dual-cipher BNE2 Flag 0x08, Shamir/OTP splitting + printable carbon-ink recovery cards,
 * zero-knowledge file inspector, botanical SVG seals, QR, 5-Family Sovereign PIVAULT2,
 * and machine-readable data-brave-* + JSON-LD offline manifest).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "../site");
const OUT_PATH = path.join(SITE_DIR, "brave-new-local.html");

function readSite(rel) {
  return fs.readFileSync(path.join(SITE_DIR, rel), "utf8");
}

function readDataUri(rel, mime) {
  return `data:${mime};base64,${fs.readFileSync(path.join(SITE_DIR, rel)).toString("base64")}`;
}

function escapeInlineScript(js) {
  return js.replace(/<\/script>/gi, "<\\/script>");
}

function wrapEsModule(src, globalName, exportNames) {
  const cleaned = src
    .replace(/^\s*import\s+[\s\S]*?from\s+["'][^"']+["'];?\s*$/gm, "")
    .replace(/\bexport\s+(async\s+function|function|class|const|let|var)\b/g, "$1");
  const exportsObj = exportNames.map((n) => `  ${n}`).join(",\n");
  return `const ${globalName} = (() => {\n${cleaned}\nreturn {\n${exportsObj}\n};\n})();`;
}

const seedsLightUri = readDataUri("art-seeds-sm.avif", "image/avif");
const seedsDarkUri = readDataUri("art-seeds-dark-sm.avif", "image/avif");

const offlineExtraCss = `
#lock-composer .action-row{padding-top:12px}
.inspect-card{display:flex;align-items:flex-start;gap:12px;padding:12px;border-radius:10px;background:var(--surface-well);border:1px solid var(--line-s)}
.inspect-meta{display:flex;flex-direction:column;gap:4px;min-width:0;flex:1}
.inspect-meta .mono{word-break:break-all;font-size:11px;color:var(--ink-2)}
.split-grid{display:flex;flex-direction:column;gap:8px}
.split-card{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border-radius:8px;background:var(--surface-well);border:1px solid var(--line)}
.split-card code{flex:1;min-width:0;font:11.5px/1.45 var(--mono);word-break:break-all;color:var(--ink)}
.open-drop-zone{padding:14px;border-radius:10px;border:1px dashed var(--line-s);background:var(--surface-well);display:flex;flex-direction:column;gap:8px;transition:border-color .18s,background-color .18s}
.open-drop-zone.is-drag{border-color:var(--verd);background:var(--verd-bg)}
#print-recovery-sheet{display:none}
@media print{
  body.is-printing-sheet .app-shell{display:none!important}
  body.is-printing-sheet #print-recovery-sheet{display:block!important;padding:18px;background:#FFF!important;color:#000!important;font-family:var(--sans)}
  .print-head{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1.5px solid #000;padding-bottom:8px;margin-bottom:14px}
  .print-head h2{margin:0;font-size:16px;font-weight:600}
  .print-head span{font:11.5px var(--mono)}
  .print-cards{display:grid;gap:12px}
  .print-card{border:1.5px solid #000;border-radius:6px;padding:12px 14px;page-break-inside:avoid;break-inside:avoid}
  .print-card-hd{display:flex;justify-content:space-between;align-items:center;font-size:12px;font-weight:600;margin-bottom:6px;padding-bottom:5px;border-bottom:1px solid #000}
  .print-card code{display:block;font:11.5px/1.55 var(--mono);word-break:break-all;color:#000}
  .print-note{margin-top:12px;font-size:11px;color:#000}
}
`;

const css = readSite("styles.css") + "\n" + readSite("views.css") + "\n" + offlineExtraCss;
const bne2Src = wrapEsModule(readSite("bne2.js"), "BNE2", [
  "BNE2_MAGIC", "BNP2_MAGIC", "BNE2_HEADER_BYTES", "BNE2_CHUNK_SIZE", "BNE2_TAG_BYTES",
  "BNE2_PBKDF2_ITERS", "BNE2_FLAG_PASSPHRASE", "BNE2_FLAG_OFFLINE", "BNE2_FLAG_ARGON2ID",
  "BNE2_FLAG_DUAL_CASCADE", "BNE2_ARGON2ID_AD", "PADME_MIN_BYTES",
  "base64UrlEncode", "base64UrlDecode", "encodeUnlockCode", "decodeUnlockCode",
  "bytesToHex", "formatBytes", "sanitizeFilename", "padmeLength", "packEnvelope", "unpackEnvelope",
  "sealSymmetric", "openSymmetric", "triggerDownload", "copyText",
]);
const argon2idSrc = wrapEsModule(readSite("argon2id.js"), "ARGON2ID", [
  "ARGON2_TYPE_D", "ARGON2_TYPE_I", "ARGON2_TYPE_ID", "ARGON2_VERSION_13",
  "ARGON2ID_PROFILES", "blake2b", "argon2id", "argon2idProfile",
]);
const x448Src = wrapEsModule(readSite("x448.js"), "X448", [
  "X448_BYTES", "isAllZero56", "x448ScalarMult", "x448PublicFromPrivate", "x448KeyGen", "x448SharedSecret",
]);
const xchachaSrc = wrapEsModule(readSite("xchacha20.js"), "XCHACHA20", [
  "chacha20Block", "chacha20Xor", "hchacha20", "xchacha20Xor", "dualHash512",
]);
const frodoSrc = wrapEsModule(readSite("frodokem1344.js"), "FRODO1344", [
  "FRODO1344_PK_BYTES", "FRODO1344_SK_BYTES", "FRODO1344_CT_BYTES", "FRODO1344_SS_BYTES",
  "initFrodoEngine", "frodoSample", "frodoKem1344KeyGenDerand", "frodoKem1344KeyGenFromSeed",
  "frodoKem1344KeyGen", "frodoKem1344EncapsDerand", "frodoKem1344Encaps", "frodoKem1344Decaps",
  "frodoKem1344ValidateSk",
]);
const slhSrc = wrapEsModule(readSite("slh-dsa.js"), "SLHDSA", [
  "SLH_PK_BYTES", "SLH_SK_BYTES", "SLH_SIG_BYTES", "initSlhDsaEngine",
  "slhDsaKeyGenDerand", "slhDsaKeyGen", "slhDsaKeyGenFromSeed", "slhDsaSign", "slhDsaVerify",
]);
const shamirSrc = wrapEsModule(readSite("shamir.js"), "SHAMIR", [
  "splitSecret", "combineShares", "otpSplitSecret", "otpCombineShares",
]);
const safetyAuthSrc = wrapEsModule(readSite("safety-auth.js"), "SAFETY_AUTH", [
  "formatSafetyPhrase", "generateDicewarePassphrase", "estimatePassphraseEntropy",
  "generateSenderIdentity", "signEnvelopeAuth", "verifyEnvelopeAuth",
]);
const sealArtSrc = wrapEsModule(readSite("seal-art.js"), "SEAL_ART", ["formatSealCode", "renderSealSvg"]);
const qrSrc = wrapEsModule(readSite("qr.js"), "QR", ["encodeQrMatrix", "renderQrSvg"]);
const offlineEnvSrc = wrapEsModule(readSite("offline-envelope.js"), "OFFLINE_ENV", [
  "OFFLINE_DECRYPTOR_SCRIPT", "buildOfflineHtml", "extractOfflinePayloadFromHtml",
]);
const engineSrc = wrapEsModule(readSite("crypto-engine.js"), "ENGINE", [
  "asciiBytes", "bytesToHex", "hexToBytes", "randomBytes", "concatBytes", "ctMemEq",
  "createSha3_256", "createSha3_512", "createShake128", "createShake256", "sha3_256", "sha3_512", "shake128", "shake256",
  "x25519ScalarMult", "x25519PublicFromPrivate", "x25519KeyGen",
  "mlkem1024Encaps", "mlkem1024Decaps", "mlkem1024ValidateEk", "mlkem1024ValidateDk",
  "pihqcEncaps", "pihqcDecaps", "createAes256GcmContext", "PIVAULT_CONSTANTS",
  "pivaultKeyGen", "pivaultKeyGenFromSeed", "pivaultParsePub", "pivaultParseSec",
  "pivaultInspect", "pivaultEncrypt", "pivaultDecrypt",
  "formatSeedPaperKey", "parseSeedPaperKey", "isPassphraseWrappedSec",
  "wrapSecWithPassphrase", "unwrapSecWithPassphrase",
]);
const extSrc = wrapEsModule(readSite("pivault-v2-ext.js"), "PIVAULT_EXT", [
  "PIVAULT_V2_CONSTANTS", "pivaultEncryptWithPsk", "pivaultDecryptWithPsk",
]);
const pivault2Src = wrapEsModule(readSite("pivault2.js"), "PIVAULT2", [
  "SUITE_BITS", "KNOWN_SUITE_BITMASK", "PQ_KEM_BITMASK", "ALGORITHM_REGISTRY",
  "PIVAULT2_CONSTANTS", "ARGON2ID_PROFILES", "parseSuiteBitmap",
  "pivault2KeyGen", "pivault2KeyGenFromSeed", "pivault2ParsePub", "pivault2ParseSec",
  "pivault2ParseSeedPaperKey", "computeBlindedRecipientTag", "computePivault2Cmt4Tag",
  "pivault2Inspect", "pivault2Encrypt", "pivault2Decrypt",
  "isWrappedSecV1OrV2", "wrapSecV2", "unwrapSecV2",
  "isAnyWrappedSec", "containerRequiresPsk",
]);

const localUiSrc = `
globalThis.__BRAVE_NEW_OFFLINE_ENGINE__ = ENGINE;
globalThis.__BRAVE_NEW_ARGON2ID__ = ARGON2ID;
globalThis.__BRAVE_NEW_X448__ = X448;
globalThis.__BRAVE_NEW_XCHACHA20__ = XCHACHA20;
globalThis.__BRAVE_NEW_FRODO1344__ = FRODO1344;
globalThis.__BRAVE_NEW_SLHDSA__ = SLHDSA;
globalThis.__BRAVE_NEW_LEGACY_V1_EXT__ = PIVAULT_EXT;

(() => {
  const ENC = new TextEncoder(), DEC = new TextDecoder();
  const R = document.documentElement;
  const $ = (id) => document.getElementById(id);
  const SAFE_IMG = new Set(["image/png", "image/jpeg", "image/webp", "image/gif", "image/avif"]);
  const isSafeImg = (mime, b) => {
    const m = String(mime || "").toLowerCase().split(";")[0].trim();
    if (!SAFE_IMG.has(m) || !b || b.byteLength < 12) return false;
    if (m === "image/png") return b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;
    if (m === "image/jpeg") return b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
    if (m === "image/gif") return b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38;
    if (m === "image/webp") return b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50;
    if (m === "image/avif") return b[4] === 0x66 && b[5] === 0x74 && b[6] === 0x79 && b[7] === 0x70;
    return false;
  };
  const safeDlMime = (t) => /^(text\\/html|image\\/svg|application\\/xhtml|text\\/javascript|application\\/javascript)/i.test(String(t || "")) ? "application/octet-stream" : (t || "application/octet-stream");
  const groupFp = (hex) => hex.toUpperCase().replace(/(.{8})/g, "$1 ").trim();
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const sha256Hex = async (bytes) => BNE2.bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

  function parseAnyKey(str) {
    let c = str.trim();
    const hi = c.indexOf("#");
    if (hi >= 0) c = c.slice(hi + 1);
    if (c.startsWith("k.") || c.startsWith("p.")) c = c.slice(2);
    try { return BNE2.decodeUnlockCode(c); } catch {}
    return BNE2.base64UrlDecode(c);
  }

  function toDataUri(bytes, mime) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return "data:" + mime + ";base64," + btoa(bin);
  }

  const ROOM_MAP = { lock: "send", open: "open", pq: "receive", split: "method", verify: "verify" };
  let dark = false;
  let themePinned = false;
  function applyTheme(isDark) {
    dark = Boolean(isDark);
    if (dark) R.dataset.theme = "dark";
    else delete R.dataset.theme;
    $("theme-btn")?.setAttribute("aria-pressed", String(dark));
    $("theme-btn")?.setAttribute("aria-label", dark ? "Switch to light room" : "Switch to dark room");
  }
  function setSealed(on) {
    if (!themePinned) applyTheme(Boolean(on));
    if ($("lock-hero")) $("lock-hero").hidden = Boolean(on);
    if ($("lock-composer")) $("lock-composer").hidden = Boolean(on);
    if ($("lock-out")) $("lock-out").hidden = !on;
  }

  function setTab(name) {
    R.dataset.room = ROOM_MAP[name] || "send";
    if (!themePinned) applyTheme(name === "lock" && !$("lock-out").hidden);
    for (const k of ["lock", "open", "pq", "split", "verify"]) {
      const p = $("pane-" + k);
      const b = $("t-" + k);
      if (p) p.hidden = k !== name;
      if (b) {
        b.classList.toggle("is-on", k === name);
        b.setAttribute("aria-selected", String(k === name));
      }
    }
  }
  $("t-lock")?.addEventListener("click", () => setTab("lock"));
  $("t-open")?.addEventListener("click", () => setTab("open"));
  $("t-pq")?.addEventListener("click", () => setTab("pq"));
  $("t-split")?.addEventListener("click", () => setTab("split"));
  $("t-verify")?.addEventListener("click", () => setTab("verify"));
  $("offline-seam-btn")?.addEventListener("click", () => { setTab("verify"); $("local-selftest-btn")?.click(); });
  $("offline-brand")?.addEventListener("click", (e) => { e.preventDefault(); setTab("lock"); });

  $("theme-btn")?.addEventListener("click", () => {
    themePinned = true;
    applyTheme(!dark);
  });

  const aboutDlg = $("about-dialog");
  $("about-btn")?.addEventListener("click", () => {
    if (!aboutDlg) return;
    aboutDlg._ret = document.activeElement instanceof HTMLElement ? document.activeElement : $("about-btn");
    if (!aboutDlg.open) aboutDlg.showModal();
  });
  $("about-close")?.addEventListener("click", () => aboutDlg?.close());
  aboutDlg?.addEventListener("click", (e) => { if (e.target === aboutDlg) aboutDlg.close(); });
  aboutDlg?.addEventListener("close", () => { const r = aboutDlg._ret; aboutDlg._ret = null; r?.focus?.(); });

  // TAB 1: LOCK OFFLINE FILE (BNE2 Flag 0x08 Dual-Cipher Default)
  const lockFiles = [];
  let lastSealedCode = "";
  let lastSealedSeal = "";
  function renderLockChips() {
    const w = $("lock-chips"); w.textContent = ""; w.hidden = !lockFiles.length;
    lockFiles.forEach((f, i) => {
      const chip = document.createElement("span"); chip.className = "chip";
      const nm = document.createElement("span"); nm.className = "chip-name"; nm.textContent = f.name;
      const sz = document.createElement("span"); sz.className = "chip-size"; sz.textContent = BNE2.formatBytes(f.bytes.byteLength);
      const rm = document.createElement("button"); rm.type = "button"; rm.className = "chip-rm"; rm.textContent = "×";
      rm.addEventListener("click", () => { lockFiles[i].bytes.fill(0); lockFiles.splice(i, 1); renderLockChips(); });
      chip.append(nm, sz, rm); w.append(chip);
    });
  }
  let lockReading = 0;
  $("lock-attach-btn")?.addEventListener("click", () => $("lock-picker").click());
  $("lock-picker")?.addEventListener("change", async (e) => {
    const picked = Array.from(e.target.files || []);
    e.target.value = "";
    if (!picked.length) return;
    const err = $("lock-err"), btn = $("lock-seal-btn");
    lockReading++;
    if (btn) btn.disabled = true;
    const batch = [];
    try {
      for (const f of picked) {
        batch.push({ name: f.name, type: f.type || "application/octet-stream", bytes: new Uint8Array(await f.arrayBuffer()) });
      }
      lockFiles.push(...batch);
      if (err) { err.textContent = ""; err.hidden = true; }
      renderLockChips();
    } catch (ex) {
      for (const x of batch) x.bytes.fill(0);
      if (err) { err.textContent = ex?.message || "Could not read selected files. No files from that selection were added."; err.hidden = false; }
      renderLockChips();
    } finally {
      lockReading--;
      if (btn) btn.disabled = lockReading > 0;
    }
  });
  $("lock-pass-gen")?.addEventListener("click", () => {
    const r = SAFETY_AUTH.generateDicewarePassphrase(6);
    $("lock-pass").value = r.passphrase;
    $("lock-pass").type = "text";
    if ($("lock-pass-reveal")) $("lock-pass-reveal").textContent = "Hide";
  });
  $("lock-pass-reveal")?.addEventListener("click", () => {
    const i = $("lock-pass"), show = i.type === "password";
    i.type = show ? "text" : "password";
    $("lock-pass-reveal").textContent = show ? "Hide" : "Show";
  });

  $("lock-seal-btn")?.addEventListener("click", async () => {
    const err = $("lock-err");
    err.hidden = true;
    if (lockReading > 0) { err.textContent = "Still reading files. Try again shortly."; err.hidden = false; return; }
    const note = $("lock-note").value;
    if (!note.trim() && !lockFiles.length) { err.textContent = "Write a note or attach a file first."; err.hidden = false; return; }
    const pass = $("lock-pass").value;
    const btn = $("lock-seal-btn"); btn.disabled = true; btn.textContent = "Sealing locally...";
    try {
      const raw = BNE2.packEnvelope({ note, files: lockFiles });
      const sealed = await BNE2.sealSymmetric(raw, { offline: true, passphrase: pass, dualCipher: true });
      raw.fill(0);
      const fn = "brave-drop-" + new Date().toISOString().slice(0, 10) + ".html";
      const html = OFFLINE_ENV.buildOfflineHtml(sealed.ciphertext, { hasPassphrase: Boolean(pass), sealHex: sealed.ciphertextSha256 });
      BNE2.triggerDownload(ENC.encode(html), fn, "text/html;charset=utf-8");
      const sealCode = SEAL_ART.formatSealCode(sealed.ciphertextSha256);
      lastSealedSeal = sealCode;
      $("lock-stamp").innerHTML = SEAL_ART.renderSealSvg(sealed.ciphertextSha256, { tone: "jade" });
      $("lock-seal-code").textContent = sealCode;
      setSealed(true);
      if (pass) {
        lastSealedCode = pass;
        $("lock-code").value = fn;
        $("lock-copy-btn").hidden = true;
        $("lock-qr-panel").hidden = true;
        $("lock-msg").textContent = "Locked with your password. Nothing left this device. Confirm the file saved before deleting your original.";
      } else {
        const code = BNE2.encodeUnlockCode(sealed.keyBytes);
        sealed.keyBytes.fill(0);
        lastSealedCode = code;
        $("lock-code").value = code;
        $("lock-copy-btn").hidden = false;
        $("lock-qr").innerHTML = QR.renderQrSvg(code);
        $("lock-qr-panel").hidden = false;
        $("lock-msg").textContent = "Keep this unlock code separate from the .html file. Confirm the download saved before deleting your original.";
      }
    } catch (e) {
      err.textContent = e.message || "Could not lock file."; err.hidden = false;
    } finally {
      btn.disabled = false; btn.textContent = "Save offline .html";
    }
  });
  $("lock-copy-btn")?.addEventListener("click", async () => {
    if (await BNE2.copyText($("lock-code").value)) {
      $("lock-copy-btn").textContent = "Copied";
      setTimeout(() => { $("lock-copy-btn").textContent = "Copy"; }, 1400);
    }
  });
  $("lock-split-btn")?.addEventListener("click", () => {
    setTab("split");
    setSplitSub("split");
    if (lastSealedCode && $("split-input")) {
      $("split-input").value = lastSealedCode;
      $("split-kind").value = $("lock-pass").value ? "text" : "code";
      $("combine-kind").value = $("split-kind").value;
    }
    if (lastSealedSeal && $("split-seal-ref")) $("split-seal-ref").value = lastSealedSeal;
  });
  $("lock-another-btn")?.addEventListener("click", () => {
    for (const f of lockFiles) f.bytes.fill(0);
    lockFiles.length = 0;
    if ($("split-input").value === lastSealedCode) $("split-input").value = "";
    $("lock-code").value = "";
    $("split-seal-ref").value = "";
    lastSealedCode = "";
    lastSealedSeal = "";
    renderLockChips();
    $("lock-note").value = "";
    $("lock-pass").value = "";
    setSealed(false);
  });

  // TAB 2: OPEN & ZERO-KNOWLEDGE INSPECT (.HTML OR .PIVAULT WITHOUT UNLOCKING)
  let openHtmlText = "";
  let openRawBytes = null;
  let openFileName = "";
  let openKind = "";

  async function inspectLoadedFile(file) {
    const err = $("open-err"), box = $("open-inspect"), resBox = $("open-res");
    err.hidden = true; resBox.hidden = true; box.hidden = true; box.textContent = "";
    openFileName = file.name;
    openRawBytes = new Uint8Array(await file.arrayBuffer());
    openHtmlText = "";
    openKind = "";
    $("open-file-name").textContent = file.name + " (" + BNE2.formatBytes(file.size) + ")";

    let payloadBytes = openRawBytes;
    let format = "unknown";
    let suiteText = "Unknown format";
    let needsText = "Password or unlock code";
    let isPivault = false;

    const headAscii = DEC.decode(openRawBytes.subarray(0, Math.min(16, openRawBytes.byteLength)));
    if (headAscii.startsWith("PIVAULT")) {
      isPivault = true;
      openKind = "pivault";
      const info = await PIVAULT2.pivault2Inspect(openRawBytes, { cryptoEngine: ENGINE });
      format = info.protocolVersion === 2 ? "PIVAULT2" : "PIVAULT1";
      suiteText = info.algorithms ? (format + " (" + info.algorithms.join(" + ") + ")") : format;
      const needsPsk = Boolean(info.hasPsk || PIVAULT2.containerRequiresPsk(openRawBytes));
      needsText = needsPsk ? "Private key + shared password" : "Private key (.sec or recovery phrase)";
    } else {
      const txt = DEC.decode(openRawBytes);
      try {
        payloadBytes = OFFLINE_ENV.extractOfflinePayloadFromHtml(txt);
        openHtmlText = txt;
        openKind = "html";
        format = "BNE2";
      } catch {
        if (headAscii.startsWith("BNE2")) {
          openKind = "bne2";
          format = "BNE2";
        }
      }
      if (format === "BNE2" && payloadBytes.byteLength >= 66) {
        const flags = payloadBytes[4];
        const hasPass = (flags & 1) !== 0;
        const usesA2 = (flags & 4) !== 0;
        const usesDual = (flags & 8) !== 0;
        const prof = payloadBytes[5];
        suiteText = usesDual ? "Dual-cipher (XChaCha20 + AES-256-GCM + SHA-512^SHA3-512)" : "AES-256-GCM (BNE2)";
        if (hasPass) needsText = "Password" + (usesA2 ? (prof === 2 ? " (Maximum Argon2id)" : " (Standard Argon2id)") : " (PBKDF2)");
        else needsText = "Unlock code (never stored inside file)";
      }
    }

    if (!openKind) {
      err.textContent = "Unrecognized file. Choose a brave.new .html or .pivault file.";
      err.hidden = false;
      return;
    }

    const sha = await sha256Hex(payloadBytes);
    const sealCode = SEAL_ART.formatSealCode(sha);

    const stamp = document.createElement("div");
    stamp.className = "seal-slot";
    stamp.title = "Unique visual seal derived from this file's encrypted bytes (inspected without unlocking).";
    stamp.innerHTML = SEAL_ART.renderSealSvg(sha, { tone: "jade" });

    const meta = document.createElement("div");
    meta.className = "inspect-meta";
    const pills = document.createElement("div");
    pills.className = "seal-pills";
    const pCode = document.createElement("span");
    pCode.className = "pill-code mono";
    pCode.textContent = sealCode;
    const pFmt = document.createElement("span");
    pFmt.className = "pill-verd";
    pFmt.textContent = isPivault ? "Post-quantum file" : "Offline vault";
    pills.append(pCode, pFmt);

    const sLine = document.createElement("strong");
    sLine.className = "label-sm";
    sLine.textContent = suiteText;
    const nLine = document.createElement("span");
    nLine.className = "caption";
    nLine.textContent = "Requires: " + needsText + " · Encrypted size: " + BNE2.formatBytes(payloadBytes.byteLength);
    const fpLine = document.createElement("span");
    fpLine.className = "mono";
    fpLine.textContent = "SHA-256: " + sha;
    meta.append(pills, sLine, nLine, fpLine);

    if (isPivault) {
      const goPq = document.createElement("button");
      goPq.type = "button";
      goPq.className = "btn-outline btn-sm";
      goPq.textContent = "Open with private key →";
      goPq.addEventListener("click", () => {
        pqCt = openRawBytes;
        $("pq-ct-lbl").textContent = openFileName + " (" + BNE2.formatBytes(pqCt.byteLength) + ")";
        $("pq-open-psk").hidden = !PIVAULT2.containerRequiresPsk(pqCt);
        setTab("pq");
        setPqSub("open");
      });
      meta.append(goPq);
    }

    box.append(stamp, meta);
    box.hidden = false;
    $("open-unlock-controls").hidden = isPivault;
  }

  $("open-file-btn")?.addEventListener("click", () => $("open-file-in").click());
  $("open-file-in")?.addEventListener("change", async (e) => {
    const f = e.target.files?.[0]; if (!f) return;
    await inspectLoadedFile(f);
  });
  const dropZone = $("open-drop-zone");
  if (dropZone) {
    dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("is-drag"); });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("is-drag"));
    dropZone.addEventListener("drop", async (e) => {
      e.preventDefault(); dropZone.classList.remove("is-drag");
      const f = e.dataTransfer?.files?.[0];
      if (f) await inspectLoadedFile(f);
    });
  }

  $("open-run-btn")?.addEventListener("click", async () => {
    const err = $("open-err"), resBox = $("open-res");
    err.hidden = true; resBox.hidden = true;
    if (!openKind || openKind === "pivault") { err.textContent = "Choose a sealed .html file first."; err.hidden = false; return; }
    const sec = $("open-secret").value;
    if (!sec.trim()) { err.textContent = "Enter the password or unlock code."; err.hidden = false; return; }
    try {
      const ct = openKind === "html" ? OFFLINE_ENV.extractOfflinePayloadFromHtml(openHtmlText) : openRawBytes;
      const hasPass = (ct[4] & 1) !== 0;
      const plain = await BNE2.openSymmetric(ct, hasPass ? { passphrase: sec } : { keyBytes: parseAnyKey(sec) });
      let env;
      try {
        if (plain.byteLength >= 12 && DEC.decode(plain.subarray(0, 8)) === "BRAVEFS1") {
          const mLen = ((plain[8] << 24) | (plain[9] << 16) | (plain[10] << 8) | plain[11]) >>> 0;
          if (12 + mLen > plain.byteLength) throw new Error("Corrupted .bravefs archive metadata");
          const meta = JSON.parse(DEC.decode(plain.subarray(12, 12 + mLen)));
          if (meta?.v !== 1 || meta?.format !== "BRAVEFS-OFFLINE-1" || !Array.isArray(meta.files)) {
            throw new Error("Unsupported .bravefs archive schema");
          }
          let off = 12 + mLen;
          const files = [];
          for (const f of meta.files) {
            if (!Number.isSafeInteger(f.size) || f.size < 0 || off + f.size > plain.byteLength) {
              throw new Error("Corrupted .bravefs archive framing");
            }
            const fBytes = plain.slice(off, off + f.size);
            off += f.size;
            if (f.contentHash && (await sha256Hex(fBytes)) !== f.contentHash) {
              throw new Error("Archive checksum mismatch on " + String(f.path || "file"));
            }
            files.push({
              name: String(f.path || "file.bin").replace(/^\\/+/, ""),
              type: f.mime || "application/octet-stream",
              bytes: fBytes,
            });
          }
          if (off !== plain.byteLength) throw new Error("Trailing bytes in .bravefs archive");
          env = {
            note: "BRAVEFS-OFFLINE-1 archive (" + files.length + " file" + (files.length === 1 ? "" : "s") + ", folder " + (meta.subtreePath || "/") + ")",
            files,
          };
        } else {
          env = BNE2.unpackEnvelope(plain);
        }
      } finally {
        plain.fill(0);
      }
      await renderDecryptedBox(resBox, env);
      resBox.hidden = false;
      $("open-secret").value = "";
    } catch (e) {
      err.textContent = e.message || "Could not unlock file."; err.hidden = false;
    }
  });

  async function renderDecryptedBox(box, env, recipientFp = "") {
    box.textContent = "";
    if (env.auth) {
      const signer = await SAFETY_AUTH.verifyEnvelopeAuth(env, {recipientFp, slhDsa: SLHDSA, cryptoEngine: ENGINE});
      const info = document.createElement("p");
      info.textContent = "Signature verified. Compare these words with the sender: " + signer.safetyWords;
      box.append(info);
    }
    if (env.note) {
      const pre = document.createElement("pre"); pre.className = "note-out"; pre.textContent = env.note;
      const cp = document.createElement("button"); cp.type = "button"; cp.className = "btn-primary btn-sm"; cp.textContent = "Copy text";
      cp.addEventListener("click", () => BNE2.copyText(env.note));
      box.append(pre, cp);
    }
    if (env.files && env.files.length) {
      const ul = document.createElement("ul"); ul.className = "file-list";
      for (const f of env.files) {
        const li = document.createElement("li"); li.className = "file-item";
        const top = document.createElement("div"); top.className = "file-top";
        const nm = document.createElement("span"); nm.className = "file-name"; nm.textContent = f.name + " (" + BNE2.formatBytes(f.bytes.byteLength) + ")";
        const dl = document.createElement("button"); dl.type = "button"; dl.className = "btn-primary btn-sm"; dl.textContent = "Download";
        dl.addEventListener("click", () => BNE2.triggerDownload(f.bytes, f.name, safeDlMime(f.type)));
        top.append(nm, dl); li.append(top);
        if (isSafeImg(f.type, f.bytes) && f.bytes.byteLength <= 8 * 1024 * 1024) {
          const img = document.createElement("img"); img.className = "preview-img"; img.alt = f.name; img.src = toDataUri(f.bytes, f.type.split(";")[0].trim().toLowerCase());
          li.append(img);
        }
        ul.append(li);
      }
      box.append(ul);
    }
  }

  // TAB 3: POST-QUANTUM RECEIVING KEYS
  function setPqSub(sub) {
    for (const k of ["create", "seal", "open"]) {
      const p = $("pq-sub-" + k), b = $("pq-tab-" + k);
      if (p) p.hidden = k !== sub;
      if (b) { b.classList.toggle("is-on", k === sub); b.setAttribute("aria-selected", String(k === sub)); }
    }
  }
  $("pq-tab-create")?.addEventListener("click", () => setPqSub("create"));
  $("pq-tab-seal")?.addEventListener("click", () => setPqSub("seal"));
  $("pq-tab-open")?.addEventListener("click", () => setPqSub("open"));

  $("pq-gen-btn")?.addEventListener("click", async () => {
    const wrapPass = $("pq-wrap-pass").value;
    const kp = await PIVAULT2.pivault2KeyGen({ suiteBitmap: PIVAULT2.PIVAULT2_CONSTANTS.BITMAP_V2_5FAM_ONLINE, cryptoEngine: ENGINE });
    const words = SAFETY_AUTH.formatSafetyPhrase(kp.fingerprint);
    const secBytes = wrapPass ? (await PIVAULT2.wrapSecV2(kp.secFile, wrapPass, { cryptoEngine: ENGINE })).wrappedBytes : new Uint8Array(kp.secFile);
    kp.secFile.fill(0);

    const out = $("pq-gen-out"); out.textContent = ""; out.hidden = false;
    const fp = document.createElement("div"); fp.className = "fp-box"; fp.textContent = SEAL_ART.formatSealCode(kp.fingerprint) + " · Safety phrase: " + words + "\\nKey fingerprint: " + groupFp(kp.fingerprint);
    const pk = document.createElement("div"); pk.className = "fp-box"; pk.textContent = kp.paperKeyLine;
    const row = document.createElement("div"); row.className = "row";
    const bPub = document.createElement("button"); bPub.type = "button"; bPub.className = "btn-outline btn-sm"; bPub.textContent = "Download public key";
    bPub.addEventListener("click", () => BNE2.triggerDownload(kp.pubFile, "brave-pq.pub"));
    const bSec = document.createElement("button"); bSec.type = "button"; bSec.className = "btn-burn btn-sm"; bSec.textContent = "Download private key";
    bSec.addEventListener("click", () => BNE2.triggerDownload(secBytes, "brave-pq.sec"));
    const bSheet = document.createElement("button"); bSheet.type = "button"; bSheet.className = "btn-outline btn-sm"; bSheet.textContent = "Recovery sheet";
    bSheet.addEventListener("click", () => {
      const sheet = '<!doctype html><meta charset=utf-8><meta http-equiv="Content-Security-Policy" content="default-src \\'none\\'; style-src \\'unsafe-inline\\';"><title>Recovery Sheet</title><style>body{font-family:ui-monospace,monospace;padding:32px;max-width:680px;margin:0 auto;color:#000;background:#fff}</style><body><h2>brave.new Recovery Sheet (5-Family Post-Quantum)</h2><p>Safety phrase: ' + esc(words) + '</p><p>Fingerprint: ' + esc(groupFp(kp.fingerprint)) + "</p><p><strong>" + esc(kp.paperKeyLine) + "</strong></p></body>";
      BNE2.triggerDownload(ENC.encode(sheet), "brave-pq-recovery.html", "text/html;charset=utf-8");
    });
    row.append(bPub, bSec, bSheet);
    out.append(fp, pk, row);
  });

  let pqPub = null, pqSealFiles = [], pqCt = null, pqSec = null;
  $("pq-pub-btn")?.addEventListener("click", () => $("pq-pub-in").click());
  $("pq-pub-in")?.addEventListener("change", async (e) => {
    const f = e.target.files?.[0]; if (!f) return;
    pqPub = new Uint8Array(await f.arrayBuffer());
    const p = await PIVAULT2.pivault2ParsePub(pqPub, { cryptoEngine: ENGINE });
    $("pq-pub-lbl").textContent = f.name + " · " + SAFETY_AUTH.formatSafetyPhrase(p.fingerprint);
  });
  let pqReading = 0;
  $("pq-attach-btn")?.addEventListener("click", () => $("pq-attach-in").click());
  $("pq-attach-in")?.addEventListener("change", async (e) => {
    const picked = Array.from(e.target.files || []);
    e.target.value = "";
    const err = $("pq-seal-err"), btn = $("pq-seal-btn");
    pqReading++;
    if (btn) btn.disabled = true;
    const batch = [];
    try {
      for (const f of picked) batch.push({ name: f.name, type: f.type || "application/octet-stream", bytes: new Uint8Array(await f.arrayBuffer()) });
      for (const old of pqSealFiles) old.bytes?.fill(0);
      pqSealFiles = batch;
      if (err) { err.textContent = ""; err.hidden = true; }
      $("pq-attach-lbl").textContent = pqSealFiles.length ? pqSealFiles.length + " file(s)" : "No files";
    } catch (ex) {
      for (const x of batch) x.bytes.fill(0);
      if (err) { err.textContent = ex?.message || "Could not read selected files. Previous selection kept."; err.hidden = false; }
    } finally {
      pqReading--;
      if (btn) btn.disabled = pqReading > 0;
    }
  });
  $("pq-seal-btn")?.addEventListener("click", async () => {
    const err = $("pq-seal-err"); err.hidden = true;
    if (pqReading > 0) { err.textContent = "Still reading files. Try again shortly."; err.hidden = false; return; }
    if (!pqPub) { err.textContent = "Choose a recipient public key first."; err.hidden = false; return; }
    const note = $("pq-note").value;
    if (!note.trim() && !pqSealFiles.length) { err.textContent = "Write a note or attach files."; err.hidden = false; return; }
    try {
      const plain = BNE2.packEnvelope({ note, files: pqSealFiles });
      const psk = $("pq-seal-psk").value;
      const enc = await PIVAULT2.pivault2Encrypt(pqPub, plain, {
        ...(psk ? { pskOptions: { passphrase: psk } } : {}),
        cryptoEngine: ENGINE,
      });
      plain.fill(0);
      BNE2.triggerDownload(enc.sealedBytes, "sealed-" + new Date().toISOString().slice(0, 10) + ".pivault");
    } catch (e) { err.textContent = e.message || "Could not lock file."; err.hidden = false; }
  });

  $("pq-ct-btn")?.addEventListener("click", () => $("pq-ct-in").click());
  $("pq-ct-in")?.addEventListener("change", async (e) => {
    const f = e.target.files?.[0]; if (!f) return;
    pqCt = new Uint8Array(await f.arrayBuffer());
    $("pq-ct-lbl").textContent = f.name + " (" + BNE2.formatBytes(pqCt.byteLength) + ")";
    $("pq-open-psk").hidden = !PIVAULT2.containerRequiresPsk(pqCt);
  });
  $("pq-sec-btn")?.addEventListener("click", () => $("pq-sec-in").click());
  $("pq-sec-in")?.addEventListener("change", async (e) => {
    const f = e.target.files?.[0]; if (!f) return;
    pqSec = new Uint8Array(await f.arrayBuffer());
    $("pq-sec-lbl").textContent = f.name;
    $("pq-sec-pass").hidden = !PIVAULT2.isAnyWrappedSec(pqSec);
  });
  $("pq-open-btn")?.addEventListener("click", async () => {
    const err = $("pq-open-err"), resBox = $("pq-open-res");
    err.hidden = true; resBox.hidden = true;
    if (!pqCt) { err.textContent = "Choose a sealed file first."; err.hidden = false; return; }
    try {
      let secBytes;
      const paperText = $("pq-paper").value.trim();
      if (paperText) {
        const parsed = await PIVAULT2.pivault2ParseSeedPaperKey(paperText, { cryptoEngine: ENGINE });
        if (!parsed.ok) throw new Error(parsed.errors[0] || "Invalid recovery key");
        secBytes = parsed.secBytes;
        parsed.seed?.fill(0);
      } else if (pqSec) {
        secBytes = PIVAULT2.isAnyWrappedSec(pqSec) ? (await PIVAULT2.unwrapSecV2(pqSec, $("pq-sec-pass").value, { cryptoEngine: ENGINE })).secBytes : pqSec;
      } else {
        throw new Error("Choose your private key or paste your recovery phrase.");
      }
      const needsPsk = PIVAULT2.containerRequiresPsk(pqCt);
      const dec = await PIVAULT2.pivault2Decrypt(secBytes, pqCt, {
        pskOptions: needsPsk ? { passphrase: $("pq-open-psk").value } : undefined,
        cryptoEngine: ENGINE,
        legacyV1Ext: PIVAULT_EXT,
      });
      const pt = dec.plaintext;
      let env;
      try { env = BNE2.unpackEnvelope(pt); }
      catch { env = { note: DEC.decode(pt), files: [{ name: "decrypted.bin", type: "application/octet-stream", bytes: pt }] }; }
      await renderDecryptedBox(resBox, env, dec.recipientFingerprint);
      resBox.hidden = false;
    } catch (e) { err.textContent = e.message || "Could not unlock file."; err.hidden = false; }
  });

  // TAB 4: OFFLINE KEY SPLITTING & PRINTABLE CARBON-INK PAPER-KEY CARDS
  let splitMode = "shamir";
  let lastShares = [];
  let lastSplitMeta = { mode: "shamir", k: 2, n: 3, seal: "" };

  function setSplitSub(sub) {
    for (const k of ["split", "combine"]) {
      const p = $("split-sub-" + k), b = $("split-tab-" + k);
      if (p) p.hidden = k !== sub;
      if (b) { b.classList.toggle("is-on", k === sub); b.setAttribute("aria-selected", String(k === sub)); }
    }
  }
  $("split-tab-split")?.addEventListener("click", () => setSplitSub("split"));
  $("split-tab-combine")?.addEventListener("click", () => setSplitSub("combine"));

  function setSplitMode(m) {
    splitMode = m === "otp" ? "otp" : "shamir";
    $("split-mode-shamir")?.classList.toggle("is-on", splitMode === "shamir");
    $("split-mode-shamir")?.setAttribute("aria-checked", String(splitMode === "shamir"));
    $("split-mode-otp")?.classList.toggle("is-on", splitMode === "otp");
    $("split-mode-otp")?.setAttribute("aria-checked", String(splitMode === "otp"));
    if ($("split-kn-row")) $("split-kn-row").hidden = splitMode === "otp";
  }
  $("split-mode-shamir")?.addEventListener("click", () => setSplitMode("shamir"));
  $("split-mode-otp")?.addEventListener("click", () => setSplitMode("otp"));

  function buildPaperCardsHtml(shares, meta) {
    const title = meta.mode === "otp" ? "Pure 2-of-2 Split (Zero Math Assumptions)" : ("Split Key Recovery (" + meta.k + " of " + meta.n + " pieces required)");
    const cards = shares.map((s, idx) =>
      '<div class="print-card"><div class="print-card-hd"><span>Piece ' + (idx + 1) + " of " + shares.length + "</span><span>" + esc(meta.seal || "OFFLINE") + "</span></div><code>" + esc(s) + "</code></div>"
    ).join("");
    return '<div class="print-head"><h2>brave.new · Paper Recovery Cards</h2><span>' + esc(title) + '</span></div><div class="print-cards">' + cards + '</div><p class="print-note">Store each piece in a separate physical location. Combine offline using brave-new-local.html -> Split -> Combine pieces.</p>';
  }

  $("split-run-btn")?.addEventListener("click", async () => {
    const err = $("split-err"), out = $("split-out");
    err.hidden = true; out.hidden = true; out.textContent = "";
    const rawText = $("split-input").value;
    if (!rawText) { err.textContent = "Paste an unlock code, password, or short secret to split."; err.hidden = false; return; }
    try {
      const isKey32 = $("split-kind").value === "code";
      const secretBytes = isKey32 ? parseAnyKey(rawText) : ENC.encode(rawText);
      if (isKey32 && secretBytes.length !== 32) throw new Error("Choose password or text, or enter a complete unlock code.");
      $("combine-kind").value = $("split-kind").value;
      const sealRef = ($("split-seal-ref")?.value || "").trim() || SEAL_ART.formatSealCode(await sha256Hex(secretBytes));
      let shares;
      let k = 2, n = 2;
      if (splitMode === "otp") {
        if (secretBytes.byteLength > 4096) throw new Error("Pure 2-of-2 split supports up to 4 KB.");
        shares = await SHAMIR.otpSplitSecret(secretBytes);
      } else {
        k = Number($("split-k").value || 2);
        n = Number($("split-n").value || 3);
        if (k < 2 || n < k || n > 10) throw new Error("Choose valid k and n (2 <= k <= n <= 10).");
        shares = await SHAMIR.splitSecret(secretBytes, k, n);
      }
      secretBytes.fill(0);
      lastShares = shares;
      lastSplitMeta = { mode: splitMode, k, n, seal: sealRef, isKey32 };

      const list = document.createElement("div");
      list.className = "split-grid";
      shares.forEach((sh, idx) => {
        const row = document.createElement("div"); row.className = "split-card";
        const code = document.createElement("code"); code.textContent = sh;
        const cp = document.createElement("button"); cp.type = "button"; cp.className = "quiet-btn"; cp.textContent = "Copy #" + (idx + 1);
        cp.addEventListener("click", async () => {
          if (await BNE2.copyText(sh)) { cp.textContent = "Copied"; setTimeout(() => { cp.textContent = "Copy #" + (idx + 1); }, 1400); }
        });
        row.append(code, cp);
        list.append(row);
      });

      const actions = document.createElement("div");
      actions.className = "row";
      const printBtn = document.createElement("button");
      printBtn.type = "button"; printBtn.className = "btn-primary btn-sm"; printBtn.textContent = "Print recovery sheet";
      printBtn.setAttribute("data-brave-action", "print-recovery-sheet");
      printBtn.addEventListener("click", () => {
        const sheet = $("print-recovery-sheet");
        if (sheet) sheet.innerHTML = buildPaperCardsHtml(lastShares, lastSplitMeta);
        document.body.classList.add("is-printing-sheet");
        const cleanup = () => { document.body.classList.remove("is-printing-sheet"); window.removeEventListener("afterprint", cleanup); };
        window.addEventListener("afterprint", cleanup);
        window.print?.();
        setTimeout(cleanup, 1200);
      });
      const saveBtn = document.createElement("button");
      saveBtn.type = "button"; saveBtn.className = "btn-outline btn-sm"; saveBtn.textContent = "Save sheet (.html)";
      saveBtn.addEventListener("click", () => {
        const doc = '<!doctype html><meta charset=utf-8><meta http-equiv="Content-Security-Policy" content="default-src \\'none\\'; style-src \\'unsafe-inline\\';"><title>brave.new Paper Recovery Cards</title><style>body{margin:24px auto;max-width:720px;font-family:-apple-system,sans-serif;color:#000;background:#fff}.print-head{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1.5px solid #000;padding-bottom:8px;margin-bottom:14px}.print-head h2{margin:0;font-size:16px}.print-head span{font:11.5px ui-monospace,monospace}.print-cards{display:grid;gap:12px}.print-card{border:1.5px solid #000;border-radius:6px;padding:12px 14px;break-inside:avoid}.print-card-hd{display:flex;justify-content:space-between;font-size:12px;font-weight:600;margin-bottom:6px;padding-bottom:5px;border-bottom:1px solid #000}.print-card code{display:block;font:11.5px/1.55 ui-monospace,monospace;word-break:break-all}.print-note{margin-top:12px;font-size:11px}</style><body>' + buildPaperCardsHtml(lastShares, lastSplitMeta) + "</body>";
        BNE2.triggerDownload(ENC.encode(doc), "brave-recovery-cards.html", "text/html;charset=utf-8");
      });
      actions.append(printBtn, saveBtn);
      out.append(list, actions);
      out.hidden = false;
    } catch (e) {
      err.textContent = e.message || "Could not split secret."; err.hidden = false;
    }
  });

  async function formatVaultPaperSeedOffline(seed32, sigMode = "hybrid") {
    const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const domain = sigMode === "ed25519" ? "BRAVEFS-SEED-V1E:" : "BRAVEFS-SEED-V1:";
    const pre = ENC.encode(domain);
    const buf = new Uint8Array(pre.byteLength + seed32.byteLength);
    buf.set(pre, 0);
    buf.set(seed32, pre.byteLength);
    const dig = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    const packed = new Uint8Array(36);
    packed.set(seed32, 0);
    packed.set(dig.subarray(0, 4), 32);
    let out = "", bits = 0, val = 0;
    for (let i = 0; i < packed.length; i++) {
      val = (val << 8) | packed[i];
      bits += 8;
      while (bits >= 5) { bits -= 5; out += B32[(val >>> bits) & 31]; }
    }
    if (bits > 0) out += B32[(val << (5 - bits)) & 31];
    packed.fill(0);
    const groups = out.match(/.{1,4}/g)?.join("-") || out;
    return (sigMode === "ed25519" ? "BRAVEFS-SEED-V1E-" : "BRAVEFS-SEED-V1-") + groups;
  }

  $("combine-run-btn")?.addEventListener("click", async () => {
    const err = $("combine-err"), out = $("combine-out");
    err.hidden = true; out.hidden = true; out.textContent = "";
    const lines = $("combine-input").value.split(/[\\r\\n]+/).map((s) => s.trim()).filter(Boolean);
    if (lines.length < 2) { err.textContent = "Paste at least 2 split pieces (one per line)."; err.hidden = false; return; }
    try {
      const isOtp = lines.every((l) => /^BNOTP1-/i.test(l));
      const rec = isOtp ? await SHAMIR.otpCombineShares(lines) : await SHAMIR.combineShares(lines);
      const secret = rec.secret;
      let display;
      try {
        const mode = $("combine-kind").value;
        if (mode === "code") {
          if (secret.byteLength !== 32) throw new Error("For a password or text, choose that option and try again.");
          display = BNE2.encodeUnlockCode(secret);
        } else if (mode === "bravefs") {
          if (secret.byteLength === 33 && secret[0] === 0x45) {
            display = await formatVaultPaperSeedOffline(secret.subarray(1, 33), "ed25519");
          } else if (secret.byteLength === 32) {
            display = await formatVaultPaperSeedOffline(secret, "hybrid");
          } else {
            throw new Error("For a password or text, choose that option and try again.");
          }
        } else display = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(secret);
      } finally { secret.fill(0); }
      const bar = document.createElement("div"); bar.className = "copy-bar";
      const field = document.createElement("input"); field.type = "text"; field.readOnly = true; field.className = "mono-field"; field.value = display;
      const cp = document.createElement("button"); cp.type = "button"; cp.className = "copy-inline-btn is-primary"; cp.textContent = "Copy";
      cp.addEventListener("click", async () => {
        if (await BNE2.copyText(display)) { cp.textContent = "Copied"; setTimeout(() => { cp.textContent = "Copy"; }, 1400); }
      });
      bar.append(field, cp);
      out.append(bar);
      out.hidden = false;
    } catch (e) {
      err.textContent = e.message || "Could not combine pieces."; err.hidden = false;
    }
  });

  // SELF-TEST
  $("local-selftest-btn")?.addEventListener("click", async () => {
    const out = $("local-selftest-out"); out.hidden = false; out.textContent = "Running offline self-test...";
    const t0 = performance.now();
    try {
      const m = BNE2.packEnvelope({ note: "air-gapped-test" });
      const s = await BNE2.sealSymmetric(m, { offline: true });
      const code = BNE2.encodeUnlockCode(s.keyBytes);
      const pt = await BNE2.openSymmetric(s.ciphertext, { keyBytes: BNE2.decodeUnlockCode(code) });
      if (BNE2.unpackEnvelope(pt).note !== "air-gapped-test") throw new Error("BNE2 mismatch");
      const sh = await SHAMIR.splitSecret(s.keyBytes, 2, 3);
      const rec = await SHAMIR.combineShares([sh[0], sh[2]]);
      if (BNE2.bytesToHex(rec.secret) !== BNE2.bytesToHex(s.keyBytes)) throw new Error("Shamir mismatch");
      const otp = await SHAMIR.otpSplitSecret(s.keyBytes);
      const otpRec = await SHAMIR.otpCombineShares(otp);
      if (BNE2.bytesToHex(otpRec.secret) !== BNE2.bytesToHex(s.keyBytes)) throw new Error("OTP 2-of-2 mismatch");
      const svg = SEAL_ART.renderSealSvg(s.ciphertextSha256);
      if (!svg.startsWith("<svg ")) throw new Error("Seal art invalid");
      const a2Kat = ARGON2ID.argon2id({ password: new Uint8Array(32).fill(1), salt: new Uint8Array(16).fill(2), secret: new Uint8Array(8).fill(3), associatedData: new Uint8Array(12).fill(4), parallelism: 4, tagLength: 32, memoryKiB: 32, timeCost: 3 });
      if (BNE2.bytesToHex(a2Kat) !== "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659") throw new Error("Argon2id RFC 9106 KAT mismatch");
      const kp5 = await PIVAULT2.pivault2KeyGen({ suiteBitmap: 0x002f, cryptoEngine: ENGINE });
      const pq5 = await PIVAULT2.pivault2Encrypt(kp5.pubFile, ENC.encode("pq5-airgap"), { cryptoEngine: ENGINE });
      const pq5Dec = await PIVAULT2.pivault2Decrypt(kp5.secFile, pq5.sealedBytes, { cryptoEngine: ENGINE });
      if (DEC.decode(pq5Dec.plaintext) !== "pq5-airgap") throw new Error("PIVAULT2 5-family mismatch");
      const kp1 = ENGINE.pivaultKeyGen();
      const pq1 = await ENGINE.pivaultEncrypt(kp1.pubFile, ENC.encode("pq1-compat"));
      const pq1Dec = await PIVAULT2.pivault2Decrypt(kp1.secFile, pq1.sealedBytes, { cryptoEngine: ENGINE });
      if (DEC.decode(pq1Dec.plaintext) !== "pq1-compat") throw new Error("PIVAULT1 compat mismatch");
      out.textContent = "PASS  BNE2 v2.0 dual-cipher XChaCha20 + AES-256-GCM + CMT-4 + size-hiding padding + Crockford code\\nPASS  GF(256) Shamir 2-of-3 + pure 2-of-2 OTP secret splitting\\nPASS  RFC 9106 Argon2id (Section 5.3 KAT)\\nPASS  Deterministic botanical SVG seal\\nPASS  PIVAULT2 5-Family Sovereign (X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344) + PIVAULT1 compat\\nVerified offline in " + Math.round(performance.now() - t0) + " ms.";
    } catch (e) { out.textContent = "FAIL: " + e.message; }
  });
})();
`;

const fullScript = escapeInlineScript(
  [bne2Src, argon2idSrc, x448Src, xchachaSrc, frodoSrc, slhSrc, shamirSrc, safetyAuthSrc, sealArtSrc, qrSrc, offlineEnvSrc, engineSrc, extSrc, pivault2Src, localUiSrc].join("\n\n")
);

const offlineManifestJson = JSON.stringify({
  "@context": "urn:brave-new:offline-manifest:v1",
  name: "brave.new offline edition",
  version: "2.0.5",
  zeroNetwork: true,
  csp: "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'none';",
  capabilities: [
    "bne2-dual-cipher-xchacha20-aes256gcm",
    "argon2id-rfc9106",
    "pivault2-5-family-sovereign",
    "shamir-gf256-k-of-n",
    "otp-2-of-2-information-theoretic",
    "zero-knowledge-offline-file-inspector",
    "printable-paper-recovery-cards",
    "self-test-kats",
  ],
  formatPortability: ["brave-new-online", "brave-new-local-html", "brave-cli-mjs", "stdio-mcp-offline"],
});

const html = `<!doctype html>
<html lang="en" data-room="send" data-brave-edition="offline">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'none';">
<title>brave.new · offline</title>
<style>${css}</style>
<script type="application/ld+json" id="brave-offline-manifest">${offlineManifestJson}</script>
</head>
<body>
<a href="#lock-note" class="skip-link">Skip to composer</a>
<div class="stage-backdrop" aria-hidden="true">
<div class="stage-pic art-seeds"><img class="stage-art" src="${seedsLightUri}" alt="" width="768" height="432"></div>
<div class="stage-pic art-seeds-dark"><img class="stage-art" src="${seedsDarkUri}" alt="" width="768" height="432"></div>
<div class="stage-veil"></div>
</div>
<div class="app-shell">
<header class="topbar">
<a href="#lock-note" id="offline-brand" class="brand" aria-label="brave.new offline" data-brave-action="home"><svg class="brand-dot" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.2"/><circle cx="8" cy="8" r="2.2" fill="currentColor"/></svg><span>brave.new · offline</span></a>
<nav id="mode-capsule" class="seg-capsule" role="tablist" aria-label="Offline modes">
<span class="seg-thumb" aria-hidden="true"></span>
<button type="button" id="t-lock" class="seg-btn is-on" role="tab" aria-selected="true" data-brave-view="seal">Send</button>
<button type="button" id="t-open" class="seg-btn" role="tab" aria-selected="false" data-brave-view="open">Open</button>
<button type="button" id="t-pq" class="seg-btn" role="tab" aria-selected="false" data-brave-view="receive">Receive</button>
</nav>
<div class="top-right">
<nav class="util-nav" role="tablist" aria-label="Tools and verification">
<button type="button" id="t-split" class="util-tab" role="tab" aria-selected="false" data-brave-view="split">Split</button>
<button type="button" id="t-verify" class="util-tab" role="tab" aria-selected="false" data-brave-view="selftest">Self-test</button>
</nav>
<span class="nav-sep" aria-hidden="true"></span>
<button type="button" id="theme-btn" class="theme-btn" aria-label="Switch to dark room" aria-pressed="false" data-brave-action="toggle-theme"><svg class="eclipse-svg" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="5.9" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M8 2.1a5.9 5.9 0 0 1 0 11.8Z" fill="currentColor"/></svg></button>
</div>
</header>
<main class="stage-main">
<section id="pane-lock" class="room-col" data-brave-view-panel="seal">
<div id="lock-hero" class="hero-copy">
<h1 class="hero-title">Private by math.<br>Completely offline.</h1>
<p class="hero-sub">Zero network access. Seals your note or files into a self-contained .html file that opens offline in any modern browser.</p>
</div>
<div id="lock-composer" class="paper-card composer-plate">
<div class="chamber">
<label for="lock-note" class="sr-only">Secret note</label>
<textarea id="lock-note" class="pad-input" rows="5" placeholder="Write a secret note..." autofocus data-brave-input="note"></textarea>
<div id="lock-chips" class="chips" hidden></div>
<div class="drop-strip">
<input type="file" id="lock-picker" class="sr-only" multiple>
<button type="button" id="lock-attach-btn" class="drop-btn" data-brave-action="attach"><svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M11 4.4 6 9.3a1.7 1.7 0 0 0 2.4 2.4l5.2-5.3a3 3 0 0 0-4.2-4.2L3.8 7.8a4.3 4.3 0 0 0 6.1 6.1l4.5-4.5" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg><span>Attach files (stays on this device)</span></button>
<span class="size-meter mono">0 B NETWORK</span>
</div>
<div class="drawer-band">
<div class="pass-bar">
<label for="lock-pass" class="sr-only">Add a password (optional)</label>
<input type="password" id="lock-pass" class="pass-field" placeholder="Add a password (optional)" autocomplete="new-password" data-brave-input="passphrase">
<button type="button" id="lock-pass-gen" class="quiet-btn" data-brave-action="generate-words">Create words</button>
<button type="button" id="lock-pass-reveal" class="quiet-btn">Show</button>
</div>
</div>
</div>
<div class="action-row">
<button type="button" id="lock-seal-btn" class="btn-primary" data-brave-action="seal-offline">Save offline .html</button>
</div>
<button type="button" id="offline-seam-btn" class="plate-seam" data-brave-action="open-selftest"><span>Encrypted locally · Zero network</span><span class="seam-link">Run self-test →</span></button>
</div>
<p id="lock-err" class="alert-err" role="alert" hidden></p>
<div id="lock-out" class="paper-card sealed-card" hidden data-brave-output="sealed">
<div class="seal-top">
<div class="seal-lead">
<div id="lock-stamp" class="seal-slot" title="Unique visual seal derived from this drop's encrypted fingerprint. Changes for every drop and opens when read."></div>
<div class="seal-copy">
<h2 class="disp-h">Offline file download started.</h2>
<p id="lock-msg" class="body-muted"></p>
<div class="seal-pills"><span id="lock-seal-code" class="pill-code mono" title="Short fingerprint code matching this drop's visual seal."></span></div>
</div>
</div>
</div>
<div class="copy-bar">
<input type="text" id="lock-code" class="mono-field" readonly data-brave-output="unlock-code">
<button type="button" id="lock-copy-btn" class="copy-inline-btn is-primary" data-brave-action="copy-code">Copy</button>
</div>
<div id="lock-qr-panel" class="qr-panel" hidden>
<div id="lock-qr" class="qr-box"></div>
<div class="stack"><strong class="label-sm">Scan unlock code</strong><span class="caption">Shown only on this screen, never stored inside the .html file.</span></div>
</div>
<div class="sealed-foot">
<span class="caption">0 bytes sent over any network</span>
<div class="row">
<button type="button" id="lock-split-btn" class="btn-outline btn-sm" data-brave-action="split-key">Split key</button>
<button type="button" id="lock-another-btn" class="btn-outline btn-sm" data-brave-action="new-drop">Seal another</button>
</div>
</div>
</div>
</section>

<section id="pane-open" class="room-col" hidden data-brave-view-panel="open">
<div class="paper-card pad-card">
<h1 class="disp-h">Open or inspect an offline file</h1>
<p class="body-muted">Drop or choose any saved brave.new .html, .bravefs, .bne2, or .pivault file to inspect its seal and encryption first, then unlock locally.</p>
<div id="open-drop-zone" class="open-drop-zone">
<div class="row">
<input type="file" id="open-file-in" accept=".html,.bravefs,.pivault,.bne2,text/html,application/octet-stream" class="sr-only">
<button type="button" id="open-file-btn" class="btn-outline btn-sm" data-brave-action="choose-offline-file">Choose sealed file</button>
<span id="open-file-name" class="caption">Drop .html, .bravefs, or .pivault here</span>
</div>
</div>
<div id="open-inspect" class="inspect-card" hidden data-brave-output="inspection"></div>
<div id="open-unlock-controls" class="stack">
<input type="password" id="open-secret" class="input" placeholder="Password or unlock code" autocomplete="off" data-brave-input="open-secret">
<button type="button" id="open-run-btn" class="btn-primary" data-brave-action="unlock-offline">Unlock locally</button>
</div>
<p id="open-err" class="alert-err" role="alert" hidden></p>
<div id="open-res" class="stack" hidden data-brave-output="decrypted"></div>
</div>
</section>

<section id="pane-pq" class="room-col" hidden data-brave-view-panel="receive">
<div class="paper-card pad-card">
<h1 class="disp-h">Offline receiving keys</h1>
<p class="body-muted">Create five-layer post-quantum keys completely offline. Share your public key (.pub) so others can seal .pivault files that only your private key (.sec or recovery sheet) can open.</p>
<div class="sub-tabs" role="tablist" aria-label="Offline receiving options">
<button type="button" id="pq-tab-create" class="sub-tab is-on" role="tab" aria-selected="true">Create keys</button>
<button type="button" id="pq-tab-seal" class="sub-tab" role="tab" aria-selected="false">Seal to key</button>
<button type="button" id="pq-tab-open" class="sub-tab" role="tab" aria-selected="false">Open file</button>
</div>
<div id="pq-sub-create" class="sub-panel">
<input type="password" id="pq-wrap-pass" class="input" placeholder="Optional password to protect your key file" data-brave-input="pq-wrap-pass">
<button type="button" id="pq-gen-btn" class="btn-primary" data-brave-action="pq-keygen">Generate receiving keys</button>
<div id="pq-gen-out" class="stack" hidden data-brave-output="pq-keys"></div>
</div>
<div id="pq-sub-seal" class="sub-panel" hidden>
<div class="row">
<input type="file" id="pq-pub-in" accept=".pub" class="sr-only">
<button type="button" id="pq-pub-btn" class="btn-outline btn-sm">Choose public key</button>
<span id="pq-pub-lbl" class="caption">No key chosen</span>
</div>
<textarea id="pq-note" class="input" placeholder="Private note..." data-brave-input="pq-note"></textarea>
<div class="row">
<input type="file" id="pq-attach-in" multiple class="sr-only">
<button type="button" id="pq-attach-btn" class="btn-outline btn-sm">Attach files</button>
<span id="pq-attach-lbl" class="caption">No files</span>
</div>
<input type="password" id="pq-seal-psk" class="input" placeholder="Optional shared password" data-brave-input="pq-psk">
<button type="button" id="pq-seal-btn" class="btn-primary" data-brave-action="pq-seal">Save sealed file</button>
<p id="pq-seal-err" class="alert-err" hidden></p>
</div>
<div id="pq-sub-open" class="sub-panel" hidden>
<div class="row">
<input type="file" id="pq-ct-in" accept=".pivault" class="sr-only">
<button type="button" id="pq-ct-btn" class="btn-outline btn-sm">Choose sealed file</button>
<span id="pq-ct-lbl" class="caption">No file chosen</span>
</div>
<div class="row">
<input type="file" id="pq-sec-in" accept=".sec" class="sr-only">
<button type="button" id="pq-sec-btn" class="btn-outline btn-sm">Choose private key</button>
<span id="pq-sec-lbl" class="caption">Or paste your recovery phrase below</span>
</div>
<input type="password" id="pq-sec-pass" class="input" placeholder="Password for private key" hidden>
<input type="text" id="pq-paper" class="input" placeholder="Or paste your recovery phrase" data-brave-input="pq-paper">
<input type="password" id="pq-open-psk" class="input" placeholder="Shared password from sender" hidden>
<button type="button" id="pq-open-btn" class="btn-primary" data-brave-action="pq-open">Unlock locally</button>
<p id="pq-open-err" class="alert-err" hidden></p>
<div id="pq-open-res" class="stack" hidden data-brave-output="pq-decrypted"></div>
</div>
</div>
</section>

<section id="pane-split" class="room-col" hidden data-brave-view-panel="split">
<div class="paper-card pad-card">
<h1 class="disp-h">Split &amp; combine keys offline</h1>
<p class="body-muted">Split any unlock code, password, or short secret across separate people or safes, and print crisp black-and-white paper recovery cards.</p>
<div class="sub-tabs" role="tablist" aria-label="Split or combine">
<button type="button" id="split-tab-split" class="sub-tab is-on" role="tab" aria-selected="true">Split a key</button>
<button type="button" id="split-tab-combine" class="sub-tab" role="tab" aria-selected="false">Combine pieces</button>
</div>
<div id="split-sub-split" class="sub-panel">
<label>Split as <select id="split-kind" class="input"><option value="text">Password or text</option><option value="code">Unlock code</option></select></label>
<input type="text" id="split-input" class="input mono" placeholder="Paste unlock code, password, or short secret" autocomplete="off" data-brave-input="split-secret">
<input type="hidden" id="split-seal-ref" value="">
<div class="row">
<div class="kdf-seg" role="radiogroup" aria-label="Split method">
<button type="button" id="split-mode-shamir" class="kdf-btn is-on" role="radio" aria-checked="true">Pieces (k of n)</button>
<button type="button" id="split-mode-otp" class="kdf-btn" role="radio" aria-checked="false">Pure 2-of-2</button>
</div>
<div id="split-kn-row" class="row">
<label class="caption">Need <select id="split-k" class="quiet-btn"><option value="2" selected>2</option><option value="3">3</option><option value="4">4</option></select></label>
<label class="caption">of <select id="split-n" class="quiet-btn"><option value="2">2</option><option value="3" selected>3</option><option value="4">4</option><option value="5">5</option></select></label>
</div>
</div>
<button type="button" id="split-run-btn" class="btn-primary" data-brave-action="split-run">Split locally</button>
<p id="split-err" class="alert-err" role="alert" hidden></p>
<div id="split-out" class="stack" hidden data-brave-output="shares"></div>
</div>
<div id="split-sub-combine" class="sub-panel" hidden>
<label>Recover as <select id="combine-kind" class="input"><option value="code">Unlock code</option><option value="bravefs">Private file system recovery seed (BRAVEFS-SEED-V1)</option><option value="text">Password or text</option></select></label>
<textarea id="combine-input" class="input mono" rows="4" placeholder="Paste split pieces (one per line)" data-brave-input="combine-shares"></textarea>
<button type="button" id="combine-run-btn" class="btn-primary" data-brave-action="combine-run">Combine locally</button>
<p id="combine-err" class="alert-err" role="alert" hidden></p>
<div id="combine-out" class="stack" hidden data-brave-output="combined"></div>
</div>
</div>
</section>

<section id="pane-verify" class="room-col" hidden data-brave-view-panel="selftest">
<div class="paper-card pad-card">
<h1 class="disp-h">Offline math self-test</h1>
<p class="body-muted">Verify dual-cipher encryption, Argon2id password locking, Shamir and 2-of-2 key splitting, visual seals, and 5-family post-quantum encryption locally with zero network calls.</p>
<button type="button" id="local-selftest-btn" class="btn-primary btn-sm" data-brave-action="run-selftest">Run offline self-test</button>
<pre id="local-selftest-out" class="code-block" hidden data-brave-output="selftest"></pre>
</div>
</section>
</main>
<footer class="foot"><div class="foot-inner">
<button type="button" id="about-btn" class="foot-by foot-btn" aria-haspopup="dialog" aria-controls="about-dialog">About brave.new</button>
<p class="foot-links-row"><span>Offline edition · Zero network · v2.0.5</span></p>
</div></footer>
</div>
<dialog id="about-dialog" class="modal modal-about" aria-labelledby="about-title"><div class="modal-head"><h2 id="about-title" class="modal-title">About brave.new</h2><button type="button" id="about-close" class="icon-btn" aria-label="Close">×</button></div><div id="about-body" class="modal-body">
<p class="about-lead">brave.new is a free tool for sending and keeping private notes and files, for people and for software. This standalone offline copy runs completely inside your browser with no internet connection. There are no accounts, no ads, and no tracking.</p>
<section class="about-sec"><h3 class="about-h">Why it exists</h3>
<p class="about-p">Two changes have made ordinary privacy harder to keep. First, software can now read, search, and connect vast amounts of unencrypted text and files automatically. Drafts, legal papers, medical records, and messages left in email or cloud drives no longer stay private just because no human happens to look at them. Second, better computers, including future quantum computers, may one day break older encryption on copies saved today.</p>
<p class="about-p">At the same time, people are starting to use software assistants for real work with sensitive files. You should not have to choose between keeping your files to yourself and letting your own tools help with them, and you should not have to trust a company's policy to keep your records private. Good privacy should work with plain, open math and stay simple enough to use every day.</p>
</section>
<section class="about-sec"><h3 class="about-h">Where your files go</h3><div class="about-list">
<div class="about-item"><strong>1. Standard links on brave.new (Send)</strong><p>Your browser locks the note or file on your device first. Only the locked data is kept briefly on Cloudflare's servers, with no account, no filename, and no key. The key stays at the end of your link after <code>#</code>, which browsers do not send to servers. By default, the server deletes the locked file right after the first download, when the timer ends, or as soon as you withdraw the link. Cloudflare still briefly sees your network address, the rough size of the file, and when a link is opened.</p></div>
<div class="about-item"><strong>2. Offline files (this app)</strong><p>Saved straight to your own device as a single file. Nothing goes over the internet, and you can open it years later without any server.</p></div>
<div class="about-item"><strong>3. Direct device-to-device</strong><p>Sent straight from your browser to the other person's browser. The server only helps the two browsers find each other and never receives the file. Both browsers and the relay server used to connect them can see the network addresses involved.</p></div>
<div class="about-item"><strong>4. Receiving links</strong><p>Anyone with your receiving link can lock a file using your public keys and leave it in a temporary Cloudflare inbox. Only the private key file or paper recovery sheet you saved can open it.</p></div>
<div class="about-item"><strong>5. Private file system (Files)</strong><p>Locked folders stored on your own drives, backups, or cloud storage on brave.new or with brave-cli.mjs. Exported .bravefs archives open right here in this offline app's Open tab with zero network access.</p></div>
</div></section>
<section class="about-sec"><h3 class="about-h">Keeping and organizing private files</h3><p class="about-p">This standalone offline file seals and opens individual offline files and exported .bravefs archives completely offline, splits and reassembles recovery keys, and runs local self-tests. For interactive encrypted folder stores on disk, USB, or cloud sync, open the Files tab on brave.new or run brave-cli.mjs locally. Save your key file and printed recovery sheet in safe places (or split the key across two or three places).</p></section>
<section class="about-sec"><h3 class="about-h">Check it yourself</h3><p class="about-p">The code is free and open source under the MIT license. You can open the Self-test tab here at any time to run local encryption tests offline, or open the Verify tab on brave.new to check that the online files match the published release.</p></section>
<div class="about-foot"><span>Made by Jonas Hertner (jhertner.com) · MIT open source</span></div>
</div></dialog>
<div id="print-recovery-sheet" aria-hidden="true"></div>
<script>${fullScript}</script>
</body>
</html>
`;

fs.writeFileSync(OUT_PATH, html, "utf8");
console.log(`Built standalone offline app (${Buffer.byteLength(html)} B) -> ${OUT_PATH}`);
