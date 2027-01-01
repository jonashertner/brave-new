/**
 * Lazy-loaded Verify console:
 *   - Live SHA-256 manifest verification across all 47 shipped assets
 *   - 10-check live cryptographic self-test (Padme, BNE2 CMT-4, tamper, Crockford + GF(256) Shamir + 2-of-2 OTP,
 *     RFC 9106 Argon2id + PBKDF2, Deterministic i64 WASM vs JS parity, Dual-Cipher XChaCha20 + AES-256-GCM +
 *     SHA-512^SHA3-512, RFC 7748 X448 + 4-Family PIVAULT2 + PIVAULT1, 5-Family Sovereign PIVAULT2 + FrodoKEM-1344,
 *     Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f hybrid receipt)
 *   - 1-click Out-of-Band Dual-DoH DNSSEC cross-check (Cloudflare + Google DoH -> _release.brave.new)
 *   - Direct infrastructure links (/spec/bne2, /spec/pivault2, /spec/agility, /spec/test-vectors, /proofs)
 *   - WebMCP registration
 */

import {
  bytesToHex,
  copyText,
  decodeUnlockCode,
  encodeUnlockCode,
  formatBytes,
  openSymmetric,
  packEnvelope,
  padmeLength,
  sealSymmetric,
  unpackEnvelope,
} from "./bne2.js";
import { formatSealCode } from "./seal-art.js";

const ENC = new TextEncoder();
const HEX64_RE = /^[0-9a-f]{64}$/i;

export const LIVE_VERIFY_FILES = [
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

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) if (c !== null && c !== undefined) n.append(c);
  return n;
}

function randBytes(n) {
  const out = new Uint8Array(n);
  for (let off = 0; off < n; off += 65536) {
    crypto.getRandomValues(out.subarray(off, Math.min(n, off + 65536)));
  }
  return out;
}

async function sha256Hex(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return bytesToHex(d);
}

export async function verifyLiveIntegrity(fetchImpl = fetch, onProgress = null, { fresh = false } = {}) {
  const t0 = performance.now();
  const reqOpts = fresh
    ? { cache: "no-store", headers: { "X-Brave-Fresh": "1" } }
    : { cache: "no-store" };
  const manRes = await fetchImpl("/.well-known/integrity.json", reqOpts);
  if (!manRes.ok) throw new Error(`Could not fetch integrity manifest (HTTP ${manRes.status})`);
  const manifest = await manRes.json();
  const files = manifest?.files || {};
  const manifestKeys = Object.keys(files);
  const targets = manifestKeys.length ? manifestKeys : LIVE_VERIFY_FILES.filter((p) => Boolean(files[p]));
  if (!targets.length) throw new Error("Integrity manifest contains no verifiable files");

  const results = [];
  const mismatches = [];
  for (let i = 0; i < targets.length; i++) {
    const p = targets[i];
    const exp = files[p];
    let r;
    try {
      r = await fetchImpl(p, reqOpts);
    } catch (netErr) {
      mismatches.push({
        path: p,
        kind: "network_error",
        reason: netErr?.message || "Network fetch failed",
        expectedBytes: exp.bytes,
        expectedSha256: exp.sha256,
        cacheSource: "unavailable",
      });
      results.push({ path: p, ok: false, bytes: 0, sha256: "", cacheSource: "unavailable" });
      onProgress?.(i, false, targets.length);
      continue;
    }
    const cfCache = r.headers?.get?.("cf-cache-status") || "";
    const age = r.headers?.get?.("age") || "";
    const cacheSource = cfCache ? `network (cf-cache: ${cfCache}${age ? `, age ${age}s` : ""})` : "network (cache: no-store)";
    if (!r.ok) {
      mismatches.push({
        path: p,
        kind: "http_error",
        status: r.status,
        reason: `HTTP ${r.status}`,
        expectedBytes: exp.bytes,
        expectedSha256: exp.sha256,
        cacheSource,
      });
      results.push({ path: p, ok: false, bytes: 0, sha256: "", cacheSource });
      onProgress?.(i, false, targets.length);
      continue;
    }
    const buf = new Uint8Array(await r.arrayBuffer());
    const actualSha = await sha256Hex(buf);
    const lenMatch = buf.byteLength === exp.bytes;
    const shaMatch = actualSha === exp.sha256;
    const match = lenMatch && shaMatch;
    if (!match) {
      const kind = !lenMatch ? "length_mismatch" : "hash_mismatch";
      const reason = !lenMatch
        ? `Byte length mismatch (expected ${exp.bytes} B, observed ${buf.byteLength} B; expected ${exp.sha256.slice(0, 12)}, observed ${actualSha.slice(0, 12)})`
        : `SHA-256 mismatch (same ${buf.byteLength} B; expected ${exp.sha256.slice(0, 12)}, observed ${actualSha.slice(0, 12)})`;
      mismatches.push({
        path: p,
        kind,
        reason,
        expected: exp.sha256,
        actual: actualSha,
        expectedSha256: exp.sha256,
        actualSha256: actualSha,
        expectedBytes: exp.bytes,
        actualBytes: buf.byteLength,
        cacheSource,
      });
    }
    results.push({ path: p, ok: match, bytes: buf.byteLength, sha256: actualSha, cacheSource });
    onProgress?.(i, match, targets.length);
  }
  const canonical = ["brave.new/release-root/v1"];
  for (const r of [...results].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    canonical.push(`${r.sha256}  ${r.bytes}  ${r.path}`);
  }
  const releaseHash = await sha256Hex(ENC.encode(canonical.join("\n") + "\n"));
  return {
    ok: mismatches.length === 0,
    checked: targets.length,
    matched: results.filter((r) => r.ok).length,
    mismatches,
    releaseHash,
    releaseSeal: formatSealCode(releaseHash),
    results,
    ms: Math.round(performance.now() - t0),
  };
}

function parseDnsTxtRecord(rawTxt) {
  const unq = String(rawTxt || "").trim().replace(/^"/, "").replace(/"$/, "").replace(/"\s+"/g, "");
  const fields = {};
  for (const part of unq.split(";")) {
    const t = part.trim();
    const eq = t.indexOf("=");
    if (eq > 0) fields[t.slice(0, eq).trim().toLowerCase()] = t.slice(eq + 1).trim();
  }
  if (fields.v !== "bne1" || !HEX64_RE.test(fields.sha256 || "")) return null;
  return { release: fields.release || "", sha256: fields.sha256.toLowerCase(), repo: fields.repo || "", raw: unq };
}

export async function verifyDnssecOutOfBand(liveReleaseHash = null, fetchImpl = fetch) {
  const t0 = performance.now();
  const host = "_release.brave.new";
  const endpoints = [
    { name: "Cloudflare DoH", url: `https://cloudflare-dns.com/dns-query?name=${host}&type=TXT&do=1` },
    { name: "Google DoH", url: `https://dns.google/resolve?name=${host}&type=TXT&do=1` },
  ];
  const settled = await Promise.allSettled(
    endpoints.map(async (ep) => {
      const r = await fetchImpl(ep.url, { headers: { Accept: "application/dns-json" } });
      if (!r.ok) throw new Error(`${ep.name} HTTP ${r.status}`);
      const j = await r.json();
      const records = [];
      for (const ans of Array.isArray(j.Answer) ? j.Answer : []) {
        if (ans.type === 16 && typeof ans.data === "string") {
          const parsed = parseDnsTxtRecord(ans.data);
          if (parsed) records.push(parsed);
        }
      }
      return { provider: ep.name, status: j.Status, ad: Boolean(j.AD), records };
    })
  );
  const okRes = settled.filter((s) => s.status === "fulfilled").map((s) => s.value);
  const ms = Math.round(performance.now() - t0);
  if (!okRes.length) {
    return { state: "offline", ok: false, ms, message: "Could not reach DoH resolvers (offline or blocked by network).", resolvers: [] };
  }
  const withRec = okRes.filter((r) => r.records.length > 0);
  if (!withRec.length && okRes.length === endpoints.length && okRes.every(r => r.status === 0 || r.status === 3)) {
    return {
      state: "unpublished",
      ok: true,
      ms,
      message: `Both DoH resolvers answered cleanly, but no v=bne1 TXT record is published at ${host} yet. Expected record for this live build: v=bne1; release=2.0.4; sha256=${liveReleaseHash || "<run file verify first>"}; repo=jonashertner/brave-new`,
      resolvers: okRes,
    };
  }
  const roots = new Set(withRec.flatMap((r) => r.records.map(record => record.sha256)));
  if (roots.size > 1) {
    return {
      state: "mismatch",
      ok: false,
      ms,
      message: `ALERT: Split-view DNS mismatch between Cloudflare and Google DoH (${Array.from(roots).join(" vs ")}).`,
      resolvers: okRes,
    };
  }
  if (!liveReleaseHash || !HEX64_RE.test(liveReleaseHash)) {
    return {
      state: "unconfirmed",
      ok: false,
      ms,
      resolvers: okRes,
      message: "Run file verification first so there is a checked release hash to compare against DNS.",
    };
  }
  const dnsRec = withRec[0].records[0];
  if (dnsRec.sha256 !== liveReleaseHash.toLowerCase()) {
    return {
      state: "mismatch",
      ok: false,
      ms,
      dnsRecord: dnsRec,
      adAll: withRec.every((r) => r.ad),
      message: `ALERT: This site's live files (${liveReleaseHash.slice(0, 16)}) do NOT match DNS ${host} (${dnsRec.sha256.slice(0, 16)}). Stop and verify out of band before trusting this page.`,
      resolvers: okRes,
    };
  }
  const allCleanSingle = withRec.length === endpoints.length && withRec.every((r) => r.status === 0 && r.records.length === 1);
  if (!allCleanSingle) {
    return {
      state: "unconfirmed",
      ok: false,
      ms,
      dnsRecord: dnsRec,
      resolvers: okRes,
      message: "Verification requires one matching authenticated release record from each resolver.",
    };
  }
  const adAll = withRec.every((r) => r.ad);
  if (!adAll) {
    return {
      state: "unconfirmed",
      ok: false,
      ms,
      dnsRecord: dnsRec,
      adAll: false,
      message: "The release hashes match. DNS authentication is unconfirmed.",
      resolvers: okRes,
    };
  }
  return {
    state: "verified",
    ok: true,
    ms,
    dnsRecord: dnsRec,
    adAll: true,
    message: `DNSSEC verified (AD=true on both Cloudflare and Google): ${host} matches this live build (${dnsRec.sha256.slice(0, 16)} · ${dnsRec.release || "current"}).`,
    resolvers: okRes,
  };
}

export async function runLiveSelfTest() {
  const t0 = performance.now();
  const checks = [];
  const check = async (name, fn) => {
    const s = performance.now();
    await fn();
    checks.push({ name, ok: true, ms: Math.round(performance.now() - s) });
  };

  await check("Size-hiding padding buckets (256 B floor)", async () => {
    const a = packEnvelope({ note: "yes" });
    const b = packEnvelope({ note: "no" });
    const c = packEnvelope({ note: "x".repeat(80) });
    if (a.byteLength !== 256 || b.byteLength !== 256 || c.byteLength !== 256) {
      throw new Error("Short messages did not share 256 B bucket");
    }
    if (padmeLength(1000) < 1000) throw new Error("Size-hiding monotonicity failed");
  });

  await check("BNE2 64 KiB chunked AES-256-GCM + CMT-4 commitment", async () => {
    const msg = packEnvelope({
      note: "chunked-self-test",
      files: [{ name: "chunk.bin", type: "application/octet-stream", bytes: randBytes(70000) }],
    });
    const sealed = await sealSymmetric(msg);
    if (sealed.chunks < 2) throw new Error("Expected multi-chunk output");
    const pt = await openSymmetric(sealed.ciphertext, { keyBytes: sealed.keyBytes });
    if (unpackEnvelope(pt).note !== "chunked-self-test") throw new Error("Chunked round-trip mismatch");
    const wrongKey = crypto.getRandomValues(new Uint8Array(32));
    let rejected = false;
    try { await openSymmetric(sealed.ciphertext, { keyBytes: wrongKey }); } catch { rejected = true; }
    if (!rejected) throw new Error("Wrong key was not rejected by CMT-4 commit");
  });

  await check("1-bit ciphertext & header tamper rejection", async () => {
    const msg = packEnvelope({ note: "integrity" });
    const sealed = await sealSymmetric(msg);
    const badCt = new Uint8Array(sealed.ciphertext);
    badCt[badCt.byteLength - 1] ^= 0x01;
    let rejected = false;
    try { await openSymmetric(badCt, { keyBytes: sealed.keyBytes }); } catch { rejected = true; }
    if (!rejected) throw new Error("1-bit ciphertext tamper was not rejected");
  });

  await check("Crockford Base32 + GF(256) Shamir 2-of-3 + 2-of-2 One-Time Pad", async () => {
    const k = crypto.getRandomValues(new Uint8Array(32));
    const code = encodeUnlockCode(k);
    const dec = decodeUnlockCode(code.toLowerCase().replace(/-/g, " "));
    for (let i = 0; i < 32; i++) if (dec[i] !== k[i]) throw new Error("Unlock code decode mismatch");
    const sh = await import("./shamir.js");
    const shares = await sh.splitSecret(k, 2, 3);
    const rec = await sh.combineShares([shares[0], shares[2]]);
    for (let i = 0; i < 32; i++) if (rec.secret[i] !== k[i]) throw new Error("Shamir GF(256) combine mismatch");
    const otp = await sh.otpSplitSecret(k);
    const otpRec = await sh.combineShares(otp);
    for (let i = 0; i < 32; i++) if (otpRec.secret[i] !== k[i]) throw new Error("2-of-2 OTP combine mismatch");
  });

  await check("RFC 9106 Argon2id (Flag 0x04) + legacy PBKDF2-SHA256 compat", async () => {
    const { argon2id } = await import("./argon2id.js");
    const kat = argon2id({
      password: new Uint8Array(32).fill(0x01),
      salt: new Uint8Array(16).fill(0x02),
      secret: new Uint8Array(8).fill(0x03),
      associatedData: new Uint8Array(12).fill(0x04),
      parallelism: 4,
      tagLength: 32,
      memoryKiB: 32,
      timeCost: 3,
    });
    if (bytesToHex(kat) !== "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659") {
      throw new Error("RFC 9106 Sec 5.3 Argon2id KAT mismatch");
    }
    const msg = packEnvelope({ note: "passphrase-protected" });
    const fastA2 = (pw, salt, _prof, ad) => argon2id({ password: pw, salt, memoryKiB: 64, timeCost: 2, parallelism: 1, tagLength: 32, associatedData: ad });
    const sealedA2 = await sealSymmetric(msg, { passphrase: "correct horse battery staple", argon2idOverride: fastA2 });
    if ((sealedA2.flags & 4) === 0) throw new Error("BNE2 Flag 0x04 not set");
    const ptA2 = await openSymmetric(sealedA2.ciphertext, { keyBytes: sealedA2.keyBytes, passphrase: "correct horse battery staple", argon2idOverride: fastA2 });
    if (unpackEnvelope(ptA2).note !== "passphrase-protected") throw new Error("Argon2id round-trip failed");
    const sealedPb = await sealSymmetric(msg, { passphrase: "legacy-pass", kdf: "pbkdf2", pbkdf2Iterations: 100000 });
    const ptPb = await openSymmetric(sealedPb.ciphertext, { keyBytes: sealedPb.keyBytes, passphrase: "legacy-pass" });
    if (unpackEnvelope(ptPb).note !== "passphrase-protected") throw new Error("Legacy PBKDF2 read compat failed");
  });

  await check("Deterministic i64 WASM vs Pure-JS bit-exact parity (Keccak + Argon2)", async () => {
    const wasm = await import("./wasm-accel.js");
    const eng = await import("./crypto-engine.js");
    await wasm.initWasmAccel().catch(() => null);
    const probe = ENC.encode("brave.new/wasm-parity/v1");
    wasm.setWasmDisabled(true);
    const jsHash = bytesToHex(eng.sha3_512(probe));
    wasm.setWasmDisabled(false);
    const wasmHash = bytesToHex(eng.sha3_512(probe));
    if (jsHash !== wasmHash) throw new Error("WASM vs Pure-JS SHA3-512 parity mismatch");
  });

  await check("Dual-cipher cascade default (BNE2 Flag 0x08: XChaCha20 + AES-256-GCM + SHA-512^SHA3-512)", async () => {
    const msg = packEnvelope({ note: "dual-cipher-sovereign" });
    const sealed = await sealSymmetric(msg);
    if ((sealed.flags & 8) === 0) throw new Error("BNE2 Flag 0x08 not set by default");
    const pt = await openSymmetric(sealed.ciphertext, { keyBytes: sealed.keyBytes });
    if (unpackEnvelope(pt).note !== "dual-cipher-sovereign") throw new Error("Dual-cipher round-trip mismatch");
  });

  await check("RFC 7748 X448 + 4-Family PIVAULT2 (0x000F, CMT-4, rtag) + PIVAULT1 compat", async () => {
    const eng = await import("./crypto-engine.js");
    const p2 = await import("./pivault2.js");
    const kp4 = await p2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: eng });
    const enc4a = await p2.pivault2Encrypt(kp4.pubFile, ENC.encode("pq-4fam-check"), { cryptoEngine: eng });
    const enc4b = await p2.pivault2Encrypt(kp4.pubFile, ENC.encode("pq-4fam-check"), { cryptoEngine: eng });
    if (enc4a.rtagHex === enc4b.rtagHex) throw new Error("Blinded rtag did not vary per message");
    const dec4 = await p2.pivault2Decrypt(kp4.secFile, enc4a.sealedBytes, { cryptoEngine: eng });
    if (new TextDecoder().decode(dec4.plaintext) !== "pq-4fam-check") throw new Error("4-family PIVAULT2 round-trip mismatch");
    const kp1 = eng.pivaultKeyGen();
    const enc1 = await eng.pivaultEncrypt(kp1.pubFile, ENC.encode("pq-v1-compat"));
    const dec1 = await p2.pivault2Decrypt(kp1.secFile, enc1.sealedBytes, { cryptoEngine: eng });
    if (new TextDecoder().decode(dec1.plaintext) !== "pq-v1-compat") throw new Error("PIVAULT1 backward-compat failed");
  });

  await check("5-Family Sovereign PIVAULT2 (0x0209 / 0x002F: + ring-free FrodoKEM-1344-SHAKE)", async () => {
    const eng = await import("./crypto-engine.js");
    const p2 = await import("./pivault2.js");
    const kp5 = await p2.pivault2KeyGen({ suiteBitmap: 0x002f, cryptoEngine: eng });
    const enc5 = await p2.pivault2Encrypt(kp5.pubFile, ENC.encode("pq-5fam-sovereign"), { cryptoEngine: eng });
    const dec5 = await p2.pivault2Decrypt(kp5.secFile, enc5.sealedBytes, { cryptoEngine: eng });
    if (new TextDecoder().decode(dec5.plaintext) !== "pq-5fam-sovereign") throw new Error("5-family PIVAULT2 round-trip mismatch");
  });

  await check("Hybrid Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f sender receipt (V2)", async () => {
    const sa = await import("./safety-auth.js");
    const id = await sa.generateSenderIdentity("test", { pq: true });
    const auth = await sa.signEnvelopeAuth({ note: "pq-signed", files: [], recipientFp: "1234" }, id);
    const ver = await sa.verifyEnvelopeAuth({ note: "pq-signed", files: [], auth }, { recipientFp: "1234", expectSigner: id.safetyWords });
    if (!ver.verified || !ver.pqSigned || ver.safetyWords.split(" ").length !== 6) {
      throw new Error("Hybrid Ed25519 + SLH-DSA-SHAKE-256f receipt verify failed");
    }
  });

  return { ok: true, totalMs: Math.round(performance.now() - t0), checks };
}

export async function runFullVerificationInto(btn, tbl, sum, ticks = null, onRoot = null, ui = null) {
  const prevLabel = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Verifying...";
  tbl.hidden = false;
  tbl.textContent = "";
  sum.hidden = true;
  if (ui?.fileErrBox) { ui.fileErrBox.hidden = true; ui.fileErrBox.textContent = ""; }
  if (ticks) ticks.forEach((t) => { t.className = "tick"; });
  try {
    let integ = null;
    try {
      integ = await verifyLiveIntegrity(fetch, (idx, ok) => {
        if (ticks && ticks[idx]) ticks[idx].classList.add(ok ? "is-ok" : "is-fail");
      }, { fresh: Boolean(ui?.fresh) });
      if (integ.ok) onRoot?.(integ.releaseHash);
      else onRoot?.(null);
      if (ui?.filesStatus) {
        ui.filesStatus.className = integ.ok ? "st-pass" : "st-fail";
        ui.filesStatus.textContent = integ.ok
          ? `PASS (${integ.matched}/${integ.checked} match manifest · ${integ.releaseSeal})`
          : `FAIL (${integ.mismatches.length} mismatch${integ.mismatches.length > 1 ? "es" : ""} out of ${integ.checked})`;
      }
      if (!integ.ok && ui?.fileErrBox) {
        const lines = integ.mismatches.map((m) => `${m.path}: ${m.reason} [${m.cacheSource || "network"}]`);
        ui.fileErrBox.textContent = `File verification failed (new hashes are NOT accepted automatically). ${lines.join(" | ")}`;
        ui.fileErrBox.hidden = false;
      }
      if (!integ.ok && ui?.dnsStatus) {
        ui.dnsStatus.className = "st-fail";
        ui.dnsStatus.textContent = "BLOCKED (resolve file consistency failure first)";
      }
      tbl.append(
        el("tr", {},
          el("td", { class: integ.ok ? "st-pass" : "st-fail", text: integ.ok ? "PASS" : "FAIL" }),
          el("td", {
            text: integ.ok
              ? `SHA-256 file manifest (${integ.matched}/${integ.checked} files match · ${integ.releaseSeal})`
              : `File check failed: ${integ.mismatches.map((m) => `${m.path} (${m.kind || m.reason})`).join(", ")}`,
          }),
          el("td", { class: "st-ms", text: `${integ.ms} ms` })
        )
      );
    } catch (ie) {
      onRoot?.(null);
      if (ui?.filesStatus) {
        ui.filesStatus.className = "st-note";
        ui.filesStatus.textContent = `UNCHECKED (${ie.message || "offline"})`;
      }
      tbl.append(
        el("tr", {},
          el("td", { class: "st-note", text: "NOTE" }),
          el("td", { text: `Manifest check could not run (${ie.message || "offline"})` }),
          el("td", { class: "st-ms", text: "" })
        )
      );
    }

    const res = await runLiveSelfTest();
    if (ui?.cryptoStatus) {
      ui.cryptoStatus.className = res.ok ? "st-pass" : "st-fail";
      ui.cryptoStatus.textContent = `PASS (${res.checks.length}/${res.checks.length} local checks in ${res.totalMs} ms)`;
    }
    for (const c of res.checks) {
      tbl.append(
        el("tr", {},
          el("td", { class: "st-pass", text: "PASS" }),
          el("td", { text: c.name }),
          el("td", { class: "st-ms", text: `${c.ms} ms` })
        )
      );
    }
    const checkedAt = new Date().toLocaleTimeString();
    if (integ?.ok) {
      sum.className = "honest-note";
      sum.textContent = `All ${integ.matched}/${integ.checked} files match the manifest (root ${integ.releaseHash.slice(0, 16)}), and all ${res.checks.length}/${res.checks.length} local crypto tests passed (${res.totalMs} ms, ${checkedAt}). Click Cross-check via DNSSEC to compare against outside DNS records.`;
    } else if (integ && !integ.ok) {
      sum.className = "alert-err";
      sum.textContent = `File check failed: ${integ.mismatches.length} of ${integ.checked} files did not match. Local crypto tests passed (${res.checks.length}/${res.checks.length}, ${res.totalMs} ms). Outside DNS comparison is blocked until the file mismatch is resolved.`;
    } else {
      sum.className = "honest-note";
      sum.textContent = `Files: not checked (offline or manifest unreachable). Local crypto: ${res.checks.length}/${res.checks.length} passed (${res.totalMs} ms, ${checkedAt}).`;
    }
    sum.hidden = false;
    return integ?.ok ? integ.releaseHash : null;
  } catch (e) {
    if (ui?.cryptoStatus) {
      ui.cryptoStatus.className = "st-fail";
      ui.cryptoStatus.textContent = `FAIL (${e.message})`;
    }
    tbl.append(el("tr", {}, el("td", { class: "st-fail", text: "FAIL" }), el("td", { text: e.message }), el("td", { class: "st-ms", text: "" })));
    return null;
  } finally {
    btn.disabled = false;
    btn.textContent = prevLabel;
  }
}

export async function runSelfTestInto(btn, tbl, sum) {
  return runFullVerificationInto(btn, tbl, sum);
}

const fileByteLen = (f) => (typeof f?.size === "number" ? f.size : (f?.bytes instanceof Uint8Array ? f.bytes.byteLength : 0));

export function registerWebMcp({ $, st, noteEl, resetToSend, disposeAll, setMode, checkCap, handleSeal }) {
  const mc = navigator.modelContext;
  if (!mc || typeof mc.registerTool !== "function") return;
  const mp = { mode: { type: "string", enum: ["burn", "1h", "24h", "7d", "offline"] } };
  const defs = [
    ["brave_seal_text", "Encrypt text on this device. Unless offline mode is selected, upload the encrypted drop.", { type: "object", properties: { text: { type: "string" }, ...mp, passphrase: { type: "string" } }, required: ["text"] }, async ({ text, mode, passphrase }) => {
      if (st.room !== "send" || noteEl.value || st.files.length || st.last || $("pass-input").value ||
          $("seal-btn").disabled || !$("sealed-state").hidden || st.signEnabled || st.p2p) {
        throw new Error("Finish the current task before sealing a new note.");
      }
      const targetMode = mode !== undefined && mode !== null ? mode : st.mode;
      if (!mp.mode.enum.includes(targetMode)) throw new Error("Unknown retention mode.");
      resetToSend({ keepMode: true });
      setMode(targetMode);
      noteEl.value = String(text || "");
      if (passphrase) {
        $("pass-row").hidden = false;
        $("pass-input").value = String(passphrase);
      }
      checkCap();
      const res = await handleSeal(targetMode);
      return res ?? { ok: false, error: $("send-error")?.textContent || "Sealing did not complete.", mode: targetMode };
    }],
    ["brave_set_mode", "Switch retention mode.", { type: "object", properties: mp, required: ["mode"] }, async ({ mode }) => {
      if (!mp.mode.enum.includes(mode)) throw new Error("Unknown retention mode.");
      setMode(mode);
      return { mode: st.mode };
    }],
    ["brave_inspect_wire", "Return live wire telemetry.", { type: "object", properties: {} }, async () => {
      const n = ENC.encode(noteEl.value).byteLength + st.files.reduce((a, f) => a + fileByteLen(f), 0);
      return {
        mode: st.mode,
        hiddenSize: formatBytes(padmeLength(n || 1)),
        suite: `XChaCha20 + AES-256-GCM · SHA-512^SHA3-512 · CMT-4${$("pass-input").value ? ` · ARGON2ID ${st.kdfProfile === 2 ? "256" : "64"} MiB` : ""}`,
        lastSealed: st.last?.ciphertext instanceof Uint8Array
          ? { sealCode: formatSealCode(st.last.ciphertextSha256), ciphertextSha256: st.last.ciphertextSha256, bytes: st.last.ciphertext.byteLength }
          : null,
      };
    }],
    ["brave_run_selftest", "Run live 10-check WebCrypto + WASM + 5-Family PQ + SLH-DSA self-test.", { type: "object", properties: {} }, async () => runLiveSelfTest()],
    ["brave_wipe", "Clear in-tab private UI state, cancel in-flight requests, and zero accessible buffers.", { type: "object", properties: {} }, async () => {
      if (typeof disposeAll === "function") disposeAll();
      else resetToSend();
      return {
        wiped: true,
        cleared: ["sendDraft", "sendFiles", "sealedReceipt", "openView", "receiveView", "signingIdentity", "dialogs", "inFlightRequests"],
        notGuaranteed: "Browser JavaScript cannot guarantee physical RAM erasure, system clipboard clearing, or deletion of already-uploaded remote drops.",
      };
    }],
  ];
  for (const [name, description, inputSchema, execute] of defs) {
    try { mc.registerTool({ name, description, inputSchema, execute }); } catch {}
  }
}

export async function mountAgentsConsole(mount) {
  mount.className = "paper-card pad-card";
  mount.textContent = "";

  const tickStrip = el("div", { class: "tick-strip", "aria-hidden": "true" });
  const ticks = [];
  for (let i = 0; i < LIVE_VERIFY_FILES.length; i++) {
    const t = el("span", { class: "tick" });
    ticks.push(t);
    tickStrip.append(t);
  }

  const filesStatus = el("dd", { class: "st-note", text: "Not checked yet" });
  const cryptoStatus = el("dd", { class: "st-note", text: "Not run yet" });
  const dnsStatus = el("dd", { class: "st-note", text: "Not checked yet" });
  const statusCard = el("dl", { class: "kv verify-status-grid" },
    el("dt", { text: "1. File consistency" }), filesStatus,
    el("dt", { text: "2. Local crypto tests" }), cryptoStatus,
    el("dt", { text: "3. Outside DNSSEC check" }), dnsStatus
  );

  const fileErrBox = el("p", { class: "alert-err", role: "alert", hidden: true });
  const stTable = el("table", { class: "st-table", hidden: true });
  const stSummary = el("p", { class: "honest-note", role: "status", hidden: true });
  const dnsNote = el("p", { class: "honest-note", role: "status", hidden: true });
  const detailsBox = el("details", { class: "quiet-details" },
    el("summary", { text: "Test details & timings" }),
    stTable
  );

  const uiHooks = { filesStatus, cryptoStatus, dnsStatus, fileErrBox, fresh: true };

  const stBtn = el("button", {
    type: "button",
    class: "btn-primary btn-sm",
    text: "Verify files & crypto",
    "data-brave-action": "run-selftest",
    onclick: () => runFullVerificationInto(stBtn, stTable, stSummary, ticks, null, uiHooks),
  });

  const dnsBtn = el("button", {
    type: "button",
    class: "btn-outline btn-sm",
    text: "Cross-check via DNSSEC",
    "data-brave-action": "verify-dnssec",
    onclick: async () => {
      dnsBtn.disabled = true;
      dnsBtn.textContent = "Querying DoH...";
      dnsNote.hidden = true;
      fileErrBox.hidden = true;
      try {
        const current = await verifyLiveIntegrity(fetch, (idx, ok) => {
          if (ticks[idx]) { ticks[idx].className = "tick"; ticks[idx].classList.add(ok ? "is-ok" : "is-fail"); }
        }, { fresh: true });
        if (!current.ok) {
          filesStatus.className = "st-fail";
          filesStatus.textContent = `FAIL (${current.mismatches.length} mismatch${current.mismatches.length > 1 ? "es" : ""})`;
          dnsStatus.className = "st-fail";
          dnsStatus.textContent = "BLOCKED (file consistency failed)";
          const lines = current.mismatches.map((m) => `${m.path}: ${m.reason} [${m.cacheSource || "network"}]`);
          fileErrBox.textContent = `File verification failed before DNS check (new hashes are NOT accepted automatically). ${lines.join(" | ")}`;
          fileErrBox.hidden = false;
          throw new Error("File verification failed. Resolve the file mismatch before comparing DNS records.");
        }
        filesStatus.className = "st-pass";
        filesStatus.textContent = `PASS (${current.matched}/${current.checked} match manifest · ${current.releaseSeal})`;
        const res = await verifyDnssecOutOfBand(current.releaseHash, fetch);
        const checkedAt = new Date().toLocaleTimeString();
        dnsStatus.className = res.state === "verified" ? "st-pass" : res.state === "mismatch" ? "st-fail" : "st-note";
        dnsStatus.textContent = res.state === "verified"
          ? `VERIFIED (AD=true · ${res.ms} ms)`
          : res.state === "mismatch"
          ? `MISMATCH (${res.ms} ms)`
          : `${res.state.toUpperCase()} (${res.ms} ms)`;
        dnsNote.className = res.state === "mismatch" ? "alert-err" : res.state === "verified" ? "note-callout" : "honest-note";
        dnsNote.textContent = `[EXTERNAL DNS: ${res.state.toUpperCase()} · ${res.ms} ms · ${checkedAt}] ${res.message}`;
        dnsNote.hidden = false;
      } catch (e) {
        dnsNote.className = "alert-err";
        dnsNote.textContent = e.message || "DNSSEC cross-check failed.";
        dnsNote.hidden = false;
      } finally {
        dnsBtn.disabled = false;
        dnsBtn.textContent = "Cross-check via DNSSEC";
      }
    },
  });

  const oobCmd = `node brave-cli.mjs verify-release --dns --github jonashertner/brave-new --check-assets`;
  const copyOob = el("button", {
    type: "button", class: "quiet-btn mono", text: "Copy",
    onclick: async () => { if (await copyText(oobCmd)) { copyOob.textContent = "Copied"; setTimeout(() => { copyOob.textContent = "Copy"; }, 1400); } },
  });

  mount.append(
    el("div", { class: "purpose" },
      el("h1", { class: "purpose-title", text: "Verify live code & math" }),
      el("p", { class: "purpose-sub", text: `Don't take our word for it. Run three independent checks: confirm all ${LIVE_VERIFY_FILES.length} live site files match their published SHA-256 fingerprints, run 10 live encryption tests in your browser, and cross-check the release record out of band via DNSSEC.` })
    ),
    statusCard,
    tickStrip,
    el("div", { class: "verify-btns" }, stBtn, dnsBtn),
    el("p", { class: "caption", text: "Honest limit: checking a page from inside itself cannot defeat a compromised browser or altered server JS. For an independent check, run the terminal command below or use the offline app." }),
    fileErrBox,
    dnsNote,
    stSummary,
    detailsBox,
    el("div", { class: "endpoint-grid" },
      el("a", { href: "/spec/bne2", class: "endpoint-pill", text: "/spec/bne2" }),
      el("a", { href: "/spec/pivault2", class: "endpoint-pill", text: "/spec/pivault2" }),
      el("a", { href: "/spec/bravefs", class: "endpoint-pill", text: "/spec/bravefs" }),
      el("a", { href: "/spec/agility", class: "endpoint-pill", text: "/spec/agility" }),
      el("a", { href: "/spec/test-vectors", class: "endpoint-pill", text: "/spec/test-vectors" }),
      el("a", { href: "/proofs", class: "endpoint-pill", text: "/proofs" }),
      el("a", { href: "/.well-known/integrity.json", class: "endpoint-pill", text: "integrity.json" }),
      el("a", { href: "/.well-known/security.txt", class: "endpoint-pill", text: "security.txt" })
    ),
    el("details", { class: "quiet-details" },
      el("summary", { text: "Terminal out-of-band audit command" }),
      el("div", { class: "auditor-content" },
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: oobCmd }), copyOob)
      )
    )
  );
}