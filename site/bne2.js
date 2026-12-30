/**
 * BNE2 v2.0 Symmetric Cryptographic Envelope & BNP2 Payload Packing (Zero Dependencies)
 *   - Padme length-hiding padding (256 B minimum floor)
 *   - 64 KiB chunked streaming AES-256-GCM (truncation/reordering/extension resistant)
 *   - CMT-4 32-byte key-committing tag derived via domain-separated HKDF-SHA256
 *   - Memory-hard RFC 9106 Argon2id passphrase mixing (Flag 0x04, Profile 1 = 64 MiB default,
 *     Profile 2 = 256 MiB archival) with 100% legacy PBKDF2-SHA256 read compatibility
 *   - Crockford Base32 256-bit offline unlock code encoding/decoding
 */

const ENC = new TextEncoder(), DEC = new TextDecoder(), B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const BNE2_MAGIC = new Uint8Array([0x42, 0x4e, 0x45, 0x32]);
export const BNP2_MAGIC = new Uint8Array([0x42, 0x4e, 0x50, 0x32]);
export const BNE2_HEADER_BYTES = 66, BNE2_CHUNK_SIZE = 65536, BNE2_TAG_BYTES = 16, BNE2_PBKDF2_ITERS = 600000;
export const BNE2_FLAG_PASSPHRASE = 1, BNE2_FLAG_OFFLINE = 2, BNE2_FLAG_ARGON2ID = 4, BNE2_FLAG_DUAL_CASCADE = 8;
export const BNE2_ARGON2ID_AD = "brave.new/bne2/argon2id/v2";
export const MAX_HOSTED_PLAIN_BYTES = 50 * 1024 * 1024, MAX_HOSTED_BYTES = 60 * 1024 * 1024, PADME_MIN_BYTES = 256;

let cachedArgon2id = null;
async function loadArgon2id() {
  if (cachedArgon2id) return cachedArgon2id;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_ARGON2ID__) {
    cachedArgon2id = globalThis.__BRAVE_NEW_ARGON2ID__;
    return cachedArgon2id;
  }
  cachedArgon2id = await import("./argon2id.js");
  return cachedArgon2id;
}

let cachedXChaCha = null;
async function loadXChaCha() {
  if (cachedXChaCha) return cachedXChaCha;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_XCHACHA20__) {
    cachedXChaCha = globalThis.__BRAVE_NEW_XCHACHA20__;
    return cachedXChaCha;
  }
  cachedXChaCha = await import("./xchacha20.js");
  return cachedXChaCha;
}

let cachedSha3 = null;
async function loadSha3_512() {
  if (cachedSha3) return cachedSha3;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__) {
    cachedSha3 = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__.sha3_512;
    return cachedSha3;
  }
  const m = await import("./crypto-engine.js");
  cachedSha3 = m.sha3_512;
  return cachedSha3;
}

export function base64UrlEncode(b) {
  let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(str) {
  const c = str.trim().replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*=*$/.test(c) || c.length % 4 === 1) throw new Error("Invalid key encoding");
  const bin = atob(c + (c.length % 4 ? "=".repeat(4 - (c.length % 4)) : ""));
  const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out;
}

export function encodeUnlockCode(key32) {
  let acc = 0, bits = 0, raw = "";
  for (let i = 0; i < key32.length; i++) {
    acc = (acc << 8) | key32[i]; bits += 8;
    while (bits >= 5) { bits -= 5; raw += B32[(acc >>> bits) & 31]; }
  }
  if (bits > 0) raw += B32[(acc << (5 - bits)) & 31];
  return raw.match(/.{1,4}/g).join("-");
}

export function decodeUnlockCode(str) {
  const s = str.trim().toUpperCase().replace(/[\s-]+/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (s.length !== 52) throw new Error("Invalid unlock code length");
  const out = new Uint8Array(32); let acc = 0, bits = 0, idx = 0;
  for (let i = 0; i < s.length; i++) {
    const v = B32.indexOf(s[i]); if (v < 0) throw new Error("Invalid unlock code character");
    acc = (acc << 5) | v; bits += 5;
    if (bits >= 8) { bits -= 8; if (idx < 32) out[idx++] = (acc >>> bits) & 255; }
  }
  if (idx !== 32 || (acc & ((1 << bits) - 1)) !== 0) throw new Error("Invalid unlock code");
  return out;
}

export function bytesToHex(b) { let s = ""; for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0"); return s; }
export const formatBytes = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`;
const RESERVED_WIN_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;
const UNSAFE_NAME_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

export function sanitizeFilename(name, fallback = "file.bin") {
  const raw = String(name ?? "");
  const parts = raw.split(/[/\\]+/).filter((p) => p.length > 0);
  let seg = parts.length ? parts[parts.length - 1] : "";
  if (seg === "." || seg === "..") return fallback;
  seg = seg.replace(UNSAFE_NAME_RE, "").replace(/[:*?"<>|]/g, "_");
  seg = seg.replace(/^\s+|[\s.]+$/g, "");
  if (seg.startsWith("..")) seg = seg.replace(/^\.+/, "");
  if (!seg || seg === "." || seg === "..") return fallback;
  if (RESERVED_WIN_RE.test(seg)) seg = `_${seg}`;
  if (ENC.encode(seg).byteLength > 200) {
    const dot = seg.lastIndexOf(".");
    const hasExt = dot > 0 && dot < seg.length - 1 && ENC.encode(seg.slice(dot)).byteLength <= 24;
    const ext = hasExt ? seg.slice(dot) : "";
    const budget = 200 - ENC.encode(ext).byteLength;
    let stem = "";
    let used = 0;
    for (const ch of Array.from(hasExt ? seg.slice(0, dot) : seg)) {
      const len = ENC.encode(ch).byteLength;
      if (used + len > budget) break;
      stem += ch;
      used += len;
    }
    seg = (stem.replace(/[\s.]+$/g, "") || "file") + ext;
  }
  return seg || fallback;
}

const u32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const w32 = (b, o, v) => { b[o] = (v >>> 24) & 255; b[o + 1] = (v >>> 16) & 255; b[o + 2] = (v >>> 8) & 255; b[o + 3] = v & 255; };
const w64 = (b, o, v) => { w32(b, o, Math.floor(v / 0x100000000) >>> 0); w32(b, o + 4, v >>> 0); };
const ctEq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };

export function padmeLength(n) {
  if (n <= 0) return 0;
  const e = Math.floor(Math.log2(n)), lb = e - (Math.floor(Math.log2(e)) + 1);
  return lb <= 0 ? n : (n + ((1 << lb) - 1)) & ~((1 << lb) - 1);
}

export function packEnvelope({ note = "", files = [], auth = null }) {
  if (auth && files.some(f => String(f.name || "").length > 255 || String(f.type || "").length > 128)) {
    throw new Error("A signed filename or file type is too long. Shorten it before sealing.");
  }
  const nf = files.map((f) => ({ name: String(f.name || "file.bin").slice(0, 255), type: String(f.type || "application/octet-stream").slice(0, 128), bytes: f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes) }));
  const metaObj = { v: 2, note: String(note || ""), files: nf.map((f) => ({ name: f.name, type: f.type, size: f.bytes.byteLength })) };
  if (auth && typeof auth === "object") metaObj.auth = auth;
  const mj = ENC.encode(JSON.stringify(metaObj));
  let ft = 0; for (const f of nf) ft += f.bytes.byteLength;
  const rawLen = 8 + mj.byteLength + ft, out = new Uint8Array(Math.max(PADME_MIN_BYTES, padmeLength(4 + rawLen)));
  w32(out, 0, rawLen); out.set(BNP2_MAGIC, 4); w32(out, 8, mj.byteLength); out.set(mj, 12);
  let off = 12 + mj.byteLength; for (const f of nf) { out.set(f.bytes, off); off += f.bytes.byteLength; }
  return out;
}

export function unpackEnvelope(padded) {
  const b = padded instanceof Uint8Array ? padded : new Uint8Array(padded);
  if (b.byteLength < 12) throw new Error("Envelope truncated");
  const rawLen = u32(b, 0);
  if (rawLen < 8 || 4 + rawLen > b.byteLength) throw new Error("Invalid envelope length");
  for (let i = 4 + rawLen; i < b.byteLength; i++) if (b[i] !== 0) throw new Error("Invalid padding");
  const raw = b.subarray(4, 4 + rawLen);
  for (let i = 0; i < 4; i++) if (raw[i] !== BNP2_MAGIC[i]) throw new Error("Invalid envelope magic");
  const ml = u32(raw, 4); if (8 + ml > raw.byteLength) throw new Error("Corrupted metadata");
  const meta = JSON.parse(DEC.decode(raw.subarray(8, 8 + ml)));
  if (meta?.v !== 2 || !Array.isArray(meta.files)) throw new Error("Unsupported envelope");
  let off = 8 + ml; const files = [];
  for (const f of meta.files) {
    const sz = Number(f.size);
    if (!Number.isSafeInteger(sz) || sz < 0 || off + sz > raw.byteLength) throw new Error("Corrupted file framing");
    const file = { name: sanitizeFilename(f.name, "file.bin"), type: String(f.type || "application/octet-stream").slice(0, 128), bytes: raw.slice(off, off + sz) };
    // Display and export only the safe basename. Verify the name as sent.
    if (meta.auth && file.name !== f.name) {
      Object.defineProperty(file, Symbol.for("brave.receiptName"), {
        value: Object.freeze({ original: f.name, display: file.name })
      });
    }
    files.push(file);
    off += sz;
  }
  if (off !== raw.byteLength) throw new Error("Trailing envelope bytes");
  return { note: typeof meta.note === "string" ? meta.note : "", files, ...(meta.auth && typeof meta.auth === "object" ? { auth: meta.auth } : {}) };
}

async function deriveBne2(flags, profile, keyBytes, pass, salt, iters, opts = {}) {
  const hp = (flags & BNE2_FLAG_PASSPHRASE) !== 0, off = (flags & BNE2_FLAG_OFFLINE) !== 0, useA2 = (flags & BNE2_FLAG_ARGON2ID) !== 0, useDual = (flags & BNE2_FLAG_DUAL_CASCADE) !== 0;
  let pk = null;
  if (hp) {
    if (!pass) throw new Error("Passphrase is required");
    const pw = ENC.encode(pass);
    try {
      if (useA2) {
        const a2 = typeof opts.argon2idOverride === "function" ? null : await loadArgon2id();
        pk = typeof opts.argon2idOverride === "function"
          ? await opts.argon2idOverride(pw, salt, profile, BNE2_ARGON2ID_AD)
          : a2.argon2idProfile(pw, salt, profile, BNE2_ARGON2ID_AD);
        if (!(pk instanceof Uint8Array) || pk.byteLength !== 32) throw new Error("Argon2id KDF must return 32 bytes");
      } else {
        const bk = await crypto.subtle.importKey("raw", pw, "PBKDF2", false, ["deriveBits"]);
        pk = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iters }, bk, 256));
      }
    } finally { pw.fill(0); }
  }
  let ikm, domain;
  if (off && hp) { ikm = pk; domain = useA2 ? "brave.new/bne2/offline-pass-a2" : "brave.new/bne2/offline-pass"; }
  else {
    if (!(keyBytes instanceof Uint8Array) || keyBytes.byteLength !== 32) { if (pk) pk.fill(0); throw new Error("32-byte key required"); }
    if (hp) { ikm = new Uint8Array(64); ikm.set(keyBytes, 0); ikm.set(pk, 32); pk.fill(0); domain = useA2 ? "brave.new/bne2/link-pass-a2" : "brave.new/bne2/link-pass"; }
    else { ikm = new Uint8Array(keyBytes); domain = off ? "brave.new/bne2/offline-key" : "brave.new/bne2/link"; }
  }
  try {
    if (useDual) {
      const xc = await loadXChaCha();
      const sha3_512 = await loadSha3_512();
      const mixIn = new Uint8Array(salt.byteLength + ikm.byteLength);
      mixIn.set(salt, 0); mixIn.set(ikm, salt.byteLength);
      const okm64 = await xc.dualHash512(`${domain}/dual-v1:`, mixIn, sha3_512);
      mixIn.fill(0);
      const xchachaKey = new Uint8Array(okm64.subarray(32, 64));
      const cmtIn = new Uint8Array(salt.byteLength + 64);
      cmtIn.set(salt, 0); cmtIn.set(okm64, salt.byteLength);
      const cmt64 = await xc.dualHash512(`${domain}/dual-cmt-v1:`, cmtIn, sha3_512);
      cmtIn.fill(0);
      const aeadKey = await crypto.subtle.importKey("raw", okm64.subarray(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
      const keyCommit = cmt64.slice(0, 32);
      const xchachaNoncePrefix = cmt64.slice(32, 48);
      okm64.fill(0); cmt64.fill(0);
      return { aeadKey, keyCommit, xchachaKey, xchachaNoncePrefix, xchacha20Xor: xc.xchacha20Xor };
    }
    const hk = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    const okm = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: ENC.encode(domain) }, hk, 512));
    const aeadKey = await crypto.subtle.importKey("raw", okm.subarray(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const keyCommit = okm.slice(32, 64); okm.fill(0);
    return { aeadKey, keyCommit, xchachaKey: null, xchachaNoncePrefix: null, xchacha20Xor: null };
  } finally { ikm.fill(0); }
}

function chunkParams(np, hh, idx, fin, len) {
  const nonce = new Uint8Array(12); nonce.set(np, 0); w64(nonce, 4, idx);
  const aad = new Uint8Array(45); aad.set(hh, 0); w64(aad, 32, idx); aad[40] = fin; w32(aad, 41, len);
  return { nonce, aad };
}

export async function sealSymmetric(plain, opts = {}) {
  const pt = plain instanceof Uint8Array ? plain : new Uint8Array(plain);
  const pass = typeof opts.passphrase === "string" && opts.passphrase ? opts.passphrase : "";
  const offline = Boolean(opts.offline), cs = opts.chunkSize || BNE2_CHUNK_SIZE;
  const usePbkdf2 = opts.kdf === "pbkdf2" || (opts.kdf !== "argon2id" && typeof opts.pbkdf2Iterations === "number" && opts.pbkdf2Iterations > 0);
  const useA2 = Boolean(pass) && !usePbkdf2;
  const profile = useA2 ? (opts.argon2Profile ?? 1) : 0;
  if (useA2 && profile !== 1 && profile !== 2) throw new RangeError(`Unsupported Argon2id profile: ${profile}`);
  const iters = pass && !useA2 ? (opts.pbkdf2Iterations || BNE2_PBKDF2_ITERS) : 0;
  const dualCipher = opts.dualCipher !== false;
  const flags = (pass ? BNE2_FLAG_PASSPHRASE : 0) | (offline ? BNE2_FLAG_OFFLINE : 0) | (useA2 ? BNE2_FLAG_ARGON2ID : 0) | (dualCipher ? BNE2_FLAG_DUAL_CASCADE : 0);
  const keyBytes = offline && pass ? null : (opts.keyBytes ? new Uint8Array(opts.keyBytes) : crypto.getRandomValues(new Uint8Array(32)));
  const salt = opts.salt ? new Uint8Array(opts.salt) : crypto.getRandomValues(new Uint8Array(16));
  const np = opts.noncePrefix ? new Uint8Array(opts.noncePrefix) : crypto.getRandomValues(new Uint8Array(4));
  const { aeadKey, keyCommit, xchachaKey, xchachaNoncePrefix, xchacha20Xor } = await deriveBne2(flags, profile, keyBytes, pass, salt, iters, opts);
  const hdr = new Uint8Array(BNE2_HEADER_BYTES);
  hdr.set(BNE2_MAGIC, 0); hdr[4] = flags; hdr[5] = profile; w32(hdr, 6, cs); w32(hdr, 10, iters);
  hdr.set(salt, 14); hdr.set(np, 30); hdr.set(keyCommit, 34);
  const hh = new Uint8Array(await crypto.subtle.digest("SHA-256", hdr));
  const chunks = pt.byteLength === 0 ? 1 : Math.ceil(pt.byteLength / cs);
  const out = new Uint8Array(BNE2_HEADER_BYTES + pt.byteLength + chunks * 21); out.set(hdr, 0);
  let off = BNE2_HEADER_BYTES;
  try {
    for (let i = 0; i < chunks; i++) {
      const s = i * cs, e = Math.min(pt.byteLength, s + cs), len = e - s, fin = i === chunks - 1 ? 1 : 0;
      const { nonce, aad } = chunkParams(np, hh, i, fin, len);
      let slice = pt.subarray(s, e);
      if (xchachaKey) {
        const xn = new Uint8Array(24); xn.set(xchachaNoncePrefix, 0); w64(xn, 16, i);
        slice = xchacha20Xor(xchachaKey, xn, slice, 1);
      }
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aeadKey, slice));
      if (xchachaKey) slice.fill(0);
      w32(out, off, len); out[off + 4] = fin; off += 5; out.set(ct, off); off += ct.byteLength;
    }
  } finally {
    xchachaKey?.fill(0);
    xchachaNoncePrefix?.fill(0);
  }
  const ciphertextSha256 = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", out)));
  return { ciphertext: out, keyBytes, flags, dualCipher, kdfProfile: profile, saltHex: bytesToHex(salt), noncePrefixHex: bytesToHex(np), ciphertextSha256, chunks, paddedBytes: pt.byteLength };
}

export async function openSymmetric(ctBytes, { keyBytes = null, passphrase = "", argon2idOverride = null } = {}) {
  const b = ctBytes instanceof Uint8Array ? ctBytes : new Uint8Array(ctBytes);
  if (b.byteLength < BNE2_HEADER_BYTES + 21) throw new Error("Sealed envelope is truncated");
  const hdr = b.subarray(0, BNE2_HEADER_BYTES);
  for (let i = 0; i < 4; i++) if (hdr[i] !== BNE2_MAGIC[i]) throw new Error("Unrecognized envelope format");
  const flags = hdr[4], profile = hdr[5], cs = u32(hdr, 6), iters = u32(hdr, 10);
  const hp = (flags & BNE2_FLAG_PASSPHRASE) !== 0, useA2 = (flags & BNE2_FLAG_ARGON2ID) !== 0;
  if ((flags & ~15) !== 0 || cs < 1 || cs > 16777216) throw new Error("Invalid envelope header");
  if (useA2) {
    if (!hp || (profile !== 1 && profile !== 2) || iters !== 0) throw new Error("Invalid BNE2 Argon2id header");
  } else {
    if (profile !== 0) throw new Error("Invalid envelope header");
    if (hp ? (iters < 100000 || iters > 10000000) : iters !== 0) throw new Error("Invalid PBKDF2 iterations");
  }
  const { aeadKey, keyCommit, xchachaKey, xchachaNoncePrefix, xchacha20Xor } = await deriveBne2(flags, profile, keyBytes, passphrase, hdr.subarray(14, 30), iters, { argon2idOverride });
  try {
    if (!ctEq(keyCommit, hdr.subarray(34, 66))) throw new Error(hp ? "Incorrect passphrase or key" : "Invalid decryption key");
    const hh = new Uint8Array(await crypto.subtle.digest("SHA-256", hdr)), np = hdr.subarray(30, 34);
    let off = BNE2_HEADER_BYTES, idx = 0, total = 0; const parts = [];
    while (true) {
      if (off + 5 > b.byteLength) throw new Error("Authentication failed: truncated stream");
      const len = u32(b, off), fin = b[off + 4]; off += 5;
      if (len > cs || fin > 1 || off + len + 16 > b.byteLength) throw new Error("Authentication failed: invalid chunk");
      const { nonce, aad } = chunkParams(np, hh, idx, fin, len);
      let pt;
      try { pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aeadKey, b.subarray(off, off + len + 16))); }
      catch { throw new Error("Authentication failed: ciphertext or header was modified"); }
      if (xchachaKey) {
        const xn = new Uint8Array(24); xn.set(xchachaNoncePrefix, 0); w64(xn, 16, idx);
        const unwrapped = xchacha20Xor(xchachaKey, xn, pt, 1);
        pt.fill(0);
        pt = unwrapped;
      }
      off += len + 16; parts.push(pt); total += pt.byteLength; idx++;
      if (fin === 1) { if (off !== b.byteLength) throw new Error("Authentication failed: trailing data"); break; }
    }
    const out = new Uint8Array(total);
    for (let i = 0, p = 0; i < parts.length; p += parts[i++].byteLength) out.set(parts[i], p);
    return out;
  } finally {
    xchachaKey?.fill(0);
    xchachaNoncePrefix?.fill(0);
  }
}

export function parseShareFragment(hashStr) {
  const h = (hashStr || "").replace(/^#/, "").trim();
  if (!h) return { mode: "none" };
  if (h === "pq") return { mode: "pq", prekeyId: null };
  const pm = /^pq\.([A-Za-z0-9_-]{8,64})$/.exec(h);
  if (pm) return { mode: "pq", prekeyId: pm[1] };
  const pre = h.startsWith("k.") || h.startsWith("p.");
  const keyBytes = base64UrlDecode(pre ? h.slice(2) : h);
  if (keyBytes.byteLength !== 32) throw new Error("Invalid key length");
  return { mode: "sym", passphraseRequired: h.startsWith("p."), keyBytes };
}

export function triggerDownload(bytes, name, mime = "application/octet-stream") {
  const safe = sanitizeFilename(name, "file.bin");
  const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
  const a = document.createElement("a"); a.href = url; a.download = safe;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

export const copyText = (t) => navigator.clipboard?.writeText(t).then(() => true, () => false) ?? Promise.resolve(false);
