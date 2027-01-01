/**
 * Lazy-loaded Direct Device-to-Device Engine for brave.new v1.0.0:
 *   - Loaded strictly on-demand via import("./p2p.js") ONLY when initiating or opening a /p/<id> drop
 *   - Zero-knowledge encrypted WebRTC signaling (HKDF-SHA256 "brave.new/p2p-signal/v1" + AES-256-GCM)
 *   - End-to-end chunked BNE2-STREAM protocol over RTCDataChannel (64 KiB AES-256-GCM frames,
 *     monotonic chunk counter + frameType + fin in AAD, 32-byte CMT-4 key commitment, optional
 *     RFC 9106 Argon2id passphrase mixing, streaming FIPS 180-4 SHA-256 manifest verification,
 *     and bufferedAmount / bufferedAmountLowThreshold flow-control backpressure)
 */

import {
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  copyText,
  formatBytes,
  sanitizeFilename,
} from "./bne2.js";
import { formatSealCode, renderSealSvg } from "./seal-art.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();

export const P2P_SIGNAL_INFO = "brave.new/p2p-signal/v1";
export const P2P_ANSWER_AUTH_INFO = "brave.new/p2p-answer-auth/v1";
export const BNE2_STREAM_MAGIC = new Uint8Array([0x42, 0x4e, 0x32, 0x53]); // "BN2S"
export const BNE2_STREAM_HEADER_BYTES = 64;
export const BNE2_STREAM_CHUNK_SIZE = 65536;
export const BNE2_STREAM_FLAG_PASSPHRASE = 1;
export const BNE2_STREAM_FLAG_ARGON2ID = 4;
export const BNE2_STREAM_ARGON2ID_AD = "brave.new/bne2-stream/argon2id/v1";

export const FRAME_MANIFEST = 1;
export const FRAME_DATA = 2;
export const FRAME_TRAILER = 3;

const CTRL_HEADER = 0x00;
const CTRL_FRAME = 0x01;
const CTRL_READY = 0x02;
const CTRL_DONE = 0x03;
const CTRL_CANCEL = 0x04;

const ICE_CONFIG = { iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }] };
const ICE_GATHER_TIMEOUT_MS = 2500;
const MAX_SIGNED_FILE_BYTES = 25 * 1024 * 1024;
const HIGH_WATER_MARK = 1024 * 1024; // 1 MiB backpressure ceiling
const LOW_WATER_MARK = 256 * 1024;   // 256 KiB resume threshold
const ACTIVE_DOWNLOAD_RE = /^(text\/html|image\/svg\+xml|application\/xhtml\+xml|text\/javascript|application\/javascript)/i;

const u32BE = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const w32BE = (b, o, v) => {
  b[o] = (v >>> 24) & 255;
  b[o + 1] = (v >>> 16) & 255;
  b[o + 2] = (v >>> 8) & 255;
  b[o + 3] = v & 255;
};
const w64BE = (b, o, v) => {
  w32BE(b, o, Math.floor(v / 0x100000000) >>> 0);
  w32BE(b, o + 4, v >>> 0);
};
const u64BE = (b, o) => u32BE(b, o) * 0x100000000 + u32BE(b, o + 4);
const ctEq = (a, b) => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
};

function safeDownloadMime(mime) {
  const norm = String(mime || "").trim();
  if (!norm || ACTIVE_DOWNLOAD_RE.test(norm)) return "application/octet-stream";
  return norm;
}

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

function makeProgressBar() {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 100 4");
  svg.setAttribute("width", "100%");
  svg.setAttribute("height", "5");
  svg.setAttribute("class", "p2p-bar");
  svg.setAttribute("aria-hidden", "true");
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("x", "0"); bg.setAttribute("y", "0");
  bg.setAttribute("width", "100"); bg.setAttribute("height", "4"); bg.setAttribute("rx", "2");
  bg.setAttribute("fill", "currentColor"); bg.setAttribute("opacity", "0.14");
  const fg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  fg.setAttribute("x", "0"); fg.setAttribute("y", "0");
  fg.setAttribute("width", "0"); fg.setAttribute("height", "4"); fg.setAttribute("rx", "2");
  fg.setAttribute("fill", "var(--verd)");
  svg.append(bg, fg);
  return {
    el: svg,
    setPercent(pct) {
      const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
      fg.setAttribute("width", clamped.toFixed(1));
    },
  };
}

// ---------------------------------------------------------------------------
// 1. Streaming FIPS 180-4 SHA-256 (constant-RAM multi-GB stream verification)
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export class StreamingSha256 {
  constructor() {
    this.h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this.w = new Uint32Array(64);
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.totalBytes = 0;
  }

  _compress(block, off) {
    const w = this.w;
    const h = this.h;
    for (let i = 0; i < 16; i++) {
      const o = off + i * 4;
      w[i] = ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15], w2 = w[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }

  update(data) {
    const src = data instanceof Uint8Array ? data : new Uint8Array(data);
    this.totalBytes += src.byteLength;
    let pos = 0;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, src.byteLength);
      this.buf.set(src.subarray(0, take), this.bufLen);
      this.bufLen += take;
      pos += take;
      if (this.bufLen === 64) {
        this._compress(this.buf, 0);
        this.bufLen = 0;
      }
    }
    while (pos + 64 <= src.byteLength) {
      this._compress(src, pos);
      pos += 64;
    }
    if (pos < src.byteLength) {
      this.buf.set(src.subarray(pos), 0);
      this.bufLen = src.byteLength - pos;
    }
    return this;
  }

  digestBytes() {
    const padLen = this.bufLen < 56 ? 64 : 128;
    const pad = new Uint8Array(padLen);
    pad.set(this.buf.subarray(0, this.bufLen), 0);
    pad[this.bufLen] = 0x80;
    const bitLenHi = Math.floor((this.totalBytes * 8) / 0x100000000) >>> 0;
    const bitLenLo = (this.totalBytes * 8) >>> 0;
    w32BE(pad, padLen - 8, bitLenHi);
    w32BE(pad, padLen - 4, bitLenLo);
    this._compress(pad, 0);
    if (padLen === 128) this._compress(pad, 64);
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) w32BE(out, i * 4, this.h[i]);
    return out;
  }

  digestHex() {
    return bytesToHex(this.digestBytes());
  }
}

// ---------------------------------------------------------------------------
// 2. Zero-Knowledge Encrypted Signaling (HKDF-SHA256 + AES-256-GCM)
// ---------------------------------------------------------------------------

export function parseP2pFragment(hashStr) {
  const h = String(hashStr || "").replace(/^#/, "").trim();
  if (!h.startsWith("p2p.")) return { mode: "none" };
  const keyBytes = base64UrlDecode(h.slice(4));
  if (keyBytes.byteLength !== 32) throw new Error("Invalid P2P key length");
  return { mode: "p2p", keyBytes };
}

export async function deriveP2pAnswerAuth(keyBytes) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.byteLength !== 32) {
    throw new Error("32-byte P2P key required");
  }
  const hk = await crypto.subtle.importKey("raw", keyBytes, "HKDF", false, ["deriveBits"]);
  const raw = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: ENC.encode(P2P_ANSWER_AUTH_INFO) },
      hk,
      256
    )
  );
  try {
    const token = base64UrlEncode(raw);
    const tokenSha256 = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", ENC.encode(token))));
    return { token, tokenSha256 };
  } finally {
    raw.fill(0);
  }
}

async function deriveSignalKey(keyBytes, salt16) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.byteLength !== 32) {
    throw new Error("32-byte P2P key required");
  }
  const hk = await crypto.subtle.importKey("raw", keyBytes, "HKDF", false, ["deriveBits"]);
  const raw = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: salt16, info: ENC.encode(P2P_SIGNAL_INFO) },
      hk,
      256
    )
  );
  try {
    return await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  } finally {
    raw.fill(0);
  }
}

export async function encryptSignal(payloadObj, keyBytes, role = "offer") {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aeadKey = await deriveSignalKey(keyBytes, salt);
  const aad = ENC.encode(`${P2P_SIGNAL_INFO}:${role}`);
  const plain = ENC.encode(JSON.stringify(payloadObj));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, aeadKey, plain)
  );
  plain.fill(0);
  const out = new Uint8Array(28 + ct.byteLength);
  out.set(salt, 0);
  out.set(iv, 16);
  out.set(ct, 28);
  return out;
}

export async function decryptSignal(blobBytes, keyBytes, role = "offer") {
  const b = blobBytes instanceof Uint8Array ? blobBytes : new Uint8Array(blobBytes);
  if (b.byteLength < 44) throw new Error("Encrypted signal payload is truncated");
  const salt = b.subarray(0, 16);
  const iv = b.subarray(16, 28);
  const ct = b.subarray(28);
  const aeadKey = await deriveSignalKey(keyBytes, salt);
  const aad = ENC.encode(`${P2P_SIGNAL_INFO}:${role}`);
  let pt;
  try {
    pt = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, aeadKey, ct)
    );
  } catch {
    throw new Error("Signal decryption failed: wrong key or modified handshake");
  }
  try {
    return JSON.parse(DEC.decode(pt));
  } finally {
    pt.fill(0);
  }
}

// ---------------------------------------------------------------------------
// 3. End-to-End Chunked BNE2-STREAM + CMT-4 Protocol over RTCDataChannel
// ---------------------------------------------------------------------------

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

async function deriveStreamKeys(flags, profile, keyBytes, passphrase, salt, opts = {}) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.byteLength !== 32) {
    throw new Error("32-byte P2P key required");
  }
  const hasPass = (flags & BNE2_STREAM_FLAG_PASSPHRASE) !== 0;
  const useA2 = (flags & BNE2_STREAM_FLAG_ARGON2ID) !== 0;
  let ikm;
  let domain;
  if (hasPass) {
    if (!passphrase) throw new Error("Passphrase is required");
    if (!useA2 || (profile !== 1 && profile !== 2)) throw new Error("Invalid BNE2-STREAM KDF header");
    const pw = ENC.encode(passphrase);
    let pk;
    try {
      if (typeof opts.argon2idOverride === "function") {
        pk = await opts.argon2idOverride(pw, salt, profile, BNE2_STREAM_ARGON2ID_AD);
      } else {
        const a2 = await loadArgon2id();
        pk = a2.argon2idProfile(pw, salt, profile, BNE2_STREAM_ARGON2ID_AD);
      }
      if (!(pk instanceof Uint8Array) || pk.byteLength !== 32) {
        throw new Error("Argon2id KDF must return 32 bytes");
      }
      ikm = new Uint8Array(64);
      ikm.set(keyBytes, 0);
      ikm.set(pk, 32);
      pk.fill(0);
      domain = "brave.new/bne2-stream/link-pass/v1";
    } finally {
      pw.fill(0);
    }
  } else {
    ikm = new Uint8Array(keyBytes);
    domain = "brave.new/bne2-stream/link/v1";
  }

  try {
    const hk = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    const okm = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt, info: ENC.encode(domain) },
        hk,
        512
      )
    );
    const aeadKey = await crypto.subtle.importKey("raw", okm.subarray(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const cmt4 = okm.slice(32, 64);
    okm.fill(0);
    return { aeadKey, cmt4 };
  } finally {
    ikm.fill(0);
  }
}

function streamFrameParams(noncePrefix, hdrHash, chunkIndex, frameType, fin, plainLen) {
  const nonce = new Uint8Array(12);
  nonce.set(noncePrefix, 0);
  w64BE(nonce, 4, chunkIndex);
  const aad = new Uint8Array(46);
  aad.set(hdrHash, 0);
  w64BE(aad, 32, chunkIndex);
  aad[40] = frameType & 255;
  aad[41] = fin & 1;
  w32BE(aad, 42, plainLen);
  return { nonce, aad };
}

export function parseStreamHeaderInfo(headerBytes) {
  const h = headerBytes instanceof Uint8Array ? headerBytes : new Uint8Array(headerBytes);
  if (h.byteLength !== BNE2_STREAM_HEADER_BYTES) throw new Error("Invalid BNE2-STREAM header length");
  for (let i = 0; i < 4; i++) {
    if (h[i] !== BNE2_STREAM_MAGIC[i]) throw new Error("Unrecognized BNE2-STREAM magic");
  }
  const version = h[4];
  const flags = h[5];
  const kdfProfile = h[6];
  const reserved = h[7];
  const chunkSize = u32BE(h, 8);
  if (version !== 1 || reserved !== 0 || (flags & ~5) !== 0 || chunkSize < 1 || chunkSize > 16777216) {
    throw new Error("Invalid BNE2-STREAM header parameters");
  }
  const hasPassphrase = (flags & BNE2_STREAM_FLAG_PASSPHRASE) !== 0;
  if (hasPassphrase && ((flags & BNE2_STREAM_FLAG_ARGON2ID) === 0 || (kdfProfile !== 1 && kdfProfile !== 2))) {
    throw new Error("Invalid BNE2-STREAM Argon2id header");
  }
  if (!hasPassphrase && (flags !== 0 || kdfProfile !== 0)) {
    throw new Error("Invalid BNE2-STREAM flags");
  }
  return {
    version,
    flags,
    hasPassphrase,
    kdfProfile,
    chunkSize,
    salt: h.subarray(12, 28),
    noncePrefix: h.subarray(28, 32),
    cmt4: h.subarray(32, 64),
  };
}

export async function createStreamEncryptor({
  keyBytes,
  passphrase = "",
  argon2Profile = 1,
  chunkSize = BNE2_STREAM_CHUNK_SIZE,
  argon2idOverride = null,
}) {
  const pass = typeof passphrase === "string" && passphrase ? passphrase : "";
  const flags = pass ? (BNE2_STREAM_FLAG_PASSPHRASE | BNE2_STREAM_FLAG_ARGON2ID) : 0;
  const profile = pass ? (argon2Profile === 2 ? 2 : 1) : 0;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const noncePrefix = crypto.getRandomValues(new Uint8Array(4));
  const { aeadKey, cmt4 } = await deriveStreamKeys(flags, profile, keyBytes, pass, salt, { argon2idOverride });

  const header = new Uint8Array(BNE2_STREAM_HEADER_BYTES);
  header.set(BNE2_STREAM_MAGIC, 0);
  header[4] = 1;
  header[5] = flags;
  header[6] = profile;
  header[7] = 0;
  w32BE(header, 8, chunkSize);
  header.set(salt, 12);
  header.set(noncePrefix, 28);
  header.set(cmt4, 32);

  const hdrHash = new Uint8Array(await crypto.subtle.digest("SHA-256", header));
  let idx = 0;
  let finished = false;

  return {
    header,
    cmt4Hex: bytesToHex(cmt4),
    flags,
    kdfProfile: profile,
    chunkSize,
    getChunkIndex: () => idx,
    async encryptFrame(frameType, plainBytes, fin = 0) {
      if (finished) throw new Error("Stream already finalized");
      const pt = plainBytes instanceof Uint8Array ? plainBytes : new Uint8Array(plainBytes);
      if (pt.byteLength > chunkSize) throw new Error("Frame exceeds configured chunkSize");
      const finBit = fin ? 1 : 0;
      const chunkIndex = idx++;
      const { nonce, aad } = streamFrameParams(noncePrefix, hdrHash, chunkIndex, frameType, finBit, pt.byteLength);
      const ct = new Uint8Array(
        await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aeadKey, pt)
      );
      if (finBit === 1) finished = true;
      const frame = new Uint8Array(14 + ct.byteLength);
      w64BE(frame, 0, chunkIndex);
      frame[8] = frameType & 255;
      frame[9] = finBit;
      w32BE(frame, 10, pt.byteLength);
      frame.set(ct, 14);
      return frame;
    },
  };
}

export async function createStreamDecryptor(headerBytes, { keyBytes, passphrase = "", argon2idOverride = null }) {
  const info = parseStreamHeaderInfo(headerBytes);
  const { aeadKey, cmt4 } = await deriveStreamKeys(
    info.flags,
    info.kdfProfile,
    keyBytes,
    passphrase,
    info.salt,
    { argon2idOverride }
  );
  if (!ctEq(cmt4, info.cmt4)) {
    throw new Error(info.hasPassphrase ? "Incorrect passphrase or key" : "Invalid P2P decryption key");
  }
  const hdrCopy = new Uint8Array(headerBytes);
  const hdrHash = new Uint8Array(await crypto.subtle.digest("SHA-256", hdrCopy));
  let expectedIdx = 0;
  let finished = false;

  return {
    headerInfo: info,
    cmt4Hex: bytesToHex(cmt4),
    isFinished: () => finished,
    async decryptFrame(frameBytes) {
      if (finished) throw new Error("Authentication failed: unexpected frame after stream end");
      const f = frameBytes instanceof Uint8Array ? frameBytes : new Uint8Array(frameBytes);
      if (f.byteLength < 30) throw new Error("Authentication failed: truncated stream frame");
      const chunkIndex = u64BE(f, 0);
      const frameType = f[8];
      const fin = f[9];
      const plainLen = u32BE(f, 10);
      if (chunkIndex !== expectedIdx) {
        throw new Error(`Authentication failed: chunk counter mismatch (expected ${expectedIdx}, got ${chunkIndex})`);
      }
      if (fin > 1 || plainLen > info.chunkSize || f.byteLength !== 14 + plainLen + 16) {
        throw new Error("Authentication failed: invalid stream frame framing");
      }
      const { nonce, aad } = streamFrameParams(info.noncePrefix, hdrHash, chunkIndex, frameType, fin, plainLen);
      let pt;
      try {
        pt = new Uint8Array(
          await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aeadKey, f.subarray(14))
        );
      } catch {
        throw new Error("Authentication failed: P2P stream chunk was modified");
      }
      expectedIdx++;
      if (fin === 1) finished = true;
      return { chunkIndex, frameType, fin, plaintext: pt };
    },
  };
}

// ---------------------------------------------------------------------------
// 4. WebRTC Helpers (Single-Shot ICE Gathering + BufferedAmount Backpressure)
// ---------------------------------------------------------------------------

function waitForIceGathering(pc, timeoutMs = ICE_GATHER_TIMEOUT_MS) {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      pc.removeEventListener("icegatheringstatechange", onState);
      pc.removeEventListener("icecandidate", onCand);
      resolve();
    };
    const onState = () => { if (pc.iceGatheringState === "complete") done(); };
    const onCand = (e) => { if (!e.candidate) done(); };
    const timer = setTimeout(done, timeoutMs);
    pc.addEventListener("icegatheringstatechange", onState);
    pc.addEventListener("icecandidate", onCand);
  });
}

function wrapControl(typeByte, payload = null) {
  const len = payload ? payload.byteLength : 0;
  const out = new Uint8Array(1 + len);
  out[0] = typeByte;
  if (payload && len) out.set(payload, 1);
  return out;
}

async function sendWithBackpressure(dc, packet, isCancelled) {
  if (isCancelled()) throw new Error("Transfer cancelled");
  if (dc.readyState !== "open") throw new Error("Peer connection closed during transfer");
  if (dc.bufferedAmount > HIGH_WATER_MARK) {
    await new Promise((resolve, reject) => {
      const cleanup = () => {
        dc.removeEventListener("bufferedamountlow", onLow);
        dc.removeEventListener("close", onClosed);
        dc.removeEventListener("error", onClosed);
      };
      const onLow = () => { cleanup(); resolve(); };
      const onClosed = () => { cleanup(); reject(new Error("Peer disconnected")); };
      dc.addEventListener("bufferedamountlow", onLow);
      dc.addEventListener("close", onClosed);
      dc.addEventListener("error", onClosed);
      if (dc.bufferedAmount <= LOW_WATER_MARK) { cleanup(); resolve(); }
    });
  }
  if (isCancelled()) throw new Error("Transfer cancelled");
  dc.send(packet);
}

// The sender can only confirm delivery after the receiver has acknowledged it.
function sendAndWaitForPeer(dc, packet, expected, isCancelled) {
  return new Promise((resolve, reject) => {
    let timer;
    const finish = (error) => {
      clearTimeout(timer);
      dc.removeEventListener("message", onMessage);
      dc.removeEventListener("close", onClose);
      dc.removeEventListener("error", onClose);
      if (error) reject(error);
      else resolve();
    };
    const onClose = () => finish(new Error("Peer disconnected before confirmation."));
    const onMessage = (event) => {
      if (isCancelled()) return finish(new Error("Transfer cancelled."));
      const control = new Uint8Array(event.data)[0];
      if (control === expected) finish();
      else if (control === CTRL_CANCEL) finish(new Error("Receiver cancelled the transfer."));
    };
    dc.addEventListener("message", onMessage);
    dc.addEventListener("close", onClose);
    dc.addEventListener("error", onClose);
    if (expected === CTRL_DONE) {
      timer = setTimeout(() => finish(new Error("Delivery unconfirmed. Check with the recipient before resending.")), 15000);
    }
    sendWithBackpressure(dc, packet, isCancelled).catch(finish);
  });
}

function formatRate(bytesPerSec) {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return "0.0 MB/s";
  const mbps = bytesPerSec / 1048576;
  return mbps >= 0.1 ? `${mbps.toFixed(1)} MB/s` : `${(bytesPerSec / 1024).toFixed(0)} KB/s`;
}

async function sha256Hex(bytes) {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

// ---------------------------------------------------------------------------
// 5. Sender Live P2P Flow (renders inside #sealed-state with darkroom seeds)
// ---------------------------------------------------------------------------

export const P2P_ICE_TIMEOUT_MS = 15000;
export const FIREWALL_FALLBACK_MSG = "Direct connection was blocked by a strict network firewall. Save an offline file or run the local CLI instead.";

export async function startP2pSender({ $, st, note, pass, authMeta = null, onNewDrop, isStale = null }) {
  if (typeof RTCPeerConnection !== "function") {
    throw new Error("Device-to-device transfer requires WebRTC, which is disabled in this browser. Use a standard link (up to 50 MB) or Offline .html instead.");
  }
  const files = (st.files || []).map((f) => ({
    // Preserve the original signed fields. Download names and types are sanitized by the receiver.
    name: authMeta ? String(f.name || "file.bin") : sanitizeFilename(f.name, "file.bin"),
    type: String(f.type || "application/octet-stream"),
    size: typeof f.size === "number" ? f.size : (f.bytes instanceof Uint8Array ? f.bytes.byteLength : 0),
    bytes: f.bytes instanceof Uint8Array ? f.bytes : null,
    file: f.file || null,
  }));
  if (st.signEnabled && !authMeta) {
    throw new Error("Direct transfer cannot sign this drop. Use a signed link or offline file.");
  }
  if (authMeta && files.some((f) => f.size > MAX_SIGNED_FILE_BYTES)) {
    throw new Error("Direct transfer cannot verify signed files over 25 MiB. Use a signed link or offline file.");
  }
  // Check the complete first frame before creating a room or sharing a link.
  const manifestBytes = ENC.encode(JSON.stringify({
    v: 1,
    note: note || "",
    files: files.map((f) => ({ name: f.name, type: f.type, size: f.size })),
    ...(authMeta ? { auth: authMeta } : {}),
  }));
  if (manifestBytes.byteLength > BNE2_STREAM_CHUNK_SIZE) {
    throw new Error(authMeta
      ? "The signed manifest is too large for direct transfer. Use a signed link or offline file."
      : "The note and file list exceed the direct transfer limit. Attach the note as a file or use an offline file.");
  }
  const noteBytes = ENC.encode(note || "").byteLength;
  const filesTotal = files.reduce((a, f) => a + f.size, 0);
  const totalBytes = noteBytes + filesTotal;

  const keyBytes = crypto.getRandomValues(new Uint8Array(32));
  const pc = new RTCPeerConnection(ICE_CONFIG);
  const dc = pc.createDataChannel("brave-p2p", { ordered: true });
  dc.binaryType = "arraybuffer";
  dc.bufferedAmountLowThreshold = LOW_WATER_MARK;

  let roomId = null;
  let senderToken = null;
  let paired = false;
  let cancelled = false;
  let delivered = false;
  let pollTimer = null;
  let iceTimeoutTimer = null;
  let firewallShown = false;
  let pollAc = null;

  const teardown = async (deleteRoom = false) => {
    cancelled = true;
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
    if (iceTimeoutTimer) { clearTimeout(iceTimeoutTimer); iceTimeoutTimer = null; }
    if (pollAc) { try { pollAc.abort(); } catch {} pollAc = null; }
    try { if (!delivered && dc.readyState === "open") dc.send(wrapControl(CTRL_CANCEL)); } catch {}
    try { dc.close(); } catch {}
    try { pc.close(); } catch {}
    keyBytes.fill(0);
    if (deleteRoom && roomId && senderToken) {
      const id = roomId, tok = senderToken;
      roomId = null; senderToken = null;
      try {
        const res = await fetch(`/api/v1/p2p/${encodeURIComponent(id)}`, {
          method: "DELETE",
          headers: { "X-Brave-Token": tok },
        });
        if (res.status === 200 || res.status === 204 || res.status === 404) {
          return { cleanup: "confirmed", status: res.status };
        }
        return { cleanup: "unconfirmed", status: res.status };
      } catch {
        return { cleanup: "unconfirmed", status: 0 };
      }
    }
    return { cleanup: "skipped", status: 0 };
  };

  try {
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitForIceGathering(pc, ICE_GATHER_TIMEOUT_MS);

    const encOffer = await encryptSignal(
      {
        v: 1,
        type: "offer",
        sdp: pc.localDescription.sdp,
        hasPass: Boolean(pass),
        kdfProfile: pass ? (st.kdfProfile || 1) : 0,
        fileCount: files.length,
        hasNote: Boolean(note && note.trim()),
        totalBytes,
      },
      keyBytes,
      "offer"
    );

    if (isStale?.()) {
      await teardown(true);
      return { ok: false, aborted: true, error: "Operation cleared before room ready." };
    }
    const { tokenSha256: answerAuthSha256 } = await deriveP2pAnswerAuth(keyBytes);
    const res = await fetch("/api/v1/p2p", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Brave-Answer-Auth-Sha256": answerAuthSha256,
      },
      body: encOffer,
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok || !body.id || !body.token) {
      throw new Error(body.error || `Could not open P2P signaling room (${res.status})`);
    }
    roomId = body.id;
    senderToken = body.token;
    if (isStale?.()) {
      await teardown(true);
      return { ok: false, aborted: true, error: "Operation cleared during room creation." };
    }
    const expiresAtMs = Date.parse(body.expiresAt) || (Date.now() + 600_000);
    const shareUrl = `${location.origin}/p/${roomId}#p2p.${base64UrlEncode(keyBytes)}`;
    const roomSha = await sha256Hex(ENC.encode(roomId));
    const sealCode = formatSealCode(roomSha);

    // Mount dedicated Direct P2P receipt inside #sealed-state
    const host = $("sealed-state");
    st.sealedWired = false; // allow regular seal-flow to rebuild its DOM on next standard drop
    host.textContent = "";

    const stampSlot = el("div", { class: "seal-slot", title: "Unique visual seal derived from this drop's math. It changes for every drop and opens when read." });
    stampSlot.innerHTML = renderSealSvg(roomSha, { tone: "jade" });
    const headingEl = el("h2", { class: "disp-h", text: "Direct transfer ready." });
    const summaryEl = el("p", {
      class: "body-muted",
      text: `${formatBytes(totalBytes)} · Streams directly between browsers (encrypted signaling uses the server only to connect devices). Keep this tab open until delivery finishes.`,
    });
    const copiedBadge = el("span", { class: "pill-verd", hidden: true },
      el("span", { class: "dot-verd", "aria-hidden": "true" }),
      el("span", { text: "Copied" })
    );
    const statusPill = el("span", { class: "pill-code mono", text: "Waiting for receiver..." });
    const sealBadge = el("span", { class: "pill-code mono", text: sealCode });

    const urlField = el("input", { type: "text", class: "mono-field", readonly: true, value: shareUrl, "data-brave-output": "url" });
    let activeShareUrl = shareUrl;
    const doCopyP2p = async () => {
      if (!activeShareUrl || cancelled) return;
      copiedBadge.hidden = !(await copyText(activeShareUrl));
    };
    const copyBtn = el("button", {
      type: "button",
      class: "copy-inline-btn is-primary",
      text: "Copy",
      onclick: (e) => { e.stopPropagation(); doCopyP2p(); },
    });
    const shareBtn = typeof navigator.share === "function"
      ? el("button", {
          type: "button",
          class: "copy-icon-btn",
          "aria-label": "Share",
          title: "Share",
          onclick: (e) => {
            e.stopPropagation();
            if (!activeShareUrl || cancelled) return;
            navigator.share({ title: "Private direct link · brave.new", url: activeShareUrl }).catch(() => {});
          },
        })
      : null;
    if (shareBtn) {
      shareBtn.innerHTML = '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M8 2.5v7.5M5 5.3 8 2.5l3 2.8M3.5 9.5v3a1 1 0 0 0 1 1h7a1 1 0 0 0 1-1v-3" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>';
    }
    const copyBar = el("div", {
      class: "copy-bar",
      title: "Click anywhere to copy",
      onclick: (e) => {
        if (e.target.closest(".copy-icon-btn")) return;
        if (!activeShareUrl || cancelled || copyBar.hidden || copyBtn.hidden) return;
        urlField.select();
        doCopyP2p();
      },
    }, urlField, copyBtn, shareBtn);

    const qrBox = el("button", { type: "button", class: "qr-box", "aria-label": "Enlarge QR" });
    const qrPanel = el("div", { class: "qr-panel", hidden: true },
      qrBox,
      el("div", { class: "stack" },
        el("strong", { class: "label-sm", text: "Scan on the receiving device" }),
        el("span", { class: "caption", text: "The #p2p key stays in the link and locks both the pairing signal and file stream." })
      )
    );
    const qrToggle = el("button", {
      type: "button",
      class: "link-btn",
      text: "QR code",
      "aria-expanded": "false",
      hidden: true,
      onclick: () => {
        if (!activeShareUrl || cancelled || qrToggle.disabled) return;
        const open = qrPanel.hidden;
        qrPanel.hidden = !open;
        qrToggle.classList.toggle("is-on", open);
        qrToggle.setAttribute("aria-expanded", String(open));
      },
    });
    const disableSharing = () => {
      activeShareUrl = "";
      urlField.value = "";
      urlField.disabled = true;
      copyBar.hidden = true;
      copyBtn.hidden = true;
      copyBtn.disabled = true;
      if (shareBtn) { shareBtn.hidden = true; shareBtn.disabled = true; }
      copiedBadge.hidden = true;
      qrPanel.hidden = true;
      qrToggle.hidden = true;
      qrToggle.disabled = true;
      qrBox.textContent = "";
      const qrDlg = $("qr-dialog");
      if (qrDlg?.open) { try { qrDlg.close(); } catch {} }
      if ($("qr-dialog-svg")) $("qr-dialog-svg").textContent = "";
    };
    try {
      qrBox.innerHTML = (await import("./qr.js")).renderQrSvg(shareUrl);
      qrToggle.hidden = false;
      qrBox.addEventListener("click", () => {
        if (!activeShareUrl || cancelled) return;
        const dlg = $("qr-dialog");
        if (!dlg) return;
        $("qr-dialog-svg").innerHTML = qrBox.innerHTML;
        $("qr-dialog-code").textContent = sealCode;
        dlg.showModal();
      });
    } catch {}
    if (isStale?.()) {
      disableSharing();
      await teardown(true);
      return { ok: false, aborted: true, error: "Operation cleared before display." };
    }

    const bar = makeProgressBar();
    const progText = el("span", { class: "caption mono", text: "Link expires in 10 min · Waiting for receiver to open link" });
    const progBox = el("div", { class: "p2p-progress" }, progText, bar.el);
    const firewallBox = el("div", { class: "alert-soft", hidden: true },
      el("span", { text: FIREWALL_FALLBACK_MSG }),
      el("div", { class: "row" },
        el("a", { href: "/brave-new-local.html", download: "brave-new-local.html", class: "btn-outline btn-sm", text: "Save offline app" }),
        el("a", { href: "/brave-cli.mjs", download: "brave-cli.mjs", class: "btn-outline btn-sm", text: "Download local CLI" })
      )
    );
    const triggerSenderFirewall = () => {
      if (firewallShown || delivered || cancelled || dc.readyState === "open") return;
      firewallShown = true;
      if (iceTimeoutTimer) { clearTimeout(iceTimeoutTimer); iceTimeoutTimer = null; }
      disableSharing();
      stampSlot.innerHTML = renderSealSvg(roomSha, { broken: true, tone: "burn" });
      headingEl.textContent = "Direct transfer blocked.";
      summaryEl.textContent = "Transfer stopped on this device because the direct connection timed out.";
      statusPill.className = "pill-burn";
      statusPill.textContent = "Firewall blocked";
      progText.textContent = "Could not open a direct peer-to-peer connection.";
      firewallBox.hidden = false;
      cancelBtn.hidden = true;
      teardown(true).catch(() => {});
    };
    pc.addEventListener("iceconnectionstatechange", () => {
      if (pc.iceConnectionState === "failed") triggerSenderFirewall();
    });
    pc.addEventListener("connectionstatechange", () => {
      if (pc.connectionState === "failed") triggerSenderFirewall();
    });

    const cancelBtn = el("button", {
      type: "button",
      class: "btn-burn-soft",
      text: "Cancel & burn",
      onclick: async () => {
        if (delivered || cancelBtn.disabled) return;
        cancelBtn.disabled = true;
        const wasPaired = paired;
        // Disable all sharing/copy surfaces and update UI immediately before remote DELETE completes.
        disableSharing();
        stampSlot.innerHTML = renderSealSvg(roomSha, { broken: true, tone: "burn" });
        headingEl.textContent = "Stopping direct transfer...";
        summaryEl.textContent = "Transfer stopped on this device. Waiting for server cleanup...";
        statusPill.className = "pill-code mono";
        statusPill.textContent = "Stopping...";
        progText.textContent = "Local channel closed. Requesting server signaling cleanup...";
        cancelBtn.hidden = true;
        const result = await teardown(true);
        headingEl.textContent = "Direct transfer cancelled.";
        const remoteNote = wasPaired ? " Any data already received by the other device is not removed." : "";
        if (result.cleanup === "confirmed") {
          summaryEl.textContent = "Transfer stopped on this device. Server cleanup confirmed." + remoteNote;
          statusPill.textContent = "Cancelled";
          progText.textContent = "Signaling room cleanup confirmed.";
        } else {
          summaryEl.textContent = "Transfer stopped on this device. Server cleanup is unconfirmed." + remoteNote;
          statusPill.className = "pill-burn";
          statusPill.textContent = "Cleanup unconfirmed";
          progText.textContent = "Stopped on this device. Server signaling cleanup was not confirmed (rooms expire within 10 minutes).";
        }
      },
    });
    const newBtn = el("button", {
      type: "button",
      class: "btn-outline btn-sm",
      text: "Seal another",
      onclick: async () => {
        await teardown(!delivered);
        onNewDrop?.();
      },
    });

    host.append(
      el("div", { class: "seal-top" },
        el("div", { class: "seal-lead" },
          stampSlot,
          el("div", { class: "seal-copy" },
            headingEl,
            summaryEl,
            el("div", { class: "seal-pills" }, copiedBadge, sealBadge, statusPill)
          )
        )
      ),
      copyBar,
      progBox,
      firewallBox,
      qrPanel,
      el("div", { class: "sealed-actions" }, qrToggle),
      el("div", { class: "sealed-foot" }, cancelBtn, newBtn)
    );

    st.setSealed?.(true);
    $("composer-state").hidden = true;
    host.hidden = false;
    copiedBadge.hidden = !(await copyText(shareUrl));

    // Clean up if user navigates away or starts a new drop
    st.senderCleanup = () => { disableSharing(); teardown(!delivered).catch(() => {}); };

    // Handle incoming control acks from receiver
    dc.addEventListener("message", (ev) => {
      if (cancelled || delivered) return;
      const data = new Uint8Array(ev.data);
      if (!data.byteLength) return;
      if (data[0] === CTRL_CANCEL) {
        disableSharing();
        stampSlot.innerHTML = renderSealSvg(roomSha, { broken: true, tone: "burn" });
        headingEl.textContent = "Direct transfer cancelled.";
        summaryEl.textContent = "The receiver closed the transfer before completion.";
        statusPill.className = "pill-burn";
        statusPill.textContent = "Cancelled by receiver";
        progText.textContent = "Receiver closed the transfer.";
        cancelBtn.hidden = true;
        teardown(false).catch(() => {});
      }
    });

    dc.addEventListener("open", async () => {
      if (iceTimeoutTimer) { clearTimeout(iceTimeoutTimer); iceTimeoutTimer = null; }
      if (cancelled) return;
      try {
        statusPill.textContent = pass ? "Peer connected · Waiting for passphrase..." : "Peer connected · Encrypting...";
        const enc = await createStreamEncryptor({
          keyBytes,
          passphrase: pass || "",
          argon2Profile: st.kdfProfile || 1,
        });
        await sendAndWaitForPeer(dc, wrapControl(CTRL_HEADER, enc.header), CTRL_READY, () => cancelled);
        if (cancelled) return;

        const hasher = new StreamingSha256();
        const tStart = performance.now();
        let sentPlain = 0;

        // Frame 0: Manifest
        hasher.update(manifestBytes);
        const manifestFrame = await enc.encryptFrame(FRAME_MANIFEST, manifestBytes, 0);
        await sendWithBackpressure(dc, wrapControl(CTRL_FRAME, manifestFrame), () => cancelled);
        sentPlain += noteBytes;

        // Data frames: 64 KiB slices read lazily from File/Blob (constant RAM even for multi-GB!)
        const denom = Math.max(1, totalBytes);
        let lastUi = 0;
        for (const f of files) {
          let off = 0;
          while (off < f.size) {
            if (cancelled) return;
            const end = Math.min(f.size, off + BNE2_STREAM_CHUNK_SIZE);
            const slice = f.bytes
              ? f.bytes.subarray(off, end)
              : new Uint8Array(await f.file.slice(off, end).arrayBuffer());
            hasher.update(slice);
            const frame = await enc.encryptFrame(FRAME_DATA, slice, 0);
            await sendWithBackpressure(dc, wrapControl(CTRL_FRAME, frame), () => cancelled);
            off = end;
            sentPlain += slice.byteLength;
            const now = performance.now();
            if (now - lastUi >= 90 || sentPlain >= totalBytes) {
              lastUi = now;
              const pct = Math.min(99, (sentPlain / denom) * 100);
              const elapsedSec = Math.max(0.05, (now - tStart) / 1000);
              bar.setPercent(pct);
              statusPill.textContent = `Streaming ${Math.round(pct)}%`;
              progText.textContent = `${formatBytes(sentPlain)} / ${formatBytes(totalBytes)} · ${formatRate(sentPlain / elapsedSec)} · ${Math.round(pct)}%`;
            }
          }
        }

        // Final verified trailer frame (fin = 1)
        const totalChunks = enc.getChunkIndex() + 1;
        const trailerBytes = ENC.encode(
          JSON.stringify({
            v: 1,
            totalChunks,
            totalPlainBytes: sentPlain,
            sha256Hex: hasher.digestHex(),
          })
        );
        const trailerFrame = await enc.encryptFrame(FRAME_TRAILER, trailerBytes, 1);
        statusPill.textContent = "Waiting for receiver confirmation...";
        await sendAndWaitForPeer(dc, wrapControl(CTRL_FRAME, trailerFrame), CTRL_DONE, () => cancelled);
        if (cancelled) return;

        delivered = true;
        disableSharing();
        bar.setPercent(100);
        headingEl.textContent = "Delivered directly.";
        summaryEl.textContent = `${formatBytes(totalBytes)} streamed directly and confirmed by the receiver. File bytes never touched our servers (encrypted signaling was used only to pair devices).`;
        statusPill.className = "pill-verd";
        statusPill.textContent = "Verified & complete";
        progText.textContent = `100% · ${formatBytes(totalBytes)} delivered device-to-device`;
        cancelBtn.hidden = true;
        await teardown(false);
      } catch (e) {
        if (!cancelled) {
          disableSharing();
          stampSlot.innerHTML = renderSealSvg(roomSha, { broken: true, tone: "burn" });
          headingEl.textContent = "Direct transfer interrupted.";
          summaryEl.textContent = "Connection ended before receiver confirmation.";
          statusPill.className = "pill-burn";
          statusPill.textContent = "Transfer interrupted";
          progText.textContent = e?.message || "Direct connection closed.";
          cancelBtn.hidden = true;
        }
        await teardown(false);
      }
    });

    // Poll GET /api/v1/p2p/:id/answer with gentle exponential backoff (1.2s -> 3.0s) until answer arrives
    let delayMs = 1200;
    const pollAnswer = async () => {
      if (cancelled || !roomId || !senderToken) return;
      if (Date.now() >= expiresAtMs) {
        disableSharing();
        stampSlot.innerHTML = renderSealSvg(roomSha, { broken: true, tone: "burn" });
        headingEl.textContent = "Direct transfer expired.";
        summaryEl.textContent = "The 10-minute pairing window ended. Start a new transfer to generate a fresh link.";
        statusPill.className = "pill-burn";
        statusPill.textContent = "Expired (10 min)";
        progText.textContent = "Signaling room expired automatically.";
        cancelBtn.hidden = true;
        await teardown(false);
        return;
      }
      try {
        pollAc = typeof AbortController === "function" ? new AbortController() : null;
        const r = await fetch(`/api/v1/p2p/${encodeURIComponent(roomId)}/answer`, {
          headers: { "X-Brave-Token": senderToken },
          cache: "no-store",
          ...(pollAc ? { signal: pollAc.signal } : {}),
        });
        pollAc = null;
        if (r.status === 204) {
          delayMs = Math.min(3000, Math.round(delayMs * 1.15));
          pollTimer = setTimeout(pollAnswer, delayMs);
          return;
        }
        if (r.status === 404) {
          disableSharing();
          stampSlot.innerHTML = renderSealSvg(roomSha, { broken: true, tone: "burn" });
          headingEl.textContent = "Direct transfer expired.";
          summaryEl.textContent = "The signaling room is no longer active. Start a new transfer to share a fresh link.";
          statusPill.className = "pill-burn";
          statusPill.textContent = "Expired";
          cancelBtn.hidden = true;
          await teardown(false);
          return;
        }
        if (r.ok) {
          const encAns = new Uint8Array(await r.arrayBuffer());
          const ans = await decryptSignal(encAns, keyBytes, "answer");
          if (ans.type !== "answer" || typeof ans.sdp !== "string" || (ans.roomId && ans.roomId !== roomId)) {
            throw new Error("Invalid encrypted peer answer");
          }
          paired = true;
          statusPill.textContent = "Handshake complete · Connecting directly...";
          progText.textContent = "Negotiating encrypted peer-to-peer link...";
          await pc.setRemoteDescription({ type: "answer", sdp: ans.sdp });
          iceTimeoutTimer = setTimeout(triggerSenderFirewall, P2P_ICE_TIMEOUT_MS);
          return;
        }
      } catch (e) {
        if (!cancelled) {
          disableSharing();
          stampSlot.innerHTML = renderSealSvg(roomSha, { broken: true, tone: "burn" });
          headingEl.textContent = "Direct transfer stopped.";
          summaryEl.textContent = "Transfer stopped on this device after a signaling error. Cleaning up server room...";
          statusPill.className = "pill-burn";
          statusPill.textContent = "Handshake error";
          progText.textContent = e?.message || "Could not verify encrypted peer answer.";
          cancelBtn.hidden = true;
        }
        const resDel = await teardown(true);
        if (!delivered) {
          summaryEl.textContent = resDel.cleanup === "confirmed"
            ? "Transfer stopped on this device after a signaling error. Server cleanup confirmed."
            : "Transfer stopped on this device after a signaling error. Server cleanup is unconfirmed.";
        }
        return;
      }
      delayMs = Math.min(3000, Math.round(delayMs * 1.2));
      pollTimer = setTimeout(pollAnswer, delayMs);
    };
    pollTimer = setTimeout(pollAnswer, delayMs);

    return { ok: true, mode: "p2p", id: roomId, url: shareUrl, sealCode };
  } catch (e) {
    await teardown(true);
    throw e;
  }
}

// ---------------------------------------------------------------------------
// 6. Receiver Live P2P Flow (/p/<id>#p2p.<keyB64url>)
// ---------------------------------------------------------------------------

export async function mountP2pReceiver(mount, roomId, onNewDrop, options = {}) {
  const onOpenAnother = typeof options.onOpenAnother === "function" ? options.onOpenAnother : null;
  const onClear = typeof options.onClear === "function" ? options.onClear : null;
  mount.className = "paper-card sealed-card";
  mount.textContent = "";
  mount.append(el("p", { class: "body-muted", text: "Checking direct transfer link..." }));

  let frag;
  try { frag = parseP2pFragment(location.hash); } catch { frag = { mode: "none" }; }
  if (frag.mode !== "p2p") {
    onClear?.();
    showP2pMessage(mount, "Missing transfer key.", "Ask the sender for the complete link.", onNewDrop, { onOpenAnother });
    return () => {};
  }
  try {
    if (location.hash && typeof history?.replaceState === "function") {
      history.replaceState(null, "", location.pathname || "/");
    }
  } catch {}

  const keyBytes = frag.keyBytes;
  let pc = null;
  let dc = null;
  let recvIceTimer = null;
  let recvFirewallShown = false;
  let objectUrls = [];
  let closed = false;
  let received = false;
  let escHandler = null;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    if (recvIceTimer) { clearTimeout(recvIceTimer); recvIceTimer = null; }
    if (escHandler) { window.removeEventListener("keydown", escHandler); escHandler = null; }
    window.removeEventListener("pagehide", cleanup);
    try { if (!received && dc?.readyState === "open") dc.send(wrapControl(CTRL_CANCEL)); } catch {}
    try { dc?.close(); } catch {}
    try { pc?.close(); } catch {}
    keyBytes.fill(0);
    for (const u of objectUrls) URL.revokeObjectURL(u);
    objectUrls = [];
    mount.textContent = "";
  };
  window.addEventListener("pagehide", cleanup);

  if (typeof RTCPeerConnection !== "function") {
    cleanup();
    onClear?.();
    showP2pMessage(
      mount,
      "Direct transfer unavailable in this browser.",
      "WebRTC is disabled here (for example in Tor Browser). Ask the sender to share a standard link (up to 50 MB) or Offline .html file instead.",
      onNewDrop,
      { onOpenAnother }
    );
    return () => {};
  }

  async function loadOffer() {
    if (closed) return;
    mount.className = "paper-card sealed-card";
    mount.textContent = "";
    mount.append(el("p", { class: "body-muted", text: "Checking direct transfer link..." }));

    let offerRes;
    try {
      offerRes = await fetch(`/api/v1/p2p/${encodeURIComponent(roomId)}/offer`, { cache: "no-store" });
    } catch {
      if (closed) return;
      showP2pMessage(
        mount,
        "Could not reach signaling server.",
        "Check your connection and try again. Your transfer key is still held in this tab.",
        () => { cleanup(); onNewDrop(); },
        { onRetry: loadOffer, onOpenAnother: onOpenAnother ? () => { cleanup(); onOpenAnother(); } : null }
      );
      return;
    }
    if (closed) return;

    if (offerRes.status === 429) {
      showP2pMessage(
        mount,
        "Too many requests right now.",
        "Signaling is temporarily rate-limited. Wait a moment and try again in this tab.",
        () => { cleanup(); onNewDrop(); },
        { onRetry: loadOffer, onOpenAnother: onOpenAnother ? () => { cleanup(); onOpenAnother(); } : null }
      );
      return;
    }
    if (offerRes.status === 503 || offerRes.status >= 500) {
      showP2pMessage(
        mount,
        "Signaling service temporarily unavailable.",
        "No connection was made. Wait a moment and try again in this tab.",
        () => { cleanup(); onNewDrop(); },
        { onRetry: loadOffer, onOpenAnother: onOpenAnother ? () => { cleanup(); onOpenAnother(); } : null }
      );
      return;
    }
    if (offerRes.status === 409) {
      cleanup();
      onClear?.();
      showP2pMessage(mount, "Already claimed.", "Another device already connected to this direct link.", onNewDrop, { onOpenAnother });
      return;
    }
    if (!offerRes.ok) {
      cleanup();
      onClear?.();
      showP2pMessage(mount, "This link is no longer available.", "The sender closed their tab, cancelled it, or the 10-minute window expired.", onNewDrop, { onOpenAnother });
      return;
    }

    let offerObj;
    try {
      const encOffer = new Uint8Array(await offerRes.arrayBuffer());
      offerObj = await decryptSignal(encOffer, keyBytes, "offer");
      if (offerObj.type !== "offer" || typeof offerObj.sdp !== "string") {
        throw new Error("Malformed encrypted offer");
      }
    } catch (e) {
      cleanup();
      onClear?.();
      showP2pMessage(mount, "Invalid link key.", e?.message || "Could not verify the encrypted connection handshake.", onNewDrop, { onOpenAnother });
      return;
    }
    if (closed) return;

    await mountOfferReady(offerObj);
  }

  async function mountOfferReady(offerObj) {
    const roomSha = await sha256Hex(ENC.encode(roomId));
    if (closed) return;
    const stampSlot = el("div", { class: "seal-slot", title: "Unique visual seal derived from this drop's math. It changes for every drop and opens when read." });
    stampSlot.innerHTML = renderSealSvg(roomSha, { tone: "jade" });
    const totalBytes = Number(offerObj.totalBytes) || 0;
    const fileCount = Number(offerObj.fileCount) || 0;
    const desc = `${formatBytes(totalBytes)}${fileCount ? ` · ${fileCount} file${fileCount > 1 ? "s" : ""}` : ""}${offerObj.hasPass ? " · Password required" : ""} · Streams directly from the sender's browser after encrypted server signaling. WebRTC exposes IP addresses between peers.`;

    const errLine = el("p", { class: "alert-err", role: "alert", hidden: true });
    const bar = makeProgressBar();
    const progText = el("span", { class: "caption mono", text: "Ready to connect directly" });
    const progBox = el("div", { class: "p2p-progress", hidden: true }, progText, bar.el);

    const passIn = el("input", {
      type: "password",
      class: "input",
      placeholder: "Enter password to unlock",
      autocomplete: "off",
    });
    const passBtn = el("button", { type: "button", class: "btn-primary btn-sm", text: "Unlock stream" });
    const passBox = el("div", { class: "stack", hidden: true },
      el("label", { class: "label-sm", text: "Passphrase required to start stream" }),
      el("div", { class: "share-strip" }, passIn, passBtn)
    );

    const connectBtn = el("button", { type: "button", class: "btn-primary", text: "Connect & receive" });
    const recvFirewallBox = el("div", { class: "alert-soft", hidden: true },
      el("span", { text: FIREWALL_FALLBACK_MSG }),
      el("div", { class: "row" },
        el("a", { href: "/brave-new-local.html", download: "brave-new-local.html", class: "btn-outline btn-sm", text: "Save offline app" }),
        el("a", { href: "/brave-cli.mjs", download: "brave-cli.mjs", class: "btn-outline btn-sm", text: "Download local CLI" })
      )
    );
    const cancelBtn = el("button", {
      type: "button",
      class: "btn-outline btn-sm",
      text: "Send your own",
      onclick: () => { cleanup(); onNewDrop(); },
    });

    mount.textContent = "";
    mount.append(
      el("div", { class: "seal-lead" },
        stampSlot,
        el("div", { class: "seal-copy" },
          el("h1", { class: "serif-h", text: "Direct transfer waiting." }),
          el("p", { class: "body-muted", text: desc })
        )
      ),
      progBox,
      recvFirewallBox,
      passBox,
      errLine,
      el("div", { class: "row" }, connectBtn, cancelBtn)
    );

    connectBtn.addEventListener("click", async () => {
      errLine.hidden = true;
      connectBtn.disabled = true;
      connectBtn.textContent = "Connecting directly...";
      progBox.hidden = false;
      progText.textContent = "Encrypting pairing answer locally...";

      try {
        pc = new RTCPeerConnection(ICE_CONFIG);
        const triggerRecvFirewall = () => {
          if (recvFirewallShown || closed || dc?.readyState === "open") return;
          recvFirewallShown = true;
          if (recvIceTimer) { clearTimeout(recvIceTimer); recvIceTimer = null; }
          progText.textContent = "Direct peer-to-peer connection timed out.";
          recvFirewallBox.hidden = false;
          try { dc?.close(); } catch {}
          try { pc?.close(); } catch {}
        };
        pc.addEventListener("iceconnectionstatechange", () => {
          if (pc.iceConnectionState === "failed") triggerRecvFirewall();
        });
        pc.addEventListener("connectionstatechange", () => {
          if (pc.connectionState === "failed") triggerRecvFirewall();
        });
        let decryptor = null;
        let manifest = null;
        const hasher = new StreamingSha256();
        let receivedFiles = [];
        let curFileIdx = 0;
        let curFileRecv = 0;
        let curFileParts = [];
        let recvPlain = 0;
        let recvChunks = 0;
        let tStart = 0;
        let lastUi = 0;
        let frameQueue = Promise.resolve();

        const finishCurrentFile = () => {
          if (!manifest || curFileIdx >= manifest.files.length) return;
          const fMeta = manifest.files[curFileIdx];
          const mime = safeDownloadMime(fMeta.type);
          receivedFiles.push({
            name: sanitizeFilename(fMeta.name, "file.bin"),
            type: mime,
            size: fMeta.size,
            blob: new Blob(curFileParts, { type: mime }),
          });
          curFileParts = [];
          curFileRecv = 0;
          curFileIdx++;
        };

        const ingestFileBytes = (chunk) => {
          let pos = 0;
          while (pos < chunk.byteLength && curFileIdx < manifest.files.length) {
            const need = manifest.files[curFileIdx].size - curFileRecv;
            if (need === 0) { finishCurrentFile(); continue; }
            const take = Math.min(need, chunk.byteLength - pos);
            curFileParts.push(chunk.slice(pos, pos + take));
            curFileRecv += take;
            pos += take;
            if (curFileRecv === manifest.files[curFileIdx].size) finishCurrentFile();
          }
          while (curFileIdx < manifest.files.length && manifest.files[curFileIdx].size === 0) {
            finishCurrentFile();
          }
        };

        const startWithHeader = async (hdrBytes, passStr = "") => {
          decryptor = await createStreamDecryptor(hdrBytes, { keyBytes, passphrase: passStr });
          passBox.hidden = true;
          errLine.hidden = true;
          tStart = performance.now();
          progText.textContent = "Key verified · Receiving encrypted stream...";
          dc.send(wrapControl(CTRL_READY));
        };

        pc.addEventListener("datachannel", (ev) => {
          if (recvIceTimer) { clearTimeout(recvIceTimer); recvIceTimer = null; }
          dc = ev.channel;
          dc.binaryType = "arraybuffer";
          dc.addEventListener("close", () => {
            if (received) {
              try { pc.close(); } catch {}
            } else if (!closed) {
              errLine.textContent = "Connection closed before the transfer finished.";
              errLine.hidden = false;
              try { pc.close(); } catch {}
            }
          }, { once: true });

          dc.addEventListener("message", (msgEv) => {
            if (closed || received) return;
            const pkt = new Uint8Array(msgEv.data);
            if (!pkt.byteLength) return;
            const ctrl = pkt[0];
            const body = pkt.subarray(1);

            if (ctrl === CTRL_CANCEL) {
              errLine.textContent = "Sender cancelled the transfer.";
              errLine.hidden = false;
              try { dc?.close(); } catch {}
              try { pc?.close(); } catch {}
              return;
            }

            if (ctrl === CTRL_HEADER) {
              frameQueue = frameQueue.then(async () => {
                const info = parseStreamHeaderInfo(body);
                const hdrCopy = new Uint8Array(body);
                if (info.hasPassphrase) {
                  progText.textContent = "Connected · Enter the password to start receiving";
                  passBox.hidden = false;
                  passIn.focus();
                  const attemptUnlock = async () => {
                    errLine.hidden = true;
                    passBtn.disabled = true;
                    passBtn.textContent = "Checking...";
                    try {
                      await startWithHeader(hdrCopy, passIn.value);
                      passIn.value = "";
                    } catch (ex) {
                      errLine.textContent = ex?.message || "Incorrect passphrase. Try again.";
                      errLine.hidden = false;
                      passIn.focus();
                      passIn.select();
                    } finally {
                      passBtn.disabled = false;
                      passBtn.textContent = "Unlock stream";
                    }
                  };
                  passBtn.onclick = attemptUnlock;
                  passIn.onkeydown = (ke) => { if (ke.key === "Enter") { ke.preventDefault(); attemptUnlock(); } };
                } else {
                  await startWithHeader(hdrCopy, "");
                }
              }).catch((ex) => {
                errLine.textContent = ex?.message || "Could not verify P2P stream header.";
                errLine.hidden = false;
              });
              return;
            }

            if (ctrl === CTRL_FRAME) {
              const copy = new Uint8Array(body);
              frameQueue = frameQueue.then(async () => {
                if (closed || received) return;
                if (!decryptor) throw new Error("Received frame before stream header");
                const res = await decryptor.decryptFrame(copy);
                recvChunks++;
                if (res.frameType === FRAME_MANIFEST) {
                  hasher.update(res.plaintext);
                  manifest = JSON.parse(DEC.decode(res.plaintext));
                  if (manifest.note) recvPlain += ENC.encode(manifest.note).byteLength;
                  while (curFileIdx < (manifest.files?.length || 0) && manifest.files[curFileIdx].size === 0) {
                    finishCurrentFile();
                  }
                } else if (res.frameType === FRAME_DATA) {
                  hasher.update(res.plaintext);
                  ingestFileBytes(res.plaintext);
                  recvPlain += res.plaintext.byteLength;
                  const now = performance.now();
                  if (now - lastUi >= 90 || recvPlain >= totalBytes) {
                    lastUi = now;
                    const pct = Math.min(99, (recvPlain / Math.max(1, totalBytes)) * 100);
                    const elapsedSec = Math.max(0.05, (now - tStart) / 1000);
                    bar.setPercent(pct);
                    progText.textContent = `${formatBytes(recvPlain)} / ${formatBytes(totalBytes)} · ${formatRate(recvPlain / elapsedSec)} · ${Math.round(pct)}%`;
                  }
                } else if (res.frameType === FRAME_TRAILER && res.fin === 1) {
                  const trailer = JSON.parse(DEC.decode(res.plaintext));
                  const actualHex = hasher.digestHex();
                  if (trailer.sha256Hex !== actualHex) {
                    throw new Error("Stream SHA-256 verification failed");
                  }
                  if (trailer.totalChunks !== recvChunks) {
                    throw new Error("Stream chunk count mismatch");
                  }
                  if (!manifest || receivedFiles.length !== manifest.files.length ||
                      recvPlain !== trailer.totalPlainBytes || recvPlain !== totalBytes) {
                    throw new Error("Incomplete direct transfer.");
                  }
                  let verifiedSender = null;
                  if (manifest.auth) {
                    if (receivedFiles.some((rf) => rf.size > MAX_SIGNED_FILE_BYTES)) {
                      throw new Error("Cannot verify signed direct transfers with files over 25 MiB.");
                    }
                    const authMod = await import("./safety-auth.js");
                    const authFiles = [];
                    try {
                      for (const [i, rf] of receivedFiles.entries()) {
                        const { name, type } = manifest.files[i];
                        authFiles.push({ name, type, bytes: new Uint8Array(await rf.blob.arrayBuffer()) });
                      }
                      verifiedSender = await authMod.verifyEnvelopeAuth({ note: manifest.note || "", files: authFiles, auth: manifest.auth });
                      if (!verifiedSender?.verified) throw new Error("Could not verify sender.");
                    } finally {
                      for (const af of authFiles) af.bytes.fill(0);
                    }
                  }
                  if (closed) return;
                  keyBytes.fill(0);
                  escHandler = renderP2pReceived(mount, {
                    note: manifest.note || "",
                    files: receivedFiles,
                    sha256Hex: actualHex,
                    cmt4Hex: decryptor.cmt4Hex,
                    verifiedSender,
                    registerUrl: (u) => objectUrls.push(u),
                    onClear: () => { cleanup(); if (location.pathname !== "/") history.replaceState(null, "", "/"); onNewDrop(); },
                  });
                  received = true;
                  bar.setPercent(100);
                  // Let the sender close the channel after it receives the acknowledgement.
                  try { dc.send(wrapControl(CTRL_DONE)); } catch {
                    mount.append(el("p", { class: "alert-soft", text: "Received here, but the sender may not have confirmation." }));
                  }
                }
              }).catch((ex) => {
                errLine.textContent = ex?.message || "P2P decryption failed.";
                errLine.hidden = false;
                try { dc?.close(); } catch {}
                try { pc?.close(); } catch {}
              });
            }
          });
        });

        await pc.setRemoteDescription({ type: "offer", sdp: offerObj.sdp });
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        await waitForIceGathering(pc, ICE_GATHER_TIMEOUT_MS);

        const encAnswer = await encryptSignal(
          { v: 1, type: "answer", sdp: pc.localDescription.sdp, roomId },
          keyBytes,
          "answer"
        );
        const { token: answerAuth } = await deriveP2pAnswerAuth(keyBytes);
        const postRes = await fetch(`/api/v1/p2p/${encodeURIComponent(roomId)}/answer`, {
          method: "POST",
          headers: {
            "Content-Type": "application/octet-stream",
            "X-Brave-Answer-Auth": answerAuth,
          },
          body: encAnswer,
        });
        if (postRes.status === 403) throw new Error("Could not authorize this direct link. Check that the full #p2p link was copied.");
        if (postRes.status === 409) throw new Error("Another device already claimed this P2P link.");
        if (!postRes.ok) throw new Error(`Could not send encrypted answer (${postRes.status})`);

        progText.textContent = "Pairing answer sent · Opening direct channel...";
        connectBtn.hidden = true;
        recvIceTimer = setTimeout(triggerRecvFirewall, P2P_ICE_TIMEOUT_MS);
      } catch (e) {
        errLine.textContent = e?.message || "Could not connect directly.";
        errLine.hidden = false;
        connectBtn.disabled = false;
        connectBtn.textContent = "Connect & receive";
      }
    });
  }

  await loadOffer();
  return closed ? () => {} : cleanup;
}

function renderP2pReceived(mount, { note, files, sha256Hex: digestHex, cmt4Hex, verifiedSender, registerUrl, onClear }) {
  const onEsc = (e) => {
    if (e.key === "Escape" && !document.querySelector("dialog[open]") && !mount.closest?.("[hidden]")) {
      window.removeEventListener("keydown", onEsc);
      onClear();
    }
  };
  window.addEventListener("keydown", onEsc);

  const stampSlot = el("div", { class: "seal-slot", title: "Unique visual seal derived from this drop's math. It changes for every drop and opens when read." });
  stampSlot.innerHTML = renderSealSvg(digestHex, { broken: true, tone: "jade" });
  const content = el("div", { class: "stack" });

  if (verifiedSender?.verified) {
    content.append(
      el("div", { class: "safety-box" },
        el("span", { class: "proof-title is-jade", text: "Verified Ed25519 sender" }),
        el("span", { class: "safety-words", text: verifiedSender.safetyWords }),
        el("span", { class: "caption mono", text: `SHA-256: ${verifiedSender.fpHex}` })
      )
    );
  }

  if (note) {
    content.append(el("pre", { class: "note-out", text: note }));
  }

  if (files.length) {
    const ul = el("ul", { class: "file-list" });
    const triggerBlobDl = (rf) => {
      const url = URL.createObjectURL(rf.blob);
      registerUrl(url);
      const a = document.createElement("a");
      a.href = url;
      a.download = rf.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
    };
    for (const rf of files) {
      ul.append(
        el("li", { class: "file-item" },
          el("div", { class: "file-top" },
            el("span", { class: "file-name", text: `${rf.name} (${formatBytes(rf.size)})` }),
            el("button", { type: "button", class: "btn-primary btn-sm", text: "Download", onclick: () => triggerBlobDl(rf) })
          )
        )
      );
    }
    const head = el("div", { class: "row" }, el("span", { class: "label-sm", text: files.length === 1 ? "Received file" : `Received files (${files.length})` }));
    if (files.length > 1) {
      head.append(el("button", { type: "button", class: "btn-outline btn-sm", text: "Download all", onclick: () => files.forEach(triggerBlobDl) }));
    }
    content.append(el("div", { class: "stack" }, head, ul));
  }

  const actions = el("div", { class: "row" });
  if (note) {
    const cpBtn = el("button", {
      type: "button",
      class: "btn-primary btn-sm",
      text: "Copy text",
      onclick: async () => { if (await copyText(note)) { cpBtn.textContent = "Copied"; setTimeout(() => { cpBtn.textContent = "Copy text"; }, 1600); } },
    });
    actions.append(cpBtn);
  }
  actions.append(el("button", { type: "button", class: "btn-outline btn-sm", text: "Send a reply", onclick: () => { window.removeEventListener("keydown", onEsc); onClear(); } }));

  mount.className = "paper-card sealed-card";
  mount.textContent = "";
  mount.append(
    el("div", { class: "seal-lead" },
      stampSlot,
      el("div", { class: "seal-copy" },
        el("h1", { class: "serif-h", text: "Received directly." }),
        el("div", { class: "seal-pills" },
          el("span", { class: "pill-verd" },
            el("span", { class: "dot-verd", "aria-hidden": "true" }),
            el("span", { text: "Verified intact · Streamed directly (encrypted signaling only)" })
          ),
          el("span", { class: "pill-code mono", text: formatSealCode(digestHex) })
        )
      )
    ),
    content,
    el("details", { class: "quiet-details" },
      el("summary", { text: "Verify stream fingerprint" }),
      el("div", { class: "fp-box", text: `SHA-256: ${digestHex}\nCMT-4:   ${cmt4Hex}` })
    ),
    el("div", { class: "sealed-foot" },
      actions,
      el("button", { type: "button", class: "btn-burn-soft", text: "Clear screen (Esc)", onclick: () => { window.removeEventListener("keydown", onEsc); onClear(); } })
    )
  );
  return onEsc;
}

function showP2pMessage(mount, title, message, onNewDrop, { onRetry = null, onOpenAnother = null } = {}) {
  mount.className = "paper-card sealed-card";
  mount.textContent = "";
  mount.append(
    el("h1", { class: "serif-h", text: title }),
    el("p", { class: "body-muted", text: message }),
    el("div", { class: "row" },
      onRetry ? el("button", { type: "button", class: "btn-primary btn-sm", text: "Try again", onclick: onRetry }) : null,
      onOpenAnother ? el("button", { type: "button", class: "btn-outline btn-sm", text: "Open another link", onclick: onOpenAnother }) : null,
      el("button", { type: "button", class: onRetry ? "btn-outline btn-sm" : "btn-primary btn-sm", text: "Send a private note", onclick: onNewDrop })
    )
  );
}
