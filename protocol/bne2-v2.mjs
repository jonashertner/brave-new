/**
 * brave.new v1.0.0 BNE2 v2.0 Symmetric Envelope Reference Module
 *
 * Implements BNE2 with Flag 0x04 (Argon2id RFC 9106 passphrase KDF, Profile 1 =
 * 64 MiB t=3 p=1 interactive default, Profile 2 = 256 MiB t=4 p=1 archival preset)
 * while maintaining 100% bit-for-bit read/write compatibility with legacy BNE2
 * PBKDF2-SHA256 envelopes (flags 0x00, 0x01, 0x02, 0x03).
 *
 * Zero external npm dependencies. Runs identically in Node.js and browsers.
 */

import { ARGON2ID_PROFILES, argon2idProfile } from './argon2id.mjs';

const ENC = new TextEncoder();
const DEC = new TextDecoder();

export const BNE2_MAGIC = new Uint8Array([0x42, 0x4e, 0x45, 0x32]); // "BNE2"
export const BNP2_MAGIC = new Uint8Array([0x42, 0x4e, 0x50, 0x32]); // "BNP2"
export const BNE2_HEADER_BYTES = 66;
export const BNE2_CHUNK_SIZE = 65536;
export const BNE2_TAG_BYTES = 16;
export const BNE2_PBKDF2_ITERS = 600000;
export const PADME_MIN_BYTES = 256;

export const BNE2_FLAG_PASSPHRASE = 0x01;
export const BNE2_FLAG_OFFLINE = 0x02;
export const BNE2_FLAG_ARGON2ID = 0x04;
export const BNE2_FLAG_DUAL_CASCADE = 0x08;
export const BNE2_ARGON2ID_AD = 'brave.new/bne2/argon2id/v2';

let cachedXChaCha = null;
async function loadXChaCha() {
  if (cachedXChaCha) return cachedXChaCha;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_XCHACHA20__) {
    cachedXChaCha = globalThis.__BRAVE_NEW_XCHACHA20__;
    return cachedXChaCha;
  }
  for (const spec of ['./xchacha20.mjs', './xchacha20.js']) {
    try { cachedXChaCha = await import(spec); return cachedXChaCha; } catch {}
  }
  throw new Error('Unable to locate xchacha20 module');
}

let cachedSha3 = null;
async function loadSha3_512() {
  if (cachedSha3) return cachedSha3;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__) {
    cachedSha3 = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__.sha3_512;
    return cachedSha3;
  }
  for (const spec of ['../site/crypto-engine.js', './crypto-engine.js']) {
    try { const m = await import(spec); cachedSha3 = m.sha3_512; return cachedSha3; } catch {}
  }
  throw new Error('Unable to locate sha3_512 for dual-hash combiner');
}

function u32BE(b, o) {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

function w32BE(b, o, v) {
  b[o] = (v >>> 24) & 0xff;
  b[o + 1] = (v >>> 16) & 0xff;
  b[o + 2] = (v >>> 8) & 0xff;
  b[o + 3] = v & 0xff;
}

function w64BE(b, o, v) {
  w32BE(b, o, Math.floor(v / 0x100000000) >>> 0);
  w32BE(b, o + 4, v >>> 0);
}

function ctEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function padmeLength(n) {
  if (n <= 0) return 0;
  const e = Math.floor(Math.log2(n));
  const lb = e - (Math.floor(Math.log2(e)) + 1);
  return lb <= 0 ? n : (n + ((1 << lb) - 1)) & ~((1 << lb) - 1);
}

export function packBnp2({ note = '', files = [], auth = null }) {
  const nf = files.map((f) => ({
    name: String(f.name || 'file.bin').slice(0, 255),
    type: String(f.type || 'application/octet-stream').slice(0, 128),
    bytes: f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes),
  }));
  const metaObj = {
    v: 2,
    note: String(note || ''),
    files: nf.map((f) => ({ name: f.name, type: f.type, size: f.bytes.byteLength })),
  };
  if (auth && typeof auth === 'object') metaObj.auth = auth;
  const mj = ENC.encode(JSON.stringify(metaObj));
  let ft = 0;
  for (const f of nf) ft += f.bytes.byteLength;
  const rawLen = 8 + mj.byteLength + ft;
  const out = new Uint8Array(Math.max(PADME_MIN_BYTES, padmeLength(4 + rawLen)));
  w32BE(out, 0, rawLen);
  out.set(BNP2_MAGIC, 4);
  w32BE(out, 8, mj.byteLength);
  out.set(mj, 12);
  let off = 12 + mj.byteLength;
  for (const f of nf) {
    out.set(f.bytes, off);
    off += f.bytes.byteLength;
  }
  return out;
}

export function unpackBnp2(padded) {
  const b = padded instanceof Uint8Array ? padded : new Uint8Array(padded);
  if (b.byteLength < 12) throw new Error('Envelope truncated');
  const rawLen = u32BE(b, 0);
  if (rawLen < 8 || 4 + rawLen > b.byteLength) throw new Error('Invalid envelope length');
  for (let i = 4 + rawLen; i < b.byteLength; i++) {
    if (b[i] !== 0) throw new Error('Invalid padding');
  }
  const raw = b.subarray(4, 4 + rawLen);
  for (let i = 0; i < 4; i++) {
    if (raw[i] !== BNP2_MAGIC[i]) throw new Error('Invalid envelope magic');
  }
  const ml = u32BE(raw, 4);
  if (8 + ml > raw.byteLength) throw new Error('Corrupted metadata');
  const meta = JSON.parse(DEC.decode(raw.subarray(8, 8 + ml)));
  if (meta?.v !== 2 || !Array.isArray(meta.files)) throw new Error('Unsupported envelope');
  let off = 8 + ml;
  const files = [];
  for (const f of meta.files) {
    const sz = Number(f.size);
    if (!Number.isSafeInteger(sz) || sz < 0 || off + sz > raw.byteLength) {
      throw new Error('Corrupted file framing');
    }
    files.push({
      name: String(f.name || 'file.bin'),
      type: String(f.type || 'application/octet-stream').slice(0, 128),
      bytes: raw.slice(off, off + sz),
    });
    off += sz;
  }
  if (off !== raw.byteLength) throw new Error('Trailing envelope bytes');
  return { note: typeof meta.note === 'string' ? meta.note : '', files, ...(meta.auth && typeof meta.auth === 'object' ? { auth: meta.auth } : {}) };
}

async function deriveBne2Keys(flags, profile, keyBytes, pass, salt, iters, options = {}) {
  const hp = (flags & BNE2_FLAG_PASSPHRASE) !== 0;
  const off = (flags & BNE2_FLAG_OFFLINE) !== 0;
  const useA2 = (flags & BNE2_FLAG_ARGON2ID) !== 0;
  const useDual = (flags & BNE2_FLAG_DUAL_CASCADE) !== 0;

  let pk = null;
  if (hp) {
    if (!pass) throw new Error('Passphrase is required');
    const pw = ENC.encode(pass);
    try {
      if (useA2) {
        pk =
          typeof options.argon2idOverride === 'function'
            ? await options.argon2idOverride(pw, salt, profile, BNE2_ARGON2ID_AD)
            : argon2idProfile(pw, salt, profile, BNE2_ARGON2ID_AD);
        if (!(pk instanceof Uint8Array) || pk.byteLength !== 32) {
          throw new Error('Argon2id KDF must return 32 bytes');
        }
      } else {
        const bk = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
        pk = new Uint8Array(
          await crypto.subtle.deriveBits(
            { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iters },
            bk,
            256
          )
        );
      }
    } finally {
      pw.fill(0);
    }
  }

  let ikm;
  let domain;
  if (off && hp) {
    ikm = pk;
    domain = useA2 ? 'brave.new/bne2/offline-pass-a2' : 'brave.new/bne2/offline-pass';
  } else {
    if (!(keyBytes instanceof Uint8Array) || keyBytes.byteLength !== 32) {
      if (pk) pk.fill(0);
      throw new Error('32-byte key required');
    }
    if (hp) {
      ikm = new Uint8Array(64);
      ikm.set(keyBytes, 0);
      ikm.set(pk, 32);
      pk.fill(0);
      domain = useA2 ? 'brave.new/bne2/link-pass-a2' : 'brave.new/bne2/link-pass';
    } else {
      ikm = new Uint8Array(keyBytes);
      domain = off ? 'brave.new/bne2/offline-key' : 'brave.new/bne2/link';
    }
  }

  try {
    if (useDual) {
      const xc = await loadXChaCha();
      const sha3_512 = await loadSha3_512();
      const mixIn = new Uint8Array(salt.byteLength + ikm.byteLength);
      mixIn.set(salt, 0);
      mixIn.set(ikm, salt.byteLength);
      const okm64 = await xc.dualHash512(`${domain}/dual-v1:`, mixIn, sha3_512);
      mixIn.fill(0);
      const aesRaw = okm64.subarray(0, 32);
      const xchachaKey = new Uint8Array(okm64.subarray(32, 64));
      const cmtIn = new Uint8Array(salt.byteLength + 64);
      cmtIn.set(salt, 0);
      cmtIn.set(okm64, salt.byteLength);
      const cmt64 = await xc.dualHash512(`${domain}/dual-cmt-v1:`, cmtIn, sha3_512);
      cmtIn.fill(0);
      const aeadKey = await crypto.subtle.importKey('raw', aesRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      const keyCommit = cmt64.slice(0, 32);
      const xchachaNoncePrefix = cmt64.slice(32, 48);
      okm64.fill(0);
      cmt64.fill(0);
      return { aeadKey, keyCommit, domain: `${domain}/dual-v1`, xchachaKey, xchachaNoncePrefix, xchacha20Xor: xc.xchacha20Xor };
    }
    const hk = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const okm = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt, info: ENC.encode(domain) },
        hk,
        512
      )
    );
    const aeadKey = await crypto.subtle.importKey(
      'raw',
      okm.subarray(0, 32),
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
    const keyCommit = okm.slice(32, 64);
    okm.fill(0);
    return { aeadKey, keyCommit, domain, xchachaKey: null, xchachaNoncePrefix: null, xchacha20Xor: null };
  } finally {
    ikm.fill(0);
  }
}

function chunkParams(np, hh, idx, fin, len) {
  const nonce = new Uint8Array(12);
  nonce.set(np, 0);
  w64BE(nonce, 4, idx);
  const aad = new Uint8Array(45);
  aad.set(hh, 0);
  w64BE(aad, 32, idx);
  aad[40] = fin;
  w32BE(aad, 41, len);
  return { nonce, aad };
}

export async function sealBne2(plain, opts = {}) {
  const pt = plain instanceof Uint8Array ? plain : new Uint8Array(plain);
  const pass = typeof opts.passphrase === 'string' && opts.passphrase ? opts.passphrase : '';
  const offline = Boolean(opts.offline);
  const cs = opts.chunkSize || BNE2_CHUNK_SIZE;
  const useArgon2id = Boolean(pass) && opts.kdf !== 'pbkdf2';
  const profile = useArgon2id ? (opts.argon2Profile ?? 1) : 0;
  if (useArgon2id && !ARGON2ID_PROFILES[profile]) {
    throw new RangeError(`Unsupported Argon2id profile: ${profile}`);
  }
  const iters = pass && !useArgon2id ? (opts.pbkdf2Iterations || BNE2_PBKDF2_ITERS) : 0;
  const dualCipher = Boolean(opts.dualCipher);
  const flags =
    (pass ? BNE2_FLAG_PASSPHRASE : 0) |
    (offline ? BNE2_FLAG_OFFLINE : 0) |
    (useArgon2id ? BNE2_FLAG_ARGON2ID : 0) |
    (dualCipher ? BNE2_FLAG_DUAL_CASCADE : 0);

  const keyBytes =
    offline && pass
      ? null
      : opts.keyBytes
        ? new Uint8Array(opts.keyBytes)
        : crypto.getRandomValues(new Uint8Array(32));
  const salt = opts.salt ? new Uint8Array(opts.salt) : crypto.getRandomValues(new Uint8Array(16));
  const np = opts.noncePrefix
    ? new Uint8Array(opts.noncePrefix)
    : crypto.getRandomValues(new Uint8Array(4));

  const { aeadKey, keyCommit, domain, xchachaKey, xchachaNoncePrefix, xchacha20Xor } = await deriveBne2Keys(
    flags,
    profile,
    keyBytes,
    pass,
    salt,
    iters,
    opts
  );

  const hdr = new Uint8Array(BNE2_HEADER_BYTES);
  hdr.set(BNE2_MAGIC, 0);
  hdr[4] = flags;
  hdr[5] = profile;
  w32BE(hdr, 6, cs);
  w32BE(hdr, 10, iters);
  hdr.set(salt, 14);
  hdr.set(np, 30);
  hdr.set(keyCommit, 34);

  const hh = new Uint8Array(await crypto.subtle.digest('SHA-256', hdr));
  const chunks = pt.byteLength === 0 ? 1 : Math.ceil(pt.byteLength / cs);
  const out = new Uint8Array(BNE2_HEADER_BYTES + pt.byteLength + chunks * 21);
  out.set(hdr, 0);

  let off = BNE2_HEADER_BYTES;
  try {
    for (let i = 0; i < chunks; i++) {
      const s = i * cs;
      const e = Math.min(pt.byteLength, s + cs);
      const len = e - s;
      const fin = i === chunks - 1 ? 1 : 0;
      const { nonce, aad } = chunkParams(np, hh, i, fin, len);
      let chunkInput = pt.subarray(s, e);
      if (xchachaKey) {
        const xNonce = new Uint8Array(24);
        xNonce.set(xchachaNoncePrefix, 0);
        w64BE(xNonce, 16, i);
        chunkInput = xchacha20Xor(xchachaKey, xNonce, chunkInput, 1);
      }
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: aad },
          aeadKey,
          chunkInput
        )
      );
      if (xchachaKey) chunkInput.fill(0);
      w32BE(out, off, len);
      out[off + 4] = fin;
      off += 5;
      out.set(ct, off);
      off += ct.byteLength;
    }
  } finally {
    xchachaKey?.fill(0);
    xchachaNoncePrefix?.fill(0);
  }

  return {
    ciphertext: out,
    keyBytes,
    flags,
    kdfProfile: profile,
    domain,
    chunks,
    paddedBytes: pt.byteLength,
  };
}

export async function openBne2(ctBytes, { keyBytes = null, passphrase = '', argon2idOverride = null } = {}) {
  const b = ctBytes instanceof Uint8Array ? ctBytes : new Uint8Array(ctBytes);
  if (b.byteLength < BNE2_HEADER_BYTES + 21) throw new Error('Sealed envelope is truncated');
  const hdr = b.subarray(0, BNE2_HEADER_BYTES);
  for (let i = 0; i < 4; i++) {
    if (hdr[i] !== BNE2_MAGIC[i]) throw new Error('Unrecognized envelope format');
  }

  const flags = hdr[4];
  const profile = hdr[5];
  const cs = u32BE(hdr, 6);
  const iters = u32BE(hdr, 10);
  const hp = (flags & BNE2_FLAG_PASSPHRASE) !== 0;
  const useA2 = (flags & BNE2_FLAG_ARGON2ID) !== 0;

  if ((flags & ~0x0f) !== 0 || cs < 1 || cs > 16777216) {
    throw new Error('Invalid envelope header');
  }
  if (useA2) {
    if (!hp || (profile !== 1 && profile !== 2) || iters !== 0) {
      throw new Error('Invalid BNE2 Argon2id header');
    }
  } else {
    if (profile !== 0) throw new Error('Invalid envelope header profile byte');
    if (hp ? iters < 100000 || iters > 10000000 : iters !== 0) {
      throw new Error('Invalid PBKDF2 iterations');
    }
  }

  const { aeadKey, keyCommit, xchachaKey, xchachaNoncePrefix, xchacha20Xor } = await deriveBne2Keys(
    flags,
    profile,
    keyBytes,
    passphrase,
    hdr.subarray(14, 30),
    iters,
    { argon2idOverride }
  );
  try {
    if (!ctEq(keyCommit, hdr.subarray(34, 66))) {
      throw new Error(hp ? 'Incorrect passphrase or key' : 'Invalid decryption key');
    }

    const hh = new Uint8Array(await crypto.subtle.digest('SHA-256', hdr));
    const np = hdr.subarray(30, 34);
    let off = BNE2_HEADER_BYTES;
    let idx = 0;
    let total = 0;
    const parts = [];
    while (true) {
      if (off + 5 > b.byteLength) throw new Error('Authentication failed: truncated stream');
      const len = u32BE(b, off);
      const fin = b[off + 4];
      off += 5;
      if (len > cs || fin > 1 || off + len + 16 > b.byteLength) {
        throw new Error('Authentication failed: invalid chunk');
      }
      const { nonce, aad } = chunkParams(np, hh, idx, fin, len);
      let pt;
      try {
        pt = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: aad },
            aeadKey,
            b.subarray(off, off + len + 16)
          )
        );
      } catch {
        throw new Error('Authentication failed: ciphertext or header was modified');
      }
      if (xchachaKey) {
        const xNonce = new Uint8Array(24);
        xNonce.set(xchachaNoncePrefix, 0);
        w64BE(xNonce, 16, idx);
        const unwrapped = xchacha20Xor(xchachaKey, xNonce, pt, 1);
        pt.fill(0);
        pt = unwrapped;
      }
      off += len + 16;
      parts.push(pt);
      total += pt.byteLength;
      idx++;
      if (fin === 1) {
        if (off !== b.byteLength) throw new Error('Authentication failed: trailing data');
        break;
      }
    }

    const out = new Uint8Array(total);
    for (let i = 0, p = 0; i < parts.length; p += parts[i++].byteLength) {
      out.set(parts[i], p);
    }
    return out;
  } finally {
    xchachaKey?.fill(0);
    xchachaNoncePrefix?.fill(0);
  }
}
