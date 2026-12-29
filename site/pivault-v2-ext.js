/**
 * brave.new Phase 2 Cryptographic Hardening Module (Zero External Dependencies)
 *
 * Implements:
 *   1. PIVAULT1 Suite 0x0106: 4th-Layer Pre-Shared Key / Passphrase Armor
 *      Combiner: SHA3-512(X25519 + ML-KEM-1024 + pi-HQC-256 + PSK)
 *      Preserves the exact 19,655 B PIVAULT1 header and 64 KiB AES-256-GCM framing.
 *   2. PIVAULT-RECEIPT-V1: Verifiable Seal & Burn Receipts with Optional Hybrid PQ
 *      Sender Authentication (Ed25519 + NIST FIPS 204 ML-DSA-87).
 *      - Ed25519 runs natively via WebCrypto in browsers, Workers, and Node.js.
 *      - ML-DSA-87 auto-detects native Node 26+ node:crypto FIPS 204 support and also
 *        accepts a pluggable mlDsaProvider adapter for browser WASM / C11 bindings.
 */

const ENC = new TextEncoder();

export const PIVAULT_V2_CONSTANTS = Object.freeze({
  FILE_MAGIC: 'PIVAULT1',
  VERSION: 1,
  SUITE_TRIPLE_L5: 0x0105,
  SUITE_TRIPLE_L5_PSK: 0x0106,
  HDR_TOTAL_BYTES: 19655,
  HDR_META_BYTES: 80,
  CHUNK_SIZE: 65536,
  TAG_BYTES: 16,
  FILE_SALT_BYTES: 16,
  PSK_MODE_RAW32: 0x01,
  PSK_MODE_PBKDF2_SHA512: 0x02,
  PSK_MODE_ARGON2ID: 0x04,
  PSK_PBKDF2_UNIT: 10000,
  PSK_MIN_PBKDF2_UNITS: 60, // 600,000 iterations
  PSK_MAX_PBKDF2_UNITS: 1000, // 10,000,000 iterations
  PSK_DEFAULT_PBKDF2_ITERS: 600000,
  RECEIPT_VERSION: 'PIVAULT-RECEIPT-V1',
  COMBINER_DOMAIN_0106: 'pi-vault-v1|X25519+ML-KEM-1024+pi-HQC-256+PSK|AES-256-GCM',
  PSK_SALT_DOMAIN: 'pi-vault-psk-salt-v1',
  PSK_COMMIT_DOMAIN: 'pi-vault-psk-commit-v1',
  SENDER_ID_DOMAIN: 'PIVAULT-SENDER-ID-V1',
  MLDSA87_RAW_PK_BYTES: 2592,
  MLDSA87_SIG_BYTES: 4627,
  ED25519_RAW_PK_BYTES: 32,
  ED25519_SIG_BYTES: 64,
});

// ASN.1 SPKI DER prefix for NIST FIPS 204 ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19)
// SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.19 }, BIT STRING (2592 bytes) }
const MLDSA87_SPKI_PREFIX = new Uint8Array([
  0x30, 0x82, 0x0a, 0x32,
  0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
  0x03, 0x82, 0x0a, 0x21, 0x00,
]);

let cachedEngine = null;

async function loadCryptoEngine(explicit) {
  if (explicit) return explicit;
  if (cachedEngine) return cachedEngine;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__) {
    cachedEngine = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__;
    return cachedEngine;
  }
  const candidates = [
    './crypto-engine.js',
    '../site/crypto-engine.js',
    '../../brave-new/site/crypto-engine.js',
  ];
  for (const spec of candidates) {
    try {
      cachedEngine = await import(spec);
      return cachedEngine;
    } catch {
      // Try next candidate
    }
  }
  throw new Error('Unable to locate crypto-engine.js; pass options.cryptoEngine explicitly');
}

function readU16LE(b, o) {
  return b[o] | (b[o + 1] << 8);
}

function writeU16LE(b, o, v) {
  b[o] = v & 0xff;
  b[o + 1] = (v >>> 8) & 0xff;
}

function readU32LE(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

function writeU32LE(b, o, v) {
  b[o] = v & 0xff;
  b[o + 1] = (v >>> 8) & 0xff;
  b[o + 2] = (v >>> 16) & 0xff;
  b[o + 3] = (v >>> 24) & 0xff;
}

function writeU64LE(b, o, v) {
  const big = typeof v === 'bigint' ? v : BigInt(v);
  writeU32LE(b, o, Number(big & 0xffffffffn));
  writeU32LE(b, o + 4, Number((big >> 32n) & 0xffffffffn));
}

function isAllZero(b) {
  let acc = 0;
  for (let i = 0; i < b.length; i++) acc |= b[i];
  return acc === 0;
}

export function base64UrlEncode(bytes) {
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const parts = [];
  for (let i = 0; i < src.length; i += 8192) {
    const end = Math.min(src.length, i + 8192);
    let chunk = '';
    for (let j = i; j < end; j++) chunk += String.fromCharCode(src[j]);
    parts.push(chunk);
  }
  return btoa(parts.join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error('Invalid base64url string');
  }
  const pad = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(bytesOrStr) {
  const src = typeof bytesOrStr === 'string' ? ENC.encode(bytesOrStr) : bytesOrStr;
  const copy = new Uint8Array(src.byteLength);
  copy.set(src);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', copy));
  let hex = '';
  for (let i = 0; i < digest.length; i++) hex += digest[i].toString(16).padStart(2, '0');
  return hex;
}

// ---------------------------------------------------------------------------
// 1. PIVAULT1 Suite 0x0106: 4th-Layer PSK / Passphrase Armor
// ---------------------------------------------------------------------------

export function encodePskFlags(mode, param = 0) {
  const C = PIVAULT_V2_CONSTANTS;
  if (mode === C.PSK_MODE_RAW32) {
    if (param !== 0) throw new RangeError('RAW32 PSK mode requires param === 0');
    return C.PSK_MODE_RAW32;
  }
  if (mode === C.PSK_MODE_PBKDF2_SHA512) {
    const units = param >= C.PSK_PBKDF2_UNIT ? Math.round(param / C.PSK_PBKDF2_UNIT) : param;
    if (
      !Number.isInteger(units) ||
      units < C.PSK_MIN_PBKDF2_UNITS ||
      units > C.PSK_MAX_PBKDF2_UNITS
    ) {
      throw new RangeError(
        `PBKDF2 iterations must be between ${C.PSK_MIN_PBKDF2_UNITS * C.PSK_PBKDF2_UNIT} and ${C.PSK_MAX_PBKDF2_UNITS * C.PSK_PBKDF2_UNIT}`
      );
    }
    return (C.PSK_MODE_PBKDF2_SHA512 | (units << 8)) >>> 0;
  }
  if (mode === C.PSK_MODE_ARGON2ID) {
    if (param !== 1 && param !== 2) {
      throw new RangeError('Argon2id profile must be 1 (64 MiB) or 2 (256 MiB)');
    }
    return (C.PSK_MODE_ARGON2ID | (param << 8)) >>> 0;
  }
  throw new RangeError(`Unsupported PSK mode: ${mode}`);
}

export function decodePskFlags(flags) {
  const C = PIVAULT_V2_CONSTANTS;
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xffffffff) {
    throw new Error('Invalid pskFlags integer');
  }
  const mode = flags & 0xff;
  const param = (flags >>> 8) & 0x00ffffff;
  if (mode === C.PSK_MODE_RAW32 && param === 0) {
    return { mode, modeName: 'raw32', param: 0, iterations: 0 };
  }
  if (
    mode === C.PSK_MODE_PBKDF2_SHA512 &&
    param >= C.PSK_MIN_PBKDF2_UNITS &&
    param <= C.PSK_MAX_PBKDF2_UNITS
  ) {
    return {
      mode,
      modeName: 'pbkdf2-sha512',
      param,
      iterations: param * C.PSK_PBKDF2_UNIT,
    };
  }
  if (mode === C.PSK_MODE_ARGON2ID && (param === 1 || param === 2)) {
    return { mode, modeName: 'argon2id', param, profile: param };
  }
  throw new Error(`Invalid or unsupported Suite 0x0106 pskFlags: 0x${flags.toString(16)}`);
}

export async function derivePskKey(pskOptions, pkHash, fileSalt, flagsOverride = null, engineOverride = null) {
  const C = PIVAULT_V2_CONSTANTS;
  const engine = await loadCryptoEngine(engineOverride ?? pskOptions?.cryptoEngine);
  if (!pskOptions || typeof pskOptions !== 'object') {
    throw new Error('Suite 0x0106 requires pskOptions ({ pskRaw32 } or { passphrase })');
  }

  let pskFlags;
  if (flagsOverride !== null) {
    pskFlags = flagsOverride >>> 0;
  } else if (pskOptions.pskRaw32 !== undefined) {
    pskFlags = encodePskFlags(C.PSK_MODE_RAW32, 0);
  } else if (typeof pskOptions.argon2idKdf === 'function') {
    pskFlags = encodePskFlags(C.PSK_MODE_ARGON2ID, pskOptions.argon2Profile ?? 1);
  } else if (typeof pskOptions.passphrase === 'string') {
    const iters = pskOptions.pbkdf2Iterations ?? C.PSK_DEFAULT_PBKDF2_ITERS;
    pskFlags = encodePskFlags(C.PSK_MODE_PBKDF2_SHA512, iters);
  } else {
    throw new Error('Provide either pskRaw32 (Uint8Array[32]) or passphrase (non-empty string)');
  }

  const decoded = decodePskFlags(pskFlags);
  const kdfSalt = engine.createSha3_256()
    .absorb(engine.asciiBytes(C.PSK_SALT_DOMAIN))
    .absorb(pkHash)
    .absorb(fileSalt)
    .finalize()
    .squeeze(32);

  if (decoded.mode === C.PSK_MODE_RAW32) {
    const raw =
      pskOptions.pskRaw32 instanceof Uint8Array
        ? pskOptions.pskRaw32
        : ArrayBuffer.isView(pskOptions.pskRaw32)
          ? new Uint8Array(pskOptions.pskRaw32.buffer, pskOptions.pskRaw32.byteOffset, pskOptions.pskRaw32.byteLength)
          : null;
    if (!raw || raw.byteLength !== 32) {
      throw new Error('PSK_MODE_RAW32 requires a 32-byte Uint8Array pskRaw32');
    }
    if (isAllZero(raw)) {
      throw new Error('Rejected all-zero 256-bit PSK');
    }
    return { pskFlags, pskKey32: new Uint8Array(raw), kdfInfo: decoded };
  }

  if (typeof pskOptions.passphrase !== 'string' || pskOptions.passphrase.length === 0) {
    throw new Error(`Suite 0x0106 mode '${decoded.modeName}' requires a non-empty passphrase string`);
  }

  if (decoded.mode === C.PSK_MODE_PBKDF2_SHA512) {
    const pwBytes = ENC.encode(pskOptions.passphrase);
    try {
      const baseKey = await crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'PBKDF2',
          hash: 'SHA-512',
          salt: kdfSalt,
          iterations: decoded.iterations,
        },
        baseKey,
        256
      );
      return { pskFlags, pskKey32: new Uint8Array(bits), kdfInfo: decoded };
    } finally {
      pwBytes.fill(0);
    }
  }

  if (decoded.mode === C.PSK_MODE_ARGON2ID) {
    if (typeof pskOptions.argon2idKdf !== 'function') {
      throw new Error('Container uses Argon2id PSK KDF; supply options.argon2idKdf(passphraseBytes, salt32, profile)');
    }
    const pwBytes = ENC.encode(pskOptions.passphrase);
    try {
      const derived = await pskOptions.argon2idKdf(pwBytes, kdfSalt, decoded.profile);
      const out = derived instanceof Uint8Array ? new Uint8Array(derived) : new Uint8Array(derived);
      if (out.byteLength !== 32) throw new Error('argon2idKdf must return exactly 32 bytes');
      return { pskFlags, pskKey32: out, kdfInfo: decoded };
    } finally {
      pwBytes.fill(0);
    }
  }

  throw new Error('Unreachable PSK mode');
}

export function deriveMasterKeyWithPsk(
  engine,
  { ssX25519, ssMlkem, ssPihqc, pskKey32, ctX25519, ctMlkem, ctPihqc, pkHash, fileSalt, pskFlags }
) {
  const C = PIVAULT_V2_CONSTANTS;
  const flagsBuf = new Uint8Array(4);
  writeU32LE(flagsBuf, 0, pskFlags >>> 0);

  const pskCommit = engine.createSha3_256()
    .absorb(engine.asciiBytes(C.PSK_COMMIT_DOMAIN))
    .absorb(flagsBuf)
    .absorb(pskKey32)
    .finalize()
    .squeeze(32);

  return engine.createSha3_512()
    .absorb(engine.asciiBytes(C.COMBINER_DOMAIN_0106))
    .absorb(ssX25519)
    .absorb(ssMlkem)
    .absorb(ssPihqc)
    .absorb(pskKey32)
    .absorb(ctX25519)
    .absorb(ctMlkem)
    .absorb(ctPihqc)
    .absorb(pkHash)
    .absorb(fileSalt)
    .absorb(flagsBuf)
    .absorb(pskCommit)
    .finalize()
    .squeeze(64);
}

/**
 * Helper adapter so stream-sealer.js can seal multi-gigabyte files using Suite 0x0106.
 */
export function createPskStreamCombiner(pskOptions) {
  return async (params) => {
    const engine = await loadCryptoEngine(pskOptions?.cryptoEngine);
    const { pskFlags, pskKey32 } = await derivePskKey(pskOptions, params.pkHash, params.fileSalt, null, engine);
    try {
      const master64 = deriveMasterKeyWithPsk(engine, { ...params, pskKey32, pskFlags });
      return { pskFlags, master64 };
    } finally {
      pskKey32.fill(0);
    }
  };
}

export function createPskDecapsStreamCombiner(pskOptions) {
  return async (params) => {
    const engine = await loadCryptoEngine(pskOptions?.cryptoEngine);
    const { pskFlags, pskKey32 } = await derivePskKey(
      pskOptions,
      params.pkHash,
      params.fileSalt,
      params.pskFlags,
      engine
    );
    try {
      return deriveMasterKeyWithPsk(engine, { ...params, pskKey32, pskFlags });
    } finally {
      pskKey32.fill(0);
    }
  };
}

function buildChunkNonceAndAad(noncePrefix, headerHash, chunkIdx, finalFlag, ptLen) {
  const nonce = new Uint8Array(12);
  nonce.set(noncePrefix, 0);
  writeU64LE(nonce, 4, chunkIdx);

  const aad = new Uint8Array(45);
  aad.set(headerHash, 0);
  writeU64LE(aad, 32, chunkIdx);
  aad[40] = finalFlag & 0xff;
  writeU32LE(aad, 41, ptLen);
  return { nonce, aad };
}

/**
 * Encrypts plaintext into a PIVAULT1 Suite 0x0106 container mixing X25519 + ML-KEM-1024
 * + pi-HQC-256 + 4th-layer PSK/passphrase inside the SHA3-512 combiner.
 */
export async function pivaultEncryptWithPsk(pubBytes, plaintextBytes, pskOptions, options = {}) {
  const C = PIVAULT_V2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine ?? pskOptions?.cryptoEngine);
  const pt = plaintextBytes instanceof Uint8Array ? plaintextBytes : new Uint8Array(plaintextBytes);
  const pub = engine.pivaultParsePub(pubBytes);
  const fileSalt = engine.randomBytes(C.FILE_SALT_BYTES);

  const { pskFlags, pskKey32, kdfInfo } = await derivePskKey(pskOptions, pub.pkHash, fileSalt, null, engine);
  const xEph = engine.x25519KeyGen();
  const ctX25519 = xEph.pk;
  const ssX25519 = engine.x25519ScalarMult(xEph.sk, pub.pkX25519);
  xEph.sk.fill(0);
  if (isAllZero(ssX25519)) {
    pskKey32.fill(0);
    throw new Error('X25519 low-order public key rejected');
  }
  const ml = engine.mlkem1024Encaps(pub.pkMlkem);
  const hq = engine.pihqcEncaps(256, pub.ekPihqc);

  let master64;
  try {
    master64 = deriveMasterKeyWithPsk(engine, {
      ssX25519,
      ssMlkem: ml.ss,
      ssPihqc: hq.ss,
      pskKey32,
      ctX25519,
      ctMlkem: ml.ct,
      ctPihqc: hq.ct,
      pkHash: pub.pkHash,
      fileSalt,
      pskFlags,
    });
  } finally {
    pskKey32.fill(0);
    ssX25519.fill(0);
    ml.ss.fill(0);
    hq.ss.fill(0);
  }

  const aeadKey = new Uint8Array(master64.subarray(0, 32));
  const noncePrefix = new Uint8Array(master64.subarray(32, 36));
  master64.fill(0);

  const hdr = new Uint8Array(C.HDR_TOTAL_BYTES);
  hdr.set(engine.asciiBytes(C.FILE_MAGIC), 0);
  writeU16LE(hdr, 8, C.VERSION);
  writeU16LE(hdr, 10, C.SUITE_TRIPLE_L5_PSK);
  writeU32LE(hdr, 12, C.CHUNK_SIZE);
  hdr.set(pub.pkHash, 16);
  hdr.set(fileSalt, 48);
  writeU32LE(hdr, 64, 32);
  writeU32LE(hdr, 68, 1568);
  writeU32LE(hdr, 72, 17975);
  writeU32LE(hdr, 76, pskFlags);
  hdr.set(ctX25519, 80);
  hdr.set(ml.ct, 112);
  hdr.set(hq.ct, 1680);

  const headerHash = engine.sha3_256(hdr);
  const aead = await engine.createAes256GcmContext(aeadKey, Boolean(options.forcePureJsGcm));
  aeadKey.fill(0);

  const totalChunks = pt.length === 0 ? 1 : Math.ceil(pt.length / C.CHUNK_SIZE);
  const out = new Uint8Array(C.HDR_TOTAL_BYTES + pt.length + totalChunks * (5 + C.TAG_BYTES));
  out.set(hdr, 0);

  let outOff = C.HDR_TOTAL_BYTES;
  try {
    for (let chunkIdx = 0; chunkIdx < totalChunks; chunkIdx++) {
      const start = chunkIdx * C.CHUNK_SIZE;
      const end = Math.min(pt.length, start + C.CHUNK_SIZE);
      const curLen = end - start;
      const finalFlag = chunkIdx === totalChunks - 1 ? 1 : 0;
      const { nonce, aad } = buildChunkNonceAndAad(noncePrefix, headerHash, chunkIdx, finalFlag, curLen);
      const ctWithTag = await aead.encryptChunk(nonce, aad, pt.subarray(start, end));
      writeU32LE(out, outOff, curLen);
      out[outOff + 4] = finalFlag;
      outOff += 5;
      out.set(ctWithTag, outOff);
      outOff += ctWithTag.length;
    }
  } finally {
    noncePrefix.fill(0);
  }

  return {
    sealedBytes: out,
    suiteId: C.SUITE_TRIPLE_L5_PSK,
    pskFlags,
    kdfInfo,
    chunks: totalChunks,
    headerBytes: C.HDR_TOTAL_BYTES,
    plaintextBytes: pt.length,
    headerSha3_256: engine.bytesToHex(headerHash),
    headerSha256: await sha256Hex(hdr),
    recipientFingerprint: pub.fingerprint,
  };
}

/**
 * Decrypts a PIVAULT1 Suite 0x0106 (4th-layer PSK) container or delegates cleanly to
 * standard Suite 0x0105 pivaultDecrypt() when suiteId === 0x0105 and allowLegacyV1 is true.
 */
export async function pivaultDecryptWithPsk(secBytes, containerBytes, pskOptions, options = {}) {
  const C = PIVAULT_V2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine ?? pskOptions?.cryptoEngine);
  const ctFile = containerBytes instanceof Uint8Array ? containerBytes : new Uint8Array(containerBytes);
  if (ctFile.length < C.HDR_TOTAL_BYTES) {
    throw new Error('Truncated pi-vault container header');
  }

  const hdr = ctFile.subarray(0, C.HDR_TOTAL_BYTES);
  const suiteId = readU16LE(hdr, 10);
  if (suiteId === C.SUITE_TRIPLE_L5) {
    if (options.requirePsk === true) {
      throw new Error('Downgrade rejected: container is Suite 0x0105 (no PSK), but requirePsk=true');
    }
    return engine.pivaultDecrypt(secBytes, ctFile, options);
  }

  const sec = engine.pivaultParseSec(secBytes);
  const version = readU16LE(hdr, 8);
  const chunkSize = readU32LE(hdr, 12);
  const hdrPkHash = hdr.subarray(16, 48);
  const fileSalt = hdr.subarray(48, 64);
  const ctXLen = readU32LE(hdr, 64);
  const ctMLen = readU32LE(hdr, 68);
  const ctHLen = readU32LE(hdr, 72);
  const pskFlags = readU32LE(hdr, 76);

  if (
    !engine.ctMemEq(hdr.subarray(0, 8), engine.asciiBytes(C.FILE_MAGIC)) ||
    version !== C.VERSION ||
    suiteId !== C.SUITE_TRIPLE_L5_PSK ||
    chunkSize === 0 ||
    chunkSize > 16 * 1024 * 1024 ||
    ctXLen !== 32 ||
    ctMLen !== 1568 ||
    ctHLen !== 17975
  ) {
    throw new Error('Invalid or unsupported Suite 0x0106 container header');
  }
  if (!engine.ctMemEq(hdrPkHash, sec.pkHash)) {
    throw new Error('Recipient key fingerprint mismatch');
  }

  const ctX25519 = hdr.subarray(80, 112);
  const ctMlkem = hdr.subarray(112, 1680);
  const ctPihqc = hdr.subarray(1680, 19655);
  const headerHash = engine.sha3_256(hdr);

  const { pskKey32, kdfInfo } = await derivePskKey(pskOptions, sec.pkHash, fileSalt, pskFlags, engine);
  const ssX25519 = engine.x25519ScalarMult(sec.skX25519, ctX25519);
  if (isAllZero(ssX25519)) {
    pskKey32.fill(0);
    throw new Error('X25519 decapsulation rejected low-order ephemeral point');
  }
  const ssMlkem = engine.mlkem1024Decaps(ctMlkem, sec.skMlkem);
  const ssPihqc = engine.pihqcDecaps(256, ctPihqc, sec.dkPihqc);

  let master64;
  try {
    master64 = deriveMasterKeyWithPsk(engine, {
      ssX25519,
      ssMlkem,
      ssPihqc,
      pskKey32,
      ctX25519,
      ctMlkem,
      ctPihqc,
      pkHash: sec.pkHash,
      fileSalt,
      pskFlags,
    });
  } finally {
    pskKey32.fill(0);
    ssX25519.fill(0);
    ssMlkem.fill(0);
    ssPihqc.fill(0);
  }

  const aeadKey = new Uint8Array(master64.subarray(0, 32));
  const noncePrefix = new Uint8Array(master64.subarray(32, 36));
  master64.fill(0);

  const aead = await engine.createAes256GcmContext(aeadKey, Boolean(options.forcePureJsGcm));
  aeadKey.fill(0);

  let off = C.HDR_TOTAL_BYTES;
  let chunkIdx = 0;
  let sawFinal = false;
  const ptChunks = [];
  let totalPt = 0;

  try {
    while (true) {
      if (off + 5 > ctFile.length) {
        throw new Error('Authentication failed: truncated stream before final chunk');
      }
      const ptLen = readU32LE(ctFile, off);
      const finalFlag = ctFile[off + 4];
      off += 5;
      if (ptLen > chunkSize || finalFlag > 1 || off + ptLen + C.TAG_BYTES > ctFile.length) {
        throw new Error('Authentication failed: corrupted chunk framing');
      }
      const ctWithTag = ctFile.subarray(off, off + ptLen + C.TAG_BYTES);
      off += ptLen + C.TAG_BYTES;
      const { nonce, aad } = buildChunkNonceAndAad(noncePrefix, headerHash, chunkIdx, finalFlag, ptLen);
      let ptChunk;
      try {
        ptChunk = await aead.decryptChunk(nonce, aad, ctWithTag);
      } catch {
        throw new Error(
          `AEAD TAG VERIFICATION FAILED at chunk ${chunkIdx} (wrong PSK, tampered header/flags, or wrong key)`
        );
      }
      ptChunks.push(ptChunk);
      totalPt += ptChunk.length;
      chunkIdx++;
      if (finalFlag === 1) {
        if (off !== ctFile.length) {
          throw new Error('Authentication failed: trailing unauthenticated data after final chunk');
        }
        sawFinal = true;
        break;
      }
    }
  } finally {
    noncePrefix.fill(0);
  }

  if (!sawFinal) throw new Error('Authentication failed: missing final chunk');

  const plaintext = new Uint8Array(totalPt);
  for (let dst = 0, i = 0; i < ptChunks.length; dst += ptChunks[i++].length) {
    plaintext.set(ptChunks[i], dst);
  }

  return {
    plaintext,
    suiteId: C.SUITE_TRIPLE_L5_PSK,
    pskFlags,
    kdfInfo,
    chunks: chunkIdx,
    plaintextBytes: totalPt,
    headerSha3_256: engine.bytesToHex(headerHash),
    recipientFingerprint: sec.fingerprint,
  };
}

// ---------------------------------------------------------------------------
// 2. PIVAULT-RECEIPT-V1: Canonical JSON, Hybrid Ed25519 + ML-DSA-87 Receipts
// ---------------------------------------------------------------------------

export function canonicalizeJson(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Non-finite number in canonical JSON');
    return JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map((v) => (v === undefined ? 'null' : canonicalizeJson(v))).join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',') + '}';
  }
  throw new TypeError(`Unsupported type in canonical JSON: ${t}`);
}

export function buildReceiptTranscript(body) {
  return ENC.encode(`${PIVAULT_V2_CONSTANTS.RECEIPT_VERSION}\x00${canonicalizeJson(body)}`);
}

let cachedNativeMlDsa = undefined;

async function getNativeNodeMlDsaProvider() {
  if (cachedNativeMlDsa !== undefined) return cachedNativeMlDsa;
  try {
    // Dynamic specifier keeps bundlers/browsers from statically requiring node:crypto
    const modName = 'node:' + 'crypto';
    const nodeCrypto = await import(modName);
    if (typeof nodeCrypto.generateKeyPairSync !== 'function') {
      cachedNativeMlDsa = null;
      return null;
    }
    // Probe ML-DSA-87 availability (Node 26+ / OpenSSL 3.5+)
    const probe = nodeCrypto.generateKeyPairSync('ml-dsa-87');
    if (!probe?.publicKey || !probe?.privateKey) {
      cachedNativeMlDsa = null;
      return null;
    }
    cachedNativeMlDsa = {
      name: 'node-native-fips204-ml-dsa-87',
      async keyGen() {
        const kp = nodeCrypto.generateKeyPairSync('ml-dsa-87');
        const spkiDer = new Uint8Array(kp.publicKey.export({ type: 'spki', format: 'der' }));
        const pkcs8Der = new Uint8Array(kp.privateKey.export({ type: 'pkcs8', format: 'der' }));
        const rawPk = spkiDer.subarray(spkiDer.byteLength - PIVAULT_V2_CONSTANTS.MLDSA87_RAW_PK_BYTES);
        return {
          rawPk: new Uint8Array(rawPk),
          privateKeyHandle: pkcs8Der,
        };
      },
      async sign(messageBytes, privateKeyHandle) {
        const keyObj = nodeCrypto.createPrivateKey({
          key: Buffer.from(privateKeyHandle),
          format: 'der',
          type: 'pkcs8',
        });
        return new Uint8Array(nodeCrypto.sign(null, Buffer.from(messageBytes), keyObj));
      },
      async verify(messageBytes, rawPk, sigBytes) {
        if (!(rawPk instanceof Uint8Array) || rawPk.byteLength !== PIVAULT_V2_CONSTANTS.MLDSA87_RAW_PK_BYTES) {
          return false;
        }
        if (!(sigBytes instanceof Uint8Array) || sigBytes.byteLength !== PIVAULT_V2_CONSTANTS.MLDSA87_SIG_BYTES) {
          return false;
        }
        const spki = new Uint8Array(MLDSA87_SPKI_PREFIX.byteLength + rawPk.byteLength);
        spki.set(MLDSA87_SPKI_PREFIX, 0);
        spki.set(rawPk, MLDSA87_SPKI_PREFIX.byteLength);
        const pubObj = nodeCrypto.createPublicKey({
          key: Buffer.from(spki),
          format: 'der',
          type: 'spki',
        });
        return Boolean(nodeCrypto.verify(null, Buffer.from(messageBytes), pubObj, Buffer.from(sigBytes)));
      },
    };
    return cachedNativeMlDsa;
  } catch {
    cachedNativeMlDsa = null;
    return null;
  }
}

async function resolveMlDsaProvider(explicit) {
  if (explicit) return explicit;
  return getNativeNodeMlDsaProvider();
}

export async function computeSignerKeyId(ed25519RawPk, mlDsa87RawPk = null, engineOverride = null) {
  const engine = await loadCryptoEngine(engineOverride);
  const h = engine.createSha3_256()
    .absorb(engine.asciiBytes(PIVAULT_V2_CONSTANTS.SENDER_ID_DOMAIN))
    .absorb(ed25519RawPk);
  if (mlDsa87RawPk && mlDsa87RawPk.byteLength > 0) {
    h.absorb(mlDsa87RawPk);
  }
  return engine.bytesToHex(h.finalize().squeeze(32));
}

/**
 * Generates a hybrid Ed25519 + NIST FIPS 204 ML-DSA-87 signing identity keypair.
 * Falls back cleanly to Ed25519-only ONLY when allowEd25519Only === true and no
 * ML-DSA-87 provider is available in the runtime.
 */
export async function generateHybridIdentityKeypair(options = {}) {
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const edKp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const edRawPk = new Uint8Array(await crypto.subtle.exportKey('raw', edKp.publicKey));
  const edPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', edKp.privateKey));

  const mlProvider = options.ed25519Only ? null : await resolveMlDsaProvider(options.mlDsaProvider);
  if (!mlProvider && !options.ed25519Only && options.allowEd25519Only !== true) {
    throw new Error(
      'ML-DSA-87 provider unavailable in this runtime; supply mlDsaProvider or pass allowEd25519Only: true'
    );
  }

  let mlKeys = null;
  if (mlProvider) {
    mlKeys = await mlProvider.keyGen();
  }

  const sigMode = mlKeys ? 'ed25519+ml-dsa-87' : 'ed25519';
  const signerKeyId = await computeSignerKeyId(edRawPk, mlKeys?.rawPk ?? null, engine);

  return {
    sigMode,
    postQuantumSigned: Boolean(mlKeys),
    signerKeyId,
    publicKeyBundle: {
      sigMode,
      signerKeyId,
      ed25519: base64UrlEncode(edRawPk),
      ...(mlKeys ? { mlDsa87: base64UrlEncode(mlKeys.rawPk) } : {}),
    },
    privateKeys: {
      ed25519Pkcs8: edPkcs8,
      ed25519Key: edKp.privateKey,
      mlDsa87Private: mlKeys?.privateKeyHandle ?? null,
    },
  };
}

async function signReceiptBody(body, identityKeypair, options = {}) {
  const transcript = buildReceiptTranscript(body);
  const edSig = new Uint8Array(
    await crypto.subtle.sign('Ed25519', identityKeypair.privateKeys.ed25519Key, transcript)
  );

  let mlSig = null;
  if (identityKeypair.sigMode === 'ed25519+ml-dsa-87') {
    const mlProvider = await resolveMlDsaProvider(options.mlDsaProvider);
    if (!mlProvider) throw new Error('ML-DSA-87 provider required to sign hybrid receipt');
    mlSig = await mlProvider.sign(transcript, identityKeypair.privateKeys.mlDsa87Private);
  }

  return {
    version: PIVAULT_V2_CONSTANTS.RECEIPT_VERSION,
    body,
    signature: {
      sigMode: identityKeypair.sigMode,
      postQuantumSigned: identityKeypair.sigMode === 'ed25519+ml-dsa-87',
      signerKeyId: identityKeypair.signerKeyId,
      publicKeys: {
        ed25519: identityKeypair.publicKeyBundle.ed25519,
        ...(identityKeypair.publicKeyBundle.mlDsa87
          ? { mlDsa87: identityKeypair.publicKeyBundle.mlDsa87 }
          : {}),
      },
      ed25519Sig: base64UrlEncode(edSig),
      ...(mlSig ? { mlDsa87Sig: base64UrlEncode(mlSig) } : {}),
    },
  };
}

async function verifyReceiptSignature(receipt, options = {}) {
  const engine = await loadCryptoEngine(options.cryptoEngine);
  if (!receipt || typeof receipt !== 'object') {
    return { valid: false, reason: 'Receipt must be an object' };
  }
  if (receipt.version !== PIVAULT_V2_CONSTANTS.RECEIPT_VERSION) {
    return { valid: false, reason: `Unsupported receipt version: ${String(receipt.version)}` };
  }
  const { body, signature } = receipt;
  if (!body || typeof body !== 'object' || !signature || typeof signature !== 'object') {
    return { valid: false, reason: 'Receipt missing body or signature' };
  }

  const sigMode = signature.sigMode;
  if (sigMode !== 'ed25519+ml-dsa-87' && sigMode !== 'ed25519') {
    return { valid: false, reason: `Unsupported sigMode: ${String(sigMode)}` };
  }
  if (options.requirePostQuantum === true && sigMode !== 'ed25519+ml-dsa-87') {
    return { valid: false, reason: 'Policy requires hybrid post-quantum signature (ed25519+ml-dsa-87)' };
  }

  let edRawPk;
  let edSigBytes;
  let mlRawPk = null;
  let mlSigBytes = null;
  try {
    edRawPk = base64UrlDecode(signature.publicKeys?.ed25519);
    edSigBytes = base64UrlDecode(signature.ed25519Sig);
    if (sigMode === 'ed25519+ml-dsa-87') {
      mlRawPk = base64UrlDecode(signature.publicKeys?.mlDsa87);
      mlSigBytes = base64UrlDecode(signature.mlDsa87Sig);
    }
  } catch (e) {
    return { valid: false, reason: `Malformed signature/key encoding: ${e.message}` };
  }

  if (edRawPk.byteLength !== PIVAULT_V2_CONSTANTS.ED25519_RAW_PK_BYTES) {
    return { valid: false, reason: 'Invalid Ed25519 public key length' };
  }
  if (edSigBytes.byteLength !== PIVAULT_V2_CONSTANTS.ED25519_SIG_BYTES) {
    return { valid: false, reason: 'Invalid Ed25519 signature length' };
  }

  const computedKeyId = await computeSignerKeyId(edRawPk, mlRawPk, engine);
  if (computedKeyId !== signature.signerKeyId) {
    return { valid: false, reason: 'signerKeyId does not match SHA3-256 of embedded public keys' };
  }

  if (options.expectedSignerKeyId && options.expectedSignerKeyId !== computedKeyId) {
    return { valid: false, reason: 'Signer key ID does not match expected pinned identity' };
  }
  if (options.expectedPublicKeyBundle) {
    if (options.expectedPublicKeyBundle.ed25519 !== signature.publicKeys?.ed25519) {
      return { valid: false, reason: 'Ed25519 public key does not match expected bundle' };
    }
    if (
      options.expectedPublicKeyBundle.mlDsa87 &&
      options.expectedPublicKeyBundle.mlDsa87 !== signature.publicKeys?.mlDsa87
    ) {
      return { valid: false, reason: 'ML-DSA-87 public key does not match expected bundle' };
    }
  }

  const transcript = buildReceiptTranscript(body);

  // 1. Verify Ed25519 signature via WebCrypto
  let edValid = false;
  try {
    const edKey = await crypto.subtle.importKey('raw', edRawPk, 'Ed25519', false, ['verify']);
    edValid = await crypto.subtle.verify('Ed25519', edKey, edSigBytes, transcript);
  } catch {
    edValid = false;
  }
  if (!edValid) {
    return { valid: false, reason: 'Ed25519 signature verification failed' };
  }

  // 2. Verify ML-DSA-87 signature when in hybrid PQ mode
  let mlValid = null;
  if (sigMode === 'ed25519+ml-dsa-87') {
    const mlProvider = await resolveMlDsaProvider(options.mlDsaProvider);
    if (!mlProvider) {
      return {
        valid: false,
        reason: 'Hybrid receipt carries ML-DSA-87 signature but no ML-DSA-87 verifier is available in this runtime',
      };
    }
    mlValid = await mlProvider.verify(transcript, mlRawPk, mlSigBytes);
    if (!mlValid) {
      return { valid: false, reason: 'ML-DSA-87 post-quantum signature verification failed' };
    }
  }

  return {
    valid: true,
    sigMode,
    postQuantumVerified: sigMode === 'ed25519+ml-dsa-87' && mlValid === true,
    ed25519Verified: true,
    mlDsa87Verified: mlValid,
    signerKeyId: computedKeyId,
  };
}

/**
 * Creates a cryptographically signed Seal Receipt binding sender identity to a
 * specific .pivault container (Header SHA3-256, Header SHA-256, Ciphertext SHA3-256,
 * recipient fingerprint, suiteId, byte length, and UTC timestamp).
 */
export async function signSealReceipt({
  containerBytes,
  identityKeypair,
  sealedAtUtc = new Date().toISOString(),
  blobId,
  dropHandle,
  itemId,
  cryptoEngine,
  mlDsaProvider,
}) {
  const C = PIVAULT_V2_CONSTANTS;
  const engine = await loadCryptoEngine(cryptoEngine);
  const ct = containerBytes instanceof Uint8Array ? containerBytes : new Uint8Array(containerBytes);
  if (ct.byteLength < C.HDR_TOTAL_BYTES + 21) {
    throw new Error('Cannot sign seal receipt for truncated .pivault container');
  }
  const hdr = ct.subarray(0, C.HDR_TOTAL_BYTES);
  if (!engine.ctMemEq(hdr.subarray(0, 8), engine.asciiBytes(C.FILE_MAGIC))) {
    throw new Error('Input container is not a valid PIVAULT1 file');
  }

  const suiteId = readU16LE(hdr, 10);
  const recipientFingerprint = engine.bytesToHex(hdr.subarray(16, 48));
  const headerSha3_256 = engine.bytesToHex(engine.sha3_256(hdr));
  const headerSha256 = await sha256Hex(hdr);
  const ciphertextSha3_256 = engine.bytesToHex(engine.sha3_256(ct));

  const body = {
    kind: 'seal',
    suiteId,
    headerSha3_256,
    headerSha256,
    ciphertextSha3_256,
    recipientFingerprint,
    bytes: ct.byteLength,
    sealedAtUtc,
    ...(blobId ? { blobId } : {}),
    ...(dropHandle ? { dropHandle } : {}),
    ...(itemId ? { itemId } : {}),
  };

  return signReceiptBody(body, identityKeypair, { mlDsaProvider });
}

/**
 * Verifies a detached Seal Receipt (signature + exact cryptographic binding to
 * containerBytes when provided).
 */
export async function verifySealReceipt(receipt, options = {}) {
  const sigCheck = await verifyReceiptSignature(receipt, options);
  if (!sigCheck.valid) return sigCheck;
  if (receipt.body.kind !== 'seal') {
    return { valid: false, reason: `Expected seal receipt, got kind '${String(receipt.body.kind)}'` };
  }

  if (options.containerBytes) {
    const engine = await loadCryptoEngine(options.cryptoEngine);
    const ct =
      options.containerBytes instanceof Uint8Array
        ? options.containerBytes
        : new Uint8Array(options.containerBytes);
    if (ct.byteLength < PIVAULT_V2_CONSTANTS.HDR_TOTAL_BYTES + 21) {
      return { valid: false, reason: 'Container too short to verify against seal receipt' };
    }
    const hdr = ct.subarray(0, PIVAULT_V2_CONSTANTS.HDR_TOTAL_BYTES);
    const actualHeaderSha3 = engine.bytesToHex(engine.sha3_256(hdr));
    const actualHeaderSha256 = await sha256Hex(hdr);
    const actualCtSha3 = engine.bytesToHex(engine.sha3_256(ct));
    const actualRecipient = engine.bytesToHex(hdr.subarray(16, 48));
    const actualSuite = readU16LE(hdr, 10);

    if (receipt.body.headerSha3_256 !== actualHeaderSha3) {
      return { valid: false, reason: 'Container Header SHA3-256 does not match signed seal receipt' };
    }
    if (receipt.body.headerSha256 !== actualHeaderSha256) {
      return { valid: false, reason: 'Container Header SHA-256 does not match signed seal receipt' };
    }
    if (receipt.body.ciphertextSha3_256 !== actualCtSha3) {
      return { valid: false, reason: 'Container full Ciphertext SHA3-256 does not match signed seal receipt' };
    }
    if (receipt.body.recipientFingerprint !== actualRecipient) {
      return { valid: false, reason: 'Container recipient fingerprint does not match seal receipt' };
    }
    if (receipt.body.suiteId !== actualSuite || receipt.body.bytes !== ct.byteLength) {
      return { valid: false, reason: 'Container suiteId or byte length does not match seal receipt' };
    }
  }

  return {
    ...sigCheck,
    kind: 'seal',
    headerSha3_256: receipt.body.headerSha3_256,
    recipientFingerprint: receipt.body.recipientFingerprint,
    sealedAtUtc: receipt.body.sealedAtUtc,
  };
}

export async function computeBurnProofToken({ blobId, headerSha256, burnedAtUtc, burnProofNonce }) {
  return sha256Hex(`pivault-burn-v1:${blobId}:${headerSha256}:${burnedAtUtc}:${burnProofNonce}`);
}

/**
 * Issues a cryptographically signed Burn Receipt attesting to R2 ciphertext deletion.
 */
export async function issueBurnReceipt({
  blobId,
  headerSha256,
  headerSha3_256,
  bytes,
  burnReason,
  burnedAtUtc = new Date().toISOString(),
  r2Region = 'WEUR',
  serverKeypair,
  mlDsaProvider,
}) {
  const allowedReasons = new Set(['exhausted', 'delete_token', 'owner_burn', 'inbox_burn', 'expired']);
  if (!allowedReasons.has(burnReason)) {
    throw new Error(`Invalid burnReason: ${burnReason}`);
  }
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const burnProofNonce = base64UrlEncode(nonceBytes);
  const burnProofToken = await computeBurnProofToken({
    blobId,
    headerSha256,
    burnedAtUtc,
    burnProofNonce,
  });

  const body = {
    kind: 'burn',
    blobId,
    headerSha256,
    ...(headerSha3_256 ? { headerSha3_256 } : {}),
    bytes,
    burnReason,
    burnedAtUtc,
    r2Region,
    burnProofNonce,
    burnProofToken,
    serverKeyId: serverKeypair.signerKeyId,
  };

  return signReceiptBody(body, serverKeypair, { mlDsaProvider });
}

/**
 * Verifies a server-issued Burn Receipt (hybrid signature + burnProofToken derivation +
 * expected blobId / headerSha256 / pinned server key checks).
 */
export async function verifyBurnReceipt(receipt, options = {}) {
  const sigCheck = await verifyReceiptSignature(receipt, options);
  if (!sigCheck.valid) return sigCheck;
  if (receipt.body.kind !== 'burn') {
    return { valid: false, reason: `Expected burn receipt, got kind '${String(receipt.body.kind)}'` };
  }
  if (receipt.body.serverKeyId !== sigCheck.signerKeyId) {
    return { valid: false, reason: 'body.serverKeyId does not match signature.signerKeyId' };
  }
  if (options.expectedBlobId && receipt.body.blobId !== options.expectedBlobId) {
    return { valid: false, reason: 'Burn receipt blobId mismatch' };
  }
  if (options.expectedHeaderSha256 && receipt.body.headerSha256 !== options.expectedHeaderSha256) {
    return { valid: false, reason: 'Burn receipt headerSha256 mismatch' };
  }

  const expectedToken = await computeBurnProofToken({
    blobId: receipt.body.blobId,
    headerSha256: receipt.body.headerSha256,
    burnedAtUtc: receipt.body.burnedAtUtc,
    burnProofNonce: receipt.body.burnProofNonce,
  });
  if (expectedToken !== receipt.body.burnProofToken) {
    return { valid: false, reason: 'burnProofToken recomputation mismatch (tampered burn fields)' };
  }

  return {
    ...sigCheck,
    kind: 'burn',
    blobId: receipt.body.blobId,
    burnReason: receipt.body.burnReason,
    burnedAtUtc: receipt.body.burnedAtUtc,
    burnProofToken: receipt.body.burnProofToken,
  };
}
