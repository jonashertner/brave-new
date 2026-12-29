/**
 * brave.new v1.0.0 Permanent Protocol Module: PIVAULT2 & PIVSENC2 (5-Family Sovereign Default)
 *
 * Implements the frozen PIVAULT2 container format:
 *   - 3-Family Default:    0x0201 (0x0007) / 0x0202 (0x0047): X25519 + ML-KEM-1024 + pi-HQC-256 (+ PSK)
 *   - 3-Family BSI-384+:   0x0203 (0x000E) / 0x0204 (0x004E): X448 + ML-KEM-1024 + pi-HQC-256 (+ PSK)
 *   - 4-Family BSI-384+:   0x0207 (0x000F) / 0x0208 (0x004F): X25519 + ML-KEM-1024 + pi-HQC-256 + X448 (+ PSK)
 * Plus PIVPUB02 / PIVSEC02 / PIVAULT-SEED-V2, PIVSENC2 (.sec Argon2id + CMT-4 wrapping),
 * and 100% decrypt parity with legacy PIVAULT1 (0x0105 / 0x0106) and PIVSENC1.
 *
 * Zero external npm dependencies. Runs identically in browsers and Node.js.
 */

const ENC = new TextEncoder();

export const ARGON2ID_PROFILES = Object.freeze({
  1: Object.freeze({
    id: 1,
    name: 'interactive',
    memoryKiB: 65536,
    timeCost: 3,
    parallelism: 1,
    tagLength: 32,
  }),
  2: Object.freeze({
    id: 2,
    name: 'archival',
    memoryKiB: 262144,
    timeCost: 4,
    parallelism: 1,
    tagLength: 32,
  }),
});

let cachedArgon2id = null;
async function loadArgon2id() {
  if (cachedArgon2id) return cachedArgon2id;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_ARGON2ID__) {
    cachedArgon2id = globalThis.__BRAVE_NEW_ARGON2ID__;
    return cachedArgon2id;
  }
  for (const spec of ['./argon2id.mjs', './argon2id.js']) {
    try { cachedArgon2id = await import(spec); return cachedArgon2id; } catch {}
  }
  throw new Error('Unable to locate argon2id module');
}

let cachedX448 = null;
export async function loadX448(explicit = null) {
  if (explicit) return explicit;
  if (cachedX448) return cachedX448;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_X448__) {
    cachedX448 = globalThis.__BRAVE_NEW_X448__;
    return cachedX448;
  }
  for (const spec of ['./x448.mjs', './x448.js']) {
    try { cachedX448 = await import(spec); return cachedX448; } catch {}
  }
  throw new Error('Unable to locate x448 module');
}

let cachedFrodo = null;
export async function loadFrodo(explicit = null) {
  if (explicit) return explicit;
  if (cachedFrodo) return cachedFrodo;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_FRODO1344__) {
    cachedFrodo = globalThis.__BRAVE_NEW_FRODO1344__;
    return cachedFrodo;
  }
  for (const spec of ['./frodokem1344.mjs', './frodokem1344.js']) {
    try { cachedFrodo = await import(spec); return cachedFrodo; } catch {}
  }
  throw new Error('Unable to locate frodokem1344 module');
}

async function dualHash512Bytes(engine, domStr, payloadBytes) {
  const dom = engine.asciiBytes(domStr);
  const full = new Uint8Array(dom.byteLength + payloadBytes.byteLength);
  full.set(dom, 0);
  full.set(payloadBytes, dom.byteLength);
  try {
    const hSha2 = new Uint8Array(await crypto.subtle.digest('SHA-512', full));
    const hSha3 = engine.sha3_512(full);
    const out = new Uint8Array(64);
    for (let i = 0; i < 64; i++) out[i] = hSha2[i] ^ hSha3[i];
    hSha2.fill(0);
    hSha3.fill(0);
    return out;
  } finally {
    full.fill(0);
  }
}

// ===========================================================================
// 1. Post-Dec-2026 Crypto-Agility Suite Registry (16-Bit Bitmap)
// ===========================================================================

export const SUITE_BITS = Object.freeze({
  X25519: 0x0001,            // RFC 7748 Curve25519 ECDH (classical 255-bit)
  ML_KEM_1024: 0x0002,       // NIST FIPS 203 Module-LWE KEM (Category 5)
  PI_HQC_256: 0x0004,        // Lean 4-verified permutation-hardened HQC code-based KEM
  X448: 0x0008,              // RFC 7748 Curve448 ECDH (>= 384-bit classical, BSI Dec 2026)
  HQC_256_FIPS207: 0x0010,   // Reserved slot for finalized NIST FIPS 207 HQC-256
  FRODOKEM_1344: 0x0020,     // ISO/IEC 18033-2 / BSI / ANSSI FrodoKEM-1344-SHAKE unstructured LWE
  FRODOKEM_1344_AES: 0x0020, // Backward-compatible alias for bit 0x0020
  PSK_ARGON2ID: 0x0040,      // Optional symmetric/passphrase armor layer
});

export const KNOWN_SUITE_BITMASK =
  SUITE_BITS.X25519 |
  SUITE_BITS.ML_KEM_1024 |
  SUITE_BITS.PI_HQC_256 |
  SUITE_BITS.X448 |
  SUITE_BITS.HQC_256_FIPS207 |
  SUITE_BITS.FRODOKEM_1344_AES |
  SUITE_BITS.PSK_ARGON2ID;

export const PQ_KEM_BITMASK =
  SUITE_BITS.ML_KEM_1024 |
  SUITE_BITS.PI_HQC_256 |
  SUITE_BITS.HQC_256_FIPS207 |
  SUITE_BITS.FRODOKEM_1344_AES;

export const ALGORITHM_REGISTRY = Object.freeze([
  Object.freeze({
    bit: SUITE_BITS.X25519,
    name: 'X25519',
    standard: 'RFC 7748',
    family: 'classical-ecdh',
    kind: 'kem',
    pkBytes: 32,
    skBytes: 32,
    ctBytes: 32,
    ssBytes: 32,
    status: 'active',
  }),
  Object.freeze({
    bit: SUITE_BITS.ML_KEM_1024,
    name: 'ML-KEM-1024',
    standard: 'NIST FIPS 203',
    family: 'structured-lattice-mlwe',
    kind: 'kem',
    pkBytes: 1568,
    skBytes: 3168,
    ctBytes: 1568,
    ssBytes: 32,
    status: 'active',
  }),
  Object.freeze({
    bit: SUITE_BITS.PI_HQC_256,
    name: 'pi-HQC-256',
    standard: 'Lean 4 verified pi-HQC',
    family: 'code-based-quasi-cyclic',
    kind: 'kem',
    pkBytes: 12391,
    skBytes: 12455,
    ctBytes: 17975,
    ssBytes: 32,
    status: 'active',
  }),
  Object.freeze({
    bit: SUITE_BITS.X448,
    name: 'X448',
    standard: 'RFC 7748 / BSI TR-02102 Dec 2026',
    family: 'classical-ecdh-384plus',
    kind: 'kem',
    pkBytes: 56,
    skBytes: 56,
    ctBytes: 56,
    ssBytes: 56,
    status: 'active',
  }),
  Object.freeze({
    bit: SUITE_BITS.HQC_256_FIPS207,
    name: 'HQC-256-FIPS207',
    standard: 'NIST FIPS 207 (pending)',
    family: 'code-based-quasi-cyclic',
    kind: 'kem',
    pkBytes: 7245,
    skBytes: 7285,
    ctBytes: 14421,
    ssBytes: 32,
    status: 'reserved',
  }),
  Object.freeze({
    bit: SUITE_BITS.FRODOKEM_1344,
    name: 'FrodoKEM-1344-SHAKE',
    standard: 'ISO/IEC 18033-2 / BSI / ANSSI',
    family: 'unstructured-lattice-lwe',
    kind: 'kem',
    pkBytes: 21520,
    skBytes: 43088,
    ctBytes: 21632,
    ssBytes: 32,
    status: 'active',
  }),
  Object.freeze({
    bit: SUITE_BITS.PSK_ARGON2ID,
    name: 'PSK-Argon2id',
    standard: 'RFC 9106',
    family: 'symmetric-memory-hard-kdf',
    kind: 'psk',
    pkBytes: 0,
    skBytes: 0,
    ctBytes: 0,
    ssBytes: 32,
    status: 'active',
  }),
]);

export const REGISTRY_BY_BIT = Object.freeze(
  Object.fromEntries(ALGORITHM_REGISTRY.map((entry) => [entry.bit, entry]))
);

export const PIVAULT2_CONSTANTS = Object.freeze({
  FILE_MAGIC_V2: 'PIVAULT2',
  FILE_MAGIC_V1: 'PIVAULT1',
  PUB_MAGIC_V2: 'PIVPUB02',
  SEC_MAGIC_V2: 'PIVSEC02',
  SEC_ENC_MAGIC_V2: 'PIVSENC2',
  SEC_ENC_MAGIC_V1: 'PIVSENC1',
  VERSION_V2: 2,
  SUITE_V1_ONLINE: 0x0105,
  SUITE_V1_PSK: 0x0106,
  SUITE_V2_ONLINE: 0x0201,
  SUITE_V2_ARMORED: 0x0202,
  SUITE_V2_BSI384_ONLINE: 0x0203,
  SUITE_V2_BSI384_ARMORED: 0x0204,
  SUITE_V2_FIPS207_SLOT: 0x0205,
  SUITE_V2_UNSTRUCTURED_LWE_SLOT: 0x0206,
  SUITE_V2_4FAM_ONLINE: 0x0207,
  SUITE_V2_4FAM_ARMORED: 0x0208,
  SUITE_V2_5FAM_ONLINE: 0x0209,
  SUITE_V2_5FAM_ARMORED: 0x020a,
  BITMAP_V2_ONLINE: SUITE_BITS.X25519 | SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256, // 0x0007
  BITMAP_V2_ARMORED:
    SUITE_BITS.X25519 | SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.PSK_ARGON2ID, // 0x0047
  BITMAP_V2_BSI384_ONLINE: SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.X448, // 0x000E
  BITMAP_V2_BSI384_ARMORED:
    SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.X448 | SUITE_BITS.PSK_ARGON2ID, // 0x004E
  BITMAP_V2_4FAM_ONLINE:
    SUITE_BITS.X25519 | SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.X448, // 0x000F
  BITMAP_V2_4FAM_ARMORED:
    SUITE_BITS.X25519 | SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.X448 | SUITE_BITS.PSK_ARGON2ID, // 0x004F
  BITMAP_V2_5FAM_ONLINE:
    SUITE_BITS.X25519 | SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.X448 | SUITE_BITS.FRODOKEM_1344, // 0x002F
  BITMAP_V2_5FAM_ARMORED:
    SUITE_BITS.X25519 | SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.X448 | SUITE_BITS.FRODOKEM_1344 | SUITE_BITS.PSK_ARGON2ID, // 0x006F
  PREAMBLE_BYTES: 128,
  KEM_ENTRY_HDR_BYTES: 6,
  V2_TRIPLE_HDR_BYTES: 128 + (6 + 32) + (6 + 1568) + (6 + 17975), // 19,721 B
  V2_4FAM_HDR_BYTES: 128 + (6 + 32) + (6 + 1568) + (6 + 17975) + (6 + 56), // 19,783 B
  V2_5FAM_HDR_BYTES: 128 + (6 + 32) + (6 + 1568) + (6 + 17975) + (6 + 56) + (6 + 21632), // 41,421 B
  CHUNK_SIZE: 65536,
  MAX_CHUNK_SIZE: 16 * 1024 * 1024,
  TAG_BYTES: 16,
  FILE_SALT_BYTES: 16,
  RTAG_BYTES: 32,
  CMT4_TAG_BYTES: 32,
  PSK_MODE_RAW32: 0x01,
  PSK_MODE_PBKDF2_SHA512: 0x02,
  PSK_MODE_ARGON2ID: 0x04,
  PSK_PBKDF2_UNIT: 10000,
  PSK_MIN_PBKDF2_UNITS: 60,
  PSK_MAX_PBKDF2_UNITS: 1000,
  PSK_DEFAULT_PBKDF2_ITERS: 600000,
  SEC_ENC_V2_HDR_BYTES: 76,
  SEC_ENC_V2_VERSION: 2,
  SEC_ENC_KDF_PBKDF2: 0x02,
  SEC_ENC_KDF_ARGON2ID: 0x04,
  SEC_ENC_MIN_PBKDF2_ITERS: 100000,
  SEC_ENC_MAX_PBKDF2_ITERS: 10000000,
  DOMAIN_PKHASH_V2: 'PIVAULT2-PKHASH',
  DOMAIN_X448_SK: 'PIVAULT2-X448-SK',
  DOMAIN_RTAG: 'PIVAULT2-RTAG',
  DOMAIN_COMBINER_ONLINE: 'pi-vault-v2|UNIVERSAL-KEM|AES-256-GCM',
  DOMAIN_COMBINER_ARMORED: 'pi-vault-v2|UNIVERSAL-KEM+PSK|AES-256-GCM',
  DOMAIN_PSK_SALT: 'PIVAULT2-PSK-SALT',
  DOMAIN_PSK_ARGON2ID_AD: 'PIVAULT2-PSK-ARGON2ID',
  DOMAIN_PSK_COMMIT: 'PIVAULT2-PSK-COMMIT',
  DOMAIN_CMT4_KEY: 'PIVAULT2-CMT4-KEY',
  DOMAIN_CMT4_TAG: 'PIVAULT2-CMT4-TAG',
  DOMAIN_SEC_KDF_AD: 'PIVSENC2-KDF',
  DOMAIN_SEC_KEY: 'PIVSENC2-KEY',
  DOMAIN_SEC_CMT4: 'PIVSENC2-CMT4',
});

const ACTIVE_KEMS_MASK =
  SUITE_BITS.X25519 | SUITE_BITS.ML_KEM_1024 | SUITE_BITS.PI_HQC_256 | SUITE_BITS.X448 | SUITE_BITS.FRODOKEM_1344;

// ===========================================================================
// 2. Engine Loader & Binary Helpers
// ===========================================================================

let cachedEngine = null;
let cachedV1Ext = null;

export async function loadCryptoEngine(explicit = null) {
  if (explicit) return explicit;
  if (cachedEngine) return cachedEngine;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__) {
    cachedEngine = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__;
    return cachedEngine;
  }
  const candidates = ['./crypto-engine.js', '../site/crypto-engine.js'];
  for (const spec of candidates) {
    try {
      cachedEngine = await import(spec);
      return cachedEngine;
    } catch {}
  }
  throw new Error('Unable to locate crypto-engine.js; pass options.cryptoEngine explicitly');
}

async function loadLegacyV1Ext(explicit = null) {
  if (explicit) return explicit;
  if (cachedV1Ext) return cachedV1Ext;
  if (typeof globalThis !== 'undefined' && globalThis.__BRAVE_NEW_LEGACY_V1_EXT__) {
    cachedV1Ext = globalThis.__BRAVE_NEW_LEGACY_V1_EXT__;
    return cachedV1Ext;
  }
  const candidates = ['./pivault-v2-ext.js', '../site/pivault-v2-ext.js'];
  for (const spec of candidates) {
    try {
      cachedV1Ext = await import(spec);
      return cachedV1Ext;
    } catch {}
  }
  return null;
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

function u16LEBytes(v) {
  const b = new Uint8Array(2);
  writeU16LE(b, 0, v);
  return b;
}

function u32LEBytes(v) {
  const b = new Uint8Array(4);
  writeU32LE(b, 0, v);
  return b;
}

function isAllZero(buf) {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) acc |= buf[i];
  return acc === 0;
}

const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
function encodeSeedCrockford(seed32) {
  let acc = 0, bits = 0, raw = '';
  for (let i = 0; i < 32; i++) {
    acc = (acc << 8) | seed32[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      raw += B32[(acc >>> bits) & 31];
    }
  }
  if (bits > 0) raw += B32[(acc << (5 - bits)) & 31];
  return raw.match(/.{1,4}/g).join('-');
}

function decodeSeedCrockford(str) {
  const s = str.trim().toUpperCase().replace(/[\s-]+/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (s.length !== 52) throw new Error('Seed must contain 52 Crockford Base32 characters');
  const out = new Uint8Array(32);
  let acc = 0, bits = 0, idx = 0;
  for (let i = 0; i < 52; i++) {
    const v = B32.indexOf(s[i]);
    if (v < 0) throw new Error('Invalid seed character');
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if (idx < 32) out[idx++] = (acc >>> bits) & 255;
    }
  }
  if (idx !== 32 || (acc & ((1 << bits) - 1)) !== 0) throw new Error('Invalid seed encoding');
  return out;
}

// ===========================================================================
// 3. Suite Registry Parser, Validators & PIVPUB02 / PIVSEC02 Keys
// ===========================================================================

export function parseSuiteBitmap(bitmap, options = {}) {
  if (!Number.isInteger(bitmap) || bitmap < 0 || bitmap > 0xffff) {
    throw new RangeError(`Invalid suiteBitmap: ${bitmap}`);
  }
  const unknownBits = bitmap & ~KNOWN_SUITE_BITMASK;
  if (unknownBits !== 0) {
    throw new Error(`Unsupported unknown suite bits: 0x${unknownBits.toString(16)}`);
  }
  const hasPsk = (bitmap & SUITE_BITS.PSK_ARGON2ID) !== 0;
  const kemBits = [];
  const algorithms = [];
  for (const entry of ALGORITHM_REGISTRY) {
    if ((bitmap & entry.bit) !== 0) {
      algorithms.push(entry);
      if (entry.kind === 'kem') kemBits.push(entry);
    }
  }
  if (kemBits.length === 0) {
    throw new Error('Suite bitmap must include at least one KEM algorithm');
  }
  if (options.requirePostQuantum !== false && (bitmap & PQ_KEM_BITMASK) === 0) {
    throw new Error('Suite bitmap rejected: classical-only suite without post-quantum KEM');
  }
  return {
    bitmap,
    bitmapHex: '0x' + bitmap.toString(16).padStart(4, '0'),
    hasPsk,
    kemCount: kemBits.length,
    kems: kemBits,
    algorithms,
    families: [...new Set(algorithms.map((a) => a.family))],
  };
}

export function validateSuiteIdAndBitmap(suiteId, suiteBitmap) {
  const C = PIVAULT2_CONSTANTS;
  const parsed = parseSuiteBitmap(suiteBitmap, { requirePostQuantum: true });
  const pairs = {
    [C.SUITE_V2_ONLINE]: C.BITMAP_V2_ONLINE,
    [C.SUITE_V2_ARMORED]: C.BITMAP_V2_ARMORED,
    [C.SUITE_V2_BSI384_ONLINE]: C.BITMAP_V2_BSI384_ONLINE,
    [C.SUITE_V2_BSI384_ARMORED]: C.BITMAP_V2_BSI384_ARMORED,
    [C.SUITE_V2_4FAM_ONLINE]: C.BITMAP_V2_4FAM_ONLINE,
    [C.SUITE_V2_4FAM_ARMORED]: C.BITMAP_V2_4FAM_ARMORED,
    [C.SUITE_V2_5FAM_ONLINE]: C.BITMAP_V2_5FAM_ONLINE,
    [C.SUITE_V2_5FAM_ARMORED]: C.BITMAP_V2_5FAM_ARMORED,
  };
  if (Object.prototype.hasOwnProperty.call(pairs, suiteId) && pairs[suiteId] !== suiteBitmap) {
    throw new Error(
      `Suite 0x${suiteId.toString(16).padStart(4, '0')} requires suiteBitmap 0x${pairs[suiteId].toString(16).padStart(4, '0')}, got ${parsed.bitmapHex}`
    );
  }
  return parsed;
}

function suiteIdForBitmap(kemBitmap, hasPsk) {
  const C = PIVAULT2_CONSTANTS;
  if (kemBitmap === C.BITMAP_V2_ONLINE) return hasPsk ? C.SUITE_V2_ARMORED : C.SUITE_V2_ONLINE;
  if (kemBitmap === C.BITMAP_V2_BSI384_ONLINE) return hasPsk ? C.SUITE_V2_BSI384_ARMORED : C.SUITE_V2_BSI384_ONLINE;
  if (kemBitmap === C.BITMAP_V2_4FAM_ONLINE) return hasPsk ? C.SUITE_V2_4FAM_ARMORED : C.SUITE_V2_4FAM_ONLINE;
  if (kemBitmap === C.BITMAP_V2_5FAM_ONLINE) return hasPsk ? C.SUITE_V2_5FAM_ARMORED : C.SUITE_V2_5FAM_ONLINE;
  return 0x02ff;
}

/**
 * Deterministically generates a 3-family (PIVPUB01/PIVSEC01, 0x0007) or
 * 4-family BSI-384+ (PIVPUB02/PIVSEC02, 0x000F / 0x000E) keypair from a 32-byte seed.
 */
export async function pivault2KeyGenFromSeed(seed32, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const seed = seed32 instanceof Uint8Array ? seed32 : new Uint8Array(seed32);
  if (seed.byteLength !== 32) throw new Error('Seed must be 32 bytes');

  const kemBitmap = (options.suiteBitmap ?? C.BITMAP_V2_4FAM_ONLINE) & ~SUITE_BITS.PSK_ARGON2ID;
  const suiteInfo = parseSuiteBitmap(kemBitmap, { requirePostQuantum: true });
  if ((kemBitmap & ~ACTIVE_KEMS_MASK) !== 0) {
    throw new Error(`Requested KEM bits not yet active in this runtime: 0x${kemBitmap.toString(16)}`);
  }

  // Legacy 3-family keygen yields byte-exact PIVPUB01 / PIVSEC01 / PIVAULT-SEED-V1
  if (kemBitmap === C.BITMAP_V2_ONLINE) {
    const base = engine.pivaultKeyGenFromSeed(seed);
    const paper = engine.formatSeedPaperKey(seed, base.fingerprint);
    return {
      ...base,
      keyVersion: 1,
      suiteBitmap: kemBitmap,
      algorithms: suiteInfo.algorithms.map((a) => a.name),
      paperKeyLine: paper.line,
    };
  }

  const needsX448 = (kemBitmap & SUITE_BITS.X448) !== 0;
  const needsFrodo = (kemBitmap & SUITE_BITS.FRODOKEM_1344) !== 0;
  const x448 = needsX448 ? await loadX448(options.x448) : null;
  const frodo = needsFrodo ? await loadFrodo(options.frodo) : null;
  const base = engine.pivaultKeyGenFromSeed(seed);
  const baseSec = engine.pivaultParseSec(base.secFile);
  const skX448 = needsX448 ? engine.shake256(engine.concatBytes(engine.asciiBytes(C.DOMAIN_X448_SK), seed), 56) : null;
  const pkX448 = needsX448 ? x448.x448PublicFromPrivate(skX448) : null;
  const frodoKp = needsFrodo ? frodo.frodoKem1344KeyGenFromSeed(seed, engine) : null;

  const keyMap = {
    [SUITE_BITS.X25519]: { sk: baseSec.skX25519, pk: baseSec.pkX25519 },
    [SUITE_BITS.ML_KEM_1024]: { sk: baseSec.skMlkem, pk: baseSec.pkMlkem },
    [SUITE_BITS.PI_HQC_256]: { sk: baseSec.dkPihqc, pk: baseSec.ekPihqc },
    ...(needsX448 ? { [SUITE_BITS.X448]: { sk: skX448, pk: pkX448 } } : {}),
    ...(needsFrodo ? { [SUITE_BITS.FRODOKEM_1344]: { sk: frodoKp.sk, pk: frodoKp.pk } } : {}),
  };

  try {
    let pubBodyLen = 0;
    let secBodyLen = 0;
    for (const alg of suiteInfo.kems) {
      pubBodyLen += 6 + alg.pkBytes;
      secBodyLen += 10 + alg.skBytes + alg.pkBytes;
    }

    const pubFile = new Uint8Array(16 + pubBodyLen);
    pubFile.set(engine.asciiBytes(C.PUB_MAGIC_V2), 0);
    writeU16LE(pubFile, 8, C.VERSION_V2);
    writeU16LE(pubFile, 10, kemBitmap);
    writeU16LE(pubFile, 12, suiteInfo.kemCount);
    writeU16LE(pubFile, 14, 0);

    const secFile = new Uint8Array(16 + secBodyLen);
    secFile.set(engine.asciiBytes(C.SEC_MAGIC_V2), 0);
    writeU16LE(secFile, 8, C.VERSION_V2);
    writeU16LE(secFile, 10, kemBitmap);
    writeU16LE(secFile, 12, suiteInfo.kemCount);
    writeU16LE(secFile, 14, 0);

    let pOff = 16;
    let sOff = 16;
    for (const alg of suiteInfo.kems) {
      const pair = keyMap[alg.bit];
      writeU16LE(pubFile, pOff, alg.bit);
      writeU32LE(pubFile, pOff + 2, pair.pk.byteLength);
      pOff += 6;
      pubFile.set(pair.pk, pOff);
      pOff += pair.pk.byteLength;

      writeU16LE(secFile, sOff, alg.bit);
      writeU32LE(secFile, sOff + 2, pair.sk.byteLength);
      sOff += 6;
      secFile.set(pair.sk, sOff);
      sOff += pair.sk.byteLength;
      writeU32LE(secFile, sOff, pair.pk.byteLength);
      sOff += 4;
      secFile.set(pair.pk, sOff);
      sOff += pair.pk.byteLength;
    }

    const pkHash = engine
      .createSha3_256()
      .absorb(engine.asciiBytes(C.DOMAIN_PKHASH_V2))
      .absorb(u16LEBytes(kemBitmap))
      .absorb(pubFile.subarray(16))
      .finalize()
      .squeeze(32);
    const fingerprint = engine.bytesToHex(pkHash);

    const tag4 = engine.bytesToHex(engine.sha3_256(seed)).slice(0, 4).toUpperCase();
    const prefix =
      kemBitmap === C.BITMAP_V2_5FAM_ONLINE
        ? 'PIVAULT-SEED-V2S'
        : kemBitmap === C.BITMAP_V2_4FAM_ONLINE
          ? 'PIVAULT-SEED-V2'
          : 'PIVAULT-SEED-V2E';
    const paperKeyLine = `${prefix} ${encodeSeedCrockford(seed)} [${tag4}]`;

    return {
      pubFile,
      secFile,
      pkHash,
      fingerprint,
      keyVersion: 2,
      suiteBitmap: kemBitmap,
      algorithms: suiteInfo.algorithms.map((a) => a.name),
      paperKeyLine,
    };
  } finally {
    skX448?.fill(0);
    frodoKp?.sk?.fill(0);
    base.secFile.fill(0);
  }
}

export async function pivault2KeyGen(options = {}) {
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const seed = engine.randomBytes(32);
  try {
    return await pivault2KeyGenFromSeed(seed, options);
  } finally {
    seed.fill(0);
  }
}

/**
 * Parses and validates either PIVPUB01 (3-family, 14,007 B) or PIVPUB02 (4-family / agile).
 */
export async function pivault2ParsePub(pubBytes, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const buf = pubBytes instanceof Uint8Array ? pubBytes : new Uint8Array(pubBytes);
  if (buf.byteLength < 16) throw new Error('Public key file is truncated');

  if (engine.ctMemEq(buf.subarray(0, 8), engine.asciiBytes('PIVPUB01'))) {
    const p1 = engine.pivaultParsePub(buf);
    return {
      keyVersion: 1,
      suiteBitmap: C.BITMAP_V2_ONLINE,
      algorithms: ['X25519', 'ML-KEM-1024', 'pi-HQC-256'],
      pkHash: p1.pkHash,
      fingerprint: p1.fingerprint,
      kems: {
        [SUITE_BITS.X25519]: p1.pkX25519,
        [SUITE_BITS.ML_KEM_1024]: p1.pkMlkem,
        [SUITE_BITS.PI_HQC_256]: p1.ekPihqc,
      },
      pkX25519: p1.pkX25519,
      pkMlkem: p1.pkMlkem,
      ekPihqc: p1.ekPihqc,
    };
  }

  if (!engine.ctMemEq(buf.subarray(0, 8), engine.asciiBytes(C.PUB_MAGIC_V2))) {
    throw new Error('Unrecognized public key magic (expected PIVPUB01 or PIVPUB02)');
  }
  const version = readU16LE(buf, 8);
  const suiteBitmap = readU16LE(buf, 10);
  const kemCount = readU16LE(buf, 12);
  const reserved = readU16LE(buf, 14);
  if (version !== C.VERSION_V2 || reserved !== 0) {
    throw new Error('Invalid PIVPUB02 header');
  }
  const suiteInfo = parseSuiteBitmap(suiteBitmap, { requirePostQuantum: true });
  if (suiteInfo.hasPsk || kemCount !== suiteInfo.kemCount) {
    throw new Error('Invalid PIVPUB02 suiteBitmap or kemCount');
  }

  let off = 16;
  const kems = {};
  for (let i = 0; i < kemCount; i++) {
    if (off + 6 > buf.byteLength) throw new Error('Truncated PIVPUB02 entry header');
    const algBit = readU16LE(buf, off);
    const pkLen = readU32LE(buf, off + 2);
    off += 6;
    const expected = suiteInfo.kems[i];
    if (algBit !== expected.bit || pkLen !== expected.pkBytes || off + pkLen > buf.byteLength) {
      throw new Error(`Invalid PIVPUB02 entry for ${expected.name}`);
    }
    const pk = buf.subarray(off, off + pkLen);
    if ((algBit === SUITE_BITS.X25519 || algBit === SUITE_BITS.X448) && isAllZero(pk)) {
      throw new Error(`Rejected all-zero ${expected.name} public key`);
    }
    if (algBit === SUITE_BITS.ML_KEM_1024) {
      engine.mlkem1024ValidateEk(pk);
    }
    kems[algBit] = pk;
    off += pkLen;
  }
  if (off !== buf.byteLength) throw new Error('Trailing bytes in PIVPUB02 file');

  const pkHash = engine
    .createSha3_256()
    .absorb(engine.asciiBytes(C.DOMAIN_PKHASH_V2))
    .absorb(u16LEBytes(suiteBitmap))
    .absorb(buf.subarray(16))
    .finalize()
    .squeeze(32);

  return {
    keyVersion: 2,
    suiteBitmap,
    algorithms: suiteInfo.algorithms.map((a) => a.name),
    pkHash,
    fingerprint: engine.bytesToHex(pkHash),
    kems,
    pkX25519: kems[SUITE_BITS.X25519] || null,
    pkX448: kems[SUITE_BITS.X448] || null,
    pkMlkem: kems[SUITE_BITS.ML_KEM_1024] || null,
    ekPihqc: kems[SUITE_BITS.PI_HQC_256] || null,
    pkFrodo: kems[SUITE_BITS.FRODOKEM_1344] || null,
  };
}

/**
 * Parses and validates either PIVSEC01 (17,271 B) or PIVSEC02 (4-family / agile).
 */
export async function pivault2ParseSec(secBytes, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const buf = secBytes instanceof Uint8Array ? secBytes : new Uint8Array(secBytes);
  if (buf.byteLength < 16) throw new Error('Secret key file is truncated');

  if (engine.ctMemEq(buf.subarray(0, 8), engine.asciiBytes('PIVSEC01'))) {
    const s1 = engine.pivaultParseSec(buf);
    return {
      keyVersion: 1,
      suiteBitmap: C.BITMAP_V2_ONLINE,
      algorithms: ['X25519', 'ML-KEM-1024', 'pi-HQC-256'],
      pkHash: s1.pkHash,
      fingerprint: s1.fingerprint,
      kems: {
        [SUITE_BITS.X25519]: { sk: s1.skX25519, pk: s1.pkX25519 },
        [SUITE_BITS.ML_KEM_1024]: { sk: s1.skMlkem, pk: s1.pkMlkem },
        [SUITE_BITS.PI_HQC_256]: { sk: s1.dkPihqc, pk: s1.ekPihqc },
      },
      skX25519: s1.skX25519,
      pkX25519: s1.pkX25519,
      skMlkem: s1.skMlkem,
      pkMlkem: s1.pkMlkem,
      dkPihqc: s1.dkPihqc,
      ekPihqc: s1.ekPihqc,
    };
  }

  if (!engine.ctMemEq(buf.subarray(0, 8), engine.asciiBytes(C.SEC_MAGIC_V2))) {
    throw new Error('Unrecognized secret key magic (expected PIVSEC01 or PIVSEC02)');
  }
  const version = readU16LE(buf, 8);
  const suiteBitmap = readU16LE(buf, 10);
  const kemCount = readU16LE(buf, 12);
  const reserved = readU16LE(buf, 14);
  if (version !== C.VERSION_V2 || reserved !== 0) {
    throw new Error('Invalid PIVSEC02 header');
  }
  const suiteInfo = parseSuiteBitmap(suiteBitmap, { requirePostQuantum: true });
  if (suiteInfo.hasPsk || kemCount !== suiteInfo.kemCount) {
    throw new Error('Invalid PIVSEC02 suiteBitmap or kemCount');
  }

  const needsX448 = (suiteBitmap & SUITE_BITS.X448) !== 0;
  const needsFrodo = (suiteBitmap & SUITE_BITS.FRODOKEM_1344) !== 0;
  const x448 = needsX448 ? await loadX448(options.x448) : null;
  const frodo = needsFrodo ? await loadFrodo(options.frodo) : null;

  let off = 16;
  const kems = {};
  const pubParts = [];
  for (let i = 0; i < kemCount; i++) {
    if (off + 6 > buf.byteLength) throw new Error('Truncated PIVSEC02 entry');
    const algBit = readU16LE(buf, off);
    const skLen = readU32LE(buf, off + 2);
    off += 6;
    const expected = suiteInfo.kems[i];
    if (algBit !== expected.bit || skLen !== expected.skBytes || off + skLen + 4 > buf.byteLength) {
      throw new Error(`Invalid PIVSEC02 secret entry for ${expected.name}`);
    }
    const sk = buf.subarray(off, off + skLen);
    off += skLen;
    const pkLen = readU32LE(buf, off);
    off += 4;
    if (pkLen !== expected.pkBytes || off + pkLen > buf.byteLength) {
      throw new Error(`Invalid PIVSEC02 public entry for ${expected.name}`);
    }
    const pk = buf.subarray(off, off + pkLen);
    off += pkLen;

    if (algBit === SUITE_BITS.X25519) {
      const derivedPk = engine.x25519PublicFromPrivate(sk);
      if (!engine.ctMemEq(derivedPk, pk)) throw new Error('PIVSEC02 X25519 public key mismatch');
    } else if (algBit === SUITE_BITS.X448) {
      const derivedPk = x448.x448PublicFromPrivate(sk);
      if (!engine.ctMemEq(derivedPk, pk)) throw new Error('PIVSEC02 X448 public key mismatch');
    } else if (algBit === SUITE_BITS.ML_KEM_1024) {
      engine.mlkem1024ValidateDk(sk);
      if (!engine.ctMemEq(sk.subarray(1536, 1536 + 1568), pk)) {
        throw new Error('PIVSEC02 ML-KEM-1024 public key mismatch');
      }
    } else if (algBit === SUITE_BITS.PI_HQC_256) {
      if (!engine.ctMemEq(sk.subarray(64, 64 + 12391), pk)) {
        throw new Error('PIVSEC02 pi-HQC-256 public key mismatch');
      }
    } else if (algBit === SUITE_BITS.FRODOKEM_1344) {
      frodo.frodoKem1344ValidateSk(sk, engine);
      if (!engine.ctMemEq(sk.subarray(32, 32 + 21520), pk)) {
        throw new Error('PIVSEC02 FrodoKEM-1344 public key mismatch');
      }
    }

    kems[algBit] = { sk, pk };
    const entryHdr = new Uint8Array(6);
    writeU16LE(entryHdr, 0, algBit);
    writeU32LE(entryHdr, 2, pkLen);
    pubParts.push(entryHdr, pk);
  }
  if (off !== buf.byteLength) throw new Error('Trailing bytes in PIVSEC02 file');

  const h = engine
    .createSha3_256()
    .absorb(engine.asciiBytes(C.DOMAIN_PKHASH_V2))
    .absorb(u16LEBytes(suiteBitmap));
  for (const part of pubParts) h.absorb(part);
  const pkHash = h.finalize().squeeze(32);

  return {
    keyVersion: 2,
    suiteBitmap,
    algorithms: suiteInfo.algorithms.map((a) => a.name),
    pkHash,
    fingerprint: engine.bytesToHex(pkHash),
    kems,
    skX25519: kems[SUITE_BITS.X25519]?.sk || null,
    pkX25519: kems[SUITE_BITS.X25519]?.pk || null,
    skX448: kems[SUITE_BITS.X448]?.sk || null,
    pkX448: kems[SUITE_BITS.X448]?.pk || null,
    skMlkem: kems[SUITE_BITS.ML_KEM_1024]?.sk || null,
    pkMlkem: kems[SUITE_BITS.ML_KEM_1024]?.pk || null,
    dkPihqc: kems[SUITE_BITS.PI_HQC_256]?.sk || null,
    ekPihqc: kems[SUITE_BITS.PI_HQC_256]?.pk || null,
    skFrodo: kems[SUITE_BITS.FRODOKEM_1344]?.sk || null,
    pkFrodo: kems[SUITE_BITS.FRODOKEM_1344]?.pk || null,
  };
}

/**
 * Restores PIVAULT-SEED-V1 (3-family), PIVAULT-SEED-V2 / V2E (4-family BSI-384+),
 * or PIVAULT-SEED-V2S (5-family Sovereign +FrodoKEM-1344).
 */
export async function pivault2ParseSeedPaperKey(rawText, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const text = String(rawText || '').trim();
  if (/^\s*PIVAULT-SEED-V1\b/i.test(text)) {
    const parsed = engine.parseSeedPaperKey(text);
    if (!parsed.ok) return parsed;
    return { ...parsed, keyVersion: 1, suiteBitmap: C.BITMAP_V2_ONLINE };
  }
  const m = /^\s*(PIVAULT-SEED-V2[ES]?)\s+(.+)$/im.exec(text);
  if (!m) {
    return { ok: false, errors: ['Expected PIVAULT-SEED-V1, PIVAULT-SEED-V2, or PIVAULT-SEED-V2S recovery seed line.'] };
  }
  const tagKind = m[1].toUpperCase();
  const isV2E = tagKind === 'PIVAULT-SEED-V2E';
  const isV2S = tagKind === 'PIVAULT-SEED-V2S';
  let body = m[2].trim();
  let tag = null;
  const tm = /\[\s*([0-9a-fA-F]{4})\s*\]\s*$/.exec(body);
  if (tm) {
    tag = tm[1].toUpperCase();
    body = body.slice(0, tm.index).trim();
  }
  let seed;
  try {
    seed = decodeSeedCrockford(body);
  } catch (err) {
    return { ok: false, errors: [err.message] };
  }
  const expectedTag = engine.bytesToHex(engine.sha3_256(seed)).slice(0, 4).toUpperCase();
  if (tag !== null && tag !== expectedTag) {
    seed.fill(0);
    return { ok: false, errors: [`Seed checksum mismatch (expected [${expectedTag}], got [${tag}]).`] };
  }
  const suiteBitmap = isV2S
    ? C.BITMAP_V2_5FAM_ONLINE
    : isV2E
      ? C.BITMAP_V2_BSI384_ONLINE
      : C.BITMAP_V2_4FAM_ONLINE;
  const kp = await pivault2KeyGenFromSeed(seed, { ...options, suiteBitmap });
  return {
    ok: true,
    mode: isV2S ? 'seed-v2s' : isV2E ? 'seed-v2e' : 'seed-v2',
    keyVersion: 2,
    suiteBitmap,
    seed,
    pubBytes: kp.pubFile,
    secBytes: kp.secFile,
    fingerprint: kp.fingerprint,
  };
}

// ===========================================================================
// 4. Blinded Recipient Tag, PSK KDF, Universal Combiner & CMT-4 Tag
// ===========================================================================

export function computeBlindedRecipientTag(engine, fileSalt, pkHash) {
  if (!(fileSalt instanceof Uint8Array) || fileSalt.byteLength !== 16) {
    throw new Error('fileSalt must be 16 bytes');
  }
  if (!(pkHash instanceof Uint8Array) || pkHash.byteLength !== 32) {
    throw new Error('pkHash must be 32 bytes');
  }
  return engine
    .createSha3_256()
    .absorb(engine.asciiBytes(PIVAULT2_CONSTANTS.DOMAIN_RTAG))
    .absorb(fileSalt)
    .absorb(pkHash)
    .finalize()
    .squeeze(32);
}

export function encodePivault2PskFlags(mode, param = 0) {
  const C = PIVAULT2_CONSTANTS;
  if (mode === C.PSK_MODE_RAW32) {
    if (param !== 0) throw new RangeError('RAW32 PSK mode requires param === 0');
    return C.PSK_MODE_RAW32;
  }
  if (mode === C.PSK_MODE_PBKDF2_SHA512) {
    const units = param >= C.PSK_PBKDF2_UNIT ? Math.round(param / C.PSK_PBKDF2_UNIT) : param;
    if (!Number.isInteger(units) || units < C.PSK_MIN_PBKDF2_UNITS || units > C.PSK_MAX_PBKDF2_UNITS) {
      throw new RangeError('PBKDF2 iterations must be 600,000..10,000,000');
    }
    return (C.PSK_MODE_PBKDF2_SHA512 | (units << 8)) >>> 0;
  }
  if (mode === C.PSK_MODE_ARGON2ID) {
    if (param !== 1 && param !== 2) {
      throw new RangeError('Argon2id profile must be 1 (64 MiB, t=3) or 2 (256 MiB, t=4)');
    }
    return (C.PSK_MODE_ARGON2ID | (param << 8)) >>> 0;
  }
  throw new RangeError(`Unsupported PIVAULT2 PSK mode: ${mode}`);
}

export function decodePivault2PskFlags(flags) {
  const C = PIVAULT2_CONSTANTS;
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xffffffff) {
    throw new Error('Invalid pskFlags integer');
  }
  const mode = flags & 0xff;
  const param = (flags >>> 8) & 0x00ffffff;
  if (mode === C.PSK_MODE_RAW32 && param === 0) return { mode, modeName: 'raw32', param: 0 };
  if (mode === C.PSK_MODE_PBKDF2_SHA512 && param >= C.PSK_MIN_PBKDF2_UNITS && param <= C.PSK_MAX_PBKDF2_UNITS) {
    return { mode, modeName: 'pbkdf2-sha512', param, iterations: param * C.PSK_PBKDF2_UNIT };
  }
  if (mode === C.PSK_MODE_ARGON2ID && (param === 1 || param === 2)) {
    return { mode, modeName: 'argon2id', param, profile: ARGON2ID_PROFILES[param] };
  }
  throw new Error(`Invalid or unsupported PIVAULT2 pskFlags: 0x${flags.toString(16)}`);
}

async function derivePivault2PskKey(engine, pskOptions, pkHash, fileSalt, flagsOverride = null) {
  const C = PIVAULT2_CONSTANTS;
  if (!pskOptions || typeof pskOptions !== 'object') {
    throw new Error('Armored PSK suite requires pskOptions ({ passphrase } or { pskRaw32 })');
  }

  let pskFlags;
  if (flagsOverride !== null) {
    pskFlags = flagsOverride >>> 0;
  } else if (pskOptions.pskRaw32 !== undefined) {
    pskFlags = encodePivault2PskFlags(C.PSK_MODE_RAW32, 0);
  } else if (pskOptions.kdf === 'pbkdf2') {
    pskFlags = encodePivault2PskFlags(C.PSK_MODE_PBKDF2_SHA512, pskOptions.pbkdf2Iterations ?? C.PSK_DEFAULT_PBKDF2_ITERS);
  } else if (typeof pskOptions.passphrase === 'string') {
    pskFlags = encodePivault2PskFlags(C.PSK_MODE_ARGON2ID, pskOptions.argon2Profile ?? 1);
  } else {
    throw new Error('Provide either passphrase (non-empty string) or pskRaw32 (Uint8Array[32])');
  }

  const decoded = decodePivault2PskFlags(pskFlags);
  const kdfSalt = engine
    .createSha3_256()
    .absorb(engine.asciiBytes(C.DOMAIN_PSK_SALT))
    .absorb(fileSalt)
    .absorb(pkHash)
    .finalize()
    .squeeze(32);

  if (decoded.mode === C.PSK_MODE_RAW32) {
    const raw =
      pskOptions.pskRaw32 instanceof Uint8Array
        ? pskOptions.pskRaw32
        : ArrayBuffer.isView(pskOptions.pskRaw32)
          ? new Uint8Array(pskOptions.pskRaw32.buffer, pskOptions.pskRaw32.byteOffset, pskOptions.pskRaw32.byteLength)
          : null;
    if (!raw || raw.byteLength !== 32) throw new Error('PSK_MODE_RAW32 requires a 32-byte Uint8Array pskRaw32');
    if (isAllZero(raw)) throw new Error('Rejected all-zero 256-bit PSK');
    return { pskFlags, pskKey32: new Uint8Array(raw), kdfInfo: decoded };
  }

  if (typeof pskOptions.passphrase !== 'string' || pskOptions.passphrase.length === 0) {
    throw new Error(`PSK mode '${decoded.modeName}' requires a non-empty passphrase string`);
  }

  const pwBytes = ENC.encode(pskOptions.passphrase);
  try {
    if (decoded.mode === C.PSK_MODE_ARGON2ID) {
      const a2 = typeof pskOptions.argon2idOverride === 'function' ? null : await loadArgon2id();
      const pskKey32 =
        typeof pskOptions.argon2idOverride === 'function'
          ? await pskOptions.argon2idOverride(pwBytes, kdfSalt, decoded.param, C.DOMAIN_PSK_ARGON2ID_AD)
          : a2.argon2idProfile(pwBytes, kdfSalt, decoded.param, C.DOMAIN_PSK_ARGON2ID_AD);
      if (!(pskKey32 instanceof Uint8Array) || pskKey32.byteLength !== 32) {
        throw new Error('Argon2id KDF must return 32 bytes');
      }
      return { pskFlags, pskKey32, kdfInfo: decoded };
    }

    const baseKey = await crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-512', salt: kdfSalt, iterations: decoded.iterations },
      baseKey,
      256
    );
    return { pskFlags, pskKey32: new Uint8Array(bits), kdfInfo: decoded };
  } finally {
    pwBytes.fill(0);
    kdfSalt.fill(0);
  }
}

export async function pivault2DeriveMasterKeyDual(
  engine,
  { suiteId, suiteBitmap, pskFlags, kemResults, pskKey32 = null, pkHash, fileSalt }
) {
  const C = PIVAULT2_CONSTANTS;
  const hasPsk = (suiteBitmap & SUITE_BITS.PSK_ARGON2ID) !== 0;
  const label = hasPsk ? `${C.DOMAIN_COMBINER_ARMORED}|DUAL512` : `${C.DOMAIN_COMBINER_ONLINE}|DUAL512`;
  const parts = [
    u16LEBytes(suiteId),
    u16LEBytes(suiteBitmap),
    u32LEBytes(pskFlags >>> 0),
  ];
  for (let i = 0; i < kemResults.length; i++) {
    const item = kemResults[i];
    parts.push(
      u16LEBytes(item.algBit),
      u32LEBytes(item.ss.byteLength),
      item.ss,
      u32LEBytes(item.ct.byteLength),
      item.ct
    );
  }
  let pskCommit = null;
  if (hasPsk) {
    if (!(pskKey32 instanceof Uint8Array) || pskKey32.byteLength !== 32) {
      throw new Error('PSK suite requires 32-byte pskKey32 in combiner');
    }
    pskCommit = engine
      .createSha3_256()
      .absorb(engine.asciiBytes(C.DOMAIN_PSK_COMMIT))
      .absorb(u32LEBytes(pskFlags >>> 0))
      .absorb(pskKey32)
      .finalize()
      .squeeze(32);
    parts.push(u32LEBytes(32), pskKey32, pskCommit);
  }
  parts.push(pkHash, fileSalt);
  const transcript = engine.concatBytes(...parts);
  try {
    return await dualHash512Bytes(engine, label, transcript);
  } finally {
    transcript.fill(0);
    pskCommit?.fill(0);
  }
}

export async function computePivault2Cmt4TagDual(engine, master64, headerBytes) {
  const C = PIVAULT2_CONSTANTS;
  if (!(master64 instanceof Uint8Array) || master64.byteLength !== 64) {
    throw new Error('master64 must be 64 bytes');
  }
  const commitKey = (await dualHash512Bytes(engine, `${C.DOMAIN_CMT4_KEY}|DUAL512`, master64)).subarray(0, 32);
  const hdrZeroTag = new Uint8Array(headerBytes);
  hdrZeroTag.fill(0, 80, 112);
  const cmtIn = engine.concatBytes(commitKey, hdrZeroTag);
  try {
    return (await dualHash512Bytes(engine, `${C.DOMAIN_CMT4_TAG}|DUAL512`, cmtIn)).subarray(0, 32);
  } finally {
    commitKey.fill(0);
    cmtIn.fill(0);
  }
}

export function pivault2DeriveMasterKey(
  engine,
  { suiteId, suiteBitmap, pskFlags, kemResults, pskKey32 = null, pkHash, fileSalt }
) {
  const C = PIVAULT2_CONSTANTS;
  const hasPsk = (suiteBitmap & SUITE_BITS.PSK_ARGON2ID) !== 0;
  const label = hasPsk ? C.DOMAIN_COMBINER_ARMORED : C.DOMAIN_COMBINER_ONLINE;

  const h = engine.createSha3_512();
  h.absorb(engine.asciiBytes(label))
    .absorb(u16LEBytes(suiteId))
    .absorb(u16LEBytes(suiteBitmap))
    .absorb(u32LEBytes(pskFlags >>> 0));

  for (let i = 0; i < kemResults.length; i++) {
    const item = kemResults[i];
    h.absorb(u16LEBytes(item.algBit))
      .absorb(u32LEBytes(item.ss.byteLength))
      .absorb(item.ss)
      .absorb(u32LEBytes(item.ct.byteLength))
      .absorb(item.ct);
  }

  if (hasPsk) {
    if (!(pskKey32 instanceof Uint8Array) || pskKey32.byteLength !== 32) {
      throw new Error('PSK suite requires 32-byte pskKey32 in combiner');
    }
    const pskCommit = engine
      .createSha3_256()
      .absorb(engine.asciiBytes(C.DOMAIN_PSK_COMMIT))
      .absorb(u32LEBytes(pskFlags >>> 0))
      .absorb(pskKey32)
      .finalize()
      .squeeze(32);
    h.absorb(u32LEBytes(32)).absorb(pskKey32).absorb(pskCommit);
    pskCommit.fill(0);
  }

  h.absorb(pkHash).absorb(fileSalt).finalize();
  return h.squeeze(64);
}

export function computePivault2Cmt4Tag(engine, master64, headerBytes) {
  const C = PIVAULT2_CONSTANTS;
  if (!(master64 instanceof Uint8Array) || master64.byteLength !== 64) {
    throw new Error('master64 must be 64 bytes');
  }
  const commitKey = engine
    .createSha3_512()
    .absorb(engine.asciiBytes(C.DOMAIN_CMT4_KEY))
    .absorb(master64)
    .finalize()
    .squeeze(32);

  const hdrZeroTag = new Uint8Array(headerBytes);
  hdrZeroTag.fill(0, 80, 112);

  const tag = engine
    .createSha3_512()
    .absorb(engine.asciiBytes(C.DOMAIN_CMT4_TAG))
    .absorb(commitKey)
    .absorb(hdrZeroTag)
    .finalize()
    .squeeze(32);

  commitKey.fill(0);
  return tag;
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

// ===========================================================================
// 5. PIVAULT2 Inspect, Encrypt (3-Family & 4-Family BSI-384+), and Decrypt
// ===========================================================================

export async function pivault2Inspect(containerBytes, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const buf = containerBytes instanceof Uint8Array ? containerBytes : new Uint8Array(containerBytes);

  if (buf.byteLength >= 8 && engine.ctMemEq(buf.subarray(0, 8), engine.asciiBytes(C.FILE_MAGIC_V1))) {
    const legacy = engine.pivaultInspect(buf);
    return { ...legacy, protocolVersion: 1, blindedRecipient: false, hasCmt4: false };
  }

  if (buf.byteLength < C.PREAMBLE_BYTES) {
    throw new Error(`Truncated PIVAULT2 header (${buf.byteLength} < ${C.PREAMBLE_BYTES} B)`);
  }
  if (!engine.ctMemEq(buf.subarray(0, 8), engine.asciiBytes(C.FILE_MAGIC_V2))) {
    throw new Error('Unrecognized container magic (expected PIVAULT2 or PIVAULT1)');
  }

  const version = readU16LE(buf, 8);
  const suiteId = readU16LE(buf, 10);
  const suiteBitmap = readU16LE(buf, 12);
  const kemCount = readU16LE(buf, 14);
  const chunkSize = readU32LE(buf, 16);
  const pskFlags = readU32LE(buf, 20);
  const totalHeaderBytes = readU32LE(buf, 24);
  const reserved = readU32LE(buf, 28);
  const fileSalt = buf.subarray(32, 48);
  const rtag = buf.subarray(48, 80);
  const cmt4Tag = buf.subarray(80, 112);
  const headerExt = buf.subarray(112, 128);

  if (version !== C.VERSION_V2) throw new Error(`Unsupported PIVAULT2 version: ${version}`);
  if (reserved !== 0 || !isAllZero(headerExt)) throw new Error('Invalid PIVAULT2 header: non-zero reserved bytes');
  if (chunkSize === 0 || chunkSize > C.MAX_CHUNK_SIZE) throw new Error(`Invalid PIVAULT2 chunkSize: ${chunkSize}`);
  if (totalHeaderBytes < C.PREAMBLE_BYTES || totalHeaderBytes > buf.byteLength) {
    throw new Error(`Invalid or truncated PIVAULT2 totalHeaderBytes: ${totalHeaderBytes}`);
  }

  const suiteInfo = validateSuiteIdAndBitmap(suiteId, suiteBitmap);
  if (kemCount !== suiteInfo.kemCount) {
    throw new Error(`PIVAULT2 kemCount mismatch: header=${kemCount}, bitmap expects ${suiteInfo.kemCount}`);
  }
  if (suiteInfo.hasPsk) decodePivault2PskFlags(pskFlags);
  else if (pskFlags !== 0) throw new Error('PIVAULT2 non-PSK suite must have pskFlags === 0');

  let off = C.PREAMBLE_BYTES;
  const kemEntries = [];
  for (let i = 0; i < kemCount; i++) {
    if (off + C.KEM_ENTRY_HDR_BYTES > totalHeaderBytes) throw new Error('Truncated PIVAULT2 KEM entry header');
    const algBit = readU16LE(buf, off);
    const ctLen = readU32LE(buf, off + 2);
    off += C.KEM_ENTRY_HDR_BYTES;
    const expectedAlg = suiteInfo.kems[i];
    if (algBit !== expectedAlg.bit) {
      throw new Error(`PIVAULT2 KEM entry ${i} algBit mismatch: got 0x${algBit.toString(16)}, expected 0x${expectedAlg.bit.toString(16)}`);
    }
    if (ctLen !== expectedAlg.ctBytes) {
      throw new Error(`PIVAULT2 KEM entry ${expectedAlg.name} invalid ctLen: got ${ctLen}, expected ${expectedAlg.ctBytes}`);
    }
    if (off + ctLen > totalHeaderBytes) throw new Error(`Truncated PIVAULT2 KEM ciphertext for ${expectedAlg.name}`);
    kemEntries.push({ algBit, name: expectedAlg.name, ctLen, ctOffset: off });
    off += ctLen;
  }
  if (off !== totalHeaderBytes) {
    throw new Error(`PIVAULT2 header length mismatch: parsed ${off} B, declared ${totalHeaderBytes} B`);
  }

  const hdr = buf.subarray(0, totalHeaderBytes);
  const headerHash = engine.sha3_256(hdr);

  let chunks = 0, estimatedPlaintextBytes = 0, framingValid = true, sawFinal = false;
  while (off < buf.byteLength) {
    if (off + 5 > buf.byteLength) { framingValid = false; break; }
    const ptLen = readU32LE(buf, off);
    const finalFlag = buf[off + 4];
    off += 5;
    if (ptLen > chunkSize || finalFlag > 1 || off + ptLen + C.TAG_BYTES > buf.byteLength) {
      framingValid = false;
      break;
    }
    off += ptLen + C.TAG_BYTES;
    estimatedPlaintextBytes += ptLen;
    chunks++;
    if (finalFlag === 1) {
      sawFinal = true;
      if (off !== buf.byteLength) framingValid = false;
      break;
    }
  }
  if (!sawFinal) framingValid = false;

  return {
    magic: C.FILE_MAGIC_V2,
    protocolVersion: 2,
    version,
    suiteId,
    suiteHex: '0x' + suiteId.toString(16).padStart(4, '0'),
    suiteBitmap,
    suiteBitmapHex: suiteInfo.bitmapHex,
    algorithms: suiteInfo.algorithms.map((a) => a.name),
    hasPsk: suiteInfo.hasPsk,
    pskFlags,
    chunkSize,
    totalFileBytes: buf.byteLength,
    headerBytes: totalHeaderBytes,
    payloadBytes: buf.byteLength - totalHeaderBytes,
    estimatedPlaintextBytes,
    chunks,
    framingValid,
    blindedRecipient: true,
    hasCmt4: true,
    rtagHex: engine.bytesToHex(rtag),
    cmt4TagHex: engine.bytesToHex(cmt4Tag),
    fileSaltHex: engine.bytesToHex(fileSalt),
    headerSha3_256: engine.bytesToHex(headerHash),
    kemEntries,
  };
}

/**
 * Encrypts plaintext into a PIVAULT2 container matching the recipient's key suite:
 *   - PIVPUB01 (0x0007): 3-Family (0x0201 / 0x0202)
 *   - PIVPUB02 (0x000F): 4-Family BSI-384+ (0x0207 / 0x0208): X25519 + ML-KEM-1024 + pi-HQC-256 + X448
 *   - PIVPUB02 (0x000E): 3-Family BSI-384+ (0x0203 / 0x0204): X448 + ML-KEM-1024 + pi-HQC-256
 */
export async function pivault2Encrypt(pubBytes, plaintextBytes, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const pt = plaintextBytes instanceof Uint8Array ? plaintextBytes : new Uint8Array(plaintextBytes);
  const pub = await pivault2ParsePub(pubBytes, { cryptoEngine: engine });

  const kemBitmap = pub.suiteBitmap & ~SUITE_BITS.PSK_ARGON2ID;
  if ((kemBitmap & ~ACTIVE_KEMS_MASK) !== 0) {
    throw new Error(`Unsupported recipient KEM bits: 0x${kemBitmap.toString(16)}`);
  }
  const hasPsk = Boolean(options.pskOptions);
  const suiteBitmap = kemBitmap | (hasPsk ? SUITE_BITS.PSK_ARGON2ID : 0);
  const suiteId = suiteIdForBitmap(kemBitmap, hasPsk);
  const suiteInfo = validateSuiteIdAndBitmap(suiteId, suiteBitmap);

  const chunkSize = options.chunkSize ?? C.CHUNK_SIZE;
  if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > C.MAX_CHUNK_SIZE) {
    throw new RangeError(`Invalid chunkSize: ${chunkSize}`);
  }

  const fileSalt = options.fileSalt ? new Uint8Array(options.fileSalt) : engine.randomBytes(C.FILE_SALT_BYTES);
  if (fileSalt.byteLength !== C.FILE_SALT_BYTES) throw new Error('fileSalt must be 16 bytes');

  const needsX448 = (kemBitmap & SUITE_BITS.X448) !== 0;
  const needsFrodo = (kemBitmap & SUITE_BITS.FRODOKEM_1344) !== 0;
  const useDualHash = needsFrodo;
  const x448 = needsX448 ? await loadX448(options.x448) : null;
  const frodo = needsFrodo ? await loadFrodo(options.frodo) : null;

  let pskFlags = 0, pskKey32 = null, kdfInfo = null;
  if (hasPsk) {
    const pskRes = await derivePivault2PskKey(engine, options.pskOptions, pub.pkHash, fileSalt, null);
    pskFlags = pskRes.pskFlags;
    pskKey32 = pskRes.pskKey32;
    kdfInfo = pskRes.kdfInfo;
  }

  const toZero = [];
  const kemResults = [];
  let master64 = null, aeadKey = null, noncePrefix = null;

  try {
    for (const alg of suiteInfo.kems) {
      if (alg.bit === SUITE_BITS.X25519) {
        const xEph = options.x25519EphemeralSk
          ? { sk: new Uint8Array(options.x25519EphemeralSk), pk: engine.x25519PublicFromPrivate(options.x25519EphemeralSk) }
          : engine.x25519KeyGen();
        toZero.push(xEph.sk);
        const ssX25519 = engine.x25519ScalarMult(xEph.sk, pub.pkX25519);
        toZero.push(ssX25519);
        if (isAllZero(ssX25519)) throw new Error('X25519 low-order public key rejected');
        kemResults.push({ algBit: SUITE_BITS.X25519, ct: xEph.pk, ss: ssX25519 });
      } else if (alg.bit === SUITE_BITS.ML_KEM_1024) {
        const ml = options.mlkemCoins32
          ? engine.mlkem1024EncapsInternal(pub.pkMlkem, options.mlkemCoins32)
          : engine.mlkem1024Encaps(pub.pkMlkem);
        toZero.push(ml.ss);
        kemResults.push({ algBit: SUITE_BITS.ML_KEM_1024, ct: ml.ct, ss: ml.ss });
      } else if (alg.bit === SUITE_BITS.PI_HQC_256) {
        const hq = options.pihqcCoins48
          ? engine.pihqcEncapsDerand(256, pub.ekPihqc, options.pihqcCoins48)
          : engine.pihqcEncaps(256, pub.ekPihqc);
        toZero.push(hq.ss);
        kemResults.push({ algBit: SUITE_BITS.PI_HQC_256, ct: hq.ct, ss: hq.ss });
      } else if (alg.bit === SUITE_BITS.X448) {
        const x448Eph = options.x448EphemeralSk
          ? { sk: new Uint8Array(options.x448EphemeralSk), pk: x448.x448PublicFromPrivate(options.x448EphemeralSk) }
          : x448.x448KeyGen();
        toZero.push(x448Eph.sk);
        const ssX448 = x448.x448SharedSecret(x448Eph.sk, pub.pkX448);
        toZero.push(ssX448);
        kemResults.push({ algBit: SUITE_BITS.X448, ct: x448Eph.pk, ss: ssX448 });
      } else if (alg.bit === SUITE_BITS.FRODOKEM_1344) {
        const fr = options.frodoCoins32
          ? frodo.frodoKem1344EncapsDerand(pub.pkFrodo, options.frodoCoins32, engine)
          : frodo.frodoKem1344Encaps(pub.pkFrodo, engine);
        toZero.push(fr.ss);
        kemResults.push({ algBit: SUITE_BITS.FRODOKEM_1344, ct: fr.ct, ss: fr.ss });
      }
    }

    master64 = useDualHash
      ? await pivault2DeriveMasterKeyDual(engine, {
          suiteId, suiteBitmap, pskFlags, kemResults, pskKey32, pkHash: pub.pkHash, fileSalt,
        })
      : pivault2DeriveMasterKey(engine, {
          suiteId, suiteBitmap, pskFlags, kemResults, pskKey32, pkHash: pub.pkHash, fileSalt,
        });
    aeadKey = new Uint8Array(master64.subarray(0, 32));
    noncePrefix = new Uint8Array(master64.subarray(32, 36));

    const rtag = computeBlindedRecipientTag(engine, fileSalt, pub.pkHash);
    const totalHeaderBytes =
      C.PREAMBLE_BYTES + kemResults.reduce((acc, item) => acc + C.KEM_ENTRY_HDR_BYTES + item.ct.byteLength, 0);

    const hdr = new Uint8Array(totalHeaderBytes);
    hdr.set(engine.asciiBytes(C.FILE_MAGIC_V2), 0);
    writeU16LE(hdr, 8, C.VERSION_V2);
    writeU16LE(hdr, 10, suiteId);
    writeU16LE(hdr, 12, suiteBitmap);
    writeU16LE(hdr, 14, kemResults.length);
    writeU32LE(hdr, 16, chunkSize);
    writeU32LE(hdr, 20, pskFlags);
    writeU32LE(hdr, 24, totalHeaderBytes);
    writeU32LE(hdr, 28, 0);
    hdr.set(fileSalt, 32);
    hdr.set(rtag, 48);

    let off = C.PREAMBLE_BYTES;
    for (const item of kemResults) {
      writeU16LE(hdr, off, item.algBit);
      writeU32LE(hdr, off + 2, item.ct.byteLength);
      off += C.KEM_ENTRY_HDR_BYTES;
      hdr.set(item.ct, off);
      off += item.ct.byteLength;
    }

    const cmt4Tag = useDualHash
      ? await computePivault2Cmt4TagDual(engine, master64, hdr)
      : computePivault2Cmt4Tag(engine, master64, hdr);
    hdr.set(cmt4Tag, 80);

    const headerHash = engine.sha3_256(hdr);
    const aead = await engine.createAes256GcmContext(aeadKey, Boolean(options.forcePureJsGcm));

    const totalChunks = pt.byteLength === 0 ? 1 : Math.ceil(pt.byteLength / chunkSize);
    const out = new Uint8Array(totalHeaderBytes + pt.byteLength + totalChunks * (5 + C.TAG_BYTES));
    out.set(hdr, 0);

    let outOff = totalHeaderBytes;
    for (let chunkIdx = 0; chunkIdx < totalChunks; chunkIdx++) {
      const start = chunkIdx * chunkSize;
      const end = Math.min(pt.byteLength, start + chunkSize);
      const curLen = end - start;
      const finalFlag = chunkIdx === totalChunks - 1 ? 1 : 0;
      const { nonce, aad } = buildChunkNonceAndAad(noncePrefix, headerHash, chunkIdx, finalFlag, curLen);
      const ctWithTag = await aead.encryptChunk(nonce, aad, pt.subarray(start, end));
      writeU32LE(out, outOff, curLen);
      out[outOff + 4] = finalFlag;
      outOff += 5;
      out.set(ctWithTag, outOff);
      outOff += ctWithTag.byteLength;
    }

    return {
      sealedBytes: out,
      protocolVersion: 2,
      suiteId,
      suiteBitmap,
      algorithms: suiteInfo.algorithms.map((a) => a.name),
      pskFlags,
      kdfInfo,
      chunks: totalChunks,
      headerBytes: totalHeaderBytes,
      plaintextBytes: pt.byteLength,
      rtagHex: engine.bytesToHex(rtag),
      cmt4TagHex: engine.bytesToHex(cmt4Tag),
      headerSha3_256: engine.bytesToHex(headerHash),
      recipientFingerprint: pub.fingerprint,
    };
  } finally {
    for (const buf of toZero) buf?.fill(0);
    pskKey32?.fill(0);
    master64?.fill(0);
    aeadKey?.fill(0);
    noncePrefix?.fill(0);
  }
}

/**
 * Decrypts PIVAULT2 (3-family 0x0201/0x0202, BSI-384+ 0x0203/0x0204, 4-family 0x0207/0x0208)
 * OR legacy PIVAULT1 (0x0105/0x0106) containers transparently.
 */
export async function pivault2Decrypt(secBytes, containerBytes, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const ctFile = containerBytes instanceof Uint8Array ? containerBytes : new Uint8Array(containerBytes);

  if (ctFile.byteLength >= 8 && engine.ctMemEq(ctFile.subarray(0, 8), engine.asciiBytes(C.FILE_MAGIC_V1))) {
    if (options.requireV2 === true) {
      throw new Error('Downgrade rejected: container is legacy PIVAULT1, but requireV2=true');
    }
    if (ctFile.byteLength < 12) throw new Error('Truncated PIVAULT1 header');
    const v1Suite = readU16LE(ctFile, 10);
    if (v1Suite === C.SUITE_V1_ONLINE) {
      if (options.requirePsk === true) throw new Error('Downgrade rejected: PIVAULT1 Suite 0x0105 has no PSK');
      const res = await engine.pivaultDecrypt(secBytes, ctFile, options);
      return { ...res, protocolVersion: 1, suiteId: C.SUITE_V1_ONLINE };
    }
    if (v1Suite === C.SUITE_V1_PSK) {
      const v1Ext = await loadLegacyV1Ext(options.legacyV1Ext);
      if (!v1Ext) throw new Error('Unable to load pivault-v2-ext.js for legacy Suite 0x0106 decryption');
      const res = await v1Ext.pivaultDecryptWithPsk(secBytes, ctFile, options.pskOptions, { ...options, cryptoEngine: engine });
      return { ...res, protocolVersion: 1 };
    }
    throw new Error(`Unsupported legacy PIVAULT1 suiteId: 0x${v1Suite.toString(16)}`);
  }

  const info = await pivault2Inspect(ctFile, { cryptoEngine: engine });
  if (options.requirePsk === true && !info.hasPsk) {
    throw new Error('Downgrade rejected: container is non-PSK, but requirePsk=true');
  }
  const kemBitmap = info.suiteBitmap & ~SUITE_BITS.PSK_ARGON2ID;
  if ((kemBitmap & ~ACTIVE_KEMS_MASK) !== 0) {
    throw new Error(`Suite ${info.suiteHex} uses KEM bits not yet active in this runtime`);
  }

  const needsX448 = (kemBitmap & SUITE_BITS.X448) !== 0;
  const needsFrodo = (kemBitmap & SUITE_BITS.FRODOKEM_1344) !== 0;
  const useDualHash = needsFrodo;
  const x448 = needsX448 ? await loadX448(options.x448) : null;
  const frodo = needsFrodo ? await loadFrodo(options.frodo) : null;
  const sec = await pivault2ParseSec(secBytes, { cryptoEngine: engine, x448, frodo });

  const hdr = ctFile.subarray(0, info.headerBytes);
  const fileSalt = hdr.subarray(32, 48);
  const hdrRtag = hdr.subarray(48, 80);
  const hdrCmt4 = hdr.subarray(80, 112);

  // Step 1: Verify blinded recipient tag rtag before KEM decapsulation
  const expectedRtag = computeBlindedRecipientTag(engine, fileSalt, sec.pkHash);
  if (!engine.ctMemEq(expectedRtag, hdrRtag)) {
    throw new Error('Blinded recipient tag mismatch (wrong secret key or tampered header)');
  }

  const toZero = [];
  let pskKey32 = null, kdfInfo = null, master64 = null, aeadKey = null, noncePrefix = null;

  try {
    if (info.hasPsk) {
      const pskRes = await derivePivault2PskKey(engine, options.pskOptions, sec.pkHash, fileSalt, info.pskFlags);
      pskKey32 = pskRes.pskKey32;
      kdfInfo = pskRes.kdfInfo;
    }

    const kemResults = [];
    for (const entry of info.kemEntries) {
      const ct = hdr.subarray(entry.ctOffset, entry.ctOffset + entry.ctLen);
      let ss;
      if (entry.algBit === SUITE_BITS.X25519) {
        if (!sec.skX25519) throw new Error('Secret key missing X25519 component');
        ss = engine.x25519ScalarMult(sec.skX25519, ct);
        if (isAllZero(ss)) throw new Error('X25519 decapsulation rejected low-order ephemeral point');
      } else if (entry.algBit === SUITE_BITS.ML_KEM_1024) {
        if (!sec.skMlkem) throw new Error('Secret key missing ML-KEM-1024 component');
        ss = engine.mlkem1024Decaps(ct, sec.skMlkem);
      } else if (entry.algBit === SUITE_BITS.PI_HQC_256) {
        if (!sec.dkPihqc) throw new Error('Secret key missing pi-HQC-256 component');
        ss = engine.pihqcDecaps(256, ct, sec.dkPihqc);
      } else if (entry.algBit === SUITE_BITS.X448) {
        if (!sec.skX448) throw new Error('Secret key missing X448 component');
        ss = x448.x448SharedSecret(sec.skX448, ct);
      } else if (entry.algBit === SUITE_BITS.FRODOKEM_1344) {
        if (!sec.skFrodo) throw new Error('Secret key missing FrodoKEM-1344 component');
        ss = frodo.frodoKem1344Decaps(ct, sec.skFrodo, engine);
      } else {
        throw new Error(`Unsupported KEM algBit 0x${entry.algBit.toString(16)}`);
      }
      toZero.push(ss);
      kemResults.push({ algBit: entry.algBit, ct, ss });
    }

    master64 = useDualHash
      ? await pivault2DeriveMasterKeyDual(engine, {
          suiteId: info.suiteId,
          suiteBitmap: info.suiteBitmap,
          pskFlags: info.pskFlags,
          kemResults,
          pskKey32,
          pkHash: sec.pkHash,
          fileSalt,
        })
      : pivault2DeriveMasterKey(engine, {
          suiteId: info.suiteId,
          suiteBitmap: info.suiteBitmap,
          pskFlags: info.pskFlags,
          kemResults,
          pskKey32,
          pkHash: sec.pkHash,
          fileSalt,
        });

    // Step 2: Mandatory constant-time CMT-4 Key Commitment verification BEFORE AEAD decryption
    const computedCmt4 = useDualHash
      ? await computePivault2Cmt4TagDual(engine, master64, hdr)
      : computePivault2Cmt4Tag(engine, master64, hdr);
    if (!engine.ctMemEq(computedCmt4, hdrCmt4)) {
      throw new Error('CMT-4 key commitment verification failed (wrong passphrase/PSK, tampered header, or forged commitment)');
    }

    aeadKey = new Uint8Array(master64.subarray(0, 32));
    noncePrefix = new Uint8Array(master64.subarray(32, 36));
    const headerHash = engine.sha3_256(hdr);
    const aead = await engine.createAes256GcmContext(aeadKey, Boolean(options.forcePureJsGcm));

    let off = info.headerBytes, chunkIdx = 0, sawFinal = false, totalPt = 0;
    const ptChunks = [];
    while (true) {
      if (off + 5 > ctFile.byteLength) throw new Error('Authentication failed: truncated stream before final chunk');
      const ptLen = readU32LE(ctFile, off);
      const finalFlag = ctFile[off + 4];
      off += 5;
      if (ptLen > info.chunkSize || finalFlag > 1 || off + ptLen + C.TAG_BYTES > ctFile.byteLength) {
        throw new Error('Authentication failed: corrupted chunk framing');
      }
      const ctWithTag = ctFile.subarray(off, off + ptLen + C.TAG_BYTES);
      off += ptLen + C.TAG_BYTES;
      const { nonce, aad } = buildChunkNonceAndAad(noncePrefix, headerHash, chunkIdx, finalFlag, ptLen);
      let ptChunk;
      try {
        ptChunk = await aead.decryptChunk(nonce, aad, ctWithTag);
      } catch {
        throw new Error(`AEAD TAG VERIFICATION FAILED at chunk ${chunkIdx}`);
      }
      ptChunks.push(ptChunk);
      totalPt += ptChunk.byteLength;
      chunkIdx++;
      if (finalFlag === 1) {
        if (off !== ctFile.byteLength) throw new Error('Authentication failed: trailing unauthenticated data');
        sawFinal = true;
        break;
      }
    }
    if (!sawFinal) throw new Error('Authentication failed: missing final chunk');

    const plaintext = new Uint8Array(totalPt);
    for (let dst = 0, i = 0; i < ptChunks.length; dst += ptChunks[i++].byteLength) plaintext.set(ptChunks[i], dst);

    return {
      plaintext,
      protocolVersion: 2,
      suiteId: info.suiteId,
      suiteBitmap: info.suiteBitmap,
      algorithms: info.algorithms,
      pskFlags: info.pskFlags,
      kdfInfo,
      chunks: chunkIdx,
      plaintextBytes: totalPt,
      rtagHex: info.rtagHex,
      cmt4TagHex: info.cmt4TagHex,
      headerSha3_256: info.headerSha3_256,
      recipientFingerprint: sec.fingerprint,
    };
  } finally {
    for (const buf of toZero) buf?.fill(0);
    pskKey32?.fill(0);
    master64?.fill(0);
    aeadKey?.fill(0);
    noncePrefix?.fill(0);
  }
}

// ===========================================================================
// 6. PIVSENC2 Passphrase-Wrapped .sec Key Format (PIVSEC01 + PIVSEC02 + PIVSENC1)
// ===========================================================================

export async function isWrappedSecV1OrV2(bytes, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const raw = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (raw.byteLength < 8) return { wrapped: false, version: 0 };
  if (engine.ctMemEq(raw.subarray(0, 8), engine.asciiBytes(C.SEC_ENC_MAGIC_V2))) {
    return { wrapped: true, version: 2, magic: C.SEC_ENC_MAGIC_V2 };
  }
  if (engine.ctMemEq(raw.subarray(0, 8), engine.asciiBytes(C.SEC_ENC_MAGIC_V1))) {
    return { wrapped: true, version: 1, magic: C.SEC_ENC_MAGIC_V1 };
  }
  return { wrapped: false, version: 0 };
}

async function derivePivsenc2Keys(engine, passphrase, hdr76, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const kdfId = hdr76[10];
  const kdfProfile = hdr76[11];
  const kdfParam = readU32LE(hdr76, 12);
  const salt = hdr76.subarray(16, 32);

  const pwBytes = ENC.encode(passphrase);
  let kdfOut32;
  try {
    if (kdfId === C.SEC_ENC_KDF_ARGON2ID) {
      if ((kdfProfile !== 1 && kdfProfile !== 2) || kdfParam !== 0) {
        throw new Error(`Invalid PIVSENC2 Argon2id header (profile=${kdfProfile}, param=${kdfParam})`);
      }
      const a2 = typeof options.argon2idOverride === 'function' ? null : await loadArgon2id();
      kdfOut32 =
        typeof options.argon2idOverride === 'function'
          ? await options.argon2idOverride(pwBytes, salt, kdfProfile, C.DOMAIN_SEC_KDF_AD)
          : a2.argon2idProfile(pwBytes, salt, kdfProfile, C.DOMAIN_SEC_KDF_AD);
    } else if (kdfId === C.SEC_ENC_KDF_PBKDF2) {
      if (kdfProfile !== 0 || kdfParam < C.SEC_ENC_MIN_PBKDF2_ITERS || kdfParam > C.SEC_ENC_MAX_PBKDF2_ITERS) {
        throw new Error(`Invalid PIVSENC2 PBKDF2 header (profile=${kdfProfile}, iters=${kdfParam})`);
      }
      const baseKey = await crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
      kdfOut32 = new Uint8Array(
        await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: kdfParam }, baseKey, 256)
      );
    } else {
      throw new Error(`Unsupported PIVSENC2 kdfId: 0x${kdfId.toString(16)}`);
    }
  } finally {
    pwBytes.fill(0);
  }

  const hdrZeroTag = new Uint8Array(hdr76);
  hdrZeroTag.fill(0, 44, 76);

  const master64 = engine
    .createSha3_512()
    .absorb(engine.asciiBytes(C.DOMAIN_SEC_KEY))
    .absorb(kdfOut32)
    .absorb(hdrZeroTag)
    .finalize()
    .squeeze(64);
  kdfOut32.fill(0);

  const aeadKey = new Uint8Array(master64.subarray(0, 32));
  const commitKey = new Uint8Array(master64.subarray(32, 64));
  master64.fill(0);

  const cmt4Tag = engine
    .createSha3_512()
    .absorb(engine.asciiBytes(C.DOMAIN_SEC_CMT4))
    .absorb(commitKey)
    .absorb(hdrZeroTag)
    .finalize()
    .squeeze(32);
  commitKey.fill(0);

  return { aeadKey, cmt4Tag, kdfId, kdfProfile, kdfParam };
}

export async function wrapSecV2(secBytes, passphrase, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const rawSec = secBytes instanceof Uint8Array ? secBytes : new Uint8Array(secBytes);
  const parsed = await pivault2ParseSec(rawSec, { cryptoEngine: engine, x448: options.x448 });
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Passphrase must be a non-empty string');
  }

  const usePbkdf2 = options.kdf === 'pbkdf2';
  const kdfId = usePbkdf2 ? C.SEC_ENC_KDF_PBKDF2 : C.SEC_ENC_KDF_ARGON2ID;
  const kdfProfile = usePbkdf2 ? 0 : (options.argon2Profile ?? 1);
  const kdfParam = usePbkdf2 ? (options.pbkdf2Iterations ?? 600000) : 0;

  const salt = options.salt ? new Uint8Array(options.salt) : engine.randomBytes(16);
  const iv = options.iv ? new Uint8Array(options.iv) : engine.randomBytes(12);
  if (salt.byteLength !== 16 || iv.byteLength !== 12) {
    throw new Error('PIVSENC2 requires 16-byte salt and 12-byte iv');
  }

  const hdr76 = new Uint8Array(C.SEC_ENC_V2_HDR_BYTES);
  hdr76.set(engine.asciiBytes(C.SEC_ENC_MAGIC_V2), 0);
  writeU16LE(hdr76, 8, C.SEC_ENC_V2_VERSION);
  hdr76[10] = kdfId;
  hdr76[11] = kdfProfile;
  writeU32LE(hdr76, 12, kdfParam);
  hdr76.set(salt, 16);
  hdr76.set(iv, 32);

  const { aeadKey, cmt4Tag } = await derivePivsenc2Keys(engine, passphrase, hdr76, options);
  hdr76.set(cmt4Tag, 44);

  try {
    const aead = await engine.createAes256GcmContext(aeadKey, Boolean(options.forcePureJsGcm));
    const ctWithTag = await aead.encryptChunk(iv, hdr76, rawSec);
    const wrappedBytes = engine.concatBytes(hdr76, ctWithTag);
    return {
      wrappedBytes,
      version: 2,
      kdf: usePbkdf2 ? 'pbkdf2-sha256' : 'argon2id',
      argon2Profile: usePbkdf2 ? null : ARGON2ID_PROFILES[kdfProfile],
      cmt4TagHex: engine.bytesToHex(cmt4Tag),
      fingerprint: parsed.fingerprint,
    };
  } finally {
    aeadKey.fill(0);
  }
}

export async function unwrapSecV2(wrappedBytes, passphrase, options = {}) {
  const C = PIVAULT2_CONSTANTS;
  const engine = await loadCryptoEngine(options.cryptoEngine);
  const raw = wrappedBytes instanceof Uint8Array ? wrappedBytes : new Uint8Array(wrappedBytes);
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Enter the passphrase to unlock this encrypted .sec key');
  }

  const kind = await isWrappedSecV1OrV2(raw, { cryptoEngine: engine });
  if (!kind.wrapped) throw new Error('Not a valid PIVSENC2 or PIVSENC1 passphrase-protected .sec key');
  if (kind.version === 1) {
    if (options.requireV2 === true) throw new Error('Downgrade rejected: .sec key is legacy PIVSENC1');
    const legacy = await engine.unwrapSecWithPassphrase(raw, passphrase, options);
    return { ...legacy, version: 1, kdf: 'pbkdf2-sha256' };
  }

  if (raw.byteLength < C.SEC_ENC_V2_HDR_BYTES + 16 + C.TAG_BYTES || raw.byteLength > 262144) {
    throw new Error(`Invalid PIVSENC2 length: ${raw.byteLength} B`);
  }

  const hdr76 = raw.subarray(0, C.SEC_ENC_V2_HDR_BYTES);
  const version = readU16LE(hdr76, 8);
  if (version !== C.SEC_ENC_V2_VERSION) throw new Error(`Unsupported PIVSENC2 version: ${version}`);
  const iv = hdr76.subarray(32, 44);
  const storedCmt4 = hdr76.subarray(44, 76);
  const ctWithTag = raw.subarray(C.SEC_ENC_V2_HDR_BYTES);

  const { aeadKey, cmt4Tag, kdfId, kdfProfile } = await derivePivsenc2Keys(engine, passphrase, hdr76, options);

  let secBytes = null;
  try {
    if (!engine.ctMemEq(cmt4Tag, storedCmt4)) {
      throw new Error('PIVSENC2 CMT-4 key commitment verification failed (wrong passphrase or tampered header)');
    }
    const aead = await engine.createAes256GcmContext(aeadKey, Boolean(options.forcePureJsGcm));
    try {
      secBytes = await aead.decryptChunk(iv, hdr76, ctWithTag);
    } catch {
      throw new Error('PIVSENC2 AES-256-GCM verification failed (corrupted payload)');
    }
    const parsed = await pivault2ParseSec(secBytes, { cryptoEngine: engine, x448: options.x448 });
    return {
      secBytes,
      parsed,
      version: 2,
      kdf: kdfId === C.SEC_ENC_KDF_ARGON2ID ? 'argon2id' : 'pbkdf2-sha256',
      argon2Profile: kdfId === C.SEC_ENC_KDF_ARGON2ID ? ARGON2ID_PROFILES[kdfProfile] : null,
      cmt4TagHex: engine.bytesToHex(cmt4Tag),
      fingerprint: parsed.fingerprint,
    };
  } catch (err) {
    if (secBytes) secBytes.fill(0);
    throw err;
  } finally {
    aeadKey.fill(0);
  }
}

export function isAnyWrappedSec(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  if (b.byteLength < 8) return false;
  return (
    b[0] === 0x50 && b[1] === 0x49 && b[2] === 0x56 && b[3] === 0x53 &&
    b[4] === 0x45 && b[5] === 0x4e && b[6] === 0x43 && (b[7] === 0x31 || b[7] === 0x32)
  );
}

export function containerRequiresPsk(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  if (b.byteLength < 14) return false;
  const isPiv =
    b[0] === 0x50 && b[1] === 0x49 && b[2] === 0x56 && b[3] === 0x41 &&
    b[4] === 0x55 && b[5] === 0x4c && b[6] === 0x54;
  if (!isPiv) return false;
  if (b[7] === 0x32) return (readU16LE(b, 12) & SUITE_BITS.PSK_ARGON2ID) !== 0;
  if (b[7] === 0x31) return readU16LE(b, 10) === PIVAULT2_CONSTANTS.SUITE_V1_PSK;
  return false;
}
