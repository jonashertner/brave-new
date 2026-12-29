/**
 * brave.new v1.0.0 Zero-Dependency FrodoKEM-1344-SHAKE (ISO/IEC 18033-2 / BSI / ANSSI Spec)
 *
 * 5th Orthogonal Unstructured Ring-Free Post-Quantum Lattice KEM (Plain LWE, Category 5):
 *   - n = 1344, nbar = 8, q = 65536 (D = 16), B = 4
 *   - Exact FrodoKEM-1344 discrete Gaussian CDF table T_chi (sigma = 1.4)
 *   - On-the-fly SHAKE128 matrix A row expansion (Frodo.Gen Algorithm 8, zero 3.6 MB RAM spike)
 *   - SHAKE256 domain-separated sampling (0x5F KeyGen, 0x96 Encaps) & Fujisaki-Okamoto implicit rejection
 *   - Exact wire sizes: pk = 21,520 B, sk = 43,088 B, ct = 21,632 B, ss = 32 B
 *   - Strictly constant-time branchless noise sampling, Decode, and FO re-encryption comparison
 *   - Automatically accelerates via site/wasm-accel.js i64 Keccak-f[1600] when loaded
 */

export const FRODO1344_N = 1344;
export const FRODO1344_NBAR = 8;
export const FRODO1344_D = 16;
export const FRODO1344_B = 4;
export const FRODO1344_LEN_SEED_A = 16;
export const FRODO1344_LEN_Z = 16;
export const FRODO1344_LEN_MU = 32;
export const FRODO1344_LEN_S = 32;
export const FRODO1344_LEN_SEED_SE = 64;
export const FRODO1344_LEN_PKH = 32;
export const FRODO1344_LEN_K = 32;
export const FRODO1344_LEN_SS = 32;

export const FRODO1344_PK_BYTES = 21520; // 16 + 1344 * 8 * 2
export const FRODO1344_SK_BYTES = 43088; // 32 + 21520 + 21504 + 32
export const FRODO1344_CT_BYTES = 21632; // 21504 + 128
export const FRODO1344_SS_BYTES = 32;

// Exact ISO/BSI FrodoKEM-1344 CDF table T_chi (sigma = 1.4, support {-6..+6})
export const FRODO1344_CDF_TABLE = new Uint16Array([
  9142, 23462, 30338, 32361, 32725, 32765, 32767,
]);

let cachedEngine = null;
async function loadEngine(explicit = null) {
  if (explicit) return explicit;
  if (cachedEngine) return cachedEngine;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__) {
    cachedEngine = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__;
    return cachedEngine;
  }
  for (const spec of ["./crypto-engine.js", "../site/crypto-engine.js"]) {
    try {
      cachedEngine = await import(spec);
      return cachedEngine;
    } catch {}
  }
  throw new Error("Unable to locate crypto-engine.js for FrodoKEM-1344-SHAKE");
}

function getEngineSync(explicit = null) {
  if (explicit) return explicit;
  if (cachedEngine) return cachedEngine;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__) {
    cachedEngine = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__;
    return cachedEngine;
  }
  throw new Error("Pass cryptoEngine or call initFrodoEngine() first");
}

export async function initFrodoEngine(explicit = null) {
  return loadEngine(explicit);
}

/**
 * Constant-time branchless FrodoKEM-1344 error sample (Algorithm 5).
 * Maps a uniform 16-bit integer r to signed e in {-6..6} represented mod 2^16.
 */
export function frodoSample(r16) {
  const sign = r16 & 1;
  const t = (r16 >>> 1) & 0x7fff;
  let e = 0;
  // Fixed 6 comparisons, zero secret branches: add 1 iff t > CDF_TABLE[z]
  for (let z = 0; z < 6; z++) {
    e += ((FRODO1344_CDF_TABLE[z] - t) >>> 31) & 1;
  }
  const negMask = -sign; // 0 if sign==0, -1 if sign==1
  return ((e ^ negMask) - negMask) & 0xffff;
}

function sampleMatrixFromBytes(rawBytes, byteOff, count, outU16) {
  for (let i = 0; i < count; i++) {
    const p = byteOff + (i << 1);
    const r = rawBytes[p] | (rawBytes[p + 1] << 8);
    outU16[i] = frodoSample(r);
  }
}

/**
 * Algorithm 8 (Frodo.Gen via SHAKE128): expands row i of public matrix A (1344 u16 entries).
 */
function genMatrixRow(engine, seedA16, rowIdx, rowBufBytes, outU16) {
  rowBufBytes[0] = rowIdx & 0xff;
  rowBufBytes[1] = (rowIdx >>> 8) & 0xff;
  // seedA16 is already placed at rowBufBytes[2..18]
  const raw = engine.shake128(rowBufBytes, FRODO1344_N * 2);
  for (let j = 0; j < FRODO1344_N; j++) {
    const p = j << 1;
    outU16[j] = raw[p] | (raw[p + 1] << 8);
  }
}

function packU16LE(srcU16, dstBytes, dstOff) {
  for (let i = 0; i < srcU16.length; i++) {
    const v = srcU16[i];
    const p = dstOff + (i << 1);
    dstBytes[p] = v & 0xff;
    dstBytes[p + 1] = (v >>> 8) & 0xff;
  }
}

function unpackU16LE(srcBytes, srcOff, count, dstU16) {
  for (let i = 0; i < count; i++) {
    const p = srcOff + (i << 1);
    dstU16[i] = srcBytes[p] | (srcBytes[p + 1] << 8);
  }
}

/**
 * Frodo.Encode (Algorithm 1): maps 32-byte mu (256 bits) to 8x8 matrix (B = 4 bits/entry << 12).
 */
function frodoEncode(mu32, out64) {
  for (let i = 0; i < 32; i++) {
    const b = mu32[i];
    out64[i << 1] = ((b & 0x0f) << 12) & 0xffff;
    out64[(i << 1) + 1] = (((b >>> 4) & 0x0f) << 12) & 0xffff;
  }
}

/**
 * Frodo.Decode (Algorithm 2): branchless rounding (m + 2^11) >>> 12 mod 16 -> 32-byte mu.
 */
function frodoDecode(mat64, out32) {
  for (let i = 0; i < 32; i++) {
    const lo = ((mat64[i << 1] + 2048) >>> 12) & 0x0f;
    const hi = ((mat64[(i << 1) + 1] + 2048) >>> 12) & 0x0f;
    out32[i] = lo | (hi << 4);
  }
}

function ctEqualBytes(a, b) {
  if (a.byteLength !== b.byteLength) return 0;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  // Returns 1 iff diff === 0, else 0 (branchless)
  return (((diff | -diff) >>> 31) ^ 1) & 1;
}

function ctSelect32(a, b, condBit) {
  const mask = -condBit & 0xff;
  const inv = mask ^ 0xff;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = (a[i] & mask) | (b[i] & inv);
  return out;
}

/**
 * Deterministic FrodoKEM-1344-SHAKE KeyGen from 112-byte randomness (s 32 || seedSE 64 || z 16).
 */
export function frodoKem1344KeyGenDerand(rand112, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  if (!(rand112 instanceof Uint8Array) || rand112.byteLength !== 112) {
    throw new Error("FrodoKEM-1344 KeyGen randomness must be 112 bytes");
  }
  const s = rand112.subarray(0, 32);
  const seedSE = rand112.subarray(32, 96);
  const z = rand112.subarray(96, 112);

  const seedA = engine.shake256(z, FRODO1344_LEN_SEED_A);

  const seInput = new Uint8Array(1 + FRODO1344_LEN_SEED_SE);
  seInput[0] = 0x5f;
  seInput.set(seedSE, 1);
  const seBytes = engine.shake256(seInput, 2 * FRODO1344_N * FRODO1344_NBAR * 2);
  seInput.fill(0);

  const matSize = FRODO1344_N * FRODO1344_NBAR; // 10,752 u16
  // Sample S^T (nbar x n) and E (n x nbar)
  const sT = new Uint16Array(matSize);
  const B = new Uint16Array(matSize); // starts initialized to E
  sampleMatrixFromBytes(seBytes, 0, matSize, sT);
  sampleMatrixFromBytes(seBytes, matSize * 2, matSize, B);
  seBytes.fill(0);

  // Compute B = A * S + E row-by-row (zero 3.6 MB A matrix allocation)
  const rowIn = new Uint8Array(2 + FRODO1344_LEN_SEED_A);
  rowIn.set(seedA, 2);
  const rowA = new Uint16Array(FRODO1344_N);

  for (let i = 0; i < FRODO1344_N; i++) {
    genMatrixRow(engine, seedA, i, rowIn, rowA);
    const bRow = i * FRODO1344_NBAR;
    for (let j = 0; j < FRODO1344_NBAR; j++) {
      const sOff = j * FRODO1344_N;
      let acc = B[bRow + j];
      for (let k = 0; k < FRODO1344_N; k++) {
        acc = (acc + Math.imul(rowA[k], sT[sOff + k])) & 0xffff;
      }
      B[bRow + j] = acc;
    }
  }

  const pk = new Uint8Array(FRODO1344_PK_BYTES);
  pk.set(seedA, 0);
  packU16LE(B, pk, FRODO1344_LEN_SEED_A);

  const pkh = engine.shake256(pk, FRODO1344_LEN_PKH);
  const sk = new Uint8Array(FRODO1344_SK_BYTES);
  sk.set(s, 0);
  sk.set(pk, 32);
  packU16LE(sT, sk, 32 + FRODO1344_PK_BYTES);
  sk.set(pkh, 32 + FRODO1344_PK_BYTES + matSize * 2);

  sT.fill(0);
  B.fill(0);
  rowA.fill(0);
  return { pk, sk };
}

/**
 * Generates a FrodoKEM-1344-SHAKE keypair from a 32-byte master seed (for PIVAULT2).
 */
export function frodoKem1344KeyGenFromSeed(seed32, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  if (!(seed32 instanceof Uint8Array) || seed32.byteLength !== 32) {
    throw new Error("Seed must be 32 bytes");
  }
  const dom = engine.asciiBytes("PIVAULT2-FRODO1344-KG");
  const inp = engine.concatBytes(dom, seed32);
  const rand112 = engine.shake256(inp, 112);
  inp.fill(0);
  try {
    return frodoKem1344KeyGenDerand(rand112, engine);
  } finally {
    rand112.fill(0);
  }
}

export function frodoKem1344KeyGen(explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  const rand112 = engine.randomBytes(112);
  try {
    return frodoKem1344KeyGenDerand(rand112, engine);
  } finally {
    rand112.fill(0);
  }
}

/**
 * Shared encryption core used by both Encaps and Decaps FO re-encryption.
 * Computes C1 = S' * A + E' and C2 = S' * B + E'' + Encode(mu), packed into 21,632 B.
 */
function frodoEncryptCore(engine, seedA, Bmat, seedSE, mu32) {
  const matSize = FRODO1344_N * FRODO1344_NBAR;
  const eppSize = FRODO1344_NBAR * FRODO1344_NBAR; // 64

  const seInput = new Uint8Array(1 + FRODO1344_LEN_SEED_SE);
  seInput[0] = 0x96;
  seInput.set(seedSE, 1);
  const seBytes = engine.shake256(seInput, (2 * matSize + eppSize) * 2);
  seInput.fill(0);

  const sp = new Uint16Array(matSize);  // S' (nbar x n)
  const C1 = new Uint16Array(matSize);  // starts as E' (nbar x n)
  const C2 = new Uint16Array(eppSize);  // starts as E'' (nbar x nbar)
  sampleMatrixFromBytes(seBytes, 0, matSize, sp);
  sampleMatrixFromBytes(seBytes, matSize * 2, matSize, C1);
  sampleMatrixFromBytes(seBytes, matSize * 4, eppSize, C2);
  seBytes.fill(0);

  // C1 = S' * A + E' (row-by-row generation of A)
  const rowIn = new Uint8Array(2 + FRODO1344_LEN_SEED_A);
  rowIn.set(seedA, 2);
  const rowA = new Uint16Array(FRODO1344_N);
  for (let i = 0; i < FRODO1344_N; i++) {
    genMatrixRow(engine, seedA, i, rowIn, rowA);
    for (let j = 0; j < FRODO1344_NBAR; j++) {
      const sVal = sp[j * FRODO1344_N + i];
      const cRow = j * FRODO1344_N;
      for (let k = 0; k < FRODO1344_N; k++) {
        C1[cRow + k] = (C1[cRow + k] + Math.imul(sVal, rowA[k])) & 0xffff;
      }
    }
  }

  // V = S' * B + E'' (nbar x nbar), then C2 = V + Encode(mu)
  const encMu = new Uint16Array(eppSize);
  frodoEncode(mu32, encMu);
  for (let i = 0; i < FRODO1344_NBAR; i++) {
    const spRow = i * FRODO1344_N;
    for (let j = 0; j < FRODO1344_NBAR; j++) {
      let acc = (C2[i * FRODO1344_NBAR + j] + encMu[i * FRODO1344_NBAR + j]) & 0xffff;
      for (let k = 0; k < FRODO1344_N; k++) {
        acc = (acc + Math.imul(sp[spRow + k], Bmat[k * FRODO1344_NBAR + j])) & 0xffff;
      }
      C2[i * FRODO1344_NBAR + j] = acc;
    }
  }

  const ct = new Uint8Array(FRODO1344_CT_BYTES);
  packU16LE(C1, ct, 0);
  packU16LE(C2, ct, matSize * 2);

  sp.fill(0);
  C1.fill(0);
  C2.fill(0);
  encMu.fill(0);
  rowA.fill(0);
  return ct;
}

/**
 * Deterministic FrodoKEM-1344-SHAKE Encapsulation (Algorithm 13).
 */
export function frodoKem1344EncapsDerand(pk, mu32, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  if (!(pk instanceof Uint8Array) || pk.byteLength !== FRODO1344_PK_BYTES) {
    throw new Error(`FrodoKEM-1344 public key must be ${FRODO1344_PK_BYTES} bytes`);
  }
  if (!(mu32 instanceof Uint8Array) || mu32.byteLength !== FRODO1344_LEN_MU) {
    throw new Error("FrodoKEM-1344 encapsulation coins mu must be 32 bytes");
  }

  const seedA = pk.subarray(0, FRODO1344_LEN_SEED_A);
  const Bmat = new Uint16Array(FRODO1344_N * FRODO1344_NBAR);
  unpackU16LE(pk, FRODO1344_LEN_SEED_A, FRODO1344_N * FRODO1344_NBAR, Bmat);

  const pkh = engine.shake256(pk, FRODO1344_LEN_PKH);
  const gIn = new Uint8Array(FRODO1344_LEN_PKH + FRODO1344_LEN_MU);
  gIn.set(pkh, 0);
  gIn.set(mu32, FRODO1344_LEN_PKH);
  const gOut = engine.shake256(gIn, FRODO1344_LEN_SEED_SE + FRODO1344_LEN_K);
  gIn.fill(0);

  const seedSE = gOut.subarray(0, FRODO1344_LEN_SEED_SE);
  const k = gOut.subarray(FRODO1344_LEN_SEED_SE, FRODO1344_LEN_SEED_SE + FRODO1344_LEN_K);

  const ct = frodoEncryptCore(engine, seedA, Bmat, seedSE, mu32);
  const ssIn = new Uint8Array(FRODO1344_CT_BYTES + FRODO1344_LEN_K);
  ssIn.set(ct, 0);
  ssIn.set(k, FRODO1344_CT_BYTES);
  const ss = engine.shake256(ssIn, FRODO1344_SS_BYTES);

  gOut.fill(0);
  ssIn.fill(0);
  Bmat.fill(0);
  return { ct, ss };
}

export function frodoKem1344Encaps(pk, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  const mu32 = engine.randomBytes(FRODO1344_LEN_MU);
  try {
    return frodoKem1344EncapsDerand(pk, mu32, engine);
  } finally {
    mu32.fill(0);
  }
}

/**
 * Constant-time FrodoKEM-1344-SHAKE Decapsulation with Fujisaki-Okamoto implicit rejection (Algorithm 14).
 */
export function frodoKem1344Decaps(ct, sk, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  if (!(ct instanceof Uint8Array) || ct.byteLength !== FRODO1344_CT_BYTES) {
    throw new Error(`FrodoKEM-1344 ciphertext must be ${FRODO1344_CT_BYTES} bytes`);
  }
  if (!(sk instanceof Uint8Array) || sk.byteLength !== FRODO1344_SK_BYTES) {
    throw new Error(`FrodoKEM-1344 secret key must be ${FRODO1344_SK_BYTES} bytes`);
  }

  const matSize = FRODO1344_N * FRODO1344_NBAR;
  const eppSize = FRODO1344_NBAR * FRODO1344_NBAR;

  const s = sk.subarray(0, 32);
  const pk = sk.subarray(32, 32 + FRODO1344_PK_BYTES);
  const seedA = pk.subarray(0, FRODO1344_LEN_SEED_A);
  const pkh = sk.subarray(32 + FRODO1344_PK_BYTES + matSize * 2, FRODO1344_SK_BYTES);

  const C1 = new Uint16Array(matSize);
  const C2 = new Uint16Array(eppSize);
  const sT = new Uint16Array(matSize);
  const Bmat = new Uint16Array(matSize);
  unpackU16LE(ct, 0, matSize, C1);
  unpackU16LE(ct, matSize * 2, eppSize, C2);
  unpackU16LE(sk, 32 + FRODO1344_PK_BYTES, matSize, sT);
  unpackU16LE(pk, FRODO1344_LEN_SEED_A, matSize, Bmat);

  // M = C2 - C1 * S mod 2^16 (using S^T: (C1 * S)[i, j] = sum_k C1[i, k] * S^T[j, k])
  const M = new Uint16Array(eppSize);
  for (let i = 0; i < FRODO1344_NBAR; i++) {
    const c1Row = i * FRODO1344_N;
    for (let j = 0; j < FRODO1344_NBAR; j++) {
      const sRow = j * FRODO1344_N;
      let acc = 0;
      for (let k = 0; k < FRODO1344_N; k++) {
        acc = (acc + Math.imul(C1[c1Row + k], sT[sRow + k])) & 0xffff;
      }
      M[i * FRODO1344_NBAR + j] = (C2[i * FRODO1344_NBAR + j] - acc) & 0xffff;
    }
  }

  const muPrime = new Uint8Array(FRODO1344_LEN_MU);
  frodoDecode(M, muPrime);

  const gIn = new Uint8Array(FRODO1344_LEN_PKH + FRODO1344_LEN_MU);
  gIn.set(pkh, 0);
  gIn.set(muPrime, FRODO1344_LEN_PKH);
  const gOut = engine.shake256(gIn, FRODO1344_LEN_SEED_SE + FRODO1344_LEN_K);
  gIn.fill(0);

  const seedSEPrime = gOut.subarray(0, FRODO1344_LEN_SEED_SE);
  const kPrime = gOut.subarray(FRODO1344_LEN_SEED_SE, FRODO1344_LEN_SEED_SE + FRODO1344_LEN_K);

  // FO re-encryption check (branchless constant-time implicit rejection)
  const ctPrime = frodoEncryptCore(engine, seedA, Bmat, seedSEPrime, muPrime);
  const eqBit = ctEqualBytes(ct, ctPrime);
  const kSel = ctSelect32(kPrime, s, eqBit);

  const ssIn = new Uint8Array(FRODO1344_CT_BYTES + FRODO1344_LEN_K);
  ssIn.set(ct, 0);
  ssIn.set(kSel, FRODO1344_CT_BYTES);
  const ss = engine.shake256(ssIn, FRODO1344_SS_BYTES);

  C1.fill(0); C2.fill(0); sT.fill(0); Bmat.fill(0); M.fill(0);
  muPrime.fill(0); gOut.fill(0); ctPrime.fill(0); kSel.fill(0); ssIn.fill(0);
  return ss;
}

export function frodoKem1344ValidateSk(sk, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  if (!(sk instanceof Uint8Array) || sk.byteLength !== FRODO1344_SK_BYTES) {
    throw new Error(`Invalid FrodoKEM-1344 secret key length (${sk?.byteLength})`);
  }
  const pk = sk.subarray(32, 32 + FRODO1344_PK_BYTES);
  const storedPkh = sk.subarray(FRODO1344_SK_BYTES - 32, FRODO1344_SK_BYTES);
  const calcPkh = engine.shake256(pk, FRODO1344_LEN_PKH);
  if (!ctEqualBytes(storedPkh, calcPkh)) {
    throw new Error("FrodoKEM-1344 secret key public-key hash mismatch");
  }
  return true;
}
