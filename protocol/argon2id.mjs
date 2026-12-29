/**
 * Zero-Dependency Pure-JS Argon2id (RFC 9106) and BLAKE2b (RFC 7693)
 *
 * Implements the full Argon2 family (default Argon2id, type = 2, version = 0x13)
 * using 32-bit split-lane typed-array arithmetic with zero BigInt allocations in
 * the compression loop and zero external npm packages. Runs identically in
 * Node.js and modern browsers.
 *
 * Standard profiles for brave.new v1.0.0:
 *   - Profile 1 (interactive): m = 65536 KiB (64 MiB),  t = 3, p = 1, T = 32 B
 *   - Profile 2 (archival):    m = 262144 KiB (256 MiB), t = 4, p = 1, T = 32 B
 *
 * Note on runtime timing: Pure-JS Argon2id executes in a JIT JavaScript VM and
 * cannot guarantee hardware constant-time execution. For hardware constant-time
 * derivation in Node.js, callers may verify or accelerate with native bindings
 * while preserving exact RFC 9106 bit-for-bit output parity.
 */

const TEXT_ENCODER = new TextEncoder();

export const ARGON2_TYPE_D = 0;
export const ARGON2_TYPE_I = 1;
export const ARGON2_TYPE_ID = 2;
export const ARGON2_VERSION_13 = 0x13;

export const ARGON2ID_PROFILES = Object.freeze({
  1: Object.freeze({
    id: 1,
    name: 'interactive',
    memoryKiB: 65536, // 64 MiB
    timeCost: 3,
    parallelism: 1,
    tagLength: 32,
  }),
  2: Object.freeze({
    id: 2,
    name: 'archival',
    memoryKiB: 262144, // 256 MiB
    timeCost: 4,
    parallelism: 1,
    tagLength: 32,
  }),
});

function toBytes(input, label) {
  if (input === null || input === undefined) return new Uint8Array(0);
  if (typeof input === 'string') return TEXT_ENCODER.encode(input);
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError(`Invalid byte input for ${label}`);
}

function writeU32LE(buf, off, val) {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

// ===========================================================================
// 1. Standalone RFC 7693 BLAKE2b (Unkeyed, Variable Output 1..64 Bytes)
// ===========================================================================

const B2B_IV_LO = new Uint32Array([
  0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
  0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179,
]);

const B2B_IV_HI = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const B2B_SIGMA = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
]);

// Reusable scratch arrays for BLAKE2b compression (synchronous, single-threaded)
const _b2vLo = new Uint32Array(16);
const _b2vHi = new Uint32Array(16);
const _b2mLo = new Uint32Array(16);
const _b2mHi = new Uint32Array(16);

function b2bG(a, b, c, d, xLo, xHi, yLo, yHi) {
  let aL = _b2vLo[a], aH = _b2vHi[a];
  let bL = _b2vLo[b], bH = _b2vHi[b];
  let cL = _b2vLo[c], cH = _b2vHi[c];
  let dL = _b2vLo[d], dH = _b2vHi[d];

  // a = a + b + x
  let lo = aL + bL + xLo;
  let carry = Math.floor(lo / 4294967296);
  aL = lo >>> 0;
  aH = (aH + bH + xHi + carry) >>> 0;

  // d = rotr64(d ^ a, 32)
  let tL = (dL ^ aL) >>> 0;
  let tH = (dH ^ aH) >>> 0;
  dL = tH;
  dH = tL;

  // c = c + d
  lo = cL + dL;
  carry = lo >= 4294967296 ? 1 : 0;
  cL = lo >>> 0;
  cH = (cH + dH + carry) >>> 0;

  // b = rotr64(b ^ c, 24)
  tL = (bL ^ cL) >>> 0;
  tH = (bH ^ cH) >>> 0;
  bL = ((tL >>> 24) | (tH << 8)) >>> 0;
  bH = ((tH >>> 24) | (tL << 8)) >>> 0;

  // a = a + b + y
  lo = aL + bL + yLo;
  carry = Math.floor(lo / 4294967296);
  aL = lo >>> 0;
  aH = (aH + bH + yHi + carry) >>> 0;

  // d = rotr64(d ^ a, 16)
  tL = (dL ^ aL) >>> 0;
  tH = (dH ^ aH) >>> 0;
  dL = ((tL >>> 16) | (tH << 16)) >>> 0;
  dH = ((tH >>> 16) | (tL << 16)) >>> 0;

  // c = c + d
  lo = cL + dL;
  carry = lo >= 4294967296 ? 1 : 0;
  cL = lo >>> 0;
  cH = (cH + dH + carry) >>> 0;

  // b = rotr64(b ^ c, 63) == rotl64(1)
  tL = (bL ^ cL) >>> 0;
  tH = (bH ^ cH) >>> 0;
  bL = ((tL << 1) | (tH >>> 31)) >>> 0;
  bH = ((tH << 1) | (tL >>> 31)) >>> 0;

  _b2vLo[a] = aL; _b2vHi[a] = aH;
  _b2vLo[b] = bL; _b2vHi[b] = bH;
  _b2vLo[c] = cL; _b2vHi[c] = cH;
  _b2vLo[d] = dL; _b2vHi[d] = dH;
}

function b2bCompress(hLo, hHi, block, off, tLo, tHi, isLast) {
  for (let i = 0; i < 8; i++) {
    _b2vLo[i] = hLo[i];
    _b2vHi[i] = hHi[i];
    _b2vLo[i + 8] = B2B_IV_LO[i];
    _b2vHi[i + 8] = B2B_IV_HI[i];
  }
  _b2vLo[12] = (_b2vLo[12] ^ tLo) >>> 0;
  _b2vHi[12] = (_b2vHi[12] ^ tHi) >>> 0;
  if (isLast) {
    _b2vLo[14] = (~_b2vLo[14]) >>> 0;
    _b2vHi[14] = (~_b2vHi[14]) >>> 0;
  }

  for (let i = 0; i < 16; i++) {
    const p = off + (i << 3);
    _b2mLo[i] =
      (block[p] | (block[p + 1] << 8) | (block[p + 2] << 16) | (block[p + 3] << 24)) >>> 0;
    _b2mHi[i] =
      (block[p + 4] | (block[p + 5] << 8) | (block[p + 6] << 16) | (block[p + 7] << 24)) >>> 0;
  }

  for (let r = 0; r < 12; r++) {
    const s = (r % 10) * 16;
    b2bG(0, 4, 8, 12, _b2mLo[B2B_SIGMA[s + 0]], _b2mHi[B2B_SIGMA[s + 0]], _b2mLo[B2B_SIGMA[s + 1]], _b2mHi[B2B_SIGMA[s + 1]]);
    b2bG(1, 5, 9, 13, _b2mLo[B2B_SIGMA[s + 2]], _b2mHi[B2B_SIGMA[s + 2]], _b2mLo[B2B_SIGMA[s + 3]], _b2mHi[B2B_SIGMA[s + 3]]);
    b2bG(2, 6, 10, 14, _b2mLo[B2B_SIGMA[s + 4]], _b2mHi[B2B_SIGMA[s + 4]], _b2mLo[B2B_SIGMA[s + 5]], _b2mHi[B2B_SIGMA[s + 5]]);
    b2bG(3, 7, 11, 15, _b2mLo[B2B_SIGMA[s + 6]], _b2mHi[B2B_SIGMA[s + 6]], _b2mLo[B2B_SIGMA[s + 7]], _b2mHi[B2B_SIGMA[s + 7]]);
    b2bG(0, 5, 10, 15, _b2mLo[B2B_SIGMA[s + 8]], _b2mHi[B2B_SIGMA[s + 8]], _b2mLo[B2B_SIGMA[s + 9]], _b2mHi[B2B_SIGMA[s + 9]]);
    b2bG(1, 6, 11, 12, _b2mLo[B2B_SIGMA[s + 10]], _b2mHi[B2B_SIGMA[s + 10]], _b2mLo[B2B_SIGMA[s + 11]], _b2mHi[B2B_SIGMA[s + 11]]);
    b2bG(2, 7, 8, 13, _b2mLo[B2B_SIGMA[s + 12]], _b2mHi[B2B_SIGMA[s + 12]], _b2mLo[B2B_SIGMA[s + 13]], _b2mHi[B2B_SIGMA[s + 13]]);
    b2bG(3, 4, 9, 14, _b2mLo[B2B_SIGMA[s + 14]], _b2mHi[B2B_SIGMA[s + 14]], _b2mLo[B2B_SIGMA[s + 15]], _b2mHi[B2B_SIGMA[s + 15]]);
  }

  for (let i = 0; i < 8; i++) {
    hLo[i] = (hLo[i] ^ _b2vLo[i] ^ _b2vLo[i + 8]) >>> 0;
    hHi[i] = (hHi[i] ^ _b2vHi[i] ^ _b2vHi[i + 8]) >>> 0;
  }
}

export function blake2b(input, outLen = 64) {
  if (!Number.isInteger(outLen) || outLen < 1 || outLen > 64) {
    throw new RangeError(`BLAKE2b outLen must be 1..64, got ${outLen}`);
  }
  const msg = toBytes(input, 'blake2b input');
  const hLo = new Uint32Array(B2B_IV_LO);
  const hHi = new Uint32Array(B2B_IV_HI);
  hLo[0] = (hLo[0] ^ 0x01010000 ^ outLen) >>> 0;

  let tLo = 0;
  let tHi = 0;
  let off = 0;
  const len = msg.byteLength;

  while (len - off > 128) {
    const nextLo = tLo + 128;
    if (nextLo >= 4294967296) tHi = (tHi + 1) >>> 0;
    tLo = nextLo >>> 0;
    b2bCompress(hLo, hHi, msg, off, tLo, tHi, false);
    off += 128;
  }

  const lastBlock = new Uint8Array(128);
  const rem = len - off;
  if (rem > 0) lastBlock.set(msg.subarray(off, len), 0);
  const nextLo = tLo + rem;
  if (nextLo >= 4294967296) tHi = (tHi + 1) >>> 0;
  tLo = nextLo >>> 0;
  b2bCompress(hLo, hHi, lastBlock, 0, tLo, tHi, true);

  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    const w = i >>> 3;
    const b = i & 7;
    out[i] = b < 4 ? (hLo[w] >>> (b * 8)) & 0xff : (hHi[w] >>> ((b - 4) * 8)) & 0xff;
  }
  lastBlock.fill(0);
  hLo.fill(0);
  hHi.fill(0);
  return out;
}

// RFC 9106 Section 3.3 variable-length hash H'_tau(A)
function blake2bLong(input, outLen) {
  const prefixed = new Uint8Array(4 + input.byteLength);
  writeU32LE(prefixed, 0, outLen);
  prefixed.set(input, 4);

  if (outLen <= 64) {
    const res = blake2b(prefixed, outLen);
    prefixed.fill(0);
    return res;
  }

  const out = new Uint8Array(outLen);
  let v = blake2b(prefixed, 64);
  prefixed.fill(0);
  out.set(v.subarray(0, 32), 0);

  let pos = 32;
  let rem = outLen - 32;
  while (rem > 64) {
    const next = blake2b(v, 64);
    v.fill(0);
    v = next;
    out.set(v.subarray(0, 32), pos);
    pos += 32;
    rem -= 32;
  }
  const finalChunk = blake2b(v, rem);
  v.fill(0);
  out.set(finalChunk, pos);
  finalChunk.fill(0);
  return out;
}

// ===========================================================================
// 2. Argon2 Compression Function G (RFC 9106 Sections 3.5 and 3.6)
// ===========================================================================

// In-place GB(buf, ia, ib, ic, id) where each index is a 64-bit word index (offset = idx * 2 in Uint32Array)
function argon2GB(buf, ia, ib, ic, id) {
  const pa = ia << 1, pb = ib << 1, pc = ic << 1, pd = id << 1;
  let aL = buf[pa], aH = buf[pa + 1];
  let bL = buf[pb], bH = buf[pb + 1];
  let cL = buf[pc], cH = buf[pc + 1];
  let dL = buf[pd], dH = buf[pd + 1];

  // Step 1: a = fBlaMka(a, b) = a + b + 2 * lo32(a) * lo32(b)
  let x0 = aL & 0xffff, x1 = aL >>> 16, y0 = bL & 0xffff, y1 = bL >>> 16;
  let p00 = x0 * y0, p01 = x0 * y1, p10 = x1 * y0, p11 = x1 * y1;
  let mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  let mL = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
  let mH = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
  let t2H = ((mH << 1) | (mL >>> 31)) >>> 0;
  let t2L = (mL << 1) >>> 0;
  let lo = aL + bL + t2L;
  let carry = Math.floor(lo / 4294967296);
  aL = lo >>> 0;
  aH = (aH + bH + t2H + carry) >>> 0;

  // d = rotr64(d ^ a, 32)
  let tL = (dL ^ aL) >>> 0;
  let tH = (dH ^ aH) >>> 0;
  dL = tH;
  dH = tL;

  // Step 2: c = fBlaMka(c, d)
  x0 = cL & 0xffff; x1 = cL >>> 16; y0 = dL & 0xffff; y1 = dL >>> 16;
  p00 = x0 * y0; p01 = x0 * y1; p10 = x1 * y0; p11 = x1 * y1;
  mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  mL = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
  mH = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
  t2H = ((mH << 1) | (mL >>> 31)) >>> 0;
  t2L = (mL << 1) >>> 0;
  lo = cL + dL + t2L;
  carry = Math.floor(lo / 4294967296);
  cL = lo >>> 0;
  cH = (cH + dH + t2H + carry) >>> 0;

  // b = rotr64(b ^ c, 24)
  tL = (bL ^ cL) >>> 0;
  tH = (bH ^ cH) >>> 0;
  bL = ((tL >>> 24) | (tH << 8)) >>> 0;
  bH = ((tH >>> 24) | (tL << 8)) >>> 0;

  // Step 3: a = fBlaMka(a, b)
  x0 = aL & 0xffff; x1 = aL >>> 16; y0 = bL & 0xffff; y1 = bL >>> 16;
  p00 = x0 * y0; p01 = x0 * y1; p10 = x1 * y0; p11 = x1 * y1;
  mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  mL = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
  mH = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
  t2H = ((mH << 1) | (mL >>> 31)) >>> 0;
  t2L = (mL << 1) >>> 0;
  lo = aL + bL + t2L;
  carry = Math.floor(lo / 4294967296);
  aL = lo >>> 0;
  aH = (aH + bH + t2H + carry) >>> 0;

  // d = rotr64(d ^ a, 16)
  tL = (dL ^ aL) >>> 0;
  tH = (dH ^ aH) >>> 0;
  dL = ((tL >>> 16) | (tH << 16)) >>> 0;
  dH = ((tH >>> 16) | (tL << 16)) >>> 0;

  // Step 4: c = fBlaMka(c, d)
  x0 = cL & 0xffff; x1 = cL >>> 16; y0 = dL & 0xffff; y1 = dL >>> 16;
  p00 = x0 * y0; p01 = x0 * y1; p10 = x1 * y0; p11 = x1 * y1;
  mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  mL = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
  mH = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
  t2H = ((mH << 1) | (mL >>> 31)) >>> 0;
  t2L = (mL << 1) >>> 0;
  lo = cL + dL + t2L;
  carry = Math.floor(lo / 4294967296);
  cL = lo >>> 0;
  cH = (cH + dH + t2H + carry) >>> 0;

  // b = rotr64(b ^ c, 63)
  tL = (bL ^ cL) >>> 0;
  tH = (bH ^ cH) >>> 0;
  bL = ((tL << 1) | (tH >>> 31)) >>> 0;
  bH = ((tH << 1) | (tL >>> 31)) >>> 0;

  buf[pa] = aL; buf[pa + 1] = aH;
  buf[pb] = bL; buf[pb + 1] = bH;
  buf[pc] = cL; buf[pc + 1] = cH;
  buf[pd] = dL; buf[pd + 1] = dH;
}

function argon2PermP(buf, v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15) {
  argon2GB(buf, v0, v4, v8, v12);
  argon2GB(buf, v1, v5, v9, v13);
  argon2GB(buf, v2, v6, v10, v14);
  argon2GB(buf, v3, v7, v11, v15);
  argon2GB(buf, v0, v5, v10, v15);
  argon2GB(buf, v1, v6, v11, v12);
  argon2GB(buf, v2, v7, v8, v13);
  argon2GB(buf, v3, v4, v9, v14);
}

// Compute G(X, Y) into dst (either overwrite or XOR when xorDst=true)
function argon2Compress(dst, dstOff, xBuf, xOff, yBuf, yOff, rBuf, zBuf, xorDst) {
  for (let i = 0; i < 256; i++) {
    const v = (xBuf[xOff + i] ^ yBuf[yOff + i]) >>> 0;
    rBuf[i] = v;
    zBuf[i] = v;
  }

  // Row-wise P across 8 rows of 16 64-bit words
  for (let row = 0; row < 8; row++) {
    const b = row << 4;
    argon2PermP(
      zBuf,
      b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7,
      b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15
    );
  }

  // Column-wise P across 8 columns of 16 64-bit words
  for (let col = 0; col < 8; col++) {
    const c = col << 1;
    argon2PermP(
      zBuf,
      c, c + 1, c + 16, c + 17, c + 32, c + 33, c + 48, c + 49,
      c + 64, c + 65, c + 80, c + 81, c + 96, c + 97, c + 112, c + 113
    );
  }

  if (xorDst) {
    for (let i = 0; i < 256; i++) {
      dst[dstOff + i] = (dst[dstOff + i] ^ zBuf[i] ^ rBuf[i]) >>> 0;
    }
  } else {
    for (let i = 0; i < 256; i++) {
      dst[dstOff + i] = (zBuf[i] ^ rBuf[i]) >>> 0;
    }
  }
}

// Exact floor((a * b) / 2^32) for unsigned 32-bit integers a, b
function mulHighU32(a, b) {
  const a0 = a & 0xffff, a1 = a >>> 16;
  const b0 = b & 0xffff, b1 = b >>> 16;
  const p00 = a0 * b0;
  const p01 = a0 * b1;
  const p10 = a1 * b0;
  const p11 = a1 * b1;
  const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  return (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
}

// ===========================================================================
// 3. Argon2id Core (RFC 9106 Section 3)
// ===========================================================================

/**
 * Computes RFC 9106 Argon2id (or Argon2d / Argon2i via options.type).
 *
 * @param {object} params
 * @param {Uint8Array|string} params.password       Passphrase / message P
 * @param {Uint8Array|string} params.salt           Nonce / salt S (min 8 bytes recommended)
 * @param {number} [params.memoryKiB=65536]         Memory cost m in KiB (>= 8 * parallelism)
 * @param {number} [params.timeCost=3]              Iterations / passes t (>= 1)
 * @param {number} [params.parallelism=1]           Degree of parallelism p (>= 1)
 * @param {number} [params.tagLength=32]            Output tag length T in bytes (>= 4)
 * @param {Uint8Array|string} [params.secret]       Optional secret key K
 * @param {Uint8Array|string} [params.associatedData] Optional associated data X
 * @param {number} [params.type=2]                  0=Argon2d, 1=Argon2i, 2=Argon2id (default)
 * @returns {Uint8Array}                            Derived key of tagLength bytes
 */
export function argon2id({
  password,
  salt,
  memoryKiB = 65536,
  timeCost = 3,
  parallelism = 1,
  tagLength = 32,
  secret = null,
  associatedData = null,
  type = ARGON2_TYPE_ID,
} = {}) {
  const P = toBytes(password, 'password');
  const S = toBytes(salt, 'salt');
  const K = toBytes(secret, 'secret');
  const X = toBytes(associatedData, 'associatedData');

  const p = parallelism;
  const T = tagLength;
  const m = memoryKiB;
  const t = timeCost;
  const v = ARGON2_VERSION_13;
  const y = type;

  if (!Number.isInteger(p) || p < 1 || p > 0xffffff) {
    throw new RangeError(`Argon2 parallelism p must be 1..16777215, got ${p}`);
  }
  if (!Number.isInteger(T) || T < 4 || T > 0xffffffff) {
    throw new RangeError(`Argon2 tagLength T must be >= 4, got ${T}`);
  }
  if (!Number.isInteger(m) || m < 8 * p || m > 0xffffffff) {
    throw new RangeError(`Argon2 memoryKiB m must be >= ${8 * p}, got ${m}`);
  }
  if (!Number.isInteger(t) || t < 1 || t > 0xffffffff) {
    throw new RangeError(`Argon2 timeCost t must be >= 1, got ${t}`);
  }
  if (y !== ARGON2_TYPE_D && y !== ARGON2_TYPE_I && y !== ARGON2_TYPE_ID) {
    throw new RangeError(`Unsupported Argon2 type: ${y}`);
  }

  // Step 1: Compute H_0 = BLAKE2b-64(p || T || m || t || v || y || |P| || P || |S| || S || |K| || K || |X| || X)
  const h0In = new Uint8Array(40 + P.byteLength + S.byteLength + K.byteLength + X.byteLength);
  let off = 0;
  writeU32LE(h0In, off, p); off += 4;
  writeU32LE(h0In, off, T); off += 4;
  writeU32LE(h0In, off, m); off += 4;
  writeU32LE(h0In, off, t); off += 4;
  writeU32LE(h0In, off, v); off += 4;
  writeU32LE(h0In, off, y); off += 4;
  writeU32LE(h0In, off, P.byteLength); off += 4;
  h0In.set(P, off); off += P.byteLength;
  writeU32LE(h0In, off, S.byteLength); off += 4;
  h0In.set(S, off); off += S.byteLength;
  writeU32LE(h0In, off, K.byteLength); off += 4;
  h0In.set(K, off); off += K.byteLength;
  writeU32LE(h0In, off, X.byteLength); off += 4;
  h0In.set(X, off);

  const h0 = blake2b(h0In, 64);
  h0In.fill(0);

  // Step 2: Memory geometry (m' = 4 * p * floor(m / (4 * p)), q = m' / p, segmentLength = q / 4)
  const segmentLength = Math.floor(m / (4 * p));
  const q = segmentLength * 4;
  const mPrime = q * p;

  // Flat memory buffer: mPrime blocks * 256 Uint32 words per 1024-byte block.
  // When the deterministic i64 WASM accelerator is active, allocate directly inside
  // WASM linear memory for zero-copy native 64-bit BlaMka compression (5x-15x faster),
  // seamlessly falling back to pure JS whenever WebAssembly is unavailable or disabled.
  const wasmAccel = typeof globalThis !== 'undefined' ? globalThis.__BRAVE_WASM_ACCEL__ : null;
  const wasmWs = wasmAccel && typeof wasmAccel.createArgon2WasmWorkspace === 'function'
    ? wasmAccel.createArgon2WasmWorkspace(mPrime)
    : null;
  const mem = wasmWs
    ? wasmWs.u32.subarray(wasmWs.matrixWordBase, wasmWs.matrixWordBase + mPrime * 256)
    : new Uint32Array(mPrime * 256);
  const rBuf = wasmWs ? null : new Uint32Array(256);
  const zBuf = wasmWs ? null : new Uint32Array(256);
  const zeroBlock = wasmWs ? null : new Uint32Array(256);
  const addrInput = wasmWs
    ? wasmWs.u32.subarray(wasmWs.addrInputPtr >>> 2, (wasmWs.addrInputPtr >>> 2) + 256)
    : new Uint32Array(256);
  const addrTmp = wasmWs ? null : new Uint32Array(256);
  const addrBlock = wasmWs
    ? wasmWs.u32.subarray(wasmWs.addrBlockPtr >>> 2, (wasmWs.addrBlockPtr >>> 2) + 256)
    : new Uint32Array(256);
  const initIn = new Uint8Array(72);

  try {
    initIn.set(h0, 0);

    // Step 3: Initialize B[i][0] and B[i][1] for every lane i in 0..p-1
    for (let lane = 0; lane < p; lane++) {
      writeU32LE(initIn, 68, lane);
      for (let col = 0; col < 2; col++) {
        writeU32LE(initIn, 64, col);
        const blockBytes = blake2bLong(initIn, 1024);
        const base = (lane * q + col) * 256;
        for (let w = 0; w < 256; w++) {
          const bp = w << 2;
          mem[base + w] =
            (blockBytes[bp] |
              (blockBytes[bp + 1] << 8) |
              (blockBytes[bp + 2] << 16) |
              (blockBytes[bp + 3] << 24)) >>> 0;
        }
        blockBytes.fill(0);
      }
    }

    // Step 4: Iterative memory filling across t passes, 4 slices, p lanes
    for (let pass = 0; pass < t; pass++) {
      for (let slice = 0; slice < 4; slice++) {
        const dataIndependent =
          y === ARGON2_TYPE_I || (y === ARGON2_TYPE_ID && pass === 0 && slice < 2);

        for (let lane = 0; lane < p; lane++) {
          let addrCounter = 0;
          if (dataIndependent) {
            addrInput.fill(0);
            addrInput[0] = pass >>> 0;
            addrInput[2] = lane >>> 0;
            addrInput[4] = slice >>> 0;
            addrInput[6] = mPrime >>> 0;
            addrInput[8] = t >>> 0;
            addrInput[10] = y >>> 0;
          }

          const startIdx = pass === 0 && slice === 0 ? 2 : 0;
          const laneBase = lane * q;

          for (let idx = startIdx; idx < segmentLength; idx++) {
            const currCol = slice * segmentLength + idx;
            const prevCol = currCol === 0 ? q - 1 : currCol - 1;

            let j1, j2;
            if (dataIndependent) {
              const posInAddr = idx & 127;
              if (posInAddr === 0 || idx === startIdx) {
                addrCounter = (idx >>> 7) + 1;
                addrInput[12] = addrCounter >>> 0;
                if (wasmWs) {
                  wasmWs.compressPtrs(wasmWs.addrTmpPtr, wasmWs.zeroPtr, wasmWs.addrInputPtr, false);
                  wasmWs.compressPtrs(wasmWs.addrBlockPtr, wasmWs.zeroPtr, wasmWs.addrTmpPtr, false);
                } else {
                  argon2Compress(addrTmp, 0, zeroBlock, 0, addrInput, 0, rBuf, zBuf, false);
                  argon2Compress(addrBlock, 0, zeroBlock, 0, addrTmp, 0, rBuf, zBuf, false);
                }
              }
              j1 = addrBlock[posInAddr << 1];
              j2 = addrBlock[(posInAddr << 1) + 1];
            } else {
              const prevOff = (laneBase + prevCol) * 256;
              j1 = mem[prevOff];
              j2 = mem[prevOff + 1];
            }

            // Reference lane l (RFC 9106 Section 3.4.2)
            let refLane = j2 % p;
            if (pass === 0 && slice === 0) refLane = lane;

            // Reference area size |W|
            let refAreaSize;
            if (pass === 0) {
              if (slice === 0) {
                refAreaSize = idx - 1;
              } else if (refLane === lane) {
                refAreaSize = slice * segmentLength + idx - 1;
              } else {
                refAreaSize = slice * segmentLength + (idx === 0 ? -1 : 0);
              }
            } else {
              if (refLane === lane) {
                refAreaSize = q - segmentLength + idx - 1;
              } else {
                refAreaSize = q - segmentLength + (idx === 0 ? -1 : 0);
              }
            }

            // Mapping J_1 to relative position z
            const xMap = mulHighU32(j1, j1);
            const yMap = mulHighU32(refAreaSize >>> 0, xMap);
            const relPos = refAreaSize - 1 - yMap;

            const startPos = pass === 0 || slice === 3 ? 0 : (slice + 1) * segmentLength;
            const refCol = (startPos + relPos) % q;

            if (wasmWs) {
              wasmWs.compressBlocks(laneBase + currCol, laneBase + prevCol, refLane * q + refCol, pass > 0);
            } else {
              const dstOff = (laneBase + currCol) * 256;
              const prevOff = (laneBase + prevCol) * 256;
              const refOff = (refLane * q + refCol) * 256;
              argon2Compress(mem, dstOff, mem, prevOff, mem, refOff, rBuf, zBuf, pass > 0);
            }
          }
        }
      }
    }

    // Step 5: Finalize C = XOR_{i=0..p-1} B[i][q-1], Tag = H'_T(C)
    const cWords = new Uint32Array(256);
    for (let lane = 0; lane < p; lane++) {
      const lastOff = (lane * q + (q - 1)) * 256;
      for (let w = 0; w < 256; w++) {
        cWords[w] = (cWords[w] ^ mem[lastOff + w]) >>> 0;
      }
    }
    const cBytes = new Uint8Array(1024);
    for (let w = 0; w < 256; w++) {
      writeU32LE(cBytes, w << 2, cWords[w]);
    }
    const tag = blake2bLong(cBytes, T);
    cWords.fill(0);
    cBytes.fill(0);
    return tag;
  } finally {
    if (wasmWs) {
      wasmWs.wipe();
    } else {
      mem.fill(0);
      rBuf.fill(0);
      zBuf.fill(0);
      addrInput.fill(0);
      addrTmp.fill(0);
      addrBlock.fill(0);
    }
    initIn.fill(0);
    h0.fill(0);
  }
}

/**
 * Convenience wrapper deriving a 32-byte key using a named brave.new Argon2id profile:
 *   profile 1 = interactive (64 MiB, t = 3, p = 1)
 *   profile 2 = archival    (256 MiB, t = 4, p = 1)
 */
export function argon2idProfile(password, salt, profileId = 1, associatedData = null) {
  const prof = ARGON2ID_PROFILES[profileId];
  if (!prof) {
    throw new RangeError(`Unsupported Argon2id profile id: ${profileId} (expected 1 or 2)`);
  }
  return argon2id({
    password,
    salt,
    memoryKiB: prof.memoryKiB,
    timeCost: prof.timeCost,
    parallelism: prof.parallelism,
    tagLength: prof.tagLength,
    associatedData,
  });
}
