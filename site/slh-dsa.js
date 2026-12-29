/**
 * brave.new v1.0.0 Zero-Dependency NIST FIPS 205 SLH-DSA-SHAKE-256f
 *
 * Pure stateless hash-based post-quantum digital signatures (ZERO lattices,
 * ZERO elliptic curves, ZERO codes; relies solely on SHAKE256!):
 *   - Parameter set: SLH-DSA-SHAKE-256f (OID 2.16.840.1.101.3.4.3.31)
 *   - n = 32, h = 68, d = 17, h' = 4, a = 9, k = 35, lg_w = 4 (w = 16), m = 49
 *   - Exact FIPS 205 sizes: pk = 64 B, sk = 128 B, sig = 49,856 B
 *   - Pure FIPS 205 message encoding (0x00 || len(ctx) || ctx || M), cross-verified
 *     bit-for-bit in both directions against OpenSSL 4.1.0 SLH-DSA-SHAKE-256f
 *   - Automatically accelerates via site/wasm-accel.js i64 Keccak-f[1600] when loaded
 */

export const SLH_N = 32;
export const SLH_H = 68;
export const SLH_D = 17;
export const SLH_HP = 4;    // h / d = 4 (16 leaves per XMSS tree)
export const SLH_A = 9;     // 512 leaves per FORS tree
export const SLH_K = 35;    // 35 FORS trees
export const SLH_W = 16;
export const SLH_LG_W = 4;
export const SLH_LEN1 = 64; // 2 * n
export const SLH_LEN2 = 3;  // floor(log2(len1 * (w - 1)) / lg_w) + 1
export const SLH_LEN = 67;  // len1 + len2
export const SLH_M = 49;    // ceil(k*a/8)=40 + ceil((h-hp)/8)=8 + ceil(hp/8)=1

export const SLH_PK_BYTES = 64;     // PK.seed (32) || PK.root (32)
export const SLH_SK_BYTES = 128;    // SK.seed (32) || SK.prf (32) || PK.seed (32) || PK.root (32)
export const SLH_SIG_BYTES = 49856; // R(32) + FORS(35*10*32=11200) + HT(17*71*32=38624)

// RFC / NIST OID 2.16.840.1.101.3.4.3.31 (id-slh-dsa-shake-256f) DER prefixes (OpenSSL 4.1.0 parity)
export const SLH_SPKI_PREFIX = new Uint8Array([
  0x30, 0x50, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f, 0x03, 0x41, 0x00,
]);
export const SLH_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x81, 0x93, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f, 0x04, 0x81, 0x80,
]);

// FIPS 205 Table 1 ADRS types
const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_FORS_TREE = 3;
const ADRS_FORS_ROOTS = 4;
const ADRS_WOTS_PRF = 5;
const ADRS_FORS_PRF = 6;

let cachedEngine = null;
export async function initSlhDsaEngine(explicit = null) {
  if (explicit) { cachedEngine = explicit; return explicit; }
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
  throw new Error("Unable to locate crypto-engine.js for SLH-DSA-SHAKE-256f");
}

function getEngineSync(explicit = null) {
  if (explicit) return explicit;
  if (cachedEngine) return cachedEngine;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__) {
    cachedEngine = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__;
    return cachedEngine;
  }
  throw new Error("Pass cryptoEngine or call initSlhDsaEngine() first");
}

// ===========================================================================
// ADRS Helpers (32-byte big-endian FIPS 205 Section 4.2)
// ===========================================================================

function w32BE(b, o, v) {
  b[o] = (v >>> 24) & 0xff;
  b[o + 1] = (v >>> 16) & 0xff;
  b[o + 2] = (v >>> 8) & 0xff;
  b[o + 3] = v & 0xff;
}

function r32BE(b, o) {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

function setLayerAddress(adrs, layer) { w32BE(adrs, 0, layer); }

function setTreeAddress(adrs, treeBig) {
  w32BE(adrs, 4, 0);
  const hi = Number((treeBig >> 32n) & 0xffffffffn);
  const lo = Number(treeBig & 0xffffffffn);
  w32BE(adrs, 8, hi);
  w32BE(adrs, 12, lo);
}

function setTypeAndClear(adrs, type) {
  w32BE(adrs, 16, type);
  adrs.fill(0, 20, 32);
}

function setKeyPairAddress(adrs, kp) { w32BE(adrs, 20, kp); }
function getKeyPairAddress(adrs) { return r32BE(adrs, 20); }
function setChainAddress(adrs, ch) { w32BE(adrs, 24, ch); }
function setTreeHeight(adrs, h) { w32BE(adrs, 24, h); }
function setHashAddress(adrs, ha) { w32BE(adrs, 28, ha); }
function setTreeIndex(adrs, idx) { w32BE(adrs, 28, idx); }
function getTreeIndex(adrs) { return r32BE(adrs, 28); }

// ===========================================================================
// FIPS 205 Section 11.1 SHAKE256 Tweakable Hash Functions
// ===========================================================================

function shake256Concat(engine, outLen, ...parts) {
  const s = engine.createShake256();
  for (let i = 0; i < parts.length; i++) s.absorb(parts[i]);
  return s.finalize().squeeze(outLen);
}

function hashF(engine, pkSeed, adrs, m1) {
  return shake256Concat(engine, SLH_N, pkSeed, adrs, m1);
}

function hashH(engine, pkSeed, adrs, left, right) {
  return shake256Concat(engine, SLH_N, pkSeed, adrs, left, right);
}

function hashTl(engine, pkSeed, adrs, ml) {
  return shake256Concat(engine, SLH_N, pkSeed, adrs, ml);
}

function hashPrf(engine, pkSeed, skSeed, adrs) {
  return shake256Concat(engine, SLH_N, pkSeed, adrs, skSeed);
}

function hashPrfMsg(engine, skPrf, optRand, mPrime) {
  return shake256Concat(engine, SLH_N, skPrf, optRand, mPrime);
}

function hashHMsg(engine, R, pkSeed, pkRoot, mPrime) {
  return shake256Concat(engine, SLH_M, R, pkSeed, pkRoot, mPrime);
}

// ===========================================================================
// FIPS 205 Algorithm 4: base_2b
// ===========================================================================

function base2b(X, b, outLen) {
  const out = new Uint32Array(outLen);
  let inp = 0;
  let bits = 0;
  let total = 0;
  const mask = (1 << b) - 1;
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) | X[inp++];
      bits += 8;
    }
    bits -= b;
    out[i] = (total >>> bits) & mask;
    total &= (1 << bits) - 1;
  }
  return out;
}

// ===========================================================================
// FIPS 205 Section 5: WOTS+
// ===========================================================================

function wotsChain(engine, x, start, steps, pkSeed, adrs) {
  let tmp = x;
  for (let i = start; i < start + steps; i++) {
    setHashAddress(adrs, i);
    tmp = hashF(engine, pkSeed, adrs, tmp);
  }
  return tmp;
}

function wotsMsgWithCsum(msg32) {
  const msg = base2b(msg32, SLH_LG_W, SLH_LEN1);
  let csum = 0;
  for (let i = 0; i < SLH_LEN1; i++) csum += SLH_W - 1 - msg[i];
  // For w=16, len2=3: shift left by (8 - ((3*4) % 8)) % 8 = 4 bits -> 2 bytes
  const shifted = csum << 4;
  const csumBytes = new Uint8Array([(shifted >>> 8) & 0xff, shifted & 0xff]);
  const csumDigits = base2b(csumBytes, SLH_LG_W, SLH_LEN2);
  const full = new Uint32Array(SLH_LEN);
  full.set(msg, 0);
  full.set(csumDigits, SLH_LEN1);
  return full;
}

function wotsPkGen(engine, skSeed, pkSeed, adrs) {
  const skAdrs = new Uint8Array(adrs);
  setTypeAndClear(skAdrs, ADRS_WOTS_PRF);
  setKeyPairAddress(skAdrs, getKeyPairAddress(adrs));

  const workAdrs = new Uint8Array(adrs);
  const tmp = new Uint8Array(SLH_LEN * SLH_N);
  for (let i = 0; i < SLH_LEN; i++) {
    setChainAddress(skAdrs, i);
    setHashAddress(skAdrs, 0);
    const sk = hashPrf(engine, pkSeed, skSeed, skAdrs);
    setChainAddress(workAdrs, i);
    const tip = wotsChain(engine, sk, 0, SLH_W - 1, pkSeed, workAdrs);
    tmp.set(tip, i * SLH_N);
  }
  const pkAdrs = new Uint8Array(adrs);
  setTypeAndClear(pkAdrs, ADRS_WOTS_PK);
  setKeyPairAddress(pkAdrs, getKeyPairAddress(adrs));
  return hashTl(engine, pkSeed, pkAdrs, tmp);
}

function wotsSign(engine, msg32, skSeed, pkSeed, adrs) {
  const digits = wotsMsgWithCsum(msg32);
  const skAdrs = new Uint8Array(adrs);
  setTypeAndClear(skAdrs, ADRS_WOTS_PRF);
  setKeyPairAddress(skAdrs, getKeyPairAddress(adrs));

  const workAdrs = new Uint8Array(adrs);
  const sig = new Uint8Array(SLH_LEN * SLH_N);
  for (let i = 0; i < SLH_LEN; i++) {
    setChainAddress(skAdrs, i);
    setHashAddress(skAdrs, 0);
    const sk = hashPrf(engine, pkSeed, skSeed, skAdrs);
    setChainAddress(workAdrs, i);
    const part = wotsChain(engine, sk, 0, digits[i], pkSeed, workAdrs);
    sig.set(part, i * SLH_N);
  }
  return sig;
}

function wotsPkFromSig(engine, sig, msg32, pkSeed, adrs) {
  const digits = wotsMsgWithCsum(msg32);
  const workAdrs = new Uint8Array(adrs);
  const tmp = new Uint8Array(SLH_LEN * SLH_N);
  for (let i = 0; i < SLH_LEN; i++) {
    setChainAddress(workAdrs, i);
    const part = sig.subarray(i * SLH_N, (i + 1) * SLH_N);
    const tip = wotsChain(engine, part, digits[i], SLH_W - 1 - digits[i], pkSeed, workAdrs);
    tmp.set(tip, i * SLH_N);
  }
  const pkAdrs = new Uint8Array(adrs);
  setTypeAndClear(pkAdrs, ADRS_WOTS_PK);
  setKeyPairAddress(pkAdrs, getKeyPairAddress(adrs));
  return hashTl(engine, pkSeed, pkAdrs, tmp);
}

// ===========================================================================
// FIPS 205 Section 6: XMSS (Tree height h' = 4 -> 16 leaves)
// ===========================================================================

function xmssNode(engine, skSeed, i, z, pkSeed, adrs) {
  const workAdrs = new Uint8Array(adrs);
  if (z === 0) {
    setTypeAndClear(workAdrs, ADRS_WOTS_HASH);
    setKeyPairAddress(workAdrs, i);
    return wotsPkGen(engine, skSeed, pkSeed, workAdrs);
  }
  const lnode = xmssNode(engine, skSeed, 2 * i, z - 1, pkSeed, adrs);
  const rnode = xmssNode(engine, skSeed, 2 * i + 1, z - 1, pkSeed, adrs);
  setTypeAndClear(workAdrs, ADRS_TREE);
  setTreeHeight(workAdrs, z);
  setTreeIndex(workAdrs, i);
  return hashH(engine, pkSeed, workAdrs, lnode, rnode);
}

/**
 * Computes all 16 XMSS leaves once and builds the complete tree (31 nodes) in one pass,
 * returning both the root and the exact authentication path for leaf idx.
 */
function xmssBuildTreeAndAuth(engine, skSeed, pkSeed, adrs, idx) {
  const leafCount = 1 << SLH_HP; // 16
  let level = new Array(leafCount);
  const wAdrs = new Uint8Array(adrs);
  for (let i = 0; i < leafCount; i++) {
    setTypeAndClear(wAdrs, ADRS_WOTS_HASH);
    setKeyPairAddress(wAdrs, i);
    level[i] = wotsPkGen(engine, skSeed, pkSeed, wAdrs);
  }
  const auth = new Uint8Array(SLH_HP * SLH_N);
  const tAdrs = new Uint8Array(adrs);
  for (let h = 0; h < SLH_HP; h++) {
    const sibling = (idx >>> h) ^ 1;
    auth.set(level[sibling], h * SLH_N);
    const nextLen = level.length >>> 1;
    const next = new Array(nextLen);
    setTypeAndClear(tAdrs, ADRS_TREE);
    setTreeHeight(tAdrs, h + 1);
    for (let j = 0; j < nextLen; j++) {
      setTreeIndex(tAdrs, j);
      next[j] = hashH(engine, pkSeed, tAdrs, level[j * 2], level[j * 2 + 1]);
    }
    level = next;
  }
  return { root: level[0], auth };
}

function xmssSign(engine, msg32, skSeed, idx, pkSeed, adrs) {
  const wAdrs = new Uint8Array(adrs);
  setTypeAndClear(wAdrs, ADRS_WOTS_HASH);
  setKeyPairAddress(wAdrs, idx);
  const sigWots = wotsSign(engine, msg32, skSeed, pkSeed, wAdrs);
  const { root, auth } = xmssBuildTreeAndAuth(engine, skSeed, pkSeed, adrs, idx);
  const out = new Uint8Array((SLH_LEN + SLH_HP) * SLH_N);
  out.set(sigWots, 0);
  out.set(auth, SLH_LEN * SLH_N);
  return { sigXmss: out, root };
}

function xmssPkFromSig(engine, idx, sigXmss, msg32, pkSeed, adrs) {
  const wAdrs = new Uint8Array(adrs);
  setTypeAndClear(wAdrs, ADRS_WOTS_HASH);
  setKeyPairAddress(wAdrs, idx);
  let node = wotsPkFromSig(engine, sigXmss.subarray(0, SLH_LEN * SLH_N), msg32, pkSeed, wAdrs);

  const tAdrs = new Uint8Array(adrs);
  setTypeAndClear(tAdrs, ADRS_TREE);
  setTreeIndex(tAdrs, idx);
  for (let k = 0; k < SLH_HP; k++) {
    setTreeHeight(tAdrs, k + 1);
    const authK = sigXmss.subarray((SLH_LEN + k) * SLH_N, (SLH_LEN + k + 1) * SLH_N);
    const curIdx = getTreeIndex(tAdrs);
    setTreeIndex(tAdrs, curIdx >>> 1);
    if (((idx >>> k) & 1) === 0) {
      node = hashH(engine, pkSeed, tAdrs, node, authK);
    } else {
      node = hashH(engine, pkSeed, tAdrs, authK, node);
    }
  }
  return node;
}

// ===========================================================================
// FIPS 205 Section 7: Hypertree (d = 17 layers)
// ===========================================================================

function htSign(engine, msg32, skSeed, pkSeed, idxTreeBig, idxLeaf) {
  const adrs = new Uint8Array(32);
  setLayerAddress(adrs, 0);
  setTreeAddress(adrs, idxTreeBig);

  const perLayer = (SLH_LEN + SLH_HP) * SLH_N; // 71 * 32 = 2272 B
  const sigHt = new Uint8Array(SLH_D * perLayer);

  let curTree = idxTreeBig;
  let curLeaf = idxLeaf;
  let curMsg = msg32;

  for (let j = 0; j < SLH_D; j++) {
    setLayerAddress(adrs, j);
    setTreeAddress(adrs, curTree);
    const { sigXmss, root } = xmssSign(engine, curMsg, skSeed, curLeaf, pkSeed, adrs);
    sigHt.set(sigXmss, j * perLayer);
    curMsg = root;
    curLeaf = Number(curTree & BigInt((1 << SLH_HP) - 1));
    curTree >>= BigInt(SLH_HP);
  }
  return sigHt;
}

function htVerify(engine, msg32, sigHt, pkSeed, idxTreeBig, idxLeaf, pkRoot) {
  const adrs = new Uint8Array(32);
  const perLayer = (SLH_LEN + SLH_HP) * SLH_N;

  let curTree = idxTreeBig;
  let curLeaf = idxLeaf;
  let node = msg32;

  for (let j = 0; j < SLH_D; j++) {
    setLayerAddress(adrs, j);
    setTreeAddress(adrs, curTree);
    const sigXmss = sigHt.subarray(j * perLayer, (j + 1) * perLayer);
    node = xmssPkFromSig(engine, curLeaf, sigXmss, node, pkSeed, adrs);
    curLeaf = Number(curTree & BigInt((1 << SLH_HP) - 1));
    curTree >>= BigInt(SLH_HP);
  }
  return engine.ctMemEq(node, pkRoot);
}

// ===========================================================================
// FIPS 205 Section 8: FORS (k = 35 trees of height a = 9 -> 512 leaves each)
// ===========================================================================

function forsSkGen(engine, skSeed, pkSeed, adrs, idx) {
  const skAdrs = new Uint8Array(adrs);
  setTypeAndClear(skAdrs, ADRS_FORS_PRF);
  setKeyPairAddress(skAdrs, getKeyPairAddress(adrs));
  setTreeIndex(skAdrs, idx);
  return hashPrf(engine, pkSeed, skSeed, skAdrs);
}

/**
 * Single-pass bottom-up builder for one FORS subtree (512 leaves -> root + 9-node auth path).
 */
function forsTreeSignAndRoot(engine, skSeed, pkSeed, adrs, treeIdx, leafOffset) {
  const leaves = 1 << SLH_A; // 512
  const baseIdx = treeIdx * leaves;
  let level = new Array(leaves);
  const fAdrs = new Uint8Array(adrs);
  setTreeHeight(fAdrs, 0);
  let skSecret = null;
  for (let j = 0; j < leaves; j++) {
    const absIdx = baseIdx + j;
    const sk = forsSkGen(engine, skSeed, pkSeed, adrs, absIdx);
    if (j === leafOffset) skSecret = sk;
    setTreeIndex(fAdrs, absIdx);
    level[j] = hashF(engine, pkSeed, fAdrs, sk);
  }
  const auth = new Uint8Array(SLH_A * SLH_N);
  for (let h = 0; h < SLH_A; h++) {
    const sib = (leafOffset >>> h) ^ 1;
    auth.set(level[sib], h * SLH_N);
    const nextLen = level.length >>> 1;
    const next = new Array(nextLen);
    const parentBase = baseIdx >>> (h + 1);
    setTreeHeight(fAdrs, h + 1);
    for (let j = 0; j < nextLen; j++) {
      setTreeIndex(fAdrs, parentBase + j);
      next[j] = hashH(engine, pkSeed, fAdrs, level[j * 2], level[j * 2 + 1]);
    }
    level = next;
  }
  return { skSecret, auth, root: level[0] };
}

function forsSignAndPk(engine, md40, skSeed, pkSeed, adrs) {
  const indices = base2b(md40, SLH_A, SLH_K);
  const perTree = (1 + SLH_A) * SLH_N; // 320 B
  const sigFors = new Uint8Array(SLH_K * perTree);
  const roots = new Uint8Array(SLH_K * SLH_N);

  for (let i = 0; i < SLH_K; i++) {
    const { skSecret, auth, root } = forsTreeSignAndRoot(engine, skSeed, pkSeed, adrs, i, indices[i]);
    sigFors.set(skSecret, i * perTree);
    sigFors.set(auth, i * perTree + SLH_N);
    roots.set(root, i * SLH_N);
  }

  const pkAdrs = new Uint8Array(adrs);
  setTypeAndClear(pkAdrs, ADRS_FORS_ROOTS);
  setKeyPairAddress(pkAdrs, getKeyPairAddress(adrs));
  const pkFors = hashTl(engine, pkSeed, pkAdrs, roots);
  return { sigFors, pkFors };
}

function forsPkFromSig(engine, sigFors, md40, pkSeed, adrs) {
  const indices = base2b(md40, SLH_A, SLH_K);
  const perTree = (1 + SLH_A) * SLH_N;
  const roots = new Uint8Array(SLH_K * SLH_N);
  const fAdrs = new Uint8Array(adrs);

  for (let i = 0; i < SLH_K; i++) {
    const off = i * perTree;
    const sk = sigFors.subarray(off, off + SLH_N);
    const auth = sigFors.subarray(off + SLH_N, off + perTree);
    const leafIdx = indices[i];
    let absIdx = (i << SLH_A) + leafIdx;

    setTreeHeight(fAdrs, 0);
    setTreeIndex(fAdrs, absIdx);
    let node = hashF(engine, pkSeed, fAdrs, sk);

    for (let h = 0; h < SLH_A; h++) {
      setTreeHeight(fAdrs, h + 1);
      const authH = auth.subarray(h * SLH_N, (h + 1) * SLH_N);
      absIdx >>>= 1;
      setTreeIndex(fAdrs, absIdx);
      if (((leafIdx >>> h) & 1) === 0) {
        node = hashH(engine, pkSeed, fAdrs, node, authH);
      } else {
        node = hashH(engine, pkSeed, fAdrs, authH, node);
      }
    }
    roots.set(node, i * SLH_N);
  }

  const pkAdrs = new Uint8Array(adrs);
  setTypeAndClear(pkAdrs, ADRS_FORS_ROOTS);
  setKeyPairAddress(pkAdrs, getKeyPairAddress(adrs));
  return hashTl(engine, pkSeed, pkAdrs, roots);
}

// ===========================================================================
// FIPS 205 Section 10: Pure SLH-DSA-SHAKE-256f Public API
// ===========================================================================

function buildPureMPrime(msg, ctx) {
  const c = ctx ? (ctx instanceof Uint8Array ? ctx : new Uint8Array(ctx)) : new Uint8Array(0);
  if (c.byteLength > 255) throw new RangeError("SLH-DSA context string exceeds 255 bytes");
  const m = msg instanceof Uint8Array ? msg : new Uint8Array(msg);
  const out = new Uint8Array(2 + c.byteLength + m.byteLength);
  out[0] = 0x00; // pure SLH-DSA domain separator
  out[1] = c.byteLength;
  out.set(c, 2);
  out.set(m, 2 + c.byteLength);
  return out;
}

function parseDigestIndices(digest49) {
  const md = digest49.subarray(0, 40);
  // Bytes 40..48 -> 64-bit big-endian idx_tree (h - h' = 64 exact bits)
  let idxTree = 0n;
  for (let i = 40; i < 48; i++) idxTree = (idxTree << 8n) | BigInt(digest49[i]);
  // Byte 48 -> lower 4 bits idx_leaf (h' = 4)
  const idxLeaf = digest49[48] & 0x0f;
  return { md, idxTree, idxLeaf };
}

/**
 * FIPS 205 Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed).
 */
export function slhDsaKeyGenDerand(skSeed32, skPrf32, pkSeed32, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  if (skSeed32.byteLength !== 32 || skPrf32.byteLength !== 32 || pkSeed32.byteLength !== 32) {
    throw new Error("SLH-DSA-SHAKE-256f seeds must each be 32 bytes");
  }
  const adrs = new Uint8Array(32);
  setLayerAddress(adrs, SLH_D - 1);
  const { root } = xmssBuildTreeAndAuth(engine, skSeed32, pkSeed32, adrs, 0);

  const pk = new Uint8Array(SLH_PK_BYTES);
  pk.set(pkSeed32, 0);
  pk.set(root, 32);

  const sk = new Uint8Array(SLH_SK_BYTES);
  sk.set(skSeed32, 0);
  sk.set(skPrf32, 32);
  sk.set(pkSeed32, 64);
  sk.set(root, 96);
  return { pk, sk };
}

export function slhDsaKeyGen(explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  const rand96 = engine.randomBytes(96);
  try {
    return slhDsaKeyGenDerand(rand96.subarray(0, 32), rand96.subarray(32, 64), rand96.subarray(64, 96), engine);
  } finally {
    rand96.fill(0);
  }
}

export function slhDsaKeyGenFromSeed(seed32, explicitEngine = null) {
  const engine = getEngineSync(explicitEngine);
  const inp = engine.concatBytes(engine.asciiBytes("PIVAULT-SLHDSA256F-KG"), seed32);
  const rand96 = engine.shake256(inp, 96);
  inp.fill(0);
  try {
    return slhDsaKeyGenDerand(rand96.subarray(0, 32), rand96.subarray(32, 64), rand96.subarray(64, 96), engine);
  } finally {
    rand96.fill(0);
  }
}

/**
 * FIPS 205 Algorithm 22: slh_sign(M, ctx, SK) (pure mode, optional deterministic: true).
 */
export function slhDsaSign(message, sk, options = {}) {
  const engine = getEngineSync(options.cryptoEngine || null);
  if (!(sk instanceof Uint8Array) || sk.byteLength !== SLH_SK_BYTES) {
    throw new Error(`SLH-DSA-SHAKE-256f secret key must be ${SLH_SK_BYTES} bytes`);
  }
  const skSeed = sk.subarray(0, 32);
  const skPrf = sk.subarray(32, 64);
  const pkSeed = sk.subarray(64, 96);
  const pkRoot = sk.subarray(96, 128);

  const mPrime = buildPureMPrime(message, options.context || null);
  const optRand = options.deterministic
    ? pkSeed
    : options.addrnd instanceof Uint8Array && options.addrnd.byteLength === 32
      ? options.addrnd
      : engine.randomBytes(32);

  const R = hashPrfMsg(engine, skPrf, optRand, mPrime);
  const digest = hashHMsg(engine, R, pkSeed, pkRoot, mPrime);
  const { md, idxTree, idxLeaf } = parseDigestIndices(digest);

  const adrs = new Uint8Array(32);
  setTreeAddress(adrs, idxTree);
  setTypeAndClear(adrs, ADRS_FORS_TREE);
  setKeyPairAddress(adrs, idxLeaf);

  const { sigFors, pkFors } = forsSignAndPk(engine, md, skSeed, pkSeed, adrs);
  const sigHt = htSign(engine, pkFors, skSeed, pkSeed, idxTree, idxLeaf);

  const sig = new Uint8Array(SLH_SIG_BYTES);
  sig.set(R, 0);
  sig.set(sigFors, SLH_N);
  sig.set(sigHt, SLH_N + sigFors.byteLength);
  return sig;
}

/**
 * FIPS 205 Algorithm 24: slh_verify(M, SIG, ctx, PK) (pure mode).
 */
export function slhDsaVerify(message, sig, pk, options = {}) {
  const engine = getEngineSync(options.cryptoEngine || null);
  if (!(pk instanceof Uint8Array) || pk.byteLength !== SLH_PK_BYTES) return false;
  if (!(sig instanceof Uint8Array) || sig.byteLength !== SLH_SIG_BYTES) return false;

  const pkSeed = pk.subarray(0, 32);
  const pkRoot = pk.subarray(32, 64);
  const R = sig.subarray(0, SLH_N);
  const forsBytes = SLH_K * (1 + SLH_A) * SLH_N; // 11,200 B
  const sigFors = sig.subarray(SLH_N, SLH_N + forsBytes);
  const sigHt = sig.subarray(SLH_N + forsBytes);

  const mPrime = buildPureMPrime(message, options.context || null);
  const digest = hashHMsg(engine, R, pkSeed, pkRoot, mPrime);
  const { md, idxTree, idxLeaf } = parseDigestIndices(digest);

  const adrs = new Uint8Array(32);
  setTreeAddress(adrs, idxTree);
  setTypeAndClear(adrs, ADRS_FORS_TREE);
  setKeyPairAddress(adrs, idxLeaf);

  const pkFors = forsPkFromSig(engine, sigFors, md, pkSeed, adrs);
  return htVerify(engine, pkFors, sigHt, pkSeed, idxTree, idxLeaf, pkRoot);
}

/**
 * Wraps raw 64-byte public key / 128-byte secret key into DER SPKI / PKCS#8 for OpenSSL 4.1.0 interop.
 */
export function slhDsaPublicToDer(pk64) {
  if (pk64.byteLength !== SLH_PK_BYTES) throw new Error("Expected 64-byte SLH-DSA public key");
  const out = new Uint8Array(SLH_SPKI_PREFIX.byteLength + SLH_PK_BYTES);
  out.set(SLH_SPKI_PREFIX, 0);
  out.set(pk64, SLH_SPKI_PREFIX.byteLength);
  return out;
}

export function slhDsaSecretToDer(sk128) {
  if (sk128.byteLength !== SLH_SK_BYTES) throw new Error("Expected 128-byte SLH-DSA secret key");
  const out = new Uint8Array(SLH_PKCS8_PREFIX.byteLength + SLH_SK_BYTES);
  out.set(SLH_PKCS8_PREFIX, 0);
  out.set(sk128, SLH_PKCS8_PREFIX.byteLength);
  return out;
}
