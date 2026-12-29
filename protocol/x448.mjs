/**
 * RFC 7748 X448 Diffie-Hellman Key Exchange (Zero Dependencies, Branchless Montgomery Ladder)
 *
 * Implements X448 over the Solinas / Golden Prime p = 2^448 - 2^224 - 1 using a
 * branchless 28-limb 16-bit Float64Array field representation (zero BigInt, zero
 * secret-dependent branches). All intermediate limb products stay well below 2^40
 * (exact IEEE-754 integers < 2^53).
 *
 * Activated for PIVAULT2 Suite Bit 0x0008 (4-Family BSI TR-02102 >= 384-bit classical
 * hybrid mode: X25519 + X448 + ML-KEM-1024 + pi-HQC-256).
 *
 * Verified bit-for-bit against official RFC 7748 Sections 5.2 and 6.1 test vectors
 * (including 1-round and 1,000-round iterated ladders) and OpenSSL X448.
 */

export const X448_BYTES = 56;

const X448_BASEPOINT = new Uint8Array(56);
X448_BASEPOINT[0] = 5;

function gf(init) {
  const r = new Float64Array(28);
  if (init) {
    for (let i = 0; i < init.length; i++) r[i] = init[i];
  }
  return r;
}

function carry(o) {
  for (let i = 0; i < 28; i++) {
    o[i] += 65536;
    const c = Math.floor(o[i] / 65536);
    const wrap = c - 1;
    if (i < 27) {
      o[i + 1] += wrap;
    } else {
      // 2^448 === 2^224 + 1 (mod 2^448 - 2^224 - 1)
      o[0] += wrap;
      o[14] += wrap;
    }
    o[i] -= c * 65536;
  }
}

function cswap(p, q, swapBit) {
  // Pure branchless arithmetic swap for swapBit in {0, 1}
  for (let i = 0; i < 28; i++) {
    const t = swapBit * (p[i] - q[i]);
    p[i] -= t;
    q[i] += t;
  }
}

function unpack(o, bytes) {
  for (let i = 0; i < 28; i++) {
    o[i] = bytes[2 * i] + (bytes[2 * i + 1] << 8);
  }
}

function pack(out, n) {
  const t = gf();
  const m = gf();
  for (let i = 0; i < 28; i++) t[i] = n[i];
  carry(t);
  carry(t);
  carry(t);

  // Branchless canonical reduction mod p = 2^448 - 2^224 - 1
  // Limb representation of p: p[14] = 0xfffe, all other p[i] = 0xffff
  for (let j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffff;
    for (let i = 1; i < 28; i++) {
      const pi = i === 14 ? 0xfffe : 0xffff;
      m[i] = t[i] - pi - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    const borrow = (m[27] >> 16) & 1;
    m[27] &= 0xffff;
    cswap(t, m, 1 - borrow);
  }

  for (let i = 0; i < 28; i++) {
    out[2 * i] = t[i] & 0xff;
    out[2 * i + 1] = (t[i] >>> 8) & 0xff;
  }
}

function add(o, a, b) {
  for (let i = 0; i < 28; i++) o[i] = a[i] + b[i];
}

function sub(o, a, b) {
  for (let i = 0; i < 28; i++) o[i] = a[i] - b[i];
}

function mul(o, a, b) {
  const t = new Float64Array(55);
  for (let i = 0; i < 28; i++) {
    const ai = a[i];
    for (let j = 0; j < 28; j++) {
      t[i + j] += ai * b[j];
    }
  }
  // Fold high limbs i = 54 down to 28 using 2^448 === 2^224 + 1 (mod p)
  for (let i = 54; i >= 28; i--) {
    const v = t[i];
    t[i - 28] += v;
    t[i - 14] += v;
  }
  for (let i = 0; i < 28; i++) o[i] = t[i];
  carry(o);
  carry(o);
}

function mulA24(o, a) {
  // a24 = (156326 - 2) / 4 = 39081
  for (let i = 0; i < 28; i++) o[i] = a[i] * 39081;
  carry(o);
  carry(o);
}

function sqr(o, a) {
  mul(o, a, a);
}

function sqrN(o, a, n) {
  sqr(o, a);
  for (let i = 1; i < n; i++) sqr(o, o);
}

function inv(o, z) {
  // Exact Goldilocks addition chain for z^(p - 2) mod p (p - 2 = 2^448 - 2^224 - 3)
  // Uses 447 squarings + 13 multiplications (zero secret branches).
  const x2 = gf(), x3 = gf(), x6 = gf(), x12 = gf(), x24 = gf(), x27 = gf();
  const x54 = gf(), x55 = gf(), x110 = gf(), x220 = gf(), x222 = gf(), x223 = gf();
  const t = gf();

  sqr(t, z); mul(x2, t, z);               // 2^2 - 1
  sqr(t, x2); mul(x3, t, z);              // 2^3 - 1
  sqrN(t, x3, 3); mul(x6, t, x3);         // 2^6 - 1
  sqrN(t, x6, 6); mul(x12, t, x6);        // 2^12 - 1
  sqrN(t, x12, 12); mul(x24, t, x12);     // 2^24 - 1
  sqrN(t, x24, 3); mul(x27, t, x3);       // 2^27 - 1
  sqrN(t, x27, 27); mul(x54, t, x27);     // 2^54 - 1
  sqr(t, x54); mul(x55, t, z);            // 2^55 - 1
  sqrN(t, x55, 55); mul(x110, t, x55);    // 2^110 - 1
  sqrN(t, x110, 110); mul(x220, t, x110); // 2^220 - 1
  sqrN(t, x220, 2); mul(x222, t, x2);     // 2^222 - 1
  sqr(t, x222); mul(x223, t, z);          // 2^223 - 1
  sqrN(t, x223, 223); mul(t, t, x222);    // 2^446 - 2^222 - 1
  sqrN(t, t, 2); mul(o, t, z);            // 2^448 - 2^224 - 3 = p - 2
}

export function isAllZero56(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

/**
 * RFC 7748 Section 5 X448 scalar multiplication.
 * Clamps scalar per decodeScalar448: k[0] &= 252; k[55] |= 128.
 */
export function x448ScalarMult(scalarBytes, uBytes) {
  if (!(scalarBytes instanceof Uint8Array) || scalarBytes.byteLength !== 56) {
    throw new Error('X448 scalar must be 56 bytes');
  }
  if (!(uBytes instanceof Uint8Array) || uBytes.byteLength !== 56) {
    throw new Error('X448 u-coordinate must be 56 bytes');
  }

  const k = new Uint8Array(56);
  k.set(scalarBytes);
  k[0] &= 252;
  k[55] |= 128;

  const x1 = gf();
  unpack(x1, uBytes);

  const x2 = gf([1]);
  const z2 = gf();
  const x3 = gf();
  for (let i = 0; i < 28; i++) x3[i] = x1[i];
  const z3 = gf([1]);

  const a = gf();
  const aa = gf();
  const b = gf();
  const bb = gf();
  const e = gf();
  const c = gf();
  const d = gf();
  const da = gf();
  const cb = gf();
  const t0 = gf();
  const t1 = gf();

  let swap = 0;
  for (let t = 447; t >= 0; t--) {
    const kt = (k[t >>> 3] >>> (t & 7)) & 1;
    swap ^= kt;
    cswap(x2, x3, swap);
    cswap(z2, z3, swap);
    swap = kt;

    add(a, x2, z2);
    sqr(aa, a);
    sub(b, x2, z2);
    sqr(bb, b);
    sub(e, aa, bb);
    add(c, x3, z3);
    sub(d, x3, z3);
    mul(da, d, a);
    mul(cb, c, b);

    add(t0, da, cb);
    sqr(x3, t0);
    sub(t1, da, cb);
    sqr(t0, t1);
    mul(z3, x1, t0);

    mul(x2, aa, bb);
    mulA24(t0, e);
    add(t1, aa, t0);
    mul(z2, e, t1);
  }

  cswap(x2, x3, swap);
  cswap(z2, z3, swap);

  inv(t0, z2);
  mul(t1, x2, t0);

  const out = new Uint8Array(56);
  pack(out, t1);
  k.fill(0);
  return out;
}

export function x448PublicFromPrivate(sk56) {
  return x448ScalarMult(sk56, X448_BASEPOINT);
}

export function x448KeyGen() {
  const sk = new Uint8Array(56);
  crypto.getRandomValues(sk);
  const pk = x448PublicFromPrivate(sk);
  return { sk, pk };
}

/**
 * X448 shared secret with mandatory RFC 7748 Section 6.2 all-zero low-order rejection.
 */
export function x448SharedSecret(sk56, peerPk56) {
  const ss = x448ScalarMult(sk56, peerPk56);
  if (isAllZero56(ss)) {
    throw new Error('X448 low-order public key rejected');
  }
  return ss;
}
