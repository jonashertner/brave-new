/**
 * GF(256) Shamir Secret Sharing (k-of-n) over the AES Finite Field (Zero Dependencies)
 *
 * Field polynomial: x^8 + x^4 + x^3 + x + 1 (0x11b).
 * Information-theoretic threshold secrecy: any (k - 1) shares reveal 0 bits of the secret.
 * Each formatted share carries a 4-byte SHA-256 integrity checksum:
 *   BNSHARE1-<k>of<n>-<idx>-<base64url(yBytes || sha256("BNSHARE1" || k || n || idx || yBytes)[0..4])>
 */

const ENC = new TextEncoder();

// Build GF(256) exp/log tables using generator g = 3 (primitive over x^8 + x^4 + x^3 + x + 1)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    // Multiply x by 3 = (x << 1) ^ x in GF(2^8)/(x^8 + x^4 + x^3 + x + 1)
    const x2 = (x << 1) ^ (x & 0x80 ? 0x1b : 0);
    x = (x2 ^ x) & 0xff;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

export function gf256Mul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

export function gf256Inv(a) {
  if (a === 0) throw new RangeError('Division by zero in GF(256)');
  return GF_EXP[255 - GF_LOG[a]];
}

export function gf256Div(a, b) {
  if (b === 0) throw new RangeError('Division by zero in GF(256)');
  if (a === 0) return 0;
  return GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255];
}

function evalPoly(coeffs, x) {
  let y = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    y = gf256Mul(y, x) ^ coeffs[i];
  }
  return y;
}

function b64UrlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlDecode(str) {
  const raw = str.trim();
  if (!/^[A-Za-z0-9_-]+$/.test(raw) || raw.length % 4 === 1) {
    throw new Error('Invalid share encoding');
  }
  const c = raw.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(c + (c.length % 4 ? '='.repeat(4 - (c.length % 4)) : ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64UrlEncode(out) !== raw) {
    throw new Error('Invalid share encoding: non-canonical trailing bits');
  }
  return out;
}

async function shareChecksum4(k, n, idx, yBytes) {
  const pre = ENC.encode(`BNSHARE1:${k}:${n}:${idx}:`);
  const buf = new Uint8Array(pre.byteLength + yBytes.byteLength);
  buf.set(pre, 0);
  buf.set(yBytes, pre.byteLength);
  const dig = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
  return dig.subarray(0, 4);
}

function randBytes(len) {
  const out = new Uint8Array(len);
  for (let off = 0; off < len; off += 65536) {
    crypto.getRandomValues(out.subarray(off, Math.min(len, off + 65536)));
  }
  return out;
}

/**
 * Splits a secret Uint8Array into n raw shares requiring threshold k to recover.
 * Uses WebCrypto CSPRNG for all polynomial coefficients a_1..a_{k-1}.
 */
export function splitSecretRaw(secretBytes, threshold, totalShares) {
  const secret = secretBytes instanceof Uint8Array ? secretBytes : new Uint8Array(secretBytes);
  if (secret.byteLength < 1 || secret.byteLength > 4096) {
    throw new RangeError('Secret length must be between 1 and 4,096 bytes');
  }
  if (!Number.isInteger(threshold) || !Number.isInteger(totalShares)) {
    throw new RangeError('Threshold k and total n must be integers');
  }
  if (threshold < 2 || totalShares < threshold || totalShares > 255) {
    throw new RangeError('Require 2 <= k <= n <= 255');
  }

  const shares = Array.from({ length: totalShares }, (_, i) => ({
    index: i + 1,
    threshold,
    total: totalShares,
    data: new Uint8Array(secret.byteLength),
  }));

  const coeffs = new Uint8Array(threshold);
  const randPool = randBytes(secret.byteLength * (threshold - 1));
  try {
    for (let pos = 0; pos < secret.byteLength; pos++) {
      coeffs[0] = secret[pos];
      for (let d = 1; d < threshold; d++) {
        coeffs[d] = randPool[pos * (threshold - 1) + (d - 1)];
      }
      for (let s = 0; s < totalShares; s++) {
        shares[s].data[pos] = evalPoly(coeffs, s + 1);
      }
    }
  } finally {
    coeffs.fill(0);
    randPool.fill(0);
  }
  return shares;
}

/**
 * Reconstructs the secret from >= k raw shares via Lagrange interpolation at x = 0.
 */
export function combineSharesRaw(shares) {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new Error('At least 2 shares are required');
  }
  const len = shares[0].data.byteLength;
  const threshold = shares[0].threshold ?? shares.length;
  if (shares.length < threshold) {
    throw new Error(`Need at least ${threshold} shares (received ${shares.length})`);
  }

  const seen = new Set();
  const used = shares.slice(0, threshold);
  for (const s of used) {
    if (!Number.isInteger(s.index) || s.index < 1 || s.index > 255) {
      throw new Error(`Invalid share index: ${s.index}`);
    }
    if (seen.has(s.index)) {
      throw new Error(`Duplicate share index #${s.index}`);
    }
    seen.add(s.index);
    if (s.data.byteLength !== len) {
      throw new Error('Share length mismatch');
    }
    if (s.threshold !== undefined && s.threshold !== threshold) {
      throw new Error('Share threshold mismatch');
    }
  }

  // Precompute Lagrange basis weights L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i))
  const k = used.length;
  const weights = new Uint8Array(k);
  for (let i = 0; i < k; i++) {
    const xi = used[i].index;
    let num = 1;
    let den = 1;
    for (let j = 0; j < k; j++) {
      if (i === j) continue;
      const xj = used[j].index;
      num = gf256Mul(num, xj);
      den = gf256Mul(den, xj ^ xi);
    }
    weights[i] = gf256Div(num, den);
  }

  const out = new Uint8Array(len);
  for (let pos = 0; pos < len; pos++) {
    let acc = 0;
    for (let i = 0; i < k; i++) {
      acc ^= gf256Mul(used[i].data[pos], weights[i]);
    }
    out[pos] = acc;
  }
  return out;
}

export async function formatShareString({ index, threshold, total, data }) {
  const chk = await shareChecksum4(threshold, total, index, data);
  const payload = new Uint8Array(data.byteLength + 4);
  payload.set(data, 0);
  payload.set(chk, data.byteLength);
  return `BNSHARE1-${threshold}of${total}-${index}-${b64UrlEncode(payload)}`;
}

export async function parseShareString(str) {
  const clean = String(str || '').trim();
  const m = /^BNSHARE1-(\d{1,3})of(\d{1,3})-(\d{1,3})-([A-Za-z0-9_-]+)$/.exec(clean);
  if (!m) {
    throw new Error('Invalid share format (expected BNSHARE1-<k>of<n>-<idx>-<data>)');
  }
  const threshold = Number(m[1]);
  const total = Number(m[2]);
  const index = Number(m[3]);
  if (threshold < 2 || total < threshold || total > 255 || index < 1 || index > total) {
    throw new Error('Invalid Shamir share parameters');
  }
  const raw = b64UrlDecode(m[4]);
  if (raw.byteLength < 5) throw new Error('Truncated Shamir share');
  const data = raw.subarray(0, raw.byteLength - 4);
  const gotChk = raw.subarray(raw.byteLength - 4);
  const expChk = await shareChecksum4(threshold, total, index, data);
  let diff = 0;
  for (let i = 0; i < 4; i++) diff |= gotChk[i] ^ expChk[i];
  if (diff !== 0) {
    throw new Error(`Share #${index} failed SHA-256 integrity checksum (check for typos)`);
  }
  return { index, threshold, total, data: new Uint8Array(data) };
}

/**
 * High-level API: split a secret Uint8Array into checksummed BNSHARE1-... strings.
 */
export async function splitSecret(secretBytes, threshold = 2, totalShares = 3) {
  const rawShares = splitSecretRaw(secretBytes, threshold, totalShares);
  const formatted = [];
  for (const s of rawShares) {
    formatted.push(await formatShareString(s));
    s.data.fill(0);
  }
  return formatted;
}

/**
 * Literal 2-of-2 Information-Theoretic One-Time Pad (XOR) split for <= 4 KB secrets.
 * Zero computational assumptions: share 1 is pure CSPRNG pad; share 2 is secret XOR pad.
 * Format: BNOTP1-1of2-<b64url(data || chk4)> and BNOTP1-2of2-<b64url(data || chk4)>.
 */
export async function otpSplitSecret(secretBytes) {
  const secret = secretBytes instanceof Uint8Array ? secretBytes : new Uint8Array(secretBytes);
  if (secret.byteLength < 1 || secret.byteLength > 4096) {
    throw new RangeError('One-Time Pad secret length must be between 1 and 4,096 bytes');
  }
  const pad = randBytes(secret.byteLength);
  const cipher = new Uint8Array(secret.byteLength);
  for (let i = 0; i < secret.byteLength; i++) cipher[i] = secret[i] ^ pad[i];
  try {
    const out = [];
    for (const [idx, data] of [[1, pad], [2, cipher]]) {
      const pre = ENC.encode(`BNOTP1:${idx}:`);
      const chkBuf = new Uint8Array(pre.byteLength + data.byteLength);
      chkBuf.set(pre, 0);
      chkBuf.set(data, pre.byteLength);
      const chk = new Uint8Array(await crypto.subtle.digest('SHA-256', chkBuf)).subarray(0, 4);
      const payload = new Uint8Array(data.byteLength + 4);
      payload.set(data, 0);
      payload.set(chk, data.byteLength);
      out.push(`BNOTP1-${idx}of2-${b64UrlEncode(payload)}`);
    }
    return out;
  } finally {
    pad.fill(0);
    cipher.fill(0);
  }
}

export async function parseOtpShareString(str) {
  const clean = String(str || '').trim();
  const m = /^BNOTP1-([12])of2-([A-Za-z0-9_-]+)$/.exec(clean);
  if (!m) throw new Error('Invalid OTP share format (expected BNOTP1-1of2-... / BNOTP1-2of2-...)');
  const index = Number(m[1]);
  const raw = b64UrlDecode(m[2]);
  if (raw.byteLength < 5) throw new Error('Truncated OTP share');
  const data = raw.subarray(0, raw.byteLength - 4);
  const gotChk = raw.subarray(raw.byteLength - 4);
  const pre = ENC.encode(`BNOTP1:${index}:`);
  const chkBuf = new Uint8Array(pre.byteLength + data.byteLength);
  chkBuf.set(pre, 0);
  chkBuf.set(data, pre.byteLength);
  const expChk = new Uint8Array(await crypto.subtle.digest('SHA-256', chkBuf)).subarray(0, 4);
  let diff = 0;
  for (let i = 0; i < 4; i++) diff |= gotChk[i] ^ expChk[i];
  if (diff !== 0) throw new Error(`OTP share #${index} failed SHA-256 integrity checksum`);
  return { index, threshold: 2, total: 2, data: new Uint8Array(data) };
}

export async function otpCombineShares(shareStrings) {
  const list = Array.isArray(shareStrings)
    ? shareStrings.map((s) => String(s || '').trim()).filter(Boolean)
    : String(shareStrings || '').split(/[\r\n]+/).map((s) => s.trim()).filter(Boolean);
  if (list.length !== 2) throw new Error('Literal 2-of-2 One-Time Pad requires exactly 2 BNOTP1 shares');
  const a = await parseOtpShareString(list[0]);
  const b = await parseOtpShareString(list[1]);
  try {
    if (a.index === b.index) throw new Error(`Duplicate OTP share #${a.index}`);
    if (a.data.byteLength !== b.data.byteLength) throw new Error('OTP share length mismatch');
    const secret = new Uint8Array(a.data.byteLength);
    for (let i = 0; i < secret.byteLength; i++) secret[i] = a.data[i] ^ b.data[i];
    return { secret, threshold: 2, total: 2, usedShares: 2, mode: 'otp' };
  } finally {
    a.data.fill(0);
    b.data.fill(0);
  }
}

/**
 * High-level API: parse, verify checksums, and reconstruct secret Uint8Array from
 * either BNSHARE1-... (GF(256) Shamir) or BNOTP1-... (literal 2-of-2 One-Time Pad).
 */
export async function combineShares(shareStrings) {
  const list = Array.isArray(shareStrings)
    ? shareStrings.map((s) => String(s || '').trim()).filter(Boolean)
    : String(shareStrings || '').split(/[\r\n]+/).map((s) => s.trim()).filter(Boolean);
  if (list.length < 2) {
    throw new Error('Provide at least 2 BNSHARE1-... or BNOTP1-... shares (one per line)');
  }
  if (list.every((s) => s.startsWith('BNOTP1-'))) {
    return otpCombineShares(list);
  }
  const parsed = [];
  for (const s of list) parsed.push(await parseShareString(s));
  const t0 = parsed[0].threshold;
  const n0 = parsed[0].total;
  for (const p of parsed) {
    if (p.threshold !== t0 || p.total !== n0) {
      throw new Error('Shares belong to different k-of-n splits');
    }
  }
  if (parsed.length < t0) {
    throw new Error(`Need at least ${t0} of ${n0} shares (you provided ${parsed.length})`);
  }
  const secret = combineSharesRaw(parsed);
  // If extra (> k) shares were provided, cross-verify consistency against every extra share!
  if (parsed.length > t0) {
    const firstCombo = parsed.slice(0, t0);
    for (let extra = t0; extra < parsed.length; extra++) {
      const checkSet = [...firstCombo.slice(0, t0 - 1), parsed[extra]];
      const checkSecret = combineSharesRaw(checkSet);
      let diff = 0;
      for (let i = 0; i < secret.length; i++) diff |= secret[i] ^ checkSecret[i];
      checkSecret.fill(0);
      if (diff !== 0) {
        secret.fill(0);
        throw new Error(`Share #${parsed[extra].index} is inconsistent with the other shares`);
      }
    }
  }
  for (const p of parsed) p.data.fill(0);
  return { secret, threshold: t0, total: n0, usedShares: parsed.length };
}
