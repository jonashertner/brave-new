/**
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M,
 * Versions 1 through 12, up to 287 UTF-8 bytes) rendering a single-path crisp SVG.
 */

const ENC = new TextEncoder();

// ISO/IEC 18004 Table 9 (Error Correction Level M, Versions 1..12)
// [version, ecPerBlock, [[blockCount, dataCodewordsPerBlock], ...], alignmentCenters]
export const QR_VERSIONS_M = [
  null,
  [1, 10, [[1, 16]], []],
  [2, 16, [[1, 28]], [6, 18]],
  [3, 26, [[1, 44]], [6, 22]],
  [4, 18, [[2, 32]], [6, 26]],
  [5, 24, [[2, 43]], [6, 30]],
  [6, 16, [[4, 27]], [6, 34]],
  [7, 18, [[4, 31]], [6, 22, 38]],
  [8, 22, [[2, 38], [2, 39]], [6, 24, 42]],
  [9, 22, [[3, 36], [2, 37]], [6, 26, 46]],
  [10, 26, [[4, 43], [1, 44]], [6, 28, 50]],
  [11, 30, [[1, 50], [4, 51]], [6, 30, 54]],
  [12, 22, [[6, 36], [2, 37]], [6, 32, 58]],
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecLen - 1; j++) rem[j] = rem[j + 1];
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function totalDataCodewords(spec) {
  let sum = 0;
  for (const [count, dcw] of spec[2]) sum += count * dcw;
  return sum;
}

function selectVersion(byteLen) {
  for (let v = 1; v < QR_VERSIONS_M.length; v++) {
    const capBytes = totalDataCodewords(QR_VERSIONS_M[v]);
    const headerBits = 4 + (v >= 10 ? 16 : 8);
    if (headerBits + byteLen * 8 <= capBytes * 8) return v;
  }
  throw new Error(`QR payload too long (${byteLen} bytes; max 287 bytes)`);
}

function buildDataCodewords(bytes, version, totalData) {
  const bits = [];
  const pushBits = (val, width) => {
    for (let i = width - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode indicator
  pushBits(bytes.length, version >= 10 ? 16 : 8);
  for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
  const maxBits = totalData * 8;
  const term = Math.min(4, maxBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0) bits.push(0);

  const out = new Uint8Array(totalData);
  const byteCount = bits.length >>> 3;
  for (let i = 0; i < byteCount; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    out[i] = b;
  }
  const padBytes = [0xec, 0x11];
  for (let i = byteCount, p = 0; i < totalData; i++, p ^= 1) {
    out[i] = padBytes[p];
  }
  return out;
}

function interleaveCodewords(data, spec) {
  const ecLen = spec[1];
  const groups = spec[2];
  const dataBlocks = [];
  const ecBlocks = [];
  let off = 0;
  let maxDataLen = 0;
  for (const [count, dcw] of groups) {
    maxDataLen = Math.max(maxDataLen, dcw);
    for (let i = 0; i < count; i++) {
      const blk = data.subarray(off, off + dcw);
      off += dcw;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecLen));
    }
  }
  const out = [];
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (const ec of ecBlocks) out.push(ec[i]);
  }
  return new Uint8Array(out);
}

export function computeFormatBitsM(mask) {
  // EC level M = 00; format data = (00 << 3) | mask
  const data = mask & 7;
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if ((rem >>> (i + 10)) & 1) rem ^= 0x537 << i;
  }
  return ((data << 10) | rem) ^ 0x5412;
}

export function computeVersionBits(version) {
  let rem = version << 12;
  for (let i = 5; i >= 0; i--) {
    if ((rem >>> (i + 12)) & 1) rem ^= 0x1f25 << i;
  }
  return (version << 12) | rem;
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return ((r >>> 1) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0;
    case 7: return ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0;
    default: return false;
  }
}

function createBaseMatrix(version, spec) {
  const size = version * 4 + 17;
  const mod = new Uint8Array(size * size);
  const fn = new Uint8Array(size * size);
  const setFn = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    mod[r * size + c] = dark ? 1 : 0;
    fn[r * size + c] = 1;
  };

  // Finder patterns + 1-module white separators
  const drawFinder = (tr, tc) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const inside = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const border = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const center = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFn(tr + dr, tc + dc, inside && (border || center));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const centers = spec[3];
  for (const r of centers) {
    for (const c of centers) {
      if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFn(r + dr, c + dc, dist === 0 || dist === 2);
        }
      }
    }
  }

  // Reserve format info areas + dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFn(8, i, false);
      setFn(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i++) {
    setFn(8, i, false);
    setFn(i, 8, false);
  }
  setFn(4 * version + 9, 8, true); // Dark module

  // Version information (Versions >= 7)
  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFn(a, b, dark);
      setFn(b, a, dark);
    }
  }

  return { size, mod, fn };
}

function writeFormatInfo(mod, size, formatBits) {
  // Bit 14 is MSB, Bit 0 is LSB (ISO/IEC 18004 Fig. 25)
  const bit = (i) => (formatBits >>> i) & 1;
  // Copy 1 (around top-left finder)
  const topLeftRow = [0, 1, 2, 3, 4, 5, 7, 8];
  for (let i = 0; i < 8; i++) mod[8 * size + topLeftRow[i]] = bit(14 - i);
  const topLeftCol = [7, 5, 4, 3, 2, 1, 0];
  for (let i = 0; i < 7; i++) mod[topLeftCol[i] * size + 8] = bit(6 - i);
  // Copy 2 (bottom-left vertical + top-right horizontal)
  for (let i = 0; i < 7; i++) mod[(size - 1 - i) * size + 8] = bit(14 - i);
  for (let i = 0; i < 8; i++) mod[8 * size + (size - 8 + i)] = bit(7 - i);
}

function penaltyScore(mod, size) {
  let score = 0;
  // N1: 5+ same-color run in row/col
  for (let r = 0; r < size; r++) {
    let runR = 1;
    let runC = 1;
    for (let c = 1; c < size; c++) {
      if (mod[r * size + c] === mod[r * size + c - 1]) {
        runR++;
        if (runR === 5) score += 3;
        else if (runR > 5) score += 1;
      } else {
        runR = 1;
      }
      if (mod[c * size + r] === mod[(c - 1) * size + r]) {
        runC++;
        if (runC === 5) score += 3;
        else if (runC > 5) score += 1;
      } else {
        runC = 1;
      }
    }
  }
  // N2: 2x2 blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = mod[r * size + c];
      if (v === mod[r * size + c + 1] && v === mod[(r + 1) * size + c] && v === mod[(r + 1) * size + c + 1]) {
        score += 3;
      }
    }
  }
  // N3: finder-like 1:1:3:1:1 with 4 light modules on either side
  const checkPattern = (get) => {
    for (let i = 0; i <= size - 11; i++) {
      const p1 = get(i) && !get(i + 1) && get(i + 2) && get(i + 3) && get(i + 4) && !get(i + 5) && get(i + 6) &&
        !get(i + 7) && !get(i + 8) && !get(i + 9) && !get(i + 10);
      const p2 = !get(i) && !get(i + 1) && !get(i + 2) && !get(i + 3) && get(i + 4) && !get(i + 5) &&
        get(i + 6) && get(i + 7) && get(i + 8) && !get(i + 9) && get(i + 10);
      if (p1 || p2) score += 40;
    }
  };
  for (let i = 0; i < size; i++) {
    checkPattern((j) => mod[i * size + j]);
    checkPattern((j) => mod[j * size + i]);
  }
  // N4: dark ratio balance
  let dark = 0;
  for (let i = 0; i < mod.length; i++) dark += mod[i];
  const pct = (dark * 100) / mod.length;
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

export function encodeQrMatrix(text) {
  const bytes = ENC.encode(String(text));
  const version = selectVersion(bytes.length);
  const spec = QR_VERSIONS_M[version];
  const data = buildDataCodewords(bytes, version, totalDataCodewords(spec));
  const stream = interleaveCodewords(data, spec);
  const { size, mod: base, fn } = createBaseMatrix(version, spec);

  // Place data bits in upward/downward 2-column zigzag
  const placed = new Uint8Array(base);
  let bitIdx = 0;
  const totalBits = stream.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        const pos = r * size + c;
        if (fn[pos]) continue;
        const bit = bitIdx < totalBits ? (stream[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1 : 0;
        placed[pos] = bit;
        bitIdx++;
      }
    }
    upward = !upward;
  }

  // Pick optimal mask 0..7
  let bestMask = 0;
  let bestScore = Infinity;
  let bestMod = null;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = new Uint8Array(placed);
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        const pos = r * size + c;
        if (!fn[pos] && maskBit(mask, r, c)) candidate[pos] ^= 1;
      }
    }
    writeFormatInfo(candidate, size, computeFormatBitsM(mask));
    const s = penaltyScore(candidate, size);
    if (s < bestScore) {
      bestScore = s;
      bestMask = mask;
      bestMod = candidate;
    }
  }

  return { version, size, mask: bestMask, modules: bestMod };
}

export function renderQrSvg(text, quietZone = 4) {
  const { size, modules } = encodeQrMatrix(text);
  const total = size + quietZone * 2;
  let d = "";
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (!modules[r * size + c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && modules[r * size + c]) c++;
      const run = c - start;
      d += `M${start + quietZone},${r + quietZone}h${run}v1h-${run}z`;
    }
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" ` +
    `role="img" aria-label="QR code for sealed link" shape-rendering="crispEdges">` +
    `<rect class="qr-bg" width="${total}" height="${total}"/>` +
    `<path class="qr-fg" d="${d}"/></svg>`
  );
}
