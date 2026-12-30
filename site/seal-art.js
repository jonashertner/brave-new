// Deterministic Silver-Gelatin Botanical Pappus x Swiss Optical Reticle SVG Seal
// Every byte of the 32-byte SHA-256 digest uniquely shapes the radial dandelion pappus crown.
const HEX = /^[0-9a-f]{64}$/i;
const escAttr = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export function formatSealCode(hex) {
  const s = String(hex || "").trim().toUpperCase();
  return HEX.test(s) ? `SEAL #${s.slice(0, 4)}·${s.slice(4, 8)}` : "SEAL #0000·0000";
}

function arcPath(cx, cy, r, a0, span) {
  const x0 = cx + Math.cos(a0) * r, y0 = cy + Math.sin(a0) * r;
  const x1 = cx + Math.cos(a0 + span) * r, y1 = cy + Math.sin(a0 + span) * r;
  const large = span > Math.PI ? 1 : 0;
  return `M${x0.toFixed(2)},${y0.toFixed(2)}A${r.toFixed(2)},${r.toFixed(2)} 0 ${large},1 ${x1.toFixed(2)},${y1.toFixed(2)}`;
}

export function renderSealSvg(hex, { broken = false, tone = "jade", label = "" } = {}) {
  const s = String(hex || "").trim();
  if (!HEX.test(s)) throw new Error("Expected 64-character SHA-256 hex digest");
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) b[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);

  const code = formatSealCode(s);
  const aria = label || (broken ? `Opened private seal ${code}` : `Private seal ${code}`);
  const cx = 48, cy = 48;

  // Delicate partial inner orbital arc (b[0..2]) + subtle outer companion arc (b[30])
  const arcR = 22 + (b[0] / 255) * 6;
  const arcA0 = (b[1] / 255) * Math.PI * 2;
  const arcSpan = 1.65 + (b[2] / 255) * 2.15;
  const orbitD = arcPath(cx, cy, arcR, arcA0, arcSpan);
  const arc2R = 30.5 + (b[30] / 255) * 3.8;
  const orbit2D = arcPath(cx, cy, arc2R, arcA0 + Math.PI + 0.35, 0.55 + (b[30] / 255) * 0.45);

  // Global botanical rotation (b[3]) & primary radial pappus rays (10..14 rays)
  const rot = ((b[3] / 255) * 360).toFixed(2);
  const rayCount = 10 + ((b[4] ^ b[14]) % 5); // 10..14 airy filaments

  let rays = "";
  let plumes = "";
  let drops = "";

  for (let i = 0; i < rayCount; i++) {
    const lenByte = i < 10 ? b[4 + i] : b[24 + (i - 10)];
    const tipByte = i < 10 ? b[14 + i] : b[26 + (i - 10)];
    const baseA = (i / rayCount) * Math.PI * 2 - Math.PI / 2;
    const sway = ((tipByte - 128) / 255) * 0.14;
    const a = baseA + sway;
    const ca = Math.cos(a), sa = Math.sin(a);
    const r0 = 7.4;
    const r1 = 18 + (lenByte / 255) * 20.8; // 18..38.8 inside r=44 optical circle
    const x0 = cx + ca * r0, y0 = cy + sa * r0;
    const x1 = cx + ca * r1, y1 = cy + sa * r1;
    rays += `M${x0.toFixed(2)},${y0.toFixed(2)}L${x1.toFixed(2)},${y1.toFixed(2)}`;

    if (tipByte & 1) {
      // Feathered twin pappus V-fork at tip
      const fl = 3.1 + ((tipByte >>> 1) / 127) * 3.1;
      const spread = 0.42;
      const lx = x1 + Math.cos(a - spread) * fl, ly = y1 + Math.sin(a - spread) * fl;
      const rx = x1 + Math.cos(a + spread) * fl, ry = y1 + Math.sin(a + spread) * fl;
      plumes += `M${lx.toFixed(2)},${ly.toFixed(2)}L${x1.toFixed(2)},${y1.toFixed(2)}L${rx.toFixed(2)},${ry.toFixed(2)}`;
    } else {
      // Delicate botanical seed droplet at tip
      const dr = 0.95 + ((tipByte >>> 1) / 127) * 0.85;
      drops += `M${(x1 - dr).toFixed(2)},${y1.toFixed(2)}a${dr.toFixed(2)},${dr.toFixed(2)} 0 1,0 ${(dr * 2).toFixed(2)},0a${dr.toFixed(2)},${dr.toFixed(2)} 0 1,0 ${(-dr * 2).toFixed(2)},0`;
    }
  }

  // 6 whisper-faint inner seed wisps driven directly by b[24..29] (ensures all 32 bytes are injective)
  let wisps = "";
  for (let j = 0; j < 6; j++) {
    const a = (j / 6) * Math.PI * 2 + 0.26;
    const r1 = 11.5 + (b[24 + j] / 255) * 7.8;
    const ca = Math.cos(a), sa = Math.sin(a);
    wisps += `M${(cx + ca * 7.4).toFixed(2)},${(cy + sa * 7.4).toFixed(2)}L${(cx + ca * r1).toFixed(2)},${(cy + sa * r1).toFixed(2)}`;
  }

  const cr = (3.2 + (b[31] / 255) * 1.05).toFixed(3);
  const frac = broken
    ? `<path class="seal-fracture-cut" d="M18,78L78,18"/><path class="seal-fracture" d="M18,78L78,18"/>`
    : "";

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" class="seal-svg ${tone === "burn" ? "is-burn" : "is-jade"}${broken ? " is-broken" : ""}" role="img" aria-label="${escAttr(aria)}" data-seal-digest="${s.slice(0, 16)}"><circle class="seal-outer" cx="48" cy="48" r="44"/><path class="seal-inner-ring" d="${orbitD}${orbit2D}"/><g transform="rotate(${rot} 48 48)"><path class="seal-ticks" d="${wisps}"/><path class="seal-stroke" d="${rays}${plumes}"/>${drops ? `<path class="seal-mark" d="${drops}"/>` : ""}</g><circle class="seal-core-ring" cx="48" cy="48" r="7"/><circle class="seal-core" cx="48" cy="48" r="${cr}"/>${frac}</svg>`;
}
