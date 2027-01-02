/**
 * brave.fs Core Cryptographic Filesystem Engine: BNE-TREE (Zero External Dependencies)
 *
 * Implements Stage 1 (BNE-TREE):
 *   - BNE-OBJ:   Length-hiding padded BNE2 Flag 0x08 Dual-Cipher Cascade (XChaCha20 + AES-256-GCM + CMT-4)
 *                content-addressed by (SHA-512(ct) XOR SHA3-512(ct))[0..32)
 *   - BNE-TREE:  Encrypted directory manifests with per-directory capability keys
 *                (dirWriteKey -> vaultId-bound one-way dirReadKey + dirWriteWrapKey) for strict subtree isolation
 *                and fresh CSPRNG epoch key rotation on every dirty directory update
 *   - BNE-SNAP:  Signed append-only snapshot DAG (default hybrid Ed25519 + FIPS 205 SLH-DSA-SHAKE-256f;
 *                optional explicit Ed25519 fast mode) with encrypted metadata objects
 *   - BNE-LEASE: Signed time-bounded scoped capability tokens (ro | propose-rw) for humans & AI agents
 *   - Key/Backup: Argon2id-wrapped .bravefs-key, Crockford paper seed (BRAVEFS-SEED-V1-...), GF(256) Shamir k-of-n recovery,
 *                and self-contained 5-Family Sovereign PIVAULT2 (.pivault) / BNE2 (.bravefs) offline subtree archives
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export const BNOB_MAGIC = new Uint8Array([0x42, 0x4e, 0x4f, 0x42]); // "BNOB"
export const OBJ_KIND_FILE_CHUNK = 1;
export const OBJ_KIND_DIR_MANIFEST = 2;
export const OBJ_KIND_SNAP_META = 3;
export const OBJ_KIND_FILE_INDEX = 4;

export const FILE_CHUNK_SIZE = 1024 * 1024; // 1 MiB per BNE-OBJ chunk
export const PADME_MIN_BYTES = 256;
export const HEX64_RE = /^[0-9a-f]{64}$/;
export const LEASE_ID_RE = /^[0-9a-f]{32}$/;
const MAX_VAULT_PATH_LEN = 4096;
const MAX_VAULT_PATH_DEPTH = 64;
const MAX_FILE_CHUNKS = 4096;
const MAX_OFFLINE_ARCHIVE_FILES = 100_000;
const BIDI_CONTROL_RE = /[\u202a-\u202e\u2066-\u2069]/;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;

// Per-store serialized async write mutex preventing lost concurrent updates
const STORE_WRITE_QUEUES = new WeakMap();
function withStoreWriteLock(store, fn) {
  if (!store || typeof store !== "object") return Promise.resolve().then(fn);
  const prev = STORE_WRITE_QUEUES.get(store) || Promise.resolve();
  const next = prev.then(fn, fn);
  STORE_WRITE_QUEUES.set(store, next.catch(() => {}));
  return next;
}

function extractRevocationState(meta) {
  const revokedLeaseIds = Array.isArray(meta?.revokedLeaseIds)
    ? [...new Set(meta.revokedLeaseIds.filter((x) => typeof x === "string" && LEASE_ID_RE.test(x)))].sort()
    : [];
  const revokedSubtrees = {};
  if (meta?.revokedSubtrees && typeof meta.revokedSubtrees === "object") {
    for (const [k, v] of Object.entries(meta.revokedSubtrees)) {
      const ts = Number(v);
      if (typeof k === "string" && k.startsWith("/") && Number.isFinite(ts) && ts > 0) {
        revokedSubtrees[k] = ts;
      }
    }
  }
  const discardedProposalIds = Array.isArray(meta?.discardedProposalIds)
    ? [...new Set(meta.discardedProposalIds.filter((x) => typeof x === "string" && HEX64_RE.test(x)))].sort()
    : [];
  return { revokedLeaseIds, revokedSubtrees, discardedProposalIds };
}

function isLeaseRevokedByMeta(meta, leaseAuth) {
  if (!meta || !leaseAuth) return false;
  const rev = extractRevocationState(meta);
  if (rev.revokedLeaseIds.includes(leaseAuth.leaseId)) return true;
  const scope = normalizeVaultPath(leaseAuth.subtreePath);
  const issuedAtMs = Number(leaseAuth.issuedAtMs || 0);
  for (const [revPath, revMs] of Object.entries(rev.revokedSubtrees)) {
    if (
      revPath === "/" ||
      scope === "/" ||
      scope === revPath ||
      scope.startsWith(revPath + "/") ||
      revPath.startsWith(scope + "/")
    ) {
      if (issuedAtMs <= revMs) return true;
    }
  }
  return false;
}

function collectAncestorDirs(vaultPath, outSet) {
  const segs = splitVaultPath(vaultPath);
  for (let i = 1; i < segs.length; i++) {
    outSet.add("/" + segs.slice(0, i).join("/"));
  }
}

function buildBoundedSuffixedName(base, suffix, maxLen = 255) {
  const dot = base.lastIndexOf(".");
  const rawExt = dot > 0 ? base.slice(dot) : "";
  const ext = rawExt.length > 0 && rawExt.length <= 32 && suffix.length + rawExt.length < maxLen ? rawExt : "";
  const rawStem = ext ? base.slice(0, dot) : base;
  const maxStem = Math.max(1, maxLen - suffix.length - ext.length);
  let stem = "";
  for (const ch of Array.from(rawStem)) {
    if (stem.length + ch.length > maxStem) break;
    stem += ch;
  }
  if (!stem) stem = "f";
  return `${stem}${suffix}${ext}`;
}

function allocateProposalConflictPath(originalPath, shortId, occupiedFiles, allPaths, occupiedDirs) {
  const dir = path.posix.dirname(originalPath);
  const base = path.posix.basename(originalPath);
  let counter = 1;
  while (true) {
    const suffix = counter === 1 ? `.proposal-${shortId}` : `.proposal-${shortId}-${counter}`;
    const name = buildBoundedSuffixedName(base, suffix, 255);
    const cand = dir === "/" ? `/${name}` : `${dir}/${name}`;
    if (!occupiedFiles.has(cand) && !allPaths.has(cand) && !occupiedDirs.has(cand)) {
      return cand;
    }
    counter++;
  }
}

const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const MIME_BY_EXT = {
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".pdf": "application/pdf",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".zip": "application/zip",
};

// ===========================================================================
// Lazy Zero-Dep Module Loader (works both standalone & inside brave-cli.mjs)
// ===========================================================================

let cachedDeps = null;
let wasmInitAttempted = false;

export async function loadTreeDeps() {
  if (cachedDeps) return cachedDeps;

  if (!wasmInitAttempted) {
    wasmInitAttempted = true;
    for (const spec of ["../site/wasm-accel.js", "./wasm-accel.js"]) {
      if (globalThis.__BRAVE_WASM_ACCEL__) break;
      try {
        const w = await import(spec);
        await w.initWasmAccel();
      } catch {}
    }
  }

  const engine =
    globalThis.__BRAVE_NEW_OFFLINE_ENGINE__ ||
    (await import("../site/crypto-engine.js"));

  const bne2 =
    globalThis.__BRAVE_NEW_BNE2__ ||
    (await import("./bne2-v2.mjs"));

  const xchacha =
    globalThis.__BRAVE_NEW_XCHACHA20__ ||
    (await import("./xchacha20.mjs"));

  const slh =
    globalThis.__BRAVE_NEW_SLHDSA__ ||
    (await import("./slh-dsa.mjs"));

  const shamir =
    globalThis.__BRAVE_NEW_SHAMIR__ ||
    (await import("./shamir.mjs"));

  const pivault2 =
    globalThis.__BRAVE_NEW_PIVAULT2__ ||
    (await import("./pivault2.mjs"));

  const safetyAuth =
    globalThis.__BRAVE_NEW_SAFETY_AUTH__ ||
    (await import("./safety-auth.mjs"));

  const storeMod =
    globalThis.__BRAVE_NEW_BNE_STORE__ ||
    (await import("./bne-store.mjs"));

  await slh.initSlhDsaEngine(engine);

  cachedDeps = {
    engine,
    bne2,
    sealBne2: bne2.sealBne2 || bne2.sealSymmetric,
    openBne2: bne2.openBne2 || bne2.openSymmetric,
    padmeLength: bne2.padmeLength,
    xchacha,
    slh,
    shamir,
    pivault2,
    safetyAuth,
    storeMod,
  };
  return cachedDeps;
}

// ===========================================================================
// Low-Level Encoding, Hashing, Constant-Time, Canonical JSON, Path Helpers
// ===========================================================================

function u32BE(b, o) {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

function w32BE(b, o, v) {
  b[o] = (v >>> 24) & 0xff;
  b[o + 1] = (v >>> 16) & 0xff;
  b[o + 2] = (v >>> 8) & 0xff;
  b[o + 3] = v & 0xff;
}

export function bytesToHex(b) {
  let out = "";
  for (let i = 0; i < b.length; i++) out += b[i].toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex) {
  const s = String(hex || "").trim().toLowerCase();
  if ((s.length & 1) !== 0 || !/^[0-9a-f]*$/.test(s)) throw new Error("Invalid hex encoding");
  const out = new Uint8Array(s.length >>> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function b64UrlEncode(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function b64UrlDecode(str) {
  const s = String(str || "").trim();
  if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error("Invalid base64url encoding");
  return new Uint8Array(Buffer.from(s, "base64url"));
}

function ctEq(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let d = 0;
  for (let i = 0; i < a.byteLength; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function ctStrEq(a, b) {
  const ha = crypto.createHash("sha256").update(String(a ?? ""), "utf8").digest();
  const hb = crypto.createHash("sha256").update(String(b ?? ""), "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

function assertVaultIdHex(vaultId, label = "vaultId") {
  if (typeof vaultId !== "string" || !HEX64_RE.test(vaultId)) {
    throw new Error(`Invalid ${label}: expected 64 lowercase hex characters`);
  }
  return vaultId;
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function sha256Bytes(bytes) {
  return new Uint8Array(crypto.createHash("sha256").update(bytes).digest());
}

export async function dualKdf32(domain, ...parts) {
  const { xchacha, engine } = await loadTreeDeps();
  const input = concatBytes(...parts);
  try {
    const out64 = await xchacha.dualHash512(domain, input, engine.sha3_512);
    const out32 = out64.slice(0, 32);
    out64.fill(0);
    return out32;
  } finally {
    input.fill(0);
  }
}

export async function contentAddressHex(bytes) {
  const { storeMod, engine } = await loadTreeDeps();
  return storeMod.contentAddressHex(bytes, engine.sha3_512);
}

/**
 * Deterministic sorted-key JSON serialization for exact signature & content-address stability.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export function assertVaultSegment(seg) {
  if (typeof seg !== "string" || seg.length === 0) {
    throw new Error("Empty vault path segment");
  }
  if (seg.includes("\0") || /[\x00-\x1f\x7f]/.test(seg) || BIDI_CONTROL_RE.test(seg) || seg.includes("/") || seg.includes("\\")) {
    throw new Error(`Invalid vault path segment: ${seg.slice(0, 64)}`);
  }
  if (seg === "." || seg === "..") {
    throw new Error(`Path traversal segment forbidden: ${seg}`);
  }
  if (WINDOWS_DRIVE_RE.test(seg)) {
    throw new Error(`Windows drive prefix forbidden in vault path: ${seg.slice(0, 32)}`);
  }
  if (seg.length > 255) {
    throw new Error(`Path segment exceeds 255 chars: ${seg.slice(0, 32)}`);
  }
  return seg;
}

export function normalizeVaultPath(rawPath) {
  const rawInput = rawPath === undefined || rawPath === null ? "/" : String(rawPath);
  if (rawInput.includes("\0") || /[\x00-\x1f\x7f]/.test(rawInput) || BIDI_CONTROL_RE.test(rawInput) || rawInput.includes("\\")) {
    throw new Error(`Invalid vault path: control char or backslash forbidden`);
  }
  if (!rawInput || rawInput === "/") return "/";
  if (rawInput.length > MAX_VAULT_PATH_LEN) {
    throw new Error(`Vault path exceeds ${MAX_VAULT_PATH_LEN} characters`);
  }
  if (rawInput.includes("//")) {
    throw new Error(`Invalid vault path: double slash forbidden`);
  }
  const trimmedSlashes = rawInput.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!trimmedSlashes) return "/";
  const segs = trimmedSlashes.split("/");
  if (segs.length > MAX_VAULT_PATH_DEPTH) {
    throw new Error(`Vault path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
  }
  for (const s of segs) assertVaultSegment(s);
  return "/" + segs.join("/");
}

export function splitVaultPath(normPath) {
  const p = normalizeVaultPath(normPath);
  if (p === "/") return [];
  return p.slice(1).split("/");
}

export function joinVaultPath(base, name) {
  const b = normalizeVaultPath(base);
  const segs = splitVaultPath(b);
  const extra = splitVaultPath(normalizeVaultPath(String(name ?? "/")));
  if (segs.length + extra.length > MAX_VAULT_PATH_DEPTH) {
    throw new Error(`Vault path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
  }
  return "/" + [...segs, ...extra].join("/");
}

/**
 * Refuses symlinks along any path and verifies strict canonical containment inside baseDir (when provided).
 */
export function assertNoSymlinkPath(targetPath) {
  if (typeof targetPath !== "string" || !targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid filesystem path");
  }
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Security refusal: symlink not permitted at ${path.basename(targetPath)}`);
    }
    return st;
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
}

export function writeFileSafeNoFollow(destPath, data, { baseDir = null, mode = 0o600, exclusive = false } = {}) {
  if (typeof destPath !== "string" || !destPath || destPath.includes("\0")) {
    throw new Error("Invalid output path");
  }
  const resolvedDest = path.resolve(destPath);
  if (baseDir !== null && baseDir !== undefined) {
    const resolvedBase = path.resolve(String(baseDir));
    const baseSt = assertNoSymlinkPath(resolvedBase);
    if (!baseSt) {
      fs.mkdirSync(resolvedBase, { recursive: true, mode: 0o700 });
    } else if (!baseSt.isDirectory()) {
      throw new Error("Output base directory is not a directory");
    }
    const realBase = fs.realpathSync(resolvedBase);
    const rel = path.relative(resolvedBase, resolvedDest);
    if (!rel || rel === "." || rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel)) {
      throw new Error(`Refusing unsafe output path outside destination directory`);
    }
    const parts = rel.split(path.sep);
    let cur = realBase;
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!part || part === "." || part === "..") {
        throw new Error(`Refusing unsafe output path segment`);
      }
      cur = path.join(cur, part);
      const st = assertNoSymlinkPath(cur);
      if (i < parts.length - 1) {
        if (!st) {
          fs.mkdirSync(cur, { mode: 0o700 });
        } else if (!st.isDirectory()) {
          throw new Error(`Output parent path is not a directory: ${part}`);
        }
        const realCur = fs.realpathSync(cur);
        if (realCur !== realBase && !realCur.startsWith(realBase + path.sep)) {
          throw new Error("Security refusal: output directory escaped destination boundary");
        }
      } else if (st && st.isDirectory()) {
        throw new Error(`Refusing to overwrite directory with file: ${part}`);
      }
    }
    const finalParent = fs.realpathSync(path.dirname(cur));
    if (finalParent !== realBase && !finalParent.startsWith(realBase + path.sep)) {
      throw new Error("Security refusal: output file escaped destination boundary");
    }
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      (exclusive ? fs.constants.O_EXCL : fs.constants.O_TRUNC) |
      (fs.constants.O_NOFOLLOW || 0);
    let fd;
    try {
      fd = fs.openSync(cur, flags, mode);
    } catch (err) {
      if (exclusive && err && err.code === "EEXIST") {
        const colErr = new Error(`Filesystem aliasing collision: output file already exists (${path.basename(cur)})`);
        colErr.code = "EEXIST";
        throw colErr;
      }
      throw err;
    }
    try {
      fs.writeFileSync(fd, data);
    } finally {
      fs.closeSync(fd);
    }
    return cur;
  }

  // Standalone single-file output (e.g. --out file or --key file):
  // Refuse symlink on destination itself and any existing parent directory component directly above it
  const destSt = assertNoSymlinkPath(resolvedDest);
  if (destSt && destSt.isDirectory()) {
    throw new Error(`Refusing to overwrite directory: ${path.basename(resolvedDest)}`);
  }
  const parentDir = path.dirname(resolvedDest);
  const parentSt = assertNoSymlinkPath(parentDir);
  if (!parentSt) {
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  } else if (!parentSt.isDirectory()) {
    throw new Error("Output parent is not a directory");
  }
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    (exclusive ? fs.constants.O_EXCL : fs.constants.O_TRUNC) |
    (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(resolvedDest, flags, mode);
  try {
    fs.writeFileSync(fd, data);
  } finally {
    fs.closeSync(fd);
  }
  return resolvedDest;
}

export function parentVaultPath(normPath) {
  const segs = splitVaultPath(normPath);
  if (segs.length <= 1) return "/";
  return "/" + segs.slice(0, -1).join("/");
}

export function baseNameVaultPath(normPath) {
  const segs = splitVaultPath(normPath);
  return segs.length ? segs[segs.length - 1] : "";
}

export function guessMime(name) {
  const ext = path.extname(String(name || "")).toLowerCase();
  return MIME_BY_EXT[ext] || "application/octet-stream";
}

export function parseTtlToSeconds(raw) {
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) return Math.floor(raw);
  const s = String(raw || "").trim().toLowerCase();
  const m = /^(\d+(?:\.\d+)?)\s*(ms|s|sec|m|min|h|hr|d|day)?$/.exec(s);
  if (!m) throw new Error(`Invalid TTL duration: ${raw} (use e.g. 30m, 2h, 1d, or seconds)`);
  const val = Number(m[1]);
  const unit = m[2] || "s";
  const mult =
    unit === "ms" ? 0.001 :
    unit === "s" || unit === "sec" ? 1 :
    unit === "m" || unit === "min" ? 60 :
    unit === "h" || unit === "hr" ? 3600 :
    86400;
  const secs = val * mult;
  if (!Number.isFinite(secs) || secs <= 0) throw new Error(`Invalid TTL duration: ${raw}`);
  return secs;
}

// ===========================================================================
// Ed25519 Helpers (RFC 8032 via WebCrypto PKCS#8 / Raw)
// ===========================================================================

async function importEd25519Private(seed32) {
  const pkcs8 = new Uint8Array(48);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed32, 16);
  try {
    return await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  } finally {
    pkcs8.fill(0);
  }
}

async function importEd25519Public(pub32) {
  return crypto.subtle.importKey("raw", pub32, { name: "Ed25519" }, false, ["verify"]);
}

async function deriveEd25519KeypairFromSeed(seed32) {
  const privKey = await importEd25519Private(seed32);
  const jwk = await crypto.subtle.exportKey("jwk", privKey);
  if (!jwk.x) throw new Error("Unable to derive Ed25519 public key");
  const pubBytes = b64UrlDecode(jwk.x);
  if (pubBytes.byteLength !== 32) throw new Error("Unexpected Ed25519 public key length");
  return { seed32: new Uint8Array(seed32), pubBytes, privKey };
}

async function signHybridBytes(transcript, { edSeed32, slhSk = null, sigMode = "hybrid" }) {
  const privKey = await importEd25519Private(edSeed32);
  const edSig = new Uint8Array(await crypto.subtle.sign("Ed25519", privKey, transcript));
  if (sigMode === "ed25519") {
    return { sigAlg: "Ed25519", sig: { edHex: bytesToHex(edSig) } };
  }
  if (!slhSk) throw new Error("SLH-DSA secret key required for hybrid signing");
  const { slh, engine } = await loadTreeDeps();
  const slhSig = slh.slhDsaSign(transcript, slhSk, { cryptoEngine: engine });
  return {
    sigAlg: "Ed25519+SLH-DSA-SHAKE-256f",
    sig: {
      edHex: bytesToHex(edSig),
      slhB64: Buffer.from(slhSig).toString("base64"),
    },
  };
}

async function verifyHybridBytes(transcript, { sigAlg, edPubHex, slhPubHex = null, sig }) {
  if (!sig || typeof sig.edHex !== "string") return false;
  const edPub = hexToBytes(edPubHex);
  const edSig = hexToBytes(sig.edHex);
  if (edPub.byteLength !== 32 || edSig.byteLength !== 64) return false;
  const pubKey = await importEd25519Public(edPub);
  const okEd = await crypto.subtle.verify("Ed25519", pubKey, edSig, transcript);
  if (!okEd) return false;
  if (sigAlg === "Ed25519") return true;
  if (sigAlg === "Ed25519+SLH-DSA-SHAKE-256f") {
    if (typeof slhPubHex !== "string" || typeof sig.slhB64 !== "string") return false;
    const slhPk = hexToBytes(slhPubHex);
    const slhSig = new Uint8Array(Buffer.from(sig.slhB64, "base64"));
    const { slh, engine } = await loadTreeDeps();
    return slh.slhDsaVerify(transcript, slhSig, slhPk, { cryptoEngine: engine });
  }
  return false;
}

// ===========================================================================
// Paper Recovery Seed (BRAVEFS-SEED-V1) & Key Derivation / Wrapping
// ===========================================================================

function encodeCrockford32(bytes) {
  let acc = 0, bits = 0, raw = "";
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      raw += B32[(acc >>> bits) & 31];
    }
  }
  if (bits > 0) raw += B32[(acc << (5 - bits)) & 31];
  return raw;
}

function decodeCrockford32(str, expectedByteLen) {
  const s = String(str || "").trim().toUpperCase().replace(/[\s-]+/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  const expectedChars = Math.ceil((expectedByteLen * 8) / 5);
  if (s.length !== expectedChars) throw new Error(`Invalid recovery seed length (expected ${expectedChars} chars)`);
  const out = new Uint8Array(expectedByteLen);
  let acc = 0, bits = 0, idx = 0;
  for (let i = 0; i < s.length; i++) {
    const v = B32.indexOf(s[i]);
    if (v < 0) throw new Error(`Invalid Crockford Base32 character: ${s[i]}`);
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8 && idx < expectedByteLen) {
      bits -= 8;
      out[idx++] = (acc >>> bits) & 0xff;
    }
  }
  if (idx !== expectedByteLen) throw new Error("Truncated recovery seed");
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new Error("Invalid trailing padding bits in recovery seed");
  return out;
}

export function formatVaultPaperSeed(masterSeed32, { sigMode = "hybrid" } = {}) {
  if (!(masterSeed32 instanceof Uint8Array) || masterSeed32.byteLength !== 32) {
    throw new Error("masterSeed must be 32 bytes");
  }
  const tag = sigMode === "ed25519" ? "BRAVEFS-SEED-V1E" : "BRAVEFS-SEED-V1";
  const chk = sha256Bytes(concatBytes(ENC.encode(`${tag}:`), masterSeed32)).subarray(0, 4);
  const full = concatBytes(masterSeed32, chk);
  const raw = encodeCrockford32(full);
  full.fill(0);
  return `${tag}-${raw.match(/.{1,4}/g).join("-")}`;
}

export function parseVaultPaperSeed(seedStr) {
  const clean = String(seedStr || "").trim();
  const m = /^(BRAVEFS-SEED-V1E?)[\s-]+([0-9A-Za-z-\s]+)$/i.exec(clean);
  if (!m) throw new Error("Invalid bravefs paper seed (expected BRAVEFS-SEED-V1-...)");
  const tag = m[1].toUpperCase();
  const full = decodeCrockford32(m[2], 36);
  const seed32 = full.slice(0, 32);
  const gotChk = full.slice(32, 36);
  full.fill(0);
  const expChk = sha256Bytes(concatBytes(ENC.encode(`${tag}:`), seed32)).subarray(0, 4);
  if (!ctEq(gotChk, expChk)) {
    seed32.fill(0);
    throw new Error("bravefs paper seed checksum mismatch (check for typos)");
  }
  return seed32;
}

export async function deriveVaultIdentityFromSeed(masterSeed32, { label = "", sigMode = "hybrid" } = {}) {
  const deps = await loadTreeDeps();
  const seed = new Uint8Array(masterSeed32);
  if (seed.byteLength !== 32) throw new Error("Vault master seed must be 32 bytes");

  const ownerEdSeed = await dualKdf32("bne-tree/v1/owner-ed25519:", seed);
  const ownerSlhSeed = await dualKdf32("bne-tree/v1/owner-slh-dsa:", seed);
  const ownerPqSeed = await dualKdf32("bne-tree/v1/owner-pivault2:", seed);

  const edKp = await deriveEd25519KeypairFromSeed(ownerEdSeed);
  const slhKp = deps.slh.slhDsaKeyGenFromSeed(ownerSlhSeed, deps.engine);
  const vaultIdBytes = await dualKdf32("bne-tree/v1/vault-id:", edKp.pubBytes, slhKp.pk);
  const vaultId = bytesToHex(vaultIdBytes);
  const vaultIdUtf8 = ENC.encode(vaultId);
  const vaultRootKey = await dualKdf32("bne-tree/v1/root-key:", vaultIdUtf8, seed);
  const vaultMetaKey = await dualKdf32("bne-tree/v1/meta-key:", vaultIdUtf8, seed);
  const fpDigest = sha256Bytes(concatBytes(ENC.encode("BNE-TREE-VAULT-V1:"), edKp.pubBytes, slhKp.pk));
  const safetyWords = deps.safetyAuth.formatSafetyPhrase(fpDigest);
  const paperSeed = formatVaultPaperSeed(seed, { sigMode: sigMode === "ed25519" ? "ed25519" : "hybrid" });

  let cachedPqIdentity = null;
  async function getPqIdentity() {
    if (cachedPqIdentity) return cachedPqIdentity;
    cachedPqIdentity = await deps.pivault2.pivault2KeyGenFromSeed(ownerPqSeed, {
      cryptoEngine: deps.engine,
      suiteBitmap: deps.pivault2.PIVAULT2_CONSTANTS.BITMAP_V2_5FAM_ONLINE,
    });
    return cachedPqIdentity;
  }

  return {
    kind: "vault-owner",
    vaultId,
    label: String(label || "").trim().slice(0, 64),
    sigMode: sigMode === "ed25519" ? "ed25519" : "hybrid",
    safetyWords,
    paperSeed,
    masterSeed: seed,
    vaultRootKey,
    vaultMetaKey,
    ownerEdSeed,
    ownerEdPub: edKp.pubBytes,
    ownerEdPubHex: bytesToHex(edKp.pubBytes),
    ownerSlhPk: slhKp.pk,
    ownerSlhSk: slhKp.sk,
    ownerSlhPubHex: bytesToHex(slhKp.pk),
    ownerPqSeed,
    getPqIdentity,
    wipe() {
      seed.fill(0);
      vaultRootKey.fill(0);
      vaultMetaKey.fill(0);
      ownerEdSeed.fill(0);
      ownerSlhSeed.fill(0);
      ownerPqSeed.fill(0);
      slhKp.sk.fill(0);
    },
  };
}

export async function serializeVaultKey(vaultKey, { passphrase = "", argon2Profile = 1 } = {}) {
  const deps = await loadTreeDeps();
  const innerObj = {
    format: "BRAVEFS-KEY-1",
    v: 1,
    vaultId: vaultKey.vaultId,
    label: vaultKey.label,
    safetyWords: vaultKey.safetyWords,
    sigMode: vaultKey.sigMode,
    masterSeedB64: b64UrlEncode(vaultKey.masterSeed),
    ownerEdPubHex: vaultKey.ownerEdPubHex,
    ownerSlhPubHex: vaultKey.ownerSlhPubHex,
  };
  if (passphrase) {
    const sealed = await deps.sealBne2(ENC.encode(JSON.stringify(innerObj)), {
      passphrase,
      offline: true,
      argon2Profile,
      dualCipher: true,
    });
    return JSON.stringify(
      {
        format: "BRAVEFS-KEY-ENC-1",
        v: 1,
        vaultId: vaultKey.vaultId,
        label: vaultKey.label,
        safetyWords: vaultKey.safetyWords,
        sigMode: vaultKey.sigMode,
        kdf: "argon2id",
        argon2Profile,
        sealedB64: Buffer.from(sealed.ciphertext).toString("base64"),
      },
      null,
      2
    ) + "\n";
  }
  return JSON.stringify(innerObj, null, 2) + "\n";
}

export async function generateVaultKey({
  label = "",
  passphrase = "",
  argon2Profile = 1,
  sigMode = "hybrid",
  split = null,
} = {}) {
  const deps = await loadTreeDeps();
  const masterSeed = crypto.getRandomValues(new Uint8Array(32));
  const vaultKey = await deriveVaultIdentityFromSeed(masterSeed, { label, sigMode });
  const keyFileText = await serializeVaultKey(vaultKey, { passphrase, argon2Profile });

  let shares = null;
  if (split) {
    let k = 2, n = 3;
    if (typeof split === "string") {
      const m = /^(\d+)-of-(\d+)$/i.exec(split.trim());
      if (!m) throw new Error(`Invalid --split format: ${split} (expected e.g. 2-of-3)`);
      k = Number(m[1]);
      n = Number(m[2]);
    } else if (typeof split === "object") {
      k = Number(split.threshold ?? 2);
      n = Number(split.total ?? 3);
    }
    const shareSecret = vaultKey.sigMode === "ed25519"
      ? concatBytes(new Uint8Array([0x45]), vaultKey.masterSeed)
      : vaultKey.masterSeed;
    try {
      shares = await deps.shamir.splitSecret(shareSecret, k, n);
    } finally {
      if (shareSecret !== vaultKey.masterSeed) shareSecret.fill(0);
    }
  }
  masterSeed.fill(0);
  return { vaultKey, keyFileText, shares };
}

export async function recoverVaultKeyFromShares(shares, { label = "", sigMode = null } = {}) {
  const deps = await loadTreeDeps();
  const { secret, threshold, total } = await deps.shamir.combineShares(shares);
  try {
    let rawSeed;
    let detectedMode = "hybrid";
    if (secret.byteLength === 33 && secret[0] === 0x45) {
      rawSeed = secret.subarray(1, 33);
      detectedMode = "ed25519";
    } else if (secret.byteLength === 32) {
      rawSeed = secret;
      detectedMode = "hybrid";
    } else {
      throw new Error(`Recovered secret must be 32 bytes (got ${secret.byteLength})`);
    }
    const vaultKey = await deriveVaultIdentityFromSeed(rawSeed, { label, sigMode: sigMode || detectedMode });
    return { vaultKey, threshold, total };
  } finally {
    secret.fill(0);
  }
}

export async function loadVaultKey(keyInput, { passphrase = "", sigMode = null } = {}) {
  if (keyInput && typeof keyInput === "object" && keyInput.kind === "vault-owner") {
    return keyInput;
  }
  const deps = await loadTreeDeps();
  let text = "";
  if (Array.isArray(keyInput)) {
    return (await recoverVaultKeyFromShares(keyInput, { sigMode })).vaultKey;
  }
  if (keyInput instanceof Uint8Array || Buffer.isBuffer(keyInput)) {
    text = DEC.decode(keyInput).trim();
  } else {
    const s = String(keyInput || "").trim();
    if (!s) throw new Error("bravefs key path, JSON, or BRAVEFS-SEED-V1 paper seed is required");
    if (/^BRAVEFS-SEED-V1E?[\s-]/i.test(s)) {
      const seed = parseVaultPaperSeed(s);
      const seedMode = sigMode || (/^BRAVEFS-SEED-V1E[\s-]/i.test(s) ? "ed25519" : "hybrid");
      try { return await deriveVaultIdentityFromSeed(seed, { sigMode: seedMode }); }
      finally { seed.fill(0); }
    }
    if (s.startsWith("{")) {
      text = s;
    } else if (fs.existsSync(s)) {
      text = fs.readFileSync(s, "utf8").trim();
    } else {
      throw new Error(`bravefs key file not found: ${s}`);
    }
  }

  if (/^BRAVEFS-SEED-V1E?[\s-]/i.test(text)) {
    const seed = parseVaultPaperSeed(text);
    const seedMode = sigMode || (/^BRAVEFS-SEED-V1E[\s-]/i.test(text) ? "ed25519" : "hybrid");
    try { return await deriveVaultIdentityFromSeed(seed, { sigMode: seedMode }); }
    finally { seed.fill(0); }
  }

  const parsed = JSON.parse(text);
  let inner = parsed;
  if (parsed?.format === "BRAVEFS-KEY-ENC-1") {
    if (!passphrase) throw new Error("Passphrase required to unlock encrypted .bravefs-key");
    const ct = new Uint8Array(Buffer.from(parsed.sealedB64, "base64"));
    const pt = await deps.openBne2(ct, { passphrase });
    inner = JSON.parse(DEC.decode(pt));
    pt.fill(0);
    if (parsed.vaultId && inner?.vaultId && !ctStrEq(parsed.vaultId, inner.vaultId)) {
      throw new Error("Encrypted key wrapper vaultId mismatch");
    }
  }
  if (inner?.format !== "BRAVEFS-KEY-1" || typeof inner.masterSeedB64 !== "string") {
    throw new Error("Unrecognized .bravefs-key format");
  }
  const seed = b64UrlDecode(inner.masterSeedB64);
  try {
    const vk = await deriveVaultIdentityFromSeed(seed, {
      label: inner.label || "",
      sigMode: sigMode || inner.sigMode || "hybrid",
    });
    if (inner.vaultId && vk.vaultId !== inner.vaultId) {
      vk.wipe();
      throw new Error("Vault key integrity check failed: vaultId mismatch");
    }
    return vk;
  } finally {
    seed.fill(0);
  }
}

// ===========================================================================
// BNE-OBJ: Padded BNE2 Dual-Cipher Content-Addressed Objects
// ===========================================================================

export async function packBnob(kind, rawBytes) {
  const { padmeLength } = await loadTreeDeps();
  const payload = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  const bodyLen = 9 + payload.byteLength;
  const paddedLen = Math.max(PADME_MIN_BYTES, padmeLength(bodyLen));
  const out = new Uint8Array(paddedLen);
  w32BE(out, 0, payload.byteLength);
  out.set(BNOB_MAGIC, 4);
  out[8] = kind & 0xff;
  out.set(payload, 9);
  return out;
}

export function unpackBnob(padded, expectedKind = null) {
  const b = padded instanceof Uint8Array ? padded : new Uint8Array(padded);
  if (b.byteLength < 9) throw new Error("BNE-OBJ payload truncated");
  const rawLen = u32BE(b, 0);
  if (9 + rawLen > b.byteLength) throw new Error("Invalid BNE-OBJ length");
  for (let i = 0; i < 4; i++) {
    if (b[4 + i] !== BNOB_MAGIC[i]) throw new Error("Invalid BNE-OBJ magic");
  }
  const kind = b[8];
  if (expectedKind !== null && kind !== expectedKind) {
    throw new Error(`BNE-OBJ kind mismatch: expected ${expectedKind}, got ${kind}`);
  }
  for (let i = 9 + rawLen; i < b.byteLength; i++) {
    if (b[i] !== 0) throw new Error("Non-zero padding byte in BNE-OBJ");
  }
  return { kind, bytes: b.slice(9, 9 + rawLen) };
}

export async function sealObject(kind, rawBytes, keyBytes = null) {
  const deps = await loadTreeDeps();
  const key32 = keyBytes ? new Uint8Array(keyBytes) : crypto.getRandomValues(new Uint8Array(32));
  if (key32.byteLength !== 32) throw new Error("Object key must be 32 bytes");
  const padded = await packBnob(kind, rawBytes);
  try {
    const sealed = await deps.sealBne2(padded, { keyBytes: key32, dualCipher: true });
    const objId = await contentAddressHex(sealed.ciphertext);
    return {
      objId,
      key32,
      keyHex: bytesToHex(key32),
      ciphertext: sealed.ciphertext,
      paddedBytes: padded.byteLength,
    };
  } finally {
    padded.fill(0);
  }
}

export async function openObject(ciphertext, keyBytes, { expectedObjId = null, expectedKind = null } = {}) {
  const deps = await loadTreeDeps();
  const ct = ciphertext instanceof Uint8Array ? ciphertext : new Uint8Array(ciphertext);
  if (expectedObjId) {
    const actual = await contentAddressHex(ct);
    if (!ctStrEq(actual, expectedObjId)) {
      throw new Error(`Object content-address tamper detected: expected ${expectedObjId}, got ${actual}`);
    }
  }
  const key32 = typeof keyBytes === "string" ? hexToBytes(keyBytes) : new Uint8Array(keyBytes);
  if (key32.byteLength !== 32) throw new Error("Object decryption key must be 32 bytes");
  let pt = null;
  try {
    pt = await deps.openBne2(ct, { keyBytes: key32 });
    return unpackBnob(pt, expectedKind);
  } finally {
    key32.fill(0);
    pt?.fill(0);
  }
}

export async function putFileObject(store, fileBytes) {
  const bytes = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes);
  const contentHash = sha256Hex(bytes);
  if (bytes.byteLength <= FILE_CHUNK_SIZE) {
    const obj = await sealObject(OBJ_KIND_FILE_CHUNK, bytes);
    await store.putObj(obj.objId, obj.ciphertext);
    const keyHex = obj.keyHex;
    obj.key32.fill(0);
    return { objId: obj.objId, key: keyHex, chunked: false, size: bytes.byteLength, contentHash };
  }
  const chunks = [];
  for (let off = 0; off < bytes.byteLength; off += FILE_CHUNK_SIZE) {
    const slice = bytes.subarray(off, Math.min(bytes.byteLength, off + FILE_CHUNK_SIZE));
    const obj = await sealObject(OBJ_KIND_FILE_CHUNK, slice);
    await store.putObj(obj.objId, obj.ciphertext);
    chunks.push({ objId: obj.objId, key: obj.keyHex, size: slice.byteLength });
    obj.key32.fill(0);
  }
  const idxObj = await sealObject(OBJ_KIND_FILE_INDEX, ENC.encode(JSON.stringify({ v: 1, chunks })));
  await store.putObj(idxObj.objId, idxObj.ciphertext);
  const keyHex = idxObj.keyHex;
  idxObj.key32.fill(0);
  return { objId: idxObj.objId, key: keyHex, chunked: true, size: bytes.byteLength, contentHash };
}

export async function getFileObject(store, entry) {
  const rawCt = await store.getObj(entry.objId);
  if (!rawCt) throw new Error(`Missing encrypted object: ${entry.objId}`);
  if (!entry.chunked) {
    const { bytes } = await openObject(rawCt, entry.key, {
      expectedObjId: entry.objId,
      expectedKind: OBJ_KIND_FILE_CHUNK,
    });
    if (Number.isSafeInteger(entry.size) && bytes.byteLength !== entry.size) {
      throw new Error(`File size mismatch for ${entry.name}`);
    }
    if (entry.contentHash && !ctStrEq(sha256Hex(bytes), entry.contentHash)) {
      throw new Error(`Plaintext integrity mismatch for ${entry.name}`);
    }
    return bytes;
  }
  const idx = await openObject(rawCt, entry.key, {
    expectedObjId: entry.objId,
    expectedKind: OBJ_KIND_FILE_INDEX,
  });
  const parsed = JSON.parse(DEC.decode(idx.bytes));
  if (parsed?.v !== 1 || !Array.isArray(parsed.chunks) || parsed.chunks.length > MAX_FILE_CHUNKS) {
    throw new Error("Corrupted file chunk index");
  }
  const parts = [];
  let total = 0;
  for (const ch of parsed.chunks) {
    if (
      !ch ||
      typeof ch.objId !== "string" || !HEX64_RE.test(ch.objId) ||
      typeof ch.key !== "string" || !HEX64_RE.test(ch.key) ||
      !Number.isSafeInteger(ch.size) || ch.size < 0 || ch.size > FILE_CHUNK_SIZE
    ) {
      throw new Error("Corrupted chunk metadata in file index");
    }
    const chCt = await store.getObj(ch.objId);
    if (!chCt) throw new Error(`Missing file chunk object: ${ch.objId}`);
    const { bytes } = await openObject(chCt, ch.key, {
      expectedObjId: ch.objId,
      expectedKind: OBJ_KIND_FILE_CHUNK,
    });
    if (bytes.byteLength !== ch.size) throw new Error("File chunk size mismatch");
    parts.push(bytes);
    total += bytes.byteLength;
  }
  if (Number.isSafeInteger(entry.size) && total !== entry.size) {
    throw new Error(`Chunked file size mismatch for ${entry.name}`);
  }
  const full = new Uint8Array(total);
  for (let i = 0, off = 0; i < parts.length; off += parts[i++].byteLength) full.set(parts[i], off);
  if (entry.contentHash && !ctStrEq(sha256Hex(full), entry.contentHash)) {
    throw new Error(`Plaintext integrity mismatch for chunked file ${entry.name}`);
  }
  return full;
}

// ===========================================================================
// BNE-TREE: Per-Directory Capability Keys & Encrypted Directory Manifests
// ===========================================================================

export async function deriveDirKeys(dirWriteKeyBytes, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  const wk = typeof dirWriteKeyBytes === "string" ? hexToBytes(dirWriteKeyBytes) : new Uint8Array(dirWriteKeyBytes);
  if (wk.byteLength !== 32) throw new Error("dirWriteKey must be 32 bytes");
  const vid = ENC.encode(vaultId);
  const dirReadKey = await dualKdf32("bne-tree/v1/dir-read:", vid, wk);
  const dirWriteWrapKey = await dualKdf32("bne-tree/v1/dir-write-wrap:", vid, wk);
  return {
    dirWriteKey: wk,
    dirReadKey,
    dirWriteWrapKey,
    dirWriteKeyHex: bytesToHex(wk),
    dirReadKeyHex: bytesToHex(dirReadKey),
  };
}

export async function wrapChildWriteKey(parentDirWriteWrapKey, childName, childDirWriteKey, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  assertVaultSegment(String(childName));
  const deps = await loadTreeDeps();
  const payload = ENC.encode(
    JSON.stringify({
      v: 1,
      vaultId,
      name: String(childName),
      writeKey: typeof childDirWriteKey === "string" ? childDirWriteKey : bytesToHex(childDirWriteKey),
    })
  );
  try {
    const sealed = await deps.sealBne2(payload, { keyBytes: parentDirWriteWrapKey, dualCipher: true });
    return b64UrlEncode(sealed.ciphertext);
  } finally {
    payload.fill(0);
  }
}

export async function unwrapChildWriteKey(parentDirWriteWrapKey, expectedChildName, wrapB64, expectedVaultId) {
  assertVaultIdHex(expectedVaultId, "expectedVaultId");
  const deps = await loadTreeDeps();
  const ct = b64UrlDecode(wrapB64);
  const pt = await deps.openBne2(ct, { keyBytes: parentDirWriteWrapKey });
  try {
    const obj = JSON.parse(DEC.decode(pt));
    if (
      obj?.v !== 1 ||
      typeof obj.vaultId !== "string" ||
      !ctStrEq(obj.vaultId, expectedVaultId) ||
      obj.name !== expectedChildName ||
      typeof obj.writeKey !== "string" ||
      !HEX64_RE.test(obj.writeKey)
    ) {
      throw new Error(`Invalid wrapped directory write capability for ${expectedChildName}`);
    }
    return hexToBytes(obj.writeKey);
  } finally {
    pt.fill(0);
  }
}

export async function writeDirManifest(store, dirWriteKey, entries, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  const dk = await deriveDirKeys(dirWriteKey, vaultId);
  try {
    const seen = new Set();
    for (const e of entries) {
      assertVaultSegment(e.name);
      if (seen.has(e.name)) throw new Error(`Duplicate directory entry: ${e.name}`);
      seen.add(e.name);
    }
    const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const manifest = { v: 1, format: "BNE-TREE-1", vaultId, entries: sorted };
    const obj = await sealObject(OBJ_KIND_DIR_MANIFEST, ENC.encode(canonicalJson(manifest)), dk.dirReadKey);
    await store.putObj(obj.objId, obj.ciphertext);
    obj.key32.fill(0);
    return {
      objId: obj.objId,
      dirReadKeyHex: dk.dirReadKeyHex,
      dirWriteKeyHex: dk.dirWriteKeyHex,
      entries: sorted,
    };
  } finally {
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
  }
}

export async function readDirManifest(store, objId, dirReadKey, { expectedVaultId = null } = {}) {
  const rawCt = await store.getObj(objId);
  if (!rawCt) throw new Error(`Missing directory object: ${objId}`);
  const { bytes } = await openObject(rawCt, dirReadKey, {
    expectedObjId: objId,
    expectedKind: OBJ_KIND_DIR_MANIFEST,
  });
  const parsed = JSON.parse(DEC.decode(bytes));
  if (
    parsed?.v !== 1 ||
    parsed?.format !== "BNE-TREE-1" ||
    typeof parsed?.vaultId !== "string" ||
    !HEX64_RE.test(parsed.vaultId) ||
    !Array.isArray(parsed.entries)
  ) {
    throw new Error("Corrupted BNE-TREE directory manifest");
  }
  if (expectedVaultId && !ctStrEq(parsed.vaultId, expectedVaultId)) {
    throw new Error(`Directory manifest vaultId mismatch (cross-vault graft rejected)`);
  }
  const seenNames = new Set();
  for (const e of parsed.entries) {
    if (!e || typeof e !== "object") throw new Error("Malformed directory entry");
    assertVaultSegment(e.name);
    if (seenNames.has(e.name)) throw new Error(`Duplicate directory entry in manifest: ${e.name}`);
    seenNames.add(e.name);
    if (e.kind === "file") {
      if (
        typeof e.objId !== "string" || !HEX64_RE.test(e.objId) ||
        typeof e.key !== "string" || !HEX64_RE.test(e.key) ||
        !Number.isSafeInteger(e.size) || e.size < 0 ||
        (e.contentHash && (typeof e.contentHash !== "string" || !HEX64_RE.test(e.contentHash)))
      ) {
        throw new Error(`Corrupted file entry in directory manifest: ${e.name}`);
      }
    } else if (e.kind === "dir") {
      if (
        typeof e.objId !== "string" || !HEX64_RE.test(e.objId) ||
        typeof e.readKey !== "string" || !HEX64_RE.test(e.readKey) ||
        typeof e.writeKeyWrap !== "string" || e.writeKeyWrap.length === 0
      ) {
        throw new Error(`Corrupted dir entry in directory manifest: ${e.name}`);
      }
    } else {
      throw new Error(`Unsupported directory entry kind: ${e.kind}`);
    }
  }
  return parsed;
}

async function computeLogicalTreeDigest(store, objId, dirReadKey, { vaultId, verifyFiles = false, seenObjs = null } = {}) {
  assertVaultIdHex(vaultId, "vaultId");
  if (seenObjs) seenObjs.add(objId);
  const manifest = await readDirManifest(store, objId, dirReadKey, { expectedVaultId: vaultId });
  const rows = [];
  for (const e of manifest.entries) {
    if (e.kind === "file") {
      if (verifyFiles) {
        const pt = await getFileObject(store, e);
        pt.fill(0);
      }
      if (seenObjs) seenObjs.add(e.objId);
      rows.push(["F", e.name, e.objId, e.size, e.contentHash || ""]);
    } else if (e.kind === "dir") {
      const childDigest = await computeLogicalTreeDigest(store, e.objId, e.readKey, { vaultId, verifyFiles, seenObjs });
      rows.push(["D", e.name, e.objId, childDigest]);
    } else {
      throw new Error(`Unsupported directory entry kind: ${e.kind}`);
    }
  }
  return sha256Hex(ENC.encode(canonicalJson(rows)));
}

export async function computeTreeHash(store, rootObjId, rootDirReadKey, opts = {}) {
  const vaultId = assertVaultIdHex(opts.vaultId, "vaultId");
  const logical = await computeLogicalTreeDigest(store, rootObjId, rootDirReadKey, { ...opts, vaultId });
  const h = await dualKdf32("bne-tree/v1/tree-hash:", ENC.encode(`${vaultId}:${rootObjId}:${logical}`));
  return bytesToHex(h);
}

// ===========================================================================
// BNE-SNAP: Signed Append-Only Snapshots & DAG Verification
// ===========================================================================

export async function deriveLeaseProposalKey(vaultMetaKey, leaseId, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  return dualKdf32("bne-tree/v1/lease-prop-key:", ENC.encode(vaultId), vaultMetaKey, ENC.encode(String(leaseId)));
}

export async function createCommitSnapshot(
  store,
  vaultKey,
  {
    rootObjId,
    rootDirWriteKey,
    parentSnapIds = [],
    seq = 0,
    deviceId = "local",
    authorNote = "",
    timestamp = new Date().toISOString(),
    sigMode = null,
    revokedLeaseIds = null,
    revokedSubtrees = null,
    discardedProposalIds = null,
  }
) {
  const mode = sigMode || vaultKey.sigMode || "hybrid";
  const dk = await deriveDirKeys(rootDirWriteKey, vaultKey.vaultId);
  try {
    const treeHash = await computeTreeHash(store, rootObjId, dk.dirReadKey, { vaultId: vaultKey.vaultId });
    const cleanRevIds = Array.isArray(revokedLeaseIds)
      ? [...new Set(revokedLeaseIds.filter((x) => typeof x === "string" && LEASE_ID_RE.test(x)))].sort()
      : [];
    const cleanRevSub = {};
    if (revokedSubtrees && typeof revokedSubtrees === "object") {
      for (const [k, v] of Object.entries(revokedSubtrees)) {
        const ts = Number(v);
        if (typeof k === "string" && k.startsWith("/") && Number.isFinite(ts) && ts > 0) cleanRevSub[k] = ts;
      }
    }
    const cleanDiscarded = Array.isArray(discardedProposalIds)
      ? [...new Set(discardedProposalIds.filter((x) => typeof x === "string" && HEX64_RE.test(x)))].sort()
      : [];
    const metaPayload = {
      v: 1,
      vaultId: vaultKey.vaultId,
      timestamp: String(timestamp),
      deviceId: String(deviceId || "local").slice(0, 64),
      authorNote: String(authorNote || "").slice(0, 512),
      rootDirWriteKeyHex: dk.dirWriteKeyHex,
      ...(cleanRevIds.length ? { revokedLeaseIds: cleanRevIds } : {}),
      ...(Object.keys(cleanRevSub).length ? { revokedSubtrees: cleanRevSub } : {}),
      ...(cleanDiscarded.length ? { discardedProposalIds: cleanDiscarded } : {}),
    };
    const metaObj = await sealObject(OBJ_KIND_SNAP_META, ENC.encode(canonicalJson(metaPayload)), vaultKey.vaultMetaKey);
    await store.putObj(metaObj.objId, metaObj.ciphertext);
    metaObj.key32.fill(0);

    const unsignedSnap = {
      v: 1,
      format: "BNE-SNAP-1",
      kind: "commit",
      vaultId: vaultKey.vaultId,
      seq,
      parentSnapIds: [...parentSnapIds],
      rootObjId,
      treeHash,
      metaObjId: metaObj.objId,
      sigAlg: mode === "ed25519" ? "Ed25519" : "Ed25519+SLH-DSA-SHAKE-256f",
      signer: {
        role: "owner",
        edPubHex: vaultKey.ownerEdPubHex,
        ...(mode === "ed25519" ? {} : { slhPubHex: vaultKey.ownerSlhPubHex }),
      },
    };

    const transcript = concatBytes(
      ENC.encode(`BNE-SNAP-SIG-V1\0${unsignedSnap.vaultId}\0`),
      ENC.encode(canonicalJson(unsignedSnap))
    );
    const { sigAlg, sig } = await signHybridBytes(transcript, {
      edSeed32: vaultKey.ownerEdSeed,
      slhSk: mode === "ed25519" ? null : vaultKey.ownerSlhSk,
      sigMode: mode,
    });
    const fullSnap = { ...unsignedSnap, sigAlg, sig };
    const snapBytes = ENC.encode(canonicalJson(fullSnap));
    const snapId = await contentAddressHex(snapBytes);
    await store.putSnap(snapId, snapBytes);

    return {
      snapId,
      snap: fullSnap,
      meta: metaPayload,
    };
  } finally {
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
  }
}

export async function verifyAndReadSnapshot(
  store,
  snapId,
  { vaultKey = null, verifyTree = false, allowProposal = false, allowClassicalOnly = false } = {}
) {
  const raw = await store.getSnap(snapId);
  if (!raw) throw new Error(`Missing snapshot: ${snapId}`);
  const actualId = await contentAddressHex(raw);
  if (!ctStrEq(actualId, snapId)) {
    throw new Error(`Snapshot content-address tamper detected: expected ${snapId}, got ${actualId}`);
  }
  const snap = JSON.parse(DEC.decode(raw));
  if (snap?.v !== 1 || snap?.format !== "BNE-SNAP-1") {
    throw new Error(`Malformed snapshot format at ${snapId}`);
  }
  if (
    typeof snap.vaultId !== "string" || !HEX64_RE.test(snap.vaultId) ||
    typeof snap.rootObjId !== "string" || !HEX64_RE.test(snap.rootObjId) ||
    typeof snap.treeHash !== "string" || !HEX64_RE.test(snap.treeHash) ||
    typeof snap.metaObjId !== "string" || !HEX64_RE.test(snap.metaObjId) ||
    !Number.isSafeInteger(snap.seq) || snap.seq < 0 ||
    !Array.isArray(snap.parentSnapIds) || snap.parentSnapIds.length > 16
  ) {
    throw new Error(`Malformed snapshot header fields at ${snapId}`);
  }
  const seenParents = new Set();
  for (const pid of snap.parentSnapIds) {
    if (typeof pid !== "string" || !HEX64_RE.test(pid) || pid === snapId || seenParents.has(pid)) {
      throw new Error(`Invalid parentSnapIds entry at ${snapId}`);
    }
    seenParents.add(pid);
  }
  if (vaultKey && !ctStrEq(snap.vaultId, vaultKey.vaultId)) {
    throw new Error(`Snapshot vaultId mismatch at ${snapId}`);
  }

  const { sig, ...unsigned } = snap;
  const transcript = concatBytes(
    ENC.encode(`BNE-SNAP-SIG-V1\0${unsigned.vaultId}\0`),
    ENC.encode(canonicalJson(unsigned))
  );

  if (snap.kind === "commit") {
    if (snap.signer?.role !== "owner") throw new Error(`Commit snapshot ${snapId} not signed by owner`);
    if (vaultKey) {
      if (!ctStrEq(snap.signer.edPubHex, vaultKey.ownerEdPubHex)) {
        throw new Error(`Untrusted Ed25519 signer on snapshot ${snapId}`);
      }
      if (vaultKey.sigMode === "hybrid" && !allowClassicalOnly && snap.sigAlg !== "Ed25519+SLH-DSA-SHAKE-256f") {
        throw new Error(`PQ signature downgrade rejected on hybrid vault snapshot ${snapId}`);
      }
      if (snap.sigAlg === "Ed25519+SLH-DSA-SHAKE-256f" && !ctStrEq(snap.signer.slhPubHex, vaultKey.ownerSlhPubHex)) {
        throw new Error(`Untrusted SLH-DSA signer on snapshot ${snapId}`);
      }
    }
    const ok = await verifyHybridBytes(transcript, {
      sigAlg: snap.sigAlg,
      edPubHex: snap.signer.edPubHex,
      slhPubHex: snap.signer.slhPubHex || null,
      sig,
    });
    if (!ok) throw new Error(`Snapshot signature verification failed at ${snapId}`);

    let meta = null;
    if (vaultKey) {
      const metaCt = await store.getObj(snap.metaObjId);
      if (!metaCt) throw new Error(`Missing snapshot metadata object: ${snap.metaObjId}`);
      const { bytes } = await openObject(metaCt, vaultKey.vaultMetaKey, {
        expectedObjId: snap.metaObjId,
        expectedKind: OBJ_KIND_SNAP_META,
      });
      meta = JSON.parse(DEC.decode(bytes));
      if (
        !meta ||
        typeof meta.vaultId !== "string" || !ctStrEq(meta.vaultId, snap.vaultId) ||
        typeof meta.rootDirWriteKeyHex !== "string" || !HEX64_RE.test(meta.rootDirWriteKeyHex)
      ) {
        throw new Error(`Corrupted commit metadata in snapshot ${snapId}`);
      }
      if (verifyTree) {
        const dk = await deriveDirKeys(meta.rootDirWriteKeyHex, snap.vaultId);
        try {
          const computed = await computeTreeHash(store, snap.rootObjId, dk.dirReadKey, {
            vaultId: snap.vaultId,
            verifyFiles: true,
          });
          if (!ctStrEq(computed, snap.treeHash)) {
            throw new Error(`Snapshot treeHash mismatch at ${snapId}`);
          }
        } finally {
          dk.dirWriteKey.fill(0);
          dk.dirReadKey.fill(0);
          dk.dirWriteWrapKey.fill(0);
        }
      }
    }
    return { snapId, snap, meta, verified: true };
  }

  if (snap.kind === "proposal") {
    if (!allowProposal) throw new Error(`Unexpected proposal snapshot at ${snapId}`);
    if (snap.sigAlg !== "Ed25519") throw new Error(`Unsupported proposal sigAlg at ${snapId}`);
    if (snap.seq < 1 || snap.parentSnapIds.length !== 1) {
      throw new Error(`Invalid proposal seq or parentSnapIds at ${snapId}`);
    }
    if (snap.signer?.role !== "lease" || !LEASE_ID_RE.test(String(snap.signer.leaseId || ""))) {
      throw new Error(`Proposal snapshot ${snapId} missing valid lease signer metadata`);
    }
    const ok = await verifyHybridBytes(transcript, {
      sigAlg: "Ed25519",
      edPubHex: snap.signer.edPubHex,
      sig,
    });
    if (!ok) throw new Error(`Proposal delegate signature verification failed at ${snapId}`);

    let meta = null;
    if (vaultKey) {
      const propKey = await deriveLeaseProposalKey(vaultKey.vaultMetaKey, snap.signer.leaseId, snap.vaultId);
      try {
        const metaCt = await store.getObj(snap.metaObjId);
        if (!metaCt) throw new Error(`Missing proposal metadata object: ${snap.metaObjId}`);
        const { bytes } = await openObject(metaCt, propKey, {
          expectedObjId: snap.metaObjId,
          expectedKind: OBJ_KIND_SNAP_META,
        });
        meta = JSON.parse(DEC.decode(bytes));
      } finally {
        propKey.fill(0);
      }
      if (!meta || typeof meta !== "object") {
        throw new Error(`Corrupted proposal metadata at ${snapId}`);
      }
      if (typeof meta.vaultId !== "string" || !ctStrEq(meta.vaultId, snap.vaultId)) {
        throw new Error(`Proposal ${snapId} metadata vaultId mismatch`);
      }
      const propTs = typeof meta.timestamp === "string" ? Date.parse(meta.timestamp) : NaN;
      if (!Number.isFinite(propTs)) {
        throw new Error(`Proposal ${snapId} has invalid timestamp`);
      }
      // Cryptographically verify the embedded owner-signed lease against proposal timestamp!
      await verifyLeaseAuthBlock(meta.leaseAuth, meta.leaseOwnerSig, {
        expectedVaultKey: vaultKey,
        nowMs: propTs,
        allowClassicalOnly,
      });
      if (meta.leaseAuth.mode !== "propose-rw") {
        throw new Error(`Proposal ${snapId} used a non-writable lease`);
      }
      if (!ctStrEq(meta.leaseAuth.vaultId, snap.vaultId)) {
        throw new Error(`Proposal ${snapId} lease vaultId mismatch`);
      }
      if (!ctStrEq(meta.leaseAuth.leaseId, snap.signer.leaseId)) {
        throw new Error(`Proposal ${snapId} leaseId mismatch`);
      }
      if (!ctStrEq(meta.leaseAuth.delegateEdPubHex, snap.signer.edPubHex)) {
        throw new Error(`Proposal ${snapId} delegate signer key mismatch`);
      }
      // CRITICAL: enforce meta.subtreePath, baseSnapId, baseSubtreeObjId strictly match owner-signed leaseAuth!
      const signedScope = normalizeVaultPath(meta.leaseAuth.subtreePath);
      if (typeof meta.subtreePath !== "string" || normalizeVaultPath(meta.subtreePath) !== signedScope || meta.subtreePath !== signedScope) {
        throw new Error(`Proposal ${snapId} subtreePath forged outside signed lease scope`);
      }
      if (typeof meta.baseSnapId !== "string" || !ctStrEq(meta.baseSnapId, meta.leaseAuth.baseSnapId)) {
        throw new Error(`Proposal ${snapId} baseSnapId mismatch with signed lease`);
      }
      if (typeof meta.baseSubtreeObjId !== "string" || !ctStrEq(meta.baseSubtreeObjId, meta.leaseAuth.subtreeObjId)) {
        throw new Error(`Proposal ${snapId} baseSubtreeObjId mismatch with signed lease`);
      }
      if (typeof meta.proposedSubtreeObjId !== "string" || !ctStrEq(meta.proposedSubtreeObjId, snap.rootObjId)) {
        throw new Error(`Proposal ${snapId} proposedSubtreeObjId mismatch`);
      }
      if (typeof meta.proposedSubtreeWriteKeyHex !== "string" || !HEX64_RE.test(meta.proposedSubtreeWriteKeyHex)) {
        throw new Error(`Proposal ${snapId} missing valid proposedSubtreeWriteKeyHex`);
      }
      if (verifyTree) {
        const dk = await deriveDirKeys(meta.proposedSubtreeWriteKeyHex, snap.vaultId);
        try {
          const computed = await computeTreeHash(store, snap.rootObjId, dk.dirReadKey, {
            vaultId: snap.vaultId,
            verifyFiles: true,
          });
          if (!ctStrEq(computed, snap.treeHash)) {
            throw new Error(`Proposal treeHash mismatch at ${snapId}`);
          }
        } finally {
          dk.dirWriteKey.fill(0);
          dk.dirReadKey.fill(0);
          dk.dirWriteWrapKey.fill(0);
        }
      }
    }
    return { snapId, snap, meta, verified: true };
  }

  throw new Error(`Unknown snapshot kind: ${snap.kind}`);
}

/**
 * Walks the entire snapshot DAG from head back to genesis, verifying every signature,
 * sequence monotonicity, parent linkage, cycle-freedom, metadata object, treeHash, and encrypted file object.
 */
export async function verifyVaultDag(store, vaultKey, { headSnapId = null } = {}) {
  const head = headSnapId || (await store.getHead("main"));
  if (!head) throw new Error("Vault has no main head snapshot");

  const verified = new Map();
  // Head of main MUST be an owner-signed commit, NEVER an unaccepted proposal!
  const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, verifyTree: true, allowProposal: false });
  verified.set(head, headRec);

  const stack = [...(headRec.snap.parentSnapIds || []).map((pid, idx) => ({ id: pid, allowProposal: idx >= 1 }))];
  let genesisCount = headRec.snap.parentSnapIds.length === 0 ? 1 : 0;
  if (headRec.snap.parentSnapIds.length === 0 && headRec.snap.seq !== 0) {
    throw new Error(`Genesis snapshot ${head} must have seq=0 (got ${headRec.snap.seq})`);
  }

  while (stack.length > 0) {
    const item = stack.pop();
    const id = item.id;
    if (verified.has(id)) {
      if (!item.allowProposal && verified.get(id).snap.kind !== "commit") {
        throw new Error(`Primary commit parent ${id} cannot be a proposal snapshot`);
      }
      continue;
    }
    const rec = await verifyAndReadSnapshot(store, id, {
      vaultKey,
      verifyTree: true,
      allowProposal: item.allowProposal,
    });
    verified.set(id, rec);

    const parents = rec.snap.parentSnapIds || [];
    if (rec.snap.kind === "commit" && parents.length === 0) {
      if (rec.snap.seq !== 0) throw new Error(`Genesis snapshot ${id} must have seq=0 (got ${rec.snap.seq})`);
      genesisCount++;
    }
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      if (pid === id) throw new Error(`Cycle detected in snapshot DAG at ${id}`);
      const childAllowsProposal = rec.snap.kind === "proposal" ? true : i >= 1;
      if (!verified.has(pid)) {
        stack.push({ id: pid, allowProposal: childAllowsProposal });
      } else if (!childAllowsProposal && verified.get(pid).snap.kind !== "commit") {
        throw new Error(`Primary commit parent ${pid} cannot be a proposal snapshot`);
      }
    }
  }

  // Full 3-color DFS cycle detection across ALL edges (commits + proposals)
  const color = new Map(); // 0=unvisited, 1=visiting, 2=visited
  function dfsCycleCheck(nodeId) {
    color.set(nodeId, 1);
    const rec = verified.get(nodeId);
    for (const pid of rec.snap.parentSnapIds || []) {
      const c = color.get(pid) || 0;
      if (c === 1) throw new Error(`Cycle detected in snapshot DAG involving ${nodeId} -> ${pid}`);
      if (c === 0) dfsCycleCheck(pid);
    }
    color.set(nodeId, 2);
  }
  dfsCycleCheck(head);

  // Enforce strict seq monotonicity & proposal lineage constraints over all edges
  for (const [id, rec] of verified.entries()) {
    for (let i = 0; i < (rec.snap.parentSnapIds || []).length; i++) {
      const pid = rec.snap.parentSnapIds[i];
      const parentRec = verified.get(pid);
      if (!parentRec) throw new Error(`Missing parent snapshot ${pid} referenced by ${id}`);
      if (rec.snap.kind === "commit") {
        if (i === 0 && parentRec.snap.kind !== "commit") {
          throw new Error(`Commit ${id} primary parent ${pid} must be an owner-signed commit`);
        }
        if (parentRec.snap.kind === "commit" && rec.snap.seq <= parentRec.snap.seq) {
          throw new Error(`Rollback/sequence violation: ${id} (seq=${rec.snap.seq}) <= parent ${pid} (seq=${parentRec.snap.seq})`);
        }
      } else if (rec.snap.kind === "proposal") {
        if (parentRec.snap.kind === "proposal") {
          if (!ctStrEq(parentRec.snap.signer.leaseId, rec.snap.signer.leaseId)) {
            throw new Error(`Proposal ${id} chained across mismatched leaseId ${parentRec.snap.signer.leaseId}`);
          }
          if (rec.snap.seq <= parentRec.snap.seq) {
            throw new Error(`Proposal sequence violation at ${id}`);
          }
        } else if (!ctStrEq(pid, rec.meta.leaseAuth.baseSnapId)) {
          throw new Error(`Proposal ${id} base parent ${pid} does not match signed lease baseSnapId`);
        }
      }
    }
  }

  if (genesisCount === 0) throw new Error("Snapshot DAG does not reach a valid seq=0 genesis snapshot");

  const hybridCount = [...verified.values()].filter((r) => r.snap.sigAlg === "Ed25519+SLH-DSA-SHAKE-256f").length;
  return {
    ok: true,
    headSnapId: head,
    snapshotsVerified: verified.size,
    hybridPqSignatures: hybridCount,
    genesisCount,
    vaultId: vaultKey.vaultId,
  };
}

function sortVaultLogRecords(seen, head) {
  const inDeg = new Map();
  for (const id of seen.keys()) inDeg.set(id, 0);
  for (const rec of seen.values()) {
    for (const pid of rec.snap.parentSnapIds || []) {
      if (seen.has(pid)) inDeg.set(pid, (inDeg.get(pid) || 0) + 1);
    }
  }
  const ready = [];
  for (const [id, deg] of inDeg.entries()) {
    if (deg === 0) ready.push(id);
  }
  const cmp = (idA, idB) => {
    if (idA === head) return -1;
    if (idB === head) return 1;
    const a = seen.get(idA);
    const b = seen.get(idB);
    if (a.snap.kind !== b.snap.kind) return a.snap.kind === "commit" ? -1 : 1;
    if (b.snap.seq !== a.snap.seq) return b.snap.seq - a.snap.seq;
    return String(b.meta?.timestamp || "").localeCompare(String(a.meta?.timestamp || ""));
  };
  const ordered = [];
  while (ready.length > 0) {
    ready.sort(cmp);
    const id = ready.shift();
    ordered.push(seen.get(id));
    const rec = seen.get(id);
    for (const pid of rec.snap.parentSnapIds || []) {
      if (!inDeg.has(pid)) continue;
      const nd = inDeg.get(pid) - 1;
      inDeg.set(pid, nd);
      if (nd === 0) ready.push(pid);
    }
  }
  if (ordered.length < seen.size) {
    const added = new Set(ordered.map((r) => r.snapId));
    const rest = [...seen.values()].filter((r) => !added.has(r.snapId));
    rest.sort((a, b) => cmp(a.snapId, b.snapId));
    ordered.push(...rest);
  }
  return ordered;
}

export async function vaultLog(store, vaultKey, { headSnapId = null, limit = 50 } = {}) {
  const head = headSnapId || (await store.getHead("main"));
  if (!head) return [];

  const seen = new Map();
  const queue = [{ id: head, allowProposal: false }];
  while (queue.length > 0 && seen.size < limit * 4) {
    const { id, allowProposal } = queue.shift();
    if (seen.has(id)) continue;
    const rec = await verifyAndReadSnapshot(store, id, { vaultKey, verifyTree: false, allowProposal });
    seen.set(id, rec);
    for (let i = 0; i < (rec.snap.parentSnapIds || []).length; i++) {
      const pid = rec.snap.parentSnapIds[i];
      if (!seen.has(pid)) {
        queue.push({ id: pid, allowProposal: rec.snap.kind === "proposal" || i >= 1 });
      }
    }
  }
  return sortVaultLogRecords(seen, head)
    .slice(0, limit)
    .map((r) => ({
      snapId: r.snapId,
      isCurrent: r.snapId === head,
      kind: r.snap.kind,
      seq: r.snap.seq,
      parentSnapIds: r.snap.parentSnapIds,
      rootObjId: r.snap.rootObjId,
      treeHash: r.snap.treeHash,
      sigAlg: r.snap.sigAlg,
      timestamp: r.meta?.timestamp || "",
      deviceId: r.meta?.deviceId || "",
      authorNote: r.meta?.authorNote || "",
      ...(r.snap.kind === "proposal" ? { subtreePath: r.meta?.subtreePath, leaseId: r.snap.signer?.leaseId } : {}),
    }));
}

// ===========================================================================
// Scoped Expiring Capability Leases (BNE-LEASE)
// ===========================================================================

export async function verifyLeaseAuthBlock(
  auth,
  ownerSig,
  { expectedVaultKey = null, nowMs = Date.now(), skipExpiry = false, allowClassicalOnly = false } = {}
) {
  if (!auth || auth.v !== 1 || auth.format !== "BNE-LEASE-1") {
    throw new Error("Malformed BNE-LEASE token");
  }
  if (auth.mode !== "ro" && auth.mode !== "propose-rw") {
    throw new Error(`Unsupported lease mode: ${auth.mode}`);
  }
  if (
    typeof auth.leaseId !== "string" || !LEASE_ID_RE.test(auth.leaseId) ||
    typeof auth.vaultId !== "string" || !HEX64_RE.test(auth.vaultId) ||
    typeof auth.baseSnapId !== "string" || !HEX64_RE.test(auth.baseSnapId) ||
    typeof auth.subtreeObjId !== "string" || !HEX64_RE.test(auth.subtreeObjId) ||
    typeof auth.subtreeReadKey !== "string" || !HEX64_RE.test(auth.subtreeReadKey) ||
    typeof auth.ownerEdPubHex !== "string" || !HEX64_RE.test(auth.ownerEdPubHex) ||
    typeof auth.subtreePath !== "string" || normalizeVaultPath(auth.subtreePath) !== auth.subtreePath
  ) {
    throw new Error("Malformed BNE-LEASE auth fields");
  }
  if (auth.mode === "propose-rw" && (typeof auth.delegateEdPubHex !== "string" || !HEX64_RE.test(auth.delegateEdPubHex))) {
    throw new Error("propose-rw lease missing valid delegateEdPubHex");
  }
  if (expectedVaultKey) {
    if (!ctStrEq(auth.vaultId, expectedVaultKey.vaultId)) throw new Error("Lease vaultId mismatch");
    if (!ctStrEq(auth.ownerEdPubHex, expectedVaultKey.ownerEdPubHex)) throw new Error("Lease owner Ed25519 key mismatch");
    if (expectedVaultKey.sigMode === "hybrid" && !allowClassicalOnly && auth.sigAlg !== "Ed25519+SLH-DSA-SHAKE-256f") {
      throw new Error("PQ signature downgrade rejected on hybrid vault lease");
    }
    if (auth.sigAlg === "Ed25519+SLH-DSA-SHAKE-256f" && !ctStrEq(auth.ownerSlhPubHex, expectedVaultKey.ownerSlhPubHex)) {
      throw new Error("Lease owner SLH-DSA key mismatch");
    }
  }
  const transcript = concatBytes(
    ENC.encode(`BNE-LEASE-SIG-V1\0${auth.vaultId}\0`),
    ENC.encode(canonicalJson(auth))
  );
  const ok = await verifyHybridBytes(transcript, {
    sigAlg: auth.sigAlg,
    edPubHex: auth.ownerEdPubHex,
    slhPubHex: auth.ownerSlhPubHex || null,
    sig: ownerSig,
  });
  if (!ok) throw new Error("Lease owner signature verification failed");

  if (!skipExpiry) {
    if (!Number.isFinite(nowMs)) {
      throw new Error("Invalid timestamp during lease verification");
    }
    const issued = Number(auth.issuedAtMs);
    const expires = Number(auth.expiresAtMs);
    if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued) {
      throw new Error("Invalid lease validity timestamps");
    }
    if (nowMs >= expires) {
      throw new Error(`Lease ${auth.leaseId} expired at ${new Date(expires).toISOString()}`);
    }
    if (nowMs < issued - 60_000) {
      throw new Error(`Lease ${auth.leaseId} is not valid yet`);
    }
  }
  return true;
}

export async function mintLease(
  store,
  vaultKey,
  subtreePath,
  { mode = "ro", ttlSeconds = 7200, label = "", sigMode = null, nowMs = Date.now() } = {}
) {
  if (mode !== "ro" && mode !== "propose-rw") {
    throw new Error(`Invalid lease mode: ${mode} (expected ro or propose-rw)`);
  }
  const normSubtree = normalizeVaultPath(subtreePath);
  const head = await store.getHead("main");
  if (!head) throw new Error("Vault has no main head snapshot");

  const rec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
  const resolved = await resolveDirWithWriteCap(store, rec.snap.rootObjId, rec.meta.rootDirWriteKeyHex, normSubtree, vaultKey.vaultId);
  if (!resolved) throw new Error(`Directory not found in vault: ${normSubtree}`);

  const leaseId = crypto.randomBytes(16).toString("hex");
  const ttlSec = parseTtlToSeconds(ttlSeconds);
  const issuedAtMs = Math.floor(nowMs);
  const expiresAtMs = Math.floor(nowMs + ttlSec * 1000);
  const signMode = sigMode || vaultKey.sigMode || "hybrid";

  let delegateEdSeed = null;
  let delegateEdPubHex = null;
  let proposalKeyHex = null;

  if (mode === "propose-rw") {
    delegateEdSeed = crypto.getRandomValues(new Uint8Array(32));
    const kp = await deriveEd25519KeypairFromSeed(delegateEdSeed);
    delegateEdPubHex = bytesToHex(kp.pubBytes);
    const pKey = await deriveLeaseProposalKey(vaultKey.vaultMetaKey, leaseId, vaultKey.vaultId);
    proposalKeyHex = bytesToHex(pKey);
    pKey.fill(0);
  }

  const auth = {
    v: 1,
    format: "BNE-LEASE-1",
    leaseId,
    vaultId: vaultKey.vaultId,
    mode,
    subtreePath: normSubtree,
    baseSnapId: head,
    subtreeObjId: resolved.objId,
    subtreeReadKey: resolved.dirReadKeyHex,
    ...(mode === "propose-rw" ? { delegateEdPubHex } : {}),
    label: String(label || "").trim().slice(0, 64),
    issuedAt: new Date(issuedAtMs).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    issuedAtMs,
    expiresAtMs,
    sigAlg: signMode === "ed25519" ? "Ed25519" : "Ed25519+SLH-DSA-SHAKE-256f",
    ownerEdPubHex: vaultKey.ownerEdPubHex,
    ...(signMode === "ed25519" ? {} : { ownerSlhPubHex: vaultKey.ownerSlhPubHex }),
  };

  const transcript = concatBytes(
    ENC.encode(`BNE-LEASE-SIG-V1\0${auth.vaultId}\0`),
    ENC.encode(canonicalJson(auth))
  );
  const { sigAlg, sig } = await signHybridBytes(transcript, {
    edSeed32: vaultKey.ownerEdSeed,
    slhSk: signMode === "ed25519" ? null : vaultKey.ownerSlhSk,
    sigMode: signMode,
  });

  const envelope = {
    auth: { ...auth, sigAlg },
    sig,
    ...(mode === "propose-rw"
      ? {
          subtreeWriteKey: resolved.dirWriteKeyHex,
          proposalKey: proposalKeyHex,
          delegateEdSeedHex: bytesToHex(delegateEdSeed),
        }
      : {}),
  };
  delegateEdSeed?.fill(0);
  const token = `BNELEASE1.${b64UrlEncode(ENC.encode(JSON.stringify(envelope)))}`;

  return {
    token,
    leaseId,
    mode,
    subtreePath: normSubtree,
    baseSnapId: head,
    subtreeObjId: resolved.objId,
    issuedAt: auth.issuedAt,
    expiresAt: auth.expiresAt,
    sigAlg,
  };
}

export async function parseAndVerifyLease(tokenStr, { nowMs = Date.now(), expectedVaultKey = null } = {}) {
  const s = String(tokenStr || "").trim();
  if (!s.startsWith("BNELEASE1.")) throw new Error("Invalid BNE-LEASE token prefix");
  const env = JSON.parse(DEC.decode(b64UrlDecode(s.slice("BNELEASE1.".length))));
  await verifyLeaseAuthBlock(env.auth, env.sig, { expectedVaultKey, nowMs });

  const ctx = {
    kind: "lease",
    token: s,
    auth: env.auth,
    ownerSig: env.sig,
    leaseId: env.auth.leaseId,
    vaultId: env.auth.vaultId,
    mode: env.auth.mode,
    subtreePath: env.auth.subtreePath,
    baseSnapId: env.auth.baseSnapId,
    subtreeObjId: env.auth.subtreeObjId,
    subtreeReadKey: env.auth.subtreeReadKey,
    expiresAtMs: env.auth.expiresAtMs,
    expiresAt: env.auth.expiresAt,
    issuedAt: env.auth.issuedAt,
    assertNotExpired(checkNowMs = Date.now()) {
      if (!Number.isFinite(checkNowMs) || checkNowMs >= env.auth.expiresAtMs) {
        throw new Error(`Lease ${env.auth.leaseId} expired at ${env.auth.expiresAt}`);
      }
    },
  };

  if (env.auth.mode === "ro") {
    if (env.subtreeWriteKey !== undefined || env.proposalKey !== undefined || env.delegateEdSeedHex !== undefined) {
      throw new Error("Read-only lease must not carry write or delegate credentials");
    }
  } else if (env.auth.mode === "propose-rw") {
    if (
      typeof env.subtreeWriteKey !== "string" || !HEX64_RE.test(env.subtreeWriteKey) ||
      typeof env.proposalKey !== "string" || !HEX64_RE.test(env.proposalKey) ||
      typeof env.delegateEdSeedHex !== "string" || !HEX64_RE.test(env.delegateEdSeedHex)
    ) {
      throw new Error("propose-rw lease missing write/proposal credentials");
    }
    // Verify subtreeReadKey actually derives from subtreeWriteKey under vaultId
    const dk = await deriveDirKeys(env.subtreeWriteKey, env.auth.vaultId);
    const match = ctStrEq(dk.dirReadKeyHex, env.auth.subtreeReadKey);
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
    if (!match) throw new Error("Lease subtreeWriteKey does not match signed subtreeReadKey");
    // Verify delegateEdSeedHex matches signed delegateEdPubHex
    const delSeed = hexToBytes(env.delegateEdSeedHex);
    try {
      const kp = await deriveEd25519KeypairFromSeed(delSeed);
      if (!ctStrEq(bytesToHex(kp.pubBytes), env.auth.delegateEdPubHex)) {
        throw new Error("Lease delegateEdSeedHex does not match signed delegateEdPubHex");
      }
    } finally {
      delSeed.fill(0);
    }
    ctx.subtreeWriteKey = env.subtreeWriteKey;
    ctx.proposalKey = env.proposalKey;
    ctx.delegateEdSeedHex = env.delegateEdSeedHex;
    // Track live in-memory working subtree state for sequential writes within an MCP / WebDAV session
    ctx.workingSubtreeObjId = env.auth.subtreeObjId;
    ctx.workingSubtreeWriteKey = env.subtreeWriteKey;
    ctx.workingSubtreeReadKey = env.auth.subtreeReadKey;
  }
  return ctx;
}

// ===========================================================================
// Tree Navigation, Resolution, and Immutable Copy-On-Write Mutation
// ===========================================================================

async function resolveDirWithWriteCap(store, rootObjId, rootWriteKeyHex, targetPath, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  const segs = splitVaultPath(targetPath);
  let curObjId = rootObjId;
  let curWriteKeyHex = rootWriteKeyHex;

  for (const seg of segs) {
    const dk = await deriveDirKeys(curWriteKeyHex, vaultId);
    let manifest;
    try {
      manifest = await readDirManifest(store, curObjId, dk.dirReadKey, { expectedVaultId: vaultId });
      const entry = manifest.entries.find((e) => e.name === seg);
      if (!entry || entry.kind !== "dir") return null;
      const childWk = await unwrapChildWriteKey(dk.dirWriteWrapKey, entry.name, entry.writeKeyWrap, vaultId);
      curObjId = entry.objId;
      curWriteKeyHex = bytesToHex(childWk);
      childWk.fill(0);
    } finally {
      dk.dirWriteKey.fill(0);
      dk.dirReadKey.fill(0);
      dk.dirWriteWrapKey.fill(0);
    }
  }
  const finalDk = await deriveDirKeys(curWriteKeyHex, vaultId);
  const res = {
    objId: curObjId,
    dirWriteKeyHex: finalDk.dirWriteKeyHex,
    dirReadKeyHex: finalDk.dirReadKeyHex,
  };
  finalDk.dirWriteKey.fill(0);
  finalDk.dirReadKey.fill(0);
  finalDk.dirWriteWrapKey.fill(0);
  return res;
}

async function resolveAuthRoot(store, authContext, requestedPath = "/", nowMs = Date.now()) {
  const rawReq = requestedPath === undefined || requestedPath === null ? "/" : String(requestedPath);
  const normReq = normalizeVaultPath(rawReq);
  const isAbs = rawReq.startsWith("/");

  if (authContext?.kind === "lease") {
    authContext.assertNotExpired(nowMs);
    const scope = normalizeVaultPath(authContext.subtreePath);
    let relPath;
    if (rawReq === "" || normReq === "/") {
      relPath = "/";
    } else if (!isAbs) {
      relPath = normReq;
    } else if (scope === "/") {
      relPath = normReq;
    } else if (normReq === scope) {
      relPath = "/";
    } else if (normReq.startsWith(scope + "/")) {
      relPath = normReq.slice(scope.length);
    } else {
      throw new Error(`Access denied: path ${normReq} is outside leased subtree ${scope}`);
    }

    return {
      isLease: true,
      vaultId: authContext.vaultId,
      scopePath: scope,
      relPath,
      rootObjId: authContext.workingSubtreeObjId || authContext.subtreeObjId,
      rootReadKeyHex: authContext.workingSubtreeReadKey || authContext.subtreeReadKey,
      rootWriteKeyHex: authContext.workingSubtreeWriteKey || authContext.subtreeWriteKey || null,
    };
  }

  if (authContext?.kind === "vault-owner") {
    const head = await store.getHead("main");
    if (!head) throw new Error("Vault has no main head snapshot (run vault init first)");
    const rec = await verifyAndReadSnapshot(store, head, { vaultKey: authContext, allowProposal: false });
    const dk = await deriveDirKeys(rec.meta.rootDirWriteKeyHex, authContext.vaultId);
    const readHex = dk.dirReadKeyHex;
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
    return {
      isLease: false,
      vaultId: authContext.vaultId,
      scopePath: "/",
      relPath: normReq,
      headSnapId: head,
      headSnap: rec.snap,
      headMeta: rec.meta,
      rootObjId: rec.snap.rootObjId,
      rootReadKeyHex: readHex,
      rootWriteKeyHex: rec.meta.rootDirWriteKeyHex,
    };
  }

  throw new Error("Valid vault key or BNE-LEASE context required");
}

async function lookupReadEntry(store, rootObjId, rootReadKeyHex, relPath, expectedVaultId = null) {
  const segs = splitVaultPath(relPath);
  if (segs.length === 0) {
    const manifest = await readDirManifest(store, rootObjId, rootReadKeyHex, { expectedVaultId });
    return { kind: "dir", name: "", objId: rootObjId, readKey: rootReadKeyHex, manifest };
  }
  let curObjId = rootObjId;
  let curReadKey = rootReadKeyHex;
  for (let i = 0; i < segs.length; i++) {
    const manifest = await readDirManifest(store, curObjId, curReadKey, { expectedVaultId });
    const entry = manifest.entries.find((e) => e.name === segs[i]);
    if (!entry) return null;
    if (i === segs.length - 1) {
      if (entry.kind === "dir") {
        const sub = await readDirManifest(store, entry.objId, entry.readKey, { expectedVaultId });
        return { ...entry, manifest: sub };
      }
      return entry;
    }
    if (entry.kind !== "dir") return null;
    curObjId = entry.objId;
    curReadKey = entry.readKey;
  }
  return null;
}

/**
 * Loads a mutable in-memory tree representation (requiring write capability!)
 * so multiple mutations (add folder, rm, mv, merge) can be applied cleanly and
 * committed in ONE atomic encrypted copy-on-write pass!
 */
export async function loadWritableTree(store, objId, dirWriteKeyHex, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  const dk = await deriveDirKeys(dirWriteKeyHex, vaultId);
  try {
    const manifest = await readDirManifest(store, objId, dk.dirReadKey, { expectedVaultId: vaultId });
    const children = new Map();
    for (const e of manifest.entries) {
      if (e.kind === "file") {
        children.set(e.name, { ...e });
      } else if (e.kind === "dir") {
        const childWk = await unwrapChildWriteKey(dk.dirWriteWrapKey, e.name, e.writeKeyWrap, vaultId);
        const childWkHex = bytesToHex(childWk);
        childWk.fill(0);
        const subNode = await loadWritableTree(store, e.objId, childWkHex, vaultId);
        subNode.mtime = e.mtime || Date.now();
        subNode.tags = Array.isArray(e.tags) ? [...e.tags] : [];
        children.set(e.name, subNode);
      }
    }
    return {
      kind: "dir",
      objId,
      dirWriteKeyHex: dk.dirWriteKeyHex,
      dirReadKeyHex: dk.dirReadKeyHex,
      mtime: Date.now(),
      tags: [],
      dirty: false,
      children,
    };
  } finally {
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
  }
}

export function createEmptyDirNode() {
  const wk = crypto.getRandomValues(new Uint8Array(32));
  const wkHex = bytesToHex(wk);
  wk.fill(0);
  return {
    kind: "dir",
    objId: null,
    dirWriteKeyHex: wkHex,
    dirReadKeyHex: null,
    mtime: Date.now(),
    tags: [],
    dirty: true,
    children: new Map(),
  };
}

function hasDirtyNode(node) {
  if (!node || node.dirty || !node.objId) return true;
  for (const ch of node.children.values()) {
    if (ch.kind === "dir" && hasDirtyNode(ch)) return true;
  }
  return false;
}

function markSubtreeDirtyRecursive(node) {
  if (!node || node.kind !== "dir") return;
  node.dirty = true;
  for (const ch of node.children.values()) {
    if (ch.kind === "dir") markSubtreeDirtyRecursive(ch);
  }
}

/**
 * Persists a mutable tree with copy-on-write deduplication for untouched subtrees AND
 * fresh CSPRNG epoch dirWriteKey rotation on every dirty directory (preventing key reuse
 * across edits and enforcing post-expiry forward secrecy after lease expiration).
 */
export async function persistWritableTree(store, node, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  if (!hasDirtyNode(node)) {
    const cleanDk = await deriveDirKeys(node.dirWriteKeyHex, vaultId);
    const out = {
      objId: node.objId,
      dirReadKeyHex: cleanDk.dirReadKeyHex,
      dirWriteKeyHex: cleanDk.dirWriteKeyHex,
    };
    cleanDk.dirWriteKey.fill(0);
    cleanDk.dirReadKey.fill(0);
    cleanDk.dirWriteWrapKey.fill(0);
    return out;
  }

  // Fresh random 32-byte dirWriteKey for every dirty/new directory epoch!
  const freshWk = crypto.getRandomValues(new Uint8Array(32));
  const dk = await deriveDirKeys(freshWk, vaultId);
  freshWk.fill(0);
  try {
    const entries = [];
    for (const [name, ch] of node.children.entries()) {
      if (ch.kind === "file") {
        entries.push({
          name,
          kind: "file",
          objId: ch.objId,
          key: ch.key,
          chunked: Boolean(ch.chunked),
          size: ch.size,
          mtime: ch.mtime || Date.now(),
          mime: ch.mime || guessMime(name),
          tags: Array.isArray(ch.tags) ? ch.tags : [],
          contentHash: ch.contentHash,
        });
      } else if (ch.kind === "dir") {
        const sub = await persistWritableTree(store, ch, vaultId);
        const writeKeyWrap = await wrapChildWriteKey(dk.dirWriteWrapKey, name, sub.dirWriteKeyHex, vaultId);
        entries.push({
          name,
          kind: "dir",
          objId: sub.objId,
          readKey: sub.dirReadKeyHex,
          writeKeyWrap,
          mtime: ch.mtime || Date.now(),
          tags: Array.isArray(ch.tags) ? ch.tags : [],
        });
      }
    }
    const written = await writeDirManifest(store, dk.dirWriteKey, entries, vaultId);
    node.objId = written.objId;
    node.dirWriteKeyHex = written.dirWriteKeyHex;
    node.dirReadKeyHex = written.dirReadKeyHex;
    node.dirty = false;
    return written;
  } finally {
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
  }
}

function ensureParentDirNode(rootNode, segs, createParents = true) {
  let cur = rootNode;
  cur.dirty = true;
  for (let i = 0; i < segs.length - 1; i++) {
    const seg = segs[i];
    let next = cur.children.get(seg);
    if (!next) {
      if (!createParents) return null;
      next = createEmptyDirNode();
      cur.children.set(seg, next);
    }
    if (next.kind !== "dir") throw new Error(`Path component is not a directory: ${seg}`);
    next.dirty = true;
    cur = next;
  }
  return cur;
}

function getTreeNodeAt(rootNode, segs) {
  let cur = rootNode;
  for (const seg of segs) {
    if (!cur || cur.kind !== "dir") return null;
    cur = cur.children.get(seg) || null;
  }
  return cur;
}

function subtreeDepth(node) {
  if (!node || node.kind !== "dir" || node.children.size === 0) return 0;
  let maxChild = 0;
  for (const ch of node.children.values()) {
    const d = 1 + subtreeDepth(ch);
    if (d > maxChild) maxChild = d;
  }
  return maxChild;
}

export async function applyMutationListToTree(store, rootNode, mutations, { baseDepth = 0 } = {}) {
  const summary = [];
  for (const m of mutations) {
    if (m.op === "put") {
      const norm = normalizeVaultPath(m.path);
      const segs = splitVaultPath(norm);
      if (segs.length === 0) throw new Error("Cannot write file at root /");
      if (baseDepth + segs.length > MAX_VAULT_PATH_DEPTH) {
        throw new Error(`Vault path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
      }
      const parent = ensureParentDirNode(rootNode, segs, true);
      const name = segs[segs.length - 1];
      const existing = parent.children.get(name);
      if (existing && existing.kind === "dir") throw new Error(`Cannot overwrite directory with file: ${norm}`);
      const stored = await putFileObject(store, m.bytes);
      parent.children.set(name, {
        name,
        kind: "file",
        ...stored,
        mtime: m.mtime || Date.now(),
        mime: m.mime || guessMime(name),
        tags: Array.isArray(m.tags) ? m.tags : [],
      });
      parent.dirty = true;
      summary.push({ op: "put", path: norm, size: stored.size, objId: stored.objId });
    } else if (m.op === "mkdir") {
      const norm = normalizeVaultPath(m.path);
      const segs = splitVaultPath(norm);
      if (segs.length === 0) continue;
      if (baseDepth + segs.length > MAX_VAULT_PATH_DEPTH) {
        throw new Error(`Vault path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
      }
      const parent = ensureParentDirNode(rootNode, segs, m.recursive !== false);
      if (!parent) throw new Error(`Parent directory does not exist for ${norm}`);
      const name = segs[segs.length - 1];
      const existing = parent.children.get(name);
      if (existing) {
        if (existing.kind !== "dir") throw new Error(`File exists at path: ${norm}`);
        if (m.strict) throw new Error(`Directory already exists: ${norm}`);
      } else {
        parent.children.set(name, createEmptyDirNode());
        parent.dirty = true;
      }
      summary.push({ op: "mkdir", path: norm });
    } else if (m.op === "rm") {
      const norm = normalizeVaultPath(m.path);
      const segs = splitVaultPath(norm);
      if (segs.length === 0) throw new Error("Cannot remove vault root /");
      const parent = ensureParentDirNode(rootNode, segs, false);
      if (!parent) throw new Error(`Path not found: ${norm}`);
      const name = segs[segs.length - 1];
      const target = parent.children.get(name);
      if (!target) throw new Error(`Path not found: ${norm}`);
      if (target.kind === "dir" && target.children.size > 0 && !m.recursive) {
        throw new Error(`Directory is not empty (pass --recursive): ${norm}`);
      }
      parent.children.delete(name);
      parent.dirty = true;
      summary.push({ op: "rm", path: norm });
    } else if (m.op === "mv" || m.op === "cp") {
      const fromNorm = normalizeVaultPath(m.from);
      const toNorm = normalizeVaultPath(m.to);
      if (fromNorm === toNorm) continue;
      const fromSegs = splitVaultPath(fromNorm);
      const toSegs = splitVaultPath(toNorm);
      if (fromSegs.length === 0 || toSegs.length === 0) throw new Error("Cannot move/copy vault root /");
      if (toNorm.startsWith(fromNorm + "/")) throw new Error("Cannot move/copy directory into itself");
      const srcParent = ensureParentDirNode(rootNode, fromSegs, false);
      if (!srcParent) throw new Error(`Source not found: ${fromNorm}`);
      const srcName = fromSegs[fromSegs.length - 1];
      const srcNode = srcParent.children.get(srcName);
      if (!srcNode) throw new Error(`Source not found: ${fromNorm}`);
      if (baseDepth + toSegs.length + subtreeDepth(srcNode) > MAX_VAULT_PATH_DEPTH) {
        throw new Error(`Vault path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
      }
      const dstParent = ensureParentDirNode(rootNode, toSegs, true);
      const dstName = toSegs[toSegs.length - 1];
      const dstExisting = dstParent.children.get(dstName);
      if (dstExisting) {
        if (!m.overwrite) {
          throw new Error(`Destination already exists: ${toNorm}`);
        }
        if (dstExisting.kind === "dir" && (srcNode.kind !== "dir" || dstExisting.children.size > 0)) {
          throw new Error(`Cannot overwrite folder: ${toNorm}`);
        }
        if (srcNode.kind === "dir" && dstExisting.kind !== "dir") {
          throw new Error(`Cannot overwrite file with folder: ${toNorm}`);
        }
      }

      const cloneNode = (n) => {
        if (n.kind === "file") return { ...n, name: dstName };
        const copy = createEmptyDirNode();
        copy.mtime = n.mtime;
        copy.tags = [...(n.tags || [])];
        for (const [k, v] of n.children.entries()) copy.children.set(k, v.kind === "file" ? { ...v } : cloneNode(v));
        return copy;
      };

      const placed = m.op === "cp" ? cloneNode(srcNode) : (srcNode.kind === "file" ? { ...srcNode, name: dstName } : srcNode);
      if (placed.kind === "dir") placed.dirty = true; // re-wrap writeKeyWrap under new parent/name
      dstParent.children.set(dstName, placed);
      dstParent.dirty = true;
      if (m.op === "mv") {
        srcParent.children.delete(srcName);
        srcParent.dirty = true;
      }
      summary.push({ op: m.op, from: fromNorm, to: toNorm });
    } else {
      throw new Error(`Unsupported mutation op: ${m.op}`);
    }
  }
  return summary;
}

// ===========================================================================
// High-Level Vault API (Human Owner & Scoped Lease)
// ===========================================================================

export async function initVault(store, vaultKey, { deviceId = "local", authorNote = "Initialize vault", sigMode = null } = {}) {
  return withStoreWriteLock(store, async () => {
    const existing = await store.getHead("main");
    if (existing) throw new Error(`Vault already initialized at head ${existing}`);
    const rootNode = createEmptyDirNode();
    const rootWritten = await persistWritableTree(store, rootNode, vaultKey.vaultId);
    const snapRes = await createCommitSnapshot(store, vaultKey, {
      rootObjId: rootWritten.objId,
      rootDirWriteKey: rootWritten.dirWriteKeyHex,
      parentSnapIds: [],
      seq: 0,
      deviceId,
      authorNote,
      sigMode,
    });
    await store.putHead("main", snapRes.snapId, { expectedPrevSnapId: null });
    return {
      vaultId: vaultKey.vaultId,
      headSnapId: snapRes.snapId,
      rootObjId: rootWritten.objId,
      sigAlg: snapRes.snap.sigAlg,
      safetyWords: vaultKey.safetyWords,
    };
  });
}

export async function listPath(store, authContext, vaultPath = "/", { nowMs = Date.now() } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, vaultPath, nowMs);
  const entry = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!entry) throw new Error(`Path not found: ${normalizeVaultPath(vaultPath)}`);
  const fullPrefix = ctx.scopePath === "/"
    ? ctx.relPath
    : ctx.relPath === "/"
      ? ctx.scopePath
      : joinVaultPath(ctx.scopePath, ctx.relPath);
  if (entry.kind === "file") {
    return [{
      name: entry.name,
      path: fullPrefix,
      kind: "file",
      size: entry.size,
      mtime: entry.mtime,
      mime: entry.mime,
      tags: entry.tags || [],
      objId: entry.objId,
    }];
  }
  return entry.manifest.entries.map((e) => ({
    name: e.name,
    path: joinVaultPath(fullPrefix, e.name),
    kind: e.kind,
    size: e.kind === "file" ? e.size : 0,
    mtime: e.mtime || 0,
    mime: e.mime || "",
    tags: e.tags || [],
    objId: e.objId,
  }));
}

export async function treeView(store, authContext, vaultPath = "/", { nowMs = Date.now() } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, vaultPath, nowMs);
  const start = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!start) throw new Error(`Path not found: ${normalizeVaultPath(vaultPath)}`);
  const baseFull = ctx.scopePath === "/"
    ? ctx.relPath
    : ctx.relPath === "/"
      ? ctx.scopePath
      : joinVaultPath(ctx.scopePath, ctx.relPath);

  const items = [];
  async function walk(entry, curPath) {
    if (entry.kind === "file") {
      items.push({ path: curPath, kind: "file", size: entry.size, mtime: entry.mtime, objId: entry.objId });
      return;
    }
    const manifest = entry.manifest || (await readDirManifest(store, entry.objId, entry.readKey, { expectedVaultId: ctx.vaultId }));
    for (const ch of manifest.entries) {
      const chPath = joinVaultPath(curPath, ch.name);
      if (ch.kind === "file") {
        items.push({ path: chPath, kind: "file", size: ch.size, mtime: ch.mtime, objId: ch.objId });
      } else {
        items.push({ path: chPath, kind: "dir", size: 0, mtime: ch.mtime, objId: ch.objId });
        await walk(ch, chPath);
      }
    }
  }
  await walk(start, baseFull);
  return items;
}

export async function readFile(store, authContext, vaultPath, { nowMs = Date.now() } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, vaultPath, nowMs);
  const entry = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!entry) throw new Error(`File not found: ${normalizeVaultPath(vaultPath)}`);
  if (entry.kind !== "file") throw new Error(`Path is a directory, not a file: ${normalizeVaultPath(vaultPath)}`);
  const bytes = await getFileObject(store, entry);
  return { bytes, entry };
}

export async function statPath(store, authContext, vaultPath, { nowMs = Date.now() } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, vaultPath, nowMs);
  const entry = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!entry) return null;
  return entry;
}

export async function searchFiles(
  store,
  authContext,
  query,
  { pathPrefix = "/", matchContent = true, maxResults = 50, nowMs = Date.now() } = {}
) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) throw new Error("Search query must be non-empty");
  const ctx = await resolveAuthRoot(store, authContext, pathPrefix, nowMs);
  const start = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!start) return [];
  const baseFull = ctx.scopePath === "/"
    ? ctx.relPath
    : ctx.relPath === "/"
      ? ctx.scopePath
      : joinVaultPath(ctx.scopePath, ctx.relPath);

  const matches = [];
  async function walk(entry, curPath) {
    if (matches.length >= maxResults) return;
    if (entry.kind === "file") {
      const nameHit = entry.name.toLowerCase().includes(q) || curPath.toLowerCase().includes(q);
      const tagHit = (entry.tags || []).some((t) => String(t).toLowerCase().includes(q));
      let snippet = null;
      if (!nameHit && !tagHit && matchContent && entry.size <= 512 * 1024) {
        try {
          const bytes = await getFileObject(store, entry);
          // Skip likely binary blobs containing NUL bytes
          if (!bytes.includes(0)) {
            const text = DEC.decode(bytes);
            const idx = text.toLowerCase().indexOf(q);
            if (idx >= 0) {
              const s = Math.max(0, idx - 40);
              const e = Math.min(text.length, idx + q.length + 80);
              snippet = text.slice(s, e).replace(/\s+/g, " ");
            }
          }
        } catch {}
      }
      if (nameHit || tagHit || snippet !== null) {
        matches.push({
          path: curPath,
          name: entry.name,
          size: entry.size,
          matchKind: nameHit ? "path" : tagHit ? "tag" : "content",
          ...(snippet !== null ? { snippet } : {}),
        });
      }
      return;
    }
    const manifest = entry.manifest || (await readDirManifest(store, entry.objId, entry.readKey, { expectedVaultId: ctx.vaultId }));
    for (const ch of manifest.entries) {
      if (matches.length >= maxResults) break;
      await walk(ch, joinVaultPath(curPath, ch.name));
    }
  }
  await walk(start, baseFull);
  return matches;
}

export async function commitVaultMutations(
  store,
  vaultKey,
  mutations,
  { deviceId = "local", authorNote = "", sigMode = null, extraParents = [] } = {}
) {
  return withStoreWriteLock(store, async () => {
    const head = await store.getHead("main");
    if (!head) throw new Error("Vault not initialized (run vault init first)");
    const rec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
    const rev = extractRevocationState(rec.meta);
    const rootTree = await loadWritableTree(store, rec.snap.rootObjId, rec.meta.rootDirWriteKeyHex, vaultKey.vaultId);
    const ops = await applyMutationListToTree(store, rootTree, mutations);
    const persisted = await persistWritableTree(store, rootTree, vaultKey.vaultId);
    const parents = [head, ...extraParents.filter((p) => p && p !== head)];
    const snapRes = await createCommitSnapshot(store, vaultKey, {
      rootObjId: persisted.objId,
      rootDirWriteKey: persisted.dirWriteKeyHex,
      parentSnapIds: parents,
      seq: rec.snap.seq + 1,
      deviceId,
      authorNote: authorNote || ops.map((o) => `${o.op} ${o.path || o.to}`).slice(0, 3).join(", "),
      sigMode,
      revokedLeaseIds: rev.revokedLeaseIds,
      revokedSubtrees: rev.revokedSubtrees,
      discardedProposalIds: rev.discardedProposalIds,
    });
    await store.putHead("main", snapRes.snapId, { expectedPrevSnapId: head });
    return {
      snapId: snapRes.snapId,
      seq: snapRes.snap.seq,
      rootObjId: persisted.objId,
      treeHash: snapRes.snap.treeHash,
      sigAlg: snapRes.snap.sigAlg,
      operations: ops,
    };
  });
}

export async function putFile(store, vaultKey, vaultPath, fileBytes, opts = {}) {
  return commitVaultMutations(
    store,
    vaultKey,
    [{ op: "put", path: vaultPath, bytes: fileBytes, mime: opts.mime, tags: opts.tags, mtime: opts.mtime }],
    opts
  );
}

export async function makeDir(store, vaultKey, vaultPath, opts = {}) {
  return commitVaultMutations(store, vaultKey, [{ op: "mkdir", path: vaultPath, strict: Boolean(opts.strict), recursive: opts.recursive !== false }], opts);
}

export async function removePath(store, vaultKey, vaultPath, opts = {}) {
  return commitVaultMutations(store, vaultKey, [{ op: "rm", path: vaultPath, recursive: Boolean(opts.recursive) }], opts);
}

export async function movePath(store, vaultKey, fromPath, toPath, opts = {}) {
  return commitVaultMutations(store, vaultKey, [{ op: "mv", from: fromPath, to: toPath, overwrite: Boolean(opts.overwrite) }], opts);
}

export async function copyPath(store, vaultKey, fromPath, toPath, opts = {}) {
  return commitVaultMutations(store, vaultKey, [{ op: "cp", from: fromPath, to: toPath, overwrite: Boolean(opts.overwrite) }], opts);
}

export async function restoreSnapshot(
  store,
  vaultKey,
  targetSnapId,
  { deviceId = "local", authorNote = "", sigMode = null } = {}
) {
  return withStoreWriteLock(store, async () => {
    const head = await store.getHead("main");
    if (!head) throw new Error("Vault not initialized");
    const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
    const rev = extractRevocationState(headRec.meta);
    const targetRec = await verifyAndReadSnapshot(store, targetSnapId, { vaultKey, verifyTree: true, allowProposal: false });
    const restoredTree = await loadWritableTree(store, targetRec.snap.rootObjId, targetRec.meta.rootDirWriteKeyHex, vaultKey.vaultId);
    markSubtreeDirtyRecursive(restoredTree);
    const persisted = await persistWritableTree(store, restoredTree, vaultKey.vaultId);
    const snapRes = await createCommitSnapshot(store, vaultKey, {
      rootObjId: persisted.objId,
      rootDirWriteKey: persisted.dirWriteKeyHex,
      parentSnapIds: [head],
      seq: headRec.snap.seq + 1,
      deviceId,
      authorNote: authorNote || `Restore snapshot #${targetRec.snap.seq} (${targetSnapId.slice(0, 10)})`,
      sigMode,
      revokedLeaseIds: rev.revokedLeaseIds,
      revokedSubtrees: rev.revokedSubtrees,
      discardedProposalIds: rev.discardedProposalIds,
    });
    await store.putHead("main", snapRes.snapId, { expectedPrevSnapId: head });
    return {
      snapId: snapRes.snapId,
      seq: snapRes.snap.seq,
      restoredFrom: targetSnapId,
      sigAlg: snapRes.snap.sigAlg,
    };
  });
}

export async function getRevocationState(store, vaultKey) {
  const head = await store.getHead("main");
  if (!head) return { revokedLeaseIds: [], revokedSubtrees: {}, discardedProposalIds: [] };
  const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
  return extractRevocationState(headRec.meta);
}

export async function revokeLease(
  store,
  vaultKey,
  {
    leaseId = "",
    leaseToken = "",
    subtreePath = null,
    rotateKeys = true,
    revokeSubtreeEpoch = false,
    deviceId = "local",
    authorNote = "",
    sigMode = null,
    nowMs = Date.now(),
  } = {}
) {
  let targetLeaseId = String(leaseId || "").trim().toLowerCase();
  let targetSubtree = subtreePath !== null && subtreePath !== undefined && String(subtreePath).trim() !== ""
    ? normalizeVaultPath(subtreePath)
    : null;

  if (leaseToken) {
    const s = String(leaseToken).trim();
    if (!s.startsWith("BNELEASE1.")) throw new Error("Invalid BNE-LEASE token prefix");
    const env = JSON.parse(DEC.decode(b64UrlDecode(s.slice("BNELEASE1.".length))));
    await verifyLeaseAuthBlock(env.auth, env.sig, { expectedVaultKey: vaultKey, skipExpiry: true });
    targetLeaseId = env.auth.leaseId;
    if (!targetSubtree) targetSubtree = normalizeVaultPath(env.auth.subtreePath);
  }
  if (targetLeaseId && !LEASE_ID_RE.test(targetLeaseId)) {
    throw new Error("Invalid leaseId (expected 32 lowercase hex characters)");
  }
  if (!targetLeaseId && !targetSubtree) {
    throw new Error("Provide a leaseId, leaseToken, or subtreePath to revoke");
  }

  return withStoreWriteLock(store, async () => {
    const head = await store.getHead("main");
    if (!head) throw new Error("Vault has no main head snapshot");
    const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
    const rev = extractRevocationState(headRec.meta);
    if (targetLeaseId && !rev.revokedLeaseIds.includes(targetLeaseId)) {
      rev.revokedLeaseIds.push(targetLeaseId);
      rev.revokedLeaseIds.sort();
    }
    const revTs = Math.floor(Number.isFinite(nowMs) ? nowMs : Date.now());
    if (targetSubtree && (!targetLeaseId || revokeSubtreeEpoch)) {
      rev.revokedSubtrees[targetSubtree] = Math.max(rev.revokedSubtrees[targetSubtree] || 0, revTs);
    }

    const rootTree = await loadWritableTree(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, vaultKey.vaultId);
    let keysRotated = false;
    if (rotateKeys) {
      const rotPath = targetSubtree || "/";
      const segs = splitVaultPath(rotPath);
      const targetNode = segs.length === 0 ? rootTree : getTreeNodeAt(rootTree, segs);
      if (targetNode && targetNode.kind === "dir") {
        markSubtreeDirtyRecursive(targetNode);
        // Mark ancestor path dirty so parent manifests re-wrap fresh rotated keys all the way to root
        let cur = rootTree;
        cur.dirty = true;
        for (const seg of segs) {
          cur = cur.children.get(seg);
          if (cur && cur.kind === "dir") cur.dirty = true;
        }
        keysRotated = true;
      }
    }

    const persisted = await persistWritableTree(store, rootTree, vaultKey.vaultId);
    const defaultNote = targetLeaseId
      ? `Revoke lease ${targetLeaseId.slice(0, 12)}${targetSubtree ? ` (${targetSubtree})` : ""}`
      : `Rotate folder keys and revoke prior leases (${targetSubtree})`;
    const snapRes = await createCommitSnapshot(store, vaultKey, {
      rootObjId: persisted.objId,
      rootDirWriteKey: persisted.dirWriteKeyHex,
      parentSnapIds: [head],
      seq: headRec.snap.seq + 1,
      deviceId,
      authorNote: authorNote || defaultNote,
      sigMode,
      revokedLeaseIds: rev.revokedLeaseIds,
      revokedSubtrees: rev.revokedSubtrees,
      discardedProposalIds: rev.discardedProposalIds,
    });
    await store.putHead("main", snapRes.snapId, { expectedPrevSnapId: head });
    return {
      snapId: snapRes.snapId,
      seq: snapRes.snap.seq,
      sigAlg: snapRes.snap.sigAlg,
      revokedLeaseId: targetLeaseId || null,
      subtreePath: targetSubtree,
      keysRotated,
      revokedLeaseIds: rev.revokedLeaseIds,
      revokedSubtrees: rev.revokedSubtrees,
      discardedProposalIds: rev.discardedProposalIds,
    };
  });
}

export async function rotateSubtreeKeys(store, vaultKey, subtreePath = "/", opts = {}) {
  return revokeLease(store, vaultKey, { ...opts, subtreePath: normalizeVaultPath(subtreePath), rotateKeys: true, revokeSubtreeEpoch: true });
}

/**
 * Adds a local file OR recursive directory tree into the vault in ONE atomic signed snapshot.
 */
function collectLocalPathMutations(localPath, vaultTargetPath) {
  if (typeof localPath !== "string" || !localPath || localPath.includes("\0")) {
    throw new Error("Invalid local path");
  }
  const fullLocal = path.resolve(localPath);
  let st;
  try {
    st = fs.lstatSync(fullLocal);
  } catch (err) {
    if (err && err.code === "ENOENT") throw new Error(`Local path not found: ${localPath}`);
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Security refusal: refusing to follow symlink on vault add (${path.basename(fullLocal)})`);
  }
  const realRoot = fs.realpathSync(fullLocal);
  const mutations = [];
  let filesAdded = 0;
  let dirsAdded = 0;
  let totalBytes = 0;

  if (st.isFile()) {
    const rawTo = String(vaultTargetPath || "").trim();
    let dst = normalizeVaultPath(rawTo || "/" + path.basename(fullLocal));
    if (dst === "/" || rawTo.endsWith("/")) {
      dst = joinVaultPath(dst, path.basename(fullLocal));
    }
    const fd = fs.openSync(fullLocal, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    let fileBuf;
    try {
      fileBuf = new Uint8Array(fs.readFileSync(fd));
    } finally {
      fs.closeSync(fd);
    }
    mutations.push({
      op: "put",
      path: dst,
      bytes: fileBuf,
      mtime: Math.floor(st.mtimeMs),
    });
    filesAdded += 1;
    totalBytes += fileBuf.byteLength;
  } else if (st.isDirectory()) {
    const baseDst = normalizeVaultPath(vaultTargetPath || "/" + path.basename(fullLocal));
    if (baseDst !== "/") {
      mutations.push({ op: "mkdir", path: baseDst });
      dirsAdded += 1;
    }
    const walkLocal = (dirFs, dirVault) => {
      const entries = fs.readdirSync(dirFs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      for (const ent of entries) {
        if (ent.isSymbolicLink()) continue; // never follow symlinks silently
        assertVaultSegment(ent.name);
        const childFs = path.join(dirFs, ent.name);
        const lst = fs.lstatSync(childFs);
        if (lst.isSymbolicLink()) continue;
        const realChild = fs.realpathSync(childFs);
        if (realChild !== realRoot && !realChild.startsWith(realRoot + path.sep)) {
          throw new Error(`Security refusal: path escaped source root (${ent.name})`);
        }
        const childVault = joinVaultPath(dirVault, ent.name);
        if (lst.isDirectory()) {
          mutations.push({ op: "mkdir", path: childVault });
          dirsAdded += 1;
          walkLocal(childFs, childVault);
        } else if (lst.isFile()) {
          const fd = fs.openSync(childFs, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
          let fileBuf;
          try {
            fileBuf = new Uint8Array(fs.readFileSync(fd));
          } finally {
            fs.closeSync(fd);
          }
          mutations.push({
            op: "put",
            path: childVault,
            bytes: fileBuf,
            mtime: Math.floor(lst.mtimeMs),
          });
          filesAdded += 1;
          totalBytes += fileBuf.byteLength;
        }
      }
    };
    walkLocal(fullLocal, baseDst);
  } else {
    throw new Error(`Unsupported local file type: ${localPath}`);
  }

  return { fullLocal, mutations, filesAdded, dirsAdded, totalBytes };
}

export async function addLocalPath(store, vaultKey, localPath, vaultTargetPath, opts = {}) {
  const collected = collectLocalPathMutations(localPath, vaultTargetPath);
  const res = await commitVaultMutations(store, vaultKey, collected.mutations, {
    ...opts,
    authorNote: opts.authorNote || `Add ${path.basename(collected.fullLocal)}`,
  });
  return {
    ...res,
    filesAdded: collected.filesAdded,
    dirsAdded: collected.dirsAdded,
    totalBytes: collected.totalBytes,
  };
}

export async function addLocalPaths(store, vaultKey, localPaths, targetDir = "/", opts = {}) {
  if (!Array.isArray(localPaths) || localPaths.length === 0) {
    throw new Error("Provide at least one local path to add");
  }
  const baseDir = normalizeVaultPath(targetDir || "/");
  const mutations = [];
  if (baseDir !== "/") {
    mutations.push({ op: "mkdir", path: baseDir });
  }
  const seenTargets = new Set();
  let filesAdded = 0;
  let dirsAdded = 0;
  let totalBytes = 0;

  for (const rawPath of localPaths) {
    if (typeof rawPath !== "string" || !rawPath || rawPath.includes("\0")) {
      throw new Error("Invalid local path");
    }
    const baseName = path.basename(path.resolve(rawPath));
    assertVaultSegment(baseName);
    const dstPath = joinVaultPath(baseDir, baseName);
    if (seenTargets.has(dstPath)) {
      throw new Error(`Duplicate destination path in batch add: ${dstPath}`);
    }
    seenTargets.add(dstPath);
    const collected = collectLocalPathMutations(rawPath, dstPath);
    mutations.push(...collected.mutations);
    filesAdded += collected.filesAdded;
    dirsAdded += collected.dirsAdded;
    totalBytes += collected.totalBytes;
  }

  const res = await commitVaultMutations(store, vaultKey, mutations, {
    ...opts,
    authorNote: opts.authorNote || `Add ${localPaths.length} items (${filesAdded} file${filesAdded === 1 ? "" : "s"})`,
  });
  return {
    ...res,
    filesAdded,
    dirsAdded,
    totalBytes,
  };
}

// ===========================================================================
// Scoped Agent Proposal Workflow (propose-rw -> proposals -> accept-proposal)
// ===========================================================================

export async function proposeWriteWithLease(
  store,
  leaseCtx,
  mutations,
  { authorNote = "", nowMs = Date.now() } = {}
) {
  return withStoreWriteLock(store, async () => {
    if (!leaseCtx || leaseCtx.kind !== "lease") throw new Error("Valid BNE-LEASE context required");
    leaseCtx.assertNotExpired(nowMs);
    if (leaseCtx.mode !== "propose-rw") {
      throw new Error(`Lease ${leaseCtx.leaseId} is read-only (mode=${leaseCtx.mode}); writes rejected`);
    }

    const scope = normalizeVaultPath(leaseCtx.subtreePath);
    const scopeDepth = splitVaultPath(scope).length;
    const scopedMutations = [];
    for (const m of mutations) {
      const mapPath = (rawP) => {
        const rawStr = rawP === undefined || rawP === null ? "/" : String(rawP);
        const norm = normalizeVaultPath(rawStr);
        const isAbs = rawStr.startsWith("/");
        if (rawStr === "" || norm === "/") return "/";
        if (!isAbs) return norm;
        if (scope === "/") return norm;
        if (norm === scope) return "/";
        if (norm.startsWith(scope + "/")) return norm.slice(scope.length);
        throw new Error(`Access denied: write path ${norm} is outside leased subtree ${scope}`);
      };
      if (m.op === "mv" || m.op === "cp") {
        scopedMutations.push({ ...m, from: mapPath(m.from), to: mapPath(m.to) });
      } else {
        scopedMutations.push({ ...m, path: mapPath(m.path) });
      }
    }

    const curSubObjId = leaseCtx.workingSubtreeObjId || leaseCtx.subtreeObjId;
    const curSubWk = leaseCtx.workingSubtreeWriteKey || leaseCtx.subtreeWriteKey;

    const subTree = await loadWritableTree(store, curSubObjId, curSubWk, leaseCtx.vaultId);
    const ops = await applyMutationListToTree(store, subTree, scopedMutations, { baseDepth: scopeDepth });
    const persisted = await persistWritableTree(store, subTree, leaseCtx.vaultId);

    const dk = await deriveDirKeys(persisted.dirWriteKeyHex, leaseCtx.vaultId);
    let treeHash;
    try {
      treeHash = await computeTreeHash(store, persisted.objId, dk.dirReadKey, { vaultId: leaseCtx.vaultId });
    } finally {
      dk.dirWriteKey.fill(0);
      dk.dirReadKey.fill(0);
      dk.dirWriteWrapKey.fill(0);
    }

    const timestamp = new Date(nowMs).toISOString();
    const propMeta = {
      v: 1,
      vaultId: leaseCtx.vaultId,
      timestamp,
      authorNote: String(authorNote || `Lease proposal (${leaseCtx.leaseId.slice(0, 8)})`).slice(0, 512),
      leaseAuth: leaseCtx.auth,
      leaseOwnerSig: leaseCtx.ownerSig,
      subtreePath: scope,
      baseSnapId: leaseCtx.baseSnapId,
      baseSubtreeObjId: leaseCtx.subtreeObjId,
      proposedSubtreeObjId: persisted.objId,
      proposedSubtreeWriteKeyHex: persisted.dirWriteKeyHex,
      operations: ops.map((o) => ({
        ...o,
        ...(o.path ? { path: joinVaultPath(scope, o.path) } : {}),
        ...(o.from ? { from: joinVaultPath(scope, o.from) } : {}),
        ...(o.to ? { to: joinVaultPath(scope, o.to) } : {}),
      })),
    };

    const propKey = hexToBytes(leaseCtx.proposalKey);
    let metaObj;
    try {
      metaObj = await sealObject(OBJ_KIND_SNAP_META, ENC.encode(canonicalJson(propMeta)), propKey);
      await store.putObj(metaObj.objId, metaObj.ciphertext);
      metaObj.key32.fill(0);
    } finally {
      propKey.fill(0);
    }

    const unsignedSnap = {
      v: 1,
      format: "BNE-SNAP-1",
      kind: "proposal",
      vaultId: leaseCtx.vaultId,
      seq: (leaseCtx._proposalSeq || 0) + 1,
      parentSnapIds: [leaseCtx.lastProposalSnapId || leaseCtx.baseSnapId],
      rootObjId: persisted.objId,
      treeHash,
      metaObjId: metaObj.objId,
      sigAlg: "Ed25519",
      signer: {
        role: "lease",
        edPubHex: leaseCtx.auth.delegateEdPubHex,
        leaseId: leaseCtx.leaseId,
      },
    };

    const transcript = concatBytes(
      ENC.encode(`BNE-SNAP-SIG-V1\0${unsignedSnap.vaultId}\0`),
      ENC.encode(canonicalJson(unsignedSnap))
    );
    const edSeed = hexToBytes(leaseCtx.delegateEdSeedHex);
    let sigObj;
    try {
      sigObj = await signHybridBytes(transcript, { edSeed32: edSeed, sigMode: "ed25519" });
    } finally {
      edSeed.fill(0);
    }

    const fullSnap = { ...unsignedSnap, sigAlg: sigObj.sigAlg, sig: sigObj.sig };
    const snapBytes = ENC.encode(canonicalJson(fullSnap));
    const snapId = await contentAddressHex(snapBytes);
    await store.putSnap(snapId, snapBytes);
    // Register ONLY on proposals queue - NEVER touch heads/main!
    await store.putProposal(snapId);

    // Advance in-session lease working pointer so chained writes in one agent session build cleanly
    leaseCtx.workingSubtreeObjId = persisted.objId;
    leaseCtx.workingSubtreeWriteKey = persisted.dirWriteKeyHex;
    leaseCtx.workingSubtreeReadKey = persisted.dirReadKeyHex;
    leaseCtx.lastProposalSnapId = snapId;
    leaseCtx._proposalSeq = unsignedSnap.seq;

    return {
      proposalSnapId: snapId,
      leaseId: leaseCtx.leaseId,
      subtreePath: scope,
      proposedSubtreeObjId: persisted.objId,
      treeHash,
      timestamp,
      operations: propMeta.operations,
    };
  });
}

export async function flattenReadableTree(store, objId, dirReadKeyHex, prefix = "/", { expectedVaultId = null } = {}) {
  const files = new Map();
  const dirs = new Set();
  const normPref = normalizeVaultPath(prefix);
  if (normPref !== "/") dirs.add(normPref);

  async function walk(curObjId, curReadKey, curPath) {
    const manifest = await readDirManifest(store, curObjId, curReadKey, { expectedVaultId });
    for (const e of manifest.entries) {
      const p = joinVaultPath(curPath, e.name);
      if (e.kind === "file") {
        files.set(p, { ...e, fullPath: p });
      } else if (e.kind === "dir") {
        dirs.add(p);
        await walk(e.objId, e.readKey, p);
      }
    }
  }
  await walk(objId, dirReadKeyHex, normPref);
  return { files, dirs };
}

function diffFileMaps(beforeMap, afterMap) {
  const added = [];
  const modified = [];
  const deleted = [];
  for (const [p, entry] of afterMap.entries()) {
    const prev = beforeMap.get(p);
    if (!prev) added.push({ path: p, size: entry.size, contentHash: entry.contentHash });
    else if (prev.contentHash !== entry.contentHash) {
      modified.push({ path: p, prevSize: prev.size, size: entry.size, contentHash: entry.contentHash });
    }
  }
  for (const [p, entry] of beforeMap.entries()) {
    if (!afterMap.has(p)) deleted.push({ path: p, size: entry.size });
  }
  added.sort((a, b) => a.path.localeCompare(b.path));
  modified.sort((a, b) => a.path.localeCompare(b.path));
  deleted.sort((a, b) => a.path.localeCompare(b.path));
  return { added, modified, deleted };
}

/**
 * Independently verifies a proposal's entire parent chain back to the signed lease's baseSnapId,
 * confirming no cycles, strictly decreasing seq, matching leaseId, and that baseSnapId is a
 * valid owner-signed commit whose directory at scope matches leaseAuth.subtreeObjId.
 */
async function verifyProposalParentChain(store, vaultKey, propRec) {
  const leaseId = propRec.meta.leaseAuth.leaseId;
  const baseSnapId = propRec.meta.leaseAuth.baseSnapId;
  const scope = propRec.meta.leaseAuth.subtreePath;
  const visited = new Set([propRec.snapId]);
  const chain = [];
  let cur = propRec;
  let hops = 0;

  while (true) {
    if (++hops > 1024) throw new Error("Proposal parent chain exceeds maximum depth");
    const parents = cur.snap.parentSnapIds || [];
    if (parents.length !== 1) throw new Error(`Proposal ${cur.snapId} must have exactly 1 parent`);
    const pid = parents[0];
    if (visited.has(pid)) throw new Error(`Cycle detected in proposal lineage at ${pid}`);
    visited.add(pid);

    if (ctStrEq(pid, baseSnapId)) {
      const baseRec = await verifyAndReadSnapshot(store, baseSnapId, {
        vaultKey,
        verifyTree: false,
        allowProposal: false,
      });
      const baseSub = await resolveDirWithWriteCap(
        store,
        baseRec.snap.rootObjId,
        baseRec.meta.rootDirWriteKeyHex,
        scope,
        vaultKey.vaultId
      );
      if (!baseSub || !ctStrEq(baseSub.objId, propRec.meta.leaseAuth.subtreeObjId)) {
        throw new Error(`Proposal ${propRec.snapId} baseSnapId subtree does not match signed lease subtreeObjId`);
      }
      return { baseRec, baseSub, chain };
    }

    const parentProp = await verifyAndReadSnapshot(store, pid, {
      vaultKey,
      verifyTree: false,
      allowProposal: true,
    });
    if (parentProp.snap.kind !== "proposal") {
      throw new Error(`Proposal ${cur.snapId} references forged parent commit ${pid} != lease baseSnapId ${baseSnapId}`);
    }
    if (!ctStrEq(parentProp.snap.signer.leaseId, leaseId)) {
      throw new Error(`Proposal ${cur.snapId} parent ${pid} belongs to a different lease`);
    }
    if (cur.snap.seq <= parentProp.snap.seq) {
      throw new Error(`Proposal ${cur.snapId} sequence is not strictly greater than parent ${pid}`);
    }
    chain.push(parentProp);
    cur = parentProp;
  }
}

async function collectMainAncestorIds(store, headSnapId, vaultKey) {
  const ids = new Set();
  if (!headSnapId) return ids;
  const queue = [{ id: headSnapId, allowProposal: false }];
  while (queue.length > 0) {
    const { id, allowProposal } = queue.shift();
    if (ids.has(id)) continue;
    const rec = await verifyAndReadSnapshot(store, id, {
      vaultKey,
      verifyTree: false,
      allowProposal,
    });
    ids.add(id);
    const parents = rec.snap.parentSnapIds || [];
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      if (!ids.has(pid)) {
        queue.push({ id: pid, allowProposal: rec.snap.kind === "proposal" || i >= 1 });
      }
    }
  }
  return ids;
}

export async function discardProposal(store, proposalSnapId, vaultKey = null, { deviceId = "local", sigMode = null } = {}) {
  await store.deleteProposal(proposalSnapId);
  if (vaultKey && vaultKey.kind === "vault-owner" && HEX64_RE.test(String(proposalSnapId || ""))) {
    return withStoreWriteLock(store, async () => {
      const head = await store.getHead("main");
      if (!head) return;
      const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
      const rev = extractRevocationState(headRec.meta);
      if (rev.discardedProposalIds.includes(proposalSnapId)) return;
      const nextDiscarded = [...rev.discardedProposalIds, proposalSnapId].sort();
      const snapRes = await createCommitSnapshot(store, vaultKey, {
        rootObjId: headRec.snap.rootObjId,
        rootDirWriteKey: headRec.meta.rootDirWriteKeyHex,
        parentSnapIds: [head],
        seq: headRec.snap.seq + 1,
        deviceId,
        authorNote: `Discard proposal ${proposalSnapId.slice(0, 12)}`,
        sigMode,
        revokedLeaseIds: rev.revokedLeaseIds,
        revokedSubtrees: rev.revokedSubtrees,
        discardedProposalIds: nextDiscarded,
      });
      await store.putHead("main", snapRes.snapId, { expectedPrevSnapId: head });
    });
  }
}

export async function listProposals(store, vaultKey, { nowMs = Date.now() } = {}) {
  const ids = await store.listProposals();
  const head = await store.getHead("main");
  const headRec = head ? await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false }) : null;
  const out = [];

  for (const snapId of ids) {
    try {
      const rec = await verifyAndReadSnapshot(store, snapId, { vaultKey, verifyTree: true, allowProposal: true });
      if (rec.snap.kind !== "proposal") continue;
      const { baseSub } = await verifyProposalParentChain(store, vaultKey, rec);
      const scope = normalizeVaultPath(rec.meta.leaseAuth.subtreePath);
      const dkProp = await deriveDirKeys(rec.meta.proposedSubtreeWriteKeyHex, vaultKey.vaultId);
      let propFlat;
      try {
        propFlat = await flattenReadableTree(store, rec.meta.proposedSubtreeObjId, dkProp.dirReadKeyHex, scope, {
          expectedVaultId: vaultKey.vaultId,
        });
      } finally {
        dkProp.dirWriteKey.fill(0);
        dkProp.dirReadKey.fill(0);
        dkProp.dirWriteWrapKey.fill(0);
      }

      const baseFlat = await flattenReadableTree(store, baseSub.objId, baseSub.dirReadKeyHex, scope, {
        expectedVaultId: vaultKey.vaultId,
      });
      const fileDiff = diffFileMaps(baseFlat.files, propFlat.files);
      const addedDirs = [...propFlat.dirs].filter((d) => d !== scope && !baseFlat.dirs.has(d)).sort();
      const deletedDirs = [...baseFlat.dirs].filter((d) => d !== scope && !propFlat.dirs.has(d)).sort();
      const diff = { ...fileDiff, addedDirs, deletedDirs };

      let targetDeletedOnMain = false;
      let concurrentMainChange = false;
      if (headRec) {
        const curSub = await resolveDirWithWriteCap(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, scope, vaultKey.vaultId);
        if (!curSub) targetDeletedOnMain = true;
        else if (curSub.objId !== baseSub.objId) concurrentMainChange = true;
      }
      const leaseRevoked = isLeaseRevokedByMeta(headRec?.meta, rec.meta.leaseAuth);

      out.push({
        snapId,
        verified: true,
        leaseId: rec.meta.leaseAuth.leaseId,
        leaseLabel: rec.meta.leaseAuth.label || "",
        subtreePath: scope,
        baseSnapId: rec.meta.leaseAuth.baseSnapId,
        timestamp: rec.meta.timestamp,
        authorNote: rec.meta.authorNote,
        leaseExpiresAt: rec.meta.leaseAuth.expiresAt,
        leaseExpired: nowMs >= rec.meta.leaseAuth.expiresAtMs,
        leaseRevoked,
        concurrentMainChange,
        targetDeletedOnMain,
        diff,
      });
    } catch (err) {
      out.push({
        snapId,
        verified: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
  return out;
}

export async function acceptProposal(
  store,
  vaultKey,
  proposalSnapId,
  { deviceId = "local", authorNote = "", sigMode = null, nowMs = Date.now(), allowExpired = false } = {}
) {
  return withStoreWriteLock(store, async () => {
    // 1. Full cryptographic verification of proposal signature, embedded owner-signed lease,
    //    subtreePath binding, parent chain, TTL, revocation status, and every proposed object!
    const propRec = await verifyAndReadSnapshot(store, proposalSnapId, {
      vaultKey,
      verifyTree: true,
      allowProposal: true,
    });
    if (propRec.snap.kind !== "proposal") throw new Error(`Snapshot ${proposalSnapId} is not a proposal`);
    if (!allowExpired && (!Number.isFinite(nowMs) || nowMs >= propRec.meta.leaseAuth.expiresAtMs)) {
      throw new Error(`Proposal ${proposalSnapId} lease expired at ${propRec.meta.leaseAuth.expiresAt}`);
    }
    const { baseSub, chain } = await verifyProposalParentChain(store, vaultKey, propRec);

    const head = await store.getHead("main");
    if (!head) throw new Error("Vault has no main head snapshot");
    const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
    if (isLeaseRevokedByMeta(headRec.meta, propRec.meta.leaseAuth)) {
      throw new Error(`Lease ${propRec.meta.leaseAuth.leaseId} has been revoked by owner`);
    }
    const rev = extractRevocationState(headRec.meta);
    if (rev.discardedProposalIds.includes(proposalSnapId)) {
      await store.deleteProposal(proposalSnapId);
      throw new Error(`Proposal ${proposalSnapId} was already discarded`);
    }
    const mainAncestors = await collectMainAncestorIds(store, head, vaultKey);
    if (mainAncestors.has(proposalSnapId)) {
      await store.deleteProposal(proposalSnapId);
      throw new Error(`Proposal ${proposalSnapId} was already accepted`);
    }

    // Authoritative scope comes strictly from owner-signed leaseAuth (already verified equal to meta.subtreePath)
    const scope = normalizeVaultPath(propRec.meta.leaseAuth.subtreePath);
    const rootTree = await loadWritableTree(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, vaultKey.vaultId);
    const proposedTree = await loadWritableTree(store, propRec.meta.proposedSubtreeObjId, propRec.meta.proposedSubtreeWriteKeyHex, vaultKey.vaultId);
    if (splitVaultPath(scope).length + subtreeDepth(proposedTree) > MAX_VAULT_PATH_DEPTH) {
      throw new Error(`Vault path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
    }

    const curSub = await resolveDirWithWriteCap(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, scope, vaultKey.vaultId);
    if (!curSub && scope !== "/") {
      throw new Error(`Leased folder ${scope} was deleted on main; discard proposal or recreate folder first`);
    }

    // If an ancestor proposal from the same lease chain was already accepted on main,
    // use that accepted proposal's subtree as the 3-way merge base so sequential P1 -> P2 fast-forwards cleanly.
    const acceptedParentProp = chain.find((anc) => mainAncestors.has(anc.snapId)) || null;
    let mergeBaseObjId = baseSub.objId;
    let mergeBaseReadKeyHex = baseSub.dirReadKeyHex;
    if (acceptedParentProp) {
      const dkAnc = await deriveDirKeys(acceptedParentProp.meta.proposedSubtreeWriteKeyHex, vaultKey.vaultId);
      mergeBaseObjId = acceptedParentProp.meta.proposedSubtreeObjId;
      mergeBaseReadKeyHex = dkAnc.dirReadKeyHex;
      dkAnc.dirWriteKey.fill(0);
      dkAnc.dirReadKey.fill(0);
      dkAnc.dirWriteWrapKey.fill(0);
    }

    const baseFlatScoped = await flattenReadableTree(store, mergeBaseObjId, mergeBaseReadKeyHex, scope, {
      expectedVaultId: vaultKey.vaultId,
    });
    const dkProp = await deriveDirKeys(propRec.meta.proposedSubtreeWriteKeyHex, vaultKey.vaultId);
    let propFlat;
    let propRelFlat;
    try {
      propFlat = await flattenReadableTree(store, propRec.meta.proposedSubtreeObjId, dkProp.dirReadKeyHex, scope, {
        expectedVaultId: vaultKey.vaultId,
      });
      propRelFlat = await flattenReadableTree(store, propRec.meta.proposedSubtreeObjId, dkProp.dirReadKeyHex, "/", {
        expectedVaultId: vaultKey.vaultId,
      });
    } finally {
      dkProp.dirWriteKey.fill(0);
      dkProp.dirReadKey.fill(0);
      dkProp.dirWriteWrapKey.fill(0);
    }
    const fileDiff = diffFileMaps(baseFlatScoped.files, propFlat.files);
    const diff = {
      ...fileDiff,
      addedDirs: [...propFlat.dirs].filter((d) => d !== scope && !baseFlatScoped.dirs.has(d)).sort(),
      deletedDirs: [...baseFlatScoped.dirs].filter((d) => d !== scope && !propFlat.dirs.has(d)).sort(),
    };

    // If main moved concurrently inside scope since baseSnapId, perform non-destructive 3-way merge
    // (preserving human edits, empty directories, and resolving file-vs-dir collisions cleanly!)
    let finalRoot;
    if (curSub && head !== propRec.meta.leaseAuth.baseSnapId && curSub.objId !== mergeBaseObjId) {
      const baseFlat = await flattenReadableTree(store, mergeBaseObjId, mergeBaseReadKeyHex, "/", {
        expectedVaultId: vaultKey.vaultId,
      });
      const curRelFlat = await flattenReadableTree(store, curSub.objId, curSub.dirReadKeyHex, "/", {
        expectedVaultId: vaultKey.vaultId,
      });
      const mergedFiles = new Map();
      const mergedDirs = new Set();
      const allP = new Set([...baseFlat.files.keys(), ...curRelFlat.files.keys(), ...propRelFlat.files.keys()]);
      const sameEntry = (x, y) => (!x && !y) || (Boolean(x && y) && x.contentHash === y.contentHash && x.size === y.size);
      const shortId = proposalSnapId.slice(0, 8);

      for (const p of [...allP].sort()) {
        const b = baseFlat.files.get(p) || null;
        const c = curRelFlat.files.get(p) || null;
        const pr = propRelFlat.files.get(p) || null;

        if (sameEntry(b, pr)) {
          if (c) mergedFiles.set(p, c);
        } else if (sameEntry(b, c)) {
          if (pr) mergedFiles.set(p, pr);
        } else if (sameEntry(c, pr)) {
          if (c) mergedFiles.set(p, c);
        } else {
          if (c) mergedFiles.set(p, c);
          if (pr) {
            if (c) {
              const targetP = allocateProposalConflictPath(p, shortId, mergedFiles, allP, mergedDirs);
              mergedFiles.set(targetP, { ...pr, name: path.posix.basename(targetP) });
            } else {
              mergedFiles.set(p, pr);
            }
          }
        }
      }

      // 3-way directory merge preserving empty directories while respecting owner deletions
      const allDirs = new Set([...baseFlat.dirs, ...curRelFlat.dirs, ...propRelFlat.dirs]);
      allDirs.delete("/");
      for (const d of [...allDirs].sort()) {
        const inB = baseFlat.dirs.has(d);
        const inC = curRelFlat.dirs.has(d);
        const inPr = propRelFlat.dirs.has(d);
        if (inC && inPr) mergedDirs.add(d);
        else if (!inB && (inC || inPr)) mergedDirs.add(d);
      }
      let dirChanged = true;
      while (dirChanged) {
        dirChanged = false;
        for (const d of allDirs) {
          if (mergedDirs.has(d)) continue;
          const inB = baseFlat.dirs.has(d);
          const inC = curRelFlat.dirs.has(d);
          const inPr = propRelFlat.dirs.has(d);
          if (inB && (inC !== inPr)) {
            const pref = d + "/";
            let hasDesc = false;
            for (const fp of mergedFiles.keys()) {
              if (fp.startsWith(pref)) { hasDesc = true; break; }
            }
            if (!hasDesc) {
              for (const md of mergedDirs) {
                if (md.startsWith(pref)) { hasDesc = true; break; }
              }
            }
            if (hasDesc) {
              mergedDirs.add(d);
              dirChanged = true;
            }
          }
        }
      }

      // Resolve file-vs-directory and file-vs-empty-directory collisions deterministically
      const requiredDirs = new Set();
      for (const d of mergedDirs) {
        if (d !== "/") {
          requiredDirs.add(d);
          collectAncestorDirs(d, requiredDirs);
        }
      }
      for (const fp of mergedFiles.keys()) collectAncestorDirs(fp, requiredDirs);

      for (const p of [...mergedFiles.keys()].sort()) {
        if (!requiredDirs.has(p)) continue;
        const ent = mergedFiles.get(p);
        mergedFiles.delete(p);
        const conflictP = allocateProposalConflictPath(p, shortId, mergedFiles, allP, requiredDirs);
        mergedFiles.set(conflictP, { ...ent, name: path.posix.basename(conflictP) });
        collectAncestorDirs(conflictP, requiredDirs);
      }

      const mergedTree = createEmptyDirNode();
      const ensureSubDir = (dirP) => {
        const s = splitVaultPath(dirP);
        let c = mergedTree;
        c.dirty = true;
        for (const seg of s) {
          let nxt = c.children.get(seg);
          if (!nxt) { nxt = createEmptyDirNode(); c.children.set(seg, nxt); }
          else if (nxt.kind !== "dir") throw new Error(`Proposal merge invariant violated at ${dirP}`);
          nxt.dirty = true;
          c = nxt;
        }
        return c;
      };
      for (const d of [...mergedDirs].sort()) {
        if (d !== "/") ensureSubDir(d);
      }
      for (const [p, ent] of [...mergedFiles.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        const s = splitVaultPath(p);
        const par = ensureSubDir(s.length > 1 ? "/" + s.slice(0, -1).join("/") : "/");
        const existing = par.children.get(s[s.length - 1]);
        if (existing && existing.kind === "dir") throw new Error(`Proposal merge invariant violated: file collides with dir ${p}`);
        par.children.set(s[s.length - 1], { ...ent, name: s[s.length - 1] });
        par.dirty = true;
      }

      // Splice merged subtree with fresh rotated keys
      if (scope === "/") {
        finalRoot = mergedTree;
        markSubtreeDirtyRecursive(finalRoot);
      } else {
        const segs = splitVaultPath(scope);
        const parent = ensureParentDirNode(rootTree, segs, true);
        markSubtreeDirtyRecursive(mergedTree);
        parent.children.set(segs[segs.length - 1], mergedTree);
        parent.dirty = true;
        finalRoot = rootTree;
      }
    } else if (scope === "/") {
      finalRoot = proposedTree;
      markSubtreeDirtyRecursive(finalRoot);
    } else {
      const segs = splitVaultPath(scope);
      const parent = ensureParentDirNode(rootTree, segs, true);
      const name = segs[segs.length - 1];
      // Rotate ALL directory keys in accepted subtree so proposing agent cannot decrypt accepted main state!
      markSubtreeDirtyRecursive(proposedTree);
      parent.children.set(name, proposedTree);
      parent.dirty = true;
      finalRoot = rootTree;
    }

    const persisted = await persistWritableTree(store, finalRoot, vaultKey.vaultId);
    const nextSeq = Math.max(headRec.snap.seq, propRec.snap.seq) + 1;
    const snapRes = await createCommitSnapshot(store, vaultKey, {
      rootObjId: persisted.objId,
      rootDirWriteKey: persisted.dirWriteKeyHex,
      parentSnapIds: [head, proposalSnapId],
      seq: nextSeq,
      deviceId,
      authorNote: authorNote || `Accept proposal ${proposalSnapId.slice(0, 12)} (${scope})`,
      sigMode,
      revokedLeaseIds: rev.revokedLeaseIds,
      revokedSubtrees: rev.revokedSubtrees,
      discardedProposalIds: rev.discardedProposalIds,
    });
    await store.putHead("main", snapRes.snapId, { expectedPrevSnapId: head });
    await store.deleteProposal(proposalSnapId);

    return {
      snapId: snapRes.snapId,
      acceptedProposal: proposalSnapId,
      subtreePath: scope,
      seq: snapRes.snap.seq,
      sigAlg: snapRes.snap.sigAlg,
      diff,
    };
  });
}

// ===========================================================================
// Self-Contained Decades-Readable Offline Subtree Export & Recovery
// ===========================================================================

const OFFLINE_MAGIC = new Uint8Array([0x42, 0x52, 0x41, 0x56, 0x45, 0x46, 0x53, 0x31]); // "BRAVEFS1"

function packOfflineArchivePayload({ vaultId, headSnapId, subtreePath, exportedAt, files, dirs = [] }) {
  const cleanDirs = [...new Set((dirs || []).map((d) => normalizeVaultPath(d)).filter((d) => d !== "/"))].sort();
  const meta = {
    v: 1,
    format: "BRAVEFS-OFFLINE-1",
    vaultId,
    headSnapId,
    subtreePath,
    exportedAt,
    ...(cleanDirs.length ? { dirs: cleanDirs } : {}),
    files: files.map((f) => ({
      path: f.path,
      size: f.bytes.byteLength,
      mtime: f.mtime || 0,
      mime: f.mime || "application/octet-stream",
      contentHash: sha256Hex(f.bytes),
    })),
  };
  const metaBytes = ENC.encode(JSON.stringify(meta));
  let dataTotal = 0;
  for (const f of files) dataTotal += f.bytes.byteLength;
  const out = new Uint8Array(8 + 4 + metaBytes.byteLength + dataTotal);
  out.set(OFFLINE_MAGIC, 0);
  w32BE(out, 8, metaBytes.byteLength);
  out.set(metaBytes, 12);
  let off = 12 + metaBytes.byteLength;
  for (const f of files) {
    out.set(f.bytes, off);
    off += f.bytes.byteLength;
  }
  return out;
}

function unpackOfflineArchivePayload(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (b.byteLength < 12) throw new Error("Offline archive payload truncated");
  for (let i = 0; i < 8; i++) {
    if (b[i] !== OFFLINE_MAGIC[i]) throw new Error("Invalid BRAVEFS-OFFLINE-1 archive magic");
  }
  const metaLen = u32BE(b, 8);
  if (12 + metaLen > b.byteLength) throw new Error("Corrupted offline archive metadata length");
  const meta = JSON.parse(DEC.decode(b.subarray(12, 12 + metaLen)));
  if (meta?.v !== 1 || meta?.format !== "BRAVEFS-OFFLINE-1" || !Array.isArray(meta.files)) {
    throw new Error("Unsupported offline archive schema");
  }
  if (meta.files.length > MAX_OFFLINE_ARCHIVE_FILES) {
    throw new Error("Offline archive file count exceeds safety limit");
  }
  const dirs = [];
  if (Array.isArray(meta.dirs)) {
    if (meta.dirs.length > MAX_OFFLINE_ARCHIVE_FILES) {
      throw new Error("Offline archive directory count exceeds safety limit");
    }
    const seenDirs = new Set();
    for (const d of meta.dirs) {
      const norm = normalizeVaultPath(d);
      if (norm === "/" || seenDirs.has(norm)) continue;
      seenDirs.add(norm);
      dirs.push(norm);
    }
    dirs.sort();
  }
  let off = 12 + metaLen;
  const files = [];
  const seenPaths = new Set();
  for (const f of meta.files) {
    const norm = normalizeVaultPath(f.path);
    if (norm === "/") throw new Error("Invalid root file path inside offline archive");
    if (seenPaths.has(norm)) throw new Error(`Duplicate file path inside offline archive: ${norm}`);
    seenPaths.add(norm);
    if (!Number.isSafeInteger(f.size) || f.size < 0 || off + f.size > b.byteLength) {
      throw new Error("Corrupted offline archive file framing");
    }
    const bytes = b.slice(off, off + f.size);
    off += f.size;
    if (f.contentHash && !ctStrEq(sha256Hex(bytes), f.contentHash)) {
      throw new Error(`Offline archive checksum mismatch on ${norm}`);
    }
    files.push({ path: norm, size: f.size, mtime: f.mtime || 0, mime: f.mime || "application/octet-stream", bytes });
  }
  if (off !== b.byteLength) throw new Error("Trailing bytes in offline archive");
  return { meta, files, dirs };
}

export function inspectOfflineArchiveHeader(rawBytesOrPath) {
  let raw;
  if (rawBytesOrPath instanceof Uint8Array || Buffer.isBuffer(rawBytesOrPath)) {
    raw = new Uint8Array(rawBytesOrPath);
  } else {
    const resolvedArch = path.resolve(String(rawBytesOrPath));
    assertNoSymlinkPath(resolvedArch);
    const fd = fs.openSync(resolvedArch, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    try {
      const buf = Buffer.alloc(128);
      const n = fs.readSync(fd, buf, 0, 128, 0);
      raw = new Uint8Array(buf.subarray(0, n));
    } finally {
      fs.closeSync(fd);
    }
  }
  if (raw.byteLength >= 14 && DEC.decode(raw.subarray(0, 8)) === "PIVAULT2") {
    const suiteBitmap = raw[12] | (raw[13] << 8);
    return { kind: "pivault", needsVaultKey: true, needsPassphrase: (suiteBitmap & 0x0040) !== 0 };
  }
  if (raw.byteLength >= 66 && DEC.decode(raw.subarray(0, 4)) === "BNE2") {
    const flags = raw[4];
    const hasPass = (flags & 1) !== 0;
    const isOffline = (flags & 2) !== 0;
    return { kind: "bne2", needsPassphrase: hasPass, needsUnlockCode: !(isOffline && hasPass) };
  }
  throw new Error("Unrecognized .bravefs archive format");
}

/**
 * Exports any vault subtree into a self-contained offline archive readable with zero store/network:
 *   - format="pivault" (default for *.pivault): 5-Family Sovereign PIVAULT2 container encrypted to vault's PQ key
 *   - format="bundle"  (default otherwise):     BNE2 Flag 0x08 dual-cipher container with Crockford unlock code or Argon2id passphrase
 */
export async function exportSubtreeOffline(
  store,
  vaultKey,
  { subtreePath = "/", outPath = null, format = null, passphrase = "", argon2Profile = 1 } = {}
) {
  const deps = await loadTreeDeps();
  const normSub = normalizeVaultPath(subtreePath);
  const head = await store.getHead("main");
  if (!head) throw new Error("Vault has no main head snapshot");
  const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
  const subDir = await resolveDirWithWriteCap(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, normSub, vaultKey.vaultId);
  if (!subDir) throw new Error(`Subtree not found: ${normSub}`);

  const flat = await flattenReadableTree(store, subDir.objId, subDir.dirReadKeyHex, "/", {
    expectedVaultId: vaultKey.vaultId,
  });
  const files = [];
  for (const [relPath, entry] of [...flat.files.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const bytes = await getFileObject(store, entry);
    files.push({ path: relPath, bytes, mtime: entry.mtime, mime: entry.mime });
  }

  const payload = packOfflineArchivePayload({
    vaultId: vaultKey.vaultId,
    headSnapId: head,
    subtreePath: normSub,
    exportedAt: new Date().toISOString(),
    files,
    dirs: [...flat.dirs],
  });

  const chosenFormat = format || (outPath && String(outPath).toLowerCase().endsWith(".pivault") ? "pivault" : "bundle");
  let archiveBytes;
  let unlockCode = null;
  let suite = "";

  try {
    if (chosenFormat === "pivault") {
      const pqId = await vaultKey.getPqIdentity();
      const enc = await deps.pivault2.pivault2Encrypt(pqId.pubFile, payload, {
        cryptoEngine: deps.engine,
        ...(passphrase ? { pskOptions: { passphrase, argon2Profile } } : {}),
      });
      archiveBytes = enc.sealedBytes;
      suite = `PIVAULT2 5-Family Sovereign (0x${enc.suiteId.toString(16)})`;
    } else {
      const sealed = await deps.sealBne2(payload, {
        offline: true,
        dualCipher: true,
        ...(passphrase ? { passphrase, argon2Profile } : {}),
      });
      archiveBytes = sealed.ciphertext;
      if (sealed.keyBytes) {
        const raw32 = encodeCrockford32(sealed.keyBytes);
        unlockCode = raw32.match(/.{1,4}/g).join("-");
        sealed.keyBytes.fill(0);
      }
      suite = "BNE2 Flag 0x08 Dual-Cipher Cascade (XChaCha20 + AES-256-GCM)";
    }
  } finally {
    payload.fill(0);
  }

  if (outPath) {
    writeFileSafeNoFollow(outPath, archiveBytes, { mode: 0o600 });
  }

  return {
    format: chosenFormat,
    suite,
    subtreePath: normSub,
    headSnapId: head,
    fileCount: files.length,
    bytes: archiveBytes.byteLength,
    sha256: sha256Hex(archiveBytes),
    ...(unlockCode ? { unlockCode } : {}),
    ...(outPath ? { outPath: path.resolve(outPath) } : {}),
    archiveBytes,
  };
}

export async function extractOfflineArchive(
  archivePathOrBytes,
  { vaultKey = null, passphrase = "", unlockCode = "", outDir = null } = {}
) {
  const deps = await loadTreeDeps();
  let raw;
  if (archivePathOrBytes instanceof Uint8Array || Buffer.isBuffer(archivePathOrBytes)) {
    raw = new Uint8Array(archivePathOrBytes);
  } else {
    const resolvedArch = path.resolve(String(archivePathOrBytes));
    assertNoSymlinkPath(resolvedArch);
    raw = new Uint8Array(fs.readFileSync(resolvedArch));
  }

  let payload;
  // Detect PIVAULT2 magic ("PIVAULT2") vs BNE2 magic ("BNE2")
  if (raw.byteLength >= 8 && DEC.decode(raw.subarray(0, 8)) === "PIVAULT2") {
    if (!vaultKey) throw new Error("bravefs key (or BRAVEFS-SEED-V1 paper seed) required to open .pivault offline archive");
    const pqId = await vaultKey.getPqIdentity();
    const dec = await deps.pivault2.pivault2Decrypt(pqId.secFile, raw, {
      cryptoEngine: deps.engine,
      ...(passphrase ? { pskOptions: { passphrase } } : {}),
    });
    payload = dec.plaintext;
  } else if (raw.byteLength >= 4 && DEC.decode(raw.subarray(0, 4)) === "BNE2") {
    const keyBytes = unlockCode ? decodeCrockford32(unlockCode, 32) : null;
    try {
      payload = await deps.openBne2(raw, { keyBytes, passphrase });
    } finally {
      keyBytes?.fill(0);
    }
  } else {
    throw new Error("Unrecognized offline archive format (expected PIVAULT2 or BNE2)");
  }

  const unpacked = unpackOfflineArchivePayload(payload);
  payload.fill(0);

  if (vaultKey && unpacked.meta.vaultId && !ctStrEq(unpacked.meta.vaultId, vaultKey.vaultId)) {
    throw new Error("Offline archive vaultId mismatch");
  }

  if (outDir) {
    const baseOut = path.resolve(outDir);
    assertNoSymlinkPath(baseOut);
    fs.mkdirSync(baseOut, { recursive: true, mode: 0o700 });
    for (const d of unpacked.dirs || []) {
      const rel = d.replace(/^\/+/, "");
      if (!rel) continue;
      const destDir = path.resolve(baseOut, rel);
      if (destDir !== baseOut && !destDir.startsWith(baseOut + path.sep)) {
        throw new Error(`Security refusal: archive directory escaped destination (${d})`);
      }
      assertNoSymlinkPath(destDir);
      fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
    }
    for (const f of unpacked.files) {
      const rel = f.path.replace(/^\/+/, "");
      const dest = path.resolve(baseOut, rel);
      writeFileSafeNoFollow(dest, f.bytes, { baseDir: baseOut, mode: 0o600, exclusive: true });
    }
  }
  return unpacked;
}
