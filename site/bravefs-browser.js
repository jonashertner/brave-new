/**
 * bravefs (Private File System) Browser Cryptographic Engine & Storage Adapters
 *
 * Pure browser ESM (zero Node.js dependencies) implementing BRAVEFS-SPEC-1.0 bit-for-bit:
 *   - BNE-OBJ:   BNOB padded BNE2 Flag 0x08 Dual-Cipher Cascade (XChaCha20 + AES-256-GCM + CMT-4)
 *                content-addressed by hex((SHA-512(ct) XOR SHA3-512(ct))[0..32))
 *   - BNE-TREE:  Encrypted directory manifests with vaultId-bound capability isolation
 *                and fresh CSPRNG epoch key rotation on every dirty directory update
 *   - BNE-SNAP:  Signed append-only snapshot DAG (Ed25519 + FIPS 205 SLH-DSA-SHAKE-256f)
 *   - BNE-LEASE: Signed time-bounded scoped capability tokens (ro | propose-rw)
 *   - Key/Backup: Argon2id-wrapped .bravefs-key, BRAVEFS-SEED-V1 paper seed, GF(256) Shamir split,
 *                and BRAVEFS-OFFLINE-1 (.bravefs / .pivault) self-contained archives
 *   - Stores:    MemoryStore, DirectoryHandleStore (Chromium File System Access API),
 *                and FileList loader (Safari/Firefox webkitdirectory fallback)
 */

import * as bne2 from "./bne2.js";
import * as engine from "./crypto-engine.js";
import * as xchacha from "./xchacha20.js";
import * as slh from "./slh-dsa.js";
import * as shamir from "./shamir.js";
import * as pivault2 from "./pivault2.js";
import * as safetyAuth from "./safety-auth.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export const BNOB_MAGIC = new Uint8Array([0x42, 0x4e, 0x4f, 0x42]); // "BNOB"
export const OFFLINE_MAGIC = new Uint8Array([0x42, 0x52, 0x41, 0x56, 0x45, 0x46, 0x53, 0x31]); // "BRAVEFS1"
export const OBJ_KIND_FILE_CHUNK = 1;
export const OBJ_KIND_DIR_MANIFEST = 2;
export const OBJ_KIND_SNAP_META = 3;
export const OBJ_KIND_FILE_INDEX = 4;

export const FILE_CHUNK_SIZE = 1024 * 1024;
export const PADME_MIN_BYTES = 256;
export const HEX64_RE = /^[0-9a-f]{64}$/;
export const LEASE_ID_RE = /^[0-9a-f]{32}$/;
export const REF_NAME_RE = /^[a-z0-9_-]{1,64}$/;
export const MAX_CAS_OBJ_BYTES = 64 * 1024 * 1024;
export const MAX_CAS_SNAP_BYTES = 4 * 1024 * 1024;
const MAX_VAULT_PATH_LEN = 4096;
const MAX_VAULT_PATH_DEPTH = 64;
const MAX_FILE_CHUNKS = 4096;
const MAX_OFFLINE_ARCHIVE_FILES = 100_000;
const BIDI_CONTROL_RE = /[\u202a-\u202e\u2066-\u2069]/;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;

// Per-store serialized async write queue preventing concurrent lost updates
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
  const dir = dirnamePosix(originalPath);
  const base = basenamePosix(originalPath);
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
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".avif": "image/avif",
  ".svg": "image/svg+xml",
  ".zip": "application/zip",
};

let slhReady = false;
async function ensureSlhReady() {
  if (slhReady) return;
  try {
    const w = await import("./wasm-accel.js");
    await w.initWasmAccel();
  } catch {}
  await slh.initSlhDsaEngine(engine);
  slhReady = true;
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

export function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64UrlEncode(bytes) {
  return bne2.base64UrlEncode(bytes);
}

export function b64UrlDecode(str) {
  const s = String(str || "").trim();
  if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error("Invalid base64url encoding");
  return bne2.base64UrlDecode(s);
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  for (let off = 0; off < n; off += 65536) {
    crypto.getRandomValues(out.subarray(off, Math.min(n, off + 65536)));
  }
  return out;
}

function ctEq(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let d = 0;
  for (let i = 0; i < a.byteLength; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function ctStrEq(a, b) {
  const sa = String(a ?? "");
  const sb = String(b ?? "");
  const ba = ENC.encode(sa);
  const bb = ENC.encode(sb);
  const maxLen = Math.max(ba.byteLength, bb.byteLength);
  let diff = ba.byteLength ^ bb.byteLength;
  for (let i = 0; i < maxLen; i++) {
    diff |= (ba[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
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

async function sha256Bytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function sha256Hex(bytes) {
  return bytesToHex(await sha256Bytes(bytes));
}

export async function dualKdf32(domain, ...parts) {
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
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const hSha2 = new Uint8Array(await crypto.subtle.digest("SHA-512", b));
  const hSha3 = engine.sha3_512(b);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = hSha2[i] ^ hSha3[i];
  return bytesToHex(out);
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function assertVaultIdHex(vaultId, label = "vaultId") {
  if (typeof vaultId !== "string" || !HEX64_RE.test(vaultId)) {
    throw new Error(`Invalid ${label}: expected 64 lowercase hex characters`);
  }
  return vaultId;
}

export function assertHex64(id, label = "id") {
  if (typeof id !== "string" || !HEX64_RE.test(id)) {
    throw new Error(`Invalid ${label}: expected 64 lowercase hex characters`);
  }
  return id;
}

export function assertRefName(ref) {
  if (typeof ref !== "string" || !REF_NAME_RE.test(ref)) {
    throw new Error(`Invalid ref name: ${String(ref)}`);
  }
  return ref;
}

export function assertVaultSegment(seg) {
  if (typeof seg !== "string" || seg.length === 0) throw new Error("Empty folder or file name");
  if (seg.includes("\0") || /[\x00-\x1f\x7f]/.test(seg) || BIDI_CONTROL_RE.test(seg) || seg.includes("/") || seg.includes("\\")) {
    throw new Error(`Invalid name: ${seg.slice(0, 64)}`);
  }
  if (seg === "." || seg === "..") throw new Error(`Path traversal segment forbidden: ${seg}`);
  if (WINDOWS_DRIVE_RE.test(seg)) throw new Error(`Drive prefix forbidden: ${seg.slice(0, 32)}`);
  if (seg.length > 255) throw new Error(`Name exceeds 255 characters: ${seg.slice(0, 32)}`);
  return seg;
}

export function normalizeVaultPath(rawPath) {
  const rawInput = rawPath === undefined || rawPath === null ? "/" : String(rawPath);
  if (rawInput.includes("\0") || /[\x00-\x1f\x7f]/.test(rawInput) || BIDI_CONTROL_RE.test(rawInput) || rawInput.includes("\\")) {
    throw new Error("Invalid path: control character or backslash forbidden");
  }
  if (!rawInput || rawInput === "/") return "/";
  if (rawInput.length > MAX_VAULT_PATH_LEN) throw new Error(`Path exceeds ${MAX_VAULT_PATH_LEN} characters`);
  if (rawInput.includes("//")) throw new Error("Invalid path: double slash forbidden");
  const trimmed = rawInput.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!trimmed) return "/";
  const segs = trimmed.split("/");
  if (segs.length > MAX_VAULT_PATH_DEPTH) throw new Error(`Path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
  for (const s of segs) assertVaultSegment(s);
  return "/" + segs.join("/");
}

export function splitVaultPath(normPath) {
  const p = normalizeVaultPath(normPath);
  return p === "/" ? [] : p.slice(1).split("/");
}

export function joinVaultPath(base, name) {
  const segs = splitVaultPath(normalizeVaultPath(base));
  const extra = splitVaultPath(normalizeVaultPath(String(name ?? "/")));
  if (segs.length + extra.length > MAX_VAULT_PATH_DEPTH) throw new Error(`Path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
  return "/" + [...segs, ...extra].join("/");
}

export function guessMime(name) {
  const s = String(name || "").toLowerCase();
  const dot = s.lastIndexOf(".");
  if (dot < 0) return "application/octet-stream";
  return MIME_BY_EXT[s.slice(dot)] || "application/octet-stream";
}

function dirnamePosix(p) {
  const segs = splitVaultPath(p);
  if (segs.length <= 1) return "/";
  return "/" + segs.slice(0, -1).join("/");
}

function basenamePosix(p) {
  const segs = splitVaultPath(p);
  return segs.length ? segs[segs.length - 1] : "";
}

// ===========================================================================
// Ed25519 + SLH-DSA-SHAKE-256f Hybrid Signatures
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
  await ensureSlhReady();
  const slhSig = slh.slhDsaSign(transcript, slhSk, { cryptoEngine: engine });
  return {
    sigAlg: "Ed25519+SLH-DSA-SHAKE-256f",
    sig: {
      edHex: bytesToHex(edSig),
      slhB64: bytesToBase64(slhSig),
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
    await ensureSlhReady();
    const slhPk = hexToBytes(slhPubHex);
    const slhSig = base64ToBytes(sig.slhB64);
    return slh.slhDsaVerify(transcript, slhSig, slhPk, { cryptoEngine: engine });
  }
  return false;
}

// ===========================================================================
// Paper Recovery Seed (BRAVEFS-SEED-V1) & Key Derivation / Wrapping / Shamir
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
    if (v < 0) throw new Error(`Invalid recovery seed character: ${s[i]}`);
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

export async function formatVaultPaperSeed(masterSeed32, { sigMode = "hybrid" } = {}) {
  if (!(masterSeed32 instanceof Uint8Array) || masterSeed32.byteLength !== 32) {
    throw new Error("masterSeed must be 32 bytes");
  }
  const tag = sigMode === "ed25519" ? "BRAVEFS-SEED-V1E" : "BRAVEFS-SEED-V1";
  const chk = (await sha256Bytes(concatBytes(ENC.encode(`${tag}:`), masterSeed32))).subarray(0, 4);
  const full = concatBytes(masterSeed32, chk);
  const raw = encodeCrockford32(full);
  full.fill(0);
  return `${tag}-${raw.match(/.{1,4}/g).join("-")}`;
}

export async function parseVaultPaperSeed(seedStr) {
  const clean = String(seedStr || "").trim();
  const m = /^(BRAVEFS-SEED-V1E?)[\s-]+([0-9A-Za-z-\s]+)$/i.exec(clean);
  if (!m) throw new Error("Invalid recovery seed (expected BRAVEFS-SEED-V1-...)");
  const tag = m[1].toUpperCase();
  const full = decodeCrockford32(m[2], 36);
  const seed32 = full.slice(0, 32);
  const gotChk = full.slice(32, 36);
  full.fill(0);
  const expChk = (await sha256Bytes(concatBytes(ENC.encode(`${tag}:`), seed32))).subarray(0, 4);
  if (!ctEq(gotChk, expChk)) {
    seed32.fill(0);
    throw new Error("Recovery seed checksum mismatch. Check for typos.");
  }
  return seed32;
}

export async function deriveVaultIdentityFromSeed(masterSeed32, { label = "", sigMode = "hybrid" } = {}) {
  await ensureSlhReady();
  const seed = new Uint8Array(masterSeed32);
  if (seed.byteLength !== 32) throw new Error("Master seed must be 32 bytes");

  const ownerEdSeed = await dualKdf32("bne-tree/v1/owner-ed25519:", seed);
  const ownerSlhSeed = await dualKdf32("bne-tree/v1/owner-slh-dsa:", seed);
  const ownerPqSeed = await dualKdf32("bne-tree/v1/owner-pivault2:", seed);

  const edKp = await deriveEd25519KeypairFromSeed(ownerEdSeed);
  const slhKp = slh.slhDsaKeyGenFromSeed(ownerSlhSeed, engine);
  const vaultIdBytes = await dualKdf32("bne-tree/v1/vault-id:", edKp.pubBytes, slhKp.pk);
  const vaultId = bytesToHex(vaultIdBytes);
  const vaultIdUtf8 = ENC.encode(vaultId);
  const vaultRootKey = await dualKdf32("bne-tree/v1/root-key:", vaultIdUtf8, seed);
  const vaultMetaKey = await dualKdf32("bne-tree/v1/meta-key:", vaultIdUtf8, seed);
  const fpDigest = await sha256Bytes(concatBytes(ENC.encode("BNE-TREE-VAULT-V1:"), edKp.pubBytes, slhKp.pk));
  const safetyWords = safetyAuth.formatSafetyPhrase(fpDigest);
  const paperSeed = await formatVaultPaperSeed(seed, { sigMode: sigMode === "ed25519" ? "ed25519" : "hybrid" });

  let cachedPqIdentity = null;
  async function getPqIdentity() {
    if (cachedPqIdentity) return cachedPqIdentity;
    cachedPqIdentity = await pivault2.pivault2KeyGenFromSeed(ownerPqSeed, {
      cryptoEngine: engine,
      suiteBitmap: pivault2.PIVAULT2_CONSTANTS.BITMAP_V2_5FAM_ONLINE,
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
    const sealed = await bne2.sealSymmetric(ENC.encode(JSON.stringify(innerObj)), {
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
        sealedB64: bytesToBase64(sealed.ciphertext),
      },
      null,
      2
    ) + "\n";
  }
  return JSON.stringify(innerObj, null, 2) + "\n";
}

export async function generateVaultKey({ label = "", passphrase = "", argon2Profile = 1, sigMode = "hybrid" } = {}) {
  const masterSeed = randomBytes(32);
  try {
    const vaultKey = await deriveVaultIdentityFromSeed(masterSeed, { label, sigMode });
    const keyFileText = await serializeVaultKey(vaultKey, { passphrase, argon2Profile });
    return { vaultKey, keyFileText };
  } finally {
    masterSeed.fill(0);
  }
}

export async function splitVaultKeyShares(vaultKey, k = 2, n = 3) {
  const payload = vaultKey.sigMode === "ed25519"
    ? concatBytes(new Uint8Array([0x45]), vaultKey.masterSeed)
    : vaultKey.masterSeed;
  try {
    return await shamir.splitSecret(payload, k, n);
  } finally {
    if (payload !== vaultKey.masterSeed) payload.fill(0);
  }
}

export async function recoverVaultKeyFromShares(shares, { label = "", sigMode = null } = {}) {
  const { secret, threshold, total } = await shamir.combineShares(shares);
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
      throw new Error(`Recovered key must be 32 bytes (got ${secret.byteLength})`);
    }
    const vaultKey = await deriveVaultIdentityFromSeed(rawSeed, { label, sigMode: sigMode || detectedMode });
    return { vaultKey, threshold, total };
  } finally {
    secret.fill(0);
  }
}

export function isEncryptedKeyFileText(text) {
  try {
    const parsed = JSON.parse(String(text || "").trim());
    return parsed?.format === "BRAVEFS-KEY-ENC-1";
  } catch {
    return false;
  }
}

export async function loadVaultKey(keyTextOrBytes, { passphrase = "", sigMode = null } = {}) {
  if (keyTextOrBytes && typeof keyTextOrBytes === "object" && keyTextOrBytes.kind === "vault-owner") {
    return keyTextOrBytes;
  }
  if (Array.isArray(keyTextOrBytes)) {
    return (await recoverVaultKeyFromShares(keyTextOrBytes, { sigMode })).vaultKey;
  }
  const text = (keyTextOrBytes instanceof Uint8Array ? DEC.decode(keyTextOrBytes) : String(keyTextOrBytes || "")).trim();
  if (!text) throw new Error("Provide a .bravefs-key file or BRAVEFS-SEED-V1 recovery seed");
  if (/^BRAVEFS-SEED-V1E?[\s-]/i.test(text)) {
    const seed = await parseVaultPaperSeed(text);
    const seedMode = sigMode || (/^BRAVEFS-SEED-V1E[\s-]/i.test(text) ? "ed25519" : "hybrid");
    try { return await deriveVaultIdentityFromSeed(seed, { sigMode: seedMode }); }
    finally { seed.fill(0); }
  }
  const parsed = JSON.parse(text);
  let inner = parsed;
  if (parsed?.format === "BRAVEFS-KEY-ENC-1") {
    if (!passphrase) throw new Error("Password required to unlock this key file");
    const ct = base64ToBytes(parsed.sealedB64);
    const pt = await bne2.openSymmetric(ct, { passphrase });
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
      throw new Error("Key file integrity check failed: vaultId mismatch");
    }
    return vk;
  } finally {
    seed.fill(0);
  }
}

// ===========================================================================
// BNE-OBJ: Padded BNE2 Dual-Cipher Content-Addressed Objects
// ===========================================================================

export function packBnob(kind, rawBytes) {
  const payload = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  const bodyLen = 9 + payload.byteLength;
  const paddedLen = Math.max(PADME_MIN_BYTES, bne2.padmeLength(bodyLen));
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
  const key32 = keyBytes ? new Uint8Array(keyBytes) : randomBytes(32);
  if (key32.byteLength !== 32) throw new Error("Object key must be 32 bytes");
  const padded = packBnob(kind, rawBytes);
  try {
    const sealed = await bne2.sealSymmetric(padded, { keyBytes: key32, dualCipher: true });
    const objId = await contentAddressHex(sealed.ciphertext);
    return { objId, key32, keyHex: bytesToHex(key32), ciphertext: sealed.ciphertext, paddedBytes: padded.byteLength };
  } finally {
    padded.fill(0);
  }
}

export async function openObject(ciphertext, keyBytes, { expectedObjId = null, expectedKind = null } = {}) {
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
    pt = await bne2.openSymmetric(ct, { keyBytes: key32 });
    return unpackBnob(pt, expectedKind);
  } finally {
    key32.fill(0);
    pt?.fill(0);
  }
}

export async function putFileObject(store, fileBytes) {
  const bytes = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes);
  const contentHash = await sha256Hex(bytes);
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
    const { bytes } = await openObject(rawCt, entry.key, { expectedObjId: entry.objId, expectedKind: OBJ_KIND_FILE_CHUNK });
    if (Number.isSafeInteger(entry.size) && bytes.byteLength !== entry.size) throw new Error(`File size mismatch for ${entry.name}`);
    if (entry.contentHash && !ctStrEq(await sha256Hex(bytes), entry.contentHash)) throw new Error(`Integrity mismatch for ${entry.name}`);
    return bytes;
  }
  const idx = await openObject(rawCt, entry.key, { expectedObjId: entry.objId, expectedKind: OBJ_KIND_FILE_INDEX });
  const parsed = JSON.parse(DEC.decode(idx.bytes));
  if (parsed?.v !== 1 || !Array.isArray(parsed.chunks) || parsed.chunks.length > MAX_FILE_CHUNKS) {
    throw new Error("Corrupted file chunk index");
  }
  const parts = [];
  let total = 0;
  for (const ch of parsed.chunks) {
    if (!ch || !HEX64_RE.test(ch.objId || "") || !HEX64_RE.test(ch.key || "") || !Number.isSafeInteger(ch.size) || ch.size < 0 || ch.size > FILE_CHUNK_SIZE) {
      throw new Error("Corrupted chunk metadata");
    }
    const chCt = await store.getObj(ch.objId);
    if (!chCt) throw new Error(`Missing file chunk object: ${ch.objId}`);
    const { bytes } = await openObject(chCt, ch.key, { expectedObjId: ch.objId, expectedKind: OBJ_KIND_FILE_CHUNK });
    if (bytes.byteLength !== ch.size) throw new Error("File chunk size mismatch");
    parts.push(bytes);
    total += bytes.byteLength;
  }
  if (Number.isSafeInteger(entry.size) && total !== entry.size) throw new Error(`Chunked file size mismatch for ${entry.name}`);
  const full = new Uint8Array(total);
  for (let i = 0, off = 0; i < parts.length; off += parts[i++].byteLength) full.set(parts[i], off);
  if (entry.contentHash && !ctStrEq(await sha256Hex(full), entry.contentHash)) throw new Error(`Integrity mismatch for ${entry.name}`);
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
  const payload = ENC.encode(JSON.stringify({
    v: 1,
    vaultId,
    name: String(childName),
    writeKey: typeof childDirWriteKey === "string" ? childDirWriteKey : bytesToHex(childDirWriteKey),
  }));
  try {
    const sealed = await bne2.sealSymmetric(payload, { keyBytes: parentDirWriteWrapKey, dualCipher: true });
    return b64UrlEncode(sealed.ciphertext);
  } finally {
    payload.fill(0);
  }
}

export async function unwrapChildWriteKey(parentDirWriteWrapKey, expectedChildName, wrapB64, expectedVaultId) {
  assertVaultIdHex(expectedVaultId, "expectedVaultId");
  const ct = b64UrlDecode(wrapB64);
  const pt = await bne2.openSymmetric(ct, { keyBytes: parentDirWriteWrapKey });
  try {
    const obj = JSON.parse(DEC.decode(pt));
    if (obj?.v !== 1 || typeof obj.vaultId !== "string" || !ctStrEq(obj.vaultId, expectedVaultId) || obj.name !== expectedChildName || typeof obj.writeKey !== "string" || !HEX64_RE.test(obj.writeKey)) {
      throw new Error(`Invalid wrapped directory write key for ${expectedChildName}`);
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
      if (seen.has(e.name)) throw new Error(`Duplicate entry: ${e.name}`);
      seen.add(e.name);
    }
    const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const manifest = { v: 1, format: "BNE-TREE-1", vaultId, entries: sorted };
    const obj = await sealObject(OBJ_KIND_DIR_MANIFEST, ENC.encode(canonicalJson(manifest)), dk.dirReadKey);
    await store.putObj(obj.objId, obj.ciphertext);
    obj.key32.fill(0);
    return { objId: obj.objId, dirReadKeyHex: dk.dirReadKeyHex, dirWriteKeyHex: dk.dirWriteKeyHex, entries: sorted };
  } finally {
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
  }
}

export async function readDirManifest(store, objId, dirReadKey, { expectedVaultId = null } = {}) {
  const rawCt = await store.getObj(objId);
  if (!rawCt) throw new Error(`Missing directory object: ${objId}`);
  const { bytes } = await openObject(rawCt, dirReadKey, { expectedObjId: objId, expectedKind: OBJ_KIND_DIR_MANIFEST });
  const parsed = JSON.parse(DEC.decode(bytes));
  if (parsed?.v !== 1 || parsed?.format !== "BNE-TREE-1" || typeof parsed?.vaultId !== "string" || !HEX64_RE.test(parsed.vaultId) || !Array.isArray(parsed.entries)) {
    throw new Error("Corrupted directory manifest");
  }
  if (expectedVaultId && !ctStrEq(parsed.vaultId, expectedVaultId)) {
    throw new Error("Directory manifest vaultId mismatch (cross-vault graft rejected)");
  }
  const seen = new Set();
  for (const e of parsed.entries) {
    if (!e || typeof e !== "object") throw new Error("Malformed directory entry");
    assertVaultSegment(e.name);
    if (seen.has(e.name)) throw new Error(`Duplicate directory entry: ${e.name}`);
    seen.add(e.name);
    if (e.kind === "file") {
      if (!HEX64_RE.test(e.objId || "") || !HEX64_RE.test(e.key || "") || !Number.isSafeInteger(e.size) || e.size < 0) {
        throw new Error(`Corrupted file entry: ${e.name}`);
      }
    } else if (e.kind === "dir") {
      if (!HEX64_RE.test(e.objId || "") || !HEX64_RE.test(e.readKey || "") || typeof e.writeKeyWrap !== "string" || !e.writeKeyWrap) {
        throw new Error(`Corrupted folder entry: ${e.name}`);
      }
    } else {
      throw new Error(`Unsupported entry kind: ${e.kind}`);
    }
  }
  return parsed;
}

async function computeLogicalTreeDigest(store, objId, dirReadKey, { vaultId, verifyFiles = false } = {}) {
  assertVaultIdHex(vaultId, "vaultId");
  const manifest = await readDirManifest(store, objId, dirReadKey, { expectedVaultId: vaultId });
  const rows = [];
  for (const e of manifest.entries) {
    if (e.kind === "file") {
      if (verifyFiles) {
        const pt = await getFileObject(store, e);
        pt.fill(0);
      }
      rows.push(["F", e.name, e.objId, e.size, e.contentHash || ""]);
    } else if (e.kind === "dir") {
      const childDigest = await computeLogicalTreeDigest(store, e.objId, e.readKey, { vaultId, verifyFiles });
      rows.push(["D", e.name, e.objId, childDigest]);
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
  { rootObjId, rootDirWriteKey, parentSnapIds = [], seq = 0, deviceId = "browser", authorNote = "", timestamp = new Date().toISOString(), sigMode = null, revokedLeaseIds = null, revokedSubtrees = null, discardedProposalIds = null }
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
      deviceId: String(deviceId || "browser").slice(0, 64),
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
    return { snapId, snap: fullSnap, meta: metaPayload };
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
  if (!ctStrEq(actualId, snapId)) throw new Error(`Snapshot tamper detected at ${snapId}`);
  const snap = JSON.parse(DEC.decode(raw));
  if (snap?.v !== 1 || snap?.format !== "BNE-SNAP-1") throw new Error(`Malformed snapshot at ${snapId}`);
  if (!HEX64_RE.test(snap.vaultId || "") || !HEX64_RE.test(snap.rootObjId || "") || !HEX64_RE.test(snap.treeHash || "") || !HEX64_RE.test(snap.metaObjId || "") || !Number.isSafeInteger(snap.seq) || snap.seq < 0 || !Array.isArray(snap.parentSnapIds) || snap.parentSnapIds.length > 16) {
    throw new Error(`Malformed snapshot header at ${snapId}`);
  }
  const seenParents = new Set();
  for (const pid of snap.parentSnapIds) {
    if (!HEX64_RE.test(pid || "") || pid === snapId || seenParents.has(pid)) throw new Error(`Invalid parentSnapIds at ${snapId}`);
    seenParents.add(pid);
  }
  if (vaultKey && !ctStrEq(snap.vaultId, vaultKey.vaultId)) throw new Error(`Snapshot vaultId mismatch at ${snapId}`);

  const { sig, ...unsigned } = snap;
  const transcript = concatBytes(
    ENC.encode(`BNE-SNAP-SIG-V1\0${unsigned.vaultId}\0`),
    ENC.encode(canonicalJson(unsigned))
  );

  if (snap.kind === "commit") {
    if (snap.signer?.role !== "owner") throw new Error(`Commit ${snapId} not signed by owner`);
    if (vaultKey) {
      if (!ctStrEq(snap.signer.edPubHex, vaultKey.ownerEdPubHex)) throw new Error(`Untrusted signer on ${snapId}`);
      if (vaultKey.sigMode === "hybrid" && !allowClassicalOnly && snap.sigAlg !== "Ed25519+SLH-DSA-SHAKE-256f") {
        throw new Error(`PQ signature downgrade rejected on ${snapId}`);
      }
      if (snap.sigAlg === "Ed25519+SLH-DSA-SHAKE-256f" && !ctStrEq(snap.signer.slhPubHex, vaultKey.ownerSlhPubHex)) {
        throw new Error(`Untrusted SLH-DSA signer on ${snapId}`);
      }
    }
    const ok = await verifyHybridBytes(transcript, { sigAlg: snap.sigAlg, edPubHex: snap.signer.edPubHex, slhPubHex: snap.signer.slhPubHex || null, sig });
    if (!ok) throw new Error(`Snapshot signature failed at ${snapId}`);

    let meta = null;
    if (vaultKey) {
      const metaCt = await store.getObj(snap.metaObjId);
      if (!metaCt) throw new Error(`Missing snapshot metadata: ${snap.metaObjId}`);
      const { bytes } = await openObject(metaCt, vaultKey.vaultMetaKey, { expectedObjId: snap.metaObjId, expectedKind: OBJ_KIND_SNAP_META });
      meta = JSON.parse(DEC.decode(bytes));
      if (!meta || !ctStrEq(meta.vaultId, snap.vaultId) || !HEX64_RE.test(meta.rootDirWriteKeyHex || "")) {
        throw new Error(`Corrupted commit metadata at ${snapId}`);
      }
      if (verifyTree) {
        const dk = await deriveDirKeys(meta.rootDirWriteKeyHex, snap.vaultId);
        try {
          const computed = await computeTreeHash(store, snap.rootObjId, dk.dirReadKey, { vaultId: snap.vaultId, verifyFiles: true });
          if (!ctStrEq(computed, snap.treeHash)) throw new Error(`Snapshot treeHash mismatch at ${snapId}`);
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
    if (snap.sigAlg !== "Ed25519" || snap.seq < 1 || snap.parentSnapIds.length !== 1 || snap.signer?.role !== "lease" || !LEASE_ID_RE.test(snap.signer.leaseId || "")) {
      throw new Error(`Invalid proposal header at ${snapId}`);
    }
    const ok = await verifyHybridBytes(transcript, { sigAlg: "Ed25519", edPubHex: snap.signer.edPubHex, sig });
    if (!ok) throw new Error(`Proposal delegate signature failed at ${snapId}`);

    let meta = null;
    if (vaultKey) {
      const propKey = await deriveLeaseProposalKey(vaultKey.vaultMetaKey, snap.signer.leaseId, snap.vaultId);
      try {
        const metaCt = await store.getObj(snap.metaObjId);
        if (!metaCt) throw new Error(`Missing proposal metadata: ${snap.metaObjId}`);
        const { bytes } = await openObject(metaCt, propKey, { expectedObjId: snap.metaObjId, expectedKind: OBJ_KIND_SNAP_META });
        meta = JSON.parse(DEC.decode(bytes));
      } finally {
        propKey.fill(0);
      }
      if (!meta || !ctStrEq(meta.vaultId, snap.vaultId)) throw new Error(`Proposal metadata vaultId mismatch at ${snapId}`);
      const propTs = typeof meta.timestamp === "string" ? Date.parse(meta.timestamp) : NaN;
      if (!Number.isFinite(propTs)) throw new Error(`Proposal ${snapId} has invalid timestamp`);
      await verifyLeaseAuthBlock(meta.leaseAuth, meta.leaseOwnerSig, { expectedVaultKey: vaultKey, nowMs: propTs, allowClassicalOnly });
      if (meta.leaseAuth.mode !== "propose-rw" || !ctStrEq(meta.leaseAuth.vaultId, snap.vaultId) || !ctStrEq(meta.leaseAuth.leaseId, snap.signer.leaseId) || !ctStrEq(meta.leaseAuth.delegateEdPubHex, snap.signer.edPubHex)) {
        throw new Error(`Proposal ${snapId} lease binding mismatch`);
      }
      const signedScope = normalizeVaultPath(meta.leaseAuth.subtreePath);
      if (typeof meta.subtreePath !== "string" || normalizeVaultPath(meta.subtreePath) !== signedScope || meta.subtreePath !== signedScope) {
        throw new Error(`Proposal ${snapId} subtreePath outside signed lease scope`);
      }
      if (!ctStrEq(meta.baseSnapId, meta.leaseAuth.baseSnapId) || !ctStrEq(meta.baseSubtreeObjId, meta.leaseAuth.subtreeObjId) || !ctStrEq(meta.proposedSubtreeObjId, snap.rootObjId) || !HEX64_RE.test(meta.proposedSubtreeWriteKeyHex || "")) {
        throw new Error(`Proposal ${snapId} base or subtree binding mismatch`);
      }
      if (verifyTree) {
        const dk = await deriveDirKeys(meta.proposedSubtreeWriteKeyHex, snap.vaultId);
        try {
          const computed = await computeTreeHash(store, snap.rootObjId, dk.dirReadKey, { vaultId: snap.vaultId, verifyFiles: true });
          if (!ctStrEq(computed, snap.treeHash)) throw new Error(`Proposal treeHash mismatch at ${snapId}`);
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

export async function verifyVaultDag(store, vaultKey, { headSnapId = null } = {}) {
  const head = headSnapId || (await store.getHead("main"));
  if (!head) throw new Error("Store has no main head snapshot");

  const verified = new Map();
  const headRec = await verifyAndReadSnapshot(store, head, { vaultKey, verifyTree: true, allowProposal: false });
  verified.set(head, headRec);
  const stack = [...(headRec.snap.parentSnapIds || []).map((pid, idx) => ({ id: pid, allowProposal: idx >= 1 }))];
  let genesisCount = headRec.snap.parentSnapIds.length === 0 ? 1 : 0;
  if (headRec.snap.parentSnapIds.length === 0 && headRec.snap.seq !== 0) throw new Error(`Genesis snapshot ${head} must have seq=0`);

  while (stack.length > 0) {
    const item = stack.pop();
    if (verified.has(item.id)) {
      if (!item.allowProposal && verified.get(item.id).snap.kind !== "commit") throw new Error(`Primary commit parent ${item.id} cannot be a proposal`);
      continue;
    }
    const rec = await verifyAndReadSnapshot(store, item.id, { vaultKey, verifyTree: true, allowProposal: item.allowProposal });
    verified.set(item.id, rec);
    const parents = rec.snap.parentSnapIds || [];
    if (rec.snap.kind === "commit" && parents.length === 0) {
      if (rec.snap.seq !== 0) throw new Error(`Genesis snapshot ${item.id} must have seq=0`);
      genesisCount++;
    }
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      if (pid === item.id) throw new Error(`Cycle detected at ${item.id}`);
      const childAllowsProposal = rec.snap.kind === "proposal" ? true : i >= 1;
      if (!verified.has(pid)) stack.push({ id: pid, allowProposal: childAllowsProposal });
      else if (!childAllowsProposal && verified.get(pid).snap.kind !== "commit") throw new Error(`Primary commit parent ${pid} cannot be a proposal`);
    }
  }

  const color = new Map();
  function dfs(nodeId) {
    color.set(nodeId, 1);
    for (const pid of verified.get(nodeId).snap.parentSnapIds || []) {
      const c = color.get(pid) || 0;
      if (c === 1) throw new Error(`Cycle detected in snapshot DAG involving ${nodeId}`);
      if (c === 0) dfs(pid);
    }
    color.set(nodeId, 2);
  }
  dfs(head);

  for (const [id, rec] of verified.entries()) {
    for (let i = 0; i < (rec.snap.parentSnapIds || []).length; i++) {
      const pid = rec.snap.parentSnapIds[i];
      const pRec = verified.get(pid);
      if (!pRec) throw new Error(`Missing parent ${pid}`);
      if (rec.snap.kind === "commit") {
        if (i === 0 && pRec.snap.kind !== "commit") throw new Error(`Commit ${id} primary parent must be a commit`);
        if (pRec.snap.kind === "commit" && rec.snap.seq <= pRec.snap.seq) throw new Error(`Sequence violation at ${id}`);
      } else if (rec.snap.kind === "proposal") {
        if (pRec.snap.kind === "proposal") {
          if (!ctStrEq(pRec.snap.signer.leaseId, rec.snap.signer.leaseId) || rec.snap.seq <= pRec.snap.seq) {
            throw new Error(`Proposal chain violation at ${id}`);
          }
        } else if (!ctStrEq(pid, rec.meta.leaseAuth.baseSnapId)) {
          throw new Error(`Proposal ${id} base mismatch`);
        }
      }
    }
  }
  if (genesisCount === 0) throw new Error("Snapshot DAG does not reach genesis");

  const hybridCount = [...verified.values()].filter((r) => r.snap.sigAlg === "Ed25519+SLH-DSA-SHAKE-256f").length;
  return { ok: true, headSnapId: head, snapshotsVerified: verified.size, hybridPqSignatures: hybridCount, genesisCount, vaultId: vaultKey.vaultId };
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
      if (!seen.has(pid)) queue.push({ id: pid, allowProposal: rec.snap.kind === "proposal" || i >= 1 });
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

export async function verifyLeaseAuthBlock(auth, ownerSig, { expectedVaultKey = null, nowMs = Date.now(), skipExpiry = false, allowClassicalOnly = false } = {}) {
  if (!auth || auth.v !== 1 || auth.format !== "BNE-LEASE-1") throw new Error("Malformed lease token");
  if (auth.mode !== "ro" && auth.mode !== "propose-rw") throw new Error(`Unsupported lease mode: ${auth.mode}`);
  if (!LEASE_ID_RE.test(auth.leaseId || "") || !HEX64_RE.test(auth.vaultId || "") || !HEX64_RE.test(auth.baseSnapId || "") || !HEX64_RE.test(auth.subtreeObjId || "") || !HEX64_RE.test(auth.subtreeReadKey || "") || !HEX64_RE.test(auth.ownerEdPubHex || "") || typeof auth.subtreePath !== "string" || normalizeVaultPath(auth.subtreePath) !== auth.subtreePath) {
    throw new Error("Malformed lease fields");
  }
  if (auth.mode === "propose-rw" && !HEX64_RE.test(auth.delegateEdPubHex || "")) throw new Error("propose-rw lease missing delegate key");
  if (expectedVaultKey) {
    if (!ctStrEq(auth.vaultId, expectedVaultKey.vaultId)) throw new Error("Lease vaultId mismatch");
    if (!ctStrEq(auth.ownerEdPubHex, expectedVaultKey.ownerEdPubHex)) throw new Error("Lease owner key mismatch");
    if (expectedVaultKey.sigMode === "hybrid" && !allowClassicalOnly && auth.sigAlg !== "Ed25519+SLH-DSA-SHAKE-256f") {
      throw new Error("PQ signature downgrade rejected on hybrid lease");
    }
    if (auth.sigAlg === "Ed25519+SLH-DSA-SHAKE-256f" && !ctStrEq(auth.ownerSlhPubHex, expectedVaultKey.ownerSlhPubHex)) {
      throw new Error("Lease SLH-DSA owner key mismatch");
    }
  }
  const transcript = concatBytes(
    ENC.encode(`BNE-LEASE-SIG-V1\0${auth.vaultId}\0`),
    ENC.encode(canonicalJson(auth))
  );
  const ok = await verifyHybridBytes(transcript, { sigAlg: auth.sigAlg, edPubHex: auth.ownerEdPubHex, slhPubHex: auth.ownerSlhPubHex || null, sig: ownerSig });
  if (!ok) throw new Error("Lease owner signature verification failed");
  if (!skipExpiry) {
    const issued = Number(auth.issuedAtMs);
    const expires = Number(auth.expiresAtMs);
    if (!Number.isFinite(nowMs) || !Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued) throw new Error("Invalid lease validity timestamps");
    if (nowMs >= expires) throw new Error(`Lease expired at ${new Date(expires).toISOString()}`);
    if (nowMs < issued - 60_000) throw new Error("Lease is not valid yet");
  }
  return true;
}

export async function mintLease(store, vaultKey, subtreePath, { mode = "ro", ttlSeconds = 7200, label = "", sigMode = null, nowMs = Date.now() } = {}) {
  if (mode !== "ro" && mode !== "propose-rw") throw new Error(`Invalid lease mode: ${mode}`);
  const normSubtree = normalizeVaultPath(subtreePath);
  const head = await store.getHead("main");
  if (!head) throw new Error("File system has no main head snapshot");
  const rec = await verifyAndReadSnapshot(store, head, { vaultKey, allowProposal: false });
  const resolved = await resolveDirWithWriteCap(store, rec.snap.rootObjId, rec.meta.rootDirWriteKeyHex, normSubtree, vaultKey.vaultId);
  if (!resolved) throw new Error(`Folder not found: ${normSubtree}`);

  const leaseId = bytesToHex(randomBytes(16));
  const ttlSec = Math.max(60, Math.floor(Number(ttlSeconds) || 7200));
  const issuedAtMs = Math.floor(nowMs);
  const expiresAtMs = Math.floor(nowMs + ttlSec * 1000);
  const signMode = sigMode || vaultKey.sigMode || "hybrid";

  let delegateEdSeed = null;
  let delegateEdPubHex = null;
  let proposalKeyHex = null;
  if (mode === "propose-rw") {
    delegateEdSeed = randomBytes(32);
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
    ...(mode === "propose-rw" ? { subtreeWriteKey: resolved.dirWriteKeyHex, proposalKey: proposalKeyHex, delegateEdSeedHex: bytesToHex(delegateEdSeed) } : {}),
  };
  delegateEdSeed?.fill(0);
  const token = `BNELEASE1.${b64UrlEncode(ENC.encode(JSON.stringify(envelope)))}`;
  return { token, leaseId, mode, subtreePath: normSubtree, baseSnapId: head, subtreeObjId: resolved.objId, issuedAt: auth.issuedAt, expiresAt: auth.expiresAt, sigAlg };
}

export async function parseAndVerifyLease(tokenStr, { nowMs = Date.now(), expectedVaultKey = null } = {}) {
  const s = String(tokenStr || "").trim();
  if (!s.startsWith("BNELEASE1.")) throw new Error("Invalid lease token (expected BNELEASE1....)");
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
    label: env.auth.label || "",
    assertNotExpired(checkNowMs = Date.now()) {
      if (!Number.isFinite(checkNowMs) || checkNowMs >= env.auth.expiresAtMs) {
        throw new Error(`Lease expired at ${env.auth.expiresAt}`);
      }
    },
    wipe() {
      ctx.subtreeWriteKey = null;
      ctx.workingSubtreeWriteKey = null;
      ctx.proposalKey = null;
      ctx.delegateEdSeedHex = null;
    },
  };

  if (env.auth.mode === "ro") {
    if (env.subtreeWriteKey !== undefined || env.proposalKey !== undefined || env.delegateEdSeedHex !== undefined) {
      throw new Error("Read-only lease must not carry write credentials");
    }
  } else if (env.auth.mode === "propose-rw") {
    if (!HEX64_RE.test(env.subtreeWriteKey || "") || !HEX64_RE.test(env.proposalKey || "") || !HEX64_RE.test(env.delegateEdSeedHex || "")) {
      throw new Error("Propose-edits lease missing write credentials");
    }
    const dk = await deriveDirKeys(env.subtreeWriteKey, env.auth.vaultId);
    const match = ctStrEq(dk.dirReadKeyHex, env.auth.subtreeReadKey);
    dk.dirWriteKey.fill(0); dk.dirReadKey.fill(0); dk.dirWriteWrapKey.fill(0);
    if (!match) throw new Error("Lease write key does not match read key");
    const delSeed = hexToBytes(env.delegateEdSeedHex);
    try {
      const kp = await deriveEd25519KeypairFromSeed(delSeed);
      if (!ctStrEq(bytesToHex(kp.pubBytes), env.auth.delegateEdPubHex)) throw new Error("Lease delegate key mismatch");
    } finally {
      delSeed.fill(0);
    }
    ctx.subtreeWriteKey = env.subtreeWriteKey;
    ctx.proposalKey = env.proposalKey;
    ctx.delegateEdSeedHex = env.delegateEdSeedHex;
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
    try {
      const manifest = await readDirManifest(store, curObjId, dk.dirReadKey, { expectedVaultId: vaultId });
      const entry = manifest.entries.find((e) => e.name === seg);
      if (!entry || entry.kind !== "dir") return null;
      const childWk = await unwrapChildWriteKey(dk.dirWriteWrapKey, entry.name, entry.writeKeyWrap, vaultId);
      curObjId = entry.objId;
      curWriteKeyHex = bytesToHex(childWk);
      childWk.fill(0);
    } finally {
      dk.dirWriteKey.fill(0); dk.dirReadKey.fill(0); dk.dirWriteWrapKey.fill(0);
    }
  }
  const finalDk = await deriveDirKeys(curWriteKeyHex, vaultId);
  const res = { objId: curObjId, dirWriteKeyHex: finalDk.dirWriteKeyHex, dirReadKeyHex: finalDk.dirReadKeyHex };
  finalDk.dirWriteKey.fill(0); finalDk.dirReadKey.fill(0); finalDk.dirWriteWrapKey.fill(0);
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
    if (rawReq === "" || normReq === "/") relPath = "/";
    else if (!isAbs) relPath = normReq;
    else if (scope === "/") relPath = normReq;
    else if (normReq === scope) relPath = "/";
    else if (normReq.startsWith(scope + "/")) relPath = normReq.slice(scope.length);
    else throw new Error(`Access denied: path ${normReq} is outside leased folder ${scope}`);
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
    if (!head) throw new Error("File system has no main head snapshot");
    const rec = await verifyAndReadSnapshot(store, head, { vaultKey: authContext, allowProposal: false });
    const dk = await deriveDirKeys(rec.meta.rootDirWriteKeyHex, authContext.vaultId);
    const readHex = dk.dirReadKeyHex;
    dk.dirWriteKey.fill(0); dk.dirReadKey.fill(0); dk.dirWriteWrapKey.fill(0);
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
  throw new Error("Valid key or lease required");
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
    return { kind: "dir", objId, dirWriteKeyHex: dk.dirWriteKeyHex, dirReadKeyHex: dk.dirReadKeyHex, mtime: Date.now(), tags: [], dirty: false, children };
  } finally {
    dk.dirWriteKey.fill(0); dk.dirReadKey.fill(0); dk.dirWriteWrapKey.fill(0);
  }
}

export function createEmptyDirNode() {
  const wk = randomBytes(32);
  const wkHex = bytesToHex(wk);
  wk.fill(0);
  return { kind: "dir", objId: null, dirWriteKeyHex: wkHex, dirReadKeyHex: null, mtime: Date.now(), tags: [], dirty: true, children: new Map() };
}

function hasDirtyNode(node) {
  if (!node || node.dirty || !node.objId) return true;
  for (const ch of node.children.values()) if (ch.kind === "dir" && hasDirtyNode(ch)) return true;
  return false;
}

function markSubtreeDirtyRecursive(node) {
  if (!node || node.kind !== "dir") return;
  node.dirty = true;
  for (const ch of node.children.values()) if (ch.kind === "dir") markSubtreeDirtyRecursive(ch);
}

export async function persistWritableTree(store, node, vaultId) {
  assertVaultIdHex(vaultId, "vaultId");
  if (!hasDirtyNode(node)) {
    const cleanDk = await deriveDirKeys(node.dirWriteKeyHex, vaultId);
    const out = { objId: node.objId, dirReadKeyHex: cleanDk.dirReadKeyHex, dirWriteKeyHex: cleanDk.dirWriteKeyHex };
    cleanDk.dirWriteKey.fill(0); cleanDk.dirReadKey.fill(0); cleanDk.dirWriteWrapKey.fill(0);
    return out;
  }
  const freshWk = randomBytes(32);
  const dk = await deriveDirKeys(freshWk, vaultId);
  freshWk.fill(0);
  try {
    const entries = [];
    for (const [name, ch] of node.children.entries()) {
      if (ch.kind === "file") {
        entries.push({
          name, kind: "file", objId: ch.objId, key: ch.key, chunked: Boolean(ch.chunked),
          size: ch.size, mtime: ch.mtime || Date.now(), mime: ch.mime || guessMime(name),
          tags: Array.isArray(ch.tags) ? ch.tags : [], contentHash: ch.contentHash,
        });
      } else if (ch.kind === "dir") {
        const sub = await persistWritableTree(store, ch, vaultId);
        const writeKeyWrap = await wrapChildWriteKey(dk.dirWriteWrapKey, name, sub.dirWriteKeyHex, vaultId);
        entries.push({
          name, kind: "dir", objId: sub.objId, readKey: sub.dirReadKeyHex, writeKeyWrap,
          mtime: ch.mtime || Date.now(), tags: Array.isArray(ch.tags) ? ch.tags : [],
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
    dk.dirWriteKey.fill(0); dk.dirReadKey.fill(0); dk.dirWriteWrapKey.fill(0);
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
    if (next.kind !== "dir") throw new Error(`Path component is not a folder: ${seg}`);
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
        throw new Error(`Path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
      }
      const parent = ensureParentDirNode(rootNode, segs, true);
      const name = segs[segs.length - 1];
      const existing = parent.children.get(name);
      if (existing && existing.kind === "dir") throw new Error(`Cannot overwrite folder with file: ${norm}`);
      const stored = await putFileObject(store, m.bytes);
      parent.children.set(name, { name, kind: "file", ...stored, mtime: m.mtime || Date.now(), mime: m.mime || guessMime(name), tags: Array.isArray(m.tags) ? m.tags : [] });
      parent.dirty = true;
      summary.push({ op: "put", path: norm, size: stored.size, objId: stored.objId });
    } else if (m.op === "mkdir") {
      const norm = normalizeVaultPath(m.path);
      const segs = splitVaultPath(norm);
      if (segs.length === 0) continue;
      if (baseDepth + segs.length > MAX_VAULT_PATH_DEPTH) {
        throw new Error(`Path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
      }
      const parent = ensureParentDirNode(rootNode, segs, m.recursive !== false);
      if (!parent) throw new Error(`Parent folder missing for ${norm}`);
      const name = segs[segs.length - 1];
      const existing = parent.children.get(name);
      if (existing) {
        if (existing.kind !== "dir") throw new Error(`A file named "${name}" already exists here.`);
        if (m.strict) throw new Error(`A folder named "${name}" already exists here.`);
      } else {
        parent.children.set(name, createEmptyDirNode());
        parent.dirty = true;
      }
      summary.push({ op: "mkdir", path: norm });
    } else if (m.op === "rm") {
      const norm = normalizeVaultPath(m.path);
      const segs = splitVaultPath(norm);
      if (segs.length === 0) throw new Error("Cannot remove root /");
      const parent = ensureParentDirNode(rootNode, segs, false);
      if (!parent) throw new Error(`Path not found: ${norm}`);
      const name = segs[segs.length - 1];
      const target = parent.children.get(name);
      if (!target) throw new Error(`Path not found: ${norm}`);
      if (target.kind === "dir" && target.children.size > 0 && !m.recursive) throw new Error(`Folder is not empty: ${norm}`);
      parent.children.delete(name);
      parent.dirty = true;
      summary.push({ op: "rm", path: norm });
    } else if (m.op === "mv" || m.op === "cp") {
      const fromNorm = normalizeVaultPath(m.from);
      const toNorm = normalizeVaultPath(m.to);
      if (fromNorm === toNorm) continue;
      const fromSegs = splitVaultPath(fromNorm);
      const toSegs = splitVaultPath(toNorm);
      if (fromSegs.length === 0 || toSegs.length === 0) throw new Error("Cannot move or copy root /");
      if (toNorm.startsWith(fromNorm + "/")) throw new Error("Cannot move or copy folder into itself");
      const srcParent = ensureParentDirNode(rootNode, fromSegs, false);
      const srcName = fromSegs[fromSegs.length - 1];
      const srcNode = srcParent?.children.get(srcName);
      if (!srcNode) throw new Error(`Source not found: ${fromNorm}`);
      if (baseDepth + toSegs.length + subtreeDepth(srcNode) > MAX_VAULT_PATH_DEPTH) {
        throw new Error(`Path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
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
      if (placed.kind === "dir") placed.dirty = true;
      dstParent.children.set(dstName, placed);
      dstParent.dirty = true;
      if (m.op === "mv") {
        srcParent.children.delete(srcName);
        srcParent.dirty = true;
      }
      summary.push({ op: m.op, from: fromNorm, to: toNorm });
    } else {
      throw new Error(`Unsupported operation: ${m.op}`);
    }
  }
  return summary;
}

// ===========================================================================
// High-Level Vault API (Human Owner & Scoped Lease)
// ===========================================================================

export async function initVault(store, vaultKey, { deviceId = "browser", authorNote = "Initialize private file system", sigMode = null } = {}) {
  return withStoreWriteLock(store, async () => {
    const existing = await store.getHead("main");
    if (existing) throw new Error(`File system already initialized at ${existing.slice(0, 12)}`);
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
    return { vaultId: vaultKey.vaultId, headSnapId: snapRes.snapId, rootObjId: rootWritten.objId, sigAlg: snapRes.snap.sigAlg, safetyWords: vaultKey.safetyWords };
  });
}

export async function listPath(store, authContext, vaultPath = "/", { nowMs = Date.now() } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, vaultPath, nowMs);
  const entry = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!entry) throw new Error(`Path not found: ${normalizeVaultPath(vaultPath)}`);
  const fullPrefix = ctx.scopePath === "/" ? ctx.relPath : ctx.relPath === "/" ? ctx.scopePath : joinVaultPath(ctx.scopePath, ctx.relPath);
  if (entry.kind === "file") {
    return [{ name: entry.name, path: fullPrefix, kind: "file", size: entry.size, mtime: entry.mtime, mime: entry.mime, tags: entry.tags || [], objId: entry.objId }];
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

export async function listAllDirs(store, authContext, vaultPath = "/", { nowMs = Date.now() } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, vaultPath, nowMs);
  const start = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!start || start.kind !== "dir") return [ctx.scopePath];
  const baseFull = ctx.scopePath === "/" ? ctx.relPath : ctx.relPath === "/" ? ctx.scopePath : joinVaultPath(ctx.scopePath, ctx.relPath);
  const dirs = [baseFull];
  async function walk(entry, curPath) {
    const manifest = entry.manifest || (await readDirManifest(store, entry.objId, entry.readKey, { expectedVaultId: ctx.vaultId }));
    for (const ch of manifest.entries) {
      if (ch.kind === "dir") {
        const p = joinVaultPath(curPath, ch.name);
        dirs.push(p);
        await walk(ch, p);
      }
    }
  }
  await walk(start, baseFull);
  return dirs;
}

export async function readFile(store, authContext, vaultPath, { nowMs = Date.now() } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, vaultPath, nowMs);
  const entry = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!entry) throw new Error(`File not found: ${normalizeVaultPath(vaultPath)}`);
  if (entry.kind !== "file") throw new Error(`Path is a folder: ${normalizeVaultPath(vaultPath)}`);
  const bytes = await getFileObject(store, entry);
  return { bytes, entry };
}

export async function searchFiles(store, authContext, query, { pathPrefix = "/", matchContent = false, maxResults = 50, nowMs = Date.now() } = {}) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return [];
  const ctx = await resolveAuthRoot(store, authContext, pathPrefix, nowMs);
  const start = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!start) return [];
  const baseFull = ctx.scopePath === "/" ? ctx.relPath : ctx.relPath === "/" ? ctx.scopePath : joinVaultPath(ctx.scopePath, ctx.relPath);
  const matches = [];
  async function walk(entry, curPath) {
    if (matches.length >= maxResults) return;
    if (entry.kind === "file") {
      const nameHit = entry.name.toLowerCase().includes(q) || curPath.toLowerCase().includes(q);
      let snippet = null;
      if (!nameHit && matchContent && entry.size <= 256 * 1024) {
        try {
          const bytes = await getFileObject(store, entry);
          if (!bytes.includes(0)) {
            const text = DEC.decode(bytes);
            const idx = text.toLowerCase().indexOf(q);
            if (idx >= 0) snippet = text.slice(Math.max(0, idx - 32), Math.min(text.length, idx + q.length + 64)).replace(/\s+/g, " ");
          }
        } catch {}
      }
      if (nameHit || snippet !== null) {
        matches.push({ name: entry.name, path: curPath, kind: "file", size: entry.size, mtime: entry.mtime || 0, mime: entry.mime || "", snippet });
      }
      return;
    }
    const manifest = entry.manifest || (await readDirManifest(store, entry.objId, entry.readKey, { expectedVaultId: ctx.vaultId }));
    for (const ch of manifest.entries) {
      if (matches.length >= maxResults) break;
      const p = joinVaultPath(curPath, ch.name);
      if (ch.kind === "dir" && ch.name.toLowerCase().includes(q)) {
        matches.push({ name: ch.name, path: p, kind: "dir", size: 0, mtime: ch.mtime || 0 });
      }
      await walk(ch, p);
    }
  }
  await walk(start, baseFull);
  return matches;
}

export async function commitVaultMutations(store, vaultKey, mutations, { deviceId = "browser", authorNote = "", sigMode = null, extraParents = [] } = {}) {
  return withStoreWriteLock(store, async () => {
    const head = await store.getHead("main");
    if (!head) throw new Error("File system not initialized");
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
    return { snapId: snapRes.snapId, seq: snapRes.snap.seq, rootObjId: persisted.objId, treeHash: snapRes.snap.treeHash, sigAlg: snapRes.snap.sigAlg, operations: ops };
  });
}

export const putFile = (store, vk, vaultPath, bytes, opts = {}) =>
  commitVaultMutations(store, vk, [{ op: "put", path: vaultPath, bytes, mime: opts.mime, mtime: opts.mtime }], opts);

export const makeDir = (store, vk, vaultPath, opts = {}) =>
  commitVaultMutations(store, vk, [{ op: "mkdir", path: vaultPath, recursive: opts.recursive !== false, strict: Boolean(opts.strict) }], opts);

export const removePath = (store, vk, vaultPath, opts = {}) =>
  commitVaultMutations(store, vk, [{ op: "rm", path: vaultPath, recursive: Boolean(opts.recursive) }], opts);

export const movePath = (store, vk, fromPath, toPath, opts = {}) =>
  commitVaultMutations(store, vk, [{ op: "mv", from: fromPath, to: toPath, overwrite: Boolean(opts.overwrite) }], opts);

export const copyPath = (store, vk, fromPath, toPath, opts = {}) =>
  commitVaultMutations(store, vk, [{ op: "cp", from: fromPath, to: toPath, overwrite: Boolean(opts.overwrite) }], opts);

/**
 * Forward-monotonic snapshot restore: verifies target snapshot, copies its tree with fresh rotated
 * epoch directory keys, and commits seq = head.seq + 1 so append-only history stays intact.
 */
export async function restoreSnapshot(store, vaultKey, targetSnapId, { deviceId = "browser", authorNote = "", sigMode = null } = {}) {
  return withStoreWriteLock(store, async () => {
    const head = await store.getHead("main");
    if (!head) throw new Error("File system not initialized");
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
    return { snapId: snapRes.snapId, seq: snapRes.snap.seq, restoredFrom: targetSnapId };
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
  { leaseId = "", leaseToken = "", subtreePath = null, rotateKeys = true, revokeSubtreeEpoch = false, deviceId = "browser", authorNote = "", sigMode = null, nowMs = Date.now() } = {}
) {
  let targetLeaseId = String(leaseId || "").trim().toLowerCase();
  let targetSubtree = subtreePath !== null && subtreePath !== undefined && String(subtreePath).trim() !== ""
    ? normalizeVaultPath(subtreePath)
    : null;

  if (leaseToken) {
    const s = String(leaseToken).trim();
    if (!s.startsWith("BNELEASE1.")) throw new Error("Invalid lease token prefix");
    const env = JSON.parse(DEC.decode(b64UrlDecode(s.slice("BNELEASE1.".length))));
    await verifyLeaseAuthBlock(env.auth, env.sig, { expectedVaultKey: vaultKey, skipExpiry: true });
    targetLeaseId = env.auth.leaseId;
    if (!targetSubtree) targetSubtree = normalizeVaultPath(env.auth.subtreePath);
  }
  if (targetLeaseId && !LEASE_ID_RE.test(targetLeaseId)) {
    throw new Error("Invalid lease ID (expected 32 lowercase hex characters)");
  }
  if (!targetLeaseId && !targetSubtree) {
    throw new Error("Provide a lease ID, lease token, or folder path to revoke");
  }

  return withStoreWriteLock(store, async () => {
    const head = await store.getHead("main");
    if (!head) throw new Error("File system has no main head snapshot");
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

// ===========================================================================
// Scoped Proposals (propose-rw -> proposals -> acceptProposal / discardProposal)
// ===========================================================================

export async function proposeWriteWithLease(store, leaseCtx, mutations, { authorNote = "", nowMs = Date.now() } = {}) {
  return withStoreWriteLock(store, async () => {
    if (!leaseCtx || leaseCtx.kind !== "lease") throw new Error("Valid lease required");
    leaseCtx.assertNotExpired(nowMs);
    if (leaseCtx.mode !== "propose-rw") throw new Error("This lease is read-only");

    const scope = normalizeVaultPath(leaseCtx.subtreePath);
    const scopeDepth = splitVaultPath(scope).length;
    const scopedMutations = mutations.map((m) => {
      const mapPath = (rawP) => {
        const rawStr = rawP === undefined || rawP === null ? "/" : String(rawP);
        const norm = normalizeVaultPath(rawStr);
        const isAbs = rawStr.startsWith("/");
        if (rawStr === "" || norm === "/") return "/";
        if (!isAbs) return norm;
        if (scope === "/") return norm;
        if (norm === scope) return "/";
        if (norm.startsWith(scope + "/")) return norm.slice(scope.length);
        throw new Error(`Access denied: write path ${norm} is outside ${scope}`);
      };
      return (m.op === "mv" || m.op === "cp") ? { ...m, from: mapPath(m.from), to: mapPath(m.to) } : { ...m, path: mapPath(m.path) };
    });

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
      dk.dirWriteKey.fill(0); dk.dirReadKey.fill(0); dk.dirWriteWrapKey.fill(0);
    }

    const timestamp = new Date(nowMs).toISOString();
    const propMeta = {
      v: 1,
      vaultId: leaseCtx.vaultId,
      timestamp,
      authorNote: String(authorNote || `Proposed edit (${leaseCtx.leaseId.slice(0, 8)})`).slice(0, 512),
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
      signer: { role: "lease", edPubHex: leaseCtx.auth.delegateEdPubHex, leaseId: leaseCtx.leaseId },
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
    await store.putProposal(snapId);

    leaseCtx.workingSubtreeObjId = persisted.objId;
    leaseCtx.workingSubtreeWriteKey = persisted.dirWriteKeyHex;
    leaseCtx.workingSubtreeReadKey = persisted.dirReadKeyHex;
    leaseCtx.lastProposalSnapId = snapId;
    leaseCtx._proposalSeq = unsignedSnap.seq;

    return { proposalSnapId: snapId, leaseId: leaseCtx.leaseId, subtreePath: scope, proposedSubtreeObjId: persisted.objId, treeHash, timestamp, operations: propMeta.operations };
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
      if (e.kind === "file") files.set(p, { ...e, fullPath: p });
      else if (e.kind === "dir") { dirs.add(p); await walk(e.objId, e.readKey, p); }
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
    if (!prev) added.push({ path: p, size: entry.size, contentHash: entry.contentHash, entry });
    else if (prev.contentHash !== entry.contentHash) {
      modified.push({ path: p, prevSize: prev.size, size: entry.size, contentHash: entry.contentHash, prevEntry: prev, entry });
    }
  }
  for (const [p, entry] of beforeMap.entries()) {
    if (!afterMap.has(p)) deleted.push({ path: p, size: entry.size, prevEntry: entry });
  }
  added.sort((a, b) => a.path.localeCompare(b.path));
  modified.sort((a, b) => a.path.localeCompare(b.path));
  deleted.sort((a, b) => a.path.localeCompare(b.path));
  return { added, modified, deleted };
}

async function verifyProposalParentChain(store, vaultKey, propRec) {
  const leaseId = propRec.meta.leaseAuth.leaseId;
  const baseSnapId = propRec.meta.leaseAuth.baseSnapId;
  const scope = propRec.meta.leaseAuth.subtreePath;
  const visited = new Set([propRec.snapId]);
  const chain = [];
  let cur = propRec;
  let hops = 0;
  while (true) {
    if (++hops > 1024) throw new Error("Proposal parent chain too deep");
    const parents = cur.snap.parentSnapIds || [];
    if (parents.length !== 1) throw new Error("Proposal must have exactly 1 parent");
    const pid = parents[0];
    if (visited.has(pid)) throw new Error("Cycle detected in proposal chain");
    visited.add(pid);
    if (ctStrEq(pid, baseSnapId)) {
      const baseRec = await verifyAndReadSnapshot(store, baseSnapId, { vaultKey, verifyTree: false, allowProposal: false });
      const baseSub = await resolveDirWithWriteCap(store, baseRec.snap.rootObjId, baseRec.meta.rootDirWriteKeyHex, scope, vaultKey.vaultId);
      if (!baseSub || !ctStrEq(baseSub.objId, propRec.meta.leaseAuth.subtreeObjId)) {
        throw new Error("Proposal base snapshot does not match signed lease");
      }
      return { baseRec, baseSub, chain };
    }
    const parentProp = await verifyAndReadSnapshot(store, pid, { vaultKey, verifyTree: false, allowProposal: true });
    if (parentProp.snap.kind !== "proposal" || !ctStrEq(parentProp.snap.signer.leaseId, leaseId) || cur.snap.seq <= parentProp.snap.seq) {
      throw new Error("Invalid proposal parent lineage");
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
    const rec = await verifyAndReadSnapshot(store, id, { vaultKey, verifyTree: false, allowProposal });
    ids.add(id);
    const parents = rec.snap.parentSnapIds || [];
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      if (!ids.has(pid)) queue.push({ id: pid, allowProposal: rec.snap.kind === "proposal" || i >= 1 });
    }
  }
  return ids;
}

async function readPreviewTextOrNull(store, entry) {
  if (!entry || entry.size > 128 * 1024) return null;
  try {
    const bytes = await getFileObject(store, entry);
    if (bytes.includes(0)) return null;
    return DEC.decode(bytes);
  } catch {
    return null;
  }
}

export async function listProposals(store, vaultKey, { nowMs = Date.now(), includeTextDiffs = false } = {}) {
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
        propFlat = await flattenReadableTree(store, rec.meta.proposedSubtreeObjId, dkProp.dirReadKeyHex, scope, { expectedVaultId: vaultKey.vaultId });
      } finally {
        dkProp.dirWriteKey.fill(0); dkProp.dirReadKey.fill(0); dkProp.dirWriteWrapKey.fill(0);
      }
      const baseFlat = await flattenReadableTree(store, baseSub.objId, baseSub.dirReadKeyHex, scope, { expectedVaultId: vaultKey.vaultId });
      const rawDiff = diffFileMaps(baseFlat.files, propFlat.files);
      const addedDirs = [...propFlat.dirs].filter((d) => d !== scope && !baseFlat.dirs.has(d)).sort();
      const deletedDirs = [...baseFlat.dirs].filter((d) => d !== scope && !propFlat.dirs.has(d)).sort();

      let targetDeletedOnMain = false;
      let concurrentMainChange = false;
      if (headRec) {
        const curSub = await resolveDirWithWriteCap(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, scope, vaultKey.vaultId);
        if (!curSub) targetDeletedOnMain = true;
        else if (curSub.objId !== baseSub.objId) concurrentMainChange = true;
      }
      const leaseRevoked = isLeaseRevokedByMeta(headRec?.meta, rec.meta.leaseAuth);

      const textDiffs = [];
      if (includeTextDiffs) {
        for (const a of rawDiff.added.slice(0, 8)) {
          const after = await readPreviewTextOrNull(store, a.entry);
          if (after !== null) textDiffs.push({ kind: "added", path: a.path, before: "", after });
        }
        for (const m of rawDiff.modified.slice(0, 8)) {
          const before = await readPreviewTextOrNull(store, m.prevEntry);
          const after = await readPreviewTextOrNull(store, m.entry);
          if (before !== null && after !== null) textDiffs.push({ kind: "modified", path: m.path, before, after });
        }
      }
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
        diff: {
          added: rawDiff.added.map(({ path, size, contentHash }) => ({ path, size, contentHash })),
          modified: rawDiff.modified.map(({ path, prevSize, size, contentHash }) => ({ path, prevSize, size, contentHash })),
          deleted: rawDiff.deleted.map(({ path, size }) => ({ path, size })),
          addedDirs,
          deletedDirs,
        },
        textDiffs,
      });
    } catch (err) {
      out.push({ snapId, verified: false, error: err instanceof Error ? err.message : String(err) });
    }
  }
  return out;
}

export async function discardProposal(store, proposalSnapId, vaultKey = null, { deviceId = "browser", sigMode = null } = {}) {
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

export async function acceptProposal(store, vaultKey, proposalSnapId, { deviceId = "browser", authorNote = "", sigMode = null, nowMs = Date.now(), allowExpired = false } = {}) {
  return withStoreWriteLock(store, async () => {
    const propRec = await verifyAndReadSnapshot(store, proposalSnapId, { vaultKey, verifyTree: true, allowProposal: true });
    if (propRec.snap.kind !== "proposal") throw new Error("Snapshot is not a proposal");
    if (!allowExpired && (!Number.isFinite(nowMs) || nowMs >= propRec.meta.leaseAuth.expiresAtMs)) {
      throw new Error(`Proposal lease expired at ${propRec.meta.leaseAuth.expiresAt}`);
    }
    const { baseSub, chain } = await verifyProposalParentChain(store, vaultKey, propRec);

    const head = await store.getHead("main");
    if (!head) throw new Error("File system has no main head snapshot");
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

    const scope = normalizeVaultPath(propRec.meta.leaseAuth.subtreePath);
    const rootTree = await loadWritableTree(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, vaultKey.vaultId);
    const proposedTree = await loadWritableTree(store, propRec.meta.proposedSubtreeObjId, propRec.meta.proposedSubtreeWriteKeyHex, vaultKey.vaultId);
    if (splitVaultPath(scope).length + subtreeDepth(proposedTree) > MAX_VAULT_PATH_DEPTH) {
      throw new Error(`Path exceeds maximum depth (${MAX_VAULT_PATH_DEPTH})`);
    }
    const curSub = await resolveDirWithWriteCap(store, headRec.snap.rootObjId, headRec.meta.rootDirWriteKeyHex, scope, vaultKey.vaultId);
    if (!curSub && scope !== "/") {
      throw new Error(`Leased folder ${scope} was deleted on main; discard proposal or recreate folder first`);
    }

    const acceptedParentProp = chain.find((anc) => mainAncestors.has(anc.snapId)) || null;
    let mergeBaseObjId = baseSub.objId;
    let mergeBaseReadKeyHex = baseSub.dirReadKeyHex;
    if (acceptedParentProp) {
      const dkAnc = await deriveDirKeys(acceptedParentProp.meta.proposedSubtreeWriteKeyHex, vaultKey.vaultId);
      mergeBaseObjId = acceptedParentProp.meta.proposedSubtreeObjId;
      mergeBaseReadKeyHex = dkAnc.dirReadKeyHex;
      dkAnc.dirWriteKey.fill(0); dkAnc.dirReadKey.fill(0); dkAnc.dirWriteWrapKey.fill(0);
    }

    const dkProp = await deriveDirKeys(propRec.meta.proposedSubtreeWriteKeyHex, vaultKey.vaultId);
    let propRelFlat;
    try {
      propRelFlat = await flattenReadableTree(store, propRec.meta.proposedSubtreeObjId, dkProp.dirReadKeyHex, "/", { expectedVaultId: vaultKey.vaultId });
    } finally {
      dkProp.dirWriteKey.fill(0); dkProp.dirReadKey.fill(0); dkProp.dirWriteWrapKey.fill(0);
    }

    let finalRoot;
    if (curSub && head !== propRec.meta.leaseAuth.baseSnapId && curSub.objId !== mergeBaseObjId) {
      const baseFlat = await flattenReadableTree(store, mergeBaseObjId, mergeBaseReadKeyHex, "/", { expectedVaultId: vaultKey.vaultId });
      const curRelFlat = await flattenReadableTree(store, curSub.objId, curSub.dirReadKeyHex, "/", { expectedVaultId: vaultKey.vaultId });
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
              mergedFiles.set(targetP, { ...pr, name: basenamePosix(targetP) });
            } else {
              mergedFiles.set(p, pr);
            }
          }
        }
      }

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
            for (const fp of mergedFiles.keys()) { if (fp.startsWith(pref)) { hasDesc = true; break; } }
            if (!hasDesc) {
              for (const md of mergedDirs) { if (md.startsWith(pref)) { hasDesc = true; break; } }
            }
            if (hasDesc) { mergedDirs.add(d); dirChanged = true; }
          }
        }
      }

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
        mergedFiles.set(conflictP, { ...ent, name: basenamePosix(conflictP) });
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

      if (scope === "/") { finalRoot = mergedTree; markSubtreeDirtyRecursive(finalRoot); }
      else {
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
      markSubtreeDirtyRecursive(proposedTree);
      parent.children.set(segs[segs.length - 1], proposedTree);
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
    return { snapId: snapRes.snapId, acceptedProposal: proposalSnapId, subtreePath: scope, seq: snapRes.snap.seq, sigAlg: snapRes.snap.sigAlg };
  });
}

// ===========================================================================
// Self-Contained Offline Archives (.bravefs BNE2 & .pivault PIVAULT2)
// ===========================================================================

async function packOfflineArchivePayload({ vaultId, headSnapId, subtreePath, exportedAt, files, dirs = [] }) {
  const cleanDirs = [...new Set((dirs || []).map((d) => normalizeVaultPath(d)).filter((d) => d !== "/"))].sort();
  const fileMeta = [];
  for (const f of files) {
    fileMeta.push({
      path: f.path,
      size: f.bytes.byteLength,
      mtime: f.mtime || 0,
      mime: f.mime || "application/octet-stream",
      contentHash: await sha256Hex(f.bytes),
    });
  }
  const meta = {
    v: 1,
    format: "BRAVEFS-OFFLINE-1",
    vaultId,
    headSnapId,
    subtreePath,
    exportedAt,
    ...(cleanDirs.length ? { dirs: cleanDirs } : {}),
    files: fileMeta,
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

async function unpackOfflineArchivePayload(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (b.byteLength < 12) throw new Error("Offline archive truncated");
  for (let i = 0; i < 8; i++) if (b[i] !== OFFLINE_MAGIC[i]) throw new Error("Invalid BRAVEFS-OFFLINE-1 magic");
  const metaLen = u32BE(b, 8);
  if (12 + metaLen > b.byteLength) throw new Error("Corrupted archive metadata length");
  const meta = JSON.parse(DEC.decode(b.subarray(12, 12 + metaLen)));
  if (meta?.v !== 1 || meta?.format !== "BRAVEFS-OFFLINE-1" || !Array.isArray(meta.files) || meta.files.length > MAX_OFFLINE_ARCHIVE_FILES) {
    throw new Error("Unsupported offline archive schema");
  }
  const dirs = [];
  if (Array.isArray(meta.dirs)) {
    if (meta.dirs.length > MAX_OFFLINE_ARCHIVE_FILES) throw new Error("Offline archive folder count exceeds limit");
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
  const seen = new Set();
  for (const f of meta.files) {
    const norm = normalizeVaultPath(f.path);
    if (norm === "/" || seen.has(norm)) throw new Error(`Invalid or duplicate path in archive: ${norm}`);
    seen.add(norm);
    if (!Number.isSafeInteger(f.size) || f.size < 0 || off + f.size > b.byteLength) throw new Error("Corrupted archive framing");
    const bytes = b.slice(off, off + f.size);
    off += f.size;
    if (f.contentHash && !ctStrEq(await sha256Hex(bytes), f.contentHash)) throw new Error(`Archive checksum mismatch on ${norm}`);
    files.push({ path: norm, size: f.size, mtime: f.mtime || 0, mime: f.mime || guessMime(norm), bytes });
  }
  if (off !== b.byteLength) throw new Error("Trailing bytes in archive");
  return { meta, files, dirs };
}

export async function readSubtreeFiles(store, authContext, subtreePath = "/", { maxTotalBytes = Infinity } = {}) {
  const normScope = normalizeVaultPath(subtreePath);
  const ctx = await resolveAuthRoot(store, authContext, normScope);
  const start = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!start || start.kind !== "dir") throw new Error(`Folder not found: ${normScope}`);
  const flat = await flattenReadableTree(store, start.objId, start.readKey, "/", { expectedVaultId: ctx.vaultId });
  const files = [];
  let totalBytes = 0;
  try {
    for (const [relPath, entry] of [...flat.files.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const nextTotal = totalBytes + Number(entry.size || 0);
      if (Number.isFinite(maxTotalBytes) && nextTotal > maxTotalBytes) {
        throw new Error(`Folder exceeds the ${maxTotalBytes} byte limit`);
      }
      const bytes = await getFileObject(store, entry);
      totalBytes += bytes.byteLength;
      if (Number.isFinite(maxTotalBytes) && totalBytes > maxTotalBytes) {
        bytes.fill(0);
        throw new Error(`Folder exceeds the ${maxTotalBytes} byte limit`);
      }
      const cleanRel = relPath.replace(/^\/+/, "");
      files.push({
        path: normScope === "/" ? relPath : joinVaultPath(normScope, cleanRel),
        relPath: cleanRel,
        bytes,
        size: bytes.byteLength,
        mtime: entry.mtime || 0,
        mime: entry.mime || guessMime(cleanRel),
      });
    }
    return {
      vaultId: ctx.vaultId,
      headSnapId: ctx.headSnapId || (authContext.baseSnapId || "0".repeat(64)),
      subtreePath: normScope,
      dirs: [...flat.dirs].sort(),
      files,
      totalBytes,
    };
  } catch (err) {
    for (const f of files) f.bytes?.fill(0);
    throw err;
  }
}

export async function exportSubtreeOffline(store, authContext, { subtreePath = "/", format = "bundle", passphrase = "", argon2Profile = 1 } = {}) {
  const ctx = await resolveAuthRoot(store, authContext, subtreePath);
  const start = await lookupReadEntry(store, ctx.rootObjId, ctx.rootReadKeyHex, ctx.relPath, ctx.vaultId);
  if (!start || start.kind !== "dir") throw new Error(`Folder not found: ${subtreePath}`);
  const flat = await flattenReadableTree(store, start.objId, start.readKey, "/", { expectedVaultId: ctx.vaultId });
  const files = [];
  for (const [relPath, entry] of [...flat.files.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const bytes = await getFileObject(store, entry);
    files.push({ path: relPath, bytes, mtime: entry.mtime, mime: entry.mime });
  }
  const head = ctx.headSnapId || (authContext.baseSnapId || "0".repeat(64));
  const payload = await packOfflineArchivePayload({
    vaultId: ctx.vaultId,
    headSnapId: head,
    subtreePath: normalizeVaultPath(subtreePath),
    exportedAt: new Date().toISOString(),
    files,
    dirs: [...flat.dirs],
  });

  let archiveBytes;
  let unlockCode = null;
  let suite = "";
  try {
    if (format === "pivault") {
      if (authContext?.kind !== "vault-owner") throw new Error("Owner key required for .pivault export");
      const pqId = await authContext.getPqIdentity();
      const enc = await pivault2.pivault2Encrypt(pqId.pubFile, payload, {
        cryptoEngine: engine,
        ...(passphrase ? { pskOptions: { passphrase, argon2Profile } } : {}),
      });
      archiveBytes = enc.sealedBytes;
      suite = `PIVAULT2 5-Family Sovereign (0x${enc.suiteId.toString(16)})`;
    } else {
      const sealed = await bne2.sealSymmetric(payload, {
        offline: true,
        dualCipher: true,
        ...(passphrase ? { passphrase, argon2Profile } : {}),
      });
      archiveBytes = sealed.ciphertext;
      if (sealed.keyBytes) {
        unlockCode = bne2.encodeUnlockCode(sealed.keyBytes);
        sealed.keyBytes.fill(0);
      }
      suite = "BNE2 Flag 0x08 Dual-Cipher (XChaCha20 + AES-256-GCM)";
    }
  } finally {
    payload.fill(0);
  }
  return {
    format,
    suite,
    subtreePath: normalizeVaultPath(subtreePath),
    headSnapId: head,
    fileCount: files.length,
    bytes: archiveBytes.byteLength,
    sha256: await sha256Hex(archiveBytes),
    ...(unlockCode ? { unlockCode } : {}),
    archiveBytes,
  };
}

export function inspectOfflineArchiveHeader(rawBytes) {
  const raw = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (raw.byteLength >= 8 && DEC.decode(raw.subarray(0, 8)) === "PIVAULT2") {
    return { kind: "pivault", needsVaultKey: true, needsPassphrase: pivault2.containerRequiresPsk(raw) };
  }
  if (raw.byteLength >= 66 && DEC.decode(raw.subarray(0, 4)) === "BNE2") {
    const flags = raw[4];
    const hasPass = (flags & bne2.BNE2_FLAG_PASSPHRASE) !== 0;
    const isOffline = (flags & bne2.BNE2_FLAG_OFFLINE) !== 0;
    return { kind: "bne2", needsPassphrase: hasPass, needsUnlockCode: !(isOffline && hasPass) };
  }
  throw new Error("Unrecognized .bravefs archive format");
}

export async function extractOfflineArchive(rawBytes, { vaultKey = null, passphrase = "", unlockCode = "" } = {}) {
  const raw = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  let payload;
  if (raw.byteLength >= 8 && DEC.decode(raw.subarray(0, 8)) === "PIVAULT2") {
    if (!vaultKey) throw new Error("Your .bravefs-key or paper recovery seed is required to open this .pivault archive");
    const pqId = await vaultKey.getPqIdentity();
    const dec = await pivault2.pivault2Decrypt(pqId.secFile, raw, {
      cryptoEngine: engine,
      ...(passphrase ? { pskOptions: { passphrase } } : {}),
    });
    payload = dec.plaintext;
  } else if (raw.byteLength >= 4 && DEC.decode(raw.subarray(0, 4)) === "BNE2") {
    const keyBytes = unlockCode ? decodeCrockford32(unlockCode, 32) : null;
    try {
      payload = await bne2.openSymmetric(raw, { keyBytes, passphrase });
    } finally {
      keyBytes?.fill(0);
    }
  } else {
    throw new Error("Unrecognized offline archive format");
  }
  const unpacked = await unpackOfflineArchivePayload(payload);
  payload.fill(0);
  if (vaultKey && unpacked.meta.vaultId && !ctStrEq(unpacked.meta.vaultId, vaultKey.vaultId)) {
    throw new Error("Archive vaultId does not match this key");
  }
  return unpacked;
}

// ===========================================================================
// Browser Storage Adapters (MemoryStore, DirectoryHandleStore, FileList loader)
// ===========================================================================

export class MemoryStore {
  constructor() {
    this.kind = "memory";
    this.objects = new Map();
    this.snaps = new Map();
    this.heads = new Map();
    this.proposals = new Set();
    this._deletedProposals = new Set();
  }

  async putObj(id, bytes) {
    assertHex64(id, "object ID");
    const b = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_OBJ_BYTES) throw new Error("Object exceeds 64 MiB cap");
    const actual = await contentAddressHex(b);
    if (!ctStrEq(actual, id)) throw new Error("Object content-address mismatch");
    if (!this.objects.has(id)) this.objects.set(id, b);
    return id;
  }

  async getObj(id) {
    assertHex64(id, "object ID");
    const v = this.objects.get(id);
    return v ? new Uint8Array(v) : null;
  }

  async hasObj(id) { assertHex64(id, "object ID"); return this.objects.has(id); }
  async listObjs() { return [...this.objects.keys()].sort(); }

  async putSnap(id, bytes) {
    assertHex64(id, "snapshot ID");
    const b = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_SNAP_BYTES) throw new Error("Snapshot exceeds 4 MiB cap");
    const actual = await contentAddressHex(b);
    if (!ctStrEq(actual, id)) throw new Error("Snapshot content-address mismatch");
    if (!this.snaps.has(id)) this.snaps.set(id, b);
    return id;
  }

  async getSnap(id) {
    assertHex64(id, "snapshot ID");
    const v = this.snaps.get(id);
    return v ? new Uint8Array(v) : null;
  }

  async hasSnap(id) { assertHex64(id, "snapshot ID"); return this.snaps.has(id); }
  async listSnaps() { return [...this.snaps.keys()].sort(); }

  async getHead(ref = "main") { assertRefName(ref); return this.heads.get(ref) || null; }
  async getHeads() { return Object.fromEntries(this.heads.entries()); }
  async putHead(ref, snapId, opts = {}) {
    assertRefName(ref);
    assertHex64(snapId, "head snapId");
    if (opts && Object.prototype.hasOwnProperty.call(opts, "expectedPrevSnapId")) {
      const cur = this.heads.get(ref) || null;
      const exp = opts.expectedPrevSnapId;
      const matches = exp === null ? cur === null : (typeof exp === "string" && cur !== null && ctStrEq(cur, exp));
      if (!matches) {
        const err = new Error(`Head conflict on ${ref}`);
        err.code = "CAS_CONFLICT";
        throw err;
      }
    }
    this.heads.set(ref, snapId);
    return snapId;
  }

  async putProposal(snapId) { assertHex64(snapId, "proposal snapId"); this._deletedProposals.delete(snapId); this.proposals.add(snapId); return snapId; }
  async listProposals() { return [...this.proposals].sort(); }
  async deleteProposal(snapId) { assertHex64(snapId, "proposal snapId"); this.proposals.delete(snapId); this._deletedProposals.add(snapId); }
  async listDeletedProposals() { return [...this._deletedProposals].sort(); }
  async markProposalDeleted(snapId) { assertHex64(snapId, "proposal snapId"); this.proposals.delete(snapId); this._deletedProposals.add(snapId); }

  async copyToStore(targetStore, { overwrite = false } = {}) {
    if (!overwrite) {
      const existingHead = await targetStore.getHead("main");
      if (existingHead) {
        throw new Error("Selected folder already contains a private file system. Choose an empty folder.");
      }
    }
    for (const [id, bytes] of this.objects.entries()) await targetStore.putObj(id, bytes);
    for (const [id, bytes] of this.snaps.entries()) await targetStore.putSnap(id, bytes);
    for (const [ref, id] of this.heads.entries()) await targetStore.putHead(ref, id);
    for (const id of this.proposals) await targetStore.putProposal(id);
  }

  static async fromFileList(fileList) {
    const store = new MemoryStore();
    for (const f of Array.from(fileList || [])) {
      const rel = String(f.webkitRelativePath || f.name || "").replace(/\\/g, "/");
      const parts = rel.split("/").filter(Boolean);
      if (parts.length !== 3) continue;
      const sub = parts[1];
      const name = parts[2];
      if (sub === "objects" && name.endsWith(".obj") && HEX64_RE.test(name.slice(0, -4))) {
        const bytes = new Uint8Array(await f.arrayBuffer());
        await store.putObj(name.slice(0, -4), bytes);
      } else if (sub === "snaps" && name.endsWith(".snap") && HEX64_RE.test(name.slice(0, -5))) {
        const bytes = new Uint8Array(await f.arrayBuffer());
        await store.putSnap(name.slice(0, -5), bytes);
      } else if (sub === "heads" && REF_NAME_RE.test(name)) {
        const txt = (await f.text()).trim();
        if (HEX64_RE.test(txt)) await store.putHead(name, txt);
      } else if (sub === "proposals" && HEX64_RE.test(name)) {
        await store.putProposal(name);
      }
    }
    return store;
  }
}

export class DirectoryHandleStore {
  constructor(dirHandle, { readOnly = false } = {}) {
    this.kind = "directory-handle";
    this.dirHandle = dirHandle;
    this.name = dirHandle?.name || "folder";
    this.readOnly = readOnly;
    this._deletedProposals = new Set();
  }

  async _sub(name, create = false) {
    return this.dirHandle.getDirectoryHandle(name, { create: create && !this.readOnly });
  }

  async _writeFile(subName, fileName, bytes) {
    if (this.readOnly) throw new Error("Folder is open read-only");
    const sub = await this._sub(subName, true);
    const fh = await sub.getFileHandle(fileName, { create: true });
    const w = await fh.createWritable();
    try {
      await w.write(bytes);
      await w.close();
    } catch (e) {
      try { await w.abort(); } catch {}
      throw e;
    }
  }

  async _hasFile(subName, fileName) {
    try {
      const sub = await this._sub(subName, false);
      await sub.getFileHandle(fileName, { create: false });
      return true;
    } catch {
      return false;
    }
  }

  async _readFile(subName, fileName, maxBytes = MAX_CAS_OBJ_BYTES) {
    let fh;
    try {
      const sub = await this._sub(subName, false);
      fh = await sub.getFileHandle(fileName, { create: false });
    } catch {
      return null;
    }
    const file = await fh.getFile();
    if (Number(file.size || 0) > maxBytes) {
      throw new Error(`Stored file ${fileName} exceeds maximum size limit (${maxBytes} bytes)`);
    }
    return new Uint8Array(await file.arrayBuffer());
  }

  async putObj(id, bytes) {
    assertHex64(id, "object ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_OBJ_BYTES) throw new Error("Object exceeds 64 MiB cap");
    const actual = await contentAddressHex(b);
    if (!ctStrEq(actual, id)) throw new Error("Object content-address mismatch");
    if (!(await this.hasObj(id))) await this._writeFile("objects", `${id}.obj`, b);
    return id;
  }

  async getObj(id) { assertHex64(id, "object ID"); return this._readFile("objects", `${id}.obj`, MAX_CAS_OBJ_BYTES); }
  async hasObj(id) { assertHex64(id, "object ID"); return this._hasFile("objects", `${id}.obj`); }
  async listObjs() {
    try {
      const sub = await this._sub("objects", false);
      const out = [];
      for await (const [name, h] of sub.entries()) {
        if (h.kind === "file" && name.endsWith(".obj") && HEX64_RE.test(name.slice(0, -4))) out.push(name.slice(0, -4));
      }
      return out.sort();
    } catch { return []; }
  }

  async putSnap(id, bytes) {
    assertHex64(id, "snapshot ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_SNAP_BYTES) throw new Error("Snapshot exceeds 4 MiB cap");
    const actual = await contentAddressHex(b);
    if (!ctStrEq(actual, id)) throw new Error("Snapshot content-address mismatch");
    if (!(await this.hasSnap(id))) await this._writeFile("snaps", `${id}.snap`, b);
    return id;
  }

  async getSnap(id) { assertHex64(id, "snapshot ID"); return this._readFile("snaps", `${id}.snap`, MAX_CAS_SNAP_BYTES); }
  async hasSnap(id) { assertHex64(id, "snapshot ID"); return this._hasFile("snaps", `${id}.snap`); }
  async listSnaps() {
    try {
      const sub = await this._sub("snaps", false);
      const out = [];
      for await (const [name, h] of sub.entries()) {
        if (h.kind === "file" && name.endsWith(".snap") && HEX64_RE.test(name.slice(0, -5))) out.push(name.slice(0, -5));
      }
      return out.sort();
    } catch { return []; }
  }

  async getHead(ref = "main") {
    assertRefName(ref);
    const b = await this._readFile("heads", ref, 1024);
    if (!b) return null;
    const s = DEC.decode(b).trim();
    return HEX64_RE.test(s) ? s : null;
  }

  async getHeads() {
    const out = {};
    try {
      const sub = await this._sub("heads", false);
      for await (const [name, h] of sub.entries()) {
        if (h.kind === "file" && REF_NAME_RE.test(name)) {
          const id = await this.getHead(name);
          if (id) out[name] = id;
        }
      }
    } catch {}
    return out;
  }

  async putHead(ref, snapId, opts = {}) {
    assertRefName(ref);
    assertHex64(snapId, "head snapId");
    if (opts && Object.prototype.hasOwnProperty.call(opts, "expectedPrevSnapId")) {
      const cur = await this.getHead(ref);
      const exp = opts.expectedPrevSnapId;
      const matches = exp === null ? cur === null : (typeof exp === "string" && cur !== null && ctStrEq(cur, exp));
      if (!matches) {
        const err = new Error(`Head conflict on ${ref}`);
        err.code = "CAS_CONFLICT";
        throw err;
      }
    }
    await this._writeFile("heads", ref, ENC.encode(snapId + "\n"));
    return snapId;
  }

  async putProposal(snapId) {
    assertHex64(snapId, "proposal snapId");
    this._deletedProposals.delete(snapId);
    try {
      const sub = await this._sub("proposals", false);
      await sub.removeEntry(`${snapId}.deleted`);
    } catch {}
    await this._writeFile("proposals", snapId, ENC.encode(snapId + "\n"));
    return snapId;
  }

  async listProposals() {
    try {
      const sub = await this._sub("proposals", false);
      const out = [];
      for await (const [name, h] of sub.entries()) {
        if (h.kind === "file" && HEX64_RE.test(name)) out.push(name);
      }
      return out.sort();
    } catch { return []; }
  }

  async deleteProposal(snapId) {
    assertHex64(snapId, "proposal snapId");
    if (this.readOnly) throw new Error("Folder is open read-only");
    this._deletedProposals.add(snapId);
    try {
      const sub = await this._sub("proposals", false);
      await sub.removeEntry(snapId);
    } catch {}
    try {
      await this._writeFile("proposals", `${snapId}.deleted`, ENC.encode(snapId + "\n"));
    } catch {}
  }

  async listDeletedProposals() {
    const out = new Set(this._deletedProposals);
    try {
      const sub = await this._sub("proposals", false);
      for await (const [name, h] of sub.entries()) {
        if (h.kind === "file" && name.endsWith(".deleted") && HEX64_RE.test(name.slice(0, -8))) {
          out.add(name.slice(0, -8));
        }
      }
    } catch {}
    return [...out].sort();
  }

  async markProposalDeleted(snapId) {
    assertHex64(snapId, "proposal snapId");
    this._deletedProposals.add(snapId);
    if (!this.readOnly) {
      await this.deleteProposal(snapId);
    }
  }
}

// ===========================================================================
// Persistent Browser IndexedDB Store (Encrypted CAS objects & signed heads only;
// keys are NEVER stored in IndexedDB)
// ===========================================================================

const IDB_NAME = "bravefs-browser-v1";
const IDB_VERSION = 1;
const IDB_STORES = ["slots", "objects", "snaps", "heads", "proposals", "deletedProposals"];

export function isIndexedDbAvailable() {
  try {
    return typeof indexedDB !== "undefined" && typeof indexedDB.open === "function";
  } catch {
    return false;
  }
}

function openBraveFsDb() {
  return new Promise((resolve, reject) => {
    if (!isIndexedDbAvailable()) {
      reject(new Error("Browser IndexedDB storage is unavailable"));
      return;
    }
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      for (const s of IDB_STORES) {
        if (!db.objectStoreNames.contains(s)) db.createObjectStore(s);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Could not open browser storage"));
  });
}

function idbReq(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Browser storage request failed"));
  });
}

function idbTxDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("Browser storage transaction failed"));
    tx.onabort = () => reject(tx.error || new Error("Browser storage transaction aborted"));
  });
}

function makeSlotId() {
  const b = randomBytes(12);
  return bytesToHex(b);
}

export class IndexedDbStore {
  constructor(slotId = makeSlotId(), { name = "Private folders" } = {}) {
    if (!/^[0-9a-f]{8,64}$/.test(String(slotId || ""))) {
      throw new Error("Invalid browser storage slot ID");
    }
    this.kind = "indexeddb";
    this.slotId = String(slotId);
    this.name = String(name || "Private folders").slice(0, 64);
    this.readOnly = false;
    this._prefix = `${this.slotId}:`;
  }

  _k(id) {
    return this._prefix + id;
  }

  async _touchSlot(db) {
    const tx = db.transaction("slots", "readwrite");
    tx.objectStore("slots").put({ slotId: this.slotId, name: this.name, updatedAt: new Date().toISOString() }, this.slotId);
    await idbTxDone(tx);
  }

  async setName(name) {
    this.name = String(name || "Private folders").slice(0, 64);
    const db = await openBraveFsDb();
    try {
      await this._touchSlot(db);
    } finally {
      db.close();
    }
  }

  static async listSavedVaults() {
    if (!isIndexedDbAvailable()) return [];
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(["slots", "heads"], "readonly");
      const slotVals = await idbReq(tx.objectStore("slots").getAll());
      const out = [];
      for (const s of slotVals || []) {
        if (!s?.slotId) continue;
        const head = await idbReq(tx.objectStore("heads").get(`${s.slotId}:main`));
        if (head && HEX64_RE.test(String(head))) {
          out.push({ slotId: s.slotId, name: s.name || "Private folders", updatedAt: s.updatedAt || "" });
        }
      }
      out.sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
      return out;
    } finally {
      db.close();
    }
  }

  static async deleteSavedVault(slotId) {
    if (!isIndexedDbAvailable() || !/^[0-9a-f]{8,64}$/.test(String(slotId || ""))) return;
    const prefix = `${slotId}:`;
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(IDB_STORES, "readwrite");
      tx.objectStore("slots").delete(slotId);
      for (const storeName of ["objects", "snaps", "heads", "proposals", "deletedProposals"]) {
        const os = tx.objectStore(storeName);
        const keys = await idbReq(os.getAllKeys());
        for (const k of keys || []) {
          if (typeof k === "string" && k.startsWith(prefix)) os.delete(k);
        }
      }
      await idbTxDone(tx);
    } finally {
      db.close();
    }
  }

  async _listPrefixKeys(storeName) {
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(storeName, "readonly");
      const keys = await idbReq(tx.objectStore(storeName).getAllKeys());
      const out = [];
      for (const k of keys || []) {
        if (typeof k === "string" && k.startsWith(this._prefix)) {
          out.push(k.slice(this._prefix.length));
        }
      }
      return out.sort();
    } finally {
      db.close();
    }
  }

  async putObj(id, bytes) {
    assertHex64(id, "object ID");
    const b = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_OBJ_BYTES) throw new Error("Object exceeds 64 MiB cap");
    const actual = await contentAddressHex(b);
    if (!ctStrEq(actual, id)) throw new Error("Object content-address mismatch");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(["objects", "slots"], "readwrite");
      const os = tx.objectStore("objects");
      const existing = await idbReq(os.getKey(this._k(id)));
      if (existing === undefined) os.put(b, this._k(id));
      tx.objectStore("slots").put({ slotId: this.slotId, name: this.name, updatedAt: new Date().toISOString() }, this.slotId);
      await idbTxDone(tx);
      return id;
    } finally {
      db.close();
    }
  }

  async getObj(id) {
    assertHex64(id, "object ID");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction("objects", "readonly");
      const val = await idbReq(tx.objectStore("objects").get(this._k(id)));
      return val ? new Uint8Array(val) : null;
    } finally {
      db.close();
    }
  }

  async hasObj(id) {
    assertHex64(id, "object ID");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction("objects", "readonly");
      const k = await idbReq(tx.objectStore("objects").getKey(this._k(id)));
      return k !== undefined;
    } finally {
      db.close();
    }
  }

  async listObjs() { return this._listPrefixKeys("objects"); }

  async putSnap(id, bytes) {
    assertHex64(id, "snapshot ID");
    const b = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_SNAP_BYTES) throw new Error("Snapshot exceeds 4 MiB cap");
    const actual = await contentAddressHex(b);
    if (!ctStrEq(actual, id)) throw new Error("Snapshot content-address mismatch");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(["snaps", "slots"], "readwrite");
      const os = tx.objectStore("snaps");
      const existing = await idbReq(os.getKey(this._k(id)));
      if (existing === undefined) os.put(b, this._k(id));
      tx.objectStore("slots").put({ slotId: this.slotId, name: this.name, updatedAt: new Date().toISOString() }, this.slotId);
      await idbTxDone(tx);
      return id;
    } finally {
      db.close();
    }
  }

  async getSnap(id) {
    assertHex64(id, "snapshot ID");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction("snaps", "readonly");
      const val = await idbReq(tx.objectStore("snaps").get(this._k(id)));
      return val ? new Uint8Array(val) : null;
    } finally {
      db.close();
    }
  }

  async hasSnap(id) {
    assertHex64(id, "snapshot ID");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction("snaps", "readonly");
      const k = await idbReq(tx.objectStore("snaps").getKey(this._k(id)));
      return k !== undefined;
    } finally {
      db.close();
    }
  }

  async listSnaps() { return this._listPrefixKeys("snaps"); }

  async getHead(ref = "main") {
    assertRefName(ref);
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction("heads", "readonly");
      const val = await idbReq(tx.objectStore("heads").get(this._k(ref)));
      return val && HEX64_RE.test(String(val)) ? String(val) : null;
    } finally {
      db.close();
    }
  }

  async getHeads() {
    const refs = await this._listPrefixKeys("heads");
    const out = {};
    for (const r of refs) {
      if (REF_NAME_RE.test(r)) {
        const id = await this.getHead(r);
        if (id) out[r] = id;
      }
    }
    return out;
  }

  async putHead(ref, snapId, opts = {}) {
    assertRefName(ref);
    assertHex64(snapId, "head snapId");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(["heads", "slots"], "readwrite");
      const hs = tx.objectStore("heads");
      if (opts && Object.prototype.hasOwnProperty.call(opts, "expectedPrevSnapId")) {
        const curRaw = await idbReq(hs.get(this._k(ref)));
        const cur = curRaw && HEX64_RE.test(String(curRaw)) ? String(curRaw) : null;
        const exp = opts.expectedPrevSnapId;
        const matches = exp === null ? cur === null : (typeof exp === "string" && cur !== null && ctStrEq(cur, exp));
        if (!matches) {
          const err = new Error(`Head conflict on ${ref}`);
          err.code = "CAS_CONFLICT";
          tx.abort();
          throw err;
        }
      }
      hs.put(snapId, this._k(ref));
      tx.objectStore("slots").put({ slotId: this.slotId, name: this.name, updatedAt: new Date().toISOString() }, this.slotId);
      await idbTxDone(tx);
      return snapId;
    } finally {
      db.close();
    }
  }

  async putProposal(snapId) {
    assertHex64(snapId, "proposal snapId");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(["proposals", "deletedProposals"], "readwrite");
      tx.objectStore("deletedProposals").delete(this._k(snapId));
      tx.objectStore("proposals").put(1, this._k(snapId));
      await idbTxDone(tx);
      return snapId;
    } finally {
      db.close();
    }
  }

  async listProposals() { return this._listPrefixKeys("proposals"); }

  async deleteProposal(snapId) {
    assertHex64(snapId, "proposal snapId");
    const db = await openBraveFsDb();
    try {
      const tx = db.transaction(["proposals", "deletedProposals"], "readwrite");
      tx.objectStore("proposals").delete(this._k(snapId));
      tx.objectStore("deletedProposals").put(1, this._k(snapId));
      await idbTxDone(tx);
    } finally {
      db.close();
    }
  }

  async listDeletedProposals() { return this._listPrefixKeys("deletedProposals"); }
  async markProposalDeleted(snapId) { return this.deleteProposal(snapId); }

  async copyToStore(targetStore, { overwrite = false } = {}) {
    if (!overwrite) {
      const existingHead = await targetStore.getHead("main");
      if (existingHead) {
        throw new Error("Selected folder already contains private folders. Choose an empty folder.");
      }
    }
    for (const id of await this.listObjs()) await targetStore.putObj(id, await this.getObj(id));
    for (const id of await this.listSnaps()) await targetStore.putSnap(id, await this.getSnap(id));
    const heads = await this.getHeads();
    for (const [ref, id] of Object.entries(heads)) await targetStore.putHead(ref, id);
    for (const id of await this.listProposals()) await targetStore.putProposal(id);
  }
}

// ===========================================================================
// Printable Paper Recovery Sheet HTML (Zero external URLs, strict CSP)
// ===========================================================================

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export function buildVaultRecoverySheetHtml({ label, vaultId, safetyWords, paperSeed, createdAt, sigMode = null }) {
  const safeLabel = escapeHtml(label || "Private file system");
  const safeId = escapeHtml(vaultId);
  const safeWords = escapeHtml(safetyWords);
  const safeSeed = escapeHtml(paperSeed);
  const safeDate = escapeHtml(createdAt);
  const resolvedMode = sigMode || (/^BRAVEFS-SEED-V1E[\s-]/i.test(String(paperSeed || "")) ? "ed25519" : "hybrid");
  const sigLabel = resolvedMode === "ed25519"
    ? "Ed25519 + BNE2 Dual-Cipher"
    : "Ed25519 + SLH-DSA-SHAKE-256f + BNE2 Dual-Cipher";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>brave.new Private File System Recovery Sheet</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:36px;background:#ECECEA;color:#0B0B0A;font:14.5px/1.6 "Helvetica Neue",-apple-system,BlinkMacSystemFont,sans-serif}
main{max-width:660px;margin:0 auto;background:#FAFAFA;border:1px solid rgba(11,11,10,.12);border-radius:14px;padding:36px}
h1{margin:0 0 6px;font:400 24px/1.25 "Helvetica Neue",-apple-system,sans-serif;letter-spacing:-.025em}
.sub{margin:0 0 24px;color:#52524F;font-size:13.5px}
.sec{margin:14px 0;padding:15px 18px;border:1px solid rgba(11,11,10,.10);border-radius:10px;background:#FFFFFF}
.lbl{font-size:11.5px;font-weight:500;color:#52524F;margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em}
.mono{font:13px/1.55 ui-monospace,"SF Mono",Menlo,monospace;word-break:break-all;color:#0B0B0A}
.warn{border-color:rgba(154,46,34,.28);background:rgba(154,46,34,.06)}
.warn .lbl{color:#9A2E22}
ol{margin:8px 0 0;padding-left:20px;color:#52524F;font-size:13.5px}
@media print{body{background:#fff;padding:0}main{border:0;padding:12px}}
</style>
</head>
<body>
<main>
  <h1>brave.new · Private File System Recovery Sheet</h1>
  <p class="sub">${safeLabel} · Created ${safeDate} · ${sigLabel}</p>
  <div class="sec"><div class="lbl">File system ID</div><div class="mono">${safeId}</div></div>
  <div class="sec"><div class="lbl">6-word safety phrase</div><div class="mono">${safeWords}</div></div>
  <div class="sec warn"><div class="lbl">Private recovery seed (keep strictly private)</div><div class="mono">${safeSeed}</div></div>
  <div class="sec"><div class="lbl">How to restore your private file system later</div><ol>
    <li>Store this printed page or offline copy somewhere safe. Anyone with this seed can open every folder and file in this file system.</li>
    <li>To unlock in a browser, open brave.new, go to Files, open your encrypted folder, and paste this seed.</li>
    <li>To unlock from the terminal, pass this seed or your .bravefs-key file to brave-cli.mjs fs commands.</li>
    <li>The built-in 4-byte checksum catches typos automatically when restoring.</li>
  </ol></div>
</main>
</body>
</html>
`;
}
