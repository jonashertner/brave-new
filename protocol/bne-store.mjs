/**
 * brave.fs Pluggable Dumb Storage Backends (Zero External Dependencies)
 *
 * Storage holds durability; brave.fs holds secrecy.
 * Every backend stores ONLY opaque 64-hex content-addressed ciphertext objects,
 * opaque 64-hex signed snapshots, and opaque 64-hex head/proposal refs:
 *   - LocalDirStore:      plain directory on disk, NAS, USB drive, or synced folder
 *   - HttpCasStore:       minimal dumb HTTP CAS client (/cas/obj/:hash, /cas/snap/:id, /cas/heads)
 *   - S3CompatibleStore:  zero-dep AWS SigV4 signed adapter for R2 / S3 / B2 / MinIO
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ENC = new TextEncoder();

export const HEX64_RE = /^[0-9a-f]{64}$/;
export const REF_NAME_RE = /^[a-z0-9_-]{1,64}$/;
export const MAX_CAS_OBJ_BYTES = 64 * 1024 * 1024; // 64 MiB hard cap per CAS object
export const MAX_CAS_SNAP_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap per signed snapshot
const MAX_S3_LIST_PAGES = 1000;
const MAX_S3_XML_BYTES = 8 * 1024 * 1024;

let cachedSha3_512 = null;
export async function loadSha3_512(explicit = null) {
  if (typeof explicit === "function") {
    cachedSha3_512 = explicit;
    return explicit;
  }
  if (cachedSha3_512) return cachedSha3_512;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_OFFLINE_ENGINE__?.sha3_512) {
    cachedSha3_512 = globalThis.__BRAVE_NEW_OFFLINE_ENGINE__.sha3_512;
    return cachedSha3_512;
  }
  for (const spec of ["../site/crypto-engine.js", "./crypto-engine.js"]) {
    try {
      const m = await import(spec);
      if (typeof m.sha3_512 === "function") {
        cachedSha3_512 = m.sha3_512;
        return cachedSha3_512;
      }
    } catch {}
  }
  throw new Error("Unable to locate sha3_512 implementation");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function ctStrEq(a, b) {
  const ha = crypto.createHash("sha256").update(String(a ?? ""), "utf8").digest();
  const hb = crypto.createHash("sha256").update(String(b ?? ""), "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function isLoopbackHostname(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

export function assertHttpsOrLoopback(rawUrl, label = "Endpoint") {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error(`${label} requires a valid http(s):// URL`);
  }
  if (u.protocol === "https:") return u;
  if (u.protocol === "http:" && isLoopbackHostname(u.hostname)) return u;
  throw new Error(`Security refusal: ${label} requires https:// for non-loopback host (${u.hostname})`);
}

/**
 * Exact BNE-OBJ / BNE-SNAP content address:
 *   contentAddressHex(bytes) = hex((SHA-512(bytes) XOR SHA3-512(bytes))[0..32))
 */
export async function contentAddressHex(bytes, sha3Fn = null) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const sha3_512 = await loadSha3_512(sha3Fn);
  const hSha2 = new Uint8Array(await crypto.subtle.digest("SHA-512", b));
  const hSha3 = sha3_512(b);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = hSha2[i] ^ hSha3[i];
  return bytesToHex(out);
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

function assertNotSymlinkIfExists(p) {
  try {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink()) {
      throw new Error(`Security refusal: symlink detected in store path (${path.basename(p)})`);
    }
    return st;
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
}

function safeChildFilePath(parentDir, fileName) {
  if (fileName.includes("/") || fileName.includes("\\") || fileName.includes("\0") || fileName === "." || fileName === "..") {
    throw new Error("Invalid store child filename");
  }
  const full = path.resolve(parentDir, fileName);
  if (!full.startsWith(parentDir + path.sep)) {
    throw new Error("Security refusal: store path escaped directory boundary");
  }
  return full;
}

function atomicWriteFile(destPath, data, expectedDir = null) {
  const dir = path.dirname(destPath);
  if (expectedDir && !destPath.startsWith(expectedDir + path.sep)) {
    throw new Error("Security refusal: atomic write target escaped store boundary");
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertNotSymlinkIfExists(dir);
  const existing = assertNotSymlinkIfExists(destPath);
  if (existing && existing.isDirectory()) {
    throw new Error("Security refusal: store file target is a directory");
  }
  const tmp = path.join(dir, `.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`);
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, destPath);
}

// ===========================================================================
// 1. LocalDirStore
// ===========================================================================

export class LocalDirStore {
  constructor(rootDir, { sha3_512 = null } = {}) {
    if (!rootDir || typeof rootDir !== "string" || rootDir.includes("\0")) {
      throw new Error("LocalDirStore requires a valid directory path");
    }
    this.kind = "local";
    this.rootDir = path.resolve(rootDir);
    this.objDir = path.join(this.rootDir, "objects");
    this.snapDir = path.join(this.rootDir, "snaps");
    this.headsDir = path.join(this.rootDir, "heads");
    this.proposalsDir = path.join(this.rootDir, "proposals");
    this._sha3 = sha3_512;
    this._ensureDirs();
  }

  _ensureDirs() {
    assertNotSymlinkIfExists(this.rootDir);
    fs.mkdirSync(this.rootDir, { recursive: true, mode: 0o700 });
    for (const d of [this.objDir, this.snapDir, this.headsDir, this.proposalsDir]) {
      assertNotSymlinkIfExists(d);
      fs.mkdirSync(d, { recursive: true, mode: 0o700 });
      const st = fs.lstatSync(d);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Security refusal: store subdirectory invalid (${path.basename(d)})`);
      }
    }
  }

  async putObj(id, bytes) {
    assertHex64(id, "object ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_OBJ_BYTES) {
      throw new Error(`Object exceeds maximum size (${MAX_CAS_OBJ_BYTES} bytes)`);
    }
    const actual = await contentAddressHex(b, this._sha3);
    if (!ctStrEq(actual, id)) {
      throw new Error(`Object content-address mismatch: expected ${id}, got ${actual}`);
    }
    const p = safeChildFilePath(this.objDir, `${id}.obj`);
    const st = assertNotSymlinkIfExists(p);
    if (!st) atomicWriteFile(p, b, this.objDir);
    return id;
  }

  async getObj(id) {
    assertHex64(id, "object ID");
    const p = safeChildFilePath(this.objDir, `${id}.obj`);
    const st = assertNotSymlinkIfExists(p);
    if (!st || !st.isFile()) return null;
    if (st.size > MAX_CAS_OBJ_BYTES) {
      throw new Error(`Stored object exceeds maximum size (${MAX_CAS_OBJ_BYTES} bytes)`);
    }
    return new Uint8Array(fs.readFileSync(p));
  }

  async hasObj(id) {
    assertHex64(id, "object ID");
    const p = safeChildFilePath(this.objDir, `${id}.obj`);
    const st = assertNotSymlinkIfExists(p);
    return Boolean(st && st.isFile());
  }

  async listObjs() {
    if (!fs.existsSync(this.objDir)) return [];
    assertNotSymlinkIfExists(this.objDir);
    return fs
      .readdirSync(this.objDir, { withFileTypes: true })
      .filter((ent) => ent.isFile() && !ent.isSymbolicLink() && ent.name.endsWith(".obj") && HEX64_RE.test(ent.name.slice(0, -4)))
      .map((ent) => ent.name.slice(0, -4))
      .sort();
  }

  async putSnap(id, bytes) {
    assertHex64(id, "snapshot ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_SNAP_BYTES) {
      throw new Error(`Snapshot exceeds maximum size (${MAX_CAS_SNAP_BYTES} bytes)`);
    }
    const actual = await contentAddressHex(b, this._sha3);
    if (!ctStrEq(actual, id)) {
      throw new Error(`Snapshot content-address mismatch: expected ${id}, got ${actual}`);
    }
    const p = safeChildFilePath(this.snapDir, `${id}.snap`);
    const st = assertNotSymlinkIfExists(p);
    if (!st) atomicWriteFile(p, b, this.snapDir);
    return id;
  }

  async getSnap(id) {
    assertHex64(id, "snapshot ID");
    const p = safeChildFilePath(this.snapDir, `${id}.snap`);
    const st = assertNotSymlinkIfExists(p);
    if (!st || !st.isFile()) return null;
    if (st.size > MAX_CAS_SNAP_BYTES) {
      throw new Error(`Stored snapshot exceeds maximum size (${MAX_CAS_SNAP_BYTES} bytes)`);
    }
    return new Uint8Array(fs.readFileSync(p));
  }

  async hasSnap(id) {
    assertHex64(id, "snapshot ID");
    const p = safeChildFilePath(this.snapDir, `${id}.snap`);
    const st = assertNotSymlinkIfExists(p);
    return Boolean(st && st.isFile());
  }

  async listSnaps() {
    if (!fs.existsSync(this.snapDir)) return [];
    assertNotSymlinkIfExists(this.snapDir);
    return fs
      .readdirSync(this.snapDir, { withFileTypes: true })
      .filter((ent) => ent.isFile() && !ent.isSymbolicLink() && ent.name.endsWith(".snap") && HEX64_RE.test(ent.name.slice(0, -5)))
      .map((ent) => ent.name.slice(0, -5))
      .sort();
  }

  async getHead(ref = "main") {
    assertRefName(ref);
    const p = safeChildFilePath(this.headsDir, ref);
    const st = assertNotSymlinkIfExists(p);
    if (!st || !st.isFile()) return null;
    if (st.size > 256) return null;
    const v = fs.readFileSync(p, "utf8").trim();
    return HEX64_RE.test(v) ? v : null;
  }

  async getHeads() {
    if (!fs.existsSync(this.headsDir)) return {};
    assertNotSymlinkIfExists(this.headsDir);
    const out = {};
    for (const ent of fs.readdirSync(this.headsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (!ent.isFile() || ent.isSymbolicLink() || !REF_NAME_RE.test(ent.name)) continue;
      const p = safeChildFilePath(this.headsDir, ent.name);
      const v = fs.readFileSync(p, "utf8").trim();
      if (HEX64_RE.test(v)) out[ent.name] = v;
    }
    return out;
  }

  async putHead(ref, snapId, opts = {}) {
    assertRefName(ref);
    assertHex64(snapId, "head snapshot ID");
    const p = safeChildFilePath(this.headsDir, ref);
    const lockPath = safeChildFilePath(this.headsDir, `.lock.${ref}`);
    let lockFd = null;
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        lockFd = fs.openSync(lockPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
        fs.writeFileSync(lockFd, `${process.pid}\n`);
        break;
      } catch (err) {
        if (!err || err.code !== "EEXIST") throw err;
        // Clear stale lockfile older than 30 seconds
        try {
          const st = fs.lstatSync(lockPath);
          if (Date.now() - st.mtimeMs > 30_000) fs.rmSync(lockPath, { force: true });
        } catch {}
        await new Promise((r) => setTimeout(r, 10));
      }
    }
    if (lockFd === null) {
      const err = new Error(`CAS head lock timeout on ${ref}`);
      err.code = "CAS_CONFLICT";
      throw err;
    }
    try {
      if (opts && Object.prototype.hasOwnProperty.call(opts, "expectedPrevSnapId")) {
        const cur = await this.getHead(ref);
        const exp = opts.expectedPrevSnapId;
        const matches = exp === null ? cur === null : (typeof exp === "string" && cur !== null && ctStrEq(cur, exp));
        if (!matches) {
          const err = new Error(`CAS head conflict on ${ref}: expected ${exp ?? "null"}, found ${cur ?? "null"}`);
          err.code = "CAS_CONFLICT";
          err.currentHead = cur;
          throw err;
        }
      }
      atomicWriteFile(p, `${snapId}\n`, this.headsDir);
      return snapId;
    } finally {
      try { fs.closeSync(lockFd); } catch {}
      try { fs.rmSync(lockPath, { force: true }); } catch {}
    }
  }

  async putProposal(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    const p = safeChildFilePath(this.proposalsDir, snapId);
    const delMarker = safeChildFilePath(this.proposalsDir, `${snapId}.deleted`);
    fs.rmSync(delMarker, { force: true });
    atomicWriteFile(p, `${snapId}\n`, this.proposalsDir);
    return snapId;
  }

  async listProposals() {
    if (!fs.existsSync(this.proposalsDir)) return [];
    assertNotSymlinkIfExists(this.proposalsDir);
    return fs
      .readdirSync(this.proposalsDir, { withFileTypes: true })
      .filter((ent) => ent.isFile() && !ent.isSymbolicLink() && HEX64_RE.test(ent.name))
      .map((ent) => ent.name)
      .sort();
  }

  async deleteProposal(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    const p = safeChildFilePath(this.proposalsDir, snapId);
    assertNotSymlinkIfExists(p);
    fs.rmSync(p, { force: true });
    const delMarker = safeChildFilePath(this.proposalsDir, `${snapId}.deleted`);
    atomicWriteFile(delMarker, `${snapId}\n`, this.proposalsDir);
  }

  async listDeletedProposals() {
    if (!fs.existsSync(this.proposalsDir)) return [];
    assertNotSymlinkIfExists(this.proposalsDir);
    return fs
      .readdirSync(this.proposalsDir, { withFileTypes: true })
      .filter((ent) => ent.isFile() && !ent.isSymbolicLink() && ent.name.endsWith(".deleted") && HEX64_RE.test(ent.name.slice(0, -8)))
      .map((ent) => ent.name.slice(0, -8))
      .sort();
  }

  async markProposalDeleted(snapId) {
    await this.deleteProposal(snapId);
  }
}

// ===========================================================================
// 2. HttpCasStore (talks to dumb /cas/* endpoint on brave-cli serve)
// ===========================================================================

async function readBoundedResponseBytes(res, maxBytes, label) {
  const cl = Number(res.headers?.get?.("content-length") || 0);
  if (Number.isFinite(cl) && cl > maxBytes) {
    throw new Error(`${label} response exceeds maximum size (${maxBytes} bytes)`);
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.byteLength > maxBytes) {
    throw new Error(`${label} response exceeds maximum size (${maxBytes} bytes)`);
  }
  return bytes;
}

export class HttpCasStore {
  constructor(baseUrl, { token = "", fetchImpl = globalThis.fetch, sha3_512 = null } = {}) {
    assertHttpsOrLoopback(baseUrl, "HttpCasStore");
    this.kind = "http-cas";
    this.baseUrl = String(baseUrl).trim().replace(/\/+$/, "");
    this.token = String(token || "");
    this._fetch = fetchImpl;
    this._sha3 = sha3_512;
    this._deletedProposals = new Set();
  }

  _headers(extra = {}) {
    const h = { ...extra };
    if (this.token) h.Authorization = `Bearer ${this.token}`;
    return h;
  }

  async putObj(id, bytes) {
    assertHex64(id, "object ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_OBJ_BYTES) {
      throw new Error(`Object exceeds maximum size (${MAX_CAS_OBJ_BYTES} bytes)`);
    }
    const actual = await contentAddressHex(b, this._sha3);
    if (!ctStrEq(actual, id)) throw new Error(`Object content-address mismatch: expected ${id}, got ${actual}`);
    const res = await this._fetch(`${this.baseUrl}/cas/obj/${id}`, {
      method: "PUT",
      headers: this._headers({ "Content-Type": "application/octet-stream" }),
      body: b,
    });
    if (!res.ok) throw new Error(`CAS PUT /cas/obj/${id} failed (${res.status}): ${await res.text()}`);
    return id;
  }

  async getObj(id) {
    assertHex64(id, "object ID");
    const res = await this._fetch(`${this.baseUrl}/cas/obj/${id}`, {
      method: "GET",
      headers: this._headers(),
    });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`CAS GET /cas/obj/${id} failed (${res.status})`);
    return readBoundedResponseBytes(res, MAX_CAS_OBJ_BYTES, `CAS object ${id}`);
  }

  async hasObj(id) {
    assertHex64(id, "object ID");
    const res = await this._fetch(`${this.baseUrl}/cas/obj/${id}`, {
      method: "HEAD",
      headers: this._headers(),
    });
    if (res.status === 404) return false;
    if (res.ok) return true;
    throw new Error(`CAS HEAD /cas/obj/${id} failed (${res.status})`);
  }

  async listObjs() {
    const res = await this._fetch(`${this.baseUrl}/cas/objs`, {
      method: "GET",
      headers: this._headers(),
    });
    if (!res.ok) throw new Error(`CAS GET /cas/objs failed (${res.status})`);
    const j = await res.json();
    return Array.isArray(j.objects) ? j.objects.filter((x) => HEX64_RE.test(x)).sort() : [];
  }

  async putSnap(id, bytes) {
    assertHex64(id, "snapshot ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_SNAP_BYTES) {
      throw new Error(`Snapshot exceeds maximum size (${MAX_CAS_SNAP_BYTES} bytes)`);
    }
    const actual = await contentAddressHex(b, this._sha3);
    if (!ctStrEq(actual, id)) throw new Error(`Snapshot content-address mismatch: expected ${id}, got ${actual}`);
    const res = await this._fetch(`${this.baseUrl}/cas/snap/${id}`, {
      method: "PUT",
      headers: this._headers({ "Content-Type": "application/json" }),
      body: b,
    });
    if (!res.ok) throw new Error(`CAS PUT /cas/snap/${id} failed (${res.status}): ${await res.text()}`);
    return id;
  }

  async getSnap(id) {
    assertHex64(id, "snapshot ID");
    const res = await this._fetch(`${this.baseUrl}/cas/snap/${id}`, {
      method: "GET",
      headers: this._headers(),
    });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`CAS GET /cas/snap/${id} failed (${res.status})`);
    return readBoundedResponseBytes(res, MAX_CAS_SNAP_BYTES, `CAS snapshot ${id}`);
  }

  async hasSnap(id) {
    assertHex64(id, "snapshot ID");
    const res = await this._fetch(`${this.baseUrl}/cas/snap/${id}`, {
      method: "HEAD",
      headers: this._headers(),
    });
    if (res.status === 404) return false;
    if (res.ok) return true;
    throw new Error(`CAS HEAD /cas/snap/${id} failed (${res.status})`);
  }

  async listSnaps() {
    const res = await this._fetch(`${this.baseUrl}/cas/snaps`, {
      method: "GET",
      headers: this._headers(),
    });
    if (!res.ok) throw new Error(`CAS GET /cas/snaps failed (${res.status})`);
    const j = await res.json();
    return Array.isArray(j.snaps) ? j.snaps.filter((x) => HEX64_RE.test(x)).sort() : [];
  }

  async getHeads() {
    const res = await this._fetch(`${this.baseUrl}/cas/heads`, {
      method: "GET",
      headers: this._headers(),
    });
    if (!res.ok) throw new Error(`CAS GET /cas/heads failed (${res.status})`);
    const j = await res.json();
    const out = {};
    if (j && typeof j.heads === "object" && j.heads) {
      for (const [k, v] of Object.entries(j.heads)) {
        if (REF_NAME_RE.test(k) && typeof v === "string" && HEX64_RE.test(v)) out[k] = v;
      }
    }
    return out;
  }

  async getHead(ref = "main") {
    assertRefName(ref);
    const heads = await this.getHeads();
    const v = heads[ref];
    return typeof v === "string" && HEX64_RE.test(v) ? v : null;
  }

  async putHead(ref, snapId, opts = {}) {
    assertRefName(ref);
    assertHex64(snapId, "head snapshot ID");
    const bodyObj = { snapId };
    const extraHeaders = { "Content-Type": "application/json" };
    if (opts && Object.prototype.hasOwnProperty.call(opts, "expectedPrevSnapId")) {
      bodyObj.expectedPrevSnapId = opts.expectedPrevSnapId;
      if (opts.expectedPrevSnapId === null) {
        extraHeaders["If-None-Match"] = "*";
      } else if (typeof opts.expectedPrevSnapId === "string" && HEX64_RE.test(opts.expectedPrevSnapId)) {
        extraHeaders["If-Match"] = `"${opts.expectedPrevSnapId}"`;
      }
    }
    const res = await this._fetch(`${this.baseUrl}/cas/heads/${ref}`, {
      method: "PUT",
      headers: this._headers(extraHeaders),
      body: JSON.stringify(bodyObj),
    });
    if (!res.ok) {
      const txt = await res.text();
      const err = new Error(`CAS PUT /cas/heads/${ref} failed (${res.status}): ${txt}`);
      if (res.status === 409) err.code = "CAS_CONFLICT";
      throw err;
    }
    return snapId;
  }

  async putProposal(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    this._deletedProposals.delete(snapId);
    const res = await this._fetch(`${this.baseUrl}/cas/proposals/${snapId}`, {
      method: "PUT",
      headers: this._headers(),
    });
    if (!res.ok) throw new Error(`CAS PUT /cas/proposals/${snapId} failed (${res.status}): ${await res.text()}`);
    return snapId;
  }

  async listProposals() {
    const res = await this._fetch(`${this.baseUrl}/cas/heads`, {
      method: "GET",
      headers: this._headers(),
    });
    if (!res.ok) throw new Error(`CAS GET /cas/heads failed (${res.status})`);
    const j = await res.json();
    if (Array.isArray(j.deletedProposals)) {
      for (const d of j.deletedProposals) {
        if (HEX64_RE.test(d)) this._deletedProposals.add(d);
      }
    }
    return Array.isArray(j.proposals) ? j.proposals.filter((x) => HEX64_RE.test(x)).sort() : [];
  }

  async deleteProposal(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    this._deletedProposals.add(snapId);
    const res = await this._fetch(`${this.baseUrl}/cas/proposals/${snapId}`, {
      method: "DELETE",
      headers: this._headers(),
    });
    if (!res.ok && res.status !== 404) {
      throw new Error(`CAS DELETE /cas/proposals/${snapId} failed (${res.status})`);
    }
  }

  async listDeletedProposals() {
    return [...this._deletedProposals].sort();
  }

  async markProposalDeleted(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    this._deletedProposals.add(snapId);
  }
}

// ===========================================================================
// 3. Zero-Dependency AWS SigV4 Signer & S3CompatibleStore (R2 / S3 / B2 / MinIO)
// ===========================================================================

function sha256HexNode(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function hmacSha256(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

function awsUriEncode(str, encodeSlash = true) {
  let out = "";
  for (const ch of str) {
    if ((ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || ch === "_" || ch === "-" || ch === "~" || ch === ".") {
      out += ch;
    } else if (ch === "/" && !encodeSlash) {
      out += "/";
    } else {
      const bytes = ENC.encode(ch);
      for (let i = 0; i < bytes.length; i++) {
        out += "%" + bytes[i].toString(16).toUpperCase().padStart(2, "0");
      }
    }
  }
  return out;
}

function encodeCanonicalS3Uri(pathname) {
  if (!pathname || pathname === "/") return "/";
  const parts = String(pathname).split("/");
  return parts
    .map((seg) => {
      if (!seg) return "";
      let decoded;
      try {
        decoded = decodeURIComponent(seg);
      } catch {
        throw new Error("Malformed percent-encoding in S3 URI path");
      }
      return awsUriEncode(decoded, true);
    })
    .join("/");
}

function formatAmzDate(date = new Date()) {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

/**
 * Signs an S3-compatible HTTP request with AWS Signature Version 4 (AWS4-HMAC-SHA256).
 */
export function signAwsV4Request({
  method,
  url,
  region = "auto",
  service = "s3",
  accessKeyId,
  secretAccessKey,
  sessionToken = "",
  body = new Uint8Array(0),
  headers = {},
  now = new Date(),
}) {
  const u = new URL(url);
  const { amzDate, dateStamp } = formatAmzDate(now);
  const bodyBuf = body instanceof Uint8Array ? body : typeof body === "string" ? ENC.encode(body) : new Uint8Array(0);
  const payloadHash = sha256HexNode(bodyBuf);

  const canonHeadersMap = new Map();
  for (const [k, v] of Object.entries(headers)) {
    canonHeadersMap.set(k.toLowerCase().trim(), String(v).trim().replace(/\s+/g, " "));
  }
  canonHeadersMap.set("host", u.host);
  canonHeadersMap.set("x-amz-content-sha256", payloadHash);
  canonHeadersMap.set("x-amz-date", amzDate);
  if (sessionToken) canonHeadersMap.set("x-amz-security-token", sessionToken);

  const sortedHeaderKeys = [...canonHeadersMap.keys()].sort();
  const canonicalHeaders = sortedHeaderKeys.map((k) => `${k}:${canonHeadersMap.get(k)}\n`).join("");
  const signedHeaders = sortedHeaderKeys.join(";");

  const queryPairs = [];
  for (const [k, v] of u.searchParams.entries()) {
    queryPairs.push([awsUriEncode(k, true), awsUriEncode(v, true)]);
  }
  queryPairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  const canonicalQuery = queryPairs.map(([k, v]) => `${k}=${v}`).join("&");

  const canonicalUri = encodeCanonicalS3Uri(u.pathname);
  const canonicalRequest = [
    method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256HexNode(canonicalRequest),
  ].join("\n");

  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = hmacSha256(kSigning, stringToSign).toString("hex");

  const outHeaders = { ...headers };
  outHeaders["x-amz-date"] = amzDate;
  outHeaders["x-amz-content-sha256"] = payloadHash;
  if (sessionToken) outHeaders["x-amz-security-token"] = sessionToken;
  outHeaders.Authorization =
    `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return {
    headers: outHeaders,
    signature,
    canonicalRequest,
    stringToSign,
    credentialScope,
    amzDate,
    payloadHash,
  };
}

function unescapeXml(s) {
  return s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function parseS3ListXml(xmlText) {
  if (typeof xmlText !== "string" || xmlText.length > MAX_S3_XML_BYTES) {
    throw new Error("S3 ListObjectsV2 XML response exceeds maximum size");
  }
  if (/<!(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b/i.test(xmlText)) {
    throw new Error("Security refusal: DTD/ENTITY declaration rejected in S3 XML response");
  }
  const keys = [];
  const keyRx = /<Key>([^<]+)<\/Key>/g;
  let m;
  while ((m = keyRx.exec(xmlText)) !== null) {
    keys.push(unescapeXml(m[1]));
  }
  const truncated = /<IsTruncated>\s*true\s*<\/IsTruncated>/i.test(xmlText);
  const tokM = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xmlText);
  return { keys, truncated, nextToken: tokM ? unescapeXml(tokM[1]) : null };
}

function assertSafeBucket(bucket) {
  const b = String(bucket || "").trim().replace(/^\/+|\/+$/g, "");
  if (!b || b.length > 63 || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(b) || b.includes("..")) {
    throw new Error(`Invalid S3 bucket name: ${String(bucket || "")}`);
  }
  return b;
}

function assertSafePrefix(prefix) {
  if (!prefix) return "";
  const raw = String(prefix);
  if (/[\x00-\x1f\x7f]/.test(raw) || raw.includes("\\")) {
    throw new Error("Invalid S3 prefix");
  }
  const segs = raw.replace(/^\/+|\/+$/g, "").split("/").filter(Boolean);
  for (const s of segs) {
    if (s === "." || s === "..") throw new Error("Invalid S3 prefix traversal segment");
  }
  return segs.length ? segs.join("/") + "/" : "";
}

export class S3CompatibleStore {
  constructor({
    endpoint,
    bucket,
    region = "auto",
    accessKeyId,
    secretAccessKey,
    sessionToken = "",
    prefix = "",
    forcePathStyle = true,
    fetchImpl = globalThis.fetch,
    sha3_512 = null,
  }) {
    if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
      throw new Error("S3CompatibleStore requires endpoint, bucket, accessKeyId, and secretAccessKey");
    }
    assertHttpsOrLoopback(endpoint, "S3CompatibleStore");
    this.kind = "s3";
    this.endpoint = String(endpoint).trim().replace(/\/+$/, "");
    this.bucket = assertSafeBucket(bucket);
    this.region = String(region || "auto").trim();
    this.accessKeyId = String(accessKeyId);
    this.secretAccessKey = String(secretAccessKey);
    this.sessionToken = String(sessionToken || "");
    this.prefix = assertSafePrefix(prefix);
    this.forcePathStyle = Boolean(forcePathStyle);
    this._fetch = fetchImpl;
    this._sha3 = sha3_512;
    this._headEtags = new Map();
    this._deletedProposals = new Set();
  }

  _keyUrl(key, query = null) {
    const cleanKey = key ? key.replace(/^\/+/, "") : "";
    const encodedKey = cleanKey
      ? cleanKey.split("/").map((seg) => awsUriEncode(seg, true)).join("/")
      : "";
    let base;
    if (this.forcePathStyle) {
      base = `${this.endpoint}/${awsUriEncode(this.bucket, true)}${encodedKey ? "/" + encodedKey : ""}`;
    } else {
      const u = new URL(this.endpoint);
      u.hostname = `${this.bucket}.${u.hostname}`;
      base = `${u.origin}${encodedKey ? "/" + encodedKey : "/"}`;
    }
    if (!query) return base;
    const qs = new URLSearchParams(query).toString();
    return qs ? `${base}?${qs}` : base;
  }

  async _req(method, key, { body = null, query = null, headers = {} } = {}) {
    const url = this._keyUrl(key, query);
    const bodyBytes = body === null ? new Uint8Array(0) : body instanceof Uint8Array ? body : ENC.encode(String(body));
    const signed = signAwsV4Request({
      method,
      url,
      region: this.region,
      service: "s3",
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      sessionToken: this.sessionToken,
      body: bodyBytes,
      headers,
    });
    return this._fetch(url, {
      method,
      headers: signed.headers,
      ...(method === "PUT" || method === "POST" ? { body: bodyBytes } : {}),
    });
  }

  async _listPrefix(subPrefix) {
    const fullPrefix = `${this.prefix}${subPrefix}`;
    const allKeys = [];
    let token = null;
    for (let page = 0; page < MAX_S3_LIST_PAGES; page++) {
      const query = { "list-type": "2", prefix: fullPrefix };
      if (token) query["continuation-token"] = token;
      const res = await this._req("GET", "", { query });
      if (!res.ok) throw new Error(`S3 LIST ${fullPrefix} failed (${res.status}): ${await res.text()}`);
      const parsed = parseS3ListXml(await res.text());
      for (const k of parsed.keys) {
        if (k.startsWith(fullPrefix)) allKeys.push(k.slice(fullPrefix.length));
      }
      if (!parsed.truncated || !parsed.nextToken) return allKeys.sort();
      token = parsed.nextToken;
    }
    throw new Error(`S3 LIST exceeded maximum pagination limit (${MAX_S3_LIST_PAGES} pages)`);
  }

  async putObj(id, bytes) {
    assertHex64(id, "object ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_OBJ_BYTES) {
      throw new Error(`Object exceeds maximum size (${MAX_CAS_OBJ_BYTES} bytes)`);
    }
    const actual = await contentAddressHex(b, this._sha3);
    if (!ctStrEq(actual, id)) throw new Error(`Object content-address mismatch: expected ${id}, got ${actual}`);
    const res = await this._req("PUT", `${this.prefix}objects/${id}.obj`, {
      body: b,
      headers: { "Content-Type": "application/octet-stream" },
    });
    if (!res.ok) throw new Error(`S3 PUT object ${id} failed (${res.status})`);
    return id;
  }

  async getObj(id) {
    assertHex64(id, "object ID");
    const res = await this._req("GET", `${this.prefix}objects/${id}.obj`);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`S3 GET object ${id} failed (${res.status})`);
    return readBoundedResponseBytes(res, MAX_CAS_OBJ_BYTES, `S3 object ${id}`);
  }

  async hasObj(id) {
    assertHex64(id, "object ID");
    const res = await this._req("HEAD", `${this.prefix}objects/${id}.obj`);
    if (res.status === 404) return false;
    if (res.ok) return true;
    throw new Error(`S3 HEAD object ${id} failed (${res.status})`);
  }

  async listObjs() {
    const rels = await this._listPrefix("objects/");
    return rels.filter((f) => f.endsWith(".obj") && HEX64_RE.test(f.slice(0, -4))).map((f) => f.slice(0, -4));
  }

  async putSnap(id, bytes) {
    assertHex64(id, "snapshot ID");
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength > MAX_CAS_SNAP_BYTES) {
      throw new Error(`Snapshot exceeds maximum size (${MAX_CAS_SNAP_BYTES} bytes)`);
    }
    const actual = await contentAddressHex(b, this._sha3);
    if (!ctStrEq(actual, id)) throw new Error(`Snapshot content-address mismatch: expected ${id}, got ${actual}`);
    const res = await this._req("PUT", `${this.prefix}snaps/${id}.snap`, {
      body: b,
      headers: { "Content-Type": "application/json" },
    });
    if (!res.ok) throw new Error(`S3 PUT snap ${id} failed (${res.status})`);
    return id;
  }

  async getSnap(id) {
    assertHex64(id, "snapshot ID");
    const res = await this._req("GET", `${this.prefix}snaps/${id}.snap`);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`S3 GET snap ${id} failed (${res.status})`);
    return readBoundedResponseBytes(res, MAX_CAS_SNAP_BYTES, `S3 snapshot ${id}`);
  }

  async hasSnap(id) {
    assertHex64(id, "snapshot ID");
    const res = await this._req("HEAD", `${this.prefix}snaps/${id}.snap`);
    if (res.status === 404) return false;
    if (res.ok) return true;
    throw new Error(`S3 HEAD snap ${id} failed (${res.status})`);
  }

  async listSnaps() {
    const rels = await this._listPrefix("snaps/");
    return rels.filter((f) => f.endsWith(".snap") && HEX64_RE.test(f.slice(0, -5))).map((f) => f.slice(0, -5));
  }

  async getHead(ref = "main") {
    assertRefName(ref);
    const res = await this._req("GET", `${this.prefix}heads/${ref}`);
    if (res.status === 404) {
      this._headEtags.delete(ref);
      return null;
    }
    if (!res.ok) throw new Error(`S3 GET head ${ref} failed (${res.status})`);
    const etag = res.headers?.get?.("etag") || "";
    const v = (await res.text()).trim();
    if (!HEX64_RE.test(v)) return null;
    if (etag) this._headEtags.set(ref, { snapId: v, etag });
    return v;
  }

  async getHeads() {
    const refs = await this._listPrefix("heads/");
    const out = {};
    for (const r of refs) {
      if (!REF_NAME_RE.test(r)) continue;
      const v = await this.getHead(r);
      if (v) out[r] = v;
    }
    return out;
  }

  async putHead(ref, snapId, opts = {}) {
    assertRefName(ref);
    assertHex64(snapId, "head snapshot ID");
    const headers = { "Content-Type": "text/plain" };
    if (opts && Object.prototype.hasOwnProperty.call(opts, "expectedPrevSnapId")) {
      const exp = opts.expectedPrevSnapId;
      if (exp === null) {
        headers["If-None-Match"] = "*";
      } else if (typeof exp === "string" && HEX64_RE.test(exp)) {
        const cached = this._headEtags.get(ref);
        const expectedEtag =
          cached && ctStrEq(cached.snapId, exp) && cached.etag
            ? cached.etag
            : `"${crypto.createHash("md5").update(`${exp}\n`).digest("hex")}"`;
        headers["If-Match"] = expectedEtag;
      } else {
        throw new Error(`Invalid expectedPrevSnapId for S3 CAS on ${ref}`);
      }
    }
    const bodyText = `${snapId}\n`;
    const res = await this._req("PUT", `${this.prefix}heads/${ref}`, {
      body: bodyText,
      headers,
    });
    if (res.status === 412 || res.status === 409) {
      const err = new Error(`CAS head conflict on S3 ${ref} (HTTP ${res.status})`);
      err.code = "CAS_CONFLICT";
      throw err;
    }
    if (!res.ok) throw new Error(`S3 PUT head ${ref} failed (${res.status})`);
    const newEtag = res.headers?.get?.("etag") || `"${crypto.createHash("md5").update(bodyText).digest("hex")}"`;
    this._headEtags.set(ref, { snapId, etag: newEtag });
    return snapId;
  }

  async putProposal(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    this._deletedProposals.delete(snapId);
    const res = await this._req("PUT", `${this.prefix}proposals/${snapId}`, {
      body: `${snapId}\n`,
      headers: { "Content-Type": "text/plain" },
    });
    if (!res.ok) throw new Error(`S3 PUT proposal ${snapId} failed (${res.status})`);
    return snapId;
  }

  async listProposals() {
    const rels = await this._listPrefix("proposals/");
    return rels.filter((f) => HEX64_RE.test(f));
  }

  async deleteProposal(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    this._deletedProposals.add(snapId);
    const res = await this._req("DELETE", `${this.prefix}proposals/${snapId}`);
    if (!res.ok && res.status !== 404) throw new Error(`S3 DELETE proposal ${snapId} failed (${res.status})`);
  }

  async listDeletedProposals() {
    return [...this._deletedProposals].sort();
  }

  async markProposalDeleted(snapId) {
    assertHex64(snapId, "proposal snapshot ID");
    this._deletedProposals.add(snapId);
  }
}

/**
 * Opens a VaultStore from a LocalDirStore path, HttpCasStore URL, s3:// URI, or existing store instance.
 */
export function openStore(target, opts = {}) {
  if (target && typeof target === "object" && typeof target.putObj === "function") {
    return target;
  }
  if (target && typeof target === "object" && target.type === "s3") {
    return new S3CompatibleStore({ ...target, ...opts });
  }
  const s = String(target || "").trim();
  if (!s) throw new Error("Store path or URL is required");
  if (/^https?:\/\//i.test(s)) {
    return new HttpCasStore(s, opts);
  }
  if (/^s3:\/\//i.test(s)) {
    const rest = s.slice(5);
    const slash = rest.indexOf("/");
    const bucket = slash >= 0 ? rest.slice(0, slash) : rest;
    const prefix = slash >= 0 ? rest.slice(slash + 1) : "";
    const endpoint = opts.endpoint || process.env.BRAVE_S3_ENDPOINT || process.env.AWS_ENDPOINT_URL || "";
    const accessKeyId = opts.accessKeyId || process.env.BRAVE_S3_ACCESS_KEY_ID || process.env.AWS_ACCESS_KEY_ID || "";
    const secretAccessKey = opts.secretAccessKey || process.env.BRAVE_S3_SECRET_ACCESS_KEY || process.env.AWS_SECRET_ACCESS_KEY || "";
    const region = opts.region || process.env.BRAVE_S3_REGION || process.env.AWS_REGION || "auto";
    const sessionToken = opts.sessionToken || process.env.BRAVE_S3_SESSION_TOKEN || process.env.AWS_SESSION_TOKEN || "";
    return new S3CompatibleStore({ endpoint, bucket, prefix, region, accessKeyId, secretAccessKey, sessionToken, ...opts });
  }
  return new LocalDirStore(s, opts);
}
