import {
  BLOB_HOUR_LIMIT,
  DEFAULT_MAX_DOWNLOADS_TIMED,
  PREKEY_POP_BURST_LIMIT,
  PREKEY_POP_BURST_WINDOW_SEC,
  PUBKEY_HOUR_LIMIT,
  READ_MINUTE_LIMIT,
  VaultBlobDO,
  VaultInboxDO,
  VaultQuotaDO,
} from "./blob-do.ts";
import { VaultDropBoxDO } from "./pubkey-do.ts";
import {
  VERSION,
  buildAgentCard,
  buildCapabilityCard,
  buildLlmsTxt,
  buildOpenApiSpec,
  buildServerCard,
  buildSkillMd,
  handleRemoteMcpRpc,
} from "./agent-docs.ts";
import type { BlobRecord, Env, P2pSignalRecord, PubkeyRecord, QuotaCheckResult } from "./env.ts";

export { VaultBlobDO, VaultDropBoxDO, VaultQuotaDO, VaultInboxDO };

const ENC = new TextEncoder();
const MAX_BLOB_BYTES_DEFAULT = 60 * 1024 * 1024; // 60 MiB wire ceiling (50 MB plaintext + padding + framing)
const MIN_BLOB_BYTES = 87; // Minimum valid BNE2 ciphertext (66 B header + 5 B frame + 16 B GCM tag)
const MIN_PIVAULT_BYTES = 19676; // 19655 B PIVAULT1 header + 5 B frame + 16 B GCM tag
const MIN_PIVAULT2_BYTES = 19742; // 19721 B PIVAULT2 header + 5 B frame + 16 B GCM tag
const MIN_TTL_SECONDS = 300; // 5 minutes
const MAX_TTL_SECONDS = 604800; // 7 days
const DEFAULT_TTL_SECONDS = 86400; // 24 hours
const PUBKEY_TTL_SECONDS = 365 * 86400; // 1 year
const UNBOUNDED_STREAM_CAP = 16 * 1024 * 1024;
const RATE_WINDOW_SECONDS = 3600;

const ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
const P2P_ID_RE = /^p2p_[A-Za-z0-9_-]{16,48}$/;
const MAX_P2P_SIGNAL_BYTES = 32 * 1024;
const MIN_P2P_SIGNAL_BYTES = 28; // 12 B AES-GCM IV + 16 B tag
const P2P_TTL_SECONDS = 600; // 10 minutes

const BNE2_MAGIC = [0x42, 0x4e, 0x45, 0x32]; // "BNE2"
const PIVAULT_MAGIC = [0x50, 0x49, 0x56, 0x41, 0x55, 0x4c, 0x54, 0x31]; // "PIVAULT1"
const PIVAULT2_MAGIC = [0x50, 0x49, 0x56, 0x41, 0x55, 0x4c, 0x54, 0x32]; // "PIVAULT2"
const PIVPUB_MAGIC = [0x50, 0x49, 0x56, 0x50, 0x55, 0x42, 0x30, 0x31]; // "PIVPUB01"
const PIVPUB2_MAGIC = [0x50, 0x49, 0x56, 0x50, 0x55, 0x42, 0x30, 0x32]; // "PIVPUB02"
const PIVSEC_MAGIC = [0x50, 0x49, 0x56, 0x53, 0x45, 0x43, 0x30, 0x31]; // "PIVSEC01"
const PIVSEC2_MAGIC = [0x50, 0x49, 0x56, 0x53, 0x45, 0x43, 0x30, 0x32]; // "PIVSEC02"
const PIVSENC_MAGIC = [0x50, 0x49, 0x56, 0x53, 0x45, 0x4e, 0x43, 0x31]; // "PIVSENC1"
const PIVSENC2_MAGIC = [0x50, 0x49, 0x56, 0x53, 0x45, 0x4e, 0x43, 0x32]; // "PIVSENC2"
const PIVPUB_BYTES = 14007;
const PIVPUB_RAW_BYTES = 13991;
const SUITE_TRIPLE_L5 = 0x0105;
const SUITE_TRIPLE_L5_PSK = 0x0106;
const SUITE_V2_ONLINE = 0x0201;
const SUITE_V2_ARMORED = 0x0202;
const SUITE_V2_BSI384_ONLINE = 0x0203;
const SUITE_V2_BSI384_ARMORED = 0x0204;
const SUITE_V2_4FAM_ONLINE = 0x0207;
const SUITE_V2_4FAM_ARMORED = 0x0208;
const SUITE_V2_5FAM_ONLINE = 0x0209;
const SUITE_V2_5FAM_ARMORED = 0x020a;
const MLKEM_Q = 3329;

const STRICT_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
  "font-src 'self'; connect-src 'self' https://cloudflare-dns.com https://dns.google http://127.0.0.1:* http://localhost:*; manifest-src 'self'; worker-src 'self'; " +
  "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';";

export function getStrictCsp(): string {
  return STRICT_CSP;
}

const DISCOVERY_LINK =
  '</api/openapi.json>; rel="service-desc", </llms.txt>; rel="describedby", </.well-known/agent.json>; rel="https://a2a-protocol.org/rel/agent-card"';
const EARLY_HINTS_LINK = `</styles.css>; rel=preload; as=style; integrity="sha256-NxW2h0T9fuUKuTvQtbdXtW2YxXM6/xzwQxRRHIDSPX0=", </art-seeds.avif>; rel=preload; as=image, ${DISCOVERY_LINK}`;

const INFRA_DOCS: Record<string, { asset: string; contentType: string }> = {
  "/spec/bne2": { asset: "/_docs/BNE2-SPEC.md", contentType: "text/markdown; charset=utf-8" },
  "/spec/pivault2": { asset: "/_docs/PIVAULT2-SPEC.md", contentType: "text/markdown; charset=utf-8" },
  "/spec/bravefs": { asset: "/_docs/BRAVEFS-SPEC.md", contentType: "text/markdown; charset=utf-8" },
  "/spec/agility": { asset: "/_docs/CRYPTO-AGILITY-REGISTRY.md", contentType: "text/markdown; charset=utf-8" },
  "/spec/test-vectors": { asset: "/_docs/bne2-pivault2-golden.json", contentType: "application/json; charset=utf-8" },
  "/proofs": { asset: "/_docs/BraveNewProtocol.lean", contentType: "text/plain; charset=utf-8" },
  "/.well-known/security.txt": { asset: "/.well-known/security.txt", contentType: "text/plain; charset=utf-8" },
};

const HSTS = "max-age=31536000; includeSubDomains; preload";
const PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()";
const NO_INDEX_HEADER: Record<string, string> = { "X-Robots-Tag": "noindex, nofollow, noarchive" };
const ROOT_VARY_HEADER: Record<string, string> = { Vary: "Accept, User-Agent" };
const STATIC_MEDIA_CACHE = "public, max-age=86400, stale-while-revalidate=604800";
const STATIC_MEDIA_PATHS = new Set([
  "/art-seeds.avif",
  "/art-seeds-sm.avif",
  "/art-seeds.webp",
  "/art-seeds-dark.avif",
  "/art-seeds-dark-sm.avif",
  "/art-seeds-dark.webp",
  "/crypto-accel.wasm",
  "/og.jpg",
  "/apple-touch-icon.png",
  "/icon-192.png",
  "/icon-512.png",
  "/favicon.svg",
]);

function withSecurityHeaders(res: Response, extra?: Record<string, string>): Response {
  const headers = new Headers(res.headers);
  headers.set("Content-Security-Policy", STRICT_CSP);
  headers.set("Strict-Transport-Security", HSTS);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", PERMISSIONS_POLICY);
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      headers.set(k, v);
    }
  }
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

function jsonNoStore(
  data: unknown,
  status = 200,
  extra?: Record<string, string>,
  headOnly = false
): Response {
  const res = Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...NO_INDEX_HEADER,
      ...(extra ?? {}),
    },
  });
  if (headOnly) {
    return withSecurityHeaders(new Response(null, { status: res.status, headers: res.headers }));
  }
  return withSecurityHeaders(res);
}

function textResponse(
  body: string,
  contentType: string,
  cacheControl = "no-cache",
  extra?: Record<string, string>,
  headOnly = false
): Response {
  const bytes = ENC.encode(body);
  return withSecurityHeaders(
    new Response(headOnly ? null : bytes, {
      status: 200,
      headers: {
        "Content-Type": contentType,
        "Content-Length": String(bytes.byteLength),
        "Cache-Control": cacheControl,
        ...(extra ?? {}),
      },
    })
  );
}

function hasInvalidBinaryContentType(req: Request): boolean {
  const raw = req.headers.get("content-type");
  if (!raw) return false;
  const media = raw.split(";")[0]?.trim().toLowerCase() ?? "";
  return media !== "" && media !== "application/octet-stream";
}

function isLocalHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]" || h.endsWith(".test");
}

function u16LE(b: Uint8Array, o: number): number {
  return b[o]! | (b[o + 1]! << 8);
}

function u32LE(b: Uint8Array, o: number): number {
  return (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
}

function u32BE(b: Uint8Array, o: number): number {
  return ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function randB64Url(numBytes: number): string {
  const b = crypto.getRandomValues(new Uint8Array(numBytes));
  let bin = "";
  for (let i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function bytesToBase64(b: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < b.length; i += 0x8000) {
    bin += String.fromCharCode(...b.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function extractP2pToken(req: Request): string {
  const hdr = req.headers.get("x-brave-token");
  if (hdr && hdr.trim()) return hdr.trim();
  const auth = req.headers.get("authorization");
  if (auth) {
    const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (m && m[1]?.trim()) return m[1].trim();
  }
  return "";
}

async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const src = typeof data === "string" ? ENC.encode(data) : data;
  const copy = new Uint8Array(src.byteLength);
  copy.set(src);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", copy));
  return toHex(digest);
}

function parsePositiveInt(raw: string | null | undefined, fallback: number): number {
  if (!raw || !/^\d+$/.test(raw)) return fallback;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

function sanitizeLabel(raw: string | null): string {
  if (!raw) return "";
  return raw
    .replace(/[\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, 64);
}

function decodeLabelHeader(headers: Headers): string {
  const raw = headers.get("x-brave-label");
  if (!raw) return "";
  const enc = (headers.get("x-brave-label-encoding") ?? "").trim().toLowerCase();
  if (enc === "uri-utf8") {
    try {
      return sanitizeLabel(decodeURIComponent(raw));
    } catch {
      return sanitizeLabel(raw);
    }
  }
  return sanitizeLabel(raw);
}

function encodeLabelResponseHeaders(label: string): Record<string, string> {
  const clean = sanitizeLabel(label);
  if (!clean) return { "X-Brave-Label": "" };
  if (/[^\x20-\x7e]|%/.test(clean)) {
    return {
      "X-Brave-Label": encodeURIComponent(clean),
      "X-Brave-Label-Encoding": "uri-utf8",
    };
  }
  return { "X-Brave-Label": clean };
}

function matchesMagic(buf: Uint8Array, magic: number[]): boolean {
  if (buf.byteLength < magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    if (buf[i] !== magic[i]) return false;
  }
  return true;
}

/**
 * Validates ONLY the leading public protocol framing header of BNE2 (v2.0 Argon2id
 * and legacy PBKDF2), PIVAULT2 (0x0201/0x0202), or PIVAULT1 (0x0105/0x0106)
 * ciphertexts. Reveals zero plaintext while rejecting raw HTML/EXE/unencrypted file hosting.
 */
export function validateCiphertextHeader(
  head: Uint8Array,
  totalBytes: number
): { valid: true; format: "BNE2" | "PIVAULT2" | "PIVAULT1" } | { valid: false; error: string } {
  if (head.byteLength < 16) {
    return { valid: false, error: "Ciphertext payload is too short" };
  }
  if (matchesMagic(head, BNE2_MAGIC)) {
    if (totalBytes < MIN_BLOB_BYTES) {
      return { valid: false, error: "BNE2 envelope is truncated" };
    }
    const flags = head[4]!;
    const kdfProfile = head[5]!;
    const chunkSize = u32BE(head, 6);
    const iters = u32BE(head, 10);
    if ((flags & ~0x0f) !== 0 || chunkSize < 1 || chunkSize > 16_777_216) {
      return { valid: false, error: "Invalid BNE2 envelope header" };
    }
    const hasPass = (flags & 1) !== 0;
    const useArgon2 = (flags & 4) !== 0;
    if (useArgon2) {
      if (!hasPass || (kdfProfile !== 1 && kdfProfile !== 2) || iters !== 0) {
        return { valid: false, error: "Invalid BNE2 Argon2id header" };
      }
    } else {
      if (kdfProfile !== 0) {
        return { valid: false, error: "Invalid BNE2 envelope header" };
      }
      if (hasPass ? iters < 100_000 || iters > 10_000_000 : iters !== 0) {
        return { valid: false, error: "Invalid BNE2 PBKDF2 parameter" };
      }
    }
    return { valid: true, format: "BNE2" };
  }
  if (matchesMagic(head, PIVAULT2_MAGIC)) {
    if (totalBytes < MIN_PIVAULT2_BYTES) {
      return { valid: false, error: "PIVAULT2 container is truncated" };
    }
    const version = u16LE(head, 8);
    const suiteId = u16LE(head, 10);
    const suiteBitmap = u16LE(head, 12);
    const kemCount = u16LE(head, 14);
    const chunkSize = head.byteLength >= 20 ? u32LE(head, 16) : 65536;
    const validPair =
      (suiteId === SUITE_V2_ONLINE && suiteBitmap === 0x0007 && kemCount === 3) ||
      (suiteId === SUITE_V2_ARMORED && suiteBitmap === 0x0047 && kemCount === 3) ||
      (suiteId === SUITE_V2_BSI384_ONLINE && suiteBitmap === 0x000e && kemCount === 3) ||
      (suiteId === SUITE_V2_BSI384_ARMORED && suiteBitmap === 0x004e && kemCount === 3) ||
      (suiteId === SUITE_V2_4FAM_ONLINE && suiteBitmap === 0x000f && kemCount === 4) ||
      (suiteId === SUITE_V2_4FAM_ARMORED && suiteBitmap === 0x004f && kemCount === 4) ||
      (suiteId === SUITE_V2_5FAM_ONLINE && suiteBitmap === 0x002f && kemCount === 5) ||
      (suiteId === SUITE_V2_5FAM_ARMORED && suiteBitmap === 0x006f && kemCount === 5);
    if (version !== 2 || !validPair || chunkSize < 1 || chunkSize > 16_777_216) {
      return { valid: false, error: "Invalid PIVAULT2 container header" };
    }
    return { valid: true, format: "PIVAULT2" };
  }
  if (matchesMagic(head, PIVAULT_MAGIC)) {
    if (totalBytes < MIN_PIVAULT_BYTES) {
      return { valid: false, error: "PIVAULT1 container is truncated" };
    }
    const version = u16LE(head, 8);
    const suiteId = u16LE(head, 10);
    const chunkSize = u32LE(head, 12);
    if (
      version !== 1 ||
      (suiteId !== SUITE_TRIPLE_L5 && suiteId !== SUITE_TRIPLE_L5_PSK) ||
      chunkSize < 1 ||
      chunkSize > 16_777_216
    ) {
      return { valid: false, error: "Invalid PIVAULT1 container header" };
    }
    return { valid: true, format: "PIVAULT1" };
  }
  return {
    valid: false,
    error: "Invalid encrypted envelope header (expected BNE2, PIVAULT2, or PIVAULT1 ciphertext)",
  };
}

/**
 * Validates a PIVPUB01 (14,007 B) or PIVPUB02 (4-family BSI-384+ 14,087 B / 14,049 B)
 * recipient public key and rejects all secret key formats.
 * Enforces FIPS 203 Section 7.2 modulus bounds (< 3329) on the ML-KEM-1024 ek bytes.
 */
export function validatePivpub01(bytes: Uint8Array): { valid: true } | { valid: false; error: string } {
  if (
    matchesMagic(bytes, PIVSEC_MAGIC) ||
    matchesMagic(bytes, PIVSEC2_MAGIC) ||
    matchesMagic(bytes, PIVSENC_MAGIC) ||
    matchesMagic(bytes, PIVSENC2_MAGIC)
  ) {
    return {
      valid: false,
      error: "Secret keys (.sec) are never accepted by the server; upload only the public key",
    };
  }
  const checkMlkemEk = (slice: Uint8Array): boolean => {
    for (let off = 0; off < 1536; off += 3) {
      const b0 = slice[off]!;
      const b1 = slice[off + 1]!;
      const b2 = slice[off + 2]!;
      const c0 = b0 | ((b1 & 0x0f) << 8);
      const c1 = (b1 >>> 4) | (b2 << 4);
      if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) return false;
    }
    return true;
  };
  const isAllZeroSlice = (s: Uint8Array): boolean => {
    let acc = 0;
    for (let i = 0; i < s.byteLength; i++) acc |= s[i]!;
    return acc === 0;
  };

  if (matchesMagic(bytes, PIVPUB2_MAGIC)) {
    if (bytes.byteLength < 16 || bytes.byteLength > 40000) {
      return { valid: false, error: "Invalid PIVPUB02 public key length" };
    }
    const version = u16LE(bytes, 8);
    const suiteBitmap = u16LE(bytes, 10);
    const kemCount = u16LE(bytes, 12);
    const reserved = u16LE(bytes, 14);
    const expectedEntries: Array<[number, number]> | null =
      suiteBitmap === 0x002f && kemCount === 5
        ? [[0x0001, 32], [0x0002, 1568], [0x0004, 12391], [0x0008, 56], [0x0020, 21520]]
        : suiteBitmap === 0x000f && kemCount === 4
        ? [[0x0001, 32], [0x0002, 1568], [0x0004, 12391], [0x0008, 56]]
        : suiteBitmap === 0x000e && kemCount === 3
        ? [[0x0002, 1568], [0x0004, 12391], [0x0008, 56]]
        : null;
    if (version !== 2 || reserved !== 0 || !expectedEntries) {
      return { valid: false, error: "Unsupported PIVPUB02 version or suiteBitmap" };
    }
    let off = 16;
    for (const [expBit, expLen] of expectedEntries) {
      if (off + 6 + expLen > bytes.byteLength) return { valid: false, error: "Truncated PIVPUB02 key entry" };
      const bit = u16LE(bytes, off);
      const len = u32LE(bytes, off + 2);
      off += 6;
      if (bit !== expBit || len !== expLen) return { valid: false, error: "Invalid PIVPUB02 key entry framing" };
      const pk = bytes.subarray(off, off + len);
      if ((bit === 0x0001 || bit === 0x0008) && isAllZeroSlice(pk)) {
        return { valid: false, error: "Rejected low-order elliptic-curve public key" };
      }
      if (bit === 0x0002 && !checkMlkemEk(pk)) {
        return { valid: false, error: "ML-KEM-1024 encapsulation key failed FIPS 203 modulus validation" };
      }
      off += len;
    }
    if (off !== bytes.byteLength) return { valid: false, error: "Trailing bytes in PIVPUB02 public key" };
    return { valid: true };
  }

  if (bytes.byteLength !== PIVPUB_BYTES) {
    return {
      valid: false,
      error: `Invalid public key length: expected ${PIVPUB_BYTES} bytes, got ${bytes.byteLength}`,
    };
  }
  if (!matchesMagic(bytes, PIVPUB_MAGIC)) {
    return { valid: false, error: "Invalid public key magic header (expected PIVPUB01 or PIVPUB02)" };
  }
  const version = u16LE(bytes, 8);
  const suiteId = u16LE(bytes, 10);
  const rawLen = u32LE(bytes, 12);
  if (version !== 1 || suiteId !== SUITE_TRIPLE_L5 || rawLen !== PIVPUB_RAW_BYTES) {
    return { valid: false, error: "Unsupported public key version or suite" };
  }
  if (isAllZeroSlice(bytes.subarray(16, 48))) {
    return { valid: false, error: "Rejected low-order X25519 public key" };
  }
  if (!checkMlkemEk(bytes.subarray(48, 48 + 1568))) {
    return { valid: false, error: "ML-KEM-1024 encapsulation key failed FIPS 203 modulus validation" };
  }
  return { valid: true };
}

function rateLimitHeaders(q: QuotaCheckResult): Record<string, string> {
  return {
    "X-RateLimit-Limit": String(q.limit),
    "X-RateLimit-Remaining": String(q.remaining),
    "X-RateLimit-Reset": String(q.resetSec),
  };
}

async function checkQuota(
  req: Request,
  env: Env,
  scope: "blob" | "pubkey" | "read" | "prekey_pop",
  bytes = 0,
  count = 1
): Promise<{ headers: Record<string, string>; denied: Response | null }> {
  const rawIp =
    (req.headers.get("cf-connecting-ip") ??
      req.headers.get("x-forwarded-for")?.split(",")[0] ??
      "unknown").trim() || "unknown";

  if (env.VAULT_QUOTA_DO) {
    const ipHash = await sha256Hex(`brave-quota-v1:${rawIp}`);
    const stub = env.VAULT_QUOTA_DO.get(env.VAULT_QUOTA_DO.idFromName(`q:${ipHash}`));
    const res = await stub.fetch("https://vault-quota.internal/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope, bytes, count }),
    });
    const q = (await res.json()) as QuotaCheckResult;
    const headers = rateLimitHeaders(q);
    if (!q.allowed) {
      const retryAfter = q.retryAfter ?? 60;
      return {
        headers,
        denied: jsonNoStore(
          {
            error: q.reason || "Rate limit exceeded. Please wait before retrying.",
            retryAfter,
          },
          429,
          { ...headers, "Retry-After": String(retryAfter) }
        ),
      };
    }
    return { headers, denied: null };
  }

  // Graceful fallback for legacy unit tests that omit VAULT_QUOTA_DO
  const nowSec = Math.floor(Date.now() / 1000);
  const limit =
    scope === "blob"
      ? BLOB_HOUR_LIMIT
      : scope === "pubkey"
        ? PUBKEY_HOUR_LIMIT
        : scope === "prekey_pop"
          ? PREKEY_POP_BURST_LIMIT
          : READ_MINUTE_LIMIT;
  const winSec =
    scope === "read" ? 60 : scope === "prekey_pop" ? PREKEY_POP_BURST_WINDOW_SEC : RATE_WINDOW_SECONDS;
  const bucket = Math.floor(nowSec / winSec);
  const resetSec = (bucket + 1) * winSec;
  if (!env.VAULT_ACCOUNTS) {
    return {
      headers: {
        "X-RateLimit-Limit": String(limit),
        "X-RateLimit-Remaining": String(Math.max(0, limit - count)),
        "X-RateLimit-Reset": String(resetSec),
      },
      denied: null,
    };
  }
  const ipHash = await sha256Hex(`brave-v3-rl:${scope}:${rawIp}`);
  const rlKey = `rl:v3:${scope}:${ipHash}:${bucket}`;
  const rawCount = await env.VAULT_ACCOUNTS.get(rlKey, "text");
  const prevCount = rawCount && /^\d+$/.test(rawCount) ? Number(rawCount) : 0;
  if (prevCount + count > limit) {
    const retryAfter = Math.max(1, resetSec - nowSec);
    const headers = {
      "X-RateLimit-Limit": String(limit),
      "X-RateLimit-Remaining": "0",
      "X-RateLimit-Reset": String(resetSec),
    };
    return {
      headers,
      denied: jsonNoStore(
        { error: "Rate limit exceeded. Please wait before retrying.", retryAfter },
        429,
        { ...headers, "Retry-After": String(retryAfter) }
      ),
    };
  }
  if (count > 0) {
    await env.VAULT_ACCOUNTS.put(rlKey, String(prevCount + count), { expirationTtl: Math.max(60, winSec) });
  }
  return {
    headers: {
      "X-RateLimit-Limit": String(limit),
      "X-RateLimit-Remaining": String(Math.max(0, limit - (prevCount + count))),
      "X-RateLimit-Reset": String(resetSec),
    },
    denied: null,
  };
}

async function readBoundedBody(
  body: ReadableStream<Uint8Array>,
  maxBytes: number
): Promise<{ bytes: Uint8Array } | { status: number; error: string }> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { status: 413, error: "Payload exceeds maximum size limit" };
      }
      chunks.push(value);
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return { bytes: out };
}

type DigestStreamCtor = new (alg: string) => WritableStream<Uint8Array> & { digest: Promise<ArrayBuffer> };

async function streamIntoR2(
  r2Key: string,
  body: ReadableStream<Uint8Array>,
  declaredLen: number | null,
  maxBytes: number,
  env: Env,
  chargeActualBytes?: (actualBytes: number) => Promise<Response | null>
): Promise<{ sizeBytes: number; ciphertextSha256: string } | { status: number; error: string; response?: Response }> {
  const r2Opts = { httpMetadata: { contentType: "application/octet-stream" } };
  const DigestCtor = (crypto as unknown as { DigestStream?: DigestStreamCtor }).DigestStream;

  if (declaredLen !== null && typeof FixedLengthStream === "function" && typeof DigestCtor === "function") {
    const reader = body.getReader();
    const fls = new FixedLengthStream(declaredLen);
    const writer = fls.writable.getWriter();
    const hashStream = new DigestCtor("SHA-256");
    const hashWriter = hashStream.getWriter();
    const ac = new AbortController();
    const abortAll = async (err: unknown) => {
      if (!ac.signal.aborted) ac.abort(err);
      await writer.abort(err).catch(() => {});
      await hashWriter.abort(err).catch(() => {});
      await reader.cancel().catch(() => {});
    };

    const headBuf = new Uint8Array(16);
    let headFilled = 0;
    let headerChecked = false;
    let total = 0;

    const pump = (async () => {
      try {
        while (true) {
          if (ac.signal.aborted) throw ac.signal.reason;
          const { done, value } = await reader.read();
          if (done) break;
          if (!value?.byteLength) continue;
          if (!headerChecked) {
            const need = 16 - headFilled;
            const take = Math.min(need, value.byteLength);
            headBuf.set(value.subarray(0, take), headFilled);
            headFilled += take;
            if (headFilled === 16) {
              const check = validateCiphertextHeader(headBuf, declaredLen);
              if (!check.valid) throw new Error(`BAD_HEADER:${check.error}`);
              headerChecked = true;
            }
          }
          total += value.byteLength;
          if (total > declaredLen) throw new Error("OVERFLOW");
          await Promise.all([writer.write(value), hashWriter.write(value)]);
        }
        if (!headerChecked) throw new Error("BAD_HEADER:Ciphertext payload is too short");
        if (total !== declaredLen) throw new Error("MISMATCH");
        await Promise.all([writer.close(), hashWriter.close()]);
        const digest = new Uint8Array(await hashStream.digest);
        return { sizeBytes: total, ciphertextSha256: toHex(digest) };
      } catch (e) {
        await abortAll(e);
        throw e;
      }
    })();

    const putPromise = env.VAULT_BLOBS.put(r2Key, fls.readable, r2Opts).catch(async (e) => {
      await abortAll(e);
      throw e;
    });

    try {
      const [pumpRes, putRes] = await Promise.allSettled([pump, putPromise]);
      if (pumpRes.status === "rejected") throw pumpRes.reason;
      if (putRes.status === "rejected") throw putRes.reason;
      return pumpRes.value;
    } catch (e) {
      await env.VAULT_BLOBS.delete(r2Key).catch(() => {});
      const msg = e instanceof Error ? e.message : "";
      if (msg.startsWith("BAD_HEADER:")) return { status: 400, error: msg.slice(11) };
      if (msg === "OVERFLOW") return { status: 413, error: "Payload exceeds Content-Length" };
      if (msg === "MISMATCH") return { status: 400, error: "Payload did not match Content-Length" };
      throw e;
    }
  }

  const cap = declaredLen ?? Math.min(maxBytes, UNBOUNDED_STREAM_CAP);
  const read = await readBoundedBody(body, cap);
  if ("error" in read) {
    if (read.status === 413 && declaredLen === null && cap < maxBytes) {
      return { status: 411, error: "Content-Length header required above 16 MiB" };
    }
    return read;
  }
  if (declaredLen !== null && read.bytes.byteLength !== declaredLen) {
    return { status: 400, error: "Payload did not match Content-Length" };
  }
  const hdrCheck = validateCiphertextHeader(read.bytes.subarray(0, 16), read.bytes.byteLength);
  if (!hdrCheck.valid) {
    return { status: 400, error: hdrCheck.error };
  }
  if (declaredLen === null && chargeActualBytes) {
    const denied = await chargeActualBytes(read.bytes.byteLength);
    if (denied) return { status: 429, error: "Rate limit exceeded", response: denied };
  }
  const ciphertextSha256 = await sha256Hex(read.bytes);
  await env.VAULT_BLOBS.put(r2Key, read.bytes, r2Opts);
  return { sizeBytes: read.bytes.byteLength, ciphertextSha256 };
}

function getBlobStub(id: string, env: Env): DurableObjectStub {
  return env.VAULT_BLOB_DO.get(env.VAULT_BLOB_DO.idFromName(id));
}

function getPubkeyStub(id: string, env: Env): DurableObjectStub {
  return env.VAULT_DROPBOX_DO.get(env.VAULT_DROPBOX_DO.idFromName(`pk:${id}`));
}

async function handleCreateBlob(req: Request, url: URL, env: Env): Promise<Response> {
  if (hasInvalidBinaryContentType(req)) {
    return jsonNoStore({ error: "Content-Type must be application/octet-stream" }, 415);
  }
  if (!req.body) return jsonNoStore({ error: "Empty request body" }, 400);

  const maxBytes = parsePositiveInt(env.MAX_BLOB_BYTES, MAX_BLOB_BYTES_DEFAULT);
  const rawBurn = req.headers.get("x-brave-burn") ?? url.searchParams.get("burnAfterRead");
  let burnAfterRead = true;
  if (rawBurn !== null) {
    const norm = rawBurn.trim().toLowerCase();
    if (norm === "true" || norm === "1") burnAfterRead = true;
    else if (norm === "false" || norm === "0") burnAfterRead = false;
    else return jsonNoStore({ error: "Invalid burnAfterRead value" }, 400);
  }

  const rawTtl = req.headers.get("x-brave-ttl") ?? url.searchParams.get("ttlSeconds");
  let ttlSeconds = DEFAULT_TTL_SECONDS;
  if (rawTtl !== null) {
    if (!/^\d+$/.test(rawTtl.trim())) {
      return jsonNoStore({ error: "Invalid ttlSeconds" }, 400);
    }
    ttlSeconds = Number(rawTtl.trim());
    if (
      !Number.isSafeInteger(ttlSeconds) ||
      ttlSeconds < MIN_TTL_SECONDS ||
      ttlSeconds > MAX_TTL_SECONDS
    ) {
      return jsonNoStore(
        { error: `ttlSeconds must be between ${MIN_TTL_SECONDS} and ${MAX_TTL_SECONDS}` },
        400
      );
    }
  }

  const rawLen = req.headers.get("content-length");
  let declaredLen: number | null = null;
  if (rawLen !== null) {
    if (!/^\d+$/.test(rawLen.trim())) {
      return jsonNoStore({ error: "Invalid Content-Length" }, 400);
    }
    declaredLen = Number(rawLen.trim());
    if (declaredLen < MIN_BLOB_BYTES) {
      return jsonNoStore({ error: "Ciphertext payload is too short" }, 400);
    }
    if (declaredLen > maxBytes) {
      return jsonNoStore({ error: "Payload exceeds 60 MiB wire limit (50 MB plaintext)", maxBytes }, 413);
    }
  }

  // Strongly consistent atomic per-IP quota check BEFORE streaming to R2
  const quota = await checkQuota(req, env, "blob", declaredLen ?? 0, 1);
  if (quota.denied) return quota.denied;
  let rlHeaders = quota.headers;

  const id = randB64Url(16);
  const r2Key = `v2/${id}`;
  const stored = await streamIntoR2(
    r2Key,
    req.body,
    declaredLen,
    maxBytes,
    env,
    async (actualBytes) => {
      const byteQuota = await checkQuota(req, env, "blob", actualBytes, 0);
      rlHeaders = byteQuota.headers;
      return byteQuota.denied;
    }
  );
  if ("error" in stored) {
    if (stored.response) return stored.response;
    return jsonNoStore({ error: stored.error }, stored.status, rlHeaders);
  }

  const now = Date.now();
  const expiresAtMs = now + ttlSeconds * 1000;
  const maxDownloads = burnAfterRead ? 1 : DEFAULT_MAX_DOWNLOADS_TIMED;
  const deleteToken = randB64Url(24);
  const deleteTokenSha256 = await sha256Hex(deleteToken);

  const record: BlobRecord = {
    id,
    r2Key,
    sizeBytes: stored.sizeBytes,
    ciphertextSha256: stored.ciphertextSha256,
    burnAfterRead,
    downloads: 0,
    maxDownloads,
    deleteTokenSha256,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    expiresAtMs,
    claimed: false,
  };

  const stub = getBlobStub(id, env);
  try {
    const initRes = await stub.fetch("https://vault-blob.internal/init", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(record),
    });
    if (!initRes.ok) {
      throw new Error(`Blob DO init failed (${initRes.status})`);
    }
  } catch (err) {
    try {
      await env.VAULT_BLOBS.delete(r2Key);
    } catch (cleanupErr) {
      console.error(
        JSON.stringify({
          event: "orphan_r2_cleanup_failed",
          route: "/api/v1/blobs",
          r2KeyPrefix: "v2/",
          error: redactErrorMessage(cleanupErr),
        })
      );
      await stub
        .fetch("https://vault-blob.internal/orphan-cleanup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ r2Key }),
        })
        .catch(() => {});
    }
    throw err;
  }

  return jsonNoStore(
    {
      id,
      expiresAt: record.expiresAt,
      burnAfterRead,
      sizeBytes: stored.sizeBytes,
      ciphertextSha256: stored.ciphertextSha256,
      maxDownloads,
      deleteToken,
    },
    201,
    rlHeaders
  );
}

async function fetchBlobMeta(
  id: string,
  env: Env,
  ctx: ExecutionContext
): Promise<{
  exists: boolean;
  upstreamError?: boolean;
  error?: string;
  id?: string;
  burnAfterRead?: boolean;
  expiresAt?: string;
  sizeBytes?: number;
  ciphertextSha256?: string | null;
  maxDownloads?: number;
  remainingDownloads?: number;
}> {
  const stub = getBlobStub(id, env);
  let metaRes: Response;
  try {
    metaRes = await stub.fetch("https://vault-blob.internal/meta", { method: "GET" });
  } catch {
    return { exists: false, upstreamError: true, error: "Metadata storage temporarily unavailable" };
  }
  if (metaRes.status === 404) {
    const data = (await metaRes.json().catch(() => ({}))) as { expiredR2Key?: string };
    if (typeof data.expiredR2Key === "string") {
      ctx.waitUntil(env.VAULT_BLOBS.delete(data.expiredR2Key).catch(() => {}));
    }
    return { exists: false };
  }
  if (!metaRes.ok) {
    return { exists: false, upstreamError: true, error: "Metadata storage temporarily unavailable" };
  }
  const data = (await metaRes.json().catch(() => null)) as {
    exists?: boolean;
    id?: string;
    burnAfterRead?: boolean;
    expiresAt?: string;
    sizeBytes?: number;
    ciphertextSha256?: string | null;
    maxDownloads?: number;
    remainingDownloads?: number;
  } | null;
  if (!data || !data.exists) {
    return { exists: false, upstreamError: true, error: "Invalid metadata response from storage" };
  }
  return {
    exists: true,
    id: data.id,
    burnAfterRead: data.burnAfterRead,
    expiresAt: data.expiresAt,
    sizeBytes: data.sizeBytes,
    ciphertextSha256: data.ciphertextSha256 ?? null,
    maxDownloads: data.maxDownloads,
    remainingDownloads: data.remainingDownloads,
  };
}

async function handleBlobMeta(
  id: string,
  env: Env,
  ctx: ExecutionContext,
  rlHeaders: Record<string, string>,
  headOnly = false
): Promise<Response> {
  const meta = await fetchBlobMeta(id, env, ctx);
  if (meta.upstreamError) {
    return jsonNoStore(
      { error: meta.error || "Metadata storage temporarily unavailable", safeToRetry: true },
      503,
      rlHeaders,
      headOnly
    );
  }
  if (!meta.exists) {
    return jsonNoStore({ exists: false, error: "Not found" }, 404, rlHeaders, headOnly);
  }
  return jsonNoStore(meta, 200, rlHeaders, headOnly);
}

export function redactRoutePath(pathname: string): string {
  const clean = String(pathname || "/").split("?")[0]!.split("#")[0]!;
  return clean
    .replace(/^(\/api\/v1\/blobs\/)[^/]+(\/.*)?$/, "$1:id$2")
    .replace(/^(\/api\/v1\/p2p\/)[^/]+(\/.*)?$/, "$1:id$2")
    .replace(/^(\/api\/v1\/pubkeys\/)[^/]+(\/.*)?$/, "$1:id$2")
    .replace(/^(\/api\/v1\/inbox\/)[^/]+(\/.*)?$/, "$1:id$2")
    .replace(/^(\/(?:s|to|p)\/)[^/]+(\/.*)?$/, "$1:id$2")
    .replace(/\/[A-Za-z0-9_%-]{12,}(?=\/|$)/g, "/:redacted");
}

export function redactErrorMessage(raw: unknown): string {
  const msg = raw instanceof Error ? raw.message : String(raw ?? "");
  return msg
    .replace(/https?:\/\/[^\s"'<>]+/gi, "[redacted-url]")
    .replace(/#[^\s"'<>]+/g, "#[redacted]")
    .replace(/\bv2\/[A-Za-z0-9_-]{8,}\b/g, "v2/:id")
    .replace(/\bp2p_[A-Za-z0-9_-]{8,}\b/g, "p2p_:id")
    .replace(/\b[A-Za-z0-9_-]{16,}\b/g, ":redacted");
}

function logCleanupFailure(route: string, stage: string, err: unknown): void {
  console.error(
    JSON.stringify({
      event: "storage_cleanup_failed",
      route,
      stage,
      retryViaAlarm: true,
      error: redactErrorMessage(err),
    })
  );
}

async function handleBlobClaim(
  id: string,
  env: Env,
  ctx: ExecutionContext,
  rlHeaders: Record<string, string>
): Promise<Response> {
  const stub = getBlobStub(id, env);
  // Acquire the R2 stream before consuming a download. The subsequent DO
  // transaction still decides the winner and rechecks expiration/retraction.
  let prepRes: Response;
  try {
    prepRes = await stub.fetch("https://vault-blob.internal/prepare-claim", { method: "GET" });
  } catch {
    return jsonNoStore(
      { error: "Could not prepare download before claiming", outcome: "not_claimed", safeToRetry: true },
      503,
      { ...rlHeaders, "X-Brave-Claim-Outcome": "not-claimed" }
    );
  }
  const prep = (await prepRes.json().catch(() => ({}))) as { r2Key?: string; expiredR2Key?: string };
  if (prepRes.status === 404) {
    if (prep.expiredR2Key) {
      ctx.waitUntil(
        env.VAULT_BLOBS.delete(prep.expiredR2Key).catch((err) =>
          logCleanupFailure("/api/v1/blobs/:id/claim", "expired_prepare_delete", err)
        )
      );
    }
    return jsonNoStore({ error: "Not found" }, 404, rlHeaders);
  }
  if (!prepRes.ok || !prep.r2Key) {
    return jsonNoStore(
      { error: "Could not prepare download before claiming", outcome: "not_claimed", safeToRetry: true },
      503,
      { ...rlHeaders, "X-Brave-Claim-Outcome": "not-claimed" }
    );
  }

  let obj: R2ObjectBody | null;
  try {
    obj = await env.VAULT_BLOBS.get(prep.r2Key);
  } catch {
    return jsonNoStore(
      { error: "Storage temporarily unavailable before claiming", outcome: "not_claimed", safeToRetry: true },
      503,
      { ...rlHeaders, "X-Brave-Claim-Outcome": "not-claimed" }
    );
  }
  if (!obj) return jsonNoStore({ error: "Not found" }, 404, rlHeaders);

  let claim: {
    allowed?: boolean;
    r2Key?: string;
    sizeBytes?: number;
    ciphertextSha256?: string | null;
    expiresAt?: string;
    remainingDownloads?: number;
    burnNow?: boolean;
    expiredR2Key?: string;
  };
  try {
    const claimRes = await stub.fetch("https://vault-blob.internal/claim", { method: "POST" });
    claim = (await claimRes.json().catch(() => ({}))) as typeof claim;
    if (!claimRes.ok || !claim.allowed || claim.r2Key !== prep.r2Key) {
      await obj.body.cancel().catch(() => {});
      if (claim.expiredR2Key) {
        ctx.waitUntil(
          env.VAULT_BLOBS.delete(claim.expiredR2Key).catch((err) =>
            logCleanupFailure("/api/v1/blobs/:id/claim", "expired_claim_delete", err)
          )
        );
      }
      if (claimRes.status === 404) {
        return jsonNoStore({ error: "Not found" }, 404, rlHeaders);
      }
      // Failure during or after the DO claim call has an ambiguous commit outcome.
      return jsonNoStore(
        {
          error: "Claim outcome is uncertain. Check metadata availability before retrying.",
          outcome: "uncertain",
          safeToRetry: false,
        },
        503,
        { ...rlHeaders, "X-Brave-Claim-Outcome": "uncertain" }
      );
    }
  } catch (err) {
    await obj.body.cancel().catch(() => {});
    console.error(
      JSON.stringify({
        event: "claim_commit_uncertain",
        route: "/api/v1/blobs/:id/claim",
        error: redactErrorMessage(err),
      })
    );
    return jsonNoStore(
      {
        error: "Claim outcome is uncertain. Check metadata availability before retrying.",
        outcome: "uncertain",
        safeToRetry: false,
      },
      503,
      { ...rlHeaders, "X-Brave-Claim-Outcome": "uncertain" }
    );
  }

  let bodyStream: ReadableStream<Uint8Array> = obj.body;
  if (claim.burnNow) {
    const r2KeyToPurge = claim.r2Key;
    // A cleanup failure must not turn a complete download into a stream
    // error. The DO has already scheduled its independent retry alarm.
    const ts = new TransformStream<Uint8Array, Uint8Array>();
    ctx.waitUntil(
      obj.body
        .pipeTo(ts.writable)
        .catch((err) => logCleanupFailure("/api/v1/blobs/:id/claim", "stream_pipe", err))
        .finally(() =>
          env.VAULT_BLOBS.delete(r2KeyToPurge).catch((err) =>
            logCleanupFailure("/api/v1/blobs/:id/claim", "post_burn_r2_delete", err)
          )
        )
    );
    bodyStream = ts.readable;
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/octet-stream",
    "Content-Length": String(claim.sizeBytes ?? obj.size),
    "Cache-Control": "no-store",
    ...NO_INDEX_HEADER,
    ...rlHeaders,
    "X-Brave-Burned": claim.burnNow ? "true" : "false",
    "X-Brave-Claim-Outcome": "claimed",
    "X-Brave-Expires-At": claim.expiresAt ?? "",
    "X-Brave-Remaining-Downloads": String(claim.remainingDownloads ?? 0),
  };
  if (claim.ciphertextSha256) {
    headers["X-Brave-Ciphertext-Sha256"] = claim.ciphertextSha256;
  }

  return withSecurityHeaders(new Response(bodyStream, { status: 200, headers }));
}

function extractDeleteToken(req: Request): string {
  const hdr = req.headers.get("x-brave-delete-token");
  if (hdr && hdr.trim()) return hdr.trim();
  const auth = req.headers.get("authorization");
  if (auth) {
    const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (m && m[1]?.trim()) return m[1].trim();
  }
  return "";
}

async function handleDeleteBlob(
  req: Request,
  id: string,
  env: Env,
  ctx: ExecutionContext,
  rlHeaders: Record<string, string>
): Promise<Response> {
  const token = extractDeleteToken(req);
  if (!token) {
    return jsonNoStore({ ok: false, error: "Delete token required" }, 403, rlHeaders);
  }
  const tokenSha256 = await sha256Hex(token);
  const stub = getBlobStub(id, env);
  const delRes = await stub.fetch("https://vault-blob.internal/delete", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tokenSha256 }),
  });
  const data = (await delRes.json()) as {
    ok?: boolean;
    burned?: boolean;
    r2Key?: string;
    expiredR2Key?: string;
    error?: string;
  };
  if (delRes.status === 404) {
    if (typeof data.expiredR2Key === "string") {
      ctx.waitUntil(
        env.VAULT_BLOBS.delete(data.expiredR2Key).catch((err) =>
          logCleanupFailure("/api/v1/blobs/:id", "expired_delete", err)
        )
      );
    }
    return jsonNoStore({ ok: false, error: "Not found" }, 404, rlHeaders);
  }
  if (delRes.status === 403 || !data.ok || !data.r2Key) {
    return jsonNoStore({ ok: false, error: data.error || "Invalid delete token" }, 403, rlHeaders);
  }
  let cleanupQueued = false;
  try {
    await env.VAULT_BLOBS.delete(data.r2Key);
    ctx.waitUntil(
      stub.fetch("https://vault-blob.internal/purge", { method: "POST" }).catch((err) =>
        logCleanupFailure("/api/v1/blobs/:id", "do_purge_after_delete", err)
      )
    );
  } catch (err) {
    cleanupQueued = true;
    logCleanupFailure("/api/v1/blobs/:id", "delete_r2_deferred_to_alarm", err);
  }
  return jsonNoStore(
    cleanupQueued ? { ok: true, burned: true, cleanupQueued: true } : { ok: true, burned: true },
    200,
    rlHeaders
  );
}

async function handleCreateP2p(req: Request, env: Env): Promise<Response> {
  if (hasInvalidBinaryContentType(req)) {
    return jsonNoStore({ error: "Content-Type must be application/octet-stream" }, 415);
  }
  if (!req.body) return jsonNoStore({ error: "Empty request body" }, 400);

  const rawLen = req.headers.get("content-length");
  let declaredLen: number | null = null;
  if (rawLen !== null) {
    if (!/^\d+$/.test(rawLen.trim())) return jsonNoStore({ error: "Invalid Content-Length" }, 400);
    declaredLen = Number(rawLen.trim());
    if (declaredLen < MIN_P2P_SIGNAL_BYTES) return jsonNoStore({ error: "Encrypted signal payload is too short" }, 400);
    if (declaredLen > MAX_P2P_SIGNAL_BYTES) return jsonNoStore({ error: "Signal payload exceeds 32 KiB limit" }, 413);
  }

  const rawAnswerAuthSha = (req.headers.get("x-brave-answer-auth-sha256") ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(rawAnswerAuthSha)) {
    return jsonNoStore({ error: "X-Brave-Answer-Auth-Sha256 header required (64 hex chars)" }, 400);
  }

  const quota = await checkQuota(req, env, "blob", declaredLen ?? 0, 1);
  if (quota.denied) return quota.denied;

  const read = await readBoundedBody(req.body, MAX_P2P_SIGNAL_BYTES);
  if ("error" in read) {
    return jsonNoStore({ error: read.error }, read.status, quota.headers);
  }
  if (read.bytes.byteLength < MIN_P2P_SIGNAL_BYTES) {
    return jsonNoStore({ error: "Encrypted signal payload is too short" }, 400, quota.headers);
  }

  const id = `p2p_${toHex(crypto.getRandomValues(new Uint8Array(16)))}`;
  const token = randB64Url(24);
  const tokenSha256 = await sha256Hex(token);
  const now = Date.now();
  const expiresAtMs = now + P2P_TTL_SECONDS * 1000;

  const record: P2pSignalRecord = {
    id,
    tokenSha256,
    answerAuthSha256: rawAnswerAuthSha,
    offerB64: bytesToBase64(read.bytes),
    answerB64: null,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    expiresAtMs,
  };

  const stub = getBlobStub(id, env);
  const initRes = await stub.fetch("https://vault-blob.internal/p2p/init", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(record),
  });
  if (!initRes.ok) {
    throw new Error(`P2P DO init failed (${initRes.status})`);
  }

  return jsonNoStore({ id, token, expiresAt: record.expiresAt }, 201, quota.headers);
}

async function handleGetP2pOffer(
  id: string,
  env: Env,
  rlHeaders: Record<string, string>,
  headOnly = false
): Promise<Response> {
  const stub = getBlobStub(id, env);
  const res = await stub.fetch("https://vault-blob.internal/p2p/offer", { method: "GET" });
  if (res.status === 404) {
    return jsonNoStore({ error: "Not found" }, 404, rlHeaders, headOnly);
  }
  if (res.status === 409) {
    return jsonNoStore({ error: "P2P room already claimed" }, 409, rlHeaders, headOnly);
  }
  const data = (await res.json()) as { offerB64?: string; expiresAt?: string };
  if (!data.offerB64) return jsonNoStore({ error: "Not found" }, 404, rlHeaders, headOnly);
  const bytes = base64ToBytes(data.offerB64);
  return withSecurityHeaders(
    new Response(headOnly ? null : bytes, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(bytes.byteLength),
        "Cache-Control": "no-store",
        ...NO_INDEX_HEADER,
        ...rlHeaders,
        "X-Brave-Expires-At": data.expiresAt ?? "",
      },
    })
  );
}

async function handlePostP2pAnswer(
  req: Request,
  id: string,
  env: Env,
  rlHeaders: Record<string, string>
): Promise<Response> {
  if (hasInvalidBinaryContentType(req)) {
    return jsonNoStore({ error: "Content-Type must be application/octet-stream" }, 415, rlHeaders);
  }
  if (!req.body) return jsonNoStore({ error: "Empty request body" }, 400, rlHeaders);
  const rawLen = req.headers.get("content-length");
  if (rawLen !== null) {
    if (!/^\d+$/.test(rawLen.trim())) return jsonNoStore({ error: "Invalid Content-Length" }, 400, rlHeaders);
    const n = Number(rawLen.trim());
    if (n < MIN_P2P_SIGNAL_BYTES) return jsonNoStore({ error: "Encrypted answer payload is too short" }, 400, rlHeaders);
    if (n > MAX_P2P_SIGNAL_BYTES) return jsonNoStore({ error: "Answer payload exceeds 32 KiB limit" }, 413, rlHeaders);
  }
  const rawAnswerAuth = (req.headers.get("x-brave-answer-auth") ?? "").trim();
  const answerAuthSha256 = rawAnswerAuth ? await sha256Hex(rawAnswerAuth) : "";
  const read = await readBoundedBody(req.body, MAX_P2P_SIGNAL_BYTES);
  if ("error" in read) return jsonNoStore({ error: read.error }, read.status, rlHeaders);
  if (read.bytes.byteLength < MIN_P2P_SIGNAL_BYTES) {
    return jsonNoStore({ error: "Encrypted answer payload is too short" }, 400, rlHeaders);
  }

  const stub = getBlobStub(id, env);
  const ansRes = await stub.fetch("https://vault-blob.internal/p2p/answer", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      answerB64: bytesToBase64(read.bytes),
      ...(answerAuthSha256 ? { answerAuthSha256 } : {}),
    }),
  });
  if (ansRes.status === 404) return jsonNoStore({ error: "Not found" }, 404, rlHeaders);
  if (ansRes.status === 403) return jsonNoStore({ error: "Invalid or missing P2P answer capability" }, 403, rlHeaders);
  if (ansRes.status === 409) return jsonNoStore({ error: "Answer already submitted" }, 409, rlHeaders);
  if (!ansRes.ok) return jsonNoStore({ error: "Could not store answer" }, ansRes.status, rlHeaders);
  return jsonNoStore({ ok: true }, 200, rlHeaders);
}

async function handleGetP2pAnswer(
  req: Request,
  id: string,
  env: Env,
  rlHeaders: Record<string, string>
): Promise<Response> {
  const token = extractP2pToken(req);
  if (!token) return jsonNoStore({ error: "Sender token required" }, 403, rlHeaders);
  const tokenSha256 = await sha256Hex(token);
  const stub = getBlobStub(id, env);
  const pollRes = await stub.fetch("https://vault-blob.internal/p2p/poll", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tokenSha256 }),
  });
  if (pollRes.status === 204) {
    return withSecurityHeaders(
      new Response(null, {
        status: 204,
        headers: {
          "Cache-Control": "no-store",
          ...NO_INDEX_HEADER,
          ...rlHeaders,
        },
      })
    );
  }
  if (pollRes.status === 404) return jsonNoStore({ error: "Not found" }, 404, rlHeaders);
  if (pollRes.status === 403) return jsonNoStore({ error: "Invalid token" }, 403, rlHeaders);
  const data = (await pollRes.json()) as { answerB64?: string };
  if (!data.answerB64) return jsonNoStore({ error: "Not found" }, 404, rlHeaders);
  const bytes = base64ToBytes(data.answerB64);
  return withSecurityHeaders(
    new Response(bytes, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(bytes.byteLength),
        "Cache-Control": "no-store",
        ...NO_INDEX_HEADER,
        ...rlHeaders,
        "X-Brave-Burned": "true",
      },
    })
  );
}

async function handleDeleteP2p(
  req: Request,
  id: string,
  env: Env,
  rlHeaders: Record<string, string>
): Promise<Response> {
  const token = extractP2pToken(req);
  if (!token) return jsonNoStore({ ok: false, error: "Sender token required" }, 403, rlHeaders);
  const tokenSha256 = await sha256Hex(token);
  const stub = getBlobStub(id, env);
  const delRes = await stub.fetch("https://vault-blob.internal/p2p/delete", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tokenSha256 }),
  });
  if (delRes.status === 404) return jsonNoStore({ ok: false, error: "Not found" }, 404, rlHeaders);
  if (delRes.status === 403) return jsonNoStore({ ok: false, error: "Invalid token" }, 403, rlHeaders);
  return jsonNoStore({ ok: true, burned: true }, 200, rlHeaders);
}

async function handleCreatePubkey(req: Request, env: Env): Promise<Response> {
  if (hasInvalidBinaryContentType(req)) {
    return jsonNoStore({ error: "Content-Type must be application/octet-stream" }, 415);
  }
  if (!req.body) return jsonNoStore({ error: "Empty request body" }, 400);

  const quota = await checkQuota(req, env, "pubkey", 0, 1);
  if (quota.denied) return quota.denied;

  const read = await readBoundedBody(req.body, 40000);
  if ("error" in read) {
    return jsonNoStore({ error: `Invalid public key payload: ${read.error}` }, 400, quota.headers);
  }
  const check = validatePivpub01(read.bytes);
  if (!check.valid) {
    return jsonNoStore({ error: check.error }, 400, quota.headers);
  }

  const id = randB64Url(12);
  const r2Key = `pubkeys/${id}`;
  const pubSha256 = await sha256Hex(read.bytes);
  const prekeyToken = randB64Url(24);
  const prekeyTokenSha256 = await sha256Hex(prekeyToken);
  const rawSigner = (req.headers.get("x-brave-prekey-signer") ?? "").trim().toLowerCase();
  const prekeySignerPubHex = /^[0-9a-f]{64}$/.test(rawSigner) ? rawSigner : undefined;
  const label = decodeLabelHeader(req.headers);
  const now = Date.now();
  const expiresAtMs = now + PUBKEY_TTL_SECONDS * 1000;

  await env.VAULT_BLOBS.put(r2Key, read.bytes, {
    httpMetadata: { contentType: "application/octet-stream" },
  });

  const record: PubkeyRecord = {
    id,
    r2Key,
    pubSha256,
    prekeyTokenSha256,
    ...(prekeySignerPubHex ? { prekeySignerPubHex } : {}),
    label,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    expiresAtMs,
  };

  const stub = getPubkeyStub(id, env);
  try {
    const initRes = await stub.fetch("https://vault-pubkey.internal/init", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(record),
    });
    if (!initRes.ok) {
      throw new Error(`Pubkey DO init failed (${initRes.status})`);
    }
  } catch (err) {
    try {
      await env.VAULT_BLOBS.delete(r2Key);
    } catch (cleanupErr) {
      console.error(
        JSON.stringify({
          event: "orphan_r2_cleanup_failed",
          route: "/api/v1/pubkeys",
          r2KeyPrefix: "pubkeys/",
          error: redactErrorMessage(cleanupErr),
        })
      );
      await stub
        .fetch("https://vault-pubkey.internal/orphan-cleanup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ r2Key }),
        })
        .catch(() => {});
    }
    throw err;
  }

  return jsonNoStore(
    {
      id,
      bytes: read.bytes.byteLength,
      pubSha256,
      label,
      expiresAt: record.expiresAt,
      prekeyToken,
    },
    201,
    quota.headers
  );
}

function extractPrekeyToken(req: Request): string {
  const hdr = req.headers.get("x-brave-prekey-token") ?? req.headers.get("x-brave-token");
  if (hdr && hdr.trim()) return hdr.trim();
  const auth = req.headers.get("authorization");
  if (auth) {
    const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (m && m[1]?.trim()) return m[1].trim();
  }
  return "";
}

async function handleUploadPrekeys(
  req: Request,
  id: string,
  env: Env,
  rlHeaders: Record<string, string>
): Promise<Response> {
  const token = extractPrekeyToken(req);
  if (!token) return jsonNoStore({ ok: false, error: "Prekey creator token required" }, 403, rlHeaders);
  if (!req.body) return jsonNoStore({ ok: false, error: "Empty request body" }, 400, rlHeaders);

  const read = await readBoundedBody(req.body, 2_500_000);
  if ("error" in read) return jsonNoStore({ ok: false, error: read.error }, read.status, rlHeaders);

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(read.bytes));
  } catch {
    return jsonNoStore({ ok: false, error: "Malformed JSON" }, 400, rlHeaders);
  }
  const body = parsed as { prekeys?: unknown; signerPubHex?: unknown };
  if (!Array.isArray(body?.prekeys) || body.prekeys.length < 1 || body.prekeys.length > 32) {
    return jsonNoStore({ ok: false, error: "Expected prekeys array of 1..32 entries" }, 400, rlHeaders);
  }

  for (const item of body.prekeys) {
    if (typeof item !== "object" || item === null) {
      return jsonNoStore({ ok: false, error: "Malformed prekey item" }, 400, rlHeaders);
    }
    const e = item as Record<string, unknown>;
    if (typeof e.pubkeyB64 !== "string" || typeof e.sigB64 !== "string") {
      return jsonNoStore({ ok: false, error: "Missing pubkeyB64 or sigB64" }, 400, rlHeaders);
    }
    let pkBytes: Uint8Array;
    let sigBytes: Uint8Array;
    try {
      pkBytes = base64ToBytes(e.pubkeyB64);
      sigBytes = base64ToBytes(e.sigB64);
    } catch {
      return jsonNoStore({ ok: false, error: "Invalid base64 in prekey payload" }, 400, rlHeaders);
    }
    const check = validatePivpub01(pkBytes);
    if (!check.valid) return jsonNoStore({ ok: false, error: `Invalid prekey: ${check.error}` }, 400, rlHeaders);
    if (sigBytes.byteLength < 64 || sigBytes.byteLength > 65536) {
      return jsonNoStore({ ok: false, error: "Invalid prekey signature length" }, 400, rlHeaders);
    }
  }

  const tokenSha256 = await sha256Hex(token);
  const stub = getPubkeyStub(id, env);
  const res = await stub.fetch("https://vault-pubkey.internal/prekeys", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      tokenSha256,
      signerPubHex: typeof body.signerPubHex === "string" ? body.signerPubHex.toLowerCase() : undefined,
      prekeys: body.prekeys,
    }),
  });
  const data = await res.json().catch(() => ({ ok: false, error: "Prekey storage error" }));
  return jsonNoStore(data, res.status, rlHeaders);
}

async function handlePopPrekey(
  id: string,
  env: Env,
  ctx: ExecutionContext,
  rlHeaders: Record<string, string>
): Promise<Response> {
  const stub = getPubkeyStub(id, env);
  const res = await stub.fetch("https://vault-pubkey.internal/prekey/pop", { method: "POST" });
  if (res.status === 204) {
    return withSecurityHeaders(
      new Response(null, { status: 204, headers: { "Cache-Control": "no-store", ...NO_INDEX_HEADER, ...rlHeaders } })
    );
  }
  const data = (await res.json()) as Record<string, unknown>;
  if (res.status === 429) {
    const retryAfter = typeof data.retryAfter === "number" ? Math.max(1, Math.floor(data.retryAfter)) : 60;
    return jsonNoStore(data, 429, { ...rlHeaders, "Retry-After": String(retryAfter) });
  }
  if (res.status === 404) {
    if (typeof data.expiredR2Key === "string") {
      ctx.waitUntil(
        env.VAULT_BLOBS.delete(data.expiredR2Key).catch((err) =>
          logCleanupFailure("/api/v1/inbox/:id/prekey", "expired_pubkey_delete", err)
        )
      );
    }
    return jsonNoStore({ error: "Public key not found" }, 404, rlHeaders);
  }
  return jsonNoStore(data, res.status, rlHeaders);
}

async function fetchPubkeyRecord(id: string, env: Env, ctx: ExecutionContext) {
  const stub = getPubkeyStub(id, env);
  let metaRes: Response;
  try {
    metaRes = await stub.fetch("https://vault-pubkey.internal/meta", { method: "GET" });
  } catch {
    return { exists: false as const, upstreamError: true as const, error: "Public key storage temporarily unavailable" };
  }
  if (metaRes.status === 404) {
    const data = (await metaRes.json().catch(() => ({}))) as { expiredR2Key?: string };
    if (typeof data.expiredR2Key === "string") {
      ctx.waitUntil(
        env.VAULT_BLOBS.delete(data.expiredR2Key).catch((err) =>
          logCleanupFailure("/api/v1/pubkeys/:id", "expired_pubkey_delete", err)
        )
      );
    }
    return { exists: false as const };
  }
  if (!metaRes.ok) {
    return { exists: false as const, upstreamError: true as const, error: "Public key storage temporarily unavailable" };
  }
  const data = (await metaRes.json().catch(() => null)) as (Partial<PubkeyRecord> & { exists?: boolean }) | null;
  if (!data || !data.exists || !data.r2Key) {
    return { exists: false as const, upstreamError: true as const, error: "Invalid public key metadata response" };
  }
  const obj = await env.VAULT_BLOBS.get(data.r2Key);
  if (!obj) return { exists: false as const };
  return { exists: true as const, data, obj };
}

async function handleGetPubkey(
  id: string,
  env: Env,
  ctx: ExecutionContext,
  rlHeaders: Record<string, string>,
  headOnly = false
): Promise<Response> {
  const res = await fetchPubkeyRecord(id, env, ctx);
  if ("upstreamError" in res && res.upstreamError) {
    return jsonNoStore({ error: res.error, safeToRetry: true }, 503, rlHeaders, headOnly);
  }
  if (!res.exists) {
    return jsonNoStore({ error: "Public key not found" }, 404, rlHeaders, headOnly);
  }
  if (headOnly) {
    await res.obj.body?.cancel().catch(() => {});
  }

  return withSecurityHeaders(
    new Response(headOnly ? null : res.obj.body, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(res.obj.size),
        "Cache-Control": "no-store",
        ...NO_INDEX_HEADER,
        ...rlHeaders,
        "X-Brave-Pub-Sha256": res.data.pubSha256 ?? "",
        ...encodeLabelResponseHeaders(res.data.label ?? ""),
        "X-Brave-Expires-At": res.data.expiresAt ?? "",
        ...(res.data.prekeySignerPubHex ? { "X-Brave-Prekey-Signer": res.data.prekeySignerPubHex } : {}),
        ...(typeof (res.data as { prekeysRemaining?: number }).prekeysRemaining === "number"
          ? { "X-Brave-Prekeys-Remaining": String((res.data as { prekeysRemaining?: number }).prekeysRemaining) }
          : {}),
      },
    })
  );
}

async function serveSpaIndex(
  request: Request,
  url: URL,
  env: Env,
  cacheControl: string,
  extra?: Record<string, string>
): Promise<Response> {
  const assetReq = new Request(new URL("/index.html", url), {
    method: request.method === "HEAD" ? "HEAD" : "GET",
  });
  const res = await env.ASSETS.fetch(assetReq);
  return withSecurityHeaders(res, { "Cache-Control": cacheControl, ...(extra ?? {}) });
}

function negotiateRootFormat(request: Request): "html" | "markdown" | "json" {
  const accept = (request.headers.get("accept") ?? "").toLowerCase();
  const ua = (request.headers.get("user-agent") ?? "").toLowerCase();
  const wantsHtml = accept.includes("text/html") || accept.includes("application/xhtml");
  if (!wantsHtml) {
    if (accept.includes("application/json")) return "json";
    if (accept.includes("text/markdown") || accept.includes("text/plain")) return "markdown";
    if (/^(curl|httpie|wget|python-requests|python-httpx|undici|node)\b/.test(ua)) return "markdown";
  }
  return "html";
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const { pathname, origin } = url;
    const method = request.method;

    // Enforce HTTPS via 301 redirect for all non-local hostnames.
    if (url.protocol === "http:" && !isLocalHostname(url.hostname)) {
      const httpsUrl = new URL(url.toString());
      httpsUrl.protocol = "https:";
      return withSecurityHeaders(
        new Response(null, {
          status: 301,
          headers: {
            Location: httpsUrl.toString(),
            "Cache-Control": "public, max-age=3600",
          },
        })
      );
    }

    try {
      const headOnly = method === "HEAD";

      // Direct Web Infrastructure specs, proofs, test vectors, and security.txt
      const infraDoc = INFRA_DOCS[pathname];
      if (infraDoc && (method === "GET" || method === "HEAD")) {
        const docRes = await env.ASSETS.fetch(new Request(new URL(infraDoc.asset, request.url), { method: "GET" }));
        if (!docRes.ok) return jsonNoStore({ error: "Document not found" }, 404, undefined, headOnly);
        const headers = new Headers(docRes.headers);
        headers.set("Content-Type", infraDoc.contentType);
        headers.set("Cache-Control", "no-cache");
        return withSecurityHeaders(headOnly ? new Response(null, { status: 200, headers }) : new Response(docRes.body, { status: 200, headers }));
      }

      // Agent protocol & machine discovery endpoints
      if (pathname === "/llms.txt" && (method === "GET" || method === "HEAD")) {
        return textResponse(buildLlmsTxt(origin), "text/markdown; charset=utf-8", "no-cache", undefined, headOnly);
      }
      if (pathname === "/SKILL.md" && (method === "GET" || method === "HEAD")) {
        return textResponse(buildSkillMd(origin), "text/markdown; charset=utf-8", "no-cache", undefined, headOnly);
      }
      if (pathname === "/api/openapi.json" && (method === "GET" || method === "HEAD")) {
        const res = Response.json(buildOpenApiSpec(origin), { status: 200, headers: { "Cache-Control": "no-cache" } });
        return withSecurityHeaders(headOnly ? new Response(null, { status: 200, headers: res.headers }) : res);
      }
      if (pathname === "/.well-known/agent.json" && (method === "GET" || method === "HEAD")) {
        const assetRes = await env.ASSETS.fetch(new Request(new URL("/.well-known/agent.json", request.url), { method: "GET" }));
        if (assetRes.ok) {
          const headers = new Headers(assetRes.headers);
          headers.set("Content-Type", "application/json; charset=utf-8");
          headers.set("Cache-Control", "no-cache");
          return withSecurityHeaders(headOnly ? new Response(null, { status: 200, headers }) : new Response(assetRes.body, { status: 200, headers }));
        }
        const res = Response.json(buildAgentCard(origin), { status: 200, headers: { "Cache-Control": "no-cache" } });
        return withSecurityHeaders(headOnly ? new Response(null, { status: 200, headers: res.headers }) : res);
      }
      if (pathname === "/.well-known/mcp/server-card.json" && (method === "GET" || method === "HEAD")) {
        const assetRes = await env.ASSETS.fetch(new Request(new URL("/.well-known/mcp/server-card.json", request.url), { method: "GET" }));
        if (assetRes.ok) {
          const headers = new Headers(assetRes.headers);
          headers.set("Content-Type", "application/json; charset=utf-8");
          headers.set("Cache-Control", "no-cache");
          return withSecurityHeaders(headOnly ? new Response(null, { status: 200, headers }) : new Response(assetRes.body, { status: 200, headers }));
        }
        const res = Response.json(buildServerCard(origin), { status: 200, headers: { "Cache-Control": "no-cache" } });
        return withSecurityHeaders(headOnly ? new Response(null, { status: 200, headers: res.headers }) : res);
      }

      // Live remote strictly zero-knowledge MCP JSON-RPC 2.0 relay
      if (pathname === "/mcp") {
        if (method !== "POST") {
          return jsonNoStore({ error: "Method not allowed; send JSON-RPC 2.0 via POST /mcp" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const mcpRes = await handleRemoteMcpRpc(request, origin, {
          checkEnvelope: (id) => fetchBlobMeta(id, env, ctx),
          getRecipientPubkey: async (id) => {
            const pk = await fetchPubkeyRecord(id, env, ctx);
            if ("upstreamError" in pk && pk.upstreamError) {
              return { exists: false, upstreamError: true, error: pk.error };
            }
            if (!pk.exists) return { exists: false };
            const bytes = new Uint8Array(await pk.obj.arrayBuffer());
            return {
              exists: true,
              id: pk.data.id,
              label: pk.data.label,
              pubSha256: pk.data.pubSha256,
              expiresAt: pk.data.expiresAt,
              bytes,
            };
          },
          getIntegrityManifest: async () => {
            const r = await env.ASSETS.fetch(new Request(new URL("/.well-known/integrity.json", url)));
            if (!r.ok) return null;
            return (await r.json()) as Record<string, unknown>;
          },
        });
        return withSecurityHeaders(mcpRes, {
          "Cache-Control": "no-store",
          ...NO_INDEX_HEADER,
          ...quota.headers,
        });
      }

      // Core REST API routes (all Cache-Control: no-store, X-Robots-Tag: noindex, X-RateLimit-*)
      if (pathname === "/api/v1/health") {
        if (method !== "GET" && method !== "HEAD") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        return jsonNoStore(
          {
            ok: true,
            zeroKnowledge: true,
            version: VERSION,
            mcp: true,
          },
          200,
          quota.headers,
          headOnly
        );
      }

      if (pathname === "/api/v1/blobs") {
        if (method !== "POST") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        return await handleCreateBlob(request, url, env);
      }

      const mBlobMeta = /^\/api\/v1\/blobs\/([^/]+)\/meta$/.exec(pathname);
      if (mBlobMeta) {
        if (method !== "GET" && method !== "HEAD") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mBlobMeta[1]!;
        if (!ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers, headOnly);
        return await handleBlobMeta(id, env, ctx, quota.headers, headOnly);
      }

      const mBlobClaim = /^\/api\/v1\/blobs\/([^/]+)\/claim$/.exec(pathname);
      if (mBlobClaim) {
        if (method !== "POST") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mBlobClaim[1]!;
        if (!ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers);
        return await handleBlobClaim(id, env, ctx, quota.headers);
      }

      const mBlobId = /^\/api\/v1\/blobs\/([^/]+)$/.exec(pathname);
      if (mBlobId) {
        if (method !== "DELETE") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mBlobId[1]!;
        if (!ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers);
        return await handleDeleteBlob(request, id, env, ctx, quota.headers);
      }

      // Zero-knowledge encrypted WebRTC P2P signaling channel (10-min TTL, burn-on-handshake)
      if (pathname === "/api/v1/p2p") {
        if (method !== "POST") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        return await handleCreateP2p(request, env);
      }

      const mP2pOffer = /^\/api\/v1\/p2p\/([^/]+)\/offer$/.exec(pathname);
      if (mP2pOffer) {
        if (method !== "GET" && method !== "HEAD") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mP2pOffer[1]!;
        if (!P2P_ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers, headOnly);
        return await handleGetP2pOffer(id, env, quota.headers, headOnly);
      }

      const mP2pAnswer = /^\/api\/v1\/p2p\/([^/]+)\/answer$/.exec(pathname);
      if (mP2pAnswer) {
        if (method !== "POST" && method !== "GET") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mP2pAnswer[1]!;
        if (!P2P_ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers);
        if (method === "POST") return await handlePostP2pAnswer(request, id, env, quota.headers);
        return await handleGetP2pAnswer(request, id, env, quota.headers);
      }

      const mP2pId = /^\/api\/v1\/p2p\/([^/]+)$/.exec(pathname);
      if (mP2pId) {
        if (method !== "DELETE") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mP2pId[1]!;
        if (!P2P_ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers);
        return await handleDeleteP2p(request, id, env, quota.headers);
      }

      if (pathname === "/api/v1/pubkeys") {
        if (method !== "POST") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        return await handleCreatePubkey(request, env);
      }

      const mPubkey = /^\/api\/v1\/pubkeys\/([^/]+)$/.exec(pathname);
      if (mPubkey) {
        if (method !== "GET" && method !== "HEAD") {
          return jsonNoStore({ error: "Method not allowed" }, 405);
        }
        const quota = await checkQuota(request, env, "read", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mPubkey[1]!;
        if (!ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers, headOnly);
        return await handleGetPubkey(id, env, ctx, quota.headers, headOnly);
      }

      // Post-Quantum Forward Secrecy One-Time Prekey Pool (reuses VaultDropBoxDO, zero new bindings)
      const mPrekeysUpload = /^\/api\/v1\/inbox\/([^/]+)\/prekeys$/.exec(pathname);
      if (mPrekeysUpload) {
        if (method !== "POST") return jsonNoStore({ error: "Method not allowed" }, 405);
        const quota = await checkQuota(request, env, "pubkey", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mPrekeysUpload[1]!;
        if (!ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers);
        return await handleUploadPrekeys(request, id, env, quota.headers);
      }

      const mPrekeyPop = /^\/api\/v1\/inbox\/([^/]+)\/prekey$/.exec(pathname);
      if (mPrekeyPop) {
        if (method !== "POST") return jsonNoStore({ error: "Method not allowed; use POST to claim a one-time prekey" }, 405);
        const quota = await checkQuota(request, env, "prekey_pop", 0, 1);
        if (quota.denied) return quota.denied;
        const id = mPrekeyPop[1]!;
        if (!ID_RE.test(id)) return jsonNoStore({ error: "Invalid id" }, 400, quota.headers);
        return await handlePopPrekey(id, env, ctx, quota.headers);
      }

      if (pathname.startsWith("/api/")) {
        return jsonNoStore({ error: "Not found" }, 404, undefined, headOnly);
      }

      // Root content negotiation + SPA entry points (NEVER burn on GET or HEAD!)
      if (method === "GET" || method === "HEAD") {
        if (pathname === "/") {
          const fmt = negotiateRootFormat(request);
          if (fmt === "json") {
            const res = Response.json(buildCapabilityCard(origin), {
              status: 200,
              headers: { "Cache-Control": "no-cache", ...ROOT_VARY_HEADER, Link: DISCOVERY_LINK },
            });
            return withSecurityHeaders(headOnly ? new Response(null, { status: 200, headers: res.headers }) : res);
          }
          if (fmt === "markdown") {
            return textResponse(
              buildLlmsTxt(origin),
              "text/markdown; charset=utf-8",
              "no-cache",
              { ...ROOT_VARY_HEADER, Link: DISCOVERY_LINK },
              headOnly
            );
          }
          return await serveSpaIndex(request, url, env, "no-cache", { ...ROOT_VARY_HEADER, Link: EARLY_HINTS_LINK });
        }
        if (/^\/s\/[A-Za-z0-9_-]{12,64}\/?$/.test(pathname)) {
          return await serveSpaIndex(request, url, env, "no-store", NO_INDEX_HEADER);
        }
        if (/^\/to\/[A-Za-z0-9_-]{12,64}\/?$/.test(pathname)) {
          return await serveSpaIndex(request, url, env, "no-store", NO_INDEX_HEADER);
        }
        if (/^\/p\/[A-Za-z0-9_-]{12,64}\/?$/.test(pathname)) {
          return await serveSpaIndex(request, url, env, "no-store", NO_INDEX_HEADER);
        }
      }

      // Static assets fallback (when Worker is invoked directly)
      const assetRes = await env.ASSETS.fetch(request);
      if (STATIC_MEDIA_PATHS.has(pathname)) {
        return withSecurityHeaders(assetRes, { "Cache-Control": STATIC_MEDIA_CACHE });
      }
      if (pathname === "/sw.js") {
        return withSecurityHeaders(assetRes, {
          "Content-Type": "text/javascript; charset=utf-8",
          "Cache-Control": "no-cache",
          "Service-Worker-Allowed": "/",
        });
      }
      if (pathname === "/manifest.webmanifest") {
        return withSecurityHeaders(assetRes, {
          "Content-Type": "application/manifest+json; charset=utf-8",
          "Cache-Control": "no-cache",
        });
      }
      if (pathname === "/.well-known/integrity.json") {
        return withSecurityHeaders(assetRes, { "Cache-Control": "no-cache" });
      }
      if (pathname === "/brave-new-local.html") {
        return withSecurityHeaders(assetRes, {
          "Content-Disposition": 'attachment; filename="brave-new-local.html"',
          "Cache-Control": "no-cache",
        });
      }
      if (pathname === "/brave-cli.mjs") {
        return withSecurityHeaders(assetRes, {
          "Content-Type": "text/javascript; charset=utf-8",
          "Cache-Control": "no-cache",
        });
      }
      return withSecurityHeaders(assetRes);
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "unhandled_error",
          route: redactRoutePath(pathname),
          method,
          error: redactErrorMessage(err),
        })
      );
      return jsonNoStore({ error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
