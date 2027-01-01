import type { BlobRecord, Env, P2pSignalRecord, QuotaCheckResult } from "./env.ts";

const STATE_KEY = "blob";
const P2P_KEY = "p2p";
const QUOTA_KEY = "quota";
const ORPHAN_KEY = "orphan_r2_key";
const BURN_FALLBACK_ALARM_MS = 15 * 60 * 1000;
const QUOTA_IDLE_TTL_MS = 60 * 60 * 1000;
const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const P2P_ID_RE = /^p2p_[A-Za-z0-9_-]{16,48}$/;
const P2P_MAX_B64_LEN = 44_000;

export const DEFAULT_MAX_DOWNLOADS_TIMED = 50;
export const BLOB_BURST_LIMIT = 12;
export const BLOB_BURST_WINDOW_SEC = 600;
export const BLOB_HOUR_LIMIT = 40;
export const BLOB_HOUR_BYTES_LIMIT = 200 * 1024 * 1024; // 200 MiB / hour
export const PUBKEY_HOUR_LIMIT = 10;
export const PREKEY_POP_BURST_LIMIT = 4;
export const PREKEY_POP_BURST_WINDOW_SEC = 600;
export const PREKEY_POP_HOUR_LIMIT = 12;
export const READ_MINUTE_LIMIT = 120;
export const HOUR_WINDOW_SEC = 3600;
export const MINUTE_WINDOW_SEC = 60;

function ctHexEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isValidBlobRecord(v: unknown): v is BlobRecord {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  const shaOk =
    r.ciphertextSha256 === undefined ||
    (typeof r.ciphertextSha256 === "string" && LOWER_HEX64_RE.test(r.ciphertextSha256));
  const delOk =
    r.deleteTokenSha256 === undefined ||
    (typeof r.deleteTokenSha256 === "string" && LOWER_HEX64_RE.test(r.deleteTokenSha256));
  const dlOk =
    r.downloads === undefined ||
    (typeof r.downloads === "number" && Number.isSafeInteger(r.downloads) && r.downloads >= 0);
  const maxDlOk =
    r.maxDownloads === undefined ||
    (typeof r.maxDownloads === "number" &&
      Number.isSafeInteger(r.maxDownloads) &&
      r.maxDownloads >= 1 &&
      r.maxDownloads <= 1000);
  return (
    typeof r.id === "string" &&
    r.id.length >= 16 &&
    r.id.length <= 64 &&
    typeof r.r2Key === "string" &&
    r.r2Key.startsWith("v2/") &&
    typeof r.sizeBytes === "number" &&
    Number.isSafeInteger(r.sizeBytes) &&
    r.sizeBytes >= 16 &&
    shaOk &&
    delOk &&
    dlOk &&
    maxDlOk &&
    typeof r.burnAfterRead === "boolean" &&
    typeof r.createdAt === "string" &&
    typeof r.expiresAt === "string" &&
    typeof r.expiresAtMs === "number" &&
    Number.isSafeInteger(r.expiresAtMs) &&
    r.expiresAtMs > 0 &&
    typeof r.claimed === "boolean"
  );
}

function isValidP2pSignalRecord(v: unknown): v is P2pSignalRecord {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  const authOk =
    r.answerAuthSha256 === undefined ||
    (typeof r.answerAuthSha256 === "string" && LOWER_HEX64_RE.test(r.answerAuthSha256));
  return (
    typeof r.id === "string" &&
    P2P_ID_RE.test(r.id) &&
    typeof r.tokenSha256 === "string" &&
    LOWER_HEX64_RE.test(r.tokenSha256) &&
    authOk &&
    typeof r.offerB64 === "string" &&
    r.offerB64.length >= 36 &&
    r.offerB64.length <= P2P_MAX_B64_LEN &&
    r.answerB64 === null &&
    typeof r.createdAt === "string" &&
    typeof r.expiresAt === "string" &&
    typeof r.expiresAtMs === "number" &&
    Number.isSafeInteger(r.expiresAtMs) &&
    r.expiresAtMs > 0
  );
}

function effectiveMaxDownloads(state: BlobRecord): number {
  return state.maxDownloads ?? (state.burnAfterRead ? 1 : DEFAULT_MAX_DOWNLOADS_TIMED);
}

function effectiveDownloads(state: BlobRecord): number {
  if (typeof state.downloads === "number") return state.downloads;
  return state.claimed ? effectiveMaxDownloads(state) : 0;
}

/**
 * Per-blob SQLite-backed Durable Object providing linearizable atomic burn-after-reading,
 * maxDownloads enforcement (1 for burn, 50 for timed drops), creator-held DELETE verification,
 * pre-break ciphertext SHA-256 seal metadata, and guaranteed R2 expiry alarms.
 */
export class VaultBlobDO implements DurableObject {
  private readonly ctx: DurableObjectState;
  private readonly env: Env;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method;

    if (method === "POST" && pathname === "/init") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      if (!isValidBlobRecord(body)) {
        return Response.json({ ok: false, error: "Invalid blob metadata" }, { status: 400 });
      }
      const record: BlobRecord = {
        ...body,
        downloads: body.downloads ?? 0,
        maxDownloads: body.maxDownloads ?? (body.burnAfterRead ? 1 : DEFAULT_MAX_DOWNLOADS_TIMED),
      };
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const existing = await txn.get<BlobRecord>(STATE_KEY);
        if (existing) {
          return { status: 409, body: { ok: false, error: "Blob already initialized" } };
        }
        await txn.put(STATE_KEY, record);
        await txn.setAlarm(record.expiresAtMs);
        return { status: 201, body: { ok: true } };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    if (method === "GET" && (pathname === "/meta" || pathname === "/prepare-claim")) {
      const state = await this.ctx.storage.get<BlobRecord>(STATE_KEY);
      if (!state) {
        return Response.json({ exists: false }, { status: 404 });
      }
      if (Date.now() >= state.expiresAtMs) {
        return Response.json({ exists: false, expiredR2Key: state.r2Key }, { status: 404 });
      }
      const maxDownloads = effectiveMaxDownloads(state);
      const downloads = effectiveDownloads(state);
      if (state.claimed || downloads >= maxDownloads) {
        return Response.json({ exists: false }, { status: 404 });
      }
      if (pathname === "/prepare-claim") {
        // Internal only. This lookup never grants permission to return bytes.
        return Response.json({ r2Key: state.r2Key });
      }
      return Response.json(
        {
          exists: true,
          id: state.id,
          burnAfterRead: state.burnAfterRead,
          expiresAt: state.expiresAt,
          sizeBytes: state.sizeBytes,
          ciphertextSha256: state.ciphertextSha256 ?? null,
          maxDownloads,
          remainingDownloads: Math.max(0, maxDownloads - downloads),
        },
        { status: 200 }
      );
    }

    if (method === "POST" && pathname === "/claim") {
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const state = await txn.get<BlobRecord>(STATE_KEY);
        if (!state) {
          return { status: 404, body: { allowed: false } };
        }
        const now = Date.now();
        if (now >= state.expiresAtMs) {
          // Retain the expiry alarm and record until R2 deletion succeeds.
          return {
            status: 404,
            body: { allowed: false, expiredR2Key: state.r2Key },
          };
        }
        const maxDownloads = effectiveMaxDownloads(state);
        const downloads = effectiveDownloads(state);
        if (state.claimed || downloads >= maxDownloads) {
          // Do not delete R2 here: the winning concurrent claimer owns immediate purge.
          return { status: 404, body: { allowed: false } };
        }

        const nextDownloads = downloads + 1;
        const burnNow = state.burnAfterRead || nextDownloads >= maxDownloads;
        await txn.put(STATE_KEY, {
          ...state,
          downloads: nextDownloads,
          maxDownloads,
          claimed: burnNow,
        });
        if (burnNow) {
          const fallbackAlarmMs = Math.min(state.expiresAtMs, now + BURN_FALLBACK_ALARM_MS);
          await txn.setAlarm(fallbackAlarmMs);
        }

        return {
          status: 200,
          body: {
            allowed: true,
            id: state.id,
            r2Key: state.r2Key,
            sizeBytes: state.sizeBytes,
            ciphertextSha256: state.ciphertextSha256 ?? null,
            expiresAt: state.expiresAt,
            burnAfterRead: state.burnAfterRead,
            downloads: nextDownloads,
            maxDownloads,
            remainingDownloads: Math.max(0, maxDownloads - nextDownloads),
            burnNow,
          },
        };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    if (method === "POST" && pathname === "/delete") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      const tokenSha256 =
        typeof body === "object" && body !== null && typeof (body as Record<string, unknown>).tokenSha256 === "string"
          ? ((body as Record<string, unknown>).tokenSha256 as string).toLowerCase()
          : "";
      if (!LOWER_HEX64_RE.test(tokenSha256)) {
        return Response.json({ ok: false, error: "Invalid delete token" }, { status: 403 });
      }

      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const state = await txn.get<BlobRecord>(STATE_KEY);
        if (!state) {
          return { status: 404, body: { ok: false, error: "Not found" } };
        }
        const now = Date.now();
        if (now >= state.expiresAtMs) {
          // Retain the expiry alarm and record until R2 deletion succeeds.
          return { status: 404, body: { ok: false, error: "Not found", expiredR2Key: state.r2Key } };
        }
        const maxDownloads = effectiveMaxDownloads(state);
        const downloads = effectiveDownloads(state);
        if (state.claimed || downloads >= maxDownloads) {
          return { status: 404, body: { ok: false, error: "Not found" } };
        }
        if (!state.deleteTokenSha256 || !ctHexEq(state.deleteTokenSha256, tokenSha256)) {
          return { status: 403, body: { ok: false, error: "Invalid delete token" } };
        }
        await txn.put(STATE_KEY, { ...state, claimed: true, downloads: maxDownloads, maxDownloads });
        const fallbackAlarmMs = Math.min(state.expiresAtMs, now + BURN_FALLBACK_ALARM_MS);
        await txn.setAlarm(fallbackAlarmMs);
        return { status: 200, body: { ok: true, burned: true, r2Key: state.r2Key } };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    if (method === "POST" && pathname === "/purge") {
      await this.ctx.storage.deleteAll();
      return Response.json({ ok: true }, { status: 200 });
    }

    // Zero-knowledge ephemeral WebRTC P2P signaling (10-min TTL, burn-on-handshake, $0 R2)
    if (method === "POST" && pathname === "/p2p/init") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      if (!isValidP2pSignalRecord(body)) {
        return Response.json({ ok: false, error: "Invalid P2P signal record" }, { status: 400 });
      }
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const existing = await txn.get<P2pSignalRecord>(P2P_KEY);
        if (existing) {
          return { status: 409, body: { ok: false, error: "Room already initialized" } };
        }
        await txn.put(P2P_KEY, body);
        await txn.setAlarm(body.expiresAtMs);
        return { status: 201, body: { ok: true } };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    if (method === "GET" && pathname === "/p2p/offer") {
      const state = await this.ctx.storage.get<P2pSignalRecord>(P2P_KEY);
      if (!state) {
        return Response.json({ exists: false }, { status: 404 });
      }
      if (Date.now() >= state.expiresAtMs) {
        await this.ctx.storage.deleteAll();
        return Response.json({ exists: false }, { status: 404 });
      }
      if (state.answerB64 !== null) {
        return Response.json({ exists: false, error: "P2P room already claimed" }, { status: 409 });
      }
      return Response.json(
        { exists: true, id: state.id, offerB64: state.offerB64, expiresAt: state.expiresAt },
        { status: 200 }
      );
    }

    if (method === "POST" && pathname === "/p2p/answer") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      const answerB64 =
        typeof body === "object" && body !== null && typeof (body as Record<string, unknown>).answerB64 === "string"
          ? ((body as Record<string, unknown>).answerB64 as string)
          : "";
      const answerAuthSha256 =
        typeof body === "object" && body !== null && typeof (body as Record<string, unknown>).answerAuthSha256 === "string"
          ? ((body as Record<string, unknown>).answerAuthSha256 as string).toLowerCase()
          : "";
      if (answerB64.length < 36 || answerB64.length > P2P_MAX_B64_LEN) {
        return Response.json({ ok: false, error: "Invalid encrypted answer payload" }, { status: 400 });
      }
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const state = await txn.get<P2pSignalRecord>(P2P_KEY);
        if (!state) {
          return { status: 404, body: { ok: false, error: "Not found" } };
        }
        if (Date.now() >= state.expiresAtMs) {
          await txn.delete(P2P_KEY);
          await txn.deleteAlarm();
          return { status: 404, body: { ok: false, error: "Not found" } };
        }
        if (state.answerAuthSha256) {
          if (!LOWER_HEX64_RE.test(answerAuthSha256) || !ctHexEq(state.answerAuthSha256, answerAuthSha256)) {
            return { status: 403, body: { ok: false, error: "Invalid or missing P2P answer capability" } };
          }
        }
        if (state.answerB64 !== null) {
          return { status: 409, body: { ok: false, error: "Answer already submitted" } };
        }
        await txn.put(P2P_KEY, { ...state, answerB64 });
        return { status: 200, body: { ok: true } };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    if (method === "POST" && pathname === "/p2p/poll") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      const tokenSha256 =
        typeof body === "object" && body !== null && typeof (body as Record<string, unknown>).tokenSha256 === "string"
          ? ((body as Record<string, unknown>).tokenSha256 as string).toLowerCase()
          : "";
      if (!LOWER_HEX64_RE.test(tokenSha256)) {
        return Response.json({ ok: false, error: "Invalid token" }, { status: 403 });
      }
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const state = await txn.get<P2pSignalRecord>(P2P_KEY);
        if (!state) {
          return { status: 404, body: { ok: false, error: "Not found" } as Record<string, unknown> | null };
        }
        if (Date.now() >= state.expiresAtMs) {
          await txn.delete(P2P_KEY);
          await txn.deleteAlarm();
          return { status: 404, body: { ok: false, error: "Not found" } as Record<string, unknown> | null };
        }
        if (!ctHexEq(state.tokenSha256, tokenSha256)) {
          return { status: 403, body: { ok: false, error: "Invalid token" } as Record<string, unknown> | null };
        }
        if (state.answerB64 === null) {
          return { status: 204, body: null };
        }
        const answerB64 = state.answerB64;
        await txn.delete(P2P_KEY);
        await txn.deleteAlarm();
        return { status: 200, body: { ok: true, burned: true, answerB64 } as Record<string, unknown> | null };
      });
      if (outcome.status === 204) return new Response(null, { status: 204 });
      return Response.json(outcome.body, { status: outcome.status });
    }

    if (method === "POST" && pathname === "/p2p/delete") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      const tokenSha256 =
        typeof body === "object" && body !== null && typeof (body as Record<string, unknown>).tokenSha256 === "string"
          ? ((body as Record<string, unknown>).tokenSha256 as string).toLowerCase()
          : "";
      if (!LOWER_HEX64_RE.test(tokenSha256)) {
        return Response.json({ ok: false, error: "Invalid token" }, { status: 403 });
      }
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const state = await txn.get<P2pSignalRecord>(P2P_KEY);
        if (!state) {
          return { status: 404, body: { ok: false, error: "Not found" } };
        }
        if (Date.now() >= state.expiresAtMs) {
          await txn.delete(P2P_KEY);
          await txn.deleteAlarm();
          return { status: 404, body: { ok: false, error: "Not found" } };
        }
        if (!ctHexEq(state.tokenSha256, tokenSha256)) {
          return { status: 403, body: { ok: false, error: "Invalid token" } };
        }
        await txn.delete(P2P_KEY);
        await txn.deleteAlarm();
        return { status: 200, body: { ok: true, burned: true } };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    // Register an orphaned R2 blob object for guaranteed alarm-backed cleanup after failed /init + rollback
    if (method === "POST" && pathname === "/orphan-cleanup") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      const r2Key =
        typeof body === "object" && body !== null && typeof (body as Record<string, unknown>).r2Key === "string"
          ? ((body as Record<string, unknown>).r2Key as string)
          : "";
      if (!r2Key.startsWith("v2/") || r2Key.length > 128) {
        return Response.json({ ok: false, error: "Invalid orphan r2Key" }, { status: 400 });
      }
      await this.ctx.storage.transaction(async (txn) => {
        const existing = await txn.get<BlobRecord>(STATE_KEY);
        if (existing) return;
        await txn.put(ORPHAN_KEY, r2Key);
        await txn.setAlarm(Date.now() + 5 * 60 * 1000);
      });
      return Response.json({ ok: true }, { status: 200 });
    }

    return Response.json({ error: "Not found" }, { status: 404 });
  }

  async alarm(): Promise<void> {
    const p2p = await this.ctx.storage.get<P2pSignalRecord>(P2P_KEY);
    if (p2p) {
      if (Date.now() < p2p.expiresAtMs) {
        await this.ctx.storage.setAlarm(p2p.expiresAtMs);
        return;
      }
      await this.ctx.storage.deleteAll();
      return;
    }
    const orphanR2Key = await this.ctx.storage.get<string>(ORPHAN_KEY);
    const state = await this.ctx.storage.get<BlobRecord>(STATE_KEY);
    if (!state) {
      if (!orphanR2Key) return;
      try {
        await this.env.VAULT_BLOBS.delete(orphanR2Key);
      } catch {
        await this.ctx.storage.setAlarm(Date.now() + BURN_FALLBACK_ALARM_MS);
        return;
      }
      await this.ctx.storage.deleteAll();
      return;
    }
    const now = Date.now();
    const maxDownloads = effectiveMaxDownloads(state);
    const downloads = effectiveDownloads(state);
    const done = state.claimed || downloads >= maxDownloads;
    if (now < state.expiresAtMs && !done) {
      await this.ctx.storage.setAlarm(state.expiresAtMs);
      return;
    }
    // Delete R2 before DO storage; schedule an explicit replacement alarm if R2 is unavailable
    // so outages longer than platform automatic retries never strand expired objects.
    try {
      await this.env.VAULT_BLOBS.delete(state.r2Key);
    } catch {
      await this.ctx.storage.setAlarm(Date.now() + BURN_FALLBACK_ALARM_MS);
      return;
    }
    await this.ctx.storage.deleteAll();
  }
}

interface QuotaState {
  burstBucket: number;
  burstCount: number;
  hourBucket: number;
  hourBlobCount: number;
  hourBlobBytes: number;
  hourPubkeyCount: number;
  prekeyBurstBucket?: number;
  prekeyBurstCount?: number;
  prekeyHourCount?: number;
  minBucket: number;
  minReadCount: number;
  lastActiveMs: number;
}

/**
 * Strongly consistent atomic per-IP sharded SQLite rate & byte limiter.
 * Sharded by SHA-256(hashed IP) only; auto-deletes storage via alarm() after 1 hour idle.
 * Preserves the migrated v2 VaultQuotaDO SQLite class without requiring a new migration.
 */
export class VaultQuotaDO implements DurableObject {
  private readonly ctx: DurableObjectState;

  constructor(ctx: DurableObjectState) {
    this.ctx = ctx;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/check") {
      return Response.json({ error: "Not found" }, { status: 404 });
    }
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "Malformed JSON" }, { status: 400 });
    }
    const req = (typeof body === "object" && body !== null ? body : {}) as {
      scope?: unknown;
      bytes?: unknown;
      count?: unknown;
    };
    const scope = req.scope;
    if (scope !== "blob" && scope !== "pubkey" && scope !== "read" && scope !== "prekey_pop") {
      return Response.json({ error: "Invalid quota scope" }, { status: 400 });
    }
    const bytes =
      typeof req.bytes === "number" && Number.isSafeInteger(req.bytes) && req.bytes >= 0 ? req.bytes : 0;
    const count =
      typeof req.count === "number" && Number.isSafeInteger(req.count) && req.count >= 0 ? req.count : 1;

    const result = await this.ctx.storage.transaction<QuotaCheckResult>(async (txn) => {
      const nowMs = Date.now();
      const nowSec = Math.floor(nowMs / 1000);
      const curBurst = Math.floor(nowSec / BLOB_BURST_WINDOW_SEC);
      const curHour = Math.floor(nowSec / HOUR_WINDOW_SEC);
      const curMin = Math.floor(nowSec / MINUTE_WINDOW_SEC);

      const prev = await txn.get<QuotaState>(QUOTA_KEY);
      const curPrekeyBurst = Math.floor(nowSec / PREKEY_POP_BURST_WINDOW_SEC);
      const st: QuotaState = {
        burstBucket: curBurst,
        burstCount: prev && prev.burstBucket === curBurst ? prev.burstCount : 0,
        hourBucket: curHour,
        hourBlobCount: prev && prev.hourBucket === curHour ? prev.hourBlobCount : 0,
        hourBlobBytes: prev && prev.hourBucket === curHour ? prev.hourBlobBytes : 0,
        hourPubkeyCount: prev && prev.hourBucket === curHour ? prev.hourPubkeyCount : 0,
        prekeyBurstBucket: curPrekeyBurst,
        prekeyBurstCount: prev && prev.prekeyBurstBucket === curPrekeyBurst ? (prev.prekeyBurstCount ?? 0) : 0,
        prekeyHourCount: prev && prev.hourBucket === curHour ? (prev.prekeyHourCount ?? 0) : 0,
        minBucket: curMin,
        minReadCount: prev && prev.minBucket === curMin ? prev.minReadCount : 0,
        lastActiveMs: nowMs,
      };

      const burstReset = (curBurst + 1) * BLOB_BURST_WINDOW_SEC;
      const prekeyBurstReset = (curPrekeyBurst + 1) * PREKEY_POP_BURST_WINDOW_SEC;
      const hourReset = (curHour + 1) * HOUR_WINDOW_SEC;
      const minReset = (curMin + 1) * MINUTE_WINDOW_SEC;

      if (scope === "blob") {
        const denials: QuotaCheckResult[] = [];
        if (count > 0 && st.burstCount + count > BLOB_BURST_LIMIT) {
          denials.push({
            allowed: false,
            limit: BLOB_BURST_LIMIT,
            remaining: 0,
            resetSec: burstReset,
            retryAfter: Math.max(1, burstReset - nowSec),
            reason: "Burst rate limit exceeded (max 12 drops per 10 minutes).",
          });
        }
        if (count > 0 && st.hourBlobCount + count > BLOB_HOUR_LIMIT) {
          denials.push({
            allowed: false,
            limit: BLOB_HOUR_LIMIT,
            remaining: 0,
            resetSec: hourReset,
            retryAfter: Math.max(1, hourReset - nowSec),
            reason: "Hourly drop limit exceeded (max 40 drops per hour).",
          });
        }
        if (
          st.hourBlobBytes + bytes > BLOB_HOUR_BYTES_LIMIT ||
          (bytes === 0 && st.hourBlobBytes >= BLOB_HOUR_BYTES_LIMIT)
        ) {
          denials.push({
            allowed: false,
            limit: BLOB_HOUR_BYTES_LIMIT,
            remaining: 0,
            resetSec: hourReset,
            retryAfter: Math.max(1, hourReset - nowSec),
            reason: "Hourly bandwidth limit exceeded (max 200 MiB per hour).",
          });
        }
        if (denials.length > 0) {
          denials.sort((a, b) => (b.retryAfter ?? 0) - (a.retryAfter ?? 0));
          return denials[0]!;
        }
        st.burstCount += count;
        st.hourBlobCount += count;
        st.hourBlobBytes += bytes;
        await txn.put(QUOTA_KEY, st);
        await txn.setAlarm(nowMs + QUOTA_IDLE_TTL_MS + 60_000);
        const burstRem = Math.max(0, BLOB_BURST_LIMIT - st.burstCount);
        const hourRem = Math.max(0, BLOB_HOUR_LIMIT - st.hourBlobCount);
        if (burstRem <= hourRem) {
          return { allowed: true, limit: BLOB_BURST_LIMIT, remaining: burstRem, resetSec: burstReset };
        }
        return { allowed: true, limit: BLOB_HOUR_LIMIT, remaining: hourRem, resetSec: hourReset };
      }

      if (scope === "pubkey") {
        if (st.hourPubkeyCount + count > PUBKEY_HOUR_LIMIT) {
          return {
            allowed: false,
            limit: PUBKEY_HOUR_LIMIT,
            remaining: 0,
            resetSec: hourReset,
            retryAfter: Math.max(1, hourReset - nowSec),
            reason: "Hourly drop-link limit exceeded (max 10 per hour).",
          };
        }
        st.hourPubkeyCount += count;
        await txn.put(QUOTA_KEY, st);
        await txn.setAlarm(nowMs + QUOTA_IDLE_TTL_MS + 60_000);
        return {
          allowed: true,
          limit: PUBKEY_HOUR_LIMIT,
          remaining: Math.max(0, PUBKEY_HOUR_LIMIT - st.hourPubkeyCount),
          resetSec: hourReset,
        };
      }

      if (scope === "prekey_pop") {
        const denials: QuotaCheckResult[] = [];
        if ((st.prekeyBurstCount ?? 0) + count > PREKEY_POP_BURST_LIMIT) {
          denials.push({
            allowed: false,
            limit: PREKEY_POP_BURST_LIMIT,
            remaining: 0,
            resetSec: prekeyBurstReset,
            retryAfter: Math.max(1, prekeyBurstReset - nowSec),
            reason: "One-time key burst rate limit exceeded (max 4 per 10 minutes).",
          });
        }
        if ((st.prekeyHourCount ?? 0) + count > PREKEY_POP_HOUR_LIMIT) {
          denials.push({
            allowed: false,
            limit: PREKEY_POP_HOUR_LIMIT,
            remaining: 0,
            resetSec: hourReset,
            retryAfter: Math.max(1, hourReset - nowSec),
            reason: "Hourly one-time key limit exceeded (max 12 per hour).",
          });
        }
        if (denials.length > 0) {
          denials.sort((a, b) => (b.retryAfter ?? 0) - (a.retryAfter ?? 0));
          return denials[0]!;
        }
        st.prekeyBurstCount = (st.prekeyBurstCount ?? 0) + count;
        st.prekeyHourCount = (st.prekeyHourCount ?? 0) + count;
        await txn.put(QUOTA_KEY, st);
        await txn.setAlarm(nowMs + QUOTA_IDLE_TTL_MS + 60_000);
        const burstRem = Math.max(0, PREKEY_POP_BURST_LIMIT - st.prekeyBurstCount);
        const hourRem = Math.max(0, PREKEY_POP_HOUR_LIMIT - st.prekeyHourCount);
        if (burstRem <= hourRem) {
          return { allowed: true, limit: PREKEY_POP_BURST_LIMIT, remaining: burstRem, resetSec: prekeyBurstReset };
        }
        return { allowed: true, limit: PREKEY_POP_HOUR_LIMIT, remaining: hourRem, resetSec: hourReset };
      }

      // scope === "read" (meta, claim, delete, pubkey get, /mcp, health)
      if (st.minReadCount + count > READ_MINUTE_LIMIT) {
        return {
          allowed: false,
          limit: READ_MINUTE_LIMIT,
          remaining: 0,
          resetSec: minReset,
          retryAfter: Math.max(1, minReset - nowSec),
          reason: "Request rate limit exceeded (max 120 requests per minute).",
        };
      }
      st.minReadCount += count;
      await txn.put(QUOTA_KEY, st);
      await txn.setAlarm(nowMs + QUOTA_IDLE_TTL_MS + 60_000);
      return {
        allowed: true,
        limit: READ_MINUTE_LIMIT,
        remaining: Math.max(0, READ_MINUTE_LIMIT - st.minReadCount),
        resetSec: minReset,
      };
    });

    return Response.json(result, { status: result.allowed ? 200 : 429 });
  }

  async alarm(): Promise<void> {
    const st = await this.ctx.storage.get<QuotaState>(QUOTA_KEY);
    if (!st) return;
    const now = Date.now();
    if (now < st.lastActiveMs + QUOTA_IDLE_TTL_MS) {
      await this.ctx.storage.setAlarm(st.lastActiveMs + QUOTA_IDLE_TTL_MS + 60_000);
      return;
    }
    await this.ctx.storage.deleteAll();
  }
}

/**
 * Dormant migration-compatibility export for historical v2 Durable Object class.
 * No routes reference this class; keeping the export prevents destructive live
 * migration conflicts until an explicit v3 deleted_classes migration is chosen.
 */
export class VaultInboxDO implements DurableObject {
  async fetch(): Promise<Response> {
    return Response.json({ error: "Gone" }, { status: 410 });
  }
}
