import type { Env, OneTimePrekeyRecord, PubkeyRecord } from "./env.ts";

const STATE_KEY = "pubkey";
const PREKEY_IDS_KEY = "prekey_ids";
const PREKEY_PREFIX = "prekey:";
const SPENT_PREKEY_PREFIX = "spent_prekey:";
const PREKEY_POP_RL_KEY = "prekey_pop_rl";
const ORPHAN_KEY = "orphan_r2_key";
const RETRY_ALARM_MS = 15 * 60 * 1000;
const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const PREKEY_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const MAX_PREKEYS = 32;
export const PREKEY_POP_INBOX_MINUTE_LIMIT = 8;
const PREKEY_POP_INBOX_WINDOW_SEC = 60;

function ctHexEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function isValidPubkeyRecord(v: unknown): v is PubkeyRecord {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  return (
    typeof r.id === "string" &&
    r.id.length >= 12 &&
    r.id.length <= 64 &&
    typeof r.r2Key === "string" &&
    r.r2Key.startsWith("pubkeys/") &&
    typeof r.pubSha256 === "string" &&
    LOWER_HEX64_RE.test(r.pubSha256) &&
    (r.prekeyTokenSha256 === undefined ||
      (typeof r.prekeyTokenSha256 === "string" && LOWER_HEX64_RE.test(r.prekeyTokenSha256))) &&
    (r.prekeySignerPubHex === undefined ||
      (typeof r.prekeySignerPubHex === "string" && LOWER_HEX64_RE.test(r.prekeySignerPubHex))) &&
    typeof r.label === "string" &&
    r.label.length <= 64 &&
    typeof r.createdAt === "string" &&
    typeof r.expiresAt === "string" &&
    typeof r.expiresAtMs === "number" &&
    Number.isSafeInteger(r.expiresAtMs) &&
    r.expiresAtMs > 0
  );
}

/**
 * SQLite-backed Durable Object storing validated PIVPUB01/PIVPUB02 recipient public key
 * metadata AND a pool of up to 32 signed one-time ephemeral PQ prekeys (stored one per
 * SQLite key so 5-Family Sovereign 35 KB prekeys never approach DO per-value limits).
 * Secret keys are never accepted or stored.
 * Preserves the deployed VaultDropBoxDO class name for zero-downtime migration.
 */
export class VaultDropBoxDO implements DurableObject {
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
      if (!isValidPubkeyRecord(body)) {
        return Response.json({ ok: false, error: "Invalid public key record" }, { status: 400 });
      }
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const existing = await txn.get<PubkeyRecord>(STATE_KEY);
        if (existing) {
          return { status: 409, body: { ok: false, error: "Public key id already exists" } };
        }
        await txn.put(STATE_KEY, body);
        await txn.setAlarm(body.expiresAtMs);
        return { status: 201, body: { ok: true } };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    if (method === "GET" && pathname === "/meta") {
      const state = await this.ctx.storage.get<PubkeyRecord>(STATE_KEY);
      if (!state) {
        return Response.json({ exists: false }, { status: 404 });
      }
      if (Date.now() >= state.expiresAtMs) {
        return Response.json({ exists: false, expiredR2Key: state.r2Key }, { status: 404 });
      }
      const ids = (await this.ctx.storage.get<string[]>(PREKEY_IDS_KEY)) ?? [];
      return Response.json({ exists: true, ...state, prekeysRemaining: ids.length }, { status: 200 });
    }

    // Authenticated upload of up to 32 signed one-time ephemeral PQ public prekeys
    if (method === "POST" && pathname === "/prekeys") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ ok: false, error: "Malformed JSON" }, { status: 400 });
      }
      const r = body as {
        tokenSha256?: unknown;
        signerPubHex?: unknown;
        prekeys?: unknown;
      };
      if (typeof r?.tokenSha256 !== "string" || !LOWER_HEX64_RE.test(r.tokenSha256)) {
        return Response.json({ ok: false, error: "Prekey token required" }, { status: 403 });
      }
      if (!Array.isArray(r.prekeys) || r.prekeys.length < 1 || r.prekeys.length > MAX_PREKEYS) {
        return Response.json({ ok: false, error: `Expected 1..${MAX_PREKEYS} prekeys` }, { status: 400 });
      }
      const cleanList: OneTimePrekeyRecord[] = [];
      const seenIds = new Set<string>();
      for (const item of r.prekeys) {
        if (typeof item !== "object" || item === null) {
          return Response.json({ ok: false, error: "Malformed prekey entry" }, { status: 400 });
        }
        const e = item as Record<string, unknown>;
        if (
          typeof e.prekeyId !== "string" ||
          !PREKEY_ID_RE.test(e.prekeyId) ||
          seenIds.has(e.prekeyId) ||
          typeof e.pubkeyB64 !== "string" ||
          e.pubkeyB64.length < 64 ||
          typeof e.sigB64 !== "string" ||
          e.sigB64.length < 64
        ) {
          return Response.json({ ok: false, error: "Invalid prekey fields" }, { status: 400 });
        }
        seenIds.add(e.prekeyId);
        cleanList.push({ prekeyId: e.prekeyId, pubkeyB64: e.pubkeyB64, sigB64: e.sigB64 });
      }
      const signerPubHex =
        typeof r.signerPubHex === "string" && LOWER_HEX64_RE.test(r.signerPubHex)
          ? r.signerPubHex
          : undefined;

      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const state = await txn.get<PubkeyRecord>(STATE_KEY);
        if (!state) return { status: 404, body: { ok: false, error: "Public key not found" } };
        if (Date.now() >= state.expiresAtMs) {
          return { status: 404, body: { ok: false, error: "Public key expired", expiredR2Key: state.r2Key } };
        }
        if (!state.prekeyTokenSha256 || !ctHexEq(state.prekeyTokenSha256, r.tokenSha256 as string)) {
          return { status: 403, body: { ok: false, error: "Invalid prekey token" } };
        }
        if (signerPubHex && state.prekeySignerPubHex && !ctHexEq(state.prekeySignerPubHex, signerPubHex)) {
          return { status: 409, body: { ok: false, error: "Prekey signer key is already bound for this address" } };
        }
        const existingIds = (await txn.get<string[]>(PREKEY_IDS_KEY)) ?? [];
        const existingSet = new Set(existingIds);
        const nextIds = [...existingIds];
        for (const rec of cleanList) {
          if (nextIds.length >= MAX_PREKEYS) break;
          const alreadySpent = Boolean(await txn.get(`${SPENT_PREKEY_PREFIX}${rec.prekeyId}`));
          if (!existingSet.has(rec.prekeyId) && !alreadySpent) {
            existingSet.add(rec.prekeyId);
            nextIds.push(rec.prekeyId);
            await txn.put(`${PREKEY_PREFIX}${rec.prekeyId}`, rec);
          }
        }
        await txn.put(PREKEY_IDS_KEY, nextIds);
        if (signerPubHex && !state.prekeySignerPubHex) {
          await txn.put(STATE_KEY, { ...state, prekeySignerPubHex: signerPubHex });
        }
        return { status: 200, body: { ok: true, count: nextIds.length } };
      });
      return Response.json(outcome.body, { status: outcome.status });
    }

    // Atomic pop-and-burn of ONE one-time ephemeral PQ prekey (linearizable forward secrecy + per-inbox cap)
    if (method === "POST" && pathname === "/prekey/pop") {
      const outcome = await this.ctx.storage.transaction(async (txn) => {
        const state = await txn.get<PubkeyRecord>(STATE_KEY);
        if (!state) return { status: 404, body: { error: "Public key not found" } };
        const nowMs = Date.now();
        if (nowMs >= state.expiresAtMs) {
          return { status: 404, body: { error: "Public key expired", expiredR2Key: state.r2Key } };
        }
        const nowSec = Math.floor(nowMs / 1000);
        const bucket = Math.floor(nowSec / PREKEY_POP_INBOX_WINDOW_SEC);
        const prevRl = await txn.get<{ bucket: number; count: number }>(PREKEY_POP_RL_KEY);
        const used = prevRl && prevRl.bucket === bucket ? prevRl.count : 0;
        if (used >= PREKEY_POP_INBOX_MINUTE_LIMIT) {
          const retryAfter = Math.max(1, (bucket + 1) * PREKEY_POP_INBOX_WINDOW_SEC - nowSec);
          return {
            status: 429,
            body: {
              error: "Inbox one-time key rate limit exceeded. Please wait before retrying.",
              retryAfter,
            },
          };
        }
        const ids = (await txn.get<string[]>(PREKEY_IDS_KEY)) ?? [];
        while (ids.length > 0) {
          const nextId = ids.shift()!;
          const popped = await txn.get<OneTimePrekeyRecord>(`${PREKEY_PREFIX}${nextId}`);
          await txn.delete(`${PREKEY_PREFIX}${nextId}`);
          if (popped) {
            await txn.put(`${SPENT_PREKEY_PREFIX}${popped.prekeyId}`, 1);
            await txn.put(PREKEY_IDS_KEY, ids);
            await txn.put(PREKEY_POP_RL_KEY, { bucket, count: used + 1 });
            return {
              status: 200,
              body: {
                prekeyId: popped.prekeyId,
                pubkeyB64: popped.pubkeyB64,
                sigB64: popped.sigB64,
                signerPubHex: state.prekeySignerPubHex ?? "",
                remaining: ids.length,
              },
            };
          }
        }
        await txn.put(PREKEY_IDS_KEY, []);
        return { status: 204, body: null };
      });
      if (outcome.status === 204) return new Response(null, { status: 204 });
      return Response.json(outcome.body, { status: outcome.status });
    }

    // Register an orphaned R2 pubkey object for guaranteed alarm-backed cleanup after failed /init + rollback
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
      if (!r2Key.startsWith("pubkeys/") || r2Key.length > 128) {
        return Response.json({ ok: false, error: "Invalid orphan r2Key" }, { status: 400 });
      }
      await this.ctx.storage.transaction(async (txn) => {
        const existing = await txn.get<PubkeyRecord>(STATE_KEY);
        if (existing) return;
        await txn.put(ORPHAN_KEY, r2Key);
        await txn.setAlarm(Date.now() + 5 * 60 * 1000);
      });
      return Response.json({ ok: true }, { status: 200 });
    }

    return Response.json({ error: "Not found" }, { status: 404 });
  }

  async alarm(): Promise<void> {
    const orphanR2Key = await this.ctx.storage.get<string>(ORPHAN_KEY);
    const state = await this.ctx.storage.get<PubkeyRecord>(STATE_KEY);
    if (!state) {
      if (!orphanR2Key) return;
      try {
        await this.env.VAULT_BLOBS.delete(orphanR2Key);
      } catch {
        await this.ctx.storage.setAlarm(Date.now() + RETRY_ALARM_MS);
        return;
      }
      await this.ctx.storage.deleteAll();
      return;
    }
    if (Date.now() < state.expiresAtMs) {
      await this.ctx.storage.setAlarm(state.expiresAtMs);
      return;
    }
    try {
      await this.env.VAULT_BLOBS.delete(state.r2Key);
    } catch {
      await this.ctx.storage.setAlarm(Date.now() + RETRY_ALARM_MS);
      return;
    }
    await this.ctx.storage.deleteAll();
  }
}