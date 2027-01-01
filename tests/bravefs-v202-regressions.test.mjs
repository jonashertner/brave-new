/**
 * Permanent v2.0.2 Regression Suite covering ALL 25 confirmed findings
 * (HIGH-1..9, MEDIUM-1..9, LOW-1..7) across protocol, sync, S3/CAS/LocalDir stores,
 * WebDAV RFC 4918, local & remote MCP, Cloudflare Worker DO lifecycle,
 * browser UI, standalone offline HTML, and release seal consistency.
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { once } from "node:events";
import { execFileSync, spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { runInNewContext } from "node:vm";
import { fileURLToPath } from "node:url";

import * as nodeTree from "../protocol/bne-tree.mjs";
import * as storeMod from "../protocol/bne-store.mjs";
import * as syncMod from "../protocol/bne-sync.mjs";
import * as webdav from "../protocol/bne-webdav.mjs";
import * as nodeShamir from "../protocol/shamir.mjs";
import * as browserFs from "../site/bravefs-browser.js";
import * as siteShamir from "../site/shamir.js";
import * as bne2 from "../site/bne2.js";
import * as offlineEnv from "../site/offline-envelope.js";
import * as sealArt from "../site/seal-art.js";
import * as pivault2 from "../site/pivault2.js";
import * as cryptoEngine from "../site/crypto-engine.js";
import { createLocalServer } from "../site/brave-cli.mjs";
import worker, { VaultBlobDO, VaultDropBoxDO, VaultQuotaDO } from "../worker/src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(ROOT, "site/brave-cli.mjs");
const ENC = new TextEncoder();
const opts = { sigMode: "ed25519" };

// ---------------------------------------------------------------------------
// HIGH-1, HIGH-3, HIGH-4, HIGH-5, MEDIUM-2, MEDIUM-3, MEDIUM-6 (Tree + Sync)
// ---------------------------------------------------------------------------

test("HIGH-1: rotateSubtreeKeys on child revokes pre-existing ancestor leases on both Node and browser", async () => {
  for (const api of [nodeTree, browserFs]) {
    const { vaultKey } = await api.generateVaultKey(opts);
    const store = new browserFs.MemoryStore();
    try {
      await api.initVault(store, vaultKey, opts);
      await api.putFile(store, vaultKey, "/Work/Tax-2026/a.txt", ENC.encode("orig"), opts);
      await api.putFile(store, vaultKey, "/Other/b.txt", ENC.encode("other"), opts);
      const t0 = Date.now();
      const rootLease = await api.mintLease(store, vaultKey, "/", { ...opts, mode: "propose-rw", nowMs: t0 });
      const workLease = await api.mintLease(store, vaultKey, "/Work", { ...opts, mode: "propose-rw", nowMs: t0 });
      const otherLease = await api.mintLease(store, vaultKey, "/Other", { ...opts, mode: "propose-rw", nowMs: t0 });

      await api.rotateSubtreeKeys(store, vaultKey, "/Work/Tax-2026", { ...opts, nowMs: t0 + 100 });

      for (const tok of [rootLease.token, workLease.token]) {
        const ctx = await api.parseAndVerifyLease(tok, { nowMs: t0 + 200 });
        const prop = await api.proposeWriteWithLease(
          store,
          ctx,
          [{ op: "put", path: "/Work/Tax-2026/injected.txt", bytes: ENC.encode("bad") }],
          { nowMs: t0 + 200 }
        );
        await assert.rejects(
          () => api.acceptProposal(store, vaultKey, prop.proposalSnapId, { ...opts, nowMs: t0 + 200 }),
          /revoked/i
        );
      }

      // Disjoint folder lease (/Other) remains valid
      const otherCtx = await api.parseAndVerifyLease(otherLease.token, { nowMs: t0 + 200 });
      const okProp = await api.proposeWriteWithLease(
        store,
        otherCtx,
        [{ op: "put", path: "/Other/ok.txt", bytes: ENC.encode("still-allowed") }],
        { nowMs: t0 + 200 }
      );
      await api.acceptProposal(store, vaultKey, okProp.proposalSnapId, { ...opts, nowMs: t0 + 200 });
      assert.equal(Buffer.from((await api.readFile(store, vaultKey, "/Other/ok.txt")).bytes).toString(), "still-allowed");
    } finally {
      vaultKey.wipe();
    }
  }
});

test("HIGH-2: S3CompatibleStore.putHead sends conditional If-None-Match / If-Match headers and raises CAS_CONFLICT on 412/409", async () => {
  const objects = new Map();
  const etags = new Map();
  const seenHeaders = [];
  const md5 = (b) => `"${crypto.createHash("md5").update(b).digest("hex")}"`;

  const mockFetch = async (url, init = {}) => {
    const u = new URL(url);
    const key = u.pathname.replace(/^\/bucket\/?/, "");
    const hdrs = Object.fromEntries(Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
    if (init.method === "PUT") {
      if (key.startsWith("heads/")) seenHeaders.push(hdrs);
      if (hdrs["if-none-match"] === "*" && objects.has(key)) {
        return new Response("PreconditionFailed", { status: 412 });
      }
      if (hdrs["if-match"] && etags.get(key) !== hdrs["if-match"]) {
        return new Response("PreconditionFailed", { status: 412 });
      }
      const buf = new Uint8Array(init.body || []);
      const tag = md5(buf);
      objects.set(key, buf);
      etags.set(key, tag);
      return new Response("", { status: 200, headers: { ETag: tag } });
    }
    if (init.method === "GET") {
      const val = objects.get(key);
      if (!val) return new Response("NotFound", { status: 404 });
      return new Response(val, { status: 200, headers: { ETag: etags.get(key) } });
    }
    return new Response("Unsupported", { status: 400 });
  };

  const s3A = new storeMod.S3CompatibleStore({
    endpoint: "https://s3.example.invalid",
    bucket: "bucket",
    accessKeyId: "AKIAV202",
    secretAccessKey: "SECRETV202",
    fetchImpl: mockFetch,
  });
  const s3B = new storeMod.S3CompatibleStore({
    endpoint: "https://s3.example.invalid",
    bucket: "bucket",
    accessKeyId: "AKIAV202",
    secretAccessKey: "SECRETV202",
    fetchImpl: mockFetch,
  });

  const snapA = "a".repeat(64);
  const snapB = "b".repeat(64);
  const snapC = "c".repeat(64);

  await s3A.putHead("main", snapA, { expectedPrevSnapId: null });
  assert.equal(seenHeaders.at(-1)["if-none-match"], "*");
  // Duplicate create fails with CAS_CONFLICT
  await assert.rejects(() => s3B.putHead("main", snapB, { expectedPrevSnapId: null }), (e) => e?.code === "CAS_CONFLICT");

  assert.equal(await s3B.getHead("main"), snapA);
  await s3B.putHead("main", snapB, { expectedPrevSnapId: snapA });
  assert.ok(seenHeaders.at(-1)["if-match"]);
  // Stale writer expecting snapA fails with CAS_CONFLICT instead of overwriting snapB
  await assert.rejects(() => s3A.putHead("main", snapC, { expectedPrevSnapId: snapA }), (e) => e?.code === "CAS_CONFLICT");
  assert.equal(await s3A.getHead("main"), snapB);
});

test("HIGH-3: accepted and discarded proposals never resurrect on peer sync and cannot be re-accepted", async () => {
  const { vaultKey } = await nodeTree.generateVaultKey(opts);
  const a = new browserFs.MemoryStore();
  const b = new browserFs.MemoryStore();
  try {
    await nodeTree.initVault(a, vaultKey, opts);
    await nodeTree.putFile(a, vaultKey, "/doc.txt", ENC.encode("v0"), opts);
    await syncMod.syncVault(b, a, vaultKey, opts);

    const lease = await nodeTree.mintLease(a, vaultKey, "/", { ...opts, mode: "propose-rw" });
    const ctx = await nodeTree.parseAndVerifyLease(lease.token);
    const pAcc = (await nodeTree.proposeWriteWithLease(a, ctx, [{ op: "put", path: "/doc.txt", bytes: ENC.encode("v1") }])).proposalSnapId;
    const lease2 = await nodeTree.mintLease(a, vaultKey, "/", { ...opts, mode: "propose-rw" });
    const ctx2 = await nodeTree.parseAndVerifyLease(lease2.token);
    const pDisc = (await nodeTree.proposeWriteWithLease(a, ctx2, [{ op: "put", path: "/doc.txt", bytes: ENC.encode("bad") }])).proposalSnapId;

    await syncMod.syncVault(a, b, vaultKey, opts);
    assert.deepEqual(await b.listProposals(), [pAcc, pDisc].sort());

    await nodeTree.acceptProposal(a, vaultKey, pAcc, opts);
    await nodeTree.discardProposal(a, pDisc);
    assert.deepEqual(await a.listProposals(), []);

    await syncMod.syncVault(a, b, vaultKey, opts);
    assert.deepEqual(await a.listProposals(), []);
    assert.deepEqual(await b.listProposals(), []);

    // Even if re-inserted manually, acceptProposal refuses re-accepting an already-accepted proposal
    await a.putProposal(pAcc);
    await assert.rejects(() => nodeTree.acceptProposal(a, vaultKey, pAcc, opts), /already accepted/i);
  } finally {
    vaultKey.wipe();
  }
});

test("HIGH-4 & HIGH-5: depth > 64 mv/cp/proposal rejected cleanly; 255-char conflict names stay <= 255 chars", async () => {
  for (const api of [nodeTree, browserFs]) {
    const { vaultKey } = await api.generateVaultKey(opts);
    const store = new browserFs.MemoryStore();
    try {
      await api.initVault(store, vaultKey, opts);
      const deepSub = Array.from({ length: 26 }, (_, i) => `in${i}`).join("/") + "/leaf.txt";
      const target = "/" + Array.from({ length: 39 }, (_, i) => `to${i}`).join("/");
      await api.putFile(store, vaultKey, `/Src/${deepSub}`, ENC.encode("safe"), opts);
      const headBefore = await store.getHead("main");

      await assert.rejects(() => api.movePath(store, vaultKey, "/Src", target, opts), /depth/i);
      await assert.rejects(() => api.copyPath(store, vaultKey, "/Src", target, opts), /depth/i);
      assert.equal(await store.getHead("main"), headBefore);

      // Leased proposal mv exceeding depth 64 rejected on stage
      const scope = "/" + Array.from({ length: 35 }, (_, i) => `s${i}`).join("/");
      const sub20 = Array.from({ length: 20 }, (_, i) => `n${i}`).join("/");
      await api.putFile(store, vaultKey, `${scope}/src/${sub20}/leaf.txt`, ENC.encode("deep"), opts);
      const lease = await api.mintLease(store, vaultKey, scope, { ...opts, mode: "propose-rw" });
      const ctx = await api.parseAndVerifyLease(lease.token);
      const deepDest = Array.from({ length: 15 }, (_, i) => `t${i}`).join("/") + "/moved";
      await assert.rejects(() => api.proposeWriteWithLease(store, ctx, [{ op: "mv", from: "src", to: deepDest }]), /depth/i);

      // 255-char filename proposal conflict stays <= 255 chars
      const longPath = "/" + "q".repeat(251) + ".txt";
      await api.putFile(store, vaultKey, longPath, ENC.encode("base"), opts);
      const l2 = await api.mintLease(store, vaultKey, "/", { ...opts, mode: "propose-rw" });
      const c2 = await api.parseAndVerifyLease(l2.token);
      const pId = (await api.proposeWriteWithLease(store, c2, [{ op: "put", path: longPath, bytes: ENC.encode("agent") }])).proposalSnapId;
      await api.putFile(store, vaultKey, longPath, ENC.encode("owner"), opts);
      await api.acceptProposal(store, vaultKey, pId, opts);
      const rootEntries = await api.listPath(store, vaultKey, "/");
      const conflict = rootEntries.find((e) => e.name.includes(".proposal-"));
      assert.ok(conflict && conflict.name.length <= 255 && conflict.name.endsWith(".txt"));
    } finally {
      vaultKey.wipe();
    }
  }
});

test("MEDIUM-2, MEDIUM-3, MEDIUM-6: relative lease scope resolution, chained P1 -> P2 fast-forward, and local CAS retry in syncVault", async () => {
  const { vaultKey } = await nodeTree.generateVaultKey(opts);
  const store = new browserFs.MemoryStore();
  const remote = new browserFs.MemoryStore();
  try {
    await nodeTree.initVault(store, vaultKey, opts);
    await nodeTree.commitVaultMutations(store, vaultKey, [
      { op: "put", path: "/Tax/report.txt", bytes: ENC.encode("TOP") },
      { op: "put", path: "/Tax/Tax/report.txt", bytes: ENC.encode("NESTED") },
      { op: "put", path: "/Tax/draft.md", bytes: ENC.encode("v0") },
    ], opts);

    // MEDIUM-2: relative "Tax/report.txt" inside /Tax resolves to /Tax/Tax/report.txt
    const lease = await nodeTree.mintLease(store, vaultKey, "/Tax", { ...opts, mode: "propose-rw" });
    const ctx = await nodeTree.parseAndVerifyLease(lease.token);
    assert.equal(Buffer.from((await nodeTree.readFile(store, ctx, "Tax/report.txt")).bytes).toString(), "NESTED");
    assert.equal(Buffer.from((await nodeTree.readFile(store, ctx, "/Tax/report.txt")).bytes).toString(), "TOP");

    // MEDIUM-3: sequential chained proposals P1 -> P2 fast-forward cleanly without spurious conflict
    const p1 = await nodeTree.proposeWriteWithLease(store, ctx, [{ op: "put", path: "/Tax/draft.md", bytes: ENC.encode("v1") }]);
    const p2 = await nodeTree.proposeWriteWithLease(store, ctx, [{ op: "put", path: "/Tax/draft.md", bytes: ENC.encode("v2") }]);
    await nodeTree.acceptProposal(store, vaultKey, p1.proposalSnapId, opts);
    await nodeTree.acceptProposal(store, vaultKey, p2.proposalSnapId, opts);
    assert.equal(Buffer.from((await nodeTree.readFile(store, vaultKey, "/Tax/draft.md")).bytes).toString(), "v2");
    const entries = await nodeTree.listPath(store, vaultKey, "/Tax");
    assert.equal(entries.some((e) => e.name.includes(".proposal-")), false);

    // MEDIUM-6: syncVault retries when localStore.putHead races with a concurrent local write
    await syncMod.syncVault(remote, store, vaultKey, opts);
    await nodeTree.putFile(remote, vaultKey, "/remote-new.txt", ENC.encode("r1"), opts);
    let injected = false;
    const origPut = store.putHead.bind(store);
    store.putHead = async (ref, snapId, putOpts) => {
      if (!injected && ref === "main") {
        injected = true;
        await nodeTree.putFile(store, vaultKey, "/local-race.txt", ENC.encode("l1"), opts);
      }
      return origPut(ref, snapId, putOpts);
    };
    const res = await syncMod.syncVault(store, remote, vaultKey, opts);
    assert.equal(res.status, "merged");
    assert.equal(Buffer.from((await nodeTree.readFile(store, vaultKey, "/remote-new.txt")).bytes).toString(), "r1");
    assert.equal(Buffer.from((await nodeTree.readFile(store, vaultKey, "/local-race.txt")).bytes).toString(), "l1");
  } finally {
    vaultKey.wipe();
  }
});

// ---------------------------------------------------------------------------
// HIGH-6, HIGH-7, HIGH-9, MEDIUM-5, LOW-3, LOW-5 (Worker DOs + Remote MCP)
// ---------------------------------------------------------------------------

test("HIGH-6, HIGH-7, HIGH-9, MEDIUM-5, LOW-3 & LOW-5: Worker DO lifecycle, 503 propagation, Unicode labels, quota Retry-After, and MCP enum validation", async () => {
  class MockStorage {
    records = new Map();
    alarmAt = null;
    #q = Promise.resolve();
    async get(k) { return structuredClone(this.records.get(k)); }
    async put(k, v) { this.records.set(k, structuredClone(v)); }
    async delete(k) { return this.records.delete(k); }
    async deleteAll() { this.records.clear(); this.alarmAt = null; }
    async setAlarm(t) { this.alarmAt = t; }
    async deleteAlarm() { this.alarmAt = null; }
    transaction(fn) {
      const p = this.#q.then(async () => {
        const s = new MockStorage();
        s.records = structuredClone(this.records);
        s.alarmAt = this.alarmAt;
        const r = await fn(s);
        this.records = s.records;
        this.alarmAt = s.alarmAt;
        return r;
      });
      this.#q = p.catch(() => {});
      return p;
    }
  }

  let now = 1_800_000_000_000;
  const origNow = Date.now;
  Date.now = () => now;
  const r2Data = new Map();
  const faults = { r2Delete: false, blobInit: false, blobMeta503: false };
  const pending = [];

  const env = {
    VAULT_BLOBS: {
      async put(k, v) { r2Data.set(k, Uint8Array.from(v)); },
      async get(k) {
        const b = r2Data.get(k);
        return b ? { size: b.byteLength, body: new Response(b).body, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) } : null;
      },
      async delete(k) {
        if (faults.r2Delete) throw new Error("R2 delete outage");
        r2Data.delete(k);
      },
    },
  };
  const makeNs = (Cls) => {
    const map = new Map();
    return {
      map,
      idFromName: (n) => n,
      get(n) {
        if (!map.has(n)) {
          const storage = new MockStorage();
          map.set(n, { instance: new Cls({ storage }, env), storage });
        }
        const { instance } = map.get(n);
        return {
          fetch(url, init) {
            const p = new URL(url).pathname;
            if (faults.blobInit && Cls === VaultBlobDO && p === "/init") throw new Error("init failure");
            if (faults.blobMeta503 && Cls === VaultBlobDO && p === "/meta") {
              return Promise.resolve(Response.json({ error: "sqlite busy" }, { status: 503 }));
            }
            return instance.fetch(new Request(url, init));
          },
        };
      },
    };
  };
  env.VAULT_BLOB_DO = makeNs(VaultBlobDO);
  env.VAULT_DROPBOX_DO = makeNs(VaultDropBoxDO);
  env.VAULT_QUOTA_DO = makeNs(VaultQuotaDO);
  const ctx = { waitUntil: (p) => pending.push(p) };
  const call = (p, init) => worker.fetch(new Request(`http://localhost${p}`, init), env, ctx);

  try {
    const { ciphertext } = await bne2.sealSymmetric(bne2.packEnvelope({ note: "v202 worker test" }));

    // W1: failed /init + failed R2 rollback registers orphan cleanup alarm
    faults.blobInit = true;
    faults.r2Delete = true;
    assert.equal((await call("/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Brave-Ttl": "300" }, body: ciphertext })).status, 500);
    assert.equal(r2Data.size, 1);
    const [[orphanKey]] = r2Data;
    const orphanEntry = env.VAULT_BLOB_DO.map.get(orphanKey.slice("v2/".length));
    assert.ok(orphanEntry.storage.alarmAt > now, "W1 orphan cleanup alarm must be scheduled");
    faults.blobInit = false;
    faults.r2Delete = false;
    await orphanEntry.instance.alarm();
    assert.equal(r2Data.has(orphanKey), false, "W1 alarm must delete orphaned R2 blob");

    // W2: creator DELETE returns 200 cleanupQueued even when synchronous R2 delete fails
    const up = await (await call("/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Brave-Ttl": "300" }, body: ciphertext })).json();
    faults.r2Delete = true;
    const delRes = await call(`/api/v1/blobs/${up.id}`, { method: "DELETE", headers: { "X-Brave-Delete-Token": up.deleteToken } });
    assert.equal(delRes.status, 200);
    const delJson = await delRes.json();
    assert.equal(delJson.ok, true);
    assert.equal(delJson.burned, true);
    assert.equal(delJson.cleanupQueued, true);

    // W3: alarm() catches R2 delete failure and schedules explicit replacement alarm
    const blobEntry = env.VAULT_BLOB_DO.map.get(up.id);
    now += 300_000;
    blobEntry.storage.alarmAt = null;
    await blobEntry.instance.alarm();
    assert.ok(blobEntry.storage.alarmAt > now, "W3 alarm must reschedule explicitly on R2 outage");
    faults.r2Delete = false;
    await blobEntry.instance.alarm();
    assert.equal(r2Data.has(`v2/${up.id}`), false);

    // HIGH-7: 503 on VaultBlobDO /meta propagates as 503 (never masked as 404) & MCP returns retryable error
    faults.blobMeta503 = true;
    const meta503 = await call("/api/v1/blobs/abcdefghijkl1234/meta");
    assert.equal(meta503.status, 503);
    const mcpCheck = await (await call("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "check_envelope", arguments: { id: "abcdefghijkl1234" } } }),
    })).json();
    assert.equal(mcpCheck.result.isError, true);
    assert.equal(mcpCheck.result.structuredContent.retryable, true);
    faults.blobMeta503 = false;

    // LOW-5: remote MCP get_agent_protocol rejects invalid format enum with -32602
    const mcpBadFmt = await (await call("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_agent_protocol", arguments: { format: "pdf" } } }),
    })).json();
    assert.equal(mcpBadFmt.error.code, -32602);

    // HIGH-9 & HIGH-6 (W5): Unicode label round-trip + spent prekey never re-issued on retry
    const primary = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine });
    const oneTime = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine });
    const signer = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const signerPubHex = Buffer.from(await crypto.subtle.exportKey("raw", signer.publicKey)).toString("hex");
    const unicodeLabel = "法律文書 · Projekt Café 🔐";
    const pkCreate = await call("/api/v1/pubkeys", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Brave-Prekey-Signer": signerPubHex,
        "X-Brave-Label": encodeURIComponent(unicodeLabel),
        "X-Brave-Label-Encoding": "uri-utf8",
      },
      body: primary.pubFile,
    });
    assert.equal(pkCreate.status, 201);
    const pkJson = await pkCreate.json();
    assert.equal(pkJson.label, unicodeLabel);
    const pkGet = await call(`/api/v1/pubkeys/${pkJson.id}`);
    assert.equal(pkGet.status, 200);
    assert.equal(pkGet.headers.get("x-brave-label-encoding"), "uri-utf8");
    assert.equal(decodeURIComponent(pkGet.headers.get("x-brave-label")), unicodeLabel);

    const prekeyId = "v202_spent_prekey";
    const sig = await crypto.subtle.sign(
      "Ed25519",
      signer.privateKey,
      Buffer.concat([Buffer.from(`BRAVE-PREKEY-V1:${pkJson.pubSha256}:${prekeyId}:`), oneTime.pubFile])
    );
    const upPrekeys = () => call(`/api/v1/inbox/${pkJson.id}/prekeys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": pkJson.prekeyToken },
      body: JSON.stringify({
        signerPubHex,
        prekeys: [{ prekeyId, pubkeyB64: Buffer.from(oneTime.pubFile).toString("base64"), sigB64: Buffer.from(sig).toString("base64") }],
      }),
    });
    assert.equal((await upPrekeys()).status, 200);
    assert.equal((await call(`/api/v1/inbox/${pkJson.id}/prekey`)).status, 405, "GET /prekey must return 405");
    assert.equal((await call(`/api/v1/inbox/${pkJson.id}/prekey`, { method: "POST" })).status, 200);
    assert.equal((await call(`/api/v1/inbox/${pkJson.id}/prekey`, { method: "POST" })).status, 204);
    assert.equal((await upPrekeys()).status, 200);
    assert.equal((await call(`/api/v1/inbox/${pkJson.id}/prekey`, { method: "POST" })).status, 204, "W5: spent prekey must never be re-issued on retry");
    primary.secFile.fill(0);
    oneTime.secFile.fill(0);

    // LOW-3 (W4): VaultQuotaDO returns longest retryAfter when both burst and hourly caps fail
    now = 1_800_000_000_000;
    const quota = env.VAULT_QUOTA_DO.get("w4-client");
    const chk = (count) => quota.fetch("http://localhost/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "blob", bytes: 0, count }),
    });
    for (const [b, c] of [[0, 12], [1, 12], [2, 4], [3, 12]]) {
      now = 1_800_000_000_000 + b * 600_000;
      assert.equal((await chk(c)).status, 200);
    }
    const denied = await (await chk(1)).json();
    assert.equal(denied.retryAfter, 1800);
    now = denied.resetSec * 1000;
    assert.equal((await chk(1)).status, 200);
  } finally {
    Date.now = origNow;
  }
});

// ---------------------------------------------------------------------------
// HIGH-6 (local), MEDIUM-7, LOW-4, LOW-5 (Local Server CAS + WebDAV + MCP)
// ---------------------------------------------------------------------------

test("HIGH-6 (local), MEDIUM-7, LOW-4 & LOW-5: local CAS 413 + If-Match, WebDAV RFC 4918, local prekey dedup, and scoped MCP strictness", async () => {
  const token = "v202-local-token";
  const srv = createLocalServer({ casToken: token });
  srv.listen(0, "127.0.0.1");
  await once(srv, "listening");
  const base = `http://127.0.0.1:${srv.address().port}`;
  const auth = { Authorization: `Bearer ${token}` };

  const store = new storeMod.HttpCasStore(base, { token });
  const { vaultKey } = await nodeTree.generateVaultKey(opts);
  let mount = null;
  let leaseMount = null;

  try {
    // MEDIUM-7: RFC 9110 If-Match (* and validator list) + clean HTTP 413 on oversize body
    const snapBytes = Buffer.from(JSON.stringify({ v202: 1 }));
    const snapId = await storeMod.contentAddressHex(snapBytes);
    await store.putSnap(snapId, snapBytes);
    const snapBytes2 = Buffer.from(JSON.stringify({ v202: 2 }));
    const snapId2 = await storeMod.contentAddressHex(snapBytes2);
    await store.putSnap(snapId2, snapBytes2);

    const hPut = (ref, sid, extra = {}) => fetch(`${base}/cas/heads/${ref}`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "application/json", ...extra },
      body: JSON.stringify({ snapId: sid }),
    });
    assert.equal((await hPut("t1", snapId, { "If-Match": "*" })).status, 409);
    assert.equal((await hPut("t1", snapId, { "If-None-Match": "*" })).status, 200);
    assert.equal((await hPut("t1", snapId2, { "If-Match": "*" })).status, 200);
    assert.equal((await hPut("t1", snapId, { "If-Match": `"${"0".repeat(64)}", "${snapId2}"` })).status, 200);

    const oversize = Buffer.alloc(storeMod.MAX_CAS_OBJ_BYTES + 1, 0x41);
    const res413 = await fetch(`${base}/cas/obj/${"0".repeat(64)}`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "application/octet-stream" },
      body: oversize,
    });
    assert.equal(res413.status, 413);

    // HIGH-6 (local) + HIGH-9 (local): prekey dedup & spent tracking + Unicode label round-trip
    const primary = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine });
    const ot = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine });
    const signer = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const signerPubHex = Buffer.from(await crypto.subtle.exportKey("raw", signer.publicKey)).toString("hex");
    const uni = "法律文書 · Café";
    const pkUp = await fetch(`${base}/api/v1/pubkeys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Brave-Prekey-Signer": signerPubHex,
        "X-Brave-Label": encodeURIComponent(uni),
        "X-Brave-Label-Encoding": "uri-utf8",
      },
      body: primary.pubFile,
    });
    assert.equal(pkUp.status, 201);
    const pk = await pkUp.json();
    assert.equal(pk.label, uni);
    const pkDl = await fetch(`${base}/api/v1/pubkeys/${pk.id}`);
    assert.equal(decodeURIComponent(pkDl.headers.get("x-brave-label")), uni);

    const prekeyId = "local_dedup_pk1";
    const sig = await crypto.subtle.sign("Ed25519", signer.privateKey, Buffer.concat([Buffer.from(`BRAVE-PREKEY-V1:${pk.pubSha256}:${prekeyId}:`), ot.pubFile]));
    const upPk = () => fetch(`${base}/api/v1/inbox/${pk.id}/prekeys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": pk.prekeyToken },
      body: JSON.stringify({ signerPubHex, prekeys: [{ prekeyId, pubkeyB64: Buffer.from(ot.pubFile).toString("base64"), sigB64: Buffer.from(sig).toString("base64") }] }),
    });
    assert.equal((await (await upPk()).json()).count, 1);
    assert.equal((await (await upPk()).json()).count, 1);
    assert.equal((await fetch(`${base}/api/v1/inbox/${pk.id}/prekey`)).status, 405);
    assert.equal((await fetch(`${base}/api/v1/inbox/${pk.id}/prekey`, { method: "POST" })).status, 200);
    assert.equal((await (await upPk()).json()).count, 0);
    assert.equal((await fetch(`${base}/api/v1/inbox/${pk.id}/prekey`, { method: "POST" })).status, 204);
    primary.secFile.fill(0);
    ot.secFile.fill(0);

    // LOW-4: WebDAV RFC 4918 edge cases + propose-rw self-MOVE no-op
    await nodeTree.initVault(store, vaultKey, opts);
    mount = await webdav.startWebDavMount({ store, vaultKey, sigMode: "ed25519" });
    const dav = async (method, p, expected, { headers = {}, body } = {}) => {
      const r = await fetch(mount.baseUrl + p, { method, headers: { Authorization: `Bearer ${mount.token}`, ...headers }, body });
      const t = await r.text();
      assert.equal(r.status, expected, `${method} ${p}: ${t}`);
      return t;
    };
    await dav("MKCOL", "/dir", 201);
    await dav("MKCOL", "/dir/sub", 201);
    await dav("PUT", "/dir/sub/leaf.txt", 201, { body: "leaf" });
    await dav("PUT", "/missing-parent/x.txt", 409, { body: "nope" });
    await dav("COPY", "/dir/sub/leaf.txt", 409, { headers: { Destination: "/missing-copy/x.txt" } });
    await dav("MOVE", "/dir/sub/leaf.txt", 409, { headers: { Destination: "/missing-move/x.txt" } });
    const inf = await dav("PROPFIND", "/dir", 207, { headers: { Depth: "infinity" } });
    assert.ok(inf.includes("/dir/sub/leaf.txt"));
    const sel = await dav("PROPFIND", "/dir/sub/leaf.txt", 207, {
      headers: { Depth: "0", "Content-Type": "application/xml" },
      body: '<D:propfind xmlns:D="DAV:"><D:prop><D:getcontentlength/><D:creationdate/></D:prop></D:propfind>',
    });
    assert.ok(sel.includes("<D:getcontentlength>4</D:getcontentlength>"));
    assert.equal(sel.includes("<D:displayname>"), false);
    assert.ok(sel.includes("404 Not Found") && sel.includes("<D:creationdate/>"));
    await dav("COPY", "/dir", 201, { headers: { Destination: "/shallow", Depth: "0" } });
    await dav("GET", "/shallow/sub/leaf.txt", 404);
    await dav("GET", "/dir/sub/leaf.txt", 416, { headers: { Range: "bytes=999-1000" } });

    const lease = await nodeTree.mintLease(store, vaultKey, "/dir", { ...opts, mode: "propose-rw" });
    const leaseCtx = await nodeTree.parseAndVerifyLease(lease.token);
    leaseMount = await webdav.startWebDavMount({ store, leaseCtx });
    const beforeProps = (await store.listProposals()).length;
    const selfMv = await fetch(`${leaseMount.baseUrl}/sub/leaf.txt`, {
      method: "MOVE",
      headers: { Authorization: `Bearer ${leaseMount.token}`, Destination: `${leaseMount.baseUrl}/sub/leaf.txt` },
    });
    assert.equal(selfMv.status, 204);
    assert.equal((await store.listProposals()).length, beforeProps);

    // LOW-5 & MEDIUM-2: Scoped MCP canonical path, enum validation, and null params
    const child = spawn(process.execPath, [CLI_PATH, "fs", "mount-mcp", base, "--lease", lease.token, "--token", token], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    const rl = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    let rpcId = 0;
    const rpc = async (method, params) => {
      const id = ++rpcId;
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      return JSON.parse((await rl.next()).value);
    };
    try {
      await rpc("initialize", { protocolVersion: "2025-03-26" });
      const rd = await rpc("tools/call", { name: "fs_read", arguments: { path: "sub/leaf.txt" } });
      assert.equal(rd.result.structuredContent.path, "/dir/sub/leaf.txt");
      const reread = await rpc("tools/call", { name: "fs_read", arguments: { path: rd.result.structuredContent.path } });
      assert.equal(reread.result.structuredContent.content, "leaf");
      const badEnc = await rpc("tools/call", { name: "fs_read", arguments: { path: "sub/leaf.txt", encoding: "utf16" } });
      assert.equal(badEnc.error.code, -32602);
      const nullParams = await rpc("tools/call", null);
      assert.equal(nullParams.error.code, -32602);
      assert.match(nullParams.error.message, /expected object/i);
    } finally {
      child.stdin.end();
      await once(child, "close");
    }

    // Local remote MCP get_agent_protocol rejects invalid format enum
    const localBadFmt = await (await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "get_agent_protocol", arguments: { format: "pdf" } } }),
    })).json();
    assert.equal(localBadFmt.error.code, -32602);
  } finally {
    await leaseMount?.close();
    await mount?.close();
    vaultKey.wipe();
    srv.closeAllConnections();
    await new Promise((r) => srv.close(r));
  }
});

// ---------------------------------------------------------------------------
// MEDIUM-1, MEDIUM-4, MEDIUM-8, MEDIUM-9, LOW-1, LOW-2, LOW-6, LOW-7
// ---------------------------------------------------------------------------

test("MEDIUM-1, MEDIUM-4, MEDIUM-8, MEDIUM-9, LOW-1, LOW-2, LOW-6 & LOW-7: Shamir Ed25519 + trailing bits, dotfiles, CLI export-offline --pass, offline HTML .bravefs & BNOTP1, recovery sheet, spec, and seal", async () => {
  // MEDIUM-1: Ed25519 Shamir split preserves mode automatically
  const { vaultKey: edKey } = await browserFs.generateVaultKey({ sigMode: "ed25519" });
  try {
    const edShares = await browserFs.splitVaultKeyShares(edKey, 2, 3);
    const recNode = await nodeTree.recoverVaultKeyFromShares([edShares[0], edShares[2]]);
    const recBrowser = await browserFs.recoverVaultKeyFromShares([edShares[1], edShares[2]]);
    assert.equal(recNode.vaultKey.sigMode, "ed25519");
    assert.equal(recBrowser.vaultKey.sigMode, "ed25519");
    assert.equal(recNode.vaultKey.vaultId, edKey.vaultId);
    recNode.vaultKey.wipe();
    recBrowser.vaultKey.wipe();

    // LOW-1: Ed25519 recovery sheet displays Ed25519 + BNE2 Dual-Cipher (not SLH-DSA)
    const sheet = browserFs.buildVaultRecoverySheetHtml({
      label: "Ed Vault",
      vaultId: edKey.vaultId,
      safetyWords: edKey.safetyWords,
      paperSeed: edKey.paperSeed,
      createdAt: "2026-12-30",
      sigMode: edKey.sigMode,
    });
    assert.ok(sheet.includes("Ed25519 + BNE2 Dual-Cipher"));
    assert.equal(sheet.includes("SLH-DSA-SHAKE-256f"), false);
  } finally {
    edKey.wipe();
  }

  // MEDIUM-4: Dotfiles preserve single leading dot in bne2.sanitizeFilename and offline-envelope.js
  assert.equal(bne2.sanitizeFilename(".env"), ".env");
  assert.equal(bne2.sanitizeFilename(".gitignore"), ".gitignore");
  assert.equal(bne2.sanitizeFilename("..hidden"), "hidden");
  assert.equal(bne2.sanitizeFilename("..."), "file.bin");
  const offSealed = await bne2.sealSymmetric(bne2.packEnvelope({ files: [{ name: ".env", type: "text/plain", bytes: ENC.encode("A=1") }] }), { offline: true });
  const offHtml = offlineEnv.buildOfflineHtml(offSealed.ciphertext, { hasPassphrase: false, sealHex: offSealed.ciphertextSha256 });
  assert.ok(offHtml.length - Math.ceil(offSealed.ciphertext.byteLength / 3) * 4 < 14336);

  // LOW-6: Reject non-canonical trailing base64url bits in both protocol/shamir.mjs and site/shamir.js
  for (const sh of [nodeShamir, siteShamir]) {
    const otp = await sh.otpSplitSecret(ENC.encode("secret"));
    const last = otp[0][otp[0].length - 1];
    const mutated = otp[0].slice(0, -1) + (last === "A" ? "B" : (last === "Q" ? "R" : "B"));
    await assert.rejects(() => sh.combineShares([mutated, otp[1]]), /non-canonical|checksum|encoding/i);
  }

  // LOW-7: renderSealSvg escapes custom label and RELEASE-MANIFEST uses middle dot separator
  const svg = sealArt.renderSealSvg("a".repeat(64), { label: 'x" onload="alert(1)' });
  assert.equal(svg.includes('onload="alert(1)'), false);
  assert.ok(svg.includes("&quot;"));
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "supply-chain/RELEASE-MANIFEST.json"), "utf8"));
  assert.match(manifest.releaseSeal, /^SEAL #[0-9A-F]{4}·[0-9A-F]{4}$/);
  assert.equal(manifest.release, "2.0.4");

  // LOW-2: spec documents BRAVEFS-SEED-V1E- identically in both locations
  const specA = fs.readFileSync(path.join(ROOT, "spec/BRAVEFS-SPEC.md"), "utf8");
  const specB = fs.readFileSync(path.join(ROOT, "site/_docs/BRAVEFS-SPEC.md"), "utf8");
  assert.equal(specA, specB);
  assert.ok(specA.includes("BRAVEFS-SEED-V1E-"));

  // MEDIUM-8: brave-new-local.html fixes BNO1 -> BNOTP1 typo, supports .bravefs + BRAVEFS-SEED-V1 combine
  const localHtml = fs.readFileSync(path.join(ROOT, "site/brave-new-local.html"), "utf8");
  assert.equal(/\/\^BNO1-\/i/.test(localHtml), false);
  assert.ok(/\/\^BNOTP1-\/i/.test(localHtml));
  assert.ok(localHtml.includes('value="bravefs"'));

  // MEDIUM-9: CLI fs export-offline accepts --pass for encrypted key & --sig-mode
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v202-cli-"));
  try {
    const storeDir = path.join(tmp, "store");
    const keyFile = path.join(tmp, "vault.bravefs-key");
    const noteFile = path.join(tmp, "note.txt");
    const archFile = path.join(tmp, "out.bravefs");
    fs.writeFileSync(noteFile, "v202-pass-export");
    const run = (args) => execFileSync(process.execPath, [CLI_PATH, "fs", ...args], { encoding: "utf8" });
    run(["init", storeDir, "--key", keyFile, "--pass", "kp123", "--sig-mode", "ed25519", "--json"]);
    run(["add", storeDir, "--key", keyFile, "--pass", "kp123", noteFile, "--to", "/note.txt", "--json"]);
    const expOut = JSON.parse(run(["export-offline", storeDir, "--key", keyFile, "--pass", "kp123", "--sig-mode", "ed25519", "--out", archFile, "--json"]));
    assert.equal(expOut.ok, true);
    assert.ok(expOut.unlockCode);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("HIGH-8: dirty memory-vault archive guard, whitespace filename preservation, and exclusive offline archive extraction", async () => {
  // (a) Browser Files UI guards unsaved memory vault before loading an archive
  const filesJs = fs.readFileSync(path.join(ROOT, "site/files.js"), "utf8");
  assert.ok(filesJs.includes("state.pendingSwapArchive = { bytes, name, info }"), "loadArchiveFileObject must gate unsaved memory vault swap behind confirmation");
  const segFn = filesJs.slice(filesJs.indexOf("function sanitizeVaultUploadSegment"), filesJs.indexOf("function parseShamirShareTokens"));
  assert.equal(/\.replace\([^)]*\)\.trim\(\)/.test(segFn), false, "sanitizeVaultUploadSegment must not strip leading/trailing spaces");

  // (b) Leading/trailing whitespace filenames stay distinct on addLocalPath & normalizeVaultPath
  assert.equal(nodeTree.normalizeVaultPath("/ report.txt"), "/ report.txt");
  assert.equal(nodeTree.normalizeVaultPath("/report.txt "), "/report.txt ");
  assert.equal(browserFs.normalizeVaultPath("/ report.txt"), "/ report.txt");
  assert.equal(browserFs.normalizeVaultPath("/report.txt "), "/report.txt ");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v202-h8-"));
  try {
    const srcDir = path.join(tmp, "src");
    fs.mkdirSync(srcDir, { recursive: true });
    fs.writeFileSync(path.join(srcDir, "report.txt"), "plain");
    fs.writeFileSync(path.join(srcDir, "report.txt "), "trailing");
    const { vaultKey } = await nodeTree.generateVaultKey(opts);
    const store = new browserFs.MemoryStore();
    try {
      await nodeTree.initVault(store, vaultKey, { name: "H8", ...opts });
      await nodeTree.addLocalPath(store, vaultKey, srcDir, "/in");
      assert.equal(new TextDecoder().decode((await nodeTree.readFile(store, vaultKey, "/in/report.txt")).bytes), "plain");
      assert.equal(new TextDecoder().decode((await nodeTree.readFile(store, vaultKey, "/in/report.txt ")).bytes), "trailing");

      // (c) extractOfflineArchive refuses silent O_TRUNC overwrite on collision (e.g. NFC/NFD or existing target)
      await nodeTree.putFile(store, vaultKey, "/uni/caf\u00e9.txt", ENC.encode("nfc"));
      await nodeTree.putFile(store, vaultKey, "/uni/cafe\u0301.txt", ENC.encode("nfd"));
      const exp = await nodeTree.exportSubtreeOffline(store, vaultKey, { subtreePath: "/uni" });
      const outDir = path.join(tmp, "out");
      fs.mkdirSync(outDir, { recursive: true });
      let nfcNfdCollided = false;
      try {
        await nodeTree.extractOfflineArchive(exp.archiveBytes, { unlockCode: exp.unlockCode, outDir });
      } catch (e) {
        nfcNfdCollided = /EEXIST|already exists|collision/i.test(String(e?.message || e));
      }
      if (!nfcNfdCollided) {
        assert.equal(fs.readFileSync(path.join(outDir, "caf\u00e9.txt"), "utf8"), "nfc");
        assert.equal(fs.readFileSync(path.join(outDir, "cafe\u0301.txt"), "utf8"), "nfd");
        await assert.rejects(
          () => nodeTree.extractOfflineArchive(exp.archiveBytes, { unlockCode: exp.unlockCode, outDir }),
          /EEXIST|already exists|collision/i
        );
      }
    } finally {
      vaultKey.wipe();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
