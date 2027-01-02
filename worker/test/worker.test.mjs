import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker, {
  VaultBlobDO,
  VaultDropBoxDO,
  VaultInboxDO,
  VaultQuotaDO,
  getStrictCsp,
  redactErrorMessage,
  redactRoutePath,
  validateCiphertextHeader,
} from "../src/index.ts";
const STRICT_CSP = getStrictCsp();
import * as bne2 from "../../site/bne2.js";
import * as engine from "../../site/crypto-engine.js";
import * as pivault2 from "../../site/pivault2.js";

function makeValidBne2Blob(size = 256) {
  const b = new Uint8Array(Math.max(87, size));
  crypto.getRandomValues(b);
  b[0] = 0x42; b[1] = 0x4e; b[2] = 0x45; b[3] = 0x32; // "BNE2"
  b[4] = 0x00; b[5] = 0x00; // link mode, reserved=0
  b[6] = 0x00; b[7] = 0x01; b[8] = 0x00; b[9] = 0x00; // chunkSize=65536
  b[10] = 0x00; b[11] = 0x00; b[12] = 0x00; b[13] = 0x00; // iters=0
  return b;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "../../site");
const delay = (ms) => new Promise((r) => setTimeout(r, ms));

class MockR2Bucket {
  constructor() { this.objects = new Map(); }
  async put(key, value, options = {}) {
    let bytes;
    if (value instanceof Uint8Array) bytes = new Uint8Array(value);
    else if (value instanceof ArrayBuffer) bytes = new Uint8Array(value.slice(0));
    else if (value && typeof value.getReader === "function") {
      const reader = value.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value: c } = await reader.read();
        if (done) break;
        if (c?.byteLength) { chunks.push(new Uint8Array(c)); total += c.byteLength; }
      }
      bytes = new Uint8Array(total);
      for (let off = 0, i = 0; i < chunks.length; off += chunks[i++].byteLength) bytes.set(chunks[i], off);
    } else throw new TypeError("Unsupported mock R2 value");
    this.objects.set(key, { bytes, httpMetadata: options.httpMetadata ?? {} });
    return { key, size: bytes.byteLength };
  }
  async get(key) {
    const entry = this.objects.get(key);
    if (!entry) return null;
    const copy = new Uint8Array(entry.bytes);
    return {
      key,
      size: copy.byteLength,
      body: new ReadableStream({
        start(ctrl) {
          const mid = Math.floor(copy.byteLength / 2);
          if (mid > 0) ctrl.enqueue(copy.subarray(0, mid));
          ctrl.enqueue(copy.subarray(mid));
          ctrl.close();
        },
      }),
      async arrayBuffer() { return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength); },
    };
  }
  async delete(key) { this.objects.delete(key); }
  has(key) { return this.objects.has(key); }
}

class MockKV {
  constructor() { this.map = new Map(); }
  async get(k) { return this.map.get(k) ?? null; }
  async put(k, v) { this.map.set(k, String(v)); }
  async delete(k) { this.map.delete(k); }
}

class MockDOStorage {
  constructor() { this.data = new Map(); this.alarmTime = null; this._tx = Promise.resolve(); }
  async get(k) { await delay(3); const v = this.data.get(k); return v === undefined ? undefined : structuredClone(v); }
  async put(k, v) { await delay(3); this.data.set(k, structuredClone(v)); }
  async delete(k) { await delay(2); return this.data.delete(k); }
  async deleteAll() { await delay(2); this.data.clear(); this.alarmTime = null; }
  async setAlarm(t) { this.alarmTime = Number(t); }
  async deleteAlarm() { this.alarmTime = null; }
  async transaction(fn) {
    let release;
    const prev = this._tx;
    this._tx = new Promise((r) => { release = r; });
    await prev;
    const staged = new Map();
    for (const [k, v] of this.data.entries()) staged.set(k, structuredClone(v));
    let stagedAlarm = this.alarmTime;
    const txn = {
      async get(k) { await delay(3); const v = staged.get(k); return v === undefined ? undefined : structuredClone(v); },
      async put(k, v) { await delay(3); staged.set(k, structuredClone(v)); },
      async delete(k) { await delay(2); return staged.delete(k); },
      async setAlarm(t) { stagedAlarm = Number(t); },
      async deleteAlarm() { stagedAlarm = null; },
    };
    try {
      const res = await fn(txn);
      this.data = staged;
      this.alarmTime = stagedAlarm;
      return res;
    } finally { release(); }
  }
}

class MockDONamespace {
  constructor(DoClass, getEnv) { this.DoClass = DoClass; this.getEnv = getEnv; this.instances = new Map(); }
  idFromName(name) { return { toString: () => name }; }
  get(id) {
    const key = id.toString();
    let rec = this.instances.get(key);
    if (!rec) {
      const storage = new MockDOStorage();
      const instance = new this.DoClass({ storage }, this.getEnv());
      rec = { storage, instance };
      this.instances.set(key, rec);
    }
    return { fetch: (url, init) => rec.instance.fetch(new Request(url, init)) };
  }
}

function createMockEnv() {
  const r2 = new MockR2Bucket();
  const kv = new MockKV();
  const pending = [];
  const ctx = { waitUntil(p) { pending.push(Promise.resolve(p)); } };
  const env = {
    VAULT_BLOBS: r2,
    VAULT_ACCOUNTS: kv,
    MAX_BLOB_BYTES: String(60 * 1024 * 1024),
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        const rel = u.pathname === "/" ? "index.html" : u.pathname.replace(/^\/+/, "");
        const full = path.join(SITE_DIR, rel);
        if (!fs.existsSync(full)) return new Response("Not found", { status: 404 });
        const ext = path.extname(rel).toLowerCase();
        const ctMap = {
          ".json": "application/json; charset=utf-8",
          ".webmanifest": "application/manifest+json; charset=utf-8",
          ".mjs": "text/javascript; charset=utf-8",
          ".js": "text/javascript; charset=utf-8",
          ".jpg": "image/jpeg",
          ".png": "image/png",
          ".webp": "image/webp",
          ".avif": "image/avif",
          ".wasm": "application/wasm",
          ".svg": "image/svg+xml",
          ".html": "text/html; charset=utf-8",
          ".md": "text/markdown; charset=utf-8",
          ".lean": "text/plain; charset=utf-8",
          ".txt": "text/plain; charset=utf-8",
        };
        const ct = ctMap[ext] || "application/octet-stream";
        return new Response(req.method === "HEAD" ? null : fs.readFileSync(full), { status: 200, headers: { "Content-Type": ct } });
      },
    },
  };
  env.VAULT_BLOB_DO = new MockDONamespace(VaultBlobDO, () => env);
  env.VAULT_DROPBOX_DO = new MockDONamespace(VaultDropBoxDO, () => env);
  env.VAULT_QUOTA_DO = new MockDONamespace(VaultQuotaDO, () => env);
  return { env, ctx, r2, kv, flush: () => Promise.all(pending.splice(0)) };
}

function assertStrictHeaders(res, expectNoStore = false) {
  assert.equal(res.headers.get("content-security-policy"), STRICT_CSP);
  assert.equal(res.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains; preload");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.equal(res.headers.get("permissions-policy"), "camera=(), microphone=(), geolocation=()");
  if (expectNoStore) assert.equal(res.headers.get("cache-control"), "no-store");
}

// ---------------------------------------------------------------------------
// 1. Content Negotiation & Agent Discovery Endpoints
// ---------------------------------------------------------------------------

test("Content negotiation on GET /: text/html -> SPA, text/markdown / curl -> llms.txt, application/json -> capability card", async () => {
  const { env, ctx } = createMockEnv();

  const htmlRes = await worker.fetch(new Request("https://brave.new/", { headers: { Accept: "text/html,application/xhtml+xml" } }), env, ctx);
  assert.equal(htmlRes.status, 200);
  assertStrictHeaders(htmlRes);
  assert.equal(htmlRes.headers.get("vary"), "Accept, User-Agent");
  const rootLink = htmlRes.headers.get("link") || "";
  assert.match(rootLink, /<\/api\/openapi\.json>; rel="service-desc"/);
  assert.match(rootLink, /<\/llms\.txt>; rel="describedby"/);
  assert.match(rootLink, /<\/\.well-known\/agent\.json>; rel="https:\/\/a2a-protocol\.org\/rel\/agent-card"/);
  assert.match(await htmlRes.text(), /<!doctype html>/i);

  const mdRes = await worker.fetch(new Request("https://brave.new/", { headers: { Accept: "text/markdown" } }), env, ctx);
  assert.equal(mdRes.status, 200);
  assertStrictHeaders(mdRes);
  assert.equal(mdRes.headers.get("vary"), "Accept, User-Agent");
  assert.match(mdRes.headers.get("link") || "", /rel="https:\/\/a2a-protocol\.org\/rel\/agent-card"/);
  assert.match(mdRes.headers.get("content-type"), /text\/markdown/);
  assert.match(await mdRes.text(), /# brave\.new/);

  const curlRes = await worker.fetch(new Request("https://brave.new/", { headers: { "User-Agent": "curl/8.7.1", Accept: "*/*" } }), env, ctx);
  assert.equal(curlRes.status, 200);
  assert.equal(curlRes.headers.get("vary"), "Accept, User-Agent");
  assert.match(curlRes.headers.get("content-type"), /text\/markdown/);
  assert.match(await curlRes.text(), /brave-cli\.mjs/);

  const jsonRes = await worker.fetch(new Request("https://brave.new/", { headers: { Accept: "application/json" } }), env, ctx);
  assert.equal(jsonRes.status, 200);
  assertStrictHeaders(jsonRes);
  assert.equal(jsonRes.headers.get("vary"), "Accept, User-Agent");
  assert.match(jsonRes.headers.get("link") || "", /rel="service-desc"/);
  const cap = await jsonRes.json();
  assert.equal(cap.zeroKnowledge, true);
  assert.equal(cap.endpoints.agentCard, "https://brave.new/.well-known/agent.json");
  assert.equal(cap.wireFormat.symmetric.magic, "BNE2");
  assert.equal(cap.wireFormat.postQuantum.magic, "PIVAULT2");
  assert.equal(cap.wireFormat.postQuantum.legacyMagic, "PIVAULT1");
  assert.ok(cap.mcp.remoteZeroKnowledgeUrl.endsWith("/mcp"));
});

test("Discovery endpoints: /llms.txt, /SKILL.md, /api/openapi.json, /.well-known/agent.json, /.well-known/mcp/server-card.json, /.well-known/integrity.json", async () => {
  const { env, ctx } = createMockEnv();

  const agentRes = await worker.fetch(new Request("https://brave.new/.well-known/agent.json"), env, ctx);
  assert.equal(agentRes.status, 200);
  assertStrictHeaders(agentRes);
  const agentCard = await agentRes.json();
  assert.equal(agentCard.schema, "https://a2a-protocol.org/rel/agent-card");
  assert.equal(agentCard.name, "brave.new");
  assert.equal(agentCard.version, "2.0.5");
  assert.equal(agentCard.zeroKnowledge, true);
  assert.equal(agentCard.endpoints.mcpRemote, "https://brave.new/mcp");
  assert.equal(agentCard.cliExitCodes["3"], "not_found_or_burned");
  assert.equal(agentCard.cliExitCodes["6"], "signer_mismatch");

  const skillRes = await worker.fetch(new Request("https://brave.new/SKILL.md"), env, ctx);
  assert.equal(skillRes.status, 200);
  const skillMdText = await skillRes.text();
  assert.match(skillMdText, /Claude Desktop/);
  assert.match(skillMdText, /Cursor/);
  assert.match(skillMdText, /Codex/);
  assert.match(skillMdText, /Antigravity/);
  assert.match(skillMdText, /seal_to_recipient/);

  const llms = await worker.fetch(new Request("https://brave.new/llms.txt"), env, ctx);
  assert.equal(llms.status, 200);
  assertStrictHeaders(llms);
  const llmsTxt = await llms.text();
  assert.match(llmsTxt, /BNE2/);
  assert.match(llmsTxt, /PIVAULT1/);
  assert.match(llmsTxt, /brave-cli\.mjs/);

  const skill = await worker.fetch(new Request("https://brave.new/SKILL.md"), env, ctx);
  assert.equal(skill.status, 200);
  const skillTxt = await skill.text();
  assert.match(skillTxt, /^---\nname: brave-new\n/);

  const oa = await worker.fetch(new Request("https://brave.new/api/openapi.json"), env, ctx);
  assert.equal(oa.status, 200);
  const spec = await oa.json();
  assert.equal(spec.openapi, "3.1.0");
  for (const p of ["/api/v1/health", "/api/v1/blobs", "/api/v1/blobs/{id}/meta", "/api/v1/blobs/{id}/claim", "/api/v1/pubkeys", "/api/v1/pubkeys/{id}", "/mcp", "/.well-known/integrity.json"]) {
    assert.ok(spec.paths[p], `Missing OpenAPI path ${p}`);
  }

  const card = await worker.fetch(new Request("https://brave.new/.well-known/mcp/server-card.json"), env, ctx);
  assert.equal(card.status, 200);
  const cardJson = await card.json();
  assert.equal(cardJson.zeroKnowledge, true);
  assert.equal(cardJson.transports.length, 3);
  assert.equal(cardJson.transports[0].type, "streamable-http");
  assert.equal(cardJson.transports[1].type, "stdio");
  assert.equal(cardJson.transports[2].type, "stdio");

  const integ = await worker.fetch(new Request("https://brave.new/.well-known/integrity.json"), env, ctx);
  assert.equal(integ.status, 200);
  assert.equal((await integ.json()).algorithm, "SHA-256");

  // Direct web infrastructure endpoints: /spec/*, /proofs, and /.well-known/security.txt
  const infraRoutes = [
    ["/spec/bne2", /text\/markdown/, /BNE2 v2\.0 Wire-Format Specification/],
    ["/spec/pivault2", /text\/markdown/, /PIVAULT2 and PIVSENC2 Wire-Format Specification/],
    ["/spec/bravefs", /text\/markdown/, /BRAVEFS-SPEC-1\.0/],
    ["/spec/agility", /text\/markdown/, /X448/],
    ["/spec/test-vectors", /application\/json/, /bne2/],
    ["/proofs", /text\/plain/, /theorem /],
    ["/.well-known/security.txt", /text\/plain/, /security@brave\.new/],
  ];
  for (const [p, ctRe, bodyRe] of infraRoutes) {
    const r = await worker.fetch(new Request(`https://brave.new${p}`), env, ctx);
    assert.equal(r.status, 200, `Expected 200 for ${p}`);
    assertStrictHeaders(r);
    assert.match(r.headers.get("content-type") || "", ctRe, `Unexpected content-type for ${p}`);
    assert.match(await r.text(), bodyRe, `Unexpected body for ${p}`);
    const hr = await worker.fetch(new Request(`https://brave.new${p}`, { method: "HEAD" }), env, ctx);
    assert.equal(hr.status, 200, `Expected 200 HEAD for ${p}`);
  }
});

// ---------------------------------------------------------------------------
// 2. Live Remote Strictly Zero-Knowledge POST /mcp JSON-RPC 2.0 Relay
// ---------------------------------------------------------------------------

test("Live remote POST /mcp: initialize, tools/list, and all 4 zero-knowledge tools", async () => {
  const { env, ctx, r2 } = createMockEnv();
  const rpc = (body) =>
    worker.fetch(
      new Request("https://brave.new/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }),
      env,
      ctx
    );

  // Method check
  assert.equal((await worker.fetch(new Request("https://brave.new/mcp"), env, ctx)).status, 405);

  // initialize
  const initRes = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  assert.equal(initRes.status, 200);
  assertStrictHeaders(initRes, true);
  const initJson = await initRes.json();
  assert.equal(initJson.result.serverInfo.name, "brave-new-relay");
  assert.match(initJson.result.instructions, /Never send plaintext/i);

  // notifications/initialized
  assert.equal((await rpc({ jsonrpc: "2.0", method: "notifications/initialized" })).status, 202);

  // tools/list
  const listJson = await (await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list" })).json();
  assert.deepEqual(
    listJson.result.tools.map((t) => t.name),
    ["check_envelope", "get_recipient_pubkey", "get_integrity_manifest", "get_agent_protocol"]
  );

  // Seed one blob & one pubkey to test check_envelope (non-destructive) and get_recipient_pubkey
  const ct = makeValidBne2Blob(512);
  const expectedSha = crypto.createHash("sha256").update(ct).digest("hex");
  const up = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "X-Brave-Burn": "true", "X-Brave-Ttl": "600" }, body: ct }), env, ctx);
  const { id: blobId } = await up.json();

  const kp = engine.pivaultKeyGen();
  const pkUp = await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", headers: { "X-Brave-Label": "Agent Box" }, body: kp.pubFile }), env, ctx);
  const { id: pubId } = await pkUp.json();

  // Tool 1: check_envelope (accepts ONLY opaque ID; rejects full URLs/fragments with HTTP 400 and never burns)
  const badUrlRes = await rpc({ jsonrpc: "2.0", id: 30, method: "tools/call", params: { name: "check_envelope", arguments: { id: `https://brave.new/s/${blobId}#k.SECRET_FRAGMENT_MARKER` } } });
  assert.equal(badUrlRes.status, 400, "remote check_envelope MUST reject full URLs/fragments with HTTP 400");
  const badUrlTxt = await badUrlRes.text();
  assert.equal(badUrlTxt.includes("SECRET_FRAGMENT_MARKER"), false, "400 error MUST NOT echo fragment/key material");
  assert.equal(r2.has(`v2/${blobId}`), true, "rejected check_envelope call MUST NEVER burn blob");

  const chk = await (await rpc({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "check_envelope", arguments: { id: blobId } } })).json();
  assert.equal(chk.result.isError, false);
  assert.equal(chk.result.structuredContent.exists, true);
  assert.equal(chk.result.structuredContent.ciphertextSha256, expectedSha);
  assert.match(chk.result.structuredContent.sealCode, /^SEAL #[0-9A-F]{4}·[0-9A-F]{4}$/);
  assert.equal(r2.has(`v2/${blobId}`), true, "check_envelope MUST NEVER burn blob");

  // Tool 2: get_recipient_pubkey
  const pkCall = await (await rpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "get_recipient_pubkey", arguments: { id: pubId } } })).json();
  assert.equal(pkCall.result.isError, false);
  assert.equal(pkCall.result.structuredContent.bytes, 14007);
  assert.equal(pkCall.result.structuredContent.label, "Agent Box");
  assert.deepEqual(new Uint8Array(Buffer.from(pkCall.result.structuredContent.pivpubBase64, "base64")), kp.pubFile);

  // Tool 3: get_integrity_manifest
  const intCall = await (await rpc({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "get_integrity_manifest", arguments: {} } })).json();
  assert.equal(intCall.result.isError, false);
  assert.equal(intCall.result.structuredContent.algorithm, "SHA-256");

  // Tool 4: get_agent_protocol
  const protoCall = await (await rpc({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "get_agent_protocol", arguments: { format: "skill" } } })).json();
  assert.equal(protoCall.result.isError, false);
  assert.match(protoCall.result.content[0].text, /name: brave-new/);
});

// ---------------------------------------------------------------------------
// 3. Anti-Preview Burn, Pre-Break ciphertextSha256, Concurrent Race & Pubkeys
// ---------------------------------------------------------------------------

test("Worker anti-preview GET + pre-break ciphertextSha256 in /meta + atomic burn + concurrent 10-way claim race", async () => {
  const { env, ctx, r2, flush } = createMockEnv();
  const ciphertext = makeValidBne2Blob(2048);
  const expectedSha = crypto.createHash("sha256").update(ciphertext).digest("hex");

  const up = await worker.fetch(
    new Request("https://brave.new/api/v1/blobs", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "Content-Length": String(ciphertext.byteLength), "X-Brave-Burn": "true", "X-Brave-Ttl": "3600" },
      body: ciphertext,
    }),
    env,
    ctx
  );
  assert.equal(up.status, 201);
  const created = await up.json();
  assert.equal(created.ciphertextSha256, expectedSha);

  // 10x GET /s/<id> + 10x GET /meta never burn and return matching ciphertextSha256
  for (let i = 0; i < 10; i++) {
    assert.equal((await worker.fetch(new Request(`https://brave.new/s/${created.id}`), env, ctx)).status, 200);
    const meta = await (await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${created.id}/meta`), env, ctx)).json();
    assert.equal(meta.exists, true);
    assert.equal(meta.ciphertextSha256, expectedSha);
  }
  assert.equal(r2.has(`v2/${created.id}`), true);

  // 10-way concurrent claim race: exactly 1 wins
  const claims = await Promise.all(
    Array.from({ length: 10 }, () =>
      worker.fetch(new Request(`https://brave.new/api/v1/blobs/${created.id}/claim`, { method: "POST" }), env, ctx)
    )
  );
  const winners = claims.filter((r) => r.status === 200);
  const losers = claims.filter((r) => r.status === 404);
  assert.equal(winners.length, 1);
  assert.equal(losers.length, 9);
  assert.equal(winners[0].headers.get("x-brave-burned"), "true");
  assert.equal(winners[0].headers.get("x-brave-ciphertext-sha256"), expectedSha);
  assert.deepEqual(new Uint8Array(await winners[0].arrayBuffer()), ciphertext);
  for (const r of losers) await r.arrayBuffer();
  await flush();
  assert.equal(r2.has(`v2/${created.id}`), false);
});

test("Worker security controls: HTTPS redirect, PIVPUB01 validation rejecting secret keys, dormant stubs", async () => {
  const { env, ctx } = createMockEnv();
  const redir = await worker.fetch(new Request("http://brave.new/s/abcdefghijkl1234"), env, ctx);
  assert.equal(redir.status, 301);
  assert.equal(redir.headers.get("location"), "https://brave.new/s/abcdefghijkl1234");

  const kp = engine.pivaultKeyGen();
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", body: kp.secFile }), env, ctx)).status, 400);
  const { wrappedBytes } = await engine.wrapSecWithPassphrase(kp.secFile, "pass");
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", body: wrappedBytes }), env, ctx)).status, 400);
  const { wrappedBytes: wrappedV2 } = await pivault2.wrapSecV2(kp.secFile, "pass", { cryptoEngine: engine });
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", body: wrappedV2 }), env, ctx)).status, 400);

  const badPub = new Uint8Array(kp.pubFile);
  badPub[48] = 0xff; badPub[49] = 0x0f;
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", body: badPub }), env, ctx)).status, 400);

  // 4-Family BSI-384+ PIVPUB02 (14,087 B) accepted, PIVSEC02 rejected with 400
  const kp4 = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
  assert.equal(kp4.pubFile.byteLength, 14087);
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", body: kp4.secFile }), env, ctx)).status, 400);
  const up4 = await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", headers: { "X-Brave-Label": "BSI-384+ Box" }, body: kp4.pubFile }), env, ctx);
  assert.equal(up4.status, 201);
  const { id: pub4Id } = await up4.json();
  const get4 = await worker.fetch(new Request(`https://brave.new/api/v1/pubkeys/${pub4Id}`), env, ctx);
  assert.equal(get4.status, 200);
  assert.deepEqual(new Uint8Array(await get4.arrayBuffer()), kp4.pubFile);

  assert.equal((await new VaultInboxDO().fetch()).status, 410);
});

test("Worker X-Robots-Tag noindex, HEAD non-burn, preview bots, static media caching, invalid payloads, and malformed MCP", async () => {
  const { env, ctx, r2 } = createMockEnv();

  // Static media assets served 200 with immutable-friendly edge caching
  for (const asset of ["/og.jpg", "/apple-touch-icon.png", "/icon-192.png", "/icon-512.png", "/favicon.svg", "/art-seeds.webp", "/art-seeds-dark.webp"]) {
    const r = await worker.fetch(new Request(`https://brave.new${asset}`), env, ctx);
    assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    assertStrictHeaders(r);
    assert.equal(r.headers.get("cache-control"), "public, max-age=86400, stale-while-revalidate=604800");
  }
  const swRes = await worker.fetch(new Request("https://brave.new/sw.js"), env, ctx);
  assert.equal(swRes.status, 200);
  assert.equal(swRes.headers.get("cache-control"), "no-cache");
  assert.equal(swRes.headers.get("service-worker-allowed"), "/");
  const manRes = await worker.fetch(new Request("https://brave.new/manifest.webmanifest"), env, ctx);
  assert.equal(manRes.status, 200);
  assert.match(manRes.headers.get("content-type") || "", /application\/manifest\+json/);

  // Create a 1-read blob and test HEAD + preview bots + X-Robots-Tag + X-RateLimit-*
  const ct = makeValidBne2Blob(256);
  const up = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Brave-Burn": "true", "X-Brave-Ttl": "600" }, body: ct }), env, ctx);
  assert.equal(up.status, 201);
  assert.equal(up.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
  assert.ok(up.headers.get("x-ratelimit-limit"));
  assert.ok(up.headers.get("x-ratelimit-remaining"));
  assert.ok(up.headers.get("x-ratelimit-reset"));
  const { id } = await up.json();

  for (const ua of ["Slackbot-LinkExpanding 1.0", "WhatsApp/2.24", "Twitterbot/1.0", "Discordbot/2.0", "facebookexternalhit/1.1"]) {
    const g = await worker.fetch(new Request(`https://brave.new/s/${id}`, { headers: { "User-Agent": ua } }), env, ctx);
    assert.equal(g.status, 200);
    assert.equal(g.headers.get("cache-control"), "no-store");
    assert.equal(g.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");

    const h = await worker.fetch(new Request(`https://brave.new/s/${id}`, { method: "HEAD", headers: { "User-Agent": ua } }), env, ctx);
    assert.equal(h.status, 200);
    assert.equal(h.headers.get("cache-control"), "no-store");
    assert.equal(h.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
  }
  const hm = await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${id}/meta`, { method: "HEAD" }), env, ctx);
  assert.equal(hm.status, 200);
  assert.equal(hm.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
  assert.ok(hm.headers.get("x-ratelimit-limit"));
  assert.equal(r2.has(`v2/${id}`), true, "GET/HEAD/preview bots MUST NEVER burn blob");

  const toRes = await worker.fetch(new Request("https://brave.new/to/abcdefghijkl1234", { method: "HEAD" }), env, ctx);
  assert.equal(toRes.status, 200);
  assert.equal(toRes.headers.get("cache-control"), "no-store");
  assert.equal(toRes.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");

  // Invalid POST /api/v1/blobs payloads
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/json" }, body: '{"a":1}' }), env, ctx)).status, 415);
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: new Uint8Array(4) }), env, ctx)).status, 400);
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream", "Content-Length": String(65 * 1024 * 1024) }, body: ct }), env, ctx)).status, 413);

  // Malformed POST /mcp payloads
  const badJson = await (await worker.fetch(new Request("https://brave.new/mcp", { method: "POST", body: "{not-json" }), env, ctx)).json();
  assert.equal(badJson.error.code, -32700);
  const badArr = await (await worker.fetch(new Request("https://brave.new/mcp", { method: "POST", body: "[]" }), env, ctx)).json();
  assert.equal(badArr.error.code, -32600);
  const badParams = await (await worker.fetch(new Request("https://brave.new/mcp", { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: null }) }), env, ctx)).json();
  assert.equal(badParams.error.code, -32602);
  const badArgs = await (await worker.fetch(new Request("https://brave.new/mcp", { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "check_envelope", arguments: [] } }) }), env, ctx)).json();
  assert.equal(badArgs.error.code, -32602);
  const bigMcp = await worker.fetch(new Request("https://brave.new/mcp", { method: "POST", body: "x".repeat(70000) }), env, ctx);
  assert.equal(bigMcp.status, 413);
  assert.equal(bigMcp.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
});

test("Protocol framing enforcement: accepts real BNE2 (v2.0 Argon2id & PBKDF2), PIVAULT2, & PIVAULT1; rejects raw HTML/EXE/garbage with 400", async () => {
  const { env, ctx, r2 } = createMockEnv();

  // Real BNE2 (link + Flag 0x04 Argon2id) accepted
  const realBne2 = await bne2.sealSymmetric(bne2.packEnvelope({ note: "valid-bne2" }));
  const r1 = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: realBne2.ciphertext }), env, ctx);
  assert.equal(r1.status, 201);
  const realBne2A2 = await bne2.sealSymmetric(bne2.packEnvelope({ note: "valid-bne2-a2" }), { passphrase: "argon2id-pass-test" });
  const r1a2 = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: realBne2A2.ciphertext }), env, ctx);
  assert.equal(r1a2.status, 201);

  // Real PIVAULT2 (0x0201 / 0x0202 3-family AND 0x0207 / 0x0208 4-family BSI-384+) and legacy PIVAULT1 (0x0105) accepted
  const kp = engine.pivaultKeyGen();
  const realPq2 = await pivault2.pivault2Encrypt(kp.pubFile, new TextEncoder().encode("valid-pq2"), { cryptoEngine: engine });
  const rPq2 = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: realPq2.sealedBytes }), env, ctx);
  assert.equal(rPq2.status, 201);

  const kp4 = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
  const realPq4 = await pivault2.pivault2Encrypt(kp4.pubFile, new TextEncoder().encode("valid-pq4-bsi384"), { cryptoEngine: engine });
  assert.equal(realPq4.suiteId, 0x0207);
  const rPq4 = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: realPq4.sealedBytes }), env, ctx);
  assert.equal(rPq4.status, 201);

  const realPq1 = await engine.pivaultEncrypt(kp.pubFile, new TextEncoder().encode("valid-pq"));
  const r2Res = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: realPq1.sealedBytes }), env, ctx);
  assert.equal(r2Res.status, 201);

  // Raw HTML, PE/EXE, and random garbage strictly rejected with 400 and ZERO R2 objects added
  const r2Before = r2.objects.size;
  const htmlJunk = new TextEncoder().encode("<!doctype html><html><body><script>alert(1)</script></body></html>".repeat(4));
  const exeJunk = new Uint8Array(256); exeJunk[0] = 0x4d; exeJunk[1] = 0x5a; // "MZ"
  const randJunk = crypto.getRandomValues(new Uint8Array(256));
  randJunk[0] = 0x00;

  for (const bad of [htmlJunk, exeJunk, randJunk]) {
    const res = await worker.fetch(new Request("https://brave.new/api/v1/blobs", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: bad }), env, ctx);
    assert.equal(res.status, 400, "Unframed payload must be rejected with 400");
  }
  assert.equal(r2.objects.size, r2Before, "Rejected payloads must never persist in R2");
  assert.equal(validateCiphertextHeader(htmlJunk.subarray(0, 16), htmlJunk.byteLength).valid, false);
});

test("Timed drop enforces atomic maxDownloads=50 cap and creator-held DELETE /api/v1/blobs/:id retracts immediately", async () => {
  const { env, ctx, r2, flush } = createMockEnv();
  const ct = makeValidBne2Blob(256);

  // 1. Creator DELETE flow (403 without token, 403 wrong token, 200 valid token, 404 after burn)
  const up1 = await worker.fetch(
    new Request("https://brave.new/api/v1/blobs", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.10", "Content-Type": "application/octet-stream", "X-Brave-Burn": "true", "X-Brave-Ttl": "3600" },
      body: ct,
    }),
    env,
    ctx
  );
  assert.equal(up1.status, 201);
  const c1 = await up1.json();
  assert.ok(typeof c1.deleteToken === "string" && c1.deleteToken.length >= 24);
  assert.equal(c1.maxDownloads, 1);

  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${c1.id}`, { method: "DELETE", headers: { "CF-Connecting-IP": "198.51.100.10" } }), env, ctx)).status, 403);
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${c1.id}`, { method: "DELETE", headers: { "CF-Connecting-IP": "198.51.100.10", "X-Brave-Delete-Token": "wrong-token" } }), env, ctx)).status, 403);
  assert.equal(r2.has(`v2/${c1.id}`), true);

  const delOk = await worker.fetch(
    new Request(`https://brave.new/api/v1/blobs/${c1.id}`, {
      method: "DELETE",
      headers: { "CF-Connecting-IP": "198.51.100.10", Authorization: `Bearer ${c1.deleteToken}` },
    }),
    env,
    ctx
  );
  assert.equal(delOk.status, 200);
  assert.deepEqual(await delOk.json(), { ok: true, burned: true });
  assert.equal(r2.has(`v2/${c1.id}`), false);
  await flush();
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${c1.id}/meta`, { headers: { "CF-Connecting-IP": "198.51.100.10" } }), env, ctx)).status, 404);
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${c1.id}`, { method: "DELETE", headers: { "CF-Connecting-IP": "198.51.100.10", "X-Brave-Delete-Token": c1.deleteToken } }), env, ctx)).status, 404);

  // 2. Non-burn drop enforces atomic maxDownloads=50 cap and purges R2 on the 50th claim
  const up2 = await worker.fetch(
    new Request("https://brave.new/api/v1/blobs", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.11", "Content-Type": "application/octet-stream", "X-Brave-Burn": "false", "X-Brave-Ttl": "86400" },
      body: ct,
    }),
    env,
    ctx
  );
  assert.equal(up2.status, 201);
  const c2 = await up2.json();
  assert.equal(c2.maxDownloads, 50);

  const meta0 = await (await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${c2.id}/meta`, { headers: { "CF-Connecting-IP": "198.51.100.11" } }), env, ctx)).json();
  assert.equal(meta0.maxDownloads, 50);
  assert.equal(meta0.remainingDownloads, 50);

  for (let i = 1; i <= 50; i++) {
    const cl = await worker.fetch(
      new Request(`https://brave.new/api/v1/blobs/${c2.id}/claim`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.11" },
      }),
      env,
      ctx
    );
    assert.equal(cl.status, 200, `Claim ${i} of 50 must succeed`);
    assert.equal(cl.headers.get("x-brave-burned"), i === 50 ? "true" : "false");
    assert.equal(cl.headers.get("x-brave-remaining-downloads"), String(50 - i));
    await cl.arrayBuffer();
  }
  await flush();
  assert.equal(r2.has(`v2/${c2.id}`), false, "R2 must be purged after 50th download");
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${c2.id}/claim`, { method: "POST", headers: { "CF-Connecting-IP": "198.51.100.11" } }), env, ctx)).status, 404);
});

test("VaultQuotaDO atomic per-IP quotas: 12/10m burst, 40/hr count, 200 MiB/hr bytes, 10/hr pubkeys, 120/min reads, and idle alarm", async () => {
  const realNow = Date.now;
  let fakeNow = Date.UTC(2026, 11, 28, 12, 0, 0);
  Date.now = () => fakeNow;

  try {
    const { env, ctx } = createMockEnv();
    const sample = makeValidBne2Blob(128);

    // 1. Burst limit: 12 drops / 10 min -> 13th returns 429 + Retry-After + X-RateLimit-*
    for (let i = 0; i < 12; i++) {
      const r = await worker.fetch(
        new Request("https://brave.new/api/v1/blobs", {
          method: "POST",
          headers: { "CF-Connecting-IP": "198.51.100.77", "Content-Type": "application/octet-stream" },
          body: sample,
        }),
        env,
        ctx
      );
      assert.equal(r.status, 201);
      assert.equal(r.headers.get("x-ratelimit-limit"), "12");
      assert.equal(r.headers.get("x-ratelimit-remaining"), String(11 - i));
    }
    const burst429 = await worker.fetch(
      new Request("https://brave.new/api/v1/blobs", {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.77", "Content-Type": "application/octet-stream" },
        body: sample,
      }),
      env,
      ctx
    );
    assert.equal(burst429.status, 429);
    assert.equal(burst429.headers.get("x-ratelimit-remaining"), "0");
    assert.ok(Number(burst429.headers.get("retry-after")) >= 1);

    // 2. Hourly count limit (40 / hr across 10-min bursts within same hour)
    for (let b = 0; b < 3; b++) {
      fakeNow += 11 * 60 * 1000;
      const want = b < 2 ? 12 : 4; // 12 + 12 + 12 + 4 = 40 total in hour
      for (let i = 0; i < want; i++) {
        const r = await worker.fetch(
          new Request("https://brave.new/api/v1/blobs", {
            method: "POST",
            headers: { "CF-Connecting-IP": "198.51.100.77", "Content-Type": "application/octet-stream" },
            body: sample,
          }),
          env,
          ctx
        );
        assert.equal(r.status, 201);
      }
    }
    const hour429 = await worker.fetch(
      new Request("https://brave.new/api/v1/blobs", {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.77", "Content-Type": "application/octet-stream" },
        body: sample,
      }),
      env,
      ctx
    );
    assert.equal(hour429.status, 429);
    assert.match((await hour429.json()).error, /Hourly drop limit/i);

    // 3. Hourly byte budget (200 MiB / hr): test directly via VaultQuotaDO
    const qStub = env.VAULT_QUOTA_DO.get(env.VAULT_QUOTA_DO.idFromName("q:byte-test"));
    for (let i = 0; i < 4; i++) {
      const qr = await qStub.fetch("https://vault-quota.internal/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope: "blob", bytes: 50 * 1024 * 1024, count: 1 }),
      });
      assert.equal(qr.status, 200);
    }
    const byte429 = await qStub.fetch("https://vault-quota.internal/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "blob", bytes: 1024, count: 1 }),
    });
    assert.equal(byte429.status, 429);
    assert.match((await byte429.json()).reason, /200 MiB/i);

    // 4. Pubkey limit (10 / hr -> 11th returns 429)
    const kp = engine.pivaultKeyGen();
    for (let i = 0; i < 10; i++) {
      const r = await worker.fetch(
        new Request("https://brave.new/api/v1/pubkeys", {
          method: "POST",
          headers: { "CF-Connecting-IP": "198.51.100.88", "Content-Type": "application/octet-stream" },
          body: kp.pubFile,
        }),
        env,
        ctx
      );
      assert.equal(r.status, 201);
      assert.equal(r.headers.get("x-ratelimit-limit"), "10");
    }
    const pk429 = await worker.fetch(
      new Request("https://brave.new/api/v1/pubkeys", {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.88", "Content-Type": "application/octet-stream" },
        body: kp.pubFile,
      }),
      env,
      ctx
    );
    assert.equal(pk429.status, 429);

    // 5. Read / MCP limit (120 / min -> 121st returns 429 BEFORE instantiating VaultBlobDO!)
    const blobDoBefore = env.VAULT_BLOB_DO.instances.size;
    for (let i = 0; i < 120; i++) {
      const r = await worker.fetch(
        new Request("https://brave.new/api/v1/health", { headers: { "CF-Connecting-IP": "198.51.100.99" } }),
        env,
        ctx
      );
      assert.equal(r.status, 200);
      assert.equal(r.headers.get("x-ratelimit-limit"), "120");
    }
    const read429 = await worker.fetch(
      new Request("https://brave.new/api/v1/blobs/nonexistentblob1234/meta", { headers: { "CF-Connecting-IP": "198.51.100.99" } }),
      env,
      ctx
    );
    assert.equal(read429.status, 429);
    assert.equal(env.VAULT_BLOB_DO.instances.size, blobDoBefore, "121st read MUST return 429 BEFORE instantiating VaultBlobDO");

    // 6. Idle alarm wipes DO storage after 1 hour idle
    const rec = env.VAULT_QUOTA_DO.instances.get("q:byte-test");
    assert.ok(rec.storage.data.size > 0);
    fakeNow += 61 * 60 * 1000;
    await rec.instance.alarm();
    assert.equal(rec.storage.data.size, 0, "Idle VaultQuotaDO alarm must deleteAll()");
  } finally {
    Date.now = realNow;
  }
});

// ---------------------------------------------------------------------------
// 4. Zero-Knowledge Encrypted P2P Signaling (/api/v1/p2p + /p/:id SPA)
// ---------------------------------------------------------------------------

test("Zero-knowledge P2P signaling: create, anti-preview offer, 409 double-answer, token auth, burn-on-handshake, DELETE, 413 cap, TTL alarm", async () => {
  const realNow = Date.now;
  let fakeNow = Date.UTC(2026, 11, 28, 15, 0, 0);
  Date.now = () => fakeNow;

  try {
    const { env, ctx, r2 } = createMockEnv();
    const r2Start = r2.objects.size;
    const encOffer = crypto.randomBytes(512);
    const encAnswer = crypto.randomBytes(384);

    const answerAuth = "p2p_answer_cap_token_test_123456";
    const answerAuthSha256 = crypto.createHash("sha256").update(answerAuth, "utf8").digest("hex");

    // Missing/invalid X-Brave-Answer-Auth-Sha256 rejected with 400; oversized (> 32 KiB) rejected with 413; too short rejected with 400; wrong CT rejected with 415
    assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: encOffer,
    }), env, ctx)).status, 400);
    assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth-Sha256": answerAuthSha256 },
      body: new Uint8Array(32769),
    }), env, ctx)).status, 413);
    assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth-Sha256": answerAuthSha256 },
      body: new Uint8Array(12),
    }), env, ctx)).status, 400);
    assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Brave-Answer-Auth-Sha256": answerAuthSha256 },
      body: '{"sdp":"plain"}',
    }), env, ctx)).status, 415);

    // 1. POST /api/v1/p2p creates encrypted room with p2p_ ID & sender token
    const createRes = await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Brave-Answer-Auth-Sha256": answerAuthSha256,
        "CF-Connecting-IP": "203.0.113.10",
      },
      body: encOffer,
    }), env, ctx);
    assert.equal(createRes.status, 201);
    assertStrictHeaders(createRes, true);
    assert.equal(createRes.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
    const { id, token, expiresAt } = await createRes.json();
    assert.match(id, /^p2p_[0-9a-f]{32}$/);
    assert.ok(typeof token === "string" && token.length >= 24);
    assert.ok(Date.parse(expiresAt) > fakeNow);
    assert.equal(r2.objects.size, r2Start, "P2P signaling MUST use 0 R2 objects ($0 storage)");

    // SPA route GET /p/<id> & HEAD /p/<id> return index.html with no-store + noindex
    const spaRes = await worker.fetch(new Request(`https://brave.new/p/${id}`), env, ctx);
    assert.equal(spaRes.status, 200);
    assertStrictHeaders(spaRes, true);
    assert.equal(spaRes.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
    assert.match(await spaRes.text(), /<!doctype html>/i);

    // 2. GET /offer is non-destructive (anti-preview safe across repeated calls)
    for (let i = 0; i < 3; i++) {
      const offRes = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/offer`), env, ctx);
      assert.equal(offRes.status, 200);
      assertStrictHeaders(offRes, true);
      assert.deepEqual(new Uint8Array(await offRes.arrayBuffer()), new Uint8Array(encOffer));
    }

    // 3. GET /answer rejects missing/wrong token with 403, returns 204 while waiting with valid token
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`), env, ctx)).status, 403);
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      headers: { "X-Brave-Token": "wrong-token" },
    }), env, ctx)).status, 403);
    const pollWait = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      headers: { "X-Brave-Token": token },
    }), env, ctx);
    assert.equal(pollWait.status, 204);

    // 4. POST /answer requires X-Brave-Answer-Auth (403 on missing/wrong without poisoning room), rejects oversized (413), accepts valid first answer (200), rejects second answer with 409 Conflict!
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: crypto.randomBytes(64),
    }), env, ctx)).status, 403);
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth": "wrong-answer-cap" },
      body: crypto.randomBytes(64),
    }), env, ctx)).status, 403);
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth": answerAuth },
      body: new Uint8Array(32769),
    }), env, ctx)).status, 413);

    const ans1 = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth": answerAuth },
      body: encAnswer,
    }), env, ctx);
    assert.equal(ans1.status, 200);
    assert.deepEqual(await ans1.json(), { ok: true });

    const ans2 = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth": answerAuth },
      body: crypto.randomBytes(200),
    }), env, ctx);
    assert.equal(ans2.status, 409, "Second answer MUST be rejected with 409 Conflict");
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/offer`), env, ctx)).status, 409);

    // 5. GET /answer with valid token returns answer AND burns signaling state immediately!
    const pollHit = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
      headers: { "X-Brave-Token": token },
    }), env, ctx);
    assert.equal(pollHit.status, 200);
    assert.equal(pollHit.headers.get("x-brave-burned"), "true");
    assert.deepEqual(new Uint8Array(await pollHit.arrayBuffer()), new Uint8Array(encAnswer));

    // Burned: subsequent poll, offer, and delete all return 404
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, { headers: { "X-Brave-Token": token } }), env, ctx)).status, 404);
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/offer`), env, ctx)).status, 404);
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}`, { method: "DELETE", headers: { "X-Brave-Token": token } }), env, ctx)).status, 404);

    // 6. Sender DELETE cancel flow (403 unauthorized, 200 authorized, 404 after)
    const c2 = await (await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth-Sha256": answerAuthSha256, "CF-Connecting-IP": "203.0.113.10" },
      body: encOffer,
    }), env, ctx)).json();
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${c2.id}`, { method: "DELETE" }), env, ctx)).status, 403);
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${c2.id}`, { method: "DELETE", headers: { "X-Brave-Token": "bad" } }), env, ctx)).status, 403);
    const del2 = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${c2.id}`, { method: "DELETE", headers: { "X-Brave-Token": c2.token } }), env, ctx);
    assert.equal(del2.status, 200);
    assert.deepEqual(await del2.json(), { ok: true, burned: true });
    assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${c2.id}/offer`), env, ctx)).status, 404);

    // 7. 10-minute TTL alarm automatically purges abandoned P2P room
    const c3 = await (await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth-Sha256": answerAuthSha256, "CF-Connecting-IP": "203.0.113.10" },
      body: encOffer,
    }), env, ctx)).json();
    const doRec = env.VAULT_BLOB_DO.instances.get(c3.id);
    assert.ok(doRec.storage.data.size > 0);
    fakeNow += 11 * 60 * 1000;
    await doRec.instance.alarm();
    assert.equal(doRec.storage.data.size, 0, "10-min DO alarm must wipe expired P2P signaling room");
    assert.equal(r2.objects.size, r2Start, "P2P signaling must never write to R2");
  } finally {
    Date.now = realNow;
  }
});

// ---------------------------------------------------------------------------
// 5. v1.0.0 Sovereign Maximum: 5-Family PIVPUB02, One-Time PQ Prekey Pool,
//    Early Hints / AVIF / WASM Static Serving & MCP Taint Guard
// ---------------------------------------------------------------------------

test("v1.0.0 Sovereign Worker: Early Hints Link, AVIF/WASM assets, 5-family PIVPUB02 (35,613 B), BNE2 Flag 0x08 & PIVAULT2 0x0209/0x020A", async () => {
  const { env, ctx } = createMockEnv();

  // 1. 103 Early Hints Link header on GET / HTML
  const htmlRes = await worker.fetch(new Request("https://brave.new/", { headers: { Accept: "text/html" } }), env, ctx);
  assert.equal(htmlRes.status, 200);
  assert.match(htmlRes.headers.get("link") || "", /<\/styles\.css>; rel=preload; as=style/);
  assert.match(htmlRes.headers.get("link") || "", /<\/art-seeds\.avif>; rel=preload; as=image/);

  // 2. AVIF plates (light + darkroom negative) & deterministic WASM accelerator served cleanly
  for (const p of ["/art-seeds.avif", "/art-seeds-sm.avif", "/art-seeds-dark.avif", "/art-seeds-dark-sm.avif", "/crypto-accel.wasm"]) {
    const r = await worker.fetch(new Request(`https://brave.new${p}`), env, ctx);
    assert.equal(r.status, 200, `Expected 200 for ${p}`);
    assertStrictHeaders(r);
  }

  // 3. BNE2 Flag 0x08 (Dual-Cipher Cascade) accepted by validateCiphertextHeader & POST /api/v1/blobs
  const dualCt = (await bne2.sealSymmetric(bne2.packEnvelope({ note: "dual-worker" }), { dualCipher: true })).ciphertext;
  assert.equal(validateCiphertextHeader(dualCt, dualCt.byteLength).valid, true);
  const upDual = await worker.fetch(new Request("https://brave.new/api/v1/blobs", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Brave-Burn": "true", "X-Brave-Ttl": "600" },
    body: dualCt,
  }), env, ctx);
  assert.equal(upDual.status, 201);

  // 4. 5-Family Sovereign PIVPUB02 (35,613 B) + PIVAULT2 0x0209 blob accepted; PIVSEC02 rejected
  const kp5 = await pivault2.pivault2KeyGen({ suiteBitmap: 0x002f, cryptoEngine: engine });
  assert.equal(kp5.pubFile.byteLength, 35613);
  assert.equal((await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", { method: "POST", body: kp5.secFile }), env, ctx)).status, 400);
  const upPk5 = await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", {
    method: "POST",
    headers: { "X-Brave-Label": "Sovereign 5-Fam" },
    body: kp5.pubFile,
  }), env, ctx);
  assert.equal(upPk5.status, 201);
  const pk5Body = await upPk5.json();
  assert.equal(pk5Body.bytes, 35613);
  assert.ok(typeof pk5Body.prekeyToken === "string" && pk5Body.prekeyToken.length >= 24);

  const enc5 = await pivault2.pivault2Encrypt(kp5.pubFile, bne2.packEnvelope({ note: "5fam-worker" }), { cryptoEngine: engine });
  assert.equal(validateCiphertextHeader(enc5.sealedBytes, enc5.sealedBytes.byteLength).valid, true);
  const upPiv5 = await worker.fetch(new Request("https://brave.new/api/v1/blobs", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Brave-Burn": "true", "X-Brave-Ttl": "600" },
    body: enc5.sealedBytes,
  }), env, ctx);
  assert.equal(upPiv5.status, 201);

  // 5. MCP get_recipient_pubkey includes prompt-injection taint guard metadata
  const mcpRes = await worker.fetch(new Request("https://brave.new/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "get_recipient_pubkey", arguments: { id: pk5Body.id } } }),
  }), env, ctx);
  const mcpJson = await mcpRes.json();
  assert.equal(mcpJson.result.isError, false);
  assert.equal(mcpJson.result.structuredContent.untrustedPayload, true);
  assert.ok(typeof mcpJson.result.structuredContent.taintBoundary === "string");
  assert.equal(mcpJson.result.structuredContent.payloadSha256.length, 64);
});

test("One-Time PQ Prekey Pool on VaultDropBoxDO: auth upload, secret rejection, atomic pop-and-burn concurrent race & 204 fallback", async () => {
  const { env, ctx } = createMockEnv();
  const kp = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
  const signerKp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const signerHex = Buffer.from(await crypto.subtle.exportKey("raw", signerKp.publicKey)).toString("hex");

  const up = await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", {
    method: "POST",
    headers: { "X-Brave-Label": "FS Inbox", "X-Brave-Prekey-Signer": signerHex },
    body: kp.pubFile,
  }), env, ctx);
  assert.equal(up.status, 201);
  const { id, prekeyToken } = await up.json();

  // GET /prekey is rejected with 405; empty pool returns 204 No Content on POST (graceful fallback to static key)
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`), env, ctx)).status, 405);
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`, { method: "POST", headers: { "CF-Connecting-IP": "203.0.113.50" } }), env, ctx)).status, 204);

  // Build 4 valid signed ephemeral PQ prekeys
  const prekeys = [];
  for (let i = 0; i < 4; i++) {
    const ep = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
    const prekeyId = `prekey_test_${i}_abcd`;
    const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", signerKp.privateKey, Buffer.from(prekeyId)));
    prekeys.push({
      prekeyId,
      pubkeyB64: Buffer.from(ep.pubFile).toString("base64"),
      sigB64: Buffer.from(sig).toString("base64"),
    });
  }

  // Missing or wrong prekeyToken rejected with 403
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekeys`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prekeys }),
  }), env, ctx)).status, 403);
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekeys`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": "wrong-token" },
    body: JSON.stringify({ prekeys }),
  }), env, ctx)).status, 403);

  // Uploading a secret key (.sec) in prekey slot MUST be rejected with 400
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekeys`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": prekeyToken },
    body: JSON.stringify({ prekeys: [{ prekeyId: "bad_sec_123456", pubkeyB64: Buffer.from(kp.secFile).toString("base64"), sigB64: prekeys[0].sigB64 }] }),
  }), env, ctx)).status, 400);

  // Valid authenticated upload succeeds
  const uploadOk = await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekeys`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": prekeyToken },
    body: JSON.stringify({ signerPubHex: signerHex, prekeys }),
  }), env, ctx);
  assert.equal(uploadOk.status, 200);
  assert.deepEqual(await uploadOk.json(), { ok: true, count: 4 });

  // Concurrent 8-way POST pop race from distinct sender IPs against 4 prekeys: exactly 4 distinct 200s and 4 204s!
  const pops = await Promise.all(
    Array.from({ length: 8 }, (_, idx) =>
      worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`, {
        method: "POST",
        headers: { "CF-Connecting-IP": `203.0.113.${60 + idx}` },
      }), env, ctx)
    )
  );
  const okPops = pops.filter((r) => r.status === 200);
  const emptyPops = pops.filter((r) => r.status === 204);
  assert.equal(okPops.length, 4);
  assert.equal(emptyPops.length, 4);
  const poppedIds = new Set();
  for (const r of okPops) {
    const d = await r.json();
    assert.equal(d.signerPubHex, signerHex);
    poppedIds.add(d.prekeyId);
  }
  assert.equal(poppedIds.size, 4, "Every concurrent prekey pop MUST return a unique prekeyId (zero double-issue)");
});

test("Worker storage failure: a failed R2 read spends no downloads and a failed purge cannot corrupt delivery", async () => {
  const { env, ctx, r2, flush } = createMockEnv();
  const { ciphertext } = await bne2.sealSymmetric(bne2.packEnvelope({ note: "storage retry" }));
  const call = (path, init) => worker.fetch(new Request("https://brave.new/api/v1/blobs" + path, init), env, ctx);
  const claim = id => call(`/${id}/claim`, { method: "POST" });
  const create = async burn => {
    const res = await call("", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Burn": String(burn) },
      body: ciphertext,
    });
    assert.equal(res.status, 201);
    return res.json();
  };
  const single = await create(true);
  const timed = await create(false);
  const get = r2.get;
  r2.get = async () => { throw Error("Temporary storage read failure"); };
  for (const drop of [single, timed]) {
    assert.equal((await claim(drop.id)).status, 503);
    const meta = await (await call(`/${drop.id}/meta`)).json();
    assert.equal(meta.remainingDownloads, drop.maxDownloads);
    assert.equal(meta.r2Key, undefined);
  }
  r2.get = get;
  const remove = r2.delete;
  r2.delete = async () => { throw Error("Temporary storage cleanup failure"); };
  const retry = await claim(single.id);
  assert.equal(retry.status, 200);
  assert.deepEqual(new Uint8Array(await retry.arrayBuffer()), ciphertext);
  await flush();
  assert.equal((await claim(single.id)).status, 404);
  const rec = env.VAULT_BLOB_DO.instances.get(single.id);
  assert.ok(rec.storage.alarmTime);
  assert.ok(r2.has(`v2/${single.id}`));
  r2.delete = remove;
  await rec.instance.alarm();
  assert.equal(r2.has(`v2/${single.id}`), false);
  assert.equal(rec.storage.data.size, 0);
});

test("Worker expiration: preserve cleanup on failed deletion and recheck expiry after R2 acquisition", async () => {
  const { env, ctx, r2, flush } = createMockEnv();
  const { ciphertext } = await bne2.sealSymmetric(bne2.packEnvelope({ note: "expiry" }));
  const call = (path, init) => worker.fetch(new Request("https://brave.new/api/v1/blobs" + path, init), env, ctx);
  const realNow = Date.now;
  const now = realNow();
  Date.now = () => now;
  const get = r2.get;
  const remove = r2.delete;
  try {
    for (const mode of ["late claim", "late deletion", "expired during R2 get"]) {
      Date.now = () => now;
      const up = await call("", {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-Brave-Ttl": "300" },
        body: ciphertext,
      });
      assert.equal(up.status, 201);
      const { id, deleteToken } = await up.json();
      const expire = () => { Date.now = () => now + 300000; };
      if (mode === "expired during R2 get") {
        r2.get = async key => { expire(); return get.call(r2, key); };
      } else {
        expire();
      }
      r2.delete = async () => { throw Error("Temporary cleanup failure"); };
      const res = mode === "late deletion"
        ? await call(`/${id}`, { method: "DELETE", headers: { "X-Brave-Delete-Token": deleteToken } })
        : await call(`/${id}/claim`, { method: "POST" });
      assert.equal(res.status, 404, mode);
      await flush();
      const rec = env.VAULT_BLOB_DO.instances.get(id);
      assert.equal(rec.storage.alarmTime, now + 300000);
      assert.ok(rec.storage.data.has("blob"));
      assert.ok(r2.has(`v2/${id}`));
      r2.delete = remove;
      r2.get = get;
      await rec.instance.alarm();
      assert.equal(r2.has(`v2/${id}`), false);
      assert.equal(rec.storage.data.size, 0);
    }
  } finally {
    Date.now = realNow;
  }
});

test("Worker retraction during R2 acquisition wins before the claim is committed", async () => {
  const { env, ctx, r2, flush } = createMockEnv();
  const { ciphertext } = await bne2.sealSymmetric(bne2.packEnvelope({ note: "retracted" }));
  const call = (path, init) => worker.fetch(new Request("https://brave.new/api/v1/blobs" + path, init), env, ctx);
  const up = await call("", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
    body: ciphertext,
  });
  assert.equal(up.status, 201);
  const { id, deleteToken } = await up.json();
  const get = r2.get;
  let deletion;
  r2.get = async key => {
    const obj = await get.call(r2, key);
    deletion = await call(`/${id}`, { method: "DELETE", headers: { "X-Brave-Delete-Token": deleteToken } });
    return obj;
  };
  const result = await call(`/${id}/claim`, { method: "POST" });
  assert.equal(deletion.status, 200);
  assert.equal(result.status, 404);
  await flush();
  assert.equal(r2.has(`v2/${id}`), false);
});

test("Predeploy 04/07/14: remote MCP rejects URLs/fragments, 503 differentiates pre-commit vs uncertain, Worker logs redact dynamic IDs", async () => {
  const { env, ctx, r2, flush } = createMockEnv();
  const { ciphertext } = await bne2.sealSymmetric(bne2.packEnvelope({ note: "audit-worker" }));
  const up = await worker.fetch(new Request("https://brave.new/api/v1/blobs", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Brave-Burn": "true", "X-Brave-Ttl": "600" },
    body: ciphertext,
  }), env, ctx);
  assert.equal(up.status, 201);
  const { id: blobId } = await up.json();

  // Finding 04: tools/list advertises opaque ID only (no url param) and rejects URLs/fragments/slashes/queries
  const rpc = (body) => worker.fetch(new Request("https://brave.new/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "application/json, text/event-stream" },
    body: JSON.stringify(body),
  }), env, ctx);
  const listRes = await (await rpc({ jsonrpc: "2.0", id: 1, method: "tools/list" })).json();
  const chkSchema = listRes.result.tools.find((t) => t.name === "check_envelope").inputSchema;
  assert.equal("url" in chkSchema.properties, false, "remote check_envelope must not accept url");
  assert.match(chkSchema.properties.id.pattern, /^\^\[A-Za-z0-9_-\]/);
  for (const bad of [
    `https://brave.new/s/${blobId}#k.DO_NOT_ECHO_ME`,
    `/s/${blobId}`,
    `${blobId}?foo=bar`,
    `${blobId}#k.SECRET_TAIL`,
  ]) {
    const r = await rpc({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "check_envelope", arguments: { id: bad } } });
    assert.equal(r.status, 400, `Expected 400 for ${bad}`);
    const t = await r.text();
    assert.equal(t.includes("DO_NOT_ECHO_ME"), false);
    assert.equal(t.includes("SECRET_TAIL"), false);
  }
  // OpenAPI & llms.txt do not claim every 503 is safe to retry
  const oa = await (await worker.fetch(new Request("https://brave.new/api/openapi.json"), env, ctx)).text();
  assert.equal(oa.includes("503 is safe to retry"), false);
  assert.match(oa, /X-Brave-Claim-Outcome/);

  // Finding 07: pre-commit R2 failure returns 503 with X-Brave-Claim-Outcome: not-claimed and preserves drop
  const origGet = r2.get;
  r2.get = async () => { throw new Error(`R2 transient read error for v2/${blobId}`); };
  const preFail = await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${blobId}/claim`, { method: "POST" }), env, ctx);
  assert.equal(preFail.status, 503);
  assert.equal(preFail.headers.get("X-Brave-Claim-Outcome"), "not-claimed");
  r2.get = origGet;
  // Drop is still available
  const metaStill = await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${blobId}/meta`), env, ctx);
  assert.equal(metaStill.status, 200);

  // Finding 07: commit DO exception returns 503 with X-Brave-Claim-Outcome: uncertain
  const rec = env.VAULT_BLOB_DO.instances.get(blobId);
  const origDoFetch = rec.instance.fetch.bind(rec.instance);
  rec.instance.fetch = async (req) => {
    if (new URL(req.url).pathname === "/claim") throw new Error("DO commit link dropped");
    return origDoFetch(req);
  };
  const uncFail = await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${blobId}/claim`, { method: "POST" }), env, ctx);
  assert.equal(uncFail.status, 503);
  assert.equal(uncFail.headers.get("X-Brave-Claim-Outcome"), "uncertain");
  rec.instance.fetch = origDoFetch;

  // Finding 14: route & error redaction helpers + console.error during failed cleanup never emit raw IDs
  const synBlob = "SYNTH_BLOB_ID_998877665544";
  const synPub = "SYNTH_PUB_ID_112233445566";
  const synP2p = "SYNTH_P2P_ID_AABBCCDDEEFF";
  assert.equal(redactRoutePath(`/api/v1/blobs/${synBlob}/claim`), "/api/v1/blobs/:id/claim");
  assert.equal(redactRoutePath(`/api/v1/blobs/SHORT123/extra`), "/api/v1/blobs/:id/extra");
  assert.equal(redactRoutePath(`/api/v1/pubkeys/${synPub}/prekeys/pop`), "/api/v1/pubkeys/:id/prekeys/pop");
  assert.equal(redactRoutePath(`/api/v1/p2p/${synP2p}/answer`), "/api/v1/p2p/:id/answer");
  assert.equal(redactRoutePath(`/s/${synBlob}`), "/s/:id");
  assert.equal(redactRoutePath(`/s/SYNTH-MARKER-7741/extra`), "/s/:id/extra");
  const redactedErr = redactErrorMessage(`failed on v2/${synBlob} /api/v1/p2p/${synP2p}/offer#k.SECRETKEY123456`);
  assert.equal(redactedErr.includes(synBlob), false);
  assert.equal(redactedErr.includes(synP2p), false);
  assert.equal(redactedErr.includes("SECRETKEY123456"), false);

  const logged = [];
  const origErr = console.error;
  console.error = (...args) => logged.push(args.map(String).join(" "));
  const origDel = r2.delete;
  r2.delete = async (key) => { throw new Error(`delete failed for ${key}`); };
  try {
    const okClaim = await worker.fetch(new Request(`https://brave.new/api/v1/blobs/${blobId}/claim`, { method: "POST" }), env, ctx);
    assert.equal(okClaim.status, 200);
    assert.equal(okClaim.headers.get("X-Brave-Claim-Outcome"), "claimed");
    await okClaim.arrayBuffer();
    await flush();
  } finally {
    console.error = origErr;
    r2.delete = origDel;
  }
  assert.ok(logged.length >= 1, "expected cleanup failure to be logged");
  for (const line of logged) {
    assert.equal(line.includes(blobId), false, `Worker log leaked raw blobId: ${line}`);
    assert.match(line, /\/api\/v1\/blobs\/:id\/claim/);
  }
});
