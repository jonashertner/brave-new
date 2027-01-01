import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import worker, { VaultBlobDO, VaultDropBoxDO, VaultQuotaDO } from "../worker/src/index.ts";
import * as bne2 from "../site/bne2.js";
import * as engine from "../site/crypto-engine.js";
import * as pivault2 from "../site/pivault2.js";
import { computeRecvPinB64Url, mountSendTo } from "../site/pq-drop.js";
import { deriveP2pAnswerAuth } from "../site/p2p.js";
import { createLocalServer } from "../site/brave-cli.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(ROOT, "site", "brave-cli.mjs");

function createMockWorkerEnv() {
  const objects = new Map();
  const pending = [];
  const env = {
    VAULT_BLOBS: {
      async put(key, val) {
        const bytes = val instanceof Uint8Array ? new Uint8Array(val) : new Uint8Array(await new Response(val).arrayBuffer());
        objects.set(key, bytes);
        return { key, size: bytes.byteLength };
      },
      async get(key) {
        const b = objects.get(key);
        if (!b) return null;
        const copy = new Uint8Array(b);
        return {
          key,
          size: copy.byteLength,
          body: new Blob([copy]).stream(),
          async arrayBuffer() { return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength); },
        };
      },
      async delete(key) { objects.delete(key); },
    },
    ASSETS: {
      async fetch() { return new Response("<!doctype html><html></html>", { status: 200, headers: { "Content-Type": "text/html" } }); },
    },
  };
  function makeNs(DO) {
    const instances = new Map();
    return {
      idFromName: (k) => k,
      get(id) {
        const key = String(id);
        if (!instances.has(key)) {
          const data = new Map();
          let tx = Promise.resolve();
          const storage = {
            async get(k) { return structuredClone(data.get(k)); },
            async put(k, v) { data.set(k, structuredClone(v)); },
            async delete(k) { return data.delete(k); },
            async deleteAll() { data.clear(); },
            async setAlarm() {},
            async deleteAlarm() {},
            async transaction(fn) {
              let release;
              const prev = tx;
              tx = new Promise((r) => { release = r; });
              await prev;
              try { return await fn(storage); } finally { release(); }
            },
          };
          instances.set(key, new DO({ storage }, env));
        }
        return { fetch: (u, init) => instances.get(key).fetch(new Request(u, init)) };
      },
    };
  }
  env.VAULT_BLOB_DO = makeNs(VaultBlobDO);
  env.VAULT_DROPBOX_DO = makeNs(VaultDropBoxDO);
  env.VAULT_QUOTA_DO = makeNs(VaultQuotaDO);
  return { env, ctx: { waitUntil(p) { pending.push(Promise.resolve(p)); } } };
}

class MockNode {
  constructor(tag = "div") {
    this.tag = tag;
    this.children = [];
    this.value = "";
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.handlers = {};
    this.attrs = {};
    this.classList = { toggle() {}, add() {}, remove() {} };
  }
  append(...cs) { this.children.push(...cs.filter((x) => x != null)); }
  appendChild(e) { this.append(e); return e; }
  querySelectorAll(tag) { return this.all.filter((e) => e.tag === tag); }
  set textContent(t) { this.children = []; this.content = String(t ?? ""); }
  get textContent() { return (this.content || "") + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(" "); }
  get all() { return [this, ...this.children.filter((n) => n instanceof MockNode).flatMap((n) => n.all)]; }
  setAttribute(k, v) { this.attrs[k] = String(v); this[k] = k === "hidden" ? true : v; }
  addEventListener(k, f) { this.handlers[k] = f; }
  async click() { return this.handlers.click?.({ stopPropagation() {}, preventDefault() {} }); }
}

function runCliAsync(args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
      ...opts,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    const timer = setTimeout(() => { try { child.kill(); } catch {} reject(new Error(`CLI timeout: ${args.join(" ")}`)); }, 30000);
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

test("v2.0.4 HTTPS redirect stays fail-closed (no Host or CF-Connecting-IP bypass) while wrangler dev uses --infer-origin-from-routes=false", async () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "worker", "package.json"), "utf8"));
  assert.match(pkg.scripts.dev, /--infer-origin-from-routes=false/);

  const { env, ctx } = createMockWorkerEnv();
  // Plain HTTP to public hostname MUST always 301 even without CF headers or with spoofed loopback Host / CF-Connecting-IP
  for (const headers of [
    {},
    { Host: "127.0.0.1:8788", "CF-Ray": "test-ray" },
    { Host: "localhost:8788", "CF-Ray": "test-ray" },
    { Host: "brave.new", "CF-Connecting-IP": "127.0.0.1" },
  ]) {
    const r = await worker.fetch(new Request("http://brave.new/api/v1/health", { headers }), env, ctx);
    assert.equal(r.status, 301, `Expected 301 redirect for headers ${JSON.stringify(headers)}`);
    assert.equal(r.headers.get("location"), "https://brave.new/api/v1/health");
  }
  // True local URL hostnames (127.0.0.1, localhost, ::1) serve directly
  for (const url of ["http://127.0.0.1:8787/api/v1/health", "http://localhost:8787/api/v1/health", "http://[::1]:8787/api/v1/health"]) {
    const r = await worker.fetch(new Request(url), env, ctx);
    assert.equal(r.status, 200, `Expected 200 for local URL ${url}`);
  }
});

test("v2.0.4 Worker prekey pool: POST-only, immutable signer binding (409), per-IP 4/10m cap, and per-inbox 8/min cap", async () => {
  const { env, ctx } = createMockWorkerEnv();
  const kp = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
  const signer1 = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const signer2 = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const signer1Hex = Buffer.from(await crypto.subtle.exportKey("raw", signer1.publicKey)).toString("hex");
  const signer2Hex = Buffer.from(await crypto.subtle.exportKey("raw", signer2.publicKey)).toString("hex");

  const up = await worker.fetch(new Request("https://brave.new/api/v1/pubkeys", {
    method: "POST",
    headers: { "X-Brave-Prekey-Signer": signer1Hex, "CF-Connecting-IP": "198.51.100.1" },
    body: kp.pubFile,
  }), env, ctx);
  assert.equal(up.status, 201);
  const { id, pubSha256, prekeyToken } = await up.json();

  const prekeys = [];
  for (let i = 0; i < 12; i++) {
    const ep = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
    const prekeyId = `pk_quota_${String(i).padStart(2, "0")}_abcd`;
    const msg = Buffer.concat([Buffer.from(`BRAVE-PREKEY-V1:${pubSha256}:${prekeyId}:`), ep.pubFile]);
    const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", signer1.privateKey, msg));
    prekeys.push({ prekeyId, pubkeyB64: Buffer.from(ep.pubFile).toString("base64"), sigB64: Buffer.from(sig).toString("base64") });
  }

  // Attempting to overwrite bound signer with a different key MUST return 409 Conflict
  const badSigner = await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekeys`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": prekeyToken, "CF-Connecting-IP": "198.51.100.1" },
    body: JSON.stringify({ signerPubHex: signer2Hex, prekeys: [prekeys[0]] }),
  }), env, ctx);
  assert.equal(badSigner.status, 409);

  // Upload 12 valid prekeys under original signer
  const okUp = await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekeys`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": prekeyToken, "CF-Connecting-IP": "198.51.100.1" },
    body: JSON.stringify({ signerPubHex: signer1Hex, prekeys }),
  }), env, ctx);
  assert.equal(okUp.status, 200);

  // GET /prekey MUST be rejected with 405
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`), env, ctx)).status, 405);

  // Single IP hits per-IP burst limit (4 / 10 min) on 5th pop
  for (let i = 0; i < 4; i++) {
    const r = await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`, {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.10" },
    }), env, ctx);
    assert.equal(r.status, 200);
  }
  const fifthSameIp = await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`, {
    method: "POST",
    headers: { "CF-Connecting-IP": "198.51.100.10" },
  }), env, ctx);
  assert.equal(fifthSameIp.status, 429);
  assert.ok(Number(fifthSameIp.headers.get("retry-after")) >= 1);

  // 4 more distinct IPs bring inbox pops this minute to 8 (allowed), then 9th pop from a fresh IP hits per-inbox 8/min cap (429)
  for (let i = 0; i < 4; i++) {
    const r = await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`, {
      method: "POST",
      headers: { "CF-Connecting-IP": `198.51.100.${20 + i}` },
    }), env, ctx);
    assert.equal(r.status, 200);
  }
  const ninthInbox = await worker.fetch(new Request(`https://brave.new/api/v1/inbox/${id}/prekey`, {
    method: "POST",
    headers: { "CF-Connecting-IP": "198.51.100.99" },
  }), env, ctx);
  assert.equal(ninthInbox.status, 429);
  assert.ok(Number(ninthInbox.headers.get("retry-after")) >= 1);
});

test("v2.0.4 /to/:id #v. pin blocks compromised-server prekey MITM in browser and CLI, and browser checks 50 MiB before popping prekey", async () => {
  const realKp = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
  const attackerPrekey = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
  const realSigner = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const attackerSigner = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const realSignerHex = Buffer.from(await crypto.subtle.exportKey("raw", realSigner.publicKey)).toString("hex");
  const attackerSignerHex = Buffer.from(await crypto.subtle.exportKey("raw", attackerSigner.publicKey)).toString("hex");
  const realPubSha = crypto.createHash("sha256").update(realKp.pubFile).digest("hex");

  const pinnedWithSigner = await computeRecvPinB64Url(realPubSha, realSignerHex);
  const pinnedStaticOnly = await computeRecvPinB64Url(realPubSha, "");
  const fakePrekeyId = "attacker_pk_1234";
  const attackerSig = new Uint8Array(await crypto.subtle.sign(
    "Ed25519",
    attackerSigner.privateKey,
    Buffer.concat([Buffer.from(`BRAVE-PREKEY-V1:${realPubSha}:${fakePrekeyId}:`), attackerPrekey.pubFile])
  ));

  // --- Browser mountSendTo checks ---
  const origDoc = globalThis.document;
  const origLoc = globalThis.location;
  const origFetch = globalThis.fetch;
  try {
    globalThis.document = { createElement: (t) => new MockNode(t), body: new MockNode("body") };
    globalThis.location = new URL("https://brave.new/");
    let prekeyCalls = 0;
    let blobCalls = 0;
    let serverMode = "mitm-swap-signer";

    globalThis.fetch = async (url, opts = {}) => {
      const p = new URL(url, "https://brave.new").pathname;
      if (p.startsWith("/api/v1/pubkeys/")) {
        const hdrs = serverMode === "honest-pinned"
          ? { "x-brave-prekey-signer": realSignerHex }
          : { "x-brave-prekey-signer": attackerSignerHex };
        return new Response(realKp.pubFile, { status: 200, headers: hdrs });
      }
      if (p.endsWith("/prekey")) {
        prekeyCalls++;
        assert.equal((opts.method || "GET").toUpperCase(), "POST");
        return Response.json({
          prekeyId: fakePrekeyId,
          pubkeyB64: Buffer.from(attackerPrekey.pubFile).toString("base64"),
          sigB64: Buffer.from(attackerSig).toString("base64"),
          signerPubHex: attackerSignerHex,
        });
      }
      if (p === "/api/v1/blobs") {
        blobCalls++;
        return Response.json({ id: "drop_v204_test_01" }, { status: 201 });
      }
      return Response.json({}, { status: 404 });
    };

    // 1. Compromised server swaps X-Brave-Prekey-Signer while leaving real static pubkey intact -> browser MUST fail closed!
    const mMitm = new MockNode();
    await mountSendTo(mMitm, "inbox_mitm_test01", { hash: `#v.${pinnedWithSigner}` });
    assert.match(mMitm.textContent, /verification failed/i);
    assert.equal(mMitm.all.filter((n) => n.tag === "textarea").length, 0, "Must not render composer on pin mismatch");
    assert.equal(prekeyCalls, 0);

    // 2. Corrupted #v. pin -> fail closed immediately without even fetching
    const mBadPin = new MockNode();
    await mountSendTo(mBadPin, "inbox_mitm_test01", { hash: "#v.not_valid" });
    assert.match(mBadPin.textContent, /invalid receiving link verification pin/i);

    // 3. Static-only pinned link + malicious server injecting X-Brave-Prekey-Signer -> ignores prekeys, uses verified static key
    const mStatic = new MockNode();
    await mountSendTo(mStatic, "inbox_mitm_test01", { hash: `#v.${pinnedStaticOnly}` });
    mStatic.all.find((n) => n.tag === "textarea").value = "static-pinned-secret";
    await mStatic.all.find((n) => n.textContent === "Seal & copy link").click();
    assert.equal(prekeyCalls, 0, "Static-only pinned link MUST never call /prekey even if server injects signer");
    assert.equal(blobCalls, 1);

    // 4. Bare unpinned /to/<id> link + malicious server injecting signer/prekey -> refuses prekeys, uses static key
    const mBare = new MockNode();
    await mountSendTo(mBare, "inbox_mitm_test01", { hash: "" });
    mBare.all.find((n) => n.tag === "textarea").value = "bare-legacy-secret";
    await mBare.all.find((n) => n.textContent === "Seal & copy link").click();
    assert.equal(prekeyCalls, 0, "Unpinned legacy /to/<id> link MUST never trust server-supplied prekeys");
    assert.equal(blobCalls, 2);

    // 5. Honest pinned link + > 50 MiB file -> browser MUST reject BEFORE calling POST /prekey!
    serverMode = "honest-pinned";
    const mOversize = new MockNode();
    await mountSendTo(mOversize, "inbox_mitm_test01", { hash: `#v.${pinnedWithSigner}` });
    const picker = mOversize.all.find((n) => n.tag === "input" && n.type === "file");
    const bigBuf = new Uint8Array(50 * 1024 * 1024 + 1);
    picker.files = [{ name: "too-big.bin", type: "application/octet-stream", arrayBuffer: async () => bigBuf.buffer }];
    await picker.handlers.change();
    await mOversize.all.find((n) => n.textContent === "Seal & copy link").click();
    assert.equal(prekeyCalls, 0, "Oversize hosted drop MUST NOT pop a one-time prekey");
    assert.equal(blobCalls, 2, "Oversize hosted drop MUST NOT upload");
    assert.match(mOversize.textContent, /50 MB hosted limit/i);
  } finally {
    globalThis.document = origDoc;
    globalThis.location = origLoc;
    globalThis.fetch = origFetch;
  }

  // --- CLI receive-send MITM pin rejection ---
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v204-cli-mitm-"));
  const srv = createLocalServer({ dataDir: path.join(tmp, "data") });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    // Server holds real static key, but attacker-swapped X-Brave-Prekey-Signer
    const up = await fetch(`${base}/api/v1/pubkeys`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Prekey-Signer": attackerSignerHex },
      body: realKp.pubFile,
    });
    const { id: mitmId, prekeyToken } = await up.json();
    await fetch(`${base}/api/v1/inbox/${mitmId}/prekeys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": prekeyToken },
      body: JSON.stringify({
        signerPubHex: attackerSignerHex,
        prekeys: [{ prekeyId: fakePrekeyId, pubkeyB64: Buffer.from(attackerPrekey.pubFile).toString("base64"), sigB64: Buffer.from(attackerSig).toString("base64") }],
      }),
    });

    // CLI with recipient's genuine #v. pin MUST fail closed with exit 4!
    const cliMitm = await runCliAsync(["receive-send", `${base}/to/${mitmId}#v.${pinnedWithSigner}`, "--note", "never-send", "--burn", "--json"]);
    assert.equal(cliMitm.status, 4, `Expected exit 4 on #v. pin mismatch, got ${cliMitm.status}: ${cliMitm.stderr}`);

    // CLI with bare unpinned URL MUST NOT use attacker prekey (usedOneTimePrekey === false, encrypted to static key)
    const cliBare = await runCliAsync(["receive-send", `${base}/to/${mitmId}`, "--note", "bare-safe", "--burn", "--json"]);
    assert.equal(cliBare.status, 0, cliBare.stderr);
    const bareRes = JSON.parse(cliBare.stdout);
    assert.equal(bareRes.usedOneTimePrekey, false);
    assert.equal(bareRes.recipientFingerprint, realKp.fingerprint);

    // CLI with malformed #v. fragment MUST exit 2
    const cliBadFrag = await runCliAsync(["receive-send", `${base}/to/${mitmId}#v.bad`, "--note", "nope", "--burn", "--json"]);
    assert.equal(cliBadFrag.status, 2);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(r));
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v2.0.4 P2P answerAuth capability prevents room poisoning on Worker and local server", async () => {
  const keyBytes = crypto.randomBytes(32);
  const { token: answerAuth, tokenSha256: answerAuthSha256 } = await deriveP2pAnswerAuth(keyBytes);
  const encOffer = crypto.randomBytes(128);
  const encAnswer = crypto.randomBytes(128);

  // Worker check
  const { env, ctx } = createMockWorkerEnv();
  const cRes = await worker.fetch(new Request("https://brave.new/api/v1/p2p", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth-Sha256": answerAuthSha256 },
    body: encOffer,
  }), env, ctx);
  assert.equal(cRes.status, 201);
  const { id, token } = await cRes.json();

  // Attacker with roomId only tries to poison answer -> 403, room stays live and unclaimed!
  const poison1 = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
    body: crypto.randomBytes(64),
  }), env, ctx);
  assert.equal(poison1.status, 403);
  const poison2 = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth": "forged-cap" },
    body: crypto.randomBytes(64),
  }), env, ctx);
  assert.equal(poison2.status, 403);
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/offer`), env, ctx)).status, 200);
  assert.equal((await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, { headers: { "X-Brave-Token": token } }), env, ctx)).status, 204);

  // Real receiver succeeds and sender retrieves the real answer
  const okAns = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Brave-Answer-Auth": answerAuth },
    body: encAnswer,
  }), env, ctx);
  assert.equal(okAns.status, 200);
  const polled = await worker.fetch(new Request(`https://brave.new/api/v1/p2p/${id}/answer`, { headers: { "X-Brave-Token": token } }), env, ctx);
  assert.equal(polled.status, 200);
  assert.deepEqual(new Uint8Array(await polled.arrayBuffer()), new Uint8Array(encAnswer));
});

test("v2.0.4 brave-cli serve hardening: refuses unauth non-loopback, enforces --auth-token, per-IP quotas, disk-backed persistence, and memory cap", async () => {
  // 1. CLI refuses binding off loopback without --auth-token or --allow-unauthenticated
  const refuse = await runCliAsync(["serve", "--host", "0.0.0.0", "--port", "0"]);
  assert.equal(refuse.status, 2, `Expected exit 2, got ${refuse.status}: ${refuse.stderr}`);
  assert.match(refuse.stderr, /Refusing to bind serve to a non-loopback host/i);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v204-serve-"));
  const dataDir = path.join(tmp, "data");
  const { ciphertext } = await bne2.sealSymmetric(bne2.packEnvelope({ note: "disk-backed-note" }));

  // 2. --auth-token gates blobs, pubkeys, prekeys, P2P, /mcp, and /cas/*
  const authSrv = createLocalServer({ dataDir, authToken: "super-secret-serve-token" });
  await new Promise((r) => authSrv.listen(0, "127.0.0.1", r));
  const authBase = `http://127.0.0.1:${authSrv.address().port}`;
  try {
    assert.equal((await fetch(`${authBase}/api/v1/health`)).status, 200);
    assert.equal((await fetch(`${authBase}/api/v1/blobs`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: ciphertext })).status, 401);
    assert.equal((await fetch(`${authBase}/mcp`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) })).status, 401);
    assert.equal((await fetch(`${authBase}/cas/heads`)).status, 401);

    const up = await fetch(`${authBase}/api/v1/blobs`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Server-Token": "super-secret-serve-token" },
      body: ciphertext,
    });
    assert.equal(up.status, 201);
    const { id } = await up.json();
    assert.equal(fs.existsSync(path.join(dataDir, "blobs", `${id}.bin`)), true, "Blob bytes must be persisted on disk");
    assert.equal((await fetch(`${authBase}/cas/heads`, { headers: { Authorization: "Bearer super-secret-serve-token" } })).status, 200);

    // Restart server on the same dataDir: blob metadata + disk bytes survive and claim/burn cleanly
    authSrv.closeAllConnections?.();
    await new Promise((r) => authSrv.close(r));
    const restarted = createLocalServer({ dataDir, authToken: "super-secret-serve-token" });
    await new Promise((r) => restarted.listen(0, "127.0.0.1", r));
    const restartBase = `http://127.0.0.1:${restarted.address().port}`;
    try {
      const claim = await fetch(`${restartBase}/api/v1/blobs/${id}/claim`, {
        method: "POST",
        headers: { "X-Brave-Server-Token": "super-secret-serve-token" },
      });
      assert.equal(claim.status, 200);
      assert.deepEqual(new Uint8Array(await claim.arrayBuffer()), ciphertext);
      assert.equal(fs.existsSync(path.join(dataDir, "blobs", `${id}.bin`)), false, "Burned disk blob must be unlinked");
      assert.equal((await fetch(`${restartBase}/api/v1/blobs/${id}/claim`, { method: "POST", headers: { "X-Brave-Server-Token": "super-secret-serve-token" } })).status, 404);
    } finally {
      restarted.closeAllConnections?.();
      await new Promise((r) => restarted.close(r));
    }
  } finally {
    try { authSrv.close(); } catch {}
  }

  // 3. Per-IP rate limits (120/min health, 12/10m blobs) and in-memory 507 storage cap
  const rlSrv = createLocalServer({ maxMemoryBytes: ciphertext.byteLength * 2 });
  await new Promise((r) => rlSrv.listen(0, "127.0.0.1", r));
  const rlBase = `http://127.0.0.1:${rlSrv.address().port}`;
  try {
    // 2 blobs fit in maxMemoryBytes, 3rd hits 507 Insufficient Storage, burning one frees room!
    const b1 = await (await fetch(`${rlBase}/api/v1/blobs`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: ciphertext })).json();
    const b2Res = await fetch(`${rlBase}/api/v1/blobs`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: ciphertext });
    assert.equal(b2Res.status, 201);
    const b3Res = await fetch(`${rlBase}/api/v1/blobs`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: ciphertext });
    assert.equal(b3Res.status, 507);
    assert.equal((await fetch(`${rlBase}/api/v1/blobs/${b1.id}/claim`, { method: "POST" })).status, 200);
    const b4Res = await fetch(`${rlBase}/api/v1/blobs`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: ciphertext });
    assert.equal(b4Res.status, 201);

    // Health check hits 429 on 121st read in same minute (we already used 1 read for claim above)
    let hit429 = false;
    for (let i = 0; i < 125; i++) {
      const hr = await fetch(`${rlBase}/api/v1/health`);
      if (hr.status === 429) {
        assert.ok(Number(hr.headers.get("retry-after")) >= 1);
        hit429 = true;
        break;
      }
    }
    assert.equal(hit429, true, "Local server must rate-limit health/read floods with 429");
  } finally {
    rlSrv.closeAllConnections?.();
    await new Promise((r) => rlSrv.close(r));
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v2.0.4 CLI and MCP reject > 50 MiB hosted payloads before upload and before popping prekeys", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v204-oversize-"));
  const srv = createLocalServer({ dataDir: path.join(tmp, "data") });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const oversizePath = path.join(tmp, "oversize.bin");
  fs.writeFileSync(oversizePath, "");
  fs.truncateSync(oversizePath, 50 * 1024 * 1024 + 1);

  let mcp = null;
  let rl = null;
  try {
    // 1. CLI symmetric seal rejects > 50 MiB with exit 2
    const sym = await runCliAsync(["seal", "--file", oversizePath, "--burn", "--server", base, "--json"]);
    assert.equal(sym.status, 2, sym.stderr);
    assert.match(sym.stderr, /50 MB hosted limit/);

    // 2. CLI receive-send rejects > 50 MiB with exit 2 BEFORE popping any prekey!
    const kp = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
    const signer = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const signerHex = Buffer.from(await crypto.subtle.exportKey("raw", signer.publicKey)).toString("hex");
    const pubRes = await fetch(`${base}/api/v1/pubkeys`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Prekey-Signer": signerHex },
      body: kp.pubFile,
    });
    const { id: inboxId, pubSha256, prekeyToken } = await pubRes.json();
    const ot = await pivault2.pivault2KeyGen({ suiteBitmap: 0x000f, cryptoEngine: engine });
    const prekeyId = "pk_unburned_oversz";
    const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", signer.privateKey, Buffer.concat([Buffer.from(`BRAVE-PREKEY-V1:${pubSha256}:${prekeyId}:`), ot.pubFile])));
    await fetch(`${base}/api/v1/inbox/${inboxId}/prekeys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Brave-Prekey-Token": prekeyToken },
      body: JSON.stringify({ signerPubHex: signerHex, prekeys: [{ prekeyId, pubkeyB64: Buffer.from(ot.pubFile).toString("base64"), sigB64: Buffer.from(sig).toString("base64") }] }),
    });
    const pinB64 = await computeRecvPinB64Url(pubSha256, signerHex);
    const recvUrl = `${base}/to/${inboxId}#v.${pinB64}`;

    const pqCli = await runCliAsync(["receive-send", recvUrl, "--file", oversizePath, "--burn", "--json"]);
    assert.equal(pqCli.status, 2, pqCli.stderr);
    assert.match(pqCli.stderr, /50 MB hosted limit/);
    const pkCheck = await fetch(`${base}/api/v1/pubkeys/${inboxId}`);
    assert.equal(pkCheck.headers.get("x-brave-prekeys-remaining"), "1", "Oversize receive-send MUST NOT pop a one-time prekey");

    // 3. Stdio MCP seal_secret and seal_to_recipient reject > 50 MiB cleanly
    mcp = spawn(process.execPath, [CLI_PATH, "mcp", "--server", base], { stdio: ["pipe", "pipe", "pipe"] });
    rl = readline.createInterface({ input: mcp.stdout });
    const pending = new Map();
    rl.on("line", (line) => {
      if (!line.trim()) return;
      const msg = JSON.parse(line);
      if (msg.id != null && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    });
    let rpcId = 1;
    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = rpcId++;
      const t = setTimeout(() => reject(new Error(`MCP timeout on ${method}`)), 15000);
      pending.set(id, (msg) => { clearTimeout(t); resolve(msg); });
      mcp.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
    await call("initialize", { protocolVersion: "2025-03-26", clientInfo: { name: "v204-test", version: "1.0.0" } });

    const rSym = await call("tools/call", { name: "seal_secret", arguments: { files: [oversizePath], mode: "burn" } });
    assert.equal(rSym.result.isError, true);
    assert.match(rSym.result.structuredContent.error, /50 MB hosted limit/);

    const rPq = await call("tools/call", { name: "seal_to_recipient", arguments: { recipientUrl: recvUrl, filePath: oversizePath, mode: "burn" } });
    assert.equal(rPq.result.isError, true);
    assert.match(rPq.result.structuredContent.error, /50 MB hosted limit/);
    const pkCheck2 = await fetch(`${base}/api/v1/pubkeys/${inboxId}`);
    assert.equal(pkCheck2.headers.get("x-brave-prekeys-remaining"), "1", "Oversize MCP seal_to_recipient MUST NOT pop a one-time prekey");
  } finally {
    try { rl?.close(); } catch {}
    try { mcp?.kill(); } catch {}
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(r));
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
