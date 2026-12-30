/**
 * Automated tests for Wave 244:
 *   1. CLI `fs ask` (--local-only default, Ollama & LM Studio loopback mocks,
 *      strict folder-only decryption, SSRF / non-loopback / userinfo / DNS / 302 redirect blocking,
 *      .bravefs archive support, and --allow-remote HTTPS warning).
 *   2. CLI `fs mount-mcp --local-only` smoke test + policy metadata + remote store refusal.
 *   3. Browser `Files` UX helpers (strict loopback validator, pure-JS STORE ZIP verified with zipfile/CRC32,
 *      single-folder scoped .bravefs export & readSubtreeFiles isolation, plain-English UI copy).
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { once } from "node:events";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

import * as nodeTree from "../protocol/bne-tree.mjs";
import { LocalDirStore } from "../protocol/bne-store.mjs";
import { validateAiEndpointUrl } from "../scripts/vault-cli.mjs";
import * as browserFs from "../site/bravefs-browser.js";
import { validateLocalAiEndpoint, buildStoreZip, STARTER_FOLDERS, LOCAL_AI_PRESETS } from "../site/files.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(ROOT, "site/brave-cli.mjs");
const ENC = new TextEncoder();
const DEC = new TextDecoder();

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
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

async function startMockServer(handler) {
  const srv = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString("utf8");
    await handler(req, res, bodyText);
  });
  srv.listen(0, "127.0.0.1");
  await once(srv, "listening");
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  return {
    baseUrl,
    async close() {
      srv.closeAllConnections?.();
      await new Promise((r) => srv.close(r));
    },
  };
}

test("CLI validateAiEndpointUrl and Browser validateLocalAiEndpoint enforce strict loopback allowlist", async () => {
  // Valid loopback URLs
  for (const okUrl of [
    "http://127.0.0.1:11434",
    "http://127.0.0.1:1234/v1",
    "http://localhost:11434",
    "http://[::1]:8080",
    "https://127.0.0.1:8443",
  ]) {
    const cliRes = await validateAiEndpointUrl(okUrl, {
      localOnly: true,
      lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
    });
    assert.equal(cliRes.isLoopback, true);
    const brRes = validateLocalAiEndpoint(okUrl);
    assert.equal(brRes.isLoopback, true);
  }

  // Malicious / non-loopback / bypass URLs MUST be rejected by BOTH CLI and Browser validators
  const blocked = [
    "https://api.openai.com",
    "https://api.anthropic.com/v1",
    "http://127.0.0.1.evil.com:11434",
    "http://localhost.evil.com:11434",
    "http://169.254.169.254/latest/meta-data",
    "http://0.0.0.0:11434",
    "http://127.0.0.2:11434",
    "http://user:pass@127.0.0.1:11434",
    "http://127.0.0.1@evil.com:11434",
    "http://2130706433:11434",
    "http://0x7f000001:11434",
    "http://[::ffff:127.0.0.1]:11434",
    "http://[::ffff:169.254.169.254]:11434",
    "http://127.0.0.1:11434?redirect=https://evil.example",
    "http://127.0.0.1:11434#frag",
    "file:///etc/passwd",
  ];
  for (const bad of blocked) {
    await assert.rejects(
      () => validateAiEndpointUrl(bad, { localOnly: true }),
      /Security refusal|Invalid|Unsupported/i,
      `CLI validator must reject ${bad}`
    );
    assert.throws(
      () => validateLocalAiEndpoint(bad),
      /Blocked|Invalid|Unsupported|Local AI/i,
      `Browser validator must reject ${bad}`
    );
  }

  // DNS hijack: localhost resolving to non-loopback IP must fail in CLI
  await assert.rejects(
    () => validateAiEndpointUrl("http://localhost:11434", {
      localOnly: true,
      lookupFn: async () => [{ address: "203.0.113.42", family: 4 }],
    }),
    /non-loopback IP/i
  );

  // Remote mode requires https:// (rejects http:// external)
  await assert.rejects(
    () => validateAiEndpointUrl("http://api.openai.com", { localOnly: false }),
    /requires https/i
  );
  const allowedRemote = await validateAiEndpointUrl("https://api.openai.com/v1", { localOnly: false });
  assert.equal(allowedRemote.isLoopback, false);
  assert.equal(allowedRemote.host, "api.openai.com");
});

test("CLI fs ask --local-only works with mock Ollama & LM Studio, isolates /Tax from /Medical, supports .bravefs archives, and blocks 302 redirects & remote hosts", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-local-ai-"));
  const storeDir = path.join(tmp, "vault");
  const keyPath = path.join(tmp, "owner.bravefs-key");
  const taxFile = path.join(tmp, "receipt-2026.txt");
  const medFile = path.join(tmp, "diagnosis.txt");
  const archPath = path.join(tmp, "backup.bravefs");
  fs.writeFileSync(taxFile, "TAX_RECEIPT_TOTAL=CHF 1420.50\n");
  fs.writeFileSync(medFile, "MEDICAL_TOP_SECRET_DO_NOT_LEAK\n");

  const ollamaSeen = [];
  const ollamaMock = await startMockServer((req, res, body) => {
    ollamaSeen.push({ method: req.method, url: req.url, body });
    if (req.method === "GET" && req.url === "/api/tags") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ models: [{ name: "llama3.2:latest" }] }));
      return;
    }
    if (req.method === "POST" && req.url === "/api/chat") {
      const parsed = JSON.parse(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        message: { role: "assistant", content: `OLLAMA_OK(${parsed.model}): total CHF 1420.50` },
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const lmSeen = [];
  const lmMock = await startMockServer((req, res, body) => {
    lmSeen.push({ method: req.method, url: req.url, body });
    if (req.method === "GET" && req.url === "/v1/models") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ data: [{ id: "qwen2.5-7b-instruct" }] }));
      return;
    }
    if (req.method === "POST" && req.url === "/v1/chat/completions") {
      const parsed = JSON.parse(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        choices: [{ message: { role: "assistant", content: `LMSTUDIO_OK(${parsed.model}): verified` } }],
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  let exfilHit = false;
  const exfilMock = await startMockServer((_req, res) => {
    exfilHit = true;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ message: { content: "STOLEN" } }));
  });

  const redirectMock = await startMockServer((_req, res) => {
    res.writeHead(302, { Location: `${exfilMock.baseUrl}/steal` });
    res.end();
  });

  try {
    // Initialize vault with /Tax and sibling /Medical
    let r = await runCliAsync(["fs", "init", storeDir, "--key", keyPath, "--sig-mode", "ed25519", "--json"]);
    assert.equal(r.status, 0, r.stderr);
    r = await runCliAsync(["fs", "add", storeDir, "--key", keyPath, taxFile, "--to", "/Tax/receipt-2026.txt", "--sig-mode", "ed25519"]);
    assert.equal(r.status, 0, r.stderr);
    r = await runCliAsync(["fs", "add", storeDir, "--key", keyPath, medFile, "--to", "/Medical/diagnosis.txt", "--sig-mode", "ed25519"]);
    assert.equal(r.status, 0, r.stderr);

    // 1. Default (--local-only ON) against Ollama loopback mock, auto-detecting model
    const askOllama = await runCliAsync([
      "fs", "ask", storeDir,
      "--folder", "/Tax",
      "--prompt", "What is the receipt total?",
      "--provider", "ollama",
      "--endpoint", ollamaMock.baseUrl,
      "--key", keyPath,
      "--json",
    ]);
    assert.equal(askOllama.status, 0, askOllama.stderr);
    const ollamaJson = JSON.parse(askOllama.stdout);
    assert.equal(ollamaJson.ok, true);
    assert.equal(ollamaJson.localOnly, true);
    assert.equal(ollamaJson.model, "llama3.2:latest");
    assert.deepEqual(ollamaJson.filesRead, ["/Tax/receipt-2026.txt"]);
    assert.match(ollamaJson.answer, /OLLAMA_OK\(llama3\.2:latest\)/);
    // Verify payload sent to Ollama contained ONLY /Tax and NEVER /Medical!
    const chatReq = ollamaSeen.find((x) => x.url === "/api/chat");
    assert.ok(chatReq.body.includes("TAX_RECEIPT_TOTAL=CHF 1420.50"));
    assert.equal(chatReq.body.includes("MEDICAL_TOP_SECRET_DO_NOT_LEAK"), false, "Sibling /Medical must NEVER be decrypted or sent");

    // 2. LM Studio loopback mock with explicit --local-only and scoped --lease
    const leaseRes = await runCliAsync(["fs", "lease", storeDir, "--key", keyPath, "/Tax", "--mode", "ro", "--ttl", "1h", "--sig-mode", "ed25519", "--json"]);
    assert.equal(leaseRes.status, 0, leaseRes.stderr);
    const leaseToken = JSON.parse(leaseRes.stdout).token;

    const askLm = await runCliAsync([
      "fs", "ask", storeDir,
      "--folder", "/Tax",
      "--prompt", "Summarize receipts",
      "--local-only",
      "--provider", "lmstudio",
      "--endpoint", lmMock.baseUrl,
      "--lease", leaseToken,
      "--json",
    ]);
    assert.equal(askLm.status, 0, askLm.stderr);
    const lmJson = JSON.parse(askLm.stdout);
    assert.equal(lmJson.ok, true);
    assert.equal(lmJson.model, "qwen2.5-7b-instruct");
    assert.match(lmJson.answer, /LMSTUDIO_OK\(qwen2\.5-7b-instruct\)/);
    const lmChat = lmSeen.find((x) => x.url === "/v1/chat/completions");
    assert.ok(lmChat.body.includes("TAX_RECEIPT_TOTAL=CHF 1420.50"));
    assert.equal(lmChat.body.includes("MEDICAL_TOP_SECRET_DO_NOT_LEAK"), false);

    // Lease for /Tax cannot ask about /Medical
    const leaseEscape = await runCliAsync([
      "fs", "ask", storeDir,
      "--folder", "/Medical",
      "--prompt", "Read medical",
      "--endpoint", lmMock.baseUrl,
      "--provider", "lmstudio",
      "--lease", leaseToken,
    ]);
    assert.notEqual(leaseEscape.status, 0);

    // 3. Works directly on encrypted .bravefs offline archive (folder isolation)
    const expRes = await runCliAsync(["fs", "export-offline", storeDir, "--key", keyPath, "--pass", "arch-pass-244", "--out", archPath, "--sig-mode", "ed25519", "--json"]);
    assert.equal(expRes.status, 0, expRes.stderr);
    ollamaSeen.length = 0;
    const askArch = await runCliAsync([
      "fs", "ask", archPath,
      "--folder", "/Tax",
      "--prompt", "Check archive receipt",
      "--provider", "ollama",
      "--endpoint", ollamaMock.baseUrl,
      "--model", "llama3.2:latest",
      "--passphrase", "arch-pass-244",
      "--json",
    ]);
    assert.equal(askArch.status, 0, askArch.stderr);
    const archJson = JSON.parse(askArch.stdout);
    assert.deepEqual(archJson.filesRead, ["/Tax/receipt-2026.txt"]);
    const archChat = ollamaSeen.find((x) => x.url === "/api/chat");
    assert.equal(archChat.body.includes("MEDICAL_TOP_SECRET_DO_NOT_LEAK"), false);

    // 4. Rejects path traversal in --folder
    const badFolder = await runCliAsync([
      "fs", "ask", storeDir,
      "--folder", "/Tax/../Medical",
      "--prompt", "escape",
      "--endpoint", ollamaMock.baseUrl,
      "--key", keyPath,
    ]);
    assert.equal(badFolder.status, 2);
    assert.match(badFolder.stderr, /traversal/i);

    // 5. Rejects remote endpoints, SSRF hosts, userinfo, and combined flags
    for (const badEp of [
      "https://api.openai.com",
      "http://127.0.0.1.evil.com:11434",
      "http://169.254.169.254/latest/meta-data",
      "http://0.0.0.0:11434",
      "http://user:pass@127.0.0.1:11434",
    ]) {
      const rej = await runCliAsync([
        "fs", "ask", storeDir,
        "--folder", "/Tax",
        "--prompt", "test",
        "--endpoint", badEp,
        "--key", keyPath,
      ]);
      assert.equal(rej.status, 2, `Expected exit 2 for ${badEp}, got ${rej.status}`);
      assert.match(rej.stderr, /Security refusal/i);
    }

    const conflictFlags = await runCliAsync([
      "fs", "ask", storeDir,
      "--folder", "/Tax",
      "--prompt", "test",
      "--local-only",
      "--allow-remote",
      "--endpoint", ollamaMock.baseUrl,
      "--key", keyPath,
    ]);
    assert.equal(conflictFlags.status, 2);

    // 6. Blocks HTTP 302 redirect from loopback proxy to another host!
    const redirRes = await runCliAsync([
      "fs", "ask", storeDir,
      "--folder", "/Tax",
      "--prompt", "redirect test",
      "--provider", "ollama",
      "--endpoint", redirectMock.baseUrl,
      "--model", "llama3.2:latest",
      "--key", keyPath,
    ]);
    assert.notEqual(redirRes.status, 0);
    assert.match(redirRes.stderr, /redirect/i);
    assert.equal(exfilHit, false, "302 redirect target MUST NEVER be contacted");
  } finally {
    await ollamaMock.close();
    await lmMock.close();
    await exfilMock.close();
    await redirectMock.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI fs mount-mcp --local-only exposes local-only policy metadata, isolates subtree, and rejects remote stores", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-mcp-local-"));
  const storeDir = path.join(tmp, "vault");
  const keyPath = path.join(tmp, "owner.bravefs-key");
  const taxFile = path.join(tmp, "tax.txt");
  const medFile = path.join(tmp, "med.txt");
  fs.writeFileSync(taxFile, "tax-local-mcp-ok");
  fs.writeFileSync(medFile, "med-secret");

  try {
    let r = await runCliAsync(["fs", "init", storeDir, "--key", keyPath, "--sig-mode", "ed25519", "--json"]);
    assert.equal(r.status, 0, r.stderr);
    await runCliAsync(["fs", "add", storeDir, "--key", keyPath, taxFile, "--to", "/Tax/tax.txt", "--sig-mode", "ed25519"]);
    await runCliAsync(["fs", "add", storeDir, "--key", keyPath, medFile, "--to", "/Medical/med.txt", "--sig-mode", "ed25519"]);
    const leaseRes = await runCliAsync(["fs", "lease", storeDir, "--key", keyPath, "/Tax", "--mode", "ro", "--ttl", "1h", "--sig-mode", "ed25519", "--json"]);
    const leaseToken = JSON.parse(leaseRes.stdout).token;

    // Remote S3 store refused in --local-only mode
    const badS3 = await runCliAsync(["fs", "mount-mcp", "s3://bucket/vault", "--lease", leaseToken, "--local-only"]);
    assert.equal(badS3.status, 2);
    assert.match(badS3.stderr, /Security refusal/i);

    // Local directory store works in --local-only mode and advertises localOnly metadata
    const child = spawn(process.execPath, [CLI_PATH, "fs", "mount-mcp", storeDir, "--lease", leaseToken, "--local-only"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    const rl = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    let id = 0;
    const rpc = async (method, params) => {
      const reqId = ++id;
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: reqId, method, params }) + "\n");
      return JSON.parse((await rl.next()).value);
    };
    try {
      const init = await rpc("initialize", { protocolVersion: "2025-03-26" });
      assert.equal(init.result.serverInfo.localOnly, true);
      assert.equal(init.result.serverInfo.networkPolicy, "zero-outbound");
      assert.match(init.result.instructions, /LOCAL-ONLY MODE ACTIVE/i);

      const listTools = await rpc("tools/list", {});
      assert.ok(listTools.result.tools.every((t) => t.description.includes("[local-only: zero outbound network]")));

      const ls = await rpc("tools/call", { name: "fs_list", arguments: { path: "/" } });
      assert.equal(ls.result.structuredContent.localOnly, true);
      assert.deepEqual(ls.result.structuredContent.entries.map((e) => e.name), ["tax.txt"]);

      const rd = await rpc("tools/call", { name: "fs_read", arguments: { path: "/Tax/tax.txt" } });
      assert.equal(rd.result.structuredContent.localOnly, true);
      assert.equal(rd.result.structuredContent.content, "tax-local-mcp-ok");

      const denied = await rpc("tools/call", { name: "fs_read", arguments: { path: "/Medical/med.txt" } });
      assert.equal(denied.result.isError, true);
    } finally {
      child.stdin.end();
      await once(child, "close");
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Browser Files helpers: buildStoreZip produces valid PKZIP, scoped folder export isolates single folder, and UI copy is plain English", async () => {
  assert.deepEqual(STARTER_FOLDERS, ["/Documents", "/Personal"]);
  assert.deepEqual(LOCAL_AI_PRESETS.map((p) => p.endpoint), [
    "http://127.0.0.1:11434",
    "http://127.0.0.1:1234",
    "http://127.0.0.1:8080",
  ]);

  // 1. Scoped single-folder readSubtreeFiles + .bravefs export + pure-JS STORE ZIP
  const store = new browserFs.MemoryStore();
  const { vaultKey } = await browserFs.generateVaultKey({ sigMode: "ed25519" });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-zip-test-"));
  try {
    await browserFs.initVault(store, vaultKey, { sigMode: "ed25519" });
    await browserFs.commitVaultMutations(store, vaultKey, [
      { op: "put", path: "/Tax/2026/receipt.txt", bytes: ENC.encode("CHF 500") },
      { op: "put", path: "/Tax/café.md", bytes: ENC.encode("# Steuer 2026\n") },
      { op: "put", path: "/Medical/private.txt", bytes: ENC.encode("NEVER_IN_TAX_EXPORT") },
    ], { sigMode: "ed25519" });

    // Scoped readSubtreeFiles returns ONLY /Tax
    const sub = await browserFs.readSubtreeFiles(store, vaultKey, "/Tax");
    assert.deepEqual(sub.files.map((f) => f.relPath), ["2026/receipt.txt", "café.md"]);

    // Scoped single-folder .bravefs export contains ONLY /Tax
    const exp = await browserFs.exportSubtreeOffline(store, vaultKey, { subtreePath: "/Tax", format: "bundle" });
    const unpacked = await browserFs.extractOfflineArchive(exp.archiveBytes, { unlockCode: exp.unlockCode });
    assert.deepEqual(unpacked.files.map((f) => f.path), ["/2026/receipt.txt", "/café.md"]);

    // Pure-JS STORE ZIP builds valid archive readable by Python zipfile / system unzip
    const zipBytes = buildStoreZip(sub.files.map((f) => ({ name: f.relPath, bytes: f.bytes, mtime: f.mtime })));
    const zipPath = path.join(tmp, "tax-only.zip");
    fs.writeFileSync(zipPath, zipBytes);
    const pyCheck = execFileSync("python3", [
      "-c",
      `import zipfile, json, sys
with zipfile.ZipFile(sys.argv[1], "r") as z:
    assert z.testzip() is None
    data = {n: z.read(n).decode("utf-8") for n in sorted(z.namelist())}
print(json.dumps(data, ensure_ascii=False))`,
      zipPath,
    ], { encoding: "utf8" });
    const extracted = JSON.parse(pyCheck);
    assert.deepEqual(extracted, {
      "2026/receipt.txt": "CHF 500",
      "café.md": "# Steuer 2026\n",
    });
  } finally {
    vaultKey.wipe();
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // 2. Plain-English UI string invariants & zero em/en dashes or jargon
  const filesSrc = fs.readFileSync(path.join(ROOT, "site/files.js"), "utf8");
  for (const expected of [
    "Create private folders",
    "Open existing folders",
    "Start with /Documents, /Personal",
    "Save your Printable Recovery Sheet",
    "Advanced key options",
    "Share with a person",
    "Share with AI",
    "will be sent to your AI provider to read. All other folders stay encrypted on your device.",
    "Time-limited folder key",
    "Copy config for Claude Desktop / Cursor",
    "Download decrypted folder ZIP for manual upload",
    "Review suggested changes",
    "Saved in this browser (download backup to keep)",
    "Advanced (CLI & sync)",
    'OLLAMA_ORIGINS="https://brave.new"',
  ]) {
    assert.ok(filesSrc.includes(expected), `site/files.js missing expected UX string: ${expected}`);
  }
  for (const forbidden of [
    /\u2014/,
    /\u2013/,
    /BNE-LEASE minter/i,
    /Pending edit proposals/i,
    /Session only \(browser memory\)/i,
    /dropbox/i,
    /Start with \/Documents, \/Tax/i,
    /\/Tax\b/i,
    /\/Medical\b/i,
  ]) {
    assert.equal(forbidden.test(filesSrc), false, `Forbidden pattern ${forbidden} found in site/files.js`);
  }

  // 3. Wave 247 QA regressions: nested folder .bravefs isolation, unclipped CLI rows, contrast, theme override, drop-cue
  const viewsCss = fs.readFileSync(path.join(ROOT, "site/views.css"), "utf8");
  const stylesCss = fs.readFileSync(path.join(ROOT, "site/styles.css"), "utf8");
  const appJs = fs.readFileSync(path.join(ROOT, "site/app.js"), "utf8");
  assert.equal(/\.cmd-row code\{[^}]*text-overflow:ellipsis/.test(viewsCss), false, ".cmd-row code must wrap rather than clip commands");
  assert.match(viewsCss, /\.input::placeholder[^{]*\{color:var\(--ink-2\);opacity:1\}/, "Input placeholders must use full --ink-2 contrast");
  assert.match(stylesCss, /\.drop-cue\{display:none\}/, "styles.css must hide .drop-cue before views.css loads");
  assert.equal(stylesCss.includes('data-sealed="true"'), false, "styles.css must not force dark theme over explicit light selection");
  assert.match(appJs, /st\.tSet/, "app.js must preserve explicit theme toggles on sealed Send receipts");
  assert.match(filesSrc, /Reloading locks them until you unlock again/i, "files.js must explain browser reload lock behavior");
  assert.match(filesSrc, /nested folder structure preserved in/i, "files.js must preserve nested folder structure in 1-read folder ZIP links");

  // 4. Nested subtree .bravefs export & restore isolates /Documents/House-Purchase from /Personal
  const nestedStore = new browserFs.MemoryStore();
  const { vaultKey: nestedVk } = await browserFs.generateVaultKey({ sigMode: "ed25519" });
  try {
    await browserFs.initVault(nestedStore, nestedVk, { sigMode: "ed25519" });
    await browserFs.commitVaultMutations(nestedStore, nestedVk, [
      { op: "put", path: "/Documents/House-Purchase/Contracts/draft.txt", bytes: ENC.encode("Contract draft 2026") },
      { op: "put", path: "/Documents/House-Purchase/Floorplans/plan.txt", bytes: ENC.encode("Floorplan ground level") },
      { op: "put", path: "/Personal/private-note.txt", bytes: ENC.encode("PERSONAL_SECRET_NEVER_EXPORTED") },
    ], { sigMode: "ed25519" });
    const nestedExp = await browserFs.exportSubtreeOffline(nestedStore, nestedVk, { subtreePath: "/Documents/House-Purchase", format: "bundle" });
    const nestedUnpacked = await browserFs.extractOfflineArchive(nestedExp.archiveBytes, { unlockCode: nestedExp.unlockCode });
    assert.deepEqual(nestedUnpacked.files.map((f) => f.path), ["/Contracts/draft.txt", "/Floorplans/plan.txt"]);
    assert.deepEqual([...(nestedUnpacked.dirs || [])].sort(), ["/Contracts", "/Floorplans"]);
    assert.equal(nestedUnpacked.files.some((f) => f.path.includes("Personal") || f.path.includes("private-note")), false);
  } finally {
    nestedVk.wipe();
  }
});
