// Run after node scripts/build-cli.mjs with node --test tests/cli-offline.test.mjs.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../site/brave-cli.mjs", import.meta.url));
const noNetwork = "data:text/javascript," + encodeURIComponent(
  'globalThis.fetch = async () => { process.exitCode = 99; throw new Error("UNEXPECTED_FETCH"); };'
);

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "brave-offline-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const run = (args, expected = 0, input = "") => {
    const p = spawnSync(process.execPath, ["--import", noNetwork, cli, ...args], {
      cwd: dir, env: { ...process.env, BRAVE_SERVER: "https://example.invalid" },
      encoding: "utf8", input, timeout: 30000,
    });
    assert.ifError(p.error);
    assert.ok(!p.stderr.includes("UNEXPECTED_FETCH") && !p.stdout.includes("UNEXPECTED_FETCH"), "Offline operation attempted a request");
    assert.equal(p.status, expected, args[0] + " returned an unexpected status");
    return p.stdout;
  };
  const json = (...args) => JSON.parse(run([...args, "--json"]));
  return { dir, run, json };
}

test("Incomplete seal commands cannot switch to hosted mode or omit a requested password", (t) => {
  const { dir, run } = fixture(t);
  for (const args of [
    ["--offline"], ["--offline", ""], ["--offline", "--json"], ["--offline=box.html"],
    ["--offline", "box.html", "--pass"], ["--pass", "--offline", "box.html"],
    ["--out", "box.html"],
  ]) run(["seal", "--json", "--note", "sample", ...args], 2);
  run(["seal", "--help", "--note", "sample"]);
  assert.deepEqual(readdirSync(dir), []);
});

test("Offline MCP requests fail locally when the output path or local recipient is missing", (t) => {
  const { run } = fixture(t);
  const cases = [
    ["create_offline_envelope", { text: "example" }],
    ["seal_secret", { text: "example", mode: "offline" }],
    ["seal_to_recipient", { recipientUrl: "https://example.invalid/to/0123456789abcdef", mode: "offline", text: "example" }],
  ];
  const input = cases.map(([name, args], id) => JSON.stringify({
    jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args },
  })).join("\n") + "\n";
  const responses = run(["mcp"], 0, input).trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(responses.length, cases.length);
  for (const { result } of responses) assert.equal(result.isError, true);
});

test("All selected files round trip, including duplicate names and an edited destination", (t) => {
  const { dir, run, json } = fixture(t);
  const note = "  Grüezi\n世界\n  ";
  const data = [Buffer.alloc(0), Buffer.alloc(65537, 17), Buffer.from("third file")];
  const inputs = data.map((bytes, i) => {
    const sub = join(dir, String(i));
    mkdirSync(sub);
    const path = join(sub, "report.bin");
    writeFileSync(path, bytes);
    return path;
  });
  const sealed = json("seal", "--note", note, "--file", inputs[0], inputs[1], "-f", inputs[2], "--offline", "vault.html");
  assert.equal(json("inspect-file", "vault.html").sealCode, sealed.sealCode);
  const old = readFileSync(join(dir, "vault.html"));
  run(["seal", "--note", "new note", "--offline", "vault.html"], 2);
  assert.deepEqual(readFileSync(join(dir, "vault.html")), old);
  const out = join(dir, "out");
  mkdirSync(out);
  writeFileSync(join(out, "report.bin"), "user edit");
  const opened = json("open", "vault.html", "--secret", sealed.unlockCode, "--out-dir", out);
  assert.equal(opened.note, note);
  assert.equal(opened.files.length, data.length);
  assert.equal(readFileSync(join(out, "report.bin"), "utf8"), "user edit");
  opened.files.forEach((f, i) => assert.deepEqual(readFileSync(f.savedPath), data[i]));
});

test("A second recipient setup cannot replace either output", (t) => {
  const { dir, run } = fixture(t);
  const args = ["receive-init", "--out", "agent.sec", "--pub", "agent.pub", "--json"];
  run(args);
  const sec = readFileSync(join(dir, "agent.sec"));
  const pub = readFileSync(join(dir, "agent.pub"));
  run(args, 2);
  assert.ok(sec.equals(readFileSync(join(dir, "agent.sec"))));
  assert.ok(pub.equals(readFileSync(join(dir, "agent.pub"))));
});

test("Recipient setup and open reject incomplete inputs before claiming", (t) => {
  const { dir, run } = fixture(t);
  run(["receive-init", "--json", "--out", "recipient.sec", "--pass"], 2);
  run(["pq-keygen", "--out", "recipient.sec", "--pass", "--json"], 2);
  const link = "https://example.invalid/s/0123456789abcdef";
  run(["receive-open", link + "#pq"], 2);
  run(["receive-open", link + "#pq.0123456789abcdef", "--key", "recipient.sec"], 2);
  run(["open", link + "#p." + Buffer.alloc(32, 1).toString("base64url")], 2);
  assert.deepEqual(readdirSync(dir), []);
});

test("MCP will not replace an existing note or claim a hosted drop with an occupied destination", (t) => {
  const { dir, run, json } = fixture(t);
  const old = join(dir, "note.txt");
  writeFileSync(old, "keep");
  const sealed = json("seal", "--note", "new", "--offline", "note.html");
  const input = [
    ["open_offline_html", { htmlPath: "note.html", secret: sealed.unlockCode }],
    ["claim_secret", { url: "https://example.invalid/s/0123456789abcdef#k." + Buffer.alloc(32, 1).toString("base64url") }],
  ].map(([name, args], id) => JSON.stringify({
    jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: { ...args, writeNoteToPath: old, noEcho: true } },
  })).join("\n") + "\n";
  const results = run(["mcp"], 0, input).trim().split("\n").map((line) => JSON.parse(line).result);
  assert.deepEqual(results.map((r) => r.isError), [true, true]);
  assert.equal(readFileSync(old, "utf8"), "keep");
});

test("Only pinned one-read hosted links request a prekey. Unpinned links, saved files, and timed links use the reusable recipient key", (t) => {
  const { dir, json } = fixture(t);
  json("receive-init", "--out", "recipient.sec", "--pub", "recipient.pub");
  const { publicKey } = generateKeyPairSync("ed25519");
  const signerPubHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const pubSha = createHash("sha256").update(readFileSync(join(dir, "recipient.pub"))).digest("hex");
  const pinB64 = createHash("sha256").update(`BRAVE-RECV-PIN-V1:${pubSha}:${signerPubHex}`, "utf8").digest("base64url");
  const pinnedUrl = `https://example.invalid/to/0123456789abcdef#v.${pinB64}`;
  const stub = "data:text/javascript," + encodeURIComponent(`
    import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
    globalThis.fetch = async (url, opts = {}) => {
      const path = new URL(url).pathname;
      const method = (opts.method || "GET").toUpperCase();
      appendFileSync("calls", method + " " + path + "\\n");
      if (path.includes("/pubkeys/")) return new Response(readFileSync("recipient.pub"), { headers: { "x-brave-prekey-signer": ${JSON.stringify(signerPubHex)} } });
      if (path.endsWith("/prekey") && method === "POST") return new Response(null, { status: 204 });
      if (path.endsWith("/blobs")) {
        writeFileSync("drop", opts.body);
        return Response.json({id:"0123456789abcdef"});
      }
      if (path.endsWith("/claim")) return new Response(readFileSync("drop"));
      throw new Error("Unexpected mock request: " + method + " " + path);
    };`);
  const request = (...args) => {
    const p = spawnSync(process.execPath, ["--import", stub, cli, ...args, "--json"], { cwd: dir, encoding: "utf8", timeout: 30000 });
    assert.equal(p.status, 0, args[0] + " returned an unexpected status: " + p.stderr);
    return JSON.parse(p.stdout);
  };
  for (const [target, args, expectPrekey] of [
    [pinnedUrl, ["--24h"], 0],
    [pinnedUrl, ["--7d"], 0],
    [pinnedUrl, ["--out", "file.pivault"], 0],
    [pinnedUrl, ["--out", "both.pivault", "--upload"], 0],
    [pinnedUrl, ["--burn"], 1],
    ["https://example.invalid/to/0123456789abcdef", ["--burn"], 0],
  ]) {
    writeFileSync(join(dir, "calls"), "");
    const out = request("receive-send", target, "--note", "sample", ...args);
    const calls = readFileSync(join(dir, "calls"), "utf8").trim().split("\n");
    assert.equal(calls.filter((p) => p.endsWith("/prekey")).length, expectPrekey);
    if (expectPrekey) assert.ok(calls.includes("POST /api/v1/inbox/0123456789abcdef/prekey"));
    if (out.outPath) assert.equal(json("receive-open", out.outPath, "--key", "recipient.sec").note, "sample");
    if (out.url) assert.equal(request("receive-open", out.url, "--key", "recipient.sec").note, "sample");
  }
});

test("An available signed prekey is used on a pinned hosted one-read link", (t) => {
  const { dir, json } = fixture(t);
  json("receive-init", "--out", "recipient.sec", "--pub", "recipient.pub");
  const prekey = json("receive-init", "--out", "temporary.sec", "--pub", "temporary.pub");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const signerPubHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const recipient = readFileSync(join(dir, "recipient.pub"));
  const pubSha = createHash("sha256").update(recipient).digest("hex");
  const prekeyId = "0123456789abcdef";
  const temporary = readFileSync(join(dir, "temporary.pub"));
  const sig = sign(null, Buffer.concat([Buffer.from("BRAVE-PREKEY-V1:" + pubSha + ":" + prekeyId + ":"), temporary]), privateKey);
  const pinB64 = createHash("sha256").update(`BRAVE-RECV-PIN-V1:${pubSha}:${signerPubHex}`, "utf8").digest("base64url");
  const stub = "data:text/javascript," + encodeURIComponent(`
    import { readFileSync } from "node:fs";
    const recipient = readFileSync("recipient.pub");
    const temporary = readFileSync("temporary.pub");
    globalThis.fetch = async (url, opts = {}) => {
      const path = new URL(url).pathname;
      const method = (opts.method || "GET").toUpperCase();
      if (path.includes("/pubkeys/")) return new Response(recipient, { headers: { "x-brave-prekey-signer": ${JSON.stringify(signerPubHex)} } });
      if (path.endsWith("/prekey") && method === "POST") return Response.json({
        prekeyId: ${JSON.stringify(prekeyId)}, pubkeyB64: temporary.toString("base64"), sigB64: ${JSON.stringify(sig.toString("base64"))}, signerPubHex: ${JSON.stringify(signerPubHex)},
      });
      if (path.endsWith("/blobs") && opts.headers["X-Brave-Burn"] === "true") return Response.json({id:"abcdef0123456789"});
      throw new Error("Unexpected mock request: " + method + " " + path);
    };`);
  const args = ["receive-send", `https://example.invalid/to/0123456789abcdef#v.${pinB64}`, "--note", "sample", "--burn", "--json"];
  const p = spawnSync(process.execPath, ["--import", stub, cli, ...args], { cwd: dir, encoding: "utf8", timeout: 30000 });
  assert.equal(p.status, 0, p.stderr);
  const out = JSON.parse(p.stdout);
  assert.equal(out.usedOneTimePrekey, true);
  assert.equal(out.recipientFingerprint, prekey.fingerprint);
  assert.equal(out.url, "https://example.invalid/s/abcdef0123456789#pq.0123456789abcdef");
});
