// Backward compatibility & wording regression suite:
// 1. Cross-version interop between published 246dcc8 (when sibling checkout exists) and repaired CLI/browser/offline readers.
// 2. Signed .env and Agenda:Date.txt recovery, old Shamir/OTP shares, old .sec / password-wrapped .sec / paper seeds.
// 3. C2 one-time-key anti-reuse across different deliveries.
// 4. Exact disclosure and DNS unconfirmed wording checks.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { encodeUnlockCode, openSymmetric, packEnvelope, sealSymmetric, unpackEnvelope } from "../site/bne2.js";
import * as engine from "../site/crypto-engine.js";
import * as pivault2 from "../site/pivault2.js";
import { buildOfflineHtml, extractOfflinePayloadFromHtml } from "../site/offline-envelope.js";
import { verifyDnssecOutOfBand } from "../site/agents.js";
import { decryptPivaultContainer, mountPqClaimControls } from "../site/pq-drop.js";
import { generateSenderIdentity, signEnvelopeAuth, verifyEnvelopeAuth } from "../site/safety-auth.js";
import { initWasmAccel } from "../site/wasm-accel.js";
import { queryDnsTxtDoh } from "../supply-chain/verify-release-oob.mjs";

await initWasmAccel();

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const NEW_CLI = join(ROOT, "site", "brave-cli.mjs");
const OLD_CLI = resolve(ROOT, "..", "brave-new-v1", "site", "brave-cli.mjs");
const NO_NET = "data:text/javascript," + encodeURIComponent(
  'globalThis.fetch = async () => { process.exitCode = 99; throw new Error("UNEXPECTED_FETCH"); };'
);

function runNodeCli(cliPath, args, { cwd, expected = 0, input = "" } = {}) {
  const p = spawnSync(process.execPath, ["--import", NO_NET, cliPath, ...args], {
    cwd,
    env: { ...process.env, BRAVE_SERVER: "https://example.invalid" },
    encoding: "utf8",
    input,
    timeout: 30000,
  });
  assert.ifError(p.error);
  assert.equal(p.status, expected, `${cliPath} [${args.join(" ")}] exited ${p.status} (stderr: ${p.stderr})`);
  return p.stdout;
}

test("Backward compat: signed .env and Agenda:Date.txt, Shamir/OTP shares, and .sec backups across 246dcc8 <-> repaired", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "brave-compat-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const envFile = join(dir, ".env");
  const colonFile = join(dir, "Agenda:Date.txt");
  const normalFile = join(dir, "brief.txt");
  writeFileSync(envFile, "SECRET_KEY=demo_246dcc8\n");
  writeFileSync(colonFile, "Agenda 2026-12-29\n");
  writeFileSync(normalFile, "Normal signed content\n");

  const hasOldCli = existsSync(OLD_CLI);

  if (hasOldCli) {
    // 1. Old 246dcc8 CLI signs .env and Agenda:Date.txt -> repaired CLI AND browser modules verify & recover exact bytes!
    const oldEnvVault = join(dir, "old-env.html");
    const oldEnvSealed = JSON.parse(runNodeCli(OLD_CLI, ["seal", "--note", "old-signed-env", "--file", envFile, "--sign", "--offline", oldEnvVault, "--json"], { cwd: dir }));
    const oldColonVault = join(dir, "old-colon.html");
    const oldColonSealed = JSON.parse(runNodeCli(OLD_CLI, ["seal", "--note", "old-signed-colon", "--file", colonFile, "--sign", "--offline", oldColonVault, "--json"], { cwd: dir }));

    // Confirm old 246dcc8 CLI itself failed on .env and Agenda:Date.txt (Issue 09 baseline behavior: exit 6 signature error)
    runNodeCli(OLD_CLI, ["open", oldEnvVault, "--secret", oldEnvSealed.unlockCode, "--json"], { cwd: dir, expected: 6 });
    runNodeCli(OLD_CLI, ["open", oldColonVault, "--secret", oldColonSealed.unlockCode, "--json"], { cwd: dir, expected: 6 });

    // Repaired CLI verifies and extracts exact bytes from BOTH old 246dcc8 signed files!
    const outOldEnv = join(dir, "out-old-env");
    const newOpenEnv = JSON.parse(runNodeCli(NEW_CLI, ["open", oldEnvVault, "--secret", oldEnvSealed.unlockCode, "--expect-signer", oldEnvSealed.signer.safetyWords, "--out-dir", outOldEnv, "--json"], { cwd: dir }));
    assert.equal(newOpenEnv.verifiedSender.verified, true);
    assert.equal(readFileSync(newOpenEnv.files[0].savedPath, "utf8"), "SECRET_KEY=demo_246dcc8\n");

    const outOldColon = join(dir, "out-old-colon");
    const newOpenColon = JSON.parse(runNodeCli(NEW_CLI, ["open", oldColonVault, "--secret", oldColonSealed.unlockCode, "--expect-signer", oldColonSealed.signer.safetyWords, "--out-dir", outOldColon, "--json"], { cwd: dir }));
    assert.equal(newOpenColon.verifiedSender.verified, true);
    assert.equal(readFileSync(newOpenColon.files[0].savedPath, "utf8"), "Agenda 2026-12-29\n");

    // Browser modules also verify & decrypt old 246dcc8 signed files!
    for (const [vaultPath, sealedObj, expectedBody] of [
      [oldEnvVault, oldEnvSealed, "SECRET_KEY=demo_246dcc8\n"],
      [oldColonVault, oldColonSealed, "Agenda 2026-12-29\n"],
    ]) {
      const ct = extractOfflinePayloadFromHtml(readFileSync(vaultPath, "utf8"));
      const { decodeUnlockCode } = await import("../site/bne2.js");
      const pt = await openSymmetric(ct, { keyBytes: decodeUnlockCode(sealedObj.unlockCode) });
      const env = unpackEnvelope(pt);
      const ver = await verifyEnvelopeAuth(env, { expectSigner: sealedObj.signer.safetyWords });
      assert.equal(ver.verified, true);
      assert.equal(new TextDecoder().decode(env.files[0].bytes), expectedBody);
    }

    // 2. Bidirectional: normal signed file sealed by REPAIRED CLI -> opened & verified by OLD 246dcc8 CLI!
    const newNormalVault = join(dir, "new-normal.html");
    const newNormalSealed = JSON.parse(runNodeCli(NEW_CLI, ["seal", "--note", "repaired-to-old", "--file", normalFile, "--sign", "--offline", newNormalVault, "--json"], { cwd: dir }));
    const oldOpenNormal = JSON.parse(runNodeCli(OLD_CLI, ["open", newNormalVault, "--secret", newNormalSealed.unlockCode, "--expect-signer", newNormalSealed.signer.safetyWords, "--json"], { cwd: dir }));
    assert.equal(oldOpenNormal.note, "repaired-to-old");
    assert.equal(oldOpenNormal.verifiedSender.verified, true);

    // 3. Old 246dcc8 Shamir AND OTP shares (32-byte text + 32-byte unlock code) -> recombined by REPAIRED CLI!
    const ascii32 = "abcdefghijklmnopqrstuvwxyz012345";
    const key32Code = encodeUnlockCode(crypto.getRandomValues(new Uint8Array(32)));
    for (const modeFlags of [[], ["--otp"]]) {
      const oldSplitText = JSON.parse(runNodeCli(OLD_CLI, ["split", ascii32, ...modeFlags, "--json"], { cwd: dir }));
      const newCombText = JSON.parse(runNodeCli(NEW_CLI, ["combine", ...oldSplitText.shares.slice(0, 2), "--kind", "text", "--json"], { cwd: dir }));
      assert.equal(newCombText.text, ascii32);
      assert.equal(newCombText.encoding, "utf8");

      const oldSplitCode = JSON.parse(runNodeCli(OLD_CLI, ["split", key32Code, ...modeFlags, "--json"], { cwd: dir }));
      const newCombCode = JSON.parse(runNodeCli(NEW_CLI, ["combine", ...oldSplitCode.shares.slice(0, 2), "--kind", "code", "--json"], { cwd: dir }));
      assert.equal(newCombCode.unlockCode, key32Code);

      // Bidirectional: shares from REPAIRED CLI -> readable by OLD 246dcc8 CLI!
      const newSplitCode = JSON.parse(runNodeCli(NEW_CLI, ["split", key32Code, "--kind", "code", ...modeFlags, "--json"], { cwd: dir }));
      const oldCombCode = JSON.parse(runNodeCli(OLD_CLI, ["combine", ...newSplitCode.shares.slice(0, 2), "--json"], { cwd: dir }));
      assert.equal(oldCombCode.unlockCode, key32Code);
    }

    // 4. Old 246dcc8 recipient .sec (plain AND password-wrapped) + paper seed <-> REPAIRED CLI & browser!
    const oldSec = join(dir, "old-recipient.sec");
    const oldPub = join(dir, "old-recipient.pub");
    const oldInit = JSON.parse(runNodeCli(OLD_CLI, ["receive-init", "--out", oldSec, "--pub", oldPub, "--pass", "wrap-pass-99", "--json"], { cwd: dir }));
    const oldPiv = join(dir, "old-sealed.pivault");
    runNodeCli(OLD_CLI, ["receive-send", oldPub, "--note", "from-old-pivault", "--out", oldPiv, "--json"], { cwd: dir });

    // Repaired CLI opens old .pivault using old wrapped .sec AND old paper seed
    const newOpenedOld = JSON.parse(runNodeCli(NEW_CLI, ["receive-open", oldPiv, "--key", oldSec, "--key-pass", "wrap-pass-99", "--json"], { cwd: dir }));
    assert.equal(newOpenedOld.note, "from-old-pivault");
    const newOpenedPaper = JSON.parse(runNodeCli(NEW_CLI, ["receive-open", oldPiv, "--key", oldInit.paperKey, "--json"], { cwd: dir }));
    assert.equal(newOpenedPaper.note, "from-old-pivault");

    // Repaired browser decryptPivaultContainer opens old .pivault with old wrapped .sec
    const brDec = await decryptPivaultContainer(new Uint8Array(readFileSync(oldPiv)), {
      secFileBytes: new Uint8Array(readFileSync(oldSec)),
      secPassphrase: "wrap-pass-99",
    });
    assert.equal(brDec.note, "from-old-pivault");

    // Repaired CLI seals to old .pub -> OLD 246dcc8 CLI opens it with old .sec!
    const newPivToOld = join(dir, "new-to-old.pivault");
    runNodeCli(NEW_CLI, ["receive-send", oldPub, "--note", "repaired-to-old-pq", "--out", newPivToOld, "--json"], { cwd: dir });
    const oldOpenedNew = JSON.parse(runNodeCli(OLD_CLI, ["receive-open", newPivToOld, "--key", oldSec, "--key-pass", "wrap-pass-99", "--json"], { cwd: dir }));
    assert.equal(oldOpenedNew.note, "repaired-to-old-pq");
  } else {
    // Fallback self-contained check if sibling 246dcc8 repo is absent
    const sender = await generateSenderIdentity();
    const files = [
      { name: ".env", type: "text/plain", bytes: new TextEncoder().encode("SECRET=1") },
      { name: "Agenda:Date.txt", type: "text/plain", bytes: new TextEncoder().encode("Agenda") },
    ];
    const auth = await signEnvelopeAuth({ note: "compat", files }, sender);
    const unpacked = unpackEnvelope(packEnvelope({ note: "compat", files, auth }));
    assert.equal((await verifyEnvelopeAuth(unpacked)).verified, true);
  }
});

test("C2 anti-reuse: a one-time key bound to one delivery refuses decrypting a different delivery", async () => {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const suiteBitmap = pivault2.PIVAULT2_CONSTANTS.BITMAP_V2_5FAM_ONLINE;
  const kp = await pivault2.pivault2KeyGenFromSeed(seed, { suiteBitmap, cryptoEngine: engine });
  const encA = await pivault2.pivault2Encrypt(kp.pubFile, packEnvelope({ note: "delivery-A" }), { cryptoEngine: engine });
  const encB = await pivault2.pivault2Encrypt(kp.pubFile, packEnvelope({ note: "delivery-B" }), { cryptoEngine: engine });
  const prekeyId = "pk_antireuse_01";
  const record = { inboxId: "ib1", keys: { [prekeyId]: { seedB64: Buffer.from(seed).toString("base64"), suiteBitmap } } };

  const store = new Map([["brave-prekeys:ib1", JSON.stringify(record)]]);
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      setItem: (k, v) => store.set(k, v),
      getItem: (k) => store.get(k) ?? null,
      removeItem: (k) => store.delete(k),
      key: (i) => Array.from(store.keys())[i],
      get length() { return store.size; },
    },
  });
  class Node {
    constructor() { this.children = []; this.handlers = {}; this.value = ""; }
    append(...c) { this.children.push(...c); }
    setAttribute() {}
    addEventListener(k, f) { this.handlers[k] = f; }
  }
  globalThis.document = { createElement: () => new Node() };

  const handle = mountPqClaimControls(new Node(), { prekeyId });
  const decA = await handle.decryptClaimed(encA.sealedBytes);
  assert.equal(decA.note, "delivery-A");
  // Same delivery retry is allowed while pending verification/display,
  // but a DIFFERENT delivery MUST be rejected!
  await assert.rejects(handle.decryptClaimed(encB.sealedBytes), /bound to another delivery/i);
  handle.consumeOneTimeKey();
  assert.equal(store.get("brave-prekeys:ib1"), undefined);
});

test("Exact wording checks: compact offline signed disclosure, DNS unconfirmed message, and full offline app controls", async () => {
  const sealed = await sealSymmetric(packEnvelope({ note: "hello" }), { offline: true });
  const html = buildOfflineHtml(sealed.ciphertext, { hasPassphrase: false, sealHex: sealed.ciphertextSha256 });
  assert.ok(
    html.includes("This reader opened the file without checking the sender's signature. Use the full offline app to verify it."),
    "Compact offline HTML must include exact signed-envelope disclosure wording"
  );

  // Full offline app includes explicit text/code selectors and signature verification
  const localApp = readFileSync(join(ROOT, "site", "brave-new-local.html"), "utf8");
  assert.ok(localApp.includes('id="split-kind"'));
  assert.ok(localApp.includes('id="combine-kind"'));
  assert.ok(localApp.includes("verifyEnvelopeAuth"));

  // Browser, standalone verifier, and CLI all emit exact DNS unconfirmed wording when hashes match with AD=false
  const root = "b".repeat(64);
  const unauthResolver = async () => Response.json({
    Status: 0,
    AD: false,
    Answer: [{ type: 16, data: `v=bne1; release=1.0.0; sha256=${root}` }],
  });
  const browserDns = await verifyDnssecOutOfBand(root, unauthResolver);
  assert.equal(browserDns.ok, false);
  assert.equal(browserDns.state, "unconfirmed");
  assert.equal(browserDns.message, "The release hashes match. DNS authentication is unconfirmed.");

  const oobDns = await queryDnsTxtDoh("_release.example.invalid", unauthResolver);
  assert.equal(oobDns.ok, false);
  assert.equal(oobDns.reason, "The release hashes match. DNS authentication is unconfirmed.");

  const { opVerifyRelease } = await import("../site/brave-cli.mjs");
  const manifestPath = join(ROOT, "supply-chain", "RELEASE-MANIFEST.json");
  const manifestRec = JSON.parse(readFileSync(manifestPath, "utf8")).dnsTxtRecord;
  const cliDns = await opVerifyRelease({
    manifest: manifestPath,
    dns: true,
    fetchImpl: async () => Response.json({ Status: 0, AD: false, Answer: [{ type: 16, data: manifestRec }] }),
  });
  assert.equal(cliDns.report.ok, false);
  assert.equal(cliDns.report.anchors.dns.reason, "The release hashes match. DNS authentication is unconfirmed.");
});
