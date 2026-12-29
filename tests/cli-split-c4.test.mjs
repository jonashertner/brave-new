// C4 regression tests: explicit --kind text|code on CLI split and combine.
// Must never silently convert 32-byte passwords into #k. link keys when text is requested,
// must preserve surrounding spaces and UTF-8 bytes, and must remain compatible with 246dcc8 shares.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { encodeUnlockCode } from "../site/bne2.js";

const cli = fileURLToPath(new URL("../site/brave-cli.mjs", import.meta.url));
const noNetwork = "data:text/javascript," + encodeURIComponent(
  'globalThis.fetch = async () => { process.exitCode = 99; throw new Error("UNEXPECTED_FETCH"); };'
);

function runCli(args, { expected = 0, input = "", cwd } = {}) {
  const p = spawnSync(process.execPath, ["--import", noNetwork, cli, ...args], {
    cwd,
    env: { ...process.env, BRAVE_SERVER: "https://example.invalid" },
    encoding: "utf8",
    input,
    timeout: 30000,
  });
  assert.ifError(p.error);
  assert.equal(p.status, expected, `CLI [${args.join(" ")}] exited ${p.status} (stderr: ${p.stderr})`);
  return p.stdout;
}

test("C4: split and combine preserve exact 32-byte ASCII, 32-byte UTF-8, surrounding spaces, and real 32-byte unlock codes across Shamir and OTP (plain + JSON)", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "brave-c4-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const ascii32 = "0123456789abcdef0123456789ABCDEF"; // exactly 32 ASCII bytes
  assert.equal(Buffer.byteLength(ascii32, "utf8"), 32);

  // Multibyte UTF-8 totaling exactly 32 bytes
  const utf8_32 = "Grüezi 世界 12345678901234567";
  assert.equal(Buffer.byteLength(utf8_32, "utf8"), 32);

  const spaced = "  two leading and three trailing   ";
  const realKeyBytes = crypto.getRandomValues(new Uint8Array(32));
  const realCode = encodeUnlockCode(realKeyBytes);

  for (const modeFlags of [[], ["--otp"]]) {
    const modeName = modeFlags.length ? "otp" : "shamir";

    // 1. Text cases with explicit --kind text (both JSON and plain stdout)
    for (const [label, secret] of [
      ["32-byte ASCII", ascii32],
      ["32-byte UTF-8", utf8_32],
      ["surrounding spaces", spaced],
    ]) {
      const splitJson = JSON.parse(runCli(["split", secret, "--kind", "text", ...modeFlags, "--json"], { cwd: dir }));
      assert.equal(splitJson.encoding, "utf8", `${modeName} ${label} split encoding`);
      const shares = splitJson.shares.slice(0, 2);

      const combJson = JSON.parse(runCli(["combine", ...shares, "--kind", "text", "--json"], { cwd: dir }));
      assert.equal(combJson.encoding, "utf8", `${modeName} ${label} combine encoding`);
      assert.equal(combJson.text, secret, `${modeName} ${label} JSON text exact match`);
      assert.equal(combJson.fragment, undefined, `${modeName} ${label} must NOT emit #k. fragment`);

      const combPlain = runCli(["combine", ...shares, "--kind", "text"], { cwd: dir });
      assert.equal(combPlain, secret + "\n", `${modeName} ${label} plain text exact match`);
      assert.ok(!combPlain.startsWith("#k."), `${modeName} ${label} plain output must NOT be #k.`);
    }

    // 2. Real 32-byte unlock code with --kind code (and default auto backward compat)
    const codeSplit = JSON.parse(runCli(["split", realCode, "--kind", "code", ...modeFlags, "--json"], { cwd: dir }));
    assert.equal(codeSplit.encoding, "key32");
    const codeShares = codeSplit.shares.slice(0, 2);

    const codeCombExplicit = JSON.parse(runCli(["combine", ...codeShares, "--kind", "code", "--json"], { cwd: dir }));
    assert.equal(codeCombExplicit.encoding, "key32");
    assert.equal(codeCombExplicit.unlockCode, realCode);
    assert.match(codeCombExplicit.fragment, /^#k\./);

    // Default (no --kind) remains backward compatible for existing scripts
    const codeCombAuto = JSON.parse(runCli(["combine", ...codeShares, "--json"], { cwd: dir }));
    assert.equal(codeCombAuto.unlockCode, realCode);
    assert.match(codeCombAuto.fragment, /^#k\./);

    // Plain stdout with --kind code returns #k. fragment
    const codePlain = runCli(["combine", ...codeShares, "--kind", "code"], { cwd: dir }).trim();
    assert.equal(codePlain, codeCombExplicit.fragment);
  }

  // 3. Stdin with surrounding spaces preserved under --kind text
  const stdinSpaced = "  keep outer spaces   ";
  const stdinSplit = JSON.parse(runCli(["split", "--kind", "text", "--json"], { cwd: dir, input: stdinSpaced }));
  const stdinComb = JSON.parse(runCli(["combine", ...stdinSplit.shares.slice(0, 2), "--kind", "text", "--json"], { cwd: dir }));
  assert.equal(stdinComb.text, stdinSpaced);

  // 4. Invalid --kind values rejected with exit 2
  runCli(["split", "hello", "--kind", "bogus"], { cwd: dir, expected: 2 });
  runCli(["split", "hello", "--kind"], { cwd: dir, expected: 2 });
  runCli(["combine", "a", "b", "--kind", "bogus"], { cwd: dir, expected: 2 });
  runCli(["combine", "a", "b", "--kind"], { cwd: dir, expected: 2 });
  // Non-32-byte secret combined with --kind code must exit 2
  const shortSplit = JSON.parse(runCli(["split", "short-pass", "--kind", "text", "--json"], { cwd: dir }));
  runCli(["combine", ...shortSplit.shares.slice(0, 2), "--kind", "code"], { cwd: dir, expected: 2 });
});
