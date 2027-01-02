/**
 * Builds site/brave-cli.mjs: a single, zero-dependency, pure Node.js stdlib ESM file
 * bundling audited BNE2, Argon2id, X448, XChaCha20, FrodoKEM-1344, SLH-DSA, GF(256) Shamir,
 * Safety/Auth, QR, offline-envelope, 5-Family Sovereign PIVAULT2 (+ 4-family/3-family/PIVAULT1 compat),
 * CLI/Server/MCP, and a compact gzipped fallback UI + specs/proofs bundle.
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SITE_DIR = path.join(ROOT, "site");
const OUT_PATH = path.join(SITE_DIR, "brave-cli.mjs");

function readSite(rel) {
  return fs.readFileSync(path.join(SITE_DIR, rel), "utf8");
}

function readRoot(rel) {
  return fs.readFileSync(path.join(ROOT, rel), "utf8");
}

function wrapEsModule(src, globalName, exportNames) {
  const cleaned = src
    .replace(/^\s*import\s+[\s\S]*?from\s+["'][^"']+["'];?\s*$/gm, "")
    .replace(/\bexport\s+(async\s+function|function|class|const|let|var)\b/g, "$1");
  const exportsObj = exportNames.map((n) => `  ${n}`).join(",\n");
  return `const ${globalName} = (() => {\n${cleaned}\nreturn {\n${exportsObj}\n};\n})();`;
}

const bne2Src = wrapEsModule(readSite("bne2.js"), "BNE2", [
  "BNE2_MAGIC", "BNP2_MAGIC", "BNE2_HEADER_BYTES", "BNE2_CHUNK_SIZE", "BNE2_TAG_BYTES",
  "BNE2_PBKDF2_ITERS", "BNE2_FLAG_PASSPHRASE", "BNE2_FLAG_OFFLINE", "BNE2_FLAG_ARGON2ID",
  "BNE2_FLAG_DUAL_CASCADE", "BNE2_ARGON2ID_AD", "MAX_HOSTED_PLAIN_BYTES", "MAX_HOSTED_BYTES",
  "PADME_MIN_BYTES", "base64UrlEncode", "base64UrlDecode", "encodeUnlockCode", "decodeUnlockCode",
  "bytesToHex", "formatBytes", "sanitizeFilename", "padmeLength", "packEnvelope", "unpackEnvelope",
  "sealSymmetric", "openSymmetric", "parseShareFragment",
]);

const xchachaSrc = wrapEsModule(readSite("xchacha20.js"), "XCHACHA20", [
  "chacha20Block", "chacha20Xor", "hchacha20", "xchacha20Xor", "dualHash512",
]);

const frodoSrc = wrapEsModule(readSite("frodokem1344.js"), "FRODO1344", [
  "FRODO1344_PK_BYTES", "FRODO1344_SK_BYTES", "FRODO1344_CT_BYTES", "FRODO1344_SS_BYTES",
  "initFrodoEngine", "frodoSample", "frodoKem1344KeyGenDerand", "frodoKem1344KeyGenFromSeed",
  "frodoKem1344KeyGen", "frodoKem1344EncapsDerand", "frodoKem1344Encaps", "frodoKem1344Decaps",
  "frodoKem1344ValidateSk",
]);

const slhSrc = wrapEsModule(readSite("slh-dsa.js"), "SLHDSA", [
  "SLH_PK_BYTES", "SLH_SK_BYTES", "SLH_SIG_BYTES", "initSlhDsaEngine",
  "slhDsaKeyGenDerand", "slhDsaKeyGen", "slhDsaKeyGenFromSeed", "slhDsaSign", "slhDsaVerify",
  "slhDsaPublicToDer", "slhDsaSecretToDer",
]);

const argon2idSrc = wrapEsModule(readSite("argon2id.js"), "ARGON2ID", [
  "ARGON2_TYPE_D", "ARGON2_TYPE_I", "ARGON2_TYPE_ID", "ARGON2_VERSION_13",
  "ARGON2ID_PROFILES", "blake2b", "argon2id", "argon2idProfile",
]);

const x448Src = wrapEsModule(readSite("x448.js"), "X448", [
  "X448_BYTES", "isAllZero56", "x448ScalarMult", "x448PublicFromPrivate", "x448KeyGen", "x448SharedSecret",
]);

const shamirSrc = wrapEsModule(readSite("shamir.js"), "SHAMIR", [
  "gf256Mul", "gf256Inv", "gf256Div", "splitSecretRaw", "combineSharesRaw",
  "formatShareString", "parseShareString", "splitSecret", "combineShares",
  "otpSplitSecret", "parseOtpShareString", "otpCombineShares",
]);

const safetyAuthSrc = wrapEsModule(readSite("safety-auth.js"), "SAFETY_AUTH", [
  "WORD_LIST", "WORD_LIST_SIZE", "BITS_PER_WORD", "safetyWordsFromDigest", "formatSafetyPhrase",
  "generateDicewarePassphrase", "estimatePassphraseEntropy", "generateSenderIdentity",
  "senderIdentityFromSeedHex", "signEnvelopeAuth", "verifyEnvelopeAuth",
  "computeShannonEntropy", "formatHexRows", "inspectWireProof",
]);

const qrSrc = wrapEsModule(readSite("qr.js"), "QR", ["encodeQrMatrix", "renderQrSvg"]);

const offlineEnvSrc = wrapEsModule(readSite("offline-envelope.js"), "OFFLINE_ENV", [
  "OFFLINE_DECRYPTOR_SCRIPT", "buildOfflineHtml", "extractOfflinePayloadFromHtml",
]);

const engineSrc = wrapEsModule(readSite("crypto-engine.js"), "ENGINE", [
  "asciiBytes", "bytesToHex", "hexToBytes", "randomBytes", "concatBytes", "ctMemEq",
  "createSha3_256", "createSha3_512", "createShake128", "createShake256", "sha3_256", "sha3_512", "shake128", "shake256",
  "x25519ScalarMult", "x25519PublicFromPrivate", "x25519KeyGen",
  "mlkem1024Encaps", "mlkem1024Decaps", "mlkem1024ValidateEk", "mlkem1024ValidateDk",
  "pihqcEncaps", "pihqcDecaps", "createAes256GcmContext", "PIVAULT_CONSTANTS",
  "pivaultKeyGen", "pivaultKeyGenFromSeed", "pivaultParsePub", "pivaultParseSec",
  "pivaultInspect", "pivaultEncrypt", "pivaultDecrypt",
  "formatSeedPaperKey", "parseSeedPaperKey", "isPassphraseWrappedSec",
  "wrapSecWithPassphrase", "unwrapSecWithPassphrase",
]);

const extSrc = wrapEsModule(readSite("pivault-v2-ext.js"), "PIVAULT_EXT", [
  "PIVAULT_V2_CONSTANTS", "pivaultEncryptWithPsk", "pivaultDecryptWithPsk",
]);

const pivault2Src = wrapEsModule(readSite("pivault2.js"), "PIVAULT2", [
  "SUITE_BITS", "KNOWN_SUITE_BITMASK", "PQ_KEM_BITMASK", "ALGORITHM_REGISTRY",
  "PIVAULT2_CONSTANTS", "ARGON2ID_PROFILES", "parseSuiteBitmap",
  "pivault2KeyGen", "pivault2KeyGenFromSeed", "pivault2ParsePub", "pivault2ParseSec",
  "pivault2ParseSeedPaperKey", "computeBlindedRecipientTag", "computePivault2Cmt4Tag",
  "pivault2Inspect", "pivault2Encrypt", "pivault2Decrypt",
  "isWrappedSecV1OrV2", "wrapSecV2", "unwrapSecV2",
  "isAnyWrappedSec", "containerRequiresPsk",
]);

const bneStoreSrc = wrapEsModule(readRoot("protocol/bne-store.mjs"), "BNE_STORE", [
  "HEX64_RE", "REF_NAME_RE", "MAX_CAS_OBJ_BYTES", "MAX_CAS_SNAP_BYTES",
  "isLoopbackHostname", "assertHttpsOrLoopback",
  "loadSha3_512", "contentAddressHex", "assertHex64", "assertRefName",
  "LocalDirStore", "HttpCasStore", "signAwsV4Request", "S3CompatibleStore", "openStore",
]);

const bneTreeSrc = wrapEsModule(readRoot("protocol/bne-tree.mjs"), "BNE_TREE", [
  "BNOB_MAGIC", "OBJ_KIND_FILE_CHUNK", "OBJ_KIND_DIR_MANIFEST", "OBJ_KIND_SNAP_META", "OBJ_KIND_FILE_INDEX",
  "FILE_CHUNK_SIZE", "PADME_MIN_BYTES", "HEX64_RE", "LEASE_ID_RE", "loadTreeDeps", "bytesToHex", "hexToBytes",
  "b64UrlEncode", "b64UrlDecode", "dualKdf32", "contentAddressHex", "canonicalJson",
  "assertVaultSegment", "normalizeVaultPath", "splitVaultPath", "joinVaultPath", "parentVaultPath", "baseNameVaultPath",
  "assertNoSymlinkPath", "writeFileSafeNoFollow",
  "guessMime", "parseTtlToSeconds", "formatVaultPaperSeed", "parseVaultPaperSeed",
  "deriveVaultIdentityFromSeed", "serializeVaultKey", "generateVaultKey", "recoverVaultKeyFromShares",
  "loadVaultKey", "packBnob", "unpackBnob", "sealObject", "openObject", "putFileObject", "getFileObject",
  "deriveDirKeys", "wrapChildWriteKey", "unwrapChildWriteKey", "writeDirManifest", "readDirManifest",
  "computeTreeHash", "deriveLeaseProposalKey", "createCommitSnapshot", "verifyAndReadSnapshot",
  "verifyVaultDag", "vaultLog", "verifyLeaseAuthBlock", "mintLease", "parseAndVerifyLease",
  "loadWritableTree", "createEmptyDirNode", "persistWritableTree", "applyMutationListToTree",
  "initVault", "listPath", "treeView", "readFile", "statPath", "searchFiles", "commitVaultMutations",
  "putFile", "makeDir", "removePath", "movePath", "copyPath", "restoreSnapshot", "addLocalPath", "addLocalPaths",
  "getRevocationState", "revokeLease", "rotateSubtreeKeys",
  "proposeWriteWithLease", "flattenReadableTree", "listProposals", "discardProposal", "acceptProposal",
  "inspectOfflineArchiveHeader", "exportSubtreeOffline", "extractOfflineArchive",
]);

const bneSyncSrc = wrapEsModule(readRoot("protocol/bne-sync.mjs"), "BNE_SYNC", [
  "buildConflictPath", "computeThreeWayTreeMerge", "syncVault",
]);

const bneWebDavSrc = wrapEsModule(readRoot("protocol/bne-webdav.mjs"), "BNE_WEBDAV", [
  "startWebDavMount",
]);

const vaultCliSrc = wrapEsModule(readRoot("scripts/vault-cli.mjs"), "VAULT_CLI", [
  "validateAiEndpointUrl", "runScopedVaultMcpServer", "runVaultCli",
]);

const EMBED_FILES = [
  "index.html",
  "styles.css",
  "views.css",
  "app.js",
  "guide.js",
  "files.js",
  "bravefs-browser.js",
  "seal-art.js",
  "seal-flow.js",
  "bne2.js",
  "argon2id.js",
  "x448.js",
  "xchacha20.js",
  "frodokem1344.js",
  "slh-dsa.js",
  "wasm-accel.js",
  "crypto-worker.js",
  "crypto-accel.wasm",
  "shamir.js",
  "safety-auth.js",
  "p2p.js",
  "open.js",
  "agents.js",
  "pq-drop.js",
  "qr.js",
  "offline-envelope.js",
  "crypto-engine.js",
  "pivault-v2-ext.js",
  "pivault2.js",
  "favicon.svg",
  "apple-touch-icon.png",
  "icon-192.png",
  "icon-512.png",
  "og.jpg",
  "manifest.webmanifest",
  "sw.js",
  "art-seeds.avif",
  "art-seeds-sm.avif",
  "art-seeds.webp",
  "art-seeds-dark.avif",
  "art-seeds-dark-sm.avif",
  "art-seeds-dark.webp",
  "robots.txt",
  ".well-known/security.txt",
  ".well-known/mcp/server-card.json",
  "_docs/BNE2-SPEC.md",
  "_docs/PIVAULT2-SPEC.md",
  "_docs/BRAVEFS-SPEC.md",
  "_docs/CRYPTO-AGILITY-REGISTRY.md",
  "_docs/bne2-pivault2-golden.json",
  "_docs/BraveNewProtocol.lean",
];
const embedMap = {};
for (const rel of EMBED_FILES) {
  const full = path.join(SITE_DIR, rel);
  if (fs.existsSync(full)) {
    embedMap[rel] = fs.readFileSync(full).toString("base64");
  }
}
function deterministicGzipStore(rawBuf) {
  // Pure RFC 1952 + RFC 1951 stored-block gzip: bit-for-bit identical across macOS, Linux, Windows, and zlib/zlib-ng.
  const MAX_BLK = 65535;
  const numBlocks = Math.max(1, Math.ceil(rawBuf.length / MAX_BLK));
  const out = Buffer.alloc(10 + rawBuf.length + numBlocks * 5 + 8);
  out.set([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff], 0);
  let inPos = 0, outPos = 10;
  for (let b = 0; b < numBlocks; b++) {
    const len = Math.min(MAX_BLK, rawBuf.length - inPos);
    out[outPos++] = b === numBlocks - 1 ? 1 : 0;
    out.writeUInt16LE(len, outPos); outPos += 2;
    out.writeUInt16LE((~len) & 0xffff, outPos); outPos += 2;
    if (len > 0) { rawBuf.copy(out, outPos, inPos, inPos + len); inPos += len; outPos += len; }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < rawBuf.length; i++) {
    crc ^= rawBuf[i];
    for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  out.writeUInt32LE((crc ^ 0xffffffff) >>> 0, outPos); outPos += 4;
  out.writeUInt32LE(rawBuf.length >>> 0, outPos);
  return out;
}
const embeddedGzB64 = deterministicGzipStore(Buffer.from(JSON.stringify(embedMap), "utf8")).toString("base64");

const coreSrc = fs.readFileSync(path.join(__dirname, "cli-core.mjs"), "utf8");

const out = `#!/usr/bin/env node
/**
 * brave-cli.mjs v2.0.5 (Single-File Zero-Dependency CLI + Local Server + Stdio MCP)
 * Pure Node.js stdlib only. Zero npm install. Zero external network calls on offline/local ops.
 */

import crypto from "node:crypto";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const EMBEDDED_SITE_GZ_B64 = ${JSON.stringify(embeddedGzB64)};

${bne2Src}

${argon2idSrc}

${x448Src}

${xchachaSrc}

${frodoSrc}

${slhSrc}

${shamirSrc}

${safetyAuthSrc}

${qrSrc}

${offlineEnvSrc}

${engineSrc}

${extSrc}

${pivault2Src}

${bneStoreSrc}

${bneTreeSrc}

${bneSyncSrc}

${bneWebDavSrc}

${vaultCliSrc}

globalThis.__BRAVE_NEW_OFFLINE_ENGINE__ = ENGINE;
globalThis.__BRAVE_NEW_BNE2__ = BNE2;
globalThis.__BRAVE_NEW_ARGON2ID__ = ARGON2ID;
globalThis.__BRAVE_NEW_X448__ = X448;
globalThis.__BRAVE_NEW_XCHACHA20__ = XCHACHA20;
globalThis.__BRAVE_NEW_FRODO1344__ = FRODO1344;
globalThis.__BRAVE_NEW_SLHDSA__ = SLHDSA;
globalThis.__BRAVE_NEW_SHAMIR__ = SHAMIR;
globalThis.__BRAVE_NEW_SAFETY_AUTH__ = SAFETY_AUTH;
globalThis.__BRAVE_NEW_PIVAULT2__ = PIVAULT2;
globalThis.__BRAVE_NEW_LEGACY_V1_EXT__ = PIVAULT_EXT;
globalThis.__BRAVE_NEW_BNE_STORE__ = BNE_STORE;
globalThis.__BRAVE_NEW_BNE_TREE__ = BNE_TREE;
globalThis.__BRAVE_NEW_BNE_SYNC__ = BNE_SYNC;
globalThis.__BRAVE_NEW_BNE_WEBDAV__ = BNE_WEBDAV;
globalThis.__BRAVE_NEW_VAULT_CLI__ = VAULT_CLI;

${coreSrc}
`;

fs.writeFileSync(OUT_PATH, out, { encoding: "utf8", mode: 0o755 });
console.log(`Built standalone zero-dep brave-cli.mjs (${Buffer.byteLength(out)} B) -> ${OUT_PATH}`);
