#!/usr/bin/env node
/**
 * brave.new Out-of-Band Supply-Chain Release Manifest Generator
 *
 * Computes the deterministic SHA-256 release root over sorted
 * site/.well-known/integrity.json entries, emits the exact _release.brave.new
 * DNSSEC TXT record, and writes a reproducible RELEASE-MANIFEST.json.
 *
 * Usage:
 *   node supply-chain/release-manifest.mjs \
 *     [--integrity <path/to/integrity.json>] \
 *     [--release 1.0.0] \
 *     [--repo jonashertner/brave-new] \
 *     [--out supply-chain/RELEASE-MANIFEST.json]
 *
 * Zero external npm dependencies.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HEX64_RE = /^[0-9a-f]{64}$/;

/**
 * Canonical deterministic release root algorithm (brave.new/release-root/v1):
 *   1. Sort all file paths in integrity.files strictly by UTF-8 / ASCII code point.
 *   2. Construct canonical UTF-8 lines:
 *        "brave.new/release-root/v1\n"
 *        + for each path p: "<sha256_hex>  <bytes>  <p>\n"
 *   3. Return lowercase hex SHA-256(canonicalLines).
 */
export function computeReleaseRootFromIntegrity(integrityObj) {
  if (!integrityObj || typeof integrityObj !== 'object' || !integrityObj.files || typeof integrityObj.files !== 'object') {
    throw new Error('Invalid integrity.json: missing files object');
  }
  const sortedPaths = Object.keys(integrityObj.files).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (sortedPaths.length === 0) {
    throw new Error('Invalid integrity.json: files map is empty');
  }

  const lines = ['brave.new/release-root/v1'];
  const sortedFiles = {};
  for (const p of sortedPaths) {
    const entry = integrityObj.files[p];
    if (!entry || typeof entry.sha256 !== 'string' || !HEX64_RE.test(entry.sha256.toLowerCase())) {
      throw new Error(`Invalid sha256 digest for '${p}'`);
    }
    if (!Number.isSafeInteger(entry.bytes) || entry.bytes < 0) {
      throw new Error(`Invalid byte length for '${p}'`);
    }
    const sha256 = entry.sha256.toLowerCase();
    lines.push(`${sha256}  ${entry.bytes}  ${p}`);
    sortedFiles[p] = {
      bytes: entry.bytes,
      sha256,
      ...(typeof entry.sri === 'string' ? { sri: entry.sri } : {}),
    };
  }

  const canonicalTranscript = lines.join('\n') + '\n';
  const releaseRoot = crypto.createHash('sha256').update(canonicalTranscript, 'utf8').digest('hex');
  return {
    releaseRoot,
    canonicalTranscript,
    sortedFiles,
    fileCount: sortedPaths.length,
  };
}

export function formatDnsTxtRecord({ release = '1.0.0', releaseRoot, repo = 'jonashertner/brave-new' }) {
  if (!HEX64_RE.test(releaseRoot)) {
    throw new Error(`Invalid releaseRoot hex: ${releaseRoot}`);
  }
  return `v=bne1; release=${release}; sha256=${releaseRoot}; repo=${repo}`;
}

export function buildReleaseManifest({
  integrityPath,
  release = '1.0.0',
  repo = 'jonashertner/brave-new',
  dnsTxtHost = '_release.brave.new',
}) {
  const rawBytes = fs.readFileSync(integrityPath);
  const integrityObj = JSON.parse(rawBytes.toString('utf8'));
  const integrityJsonSha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');
  const { releaseRoot, sortedFiles, fileCount } = computeReleaseRootFromIntegrity(integrityObj);
  const dnsTxtRecord = formatDnsTxtRecord({ release, releaseRoot, repo });
  const releaseSeal = `SEAL #${releaseRoot.slice(0, 4).toUpperCase()}·${releaseRoot.slice(4, 8).toUpperCase()}`;

  return {
    schema: 'brave.new/release-manifest/v1',
    rootAlgorithm: 'brave.new/release-root/v1',
    hashAlgorithm: 'SHA-256',
    release,
    repo,
    releaseRoot,
    releaseSeal,
    integritySchema: integrityObj.schema || 'unknown',
    integrityJsonSha256,
    fileCount,
    dnsTxtHost,
    dnsTxtRecord,
    canonicalRule:
      'SHA-256("brave.new/release-root/v1\\n" + sorted_paths.map(p => `${sha256}  ${bytes}  ${p}\\n`).join(""))',
    files: sortedFiles,
  };
}

function resolveDefaultIntegrityPath() {
  const candidate = path.resolve(__dirname, '../site/.well-known/integrity.json');
  if (fs.existsSync(candidate)) return candidate;
  throw new Error('Could not auto-locate site/.well-known/integrity.json; pass --integrity <path>');
}

function parseArgs(argv) {
  const opts = {
    integrity: null,
    release: '1.0.0',
    repo: 'jonashertner/brave-new',
    out: path.join(__dirname, 'RELEASE-MANIFEST.json'),
    dnsHost: '_release.brave.new',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--integrity') opts.integrity = path.resolve(argv[++i]);
    else if (a === '--release') opts.release = argv[++i];
    else if (a === '--repo') opts.repo = argv[++i];
    else if (a === '--out') opts.out = path.resolve(argv[++i]);
    else if (a === '--dns-host') opts.dnsHost = argv[++i];
    else if (a === '--help' || a === '-h') {
      console.log(
        'Usage: node release-manifest.mjs [--integrity <path>] [--release 1.0.0] [--repo jonashertner/brave-new] [--out <path>]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!opts.integrity) opts.integrity = resolveDefaultIntegrityPath();
  return opts;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const opts = parseArgs(process.argv.slice(2));
  const manifest = buildReleaseManifest({
    integrityPath: opts.integrity,
    release: opts.release,
    repo: opts.repo,
    dnsTxtHost: opts.dnsHost,
  });

  fs.mkdirSync(path.dirname(opts.out), { recursive: true });
  fs.writeFileSync(opts.out, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  console.log(`Release manifest written -> ${opts.out}`);
  console.log(`Source integrity.json    : ${opts.integrity}`);
  console.log(`Tracked files            : ${manifest.fileCount}`);
  console.log(`Deterministic SHA-256    : ${manifest.releaseRoot}`);
  console.log(`Release Seal             : ${manifest.releaseSeal}`);
  console.log(`DNSSEC TXT Host          : ${manifest.dnsTxtHost}`);
  console.log(`DNSSEC TXT Record        : ${manifest.dnsTxtRecord}`);
}
