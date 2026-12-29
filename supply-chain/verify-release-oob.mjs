#!/usr/bin/env node
/**
 * brave.new Out-of-Band Release Verifier (Anti-Server-Swap Tool)
 *
 * Cross-checks the live origin's /.well-known/integrity.json release root against
 * independent out-of-band trust anchors so a silent server or CDN JS swap is
 * detected immediately:
 *   1. --url https://brave.new         Live origin integrity.json (plus --check-assets)
 *   2. --dns                           Cloudflare & Google DNS-over-HTTPS query for
 *                                      _release.brave.new TXT (with DNSSEC AD check)
 *   3. --github jonashertner/brave-new GitHub Release RELEASE-MANIFEST.json cross-check
 *   4. --manifest <file>               Local RELEASE-MANIFEST.json baseline check
 *
 * Zero external npm dependencies. Works on Node 20+.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { computeReleaseRootFromIntegrity } from './release-manifest.mjs';

const HEX64_RE = /^[0-9a-f]{64}$/;

/**
 * Parses a DNSSEC TXT record of the form:
 *   v=bne1; release=1.0.0; sha256=<64-hex>; repo=jonashertner/brave-new
 */
export function parseDnsTxtRecord(rawTxt) {
  // Strip wrapping quotes and RFC 1035 multi-string TXT chunk quotes
  const unquoted = String(rawTxt || '')
    .trim()
    .replace(/^"/, '')
    .replace(/"$/, '')
    .replace(/"\s+"/g, '');

  const fields = {};
  for (const part of unquoted.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim().toLowerCase();
    const v = trimmed.slice(eq + 1).trim();
    fields[k] = v;
  }
  if (fields.v !== 'bne1') return null;
  if (!fields.sha256 || !HEX64_RE.test(fields.sha256.toLowerCase())) {
    throw new Error(`Malformed _release TXT record: invalid sha256 '${fields.sha256 || ''}'`);
  }
  return {
    version: fields.v,
    release: fields.release || '',
    sha256: fields.sha256.toLowerCase(),
    repo: fields.repo || '',
    raw: unquoted,
  };
}

/**
 * Queries both Cloudflare and Google DNS-over-HTTPS JSON APIs for _release.<host> TXT.
 * When expectedRoot is supplied, compares DNS answers against it BEFORE reporting agreement.
 */
export async function queryDnsTxtDoh(dnsHost = '_release.brave.new', fetchImpl = globalThis.fetch, expectedRoot = null) {
  const endpoints = [
    {
      provider: 'cloudflare-doh',
      url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(dnsHost)}&type=TXT&do=1`,
    },
    {
      provider: 'google-doh',
      url: `https://dns.google/resolve?name=${encodeURIComponent(dnsHost)}&type=TXT&do=1`,
    },
  ];

  const results = [];
  for (const ep of endpoints) {
    const res = await fetchImpl(ep.url, {
      headers: { Accept: 'application/dns-json' },
    });
    if (!res.ok) {
      throw new Error(`${ep.provider} HTTP ${res.status} querying ${dnsHost}`);
    }
    const json = await res.json();
    const answers = Array.isArray(json.Answer) ? json.Answer : [];
    const parsedRecords = [];
    for (const ans of answers) {
      if (ans.type === 16 && typeof ans.data === 'string') {
        const parsed = parseDnsTxtRecord(ans.data);
        if (parsed) parsedRecords.push(parsed);
      }
    }
    results.push({
      provider: ep.provider,
      status: json.Status,
      dnssecValidatedAD: Boolean(json.AD),
      records: parsedRecords,
    });
  }

  const found = results.filter((r) => r.records.length > 0);
  if (found.length === 0) {
    return { ok: false, state: 'unpublished', dnsHost, reason: `No v=bne1 TXT record published at ${dnsHost}`, resolvers: results };
  }

  // Ensure every resolver returning a record agrees on sha256
  const roots = new Set(found.flatMap(r => r.records.map(record => record.sha256)));
  if (roots.size !== 1) {
    return {
      ok: false,
      state: 'mismatch',
      dnsHost,
      reason: `Split-view DNS mismatch across DoH resolvers: ${Array.from(roots).join(', ')}`,
      resolvers: results,
    };
  }

  const dnsSha = found[0].records[0].sha256;
  const adAll = results.every((r) => r.dnssecValidatedAD);
  const allCleanSingle = results.every((r) => r.status === 0 && r.records.length === 1);
  if (expectedRoot && HEX64_RE.test(String(expectedRoot).toLowerCase())) {
    const ref = String(expectedRoot).toLowerCase();
    if (dnsSha !== ref) {
      return {
        ok: false,
        state: 'mismatch',
        dnsHost,
        record: found[0].records[0],
        dnssecValidatedAny: found.some((r) => r.dnssecValidatedAD),
        dnssecValidatedAll: adAll,
        reason: `OUT-OF-BAND RELEASE ROOT MISMATCH: DNS ${dnsHost} (${dnsSha.slice(0, 16)}) != expected (${ref.slice(0, 16)})${adAll ? '' : '; DNS authentication is also unconfirmed.'}`,
        resolvers: results,
      };
    }
  }

  if (!results.every(r => r.status === 0 && r.dnssecValidatedAD && r.records.length === 1)) {
    return {
      ok: false,
      state: 'unconfirmed',
      dnsHost,
      record: found[0].records[0],
      dnssecValidatedAny: found.some((r) => r.dnssecValidatedAD),
      dnssecValidatedAll: adAll,
      reason: allCleanSingle
        ? 'The release hashes match. DNS authentication is unconfirmed.'
        : 'DNSSEC unconfirmed. Both resolvers must authenticate one matching release record.',
      resolvers: results,
    };
  }
  return {
    ok: true,
    state: 'verified',
    dnsHost,
    record: found[0].records[0],
    dnssecValidatedAny: found.some((r) => r.dnssecValidatedAD),
    dnssecValidatedAll: adAll,
    resolvers: results,
  };
}

/**
 * Fetches live /.well-known/integrity.json and optionally verifies every asset byte-for-byte.
 */
export async function fetchOriginRelease(baseUrl, { checkAssets = false, fetchImpl = globalThis.fetch } = {}) {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const intUrl = `${cleanBase}/.well-known/integrity.json`;
  const res = await fetchImpl(intUrl, { headers: { 'Cache-Control': 'no-cache' } });
  if (!res.ok) {
    throw new Error(`Failed to fetch ${intUrl}: HTTP ${res.status}`);
  }
  const rawBytes = new Uint8Array(await res.arrayBuffer());
  const integrityObj = JSON.parse(new TextDecoder().decode(rawBytes));
  const computed = computeReleaseRootFromIntegrity(integrityObj);

  const assetMismatches = [];
  let assetsChecked = 0;
  if (checkAssets) {
    for (const [assetPath, meta] of Object.entries(computed.sortedFiles)) {
      const aRes = await fetchImpl(`${cleanBase}${assetPath}`, { headers: { 'Cache-Control': 'no-cache' } });
      if (!aRes.ok) {
        assetMismatches.push({ path: assetPath, reason: `HTTP ${aRes.status}` });
        continue;
      }
      const bytes = new Uint8Array(await aRes.arrayBuffer());
      const actualSha = crypto.createHash('sha256').update(bytes).digest('hex');
      assetsChecked++;
      if (actualSha !== meta.sha256 || bytes.byteLength !== meta.bytes) {
        assetMismatches.push({
          path: assetPath,
          expectedSha256: meta.sha256,
          actualSha256: actualSha,
          expectedBytes: meta.bytes,
          actualBytes: bytes.byteLength,
        });
      }
    }
  }

  return {
    url: cleanBase,
    releaseRoot: computed.releaseRoot,
    fileCount: computed.fileCount,
    integrityJsonSha256: crypto.createHash('sha256').update(rawBytes).digest('hex'),
    assetsChecked,
    assetMismatches,
  };
}

/**
 * Fetches RELEASE-MANIFEST.json from GitHub Releases for repo (owner/name) and verifies its internal root.
 */
export async function fetchGithubReleaseManifest(
  repo,
  { tag = null, fetchImpl = globalThis.fetch } = {}
) {
  const apiUrl = tag
    ? `https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(tag)}`
    : `https://api.github.com/repos/${repo}/releases/latest`;
  const res = await fetchImpl(apiUrl, {
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'brave-new-oob-verifier/1.0.0',
    },
  });
  if (!res.ok) {
    throw new Error(`GitHub API ${apiUrl} returned HTTP ${res.status}`);
  }
  const releaseJson = await res.json();
  const assets = Array.isArray(releaseJson.assets) ? releaseJson.assets : [];
  const manifestAsset = assets.find((a) => a.name === 'RELEASE-MANIFEST.json');
  if (!manifestAsset || !manifestAsset.browser_download_url) {
    throw new Error(`GitHub release '${releaseJson.tag_name || 'latest'}' does not contain RELEASE-MANIFEST.json`);
  }
  const mRes = await fetchImpl(manifestAsset.browser_download_url, {
    headers: { 'User-Agent': 'brave-new-oob-verifier/1.0.1' },
  });
  if (!mRes.ok) {
    throw new Error(`Failed downloading RELEASE-MANIFEST.json from GitHub: HTTP ${mRes.status}`);
  }
  const manifest = await mRes.json();
  const recomputed = computeReleaseRootFromIntegrity({ files: manifest.files });
  if (recomputed.releaseRoot !== manifest.releaseRoot) {
    throw new Error(
      `GitHub RELEASE-MANIFEST.json self-check failed: declared ${manifest.releaseRoot}, computed ${recomputed.releaseRoot}`
    );
  }
  return {
    repo,
    tagName: releaseJson.tag_name,
    publishedAt: releaseJson.published_at,
    releaseRoot: manifest.releaseRoot,
    fileCount: recomputed.fileCount,
    dnsTxtRecord: manifest.dnsTxtRecord,
  };
}

/**
 * Verifies a local RELEASE-MANIFEST.json file and optionally cross-checks an integrity.json file.
 */
export function verifyLocalManifest(manifestPath, integrityPath = null) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const recomputed = computeReleaseRootFromIntegrity({ files: manifest.files });
  if (recomputed.releaseRoot !== manifest.releaseRoot) {
    throw new Error(
      `Local manifest root mismatch: declared ${manifest.releaseRoot}, computed ${recomputed.releaseRoot}`
    );
  }
  const parsedTxt = parseDnsTxtRecord(manifest.dnsTxtRecord);
  if (!parsedTxt || parsedTxt.sha256 !== manifest.releaseRoot) {
    throw new Error('Local manifest dnsTxtRecord sha256 does not match releaseRoot');
  }
  if (integrityPath) {
    const rawInt = fs.readFileSync(integrityPath);
    const intObj = JSON.parse(rawInt.toString('utf8'));
    const intRoot = computeReleaseRootFromIntegrity(intObj).releaseRoot;
    if (intRoot !== manifest.releaseRoot) {
      throw new Error(`integrity.json root (${intRoot}) != manifest root (${manifest.releaseRoot})`);
    }
  }
  return {
    manifestPath,
    release: manifest.release,
    releaseRoot: manifest.releaseRoot,
    fileCount: recomputed.fileCount,
    dnsTxtRecord: manifest.dnsTxtRecord,
  };
}

function parseCliArgs(argv) {
  const opts = {
    url: null,
    dns: false,
    dnsHost: null,
    github: null,
    tag: null,
    manifest: null,
    integrity: null,
    checkAssets: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--url') opts.url = argv[++i];
    else if (a === '--dns') opts.dns = true;
    else if (a === '--dns-host') opts.dnsHost = argv[++i];
    else if (a === '--github') opts.github = argv[++i];
    else if (a === '--tag') opts.tag = argv[++i];
    else if (a === '--manifest') opts.manifest = path.resolve(argv[++i]);
    else if (a === '--integrity') opts.integrity = path.resolve(argv[++i]);
    else if (a === '--check-assets') opts.checkAssets = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--help' || a === '-h') {
      console.log(
        'Usage: node verify-release-oob.mjs [--url https://brave.new] [--check-assets] [--dns] [--dns-host _release.brave.new] [--github jonashertner/brave-new] [--tag v1.0.0] [--manifest RELEASE-MANIFEST.json] [--integrity integrity.json]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (!opts.url && !opts.dns && !opts.github && !opts.manifest) {
    throw new Error('Provide at least one anchor: --url, --dns, --github, or --manifest');
  }

  const anchors = [];
  const report = { ok: true, anchors: {}, mismatches: [] };

  if (opts.manifest) {
    const local = verifyLocalManifest(opts.manifest, opts.integrity);
    report.anchors.localManifest = local;
    anchors.push({ name: 'local-manifest', sha256: local.releaseRoot });
  }

  if (opts.url) {
    const origin = await fetchOriginRelease(opts.url, { checkAssets: opts.checkAssets });
    report.anchors.origin = origin;
    anchors.push({ name: `origin(${opts.url})`, sha256: origin.releaseRoot });
    if (origin.assetMismatches.length > 0) {
      report.ok = false;
      report.mismatches.push(`Origin asset hash mismatch on ${origin.assetMismatches.length} file(s)`);
    }
  }

  if (opts.dns) {
    const hostFromUrl = opts.url ? `_release.${new URL(opts.url).hostname}` : '_release.brave.new';
    const dnsHost = opts.dnsHost || hostFromUrl;
    const expectedRoot = anchors.length ? anchors[0].sha256 : null;
    const dnsRes = await queryDnsTxtDoh(dnsHost, globalThis.fetch, expectedRoot);
    report.anchors.dns = dnsRes;
    if (!dnsRes.ok) {
      report.ok = false;
      report.mismatches.push(dnsRes.reason);
    } else {
      anchors.push({ name: `dns(${dnsHost})`, sha256: dnsRes.record.sha256 });
    }
  }

  if (opts.github) {
    const ghRes = await fetchGithubReleaseManifest(opts.github, { tag: opts.tag });
    report.anchors.github = ghRes;
    anchors.push({ name: `github(${opts.github})`, sha256: ghRes.releaseRoot });
  }

  const uniqueRoots = new Set(anchors.map((a) => a.sha256));
  if (uniqueRoots.size > 1) {
    report.ok = false;
    report.mismatches.push(
      `OUT-OF-BAND RELEASE ROOT MISMATCH (POSSIBLE SERVER SWAP): ` +
        anchors.map((a) => `${a.name}=${a.sha256}`).join(' vs ')
    );
  }

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    for (const a of anchors) {
      console.log(`  [ANCHOR] ${a.name}: ${a.sha256}`);
    }
    if (report.ok) {
      console.log(`[VERIFIED] All ${anchors.length} trust anchor(s) agree on SHA-256 release root.`);
    } else {
      for (const m of report.mismatches) console.error(`[ALERT] ${m}`);
    }
  }

  process.exit(report.ok ? 0 : 4);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(`[ERROR] ${err.message}`);
    process.exit(2);
  });
}
