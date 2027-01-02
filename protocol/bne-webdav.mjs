/**
 * brave.fs Stage 2: Native Zero-Kext Localhost WebDAV Virtual Mount (RFC 4918)
 *
 * Security invariants:
 *   - Binds STRICTLY to 127.0.0.1 loopback (rejects any non-loopback host!).
 *   - DNS rebinding guard: EVERY request rejects any Host header not strictly
 *     127.0.0.1 / 127.0.0.1:<port> / localhost / localhost:<port> (and any
 *     cross-origin Origin header) with HTTP 403 BEFORE authentication!
 *   - Requires constant-time ephemeral CSPRNG Basic or Bearer auth on EVERY request (401 otherwise).
 *   - Enforces strict request body caps (PUT & XML methods) and rejects XXE / DTD / deeply nested XML!
 *   - Serializes ALL mutating check-then-act operations through an internal async mutex.
 *   - Zero plaintext temp files on disk: decrypts directly in RAM and encrypts directly from RAM.
 *   - Full vault key mode commits signed BNE-SNAP snapshots on write (or runs read-only with --ro).
 *   - Scoped BNE-LEASE mode serves ONLY the leased subtree, enforcing TTL expiry on EVERY request
 *     (ro lease rejects writes with 403; propose-rw lease stages signed proposals without mutating main).
 */

import crypto from "node:crypto";
import http from "node:http";

const DEFAULT_MAX_UPLOAD_BYTES = 64 * 1024 * 1024; // 64 MiB default RAM cap per PUT
const MAX_XML_BODY_BYTES = 64 * 1024; // 64 KiB cap for PROPFIND / LOCK / PROPPATCH XML
const MAX_XML_NESTING_DEPTH = 32;
const MAX_LOCKS = 1024;
const LOCK_TTL_MS = 600_000;

let cachedTreeMod = null;
async function loadTreeMod() {
  if (cachedTreeMod) return cachedTreeMod;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_BNE_TREE__) {
    cachedTreeMod = globalThis.__BRAVE_NEW_BNE_TREE__;
    return cachedTreeMod;
  }
  cachedTreeMod = await import("./bne-tree.mjs");
  return cachedTreeMod;
}

function httpError(status, message) {
  const err = new Error(message);
  err.httpStatus = status;
  return err;
}

function xmlEscape(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function encodeHrefPath(vaultRelPath, isDir = false) {
  const segs = String(vaultRelPath || "/")
    .split("/")
    .filter(Boolean)
    .map((s) => encodeURIComponent(s));
  if (segs.length === 0) return "/";
  return "/" + segs.join("/") + (isDir ? "/" : "");
}

/**
 * Validates and decodes raw HTTP request path BEFORE URL dot-segment collapsing,
 * blocking `..`, `.`, `//`, backslashes, percent-encoded slashes/dots/NULs, and control chars.
 */
function parseAndValidateRawPath(rawUrlOrPath) {
  const rawStr = String(rawUrlOrPath || "/");
  // Strip query/fragment portion if present
  const qIdx = rawStr.search(/[?#]/);
  let rawPath = qIdx >= 0 ? rawStr.slice(0, qIdx) : rawStr;
  if (!rawPath.startsWith("/")) {
    throw httpError(400, "Invalid request target");
  }
  if (/[\x00-\x1f\x7f]/.test(rawPath) || rawPath.includes("\\")) {
    throw httpError(400, "Invalid control character or backslash in path");
  }
  if (rawPath.includes("//")) {
    throw httpError(400, "Double slash forbidden in path");
  }
  if (rawPath === "/") return "/";
  const trimmed = rawPath.endsWith("/") ? rawPath.slice(1, -1) : rawPath.slice(1);
  if (!trimmed) return "/";
  const rawSegs = trimmed.split("/");
  const decoded = [];
  for (const seg of rawSegs) {
    if (!seg) throw httpError(400, "Empty path segment forbidden");
    if (seg === "." || seg === "..") {
      throw httpError(400, "Path traversal segment forbidden");
    }
    let dec;
    try {
      dec = decodeURIComponent(seg);
    } catch {
      throw httpError(400, "Malformed percent-encoded URI path");
    }
    if (
      dec === "." ||
      dec === ".." ||
      dec.includes("/") ||
      dec.includes("\\") ||
      dec.includes("\0") ||
      /[\x00-\x1f\x7f]/.test(dec) ||
      /^[A-Za-z]:/.test(dec) ||
      dec.length > 255
    ) {
      throw httpError(400, "Forbidden path segment");
    }
    decoded.push(dec);
  }
  return "/" + decoded.join("/");
}

function ctStrEq(a, b) {
  const ha = crypto.createHash("sha256").update(String(a ?? ""), "utf8").digest();
  const hb = crypto.createHash("sha256").update(String(b ?? ""), "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

function isAllowedLocalHost(hostHeader, port) {
  const h = String(hostHeader || "").trim().toLowerCase();
  if (!h) return false;
  return (
    h === "127.0.0.1" ||
    h === `127.0.0.1:${port}` ||
    h === "localhost" ||
    h === `localhost:${port}`
  );
}

function isAllowedOrigin(originHeader, port) {
  if (!originHeader) return true;
  const o = String(originHeader).trim().toLowerCase();
  return (
    o === "http://127.0.0.1" ||
    o === `http://127.0.0.1:${port}` ||
    o === "http://localhost" ||
    o === `http://localhost:${port}`
  );
}

function readReqBody(req, maxBytes) {
  const clRaw = req.headers["content-length"];
  if (clRaw !== undefined) {
    const cl = Number(clRaw);
    if (!Number.isFinite(cl) || cl < 0) {
      return Promise.resolve({ error: "Invalid Content-Length", status: 400 });
    }
    if (cl > maxBytes) {
      req.resume();
      return Promise.resolve({ error: "Payload too large", status: 413 });
    }
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let done = false;
    req.on("data", (chunk) => {
      if (done) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        done = true;
        req.resume();
        resolve({ error: "Payload too large", status: 413 });
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!done) {
        done = true;
        resolve({ bytes: new Uint8Array(Buffer.concat(chunks, total)) });
      }
    });
    req.on("error", (err) => {
      if (!done) { done = true; reject(err); }
    });
  });
}

function checkXmlSafety(xmlText) {
  if (xmlText.includes("\0")) {
    throw httpError(400, "Malformed XML: NUL byte forbidden");
  }
  if (/<!(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b/i.test(xmlText)) {
    throw httpError(400, "Security refusal: XML DOCTYPE/ENTITY declarations forbidden");
  }
  // Track element nesting depth to block billion-laughs / deeply nested XML DoS
  const stripped = xmlText.replace(/<!--[\s\S]*?-->/g, "").replace(/<\?[\s\S]*?\?>/g, "");
  const tagRx = /<\s*(\/?)\s*([A-Za-z_][\w:.-]*)(?:[^<>]*?)(\/?)\s*>/g;
  let depth = 0;
  let m;
  while ((m = tagRx.exec(stripped)) !== null) {
    const isClose = m[1] === "/";
    const isSelfClose = m[3] === "/";
    if (isClose) {
      depth--;
      if (depth < 0) throw httpError(400, "Malformed XML: unbalanced closing tag");
    } else if (!isSelfClose) {
      depth++;
      if (depth > MAX_XML_NESTING_DEPTH) {
        throw httpError(400, `XML nesting depth exceeds maximum (${MAX_XML_NESTING_DEPTH})`);
      }
    }
  }
}

async function readAndValidateXmlBody(req, maxBytes = MAX_XML_BODY_BYTES) {
  const read = await readReqBody(req, maxBytes);
  if ("error" in read) throw httpError(read.status || 413, read.error);
  if (read.bytes.byteLength === 0) return "";
  const text = Buffer.from(read.bytes).toString("utf8");
  checkXmlSafety(text);
  return text;
}

function parsePropfindRequestedProps(xmlText) {
  if (!xmlText || !xmlText.trim()) return null; // empty body == allprop per RFC 4918
  const stripped = xmlText.replace(/<!--[\s\S]*?-->/g, "").replace(/<\?[\s\S]*?\?>/g, "");
  if (/<\s*(?:[A-Za-z_][\w.-]*:)?allprop\b/i.test(stripped)) return null;
  const propBlock = /<\s*(?:[A-Za-z_][\w.-]*:)?prop\b[^>]*>([\s\S]*?)<\s*\/\s*(?:[A-Za-z_][\w.-]*:)?prop\s*>/i.exec(stripped);
  if (!propBlock) return null;
  const names = [];
  const seen = new Set();
  const childRx = /<\s*(?:([A-Za-z_][\w.-]*):)?([A-Za-z_][\w.-]*)\b[^>]*\/?\s*>/g;
  let m;
  while ((m = childRx.exec(propBlock[1])) !== null) {
    const local = m[2].toLowerCase();
    if (!seen.has(local)) {
      seen.add(local);
      names.push(local);
    }
  }
  return names.length ? names : null;
}

function buildPropResponseXml(href, displayName, entry, requestedProps = null) {
  const isDir = entry.kind === "dir";
  const mtimeDate = new Date(entry.mtime || Date.now()).toUTCString();
  const etag = `"${xmlEscape(entry.objId || "root")}"`;
  const contentType = isDir ? "httpd/unix-directory" : xmlEscape(entry.mime || "application/octet-stream");
  const supported = {
    displayname: `<D:displayname>${xmlEscape(displayName)}</D:displayname>`,
    resourcetype: isDir ? "<D:resourcetype><D:collection/></D:resourcetype>" : "<D:resourcetype/>",
    getlastmodified: `<D:getlastmodified>${xmlEscape(mtimeDate)}</D:getlastmodified>`,
    getetag: `<D:getetag>${etag}</D:getetag>`,
    getcontenttype: `<D:getcontenttype>${contentType}</D:getcontenttype>`,
    ...(isDir ? {} : { getcontentlength: `<D:getcontentlength>${Number(entry.size || 0)}</D:getcontentlength>` }),
  };

  if (!requestedProps) {
    return [
      "<D:response>",
      `  <D:href>${xmlEscape(href)}</D:href>`,
      "  <D:propstat>",
      "    <D:prop>",
      ...Object.values(supported).map((line) => `      ${line}`),
      "    </D:prop>",
      "    <D:status>HTTP/1.1 200 OK</D:status>",
      "  </D:propstat>",
      "</D:response>",
    ].join("\n");
  }

  const found = [];
  const missing = [];
  for (const propName of requestedProps) {
    if (Object.prototype.hasOwnProperty.call(supported, propName)) {
      found.push(`      ${supported[propName]}`);
    } else if (/^[a-z_][a-z0-9._-]*$/i.test(propName)) {
      missing.push(`      <D:${propName}/>`);
    }
  }
  const parts = ["<D:response>", `  <D:href>${xmlEscape(href)}</D:href>`];
  if (found.length) {
    parts.push("  <D:propstat>", "    <D:prop>", ...found, "    </D:prop>", "    <D:status>HTTP/1.1 200 OK</D:status>", "  </D:propstat>");
  }
  if (missing.length) {
    parts.push("  <D:propstat>", "    <D:prop>", ...missing, "    </D:prop>", "    <D:status>HTTP/1.1 404 Not Found</D:status>", "  </D:propstat>");
  }
  parts.push("</D:response>");
  return parts.join("\n");
}

function buildMultistatusXml(responses) {
  return `<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:">\n${responses.join("\n")}\n</D:multistatus>\n`;
}

function sanitizeHttpErrorMessage(err) {
  const raw = err instanceof Error ? err.message : String(err || "Internal error");
  if (/ENOENT|EACCES|EPERM|EISDIR|ENOTDIR|\/Users\/|\/home\/|\/var\/|\/tmp\/|[A-Za-z]:\\/.test(raw)) {
    return "Storage operation error";
  }
  return raw.slice(0, 256);
}

function classifyErrorStatus(err) {
  if (typeof err?.httpStatus === "number") return err.httpStatus;
  const msg = String(err?.message || "");
  if (/Access denied|outside leased subtree|expired|read-only|Cannot move(?:\/copy)?(?: vault)? root|Cannot remove(?: vault)? root/i.test(msg)) return 403;
  if (/Invalid vault path|traversal|Malformed|Forbidden|Windows drive|double slash|control char/i.test(msg)) return 400;
  if (/Not found|Path not found|Source not found/i.test(msg)) return 404;
  if (/already exists|Cannot overwrite (?:directory|folder|file)|not a directory|not a folder|not empty|into itself/i.test(msg)) return 409;
  return 500;
}

export async function startWebDavMount({
  store,
  vaultKey = null,
  leaseCtx = null,
  host = "127.0.0.1",
  port = 0,
  readOnly = false,
  deviceId = "webdav",
  sigMode = null,
  username: rawUsername = "bravefs",
  authToken = null,
  maxUploadBytes = DEFAULT_MAX_UPLOAD_BYTES,
} = {}) {
  if (host !== "127.0.0.1") {
    throw new Error(`Security refusal: WebDAV mount must bind strictly to 127.0.0.1 (got ${host})`);
  }
  const authCtx = leaseCtx || vaultKey;
  if (!authCtx) throw new Error("Either vaultKey or leaseCtx is required for WebDAV mount");

  const treeMod = await loadTreeMod();
  const effectiveReadOnly = Boolean(readOnly) || (authCtx.kind === "lease" && authCtx.mode !== "propose-rw");
  const username = String(rawUsername || "bravefs");
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(username)) {
    throw new Error("Invalid WebDAV username: use 1..64 ASCII letters, digits, '.', '_' or '-'");
  }
  let token;
  if (authToken !== null && authToken !== undefined && authToken !== "") {
    token = String(authToken);
    if (token.length < 12 || /[\x00-\x20\x7f:@'"]/.test(token)) {
      throw new Error("Invalid WebDAV authToken: must be at least 12 characters with no whitespace, quotes, ':', or '@'");
    }
  } else {
    token = crypto.randomBytes(24).toString("base64url");
  }
  const expectedBasic = Buffer.from(`${username}:${token}`, "utf8").toString("base64");
  const locks = new Map();
  let actualPort = Number(port) || 0;

  // Serialize ALL mutating check-then-act operations to prevent concurrent snapshot races
  let writeChain = Promise.resolve();
  const runWrite = (fn) => {
    const next = writeChain.then(fn, fn);
    writeChain = next.catch(() => {});
    return next;
  };

  function sweepLocks() {
    const now = Date.now();
    for (const [k, v] of locks.entries()) {
      if (now - v.createdAt > LOCK_TTL_MS) locks.delete(k);
    }
    if (locks.size >= MAX_LOCKS) {
      const oldest = locks.keys().next().value;
      if (oldest) locks.delete(oldest);
    }
  }

  function checkAuth(req) {
    const header = String(req.headers.authorization || "").trim();
    if (!header) return false;
    const mBearer = /^Bearer\s+(.+)$/i.exec(header);
    if (mBearer) return ctStrEq(mBearer[1].trim(), token);
    const mBasic = /^Basic\s+(.+)$/i.exec(header);
    if (mBasic) return ctStrEq(mBasic[1].trim(), expectedBasic);
    return false;
  }

  function mapMountPathToVaultPath(reqPath) {
    const clean = treeMod.normalizeVaultPath(reqPath);
    if (authCtx.kind === "lease") {
      const scope = treeMod.normalizeVaultPath(authCtx.subtreePath);
      if (scope === "/") return clean;
      return clean === "/" ? scope : treeMod.joinVaultPath(scope, clean);
    }
    return clean;
  }

  async function applyWrite(mutations, note) {
    if (effectiveReadOnly) {
      throw httpError(403, "Mount is read-only");
    }
    if (authCtx.kind === "lease") {
      return treeMod.proposeWriteWithLease(store, authCtx, mutations, { authorNote: note });
    }
    return treeMod.commitVaultMutations(store, authCtx, mutations, {
      deviceId,
      authorNote: note,
      sigMode,
    });
  }

  const server = http.createServer(async (req, res) => {
    const baseHeaders = {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "DAV": "1, 2",
      "MS-Author-Via": "DAV",
    };

    try {
      // 1. MANDATORY DNS Rebinding & Cross-Origin Guard BEFORE auth!
      if (!isAllowedLocalHost(req.headers.host, actualPort)) {
        res.writeHead(403, { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden: invalid Host header\n");
        return;
      }
      if (!isAllowedOrigin(req.headers.origin, actualPort)) {
        res.writeHead(403, { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden: cross-origin request rejected\n");
        return;
      }

      // 2. Constant-time Basic / Bearer auth check
      if (!checkAuth(req)) {
        res.writeHead(401, {
          ...baseHeaders,
          "WWW-Authenticate": 'Basic realm="bravefs", charset="UTF-8"',
          "Content-Type": "text/plain; charset=utf-8",
        });
        res.end("Unauthorized\n");
        return;
      }

      // 3. Lease TTL expiry check on EVERY request
      if (authCtx.kind === "lease") {
        try {
          authCtx.assertNotExpired(Date.now());
        } catch (err) {
          res.writeHead(403, { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" });
          res.end(sanitizeHttpErrorMessage(err) + "\n");
          return;
        }
      }

      const method = (req.method || "GET").toUpperCase();
      // Validate raw request path BEFORE URL normalization collapses dot segments
      const mountPath = parseAndValidateRawPath(req.url || "/");
      const vaultPath = mapMountPathToVaultPath(mountPath);

      if (method === "OPTIONS") {
        const allow = effectiveReadOnly
          ? "OPTIONS, GET, HEAD, PROPFIND"
          : "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY, PROPFIND, PROPPATCH, LOCK, UNLOCK";
        res.writeHead(200, { ...baseHeaders, Allow: allow, "Content-Length": "0" });
        res.end();
        return;
      }

      if (method === "PROPFIND") {
        const xmlBody = await readAndValidateXmlBody(req, MAX_XML_BODY_BYTES);
        const requestedProps = parsePropfindRequestedProps(xmlBody);
        const depthRaw = String(req.headers.depth ?? "1").trim().toLowerCase();
        const depth = depthRaw === "0" ? 0 : depthRaw === "infinity" ? Infinity : 1;
        const entry = await treeMod.statPath(store, authCtx, vaultPath);
        if (!entry) {
          res.writeHead(404, { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" });
          res.end("Not found\n");
          return;
        }
        const MAX_PROPFIND_RESPONSES = 5000;
        const responses = [];
        const rootName = mountPath === "/" ? "/" : treeMod.baseNameVaultPath(mountPath);
        responses.push(buildPropResponseXml(encodeHrefPath(mountPath, entry.kind === "dir"), rootName, entry, requestedProps));

        async function walkPropfind(curMountPath, curVaultPath, curEntry, remainingDepth) {
          if (curEntry.kind !== "dir" || remainingDepth <= 0 || !curEntry.manifest) return;
          for (const ch of curEntry.manifest.entries) {
            if (responses.length >= MAX_PROPFIND_RESPONSES) return;
            const chMountPath = curMountPath === "/" ? `/${ch.name}` : `${curMountPath}/${ch.name}`;
            const chVaultPath = mapMountPathToVaultPath(chMountPath);
            responses.push(buildPropResponseXml(encodeHrefPath(chMountPath, ch.kind === "dir"), ch.name, ch, requestedProps));
            if (ch.kind === "dir" && remainingDepth > 1) {
              const subEntry = await treeMod.statPath(store, authCtx, chVaultPath);
              if (subEntry && subEntry.kind === "dir") {
                await walkPropfind(chMountPath, chVaultPath, subEntry, remainingDepth === Infinity ? Infinity : remainingDepth - 1);
              }
            }
          }
        }
        if (entry.kind === "dir" && depth > 0) {
          await walkPropfind(mountPath, vaultPath, entry, depth);
        }
        const xml = Buffer.from(buildMultistatusXml(responses), "utf8");
        res.writeHead(207, {
          ...baseHeaders,
          "Content-Type": 'application/xml; charset="utf-8"',
          "Content-Length": String(xml.byteLength),
        });
        res.end(xml);
        return;
      }

      if (method === "GET" || method === "HEAD") {
        const entry = await treeMod.statPath(store, authCtx, vaultPath);
        if (!entry) {
          res.writeHead(404, { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" });
          res.end(method === "HEAD" ? undefined : "Not found\n");
          return;
        }
        if (entry.kind === "dir") {
          const listing = entry.manifest.entries.map((e) => (e.kind === "dir" ? `${e.name}/` : e.name)).join("\n") + "\n";
          const buf = Buffer.from(listing, "utf8");
          res.writeHead(200, {
            ...baseHeaders,
            "Content-Type": "text/plain; charset=utf-8",
            "Content-Length": String(buf.byteLength),
          });
          res.end(method === "HEAD" ? undefined : buf);
          return;
        }
        const { bytes } = await treeMod.readFile(store, authCtx, vaultPath);
        const total = bytes.byteLength;
        const mime = entry.mime || treeMod.guessMime(entry.name);
        const etag = `"${entry.objId}"`;

        const rangeHeader = req.headers.range;
        if (rangeHeader && /^bytes=\d*-\d*$/i.test(String(rangeHeader).trim())) {
          const [sStr, eStr] = String(rangeHeader).trim().slice(6).split("-");
          if (sStr === "" && eStr === "") {
            res.writeHead(416, {
              ...baseHeaders,
              "Content-Range": `bytes */${total}`,
              "Content-Length": "0",
            });
            res.end();
            return;
          }
          const start = sStr === "" ? Math.max(0, total - Number(eStr || 0)) : Number(sStr);
          const end = eStr === "" ? total - 1 : Math.min(total - 1, Number(eStr));
          if (total > 0 && start >= 0 && end >= start && start < total) {
            const slice = bytes.subarray(start, end + 1);
            res.writeHead(206, {
              ...baseHeaders,
              "Content-Type": mime,
              "Content-Length": String(slice.byteLength),
              "Content-Range": `bytes ${start}-${end}/${total}`,
              "Accept-Ranges": "bytes",
              ETag: etag,
            });
            res.end(method === "HEAD" ? undefined : Buffer.from(slice));
            return;
          }
          res.writeHead(416, {
            ...baseHeaders,
            "Content-Range": `bytes */${total}`,
            "Content-Length": "0",
          });
          res.end();
          return;
        }

        res.writeHead(200, {
          ...baseHeaders,
          "Content-Type": mime,
          "Content-Length": String(total),
          "Accept-Ranges": "bytes",
          ETag: etag,
        });
        res.end(method === "HEAD" ? undefined : Buffer.from(bytes));
        return;
      }

      // All mutating WebDAV methods enforce readOnly strictly!
      if (effectiveReadOnly) {
        res.writeHead(403, { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden: mount is read-only\n");
        return;
      }

      if (method === "PUT") {
        if (mountPath === "/") {
          res.writeHead(405, { ...baseHeaders, "Content-Type": "text/plain" });
          res.end("Cannot PUT to root directory\n");
          return;
        }
        const read = await readReqBody(req, maxUploadBytes);
        if ("error" in read) {
          res.writeHead(read.status || 413, {
            ...baseHeaders,
            ...(read.status === 413 ? { Connection: "close" } : {}),
            "Content-Type": "text/plain",
          });
          res.end(read.error + "\n");
          return;
        }
        const existed = await runWrite(async () => {
          const parentMount = treeMod.parentVaultPath(mountPath);
          const parentVault = mapMountPathToVaultPath(parentMount);
          const parentStat = await treeMod.statPath(store, authCtx, parentVault);
          if (!parentStat || parentStat.kind !== "dir") {
            throw httpError(409, "Conflict: parent directory does not exist");
          }
          const ex = Boolean(await treeMod.statPath(store, authCtx, vaultPath));
          await applyWrite([{ op: "put", path: vaultPath, bytes: read.bytes }], `WebDAV PUT ${mountPath}`);
          return ex;
        });
        res.writeHead(existed ? 204 : 201, { ...baseHeaders, "Content-Length": "0" });
        res.end();
        return;
      }

      if (method === "MKCOL") {
        if (mountPath === "/") {
          res.writeHead(405, { ...baseHeaders, "Content-Type": "text/plain" });
          res.end("Root already exists\n");
          return;
        }
        const body = await readReqBody(req, 4096);
        if ("error" in body) {
          res.writeHead(body.status || 413, { ...baseHeaders, "Content-Type": "text/plain" });
          res.end(body.error + "\n");
          return;
        }
        if (body.bytes.byteLength > 0) {
          res.writeHead(415, { ...baseHeaders, "Content-Type": "text/plain" });
          res.end("Unsupported Media Type: MKCOL request body must be empty\n");
          return;
        }
        await runWrite(async () => {
          const existing = await treeMod.statPath(store, authCtx, vaultPath);
          if (existing) throw httpError(405, "Already exists");
          const parentMount = treeMod.parentVaultPath(mountPath);
          const parentVault = mapMountPathToVaultPath(parentMount);
          const parentStat = await treeMod.statPath(store, authCtx, parentVault);
          if (!parentStat || parentStat.kind !== "dir") {
            throw httpError(409, "Conflict: parent directory does not exist");
          }
          await applyWrite([{ op: "mkdir", path: vaultPath, recursive: false, strict: true }], `WebDAV MKCOL ${mountPath}`);
        });
        res.writeHead(201, { ...baseHeaders, "Content-Length": "0" });
        res.end();
        return;
      }

      if (method === "DELETE") {
        if (mountPath === "/") {
          res.writeHead(403, { ...baseHeaders, "Content-Type": "text/plain" });
          res.end("Cannot delete root\n");
          return;
        }
        await runWrite(async () => {
          const existing = await treeMod.statPath(store, authCtx, vaultPath);
          if (!existing) throw httpError(404, "Not found");
          await applyWrite([{ op: "rm", path: vaultPath, recursive: true }], `WebDAV DELETE ${mountPath}`);
        });
        res.writeHead(204, { ...baseHeaders, "Content-Length": "0" });
        res.end();
        return;
      }

      if (method === "MOVE" || method === "COPY") {
        const destHeader = String(req.headers.destination || "").trim();
        if (!destHeader) {
          res.writeHead(400, { ...baseHeaders, "Content-Type": "text/plain" });
          res.end("Missing Destination header\n");
          return;
        }
        let rawDestPath;
        if (/^https?:\/\//i.test(destHeader)) {
          let parsedDest;
          try {
            parsedDest = new URL(destHeader);
          } catch {
            throw httpError(400, "Invalid Destination URL");
          }
          if (!isAllowedLocalHost(parsedDest.host, actualPort)) {
            throw httpError(403, "Forbidden: Destination host mismatch");
          }
          const schemeEnd = destHeader.indexOf("://") + 3;
          const pathStart = destHeader.indexOf("/", schemeEnd);
          rawDestPath = pathStart >= 0 ? destHeader.slice(pathStart) : "/";
        } else {
          rawDestPath = destHeader;
        }
        const destMountPath = parseAndValidateRawPath(rawDestPath);
        if (mountPath === "/" || destMountPath === "/") {
          res.writeHead(403, { ...baseHeaders, "Content-Type": "text/plain" });
          res.end(`Cannot ${method} vault root /\n`);
          return;
        }
        const destVaultPath = mapMountPathToVaultPath(destMountPath);
        const overwrite = String(req.headers.overwrite || "T").toUpperCase() !== "F";
        const depthHeader = String(req.headers.depth ?? "infinity").trim().toLowerCase();
        const op = method === "MOVE" ? "mv" : "cp";

        const destExisted = await runWrite(async () => {
          const srcStat = await treeMod.statPath(store, authCtx, vaultPath);
          if (!srcStat) throw httpError(404, "Source not found");
          if (vaultPath === destVaultPath) {
            return true; // Idempotent self-MOVE/COPY no-op; never stage empty proposal or redundant commit
          }
          const destParentMount = treeMod.parentVaultPath(destMountPath);
          const destParentVault = mapMountPathToVaultPath(destParentMount);
          const destParentStat = await treeMod.statPath(store, authCtx, destParentVault);
          if (!destParentStat || destParentStat.kind !== "dir") {
            throw httpError(409, "Conflict: destination parent directory does not exist");
          }
          const dstStat = await treeMod.statPath(store, authCtx, destVaultPath);
          const ex = Boolean(dstStat);
          if (ex && !overwrite) throw httpError(412, "Precondition Failed: destination exists");
          if (method === "COPY" && srcStat.kind === "dir" && depthHeader === "0") {
            if (ex && dstStat.kind !== "dir") {
              throw httpError(409, "Conflict: cannot overwrite file with folder");
            }
            const muts = ex
              ? [{ op: "rm", path: destVaultPath, recursive: true }, { op: "mkdir", path: destVaultPath, recursive: false }]
              : [{ op: "mkdir", path: destVaultPath, recursive: false, strict: true }];
            await applyWrite(muts, `WebDAV COPY (Depth: 0) ${mountPath} -> ${destMountPath}`);
            return ex;
          }
          await applyWrite([{ op, from: vaultPath, to: destVaultPath, overwrite }], `WebDAV ${method} ${mountPath} -> ${destMountPath}`);
          return ex;
        });
        res.writeHead(destExisted ? 204 : 201, { ...baseHeaders, "Content-Length": "0" });
        res.end();
        return;
      }

      if (method === "LOCK") {
        await readAndValidateXmlBody(req, MAX_XML_BODY_BYTES);
        sweepLocks();
        const lockToken = `urn:uuid:${crypto.randomUUID()}`;
        locks.set(lockToken, { path: mountPath, createdAt: Date.now() });
        const xml = Buffer.from(
          `<?xml version="1.0" encoding="utf-8"?>\n` +
          `<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>` +
          `<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>` +
          `<D:depth>0</D:depth><D:timeout>Second-600</D:timeout>` +
          `<D:locktoken><D:href>${xmlEscape(lockToken)}</D:href></D:locktoken>` +
          `</D:activelock></D:lockdiscovery></D:prop>\n`,
          "utf8"
        );
        res.writeHead(200, {
          ...baseHeaders,
          "Content-Type": 'application/xml; charset="utf-8"',
          "Lock-Token": `<${lockToken}>`,
          "Content-Length": String(xml.byteLength),
        });
        res.end(xml);
        return;
      }

      if (method === "UNLOCK") {
        const rawTok = String(req.headers["lock-token"] || "").replace(/[<>]/g, "").trim();
        locks.delete(rawTok);
        res.writeHead(204, { ...baseHeaders, "Content-Length": "0" });
        res.end();
        return;
      }

      if (method === "PROPPATCH") {
        await readAndValidateXmlBody(req, MAX_XML_BODY_BYTES);
        const xml = Buffer.from(
          `<?xml version="1.0" encoding="utf-8"?>\n` +
          `<D:multistatus xmlns:D="DAV:"><D:response>` +
          `<D:href>${xmlEscape(encodeHrefPath(mountPath, false))}</D:href>` +
          `<D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat>` +
          `</D:response></D:multistatus>\n`,
          "utf8"
        );
        res.writeHead(207, {
          ...baseHeaders,
          "Content-Type": 'application/xml; charset="utf-8"',
          "Content-Length": String(xml.byteLength),
        });
        res.end(xml);
        return;
      }

      res.writeHead(405, { ...baseHeaders, "Content-Type": "text/plain" });
      res.end("Method not allowed\n");
    } catch (err) {
      const status = classifyErrorStatus(err);
      const msg = sanitizeHttpErrorMessage(err);
      if (!res.headersSent) {
        res.writeHead(status, {
          ...baseHeaders,
          ...(status === 413 ? { Connection: "close" } : {}),
          "Content-Type": "text/plain; charset=utf-8",
        });
      }
      res.end(msg + "\n");
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  actualPort = addr.port;
  const baseUrl = `http://127.0.0.1:${actualPort}`;
  const authUrl = `http://${encodeURIComponent(username)}:${encodeURIComponent(token)}@127.0.0.1:${actualPort}/`;

  return {
    server,
    host: "127.0.0.1",
    port: actualPort,
    username,
    token,
    readOnly: effectiveReadOnly,
    scopePath: authCtx.kind === "lease" ? authCtx.subtreePath : "/",
    baseUrl,
    authUrl,
    mountCommands: {
      macosFinder: `open "${authUrl}"`,
      macosCli: `mkdir -p ~/bravefs-mnt && mount_webdav "${authUrl}" ~/bravefs-mnt`,
      linuxGio: `gio mount "dav://${encodeURIComponent(username)}@127.0.0.1:${actualPort}/"`,
      rclone: `rclone lsf :webdav: --webdav-url "${baseUrl}/" --webdav-user "${username}" --webdav-pass "$(rclone obscure '${token}')"`,
      curl: `curl -u "${username}:${token}" -X PROPFIND -H "Depth: 1" "${baseUrl}/"`,
    },
    close() {
      server.closeAllConnections?.();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
