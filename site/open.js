/**
 * Lazy-loaded recipient view (/s/<id>#k.<key>, #p.<key>, #pq), Open Hub (link + offline
 * .html / .pivault + GF(256) Shamir combine), Ed25519 sender signature verification,
 * a clipboard reminder, and Wire Proof byte/entropy inspector.
 */

import {
  BNE2_FLAG_PASSPHRASE,
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  copyText,
  decodeUnlockCode,
  encodeUnlockCode,
  formatBytes,
  openSymmetric,
  parseShareFragment,
  sanitizeFilename,
  triggerDownload,
  unpackEnvelope,
} from "./bne2.js";
import { formatSealCode, renderSealSvg } from "./seal-art.js";

export const SAFE_IMAGE_MIMES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif", "image/avif"]);
const ACTIVE_DOWNLOAD_RE = /^(text\/html|image\/svg\+xml|application\/xhtml\+xml|text\/javascript|application\/javascript)/i;
const MAX_PREVIEW_BYTES = 8 * 1024 * 1024;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const DEC = new TextDecoder();

export function isSafeRasterImage(mime, bytes) {
  const norm = String(mime || "").toLowerCase().split(";")[0].trim();
  if (!SAFE_IMAGE_MIMES.has(norm)) return false;
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 12 || bytes.byteLength > MAX_PREVIEW_BYTES) return false;
  if (norm === "image/png") return bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
  if (norm === "image/jpeg") return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  if (norm === "image/gif") return bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38;
  if (norm === "image/webp") {
    return (
      bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
    );
  }
  if (norm === "image/avif") return bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70;
  return false;
}

export function safeDownloadMime(mime) {
  const norm = String(mime || "").trim();
  if (!norm || ACTIVE_DOWNLOAD_RE.test(norm)) return "application/octet-stream";
  return norm;
}

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) if (c !== null && c !== undefined) n.append(c);
  return n;
}

export function looksLikeCodeOrSecret(text) {
  const s = text.trim();
  if (!s) return false;
  if (/^-----BEGIN [A-Z0-9 ]+-----/.test(s)) return true;
  if (/^[{[]/.test(s) && /[}\]]$/.test(s)) return true;
  if (!/\s/.test(s) && s.length >= 16) return true;
  const lines = s.split("\n");
  if (lines.length >= 2 && lines.every((l) => !l.trim() || /^[A-Z0-9_]+=.+/.test(l.trim()))) return true;
  return false;
}

function bytesToDataUri(bytes, mime) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return `data:${mime};base64,${btoa(bin)}`;
}

async function sha256Hex(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return bytesToHex(digest);
}

function parseAnyOfflineKey(str) {
  let c = String(str || "").trim();
  const hi = c.indexOf("#");
  if (hi >= 0) c = c.slice(hi + 1);
  if (c.startsWith("k.") || c.startsWith("p.")) c = c.slice(2);
  try { return decodeUnlockCode(c); } catch {}
  const raw = base64UrlDecode(c);
  if (raw.byteLength !== 32) throw new Error("Unlock code must decode to 32 bytes");
  return raw;
}

export async function mountOpenView(mount, blobId, onNewDrop, options = {}) {
  const onOpenAnother = typeof options.onOpenAnother === "function" ? options.onOpenAnother : null;
  let frag;
  try { frag = parseShareFragment(location.hash); } catch { frag = { mode: "none" }; }
  try {
    if (location.hash && typeof history?.replaceState === "function") {
      history.replaceState(null, "", location.pathname || "/");
    }
  } catch {}

  // Retry metadata using the in-memory fragment, never the scrubbed URL.
  let disposed = false;
  let disposeView = null;
  const dispose = () => {
    if (disposed) return;
    disposed = true;
    window.removeEventListener("pagehide", dispose);
    frag.keyBytes?.fill(0);
    disposeView?.();
    options.onClear?.();
  };
  window.addEventListener("pagehide", dispose);
  async function load() {
    if (disposed) return;
    mount.className = "paper-card sealed-card";
    mount.textContent = "";
    mount.append(el("p", { class: "body-muted", text: "Checking private drop..." }));
    let meta;
    try {
      const res = await fetch(`/api/v1/blobs/${encodeURIComponent(blobId)}/meta`, { cache: "no-store" });
      if (disposed) return;
      if (res.status === 404) {
        dispose();
        showGone(mount, "It was already opened, withdrawn by the sender, or expired.", onNewDrop, onOpenAnother);
        return;
      }
      if (!res.ok) throw new Error("Metadata unavailable");
      meta = await res.json();
    } catch {
      if (disposed) return;
      mount.textContent = "";
      mount.append(
        el("h1", { class: "serif-h", text: "Could not check this drop." }),
        el("p", { class: "body-muted", text: "Nothing was downloaded or spent. Check your connection and try again." }),
        el("div", { class: "row" },
          el("button", { type: "button", class: "btn-primary", text: "Try again", onclick: load }),
          onOpenAnother ? el("button", { type: "button", class: "btn-outline", text: "Open another link", onclick: () => { dispose(); onOpenAnother(); } }) : null,
          el("button", { type: "button", class: "btn-outline", text: "Send a private note", onclick: () => { dispose(); onNewDrop(); } })
        )
      );
      return;
    }
    if (disposed) return;
    disposeView = await renderOpenView(mount, blobId, onNewDrop, frag, meta, { ...options, onOpenAnother, onFullDispose: dispose });
    if (disposed) disposeView();
  }
  await load();
  return dispose;
}

function isModuleLoadError(err) {
  const msg = String(err?.message || err || "");
  return /dynamically imported module|failed to fetch|unable to locate slh-dsa|import|module|load failed|networkerror/i.test(msg);
}

async function renderOpenView(mount, blobId, onNewDrop, frag, meta, options = {}) {
  const separateCode = frag.mode === "none";
  const expectedSha = typeof meta.ciphertextSha256 === "string" && HEX64_RE.test(meta.ciphertextSha256)
    ? meta.ciphertextSha256.toLowerCase()
    : null;
  const loadAuth = typeof options.loadAuth === "function" ? options.loadAuth : () => import("./safety-auth.js");
  const renderView = typeof options.renderDecrypted === "function"
    ? (m, env, o) => options.renderDecrypted(m, env, o, showDecrypted)
    : showDecrypted;

  const onOpenAnother = typeof options.onOpenAnother === "function" ? options.onOpenAnother : null;
  let closed = false;
  let claimedBytes = null;
  let claimedBurned = false;
  let claimUncertain = false; // false | "503" | "interrupted"
  let actualSha = expectedSha;
  let pqHandle = null;
  let activeCleanup = null;
  // Explicit C2 staging state: decryption -> verification -> display -> disposal.
  let pendingEnvelope = null;
  let pendingRecipientFp = "";
  let pendingVerifiedSender = null;

  const wipePendingEnvelope = () => {
    if (pendingEnvelope?.files) {
      for (const f of pendingEnvelope.files) {
        if (f.bytes instanceof Uint8Array) f.bytes.fill(0);
      }
    }
    pendingEnvelope = null;
    pendingRecipientFp = "";
    pendingVerifiedSender = null;
  };

  const cleanupPending = () => {
    if (closed) return;
    closed = true;
    const hadDecrypted = Boolean(pendingEnvelope);
    wipePendingEnvelope();
    if (claimedBytes) { claimedBytes.fill(0); claimedBytes = null; }
    if (frag?.keyBytes) { frag.keyBytes.fill(0); }
    // If a one-time key already decrypted this delivery, burn it on explicit discard so it cannot be reused.
    pqHandle?.clear({ burnPending: hadDecrypted });
    codeInput.value = "";
    passInput.value = "";
    if (activeCleanup) { const fn = activeCleanup; activeCleanup = null; fn(); }
  };

  const codeInput = el("input", {
    type: "password", class: "input", autocomplete: "off", "aria-label": "Separate unlock code",
    placeholder: "Paste the separate unlock code or link key",
  });
  const codeWrap = el("div", { class: "stack", hidden: !separateCode },
    el("label", { class: "label-sm", text: "Unlock code" }), codeInput,
    el("span", { class: "caption", text: "This link does not carry the key. Enter the unlock code sent separately, or ask for the full link." })
  );
  const passInput = el("input", {
    type: "password",
    class: "input",
    placeholder: separateCode ? "Passphrase (if set)" : "Enter passphrase to unlock",
    "aria-label": separateCode ? "Passphrase (if set)" : "Passphrase",
    autocomplete: "off",
    "data-brave-input": "open-passphrase",
  });
  const passWrap = el(
    "div",
    { class: "stack", hidden: !separateCode && !(frag.mode === "sym" && frag.passphraseRequired) },
    el("label", { class: "label-sm", text: separateCode ? "Passphrase (if set)" : "Passphrase" }),
    passInput
  );
  const pqWrap = el("div", { class: "stack", hidden: frag.mode !== "pq" });
  const heldNotice = el(
    "div",
    { class: "seal-pills", role: "status", hidden: true },
    el("span", { class: "pill-verd" },
      el("span", { class: "dot-verd", "aria-hidden": "true" }),
      el("span", { text: "This download has been used. Keep this tab open to finish." })
    )
  );
  const claimWarn = el("p", {
    class: "caption",
    text: meta.burnAfterRead
      ? "Preview only: nothing has been spent yet. Clicking Use my one download spends the only download on the server."
      : `Preview only: opening uses 1 download${Number.isInteger(meta.remainingDownloads) ? ` (${meta.remainingDownloads} left)` : ""}.`,
  });
  const statusLine = el("p", { class: "caption", role: "status", hidden: true });
  const errLine = el("p", { class: "alert-err", role: "alert", hidden: true });

  const initialLabel = meta.burnAfterRead ? "Use my one download" : "Open private drop";
  const claimBtn = el("button", {
    type: "button",
    class: meta.burnAfterRead ? "btn-burn" : "btn-primary",
    text: initialLabel,
    "data-brave-action": "break-seal",
  });

  function syncStateCopy() {
    if (claimedBytes) {
      claimWarn.textContent = "Already downloaded and held in this tab. Keep this tab open to finish unlocking locally.";
    } else if (claimUncertain) {
      claimWarn.textContent = "Uncertain outcome: check availability on the server before requesting another download.";
    } else {
      claimWarn.textContent = meta.burnAfterRead
        ? "Preview only: nothing has been spent yet. Clicking Use my one download spends the only download on the server."
        : `Preview only: opening uses 1 download${Number.isInteger(meta.remainingDownloads) ? ` (${meta.remainingDownloads} left)` : ""}.`;
    }
  }

  async function doClaim() {
    if (closed || claimBtn.disabled) return;
    errLine.hidden = true;
    statusLine.hidden = true;

    // C1 & Finding 07: If a prior claim request was interrupted or returned an ambiguous 503,
    // check non-destructive GET /meta first so we NEVER silently spend a second download!
    if (claimUncertain && !claimedBytes) {
      const uncertainKind = claimUncertain;
      claimBtn.disabled = true;
      claimBtn.textContent = "Checking availability...";
      let proceedAfterSafeCheck = false;
      try {
        const metaRes = await fetch(`/api/v1/blobs/${encodeURIComponent(blobId)}/meta`, { cache: "no-store" });
        if (closed) return;
        if (metaRes.status === 404) {
          options.onFullDispose ? options.onFullDispose() : cleanupPending();
          showGone(mount, "The previous attempt likely spent the only download, or this drop expired or was withdrawn.", onNewDrop, onOpenAnother);
          return;
        }
        if (!metaRes.ok) {
          throw new Error("Could not check whether the drop is still available. Wait a moment and try checking again.");
        }
        const freshMeta = await metaRes.json().catch(() => null);
        if (closed) return;
        const prevRem = meta.remainingDownloads;
        const nextRem = freshMeta?.remainingDownloads;
        if (freshMeta) meta = { ...meta, ...freshMeta };
        claimUncertain = false;
        syncStateCopy();
        if (Number.isInteger(prevRem) && Number.isInteger(nextRem) && nextRem < prevRem) {
          statusLine.textContent = `The previous attempt already used one download (${nextRem} left). Click again only if you want to spend another download.`;
          statusLine.hidden = false;
          return;
        }
        if (uncertainKind === "503" && (meta.burnAfterRead || (Number.isInteger(prevRem) && Number.isInteger(nextRem) && nextRem === prevRem))) {
          proceedAfterSafeCheck = true;
        } else {
          statusLine.textContent = "This drop is still available on the server. Click again to download it.";
          statusLine.hidden = false;
          return;
        }
      } catch (e) {
        errLine.textContent = e?.message || "Could not check availability right now. No second claim was sent.";
        errLine.hidden = false;
        return;
      } finally {
        if (!closed && !proceedAfterSafeCheck) {
          claimBtn.disabled = false;
          claimBtn.textContent = claimUncertain ? "Check if still available" : initialLabel;
          syncStateCopy();
        }
      }
      if (!proceedAfterSafeCheck) return;
      claimBtn.disabled = false;
    }

    if (!pendingEnvelope) {
      claimBtn.disabled = true;
      claimBtn.textContent = "Checking key...";
      try {
        if (separateCode) {
          frag.keyBytes?.fill(0);
          frag.keyBytes = parseAnyOfflineKey(codeInput.value);
          frag.passphraseRequired = /(?:^|#)p\./.test(codeInput.value.trim());
        }
        if (frag.mode === "pq") {
          if (!pqHandle) throw new Error("Wait for the key controls to load.");
          await pqHandle.checkReady();
        }
      } catch (err) {
        if (!closed) {
          claimBtn.disabled = false;
          claimBtn.textContent = initialLabel;
          errLine.textContent = separateCode ? "Enter the complete unlock code or link key before opening." : err.message;
          errLine.hidden = false;
          if (separateCode) codeInput.focus();
        }
        return;
      }
      if (closed) return;
      if (frag.passphraseRequired && !passInput.value) {
        claimBtn.disabled = false;
        claimBtn.textContent = initialLabel;
        errLine.textContent = "Enter the passphrase to unlock this drop.";
        errLine.hidden = false;
        passInput.focus();
        return;
      }
    }

    claimBtn.disabled = true;
    claimBtn.textContent = pendingEnvelope ? "Retrying locally..." : "Unlocking locally...";

    try {
      // Stage 1: Claim ciphertext from server (once only)
      if (!claimedBytes) {
        let res;
        try {
          res = await fetch(`/api/v1/blobs/${encodeURIComponent(blobId)}/claim`, {
            method: "POST",
            cache: "no-store",
          });
        } catch {
          claimUncertain = "interrupted";
          syncStateCopy();
          throw new Error("Connection interrupted. Claim status is uncertain because the server may already have processed this request.");
        }
        if (closed) return;
        if (res.status === 404) {
          options.onFullDispose ? options.onFullDispose() : cleanupPending();
          showGone(mount, "It was already opened, withdrawn or expired.", onNewDrop, onOpenAnother);
          return;
        }
        if (res.status === 429) throw new Error("Too many requests. No download was spent. Wait a moment and try again.");
        if (!res.ok) {
          const outcome = res.headers?.get?.("x-brave-claim-outcome") || "";
          if (outcome === "not-claimed") {
            throw new Error("Temporary storage error before claiming (no download was spent). Wait a moment and try again.");
          }
          claimUncertain = "503";
          syncStateCopy();
          throw new Error("The server returned an error and could not confirm whether this download was used. Check availability before retrying.");
        }
        claimedBurned = res.headers.get("x-brave-burned") === "true";
        let buf;
        try {
          buf = await res.arrayBuffer();
        } catch {
          claimUncertain = "interrupted";
          syncStateCopy();
          throw new Error(
            claimedBurned || meta.burnAfterRead
              ? "Transfer interrupted after the server accepted your download. On a one-read link, claim status is uncertain and the single download may already be used."
              : "Transfer interrupted while receiving the file. Check availability before trying again."
          );
        }
        if (closed) { new Uint8Array(buf).fill(0); return; }
        claimedBytes = new Uint8Array(buf);
        syncStateCopy();
        actualSha = await sha256Hex(claimedBytes);
        if (closed) return;
        if (expectedSha && actualSha !== expectedSha) {
          claimedBytes.fill(0);
          claimedBytes = null;
          throw new Error("The file fingerprint changed unexpectedly. Opening was stopped for your safety.");
        }
      }

      // Stage 2: Decrypt locally (retains one-time key until verify + display succeed)
      if (!pendingEnvelope) {
        let recipientFp = "";
        let envelope;
        if (frag.mode === "pq") {
          const res = await pqHandle.decryptClaimed(claimedBytes);
          envelope = res.envelope || res;
          recipientFp = res.recipientFingerprint || "";
        } else {
          if ((claimedBytes[4] & BNE2_FLAG_PASSPHRASE) && !passInput.value) {
            passWrap.hidden = false;
            passInput.focus();
            throw new Error("Enter the sender's passphrase and try again in this tab.");
          }
          envelope = unpackEnvelope(
            await openSymmetric(claimedBytes, {
              keyBytes: frag.keyBytes,
              passphrase: passInput.value,
            })
          );
        }
        if (closed) return;
        pendingEnvelope = envelope;
        pendingRecipientFp = recipientFp;
        pendingVerifiedSender = null;
      }

      // Stage 3: Sender signature verification (before display and before burning local one-time key)
      if (pendingEnvelope.auth && !pendingVerifiedSender) {
        let authMod;
        try {
          authMod = await loadAuth();
        } catch (loadErr) {
          const err = new Error("Could not load sender verification right now. Sender identity is not verified. Keep this tab open and try again once the connection recovers.");
          err.code = "VERIFY_MODULE_LOAD";
          err.cause = loadErr;
          throw err;
        }
        if (closed) return;
        try {
          const ver = await authMod.verifyEnvelopeAuth(pendingEnvelope, { recipientFp: pendingRecipientFp });
          if (!ver?.verified) throw new Error("Sender signature verification failed.");
          pendingVerifiedSender = ver;
        } catch (verErr) {
          if (isModuleLoadError(verErr)) {
            const err = new Error("Could not load sender verification right now. Sender identity is not verified. Keep this tab open and try again once the connection recovers.");
            err.code = "VERIFY_MODULE_LOAD";
            err.cause = verErr;
            throw err;
          }
          const err = new Error("Sender signature verification failed. This drop may have been altered or sent to a different recipient.");
          err.code = "SIGNATURE_INVALID";
          err.cause = verErr;
          throw err;
        }
      }

      if (closed) return;

      // Stage 4: Display decrypted contents (if rendering throws, keep pending state and one-time key for retry!)
      const wireCopy = new Uint8Array(claimedBytes);
      let cleanupRendered;
      try {
        cleanupRendered = renderView(mount, pendingEnvelope, {
          burned: claimedBurned,
          expiresAt: meta.expiresAt,
          sha256: actualSha,
          wireBytes: wireCopy,
          verifiedSender: pendingVerifiedSender,
          onNewDrop,
          onClear: options.onClear,
        });
      } catch (renderErr) {
        wireCopy.fill(0);
        const err = new Error("Could not display this drop right now. Keep this tab open and try again locally.");
        err.code = "RENDER_FAILED";
        err.cause = renderErr;
        throw err;
      }

      // Stage 5: Dispose temporary decryption material and burn used local one-time key ONLY after display succeeded
      pqHandle?.consumeOneTimeKey();
      pqHandle?.clear();
      claimedBytes.fill(0);
      claimedBytes = null;
      frag.keyBytes?.fill(0);
      pendingEnvelope = null;
      pendingRecipientFp = "";
      pendingVerifiedSender = null;
      codeInput.value = "";
      passInput.value = "";
      activeCleanup = cleanupRendered;
    } catch (e) {
      const rawMsg = e?.message || "Could not unlock this drop.";
      if (e?.code === "SIGNATURE_INVALID" || e?.code === "VERIFY_MODULE_LOAD" || e?.code === "RENDER_FAILED") {
        if (claimedBytes && claimedBurned) heldNotice.hidden = false;
        errLine.textContent = rawMsg;
      } else if (claimedBytes && claimedBurned) {
        heldNotice.hidden = false;
        errLine.textContent = /incorrect passphrase|wrong password/i.test(rawMsg)
          ? "Wrong password or key. It is safe to try again in this tab; keep it open."
          : rawMsg + " Keep this tab open to try again locally.";
        if (!passWrap.hidden) { passInput.focus(); passInput.select(); }
      } else {
        errLine.textContent = rawMsg;
      }
      errLine.hidden = false;
    } finally {
      if (!closed) {
        claimBtn.disabled = false;
        claimBtn.textContent = claimUncertain && !claimedBytes
          ? "Check if still available"
          : (pendingEnvelope || claimedBytes) ? "Try unlocking again" : initialLabel;
      }
    }
  }

  claimBtn.addEventListener("click", doClaim);
  codeInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); doClaim(); } });
  passInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); doClaim(); } });

  const stampSlot = el("div", { class: "seal-slot", title: "Unique visual seal derived from this drop's math. It changes for every drop and opens when read." });
  if (expectedSha) stampSlot.innerHTML = renderSealSvg(expectedSha, { tone: meta.burnAfterRead ? "burn" : "jade" });

  const sizeLabel = formatBytes(meta.sizeBytes || 0);
  const humanSummary = meta.burnAfterRead
    ? `Encrypted on the sender's device (${sizeLabel}). Opening spends the only download on the server, even if a connection drop interrupts transfer or you cannot unlock it. Expires ${new Date(meta.expiresAt).toLocaleString()}.`
    : `Encrypted on the sender's device (${sizeLabel}). Available until ${new Date(meta.expiresAt).toLocaleString()}.${Number.isInteger(meta.remainingDownloads) ? " Downloads left: " + meta.remainingDownloads + "." : ""}`;

  const verifyDetails = expectedSha
    ? el("details", { class: "quiet-details" },
        el("summary", { text: "Verify seal fingerprint" }),
        el("div", { class: "fp-box", text: `${formatSealCode(expectedSha)} · SHA-256: ${expectedSha}` })
      )
    : null;

  const discardBtn = el("button", {
    type: "button",
    class: "btn-burn-soft",
    text: "Clear / Discard",
    "data-brave-action": "discard-open",
    onclick: () => {
      if (options.onFullDispose) options.onFullDispose();
      else cleanupPending();
      onNewDrop();
    },
  });

  mount.className = "paper-card sealed-card";
  mount.textContent = "";
  mount.append(
    el("div", { class: "seal-lead" },
      expectedSha ? stampSlot : null,
      el("div", { class: "seal-copy" },
        el("h1", { class: "serif-h", text: "Private drop waiting." }),
        el("p", { class: "body-muted", text: humanSummary })
      )
    ),
    heldNotice,
    codeWrap,
    passWrap,
    pqWrap,
    statusLine,
    errLine,
    claimWarn,
    el("div", { class: "row" },
      claimBtn,
      onOpenAnother ? el("button", { type: "button", class: "btn-outline btn-sm", text: "Open another link", onclick: () => { if (options.onFullDispose) options.onFullDispose(); else cleanupPending(); onOpenAnother(); } }) : null,
      discardBtn
    ),
    verifyDetails
  );

  if (frag.mode === "pq") {
    const pq = await import("./pq-drop.js");
    pqHandle = pq.mountPqClaimControls(pqWrap, { prekeyId: frag.prekeyId || null });
  } else if (separateCode) {
    codeInput.focus();
  } else if (frag.passphraseRequired) {
    passInput.focus();
  }

  return cleanupPending;
}

function showDecrypted(mount, envelope, { burned, expiresAt, sha256, wireBytes = null, verifiedSender = null, onNewDrop, onClear, offlineLabel }) {
  const files = envelope.files || [];
  const previewImgs = [];
  let cleared = false;
  let clipTimer = null;

  function wipeMemory() {
    if (cleared) return;
    cleared = true;
    if (clipTimer) { clearTimeout(clipTimer); clipTimer = null; }
    window.removeEventListener("keydown", onEsc);
    for (const f of files) f.bytes.fill(0);
    if (wireBytes) wireBytes.fill(0);
    for (const img of previewImgs) img.src = "";
    mount.textContent = "";
  }

  function clearScreen() {
    wipeMemory();
    onClear?.();
    if (location.pathname !== "/" || location.hash) history.replaceState(null, "", "/");
    onNewDrop();
  }

  function onEsc(e) {
    if (e.key === "Escape" && !document.querySelector("dialog[open]") && !mount.closest?.("[hidden]")) clearScreen();
  }
  window.addEventListener("keydown", onEsc);

  const stampSlot = el("div", { class: "seal-slot", title: "Unique visual seal derived from this drop's math. It changes for every drop and opens when read." });
  if (sha256) stampSlot.innerHTML = renderSealSvg(sha256, { broken: true, tone: burned ? "burn" : "jade" });

  const statusPill = offlineLabel
    ? el("span", { class: "pill-verd" }, el("span", { class: "dot-verd", "aria-hidden": "true" }), el("span", { text: offlineLabel }))
    : burned
    ? el("span", { class: "pill-burn" }, el("span", { class: "dot-burn", "aria-hidden": "true" }), el("span", { text: "This download has been used. Keep this tab open to finish. Server deletion is queued." }))
    : el("span", { class: "pill-verd" }, el("span", { class: "dot-verd", "aria-hidden": "true" }), el("span", { text: `Unlocked locally. Expires ${new Date(expiresAt).toLocaleString()}.` }));

  const pills = el("div", { class: "seal-pills" }, statusPill);
  const content = el("div", { class: "stack" });

  if (verifiedSender?.verified) {
    const sigTitle = verifiedSender.pqSigned
      ? `Verified sender · Post-quantum signature${verifiedSender.recipientBound ? " (bound to this recipient)" : ""}`
      : `Verified sender${verifiedSender.recipientBound ? " (bound to this recipient)" : ""}`;
    content.append(
      el("div", { class: "safety-box" },
        el("span", { class: "proof-title is-jade", text: sigTitle }),
        el("span", { class: "safety-words", text: verifiedSender.safetyWords }),
        el("span", { class: "caption mono", text: `SHA-256: ${verifiedSender.fpHex}` })
      )
    );
  }

  if (envelope.note) {
    const isCode = looksLikeCodeOrSecret(envelope.note);
    content.append(el("pre", { class: isCode ? "note-out is-mono" : "note-out", text: envelope.note }));
  }

  if (files.length) {
    const ul = el("ul", { class: "file-list" });
    for (const f of files) {
      const safeName = sanitizeFilename(f.name, "file.bin");
      const li = el("li", { class: "file-item" },
        el("div", { class: "file-top" },
          el("span", { class: "file-name", text: `${safeName} (${formatBytes(f.bytes.byteLength)})` }),
          el("button", {
            type: "button",
            class: "btn-primary btn-sm",
            text: "Download",
            onclick: () => triggerDownload(f.bytes, safeName, safeDownloadMime(f.type)),
          })
        )
      );
      if (isSafeRasterImage(f.type, f.bytes)) {
        const cleanMime = String(f.type || "").toLowerCase().split(";")[0].trim();
        const img = el("img", { class: "preview-img", alt: `Preview of ${safeName}`, src: bytesToDataUri(f.bytes, cleanMime) });
        previewImgs.push(img);
        li.append(img);
      }
      ul.append(li);
    }
    const filesHead = el("div", { class: "row" }, el("span", { class: "label-sm", text: files.length === 1 ? "Attached file" : `Attached files (${files.length})` }));
    if (files.length > 1) {
      filesHead.append(el("button", {
        type: "button",
        class: "btn-outline btn-sm",
        text: "Download all",
        onclick: () => files.forEach((f) => triggerDownload(f.bytes, sanitizeFilename(f.name, "file.bin"), safeDownloadMime(f.type))),
      }));
    }
    content.append(el("div", { class: "stack" }, filesHead, ul));
  }

  const actionsLeft = el("div", { class: "row" });
  if (envelope.note) {
    const reminder = el("span", { role: "status", class: "caption" });
    const remindChk = el("input", { type: "checkbox", onchange: () => {
      if (clipTimer !== null) clearTimeout(clipTimer);
      clipTimer = null;
      reminder.textContent = "";
    }});
    const cpBtn = el("button", {
      type: "button",
      class: "btn-primary btn-sm",
      text: "Copy text",
      onclick: async () => {
        if (await copyText(envelope.note)) {
          if (cleared) return;
          cpBtn.textContent = "Copied";
          if (clipTimer !== null) clearTimeout(clipTimer);
          reminder.textContent = "";
          if (remindChk.checked) {
            clipTimer = setTimeout(() => {
              clipTimer = null;
              reminder.textContent = "Clear your clipboard if the note is still there.";
            }, 60000);
          }
          setTimeout(() => { cpBtn.textContent = "Copy text"; }, 1800);
        }
      },
    });
    actionsLeft.append(cpBtn, el("label", { class: "clip-toggle caption" }, remindChk, el("span", { text: "Remind me to clear clipboard after copying (60s)" })), reminder);
  }
  if (wireBytes) {
    actionsLeft.append(el("button", {
      type: "button",
      class: "link-btn",
      text: "Inspect proof",
      onclick: async () => {
        const sf = await import("./seal-flow.js");
        await sf.openWireProofModal(wireBytes, { ciphertextSha256: sha256 });
      },
    }));
  }
  actionsLeft.append(el("button", { type: "button", class: "btn-outline btn-sm", text: "Send a reply", onclick: clearScreen }));

  const clearBtn = el("button", {
    type: "button",
    class: "btn-burn-soft",
    text: "Clear screen (Esc)",
    onclick: clearScreen,
    "data-brave-action": "burn-screen",
  });

  // Build the entire rendered card before touching mount so a render failure preserves the retry view.
  const leadNode = el("div", { class: "seal-lead" },
    sha256 ? stampSlot : null,
    el("div", { class: "seal-copy" },
      el("h1", { class: "serif-h", text: "Unlocked on your device." }),
      pills
    )
  );
  const footNode = el("div", { class: "sealed-foot" }, actionsLeft, clearBtn);
  mount.className = "paper-card sealed-card";
  mount.textContent = "";
  mount.append(leadNode, content, footNode);

  return wipeMemory;
}

function showGone(mount, message, onNewDrop, onOpenAnother = null) {
  mount.className = "paper-card sealed-card";
  mount.textContent = "";
  mount.append(
    el("h1", { class: "serif-h", text: "This drop is no longer available." }),
    el("p", { class: "body-muted", text: message }),
    el("div", { class: "row" },
      onOpenAnother ? el("button", { type: "button", class: "btn-primary btn-sm", text: "Open another link", onclick: onOpenAnother }) : null,
      el("button", { type: "button", class: onOpenAnother ? "btn-outline btn-sm" : "btn-primary btn-sm", text: "Send a private note", onclick: onNewDrop })
    )
  );
}

export async function mountOpenHub(mount, { onOpenUrl, openReceive, openP2p, openFiles = null, initialFile = null, onNewDrop, onOpenAnother = null, setCleanup, onClear }) {
  const reopenHub = onOpenAnother || (() => { onClear?.(); mountOpenHub(mount, { onOpenUrl, openReceive, openP2p, openFiles, onNewDrop, onOpenAnother, setCleanup, onClear }); });
  mount.className = "paper-card pad-card";
  mount.textContent = "";

  const urlInput = el("input", {
    type: "url",
    class: "input mono",
    "aria-label": "Paste a private link", placeholder: "Paste your brave.new link here",
    autocomplete: "off",
    autofocus: true,
  });
  const errLine = el("p", { class: "alert-err", role: "alert", hidden: true });
  const openBtn = el("button", { type: "button", class: "btn-primary btn-sm", text: "Open link" });

  async function goLink() {
    errLine.hidden = true;
    const v = urlInput.value.trim();
    if (!v) { errLine.textContent = "Paste a private link first."; errLine.hidden = false; urlInput.focus(); return; }
    try {
      if (onOpenUrl) { await onOpenUrl(v); return; }
      const u = new URL(v, location.origin);
      const ms = /^\/s\/([A-Za-z0-9_-]{12,64})\/?$/.exec(u.pathname);
      const mt = /^\/to\/([A-Za-z0-9_-]{12,64})\/?$/.exec(u.pathname);
      const mp = /^\/p\/([A-Za-z0-9_-]{12,64})\/?$/.exec(u.pathname);
      if (ms) {
        history.pushState(null, "", `${u.pathname}${u.hash}`);
        let cleared = false;
        const cl = await mountOpenView(mount, ms[1], onNewDrop, {
          onClear: () => { cleared = true; onClear?.(); },
          onOpenAnother: reopenHub,
        });
        if (!cleared) setCleanup?.(cl, ms[1]);
        else onClear?.();
        return;
      }
      if (mt) {
        history.pushState(null, "", `${u.pathname}${u.hash}`);
        await openReceive?.(mt[1]);
        return;
      }
      if (mp) {
        history.pushState(null, "", `${u.pathname}${u.hash}`);
        await openP2p?.(mp[1]);
        return;
      }
      throw new Error("Paste a full brave.new/s/..., /p/..., or /to/... link.");
    } catch (e) {
      errLine.textContent = e.message || "Could not parse that link.";
      errLine.hidden = false;
    }
  }
  openBtn.addEventListener("click", goLink);
  urlInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); goLink(); } });

  // Inline offline file opener (.html, .bne2, .pivault, or .bravefs handoff)
  let loadedMode = null, loadedHtml = "", loadedBne2 = null, loadedPivault = null, loadedSec = null, loadedFileObj = null;
  const fileIn = el("input", { type: "file", accept: ".html,.bne2,.pivault,.bravefs,text/html,application/octet-stream", "aria-label": "Choose a saved offline file", tabindex: "-1", class: "sr-only" });
  const fileBtn = el("button", { type: "button", class: "btn-outline btn-sm", text: "Choose a saved file" });
  const fileLbl = el("span", { class: "caption", role: "status", text: "Or drop a file here" });
  fileBtn.addEventListener("click", () => fileIn.click());

  const htmlSecIn = el("input", { type: "password", class: "input", "aria-label": "Password or unlock code", placeholder: "Password or unlock code", autocomplete: "off", hidden: true });
  const pqBox = el("div", { class: "stack", hidden: true });
  const secIn = el("input", { type: "file", accept: ".sec,application/octet-stream", "aria-label": "Choose private key file", tabindex: "-1", class: "sr-only" });
  const secBtn = el("button", { type: "button", class: "btn-outline btn-sm", text: "Choose private key" });
  const secLbl = el("span", { class: "caption", role: "status", text: "Or paste your recovery phrase" });
  const secPassIn = el("input", { type: "password", class: "input", "aria-label": "Password for your private key", placeholder: "Password for your private key", hidden: true });
  const paperIn = el("input", { type: "text", class: "input", "aria-label": "Recovery phrase", placeholder: "Or paste your recovery phrase", autocomplete: "off" });
  const pskIn = el("input", { type: "password", class: "input", "aria-label": "Shared password (if set)", placeholder: "Shared password (if set)", hidden: true });
  secBtn.addEventListener("click", () => secIn.click());
  pqBox.append(el("div", { class: "row" }, secIn, secBtn, secLbl), secPassIn, paperIn, pskIn);

  const fileErr = el("p", { class: "alert-err", role: "alert", hidden: true });
  const unlockBtn = el("button", { type: "button", class: "btn-primary btn-sm", text: "Unlock locally", hidden: true });

  async function loadLocalFile(f) {
    if (!f) return;
    fileErr.hidden = true;
    loadedFileObj = f;
    if (/\.bravefs$/i.test(f.name || "")) {
      if (openFiles) {
        await openFiles({ archiveFile: f });
        return;
      }
      fileErr.textContent = "This is a Private File System archive (.bravefs). Open it in the Files tab under Open .bravefs file.";
      fileErr.hidden = false;
      return;
    }
    const raw = new Uint8Array(await f.arrayBuffer());
    fileLbl.textContent = `${f.name} (${formatBytes(raw.byteLength)})`;
    const isHtml = /\.html?$/i.test(f.name) || f.type === "text/html";
    const isBne2 = /\.bne2$/i.test(f.name) || (raw.byteLength >= 4 && raw[0] === 0x42 && raw[1] === 0x4e && raw[2] === 0x45 && raw[3] === 0x32);
    if (isHtml) {
      loadedMode = "html"; loadedHtml = DEC.decode(raw); loadedBne2 = null; loadedPivault = null;
      pqBox.hidden = true; htmlSecIn.hidden = false; unlockBtn.hidden = false; htmlSecIn.focus();
    } else if (isBne2) {
      loadedMode = "bne2"; loadedBne2 = raw; loadedHtml = ""; loadedPivault = null;
      pqBox.hidden = true; htmlSecIn.hidden = false; unlockBtn.hidden = false; htmlSecIn.focus();
    } else {
      loadedMode = "pivault"; loadedPivault = raw; loadedHtml = ""; loadedBne2 = null;
      htmlSecIn.hidden = true; pqBox.hidden = false;
      const p2 = await import("./pivault2.js");
      pskIn.hidden = !p2.containerRequiresPsk(raw);
      unlockBtn.hidden = false;
    }
  }

  fileIn.addEventListener("change", () => loadLocalFile(fileIn.files?.[0]));
  secIn.addEventListener("change", async () => {
    const f = secIn.files?.[0];
    if (!f) return;
    loadedSec = new Uint8Array(await f.arrayBuffer());
    secLbl.textContent = `${f.name} (${formatBytes(loadedSec.byteLength)})`;
    const p2 = await import("./pivault2.js");
    secPassIn.hidden = !p2.isAnyWrappedSec(loadedSec);
  });

  async function runUnlock() {
    fileErr.hidden = true;
    unlockBtn.disabled = true;
    unlockBtn.textContent = "Unlocking...";
    try {
      let envelope, wireBytes = null, verifiedSender = null, recipientFp = "";
      if (loadedMode === "html" || loadedMode === "bne2") {
        const sec = htmlSecIn.value;
        if (!sec.trim()) throw new Error("Enter the passphrase or unlock code.");
        let ct;
        if (loadedMode === "html") {
          const { extractOfflinePayloadFromHtml } = await import("./offline-envelope.js");
          ct = extractOfflinePayloadFromHtml(loadedHtml);
        } else {
          ct = new Uint8Array(loadedBne2);
        }
        wireBytes = new Uint8Array(ct);
        const hasPass = (ct[4] & 1) !== 0;
        let plain;
        try {
          if (hasPass) plain = await openSymmetric(ct, { passphrase: sec });
          else {
            const kb = parseAnyOfflineKey(sec);
            try { plain = await openSymmetric(ct, { keyBytes: kb }); } finally { kb.fill(0); }
          }
        } finally { ct.fill(0); }
        if (plain.byteLength >= 8 && DEC.decode(plain.subarray(0, 8)) === "BRAVEFS1") {
          plain.fill(0);
          if (openFiles && loadedFileObj) {
            await openFiles({ archiveFile: loadedFileObj });
            return;
          }
          throw new Error("This file is a Private File System (.bravefs) archive. Open it in the Files tab under Open .bravefs file.");
        }
        envelope = unpackEnvelope(plain);
        plain.fill(0);
        htmlSecIn.value = "";
      } else if (loadedMode === "pivault") {
        wireBytes = new Uint8Array(loadedPivault);
        const pq = await import("./pq-drop.js");
        const res = await pq.decryptPivaultContainer(loadedPivault, {
          secFileBytes: loadedSec,
          secPassphrase: secPassIn.value,
          paperKeyText: paperIn.value,
          pskPassphrase: pskIn.value,
        });
        envelope = res.envelope || res;
        recipientFp = res.recipientFingerprint || "";
      }
      if (envelope.auth) {
        const authMod = await import("./safety-auth.js");
        verifiedSender = await authMod.verifyEnvelopeAuth(envelope, { recipientFp });
      }
      const cl = showDecrypted(mount, envelope, {
        burned: false,
        offlineLabel: "Unlocked offline on your device",
        wireBytes,
        verifiedSender,
        onNewDrop,
        onClear,
      });
      setCleanup?.(cl, "offline");
    } catch (e) {
      fileErr.textContent = e.message || "Could not unlock file.";
      fileErr.hidden = false;
    } finally {
      unlockBtn.disabled = false;
      unlockBtn.textContent = "Unlock locally";
    }
  }
  unlockBtn.addEventListener("click", runUnlock);
  htmlSecIn.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); runUnlock(); } });

  const dropArea = el("div", { class: "panel-card" },
    el("strong", { class: "card-h", text: "Open a saved offline file" }),
    el("p", { class: "caption", text: "Works in Airplane Mode with any saved .html, .bne2, or .pivault file." }),
    el("div", { class: "row" }, fileIn, fileBtn, fileLbl),
    htmlSecIn, pqBox, fileErr,
    el("div", { class: "row" }, unlockBtn)
  );
  dropArea.addEventListener("dragover", (e) => { e.preventDefault(); dropArea.classList.add("is-drag"); });
  dropArea.addEventListener("dragleave", () => dropArea.classList.remove("is-drag"));
  dropArea.addEventListener("drop", async (e) => {
    e.preventDefault(); dropArea.classList.remove("is-drag");
    if (e.dataTransfer?.files?.[0]) await loadLocalFile(e.dataTransfer.files[0]);
  });

  // 1-click toggle: Unlock with split key pieces (k-of-n or pure 2-of-2 split)
  const kind = el("select", {class:"input", "aria-label":"Recover as"},
    el("option", {value:"key", text:"Unlock code or link key"}),
    el("option", {value:"passkey", text:"Link key with a separate password"}),
    el("option", {value:"bravefs", text:"Private file system recovery seed (BRAVEFS-SEED-V1)"}),
    el("option", {value:"text", text:"Password or text"}));
  const shamirText = el("textarea", { "aria-label":"Split pieces", class: "input mono", rows: "4", placeholder: "Paste your split key pieces here (one per line)" });
  const shamirErr = el("p", { class: "alert-err", role: "alert", hidden: true });
  const shamirOut = el("div", { class: "panel-card", hidden: true });
  const shamirBtn = el("button", { type: "button", class: "btn-primary btn-sm", text: "Reassemble key" });
  shamirBtn.addEventListener("click", async () => {
    shamirErr.hidden = true; shamirOut.hidden = true;
    try {
      const sh = await import("./shamir.js");
      const res = await sh.combineShares(shamirText.value);
      const sec = res.secret;
      const isBraveFs = kind.value === "bravefs";
      const isKey32 = kind.value !== "text";
      let fragVal = "", codeVal = "", seedVal = "";
      try {
        if (isBraveFs) {
          const bfsMod = await import("./bravefs-browser.js");
          if (sec.length === 33 && sec[0] === 0x45) {
            seedVal = await bfsMod.formatVaultPaperSeed(sec.subarray(1, 33), { sigMode: "ed25519" });
          } else if (sec.length === 32) {
            seedVal = await bfsMod.formatVaultPaperSeed(sec, { sigMode: "hybrid" });
          } else {
            throw new Error("For a password or text, choose that option and try again.");
          }
        } else if (isKey32) {
          if (sec.length !== 32) throw new Error("For a password or text, choose that option and try again.");
          fragVal = (kind.value === "passkey" ? "#p." : "#k.") + base64UrlEncode(sec);
          codeVal = encodeUnlockCode(sec);
        } else {
          fragVal = new TextDecoder("utf-8", {fatal:true, ignoreBOM:true}).decode(sec);
          codeVal = fragVal;
        }
      } finally { sec.fill(0); }
      shamirOut.textContent = "";
      if (isBraveFs) {
        const copySeedBtn = el("button", { type: "button", class: "btn-primary btn-sm", text: "Copy recovery seed" });
        copySeedBtn.addEventListener("click", async () => {
          if (await copyText(seedVal)) {
            copySeedBtn.textContent = "Copied";
            setTimeout(() => { copySeedBtn.textContent = "Copy recovery seed"; }, 1400);
          }
        });
        shamirOut.append(
          el("span", { class: "proof-title is-jade", text: res.mode === "otp" ? "Reassembled from pure 2-of-2 split pieces" : `Reassembled from ${res.usedShares} (${res.threshold} of ${res.total}) pieces` }),
          el("div", { class: "fp-box", text: seedVal }),
          el("div", { class: "row" },
            copySeedBtn,
            openFiles ? el("button", { type: "button", class: "btn-outline btn-sm", text: "Open in Files", onclick: () => openFiles({ recoveredSeed: seedVal }) }) : null
          )
        );
      } else {
        shamirOut.append(
          el("span", { class: "proof-title is-jade", text: res.mode === "otp" ? "Reassembled from pure 2-of-2 split pieces" : `Reassembled from ${res.usedShares} (${res.threshold} of ${res.total}) pieces` }),
          el("div", { class: "fp-box", text: isKey32 ? `Link key: ${fragVal}\nUnlock code: ${codeVal}` : fragVal }),
          el("div", { class: "row" },
            el("button", { type: "button", class: "btn-primary btn-sm", text: isKey32 ? "Copy link key" : "Copy secret", onclick: () => copyText(fragVal) }),
            isKey32 ? el("button", { type: "button", class: "btn-outline btn-sm", text: "Copy unlock code", onclick: () => copyText(codeVal) }) : null
          )
        );
      }
      shamirOut.hidden = false;
    } catch (e) {
      shamirErr.textContent = e.message || "Could not reassemble those pieces.";
      shamirErr.hidden = false;
    }
  });
  const shamirPanel = el("div", { class: "sub-panel", hidden: true },
    el("p", { class: "body-muted", text: "Combine pieces from a key that was split across people or devices. Everything stays inside your browser." }),
    kind, shamirText, shamirErr, el("div", { class: "row" }, shamirBtn), shamirOut
  );

  const mainPanel = el("div", { class: "sub-panel" },
    el("div", { class: "stack" },
      el("label", { class: "label-sm", text: "Paste a private link" }),
      el("div", { class: "share-strip" }, urlInput, openBtn),
      errLine
    ),
    el("div", { class: "divider-or", text: "or" }),
    dropArea
  );

  const tabLink = el("button", { type: "button", class: "sub-tab is-on", role: "tab", "aria-selected": "true", text: "Link or saved file" });
  const tabShamir = el("button", { type: "button", class: "sub-tab", role: "tab", "aria-selected": "false", text: "Reassemble split key" });
  const setOpenSub = (isShamir) => {
    mainPanel.hidden = isShamir;
    shamirPanel.hidden = !isShamir;
    tabLink.classList.toggle("is-on", !isShamir);
    tabShamir.classList.toggle("is-on", isShamir);
    tabLink.setAttribute("aria-selected", String(!isShamir));
    tabShamir.setAttribute("aria-selected", String(isShamir));
  };
  tabLink.addEventListener("click", () => setOpenSub(false));
  tabShamir.addEventListener("click", () => setOpenSub(true));

  mount.append(
    el("div", { class: "purpose" },
      el("h1", { class: "purpose-title", text: "Open a private drop" }),
      el("p", { class: "purpose-sub", text: "Everything unlocks inside your browser. Any key in a link is removed from your address bar right away." })
    ),
    el("div", { class: "sub-tabs", role: "tablist" }, tabLink, tabShamir),
    mainPanel,
    shamirPanel
  );
  if (initialFile) await loadLocalFile(initialFile);
  return () => {};
}
