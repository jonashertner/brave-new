// Lazy-loaded sealing execution, darkroom negative cross-fade, Wire Proof modal,
// Split key (k-of-n Shamir + pure 2-of-2 one-time pad), Dual-Cipher Cascade (always on),
// Hybrid PQ receipts & self-contained offline backup
import { formatSealCode, renderSealSvg } from "./seal-art.js";
import * as bne2 from "./bne2.js";

const ENC = new TextEncoder();
const MAX_HOSTED_PLAIN = 50 * 1024 * 1024;
const MAX_HOSTED_WIRE = 60 * 1024 * 1024;
const UPLOAD_TIMEOUT_MS = 30000;
const TTL = { burn: 86400, "1h": 3600, "24h": 86400, "7d": 604800 };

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

let activeClipTimer = null;
export function cancelClipboardTimer() {
  if (activeClipTimer !== null) clearTimeout(activeClipTimer);
  activeClipTimer = null;
}

// Other applications may have copied new content since the original click.
export function scheduleClipboardReminder(statusEl, seconds = 60) {
  cancelClipboardTimer();
  statusEl.hidden = false;
  statusEl.textContent = "Reminder in " + seconds + "s";
  activeClipTimer = setTimeout(() => {
    activeClipTimer = null;
    statusEl.textContent = "Clear your clipboard if the link or code is still there.";
  }, seconds * 1000);
}

async function sealSymmetricOffloaded(rawPlain, opts) {
  const heavy = Boolean(opts.passphrase) || rawPlain.byteLength > 262144;
  if (heavy) {
    try {
      const wasm = await import("./wasm-accel.js");
      const copy = new Uint8Array(rawPlain);
      return await wasm.runWithWorkerFallback(
        "bne2_seal",
        { plain: copy, opts },
        () => bne2.sealSymmetric(rawPlain, opts),
        [copy.buffer]
      );
    } catch {}
  }
  return bne2.sealSymmetric(rawPlain, opts);
}

export async function openWireProofModal(ciphertextBytes, meta = {}) {
  const dlg = document.getElementById("wire-proof-dialog");
  const body = document.getElementById("wire-proof-body");
  if (!dlg || !body) return;
  const authMod = await import("./safety-auth.js");
  const info = authMod.inspectWireProof(ciphertextBytes, meta);
  body.textContent = "";

  const pct = Math.min(100, Math.round((info.shannonBitsPerByte / 8) * 100));
  const kvPairs = [
    ["Wire magic & version", `${info.protocol} v${info.version} · flags ${info.flagsHex}`],
    ["Cipher & KDF", info.kdf],
    [
      "Size-hiding padding",
      info.originalBytes !== null && info.paddedBytes !== null
        ? `Hidden size: ${bne2.formatBytes(info.paddedBytes)} (from ${bne2.formatBytes(info.originalBytes)} · ${bne2.formatBytes(info.ciphertextBytes)} on wire)`
        : `${bne2.formatBytes(info.ciphertextBytes)} (${info.ciphertextBytes} B total)`,
    ],
    ["Chunk framing", `${info.chunks} x ${bne2.formatBytes(info.chunkSize)} authenticated frames`],
    ["Measured entropy", `${info.shannonBitsPerByte} bits/byte (max 8.0000 · ${info.distinctBytes}/256 byte values)`],
  ];
  if (info.rtagHex) kvPairs.push(["Blinded rtag (32 B)", info.rtagHex]);
  if (info.saltHex) kvPairs.push(["Salt & nonce prefix", info.noncePrefixHex ? `${info.saltHex} · ${info.noncePrefixHex}` : info.saltHex]);
  if (info.cmt4Hex) kvPairs.push(["CMT-4 commitment (32 B)", info.cmt4Hex]);
  if (meta.ciphertextSha256) kvPairs.push(["Ciphertext SHA-256", meta.ciphertextSha256]);
  if (meta.endpoint) kvPairs.push(["Transport boundary", meta.endpoint]);

  const dl = el("dl", { class: "kv" });
  for (const [k, v] of kvPairs) dl.append(el("dt", { text: k }), el("dd", { text: v }));

  const barSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  barSvg.setAttribute("viewBox", "0 0 100 4");
  barSvg.setAttribute("width", "100%");
  barSvg.setAttribute("height", "5");
  barSvg.setAttribute("aria-hidden", "true");
  const bgRect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bgRect.setAttribute("x", "0"); bgRect.setAttribute("y", "0"); bgRect.setAttribute("width", "100"); bgRect.setAttribute("height", "4"); bgRect.setAttribute("rx", "2"); bgRect.setAttribute("fill", "currentColor"); bgRect.setAttribute("opacity", "0.14");
  const fgRect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  fgRect.setAttribute("x", "0"); fgRect.setAttribute("y", "0"); fgRect.setAttribute("width", String(pct)); fgRect.setAttribute("height", "4"); fgRect.setAttribute("rx", "2"); fgRect.setAttribute("fill", "var(--verd)");
  barSvg.append(bgRect, fgRect);

  body.append(
    el("div", { class: "proof-col is-local" },
      el("span", { class: "proof-title is-jade", text: "Zero-knowledge wire guarantee" }),
      el("p", { class: "caption", text: "0 plaintext bytes · 0 filename bytes · 0 key bytes transmitted to any server." }),
      meta.keyDisplay ? el("div", { class: "shield-box", text: `Local key: ${meta.keyDisplay}` }) : null
    ),
    el("div", { class: "proof-col" },
      el("span", { class: "proof-title", text: "Cryptographic telemetry" }),
      dl,
      barSvg
    ),
    el("div", { class: "proof-col" },
      el("span", { class: "proof-title", text: "First 64 wire bytes (hex)" }),
      el("pre", { class: "hex-box", text: info.first64Hex })
    )
  );
  dlg._ret = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  dlg.showModal();
}

function wireSealedOnce($, st, onNewDrop) {
  if (st.sealedWired) return;
  st.sealedWired = true;
  if (!$("sealed-output")) {
    $("sealed-state").innerHTML =
      '<div class="seal-top">' +
        '<div class="seal-lead">' +
          '<div id="seal-stamp-slot" class="seal-slot" title="Unique visual seal derived from this drop\x27s math. It changes for every drop and opens when read."></div>' +
          '<div class="seal-copy">' +
            '<h2 id="sealed-heading" class="disp-h">Sealed on your device.</h2>' +
            '<p id="sealed-summary" class="body-muted"></p>' +
            '<div class="seal-pills">' +
              '<span id="copied-badge" class="pill-verd" hidden><span class="dot-verd" aria-hidden="true"></span>Copied</span>' +
              '<span id="seal-code-display" class="pill-code mono" data-brave-seal-code title="Short fingerprint code matching this drop\x27s visual seal." hidden></span>' +
              '<span id="signed-badge" class="pill-verd" hidden></span>' +
            '</div>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div id="sealed-copy-bar" class="copy-bar" title="Click anywhere to copy">' +
        '<label for="sealed-output" class="sr-only">Private link</label>' +
        '<input type="text" id="sealed-output" class="mono-field" readonly data-brave-output="url">' +
        '<button type="button" id="copy-sealed-btn" class="copy-inline-btn is-primary" data-brave-action="copy-url">Copy</button>' +
        '<button type="button" id="share-sealed-btn" class="copy-icon-btn" aria-label="Share" title="Share" hidden>' +
          '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M8 2.5v7.5M5 5.3 8 2.5l3 2.8M3.5 9.5v3a1 1 0 0 0 1 1h7a1 1 0 0 0 1-1v-3" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
        '</button>' +
      '</div>' +
      '<div class="tool-grid">' +
        '<button type="button" id="qr-toggle-btn" class="tool-slot" aria-expanded="false" aria-controls="qr-panel">' +
          '<svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><path d="M2.5 2.5h4v4h-4Zm7 0h4v4h-4Zm-7 7h4v4h-4Zm7 1.5h1.5V9.5h2.5v4H9.5v-1.5" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round"/></svg>' +
          '<span>QR</span>' +
        '</button>' +
        '<button type="button" id="verify-toggle-btn" class="tool-slot" data-brave-action="wire-view">' +
          '<svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><circle cx="7.2" cy="7.2" r="4.4" fill="none" stroke="currentColor" stroke-width="1.25"/><path d="m10.6 10.6 2.9 2.9" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>' +
          '<span>Inspect proof</span>' +
        '</button>' +
        '<button type="button" id="shamir-toggle-btn" class="tool-slot" aria-expanded="false" aria-controls="shamir-drawer">' +
          '<svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><circle cx="4.5" cy="8" r="2.2" fill="none" stroke="currentColor" stroke-width="1.25"/><path d="M6.7 8H10l2.8-2.8M10 8l2.8 2.8" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
          '<span>Split key</span>' +
        '</button>' +
        '<button type="button" id="backup-html-btn" class="tool-slot">' +
          '<svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><path d="M8 2.5v7.5m0 0-3-3m3 3 3-3M3 13h10" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
          '<span>Save offline</span>' +
        '</button>' +
      '</div>' +
      '<div class="clip-row">' +
        '<label class="clip-toggle"><input type="checkbox" id="remind-clip"><span>Remind me to clear the clipboard after copying (60s)</span></label>' +
        '<div class="row">' +
          '<span id="clip-countdown" role="status" hidden></span>' +
          '<button type="button" id="two-ch-quick-btn" class="link-btn" hidden>Send link &amp; code separately</button>' +
          '<button type="button" id="cli-toggle-btn" class="link-btn mono" aria-expanded="false" aria-controls="cli-drawer">CLI</button>' +
        '</div>' +
      '</div>' +
      '<p id="offline-key-note" class="note-callout" hidden></p>' +
      '<div id="qr-panel" class="qr-panel" hidden>' +
        '<button type="button" id="qr-wrap" class="qr-box" aria-label="Enlarge QR"></button>' +
        '<div class="stack"><strong class="label-sm">Scan with phone</strong><span class="caption">Tap to enlarge. The secret key goes straight to the camera.</span></div>' +
      '</div>' +
      '<div id="shamir-drawer" class="shamir-drawer" hidden></div>' +
      '<div id="cli-drawer" class="cli-drawer" hidden></div>' +
      '<div class="sealed-foot">' +
        '<button type="button" id="burn-now-btn" class="btn-burn-soft" hidden data-brave-action="burn-now">Burn now</button>' +
        '<button type="button" id="new-drop-btn" class="btn-outline btn-sm" data-brave-action="new-envelope">Seal another</button>' +
      '</div>';
  }
  if (!$("cli-open-cmd")) {
    $("cli-drawer").innerHTML =
      '<div class="cli-row"><span class="cli-lbl">Open from terminal</span><code id="cli-open-cmd" class="cli-code"></code><button type="button" id="cli-copy-open" class="quiet-btn mono">Copy</button></div>' +
      '<div id="cli-meta-row" class="cli-row"><span class="cli-lbl">Check status without opening</span><code id="cli-meta-cmd" class="cli-code"></code><button type="button" id="cli-copy-meta" class="quiet-btn mono">Copy</button></div>';
  }
  const on = (id, ev, fn) => $(id).addEventListener(ev, fn);
  if (onNewDrop) on("new-drop-btn", "click", () => { cancelClipboardTimer(); onNewDrop(); });
  const tog = (p, b) => {
    const o = $(p).hidden;
    $(p).hidden = !o;
    $(b).classList.toggle("is-on", o);
    $(b).setAttribute("aria-expanded", String(o));
  };
  on("qr-toggle-btn", "click", () => tog("qr-panel", "qr-toggle-btn"));
  on("cli-toggle-btn", "click", () => tog("cli-drawer", "cli-toggle-btn"));
  on("verify-toggle-btn", "click", () => {
    if (!st.last?.ciphertext) return;
    openWireProofModal(st.last.ciphertext, {
      originalBytes: st.last.originalBytes,
      paddedBytes: st.last.paddedBytes,
      chunks: st.last.chunks,
      ciphertextSha256: st.last.ciphertextSha256,
      keyDisplay: st.last.keyDisplay,
      endpoint: st.last.endpoint,
    });
  });
  on("shamir-toggle-btn", "click", async () => {
    tog("shamir-drawer", "shamir-toggle-btn");
    if (!$("shamir-drawer").hidden && st.last?.keyBytes) {
      await renderShamirSplit($("shamir-drawer"), st.last.keyBytes, { shareUrl: st.last.shareUrl || "", defaultTab: st.last.shareUrl ? "twoch" : "shamir" });
    }
  });
  on("two-ch-quick-btn", "click", async () => {
    if (!st.last?.keyBytes) return;
    $("shamir-drawer").hidden = false;
    $("shamir-toggle-btn").classList.add("is-on");
    $("shamir-toggle-btn").setAttribute("aria-expanded", "true");
    await renderShamirSplit($("shamir-drawer"), st.last.keyBytes, { shareUrl: st.last.shareUrl || "", defaultTab: "twoch" });
  });
  on("cli-copy-open", "click", () => bne2.copyText($("cli-open-cmd").textContent));
  on("cli-copy-meta", "click", () => bne2.copyText($("cli-meta-cmd").textContent));

  const copySealed = async () => {
    const val = $("sealed-output").value;
    if (!val) return;
    const ok = await bne2.copyText(val);
    $("copied-badge").hidden = !ok;
    if (ok && $("remind-clip").checked) scheduleClipboardReminder($("clip-countdown"), 60);
  };
  on("copy-sealed-btn", "click", (e) => { e.stopPropagation(); copySealed(); });
  on("sealed-copy-bar", "click", (e) => {
    if (e.target.closest("#share-sealed-btn")) return;
    $("sealed-output").select();
    copySealed();
  });
  on("remind-clip", "change", () => {
    if (!$("remind-clip").checked) {
      cancelClipboardTimer();
      $("clip-countdown").hidden = true;
    }
  });
  on("share-sealed-btn", "click", (e) => {
    e.stopPropagation();
    if (st.last?.shareUrl) {
      navigator.share?.({ title: "Private link · brave.new", url: st.last.shareUrl }).catch(() => {});
    } else if (st.last?.offlineFile && typeof navigator.share === "function") {
      navigator.share({ title: st.last.fn || "brave-drop.html", files: [st.last.offlineFile] }).catch(() => {});
    }
  });
  on("burn-now-btn", "click", async () => {
    const cur = st.last;
    if (!cur?.blobId || !cur?.deleteToken) return;
    const btn = $("burn-now-btn");
    btn.disabled = true;
    btn.textContent = "Burning...";
    try {
      const res = await fetch(`/api/v1/blobs/${encodeURIComponent(cur.blobId)}`, {
        method: "DELETE",
        headers: { "X-Brave-Delete-Token": cur.deleteToken },
      });
      if (!res.ok && res.status !== 404) {
        const b = await res.json().catch(() => ({}));
        throw new Error(b.error || `Could not burn (${res.status})`);
      }
      cancelClipboardTimer();
      const sha = cur.ciphertextSha256;
      cur.ciphertext?.fill(0);
      cur.keyBytes?.fill(0);
      cur.rawPlain?.fill(0);
      cur.deleteToken = null;
      cur.shareUrl = null;
      cur.keyBytes = null;
      $("two-ch-quick-btn").hidden = true;
      if (sha) $("seal-stamp-slot").innerHTML = renderSealSvg(sha, { broken: true, tone: "burn" });
      $("sealed-heading").textContent = "Link withdrawn.";
      $("sealed-summary").textContent = "This link no longer works. Anyone who already saved a copy can keep it.";
      $("sealed-output").value = "";
      for (const id of [
        "sealed-copy-bar", "qr-panel", "shamir-drawer", "burn-now-btn", "copied-badge",
        "offline-key-note", "cli-drawer", "clip-countdown",
      ]) $(id).hidden = true;
      for (const id of ["qr-toggle-btn", "verify-toggle-btn", "shamir-toggle-btn", "backup-html-btn"]) {
        $(id).disabled = true;
      }
    } catch (e) {
      $("offline-key-note").textContent = e.message || "Could not burn right now.";
      $("offline-key-note").hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = "Burn now";
    }
  });
  on("backup-html-btn", "click", () => exportBackupHtml($, st, $("pass-input").value));
  const qrDlg = $("qr-dialog");
  on("qr-dialog-close", "click", () => qrDlg.close());
  qrDlg.addEventListener("click", (e) => { if (e.target === qrDlg) qrDlg.close(); });
  qrDlg.addEventListener("close", () => { const r = qrDlg._ret; qrDlg._ret = null; r?.focus?.(); });
  on("qr-wrap", "click", () => {
    if (!$("qr-wrap").innerHTML) return;
    $("qr-dialog-svg").innerHTML = $("qr-wrap").innerHTML;
    $("qr-dialog-code").textContent = $("seal-code-display").textContent || "Scan with phone";
    qrDlg._ret = document.activeElement instanceof HTMLElement ? document.activeElement : $("qr-wrap");
    qrDlg.showModal();
  });
}

async function renderShamirSplit(drawer, keyBytes, { shareUrl = "", defaultTab = "" } = {}) {
  const shamir = await import("./shamir.js");
  const keylessUrl = shareUrl ? shareUrl.split("#")[0] : "";
  const hasTwoCh = Boolean(keylessUrl && keylessUrl.includes("/s/"));
  const unlockCode = bne2.encodeUnlockCode(keyBytes);
  let mode = (defaultTab === "twoch" && hasTwoCh) ? "twoch" : (defaultTab || (hasTwoCh ? "twoch" : "shamir"));
  let k = 2, n = 3;

  const kSel = el("select", { class: "rail-btn", "aria-label": "Pieces required" },
    ...[2, 3, 4, 5].map((v) => el("option", { value: String(v), text: `${v} required`, selected: v === 2 }))
  );
  const nSel = el("select", { class: "rail-btn", "aria-label": "Total pieces" },
    ...[3, 4, 5, 6, 7].map((v) => el("option", { value: String(v), text: `of ${v} pieces`, selected: v === 3 }))
  );

  const tabTwoCh = hasTwoCh ? el("button", { type: "button", class: "sub-tab", text: "Link & code" }) : null;
  const tabShamir = el("button", { type: "button", class: "sub-tab", text: "Pieces (k of n)" });
  const tabOtp = el("button", { type: "button", class: "sub-tab", text: "Pure 2-of-2" });

  const makeCopyBtn = (val, label) => {
    const b = el("button", { type: "button", class: "quiet-btn mono", text: label });
    b.addEventListener("click", async () => {
      if (await bne2.copyText(val)) { b.textContent = "Copied"; setTimeout(() => { b.textContent = label; }, 1400); }
    });
    return b;
  };

  const twoChWrap = el("div", { class: "two-ch-grid", hidden: true },
    el("p", { class: "caption", text: "Send the link by email or chat, and send the short unlock code over a separate channel (text message or voice call)." }),
    el("div", { class: "two-ch-box" },
      el("div", { class: "two-ch-head" },
        el("span", { class: "label-sm", text: "1. Link (safe for email or chat)" }),
        makeCopyBtn(keylessUrl, "Copy link")
      ),
      el("code", { class: "two-ch-code", text: keylessUrl })
    ),
    el("div", { class: "two-ch-box" },
      el("div", { class: "two-ch-head" },
        el("span", { class: "label-sm", text: "2. Unlock code (send separately)" }),
        makeCopyBtn(unlockCode, "Copy code")
      ),
      el("code", { class: "two-ch-code", text: unlockCode })
    )
  );

  const ctrlRow = el("div", { class: "row", hidden: true },
    el("span", { class: "caption", text: "Require any chosen number of pieces to unlock. Fewer pieces reveal nothing." }),
    kSel, nSel
  );
  const otpNote = el("p", {
    class: "caption",
    hidden: true,
    text: "Pure 2-of-2 split (zero math assumptions, <= 4 KB). Either piece alone is pure random noise.",
  });
  const listWrap = el("div", { class: "share-list", hidden: true });

  const renderList = (shares) => {
    listWrap.textContent = "";
    shares.forEach((sh, i) => {
      listWrap.append(el("div", { class: "share-item" }, el("code", { text: sh }), makeCopyBtn(sh, `Copy #${i + 1}`)));
    });
  };

  const syncMode = async (next) => {
    mode = next;
    tabTwoCh?.classList.toggle("is-on", mode === "twoch");
    tabShamir.classList.toggle("is-on", mode === "shamir");
    tabOtp.classList.toggle("is-on", mode === "otp");
    twoChWrap.hidden = mode !== "twoch";
    ctrlRow.hidden = mode !== "shamir";
    otpNote.hidden = mode !== "otp";
    listWrap.hidden = mode === "twoch";
    if (mode === "otp") {
      renderList(await shamir.otpSplitSecret(keyBytes));
    } else if (mode === "shamir") {
      k = Number(kSel.value);
      n = Math.max(k, Number(nSel.value));
      nSel.value = String(n);
      renderList(await shamir.splitSecret(keyBytes, k, n));
    }
  };

  tabTwoCh?.addEventListener("click", () => syncMode("twoch"));
  tabShamir.addEventListener("click", () => syncMode("shamir"));
  tabOtp.addEventListener("click", () => syncMode("otp"));
  kSel.addEventListener("change", () => syncMode("shamir"));
  nSel.addEventListener("change", () => syncMode("shamir"));
  drawer.textContent = "";
  drawer.append(
    el("div", { class: "sub-tabs" }, ...(tabTwoCh ? [tabTwoCh, tabShamir, tabOtp] : [tabShamir, tabOtp])),
    twoChWrap,
    ctrlRow,
    otpNote,
    listWrap
  );
  await syncMode(mode);
}

function fillReceipt($, st, { sealed, mode, hasPass, keyDisplay, endpoint, blobId, shareUrl, fn, authMeta }) {
  wireSealedOnce($, st, st.onNewDrop);
  const code = formatSealCode(sealed.ciphertextSha256);
  const tone = mode === "burn" ? "burn" : "jade";
  $("seal-stamp-slot").innerHTML = renderSealSvg(sealed.ciphertextSha256, { tone });
  $("seal-code-display").textContent = code;
  $("seal-code-display").dataset.braveSealCode = code;
  $("seal-code-display").hidden = false;
  if (authMeta) {
    $("signed-badge").textContent = `Signed · ${authMeta.safetyWords}`;
    $("signed-badge").hidden = false;
  } else {
    $("signed-badge").hidden = true;
  }
  $("sealed-copy-bar").hidden = false;
  for (const id of ["qr-toggle-btn", "verify-toggle-btn", "shamir-toggle-btn", "backup-html-btn"]) {
    $(id).disabled = false;
  }
  $("shamir-drawer").hidden = true;
  $("shamir-toggle-btn").classList.remove("is-on");
  $("shamir-toggle-btn").setAttribute("aria-expanded", "false");
  $("shamir-toggle-btn").disabled = !sealed.keyBytes;
  if ($("two-ch-quick-btn")) $("two-ch-quick-btn").hidden = !(mode !== "offline" && sealed.keyBytes && shareUrl);
  $("cli-drawer").hidden = true;
  $("cli-toggle-btn").classList.remove("is-on");

  if (mode === "offline") {
    $("cli-open-cmd").textContent = hasPass ? `node brave-cli.mjs open "${fn}" --pass "<password>"` : `node brave-cli.mjs open "${fn}" --key "${keyDisplay}"`;
    $("cli-meta-row").hidden = true;
  } else {
    $("cli-open-cmd").textContent = hasPass ? `node brave-cli.mjs open "${shareUrl}" --pass "<password>"` : `node brave-cli.mjs open "${shareUrl}"`;
    $("cli-meta-cmd").textContent = `curl -s "${location.origin}/api/v1/blobs/${blobId}/meta"`;
    $("cli-meta-row").hidden = false;
  }
}

export async function saveOfflineEnvelope($, st, rawPlain, pass, originalBytes = null, authMeta = null) {
  const sealed = await sealSymmetricOffloaded(rawPlain, {
    offline: true,
    passphrase: pass,
    argon2Profile: st.kdfProfile || 1,
    dualCipher: true,
  });
  rawPlain.fill(0);
  const { buildOfflineHtml } = await import("./offline-envelope.js");
  const fn = `brave-drop-${new Date().toISOString().slice(0, 10)}.html`;
  const htmlBytes = ENC.encode(buildOfflineHtml(sealed.ciphertext, { hasPassphrase: Boolean(pass), sealHex: sealed.ciphertextSha256 }));
  bne2.triggerDownload(htmlBytes, fn, "text/html;charset=utf-8");
  const offlineFile = typeof File === "function" ? new File([htmlBytes], fn, { type: "text/html" }) : null;
  const canShareOfflineFile = Boolean(
    offlineFile &&
    typeof navigator.share === "function" &&
    typeof navigator.canShare === "function" &&
    navigator.canShare({ files: [offlineFile] })
  );
  const code = pass ? null : bne2.encodeUnlockCode(sealed.keyBytes);
  const keyDisplay = pass ? `Password-protected (${st.kdfProfile === 2 ? "Maximum" : "Standard"}, never saved)` : code;
  st.last = { ...sealed, mode: "offline", hasPass: Boolean(pass), rawPlain: null, fn, offlineFile, code, originalBytes, keyDisplay, endpoint: "Nothing sent over the internet" };

  fillReceipt($, st, { sealed, mode: "offline", hasPass: Boolean(pass), keyDisplay, endpoint: st.last.endpoint, fn, authMeta });

  st.setSealed?.(true);
  $("composer-state").hidden = true;
  $("sealed-state").hidden = false;
  $("backup-html-btn").disabled = true;
  $("share-sealed-btn").hidden = !canShareOfflineFile;
  $("burn-now-btn").hidden = true;
  $("qr-panel").hidden = true;
  $("sealed-heading").textContent = "Offline file saved.";

  if (pass) {
    $("sealed-output").value = fn;
    $("copy-sealed-btn").hidden = true;
    $("offline-key-note").hidden = true;
    $("qr-toggle-btn").disabled = true;
    $("sealed-summary").textContent = `Sealed locally (${bne2.formatBytes(sealed.ciphertext.byteLength)}) · Password-protected · Nothing sent online`;
  } else {
    $("sealed-output").value = code;
    $("copy-sealed-btn").hidden = false;
    $("copy-sealed-btn").textContent = "Copy";
    $("copied-badge").hidden = !(await bne2.copyText(code));
    $("sealed-summary").textContent = `Sealed locally (${bne2.formatBytes(sealed.ciphertext.byteLength)}) · Nothing left your device`;
    $("offline-key-note").textContent = "Save this unlock code separately. The file cannot open without it.";
    $("offline-key-note").hidden = false;
    try {
      $("qr-wrap").innerHTML = (await import("./qr.js")).renderQrSvg(code);
      $("qr-toggle-btn").disabled = false;
    } catch { $("qr-toggle-btn").disabled = true; }
  }
  return { mode: "offline", filename: fn, unlockCode: code, sealCode: formatSealCode(sealed.ciphertextSha256), ciphertextSha256: sealed.ciphertextSha256, bytes: sealed.ciphertext.byteLength };
}

export async function runSealFlow({ $, st, note, pass, runMode, showFb }) {
  const activeMode = runMode || st.mode;
  let authMeta = null;
  if (st.signEnabled && st.senderIdentity) {
    const authMod = await import("./safety-auth.js");
    authMeta = await authMod.signEnvelopeAuth({ note, files: st.files }, st.senderIdentity);
  }
  const originalBytes = ENC.encode(note).byteLength + st.files.reduce((a, f) => a + f.bytes.byteLength, 0);
  const rawPlain = bne2.packEnvelope({ note, files: st.files, auth: authMeta });
  if (activeMode === "offline") return await saveOfflineEnvelope($, st, rawPlain, pass, originalBytes, authMeta);
  if (originalBytes > MAX_HOSTED_PLAIN) {
    rawPlain.fill(0);
    showFb("For files over 50 MB, use direct transfer or save an offline .html file.", "Save offline");
    return null;
  }
  const sealed = await sealSymmetricOffloaded(rawPlain, {
    offline: false,
    passphrase: pass,
    argon2Profile: st.kdfProfile || 1,
    dualCipher: true,
  });
  if (sealed.ciphertext.byteLength > MAX_HOSTED_WIRE) {
    sealed.ciphertext.fill(0);
    sealed.keyBytes?.fill(0);
    rawPlain.fill(0);
    showFb("Encrypted file exceeds the 50 MB online limit.", "Save offline");
    return null;
  }

  let res;
  const ac = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ac ? setTimeout(() => ac.abort(), UPLOAD_TIMEOUT_MS) : null;
  try {
    res = await fetch("/api/v1/blobs", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Brave-Burn": String(activeMode === "burn"), "X-Brave-Ttl": String(TTL[activeMode] || 86400) },
      body: sealed.ciphertext,
      ...(ac ? { signal: ac.signal } : {}),
    });
  } catch (err) {
    sealed.ciphertext.fill(0);
    sealed.keyBytes?.fill(0);
    rawPlain.fill(0);
    const msg = err?.name === "AbortError"
      ? "Upload timed out. Save a self-contained offline .html file instead."
      : "You appear offline. Save a self-contained offline .html file instead.";
    showFb(msg, "Save offline");
    return null;
  } finally { if (timer) clearTimeout(timer); }

  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.id) {
    sealed.ciphertext.fill(0);
    sealed.keyBytes?.fill(0);
    if (res.status >= 500 || res.status === 429) {
      rawPlain.fill(0);
      showFb(`${body.error || `Server temporarily unavailable (${res.status})`}. Save an offline .html file instead.`, "Save offline");
      return null;
    }
    rawPlain.fill(0);
    throw new Error(body.error || `Could not upload (${res.status})`);
  }

  const frag = `${pass ? "#p." : "#k."}${bne2.base64UrlEncode(sealed.keyBytes)}`;
  const url = `${location.origin}/s/${body.id}${frag}`;
  const keyDisplay = `${frag.slice(0, 14)}...${frag.slice(-6)} (256-bit #fragment key)`;
  const endpoint = `POST /api/v1/blobs -> ${body.id.slice(0, 10)}...`;
  st.last = { ...sealed, mode: activeMode, hasPass: Boolean(pass), rawPlain, shareUrl: url, blobId: body.id, deleteToken: body.deleteToken || null, originalBytes, keyDisplay, endpoint };

  fillReceipt($, st, { sealed, mode: activeMode, hasPass: Boolean(pass), keyDisplay, endpoint, blobId: body.id, shareUrl: url, authMeta });

  st.setSealed?.(true);
  $("composer-state").hidden = true;
  $("sealed-state").hidden = false;
  $("backup-html-btn").disabled = false;
  $("copy-sealed-btn").hidden = false;
  $("copy-sealed-btn").textContent = "Copy";
  $("share-sealed-btn").hidden = typeof navigator.share !== "function";
  $("burn-now-btn").hidden = !body.deleteToken;
  $("qr-panel").hidden = true;
  $("sealed-heading").textContent = "Sealed on your device.";
  $("sealed-output").value = url;
  $("offline-key-note").hidden = true;

  const when = activeMode === "burn" ? "One download attempt. Keep a copy until receipt is confirmed." : activeMode === "1h" ? "Expires in 1 hour" : activeMode === "7d" ? "Expires in 7 days" : "Expires in 24 hours";
  const extra = pass ? " · Password required" : "";
  $("sealed-summary").textContent = `The link includes the key · ${when}${extra}`;
  $("copied-badge").hidden = !(await bne2.copyText(url));
  try {
    $("qr-wrap").innerHTML = (await import("./qr.js")).renderQrSvg(url);
    $("qr-toggle-btn").disabled = false;
  } catch { $("qr-toggle-btn").disabled = true; }

  return { url, id: body.id, deleteToken: body.deleteToken || null, mode: activeMode, sealCode: formatSealCode(sealed.ciphertextSha256), ciphertextSha256: sealed.ciphertextSha256, bytes: sealed.ciphertext.byteLength };
}

export async function exportBackupHtml($, st, pass) {
  if (!st.last?.rawPlain) return;
  const { buildOfflineHtml } = await import("./offline-envelope.js");
  const bk = await sealSymmetricOffloaded(st.last.rawPlain, {
    offline: true,
    passphrase: pass,
    argon2Profile: st.kdfProfile || 1,
    dualCipher: true,
    keyBytes: pass ? null : st.last.keyBytes,
  });
  bne2.triggerDownload(ENC.encode(buildOfflineHtml(bk.ciphertext, { hasPassphrase: Boolean(pass), sealHex: bk.ciphertextSha256 })), `brave-backup-${new Date().toISOString().slice(0, 10)}.html`, "text/html;charset=utf-8");
  bk.ciphertext.fill(0);
  if (!pass) {
    $("offline-key-note").textContent = "Keep your complete link. Open the backup file and paste that link to unlock it.";
    $("offline-key-note").hidden = false;
  }
}
// File import lives off the initial render path.
const cSeg=s=>String(s||"").replace(/[\x00-\x1f\x7f\\/]+/g,"").trim();
export async function readEntry(e,p=""){
if(!e)return[];
if(e.isFile){const f=await new Promise(r=>e.file(r,()=>r(null)));return f?[{f,n:p?`${p}/${cSeg(f.name)||"file.bin"}`:cSeg(f.name)||"file.bin"}]:[];}
if(e.isDirectory){const d=cSeg(e.name),nx=d?(p?`${p}/${d}`:d):p,rd=e.createReader(),o=[];for(;;){const b=await new Promise(r=>rd.readEntries(r,()=>r([])));if(!b.length)break;for(const c of b)o.push(...await readEntry(c,nx));}return o;}
return[];
}

export async function consumeShared({ $, st, noteEl, renderChips, checkCap }){
const tok=new URLSearchParams(location.search).get("shared");if(!tok||!/^[0-9a-f]{32}$/.test(tok))return;
history.replaceState(null,"","/");
try{
const r=await fetch(`/_share-handoff/${tok}`,{cache:"no-store"});if(!r.ok)return;
const b=new Uint8Array(await r.arrayBuffer()),ml=b.byteLength>=4?((b[0]<<24)|(b[1]<<16)|(b[2]<<8)|b[3])>>>0:-1;if(ml<0||4+ml>b.byteLength)return;
const m=JSON.parse(new TextDecoder().decode(b.subarray(4,4+ml))),t=[m.title,m.text,m.url].filter(Boolean).join("\n");if(t)noteEl.value=noteEl.value?`${noteEl.value}\n${t}`:t;
for(let o=4+ml,i=0;i<(m.files||[]).length;i++){const f=m.files[i],s=Number(f.size)||0;if(o+s<=b.byteLength){st.files.push({name:f.name||"shared-file.bin",type:f.type||"application/octet-stream",size:s,bytes:b.slice(o,o+s)});o+=s;}}
renderChips();checkCap();$("seal-btn").focus();
}catch{}
}
