/**
 * Lazy-loaded Private File System room (Files tab).
 *
 * Three sub-tabs matching Receive's architectural rhythm:
 *   1. Folders        (Create, Open folder/.bravefs/lease, Browse, Safe Preview, History & Verify, Export)
 *   2. Share & Agents (Scoped BNE-LEASE minter for humans, MCP & Finder + Pending Edit Proposals review)
 *   3. Mount & Sync   (Native Finder/Linux WebDAV mount, multi-device S3/CAS/cloud sync & CLI quick start)
 */

import { copyText, formatBytes, sanitizeFilename, triggerDownload } from "./bne2.js";
import { isSafeRasterImage, safeDownloadMime } from "./open.js";
import * as bfs from "./bravefs-browser.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const MAX_TEXT_PREVIEW_BYTES = 512 * 1024;
const TEXT_MIME_RE = /^(text\/|application\/(json|xml|javascript|x-sh|yaml|toml))/i;
const TEXT_EXT_RE = /\.(txt|md|markdown|json|csv|tsv|xml|yaml|yml|toml|ini|log|js|mjs|ts|css|html|htm|py|rs|go|c|h|sh|sql|lean)$/i;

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

function makeCopyBtn(getText, label = "Copy") {
  const b = el("button", { type: "button", class: "quiet-btn mono", text: label });
  b.addEventListener("click", async () => {
    const val = typeof getText === "function" ? getText() : getText;
    if (!val) return;
    if (await copyText(val)) {
      b.textContent = "Copied";
      setTimeout(() => { b.textContent = label; }, 1400);
    }
  });
  return b;
}

function bytesToDataUri(bytes, mime) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return `data:${mime};base64,${btoa(bin)}`;
}

function isPdfBytes(mime, bytes) {
  const m = String(mime || "").toLowerCase().split(";")[0].trim();
  return (m === "application/pdf" || m === "application/octet-stream") &&
    bytes.byteLength >= 5 &&
    bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46 && bytes[4] === 0x2d;
}

function isLikelyText(name, mime, bytes) {
  if (bytes.byteLength > MAX_TEXT_PREVIEW_BYTES) return false;
  if (bytes.includes(0)) return false;
  return TEXT_MIME_RE.test(mime || "") || TEXT_EXT_RE.test(name || "");
}

function slugName(raw, fallback = "my-files") {
  const s = String(raw || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
  return s || fallback;
}

function shortDate(iso) {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    if (!Number.isFinite(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  } catch {
    return String(iso);
  }
}

function simpleLineDiff(beforeText, afterText) {
  const a = String(beforeText || "").split("\n");
  const b = String(afterText || "").split("\n");
  const out = [];
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max && out.length < 160; i++) {
    if (a[i] === b[i]) {
      if (a[i] !== undefined) out.push(`  ${a[i]}`);
    } else {
      if (a[i] !== undefined) out.push(`- ${a[i]}`);
      if (b[i] !== undefined) out.push(`+ ${b[i]}`);
    }
  }
  if (max > 160) out.push("... (diff truncated)");
  return out.join("\n");
}

function folderSvg() {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 16 16");
  s.setAttribute("width", "14");
  s.setAttribute("height", "14");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", "M2 4.2A1.2 1.2 0 0 1 3.2 3h3l1.3 1.4h5.3A1.2 1.2 0 0 1 14 5.6v6.2A1.2 1.2 0 0 1 12.8 13H3.2A1.2 1.2 0 0 1 2 11.8Z");
  p.setAttribute("fill", "none");
  p.setAttribute("stroke", "currentColor");
  p.setAttribute("stroke-width", "1.25");
  p.setAttribute("stroke-linejoin", "round");
  s.append(p);
  return s;
}

function fileSvg() {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 16 16");
  s.setAttribute("width", "14");
  s.setAttribute("height", "14");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", "M4 2.3h5.2L12.5 5.6V13a.8.8 0 0 1-.8.8H4.3a.8.8 0 0 1-.8-.8V3.1a.8.8 0 0 1 .5-.8ZM9 2.5v3.2h3.2");
  p.setAttribute("fill", "none");
  p.setAttribute("stroke", "currentColor");
  p.setAttribute("stroke-width", "1.2");
  p.setAttribute("stroke-linejoin", "round");
  s.append(p);
  return s;
}

export async function mountFilesRoom(mount) {
  if (!mount) return { dispose() {} };
  mount.className = "paper-card pad-card fs-card";
  mount.textContent = "";

  const state = {
    sub: "folders",
    store: null,
    auth: null,          // vaultKey | leaseCtx | { kind: "archive", files: Map }
    vaultName: "",
    keyFileText: "",
    keyPassphrase: "",
    currentPath: "/",
    filter: "",
    showBackup: false,
    showHistory: false,
    historyData: null,
    verifyResult: null,
    lastExport: null,
    leaseFolder: "/",
    leaseMode: "ro",
    leaseTtl: 86400,
    leaseLabel: "",
    lastLease: null,
    proposals: null,
    pendingOpenStore: null,
    pendingOpenLabel: "",
    pendingArchiveBytes: null,
    pendingArchiveName: "",
    pendingArchiveInfo: null,
    busy: false,
    statusMsg: "",
    errorMsg: "",
    activeUrls: new Set(),
  };

  let previewDlg = null;
  function revokeAllUrls() {
    for (const u of state.activeUrls) {
      try { URL.revokeObjectURL(u); } catch {}
    }
    state.activeUrls.clear();
  }

  function closePreview() {
    revokeAllUrls();
    if (previewDlg?.open) {
      try { previewDlg.close(); } catch {}
    }
    previewDlg?.remove();
    previewDlg = null;
  }

  function resetSession() {
    closePreview();
    try { state.auth?.wipe?.(); } catch {}
    state.store = null;
    state.auth = null;
    state.vaultName = "";
    state.keyFileText = "";
    state.keyPassphrase = "";
    state.currentPath = "/";
    state.filter = "";
    state.showBackup = false;
    state.showHistory = false;
    state.historyData = null;
    state.verifyResult = null;
    state.lastExport = null;
    state.lastLease = null;
    state.proposals = null;
    state.pendingOpenStore = null;
    state.pendingOpenLabel = "";
    state.pendingArchiveBytes = null;
    state.pendingArchiveName = "";
    state.pendingArchiveInfo = null;
    state.statusMsg = "";
    state.errorMsg = "";
  }

  const paneFolders = el("div", { class: "sub-panel" });
  const paneShare = el("div", { class: "sub-panel", hidden: true });
  const paneMount = el("div", { class: "sub-panel", hidden: true });

  const tabs = [
    ["folders", "Folders", paneFolders],
    ["share", "Share & Agents", paneShare],
    ["mount", "Mount & Sync", paneMount],
  ];
  const tabBtns = {};

  function setSub(id) {
    state.sub = id;
    for (const [k, , pane] of tabs) {
      pane.hidden = k !== id;
      tabBtns[k].classList.toggle("is-on", k === id);
      tabBtns[k].setAttribute("aria-selected", String(k === id));
    }
    if (id === "share") renderShare();
    else if (id === "mount") renderMount();
    else renderFolders();
  }

  const tabBar = el(
    "div",
    { class: "sub-tabs", role: "tablist", "aria-label": "Private file system sections" },
    ...tabs.map(([k, lbl]) => {
      const b = el("button", {
        type: "button",
        id: `fs-sub-${k}`,
        class: k === "folders" ? "sub-tab is-on" : "sub-tab",
        role: "tab",
        "aria-selected": String(k === "folders"),
        text: lbl,
        onclick: () => setSub(k),
      });
      tabBtns[k] = b;
      return b;
    })
  );

  function showPreviewModal(name, mime, bytes) {
    closePreview();
    const safeName = sanitizeFilename(name, "file.bin");
    const body = el("div", { class: "modal-body" });
    if (isSafeRasterImage(mime, bytes)) {
      body.append(el("img", { class: "preview-img fs-preview-img", src: bytesToDataUri(bytes, mime), alt: safeName }));
    } else if (isPdfBytes(mime, bytes)) {
      const objUrl = URL.createObjectURL(new Blob([bytes], { type: "application/pdf" }));
      state.activeUrls.add(objUrl);
      body.append(
        el("p", { class: "body-muted", text: `PDF document (${formatBytes(bytes.byteLength)}). Open in a new tab or download safely.` }),
        el("div", { class: "row" },
          el("a", { href: objUrl, target: "_blank", rel: "noopener", class: "btn-primary btn-sm", text: "Open PDF in new tab" }),
          el("button", { type: "button", class: "btn-outline btn-sm", text: "Download PDF", onclick: () => triggerDownload(bytes, safeName, "application/pdf") })
        )
      );
    } else if (isLikelyText(safeName, mime, bytes)) {
      const text = DEC.decode(bytes);
      body.append(
        el("div", { class: "row fs-preview-bar" },
          el("span", { class: "caption mono", text: `${formatBytes(bytes.byteLength)} · UTF-8 text` }),
          makeCopyBtn(text, "Copy text")
        ),
        el("pre", { class: "note-out is-mono fs-preview-text", text })
      );
    } else {
      const headHex = Array.from(bytes.subarray(0, 64)).map((x) => x.toString(16).padStart(2, "0")).join(" ");
      body.append(
        el("p", { class: "body-muted", text: `Binary file (${formatBytes(bytes.byteLength)}). No inline execution is permitted.` }),
        el("pre", { class: "hex-box", text: headHex || "(empty file)" })
      );
    }
    body.append(
      el("div", { class: "row" },
        el("button", { type: "button", class: "btn-outline btn-sm", text: "Download file", onclick: () => triggerDownload(bytes, safeName, safeDownloadMime(mime)) }),
        el("button", { type: "button", class: "quiet-btn", text: "Close", onclick: closePreview })
      )
    );
    previewDlg = el("dialog", { class: "modal", "aria-label": `Preview ${safeName}` },
      el("div", { class: "modal-head" },
        el("h2", { class: "modal-title fs-preview-title", text: safeName }),
        el("button", { type: "button", class: "icon-btn", "aria-label": "Close preview", text: "×", onclick: closePreview })
      ),
      body
    );
    previewDlg.addEventListener("click", (e) => { if (e.target === previewDlg) closePreview(); });
    previewDlg.addEventListener("close", () => { revokeAllUrls(); previewDlg?.remove(); previewDlg = null; });
    document.body.append(previewDlg);
    previewDlg.showModal();
  }

  function isOwner() { return state.auth?.kind === "vault-owner"; }
  function isProposeLease() { return state.auth?.kind === "lease" && state.auth.mode === "propose-rw"; }
  function isReadOnlyLease() { return state.auth?.kind === "lease" && state.auth.mode === "ro"; }
  function isArchiveMode() { return state.auth?.kind === "archive"; }
  function canWrite() { return (isOwner() || isProposeLease()) && !state.store?.readOnly; }

  async function addFilesToCurrentDir(fileList) {
    const arr = Array.from(fileList || []);
    if (!arr.length || !canWrite()) return;
    state.busy = true;
    state.errorMsg = "";
    state.statusMsg = `Encrypting ${arr.length} file${arr.length > 1 ? "s" : ""}...`;
    renderFolders();
    try {
      const mutations = [];
      for (const f of arr) {
        const safe = sanitizeFilename(f.name || "file.bin", "file.bin");
        const targetPath = bfs.joinVaultPath(state.currentPath, safe);
        const bytes = new Uint8Array(await f.arrayBuffer());
        mutations.push({ op: "put", path: targetPath, bytes, mime: f.type || bfs.guessMime(safe), mtime: f.lastModified || Date.now() });
      }
      if (isOwner()) {
        const res = await bfs.commitVaultMutations(state.store, state.auth, mutations, {
          authorNote: `Add ${arr.length} file${arr.length > 1 ? "s" : ""}`,
        });
        state.historyData = null;
        state.statusMsg = `Encrypted and signed ${arr.length} file${arr.length > 1 ? "s" : ""} (snapshot #${res.seq}).`;
      } else if (isProposeLease()) {
        const res = await bfs.proposeWriteWithLease(state.store, state.auth, mutations, {
          authorNote: `Propose ${arr.length} file${arr.length > 1 ? "s" : ""}`,
        });
        state.statusMsg = `Staged edit proposal ${res.proposalSnapId.slice(0, 10)} for owner review.`;
      }
    } catch (e) {
      state.errorMsg = e?.message || "Could not add files.";
      state.statusMsg = "";
    } finally {
      state.busy = false;
      renderFolders();
    }
  }

  async function createFolderInCurrentDir(nameRaw) {
    const name = String(nameRaw || "").trim();
    if (!name || !canWrite()) return;
    state.busy = true;
    state.errorMsg = "";
    try {
      bfs.assertVaultSegment(name);
      const targetPath = bfs.joinVaultPath(state.currentPath, name);
      if (isOwner()) {
        const res = await bfs.makeDir(state.store, state.auth, targetPath, { authorNote: `Create folder ${name}` });
        state.historyData = null;
        state.statusMsg = `Created folder ${name} (snapshot #${res.seq}).`;
      } else if (isProposeLease()) {
        const res = await bfs.proposeWriteWithLease(state.store, state.auth, [{ op: "mkdir", path: targetPath }], {
          authorNote: `Propose folder ${name}`,
        });
        state.statusMsg = `Staged folder proposal ${res.proposalSnapId.slice(0, 10)} for owner review.`;
      }
    } catch (e) {
      state.errorMsg = e?.message || "Could not create folder.";
    } finally {
      state.busy = false;
      renderFolders();
    }
  }

  async function renameEntry(entry, newNameRaw) {
    const newName = String(newNameRaw || "").trim();
    if (!newName || newName === entry.name || !isOwner()) return;
    state.busy = true;
    state.errorMsg = "";
    try {
      bfs.assertVaultSegment(newName);
      const parentSegs = bfs.splitVaultPath(entry.path).slice(0, -1);
      const parentPath = parentSegs.length ? "/" + parentSegs.join("/") : "/";
      const dst = bfs.joinVaultPath(parentPath, newName);
      const res = await bfs.movePath(state.store, state.auth, entry.path, dst, { authorNote: `Rename ${entry.name} to ${newName}` });
      state.historyData = null;
      state.statusMsg = `Renamed to ${newName} (snapshot #${res.seq}).`;
    } catch (e) {
      state.errorMsg = e?.message || "Could not rename item.";
    } finally {
      state.busy = false;
      renderFolders();
    }
  }

  async function deleteEntry(entry) {
    if (!canWrite()) return;
    state.busy = true;
    state.errorMsg = "";
    try {
      if (isOwner()) {
        const res = await bfs.removePath(state.store, state.auth, entry.path, { recursive: entry.kind === "dir", authorNote: `Delete ${entry.name}` });
        state.historyData = null;
        state.statusMsg = `Deleted ${entry.name} (snapshot #${res.seq}).`;
      } else if (isProposeLease()) {
        const res = await bfs.proposeWriteWithLease(state.store, state.auth, [{ op: "rm", path: entry.path, recursive: entry.kind === "dir" }], {
          authorNote: `Propose delete ${entry.name}`,
        });
        state.statusMsg = `Staged removal of ${entry.name} (${res.proposalSnapId.slice(0, 10)}) for owner review.`;
      }
    } catch (e) {
      state.errorMsg = e?.message || "Could not delete item.";
    } finally {
      state.busy = false;
      renderFolders();
    }
  }

  async function openArchiveInMemory(unpacked, nameLabel) {
    const filesMap = new Map();
    for (const f of unpacked.files) filesMap.set(f.path, f);
    state.store = null;
    state.auth = { kind: "archive", meta: unpacked.meta, files: filesMap, wipe() { for (const f of filesMap.values()) f.bytes.fill(0); filesMap.clear(); } };
    state.vaultName = nameLabel || "Offline archive";
    state.currentPath = "/";
    state.filter = "";
    state.pendingArchiveBytes = null;
    state.pendingArchiveInfo = null;
    state.statusMsg = `Opened ${unpacked.files.length} file${unpacked.files.length === 1 ? "" : "s"} from offline archive (read-only).`;
    state.errorMsg = "";
    renderFolders();
  }

  function listArchiveDir(dirPath) {
    const norm = bfs.normalizeVaultPath(dirPath);
    const prefix = norm === "/" ? "/" : norm + "/";
    const dirs = new Set();
    const files = [];
    for (const f of state.auth.files.values()) {
      if (!f.path.startsWith(prefix)) continue;
      const rest = f.path.slice(prefix.length);
      const slash = rest.indexOf("/");
      if (slash >= 0) {
        dirs.add(rest.slice(0, slash));
      } else {
        files.push({ name: rest, path: f.path, kind: "file", size: f.size, mtime: f.mtime, mime: f.mime, bytes: f.bytes });
      }
    }
    const dirRows = [...dirs].sort().map((name) => ({ name, path: bfs.joinVaultPath(norm, name), kind: "dir", size: 0, mtime: 0 }));
    files.sort((a, b) => a.name.localeCompare(b.name));
    return [...dirRows, ...files];
  }

  // =========================================================================
  // Sub-tab 1: Folders (Start Screen + Live File Explorer)
  // =========================================================================

  function renderStartScreen() {
    paneFolders.textContent = "";

    const nameIn = el("input", {
      type: "text",
      id: "fs-create-name",
      class: "input",
      placeholder: "Name (optional, e.g. Personal files or Legal 2026)",
      maxlength: "64",
    });
    const passIn = el("input", {
      type: "password",
      id: "fs-create-pass",
      class: "input",
      placeholder: "Key password (optional)",
      autocomplete: "new-password",
    });
    const showPassBtn = el("button", {
      type: "button",
      class: "quiet-btn",
      text: "Show",
      onclick: () => {
        const s = passIn.type === "password";
        passIn.type = s ? "text" : "password";
        showPassBtn.textContent = s ? "Hide" : "Show";
      },
    });
    const hasDirPicker = typeof window !== "undefined" && typeof window.showDirectoryPicker === "function";
    const pickLocalChk = hasDirPicker ? el("input", { type: "checkbox", id: "fs-create-disk" }) : null;

    const createBtn = el("button", {
      type: "button",
      id: "fs-create-btn",
      class: "btn-primary",
      text: "Create private file system",
      onclick: async () => {
        createBtn.disabled = true;
        createBtn.textContent = "Generating quantum-safe keys...";
        state.errorMsg = "";
        try {
          let targetStore = new bfs.MemoryStore();
          let storeLabel = nameIn.value.trim() || "Private files";
          if (pickLocalChk?.checked && hasDirPicker) {
            const handle = await window.showDirectoryPicker({ mode: "readwrite" });
            targetStore = new bfs.DirectoryHandleStore(handle, { readOnly: false });
            storeLabel = nameIn.value.trim() || handle.name || "Private files";
          }
          const pass = passIn.value;
          const { vaultKey, keyFileText } = await bfs.generateVaultKey({
            label: storeLabel,
            passphrase: pass,
            sigMode: "hybrid",
          });
          await bfs.initVault(targetStore, vaultKey, { deviceId: "browser", authorNote: "Initialize private file system" });
          state.store = targetStore;
          state.auth = vaultKey;
          state.vaultName = storeLabel;
          state.keyFileText = keyFileText;
          state.keyPassphrase = pass;
          state.currentPath = "/";
          state.leaseFolder = "/";
          state.showBackup = true;
          state.statusMsg = targetStore.kind === "directory-handle"
            ? `Created and linked to local folder "${targetStore.name}". Save your key file or recovery sheet below.`
            : "Created locally in this browser. Save your key file below, and export .bravefs or link a local folder when ready.";
          renderFolders();
        } catch (e) {
          if (e?.name !== "AbortError") state.errorMsg = e?.message || "Could not create file system.";
          renderFolders();
        }
      },
    });

    const createCard = el("div", { class: "panel-card" },
      el("strong", { class: "card-h", text: "Start a new private file system" }),
      el("p", { class: "caption", text: "Creates a fresh encrypted root signed with Ed25519 + SLH-DSA-SHAKE-256f. Nothing is uploaded." }),
      nameIn,
      el("div", { class: "fs-pass-wrap" }, passIn, showPassBtn),
      pickLocalChk
        ? el("label", { class: "chk-row" }, pickLocalChk, el("span", { text: "Save directly to a local folder on this computer" }))
        : null,
      createBtn
    );

    // Open existing folder or .bravefs archive
    const dirFallbackInput = el("input", { type: "file", class: "sr-only", webkitdirectory: "", multiple: true, "aria-label": "Choose encrypted folder" });
    dirFallbackInput.addEventListener("change", async () => {
      if (!dirFallbackInput.files?.length) return;
      state.errorMsg = "";
      try {
        const mem = await bfs.MemoryStore.fromFileList(dirFallbackInput.files);
        const firstRel = dirFallbackInput.files[0]?.webkitRelativePath || "folder";
        state.pendingOpenStore = mem;
        state.pendingOpenLabel = firstRel.split("/")[0] || "Selected folder";
        state.pendingArchiveBytes = null;
        state.pendingArchiveInfo = null;
        renderFolders();
      } catch (e) {
        state.errorMsg = e?.message || "Could not read selected folder.";
        renderFolders();
      } finally {
        dirFallbackInput.value = "";
      }
    });

    const archInput = el("input", { type: "file", class: "sr-only", accept: ".bravefs,.pivault,.bne2", "aria-label": "Choose .bravefs file" });
    archInput.addEventListener("change", async () => {
      const f = archInput.files?.[0];
      if (!f) return;
      state.errorMsg = "";
      try {
        const bytes = new Uint8Array(await f.arrayBuffer());
        state.pendingArchiveBytes = bytes;
        state.pendingArchiveName = f.name;
        state.pendingArchiveInfo = bfs.inspectOfflineArchiveHeader(bytes);
        state.pendingOpenStore = null;
        state.pendingOpenLabel = "";
        renderFolders();
      } catch (e) {
        state.errorMsg = e?.message || "Could not recognize archive file.";
        renderFolders();
      } finally {
        archInput.value = "";
      }
    });

    const openFolderBtn = el("button", {
      type: "button",
      id: "fs-open-folder-btn",
      class: "btn-outline btn-sm",
      text: "Open folder",
      onclick: async () => {
        if (hasDirPicker) {
          try {
            let handle;
            try { handle = await window.showDirectoryPicker({ mode: "readwrite" }); }
            catch { handle = await window.showDirectoryPicker({ mode: "read" }); }
            let ro = false;
            try {
              const perm = await handle.queryPermission?.({ mode: "readwrite" });
              if (perm && perm !== "granted") ro = true;
            } catch {}
            state.pendingOpenStore = new bfs.DirectoryHandleStore(handle, { readOnly: ro });
            state.pendingOpenLabel = handle.name || "Local folder";
            state.pendingArchiveBytes = null;
            state.pendingArchiveInfo = null;
            state.errorMsg = "";
            renderFolders();
            return;
          } catch (e) {
            if (e?.name === "AbortError") return;
          }
        }
        dirFallbackInput.click();
      },
    });

    const openArchiveBtn = el("button", {
      type: "button",
      id: "fs-open-archive-btn",
      class: "btn-outline btn-sm",
      text: "Open .bravefs file",
      onclick: () => archInput.click(),
    });

    const openCard = el("div", { class: "panel-card" },
      el("strong", { class: "card-h", text: "Open an existing file system" }),
      el("p", { class: "caption", text: "Open an encrypted folder from disk, USB, or cloud sync using your key file, recovery seed, or a scoped folder lease." }),
      dirFallbackInput,
      archInput,
      el("div", { class: "row" }, openFolderBtn, openArchiveBtn)
    );

    // Unlock form for selected folder
    if (state.pendingOpenStore) {
      let keyFileStr = "";
      let needsPass = false;
      const keyFileIn = el("input", { type: "file", class: "sr-only", accept: ".bravefs-key,.json,.txt", "aria-label": "Choose .bravefs-key file" });
      const keyStatus = el("span", { class: "caption", text: "No key file chosen" });
      const credIn = el("textarea", {
        class: "input fs-cred-in",
        rows: "2",
        placeholder: "Or paste BRAVEFS-SEED-V1-... recovery seed or BNELEASE1.... lease token",
      });
      const keyPassIn = el("input", {
        type: "password",
        class: "input",
        placeholder: "Key file password (if protected)",
        hidden: true,
      });

      keyFileIn.addEventListener("change", async () => {
        const f = keyFileIn.files?.[0];
        if (!f) return;
        keyFileStr = await f.text();
        needsPass = bfs.isEncryptedKeyFileText(keyFileStr);
        keyPassIn.hidden = !needsPass;
        keyStatus.textContent = needsPass ? `${f.name} (password protected)` : `${f.name} ready`;
      });

      const unlockBtn = el("button", {
        type: "button",
        id: "fs-unlock-btn",
        class: "btn-primary btn-sm",
        text: "Unlock folder",
        onclick: async () => {
          unlockBtn.disabled = true;
          unlockBtn.textContent = "Verifying & unlocking...";
          state.errorMsg = "";
          try {
            const pasted = credIn.value.trim();
            if (pasted.startsWith("BNELEASE1.")) {
              const lease = await bfs.parseAndVerifyLease(pasted);
              await bfs.listPath(state.pendingOpenStore, lease, lease.subtreePath);
              state.store = state.pendingOpenStore;
              state.auth = lease;
              state.vaultName = lease.label || state.pendingOpenLabel;
              state.currentPath = lease.subtreePath;
              state.pendingOpenStore = null;
              state.statusMsg = `Opened leased folder ${lease.subtreePath} (${lease.mode === "ro" ? "read-only" : "propose edits"}).`;
            } else {
              const src = pasted || keyFileStr;
              const vk = await bfs.loadVaultKey(src, { passphrase: keyPassIn.value });
              const head = await state.pendingOpenStore.getHead("main");
              if (!head) throw new Error("This folder does not contain an initialized private file system (missing heads/main).");
              await bfs.verifyAndReadSnapshot(state.pendingOpenStore, head, { vaultKey: vk, allowProposal: false });
              state.store = state.pendingOpenStore;
              state.auth = vk;
              state.vaultName = vk.label || state.pendingOpenLabel;
              state.keyFileText = keyFileStr || await bfs.serializeVaultKey(vk, { passphrase: keyPassIn.value });
              state.currentPath = "/";
              state.leaseFolder = "/";
              state.pendingOpenStore = null;
              state.statusMsg = "Unlocked and verified latest signed snapshot.";
            }
            renderFolders();
          } catch (e) {
            state.errorMsg = e?.message || "Could not unlock folder.";
            renderFolders();
          }
        },
      });

      openCard.append(
        el("div", { class: "fs-unlock-box" },
          el("div", { class: "row fs-between" },
            el("span", { class: "pill-verd", text: `Folder: ${state.pendingOpenLabel}` }),
            el("button", { type: "button", class: "quiet-btn", text: "Clear", onclick: () => { state.pendingOpenStore = null; renderFolders(); } })
          ),
          keyFileIn,
          el("div", { class: "row" },
            el("button", { type: "button", class: "btn-outline btn-sm", text: "Choose .bravefs-key", onclick: () => keyFileIn.click() }),
            keyStatus
          ),
          credIn,
          keyPassIn,
          unlockBtn
        )
      );
    }

    // Unlock form for selected .bravefs / .pivault archive
    if (state.pendingArchiveBytes && state.pendingArchiveInfo) {
      const info = state.pendingArchiveInfo;
      let keyFileStr = "";
      const secretIn = el("input", {
        type: "password",
        class: "input",
        placeholder: info.kind === "pivault" ? "Paste BRAVEFS-SEED-V1-... or choose .bravefs-key below" : (info.needsPassphrase ? "Archive password" : "Archive unlock code (XXXX-XXXX-...)"),
      });
      const passInArch = el("input", {
        type: "password",
        class: "input",
        placeholder: info.kind === "pivault" ? "Key / archive password (if set)" : "Additional password (if set)",
        hidden: !(info.kind === "pivault" || (info.needsPassphrase && info.needsUnlockCode)),
      });
      const keyFileIn = el("input", { type: "file", class: "sr-only", accept: ".bravefs-key,.json,.txt" });
      const keyLbl = el("span", { class: "caption", text: "" });
      keyFileIn.addEventListener("change", async () => {
        const f = keyFileIn.files?.[0];
        if (!f) return;
        keyFileStr = await f.text();
        keyLbl.textContent = `${f.name} loaded`;
        passInArch.hidden = false;
      });
      const openArchBtn = el("button", {
        type: "button",
        class: "btn-primary btn-sm",
        text: "Unlock archive",
        onclick: async () => {
          openArchBtn.disabled = true;
          openArchBtn.textContent = "Decrypting archive...";
          state.errorMsg = "";
          try {
            let unpacked;
            if (info.kind === "pivault") {
              const vk = await bfs.loadVaultKey(keyFileStr || secretIn.value.trim(), { passphrase: passInArch.value });
              unpacked = await bfs.extractOfflineArchive(state.pendingArchiveBytes, { vaultKey: vk, passphrase: passInArch.value });
              vk.wipe();
            } else if (info.needsPassphrase && !info.needsUnlockCode) {
              unpacked = await bfs.extractOfflineArchive(state.pendingArchiveBytes, { passphrase: secretIn.value });
            } else {
              unpacked = await bfs.extractOfflineArchive(state.pendingArchiveBytes, { unlockCode: secretIn.value.trim(), passphrase: passInArch.value });
            }
            await openArchiveInMemory(unpacked, state.pendingArchiveName);
          } catch (e) {
            state.errorMsg = e?.message || "Could not unlock archive.";
            renderFolders();
          }
        },
      });
      openCard.append(
        el("div", { class: "fs-unlock-box" },
          el("div", { class: "row fs-between" },
            el("span", { class: "pill-verd", text: `Archive: ${state.pendingArchiveName}` }),
            el("button", { type: "button", class: "quiet-btn", text: "Clear", onclick: () => { state.pendingArchiveBytes = null; state.pendingArchiveInfo = null; renderFolders(); } })
          ),
          info.kind === "pivault" ? el("div", { class: "row" }, keyFileIn, el("button", { type: "button", class: "btn-outline btn-sm", text: "Choose .bravefs-key", onclick: () => keyFileIn.click() }), keyLbl) : null,
          secretIn,
          passInArch,
          openArchBtn
        )
      );
    }

    if (state.errorMsg) paneFolders.append(el("p", { class: "alert-err", role: "alert", text: state.errorMsg }));
    paneFolders.append(createCard, el("div", { class: "divider-or", text: "or" }), openCard);
  }

  async function renderExplorer() {
    paneFolders.textContent = "";

    let badgeText = "Owner · read-write";
    let badgeClass = "pill-verd";
    if (isReadOnlyLease()) {
      badgeText = `Lease · read-only · expires ${shortDate(state.auth.expiresAt)}`;
      badgeClass = "pill-code";
    } else if (isProposeLease()) {
      badgeText = `Lease · propose edits · expires ${shortDate(state.auth.expiresAt)}`;
      badgeClass = "pill-verd";
    } else if (isArchiveMode()) {
      badgeText = "Offline archive · read-only";
      badgeClass = "pill-code";
    } else if (state.store?.readOnly) {
      badgeText = "Owner · read-only folder";
      badgeClass = "pill-code";
    }

    const hasDirPicker = typeof window !== "undefined" && typeof window.showDirectoryPicker === "function";
    const actionPills = [];
    if (isOwner()) {
      actionPills.push(el("button", {
        type: "button",
        class: state.showBackup ? "quiet-btn is-on" : "quiet-btn",
        text: "Backup key",
        onclick: () => { state.showBackup = !state.showBackup; renderFolders(); },
      }));
      actionPills.push(el("button", {
        type: "button",
        id: "fs-history-btn",
        class: state.showHistory ? "quiet-btn is-on" : "quiet-btn",
        text: "History & Verify",
        onclick: async () => {
          state.showHistory = !state.showHistory;
          if (state.showHistory && !state.historyData) {
            try { state.historyData = await bfs.vaultLog(state.store, state.auth, { limit: 25 }); }
            catch (e) { state.errorMsg = e?.message || "Could not load history."; }
          }
          renderFolders();
        },
      }));
    }
    if (!isArchiveMode()) {
      actionPills.push(el("button", {
        type: "button",
        id: "fs-export-btn",
        class: "quiet-btn",
        text: "Export .bravefs",
        onclick: async () => {
          state.busy = true;
          state.errorMsg = "";
          state.statusMsg = "Exporting self-contained .bravefs archive...";
          renderFolders();
          try {
            const exp = await bfs.exportSubtreeOffline(state.store, state.auth, { subtreePath: state.currentPath, format: "bundle" });
            const fn = `${slugName(state.vaultName, "private-files")}.bravefs`;
            triggerDownload(exp.archiveBytes, fn, "application/octet-stream");
            state.lastExport = { fileName: fn, unlockCode: exp.unlockCode, fileCount: exp.fileCount, bytes: exp.bytes };
            state.statusMsg = `Downloaded ${fn} (${exp.fileCount} files). Save the unlock code below separately.`;
          } catch (e) {
            state.errorMsg = e?.message || "Export failed.";
            state.statusMsg = "";
          } finally {
            state.busy = false;
            renderFolders();
          }
        },
      }));
    }
    if (isOwner() && state.store?.kind === "memory" && hasDirPicker) {
      actionPills.push(el("button", {
        type: "button",
        class: "quiet-btn",
        text: "Save to folder",
        onclick: async () => {
          try {
            const handle = await window.showDirectoryPicker({ mode: "readwrite" });
            const diskStore = new bfs.DirectoryHandleStore(handle, { readOnly: false });
            await state.store.copyToStore(diskStore);
            state.store = diskStore;
            state.statusMsg = `Saved encrypted store to folder "${handle.name}". Edits now write directly to disk.`;
            renderFolders();
          } catch (e) {
            if (e?.name !== "AbortError") { state.errorMsg = e?.message || "Could not link folder."; renderFolders(); }
          }
        },
      }));
    }
    actionPills.push(el("button", {
      type: "button",
      class: "quiet-btn",
      text: "Lock",
      onclick: () => { resetSession(); renderFolders(); },
    }));

    paneFolders.append(
      el("div", { class: "fs-head-bar" },
        el("div", { class: "fs-head-meta" },
          el("strong", { class: "card-h", text: state.vaultName || "Private file system" }),
          el("span", { class: badgeClass, text: badgeText }),
          state.verifyResult?.ok
            ? el("span", { class: "pill-verd", text: `Verified · ${state.verifyResult.snapshotsVerified} snapshots` })
            : null
        ),
        el("div", { class: "row fs-actions-row" }, ...actionPills)
      )
    );

    if (state.errorMsg) paneFolders.append(el("p", { class: "alert-err", role: "alert", text: state.errorMsg }));
    if (state.statusMsg) paneFolders.append(el("p", { class: "note-callout", role: "status", text: state.statusMsg }));

    // Export unlock code callout
    if (state.lastExport) {
      paneFolders.append(
        el("div", { class: "panel-card" },
          el("div", { class: "row fs-between" },
            el("strong", { class: "label-sm", text: `Offline archive unlock code (${state.lastExport.fileName})` }),
            el("button", { type: "button", class: "quiet-btn", text: "Dismiss", onclick: () => { state.lastExport = null; renderFolders(); } })
          ),
          el("div", { class: "cmd-row" },
            el("code", { class: "mono", text: state.lastExport.unlockCode }),
            makeCopyBtn(state.lastExport.unlockCode, "Copy code")
          )
        )
      );
    }

    // Backup key drawer (owner only)
    if (isOwner() && state.showBackup) {
      const sharesSlot = el("div", { class: "share-list", hidden: true });
      const shamirBtn = el("button", {
        type: "button",
        class: "btn-outline btn-sm",
        text: "Split key (2 of 3)",
        onclick: async () => {
          const shares = await bfs.splitVaultKeyShares(state.auth, 2, 3);
          sharesSlot.textContent = "";
          sharesSlot.hidden = false;
          shares.forEach((s, i) => {
            sharesSlot.append(
              el("div", { class: "share-item" },
                el("code", { text: s }),
                makeCopyBtn(s, `Copy #${i + 1}`)
              )
            );
          });
        },
      });
      paneFolders.append(
        el("div", { class: "panel-card fs-backup-card" },
          el("div", { class: "row fs-between" },
            el("strong", { class: "label-sm", text: "Save your private key" }),
            el("button", { type: "button", class: "quiet-btn", text: "Hide", onclick: () => { state.showBackup = false; renderFolders(); } })
          ),
          el("p", { class: "caption", text: "No server has a copy of this key. Save your .bravefs-key file or print the paper recovery sheet before adding important records." }),
          el("div", { class: "safety-box" },
            el("span", { class: "caption", text: `6-word safety phrase: ${state.auth.safetyWords}` }),
            el("span", { class: "mono fs-seed-line", text: state.auth.paperSeed })
          ),
          el("div", { class: "row" },
            el("button", {
              type: "button",
              class: "btn-primary btn-sm",
              text: "Download .bravefs-key",
              onclick: () => triggerDownload(ENC.encode(state.keyFileText), `${slugName(state.vaultName, "my")}.bravefs-key`, "application/json"),
            }),
            el("button", {
              type: "button",
              class: "btn-outline btn-sm",
              text: "Paper recovery sheet",
              onclick: () => {
                const html = bfs.buildVaultRecoverySheetHtml({
                  label: state.vaultName,
                  vaultId: state.auth.vaultId,
                  safetyWords: state.auth.safetyWords,
                  paperSeed: state.auth.paperSeed,
                  createdAt: new Date().toISOString().slice(0, 10),
                });
                triggerDownload(ENC.encode(html), `${slugName(state.vaultName, "my")}-recovery-sheet.html`, "text/html; charset=utf-8");
              },
            }),
            makeCopyBtn(state.auth.paperSeed, "Copy seed"),
            shamirBtn
          ),
          sharesSlot
        )
      );
    }

    // Breadcrumbs & search filter
    const minScope = state.auth?.kind === "lease" ? state.auth.subtreePath : "/";
    const curSegs = bfs.splitVaultPath(state.currentPath);
    const minSegs = bfs.splitVaultPath(minScope);
    const crumbs = el("nav", { class: "fs-crumbs", "aria-label": "Folder path" });
    if (minSegs.length === 0) {
      crumbs.append(el("button", {
        type: "button",
        class: curSegs.length === 0 ? "fs-crumb is-on" : "fs-crumb",
        text: "/",
        onclick: () => { state.currentPath = "/"; state.filter = ""; renderFolders(); },
      }));
    }
    for (let i = 0; i < curSegs.length; i++) {
      if (i < minSegs.length - 1) continue;
      const p = "/" + curSegs.slice(0, i + 1).join("/");
      if (crumbs.childNodes.length > 0) crumbs.append(el("span", { class: "fs-crumb-sep", "aria-hidden": "true", text: ">" }));
      crumbs.append(el("button", {
        type: "button",
        class: i === curSegs.length - 1 ? "fs-crumb is-on" : "fs-crumb",
        text: curSegs[i],
        onclick: () => { state.currentPath = p; state.filter = ""; renderFolders(); },
      }));
    }

    const filterIn = el("input", {
      type: "search",
      id: "fs-search-input",
      class: "input fs-filter",
      placeholder: "Filter or search files...",
      value: state.filter,
    });
    filterIn.addEventListener("input", () => {
      state.filter = filterIn.value;
      renderListingOnly();
    });

    const uploadInput = el("input", { type: "file", id: "fs-file-upload", class: "sr-only", multiple: true, "aria-label": "Add files" });
    uploadInput.addEventListener("change", async () => {
      if (uploadInput.files?.length) await addFilesToCurrentDir(uploadInput.files);
      uploadInput.value = "";
    });

    const newFolderForm = el("div", { class: "row fs-newfolder-row", hidden: true });
    const newFolderIn = el("input", { type: "text", id: "fs-newfolder-input", class: "input", placeholder: "New folder name" });
    newFolderForm.append(
      newFolderIn,
      el("button", {
        type: "button",
        id: "fs-newfolder-confirm",
        class: "btn-primary btn-sm",
        text: "Create",
        onclick: async () => {
          const val = newFolderIn.value.trim();
          if (val) { newFolderForm.hidden = true; newFolderIn.value = ""; await createFolderInCurrentDir(val); }
        },
      }),
      el("button", { type: "button", class: "quiet-btn", text: "Cancel", onclick: () => { newFolderForm.hidden = true; newFolderIn.value = ""; } })
    );
    newFolderIn.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); newFolderForm.querySelector("#fs-newfolder-confirm")?.click(); }
      if (e.key === "Escape") { newFolderForm.hidden = true; newFolderIn.value = ""; }
    });

    const toolBar = el("div", { class: "fs-nav-bar" }, crumbs, filterIn);
    paneFolders.append(toolBar);

    if (canWrite()) {
      const dropBar = el("div", { class: "fs-drop-bar" },
        uploadInput,
        el("button", { type: "button", id: "fs-add-files-btn", class: "btn-primary btn-sm", text: "Add files", onclick: () => uploadInput.click() }),
        el("button", {
          type: "button",
          id: "fs-new-folder-btn",
          class: "btn-outline btn-sm",
          text: "New folder",
          onclick: () => { newFolderForm.hidden = !newFolderForm.hidden; if (!newFolderForm.hidden) newFolderIn.focus(); },
        }),
        el("span", { class: "caption", text: isProposeLease() ? "Drops stage signed proposals for owner approval" : "Or drop files anywhere in this list" })
      );
      paneFolders.append(dropBar, newFolderForm);
    }

    const listHost = el("div", { class: "fs-list-host" });
    if (canWrite()) {
      listHost.addEventListener("dragover", (e) => { e.preventDefault(); listHost.classList.add("is-drag"); });
      listHost.addEventListener("dragleave", () => listHost.classList.remove("is-drag"));
      listHost.addEventListener("drop", async (e) => {
        e.preventDefault();
        listHost.classList.remove("is-drag");
        if (e.dataTransfer?.files?.length) await addFilesToCurrentDir(e.dataTransfer.files);
      });
    }
    paneFolders.append(listHost);

    async function renderListingOnly() {
      listHost.textContent = "";
      try {
        let entries;
        const q = state.filter.trim();
        if (isArchiveMode()) {
          entries = q
            ? [...state.auth.files.values()].filter((f) => f.path.toLowerCase().includes(q.toLowerCase())).map((f) => ({ name: f.path.slice(1), path: f.path, kind: "file", size: f.size, mtime: f.mtime, mime: f.mime, bytes: f.bytes }))
            : listArchiveDir(state.currentPath);
        } else if (q) {
          entries = await bfs.searchFiles(state.store, state.auth, q, { pathPrefix: state.currentPath, matchContent: false });
        } else {
          entries = await bfs.listPath(state.store, state.auth, state.currentPath);
        }
        entries.sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === "dir" ? -1 : 1));
        if (!entries.length) {
          listHost.append(el("p", { class: "caption fs-empty", text: q ? "No matching files or folders." : "This folder is empty. Add files or create a subfolder above." }));
          return;
        }
        for (const entry of entries) {
          const row = el("div", { class: "fs-row" });
          const mainBtn = el("button", {
            type: "button",
            class: "fs-entry-btn",
            onclick: async () => {
              if (entry.kind === "dir") {
                state.currentPath = entry.path;
                state.filter = "";
                renderFolders();
              } else {
                try {
                  const res = isArchiveMode()
                    ? { bytes: entry.bytes, entry }
                    : await bfs.readFile(state.store, state.auth, entry.path);
                  showPreviewModal(entry.name, entry.mime || bfs.guessMime(entry.name), res.bytes);
                } catch (e) {
                  state.errorMsg = e?.message || "Could not open file.";
                  renderFolders();
                }
              }
            },
          },
            entry.kind === "dir" ? folderSvg() : fileSvg(),
            el("span", { class: "fs-entry-name", text: q ? entry.path : entry.name }),
            entry.kind === "file" ? el("span", { class: "caption mono fs-entry-size", text: formatBytes(entry.size) }) : el("span", { class: "caption fs-entry-size", text: "Folder" })
          );

          const btns = el("div", { class: "fs-row-btns" });
          if (entry.kind === "dir" && isOwner()) {
            btns.append(el("button", {
              type: "button",
              class: "quiet-btn",
              text: "Share",
              onclick: () => {
                state.leaseFolder = entry.path;
                setSub("share");
              },
            }));
          }
          if (entry.kind === "file") {
            btns.append(el("button", {
              type: "button",
              class: "quiet-btn",
              text: "Download",
              onclick: async () => {
                try {
                  const res = isArchiveMode()
                    ? { bytes: entry.bytes, entry }
                    : await bfs.readFile(state.store, state.auth, entry.path);
                  triggerDownload(res.bytes, sanitizeFilename(entry.name, "file.bin"), safeDownloadMime(entry.mime));
                } catch (e) {
                  state.errorMsg = e?.message || "Download failed.";
                  renderFolders();
                }
              },
            }));
          }
          if (isOwner() && !state.store?.readOnly) {
            btns.append(el("button", {
              type: "button",
              class: "quiet-btn",
              text: "Rename",
              onclick: () => {
                const renIn = el("input", { type: "text", class: "input fs-inline-ren", value: entry.name });
                const saveBtn = el("button", { type: "button", class: "quiet-btn", text: "Save", onclick: () => renameEntry(entry, renIn.value) });
                const cancelBtn = el("button", { type: "button", class: "quiet-btn", text: "Cancel", onclick: () => renderListingOnly() });
                renIn.addEventListener("keydown", (e) => {
                  if (e.key === "Enter") { e.preventDefault(); renameEntry(entry, renIn.value); }
                  if (e.key === "Escape") renderListingOnly();
                });
                row.textContent = "";
                row.append(renIn, el("div", { class: "fs-row-btns" }, saveBtn, cancelBtn));
                renIn.focus();
                renIn.select();
              },
            }));
          }
          if (canWrite()) {
            btns.append(el("button", {
              type: "button",
              class: "quiet-btn fs-del-btn",
              text: "Delete",
              onclick: () => deleteEntry(entry),
            }));
          }
          row.append(mainBtn, btns);
          listHost.append(row);
        }
      } catch (e) {
        listHost.append(el("p", { class: "alert-err", text: e?.message || "Could not list folder." }));
      }
    }
    await renderListingOnly();

    // History & Verify drawer placed below the file list so folders & files always stay front and center
    if (isOwner() && state.showHistory) {
      const histCard = el("div", { class: "panel-card", id: "fs-history-panel" },
        el("div", { class: "row fs-between" },
          el("strong", { class: "label-sm", text: "Signed history & verification" }),
          el("div", { class: "row" },
            el("button", {
              type: "button",
              id: "fs-verify-dag-btn",
              class: "btn-primary btn-sm",
              text: "Verify all signatures",
              onclick: async () => {
                state.errorMsg = "";
                try {
                  state.verifyResult = await bfs.verifyVaultDag(state.store, state.auth);
                  state.historyData = await bfs.vaultLog(state.store, state.auth, { limit: 25 });
                } catch (e) {
                  state.verifyResult = { ok: false, error: e?.message || "Verification failed" };
                }
                renderFolders();
              },
            }),
            el("button", { type: "button", class: "quiet-btn", text: "Close", onclick: () => { state.showHistory = false; renderFolders(); } })
          )
        )
      );
      if (state.verifyResult) {
        histCard.append(
          state.verifyResult.ok
            ? el("span", {
                class: "pill-verd",
                text: `Verified · ${state.verifyResult.snapshotsVerified} snapshot${state.verifyResult.snapshotsVerified === 1 ? "" : "s"} · ${state.verifyResult.hybridPqSignatures} Ed25519 + SLH-DSA`,
              })
            : el("p", { class: "alert-err", text: state.verifyResult.error })
        );
      }
      const commits = state.historyData || [];
      if (commits.length) {
        const list = el("div", { class: "fs-hist-list" });
        commits.forEach((c, idx) => {
          list.append(
            el("div", { class: "fs-hist-row" },
              el("div", { class: "fs-hist-info" },
                el("span", { class: "mono fs-seq", text: `#${c.seq}` }),
                el("strong", { class: "fs-hist-note", text: c.authorNote || "Snapshot" }),
                el("span", { class: "caption", text: `${shortDate(c.timestamp)} · ${c.deviceId || "local"} · ${c.sigAlg}` })
              ),
              idx > 0 && c.kind === "commit" && canWrite()
                ? el("button", {
                    type: "button",
                    class: "quiet-btn",
                    text: "Restore",
                    onclick: async () => {
                      state.busy = true;
                      try {
                        const r = await bfs.restoreSnapshot(state.store, state.auth, c.snapId);
                        state.historyData = await bfs.vaultLog(state.store, state.auth, { limit: 25 });
                        state.statusMsg = `Restored snapshot #${c.seq} as new snapshot #${r.seq}.`;
                      } catch (e) {
                        state.errorMsg = e?.message || "Restore failed.";
                      } finally {
                        state.busy = false;
                        renderFolders();
                      }
                    },
                  })
                : idx === 0 ? el("span", { class: "pill-code", text: "Current" }) : null
            )
          );
        });
        histCard.append(list);
      }
      paneFolders.append(histCard);
    }
  }

  function renderFolders() {
    if (!state.auth) renderStartScreen();
    else renderExplorer();
  }

  // =========================================================================
  // Sub-tab 2: Share & Agents (Scoped Leases & Proposal Review)
  // =========================================================================

  async function renderShare() {
    paneShare.textContent = "";
    if (!isOwner()) {
      paneShare.append(
        el("div", { class: "panel-card" },
          el("strong", { class: "card-h", text: "Open your file system as owner to share folders" }),
          el("p", { class: "body-muted", text: "Create or open a private file system with your owner key in the Folders tab to issue time-limited folder leases for people, Finder mounts, or AI assistants, and to review proposed edits." }),
          el("button", { type: "button", class: "btn-primary btn-sm", text: "Go to Folders", onclick: () => setSub("folders") })
        )
      );
      return;
    }

    let dirs = ["/"];
    try { dirs = await bfs.listAllDirs(state.store, state.auth, "/"); } catch {}
    if (!dirs.includes(state.leaseFolder)) state.leaseFolder = "/";

    const folderIn = el("input", {
      type: "text",
      id: "fs-lease-path",
      class: "input mono",
      value: state.leaseFolder,
      placeholder: "/ or /Legal",
    });
    folderIn.addEventListener("input", () => { state.leaseFolder = folderIn.value; });

    const dirChips = el("div", { class: "endpoint-grid" },
      ...dirs.slice(0, 12).map((d) => el("button", {
        type: "button",
        class: d === state.leaseFolder ? "endpoint-pill is-on" : "endpoint-pill",
        text: d,
        onclick: () => { state.leaseFolder = d; renderShare(); },
      }))
    );

    const accessSeg = el("div", { class: "sub-tabs", role: "radiogroup", "aria-label": "Lease access level" },
      el("button", {
        type: "button",
        id: "fs-lease-ro",
        class: state.leaseMode === "ro" ? "sub-tab is-on" : "sub-tab",
        role: "radio",
        "aria-checked": String(state.leaseMode === "ro"),
        text: "Read only",
        onclick: () => { state.leaseMode = "ro"; renderShare(); },
      }),
      el("button", {
        type: "button",
        id: "fs-lease-rw",
        class: state.leaseMode === "propose-rw" ? "sub-tab is-on" : "sub-tab",
        role: "radio",
        "aria-checked": String(state.leaseMode === "propose-rw"),
        text: "Propose edits",
        onclick: () => { state.leaseMode = "propose-rw"; renderShare(); },
      })
    );

    const ttlOpts = [[3600, "1 hour"], [86400, "24 hours"], [604800, "7 days"], [2592000, "30 days"]];
    const ttlSeg = el("div", { class: "mode-seg", role: "radiogroup", "aria-label": "Lease duration" },
      ...ttlOpts.map(([secs, lbl]) => el("button", {
        type: "button",
        class: state.leaseTtl === secs ? "mode-seg-btn is-on" : "mode-seg-btn",
        role: "radio",
        "aria-checked": String(state.leaseTtl === secs),
        text: lbl,
        onclick: () => { state.leaseTtl = secs; renderShare(); },
      }))
    );

    const labelIn = el("input", {
      type: "text",
      id: "fs-lease-label",
      class: "input",
      value: state.leaseLabel,
      placeholder: "Optional label (e.g. Research assistant or Accountant review)",
      maxlength: "64",
    });
    labelIn.addEventListener("input", () => { state.leaseLabel = labelIn.value; });

    const mintBtn = el("button", {
      type: "button",
      id: "fs-create-lease-btn",
      class: "btn-primary",
      text: "Create lease",
      onclick: async () => {
        mintBtn.disabled = true;
        mintBtn.textContent = "Signing lease...";
        state.errorMsg = "";
        try {
          state.lastLease = await bfs.mintLease(state.store, state.auth, folderIn.value.trim() || "/", {
            mode: state.leaseMode,
            ttlSeconds: state.leaseTtl,
            label: labelIn.value.trim(),
          });
        } catch (e) {
          state.errorMsg = e?.message || "Could not create lease.";
        }
        renderShare();
      },
    });

    if (state.errorMsg) paneShare.append(el("p", { class: "alert-err", role: "alert", text: state.errorMsg }));

    paneShare.append(
      el("div", { class: "panel-card" },
        el("strong", { class: "card-h", text: "Create a scoped folder lease" }),
        el("p", { class: "caption", text: "Grants timed cryptographic access to one folder and its subfolders only. Parent and sibling folders remain mathematically unreadable." }),
        el("div", { class: "fs-grid-2" },
          el("div", { class: "stack fs-field-col" }, el("span", { class: "label-sm", text: "Folder path" }), folderIn),
          el("div", { class: "stack fs-field-col" }, el("span", { class: "label-sm", text: "Label (optional)" }), labelIn)
        ),
        dirChips,
        el("div", { class: "fs-grid-2" },
          el("div", { class: "stack fs-field-col" }, el("span", { class: "label-sm", text: "Access" }), accessSeg),
          el("div", { class: "stack fs-field-col" }, el("span", { class: "label-sm", text: "Duration" }), ttlSeg)
        ),
        mintBtn
      )
    );

    if (state.lastLease) {
      const l = state.lastLease;
      const storeArg = `./${slugName(state.vaultName, "my-files")}`;
      const mcpCmd = `node brave-cli.mjs fs mount-mcp ${storeArg} --lease "${l.token}"`;
      const mountCmd = `node brave-cli.mjs fs mount ${storeArg} --lease "${l.token}"`;
      const mcpJson = JSON.stringify({
        mcpServers: {
          "bravefs-scoped": {
            command: "node",
            args: ["/path/to/brave-cli.mjs", "fs", "mount-mcp", storeArg, "--lease", l.token],
          },
        },
      }, null, 2);

      const leaseCard = el("div", { class: "panel-card fs-lease-out", id: "fs-lease-result" },
        el("div", { class: "row fs-between" },
          el("span", { class: "pill-verd", text: `Signed lease · ${l.subtreePath} · ${l.mode === "ro" ? "Read only" : "Propose edits"}` }),
          el("span", { class: "caption", text: `Expires ${shortDate(l.expiresAt)}` })
        ),
        el("span", { class: "label-sm", text: "Lease token (open directly in brave.new -> Files)" }),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: l.token }), makeCopyBtn(l.token, "Copy token")),
        el("span", { class: "label-sm", text: "AI assistant MCP command" }),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: mcpCmd }), makeCopyBtn(mcpCmd, "Copy")),
        el("span", { class: "label-sm", text: "Finder / Linux mount command" }),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: mountCmd }), makeCopyBtn(mountCmd, "Copy")),
        el("details", { class: "quiet-details" },
          el("summary", { text: "Copy mcpServers JSON (Claude Desktop, Cursor, Antigravity)" }),
          el("div", { class: "auditor-content" },
            el("pre", { class: "code-block", text: mcpJson }),
            makeCopyBtn(mcpJson, "Copy JSON")
          )
        )
      );
      paneShare.append(leaseCard);
      requestAnimationFrame(() => leaseCard.scrollIntoView?.({ block: "nearest" }));
    }

    // Pending Edit Proposals section
    const propCard = el("div", { class: "panel-card" },
      el("div", { class: "row fs-between" },
        el("strong", { class: "card-h", text: "Pending edit proposals" }),
        el("button", {
          type: "button",
          class: "quiet-btn",
          text: "Refresh",
          onclick: async () => {
            state.proposals = await bfs.listProposals(state.store, state.auth, { includeTextDiffs: true });
            renderShare();
          },
        })
      )
    );

    if (state.proposals === null) {
      try { state.proposals = await bfs.listProposals(state.store, state.auth, { includeTextDiffs: true }); }
      catch { state.proposals = []; }
    }

    if (!state.proposals.length) {
      propCard.append(el("p", { class: "caption", text: "No pending edit proposals in proposals/. When an AI assistant or collaborator with a Propose edits lease stages changes, they appear here for your review and signature." }));
    } else {
      for (const p of state.proposals) {
        if (!p.verified) {
          propCard.append(
            el("div", { class: "file-item" },
              el("span", { class: "pill-burn", text: `Unverified proposal ${p.snapId.slice(0, 10)}` }),
              el("p", { class: "caption", text: p.error || "Signature or lineage verification failed." }),
              !state.store?.readOnly ? el("button", {
                type: "button",
                class: "btn-burn-soft",
                text: "Discard",
                onclick: async () => {
                  await bfs.discardProposal(state.store, p.snapId);
                  state.proposals = await bfs.listProposals(state.store, state.auth, { includeTextDiffs: true });
                  renderShare();
                },
              }) : null
            )
          );
          continue;
        }
        const changePills = [];
        for (const a of p.diff.added) changePills.push(el("span", { class: "pill-verd mono", text: `+ ${a.path}` }));
        for (const m of p.diff.modified) changePills.push(el("span", { class: "pill-code mono", text: `~ ${m.path}` }));
        for (const d of p.diff.deleted) changePills.push(el("span", { class: "pill-burn mono", text: `- ${d.path}` }));

        const diffDetails = p.textDiffs?.length
          ? el("details", { class: "quiet-details" },
              el("summary", { text: `Inspect text diff (${p.textDiffs.length} file${p.textDiffs.length > 1 ? "s" : ""})` }),
              el("div", { class: "auditor-content" },
                ...p.textDiffs.map((td) => el("div", { class: "stack" },
                  el("span", { class: "caption mono", text: td.path }),
                  el("pre", { class: "code-block", text: simpleLineDiff(td.before, td.after) })
                ))
              )
            )
          : null;

        propCard.append(
          el("div", { class: "file-item" },
            el("div", { class: "row fs-between" },
              el("span", { class: "pill-verd", text: `Verified · ${p.subtreePath}` }),
              el("span", { class: "caption", text: `${p.leaseLabel || "Agent"} · ${shortDate(p.timestamp)}` })
            ),
            el("p", { class: "caption", text: p.authorNote || "Proposed subtree update" }),
            el("div", { class: "endpoint-grid" }, ...changePills),
            diffDetails,
            !state.store?.readOnly ? el("div", { class: "row" },
              el("button", {
                type: "button",
                class: "btn-primary btn-sm",
                text: "Approve & sign",
                onclick: async () => {
                  try {
                    const r = await bfs.acceptProposal(state.store, state.auth, p.snapId);
                    state.historyData = null;
                    state.proposals = await bfs.listProposals(state.store, state.auth, { includeTextDiffs: true });
                    state.statusMsg = `Approved proposal and committed rotated-key snapshot #${r.seq}.`;
                    renderShare();
                  } catch (e) {
                    state.errorMsg = e?.message || "Could not approve proposal.";
                    renderShare();
                  }
                },
              }),
              el("button", {
                type: "button",
                class: "btn-burn-soft",
                text: "Discard",
                onclick: async () => {
                  await bfs.discardProposal(state.store, p.snapId);
                  state.proposals = await bfs.listProposals(state.store, state.auth, { includeTextDiffs: true });
                  renderShare();
                },
              })
            ) : null
          )
        );
      }
    }
    paneShare.append(propCard);
  }

  // =========================================================================
  // Sub-tab 3: Mount & Sync (Native OS Mount, Multi-Device Sync & CLI)
  // =========================================================================

  function renderMount() {
    paneMount.textContent = "";
    const slug = slugName(state.vaultName, "my-files");
    const storeDir = `./${slug}`;
    const keyFile = `${slug}.bravefs-key`;

    const mountCmd = `node brave-cli.mjs fs mount ${storeDir} --key ${keyFile}`;
    const syncS3Cmd = `node brave-cli.mjs fs sync ${storeDir} s3://my-bucket/${slug} --key ${keyFile}`;
    const syncCloudCmd = `node brave-cli.mjs fs sync ${storeDir} ~/Library/Mobile\\ Documents/com~apple~CloudDocs/${slug} --key ${keyFile}`;
    const quickStart = [
      `node brave-cli.mjs fs init ${storeDir} --key ${keyFile} --split 2-of-3`,
      `node brave-cli.mjs fs add ${storeDir} --key ${keyFile} ./document.pdf --to /Legal/document.pdf`,
      `node brave-cli.mjs fs ls ${storeDir} --key ${keyFile} /Legal`,
      `node brave-cli.mjs fs cat ${storeDir} --key ${keyFile} /Legal/notes.txt`,
      `node brave-cli.mjs fs verify ${storeDir} --key ${keyFile}`,
      `node brave-cli.mjs fs export-offline ${storeDir} --key ${keyFile} --out ./${slug}.bravefs`,
    ].join("\n");

    paneMount.append(
      el("div", { class: "panel-card" },
        el("strong", { class: "card-h", text: "Mount in macOS Finder or Linux" }),
        el("p", { class: "caption", text: "Opens a local WebDAV drive on 127.0.0.1 with an ephemeral password. Connect with Finder (Cmd+K) or mount_webdav. Zero kernel extensions and zero plaintext written to disk." }),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: mountCmd }), makeCopyBtn(mountCmd))
      ),
      el("div", { class: "panel-card" },
        el("strong", { class: "card-h", text: "Sync across devices or cloud drives" }),
        el("p", { class: "caption", text: "Sync encrypted chunks with any S3/R2 bucket, iCloud/NAS/USB folder, or self-hosted brave-cli.mjs serve relay. Storage sees only uniform 256-bit hashes and padded ciphertext." }),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: syncS3Cmd }), makeCopyBtn(syncS3Cmd)),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: syncCloudCmd }), makeCopyBtn(syncCloudCmd))
      ),
      el("div", { class: "panel-card" },
        el("strong", { class: "card-h", text: "Command-line quick start" }),
        el("p", { class: "caption", text: "Zero-dependency Node.js CLI sharing the exact same wire format and keys as this browser." }),
        el("pre", { class: "code-block", text: quickStart }),
        el("div", { class: "row" },
          makeCopyBtn(quickStart, "Copy commands"),
          el("a", { href: "/brave-cli.mjs", download: "brave-cli.mjs", class: "endpoint-pill", text: "Download brave-cli.mjs" }),
          el("a", { href: "/spec/bravefs", class: "endpoint-pill", text: "Read /spec/bravefs" })
        )
      )
    );
  }

  mount.append(
    el("div", { class: "purpose" },
      el("h1", { class: "purpose-title", text: "Private file system" }),
      el("p", { class: "purpose-sub", text: "Locked folders stored on your own drives or cloud storage. Storage never sees filenames, folder names, or file contents." })
    ),
    tabBar,
    paneFolders,
    paneShare,
    paneMount
  );

  renderFolders();

  return {
    setSub,
    dispose() {
      resetSession();
    },
  };
}
