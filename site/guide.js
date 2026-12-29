// Lazy-loaded Method room (centered 640px archival panel over floating drifting seeds)
// 3 instant zero-scroll sub-tabs: Math · Compare · Local & Agents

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

const MODE_DECISION_ROWS = [
  ["One-read link", "Encrypted ciphertext up to 50 MB", "Anyone with full link (+ password if set); 1 download attempt; keep your original"],
  ["Timed link (1h / 24h / 7d)", "Encrypted ciphertext up to 50 MB", "Anyone with full link (+ password if set); up to 50 downloads; creator can withdraw"],
  ["Offline .html file", "Nothing leaves this device", "Anyone with the saved .html file plus the separate unlock code or password"],
  ["Receiving link (/to/)", "5-family PQ ciphertext up to 50 MB (or saved .pivault)", "Only the recipient's private key (.sec / sheet for timed & .pivault; device or .json backup for 1-read)"],
  ["Direct transfer (/p/)", "Encrypted signaling only; file bytes travel peer-to-peer", "Anyone with #p2p link while sender tab stays open; supports >50 MB; no sender signatures"],
];

const BOUNDARY_ROWS = [
  ["Encryption & key custody", "XChaCha20 + AES-256-GCM + SHA-512^SHA3-512 + Argon2id; #fragment key never sent in HTTP", "Anyone who receives the full link can open it unless a password or /to/ recipient key is used"],
  ["Size & commitment", "CMT-4 key commitment + 256 B short-note floor (343 B fixed short drop)", "Larger files still reveal approximate size; keep originals until recipient confirms recovery"],
  ["One-read link lifecycle", "Preview-safe metadata + single server claim + same-tab password retry + retraction", "A network drop after server commit can still spend the one download; R2 purge runs asynchronously with alarm retry"],
  ["Receiving links (/to/)", "5-family PQ (X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344) + 32 one-time keys", "Back up both the permanent .sec / sheet AND one-time .json keys before sharing your address"],
  ["Direct transfer (/p/)", "Encrypted server signaling to pair + BNE2-STREAM + CMT-4 (file bytes bypass server)", "WebRTC exposes peer IPs to the connected peer and STUN server; use standard /s/ or offline .html for Tor IP privacy"],
  ["Code verification", "Fresh SHA-256 manifest checks + 10 local crypto self-tests + dual-DoH DNSSEC check", "A compromised browser, extension, or unverified server JS cannot be defeated by in-page checks alone; verify out of band"],
];

function makeCopyBtn(text, label = "Copy") {
  const b = el("button", { type: "button", class: "quiet-btn mono", text: label });
  b.addEventListener("click", async () => {
    try {
      const { copyText } = await import("./bne2.js");
      if (await copyText(text)) {
        b.textContent = "Copied";
        setTimeout(() => { b.textContent = label; }, 1400);
      }
    } catch {}
  });
  return b;
}

export function mountMethodRoom(mount, { st, onOpenVerify, onOpenLocal } = {}) {
  if (!mount || mount.dataset.loaded === "1") return;
  mount.dataset.loaded = "1";
  mount.textContent = "";

  const origin = location.origin;

  // Sub-tab 1: Mode decision table first, then cryptographic design
  const modeTbl = el("table", { class: "cmp-table" },
    el("thead", {}, el("tr", {}, el("th", { text: "Mode" }), el("th", { text: "Leaves device" }), el("th", { text: "Access & recovery" }))),
    el("tbody", {}, ...MODE_DECISION_ROWS.map(([a, b, c]) => el("tr", {}, el("td", { text: a }), el("td", { text: b }), el("td", { text: c }))))
  );
  const paneMath = el("div", { class: "method-pane" },
    modeTbl,
    el("ol", { class: "method-steps" },
      el("li", {},
        el("span", { class: "step-idx mono", text: "01" }),
        el("div", {},
          el("h3", { text: "Standard links use two independent ciphers by default" }),
          el("p", {},
            "A standard link or offline ",
            el("code", { text: ".html" }),
            " file uses padding. Short notes share a 256-byte plaintext floor, while larger files still reveal their approximate size. The default uses 64 KiB frames with ",
            el("code", { text: "XChaCha20 + AES-256-GCM" }),
            " and a 512-bit dual hash (",
            el("code", { text: "SHA-512^SHA3-512" }),
            ") with ",
            el("code", { text: "CMT-4" }),
            " key commitment. Password protection uses ",
            el("code", { text: "Argon2id" }),
            "."
          )
        )
      ),
      el("li", {},
        el("span", { class: "step-idx mono", text: "02" }),
        el("div", {},
          el("h3", { text: "Which key opens a receiving-link delivery?" }),
          el("p", {},
            "A new ",
            el("code", { text: "/to/" }),
            " receiving link combines five algorithms (",
            el("code", { text: "X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344-SHAKE" }),
            "). Hosted one-read sends use one of up to ",
            el("code", { text: "32" }),
            " one-time keys when available, which require the original device or the separate one-time keys backup (.json). Timed links and saved ",
            el("code", { text: ".pivault" }),
            " files use your permanent key (.sec or recovery sheet). The ",
            el("a", { href: "/proofs", class: "inline-link", text: "Lean proofs" }),
            " cover selected protocol properties; browser and server code require separate testing."
          )
        )
      )
    )
  );

  // Sub-tab 2: Honest boundaries & metadata disclosure (no unsupported third-party product comparisons)
  const cmpTbl = el("table", { class: "cmp-table" },
    el("thead", {}, el("tr", {}, el("th", { text: "Area" }), el("th", { text: "What brave.new provides" }), el("th", { text: "Limits & operational notes" }))),
    el("tbody", {}, ...BOUNDARY_ROWS.map(([a, b, c]) => el("tr", {}, el("td", { text: a }), el("td", { text: b }), el("td", { text: c }))))
  );
  const paneCompare = el("div", { class: "method-pane", hidden: true },
    cmpTbl,
    el("p", { class: "guide-note" },
      el("strong", { text: "Service metadata & retention: " }),
      "Hosted drops expose request timing, opaque IDs, ciphertext byte size, expiry policy, and hashed IP rate-limit counters to the Worker. Error logs redact dynamic IDs into route templates (/:id). Recipients can still copy or photograph opened content."
    )
  );

  // Sub-tab 3: Local & Agents (verifier setup separated from sending commands)
  const verifyCmd = `curl -sO ${origin}/brave-cli.mjs && node brave-cli.mjs verify-release --dns --github jonashertner/brave-new --check-assets`;
  const sendCmd = `printf 'secret' | node brave-cli.mjs seal --burn --sign-pq --json`;
  const mcpCmd = `node brave-cli.mjs mcp --server ${origin}`;
  const mcpUrl = `${origin}/mcp`;
  const mcpJsonSnippet = JSON.stringify({
    mcpServers: {
      "brave-new-local": {
        command: "node",
        args: ["/path/to/brave-cli.mjs", "mcp", "--server", origin],
      },
    },
  }, null, 2);
  const codexTomlSnippet = `[mcp_servers.brave_new_local]\ncommand = "node"\nargs = ["/path/to/brave-cli.mjs", "mcp", "--server", "${origin}"]`;

  const pwaPill = el("span", { class: "pill-verd", hidden: !st?.pwaReady }, el("span", { class: "dot-verd", "aria-hidden": "true" }), "Airplane Mode ready");
  const pwaBtn = el("button", {
    type: "button", class: "btn-outline btn-sm", text: "Install offline app", hidden: !st?.pwa,
    onclick: async () => {
      if (!st?.pwa) return;
      st.pwa.prompt();
      if ((await st.pwa.userChoice.catch(() => null))?.outcome === "accepted") { st.pwa = null; pwaBtn.hidden = true; }
    },
  });

  const macQuickActionCmd = `node ~/brave-cli.mjs seal --file "$@" --burn --no-qr | head -n1 | pbcopy`;
  const torCliCmd = `ALL_PROXY=socks5h://127.0.0.1:9050 node brave-cli.mjs seal --burn`;
  const torrcSnippet = `HiddenServiceDir /var/lib/tor/brave-new/\nHiddenServiceVersion 3\nHiddenServicePort 80 127.0.0.1:8787`;
  const hasShareTargetHint = typeof navigator !== "undefined" && /Android|Chrome|Chromium|Edg/i.test(navigator.userAgent || "") && !/Safari/i.test((navigator.userAgent || "").replace(/Chrome|Chromium|Edg/gi, ""));

  const paneLocal = el("div", { class: "method-pane", hidden: true },
    el("p", { class: "body-muted", text: "Run air-gapped with brave-new-local.html (connect-src 'none'), automate with zero-dep brave-cli.mjs (verify release provenance first), or wire AI agents via 12 local stdio MCP tools and opaque-ID-only remote POST /mcp." }),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: verifyCmd }), makeCopyBtn(verifyCmd)),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: sendCmd }), makeCopyBtn(sendCmd)),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: mcpCmd }), makeCopyBtn(mcpCmd)),
    el("div", { class: "endpoint-grid" },
      el("a", { href: "/brave-new-local.html", download: "brave-new-local.html", class: "endpoint-pill", text: "brave-new-local.html" }),
      el("a", { href: "/brave-cli.mjs", download: "brave-cli.mjs", class: "endpoint-pill", text: "brave-cli.mjs" }),
      el("button", { type: "button", class: "endpoint-pill", text: "Copy POST /mcp", onclick: () => import("./bne2.js").then((m) => m.copyText(mcpUrl)) }),
      el("a", { href: "/.well-known/agent.json", class: "endpoint-pill", text: "/.well-known/agent.json" }),
      el("a", { href: "/llms.txt", class: "endpoint-pill", text: "/llms.txt" }),
      el("a", { href: "/SKILL.md", class: "endpoint-pill", text: "/SKILL.md" }),
      el("a", { href: "/spec/bne2", class: "endpoint-pill", text: "/spec/bne2" }),
      el("a", { href: "/spec/pivault2", class: "endpoint-pill", text: "/spec/pivault2" }),
      el("a", { href: "/proofs", class: "endpoint-pill", text: "/proofs" })
    ),
    el("details", { class: "quiet-details" },
      el("summary", { text: "Copy-paste MCP config (Claude Desktop, Cursor, Codex, Antigravity) & CLI exit codes" }),
      el("div", { class: "auditor-content" },
        el("p", { class: "caption", text: "Claude Desktop, Cursor, and Antigravity (mcpServers JSON; 12 local tools: seal_secret, claim_secret, create_offline_envelope, create_pq_identity, seal_to_recipient, open_pivault, inspect_envelope, plus 5 air-gapped tools: seal_offline_html, open_offline_html, pq_seal_offline, pq_open_offline, inspect_offline_file):" }),
        el("pre", { class: "code-block", text: mcpJsonSnippet }),
        makeCopyBtn(mcpJsonSnippet, "Copy MCP JSON"),
        el("p", { class: "caption", text: "Codex (~/.codex/config.toml):" }),
        el("pre", { class: "code-block", text: codexTomlSnippet }),
        makeCopyBtn(codexTomlSnippet, "Copy Codex TOML"),
        el("p", { class: "caption", text: "Offline CLI & exit codes (all subcommands support --json): seal --offline vault.html · inspect-file vault.html · open vault.html --secret <key> --out ./out. Exit codes: 0 ok · 2 invalid input · 3 not found/burned · 4 wrong password/tamper · 5 network/rate-limit · 6 signer mismatch." })
      )
    ),
    el("details", { class: "quiet-details" },
      el("summary", { text: "Installed app sharing, macOS Quick Action & Tor .onion recipes" }),
      el("div", { class: "auditor-content" },
        el("p", {
          class: "caption",
          text: hasShareTargetHint
            ? "Installed app sharing: On supported Chromium browsers, installing brave.new adds it to the OS Share Sheet so the shared payload stays in the local Service Worker on this device until you click Seal."
            : "Installed app sharing: OS Share Sheet integration requires a browser supporting Web Share Target (such as Android Chrome or desktop Chromium). On Safari/iOS/macOS, use the Finder Quick Action or Shortcuts shell command below.",
        }),
        el("p", { class: "caption", text: "macOS Finder Quick Action (Automator / Shortcuts -> Run Shell Script, pass input as arguments):" }),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: macQuickActionCmd }), makeCopyBtn(macQuickActionCmd)),
        el("p", { class: "caption", text: "Tor CLI routing (requires Node proxy or torsocks; zero WebRTC leaks):" }),
        el("div", { class: "cmd-row" }, el("code", { class: "mono", text: torCliCmd }), makeCopyBtn(torCliCmd)),
        el("p", { class: "caption", text: "Self-hosted Tor v3 .onion service (3-line torrc with `node brave-cli.mjs serve --port 8787`):" }),
        el("pre", { class: "code-block", text: torrcSnippet }),
        el("p", { class: "caption", text: "Tor Browser compatibility: Standard /s/ links, /to/ Receive links, and Offline .html load zero WebRTC APIs and fall back automatically to pure JavaScript when WebAssembly is disabled in Tor Safer/Safest modes." })
      )
    ),
    el("div", { class: "row" },
      pwaPill,
      pwaBtn,
      el("button", { type: "button", class: "btn-outline btn-sm", text: "Open offline file", onclick: () => onOpenLocal?.() }),
      el("button", { type: "button", class: "btn-outline btn-sm", text: "Verify live files", onclick: () => onOpenVerify?.() })
    )
  );

  const tabs = [
    ["math", "Modes & Math", paneMath],
    ["compare", "Boundaries", paneCompare],
    ["local", "Local & Agents", paneLocal],
  ];
  const btns = {};
  const setSub = (id) => {
    for (const [k, , pane] of tabs) {
      pane.hidden = k !== id;
      btns[k].classList.toggle("is-on", k === id);
      btns[k].setAttribute("aria-selected", String(k === id));
    }
  };
  const tabBar = el("div", { class: "sub-tabs", role: "tablist", "aria-label": "Method sections" },
    ...tabs.map(([k, lbl]) => {
      const b = el("button", { type: "button", class: k === "math" ? "sub-tab is-on" : "sub-tab", role: "tab", "aria-selected": String(k === "math"), text: lbl, onclick: () => setSub(k) });
      btns[k] = b;
      return b;
    })
  );

  mount.append(
    el("div", { class: "method-head" },
      el("div", {},
        el("p", { class: "eyebrow mono", text: "Architecture · v1.0.0" }),
        el("h1", { class: "purpose-title", text: "How brave.new works" })
      )
    ),
    tabBar,
    paneMath,
    paneCompare,
    paneLocal
  );
}