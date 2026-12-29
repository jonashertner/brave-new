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

const COMPARE_ROWS = [
  ["Zero-knowledge #fragment + dual cipher", "XChaCha20 + AES-256-GCM + SHA-512^SHA3-512 + WASM Argon2id on by default", "Account-based services require login; some tools verify passwords server-side"],
  ["Key commitment + short-note padding", "CMT-4 + padding (343 B fixed short drop; larger files keep approximate size)", "Non-committing GCM or unpadded ciphertext length"],
  ["Device-to-device streaming", "Encrypted server signaling to pair + BNE2-STREAM + CMT-4 (file bytes bypass server)", "Plaintext signaling or missing stream commitment"],
  ["One-read link handling", "Preview-safe metadata + single server claim + same-tab password retry + retraction", "Link previews or typos can spend single-read links early"],
  ["5-family PQ Receive (/to/) + 32 one-time keys", "X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344 + separate one-time keys", "Single-family classical or absent across ephemeral secret peers"],
  ["Signatures, splits, proofs & DNS checks", "Ed25519 + SLH-DSA-SHAKE-256f + Shamir & 2-of-2 OTP + Lean proofs + dual-DoH check", "Unverified live server JavaScript without out-of-band reference"],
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

  // Sub-tab 1: Practical boundaries first, then cryptographic design
  const paneMath = el("div", { class: "method-pane" },
    el("div", { class: "boundary-grid" },
      el("div", { class: "boundary-col" },
        el("h3", { class: "mono", text: "Who can open a link & when a read is spent" }),
        el("p", { text: "A standard link contains the unlock key after #, so anyone with the full link and any password can open it. Link previews do not spend a one-read link, but clicking Use my one download spends it on the server, even if a transfer failure interrupts delivery. Keep your own copy until the recipient confirms it opened." })
      ),
      el("div", { class: "boundary-col" },
        el("h3", { class: "mono", text: "Keep a recoverable copy & outside limits" }),
        el("p", { text: "Use Save offline for a local .html copy that needs no server. Recipients can still copy or photograph opened content. A compromised device, extension or modified web app can expose data; compare hashes against a trusted release or use the offline app." })
      )
    ),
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

  // Sub-tab 2: Compare (6-row global benchmark)
  const cmpTbl = el("table", { class: "cmp-table" },
    el("thead", {}, el("tr", {}, el("th", { text: "Capability" }), el("th", { text: "brave.new" }), el("th", { text: "Apple / Proton / Wormhole / Bitwarden / PrivateBin" }))),
    el("tbody", {}, ...COMPARE_ROWS.map(([a, b, c]) => el("tr", {}, el("td", { text: a }), el("td", { text: b }), el("td", { text: c }))))
  );
  const paneCompare = el("div", { class: "method-pane", hidden: true },
    cmpTbl,
    el("p", { class: "guide-note" },
      el("strong", { text: "Honest boundaries: " }),
      "Hosted drops cap at 50 MB; larger files use direct device-to-device streaming (encrypted server signaling pairs the devices while file bytes travel directly; keep the tab open until confirmed). WebRTC reveals peer IP addresses to the connected peer and STUN server; for Tor IP anonymity, use standard /s/ links, Save offline, or a self-hosted Tor .onion service."
    )
  );

  // Sub-tab 3: Local & Agents (1-click copy commands + endpoints + PWA)
  const cliCmd = `curl -sO ${origin}/brave-cli.mjs && node brave-cli.mjs verify-release --dns && printf 'secret' | node brave-cli.mjs seal --burn --sign-pq`;
  const shamirCmd = `node brave-cli.mjs split "<key>" --otp && node brave-cli.mjs mcp --server ${origin}`;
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

  const paneLocal = el("div", { class: "method-pane", hidden: true },
    el("p", { class: "body-muted", text: "Run air-gapped with brave-new-local.html (connect-src 'none'), automate with zero-dep brave-cli.mjs, or wire AI agents via prompt-injection-guarded stdio MCP and metadata-only POST /mcp." }),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: cliCmd }), makeCopyBtn(cliCmd)),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: shamirCmd }), makeCopyBtn(shamirCmd)),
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
        el("p", { class: "caption", text: "Claude Desktop, Cursor, and Antigravity (mcpServers JSON; online seal_to_recipient plus 5 air-gapped zero-network tools: seal_offline_html, open_offline_html, pq_seal_offline, pq_open_offline, inspect_offline_file):" }),
        el("pre", { class: "code-block", text: mcpJsonSnippet }),
        makeCopyBtn(mcpJsonSnippet, "Copy MCP JSON"),
        el("p", { class: "caption", text: "Codex (~/.codex/config.toml):" }),
        el("pre", { class: "code-block", text: codexTomlSnippet }),
        makeCopyBtn(codexTomlSnippet, "Copy Codex TOML"),
        el("p", { class: "caption", text: "Offline CLI & exit codes (all subcommands support --json): seal --offline vault.html · inspect-file vault.html · open vault.html --secret <key> --out-dir ./out. Exit codes: 0 ok · 2 invalid input · 3 not found/burned · 4 wrong password/tamper · 5 network/rate-limit · 6 signer mismatch." })
      )
    ),
    el("details", { class: "quiet-details" },
      el("summary", { text: "Apple Shortcut, macOS Quick Action & Tor .onion recipes" }),
      el("div", { class: "auditor-content" },
        el("p", { class: "caption", text: "Apple Shortcut (iOS/macOS): Install brave.new as a PWA to appear directly in the OS Share Sheet (100% local Service Worker handoff, 0 bytes uploaded until Seal), or create a Shortcut with 'Run Shell Script' below." }),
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
    ["math", "Math", paneMath],
    ["compare", "Compare", paneCompare],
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