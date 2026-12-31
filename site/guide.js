// Lazy-loaded Method room & About brave.new dialog
// 3 instant zero-scroll sub-tabs: Modes & Math · Boundaries · Local & Agents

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

export function renderAboutDialog(body) {
  if (!body || body.dataset.loaded === "1") return;
  body.dataset.loaded = "1";
  body.textContent = "";

  body.append(
    el("p", {
      class: "about-lead",
      text: "brave.new is a free tool for sending and keeping private notes and files, for people and for software. Your browser locks what you write or attach before anything leaves your device. There are no accounts, no ads, and no tracking.",
    }),
    el("section", { class: "about-sec" },
      el("h3", { class: "about-h", text: "Why it exists" }),
      el("p", {
        class: "about-p",
        text: "Two changes have made ordinary privacy harder to keep. First, software can now read, search, and connect vast amounts of unencrypted text and files automatically. Drafts, legal papers, medical records, and messages left in email or cloud drives no longer stay private just because no human happens to look at them. Second, better computers, including future quantum computers, may one day break older encryption on copies saved today.",
      }),
      el("p", {
        class: "about-p",
        text: "At the same time, people are starting to use software assistants for real work with sensitive files. You should not have to choose between keeping your files to yourself and letting your own tools help with them, and you should not have to trust a company's policy to keep your records private. Good privacy should work with plain, open math and stay simple enough to use every day.",
      })
    ),
    el("section", { class: "about-sec" },
      el("h3", { class: "about-h", text: "Where your files go" }),
      el("div", { class: "about-list" },
        el("div", { class: "about-item" },
          el("strong", { text: "1. Standard links (Send)" }),
          el("p", {},
            "Your browser locks the note or file on your device first. Only the locked data is kept briefly on Cloudflare's servers, with no account, no filename, and no key. The key stays at the end of your link after ",
            el("code", { text: "#" }),
            ", which browsers do not send to servers. By default, the server deletes the locked file right after the first download, when the timer ends, or as soon as you withdraw the link. Cloudflare still briefly sees your network address, the rough size of the file, and when a link is opened."
          )
        ),
        el("div", { class: "about-item" },
          el("strong", { text: "2. Offline files" }),
          el("p", {
            text: "Saved straight to your own device as a single file. Nothing goes over the internet, and you can open it years later without any server.",
          })
        ),
        el("div", { class: "about-item" },
          el("strong", { text: "3. Direct device-to-device" }),
          el("p", {
            text: "Sent straight from your browser to the other person's browser. The server only helps the two browsers find each other and never receives the file. Both browsers and the relay server used to connect them can see the network addresses involved.",
          })
        ),
        el("div", { class: "about-item" },
          el("strong", { text: "4. Receiving links" }),
          el("p", {
            text: "Anyone with your receiving link can lock a file using your public keys and leave it in a temporary Cloudflare inbox. Only the private key file or paper recovery sheet you saved can open it.",
          })
        ),
        el("div", { class: "about-item" },
          el("strong", { text: "5. Private file system (Files)" }),
          el("p", {
            text: "Locked folders stored on your own drives, backups, or any cloud storage you already use. The drive never sees filenames, folder names, or contents. You can mount folders directly on your computer or give a person or software assistant timed access to one folder at a time.",
          })
        )
      )
    ),
    el("section", { class: "about-sec" },
      el("h3", { class: "about-h", text: "Keeping and organizing private files" }),
      el("p", {
        class: "about-p",
        text: "Hosted links are for handing files across; Files and offline files are for keeping them. Use Files to organize locked folders on any disk, drive, or cloud backup you already use, or lock individual archival files offline. Save your key file and printed recovery sheet in safe places (or split the key across two or three places). Your drive keeps the copies safe from loss; the encryption keeps them private even if the drive or cloud account is later exposed, and filenames stay hidden inside the locked folders.",
      })
    ),
    el("section", { class: "about-sec" },
      el("h3", { class: "about-h", text: "Check it yourself" }),
      el("p", {
        class: "about-p",
        text: "The code is free and open source under the MIT license. You can open the Verify tab at any time to check that the files running in your browser match the published release and to run local encryption tests.",
      })
    ),
    el("div", { class: "about-foot" },
      el("span", {},
        "Made by ",
        el("a", { href: "https://jhertner.com", target: "_blank", rel: "noopener", class: "inline-link", text: "Jonas Hertner" })
      ),
      el("span", { class: "about-foot-links" },
        el("a", { href: "https://github.com/jonashertner/brave-new", target: "_blank", rel: "noopener", class: "inline-link", text: "MIT open source" }),
        el("span", { "aria-hidden": "true", text: "·" }),
        el("a", { href: "/brave-new-local.html", download: "brave-new-local.html", class: "inline-link", text: "Offline app" })
      )
    )
  );
}

const MODE_DECISION_ROWS = [
  ["One-read link", "Encrypted bytes up to 50 MB", "Anyone with the full link (+ password if set); 1 download attempt; keep your original"],
  ["Timed link (1h / 24h / 7d)", "Encrypted bytes up to 50 MB", "Anyone with the full link (+ password if set); up to 50 downloads; sender can withdraw anytime"],
  ["Offline .html file", "Nothing leaves your device", "Anyone with the saved .html file plus the separate unlock code or password"],
  ["Receiving link (/to/)", "5-family post-quantum bytes up to 50 MB (or local .pivault)", "Only your private key (.sec or sheet for timed & .pivault; setup browser or .json backup for 1-open)"],
  ["Direct transfer (/p/)", "Encrypted pairing signal only; file streams browser-to-browser", "Anyone with the #p2p link while sender tab stays open; no 50 MB cap; no sender signatures"],
  ["Private file system (Files)", "Uniform encrypted chunks on your own drive, cloud folder, S3/R2, or CAS relay", "Owner .bravefs-key or BRAVEFS-SEED-V1 paper seed; scoped expiring BNE-LEASE tokens grant read-only or propose-edits access to one folder"],
];

const BOUNDARY_ROWS = [
  ["Encryption & key custody", "XChaCha20 + AES-256-GCM + SHA-512^SHA3-512 + Argon2id; #fragment key never sent over HTTP", "Anyone holding the full link can open it unless you add a password or send to a /to/ address"],
  ["Size & tampering", "CMT-4 key commitment + 256 B floor for short notes (343 B fixed encrypted drop)", "Larger files still reveal approximate size; keep originals until the recipient confirms receipt"],
  ["One-read lifecycle", "Preview-safe metadata + single server claim + in-tab password retry + instant withdrawal", "A dropped connection after server commit can still spend the single download; R2 cleanup runs asynchronously with alarm retry"],
  ["Receiving links (/to/)", "5-family post-quantum suite (X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344) + 32 one-time keys", "Back up both your permanent .sec / recovery sheet AND your one-time .json file before sharing your address"],
  ["Private file system (Files)", "BNE-TREE encrypted manifests + Ed25519 & SLH-DSA signed DAG + per-folder epoch key rotation + scoped leases", "Back up your .bravefs-key, paper recovery seed, or Shamir split; no server holds a copy of your key"],
  ["Direct transfer (/p/)", "Encrypted server pairing + BNE2-STREAM + CMT-4 (file bytes bypass the server)", "WebRTC exposes IP addresses to the connected peer and STUN server; use standard /s/ links or offline .html for Tor IP privacy"],
  ["Code verification", "Fresh SHA-256 check of all 47 files + 10 local crypto tests + dual-DoH DNSSEC check", "In-page checks cannot defeat a compromised browser, extension, or altered server JS; verify out of band"],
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
          el("h3", { text: "Standard links lock with two independent ciphers by default" }),
          el("p", {},
            "Every standard link and offline ",
            el("code", { text: ".html" }),
            " file pads short notes to a 256-byte floor so short messages look alike (larger files still show approximate size). Data is split into 64 KiB authenticated chunks locked with ",
            el("code", { text: "XChaCha20 + AES-256-GCM" }),
            ", keyed with a 512-bit dual hash (",
            el("code", { text: "SHA-512^SHA3-512" }),
            ") and ",
            el("code", { text: "CMT-4" }),
            " key commitment so no key can unlock two different messages. Optional passwords use ",
            el("code", { text: "Argon2id" }),
            " to slow down guessing."
          )
        )
      ),
      el("li", {},
        el("span", { class: "step-idx mono", text: "02" }),
        el("div", {},
          el("h3", { text: "Which key opens a receiving-link (/to/) delivery?" }),
          el("p", {},
            "Every ",
            el("code", { text: "/to/" }),
            " receiving link combines five independent algorithms (",
            el("code", { text: "X25519 + X448 + ML-KEM-1024 + pi-HQC-256 + FrodoKEM-1344-SHAKE" }),
            "), so all five would have to fail at once. Hosted 1-open deliveries consume one of ",
            el("code", { text: "32" }),
            " single-use keys when available; opening them on another device requires your separate one-time keys backup (",
            el("code", { text: ".json" }),
            "). Timed links and saved ",
            el("code", { text: ".pivault" }),
            " files use your permanent key (",
            el("code", { text: ".sec" }),
            " or recovery sheet). Our ",
            el("a", { href: "/proofs", class: "inline-link", text: "Lean proofs" }),
            " check selected protocol properties; browser and server code are verified separately by tests."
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
      "Hosted drops reveal request timing, opaque random IDs, encrypted byte size, expiry policy, and hashed IP rate-limit counters to Cloudflare Workers. Server error logs redact dynamic IDs into route templates (/:id). Once decrypted, a recipient can always copy or photograph the contents."
    )
  );

  // Sub-tab 3: Local & Agents (verifier setup separated from sending commands)
  const verifyCmd = `curl -sO ${origin}/brave-cli.mjs && node brave-cli.mjs verify-release --dns --github jonashertner/brave-new --check-assets`;
  const sendCmd = `printf 'secret' | node brave-cli.mjs seal --burn --sign-pq --json`;
  const mcpCmd = `node brave-cli.mjs mcp --server ${origin}`;
  const fsMcpCmd = `node brave-cli.mjs fs mount-mcp ./my-files --lease "<BNE-LEASE-TOKEN>"`;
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
    el("p", { class: "body-muted", text: "Work completely air-gapped with brave-new-local.html (connect-src 'none'), script transfers and private file systems with zero-dependency brave-cli.mjs, or connect AI agents via 12 handoff MCP tools, 4 scoped bravefs tools (fs_list, fs_read, fs_search, fs_propose_write), and opaque-ID-only remote POST /mcp." }),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: verifyCmd }), makeCopyBtn(verifyCmd)),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: sendCmd }), makeCopyBtn(sendCmd)),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: mcpCmd }), makeCopyBtn(mcpCmd)),
    el("div", { class: "cmd-row" }, el("code", { class: "mono", text: fsMcpCmd }), makeCopyBtn(fsMcpCmd)),
    el("div", { class: "endpoint-grid" },
      el("a", { href: "/brave-new-local.html", download: "brave-new-local.html", class: "endpoint-pill", text: "brave-new-local.html" }),
      el("a", { href: "/brave-cli.mjs", download: "brave-cli.mjs", class: "endpoint-pill", text: "brave-cli.mjs" }),
      el("button", { type: "button", class: "endpoint-pill", text: "Copy POST /mcp", onclick: () => import("./bne2.js").then((m) => m.copyText(mcpUrl)) }),
      el("a", { href: "/.well-known/agent.json", class: "endpoint-pill", text: "/.well-known/agent.json" }),
      el("a", { href: "/llms.txt", class: "endpoint-pill", text: "/llms.txt" }),
      el("a", { href: "/SKILL.md", class: "endpoint-pill", text: "/SKILL.md" }),
      el("a", { href: "/spec/bne2", class: "endpoint-pill", text: "/spec/bne2" }),
      el("a", { href: "/spec/pivault2", class: "endpoint-pill", text: "/spec/pivault2" }),
      el("a", { href: "/spec/bravefs", class: "endpoint-pill", text: "/spec/bravefs" }),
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
            ? "Installed app sharing: On supported Chromium browsers, installing brave.new adds it to the OS Share Sheet. Shared items stay inside the local Service Worker on this device until you click Seal."
            : "Installed app sharing: OS Share Sheet support requires a browser with Web Share Target (such as Android Chrome or desktop Chromium). On Safari/iOS/macOS, use the Finder Quick Action or Shortcuts command below.",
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
        el("p", { class: "eyebrow mono", text: "Method · v2.0.3" }),
        el("h1", { class: "purpose-title", text: "How brave.new works" })
      )
    ),
    tabBar,
    paneMath,
    paneCompare,
    paneLocal
  );
}
