# brave.new

**Private by math. Send a private note or file.**

Send a private note or file from your browser, terminal or AI agent. Your device encrypts the content before upload. A standard share link includes the unlock key, so anyone with the full link can open it unless you also set a password. A one-read link allows one download attempt on the server. Keep your original until the recipient confirms recovery.

No accounts. No cookies. No trackers. No third-party code or fonts. MIT licensed.

---

## Why This Exists

Most tools ask you to trust a company not to read what you send. Even when they mean well, servers get breached, logs get archived, and companies receive legal orders.

`brave.new` takes a different view: **the server should never be able to read what it holds.** If you hand someone a locked steel box and keep the key in your own pocket, you do not have to trust the courier.

---

## How the Lock Works (From First Principles)

Every design choice in `brave.new` answers one concrete question: *what could go wrong, and how do we stop it with simple math?*

### 1. Why the server never sees the key
When you seal a note or file, your browser generates a fresh 256-bit key and puts it after the `#` sign in the link:

```text
https://brave.new/s/abc123...#k.7f3a...
                  └─ sent ──┘ └ never sent to server ┘
```

By the rules of HTTP, browsers never send anything after `#` to a server. The server stores only random-looking ciphertext under an opaque ID. The moment the recipient opens the link, `brave.new` reads the key into memory and erases `#...` from the address bar via `history.replaceState`, so keys do not sit in browser history or synced tabs.

### 2. What uses up a one-read link?
Chat apps (Slack, iMessage, Signal, Teams) fetch links automatically to draw previews. On naive burn-after-reading sites, that preview bot silently destroys the secret before a human ever clicks.

Preview requests to the share page and metadata endpoint do not use the link. A successful `POST /api/v1/blobs/<id>/claim` spends the download in a Durable Object transaction. The server then cleans up the stored bytes separately. A connection failure after the claim can cost the only download. The browser can retry a mistyped password in the same tab if it received and retained the ciphertext. Senders can also use their deletion token to retract an unopened drop.

### 3. Why nobody can guess what you sent by its file size
Encryption hides content, not length. A 4-digit PIN and a 200-word recovery phrase normally produce very different byte counts.

`brave.new` adds Padme size-hiding padding with a 256-byte floor before locking. Both a 4-digit PIN and a short paragraph become the exact same 343-byte sealed box on the wire.

### 4. Why we never bet on one cipher or one hash
A lock built from one algorithm fails completely if that algorithm develops a crack ten years from now.

Every symmetric drop (`BNE2` Flag `0x08`, on by default) locks each 64 KiB chunk with **two independent ciphers** (`XChaCha20` inside `AES-256-GCM`) and derives keys with **two independent 512-bit hashes combined by XOR** (`SHA-512 XOR SHA3-512`). Both ciphers have to break for confidentiality to fail. Both hashes have to break for key derivation to fail.

Every box also carries a 32-byte **`CMT-4` key commitment** in its header. Standard AES-GCM can sometimes be crafted to decrypt cleanly into two different messages under two different keys; `CMT-4` makes that impossible. From the ciphertext's SHA-256, `brave.new` also draws a unique botanical visual seal and short code (`SEAL #XXXX·YYYY`) so sender and recipient can confirm they are looking at the exact same box before opening it.

### 5. Passwords built to survive offline cracking
When you add an optional password, `brave.new` mixes it through RFC 9106 **Argon2id** (`64 MiB` Standard default, ~117 ms on desktop via a deterministic 5 KB WebAssembly module; `256 MiB` Maximum desktop preset). If WebAssembly is disabled (as in Tor Browser Safer/Safest mode), it drops seamlessly to pure JavaScript with identical output. A built-in 6-word generator creates high-entropy passphrases in one click.

### 6. Receiving links hedged across five math families (`PIVAULT2`)
Sometimes you want a permanent address (`/to/<id>`) anyone can use to send you private files without sharing a password first.

Public-key math is harder to predict than symmetric math: a future quantum computer breaks elliptic curves, and new post-quantum designs can still surprise us. So every `/to/<id>` receiving link combines **five independent mathematical families** at once (`0x0209` / `0x020A`, bitmap `0x002F` / `0x006F`):

1. `X25519` (classical Curve25519)
2. `X448` (classical 224-bit Goldilocks curve)
3. `ML-KEM-1024` (NIST FIPS 203 structured module lattice)
4. `pi-HQC-256` (constant-time code-based KEM)
5. `FrodoKEM-1344-SHAKE` (unstructured, ring-free plain LWE)

A recipient can register 32 signed one-time keys. Each hosted one-read send requests a fresh key. An empty pool permits fallback to the primary recipient key. Timed links and saved files use the primary key so they can be opened again. Back up both the primary key (`.sec` or recovery sheet, `PIVPUB02` 35,613-byte default for 5-family Sovereign or `PIVPUB01` 14,007-byte for 3-family) and the separate one-time keys backup (`.json`) before sharing the receiving link. You can also require a shared password.

### 7. Signatures, split keys, large files, and 20-year offline boxes
- **Sender signatures:** Toggling **Prove it came from me** signs the drop with hybrid `Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f` (hash-based signatures). Compare the signing key fingerprint through a separate trusted channel to establish who signed.
- **Split keys:** Divide any unlock code or short secret into `k-of-n` pieces (`GF(256)` Shamir) or a pure `2-of-2` XOR split (zero computational assumptions up to 4 KB), and print crisp carbon-ink paper recovery cards.
- **Files up to 50 MB online, device-to-device for larger transfers:** Hosted drops take up to 50 MB plaintext (60 MiB on the wire, 50 downloads max on timed links). Larger files use direct device-to-device streaming (`/p/<id>#p2p.<key>`) where the server handles encrypted connection signaling to pair the devices and file bytes travel directly over `BNE2-STREAM` 64 KiB chunks with `CMT-4` (sender signatures are not supported on direct transfers; use a hosted link or offline `.html` file to sign). Normal visits never load `site/p2p.js` or touch `RTCPeerConnection`.
- **20-year offline `.html` vaults:** Save any note or file as one self-contained `.html` file (`connect-src 'none'`, zero external URLs, ~14 KB overhead). Double-click it in any browser decades from now, offline, and type the unlock code or password. The key is never stored inside the file.

---

## What Math Protects (And What It Does Not)

Be skeptical of any security tool that hides its limits. Here are ours, in plain terms:

- **Protected against:** Server compromise, database leaks, legal subpoenas, link-preview bots, mass harvest-now-decrypt-later collection, length guessing on short notes, single-cipher or single-hash breaks, structured-lattice breaks, and future quantum computers.
- **Not protected against:** Malware or malicious extensions already running on your device, a recipient taking a screenshot, your IP address without Tor or a VPN, or a malicious live server swapping the JavaScript *unless* you verify the release out of band (DNSSEC/GitHub) or run offline via `brave-new-local.html` or `brave-cli.mjs`.
- **Service metadata and retention:** When you use hosted delivery, the Cloudflare Worker sees request timing, opaque blob/pubkey/session IDs, ciphertext size, expiry policy, and hashed per-IP rate-limit counters. Hosted ciphertext expires on schedule (up to 7 days, with an 8-day R2 lifecycle safety net); after a one-read claim succeeds, download eligibility ends immediately while R2 object deletion completes asynchronously with Durable Object alarm retry. Worker error and cleanup logs redact dynamic IDs into route templates (`/:id`). Plaintext, filenames, and `#fragment` keys never leave your device.
- **Direct device-to-device note:** Files over 50 MB (or drops where you opt into device-to-device mode) use WebRTC, which reveals your IP to the connected peer and STUN server. For Tor IP anonymity, use standard `/s/` links, offline `.html` files, or a self-hosted `.onion` service.

---

## Choosing a Delivery Mode

| Mode | What leaves your device | Who can open it | Recovery & limits |
| :- | :- | :- | :- |
| **One-read link** (`/s/...`) | Encrypted ciphertext up to 50 MB (60 MiB wire) | Anyone with the full `#fragment` link (+ optional Argon2id password) | One server claim; same-tab password retry after download; creator `deleteToken` retraction; keep your original |
| **Timed link** (`1h` / `24h` / `7d`) | Encrypted ciphertext up to 50 MB | Anyone with the full `#fragment` link (+ optional password) | Up to 50 downloads before expiry; creator can withdraw early |
| **Offline `.html` file** | Nothing (zero network) | Anyone with the `.html` file and separate unlock code or password | Opens locally in any browser; confirm the file saved and keep the unlock code separate |
| **Receiving link** (`/to/...`) | Encrypted `PIVAULT2` ciphertext (5-family PQ) | Only the recipient's private key (`.sec`, recovery sheet, or one-time `.json` backup) | One-read sends use one-time keys (device or `.json` backup); timed & `.pivault` files use permanent `.sec` / sheet |
| **Direct transfer** (`/p/...`) | Encrypted WebRTC signaling only; file bytes stream peer-to-peer | Anyone with the `#p2p` link while sender tab stays open | Supports > 50 MB; WebRTC exposes peer IP to peer/STUN; sender signatures unavailable |
| **Private file system** (`Files` / `bravefs`) | Uniform encrypted chunks on your own drive, cloud folder, S3/R2, or CAS relay | Owner `.bravefs-key` or `BRAVEFS-SEED-V1` seed; scoped expiring `BNE-LEASE` tokens grant `ro` or `propose-rw` access to one folder | Browser + CLI share bit-exact `BNE-TREE` format, `Ed25519 + SLH-DSA` snapshots, 3-way encrypted sync, localhost WebDAV mount, and `.bravefs` offline archives |

---

## Verify Everything Yourself

Never take our word for what the server is serving.

### In the browser (3 clicks)
1. Open [brave.new](https://brave.new/) and switch to **Verify** (or press `5`).
2. Click **Verify files & crypto** to SHA-256 hash every shipped file live against `/.well-known/integrity.json` and run all 10 cryptographic self-tests locally.
3. Click **Cross-check via DNSSEC** to query Cloudflare DoH and Google DoH in parallel for `_release.brave.new`, check DNSSEC `AD` flags, and compare against the live release root. The check requires one matching release record authenticated by each resolver. Matching hashes alone do not confirm DNSSEC.

### From the terminal (verify release before sending)
Download and verify with an independently trusted verifier or pinned release manifest before running commands that handle secrets:

```sh
curl -sO https://brave.new/brave-cli.mjs
node brave-cli.mjs verify-release --dns --github jonashertner/brave-new --check-assets
```

### Build and prove from source
```sh
git clone https://github.com/jonashertner/brave-new.git
cd brave-new
npm run build
npm run verify:oob
npm run check
npm run test:kat
lean proofs/BraveNewProtocol.lean
diff -u site/.well-known/integrity.json <(curl -s https://brave.new/.well-known/integrity.json)
```

---

## Five Ways to Run Locally & Offline

### 1. Air-Gapped Single-File Offline App (`brave-new-local.html`)
Download one standalone HTML file (`connect-src 'none'`, zero external URLs):

```sh
curl -sO https://brave.new/brave-new-local.html
```

Turn off Wi-Fi and open it in any browser. It is a full offline twin of `brave.new`: lock 20-year `.html` files, inspect any `.html` or `.pivault` file's visual seal and suite without unlocking, create and open 5-family post-quantum keys, split and combine keys (Shamir `k-of-n` or pure `2-of-2`), print monochrome carbon-ink paper recovery cards, and run the offline cryptographic self-test.

### 2. Zero-Dependency CLI & Self-Hosted Server (`brave-cli.mjs`)
One pure Node.js file (stdlib only, zero `npm install`). Every command supports `--json`.

```sh
curl -sO https://brave.new/brave-cli.mjs

# Online 1-read burn link (with optional hybrid PQ signature + terminal QR)
printf 'API_KEY=sk_live_example' | node brave-cli.mjs seal --burn --sign-pq --json
node brave-cli.mjs open "https://brave.new/s/<id>#k.<key>" --expect-signer "<6 safety words>" --out ./files --json
node brave-cli.mjs burn "https://brave.new/s/<id>" --token "<deleteToken>" --json

# Zero-network offline 20-year .html vault (seal, inspect without unlocking, open)
node brave-cli.mjs seal --file ./backup.tar --offline ./vault.html --json
node brave-cli.mjs inspect-file ./vault.html --json
node brave-cli.mjs open ./vault.html --secret "<unlock-code-or-pass>" --out-dir ./extracted --json

# 5-Family Sovereign post-quantum receiving links (/to/<id>)
node brave-cli.mjs receive-init --out agent.sec --publish --json
node brave-cli.mjs receive-send "https://brave.new/to/<id>" --file ./report.pdf --sign-pq --json
node brave-cli.mjs receive-open "https://brave.new/s/<blobId>#pq" --key agent.sec --out ./received --json

# Split and recombine keys or text (GF(256) Shamir or pure 2-of-2 OTP; pass --kind text|code when length is 32 bytes)
node brave-cli.mjs split "<key>" --k 2 --n 3 --kind code --json
node brave-cli.mjs split "<password>" --otp --kind text --json
node brave-cli.mjs combine "<share1>" "<share2>" --kind text --json

# Private file system (bravefs): initialize, add, verify, lease, scoped MCP, mount in Finder/Linux, sync, offline archive
node brave-cli.mjs fs init ./my-files --key my.bravefs-key --split 2-of-3 --json
node brave-cli.mjs fs add ./my-files --key my.bravefs-key ./report.pdf --to /Legal/report.pdf --json
node brave-cli.mjs fs lease ./my-files --key my.bravefs-key /Legal --mode propose-rw --ttl 2h --json
node brave-cli.mjs fs mount-mcp ./my-files --lease "<BNE-LEASE-TOKEN>"
node brave-cli.mjs fs mount ./my-files --key my.bravefs-key
node brave-cli.mjs fs sync ./my-files s3://my-bucket/files --key my.bravefs-key --json
node brave-cli.mjs fs export-offline ./my-files --key my.bravefs-key --out ./backup.bravefs --json

# Run a complete private instance on loopback (UI + REST API + /mcp + /spec/* + /proofs)
node brave-cli.mjs serve --host 127.0.0.1 --port 8787
```

#### Deterministic CLI Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `2` | Invalid input or usage error |
| `3` | Not found, already burned, or expired (HTTP 404) |
| `4` | Wrong password or key, tampered bytes, or `CMT-4` / integrity mismatch |
| `5` | Network failure or rate limited (HTTP 429 / 5xx) |
| `6` | Sender signature mismatch or untrusted signer |

### 3. Local Zero-Knowledge MCP for AI Agents (`brave-cli.mjs mcp`)
Let AI agents hand off secrets and files without pasting plaintext into chat logs or sending keys to a remote server. Decrypted notes support `writeNoteToPath` (`0600` file permissions), `noEcho: true` (never prints secrets into LLM context), and prompt-injection taint framing.

**Claude Desktop (`claude_desktop_config.json`), Cursor (`.cursor/mcp.json`), Antigravity (`mcp_config.json`):**

```json
{
  "mcpServers": {
    "brave-new-local": {
      "command": "node",
      "args": ["/path/to/brave-cli.mjs", "mcp", "--server", "https://brave.new"]
    }
  }
}
```

**Codex (`~/.codex/config.toml`):**

```toml
[mcp_servers.brave_new_local]
command = "node"
args = ["/path/to/brave-cli.mjs", "mcp", "--server", "https://brave.new"]
```

**Local stdio MCP tools (12 total):**
- **Online & hybrid zero-knowledge tools (7):** `seal_secret`, `claim_secret` (pass `outDir` for attachments and `writeNoteToPath` whenever `noEcho: true` is set), `create_offline_envelope`, `create_pq_identity` (generates 35,613-byte `PIVPUB02` by default for 5-family Sovereign, or 14,007-byte `PIVPUB01` for 3-family), `seal_to_recipient` (fetches `/to/<id>`, requests a one-time key for a hosted one-read link when available, encrypts locally with 5-Family Sovereign `PIVAULT2`), `open_pivault`, `inspect_envelope` (extracts opaque ID locally before contacting `/meta`).
- **Strictly air-gapped zero-network offline tools (5):** `seal_offline_html`, `open_offline_html`, `pq_seal_offline`, `pq_open_offline`, `inspect_offline_file` (never touch the network; files encrypt and decrypt directly on disk so raw file bytes never enter LLM context).
- **Scoped Private File System MCP (`brave-cli.mjs fs mount-mcp <store> --lease <token>`, 4 tools):** `fs_list`, `fs_read`, `fs_search`, and (`propose-rw` leases only) `fs_propose_write` (stages encrypted signed proposals under `proposals/` for human review without mutating `heads/main`).
- **Remote metadata-only MCP (`POST /mcp`, 4 tools):** `check_envelope` and `get_recipient_pubkey` accept ONLY opaque 12-64 character IDs (full URLs and `#fragment` keys are rejected with HTTP 400), alongside `get_integrity_manifest` and `get_agent_protocol`.

### 4. Installable PWA, Apple Shortcut & Tor `.onion`
- **PWA (iOS / Android / Desktop):** Add [brave.new](https://brave.new/) to your Home Screen for Airplane Mode use and OS Share Sheet integration (100% local Service Worker handoff; nothing uploads until you click Seal).
- **macOS Finder Quick Action:** Run Shell Script (`Pass input: as arguments`):
  ```sh
  node ~/brave-cli.mjs seal --file "$@" --burn --no-qr | head -n 1 | pbcopy
  ```
- **Tor v3 `.onion` service:** Start `node brave-cli.mjs serve --host 127.0.0.1 --port 8787` and add to `/etc/tor/torrc`:
  ```text
  HiddenServiceDir /var/lib/tor/brave-new/
  HiddenServiceVersion 3
  HiddenServicePort 80 127.0.0.1:8787
  ```
- **Tor CLI routing:** `ALL_PROXY=socks5h://127.0.0.1:9050 node brave-cli.mjs seal --burn`

### 5. Deploy Your Own Cloudflare Worker
```sh
cd worker
npm install
npx wrangler deploy --dry-run
npx wrangler deploy
```

---

## Frozen Specifications, Proofs & Machine Discovery

Every specification, formal proof, test vector, and agent discovery card is served directly from the site itself:

- `GET /spec/bne2` ([spec/BNE2-SPEC.md](spec/BNE2-SPEC.md)): Frozen BNE2 v2.0 symmetric wire format
- `GET /spec/pivault2` ([spec/PIVAULT2-SPEC.md](spec/PIVAULT2-SPEC.md)): Frozen PIVAULT2 / PIVSENC2 post-quantum wire format
- `GET /spec/bravefs` ([spec/BRAVEFS-SPEC.md](spec/BRAVEFS-SPEC.md)): bravefs / BNE-TREE private file system, leases, sync, MCP & WebDAV specification
- `GET /spec/agility` ([spec/CRYPTO-AGILITY-REGISTRY.md](spec/CRYPTO-AGILITY-REGISTRY.md)): 16-bit crypto-agility suite registry
- `GET /spec/test-vectors` ([spec/test-vectors/bne2-pivault2-golden.json](spec/test-vectors/bne2-pivault2-golden.json)): Golden interop vectors
- `GET /proofs` ([proofs/BraveNewProtocol.lean](proofs/BraveNewProtocol.lean)): 16 machine-checked Lean 4 theorems (`0 sorry`)
- `GET /.well-known/integrity.json`: Deterministic SHA-256 & SRI manifest of every shipped asset
- `GET /.well-known/agent.json`: A2A Agent Discovery Card
- `GET /.well-known/mcp/server-card.json`: SEP-2127 MCP Server Card
- `GET /.well-known/security.txt`: RFC 9116 security and opaque-ID removal policy
- `GET /llms.txt`, `GET /SKILL.md`, `GET /api/openapi.json`, `POST /mcp`: Machine discovery and metadata-only remote MCP relay (plus RFC `Link` headers on `/`)

---

## Security & Abuse Policy

`brave.new` holds only client-encrypted ciphertext and cannot inspect drops. To report a security issue or request deletion of an abusive opaque `/s/<id>` or `/to/<id>` link (provide the opaque ID without the `#fragment`), see [site/.well-known/security.txt](site/.well-known/security.txt) or open a GitHub security advisory at [github.com/jonashertner/brave-new/security/advisories](https://github.com/jonashertner/brave-new/security/advisories).

## License

MIT License. Built by [Jonas Hertner](https://jhertner.com).
