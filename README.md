# Dry Run Studio (v2.0.0)

> **Check it on localhost before it goes to cloud.**  
> Website: **[dryrun.srpdesk.com](https://dryrun.srpdesk.com)** • Zero npm dependencies • MIT License

**Dry Run Studio** is a hardened, zero-dependency Windows workstation for running isolated local builds, previewing layouts across browsers and devices, sharing localhost through a 4-mode encrypted share engine, and publishing cleanly to GitHub Pages and Cloudflare Pages.

Your original repository folder stays **100% read-only** during builds and previews—preventing `node_modules` and `dist/` clutter from slowing down Google Drive, OneDrive, or active Git branches.

---

## Key Capabilities in v2.0.0

### 1. Polyglot Auto-Detector & 3 Run Modes
Drop any project folder and Dry Run Studio automatically detects how to run it:
* **Static HTML (Zero-Build):** Plain HTML/CSS/JS folders preview instantly with full quality checks and sharing.
* **Static Site Build (Polyglot):** Auto-detects `npm`, `pnpm`, `yarn`, `bun`, Hugo, Zola, MkDocs, Jekyll, and Flutter Web (plus custom commands or optional `dryrun.json` overrides). Runs lockfile-strict installs (`npm ci` / `--frozen-lockfile`) with optional **Safe Mode (`--ignore-scripts`)** and scrubbed build environments.
* **Live Dev / App Server (SSR Proxy):** Runs dynamic servers (Next.js SSR, Express, FastAPI/Django, PHP, Go) inside the sandbox and proxies HTTP + WebSockets cleanly through Dry Run Studio.

### 2. 1-Click Open in Browser & Multi-Browser Selector
* Automatically discovers installed Windows browsers via Windows Registry (**Chrome, Edge, Firefox, Brave, Opera/GX, Vivaldi, Arc**) plus support for registering a **custom `.exe` browser**.
* Launch the exact active route in **1 click** (`Ctrl+Shift+O`), toggle **Private / Incognito**, or open **multiple browsers simultaneously**.

### 3. 4-Mode Encrypted Share Link & Live Visitor Monitor
* **4 Predictable Sharing Modes:**
  * **Quick Public Link (Cloudflare Free Tunnel):** Instant temporary HTTPS link (`trycloudflare.com`) with zero account setup.
  * **My Custom Domain (Cloudflare Named Tunnel):** Stable branded URL backed by your Cloudflare account in Settings, with optional automatic loopback port sync (auto-clears route to `404` on stop or quit).
  * **Same Wi-Fi Only (Local LAN):** Share strictly over local Wi-Fi/office networks with zero internet dependency and full Host-PC security code verification.
  * **Own Pipe / Custom Port (Bring-Your-Own Domain):** Runs the hardened local proxy on a fixed `127.0.0.1` port and generates a QR code for your custom domain so you can connect any external tunnel (VPS SSH, Tailscale, Nginx/Caddy).
* **Strict Heavy TOTP (Default Security):** 8-digit rotating security code (HMAC-SHA256, 60s/30s window, optional local secret keyword pepper) verified strictly on your PC, with single-use code burn and automatic 3-strike IP lockout. Fixed 6-digit PIN and Zero-Knowledge AES-256-GCM `#fragment` E2EE remain available under Advanced options.
* **Live Controls & Telemetry:** Scannable offline SVG QR codes, real-time active/idle visitor monitor, optional confidential screenshot-deterrent watermark, link auto-expiry (TTL), view caps, `X-Robots-Tag: noindex`, and instant Stop / Quit teardown.

### 4. Multi-Device QA, Quality Check & Repo Tools
* **Split Sync Multi-Viewport:** Inspect Desktop, Tablet, and Mobile side by side with synchronized scrolling, rotation, horizontal-overflow detection, color-blindness filters, 4G/3G network throttling, and **Present Mode**.
* **Quality Check Dashboard:** Pre-Flight Secret & Supply-Chain Guard v2, `npm audit` vulnerability scanner, SEO & live Google/social card preview, WCAG checks, HTTP `_headers` grader (`A+`–`F`), `_redirects` + SPA fallback simulator, streaming SHA-256 baseline diffs, `.patch` export, and secret-redacted **AI Fix Prompt** / **AI Context Bundle** exporters.
* **Clean Folder Tree Exporter:** Save a clean folder tree outside the repo, or save inside the repo while automatically adding it to **`.git/info/exclude`** so Git never uploads it to GitHub.

### 5. Bulletproof GitHub & Cloudflare Pages Publish
* Proactive **Ahead / Behind** remote sync indicator and **1-click Pull Latest Updates**.
* **3-Tier Sync Conflict Recovery** (designed for edits made directly on the GitHub web interface): Keep Both (Rebase + Push), Quick Hard Reset, or Delete & Fresh Clone—every destructive option automatically saves an external timestamped `.zip` backup first.
* Commit History viewer with **1-click Undo (Revert)**, **GitHub Pages (`gh-pages`)** publish, production `dist .zip` export, and live **Cloudflare Pages** stage tracking with 1-click Retry.

---

## Requirements (Windows 10 / 11)

* **[Node.js LTS](https://nodejs.org/)** — Recommended: **Node.js 26 Active LTS** (`26.15.1+`) or **Node.js 24 LTS** (`24.24.0+`) for native `Argon2id` support (Node.js 22 LTS `22.24.0+` also supported via `scrypt`). Node.js 18 and 20 are End-of-Life.
* **[Git for Windows](https://git-scm.com/)** *(Optional — installable in 1 click inside the app for Publish).*
* **[Cloudflare `cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)** *(Optional — installable in 1 click inside the Share Link tab).*

---

## Getting Started

### Running from Source
1. Clone this repository or download the `.zip`.
2. Double-click **`Launch-Studio.bat`** on first run.
3. Complete the **3-Step Welcome Wizard**: pick your isolated **Sandbox Workspace**, create native **Desktop & Start Menu shortcuts** (compiles a lightweight `DryRunStudio.exe` launcher with your logo so Windows supports native **Pin to Start** and **Pin to taskbar** with zero command prompt window), and review built-in Vault security.
4. Open **Settings** anytime to manage per-project overrides, Global Cloudflare/GitHub defaults, Windows shortcuts & pinning, browsers, and your encrypted Vault.

### Building the SHA-256 Verified Single-File Portable Edition
1. Double-click **`Pack-Portable-Single.bat`**.
2. Distribute **`dist-portable/DryRun-Studio-v2.0.0-Portable.bat`** — it verifies its embedded SHA-256 checksum before extraction, caches the unpacked runtime (including icons and assets), and locks down folder NTFS ACLs automatically.

---

## Project Structure

```text
dryrun-studio/
├── Launch-Studio.bat           # First-run desktop launcher & Node.js checker
├── Pack-Portable-Single.bat    # Builds SHA-256 verified single-file portable .bat
├── package.json                # Project metadata (zero dependencies)
├── README.md                   # Documentation
├── SECURITY.md                 # Security architecture & vulnerability reporting
├── LICENSE                     # MIT License
├── assets/                     # Studio icon (.ico) & HD logo (.png)
├── src/
│   ├── server.mjs              # Zero-trust localhost HTTP/SSE server (Auth/CSRF/CSP)
│   ├── crypto-vault.mjs        # AES-256-GCM + stdin DPAPI + Argon2id/scrypt Vault v2
│   ├── tunnel-engine.mjs       # 4-mode Share engine, Heavy TOTP, PQ TLS 1.3 & E2EE
│   ├── tunnel-metrics.mjs      # Live active/idle visitor & brute-force monitor
│   ├── browser-launcher.mjs    # Registry browser discovery & safe launcher
│   ├── qr-svg.mjs              # Zero-dependency ISO/IEC 18004 SVG QR generator
│   ├── repo-tools.mjs          # Polyglot detector, Repo Tree, AI Context & Hygiene
│   ├── sandbox-engine.mjs      # 3-mode sandbox runner, SHA-256 diff, native .exe builder
│   ├── cloud-deployer.mjs      # Env-isolated Git auth, 3-tier recovery & CF poller
│   └── ui.html                 # Simplified 4-tab Zero-XSS dashboard & Welcome Wizard
└── docs/                       # GitHub Pages landing site (dryrun.srpdesk.com)
    ├── CNAME
    └── index.html
```

---

## License & Copyright

Copyright © 2026 **Dry Run Studio**. All rights reserved.

Licensed under the **[MIT License](./LICENSE)** — you are free to use, modify, and distribute this software under the terms of the MIT License.

* **Website:** [dryrun.srpdesk.com](https://dryrun.srpdesk.com)
* **Concept & Designed by:** [@srp189](https://github.com/srp189)
