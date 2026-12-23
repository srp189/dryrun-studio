# Security Policy

## Supported Versions

Security updates and patches are applied to the current release line:

| Version | Supported |
| ------- | --------- |
| 2.0.x   | :white_check_mark: Supported |
| 1.0.x   | :x: Upgrade to 2.0.0 |

## Security Architecture (v2.0.0)

Dry Run Studio is engineered with defense-in-depth and zero third-party npm dependencies:

* **Envelope Encryption Vault v2 (`src/crypto-vault.mjs`):**
  * Encrypts credentials, Global Account Defaults, and per-project sandbox `.env` overrides natively in Node.js using **AES-256-GCM** with random 256-bit DEKs, fresh 96-bit IVs, and user-context AAD.
  * Wraps the DEK with **Windows DPAPI (`CurrentUser`) + 256-bit application entropy** piped exclusively over **stdin** (never passed in Windows process command lines).
  * Supports an optional **Master PIN / Passphrase** (2FA Vault Lock) using native **`Argon2id`** on Node.js 24.7+/26+ (automatic `scrypt` fallback on Node.js 22), idle auto-lock, memory buffer zeroing, atomic `.tmp`/`.bak` writes, and passphrase-encrypted `.drvault` backups.
  * Locks `%APPDATA%\DryRunStudio` permissions to the current Windows user via `icacls`.
* **Zero-Trust Localhost Control Plane (`src/server.mjs`):**
  * Binds strictly to `127.0.0.1` with a single-instance PID lock.
  * Exchanges a single-use 256-bit launch ticket for an `HttpOnly; SameSite=Strict` session cookie and enforces per-session `X-DryRun-CSRF` tokens plus strict `Host`, `Origin`, and `Sec-Fetch-Site` checks to block CSRF and DNS rebinding.
  * Serves `src/ui.html` with a per-request cryptographic nonce CSP and DOM-node (`textContent`) rendering to prevent XSS.
  * Routes every exit path (Quit button, window close, `SIGINT`/`SIGTERM`) through a unified graceful shutdown that tears down active tunnels, clears auto-synced Cloudflare ingress routes back to `404`, and zeros in-memory session keys.
* **4-Mode Share Engine & Strict Heavy TOTP (`src/tunnel-engine.mjs`, `src/tunnel-metrics.mjs`):**
  * Verifies `cloudflared.exe` SHA-256 and Windows Authenticode signature before spawning with `shell: false`, enforcing outbound **Post-Quantum TLS 1.3** (`--post-quantum` when supported).
  * **Strict Heavy TOTP (Default):** Generates 8-digit HMAC-SHA256 codes rotating every 60s (or 30s) derived via PBKDF2-SHA512 from a 256-bit ephemeral auto-key plus optional user keyword pepper that never leaves the host PC. Enforces single-use code burn and automatic 15-minute IP lockout after 3 failed attempts across all 4 sharing modes (Cloudflare Free, Cloudflare Named, Local LAN, and Custom Domain BYO).
  * **Zero-Knowledge E2EE Mode:** Optionally encrypts built assets locally using **AES-256-GCM** (per-response IV + path-bound AAD) where the decryption key stays strictly in the URL `#fragment` (never sent to the relay) and combines with the access PIN inside the visitor browser via Web Crypto.
  * Physically isolates the Share Proxy from the Studio Control Plane, enforces `CVE-2026-58044` anti-smuggling header/framing limits, masks visitor IPs in live metrics, sends `X-Robots-Tag: noindex`, and revokes active tabs with `Clear-Site-Data` on expiry or Stop.
* **Sandbox, Git & Supply-Chain Isolation (`src/sandbox-engine.mjs`, `src/cloud-deployer.mjs`):**
  * Source folders stay 100% read-only; symlinks are blocked during sync and verified via `fs.realpathSync()` containment during serving.
  * Child build processes receive a scrubbed environment allowlist so dependencies cannot exfiltrate host tokens.
  * GitHub PATs are injected via ephemeral `GIT_CONFIG_COUNT` environment variables (never CLI args), and read-only Git inspections disable `core.fsmonitor`, `core.hooksPath`, and `core.sshCommand`.
  * Live console logs, exported `.md` diagnostic reports, `.patch` files, and AI Context Bundles pass through a real-time secret redactor covering both project and global tokens.
* **Portable Integrity & Native Launcher (`Pack-Portable-Single.bat`, `DryRunStudio.exe`):**
  * The single-file portable edition embeds a SHA-256 checksum verified before extraction on every run.
  * Desktop and Start Menu shortcuts compile a minimal local launcher executable (`%APPDATA%\DryRunStudio\DryRunStudio.exe`) using the built-in Windows .NET compiler with no external binaries.

## Runtime Security Baseline

For maximum security, run Dry Run Studio on a supported LTS Node.js release patched against the December 2026 advisories:
* **Node.js 26 Active LTS:** `>= 26.15.1`
* **Node.js 24 Maintenance LTS:** `>= 24.24.0`
* **Node.js 22 Maintenance LTS:** `>= 22.24.0`

## Reporting a Vulnerability

If you discover a security vulnerability, **do not open a public GitHub issue**. Report it privately via the repository **Security → Report a vulnerability** advisory flow on GitHub, including:
* Affected file(s) and reproduction steps.
* Windows and Node.js versions (`node -v`).

---

Copyright © 2026 **Dry Run Studio** • Licensed under the **[MIT License](./LICENSE)**
