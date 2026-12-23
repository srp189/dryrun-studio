// File: src/server.mjs
// Dry Run Studio v2.0.0 — Check it on localhost before it goes to cloud.
// Copyright (c) 2026 Dry Run Studio • MIT Open-Source License

import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  STUDIO_VERSION,
  DEFAULT_SYSTEM_SANDBOX,
  safeJsonParse,
  checkExistingStudioInstance,
  acquireStudioLock,
  releaseStudioLock,
  vaultState,
  loadVault,
  touchVaultActivity,
  lockVault,
  unlockVaultWithPin,
  setMasterPin,
  removeMasterPin,
  exportEncryptedBackup,
  importEncryptedBackup,
  getGlobalSettings,
  updateGlobalSettings,
  getRepoProfile,
  getGlobalDefaults,
  upsertGlobalDefaults,
  upsertRepoProfile,
  deleteRepoProfile,
  listRepoProfiles,
  getSandboxPaths
} from './crypto-vault.mjs';

import {
  discoverInstalledBrowsers,
  launchInBrowser,
  launchInMultipleBrowsers,
  validateCustomBrowserPath
} from './browser-launcher.mjs';

import {
  initTunnelCallbacks,
  checkCloudflaredStatus,
  installOrUpgradeCloudflared,
  getTunnelPublicStatus,
  startEncryptedTunnel,
  stopEncryptedTunnel,
  startLanPreview,
  stopLanPreview,
  tunnelState
} from './tunnel-engine.mjs';

import {
  checkNodeRuntimeSecurity,
  detectProjectProfile,
  exportRepoTree,
  exportAiContextBundle,
  createExternalRepoBackup,
  checkRepoHygiene,
  generateHardenedHeadersTemplate
} from './repo-tools.mjs';

import {
  sandboxState,
  initSandboxEngine,
  sendLog,
  sendStatus,
  setPreviewOptions,
  validateSandboxPathSafety,
  configureFileWatcher,
  saveDirectoryAsRollingBaseline,
  computeLineByLineDiff,
  generateUnifiedPatch,
  wipeSandboxDirectory,
  cancelActiveBuild,
  runSandboxBuild,
  runDependencyAudit,
  exportDistZip,
  generateMarkdownReport,
  generateAiFixPrompt,
  openModernWindowsFolderPicker,
  createWindowsShortcuts,
  getWindowsShortcutsStatus,
  revealShortcutInExplorer
} from './sandbox-engine.mjs';

import {
  checkGitEnvironmentStatus,
  configureGitGlobalAuthor,
  installGitViaWinget,
  initGitRepositoryIfNeeded,
  inspectGitRepositoryAndProfile,
  pullFromGitHub,
  executeGitPushWorkflow,
  recoverGitRepository,
  getGitCommitHistory,
  revertGitCommit,
  deployDistToGhPages,
  stopCloudflareLivePoller,
  cfApiRequest,
  startCloudflareLivePoller,
  syncCloudflareTunnelIngress,
  clearCloudflareTunnelIngress
} from './cloud-deployer.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const WORKSPACE_SCAN_ROOT = process.argv[2] ? path.resolve(process.argv[2]) : process.cwd();
const PORTABLE_SELF_BAT = process.argv[3] ? path.resolve(process.argv[3]) : '';
const MAX_BODY_BYTES = 512 * 1024;

// Single-instance protection: prevent two Studio servers from clobbering sandbox/vault
const existingInstance = checkExistingStudioInstance();
if (existingInstance) {
  console.log(`[Dry Run Studio] Already running on http://127.0.0.1:${existingInstance.port} (PID ${existingInstance.pid}). Bringing window to front...`);
  try {
    const psFocus = `Add-Type -MemberDefinition '[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int n); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);' -Name W32 -Namespace DR; $p = Get-Process msedge,chrome -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -like '*Dry Run Studio*' } | Select-Object -First 1; if ($p) { [DR.W32]::ShowWindow($p.MainWindowHandle, 9) | Out-Null; [DR.W32]::SetForegroundWindow($p.MainWindowHandle) | Out-Null }`;
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psFocus], { stdio: 'ignore', windowsHide: true, timeout: 4000 });
  } catch {}
  process.exit(0);
}

// Ephemeral 256-bit localhost security credentials (live strictly in RAM)
const SESSION_TOKEN = crypto.randomBytes(32).toString('hex');
const CSRF_TOKEN = crypto.randomBytes(24).toString('hex');
const LAUNCH_TICKET = crypto.randomBytes(24).toString('hex');
let launchTicketConsumed = false;

let STUDIO_PORT = 49152;
let appBrowserProc = null;
let activeIngressSync = null;
let startingTunnelInProgress = false;

function probeLoopbackPort(host, port) {
  return new Promise((resolve) => {
    const tester = net.createServer();
    tester.once('error', (err) => resolve({ ok: false, code: err.code || '' }));
    tester.once('listening', () => {
      const boundPort = tester.address()?.port || port;
      tester.close(() => resolve({ ok: true, port: boundPort, bindHost: host }));
    });
    tester.listen(port, host);
  });
}

async function findFreeLoopbackPort(preferredHost = '127.0.0.1') {
  let host = preferredHost === '::1' ? '::1' : '127.0.0.1';
  for (let i = 0; i < 12; i++) {
    const candidate = crypto.randomInt(49200, 62000);
    const res = await probeLoopbackPort(host, candidate);
    if (res.ok) return { port: res.port, bindHost: res.bindHost };
    if (host === '::1' && (res.code === 'EADDRNOTAVAIL' || res.code === 'EAFNOSUPPORT')) {
      host = '127.0.0.1';
    }
  }
  const fallback = await probeLoopbackPort(host, 0);
  if (fallback.ok) return { port: fallback.port, bindHost: fallback.bindHost };
  return { port: crypto.randomInt(49200, 62000), bindHost: '127.0.0.1' };
}

async function deactivateActiveTunnelIngress(timeoutMs = 3500) {
  if (!activeIngressSync) return;
  const snap = activeIngressSync;
  activeIngressSync = null;
  await clearCloudflareTunnelIngress({ ...snap, timeoutMs }).catch(() => {});
}

let hadSseClient = false;
let isShuttingDown = false;
let shutdownWatchdogTimer = null;

async function gracefulShutdownAndExit(deleteEngineCacheToo = false) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  if (shutdownWatchdogTimer) { clearTimeout(shutdownWatchdogTimer); shutdownWatchdogTimer = null; }
  const failsafe = setTimeout(() => process.exit(0), 4000);
  failsafe.unref();
  try { await deactivateActiveTunnelIngress(2800); } catch {}
  try { await stopEncryptedTunnel(); } catch {}
  try { wipeSandboxDirectory(Boolean(deleteEngineCacheToo), true, stopAllBackgroundServices); } catch {}
  try { if (typeof studioServer.closeAllConnections === 'function') studioServer.closeAllConnections(); } catch {}
  try { studioServer.close(() => process.exit(0)); } catch { process.exit(0); }
}

// Load Envelope Encryption Vault v2
loadVault();

initSandboxEngine({
  getSandboxPathsFn: getSandboxPaths,
  onRepoTestedCallback: (resolvedSrc) => {
    if (vaultState.locked) return null;
    return upsertRepoProfile(resolvedSrc, { lastTestedIso: new Date().toISOString() });
  }
});

initTunnelCallbacks({
  onLog: (msg, type, ch) => sendLog(msg, type, ch),
  onEvent: (eventName, data) => {
    if (eventName === 'tunnel-status' && data && data.active === false && activeIngressSync && !startingTunnelInProgress) {
      deactivateActiveTunnelIngress(3500).catch(() => {});
    }
    sendStatus(eventName, data);
  }
});

if (!vaultState.locked && getGlobalSettings().lastActiveRepoPath) {
  sandboxState.currentSourceDir = getGlobalSettings().lastActiveRepoPath;
}

// ============================================================================
// 1. ZERO-TRUST LOCALHOST AUTH, CSRF & ANTI-DNS-REBINDING GUARDS
// ============================================================================

function timingSafeHexEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf-8');
  const bufB = Buffer.from(String(b || ''), 'utf-8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseCookies(header) {
  const map = {};
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) map[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return map;
}

function isValidLocalHost(req) {
  const host = String(req.headers.host || '').toLowerCase();
  return host === `127.0.0.1:${STUDIO_PORT}`;
}

function isAuthenticatedSession(req) {
  const cookies = parseCookies(req.headers.cookie);
  return timingSafeHexEqual(cookies.__dryrun_sid, SESSION_TOKEN);
}

function isOriginAllowed(req) {
  const expectedOrigin = `http://127.0.0.1:${STUDIO_PORT}`;
  const origin = req.headers.origin;
  if (origin && origin !== expectedOrigin) return false;
  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
  return true;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    let bytes = 0;
    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error('Payload exceeds maximum size limit (512KB)'));
        return;
      }
      body += chunk.toString('utf-8');
    });
    req.on('end', () => {
      if (!body) return resolve({});
      const parsed = safeJsonParse(body, null);
      if (parsed === null) return reject(new Error('Malformed JSON request'));
      resolve(parsed);
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, obj) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(JSON.stringify(obj));
}

// ============================================================================
// 2. POLYGLOT PROJECT DISCOVERY & DEDICATED APP LAUNCHER
// ============================================================================

function discoverAllKnownProjects() {
  const projects = [];
  const seen = new Set();

  function inspectCandidate(dirPath) {
    try {
      if (!dirPath) return;
      const resolved = path.resolve(dirPath);
      const lower = resolved.toLowerCase();
      if (seen.has(lower) || !fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) return;

      const hasPkg = fs.existsSync(path.join(resolved, 'package.json'));
      const hasStatic = fs.existsSync(path.join(resolved, 'index.html'));
      const hasPoly = ['hugo.toml', 'zola.toml', 'mkdocs.yml', 'pubspec.yaml', 'index.php', 'manage.py', 'main.py', 'go.mod', 'dryrun.json']
        .some((f) => fs.existsSync(path.join(resolved, f)));

      // Keep every folder the user explicitly added
      seen.add(lower);

      const profile = getRepoProfile(resolved, false);
      const detected = detectProjectProfile(resolved, profile);
      const pkg = hasPkg ? (safeJsonParse(fs.readFileSync(path.join(resolved, 'package.json'), 'utf-8')) || {}) : {};
      const stat = fs.statSync(hasPkg ? path.join(resolved, 'package.json') : resolved);
      const slug = String(pkg.name || path.basename(resolved)).replace(/[^a-zA-Z0-9_-]/g, '_');
      const { lastStateDir } = getSandboxPaths(resolved);
      const hasRollingBaseline = fs.existsSync(path.join(lastStateDir, slug, '__binary_manifest__.json'));

      projects.push({
        folderName: path.basename(resolved),
        pkgName: pkg.name || path.basename(resolved),
        version: pkg.version || '1.0.0',
        framework: detected.framework,
        language: detected.language,
        runMode: detected.mode,
        packageManager: detected.packageManager || '',
        buildScripts: detected.buildScripts || [],
        fullPath: resolved,
        pinned: Boolean(profile?.pinned),
        hasRollingBaseline,
        hasCloudProfile: Boolean(profile && profile.hasCfCredentials),
        modifiedMs: stat.mtimeMs
      });
    } catch {}
  }

  for (const savedRepo of listRepoProfiles()) {
    if (savedRepo && savedRepo.repoPath) inspectCandidate(savedRepo.repoPath);
  }

  // Auto-scanning disk folders disabled: only user-added projects appear in history.

  projects.sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    return b.modifiedMs - a.modifiedMs;
  });
  return projects;
}

function launchMaximizedStudioApp(authLaunchUrl) {
  const { browserProfileDir } = getSandboxPaths(sandboxState.currentSourceDir);
  try { fs.mkdirSync(browserProfileDir, { recursive: true }); } catch {}

  const candidates = [
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'
  ];
  const browserExe = candidates.find((p) => fs.existsSync(p));

  const args = [
    `--app=${authLaunchUrl}`,
    `--user-data-dir=${browserProfileDir}`,
    '--start-maximized',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-sync'
  ];

  if (browserExe) {
    appBrowserProc = spawn(browserExe, args, { detached: true, stdio: 'ignore', shell: false });
    appBrowserProc.unref();
  } else {
    const fallback = spawn('rundll32.exe', ['url.dll,FileProtocolHandler', authLaunchUrl], {
      detached: true, stdio: 'ignore', shell: false, windowsHide: true
    });
    fallback.unref();
  }
}

function closeDedicatedBrowserWindow() {
  if (appBrowserProc && appBrowserProc.pid) {
    try { execFileSync('taskkill.exe', ['/pid', String(appBrowserProc.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }); } catch {}
    appBrowserProc = null;
  }
  try {
    const psKill = `Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'msedge.exe' -or $_.Name -eq 'chrome.exe') -and ($_.CommandLine -like $env:KILL_MATCH1 -or $_.CommandLine -like '*_browser_ui_state*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`;
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psKill], {
      stdio: 'ignore',
      windowsHide: true,
      env: { ...process.env, KILL_MATCH1: `*127.0.0.1:${STUDIO_PORT}*` }
    });
  } catch {}
}

function stopAllBackgroundServices() {
  stopCloudflareLivePoller();
  stopEncryptedTunnel();
  stopLanPreview();
  closeDedicatedBrowserWindow();
  releaseStudioLock();
}

// ============================================================================
// 3. HTTP / SSE API ROUTER
// ============================================================================

const studioServer = http.createServer({ maxHeaderSize: 16384 }, async (req, res) => {
  try {
    // 1. Strict Anti-DNS-Rebinding Host Check
    if (!isValidLocalHost(req)) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('403 Forbidden: Invalid Host Header');
    }

    const url = new URL(req.url || '/', `http://127.0.0.1:${STUDIO_PORT}`);

    // 2. Single-Use Launch Ticket -> HttpOnly Session Cookie Exchange
    if (req.method === 'GET' && url.pathname === '/auth') {
      const ticket = url.searchParams.get('ticket') || '';
      if (!launchTicketConsumed && timingSafeHexEqual(ticket, LAUNCH_TICKET)) {
        launchTicketConsumed = true;
        res.writeHead(302, {
          'Set-Cookie': `__dryrun_sid=${SESSION_TOKEN}; HttpOnly; SameSite=Strict; Path=/`,
          'Cache-Control': 'no-store',
          'Location': '/'
        });
        return res.end();
      }
      if (isAuthenticatedSession(req)) {
        res.writeHead(302, { 'Location': '/' });
        return res.end();
      }
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('403 Forbidden: Invalid or expired launch ticket.');
    }

    // 3. Require valid localhost session cookie on every route
    if (!isAuthenticatedSession(req)) {
      res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end('<!doctype html><body style="background:#0C0B0A;color:#F7F3EE;font-family:system-ui;display:grid;place-items:center;height:100vh"><h2>🔒 Unauthorized — Launch Dry Run Studio via Launch-Studio.bat</h2></body>');
    }

    // 4. Serve Hardened Dashboard UI with Strict CSP + Per-Request Script Nonce
    // Unified live logo routes (always reads newest file from assets/ and mirrors to docs/assets/)
    if (req.method === 'GET' && (url.pathname === '/assets/logo' || url.pathname === '/favicon.ico')) {
      const assetsDir = path.resolve(__dirname, '..', 'assets');
      const docsAssetsDir = path.resolve(__dirname, '..', 'docs', 'assets');
      const logoFiles = [
        { name: 'dryrun-logo.png', mime: 'image/png' },
        { name: 'dryrun-logo.svg', mime: 'image/svg+xml' },
        { name: 'dryrun-logo.ico', mime: 'image/x-icon' }
      ];
      // Best-effort sync from assets/ -> docs/assets/ whenever a newer custom logo is dropped in assets/
      try {
        if (fs.existsSync(path.resolve(__dirname, '..', 'docs', 'index.html'))) {
          fs.mkdirSync(docsAssetsDir, { recursive: true });
          for (const f of logoFiles) {
            const srcF = path.join(assetsDir, f.name);
            const dstF = path.join(docsAssetsDir, f.name);
            if (!fs.existsSync(srcF)) continue;
            const srcStat = fs.statSync(srcF);
            const dstStat = fs.existsSync(dstF) ? fs.statSync(dstF) : null;
            if (!dstStat || srcStat.mtimeMs > dstStat.mtimeMs + 100 || srcStat.size !== dstStat.size) {
              fs.copyFileSync(srcF, dstF);
            }
          }
        }
      } catch {}

      let chosen = null;
      if (url.pathname === '/favicon.ico') {
        const icoPath = path.join(assetsDir, 'dryrun-logo.ico');
        if (fs.existsSync(icoPath)) chosen = { file: icoPath, mime: 'image/x-icon' };
      }
      if (!chosen) {
        let bestMtime = -1;
        for (const f of logoFiles.slice(0, 2)) {
          const fp = path.join(assetsDir, f.name);
          if (!fs.existsSync(fp)) continue;
          const mt = fs.statSync(fp).mtimeMs;
          if (mt > bestMtime) { bestMtime = mt; chosen = { file: fp, mime: f.mime }; }
        }
      }
      if (!chosen) {
        const icoPath = path.join(assetsDir, 'dryrun-logo.ico');
        if (fs.existsSync(icoPath)) chosen = { file: icoPath, mime: 'image/x-icon' };
      }
      if (chosen) {
        res.writeHead(200, {
          'Content-Type': chosen.mime,
          'Cache-Control': 'no-cache',
          'X-Content-Type-Options': 'nosniff'
        });
        return res.end(fs.readFileSync(chosen.file));
      }
      res.writeHead(404);
      return res.end();
    }

    if (req.method === 'GET' && url.pathname === '/') {
      const uiPath = path.join(__dirname, 'ui.html');
      const cspNonce = crypto.randomBytes(16).toString('base64');
      let html = fs.readFileSync(uiPath, 'utf-8');
      html = html
        .replace(/__CSP_NONCE__/g, cspNonce)
        .replace(/__CSRF_TOKEN__/g, CSRF_TOKEN)
        .replace(/__PREVIEW_NONCE__/g, sandboxState.previewNonce);

      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': [
          `default-src 'self'`,
          `script-src 'nonce-${cspNonce}'`,
          `style-src 'self' 'unsafe-inline'`,
          `img-src 'self' data: blob:`,
          `frame-src http://127.0.0.1:*`,
          `connect-src 'self'`,
          `object-src 'none'`,
          `base-uri 'self'`,
          `frame-ancestors 'none'`
        ].join('; ')
      });
      return res.end(html);
    }

    // 5. Enforce Origin / Sec-Fetch-Site + CSRF Token on all mutating API routes
    if (!isOriginAllowed(req)) {
      return sendJson(res, 403, { ok: false, error: 'Cross-origin request blocked.' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const hdrCsrf = req.headers['x-dryrun-csrf'] || url.searchParams.get('csrf') || '';
      if (!timingSafeHexEqual(hdrCsrf, CSRF_TOKEN)) {
        return sendJson(res, 403, { ok: false, error: 'Invalid or missing CSRF token.' });
      }
    }

    touchVaultActivity();

    // ======================== CORE INIT & SSE STREAM ========================
    if (req.method === 'GET' && url.pathname === '/api/init') {
      const settings = getGlobalSettings();
      const [projects, gitEnv, browsers, cfBinary] = await Promise.all([
        Promise.resolve(discoverAllKnownProjects()),
        checkGitEnvironmentStatus(),
        discoverInstalledBrowsers(settings.customBrowserPath),
        checkCloudflaredStatus()
      ]);
      return sendJson(res, 200, {
        version: STUDIO_VERSION,
        vault: { locked: vaultState.locked, pinEnabled: vaultState.pinEnabled, kdf: vaultState.kdf, loadError: vaultState.loadError },
        nodeSecurity: checkNodeRuntimeSecurity(),
        globalSettings: settings,
        defaultDocsSandbox: DEFAULT_SYSTEM_SANDBOX,
        projects,
        gitEnv,
        browsers,
        cloudflared: cfBinary,
        tunnel: getTunnelPublicStatus(),
        shortcuts: getWindowsShortcutsStatus(),
        previewOptions: { spaFallback: sandboxState.spaFallback, networkThrottle: sandboxState.networkThrottle }
      });
    }

    if (req.method === 'GET' && url.pathname === '/api/logs') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive'
      });
      sandboxState.sseClients.push(res);
      req.on('close', () => {
        sandboxState.sseClients = sandboxState.sseClients.filter((c) => c !== res);
      });
      return;
    }

    // ======================== VAULT V2 SECURITY APIs ========================
    if (req.method === 'GET' && url.pathname === '/api/vault/status') {
      return sendJson(res, 200, {
        locked: vaultState.locked,
        pinEnabled: vaultState.pinEnabled,
        kdf: vaultState.kdf,
        loadError: vaultState.loadError
      });
    }

    if (req.method === 'POST' && url.pathname === '/api/vault/unlock') {
      const parsed = await readJsonBody(req);
      const r = unlockVaultWithPin(parsed.pin);
      return sendJson(res, r.ok ? 200 : 401, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/vault/lock') {
      const ok = lockVault();
      return sendJson(res, 200, { ok, locked: vaultState.locked });
    }

    if (req.method === 'POST' && url.pathname === '/api/vault/set-pin') {
      const parsed = await readJsonBody(req);
      const r = setMasterPin(parsed.pin);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/vault/remove-pin') {
      const r = removeMasterPin();
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/vault/export-backup') {
      const parsed = await readJsonBody(req);
      const r = exportEncryptedBackup(parsed.passphrase);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/vault/import-backup') {
      const parsed = await readJsonBody(req);
      const r = importEncryptedBackup(parsed.backupJson, parsed.passphrase);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    // ======================== SETTINGS & PROJECTS ========================
    if (req.method === 'POST' && url.pathname === '/api/config-sandbox') {
      const parsed = await readJsonBody(req);
      const check = validateSandboxPathSafety(String(parsed.sandboxBaseDir || '').trim(), sandboxState.currentSourceDir);
      if (!check.valid) return sendJson(res, 400, { ok: false, error: check.reason });

      updateGlobalSettings({ sandboxBaseDir: check.resolved, firstTimeSetupDone: true });

      let shortcutsResult = null;
      if (parsed.createDesktopShortcut || parsed.createStartMenuShortcut) {
        const launcherCandidate = PORTABLE_SELF_BAT && fs.existsSync(PORTABLE_SELF_BAT)
          ? PORTABLE_SELF_BAT
          : path.resolve(__dirname, '..', 'Launch-Studio.bat');
        shortcutsResult = await createWindowsShortcuts({
          targetBatPath: launcherCandidate,
          workingDir: path.resolve(__dirname, '..'),
          iconPath: path.resolve(__dirname, '..', 'assets', 'dryrun-logo.ico'),
          createDesktop: Boolean(parsed.createDesktopShortcut),
          createStartMenu: Boolean(parsed.createStartMenuShortcut)
        });
      }
      return sendJson(res, 200, { ok: true, sandboxBaseDir: check.resolved, shortcutsResult });
    }

    if (req.method === 'POST' && url.pathname === '/api/create-shortcuts') {
      const parsed = await readJsonBody(req);
      const launcherCandidate = PORTABLE_SELF_BAT && fs.existsSync(PORTABLE_SELF_BAT)
        ? PORTABLE_SELF_BAT
        : path.resolve(__dirname, '..', 'Launch-Studio.bat');
      const shortcutsResult = await createWindowsShortcuts({
        targetBatPath: launcherCandidate,
        workingDir: path.resolve(__dirname, '..'),
        iconPath: path.resolve(__dirname, '..', 'assets', 'dryrun-logo.ico'),
        createDesktop: parsed.createDesktop !== false,
        createStartMenu: parsed.createStartMenu !== false
      });
      return sendJson(res, shortcutsResult.ok ? 200 : 400, shortcutsResult);
    }

    if (req.method === 'POST' && url.pathname === '/api/reveal-shortcut') {
      const parsed = await readJsonBody(req);
      const r = revealShortcutInExplorer(parsed.which || 'startmenu');
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/settings') {
      const parsed = await readJsonBody(req);
      const safeUpdates = {};
      if (['dark', 'light'].includes(parsed.theme)) safeUpdates.theme = parsed.theme;
      if (typeof parsed.preferredBrowserId === 'string') safeUpdates.preferredBrowserId = parsed.preferredBrowserId;
      if (Array.isArray(parsed.multiBrowserIds)) safeUpdates.multiBrowserIds = parsed.multiBrowserIds.slice(0, 6);
      if (typeof parsed.customBrowserPath === 'string') {
        if (!parsed.customBrowserPath.trim()) {
          safeUpdates.customBrowserPath = '';
        } else {
          const chk = validateCustomBrowserPath(parsed.customBrowserPath);
          if (!chk.valid) return sendJson(res, 400, { ok: false, error: chk.error });
          safeUpdates.customBrowserPath = chk.resolved;
        }
      }
      if (Number(parsed.vaultIdleLockMin) >= 1) safeUpdates.vaultIdleLockMin = Math.min(240, Number(parsed.vaultIdleLockMin));
      if (Number(parsed.clipboardAutoClearSec) >= 0) safeUpdates.clipboardAutoClearSec = Math.min(300, Number(parsed.clipboardAutoClearSec));
      const r = updateGlobalSettings(safeUpdates);
      return sendJson(res, r.ok ? 200 : 400, { ...r, globalSettings: getGlobalSettings() });
    }

    if (req.method === 'GET' && url.pathname === '/api/projects') {
      return sendJson(res, 200, { projects: discoverAllKnownProjects() });
    }

    if (req.method === 'POST' && url.pathname === '/api/repo-pin') {
      const parsed = await readJsonBody(req);
      if (!parsed.repoPath) return sendJson(res, 400, { ok: false, error: 'Missing repoPath' });
      const updated = upsertRepoProfile(parsed.repoPath, { pinned: Boolean(parsed.pinned) });
      return sendJson(res, 200, { ok: true, profile: updated });
    }

    if (req.method === 'POST' && url.pathname === '/api/repo-remove') {
      const parsed = await readJsonBody(req);
      if (!parsed.repoPath) return sendJson(res, 400, { ok: false, error: 'Missing repoPath' });
      const targetNorm = path.resolve(String(parsed.repoPath)).toLowerCase();
      // Removes only from Studio history (never deletes files on disk)
      const removed = deleteRepoProfile(parsed.repoPath);
      const curLast = getGlobalSettings().lastActiveRepoPath;
      if (curLast && path.resolve(curLast).toLowerCase() === targetNorm) {
        updateGlobalSettings({ lastActiveRepoPath: '' });
      }
      if (sandboxState.currentSourceDir && path.resolve(sandboxState.currentSourceDir).toLowerCase() === targetNorm) {
        sandboxState.currentSourceDir = '';
      }
      return sendJson(res, 200, { ok: true, removed, projects: discoverAllKnownProjects() });
    }

    if (req.method === 'POST' && url.pathname === '/api/repo-profile') {
      const parsed = await readJsonBody(req);
      if (!parsed.repoPath) return sendJson(res, 400, { ok: false, error: 'Missing repository path.' });
      if (parsed.sandboxOverrideDir) {
        const sCheck = validateSandboxPathSafety(parsed.sandboxOverrideDir, parsed.repoPath);
        if (!sCheck.valid) return sendJson(res, 400, { ok: false, error: sCheck.reason });
      }
      const updated = upsertRepoProfile(parsed.repoPath, {
        buildMode: ['auto', 'static', 'polyglot', 'ssr'].includes(parsed.buildMode) ? parsed.buildMode : 'auto',
        buildCommand: typeof parsed.buildCommand === 'string' ? parsed.buildCommand.trim() : '',
        outputDir: typeof parsed.outputDir === 'string' ? parsed.outputDir.trim() : '',
        livePort: Number(parsed.livePort || 0),
        spaFallback: Boolean(parsed.spaFallback),
        safeModeIgnoreScripts: Boolean(parsed.safeModeIgnoreScripts),
        gitRemoteName: parsed.gitRemoteName || 'origin',
        gitBranch: parsed.gitBranch || 'main',
        gitRemoteUrl: parsed.gitRemoteUrl || '',
        gitPatToken: parsed.gitPatToken,
        cfAccountId: String(parsed.cfAccountId || '').trim().replace(/[^a-fA-F0-9]/g, ''),
        cfProjectName: String(parsed.cfProjectName || '').trim().replace(/[^a-zA-Z0-9_-]/g, ''),
        cfCustomHostname: String(parsed.cfCustomHostname || '').trim(),
        namedTunnelHost: parsed.namedTunnelHost === '::1' ? '::1' : '127.0.0.1',
        namedTunnelPort: Number(parsed.namedTunnelPort || 0),
        cfAutoSyncIngress: Boolean(parsed.cfAutoSyncIngress),
        cfApiToken: parsed.cfApiToken,
        cfNamedTunnelToken: parsed.cfNamedTunnelToken,
        envOverrides: parsed.envOverrides,
        sandboxOverrideDir: parsed.sandboxOverrideDir || ''
      });
      return sendJson(res, 200, { ok: true, profile: updated });
    }

    if (req.method === 'POST' && url.pathname === '/api/pick-folder') {
      const parsed = await readJsonBody(req);
      const picked = await openModernWindowsFolderPicker(
        parsed.currentPath || sandboxState.currentSourceDir,
        parsed.title || 'Select Folder',
        WORKSPACE_SCAN_ROOT
      );
      if (picked && !String(parsed.title || '').includes('Sandbox') && !String(parsed.title || '').includes('Export')) {
        sandboxState.currentSourceDir = picked;
        if (!vaultState.locked) upsertRepoProfile(picked, {});
      }
      return sendJson(res, 200, { selectedPath: picked });
    }

    if (req.method === 'POST' && url.pathname === '/api/resolve-folder-name') {
      const parsed = await readJsonBody(req);
      const targetName = String(parsed.folderName || '').toLowerCase();
      const match = discoverAllKnownProjects().find((p) => p.folderName.toLowerCase() === targetName);
      return sendJson(res, 200, { resolvedPath: match ? match.fullPath : '' });
    }

    if (req.method === 'POST' && url.pathname === '/api/open-folder') {
      const parsed = await readJsonBody(req);
      const dir = path.resolve(String(parsed.targetPath || ''));
      if (dir && fs.existsSync(dir)) {
        const target = fs.statSync(dir).isFile() ? path.dirname(dir) : dir;
        const p = spawn('explorer.exe', [target], { detached: true, stdio: 'ignore', shell: false });
        p.unref();
        return sendJson(res, 200, { ok: true });
      }
      return sendJson(res, 400, { ok: false, error: 'Folder not found.' });
    }

    // ======================== BROWSER LAUNCHER APIs ========================
    if (req.method === 'GET' && url.pathname === '/api/browsers') {
      const browsers = await discoverInstalledBrowsers(getGlobalSettings().customBrowserPath);
      return sendJson(res, 200, { browsers });
    }

    if (req.method === 'POST' && url.pathname === '/api/open-browser') {
      const parsed = await readJsonBody(req);
      const allowedOrigins = [
        `http://127.0.0.1:${sandboxState.previewPort}`,
        tunnelState.publicUrl,
        tunnelState.lan.url
      ].filter(Boolean);

      const resLaunch = await launchInBrowser({
        url: parsed.url,
        browserId: parsed.browserId || getGlobalSettings().preferredBrowserId,
        incognito: Boolean(parsed.incognito),
        customBrowserPath: getGlobalSettings().customBrowserPath,
        allowedOrigins
      });
      if (resLaunch.ok && parsed.saveAsPreferred && parsed.browserId) {
        updateGlobalSettings({ preferredBrowserId: parsed.browserId });
      }
      return sendJson(res, resLaunch.ok ? 200 : 400, resLaunch);
    }

    if (req.method === 'POST' && url.pathname === '/api/open-multi-browser') {
      const parsed = await readJsonBody(req);
      const allowedOrigins = [
        `http://127.0.0.1:${sandboxState.previewPort}`,
        tunnelState.publicUrl,
        tunnelState.lan.url
      ].filter(Boolean);

      const resMulti = await launchInMultipleBrowsers({
        url: parsed.url,
        browserIds: parsed.browserIds || [],
        incognito: Boolean(parsed.incognito),
        customBrowserPath: getGlobalSettings().customBrowserPath,
        allowedOrigins
      });
      return sendJson(res, resMulti.ok ? 200 : 400, resMulti);
    }

    // ======================== ENCRYPTED TUNNEL & LAN APIs ========================
    if (req.method === 'GET' && url.pathname === '/api/tunnel/status') {
      return sendJson(res, 200, {
        tunnel: getTunnelPublicStatus(),
        traffic: tunnelState.trafficLog.slice(-60)
      });
    }

    if (req.method === 'GET' && url.pathname === '/api/tunnel/check-binary') {
      return sendJson(res, 200, await checkCloudflaredStatus());
    }

    if (req.method === 'POST' && url.pathname === '/api/tunnel/install-binary') {
      const r = await installOrUpgradeCloudflared();
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'GET' && url.pathname === '/api/global-defaults') {
      return sendJson(res, 200, { ok: true, defaults: getGlobalDefaults(false) });
    }

    if (req.method === 'POST' && url.pathname === '/api/global-defaults') {
      const parsed = await readJsonBody(req);
      const result = upsertGlobalDefaults({
        cfAccountId: parsed.cfAccountId,
        cfApiToken: parsed.cfApiToken,
        cfNamedTunnelToken: parsed.cfNamedTunnelToken,
        cfCustomHostname: parsed.cfCustomHostname,
        namedTunnelHost: parsed.namedTunnelHost,
        namedTunnelPort: parsed.namedTunnelPort,
        cfAutoSyncIngress: parsed.cfAutoSyncIngress,
        gitPat: parsed.gitPat,
        clearGitPat: Boolean(parsed.clearGitPat),
        clearCfApiToken: Boolean(parsed.clearCfApiToken),
        clearCfNamedTunnelToken: Boolean(parsed.clearCfNamedTunnelToken)
      });
      return sendJson(res, result.ok ? 200 : 400, result);
    }

    if (req.method === 'POST' && url.pathname === '/api/tunnel/start') {
      const parsed = await readJsonBody(req);
      if (!sandboxState.previewServer) {
        return sendJson(res, 400, { ok: false, error: 'Run a Local Dry Run build first so there is an active preview to share.' });
      }
      const secretProf = getRepoProfile(sandboxState.currentSourceDir, true);
      const reqShareMode = String(parsed.shareMode || (parsed.useNamedTunnel ? 'cloudflare-named' : 'cloudflare-free'));
      const isNamedMode = reqShareMode === 'cloudflare-named';
      const useAutoSync = Boolean(isNamedMode && parsed.autoSyncIngress);
      let effBindHost = secretProf?.namedTunnelHost === '::1' ? '::1' : '127.0.0.1';
      let effNamedPort = Number(secretProf?.namedTunnelPort || 0);
      const effHostname = parsed.namedCustomHostname || parsed.customHostname || secretProf?.cfCustomHostname || '';
      const effTunToken = secretProf?.cfNamedTunnelToken || '';
      let syncedServiceUrl = '';
      let pendingIngressSync = null;

      startingTunnelInProgress = true;
      try {
        // Stop any previous tunnel cleanly BEFORE syncing the new Cloudflare Ingress port
        await stopEncryptedTunnel().catch(() => {});

        if (useAutoSync) {
          if (!effTunToken || !effHostname) {
            return sendJson(res, 400, { ok: false, error: 'Configure Named Tunnel Custom Hostname and Tunnel Token in Project Profile (or Global Account Defaults) first.' });
          }
          const chosen = await findFreeLoopbackPort(effBindHost);
          effBindHost = chosen.bindHost;
          effNamedPort = chosen.port;

          const syncRes = await syncCloudflareTunnelIngress({
            apiToken: secretProf?.cfApiToken || '',
            tunnelToken: effTunToken,
            accountId: secretProf?.cfAccountId || '',
            hostname: effHostname,
            bindHost: effBindHost,
            port: effNamedPort
          });
          if (!syncRes.ok) {
            return sendJson(res, 400, { ok: false, error: syncRes.error });
          }
          syncedServiceUrl = syncRes.serviceUrl;
          pendingIngressSync = {
            apiToken: secretProf?.cfApiToken || '',
            tunnelToken: effTunToken,
            accountId: syncRes.accountId,
            hostname: syncRes.hostname,
            serviceUrl: syncRes.serviceUrl
          };
        }

        const r = await startEncryptedTunnel({
          upstreamPort: sandboxState.previewPort,
          requestedMode: parsed.mode === 'protected-https' ? 'protected-https' : 'e2ee',
          isDynamicSsr: sandboxState.previewMode === 'ssr',
          requirePin: parsed.requirePin !== false,
          customPin: parsed.customPin || '',
          ttlMinutes: Number(parsed.ttlMinutes ?? 60),
          maxViews: Number(parsed.maxViews || 0),
          allowedMail: parsed.allowedMail || '',
          ndaWatermark: Boolean(parsed.ndaWatermark),
          shareMode: reqShareMode,
          lanPort: Number(parsed.lanPort || 0),
          byoDomain: String(parsed.byoDomain || ''),
          byoPort: Number(parsed.byoPort || 8790),
          totpEnabled: parsed.totpEnabled !== undefined ? Boolean(parsed.totpEnabled) : true,
          totpKeyword: String(parsed.totpKeyword || ''),
          totpStepSec: Number(parsed.totpStepSec || 60),
          useNamedTunnel: isNamedMode,
          namedTunnelToken: isNamedMode ? effTunToken : '',
          customHostname: isNamedMode ? effHostname : '',
          namedTunnelHost: isNamedMode ? effBindHost : '127.0.0.1',
          namedTunnelPort: isNamedMode ? effNamedPort : 0
        });

        if (r.ok && useAutoSync && pendingIngressSync) {
          const actualBoundPort = Number(r.proxyPort || effNamedPort);
          const actualBoundHost = (r.proxyHost === '::1') ? '::1' : '127.0.0.1';
          if (actualBoundPort !== effNamedPort || actualBoundHost !== effBindHost) {
            const resync = await syncCloudflareTunnelIngress({
              apiToken: secretProf?.cfApiToken || '',
              tunnelToken: effTunToken,
              accountId: secretProf?.cfAccountId || '',
              hostname: effHostname,
              bindHost: actualBoundHost,
              port: actualBoundPort
            });
            if (resync.ok) {
              syncedServiceUrl = resync.serviceUrl;
              pendingIngressSync.serviceUrl = resync.serviceUrl;
            }
          }
          activeIngressSync = pendingIngressSync;
          r.ingressAutoSynced = true;
          r.syncedServiceUrl = syncedServiceUrl;
        } else if (!r.ok && pendingIngressSync) {
          await clearCloudflareTunnelIngress({ ...pendingIngressSync, timeoutMs: 3500 }).catch(() => {});
        }
        return sendJson(res, r.ok ? 200 : 400, r);
      } finally {
        startingTunnelInProgress = false;
      }
    }

    if (req.method === 'POST' && url.pathname === '/api/tunnel/stop') {
      await deactivateActiveTunnelIngress(3500);
      const r = await stopEncryptedTunnel();
      return sendJson(res, 200, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/tunnel/lan-start') {
      const parsed = await readJsonBody(req);
      if (!sandboxState.previewServer) {
        return sendJson(res, 400, { ok: false, error: 'Run a Local Dry Run build first.' });
      }
      const r = await startLanPreview(sandboxState.previewPort, parsed.requirePin !== false);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/tunnel/lan-stop') {
      return sendJson(res, 200, await stopLanPreview());
    }

    // ======================== BUILD, PREVIEW & AUDIT APIs ========================
    if (req.method === 'POST' && url.pathname === '/api/build') {
      const parsed = await readJsonBody(req);
      if (parsed.sourceDir) sandboxState.currentSourceDir = parsed.sourceDir;
      sendJson(res, 200, { started: true });
      runSandboxBuild(sandboxState.currentSourceDir, {
        isRebuild: Boolean(parsed.isRebuild),
        selectedScript: parsed.selectedScript || '',
        customMode: parsed.customMode || '',
        customBuildCmd: parsed.customBuildCmd || '',
        customOutputDir: parsed.customOutputDir || '',
        safeModeIgnoreScripts: parsed.safeModeIgnoreScripts,
        spaFallback: parsed.spaFallback,
        timeoutSec: getGlobalSettings().defaultBuildTimeoutSec || 300
      });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/build-cancel') {
      return sendJson(res, 200, cancelActiveBuild());
    }

    if (req.method === 'POST' && url.pathname === '/api/preview-config') {
      const parsed = await readJsonBody(req);
      return sendJson(res, 200, { ok: true, ...setPreviewOptions(parsed) });
    }

    if (req.method === 'POST' && url.pathname === '/api/toggle-watch') {
      const parsed = await readJsonBody(req);
      if (parsed.sourceDir) sandboxState.currentSourceDir = parsed.sourceDir;
      const active = configureFileWatcher(Boolean(parsed.enable), sandboxState.currentSourceDir);
      sendLog(`[AUTO-WATCH] File watcher ${active ? 'enabled' : 'disabled'}.`, 'info');
      return sendJson(res, 200, { active });
    }

    if (req.method === 'POST' && url.pathname === '/api/runtime-error') {
      const parsed = await readJsonBody(req);
      const ts = new Date().toLocaleTimeString('en-IN', { hour12: false });
      sandboxState.buildHistory.runtimeErrors.push({
        ts,
        kind: String(parsed.kind || 'RUNTIME_ERROR').slice(0, 40),
        route: String(parsed.route || '/').slice(0, 200),
        message: String(parsed.message || '').slice(0, 500),
        detail: String(parsed.detail || '').slice(0, 300),
        stack: String(parsed.stack || '').slice(0, 1200)
      });
      sendLog(`[PREVIEW ${parsed.kind}] (${parsed.route}) ${parsed.message} ${parsed.detail || ''}`, 'error');
      sendStatus('runtime-issue', { count: sandboxState.buildHistory.runtimeErrors.length });
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && url.pathname === '/api/audit-deps') {
      const parsed = await readJsonBody(req);
      const r = await runDependencyAudit(parsed.repoDir || sandboxState.currentSourceDir);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'GET' && url.pathname === '/api/generate-headers') {
      return sendJson(res, 200, { template: generateHardenedHeadersTemplate() });
    }

    if (req.method === 'POST' && url.pathname === '/api/export-dist-zip') {
      const r = await exportDistZip();
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    // ======================== DIFF, REPORTS & REPO TOOLS ========================
    if (req.method === 'GET' && url.pathname === '/api/diff') {
      return sendJson(res, 200, {
        changedFiles: sandboxState.buildHistory.changedFiles || [],
        audit: sandboxState.buildHistory.audit,
        seoA11y: sandboxState.buildHistory.seoA11y,
        securityHeaders: sandboxState.buildHistory.securityHeaders,
        preflightIssues: sandboxState.buildHistory.preflightIssues,
        hygieneFindings: sandboxState.buildHistory.hygieneFindings,
        smokeTest: sandboxState.buildHistory.smokeTest,
        depAudit: sandboxState.buildHistory.depAudit,
        runtimeErrors: sandboxState.buildHistory.runtimeErrors
      });
    }

    if (req.method === 'GET' && url.pathname === '/api/file-diff') {
      const relFile = url.searchParams.get('file') || '';
      const hunks = sandboxState.currentProjectSlug
        ? computeLineByLineDiff(relFile, sandboxState.currentProjectSlug)
        : [];
      return sendJson(res, 200, { hunks });
    }

    if (req.method === 'GET' && url.pathname === '/api/diff.patch') {
      const patch = generateUnifiedPatch();
      const safeSlug = String(sandboxState.buildHistory.projectSlug || 'project').replace(/[^a-zA-Z0-9_-]/g, '_');
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Disposition': `attachment; filename="dryrun-${safeSlug}-${Date.now()}.patch"`,
        'Cache-Control': 'no-store'
      });
      return res.end(patch);
    }

    if (req.method === 'POST' && url.pathname === '/api/update-baseline') {
      const { workDir } = getSandboxPaths(sandboxState.currentSourceDir);
      const targetDir = fs.existsSync(workDir) ? workDir : sandboxState.currentSourceDir;
      const ok = await saveDirectoryAsRollingBaseline(targetDir, sandboxState.currentProjectSlug);
      if (ok) sandboxState.buildHistory.changedFiles = [];
      return sendJson(res, 200, { ok });
    }

    if (req.method === 'GET' && url.pathname === '/api/report.md') {
      const mdContent = generateMarkdownReport();
      const safeSlug = String(sandboxState.buildHistory.projectSlug || 'project').replace(/[^a-zA-Z0-9_-]/g, '_');
      res.writeHead(200, {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Content-Disposition': `attachment; filename="dryrun-report-${safeSlug}-${Date.now()}.md"`,
        'Cache-Control': 'no-store'
      });
      return res.end(mdContent);
    }

    if (req.method === 'GET' && url.pathname === '/api/ai-fix-prompt.md') {
      return sendJson(res, 200, { prompt: generateAiFixPrompt() });
    }

    if (req.method === 'POST' && url.pathname === '/api/repo-tree') {
      const parsed = await readJsonBody(req);
      const repoDir = parsed.repoDir || sandboxState.currentSourceDir;
      if (!repoDir || !fs.existsSync(repoDir)) return sendJson(res, 400, { ok: false, error: 'Select a valid repository first.' });
      const { exportsDir } = getSandboxPaths(repoDir);
      const r = exportRepoTree(repoDir, {
        saveLocation: parsed.saveLocation || 'outside',
        customOutDir: parsed.customOutDir || '',
        exportsDir,
        format: parsed.format || 'ascii',
        includeHidden: Boolean(parsed.includeHidden),
        showSizes: parsed.showSizes !== false,
        showLineCounts: Boolean(parsed.showLineCounts)
      });
      return sendJson(res, 200, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/ai-context') {
      const parsed = await readJsonBody(req);
      const repoDir = parsed.repoDir || sandboxState.currentSourceDir;
      if (!repoDir || !fs.existsSync(repoDir)) return sendJson(res, 400, { ok: false, error: 'Select a valid repository first.' });
      const { exportsDir } = getSandboxPaths(repoDir);
      const r = exportAiContextBundle(repoDir, {
        saveLocation: parsed.saveLocation || 'outside',
        exportsDir
      });
      return sendJson(res, 200, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/repo-backup') {
      const parsed = await readJsonBody(req);
      const repoDir = parsed.repoDir || sandboxState.currentSourceDir;
      if (!repoDir || !fs.existsSync(repoDir)) return sendJson(res, 400, { ok: false, error: 'Select a valid repository first.' });
      const { backupsDir } = getSandboxPaths(repoDir);
      const r = await createExternalRepoBackup(repoDir, backupsDir);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/repo-hygiene') {
      const parsed = await readJsonBody(req);
      const repoDir = parsed.repoDir || sandboxState.currentSourceDir;
      if (!repoDir || !fs.existsSync(repoDir)) return sendJson(res, 400, { ok: false, error: 'Select a valid repository first.' });
      return sendJson(res, 200, checkRepoHygiene(repoDir));
    }

    // ======================== GIT & CLOUD DEPLOY APIs ========================
    if (req.method === 'GET' && url.pathname === '/api/git-env') {
      return sendJson(res, 200, await checkGitEnvironmentStatus());
    }

    if (req.method === 'POST' && url.pathname === '/api/git-config-author') {
      const parsed = await readJsonBody(req);
      const r = await configureGitGlobalAuthor(parsed);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/git-install') {
      sendJson(res, 200, { started: true });
      installGitViaWinget();
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/git-init') {
      const parsed = await readJsonBody(req);
      const info = await initGitRepositoryIfNeeded(
        parsed.repoDir || sandboxState.currentSourceDir,
        parsed.branch || 'main',
        parsed.remoteName || 'origin',
        parsed.remoteUrl || ''
      );
      return sendJson(res, 200, info);
    }

    if (req.method === 'POST' && url.pathname === '/api/git-inspect') {
      const parsed = await readJsonBody(req);
      return sendJson(res, 200, await inspectGitRepositoryAndProfile(parsed.repoDir, parsed.checkRemoteSync !== false));
    }

    if (req.method === 'POST' && url.pathname === '/api/git-pull') {
      const parsed = await readJsonBody(req);
      const r = await pullFromGitHub(parsed);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/git-push') {
      const parsed = await readJsonBody(req);
      return sendJson(res, 200, await executeGitPushWorkflow(parsed));
    }

    if (req.method === 'POST' && url.pathname === '/api/git-recover') {
      const parsed = await readJsonBody(req);
      const r = await recoverGitRepository(parsed);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/git-history') {
      const parsed = await readJsonBody(req);
      return sendJson(res, 200, await getGitCommitHistory(parsed.repoDir || sandboxState.currentSourceDir, parsed.limit || 15));
    }

    if (req.method === 'POST' && url.pathname === '/api/git-revert') {
      const parsed = await readJsonBody(req);
      const r = await revertGitCommit(parsed.repoDir || sandboxState.currentSourceDir, parsed.commitHash);
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/gh-pages-deploy') {
      const parsed = await readJsonBody(req);
      const r = await deployDistToGhPages({
        repoDir: parsed.repoDir || sandboxState.currentSourceDir,
        remoteName: parsed.remoteName || 'origin',
        targetBranch: parsed.targetBranch || 'gh-pages'
      });
      return sendJson(res, r.ok ? 200 : 400, r);
    }

    if (req.method === 'POST' && url.pathname === '/api/cf-watch') {
      const parsed = await readJsonBody(req);
      const prof = getRepoProfile(parsed.repoDir || sandboxState.currentSourceDir, true);
      if (!prof || !prof.cfAccountId || !prof.cfApiToken || !prof.cfProjectName) {
        return sendJson(res, 400, { ok: false, error: 'Cloudflare credentials not configured for this repository.' });
      }
      startCloudflareLivePoller(prof.cfAccountId, prof.cfProjectName, prof.cfApiToken, prof.repoPath);
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && url.pathname === '/api/cf-retry') {
      const parsed = await readJsonBody(req);
      const prof = getRepoProfile(parsed.repoDir || sandboxState.currentSourceDir, true);
      const depId = String(parsed.deploymentId || '').trim();
      if (!prof || !prof.cfAccountId || !prof.cfApiToken || !prof.cfProjectName || !depId) {
        return sendJson(res, 400, { ok: false, error: 'Missing Cloudflare credentials or deployment ID.' });
      }
      const retryUrl = `/client/v4/accounts/${encodeURIComponent(prof.cfAccountId)}/pages/projects/${encodeURIComponent(prof.cfProjectName)}/deployments/${encodeURIComponent(depId)}/retry`;
      const apiRes = await cfApiRequest('POST', retryUrl, prof.cfApiToken);
      if (apiRes.data && apiRes.data.success) {
        sendLog(`[CLOUDFLARE RETRY] Triggered retry deployment for ${prof.cfProjectName}!`, 'success', 'deploy');
        return sendJson(res, 200, { ok: true });
      }
      const msg = apiRes.data?.errors?.[0]?.message || 'Cloudflare retry failed';
      sendLog(`[CLOUDFLARE RETRY ERROR] ${msg}`, 'error', 'deploy');
      return sendJson(res, 400, { ok: false, error: msg });
    }

    // ======================== WIPE & EXIT ========================
    if (req.method === 'POST' && url.pathname === '/api/wipe-exit') {
      const parsed = await readJsonBody(req).catch(() => ({}));
      sendJson(res, 200, { ok: true });
      setTimeout(() => {
        gracefulShutdownAndExit(Boolean(parsed.deleteEngineCacheToo));
      }, 120);
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  } catch (err) {
    sendJson(res, 500, { ok: false, error: err.message });
  }
});

studioServer.maxHeadersCount = 64;

process.on('uncaughtException', (err) => sendLog(`[ENGINE EXCEPTION] ${err.message}`, 'error'));
process.on('unhandledRejection', (reason) => sendLog(`[ENGINE PROMISE] ${String(reason)}`, 'error'));
process.on('SIGINT', () => gracefulShutdownAndExit(false));
process.on('SIGTERM', () => gracefulShutdownAndExit(false));

function startStudioServer(portToTry) {
  studioServer.once('error', (err) => {
    if (err.code === 'EADDRINUSE' && portToTry < 49180) {
      startStudioServer(portToTry + 1);
    } else {
      console.error('[Dry Run Studio] Failed to bind localhost port:', err.message);
      process.exit(1);
    }
  });
  studioServer.listen(portToTry, '127.0.0.1', () => {
    STUDIO_PORT = portToTry;
    sandboxState.studioOrigin = `http://127.0.0.1:${STUDIO_PORT}`;
    acquireStudioLock(STUDIO_PORT);
    const launchUrl = `http://127.0.0.1:${STUDIO_PORT}/auth?ticket=${LAUNCH_TICKET}`;
    launchMaximizedStudioApp(launchUrl);
  });
}

startStudioServer(STUDIO_PORT);