// File: src/sandbox-engine.mjs
// Dry Run Studio v2.0.0 — Check it on localhost before it goes to cloud.
// Copyright (c) 2026 Dry Run Studio • MIT Open-Source License

import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn, execFile, execFileSync } from 'node:child_process';
import {
  STUDIO_VERSION,
  STUDIO_NAME,
  DEFAULT_SYSTEM_SANDBOX,
  APPDATA_DIR,
  safeJsonParse,
  redactSecrets,
  collectActiveSecretsForRedaction,
  recordBuildMetric,
  getRepoProfile,
  getSandboxPaths
} from './crypto-vault.mjs';
import {
  isPathStrictlyInside,
  isRealPathStrictlyInside,
  detectProjectProfile,
  checkRepoHygiene,
  auditSecurityHeaders
} from './repo-tools.mjs';

export { STUDIO_VERSION, STUDIO_NAME, DEFAULT_SYSTEM_SANDBOX };

export const SENTINEL_FILENAME = '.dryrun_sandbox_sentinel';
const MAX_LOG_LINES = 5000;

export const TEXT_CODE_EXTS = new Set([
  '.astro', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx',
  '.vue', '.svelte', '.html', '.htm', '.css', '.scss', '.json',
  '.md', '.txt', '.xml', '.svg', '.yaml', '.yml', '.toml', '.ini',
  '.py', '.go', '.rs', '.php', '.rb', '.dart', '.cs'
]);

export const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm',
  '.gz': 'application/gzip',
  '.xml': 'application/xml; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.mp3': 'audio/mpeg',
  '.mp4': 'video/mp4',
  '.pdf': 'application/pdf'
};

const THROTTLE_PROFILES = {
  none: { latencyMs: 0, bytesPerSec: 0 },
  '4g': { latencyMs: 45, bytesPerSec: 1500 * 1024 },
  '3g': { latencyMs: 260, bytesPerSec: 95 * 1024 }
};

function buildRuntimeTelemetrySnippet(previewNonce, studioOrigin) {
  return `<script>
(function(){
  if (window.__dryRunTelemetryActive) return;
  window.__dryRunTelemetryActive = true;
  var NONCE = ${JSON.stringify(previewNonce)};
  var STUDIO_ORIGIN = ${JSON.stringify(studioOrigin)};
  function postToStudio(payload) {
    try {
      window.parent.postMessage(Object.assign({ __dryRunNonce: NONCE }, payload), STUDIO_ORIGIN);
    } catch (e) {}
  }
  function postIssue(kind, message, detail, stack) {
    postToStudio({
      __sandboxRuntimeIssue: true,
      kind: kind,
      route: window.location.pathname,
      message: String(message || 'Unknown error'),
      detail: String(detail || ''),
      stack: String(stack || '')
    });
  }
  window.addEventListener('error', function(e) {
    if (e.target && (e.target.tagName === 'IMG' || e.target.tagName === 'SCRIPT' || e.target.tagName === 'LINK')) {
      var url = e.target.src || e.target.href || '';
      postIssue('ASSET_LOAD_ERROR', 'Failed to load <' + e.target.tagName.toLowerCase() + '>', url, '');
      return;
    }
    var loc = (e.filename ? e.filename.split('/').pop() : '') + (e.lineno ? ':' + e.lineno + ':' + (e.colno || 0) : '');
    var st = e.error && e.error.stack ? e.error.stack : '';
    postIssue('UNCAUGHT_JS_ERROR', e.message || 'Runtime Script Error', loc, st);
  }, true);
  window.addEventListener('unhandledrejection', function(e) {
    var reason = e.reason ? (e.reason.message || String(e.reason)) : 'Unhandled Promise Rejection';
    var st = e.reason && e.reason.stack ? e.reason.stack : '';
    postIssue('UNHANDLED_PROMISE', reason, '', st);
  });
  var origErr = console.error;
  console.error = function() {
    try {
      var args = Array.prototype.slice.call(arguments);
      var st = '';
      var msg = args.map(function(a) {
        if (a instanceof Error) { st = a.stack || ''; return a.message; }
        return typeof a === 'object' ? JSON.stringify(a) : String(a);
      }).join(' ');
      postIssue('CONSOLE_ERROR', msg, '', st);
    } catch (e) {}
    return origErr.apply(console, arguments);
  };
  // Authenticated command receiver from Studio (Clear Storage, Sync Scroll, Vision Filter, Overflow Scan)
  var isSyncingScroll = false;
  window.addEventListener('scroll', function() {
    if (isSyncingScroll) return;
    var doc = document.documentElement;
    var maxY = Math.max(1, doc.scrollHeight - window.innerHeight);
    postToStudio({ __sandboxScroll: true, ratioY: window.scrollY / maxY, scrollX: window.scrollX });
  }, { passive: true });

  window.addEventListener('message', async function(ev) {
    if (ev.origin !== STUDIO_ORIGIN || !ev.data || ev.data.__dryRunNonce !== NONCE) return;
    var cmd = ev.data.__dryRunCmd;
    if (cmd === 'CLEAR_STORAGE') {
      try { localStorage.clear(); } catch (e) {}
      try { sessionStorage.clear(); } catch (e) {}
      try {
        document.cookie.split(';').forEach(function(c) {
          document.cookie = c.replace(/^ +/, '').replace(/=.*/, '=;expires=' + new Date().toUTCString() + ';path=/');
        });
      } catch (e) {}
      try {
        if ('caches' in window) {
          var keys = await caches.keys();
          await Promise.all(keys.map(function(k) { return caches.delete(k); }));
        }
      } catch (e) {}
      postToStudio({ __sandboxCmdAck: 'CLEAR_STORAGE', ok: true });
    } else if (cmd === 'SYNC_SCROLL') {
      isSyncingScroll = true;
      var maxY = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      window.scrollTo(ev.data.scrollX || 0, Math.round((ev.data.ratioY || 0) * maxY));
      setTimeout(function() { isSyncingScroll = false; }, 60);
    } else if (cmd === 'SET_VISION_FILTER') {
      document.documentElement.style.filter = ev.data.cssFilter || '';
    } else if (cmd === 'SET_COLOR_SCHEME') {
      document.documentElement.style.colorScheme = ev.data.scheme || '';
    } else if (cmd === 'SCAN_OVERFLOW') {
      var docW = document.documentElement.clientWidth;
      var overflowPx = Math.max(0, document.documentElement.scrollWidth - docW);
      var offenders = [];
      if (overflowPx > 1) {
        var nodes = document.querySelectorAll('body *');
        for (var i = 0; i < nodes.length && offenders.length < 10; i++) {
          var r = nodes[i].getBoundingClientRect();
          if (r.right > docW + 2 || r.left < -2) {
            offenders.push((nodes[i].tagName || '').toLowerCase() + (nodes[i].id ? '#' + nodes[i].id : '') + (nodes[i].className && typeof nodes[i].className === 'string' ? '.' + nodes[i].className.trim().split(/\\s+/).slice(0, 2).join('.') : ''));
          }
        }
      }
      postToStudio({ __sandboxOverflowResult: true, width: docW, overflowPx: Math.round(overflowPx), offenders: offenders });
    }
  });
})();
</script>`;
}

export const sandboxState = {
  sseClients: [],
  activeBuildProc: null,
  activeSsrProc: null,
  buildTimeoutTimer: null,
  buildCancelled: false,
  previewServer: null,
  previewPort: 8788,
  previewMode: 'static', // 'static' | 'ssr'
  previewOutDir: '',
  ssrInternalPort: 0,
  spaFallback: false,
  networkThrottle: 'none',
  studioOrigin: 'http://127.0.0.1:49152',
  previewNonce: crypto.randomBytes(16).toString('hex'),
  sourceWatcher: null,
  watchDebounceTimer: null,
  currentSourceDir: '',
  currentProjectSlug: '',
  lastSyncedSourceDir: '',
  isBuilding: false,
  isCleaningUp: false,
  getSandboxPathsFn: getSandboxPaths,
  onRepoTestedCallback: null,
  buildHistory: {
    projectName: '',
    projectSlug: '',
    framework: '',
    language: '',
    runMode: 'static',
    packageManager: '',
    sourceDir: '',
    startTimeIso: '',
    durationSec: '0.0',
    status: 'IDLE',
    exitCode: null,
    baselineExisted: false,
    logs: [],
    compilerErrorBlocks: [],
    runtimeErrors: [],
    preflightIssues: [],
    hygieneFindings: [],
    changedFiles: [],
    smokeTest: null,
    seoA11y: null,
    securityHeaders: null,
    depAudit: null,
    customHeadersLoaded: 0,
    customRedirectsLoaded: 0,
    audit: null,
    lastCloudflareDeployment: null
  }
};

export function initSandboxEngine({ getSandboxPathsFn, onRepoTestedCallback, studioOrigin }) {
  if (typeof getSandboxPathsFn === 'function') sandboxState.getSandboxPathsFn = getSandboxPathsFn;
  if (typeof onRepoTestedCallback === 'function') sandboxState.onRepoTestedCallback = onRepoTestedCallback;
  if (studioOrigin) sandboxState.studioOrigin = studioOrigin;
}

export function stripAnsiCodes(str) {
  return String(str || '').replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, '');
}

export function sendLog(rawText, type = 'info', channel = 'sandbox') {
  const cleaned = stripAnsiCodes(rawText);
  const text = redactSecrets(cleaned, collectActiveSecretsForRedaction());
  const ts = new Date().toLocaleTimeString('en-IN', { hour12: false });
  sandboxState.buildHistory.logs.push({ ts, type, text, channel });
  if (sandboxState.buildHistory.logs.length > MAX_LOG_LINES) {
    sandboxState.buildHistory.logs.shift();
  }
  const payload = JSON.stringify({ text, type, ts, channel });
  sandboxState.sseClients.forEach((res) => {
    try { res.write(`data: ${payload}\n\n`); } catch {}
  });
}

export function sendStatus(state, extra = {}) {
  const payload = JSON.stringify({ state, ...extra });
  sandboxState.sseClients.forEach((res) => {
    try { res.write(`event: status\ndata: ${payload}\n\n`); } catch {}
  });
}

export function setPreviewOptions({ spaFallback, networkThrottle }) {
  if (typeof spaFallback === 'boolean') sandboxState.spaFallback = spaFallback;
  if (networkThrottle && Object.prototype.hasOwnProperty.call(THROTTLE_PROFILES, networkThrottle)) {
    sandboxState.networkThrottle = networkThrottle;
  }
  return { spaFallback: sandboxState.spaFallback, networkThrottle: sandboxState.networkThrottle };
}

export function validateSandboxPathSafety(candidatePath, sourceRepoPath = '') {
  if (!candidatePath || typeof candidatePath !== 'string') {
    return { valid: false, reason: 'Sandbox directory path cannot be empty.' };
  }
  const resolved = path.resolve(candidatePath.trim());
  const lower = resolved.toLowerCase();

  if (/^[a-z]:\\?$/i.test(resolved)) {
    return { valid: false, reason: 'Drive root directories (e.g., C:\\ or D:\\) cannot be used directly. Select a dedicated subfolder.' };
  }

  const forbiddenPrefixes = [
    'c:\\windows',
    'c:\\program files',
    'c:\\program files (x86)',
    'c:\\programdata',
    'c:\\system volume information'
  ];
  for (const fp of forbiddenPrefixes) {
    if (lower === fp || lower.startsWith(fp + '\\')) {
      return { valid: false, reason: `System directory "${resolved}" is protected.` };
    }
  }

  if (sourceRepoPath && fs.existsSync(sourceRepoPath)) {
    if (isPathStrictlyInside(sourceRepoPath, resolved) || isPathStrictlyInside(resolved, sourceRepoPath)) {
      return { valid: false, reason: 'Sandbox directory must be completely separate from your active project repository.' };
    }
  }

  return { valid: true, resolved };
}

export function getProjectSlugFromDir(resolvedSrc) {
  try {
    const pkgPath = path.join(resolvedSrc, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const pkg = safeJsonParse(fs.readFileSync(pkgPath, 'utf-8'));
      if (pkg && pkg.name) {
        return String(pkg.name).replace(/[^a-zA-Z0-9_-]/g, '_');
      }
    }
  } catch {}
  return String(path.basename(resolvedSrc)).replace(/[^a-zA-Z0-9_-]/g, '_');
}

// ============================================================================
// 1. PROCESS TREE REAPER, CANCEL BUILD & CHILD ENV SCRUBBING
// ============================================================================

function killProcessTree(proc) {
  if (!proc || !proc.pid) return;
  try {
    if (process.platform === 'win32') {
      execFileSync('taskkill.exe', ['/pid', String(proc.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    } else {
      proc.kill('SIGKILL');
    }
  } catch {}
}

export function stopLiveSsrProcess() {
  if (sandboxState.activeSsrProc) {
    killProcessTree(sandboxState.activeSsrProc);
    sandboxState.activeSsrProc = null;
    sandboxState.ssrInternalPort = 0;
  }
}

export function cancelActiveBuild() {
  if (sandboxState.buildTimeoutTimer) {
    clearTimeout(sandboxState.buildTimeoutTimer);
    sandboxState.buildTimeoutTimer = null;
  }
  sandboxState.buildCancelled = true;
  if (sandboxState.activeBuildProc) {
    killProcessTree(sandboxState.activeBuildProc);
    sandboxState.activeBuildProc = null;
    sandboxState.isBuilding = false;
    sandboxState.buildHistory.status = 'CANCELLED';
    sendLog('[BUILD CANCELLED] Active build process tree terminated cleanly.', 'error');
    sendStatus('error', { message: 'Build cancelled by user.' });
    return { ok: true };
  }
  return { ok: false, error: 'No active build running.' };
}

// Scrubs host secrets (AWS_*, GITHUB_TOKEN, OPENAI_API_KEY, etc.) from child build processes
function buildScrubbedChildEnv(repoEnvOverrides = {}) {
  const SAFE_KEYS = [
    'PATH', 'Path', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'COMSPEC', 'ComSpec',
    'TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'HOMEDRIVE', 'HOMEPATH',
    'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS', 'PROGRAMFILES', 'ProgramFiles',
    'ProgramFiles(x86)', 'PROGRAMDATA', 'ProgramData', 'NODE_OPTIONS'
  ];
  const scrubbed = {
    ASTRO_TELEMETRY_DISABLED: '1',
    NEXT_TELEMETRY_DISABLED: '1',
    NUXT_TELEMETRY_DISABLED: '1',
    DO_NOT_TRACK: '1',
    NO_UPDATE_NOTIFIER: '1',
    NO_COLOR: '1',
    FORCE_COLOR: '0'
  };
  for (const k of SAFE_KEYS) {
    if (process.env[k] !== undefined) scrubbed[k] = process.env[k];
  }
  // Inject user's explicit per-project encrypted .env overrides from Vault v2 (sandbox only)
  if (repoEnvOverrides && typeof repoEnvOverrides === 'object') {
    for (const [k, v] of Object.entries(repoEnvOverrides)) {
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) {
        scrubbed[k] = String(v);
      }
    }
  }
  return scrubbed;
}

// ============================================================================
// 2. FILE WATCHER
// ============================================================================

export function stopFileWatcher() {
  if (sandboxState.sourceWatcher) {
    try { sandboxState.sourceWatcher.close(); } catch {}
    sandboxState.sourceWatcher = null;
  }
}

export function configureFileWatcher(enable, dirToWatch) {
  stopFileWatcher();
  if (!enable || !dirToWatch || !fs.existsSync(dirToWatch)) return false;

  try {
    sandboxState.sourceWatcher = fs.watch(dirToWatch, { recursive: true }, (_eventType, filename) => {
      if (!filename) return;
      const norm = filename.replace(/\\/g, '/');
      if (
        norm.startsWith('.git/') ||
        norm.startsWith('node_modules/') ||
        norm.startsWith('dist/') ||
        norm.startsWith('.astro/') ||
        norm.endsWith('~') ||
        norm.endsWith('.tmp')
      ) {
        return;
      }
      clearTimeout(sandboxState.watchDebounceTimer);
      sandboxState.watchDebounceTimer = setTimeout(() => {
        if (!sandboxState.isBuilding && sandboxState.currentSourceDir) {
          sendLog(`[AUTO-WATCH] File change detected in "${norm}" -> Rebuilding sandbox...`, 'info');
          runSandboxBuild(sandboxState.currentSourceDir, { isRebuild: true });
        }
      }, 650);
    });
    return true;
  } catch {
    return false;
  }
}

// ============================================================================
// 3. STREAMING SHA-256 ROLLING BASELINE, DIFF & UNIFIED .PATCH EXPORTER
// ============================================================================

function hashFileSha256Stream(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

export async function saveDirectoryAsRollingBaseline(sourceOrSandboxDir, projectSlug) {
  if (!sourceOrSandboxDir || !projectSlug || !fs.existsSync(sourceOrSandboxDir)) return false;
  const { lastStateDir } = sandboxState.getSandboxPathsFn(sandboxState.currentSourceDir || sourceOrSandboxDir);
  const targetBaseDir = path.join(lastStateDir, projectSlug);
  const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'out', '.astro', '.next', '.nuxt', '.git', '.wrangler', 'dist-portable']);
  const binaryManifest = {};

  try {
    if (fs.existsSync(targetBaseDir)) {
      fs.rmSync(targetBaseDir, { recursive: true, force: true });
    }
    fs.mkdirSync(targetBaseDir, { recursive: true });

    async function walkAndSnapshot(curSrc, curDest, isRoot = false) {
      fs.mkdirSync(curDest, { recursive: true });
      const entries = fs.readdirSync(curSrc, { withFileTypes: true });

      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue; // Symlink escape prevention
        if (entry.name === SENTINEL_FILENAME) continue;
        if (isRoot && SKIP_DIRS.has(entry.name)) continue;
        const sPath = path.join(curSrc, entry.name);
        const dPath = path.join(curDest, entry.name);
        const rel = path.relative(sourceOrSandboxDir, sPath).replace(/\\/g, '/');

        if (entry.isDirectory()) {
          await walkAndSnapshot(sPath, dPath, false);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          const stat = fs.statSync(sPath);
          const isSmallText = TEXT_CODE_EXTS.has(ext) && stat.size <= 512 * 1024;

          if (isSmallText) {
            fs.copyFileSync(sPath, dPath);
            try { fs.utimesSync(dPath, stat.atime, stat.mtime); } catch {}
          } else {
            const sha256 = await hashFileSha256Stream(sPath);
            binaryManifest[rel] = { size: stat.size, sha256 };
          }
        }
      }
    }

    await walkAndSnapshot(sourceOrSandboxDir, targetBaseDir, true);
    fs.writeFileSync(
      path.join(targetBaseDir, '__binary_manifest__.json'),
      JSON.stringify({ algo: 'sha256', savedAtIso: new Date().toISOString(), files: binaryManifest }, null, 2),
      'utf-8'
    );
    return true;
  } catch {
    return false;
  }
}

export async function promoteSourceToRollingBaseline(repoDir) {
  const targetDir = repoDir || sandboxState.currentSourceDir;
  if (!targetDir || !fs.existsSync(targetDir)) return false;
  const resolved = path.resolve(targetDir);
  const slug = getProjectSlugFromDir(resolved);
  const ok = await saveDirectoryAsRollingBaseline(resolved, slug);
  if (ok) {
    sandboxState.buildHistory.changedFiles = [];
    sendLog(`[BASELINE AUTO-UPDATED] Cloud deployment succeeded -> Set "${slug}" as new Rolling Baseline.`, 'success', 'deploy');
    sendStatus('baseline-promoted', { projectSlug: slug, changedCount: 0 });
  }
  return ok;
}

export async function compareDirectoryAgainstRollingBaseline(targetDir, projectSlug) {
  const { lastStateDir } = sandboxState.getSandboxPathsFn(sandboxState.currentSourceDir || targetDir);
  const targetBaseDir = path.join(lastStateDir, projectSlug);
  const manifestPath = path.join(targetBaseDir, '__binary_manifest__.json');
  if (!fs.existsSync(targetBaseDir) || !fs.existsSync(manifestPath)) {
    return { baselineExisted: false, changes: [] };
  }

  const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'out', '.astro', '.next', '.nuxt', '.git', '.wrangler', 'dist-portable']);
  const rawManifest = safeJsonParse(fs.readFileSync(manifestPath, 'utf-8')) || {};
  const savedBinaryManifest = rawManifest.files || {};

  const baseTextFiles = new Map();
  function walkBase(d) {
    const items = fs.readdirSync(d, { withFileTypes: true });
    for (const item of items) {
      if (item.isSymbolicLink() || item.name === '__binary_manifest__.json' || item.name === SENTINEL_FILENAME) continue;
      const full = path.join(d, item.name);
      if (item.isDirectory()) walkBase(full);
      else if (item.isFile()) {
        baseTextFiles.set(path.relative(targetBaseDir, full).replace(/\\/g, '/'), full);
      }
    }
  }
  try { walkBase(targetBaseDir); } catch {}

  const changes = [];
  const seenInCurrent = new Set();

  async function walkCurrent(d, isRoot = false) {
    const items = fs.readdirSync(d, { withFileTypes: true });
    for (const item of items) {
      if (item.isSymbolicLink() || item.name === SENTINEL_FILENAME) continue;
      if (isRoot && SKIP_DIRS.has(item.name)) continue;
      const full = path.join(d, item.name);
      if (item.isDirectory()) {
        await walkCurrent(full, false);
      } else if (item.isFile()) {
        const rel = path.relative(targetDir, full).replace(/\\/g, '/');
        seenInCurrent.add(rel);
        const stat = fs.statSync(full);
        const ext = path.extname(item.name).toLowerCase();
        const isSmallText = TEXT_CODE_EXTS.has(ext) && stat.size <= 512 * 1024;
        const sizeKB = (stat.size / 1024).toFixed(1);

        if (isSmallText) {
          if (!baseTextFiles.has(rel)) {
            changes.push({ status: 'ADDED', file: rel, sizeKB, canDiff: true });
          } else {
            const curText = fs.readFileSync(full, 'utf-8').replace(/\r\n/g, '\n');
            const baseText = fs.readFileSync(baseTextFiles.get(rel), 'utf-8').replace(/\r\n/g, '\n');
            if (curText !== baseText) {
              changes.push({ status: 'MODIFIED', file: rel, sizeKB, canDiff: true });
            }
          }
        } else {
          const prevMeta = savedBinaryManifest[rel];
          if (!prevMeta) {
            changes.push({ status: 'ADDED', file: rel, sizeKB, canDiff: false });
          } else if (prevMeta.size !== stat.size) {
            changes.push({ status: 'MODIFIED', file: rel, sizeKB, canDiff: false });
          } else if (prevMeta.sha256) {
            const curSha = await hashFileSha256Stream(full);
            if (curSha !== prevMeta.sha256) {
              changes.push({ status: 'MODIFIED', file: rel, sizeKB, canDiff: false });
            }
          }
        }
      }
    }
  }

  try { await walkCurrent(targetDir, true); } catch {}

  for (const [rel, baseFull] of baseTextFiles.entries()) {
    if (!seenInCurrent.has(rel)) {
      const st = fs.statSync(baseFull);
      changes.push({ status: 'DELETED', file: rel, sizeKB: (st.size / 1024).toFixed(1), canDiff: true });
    }
  }
  for (const [rel, meta] of Object.entries(savedBinaryManifest)) {
    if (!seenInCurrent.has(rel)) {
      changes.push({ status: 'DELETED', file: rel, sizeKB: (meta.size / 1024).toFixed(1), canDiff: false });
    }
  }

  return { baselineExisted: true, changes };
}

export function computeLineByLineDiff(relFilePath, projectSlug) {
  const { workDir, lastStateDir } = sandboxState.getSandboxPathsFn(sandboxState.currentSourceDir);
  const baselineRoot = path.resolve(lastStateDir, projectSlug);
  const activeRoot = path.resolve(fs.existsSync(workDir) ? workDir : (sandboxState.currentSourceDir || workDir));

  const candidateBase = path.resolve(baselineRoot, String(relFilePath || ''));
  const candidateCur = path.resolve(activeRoot, String(relFilePath || ''));

  // Strict path traversal containment — blocks ....// bypasses completely
  if (!isPathStrictlyInside(baselineRoot, candidateBase) || !isPathStrictlyInside(activeRoot, candidateCur)) {
    return [{ type: 'info', text: 'Access denied: path outside project boundaries.' }];
  }

  const oldLines = fs.existsSync(candidateBase) && isRealPathStrictlyInside(baselineRoot, candidateBase)
    ? fs.readFileSync(candidateBase, 'utf-8').replace(/\r\n/g, '\n').split('\n')
    : [];
  const newLines = fs.existsSync(candidateCur) && isRealPathStrictlyInside(activeRoot, candidateCur)
    ? fs.readFileSync(candidateCur, 'utf-8').replace(/\r\n/g, '\n').split('\n')
    : [];

  const N = oldLines.length;
  const M = newLines.length;
  if (N + M > 2500) {
    return [{ type: 'info', text: 'File exceeds 2,500 lines — showing summary only.' }];
  }

  const dp = Array.from({ length: N + 1 }, () => new Int32Array(M + 1));
  for (let i = N - 1; i >= 0; i--) {
    for (let j = M - 1; j >= 0; j--) {
      if (oldLines[i] === newLines[j]) dp[i][j] = 1 + dp[i + 1][j + 1];
      else dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const rawDiff = [];
  let i = 0, j = 0, oldLn = 1, newLn = 1;
  while (i < N && j < M) {
    if (oldLines[i] === newLines[j]) {
      rawDiff.push({ type: 'same', oldLn: oldLn++, newLn: newLn++, text: oldLines[i] });
      i++; j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      rawDiff.push({ type: 'del', oldLn: oldLn++, newLn: '', text: oldLines[i++] });
    } else {
      rawDiff.push({ type: 'add', oldLn: '', newLn: newLn++, text: newLines[j++] });
    }
  }
  while (i < N) rawDiff.push({ type: 'del', oldLn: oldLn++, newLn: '', text: oldLines[i++] });
  while (j < M) rawDiff.push({ type: 'add', oldLn: '', newLn: newLn++, text: newLines[j++] });

  const CONTEXT = 3;
  const keepIdx = new Set();
  rawDiff.forEach((item, idx) => {
    if (item.type !== 'same') {
      for (let c = Math.max(0, idx - CONTEXT); c <= Math.min(rawDiff.length - 1, idx + CONTEXT); c++) {
        keepIdx.add(c);
      }
    }
  });

  const compactHunks = [];
  let lastIdx = -1;
  for (let idx = 0; idx < rawDiff.length; idx++) {
    if (!keepIdx.has(idx)) continue;
    if (lastIdx !== -1 && idx - lastIdx > 1) {
      compactHunks.push({ type: 'sep', text: '@@ ... @@' });
    }
    compactHunks.push(rawDiff[idx]);
    lastIdx = idx;
  }

  return compactHunks;
}

export function generateUnifiedPatch() {
  const h = sandboxState.buildHistory;
  const secrets = collectActiveSecretsForRedaction();
  const out = [`# Dry Run Studio v${STUDIO_VERSION} — Unified Diff Patch (${h.projectName || 'project'})`, ''];
  const diffables = (h.changedFiles || []).filter((c) => c.canDiff).slice(0, 40);
  if (diffables.length === 0) {
    out.push('# No text file changes against rolling baseline.');
    return out.join('\n');
  }
  for (const item of diffables) {
    out.push(`--- a/${item.file}`);
    out.push(`+++ b/${item.file}`);
    const hunks = computeLineByLineDiff(item.file, h.projectSlug);
    for (const hk of hunks) {
      const safeTxt = redactSecrets(hk.text || '', secrets);
      if (hk.type === 'add') out.push(`+${safeTxt}`);
      else if (hk.type === 'del') out.push(`-${safeTxt}`);
      else if (hk.type === 'sep') out.push(`@@ ... @@`);
      else if (hk.type === 'same') out.push(` ${safeTxt}`);
    }
    out.push('');
  }
  return out.join('\n');
}

// ============================================================================
// 4. SANDBOX CLEANUP (NATIVE FS JUNCTION REMOVAL, ZERO SHELL INTERPOLATION)
// ============================================================================

export function wipeSandboxDirectory(deleteAllCachesToo = false, closingApp = false, stopExtrasFn = null) {
  if (sandboxState.isCleaningUp) return { ok: true };
  sandboxState.isCleaningUp = true;

  try {
    if (closingApp) {
      stopFileWatcher();
    }
    if (typeof stopExtrasFn === 'function') {
      try { stopExtrasFn(); } catch {}
    }

    if (sandboxState.buildTimeoutTimer) {
      clearTimeout(sandboxState.buildTimeoutTimer);
      sandboxState.buildTimeoutTimer = null;
    }

    if (sandboxState.activeBuildProc) {
      killProcessTree(sandboxState.activeBuildProc);
      sandboxState.activeBuildProc = null;
    }
    stopLiveSsrProcess();

    if (sandboxState.previewServer) {
      try { sandboxState.previewServer.close(); } catch {}
      sandboxState.previewServer = null;
    }

    const { base, container, workDir, lastStateDir, engineCacheDir, browserProfileDir } =
      sandboxState.getSandboxPathsFn(sandboxState.currentSourceDir);

    const safety = validateSandboxPathSafety(container, sandboxState.currentSourceDir);
    if (!safety.valid) {
      throw new Error(`Safety Lock Triggered: ${safety.reason}`);
    }

    const normalizedWork = path.resolve(workDir);
    if (!normalizedWork.toLowerCase().endsWith('_ephemeral_sandbox_run')) {
      throw new Error('Safety Lock Triggered: WorkDir does not end with _ephemeral_sandbox_run');
    }

    // Safely detach NTFS junction first without following into engine cache
    const junctionPath = path.join(normalizedWork, 'node_modules');
    if (fs.existsSync(junctionPath)) {
      try {
        const lstat = fs.lstatSync(junctionPath);
        if (lstat.isSymbolicLink()) fs.unlinkSync(junctionPath);
        else fs.rmSync(junctionPath, { recursive: true, force: true });
      } catch {
        try { fs.rmdirSync(junctionPath); } catch {}
      }
    }

    if (fs.existsSync(normalizedWork)) {
      try { fs.rmSync(normalizedWork, { recursive: true, force: true }); } catch {}
    }
    sandboxState.lastSyncedSourceDir = '';

    if (deleteAllCachesToo) {
      if (fs.existsSync(engineCacheDir)) {
        try { fs.rmSync(engineCacheDir, { recursive: true, force: true }); } catch {}
      }
      if (fs.existsSync(lastStateDir)) {
        try { fs.rmSync(lastStateDir, { recursive: true, force: true }); } catch {}
      }
    }

    if (closingApp && fs.existsSync(browserProfileDir)) {
      try { fs.rmSync(browserProfileDir, { recursive: true, force: true }); } catch {}
    }

    if (fs.existsSync(container)) {
      const rem = fs.readdirSync(container).filter((n) => n !== SENTINEL_FILENAME);
      if (rem.length === 0) {
        try { fs.rmSync(container, { recursive: true, force: true }); } catch {}
      }
    }
    if (fs.existsSync(base) && base !== container) {
      const remBase = fs.readdirSync(base);
      if (remBase.length === 0) {
        try { fs.rmdirSync(base); } catch {}
      }
    }

    sandboxState.isCleaningUp = false;
    return { ok: true };
  } catch (err) {
    sandboxState.isCleaningUp = false;
    return { ok: false, error: err.message };
  }
}

// ============================================================================
// 5. PRE-FLIGHT SECRET, SUPPLY-CHAIN, SEO, WCAG & SMOKE AUDITORS
// ============================================================================

export function runPreflightGuardOnSandbox(sandboxDir) {
  const issues = [];
  const CODE_EXTS = new Set(['.astro', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.vue', '.svelte', '.html', '.css', '.json', '.py', '.go', '.rs', '.php', '.yaml', '.yml', '.toml', '.env']);
  const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'out', '.astro', '.next', '.git', 'lib', 'dist-portable', 'vendor']);

  const SECRET_PATTERNS = [
    { name: 'Git Merge Conflict Marker', regex: new RegExp('^(' + '<'.repeat(7) + ' HEAD|' + '='.repeat(7) + '|' + '>'.repeat(7) + ' )', 'm'), severity: 'HIGH' },
    { name: 'AWS Access Key ID', regex: /\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b/, severity: 'HIGH' },
    { name: 'OpenAI API Key', regex: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/, severity: 'HIGH' },
    { name: 'Anthropic API Key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, severity: 'HIGH' },
    { name: 'Google / Gemini API Key', regex: /\bAIza[0-9A-Za-z_-]{30,}\b/, severity: 'HIGH' },
    { name: 'Hardcoded Payment Gateway Live Key', regex: /\b(rzp_live_[a-zA-Z0-9]{8,}|sk_live_[a-zA-Z0-9]{12,})\b/, severity: 'HIGH' },
    { name: 'Hardcoded Cloudflare API Token', regex: /\bcfat_[a-zA-Z0-9_-]{20,}\b/, severity: 'HIGH' },
    { name: 'Hardcoded GitHub Personal Access Token', regex: /\b(ghp_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{30,})\b/, severity: 'HIGH' },
    { name: 'Database Connection URI with Credentials', regex: /\b(postgres|postgresql|mongodb\+srv|mongodb|mysql|redis):\/\/[^:\s/@]+:[^@\s/]+@[^\s'"]+/i, severity: 'HIGH' },
    { name: 'Private Key Block', regex: new RegExp('-'.repeat(5) + 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' + '-'.repeat(5)), severity: 'HIGH' },
    { name: 'Leftover debugger; Statement', regex: /(?:^|\r?\n)\s*debugger\s*;/, severity: 'WARN' }
  ];

  function scanDir(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink() || SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        scanDir(fullPath);
      } else if (entry.isFile()) {
        const relPath = path.relative(sandboxDir, fullPath).replace(/\\/g, '/');
        if (/^\.env(\.local|\.production|\.staging)?$/i.test(entry.name)) {
          issues.push({ severity: 'WARN', rule: 'Unignored .env File in Workspace', file: relPath, line: 1 });
        }
        const ext = path.extname(entry.name).toLowerCase();
        if (!CODE_EXTS.has(ext) && !entry.name.startsWith('.env')) continue;
        try {
          const stat = fs.statSync(fullPath);
          if (stat.size > 2 * 1024 * 1024) continue;
          const content = fs.readFileSync(fullPath, 'utf-8');
          for (const pat of SECRET_PATTERNS) {
            const match = content.match(pat.regex);
            if (match) {
              const lineNum = content.slice(0, match.index).split(/\r?\n/).length;
              issues.push({ severity: pat.severity, rule: pat.name, file: relPath, line: lineNum });
            }
          }
        } catch {}
      }
    }
  }

  try { scanDir(sandboxDir); } catch {}
  return issues;
}

function locateBuildOutputDir(workDir, preferredRel = '') {
  if (preferredRel) {
    if (preferredRel === '.') return workDir;
    const pref = path.resolve(workDir, preferredRel);
    if (isPathStrictlyInside(workDir, pref) && fs.existsSync(pref) && fs.statSync(pref).isDirectory()) {
      return pref;
    }
  }
  const candidates = ['dist', 'build', 'out', path.join('.output', 'public'), 'public', 'site', '_site', path.join('build', 'web'), 'docs'];
  for (const c of candidates) {
    const p = path.join(workDir, c);
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) {
      return p;
    }
  }
  if (fs.existsSync(path.join(workDir, 'index.html'))) return workDir;
  return null;
}

function parseCloudflareHeadersFile(outDir) {
  const headersFile = path.join(outDir, '_headers');
  const rules = [];
  if (!fs.existsSync(headersFile)) return rules;
  try {
    const lines = fs.readFileSync(headersFile, 'utf-8').split(/\r?\n/);
    let currentRule = null;
    for (const rawLine of lines) {
      const line = rawLine.trimEnd();
      if (!line.trim() || line.trim().startsWith('#')) continue;
      if (!line.startsWith(' ') && !line.startsWith('\t')) {
        currentRule = { pattern: line.trim(), headers: {} };
        rules.push(currentRule);
      } else if (currentRule && line.includes(':')) {
        const idx = line.indexOf(':');
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k && v) currentRule.headers[k] = v;
      }
    }
  } catch {}
  return rules;
}

function parseCloudflareRedirectsFile(outDir) {
  const redirFile = path.join(outDir, '_redirects');
  const rules = [];
  if (!fs.existsSync(redirFile)) return rules;
  try {
    const lines = fs.readFileSync(redirFile, 'utf-8').split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(/\s+/);
      if (parts.length >= 2) {
        const status = Number(parts[2]) || 302;
        rules.push({ from: parts[0], to: parts[1], status });
      }
    }
  } catch {}
  return rules;
}

function matchRedirectRule(pathname, rules) {
  for (const r of rules) {
    if (r.from === pathname) return r;
    if (r.from.endsWith('*')) {
      const prefix = r.from.slice(0, -1);
      if (pathname.startsWith(prefix)) {
        const splat = pathname.slice(prefix.length);
        return { ...r, to: r.to.replace(':splat', splat) };
      }
    }
  }
  return null;
}

function matchHeaderRulesForPreview(pathname, rules, isExternalTunnel = false) {
  const matched = {};
  for (const r of rules) {
    let isMatch = r.pattern === '/*' || r.pattern === pathname;
    if (!isMatch && r.pattern.endsWith('*')) {
      isMatch = pathname.startsWith(r.pattern.slice(0, -1));
    }
    if (isMatch) {
      for (const [k, v] of Object.entries(r.headers)) {
        const lowerK = k.toLowerCase();
        if (!isExternalTunnel && lowerK === 'x-frame-options') continue;
        if (!isExternalTunnel && lowerK === 'content-security-policy') {
          const cleanedCsp = v.replace(/frame-ancestors[^;]*;?/gi, '').trim();
          if (cleanedCsp) matched[k] = cleanedCsp;
          continue;
        }
        matched[k] = v;
      }
    }
  }
  return matched;
}

function stripScriptAndStyleBodies(html) {
  const src = String(html || '');
  const lower = src.toLowerCase();
  let out = '';
  let pos = 0;

  while (pos < src.length) {
    const nextScript = lower.indexOf('<script', pos);
    const nextStyle = lower.indexOf('<style', pos);
    let hit = -1;
    let tagName = '';

    if (nextScript !== -1 && (nextStyle === -1 || nextScript < nextStyle)) {
      hit = nextScript;
      tagName = 'script';
    } else if (nextStyle !== -1) {
      hit = nextStyle;
      tagName = 'style';
    }

    if (hit === -1) {
      out += src.slice(pos);
      break;
    }

    const afterTag = lower[hit + 1 + tagName.length] || '';
    if (afterTag && !/[\s>/]/.test(afterTag)) {
      out += src.slice(pos, hit + 1);
      pos = hit + 1;
      continue;
    }

    out += src.slice(pos, hit);
    const openEnd = src.indexOf('>', hit);
    if (openEnd === -1) break;

    // Keep <script ...> opening tag so external src="..." links are still verified
    if (tagName === 'script') {
      out += src.slice(hit, openEnd + 1);
    }

    const closeMarker = '</' + tagName;
    let searchFrom = openEnd + 1;
    let closeEnd = -1;
    while (searchFrom < src.length) {
      const cIdx = lower.indexOf(closeMarker, searchFrom);
      if (cIdx === -1) break;
      const afterClose = lower[cIdx + closeMarker.length] || '';
      if (!afterClose || /[\s>]/.test(afterClose)) {
        const gt = src.indexOf('>', cIdx + closeMarker.length);
        closeEnd = gt === -1 ? src.length : gt + 1;
        break;
      }
      searchFrom = cIdx + closeMarker.length;
    }

    if (closeEnd === -1) break;
    pos = closeEnd;
  }

  return out;
}

function runStaticSmokeTest(outDir) {
  const results = { routesChecked: 0, assetsVerified: 0, brokenLinks: [] };
  const checkedAssets = new Set();

  function verifyLocalRef(routeRel, refUrl) {
    if (!refUrl) return;
    const clean = refUrl.split('?')[0].split('#')[0].trim();
    if (
      !clean || /^(?:https?:|\/\/|data:|blob:|mailto:|tel:|javascript:)/i.test(clean) ||
      clean.includes('${') || clean.includes('{{')
    ) return;

    const hasFileExt = /\.[a-zA-Z0-9]{2,11}$/.test(clean);
    if (!clean.startsWith('/') && !clean.startsWith('./') && !clean.startsWith('../') && !hasFileExt) return;

    let resolvedPath = clean.startsWith('/')
      ? path.join(outDir, clean)
      : path.join(outDir, path.dirname(routeRel), clean);

    if (!isPathStrictlyInside(outDir, resolvedPath)) return;

    if (fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isDirectory()) {
      resolvedPath = path.join(resolvedPath, 'index.html');
    } else if (!path.extname(resolvedPath) && fs.existsSync(resolvedPath + '.html')) {
      resolvedPath = resolvedPath + '.html';
    } else if (!path.extname(resolvedPath) && fs.existsSync(path.join(resolvedPath, 'index.html'))) {
      resolvedPath = path.join(resolvedPath, 'index.html');
    }

    if (!fs.existsSync(resolvedPath)) {
      results.brokenLinks.push({ page: '/' + routeRel.replace(/index\.html$/, ''), missingRef: clean });
    } else {
      checkedAssets.add(resolvedPath);
    }
  }

  function walkHtml(dir) {
    const items = fs.readdirSync(dir, { withFileTypes: true });
    for (const item of items) {
      if (item.isSymbolicLink()) continue;
      const full = path.join(dir, item.name);
      if (item.isDirectory()) walkHtml(full);
      else if (item.isFile() && item.name.endsWith('.html')) {
        results.routesChecked++;
        const rel = path.relative(outDir, full).replace(/\\/g, '/');
        try {
          const rawHtml = fs.readFileSync(full, 'utf-8');
          const markupOnly = stripScriptAndStyleBodies(rawHtml);
          const tagAttrRegex = /<(?:script|link|img|a|source|iframe)\b[^>]*?\b(?:src|href)=["']([^"']+)["'][^>]*>/gi;
          let m;
          while ((m = tagAttrRegex.exec(markupOnly)) !== null) {
            verifyLocalRef(rel, m[1]);
          }
        } catch {}
      }
    }
  }

  try { walkHtml(outDir); } catch {}
  results.assetsVerified = checkedAssets.size;
  return results;
}

function auditHtmlSeoAndA11y(outDir) {
  const issues = [];
  let pagesAudited = 0;
  let homeCard = { title: '', description: '', ogTitle: '', ogDescription: '', ogImage: '', canonical: '', favicon: false };

  function extractAttr(html, regex) {
    const m = html.match(regex);
    return m ? m[1].trim() : '';
  }

  function walk(dir) {
    const items = fs.readdirSync(dir, { withFileTypes: true });
    for (const item of items) {
      if (item.isSymbolicLink()) continue;
      const full = path.join(dir, item.name);
      if (item.isDirectory()) walk(full);
      else if (item.isFile() && item.name.endsWith('.html')) {
        pagesAudited++;
        const rel = '/' + path.relative(outDir, full).replace(/\\/g, '/').replace(/index\.html$/, '');
        try {
          const html = fs.readFileSync(full, 'utf-8');
          const title = extractAttr(html, /<title[^>]*>([\s\S]*?)<\/title>/i);
          const desc = extractAttr(html, /<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i)
            || extractAttr(html, /<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i);
          const ogTitle = extractAttr(html, /<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i);
          const ogDesc = extractAttr(html, /<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i);
          const ogImg = extractAttr(html, /<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i);
          const canonical = extractAttr(html, /<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i);
          const hasFavicon = /<link[^>]+rel=["'][^"']*icon[^"']*["']/i.test(html);
          const hasLang = /<html[^>]+lang=["'][^"']+["']/i.test(html);
          const h1Count = (html.match(/<h1\b/gi) || []).length;

          if (rel === '/') {
            homeCard = { title, description: desc, ogTitle: ogTitle || title, ogDescription: ogDesc || desc, ogImage: ogImg, canonical, favicon: hasFavicon };
          }
          if (!title) issues.push({ category: 'SEO', severity: 'HIGH', page: rel, detail: 'Missing <title> tag.' });
          if (!desc) issues.push({ category: 'SEO', severity: 'WARN', page: rel, detail: 'Missing meta description.' });
          if (!hasLang) issues.push({ category: 'WCAG', severity: 'WARN', page: rel, detail: 'Missing lang attribute on <html>.' });
          if (h1Count === 0) issues.push({ category: 'WCAG', severity: 'WARN', page: rel, detail: 'Page has no <h1> heading.' });
          else if (h1Count > 1) issues.push({ category: 'WCAG', severity: 'INFO', page: rel, detail: `Multiple <h1> tags detected (${h1Count}).` });

          // Check images missing alt attribute
          const imgTags = html.match(/<img\b[^>]*>/gi) || [];
          let missingAlt = 0;
          for (const tag of imgTags) {
            if (!/\balt\s*=/i.test(tag)) missingAlt++;
          }
          if (missingAlt > 0) {
            issues.push({ category: 'WCAG', severity: 'HIGH', page: rel, detail: `${missingAlt} <img> tag(s) missing alt attribute.` });
          }
        } catch {}
      }
    }
  }

  try { walk(outDir); } catch {}
  const deductions = issues.reduce((acc, i) => acc + (i.severity === 'HIGH' ? 12 : i.severity === 'WARN' ? 5 : 2), 0);
  return {
    pagesAudited,
    score: Math.max(0, 100 - deductions),
    issues: issues.slice(0, 60),
    homeCard
  };
}

function auditOutputDirectory(outDir) {
  let totalBytes = 0;
  let fileCount = 0;
  const routes = [];
  const allFiles = [];
  const heavyAssets = [];
  const breakdown = { JS: 0, CSS: 0, HTML: 0, LIB_WASM: 0, FONTS: 0, IMAGES: 0, OTHER: 0 };

  function walk(dir) {
    const items = fs.readdirSync(dir, { withFileTypes: true });
    for (const item of items) {
      if (item.isSymbolicLink()) continue;
      const fullPath = path.join(dir, item.name);
      if (item.isDirectory()) walk(fullPath);
      else if (item.isFile()) {
        fileCount++;
        const stat = fs.statSync(fullPath);
        totalBytes += stat.size;
        const rel = path.relative(outDir, fullPath).replace(/\\/g, '/');
        const ext = path.extname(item.name).toLowerCase();
        const kbNum = Number((stat.size / 1024).toFixed(1));

        allFiles.push({ path: '/' + rel, bytes: stat.size, kb: kbNum.toFixed(1) });
        if (stat.size > 500 * 1024) {
          heavyAssets.push({ path: '/' + rel, kb: kbNum.toFixed(1) });
        }

        if (ext === '.html') {
          breakdown.HTML += stat.size;
          if (rel === 'index.html') routes.push('/');
          else if (rel.endsWith('/index.html')) routes.push('/' + rel.slice(0, -'/index.html'.length));
          else if (rel !== '404.html') routes.push('/' + rel.replace(/\.html$/, ''));
        } else if (ext === '.js' || ext === '.mjs') {
          if (rel.startsWith('lib/')) breakdown.LIB_WASM += stat.size;
          else breakdown.JS += stat.size;
        } else if (ext === '.css') breakdown.CSS += stat.size;
        else if (ext === '.wasm' || ext === '.gz') breakdown.LIB_WASM += stat.size;
        else if (['.ttf', '.otf', '.woff', '.woff2'].includes(ext)) breakdown.FONTS += stat.size;
        else if (['.png', '.jpg', '.jpeg', '.webp', '.avif', '.svg', '.gif', '.ico'].includes(ext)) breakdown.IMAGES += stat.size;
        else breakdown.OTHER += stat.size;
      }
    }
  }

  try { walk(outDir); } catch {}
  routes.sort((a, b) => (a === '/' ? -1 : b === '/' ? 1 : a.localeCompare(b)));
  allFiles.sort((a, b) => b.bytes - a.bytes);

  const fmtMB = (b) => (b / (1024 * 1024)).toFixed(2);
  return {
    totalBytes,
    totalKB: Math.round(totalBytes / 1024),
    totalMB: fmtMB(totalBytes),
    fileCount,
    routes: routes.length ? routes : ['/'],
    topFiles: allFiles.slice(0, 20),
    heavyAssets: heavyAssets.slice(0, 15),
    breakdownKB: {
      JS: Math.round(breakdown.JS / 1024),
      CSS: Math.round(breakdown.CSS / 1024),
      IMAGES: Math.round(breakdown.IMAGES / 1024)
    },
    breakdownMB: {
      JS: fmtMB(breakdown.JS),
      CSS: fmtMB(breakdown.CSS),
      HTML: fmtMB(breakdown.HTML),
      LIB_WASM: fmtMB(breakdown.LIB_WASM),
      FONTS: fmtMB(breakdown.FONTS),
      IMAGES: fmtMB(breakdown.IMAGES)
    },
    outputFolderName: path.basename(outDir)
  };
}

// ============================================================================
// 6. HARDENED PREVIEW SERVERS (STATIC WITH THROTTLING & LIVE SSR REVERSE PROXY)
// ============================================================================

function pipeWithOptionalThrottle(filePath, res, profile) {
  if (!profile || (!profile.latencyMs && !profile.bytesPerSec)) {
    fs.createReadStream(filePath).pipe(res);
    return;
  }
  setTimeout(() => {
    const stream = fs.createReadStream(filePath, { highWaterMark: 16384 });
    stream.on('data', (chunk) => {
      res.write(chunk);
      if (profile.bytesPerSec > 0) {
        stream.pause();
        const delay = Math.max(5, Math.round((chunk.length / profile.bytesPerSec) * 1000));
        setTimeout(() => stream.resume(), delay);
      }
    });
    stream.on('end', () => res.end());
    stream.on('error', () => res.end());
  }, profile.latencyMs);
}

function startOfflineStaticServer(outDir, customHeaderRules = [], customRedirectRules = []) {
  return new Promise((resolve, reject) => {
    if (sandboxState.previewServer) {
      try { sandboxState.previewServer.close(); } catch {}
      sandboxState.previewServer = null;
    }

    const resolvedOutRoot = path.resolve(outDir);
    sandboxState.previewOutDir = resolvedOutRoot;
    sandboxState.previewMode = 'static';

    function tryListen(portToTry) {
      const srv = http.createServer({ maxHeaderSize: 16384 }, (req, res) => {
        try {
          const parsedUrl = new URL(req.url || '/', `http://127.0.0.1:${portToTry}`);
          const pathname = decodeURIComponent(parsedUrl.pathname).replace(/\0/g, '');
          const isExternalTunnel = req.headers['x-dryrun-external-preview'] === '1';

          // 1. Evaluate Cloudflare _redirects rules
          const matchedRedir = matchRedirectRule(pathname, customRedirectRules);
          if (matchedRedir && matchedRedir.status >= 300 && matchedRedir.status < 400) {
            res.writeHead(matchedRedir.status, { 'Location': matchedRedir.to, 'Cache-Control': 'no-store' });
            return res.end();
          }
          const effectivePath = (matchedRedir && matchedRedir.status === 200) ? matchedRedir.to : pathname;

          let targetFile = path.resolve(resolvedOutRoot, '.' + effectivePath);
          if (!isPathStrictlyInside(resolvedOutRoot, targetFile)) {
            res.writeHead(403, { 'Content-Type': 'text/plain' });
            return res.end('403 Forbidden');
          }

          if (fs.existsSync(targetFile) && fs.statSync(targetFile).isDirectory()) {
            targetFile = path.join(targetFile, 'index.html');
          } else if (!path.extname(targetFile) && fs.existsSync(targetFile + '.html')) {
            targetFile = targetFile + '.html';
          } else if (!path.extname(targetFile) && fs.existsSync(path.join(targetFile, 'index.html'))) {
            targetFile = path.join(targetFile, 'index.html');
          }

          // SPA Fallback toggle (serves /index.html for non-asset routes)
          if ((!fs.existsSync(targetFile) || !fs.statSync(targetFile).isFile()) && sandboxState.spaFallback && !path.extname(effectivePath)) {
            const spaIndex = path.join(resolvedOutRoot, 'index.html');
            if (fs.existsSync(spaIndex)) targetFile = spaIndex;
          }

          if (!fs.existsSync(targetFile) || !fs.statSync(targetFile).isFile()) {
            if (!isExternalTunnel && pathname !== '/favicon.ico' && !pathname.startsWith('/api/')) {
              const msg = `404 Missing File requested by page: ${pathname}`;
              sandboxState.buildHistory.runtimeErrors.push({
                ts: new Date().toLocaleTimeString('en-IN', { hour12: false }),
                kind: 'HTTP_404_MISSING',
                route: req.headers.referer || '/',
                message: msg,
                detail: pathname,
                stack: ''
              });
              sendLog(`[404 MISSING ASSET] ${pathname}`, 'stderr');
              sendStatus('runtime-issue', { count: sandboxState.buildHistory.runtimeErrors.length });
            }

            const custom404 = path.join(resolvedOutRoot, '404.html');
            if (fs.existsSync(custom404) && isRealPathStrictlyInside(resolvedOutRoot, custom404)) {
              res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
              return res.end(fs.readFileSync(custom404));
            }
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end('404 Route Not Found');
          }

          // Strict symlink escape prevention via realpath containment
          if (!isRealPathStrictlyInside(resolvedOutRoot, targetFile)) {
            res.writeHead(403, { 'Content-Type': 'text/plain' });
            return res.end('403 Symlink Escape Blocked');
          }

          const ext = path.extname(targetFile).toLowerCase();
          const mime = MIME_TYPES[ext] || 'application/octet-stream';
          const simulatedHeaders = matchHeaderRulesForPreview(pathname, customHeaderRules, isExternalTunnel);
          const throttle = THROTTLE_PROFILES[sandboxState.networkThrottle] || THROTTLE_PROFILES.none;

          res.writeHead(200, {
            ...simulatedHeaders,
            'Content-Type': mime,
            'Cache-Control': 'no-store'
          });

          if (ext === '.html' || ext === '.htm') {
            let htmlContent = fs.readFileSync(targetFile, 'utf-8');
            if (!isExternalTunnel) {
              const snippet = buildRuntimeTelemetrySnippet(sandboxState.previewNonce, sandboxState.studioOrigin);
              htmlContent = htmlContent.includes('</head>')
                ? htmlContent.replace('</head>', `${snippet}</head>`)
                : snippet + htmlContent;
            }
            if (throttle.latencyMs > 0) {
              return setTimeout(() => res.end(htmlContent), throttle.latencyMs);
            }
            return res.end(htmlContent);
          }

          pipeWithOptionalThrottle(targetFile, res, throttle);
        } catch {
          res.writeHead(500);
          res.end('Internal Sandbox Server Error');
        }
      });

      srv.maxHeadersCount = 64;
      srv.on('error', (err) => {
        if (err.code === 'EADDRINUSE' && portToTry < 8830) tryListen(portToTry + 1);
        else reject(err);
      });
      srv.listen(portToTry, '127.0.0.1', () => {
        sandboxState.previewPort = portToTry;
        sandboxState.previewServer = srv;
        resolve(portToTry);
      });
    }

    tryListen(sandboxState.previewPort);
  });
}

function waitForPortOpen(port, timeoutMs = 25000) {
  const start = Date.now();
  return new Promise((resolve) => {
    function attempt() {
      const sock = net.connect({ host: '127.0.0.1', port }, () => {
        sock.destroy();
        resolve(true);
      });
      sock.on('error', () => {
        sock.destroy();
        if (Date.now() - start >= timeoutMs) resolve(false);
        else setTimeout(attempt, 350);
      });
    }
    attempt();
  });
}

function startLiveSsrReverseProxy(internalPort) {
  return new Promise((resolve, reject) => {
    if (sandboxState.previewServer) {
      try { sandboxState.previewServer.close(); } catch {}
      sandboxState.previewServer = null;
    }

    sandboxState.previewMode = 'ssr';
    sandboxState.ssrInternalPort = internalPort;

    function tryListen(portToTry) {
      const srv = http.createServer({ maxHeaderSize: 16384 }, (req, res) => {
        const isExternalTunnel = req.headers['x-dryrun-external-preview'] === '1';
        const fwdHeaders = { ...req.headers };
        delete fwdHeaders['connection'];
        delete fwdHeaders['keep-alive'];
        delete fwdHeaders['accept-encoding']; // Allows safe HTML telemetry injection on localhost
        fwdHeaders['host'] = `127.0.0.1:${internalPort}`;
        fwdHeaders['connection'] = 'close';

        const proxyReq = http.request({
          hostname: '127.0.0.1',
          port: internalPort,
          path: req.url,
          method: req.method,
          headers: fwdHeaders,
          timeout: 25000
        }, (upRes) => {
          const ct = String(upRes.headers['content-type'] || '');
          const outHeaders = { ...upRes.headers, 'cache-control': 'no-store' };
          if (!isExternalTunnel) delete outHeaders['x-frame-options'];
          delete outHeaders['content-length'];

          if (!isExternalTunnel && ct.includes('text/html')) {
            const chunks = [];
            upRes.on('data', (c) => chunks.push(c));
            upRes.on('end', () => {
              let html = Buffer.concat(chunks).toString('utf-8');
              const snippet = buildRuntimeTelemetrySnippet(sandboxState.previewNonce, sandboxState.studioOrigin);
              html = html.includes('</head>') ? html.replace('</head>', `${snippet}</head>`) : snippet + html;
              res.writeHead(upRes.statusCode || 200, outHeaders);
              res.end(html);
            });
          } else {
            res.writeHead(upRes.statusCode || 200, outHeaders);
            upRes.pipe(res);
          }
        });

        proxyReq.on('error', () => {
          res.writeHead(502, { 'Content-Type': 'text/plain' });
          res.end('Live SSR upstream server is starting or unavailable.');
        });
        req.pipe(proxyReq);
      });

      srv.maxHeadersCount = 64;
      srv.on('upgrade', (req, socket, head) => {
        const upSock = net.connect(internalPort, '127.0.0.1', () => {
          const lines = [`${req.method} ${req.url} HTTP/1.1`];
          for (let i = 0; i < req.rawHeaders.length; i += 2) {
            const k = req.rawHeaders[i];
            const v = k.toLowerCase() === 'host' ? `127.0.0.1:${internalPort}` : req.rawHeaders[i + 1];
            lines.push(`${k}: ${v}`);
          }
          upSock.write(lines.join('\r\n') + '\r\n\r\n');
          if (head && head.length) upSock.write(head);
          socket.pipe(upSock);
          upSock.pipe(socket);
        });
        upSock.on('error', () => socket.destroy());
        socket.on('error', () => upSock.destroy());
      });

      srv.on('error', (err) => {
        if (err.code === 'EADDRINUSE' && portToTry < 8830) tryListen(portToTry + 1);
        else reject(err);
      });
      srv.listen(portToTry, '127.0.0.1', () => {
        sandboxState.previewPort = portToTry;
        sandboxState.previewServer = srv;
        resolve(portToTry);
      });
    }

    tryListen(sandboxState.previewPort);
  });
}

// ============================================================================
// 7. SANDBOX SYNC, DETERMINISTIC INSTALLS & POLYGLOT BUILD RUNNER
// ============================================================================

function syncProjectToSandboxIncremental(srcDir, destDir) {
  const EXCLUDE = new Set([
    'node_modules', '.git', '.astro', '.next', '.nuxt',
    'dist', 'build', 'out', '.wrangler', 'dist-portable'
  ]);

  let copiedFiles = 0;
  let skippedFiles = 0;
  let symlinksSkipped = 0;

  const { container } = sandboxState.getSandboxPathsFn(srcDir);
  fs.mkdirSync(container, { recursive: true });
  fs.writeFileSync(path.join(container, SENTINEL_FILENAME), 'LOCKED_DRYRUN_SANDBOX_CONTAINER', 'utf-8');

  function syncRecursive(curSrc, curDest, isRoot = false) {
    fs.mkdirSync(curDest, { recursive: true });
    const srcEntries = fs.readdirSync(curSrc, { withFileTypes: true });
    const srcNames = new Set(srcEntries.map((e) => e.name));

    const destEntries = fs.readdirSync(curDest, { withFileTypes: true });
    for (const dEntry of destEntries) {
      if (isRoot && EXCLUDE.has(dEntry.name)) continue;
      if (!srcNames.has(dEntry.name)) {
        try { fs.rmSync(path.join(curDest, dEntry.name), { recursive: true, force: true }); } catch {}
      }
    }

    for (const entry of srcEntries) {
      if (entry.isSymbolicLink()) {
        symlinksSkipped++;
        continue;
      }
      if (isRoot && EXCLUDE.has(entry.name)) continue;
      const sPath = path.join(curSrc, entry.name);
      const dPath = path.join(curDest, entry.name);

      if (entry.isDirectory()) {
        syncRecursive(sPath, dPath, false);
      } else if (entry.isFile()) {
        let shouldCopy = true;
        if (fs.existsSync(dPath)) {
          try {
            const sStat = fs.statSync(sPath);
            const dStat = fs.statSync(dPath);
            if (sStat.size === dStat.size && Math.abs(sStat.mtimeMs - dStat.mtimeMs) < 1000) {
              shouldCopy = false;
            }
          } catch {}
        }
        if (shouldCopy) {
          fs.copyFileSync(sPath, dPath);
          const sStat = fs.statSync(sPath);
          try { fs.utimesSync(dPath, sStat.atime, sStat.mtime); } catch {}
          copiedFiles++;
        } else {
          skippedFiles++;
        }
      }
    }
  }

  for (const outName of ['dist', 'build', 'out']) {
    const outPath = path.join(destDir, outName);
    if (fs.existsSync(outPath)) {
      try { fs.rmSync(outPath, { recursive: true, force: true }); } catch {}
    }
  }

  syncRecursive(srcDir, destDir, true);
  return { copiedFiles, skippedFiles, symlinksSkipped };
}

function tokenizeCommandLine(cmdStr) {
  const args = [];
  const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = regex.exec(String(cmdStr || '').trim())) !== null) {
    args.push(m[1] ?? m[2] ?? m[3]);
  }
  return args;
}

const ALLOWED_TOOL_BINARIES = new Map([
  ['node', 'node'],
  ['npm', 'npm'],
  ['npx', 'npx'],
  ['pnpm', 'pnpm'],
  ['yarn', 'yarn'],
  ['bun', 'bun'],
  ['hugo', 'hugo'],
  ['zola', 'zola'],
  ['mkdocs', 'mkdocs'],
  ['bundle', 'bundle'],
  ['jekyll', 'jekyll'],
  ['php', 'php'],
  ['python', 'python'],
  ['python3', 'python3'],
  ['py', 'py'],
  ['go', 'go'],
  ['cargo', 'cargo'],
  ['deno', 'deno'],
  ['dotnet', 'dotnet'],
  ['uvicorn', 'uvicorn'],
  ['flask', 'flask']
]);

function sanitizeSpawnArgs(args = []) {
  return (Array.isArray(args) ? args : []).map((arg) => {
    const s = String(arg ?? '');
    if (/[\r\n\0]/.test(s)) {
      throw new Error('Blocked unsafe control character in build argument.');
    }
    return s;
  });
}

function resolveBundledNpmCli(toolName) {
  const fileName = toolName === 'npx' ? 'npx-cli.js' : 'npm-cli.js';
  const nodeDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeDir, 'node_modules', 'npm', 'bin', fileName),
    path.resolve(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', fileName)
  ];
  return candidates.find((p) => fs.existsSync(p)) || '';
}

function resolveCmdShimWithoutShell(cmdFilePath) {
  const dir = path.dirname(cmdFilePath);
  try {
    const content = fs.readFileSync(cmdFilePath, 'utf-8');
    const jsMatch = content.match(/%~?dp0[\\/]([^\s"']+\.(?:cjs|mjs|js))/i);
    if (jsMatch) {
      const scriptPath = path.resolve(dir, jsMatch[1].replace(/\\/g, path.sep));
      if (isPathStrictlyInside(dir, scriptPath) && fs.existsSync(scriptPath)) {
        return { bin: process.execPath, prefixArgs: [scriptPath] };
      }
    }
    const rubyExe = path.join(dir, 'ruby.exe');
    const stubPath = path.join(dir, path.basename(cmdFilePath).replace(/\.(cmd|bat)$/i, ''));
    if (fs.existsSync(rubyExe) && fs.existsSync(stubPath)) {
      return { bin: rubyExe, prefixArgs: [stubPath] };
    }
  } catch {}
  return null;
}

function resolveSafeSpawn(rawBin, args = []) {
  const baseNoExt = path.basename(String(rawBin || '').trim()).toLowerCase().replace(/\.(cmd|bat|exe)$/i, '');
  const canonicalBin = ALLOWED_TOOL_BINARIES.get(baseNoExt);
  if (!canonicalBin) {
    throw new Error(`Blocked unsupported executable "${String(rawBin || '').slice(0, 60)}". Only allowlisted dev toolchains are permitted.`);
  }

  const safeArgs = sanitizeSpawnArgs(args);

  if (canonicalBin === 'node') {
    return { bin: process.execPath, args: safeArgs, options: { shell: false } };
  }
  if (canonicalBin === 'npm' || canonicalBin === 'npx') {
    const cliFile = resolveBundledNpmCli(canonicalBin);
    if (cliFile) {
      return { bin: process.execPath, args: [cliFile, ...safeArgs], options: { shell: false } };
    }
  }

  if (process.platform !== 'win32') {
    return { bin: canonicalBin, args: safeArgs, options: { shell: false } };
  }

  try {
    const out = execFileSync('where.exe', [canonicalBin], { encoding: 'utf-8', windowsHide: true, timeout: 4000 });
    const hits = out.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && fs.existsSync(l));
    const exeHit = hits.find((h) => h.toLowerCase().endsWith('.exe'));
    if (exeHit) {
      return { bin: exeHit, args: safeArgs, options: { shell: false } };
    }
    const cmdHit = hits.find((h) => /\.(cmd|bat)$/i.test(h));
    if (cmdHit) {
      const direct = resolveCmdShimWithoutShell(cmdHit);
      if (direct) {
        return { bin: direct.bin, args: [...direct.prefixArgs, ...safeArgs], options: { shell: false } };
      }
      throw new Error(`Cannot invoke batch shim "${canonicalBin}" without a shell. Install its native .exe or Node CLI shim.`);
    }
  } catch (err) {
    if (err && /Cannot invoke batch shim/.test(err.message)) throw err;
  }

  return { bin: `${canonicalBin}.exe`, args: safeArgs, options: { shell: false } };
}

export function runCommandStreaming(cmdArrayOrStr, cwdDir, {
  channel = 'sandbox',
  env = null,
  timeoutSec = 300
} = {}) {
  return new Promise((resolve) => {
    const tokens = Array.isArray(cmdArrayOrStr) ? cmdArrayOrStr : tokenizeCommandLine(cmdArrayOrStr);
    if (tokens.length === 0) return resolve(1);

    let spec;
    try {
      spec = resolveSafeSpawn(tokens[0], tokens.slice(1));
    } catch (err) {
      sendLog(`[SECURITY BLOCK] ${err.message}`, 'error', channel);
      return resolve(1);
    }

    const proc = spawn(spec.bin, spec.args, {
      cwd: cwdDir,
      windowsHide: true,
      env: env || buildScrubbedChildEnv(),
      ...spec.options
    });
    sandboxState.activeBuildProc = proc;

    if (timeoutSec > 0) {
      sandboxState.buildTimeoutTimer = setTimeout(() => {
        sendLog(`[TIMEOUT] Build exceeded ${timeoutSec}s limit — terminating process tree...`, 'error', channel);
        killProcessTree(proc);
      }, timeoutSec * 1000);
    }

    proc.stdout.on('data', (chunk) => {
      chunk.toString().split(/\r?\n/).forEach((l) => {
        if (l.trim()) {
          const clean = stripAnsiCodes(l);
          const isExplicitErr = /\b(SyntaxError|TypeError|ReferenceError|Transform failed|Build failed|\[ERROR\])\b/i.test(clean);
          sendLog(clean, isExplicitErr ? 'error' : 'stdout', channel);
        }
      });
    });

    proc.stderr.on('data', (chunk) => {
      chunk.toString().split(/\r?\n/).forEach((l) => {
        if (l.trim()) sendLog(l, 'stderr', channel);
      });
    });

    proc.on('error', (err) => {
      clearTimeout(sandboxState.buildTimeoutTimer);
      sandboxState.buildTimeoutTimer = null;
      sandboxState.activeBuildProc = null;
      sendLog(`[EXEC ERROR] Could not start "${tokens[0]}": ${err.message}`, 'error', channel);
      resolve(1);
    });

    proc.on('close', (code) => {
      clearTimeout(sandboxState.buildTimeoutTimer);
      sandboxState.buildTimeoutTimer = null;
      sandboxState.activeBuildProc = null;
      resolve(code ?? 0);
    });
  });
}
function extractCompilerErrorBlocks(logs) {
  const blocks = [];
  for (let i = 0; i < logs.length && blocks.length < 12; i++) {
    const item = logs[i];
    if ((item.type === 'stderr' || item.type === 'error') && !/^npm warn\b/i.test(item.text)) {
      const start = Math.max(0, i - 2);
      const end = Math.min(logs.length - 1, i + 6);
      const snippet = logs.slice(start, end + 1).map((x) => `[${x.ts}] ${x.text}`).join('\n');
      blocks.push(snippet);
      i = end;
    }
  }
  return blocks;
}
async function ensureEngineNodeModules(resolvedSrc, projSlug, detected, safeModeIgnoreScripts = false, envObj = null) {
  const srcNodeModules = path.join(resolvedSrc, 'node_modules');
  if (fs.existsSync(srcNodeModules)) {
    return srcNodeModules;
  }

  const srcPkgJson = path.join(resolvedSrc, 'package.json');
  if (!fs.existsSync(srcPkgJson)) return '';

  const { engineCacheDir } = sandboxState.getSandboxPathsFn(resolvedSrc);
  const rawPkg = safeJsonParse(fs.readFileSync(srcPkgJson, 'utf-8')) || {};
  const projCacheDir = path.join(engineCacheDir, projSlug);
  const cachedNodeModules = path.join(projCacheDir, 'node_modules');
  const cachePkgJson = path.join(projCacheDir, 'package.json');
  const cacheOkMarker = path.join(projCacheDir, '.install_verified');

  fs.mkdirSync(projCacheDir, { recursive: true });

  const depCount = Object.keys(rawPkg.dependencies || {}).length + Object.keys(rawPkg.devDependencies || {}).length;
  if (depCount === 0) {
    fs.mkdirSync(cachedNodeModules, { recursive: true });
    return cachedNodeModules;
  }

  for (const lf of ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock']) {
    const srcLock = path.join(resolvedSrc, lf);
    if (fs.existsSync(srcLock)) {
      fs.copyFileSync(srcLock, path.join(projCacheDir, lf));
    }
  }

  const minimalPkg = {
    name: rawPkg.name || `${projSlug}-engine-cache`,
    version: rawPkg.version || '1.0.0',
    private: true,
    type: rawPkg.type || 'module',
    dependencies: rawPkg.dependencies || {},
    devDependencies: rawPkg.devDependencies || {},
    ...(rawPkg.optionalDependencies ? { optionalDependencies: rawPkg.optionalDependencies } : {}),
    ...(rawPkg.peerDependencies ? { peerDependencies: rawPkg.peerDependencies } : {}),
    ...(rawPkg.overrides ? { overrides: rawPkg.overrides } : {}),
    ...(rawPkg.resolutions ? { resolutions: rawPkg.resolutions } : {}),
    ...(rawPkg.pnpm ? { pnpm: rawPkg.pnpm } : {})
  };

  const newPkgString = JSON.stringify(minimalPkg, null, 2);
  let depsChanged = true;
  if (fs.existsSync(cachePkgJson) && fs.existsSync(cacheOkMarker)) {
    try { depsChanged = fs.readFileSync(cachePkgJson, 'utf-8') !== newPkgString; } catch {}
  }
  fs.writeFileSync(cachePkgJson, newPkgString, 'utf-8');

  if (!fs.existsSync(cachedNodeModules) || !fs.existsSync(cacheOkMarker) || depsChanged) {
    // Always wipe stale/corrupted node_modules before reinstalling to prevent TAR_ENTRY_ERROR ENOENT
    if (fs.existsSync(cachedNodeModules)) {
      sendLog('[ENGINE CACHE] Cleaning stale package cache before fresh install...', 'info');
      try { fs.rmSync(cachedNodeModules, { recursive: true, force: true }); } catch {}
    }
    try { if (fs.existsSync(cacheOkMarker)) fs.unlinkSync(cacheOkMarker); } catch {}

    const installArgs = [...(detected.installCmd || ['npm', 'install', '--no-audit', '--no-fund'])];
    if (safeModeIgnoreScripts && !installArgs.includes('--ignore-scripts')) {
      installArgs.push('--ignore-scripts');
    }

    const logStartIdx = sandboxState.buildHistory.logs.length;
    sendLog(`[ENGINE CACHE] Installing packages (${installArgs.join(' ')}) in isolated cache...`, 'cmd');
    let code = await runCommandStreaming(installArgs, projCacheDir, { env: envObj, timeoutSec: 300 });

    const tarCorrupted = sandboxState.buildHistory.logs
      .slice(logStartIdx)
      .some((l) => /TAR_ENTRY_ERROR|ENOTEMPTY/i.test(l.text));

    if ((code !== 0 && installArgs[0] === 'npm' && installArgs[1] === 'ci') || tarCorrupted) {
      sendLog('[ENGINE CACHE] Detected lockfile drift or tar extraction error — wiping cache and performing clean npm install...', 'info');
      try { fs.rmSync(cachedNodeModules, { recursive: true, force: true }); } catch {}
      try { fs.rmSync(path.join(projCacheDir, 'package-lock.json'), { force: true }); } catch {}
      const fallbackArgs = ['npm', 'install', '--no-audit', '--no-fund', '--prefer-online', ...(safeModeIgnoreScripts ? ['--ignore-scripts'] : [])];
      code = await runCommandStreaming(fallbackArgs, projCacheDir, { env: envObj, timeoutSec: 300 });
    }
    if (code !== 0) {
      throw new Error(`Dependency installation failed (Exit code ${code}).`);
    }
    fs.mkdirSync(cachedNodeModules, { recursive: true });
    fs.writeFileSync(cacheOkMarker, new Date().toISOString(), 'utf-8');
    sendLog('[SUCCESS] Package cache initialized and verified.', 'success');
  }

  return cachedNodeModules;
}
export async function runSandboxBuild(sourceDir, options = {}) {
  if (sandboxState.isBuilding) return;
  if (!sourceDir || !sourceDir.trim()) {
    sendLog('[ERROR] Please select or drop a project repository folder first.', 'error');
    sendStatus('error', { message: 'Project folder path is empty.' });
    return;
  }

  const resolvedSrc = path.resolve(sourceDir.trim());
  sandboxState.currentSourceDir = resolvedSrc;
  const { workDir } = sandboxState.getSandboxPathsFn(resolvedSrc);
  const safety = validateSandboxPathSafety(workDir, resolvedSrc);
  if (!safety.valid) {
    sendLog(`[SAFETY BLOCK] ${safety.reason}`, 'error');
    sendStatus('error', { message: safety.reason });
    return;
  }

  sandboxState.isBuilding = true;
  sandboxState.buildCancelled = false;
  const startTime = Date.now();

  try {
    if (!fs.existsSync(resolvedSrc) || !fs.statSync(resolvedSrc).isDirectory()) {
      throw new Error(`Project folder does not exist: ${resolvedSrc}`);
    }

    const savedProfile = getRepoProfile(resolvedSrc, true);
    const detected = detectProjectProfile(resolvedSrc, savedProfile);

    if (options.customMode && ['static', 'polyglot', 'ssr'].includes(options.customMode)) {
      detected.mode = options.customMode;
    }
    if (options.selectedScript && detected.packageManager) {
      const scriptIdx = (detected.buildScripts || []).indexOf(String(options.selectedScript).trim());
      if (scriptIdx >= 0) {
        detected.defaultBuildCmd = `${detected.packageManager} run ${detected.buildScripts[scriptIdx]}`;
      }
    }
    if (options.customOutputDir) detected.outputDir = options.customOutputDir;
    if (typeof options.spaFallback === 'boolean') sandboxState.spaFallback = options.spaFallback;
    else if (savedProfile) sandboxState.spaFallback = Boolean(savedProfile.spaFallback);

    const safeModeIgnoreScripts = options.safeModeIgnoreScripts !== undefined
      ? Boolean(options.safeModeIgnoreScripts)
      : Boolean(savedProfile?.safeModeIgnoreScripts);

    if (detected.mode !== 'static' && detected.requiredBinary && !detected.binaryAvailable) {
      throw new Error(
        `Required compiler/runtime "${detected.requiredBinary}" is not installed on this PC.` +
        (detected.wingetHint ? ` Install hint: ${detected.wingetHint}` : '')
      );
    }

    const projSlug = getProjectSlugFromDir(resolvedSrc);
    sandboxState.currentProjectSlug = projSlug;

    let repoProfile = null;
    if (typeof sandboxState.onRepoTestedCallback === 'function') {
      repoProfile = sandboxState.onRepoTestedCallback(resolvedSrc);
    }

    const hygiene = checkRepoHygiene(resolvedSrc);

    sandboxState.buildHistory = {
      ...sandboxState.buildHistory,
      projectName: path.basename(resolvedSrc),
      projectSlug: projSlug,
      framework: detected.framework,
      language: detected.language,
      runMode: detected.mode,
      packageManager: detected.packageManager || '',
      sourceDir: resolvedSrc,
      startTimeIso: new Date().toISOString(),
      durationSec: '0.0',
      status: 'BUILDING',
      exitCode: null,
      baselineExisted: false,
      logs: [],
      compilerErrorBlocks: [],
      runtimeErrors: [],
      preflightIssues: [],
      hygieneFindings: hygiene.findings || [],
      changedFiles: [],
      smokeTest: null,
      seoA11y: null,
      securityHeaders: null,
      customHeadersLoaded: 0,
      customRedirectsLoaded: 0,
      audit: null
    };

    sendStatus('building', { sourceDir: resolvedSrc, repoProfile, detected });
    sendLog('================================================================', 'cmd');
    sendLog(`DRY RUN STUDIO v${STUDIO_VERSION} — POLYGLOT SANDBOX ENGINE`, 'cmd');
    sendLog(`PROJECT     : ${sandboxState.buildHistory.projectName} (${detected.framework} • ${detected.mode.toUpperCase()})`, 'cmd');
    sendLog(`SOURCE REPO : ${resolvedSrc} (100% Read-Only Protection)`, 'info');
    sendLog(`SANDBOX DIR : ${workDir}`, 'info');
    sendLog('================================================================', 'cmd');

    if (detected.suspiciousLifecycleScripts.length > 0) {
      detected.suspiciousLifecycleScripts.forEach((s) => {
        sendLog(`[SUPPLY-CHAIN NOTICE] package.json contains "${s.hook}": ${s.command}`, 'stderr');
        sandboxState.buildHistory.preflightIssues.push({
          severity: 'WARN',
          rule: `Lifecycle Script (${s.hook})`,
          file: 'package.json',
          line: 1
        });
      });
    }

    const canIncremental = Boolean(options.isRebuild) && sandboxState.lastSyncedSourceDir === resolvedSrc && fs.existsSync(workDir);
    if (!canIncremental) {
      sendLog('[1/6] Preparing isolated sandbox workspace...', 'info');
      wipeSandboxDirectory(false, false);
    } else {
      sendLog('[1/6] Running fast incremental file sync...', 'info');
      stopLiveSsrProcess();
    }

    const childEnv = buildScrubbedChildEnv(savedProfile?.envOverrides || {});

    let targetNodeModules = '';
    if (detected.packageManager && fs.existsSync(path.join(resolvedSrc, 'package.json'))) {
      targetNodeModules = await ensureEngineNodeModules(resolvedSrc, projSlug, detected, safeModeIgnoreScripts, childEnv);
    }

    sendLog('[2/6] Synchronizing source files to sandbox (symlink-safe)...', 'info');
    const syncStats = syncProjectToSandboxIncremental(resolvedSrc, workDir);
    sandboxState.lastSyncedSourceDir = resolvedSrc;
    sendLog(`      -> Synced ${syncStats.copiedFiles} modified/new files (${syncStats.skippedFiles} cached, ${syncStats.symlinksSkipped} symlinks blocked).`, 'info');

    const diffComparison = await compareDirectoryAgainstRollingBaseline(workDir, projSlug);
    sandboxState.buildHistory.baselineExisted = diffComparison.baselineExisted;
    sandboxState.buildHistory.changedFiles = diffComparison.changes;

    if (!diffComparison.baselineExisted) {
      sendLog(`      -> [BASELINE] Creating initial streaming SHA-256 baseline for "${projSlug}"...`, 'info');
      await saveDirectoryAsRollingBaseline(workDir, projSlug);
    } else {
      sendLog(`      -> [BASELINE] Compared against rolling baseline: ${diffComparison.changes.length} file(s) modified.`, 'info');
    }

    sendLog('[3/6] Running Pre-Flight Secret, Supply-Chain & Hygiene Guard v2...', 'info');
    const preflightIssues = [
      ...sandboxState.buildHistory.preflightIssues,
      ...runPreflightGuardOnSandbox(workDir)
    ];
    sandboxState.buildHistory.preflightIssues = preflightIssues;
    if (preflightIssues.length === 0 && hygiene.findings.length === 0) {
      sendLog('      -> Pre-Flight Guard Passed (0 exposed secrets, conflict markers, or hygiene alerts).', 'info');
    } else {
      preflightIssues.forEach((iss) => sendLog(`      -> [PREFLIGHT ${iss.severity}] ${iss.rule} in ${iss.file}:${iss.line}`, 'stderr'));
      hygiene.findings.forEach((hf) => sendLog(`      -> [HYGIENE ${hf.severity}] ${hf.message}`, 'stderr'));
    }

    // Mount node_modules via native NTFS junction (zero cmd.exe mklink interpolation!)
    if (targetNodeModules) {
      const sandboxNodeModules = path.join(workDir, 'node_modules');
      if (!fs.existsSync(sandboxNodeModules)) {
        sendLog('[4/6] Mounting package cache via native NTFS junction...', 'info');
        fs.symlinkSync(targetNodeModules, sandboxNodeModules, 'junction');
      } else {
        sendLog('[4/6] Package junction active.', 'info');
      }
    } else {
      sendLog('[4/6] No Node package junction needed for this toolchain.', 'info');
    }

    // ========================================================================
    // MODE C: LIVE DEV / SSR REVERSE-PROXY MODE
    // ========================================================================
    if (detected.mode === 'ssr') {
      const liveCmd = detected.liveCmd || '';
      if (!liveCmd) {
        throw new Error('Live SSR mode requires a start/dev command (set it in Project Profile or dryrun.json).');
      }
      const internalPort = detected.livePort || 3000;
      sendLog(`[5/6] Launching Live SSR/App process (${liveCmd}) on internal port ${internalPort}...`, 'cmd');

      const tokens = tokenizeCommandLine(liveCmd);
      const ssrSpec = resolveSafeSpawn(tokens[0], tokens.slice(1));
      const ssrProc = spawn(ssrSpec.bin, ssrSpec.args, {
        cwd: workDir,
        windowsHide: true,
        env: { ...childEnv, PORT: String(internalPort), HOST: '127.0.0.1' },
        ...ssrSpec.options
      });
      sandboxState.activeSsrProc = ssrProc;

      ssrProc.stdout.on('data', (c) => c.toString().split(/\r?\n/).forEach((l) => l.trim() && sendLog(l, 'stdout')));
      ssrProc.stderr.on('data', (c) => c.toString().split(/\r?\n/).forEach((l) => l.trim() && sendLog(l, 'stderr')));

      const isUp = await waitForPortOpen(internalPort, 25000);
      if (!isUp) {
        stopLiveSsrProcess();
        throw new Error(`Live SSR server did not bind to 127.0.0.1:${internalPort} within 25s.`);
      }

      const activePreviewPort = await startLiveSsrReverseProxy(internalPort);
      sandboxState.isBuilding = false;
      const durationSec = ((Date.now() - startTime) / 1000).toFixed(1);
      sandboxState.buildHistory.durationSec = durationSec;
      sandboxState.buildHistory.exitCode = 0;
      sandboxState.buildHistory.status = 'SUCCESS';

      sendLog(`\n[6/6] Live SSR Reverse Proxy active in ${durationSec}s on http://127.0.0.1:${activePreviewPort} -> :${internalPort}`, 'success');
      sendStatus('ready', {
        previewUrl: `http://127.0.0.1:${activePreviewPort}`,
        previewMode: 'ssr',
        durationSec,
        detected,
        changedCount: sandboxState.buildHistory.changedFiles.length,
        preflightCount: preflightIssues.length,
        projectName: sandboxState.buildHistory.projectName,
        repoProfile
      });
      return;
    }

    // ========================================================================
    // MODE A (ZERO-BUILD STATIC) & MODE B (POLYGLOT STATIC BUILD)
    // ========================================================================
    if (detected.mode === 'polyglot' && detected.defaultBuildCmd) {
      sendLog(`[5/6] Executing polyglot build (${detected.defaultBuildCmd}) with scrubbed environment...`, 'cmd');
      const code = await runCommandStreaming(detected.defaultBuildCmd, workDir, {
        env: childEnv,
        timeoutSec: Number(options.timeoutSec || 300)
      });

      if (sandboxState.buildCancelled) {
        sandboxState.isBuilding = false;
        return;
      }

      const durationSec = ((Date.now() - startTime) / 1000).toFixed(1);
      sandboxState.buildHistory.durationSec = durationSec;
      sandboxState.buildHistory.exitCode = code;
      sandboxState.buildHistory.compilerErrorBlocks = extractCompilerErrorBlocks(sandboxState.buildHistory.logs);

      if (code !== 0) {
        sandboxState.isBuilding = false;
        sandboxState.buildHistory.status = 'FAILED';
        recordBuildMetric(resolvedSrc, { status: 'FAILED', durationSec });
        sendLog(`\n[BUILD FAILED] Exited with code ${code} after ${durationSec}s. Export the AI Fix Prompt or .md Report.`, 'error');
        sendStatus('error', { message: `Build failed (exit code ${code})` });
        return;
      }
    } else {
      sendLog('[5/6] Zero-Build Static Mode — skipping compiler step.', 'info');
      sandboxState.buildHistory.exitCode = 0;
    }

    const outDir = locateBuildOutputDir(workDir, detected.outputDir);
    if (!outDir) {
      sandboxState.isBuilding = false;
      sandboxState.buildHistory.status = 'FAILED_NO_OUTPUT';
      sendLog('[ERROR] Build finished, but no output directory was found. Configure Output Folder in Project Profile.', 'error');
      sendStatus('error', { message: 'Output folder missing after build.' });
      return;
    }

    sendLog(`[6/6] Running smoke test, SEO/WCAG & security header audit on ${path.basename(outDir)}/...`, 'info');
    const smokeTest = runStaticSmokeTest(outDir);
    const seoA11y = auditHtmlSeoAndA11y(outDir);
    const securityHeaders = auditSecurityHeaders(outDir);
    const customHeaderRules = parseCloudflareHeadersFile(outDir);
    const customRedirectRules = parseCloudflareRedirectsFile(outDir);
    const audit = auditOutputDirectory(outDir);

    sandboxState.buildHistory.smokeTest = smokeTest;
    sandboxState.buildHistory.seoA11y = seoA11y;
    sandboxState.buildHistory.securityHeaders = securityHeaders;
    sandboxState.buildHistory.customHeadersLoaded = customHeaderRules.length;
    sandboxState.buildHistory.customRedirectsLoaded = customRedirectRules.length;
    sandboxState.buildHistory.audit = audit;

    if (smokeTest.brokenLinks.length === 0) {
      sendLog(`      -> Smoke Test Passed: ${smokeTest.routesChecked} HTML routes & ${smokeTest.assetsVerified} local assets verified.`, 'info');
    } else {
      smokeTest.brokenLinks.forEach((bl) => sendLog(`      -> [BROKEN ASSET LINK] Page "${bl.page}" -> Missing "${bl.missingRef}"`, 'stderr'));
    }
    sendLog(`      -> SEO/WCAG Score: ${seoA11y.score}/100 | Security Headers Grade: ${securityHeaders.grade} (${securityHeaders.score}/100)`, 'info');

    const activePreviewPort = await startOfflineStaticServer(outDir, customHeaderRules, customRedirectRules);
    sandboxState.isBuilding = false;
    const durationSec = ((Date.now() - startTime) / 1000).toFixed(1);
    sandboxState.buildHistory.durationSec = durationSec;
    sandboxState.buildHistory.status = 'SUCCESS';

    recordBuildMetric(resolvedSrc, {
      status: 'SUCCESS',
      durationSec,
      totalKB: audit.totalKB,
      jsKB: audit.breakdownKB.JS,
      cssKB: audit.breakdownKB.CSS,
      imagesKB: audit.breakdownKB.IMAGES,
      routes: audit.routes.length
    });

    sendLog(`\n[SUCCESS] Dry Run Complete in ${durationSec}s! (${audit.routes.length} routes, ${audit.totalMB} MB)`, 'success');
    sendStatus('ready', {
      previewUrl: `http://127.0.0.1:${activePreviewPort}`,
      previewMode: 'static',
      durationSec,
      detected,
      audit,
      smokeTest,
      seoA11y,
      securityHeaders,
      hygieneFindings: hygiene.findings,
      changedCount: sandboxState.buildHistory.changedFiles.length,
      preflightCount: preflightIssues.length,
      projectName: sandboxState.buildHistory.projectName,
      repoProfile: getRepoProfile(resolvedSrc, false)
    });
  } catch (err) {
    sandboxState.isBuilding = false;
    sandboxState.buildHistory.status = 'CRITICAL_ERROR';
    sendLog(`[CRITICAL ERROR] ${err.stack || err.message}`, 'error');
    // Fixed v1 ReferenceError bug: properly references sandboxState.buildHistory.logs
    sandboxState.buildHistory.compilerErrorBlocks = extractCompilerErrorBlocks(sandboxState.buildHistory.logs);
    sendStatus('error', { message: err.message });
  }
}

// ============================================================================
// 8. 1-CLICK DEPENDENCY CVE AUDIT & PRODUCTION .ZIP EXPORT
// ============================================================================

export function runDependencyAudit(repoDir) {
  return new Promise((resolve) => {
    const resolved = path.resolve(repoDir || sandboxState.currentSourceDir || '');
    if (!resolved || !fs.existsSync(path.join(resolved, 'package.json'))) {
      return resolve({ ok: false, error: 'No package.json found for dependency CVE scan.' });
    }
    const npmCliFile = resolveBundledNpmCli('npm');
    if (!npmCliFile) {
      return resolve({ ok: false, error: 'Bundled npm CLI not found next to Node.js executable.' });
    }
    execFile(
      process.execPath,
      [npmCliFile, 'audit', '--json'],
      { cwd: resolved, windowsHide: true, timeout: 45000, maxBuffer: 4 * 1024 * 1024, env: buildScrubbedChildEnv(), shell: false },
      (_err, stdout) => {
        const parsed = safeJsonParse(stdout);
        if (!parsed || !parsed.metadata) {
          return resolve({ ok: false, error: 'Unable to parse npm audit output (ensure lockfile exists & internet is reachable).' });
        }
        const vulns = parsed.metadata.vulnerabilities || {};
        const summary = {
          critical: Number(vulns.critical || 0),
          high: Number(vulns.high || 0),
          moderate: Number(vulns.moderate || 0),
          low: Number(vulns.low || 0),
          total: Number(vulns.total || 0),
          scannedAt: new Date().toISOString()
        };
        sandboxState.buildHistory.depAudit = summary;
        resolve({ ok: true, summary });
      }
    );
  });
}
export function exportDistZip() {
  return new Promise((resolve) => {
    const outDir = sandboxState.previewOutDir;
    if (!outDir || !fs.existsSync(outDir)) {
      return resolve({ ok: false, error: 'Run a static build first before exporting a production ZIP.' });
    }
    const { exportsDir } = sandboxState.getSandboxPathsFn(sandboxState.currentSourceDir);
    fs.mkdirSync(exportsDir, { recursive: true });
    const slug = (sandboxState.buildHistory.projectSlug || 'build').replace(/[^a-zA-Z0-9_-]/g, '_');
    const zipPath = path.join(exportsDir, `dist-${slug}-${Date.now()}.zip`);
    const ps = `Compress-Archive -Path (Join-Path $env:DIST_DIR '*') -DestinationPath $env:ZIP_OUT -Force`;
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', ps],
      { windowsHide: true, timeout: 60000, env: { ...process.env, DIST_DIR: outDir, ZIP_OUT: zipPath } },
      (err) => {
        if (err) return resolve({ ok: false, error: err.message });
        resolve({ ok: true, zipPath, fileName: path.basename(zipPath) });
      }
    );
  });
}

// ============================================================================
// 9. REDACTED DIAGNOSTIC .MD REPORT & AI-READY FIX PROMPT GENERATOR
// ============================================================================

export function generateMarkdownReport() {
  const h = sandboxState.buildHistory;
  const secrets = collectActiveSecretsForRedaction();
  const errorLines = h.logs.filter((l) => (l.type === 'stderr' || l.type === 'error') && !/^npm warn\b/i.test(l.text));
  const brokenCount = h.smokeTest ? h.smokeTest.brokenLinks.length : 0;
  const cfFailed = h.lastCloudflareDeployment && h.lastCloudflareDeployment.status === 'FAILED' ? 1 : 0;
  const totalIssues = errorLines.length + h.runtimeErrors.length + brokenCount + h.preflightIssues.length + cfFailed;
  const lines = [];

  lines.push(`# ⚡ ${STUDIO_NAME} v${STUDIO_VERSION} — Diagnostic Report`);
  lines.push(`> *Check it on localhost before it goes to cloud.* • Copyright (c) 2026 Dry Run Studio`);
  lines.push('');

  lines.push(`## 1. Priority Error & Security Summary (${totalIssues} Issue(s))`);
  if (totalIssues === 0 && h.status === 'SUCCESS') {
    lines.push(`✅ **ALL CHECKS PASSED:** Build succeeded (\`Exit Code 0\`), Pre-Flight Guard passed, Smoke Test passed (\`0\` broken links), and Live Preview recorded \`0\` runtime errors.`);
  } else {
    if (h.status !== 'SUCCESS' && h.status !== 'IDLE') {
      lines.push(`- ❌ **Build Status:** **${h.status}** (Exit Code: \`${h.exitCode}\`)`);
    }
    if (cfFailed) {
      lines.push(`- ❌ **Cloudflare Deployment Failed:** \`${h.lastCloudflareDeployment.projectName}\` (Stage: \`${h.lastCloudflareDeployment.failedStage}\`)`);
    }
    if (h.compilerErrorBlocks.length > 0) {
      lines.push(`### Compiler / Build Error Context`);
      h.compilerErrorBlocks.forEach((blk, idx) => {
        lines.push(`**Error Block #${idx + 1}:**`, '```text', redactSecrets(blk, secrets), '```');
      });
    }
    if (h.runtimeErrors.length > 0) {
      lines.push(`### Live Preview Runtime Exceptions & 404s (${h.runtimeErrors.length})`);
      h.runtimeErrors.forEach((re) => {
        lines.push(`- **[${re.ts}] \`${re.kind}\` on \`${re.route}\`:** ${redactSecrets(re.message, secrets)}`);
      });
    }
    if (brokenCount > 0) {
      lines.push(`### Broken Static Asset Links (${brokenCount})`);
      h.smokeTest.brokenLinks.forEach((bl) => lines.push(`- Page \`${bl.page}\` -> Missing \`${bl.missingRef}\``));
    }
    if (h.preflightIssues.length > 0) {
      lines.push(`### Pre-Flight Security Alerts (${h.preflightIssues.length})`);
      h.preflightIssues.forEach((pi) => lines.push(`- **[${pi.severity}]** ${pi.rule} in \`${pi.file}:${pi.line}\``));
    }
  }
  lines.push('');

  lines.push(`## 2. Build Metadata & Quality Scores`);
  lines.push(`| Property | Value |`, `| :--- | :--- |`);
  lines.push(`| **Project** | \`${h.projectName || 'Unknown'}\` (${h.framework} / ${h.runMode}) |`);
  lines.push(`| **Node.js Runtime** | \`${process.version}\` (${process.platform} ${process.arch}) |`);
  lines.push(`| **Duration / Status** | ${h.durationSec}s — **${h.status}** |`);
  if (h.audit) lines.push(`| **Bundle Size** | \`${h.audit.totalMB} MB\` across \`${h.audit.fileCount}\` files (\`${h.audit.routes.length}\` routes) |`);
  if (h.seoA11y) lines.push(`| **SEO & WCAG Score** | **${h.seoA11y.score}/100** (${h.seoA11y.issues.length} notice(s)) |`);
  if (h.securityHeaders) lines.push(`| **HTTP Security Headers** | **Grade ${h.securityHeaders.grade}** (${h.securityHeaders.score}/100) |`);
  lines.push('');

  lines.push(`## 3. Complete Session Log (${h.logs.length} lines, Secret-Redacted)`);
  lines.push('```text');
  h.logs.forEach((l) => lines.push(`[${l.ts}] [${l.channel.toUpperCase()}] ${redactSecrets(l.text, secrets)}`));
  lines.push('```');
  return lines.join('\n');
}

export function generateAiFixPrompt() {
  const h = sandboxState.buildHistory;
  const secrets = collectActiveSecretsForRedaction();
  const lines = [
    `I am debugging a local build/preview issue in **${h.projectName || 'my web project'}** (${h.framework}, mode: ${h.runMode}) using Dry Run Studio v${STUDIO_VERSION}.`,
    `Please diagnose the root cause and provide exact code fixes for the issues below:`,
    ''
  ];

  if (h.compilerErrorBlocks.length > 0) {
    lines.push('## Compiler Errors', '```text', redactSecrets(h.compilerErrorBlocks.slice(0, 4).join('\n---\n'), secrets), '```', '');
  }
  if (h.runtimeErrors.length > 0) {
    lines.push('## Browser Runtime / 404 Errors');
    h.runtimeErrors.slice(0, 15).forEach((re) => lines.push(`- \`${re.kind}\` (${re.route}): ${redactSecrets(re.message, secrets)}`));
    lines.push('');
  }
  if (h.smokeTest?.brokenLinks?.length > 0) {
    lines.push('## Broken Local Links');
    h.smokeTest.brokenLinks.slice(0, 15).forEach((bl) => lines.push(`- ${bl.page} -> missing ${bl.missingRef}`));
    lines.push('');
  }
  if (h.preflightIssues.length > 0) {
    lines.push('## Pre-Flight Security Alerts');
    h.preflightIssues.forEach((p) => lines.push(`- [${p.severity}] ${p.rule} at ${p.file}:${p.line}`));
    lines.push('');
  }
  if (h.changedFiles.length > 0) {
    lines.push('## Recently Modified Files (Rolling Baseline Diff)');
    h.changedFiles.slice(0, 10).forEach((c) => lines.push(`- ${c.status}: \`${c.file}\``));
    lines.push('');
  }
  return lines.join('\n');
}

// ============================================================================
// 10. SHELL-FREE WINDOWS MODERN FOLDER PICKER & SHORTCUT CREATOR
// ============================================================================

export function openModernWindowsFolderPicker(initialDir, dialogTitle = 'Select Folder', fallbackRoot = process.cwd()) {
  return new Promise((resolve) => {
    const startDir = initialDir && fs.existsSync(initialDir) ? initialDir : fallbackRoot;
    const psScript = `
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

[ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
internal class FileOpenDialogInternal {}

[ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IFileOpenDialog {
    [PreserveSig] int Show([In] IntPtr parent);
    void SetFileTypes(); void SetFileTypeIndex(); void GetFileTypeIndex();
    void Advise(); void Unadvise();
    void SetOptions([In] uint fos); void GetOptions();
    void SetDefaultFolder([In, MarshalAs(UnmanagedType.Interface)] IShellItem psi);
    void SetFolder([In, MarshalAs(UnmanagedType.Interface)] IShellItem psi);
    void GetFolder(); void GetCurrentSelection(); void SetFileName(); void GetFileName();
    void SetTitle([In, MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
    void SetOkButtonLabel([In, MarshalAs(UnmanagedType.LPWStr)] string pszText);
    void SetFileNameLabel();
    void GetResult([MarshalAs(UnmanagedType.Interface)] out IShellItem ppsi);
}

[ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IShellItem {
    void BindToHandler(); void GetParent();
    void GetDisplayName([In] uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
}

public class ModernFolderPicker {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    private static extern void SHCreateItemFromParsingName(
        [In] string pszPath, [In] IntPtr pbc,
        [In, MarshalAs(UnmanagedType.LPStruct)] Guid riid,
        [Out, MarshalAs(UnmanagedType.Interface)] out IShellItem ppv);

    public static string Pick(string startPath, string titleText) {
        IFileOpenDialog dialog = (IFileOpenDialog)new FileOpenDialogInternal();
        dialog.SetOptions(0x20 | 0x40);
        dialog.SetTitle(titleText);
        dialog.SetOkButtonLabel("Select Folder");
        try {
            IShellItem startItem;
            SHCreateItemFromParsingName(startPath, IntPtr.Zero, typeof(IShellItem).GUID, out startItem);
            dialog.SetFolder(startItem);
        } catch {}
        int hr = dialog.Show(IntPtr.Zero);
        if (hr != 0) return "";
        IShellItem resultItem;
        dialog.GetResult(out resultItem);
        string selectedPath;
        resultItem.GetDisplayName(0x80058000, out selectedPath);
        return selectedPath;
    }
}
"@
[ModernFolderPicker]::Pick($env:PICK_INIT, $env:PICK_TITLE)
`;
    const encoded = Buffer.from(psScript, 'utf16le').toString('base64');
    execFile(
      'powershell.exe',
      ['-NoProfile', '-Sta', '-EncodedCommand', encoded],
      {
        encoding: 'utf-8',
        windowsHide: true,
        env: { ...process.env, PICK_INIT: startDir, PICK_TITLE: String(dialogTitle || 'Select Folder').slice(0, 80) }
      },
      (err, stdout) => {
        if (err) return resolve('');
        resolve((stdout || '').trim());
      }
    );
  });
}

function findDotNetCscExe() {
  const winDir = process.env.WINDIR || 'C:\\Windows';
  const candidates = [
    path.join(winDir, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'),
    path.join(winDir, 'Microsoft.NET', 'Framework', 'v4.0.30319', 'csc.exe')
  ];
  return candidates.find((p) => fs.existsSync(p)) || '';
}

export function getWindowsShortcutsStatus() {
  const exePath = path.join(APPDATA_DIR, "DryRunStudio.exe");
  const startMenuDir = path.join(process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming"), "Microsoft", "Windows", "Start Menu", "Programs");
  const startMenuLnk = path.join(startMenuDir, "Dry Run Studio.lnk");
  const desktopDirs = [
    process.env.OneDrive ? path.join(process.env.OneDrive, "Desktop") : "",
    process.env.OneDriveConsumer ? path.join(process.env.OneDriveConsumer, "Desktop") : "",
    path.join(os.homedir(), "Desktop")
  ].filter(Boolean);
  const foundDesktop = desktopDirs.map((d) => path.join(d, "Dry Run Studio.lnk")).find((p) => fs.existsSync(p)) || path.join(os.homedir(), "Desktop", "Dry Run Studio.lnk");
  return {
    exeLauncherPath: exePath,
    exeLauncherExists: fs.existsSync(exePath),
    desktopLnkPath: foundDesktop,
    desktopExists: fs.existsSync(foundDesktop),
    startMenuLnkPath: startMenuLnk,
    startMenuExists: fs.existsSync(startMenuLnk)
  };
}

export function revealShortcutInExplorer(which = "startmenu") {
  if (process.platform !== "win32") return { ok: false, error: "Explorer reveal is Windows-only." };
  const st = getWindowsShortcutsStatus();
  let target = which === "desktop" ? st.desktopLnkPath : st.startMenuLnkPath;
  if (!fs.existsSync(target)) {
    target = st.startMenuExists ? st.startMenuLnkPath : (st.desktopExists ? st.desktopLnkPath : (st.exeLauncherExists ? st.exeLauncherPath : ""));
  }
  if (!target || !fs.existsSync(target)) {
    return { ok: false, error: "Create Desktop or Start Menu shortcuts first before opening in Explorer." };
  }
  try {
    const proc = spawn("explorer.exe", ["/select," + path.resolve(target)], { detached: true, stdio: "ignore", shell: false });
    proc.unref();
    return { ok: true, revealedPath: path.resolve(target) };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export function ensureNativeExeLauncher({ appDir, fallbackBatPath = "", iconPath = "" }) {
  if (process.platform !== "win32") return { ok: false, exePath: "" };
  const resolvedAppDir = path.resolve(appDir);
  const serverMjs = path.join(resolvedAppDir, "src", "server.mjs");
  const resolvedBat = fallbackBatPath ? path.resolve(fallbackBatPath) : path.join(resolvedAppDir, "Launch-Studio.bat");
  const defaultIco = path.join(resolvedAppDir, "assets", "dryrun-logo.ico");
  const resolvedIco = (iconPath && fs.existsSync(iconPath))
    ? path.resolve(iconPath)
    : (fs.existsSync(defaultIco) ? defaultIco : "");

  fs.mkdirSync(APPDATA_DIR, { recursive: true });
  const targetCfg = path.join(APPDATA_DIR, "launcher-target.txt");
  fs.writeFileSync(targetCfg, [resolvedAppDir, serverMjs, resolvedBat].join("\r\n") + "\r\n", "utf8");

  const exePath = path.join(APPDATA_DIR, "DryRunStudio.exe");
  const csc = findDotNetCscExe();
  if (!csc) return { ok: false, exePath: "", iconPath: resolvedIco, error: "csc.exe not found" };

  const csPath = path.join(APPDATA_DIR, "_launcher_stub.cs");
  const tmpExe = path.join(APPDATA_DIR, "DryRunStudio.tmp.exe");
  const csLines = [
    "using System;",
    "using System.Diagnostics;",
    "using System.IO;",
    "using System.Windows.Forms;",
    "static class DryRunLauncher {",
    "  static string FindNode() {",
    "    string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);",
    "    string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);",
    "    string[] cands = new string[] {",
    "      Path.Combine(pf, \"nodejs\", \"node.exe\"),",
    "      Path.Combine(la, \"Programs\", \"nodejs\", \"node.exe\"),",
    "      Path.Combine(\"C:\" + Path.DirectorySeparatorChar, \"Program Files\", \"nodejs\", \"node.exe\")",
    "    };",
    "    foreach (string c in cands) { if (!string.IsNullOrEmpty(c) && File.Exists(c)) return c; }",
    "    string pathEnv = Environment.GetEnvironmentVariable(\"PATH\") ?? \"\";",
    "    foreach (string dir in pathEnv.Split((char)59)) {",
    "      try { string p = Path.Combine(dir.Trim(), \"node.exe\"); if (File.Exists(p)) return p; } catch {}",
    "    }",
    "    return \"\";",
    "  }",
    "  [STAThread]",
    "  static void Main(string[] args) {",
    "    try {",
    "      string appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), \"DryRunStudio\");",
    "      string cfg = Path.Combine(appData, \"launcher-target.txt\");",
    "      if (!File.Exists(cfg)) { MessageBox.Show(\"Dry Run Studio launcher config not found. Run Launch-Studio.bat once to register.\", \"Dry Run Studio\", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }",
    "      string[] lines = File.ReadAllLines(cfg);",
    "      string appDir = lines.Length > 0 ? lines[0].Trim() : \"\";",
    "      string srvPath = lines.Length > 1 ? lines[1].Trim() : Path.Combine(appDir, \"src\", \"server.mjs\");",
    "      string batPath = lines.Length > 2 ? lines[2].Trim() : Path.Combine(appDir, \"Launch-Studio.bat\");",
    "      string nodeExe = FindNode();",
    "      if (string.IsNullOrEmpty(nodeExe)) {",
    "        if (File.Exists(batPath)) { Process.Start(new ProcessStartInfo(batPath) { WorkingDirectory = appDir, UseShellExecute = true }); }",
    "        else { MessageBox.Show(\"Node.js LTS is required. Please install Node.js from https://nodejs.org/\", \"Dry Run Studio\", MessageBoxButtons.OK, MessageBoxIcon.Error); }",
    "        return;",
    "      }",
    "      if (!File.Exists(srvPath)) { MessageBox.Show(\"Missing server.mjs at: \" + srvPath + Environment.NewLine + \"Run Launch-Studio.bat from your Dry Run Studio folder to refresh.\", \"Dry Run Studio\", MessageBoxButtons.OK, MessageBoxIcon.Error); return; }",
    "      string q = new string((char)34, 1);",
    "      ProcessStartInfo psi = new ProcessStartInfo();",
    "      psi.FileName = nodeExe;",
    "      psi.Arguments = q + srvPath + q + \" \" + q + appDir + q + \" \" + q + batPath + q;",
    "      psi.WorkingDirectory = appDir;",
    "      psi.UseShellExecute = false;",
    "      psi.CreateNoWindow = true;",
    "      psi.WindowStyle = ProcessWindowStyle.Hidden;",
    "      Process.Start(psi);",
    "    } catch (Exception ex) {",
    "      MessageBox.Show(\"Failed to start Dry Run Studio: \" + ex.Message, \"Dry Run Studio\", MessageBoxButtons.OK, MessageBoxIcon.Error);",
    "    }",
    "  }",
    "}"
  ];

  const tryCompile = (icoArg) => {
    const args = ["/nologo", "/target:winexe", "/optimize+", "/r:System.Windows.Forms.dll", "/out:" + tmpExe];
    if (icoArg) args.push("/win32icon:" + icoArg);
    args.push(csPath);
    execFileSync(csc, args, { windowsHide: true, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000 });
  };

  let compileErr = "";
  try {
    fs.writeFileSync(csPath, csLines.join("\r\n"), "utf8");
    let compiled = false;
    if (resolvedIco) {
      try { tryCompile(resolvedIco); compiled = true; } catch (e1) {
        compileErr = String(e1.stdout || e1.stderr || e1.message || "").trim();
      }
    }
    if (!compiled) {
      try { tryCompile(""); compiled = true; } catch (e2) {
        compileErr = String(e2.stdout || e2.stderr || e2.message || "").trim();
      }
    }
    if (compiled && fs.existsSync(tmpExe)) {
      try {
        if (fs.existsSync(exePath)) fs.unlinkSync(exePath);
        fs.renameSync(tmpExe, exePath);
      } catch {
        try { fs.unlinkSync(tmpExe); } catch {}
      }
    }
  } finally {
    try { fs.unlinkSync(csPath); } catch {}
    try { fs.unlinkSync(tmpExe); } catch {}
  }
  const ok = fs.existsSync(exePath);
  return { ok, exePath: ok ? exePath : "", iconPath: resolvedIco, compileWarning: compileErr };
}

export function createWindowsShortcuts({ targetBatPath, workingDir, iconPath = "", createDesktop = true, createStartMenu = true }) {
  return new Promise((resolve) => {
    const appDir = path.resolve(workingDir || (targetBatPath ? path.dirname(targetBatPath) : process.cwd()));
    const batPath = targetBatPath ? path.resolve(targetBatPath) : path.join(appDir, "Launch-Studio.bat");
    const built = ensureNativeExeLauncher({ appDir, fallbackBatPath: batPath, iconPath });

    const targetExe = built.ok && built.exePath ? built.exePath : process.execPath;
    const targetArgs = (built.ok && built.exePath)
      ? ""
      : `"${path.join(appDir, "src", "server.mjs")}" "${appDir}" "${batPath}"`;
    const winStyle = (built.ok && built.exePath) ? 1 : 7;
    const iconLoc = built.iconPath ? (built.iconPath + ",0") : ((built.ok && built.exePath) ? (built.exePath + ",0") : "shell32.dll,238");

    const ps = `
      $wsh = New-Object -ComObject WScript.Shell;
      $created = @();
      if ($env:MK_DESK -eq '1') {
        $desk = [Environment]::GetFolderPath('Desktop');
        $s = $wsh.CreateShortcut((Join-Path $desk 'Dry Run Studio.lnk'));
        $s.TargetPath = $env:SC_TARGET;
        if ($env:SC_ARGS) { $s.Arguments = $env:SC_ARGS };
        $s.WorkingDirectory = $env:SC_WORK;
        $s.WindowStyle = [int]$env:SC_STYLE;
        $s.Description = 'Dry Run Studio - Check it on localhost before it goes to cloud';
        $s.IconLocation = $env:SC_ICON;
        $s.Save();
        $created += 'Desktop';
      }
      if ($env:MK_START -eq '1') {
        $start = [Environment]::GetFolderPath('Programs');
        $s2 = $wsh.CreateShortcut((Join-Path $start 'Dry Run Studio.lnk'));
        $s2.TargetPath = $env:SC_TARGET;
        if ($env:SC_ARGS) { $s2.Arguments = $env:SC_ARGS };
        $s2.WorkingDirectory = $env:SC_WORK;
        $s2.WindowStyle = [int]$env:SC_STYLE;
        $s2.Description = 'Dry Run Studio - Check it on localhost before it goes to cloud';
        $s2.IconLocation = $env:SC_ICON;
        $s2.Save();
        $created += 'Start Menu';
      }
      Write-Output ($created -join ', ')
    `.replace(/\r?\n/g, " ");

    execFile(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", ps],
      {
        encoding: "utf-8",
        windowsHide: true,
        env: {
          ...process.env,
          SC_TARGET: targetExe,
          SC_ARGS: targetArgs,
          SC_WORK: appDir,
          SC_STYLE: String(winStyle),
          SC_ICON: iconLoc,
          MK_DESK: createDesktop ? "1" : "0",
          MK_START: createStartMenu ? "1" : "0"
        }
      },
      (err, stdout) => {
        if (err) return resolve({ ok: false, error: err.message });
        try { spawn("ie4uinit.exe", ["-show"], { windowsHide: true, stdio: "ignore", detached: true }).unref(); } catch {}
        resolve({ ok: true, created: (stdout || "").trim(), exeLauncher: targetExe, pinReady: true, shortcuts: getWindowsShortcutsStatus() });
      }
    );
  });
}
