// File: src/tunnel-engine.mjs
// Dry Run Studio v2.0.0 — Double-Encrypted Share Tunnel & LAN Sharing Engine
// Copyright (c) 2026 Dry Run Studio • MIT Open-Source License

import http from 'node:http';
import { tunnelMetrics, buildVisitorCookieHeader, extractVisitorId } from './tunnel-metrics.mjs';
let __lastMetricsPushAt = 0;
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn, execFile, execFileSync } from 'node:child_process';
import { generateQrSvg } from './qr-svg.mjs';
import { redactSecrets } from './crypto-vault.mjs';

const MAX_TRAFFIC_LOG = 250;
const MAX_AUTH_FAILURES = 5;
const MAX_TOTP_FAILURES = 3;
const LOCKOUT_MS = 15 * 60 * 1000;

// ============================================================================
// STRICT HEAVY TOTP ENGINE (PBKDF2-SHA512 HYBRID KEY + 8-DIGIT HMAC-SHA256)
// ============================================================================
function deriveHeavyTotpSecret(keyword = '') {
  const autoKey = crypto.randomBytes(32);
  const kw = String(keyword || '').trim();
  const salt = Buffer.from(`dryrun-heavy-totp-v1:${kw}`, 'utf-8');
  const secretBuf = crypto.pbkdf2Sync(autoKey, salt, 100000, 32, 'sha512');
  autoKey.fill(0);
  return { secretBuf, hasKeyword: Boolean(kw) };
}

function computeHeavyTotp(secretBuf, stepSec = 60, digits = 8, counterOffset = 0) {
  const nowSec = Math.floor(Date.now() / 1000);
  const baseCounter = Math.floor(nowSec / stepSec);
  const counter = baseCounter + counterOffset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(Math.max(0, counter)));
  const hmac = crypto.createHmac('sha256', secretBuf).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff);
  const mod = 10 ** digits;
  const code = String(binCode % mod).padStart(digits, '0');
  const remainingSec = stepSec - (nowSec % stepSec);
  const expiresAtMs = (baseCounter + 1) * stepSec * 1000;
  return { code, counter, remainingSec, expiresAtMs, stepSec, digits };
}

function getLiveHeavyTotp() {
  if (!tunnelState.totpEnabled || !Buffer.isBuffer(tunnelState._totpSecret)) return null;
  return computeHeavyTotp(tunnelState._totpSecret, tunnelState.totpStepSec || 60, tunnelState.totpDigits || 8, 0);
}

function verifyHeavyTotpSubmission(rawInput) {
  if (!tunnelState.totpEnabled || !Buffer.isBuffer(tunnelState._totpSecret)) return { ok: false, reason: 'TOTP inactive' };
  const clean = String(rawInput || '').replace(/[\s-]+/g, '').trim();
  const stepSec = tunnelState.totpStepSec || 60;
  const digits = tunnelState.totpDigits || 8;
  if (!new RegExp('^\\d{' + digits + '}$').test(clean)) return { ok: false, reason: 'Invalid format' };
  const cur = computeHeavyTotp(tunnelState._totpSecret, stepSec, digits, 0);
  const candidates = [cur];
  // Allow 8-second boundary grace right after rotation for chat handoffs
  if (cur.remainingSec > stepSec - 8) {
    candidates.push(computeHeavyTotp(tunnelState._totpSecret, stepSec, digits, -1));
  }
  for (const cand of candidates) {
    if (timingSafeCompareStr(clean, cand.code)) {
      const burnKey = `${cand.counter}:${cand.code}`;
      if (tunnelState._totpUsed.has(burnKey)) {
        return { ok: false, reason: 'This rotating PIN was already used. Ask the host for the next code.' };
      }
      tunnelState._totpUsed.add(burnKey);
      if (tunnelState._totpUsed.size > 64) {
        const first = tunnelState._totpUsed.values().next().value;
        if (first) tunnelState._totpUsed.delete(first);
      }
      return { ok: true, reason: 'Strict Heavy TOTP verified (single-use burned)' };
    }
  }
  return { ok: false, reason: 'Incorrect or expired rotating PIN.' };
}

function scheduleNextTotpBroadcast() {
  if (tunnelState.totpTimer) { clearTimeout(tunnelState.totpTimer); tunnelState.totpTimer = null; }
  if (!tunnelState.active || !tunnelState.totpEnabled || !Buffer.isBuffer(tunnelState._totpSecret)) return;
  const live = getLiveHeavyTotp();
  if (!live) return;
  tunnelState.pinCode = live.code;
  const delayMs = Math.max(500, (live.expiresAtMs - Date.now()) + 150);
  tunnelState.totpTimer = setTimeout(() => {
    if (!tunnelState.active || !tunnelState.totpEnabled) return;
    const next = getLiveHeavyTotp();
    if (next) tunnelState.pinCode = next.code;
    onEventCallback('tunnel-status', getTunnelPublicStatus());
    scheduleNextTotpBroadcast();
  }, delayMs);
}

function detectLocalLanIpv4() {
  const ifaces = os.networkInterfaces();
  const preferred = [];
  const fallback = [];
  for (const [name, list] of Object.entries(ifaces || {})) {
    for (const addr of list || []) {
      if (!addr || addr.family !== 'IPv4' || addr.internal) continue;
      if (/^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(addr.address)) {
        if (/wi-?fi|wlan|ethernet/i.test(name) && !/vethernet|wsl|docker|virtual|vmware|vbox/i.test(name)) {
          preferred.push(addr.address);
        } else {
          fallback.push(addr.address);
        }
      }
    }
  }
  return preferred[0] || fallback[0] || '127.0.0.1';
}

function normalizeCustomDomainHost(raw) {
  const cleaned = String(raw || '').trim().replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split('#')[0].replace(/:\d+$/, '').toLowerCase();
  if (!cleaned || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(cleaned)) {
    return '';
  }
  return cleaned;
}

export const tunnelState = {
  active: false,
  mode: 'e2ee', // 'e2ee' | 'protected-https'
  provider: 'quick', // 'quick' | 'named' | 'lan' | 'custom-byo'
  shareMode: 'cloudflare-free', // 'cloudflare-free' | 'cloudflare-named' | 'lan' | 'custom-byo'
  byoLocalTarget: '',
  totpEnabled: false,
  totpDigits: 8,
  totpStepSec: 60,
  totpHasKeyword: false,
  totpTimer: null,
  _totpSecret: null,
  _totpUsed: new Set(),
  publicUrl: '',
  shareUrlWithFragment: '',
  qrSvg: '',
  pinRequired: false,
  pinCode: '',
  allowedMail: '',
  postQuantumActive: false,
  ndaWatermark: false,
  expiresAtMs: 0,
  maxViews: 0,
  viewCount: 0,
  upstreamPort: 0,
  proxyPort: 0,
  proxyServer: null,
  cloudflaredProc: null,
  expiryTimer: null,
  revoked: false,
  _aesKey: null,
  _hmacSecret: null,
  _pinSalt: null,
  _sessionId: '',
  failedAttempts: new Map(), // ip -> { count, lockedUntil }
  trafficLog: [],
  lan: {
    active: false,
    url: '',
    qrSvg: '',
    pinCode: '',
    proxyServer: null,
    port: 0
  }
};

let onLogCallback = () => {};
let onEventCallback = () => {};

export function initTunnelCallbacks({ onLog, onEvent }) {
  if (typeof onLog === 'function') onLogCallback = onLog;
  if (typeof onEvent === 'function') onEventCallback = onEvent;
}

function logTunnel(msg, type = 'info') {
  onLogCallback(redactSecrets(msg, [tunnelState.pinCode, getLiveHeavyTotp()?.code || ''].filter(Boolean)), type, 'tunnel');
}

function recordTraffic(entry) {
  const item = {
    ts: new Date().toLocaleTimeString('en-IN', { hour12: false }),
    ...entry
  };
  tunnelState.trafficLog.push(item);
  if (tunnelState.trafficLog.length > MAX_TRAFFIC_LOG) {
    tunnelState.trafficLog.shift();
  }
  onEventCallback('tunnel-traffic', item);
}

// ============================================================================
// 1. CLOUDFLARED BINARY DISCOVERY, VERSION & AUTHENTICODE VERIFICATION
// ============================================================================

function parseCloudflaredVersion(verOutput) {
  const m = String(verOutput || '').match(/(\d{4})\.(\d+)\.(\d+)/);
  if (!m) return { raw: verOutput.trim(), year: 0, month: 0, patch: 0 };
  return {
    raw: `${m[1]}.${m[2]}.${m[3]}`,
    year: Number(m[1]),
    month: Number(m[2]),
    patch: Number(m[3])
  };
}

function versionAtLeast(v, year, month, patch) {
  if (v.year !== year) return v.year > year;
  if (v.month !== month) return v.month > month;
  return v.patch >= patch;
}

function findCloudflaredExe() {
  const candidates = [
    path.join(process.env.ProgramFiles || 'C:\\Program Files', 'cloudflared', 'cloudflared.exe'),
    path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'cloudflared', 'cloudflared.exe'),
    path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Links', 'cloudflared.exe')
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  try {
    const out = execFileSync('where.exe', ['cloudflared'], { encoding: 'utf-8', windowsHide: true, timeout: 4000 });
    const first = out.split(/\r?\n/).map((l) => l.trim()).find((l) => l && fs.existsSync(l));
    if (first) return first;
  } catch {}
  return '';
}

function verifyAuthenticodeAndSha256(exePath) {
  const hash = crypto.createHash('sha256').update(fs.readFileSync(exePath)).digest('hex');
  if (process.platform !== 'win32') {
    return { sha256: hash, signed: false, signer: 'non-windows' };
  }
  try {
    const ps = `$sig = Get-AuthenticodeSignature -LiteralPath $env:CF_EXE; [PSCustomObject]@{ status = $sig.Status.ToString(); subject = ($sig.SignerCertificate.Subject) } | ConvertTo-Json -Compress`;
    const out = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', ps],
      { encoding: 'utf-8', windowsHide: true, timeout: 8000, env: { ...process.env, CF_EXE: exePath } }
    ).trim();
    const parsed = JSON.parse(out || '{}');
    const isCloudflare = /cloudflare/i.test(String(parsed.subject || ''));
    return {
      sha256: hash,
      signed: parsed.status === 'Valid',
      trustedSigner: parsed.status === 'Valid' && isCloudflare,
      status: parsed.status || 'Unknown',
      signer: parsed.subject || ''
    };
  } catch {
    return { sha256: hash, signed: false, trustedSigner: false, status: 'CheckFailed', signer: '' };
  }
}

export async function checkCloudflaredStatus() {
  const exe = findCloudflaredExe();
  if (!exe) {
    return {
      installed: false,
      exe: '',
      version: '',
      supportsAllowedMail: false,
      supportsPostQuantum: false,
      verified: false
    };
  }

  return new Promise((resolve) => {
    execFile(exe, ['--version'], { encoding: 'utf-8', windowsHide: true, timeout: 5000 }, (err, stdout) => {
      if (err) {
        return resolve({ installed: false, exe, version: '', error: err.message });
      }
      const ver = parseCloudflaredVersion(stdout);
      const sig = verifyAuthenticodeAndSha256(exe);
      resolve({
        installed: true,
        exe,
        version: ver.raw,
        supportsAllowedMail: versionAtLeast(ver, 2026, 9, 2),
        supportsPostQuantum: versionAtLeast(ver, 2026, 12, 2),
        verified: sig.signed,
        trustedSigner: sig.trustedSigner,
        sha256: sig.sha256,
        signer: sig.signer
      });
    });
  });
}

export function installOrUpgradeCloudflared() {
  return new Promise((resolve) => {
    logTunnel('[TUNNEL SETUP] Installing / upgrading official Cloudflare cloudflared via winget...', 'cmd');
    const proc = spawn(
      'winget.exe',
      ['install', '--id', 'Cloudflare.cloudflared', '-e', '--source', 'winget', '--accept-package-agreements', '--accept-source-agreements'],
      { shell: false, windowsHide: true }
    );
    proc.stdout.on('data', (c) => c.toString().split(/\r?\n/).forEach((l) => l.trim() && logTunnel(l, 'stdout')));
    proc.stderr.on('data', (c) => c.toString().split(/\r?\n/).forEach((l) => l.trim() && logTunnel(l, 'stderr')));
    proc.on('error', (err) => {
      logTunnel(`[TUNNEL SETUP ERROR] ${err.message}`, 'error');
      resolve({ ok: false, error: err.message });
    });
    proc.on('close', async (code) => {
      const status = await checkCloudflaredStatus();
      resolve({ ok: code === 0 || status.installed, status });
    });
  });
}

// ============================================================================
// 2. ANTI-SMUGGLING (CVE-2026-58044) & RATE-LIMIT / AUTH HELPERS
// ============================================================================

function hasSmugglingAnomaly(req) {
  let clCount = 0;
  let teCount = 0;
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const k = req.rawHeaders[i].toLowerCase();
    if (k === 'content-length') clCount++;
    if (k === 'transfer-encoding') teCount++;
  }
  if (clCount > 1) return 'Duplicate Content-Length header rejected';
  if (clCount > 0 && teCount > 0) return 'Ambiguous Content-Length + Transfer-Encoding rejected';
  if (req.rawHeaders.length > 128) return 'Excessive header count rejected';
  return '';
}

function getClientIp(req) {
  const cfIp = req.headers['cf-connecting-ip'];
  const xff = req.headers['x-forwarded-for'];
  const raw = Array.isArray(cfIp) ? cfIp[0] : (cfIp || (typeof xff === 'string' ? xff.split(',')[0] : '') || req.socket.remoteAddress || 'unknown');
  return String(raw).trim();
}

function maskIpForDisplay(ip) {
  const clean = String(ip || '').replace(/^::ffff:/, '');
  if (clean.includes('.')) {
    const parts = clean.split('.');
    return `${parts[0]}.${parts[1]}.***.${parts[3]}`;
  }
  return clean.slice(0, 10) + '***';
}

function isIpLockedOut(ip) {
  const rec = tunnelState.failedAttempts.get(ip);
  if (!rec) return false;
  if (rec.lockedUntil && Date.now() < rec.lockedUntil) return true;
  if (rec.lockedUntil && Date.now() >= rec.lockedUntil) {
    tunnelState.failedAttempts.delete(ip);
  }
  return false;
}

function recordAuthFailure(ip) {
  const rec = tunnelState.failedAttempts.get(ip) || { count: 0, lockedUntil: 0 };
  rec.count++;
  if (rec.count >= MAX_AUTH_FAILURES) {
    rec.lockedUntil = Date.now() + LOCKOUT_MS;
    logTunnel(`[SECURITY] IP ${maskIpForDisplay(ip)} locked out for 15 minutes after ${rec.count} failed PIN attempts.`, 'error');
  }
  tunnelState.failedAttempts.set(ip, rec);
}

function signSessionCookie(sessionId, hmacSecret) {
  const payload = `${sessionId}.${Date.now()}`;
  const sig = crypto.createHmac('sha256', hmacSecret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionCookie(cookieHeader, expectedSessionId, hmacSecret) {
  if (!cookieHeader || !hmacSecret) return false;
  const cookies = String(cookieHeader).split(';');
  for (const c of cookies) {
    const idx = c.indexOf('=');
    if (idx === -1) continue;
    const k = c.slice(0, idx).trim();
    if (k !== '__dryrun_tun') continue;
    const val = c.slice(idx + 1).trim();
    const parts = val.split('.');
    if (parts.length !== 3) return false;
    const [sid, ts, sig] = parts;
    if (sid !== expectedSessionId) return false;
    const expectedSig = crypto.createHmac('sha256', hmacSecret).update(`${sid}.${ts}`).digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expectedSig);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return true;
  }
  return false;
}

function timingSafeCompareStr(aStr, bStr) {
  const a = Buffer.from(String(aStr || ''), 'utf-8');
  const b = Buffer.from(String(bStr || ''), 'utf-8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function securityHeadersForTunnel(extra = {}) {
  return {
    'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    ...extra
  };
}

function buildWatermarkSnippet(expiresAtMs) {
  const expText = expiresAtMs
    ? new Date(expiresAtMs).toLocaleTimeString('en-IN', { hour12: false })
    : 'Session';
  return `<div style="position:fixed;bottom:10px;right:12px;z-index:2147483647;pointer-events:none;font:700 11px/1.2 system-ui,sans-serif;padding:5px 10px;border-radius:999px;background:rgba(12,11,10,0.72);color:#FFB77C;border:1px solid rgba(255,107,43,0.45);backdrop-filter:blur(4px);letter-spacing:0.04em;">CONFIDENTIAL PREVIEW • Expires ${expText}</div>`;
}

// ============================================================================
// 3. ZERO-KNOWLEDGE E2EE PROTOCOL (AES-256-GCM + #FRAGMENT KEY + SERVICE WORKER)
// ============================================================================

function deriveE2eeAesKey(rawKeyB64Url, pinCode, pinSaltBuf) {
  if (!pinCode) {
    return Buffer.from(rawKeyB64Url, 'base64url');
  }
  return crypto.pbkdf2Sync(
    Buffer.from(`${rawKeyB64Url}:${pinCode}`, 'utf-8'),
    pinSaltBuf,
    150000,
    32,
    'sha256'
  );
}

function encryptE2eePayload(plainBuf, aesKeyBuf, aadStr) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKeyBuf, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf-8'));
  const enc = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  // Wire format: [12-byte IV][Ciphertext][16-byte AuthTag] (matches Web Crypto AES-GCM directly)
  return Buffer.concat([iv, enc, tag]);
}

function buildE2eeServiceWorkerJs() {
  return `'use strict';
let AES_KEY = null;
let ACTIVE = false;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

async function importSessionKey(keyB64Url, pin, saltB64) {
  const norm = keyB64Url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = norm + '='.repeat((4 - (norm.length % 4)) % 4);
  if (!pin) {
    const raw = Uint8Array.from(atob(pad), c => c.charCodeAt(0));
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
  }
  const saltBytes = Uint8Array.from(atob(saltB64), c => c.charCodeAt(0));
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(keyB64Url + ':' + pin),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations: 150000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

async function decryptEnvelope(buf, aadStr) {
  const bytes = new Uint8Array(buf);
  const iv = bytes.slice(0, 12);
  const cipherAndTag = bytes.slice(12);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aadStr) },
    AES_KEY,
    cipherAndTag
  );
  return plainBuf;
}

self.addEventListener('message', async (ev) => {
  const port = ev.ports && ev.ports[0];
  const msg = ev.data || {};
  if (msg.type === 'SET_KEY') {
    try {
      AES_KEY = await importSessionKey(msg.keyB64Url, msg.pin || '', msg.saltB64 || '');
      const vr = await fetch('/__dryrun_verify', { cache: 'no-store' });
      if (!vr.ok) throw new Error('Tunnel session expired or revoked.');
      const encBuf = await vr.arrayBuffer();
      const plain = await decryptEnvelope(encBuf, 'VERIFY:DRYRUN_E2EE');
      const txt = new TextDecoder().decode(plain);
      if (txt !== 'DRYRUN_E2EE_OK') throw new Error('Key verification failed.');
      ACTIVE = true;
      if (port) port.postMessage({ ok: true });
    } catch (err) {
      AES_KEY = null;
      ACTIVE = false;
      if (port) port.postMessage({ ok: false, error: 'Incorrect PIN or invalid decryption key.' });
    }
  } else if (msg.type === 'WIPE_KEY') {
    AES_KEY = null;
    ACTIVE = false;
    if (port) port.postMessage({ ok: true });
  }
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/__dryrun_')) return;
  if (!ACTIVE || !AES_KEY || event.request.method !== 'GET') return;

  event.respondWith((async () => {
    const reqPath = url.pathname + url.search;
    const resp = await fetch('/__dryrun_e2ee?p=' + encodeURIComponent(reqPath), { cache: 'no-store' });
    if (resp.status === 410) {
      AES_KEY = null;
      ACTIVE = false;
      return new Response('<!doctype html><body style="background:#0C0B0A;color:#F7F3EE;font-family:system-ui;display:grid;place-items:center;height:100vh"><h2>🔒 Preview Session Revoked or Expired</h2></body>', {
        status: 410,
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      });
    }
    const ct = resp.headers.get('X-DryRun-Content-Type') || 'application/octet-stream';
    const origStatus = Number(resp.headers.get('X-DryRun-Status') || resp.status);
    const encBuf = await resp.arrayBuffer();
    if (!encBuf.byteLength) return new Response('', { status: origStatus });
    try {
      const plain = await decryptEnvelope(encBuf, 'GET:' + reqPath);
      return new Response(plain, {
        status: origStatus,
        headers: { 'Content-Type': ct, 'Cache-Control': 'no-store' }
      });
    } catch {
      return new Response('E2EE integrity verification failed.', { status: 403 });
    }
  })());
});
`;
}

function buildE2eeBootstrapHtml({ pinRequired, saltB64 }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width,initial-scale=1.0" />
<meta name="robots" content="noindex,nofollow,noarchive" />
<title>Dry Run Studio — Zero-Knowledge Encrypted Preview</title>
<style>
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:#0C0B0A; color:#F7F3EE; font-family:system-ui,-apple-system,sans-serif; }
  .box { width:min(420px,92vw); background:#161412; border:1px solid #2E2925; border-radius:16px; padding:26px; text-align:center; box-shadow:0 24px 60px rgba(0,0,0,0.6); }
  .pill { display:inline-block; padding:4px 10px; border-radius:999px; font-size:11px; font-weight:800; background:rgba(18,184,134,0.16); color:#38D9A9; border:1px solid rgba(18,184,134,0.4); margin-bottom:12px; }
  h1 { font-size:1.15rem; margin:0 0 8px; }
  p { font-size:0.84rem; color:#9E9488; line-height:1.5; margin:0 0 18px; }
  input { width:100%; box-sizing:border-box; padding:11px 14px; border-radius:10px; border:1.5px solid #2E2925; background:#0B0A09; color:#F7F3EE; font:700 1rem Consolas,monospace; text-align:center; letter-spacing:0.2em; margin-bottom:12px; }
  button { width:100%; padding:11px; border-radius:10px; border:none; background:linear-gradient(135deg,#FF6B2B,#E8590C); color:#fff; font-weight:800; font-size:0.9rem; cursor:pointer; }
  .err { color:#FF8787; font-size:0.8rem; margin-top:10px; min-height:18px; }
</style>
</head>
<body>
  <div class="box">
    <div class="pill">🔒 AES-256-GCM ZERO-KNOWLEDGE E2EE</div>
    <h1>Encrypted Localhost Preview</h1>
    <p id="msg">Decrypting preview locally inside your browser. The relay never sees your key.</p>
    <form id="pin-form" style="display:${pinRequired ? 'block' : 'none'}">
      <input id="pin-input" type="password" inputmode="numeric" autocomplete="one-time-code" placeholder="Enter 6-Digit PIN" required />
      <button type="submit" id="unlock-btn">Unlock &amp; Decrypt Preview</button>
    </form>
    <div class="err" id="err"></div>
  </div>
  <script>
    const PIN_REQUIRED = ${pinRequired ? 'true' : 'false'};
    const SALT_B64 = ${JSON.stringify(saltB64 || '')};
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const keyB64Url = hashParams.get('k') || '';
    const errEl = document.getElementById('err');
    const msgEl = document.getElementById('msg');

    async function unlock(pinVal) {
      errEl.textContent = '';
      if (!keyB64Url) {
        errEl.textContent = 'Missing #k= decryption fragment in URL. Ask the sender for the full link.';
        return;
      }
      if (!('serviceWorker' in navigator) || !window.crypto || !window.crypto.subtle) {
        errEl.textContent = 'Web Crypto / Service Worker requires HTTPS in a modern browser.';
        return;
      }
      try {
        const reg = await navigator.serviceWorker.register('/__dryrun_sw.js', { scope: '/' });
        await navigator.serviceWorker.ready;
        const sw = reg.active || navigator.serviceWorker.controller;
        const res = await new Promise((resolve) => {
          const ch = new MessageChannel();
          ch.port1.onmessage = (e) => resolve(e.data);
          sw.postMessage({ type: 'SET_KEY', keyB64Url, pin: pinVal || '', saltB64: SALT_B64 }, [ch.port2]);
        });
        if (!res.ok) {
          errEl.textContent = res.error || 'Decryption failed.';
          return;
        }
        // Scrub key fragment from browser URL bar & history before loading site
        try { history.replaceState(null, '', '/'); } catch {}
        window.location.reload();
      } catch (e) {
        errEl.textContent = e.message || 'Initialization failed.';
      }
    }

    if (PIN_REQUIRED) {
      document.getElementById('pin-form').addEventListener('submit', (e) => {
        e.preventDefault();
        unlock(document.getElementById('pin-input').value.trim());
      });
    } else {
      msgEl.textContent = 'Verifying AES-256-GCM session key and launching preview...';
      unlock('');
    }
  </script>
</body>
</html>`;
}

function buildPinGateHtml(errorMsg = '') {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width,initial-scale=1.0" />
<meta name="robots" content="noindex,nofollow,noarchive" />
<title>Dry Run Studio — Protected Preview Gate</title>
<style>
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:#0C0B0A; color:#F7F3EE; font-family:system-ui,-apple-system,sans-serif; }
  .box { width:min(400px,92vw); background:#161412; border:1px solid #2E2925; border-radius:16px; padding:26px; text-align:center; }
  .pill { display:inline-block; padding:4px 10px; border-radius:999px; font-size:11px; font-weight:800; background:rgba(255,107,43,0.16); color:#FF6B2B; border:1px solid rgba(255,107,43,0.4); margin-bottom:12px; }
  h1 { font-size:1.15rem; margin:0 0 8px; }
  p { font-size:0.84rem; color:#9E9488; margin:0 0 18px; }
  input { width:100%; box-sizing:border-box; padding:11px; border-radius:10px; border:1.5px solid #2E2925; background:#0B0A09; color:#F7F3EE; font:700 1rem Consolas,monospace; text-align:center; letter-spacing:0.2em; margin-bottom:12px; }
  button { width:100%; padding:11px; border-radius:10px; border:none; background:linear-gradient(135deg,#FF6B2B,#E8590C); color:#fff; font-weight:800; font-size:0.9rem; cursor:pointer; }
  .err { color:#FF8787; font-size:0.8rem; margin-top:10px; }
</style>
</head>
<body>
  <div class="box">
    <div class="pill">${tunnelState.totpEnabled ? '&#x1F510; STRICT HEAVY TOTP GATE (HOST-PC VERIFIED)' : '&#x1F6E1;&#xFE0F; PROTECTED LOCALHOST PREVIEW'}</div>
    <h1>${tunnelState.totpEnabled ? `Enter ${tunnelState.totpDigits || 8}-Digit Rotating PIN` : 'Enter Access PIN'}</h1>
    <p>${tunnelState.totpEnabled ? `Ask the host for the current ${tunnelState.totpDigits || 8}-digit code (rotates every ${tunnelState.totpStepSec || 60}s, single-use, 3-attempt lockout).` : 'This temporary preview link is PIN-protected by Dry Run Studio.'}</p>
    <form method="POST" action="/__dryrun_auth">
      <input name="pin" type="password" inputmode="numeric" autocomplete="one-time-code" placeholder="${tunnelState.totpEnabled ? `${tunnelState.totpDigits || 8}-Digit Rotating PIN` : '6-Digit PIN'}" required autofocus />
      <button type="submit">Unlock Preview</button>
    </form>
    ${errorMsg ? `<div class="err">${errorMsg}</div>` : ''}
  </div>
</body>
</html>`;
}

// ============================================================================
// 4. HARDENED LOCAL TUNNEL PROXY SERVER (E2EE + PROTECTED HTTPS + WEBSOCKETS)
// ============================================================================

function fetchFromLocalUpstream(upstreamPort, reqPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port: upstreamPort,
      path: reqPath,
      method: 'GET',
      headers: {
        'Host': `127.0.0.1:${upstreamPort}`,
        'Connection': 'close',
        'X-DryRun-External-Preview': '1' // Instructs preview server to strip local telemetry script
      },
      timeout: 15000
    }, (upRes) => {
      const chunks = [];
      upRes.on('data', (c) => chunks.push(c));
      upRes.on('end', () => {
        resolve({
          statusCode: upRes.statusCode || 200,
          headers: upRes.headers,
          body: Buffer.concat(chunks)
        });
      });
    });
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Upstream local preview timed out.'));
    });
    req.end();
  });
}

function startHardenedTunnelProxy({ upstreamPort, preferredPort = 0, bindHost = "127.0.0.1", expectedHostname = "", mode, pinRequired, pinCode, ndaWatermark, maxViews, expiresAtMs, aesKey, hmacSecret, pinSalt, sessionId }) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer({ maxHeaderSize: 16384 }, async (req, res) => {
      try { if (expectedHostname) { const reqHost = String(req.headers.host || '').trim().toLowerCase().split(':')[0]; if (reqHost !== expectedHostname) { res.writeHead(403, { 'Content-Type': 'text/plain' }); return res.end('403 Forbidden: Host header mismatch'); } } } catch {}
      const clientIp = getClientIp(req);
      const maskedIp = maskIpForDisplay(clientIp);

      // 1. Anti-smuggling guard (CVE-2026-58044)
      const smuggleErr = hasSmugglingAnomaly(req);
      if (smuggleErr) {
        recordTraffic({ ip: maskedIp, method: req.method, path: req.url, status: 400, note: smuggleErr });
        res.writeHead(400, { 'Connection': 'close', 'Content-Type': 'text/plain' });
        return res.end('400 Bad Request');
      }

      // 2. Revocation & Expiry & Max-Views Gate
      const expired = (expiresAtMs > 0 && Date.now() > expiresAtMs) || tunnelState.revoked;
      if (expired) {
        res.writeHead(410, {
          ...securityHeadersForTunnel(),
          'Clear-Site-Data': '"cache", "storage"',
          'Content-Type': 'text/plain; charset=utf-8'
        });
        return res.end('Session expired or revoked by host.');
      }

      const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');

      // Heartbeat endpoint for instant revocation checks
      if (parsedUrl.pathname === '/__dryrun_hb') {
        res.writeHead(200, securityHeadersForTunnel({ 'Content-Type': 'application/json' }));
        return res.end(JSON.stringify({ ok: true }));
      }

      // 3. ZERO-KNOWLEDGE E2EE MODE
      if (mode === 'e2ee') {
        if (parsedUrl.pathname === '/__dryrun_sw.js') {
          res.writeHead(200, securityHeadersForTunnel({
            'Content-Type': 'application/javascript; charset=utf-8',
            'Service-Worker-Allowed': '/'
          }));
          return res.end(buildE2eeServiceWorkerJs());
        }

        if (parsedUrl.pathname === '/__dryrun_verify') {
          if (isIpLockedOut(clientIp)) {
            res.writeHead(429, securityHeadersForTunnel({ 'Content-Type': 'text/plain' }));
            return res.end('Too many failed attempts. Try again later.');
          }
          const encVerify = encryptE2eePayload(Buffer.from('DRYRUN_E2EE_OK', 'utf-8'), aesKey, 'VERIFY:DRYRUN_E2EE');
          recordTraffic({ ip: maskedIp, method: 'GET', path: '/__dryrun_verify', status: 200, note: 'E2EE handshake' });
          res.writeHead(200, securityHeadersForTunnel({ 'Content-Type': 'application/octet-stream' }));
          return res.end(encVerify);
        }

        if (parsedUrl.pathname === '/__dryrun_e2ee') {
          const innerPath = parsedUrl.searchParams.get('p') || '/';
          if (maxViews > 0 && innerPath === '/' && tunnelState.viewCount >= maxViews) {
            res.writeHead(410, securityHeadersForTunnel({ 'Clear-Site-Data': '"cache", "storage"' }));
            return res.end('Max view limit reached.');
          }
          if (innerPath === '/') {
            tunnelState.viewCount++;
            onEventCallback('tunnel-status', getTunnelPublicStatus());
          }
          try {
            const upstream = await fetchFromLocalUpstream(upstreamPort, innerPath);
            let bodyBuf = upstream.body;
            const ct = String(upstream.headers['content-type'] || 'application/octet-stream');
            if (ndaWatermark && ct.includes('text/html')) {
              const htmlStr = bodyBuf.toString('utf-8');
              const wm = buildWatermarkSnippet(expiresAtMs);
              bodyBuf = Buffer.from(
                htmlStr.includes('</body>') ? htmlStr.replace('</body>', `${wm}</body>`) : htmlStr + wm,
                'utf-8'
              );
            }
            const encrypted = encryptE2eePayload(bodyBuf, aesKey, `GET:${innerPath}`);
            recordTraffic({ ip: maskedIp, method: 'GET', path: innerPath, status: upstream.statusCode, note: 'E2EE AES-GCM' });
            try {
              tunnelMetrics.recordRequest({ visitorId: extractVisitorId(req, clientIp), maskedIp, userAgent: req.headers['user-agent'], method: 'GET', path: innerPath, status: upstream.statusCode || 200, authenticated: true });
              const __nowMs = Date.now();
              if (__nowMs - __lastMetricsPushAt > 800) {
                __lastMetricsPushAt = __nowMs;
                onEventCallback('tunnel-status', getTunnelPublicStatus());
              }
            } catch {}
            res.writeHead(200, securityHeadersForTunnel({
              'Content-Type': 'application/octet-stream',
              'X-DryRun-Content-Type': ct,
              'X-DryRun-Status': String(upstream.statusCode)
            }));
            return res.end(encrypted);
          } catch (err) {
            res.writeHead(502, securityHeadersForTunnel({ 'Content-Type': 'text/plain' }));
            return res.end('Upstream preview unavailable.');
          }
        }

        // Initial browser hit without SW active -> serve minimal decryptor bootstrapper
        res.writeHead(200, securityHeadersForTunnel({ 'Content-Type': 'text/html; charset=utf-8' }));
        return res.end(buildE2eeBootstrapHtml({
          pinRequired,
          saltB64: pinSalt ? pinSalt.toString('base64') : ''
        }));
      }

      // 4. PROTECTED HTTPS MODE (Supports Static + Dynamic SSR + POST + WebSockets)
      if (pinRequired) {
        if (parsedUrl.pathname === '/__dryrun_auth' && req.method === 'POST') {
          if (isIpLockedOut(clientIp)) {
            res.writeHead(429, securityHeadersForTunnel({ 'Content-Type': 'text/html; charset=utf-8' }));
            return res.end(buildPinGateHtml('Too many failed PIN attempts. Locked out for 15 minutes.'));
          }
          let body = '';
          req.on('data', (c) => { if (body.length < 1024) body += c.toString('utf-8'); });
          req.on('end', () => {
            const params = new URLSearchParams(body);
            const submitted = params.get('pin') || '';
            const authResult = tunnelState.totpEnabled
              ? verifyHeavyTotpSubmission(submitted)
              : { ok: timingSafeCompareStr(submitted.trim(), pinCode), reason: 'PIN verified' };
            if (authResult.ok) {
              tunnelState.failedAttempts.delete(clientIp);
              const token = signSessionCookie(sessionId, hmacSecret);
              recordTraffic({ ip: maskedIp, method: 'POST', path: '/__dryrun_auth', status: 302, note: tunnelState.totpEnabled ? 'Heavy TOTP verified' : 'PIN verified' });
          let __dryrunVid = '';
          try {
            const __mRes = tunnelMetrics.recordAuthAttempt({ ip: clientIp, maskedIp, userAgent: req.headers['user-agent'], success: true, reason: 'PIN verified' });
            __dryrunVid = __mRes?.visitorId || '';
            onEventCallback('tunnel-status', getTunnelPublicStatus());
          } catch {}
              res.writeHead(302, {
                ...securityHeadersForTunnel(),
                'Set-Cookie': (() => { const sec = tunnelState.shareMode !== 'lan'; const base = `__dryrun_tun=${token}; HttpOnly;${sec ? ' Secure;' : ''} SameSite=Strict; Path=/; Max-Age=14400`; return __dryrunVid ? [base, buildVisitorCookieHeader(__dryrunVid, { secure: sec, maxAgeSec: 14400 })] : base; })(),
                'Location': '/'
              });
              return res.end();
            }
            recordAuthFailure(clientIp);
            if (tunnelState.totpEnabled) {
              const rec = tunnelState.failedAttempts.get(clientIp);
              if (rec && rec.count >= MAX_TOTP_FAILURES) { rec.lockedUntil = Date.now() + LOCKOUT_MS; }
            }
            recordTraffic({ ip: maskedIp, method: 'POST', path: '/__dryrun_auth', status: 401, note: tunnelState.totpEnabled ? 'Wrong/Reused TOTP' : 'Wrong PIN' });
          try {
            tunnelMetrics.recordAuthAttempt({ ip: clientIp, maskedIp, userAgent: req.headers['user-agent'], success: false, reason: 'Wrong PIN' });
            onEventCallback('tunnel-status', getTunnelPublicStatus());
          } catch {}
            res.writeHead(401, securityHeadersForTunnel({ 'Content-Type': 'text/html; charset=utf-8' }));
            return res.end(buildPinGateHtml(tunnelState.totpEnabled ? (authResult.reason || 'Incorrect or expired rotating PIN.') : 'Incorrect PIN. Please try again.'));
          });
          return;
        }

        const authed = verifySessionCookie(req.headers.cookie, sessionId, hmacSecret);
        if (!authed) {
          recordTraffic({ ip: maskedIp, method: req.method, path: parsedUrl.pathname, status: 401, note: 'PIN Gate' });
          res.writeHead(401, securityHeadersForTunnel({ 'Content-Type': 'text/html; charset=utf-8' }));
          return res.end(buildPinGateHtml());
        }
      }

      if (maxViews > 0 && parsedUrl.pathname === '/' && req.method === 'GET') {
        if (tunnelState.viewCount >= maxViews) {
          res.writeHead(410, securityHeadersForTunnel({ 'Clear-Site-Data': '"cache", "storage"' }));
          return res.end('Max view limit reached.');
        }
        tunnelState.viewCount++;
        onEventCallback('tunnel-status', getTunnelPublicStatus());
      }

      // Forward request safely to local preview/SSR upstream (Connection: close prevents desync)
      const fwdHeaders = { ...req.headers };
      delete fwdHeaders['connection'];
      delete fwdHeaders['keep-alive'];
      delete fwdHeaders['proxy-connection'];
      fwdHeaders['host'] = `127.0.0.1:${upstreamPort}`;
      fwdHeaders['connection'] = 'close';
      fwdHeaders['x-dryrun-external-preview'] = '1';

      const proxyReq = http.request({
        hostname: '127.0.0.1',
        port: upstreamPort,
        path: req.url,
        method: req.method,
        headers: fwdHeaders,
        timeout: 25000
      }, (upRes) => {
        const ct = String(upRes.headers['content-type'] || '');
        const respHeaders = {
          ...upRes.headers,
          ...securityHeadersForTunnel()
        };
        delete respHeaders['content-length'];

        recordTraffic({ ip: maskedIp, method: req.method, path: parsedUrl.pathname, status: upRes.statusCode || 200, note: 'TLS 1.3 Proxy' });
          try {
            tunnelMetrics.recordRequest({ visitorId: extractVisitorId(req, clientIp), maskedIp, userAgent: req.headers['user-agent'], method: req.method, path: parsedUrl.pathname, status: upRes.statusCode || 200, authenticated: true });
            const __nowMs = Date.now();
            if (__nowMs - __lastMetricsPushAt > 800) {
              __lastMetricsPushAt = __nowMs;
              onEventCallback('tunnel-status', getTunnelPublicStatus());
            }
          } catch {}

        if (ndaWatermark && ct.includes('text/html')) {
          const chunks = [];
          upRes.on('data', (c) => chunks.push(c));
          upRes.on('end', () => {
            const htmlStr = Buffer.concat(chunks).toString('utf-8');
            const wm = buildWatermarkSnippet(expiresAtMs);
            const injected = htmlStr.includes('</body>') ? htmlStr.replace('</body>', `${wm}</body>`) : htmlStr + wm;
            res.writeHead(upRes.statusCode || 200, respHeaders);
            res.end(injected);
          });
        } else {
          res.writeHead(upRes.statusCode || 200, respHeaders);
          upRes.pipe(res);
        }
      });

      proxyReq.on('error', () => {
        res.writeHead(502, securityHeadersForTunnel({ 'Content-Type': 'text/plain' }));
        res.end('Upstream local preview is unavailable.');
      });
      req.pipe(proxyReq);
    });

    srv.maxHeadersCount = 64;

    // Authenticated WebSocket Upgrade Proxy (for Live SSR Mode)
    srv.on('upgrade', (req, socket, head) => {
      if (tunnelState.revoked || (expiresAtMs > 0 && Date.now() > expiresAtMs)) {
        socket.write('HTTP/1.1 410 Gone\r\nConnection: close\r\n\r\n');
        return socket.destroy();
      }
      if (pinRequired && !verifySessionCookie(req.headers.cookie, sessionId, hmacSecret)) {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        return socket.destroy();
      }
      const upstreamSock = net.connect(upstreamPort, '127.0.0.1', () => {
        const headerLines = [`${req.method} ${req.url} HTTP/1.1`];
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          const k = req.rawHeaders[i];
          const v = k.toLowerCase() === 'host' ? `127.0.0.1:${upstreamPort}` : req.rawHeaders[i + 1];
          headerLines.push(`${k}: ${v}`);
        }
        upstreamSock.write(headerLines.join('\r\n') + '\r\n\r\n');
        if (head && head.length) upstreamSock.write(head);
        socket.pipe(upstreamSock);
        upstreamSock.pipe(socket);
      });
      upstreamSock.on('error', () => socket.destroy());
      socket.on('error', () => upstreamSock.destroy());
    });

    const safeBind = bindHost === '::1' ? '::1' : (bindHost === '0.0.0.0' ? '0.0.0.0' : '127.0.0.1'); /* __dryrunLoopbackHardenedV3 */
    srv.on("error", (bindErr) => {
      if (safeBind === "::1" && (bindErr.code === "EADDRNOTAVAIL" || bindErr.code === "EAFNOSUPPORT")) {
        srv.listen(preferredPort || 0, "127.0.0.1");
      } else { reject(bindErr); }
    });
    srv.listen(preferredPort || 0, safeBind, () => {
      const addr = srv.address();
      resolve({ server: srv, port: addr.port, host: addr.address || safeBind });
    });
    srv.on('error', reject);
  });
}

// ============================================================================
// 5. PUBLIC TUNNEL LIFECYCLE (START / STOP / STATUS)
// ============================================================================

export function getTunnelPublicStatus() {
  const liveTotp = getLiveHeavyTotp();
  return {
    metrics: (() => { try { return tunnelMetrics.getSnapshot(); } catch { return null; } })(),
    active: tunnelState.active,
    mode: tunnelState.mode,
    provider: tunnelState.provider,
    shareMode: tunnelState.shareMode,
    byoLocalTarget: tunnelState.byoLocalTarget || '',
    publicUrl: tunnelState.publicUrl,
    shareUrl: tunnelState.shareUrlWithFragment || tunnelState.publicUrl,
    qrSvg: tunnelState.qrSvg,
    pinRequired: tunnelState.pinRequired,
    pinCode: liveTotp ? liveTotp.code : tunnelState.pinCode,
    totpEnabled: Boolean(tunnelState.totpEnabled),
    totpDigits: tunnelState.totpDigits || 8,
    totpStepSec: tunnelState.totpStepSec || 60,
    totpHasKeyword: Boolean(tunnelState.totpHasKeyword),
    totpExpiresAtMs: liveTotp ? liveTotp.expiresAtMs : 0,
    totpRemainingSec: liveTotp ? liveTotp.remainingSec : 0,
    allowedMail: tunnelState.allowedMail,
    postQuantumActive: tunnelState.postQuantumActive,
    ndaWatermark: tunnelState.ndaWatermark,
    expiresAtMs: tunnelState.expiresAtMs,
    maxViews: tunnelState.maxViews,
    viewCount: tunnelState.viewCount,
    trafficCount: tunnelState.trafficLog.length,
    lan: {
      active: tunnelState.lan.active,
      url: tunnelState.lan.url,
      qrSvg: tunnelState.lan.qrSvg,
      pinCode: tunnelState.lan.pinCode
    }
  };
}

export async function startEncryptedTunnel({
  upstreamPort,
  requestedMode = 'protected-https', // 'e2ee' | 'protected-https'
  isDynamicSsr = false,
  requirePin = true,
  customPin = '',
  ttlMinutes = 60,
  maxViews = 0,
  allowedMail = '',
  ndaWatermark = false,
  shareMode = '',
  useNamedTunnel = false,
  namedTunnelToken = '',
  customHostname = '',
  namedTunnelHost = '127.0.0.1',
  namedTunnelPort = 0,
  lanPort = 0,
  byoDomain = '',
  byoPort = 8790,
  totpEnabled = true,
  totpKeyword = '',
  totpStepSec = 60
}) {
  await stopEncryptedTunnel();
  try { tunnelMetrics.reset(); } catch {}

  if (!upstreamPort || upstreamPort <= 0) {
    return { ok: false, error: 'Run a local build / preview first before starting a share tunnel.' };
  }

  const validModes = new Set(['cloudflare-free', 'cloudflare-named', 'lan', 'custom-byo']);
  const effShareMode = validModes.has(String(shareMode))
    ? String(shareMode)
    : (useNamedTunnel ? 'cloudflare-named' : 'cloudflare-free');
  const isNamed = effShareMode === 'cloudflare-named';
  const isCfFree = effShareMode === 'cloudflare-free';
  const isLan = effShareMode === 'lan';
  const isByo = effShareMode === 'custom-byo';

  if (isNamed && !namedTunnelToken) {
    return { ok: false, error: 'Cloudflare Named Tunnel Token is missing. Configure it in Project Profile or Global Account Defaults.' };
  }

  let cleanByoHost = '';
  if (isByo) {
    cleanByoHost = normalizeCustomDomainHost(byoDomain);
    if (!cleanByoHost) {
      return { ok: false, error: 'Enter a valid Custom Domain (for example: preview.yourdomain.com) before starting Bring-Your-Own Pipe mode.' };
    }
  }

  let cfStatus = null;
  if (isNamed || isCfFree) {
    cfStatus = await checkCloudflaredStatus();
    if (!cfStatus.installed) {
      return { ok: false, needsInstall: true, error: 'cloudflared is not installed on this PC. Click Install cloudflared first (or switch to Local Same Network / Custom Domain BYO).' };
    }
  }

  const useHeavyTotp = Boolean(totpEnabled);
  const effectiveRequirePin = useHeavyTotp ? true : Boolean(requirePin);
  const effectiveStepSec = Number(totpStepSec) === 30 ? 30 : 60;
  const effectiveMode = (isDynamicSsr || useHeavyTotp || isLan) ? 'protected-https' : requestedMode;
  if (useHeavyTotp && requestedMode === 'e2ee') {
    logTunnel('[TUNNEL] Strict Heavy TOTP active -- enforcing Host-PC Authenticated Protected HTTPS for rotating 8-digit PIN verification.', 'info');
  }

  let pinCode = '';
  if (useHeavyTotp) {
    const { secretBuf, hasKeyword } = deriveHeavyTotpSecret(totpKeyword);
    tunnelState._totpSecret = secretBuf;
    tunnelState._totpUsed = new Set();
    tunnelState.totpEnabled = true;
    tunnelState.totpDigits = 8;
    tunnelState.totpStepSec = effectiveStepSec;
    tunnelState.totpHasKeyword = hasKeyword;
    pinCode = computeHeavyTotp(secretBuf, effectiveStepSec, 8, 0).code;
  } else {
    tunnelState._totpSecret = null;
    tunnelState._totpUsed = new Set();
    tunnelState.totpEnabled = false;
    tunnelState.totpHasKeyword = false;
    pinCode = effectiveRequirePin
      ? (String(customPin || '').trim() || String(crypto.randomInt(100000, 999999)))
      : '';
  }

  const rawKeyB64Url = crypto.randomBytes(32).toString('base64url');
  const pinSalt = crypto.randomBytes(16);
  const aesKey = effectiveMode === 'e2ee' ? deriveE2eeAesKey(rawKeyB64Url, pinCode, pinSalt) : null;
  const hmacSecret = crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(12).toString('hex');
  const expiresAtMs = ttlMinutes > 0 ? Date.now() + ttlMinutes * 60 * 1000 : 0;

  tunnelState.revoked = false;
  tunnelState.mode = effectiveMode;
  tunnelState.provider = isNamed ? 'named' : (isLan ? 'lan' : (isByo ? 'custom-byo' : 'quick'));
  tunnelState.shareMode = effShareMode;
  tunnelState.byoLocalTarget = '';
  tunnelState.pinRequired = effectiveRequirePin;
  tunnelState.pinCode = pinCode;
  tunnelState.allowedMail = isCfFree ? String(allowedMail || '').trim() : '';
  tunnelState.ndaWatermark = Boolean(ndaWatermark);
  tunnelState.expiresAtMs = expiresAtMs;
  tunnelState.maxViews = Number(maxViews || 0);
  tunnelState.viewCount = 0;
  tunnelState.upstreamPort = upstreamPort;
  tunnelState._aesKey = aesKey;
  tunnelState._hmacSecret = hmacSecret;
  tunnelState._pinSalt = pinSalt;
  tunnelState._sessionId = sessionId;
  tunnelState.failedAttempts.clear();
  tunnelState.trafficLog = [];

  if (cfStatus) {
    logTunnel(`[TUNNEL] Verified cloudflared v${cfStatus.version} (SHA-256: ${cfStatus.sha256.slice(0, 16)}..., Signed: ${cfStatus.verified})`, 'info');
  }
  if (useHeavyTotp) {
    logTunnel(`[SECURITY] Strict Heavy TOTP armed: 8-digit HMAC-SHA256, ${effectiveStepSec}s rotation, single-use burn, 3-strike IP lockout${tunnelState.totpHasKeyword ? ' + custom keyword pepper' : ''}.`, 'info');
  }

  const preferredPort = isNamed
    ? Number(namedTunnelPort || 0)
    : (isLan ? Math.max(0, Number(lanPort || 0)) : (isByo ? Math.max(0, Number(byoPort || 8790)) : 0));
  const bindHost = isLan
    ? '0.0.0.0'
    : ((isNamed && namedTunnelHost === '::1') ? '::1' : '127.0.0.1');
  const expectedHostname = isNamed && customHostname
    ? String(customHostname).trim().replace(/^https?:\/\//i, '').split('/')[0].toLowerCase()
    : '';

  const proxy = await startHardenedTunnelProxy({
    upstreamPort,
    preferredPort,
    bindHost,
    expectedHostname,
    mode: effectiveMode,
    pinRequired: effectiveRequirePin,
    pinCode,
    ndaWatermark: Boolean(ndaWatermark),
    maxViews: Number(maxViews || 0),
    expiresAtMs,
    aesKey,
    hmacSecret,
    pinSalt,
    sessionId
  });
  tunnelState.proxyServer = proxy.server;
  tunnelState.proxyPort = proxy.port;

  logTunnel(`[TUNNEL] Local proxy listening on http://${proxy.host === '::1' ? '[::1]' : (proxy.host || '127.0.0.1')}:${proxy.port}`, 'info');

  const completeLiveTunnel = (url) => {
    tunnelState.active = true;
    tunnelState.publicUrl = url;
    tunnelState.shareUrlWithFragment = effectiveMode === 'e2ee' ? `${url}/#k=${rawKeyB64Url}` : url;
    tunnelState.qrSvg = generateQrSvg(tunnelState.shareUrlWithFragment, { sizePx: 210 });
    if (expiresAtMs > 0) {
      tunnelState.expiryTimer = setTimeout(() => {
        logTunnel('[TUNNEL] Session TTL expired -- automatically revoking & closing tunnel.', 'info');
        stopEncryptedTunnel();
      }, expiresAtMs - Date.now());
    }
    if (useHeavyTotp) scheduleNextTotpBroadcast();
    logTunnel(`[TUNNEL LIVE] ShareMode: ${effShareMode.toUpperCase()} | Mode: ${effectiveMode.toUpperCase()} | URL: ${url}`, 'success');
    onEventCallback('tunnel-status', getTunnelPublicStatus());
    return { ok: true, proxyPort: proxy.port, proxyHost: proxy.host || '127.0.0.1', status: getTunnelPublicStatus() };
  };

  // --- MODE 3: LOCAL SAME NETWORK (LAN -- ZERO INTERNET) ---
  if (isLan) {
    tunnelState.postQuantumActive = false;
    const lanIp = detectLocalLanIpv4();
    const lanUrl = `http://${lanIp}:${proxy.port}`;
    logTunnel(`[LAN] Local Wi-Fi preview ready on ${lanUrl} (Same Network Only -- Host-PC Authenticated)`, 'success');
    return completeLiveTunnel(lanUrl);
  }

  // --- MODE 4: ENTER CUSTOM DOMAIN (BRING-YOUR-OWN PIPE) ---
  if (isByo) {
    tunnelState.postQuantumActive = false;
    tunnelState.byoLocalTarget = `http://127.0.0.1:${proxy.port}`;
    const byoUrl = `https://${cleanByoHost}`;
    logTunnel(`[BYO CUSTOM DOMAIN] Protected proxy listening on ${tunnelState.byoLocalTarget} -- point your tunnel/reverse-proxy for ${byoUrl} to this local port.`, 'success');
    return completeLiveTunnel(byoUrl);
  }

  // --- MODES 1 & 2: CLOUDFLARE FREE TUNNEL & CLOUDFLARE NAMED TUNNEL (UNTOUCHED) ---
  const cfArgs = ['tunnel', '--no-autoupdate'];
  if (cfStatus.supportsPostQuantum) {
    cfArgs.push('--post-quantum');
    tunnelState.postQuantumActive = true;
  } else {
    tunnelState.postQuantumActive = false;
  }

  const cfEnv = { ...process.env };
  if (isNamed && namedTunnelToken) {
    cfEnv.TUNNEL_TOKEN = namedTunnelToken;
    cfArgs.push('run');
  } else {
    delete cfEnv.TUNNEL_TOKEN;
    cfArgs.push('--url', `http://127.0.0.1:${proxy.port}`);
    if (tunnelState.allowedMail && cfStatus.supportsAllowedMail) {
      cfArgs.push('--allowed-mail', tunnelState.allowedMail);
    }
  }

  return new Promise((resolve) => {
    let settled = false;
    let hitRateLimit = false;
    let lastErrorLine = '';
    const proc = spawn(cfStatus.exe, cfArgs, { shell: false, windowsHide: true, env: cfEnv });
    tunnelState.cloudflaredProc = proc;

    const finalizeSuccess = (url) => {
      if (settled) return;
      settled = true;
      clearTimeout(startTimeout);
      resolve(completeLiveTunnel(url));
    };

    const parseChunk = (chunk) => {
      const text = chunk.toString('utf-8');
      text.split(/\r?\n/).forEach((line) => {
        if (!line.trim()) return;
        logTunnel(line, 'stdout');
        if (/status\s*429|429\s+too\s+many\s+requests|too\s+many\s+requests/i.test(line)) {
          hitRateLimit = true;
        }
        if (/\b(ERR|failed|error|invalid|not valid|denied|429)\b/i.test(line)) {
          lastErrorLine = line.replace(/^\d{4}-\d{2}-\d{2}T\S+\s+(?:INF|WRN|ERR)\s+/i, '').trim();
        }
        const m = line.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
        if (m) finalizeSuccess(m[0]);
      });
    };

    proc.stdout.on('data', parseChunk);
    proc.stderr.on('data', parseChunk);

    if (isNamed && customHostname) {
      setTimeout(() => {
        const cleanHost = customHostname.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
        finalizeSuccess(`https://${cleanHost}`);
      }, 2500);
    }

    const startTimeout = setTimeout(() => {
      if (!settled) {
        settled = true;
        stopEncryptedTunnel();
        resolve({ ok: false, error: 'Timed out waiting for Cloudflare Tunnel URL (25s).' });
      }
    }, 25000);

    proc.on('close', (code) => {
      clearTimeout(startTimeout);
      if (!settled) {
        settled = true;
        stopEncryptedTunnel();
        const errMsg = hitRateLimit
          ? 'Cloudflare Free Tunnel rate-limited (HTTP 429). Wait 15-30 min or switch to Cloudflare Named Tunnel / Local LAN / Custom Domain BYO.'
          : (lastErrorLine
            ? `cloudflared exited (code ${code}): ${lastErrorLine.slice(0, 180)}`
            : `cloudflared exited unexpectedly (code ${code}).`);
        resolve({ ok: false, error: errMsg });
      }
    });
  });
}

export async function stopEncryptedTunnel() {
  tunnelState.revoked = true;
  tunnelState.active = false;
  if (tunnelState.expiryTimer) {
    clearTimeout(tunnelState.expiryTimer);
    tunnelState.expiryTimer = null;
  }
  if (tunnelState.cloudflaredProc && tunnelState.cloudflaredProc.pid) {
    try {
      execFileSync('taskkill.exe', ['/pid', String(tunnelState.cloudflaredProc.pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true
      });
    } catch {}
    tunnelState.cloudflaredProc = null;
  }
  if (tunnelState.proxyServer) {
    try { tunnelState.proxyServer.close(); } catch {}
    tunnelState.proxyServer = null;
  }
  if (tunnelState.totpTimer) {
    clearTimeout(tunnelState.totpTimer);
    tunnelState.totpTimer = null;
  }
  tunnelState.byoLocalTarget = '';
  if (Buffer.isBuffer(tunnelState._totpSecret)) {
    tunnelState._totpSecret.fill(0);
    tunnelState._totpSecret = null;
  }
  if (tunnelState._totpUsed) tunnelState._totpUsed.clear();
  tunnelState.totpEnabled = false;
  tunnelState.totpHasKeyword = false;
  if (Buffer.isBuffer(tunnelState._aesKey)) tunnelState._aesKey.fill(0);
  if (Buffer.isBuffer(tunnelState._hmacSecret)) tunnelState._hmacSecret.fill(0);
  if (Buffer.isBuffer(tunnelState._pinSalt)) tunnelState._pinSalt.fill(0);
  tunnelState._aesKey = null;
  tunnelState._hmacSecret = null;
  tunnelState._pinSalt = null;
  tunnelState.publicUrl = '';
  tunnelState.shareUrlWithFragment = '';
  tunnelState.qrSvg = '';
  tunnelState.pinCode = '';
  onEventCallback('tunnel-status', getTunnelPublicStatus());
  return { ok: true };
}

// ============================================================================
// 6. LOCAL WI-FI LAN PREVIEW (PIN-GATED + SVG QR CODE)
// ============================================================================

export function getLocalLanIps() {
  const ips = [];
  const nets = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(nets)) {
    for (const a of addrs || []) {
      if (a.family === 'IPv4' && !a.internal) {
        ips.push({ iface: name, address: a.address });
      }
    }
  }
  return ips;
}

export async function startLanPreview(upstreamPort, requirePin = true) {
  await stopLanPreview();
  if (!upstreamPort) return { ok: false, error: 'Start a local preview build first.' };
  const ips = getLocalLanIps();
  if (ips.length === 0) return { ok: false, error: 'No active local Wi-Fi / LAN IPv4 interface found.' };

  const lanIp = ips[0].address;
  const pinCode = requirePin ? String(crypto.randomInt(100000, 999999)) : '';
  const hmacSecret = crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(8).toString('hex');

  return new Promise((resolve, reject) => {
    const srv = http.createServer({ maxHeaderSize: 16384 }, (req, res) => {
      if (hasSmugglingAnomaly(req)) {
        res.writeHead(400, { 'Connection': 'close' });
        return res.end('Bad Request');
      }
      const parsedUrl = new URL(req.url || '/', `http://${lanIp}`);
      if (requirePin) {
        if (parsedUrl.pathname === '/__dryrun_auth' && req.method === 'POST') {
          let body = '';
          req.on('data', (c) => { if (body.length < 512) body += c.toString('utf-8'); });
          req.on('end', () => {
            const p = new URLSearchParams(body).get('pin') || '';
            if (timingSafeCompareStr(p.trim(), pinCode)) {
              const tok = signSessionCookie(sessionId, hmacSecret);
              res.writeHead(302, {
                'Set-Cookie': `__dryrun_tun=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200`,
                'Location': '/'
              });
              return res.end();
            }
            res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(buildPinGateHtml('Wrong LAN PIN.'));
          });
          return;
        }
        if (!verifySessionCookie(req.headers.cookie, sessionId, hmacSecret)) {
          res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(buildPinGateHtml());
        }
      }

      const proxyReq = http.request({
        hostname: '127.0.0.1',
        port: upstreamPort,
        path: req.url,
        method: req.method,
        headers: { ...req.headers, host: `127.0.0.1:${upstreamPort}`, connection: 'close', 'x-dryrun-external-preview': '1' }
      }, (upRes) => {
        res.writeHead(upRes.statusCode || 200, upRes.headers);
        upRes.pipe(res);
      });
      proxyReq.on('error', () => { res.writeHead(502); res.end('Preview offline'); });
      req.pipe(proxyReq);
    });

    srv.maxHeadersCount = 64;
    srv.listen(0, lanIp, () => {
      const port = srv.address().port;
      const url = `http://${lanIp}:${port}`;
      tunnelState.lan = {
        active: true,
        url,
        qrSvg: generateQrSvg(url, { sizePx: 190 }),
        pinCode,
        proxyServer: srv,
        port
      };
      onEventCallback('tunnel-status', getTunnelPublicStatus());
      resolve({ ok: true, lan: { active: true, url, qrSvg: tunnelState.lan.qrSvg, pinCode } });
    });
    srv.on('error', (err) => reject(err));
  });
}

export async function stopLanPreview() {
  if (tunnelState.lan.proxyServer) {
    try { tunnelState.lan.proxyServer.close(); } catch {}
  }
  tunnelState.lan = { active: false, url: '', qrSvg: '', pinCode: '', proxyServer: null, port: 0 };
  onEventCallback('tunnel-status', getTunnelPublicStatus());
  return { ok: true };
}