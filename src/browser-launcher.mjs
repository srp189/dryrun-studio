// File: src/browser-launcher.mjs
// Dry Run Studio v2.0.0 — Check it on localhost before it goes to cloud.
// Copyright (c) 2026 Dry Run Studio • MIT Open-Source License

import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFile } from 'node:child_process';

const LOCAL_APP = process.env.LOCALAPPDATA || '';
const PROG_FILES = process.env.ProgramFiles || 'C:\\Program Files';
const PROG_FILES_X86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';

const KNOWN_BROWSERS = [
  {
    id: 'chrome',
    name: 'Google Chrome',
    privateFlag: '--incognito',
    exeName: 'chrome.exe',
    paths: [
      path.join(PROG_FILES, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(PROG_FILES_X86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(LOCAL_APP, 'Google', 'Chrome', 'Application', 'chrome.exe')
    ]
  },
  {
    id: 'edge',
    name: 'Microsoft Edge',
    privateFlag: '--inprivate',
    exeName: 'msedge.exe',
    paths: [
      path.join(PROG_FILES_X86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.join(PROG_FILES, 'Microsoft', 'Edge', 'Application', 'msedge.exe')
    ]
  },
  {
    id: 'firefox',
    name: 'Mozilla Firefox',
    privateFlag: '-private-window',
    exeName: 'firefox.exe',
    paths: [
      path.join(PROG_FILES, 'Mozilla Firefox', 'firefox.exe'),
      path.join(PROG_FILES_X86, 'Mozilla Firefox', 'firefox.exe'),
      path.join(LOCAL_APP, 'Mozilla Firefox', 'firefox.exe')
    ]
  },
  {
    id: 'brave',
    name: 'Brave',
    privateFlag: '--incognito',
    exeName: 'brave.exe',
    paths: [
      path.join(PROG_FILES, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      path.join(PROG_FILES_X86, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      path.join(LOCAL_APP, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe')
    ]
  },
  {
    id: 'opera',
    name: 'Opera / Opera GX',
    privateFlag: '--private',
    exeName: 'opera.exe',
    paths: [
      path.join(LOCAL_APP, 'Programs', 'Opera GX', 'opera.exe'),
      path.join(LOCAL_APP, 'Programs', 'Opera', 'opera.exe'),
      path.join(PROG_FILES, 'Opera', 'opera.exe')
    ]
  },
  {
    id: 'vivaldi',
    name: 'Vivaldi',
    privateFlag: '--incognito',
    exeName: 'vivaldi.exe',
    paths: [
      path.join(LOCAL_APP, 'Vivaldi', 'Application', 'vivaldi.exe'),
      path.join(PROG_FILES, 'Vivaldi', 'Application', 'vivaldi.exe')
    ]
  },
  {
    id: 'arc',
    name: 'Arc',
    privateFlag: '--incognito',
    exeName: 'Arc.exe',
    paths: [
      path.join(LOCAL_APP, 'Microsoft', 'WindowsApps', 'Arc.exe')
    ]
  }
];

function queryRegistryBrowsers() {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve([]);
    const ps = `
      $results = @();
      $roots = @('HKLM:\\SOFTWARE\\Clients\\StartMenuInternet', 'HKCU:\\SOFTWARE\\Clients\\StartMenuInternet');
      foreach ($r in $roots) {
        if (Test-Path $r) {
          Get-ChildItem $r -ErrorAction SilentlyContinue | ForEach-Object {
            $cmdKey = Join-Path $_.PSPath 'shell\\open\\command';
            if (Test-Path $cmdKey) {
              $raw = (Get-ItemProperty $cmdKey -ErrorAction SilentlyContinue).'(default)';
              $name = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).'(default)';
              if ($raw) {
                $clean = $raw.Trim();
                if ($clean.StartsWith('"')) {
                  $clean = $clean.Split('"')[1];
                } else {
                  $clean = $clean.Split(' ')[0];
                }
                if ($clean -and (Test-Path $clean)) {
                  $results += [PSCustomObject]@{ name = ($name -replace '^\\s+|\\s+$',''); exe = $clean };
                }
              }
            }
          }
        }
      }
      $results | ConvertTo-Json -Compress
    `.replace(/\r?\n/g, ' ');

    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', ps],
      { encoding: 'utf-8', windowsHide: true, timeout: 6000 },
      (err, stdout) => {
        if (err || !stdout || !stdout.trim()) return resolve([]);
        try {
          const parsed = JSON.parse(stdout.trim());
          return resolve(Array.isArray(parsed) ? parsed : [parsed]);
        } catch {
          return resolve([]);
        }
      }
    );
  });
}

function inferPrivateFlag(exePath) {
  const base = path.basename(String(exePath || '')).toLowerCase();
  if (base.includes('msedge')) return '--inprivate';
  if (base.includes('firefox') || base.includes('librewolf') || base.includes('zen')) return '-private-window';
  if (base.includes('opera')) return '--private';
  return '--incognito';
}

export function validateCustomBrowserPath(candidatePath) {
  const clean = String(candidatePath || '').trim().replace(/^"+|"+$/g, '');
  if (!clean) return { valid: false, error: 'Custom browser path is empty.' };
  const resolved = path.resolve(clean);
  if (!resolved.toLowerCase().endsWith('.exe')) {
    return { valid: false, error: 'Custom browser must be a Windows .exe executable.' };
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    return { valid: false, error: 'Executable file does not exist at the specified path.' };
  }
  return { valid: true, resolved };
}

export async function discoverInstalledBrowsers(customBrowserPath = '') {
  const found = [
    {
      id: 'system-default',
      name: 'System Default Browser',
      exe: '',
      privateFlag: '',
      supportsPrivate: false
    }
  ];

  const seenExe = new Set();

  // 1. Check well-known browser install locations first
  for (const kb of KNOWN_BROWSERS) {
    const existing = kb.paths.find((p) => p && fs.existsSync(p));
    if (existing) {
      const norm = path.resolve(existing).toLowerCase();
      if (!seenExe.has(norm)) {
        seenExe.add(norm);
        found.push({
          id: kb.id,
          name: kb.name,
          exe: path.resolve(existing),
          privateFlag: kb.privateFlag,
          supportsPrivate: true
        });
      }
    }
  }

  // 2. Augment from Windows Registry StartMenuInternet
  const regItems = await queryRegistryBrowsers();
  for (const item of regItems) {
    if (!item || !item.exe || !fs.existsSync(item.exe)) continue;
    const resolved = path.resolve(item.exe);
    const norm = resolved.toLowerCase();
    if (seenExe.has(norm)) continue;
    seenExe.add(norm);
    const baseId = path.basename(resolved, '.exe').toLowerCase().replace(/[^a-z0-9_-]/g, '');
    found.push({
      id: `reg-${baseId}`,
      name: item.name || path.basename(resolved, '.exe'),
      exe: resolved,
      privateFlag: inferPrivateFlag(resolved),
      supportsPrivate: true
    });
  }

  // 3. Include user's custom browser if valid
  if (customBrowserPath) {
    const check = validateCustomBrowserPath(customBrowserPath);
    if (check.valid) {
      const norm = check.resolved.toLowerCase();
      if (!seenExe.has(norm)) {
        found.push({
          id: 'custom',
          name: `Custom (${path.basename(check.resolved, '.exe')})`,
          exe: check.resolved,
          privateFlag: inferPrivateFlag(check.resolved),
          supportsPrivate: true
        });
      }
    }
  }

  return found;
}

export function validateLaunchUrl(rawUrl, allowedOrigins = []) {
  try {
    const parsed = new URL(String(rawUrl || '').trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, error: 'Only HTTP/HTTPS URLs can be launched.' };
    }
    const origin = parsed.origin.toLowerCase();
    const normalizedAllowed = allowedOrigins
      .filter(Boolean)
      .map((o) => {
        try { return new URL(o).origin.toLowerCase(); } catch { return ''; }
      })
      .filter(Boolean);

    if (normalizedAllowed.length > 0 && !normalizedAllowed.includes(origin)) {
      return { valid: false, error: `Blocked URL origin "${origin}" — only active preview or tunnel URLs are allowed.` };
    }
    return { valid: true, url: parsed.toString() };
  } catch {
    return { valid: false, error: 'Malformed launch URL.' };
  }
}

export async function launchInBrowser({
  url,
  browserId = 'system-default',
  incognito = false,
  customBrowserPath = '',
  allowedOrigins = []
}) {
  const urlCheck = validateLaunchUrl(url, allowedOrigins);
  if (!urlCheck.valid) {
    return { ok: false, error: urlCheck.error };
  }

  const safeUrl = urlCheck.url;
  const browsers = await discoverInstalledBrowsers(customBrowserPath);
  const chosen = browsers.find((b) => b.id === browserId) || browsers[0];

  try {
    if (!chosen || chosen.id === 'system-default' || !chosen.exe) {
      // Safe shell-free system default launch via rundll32 url.dll
      const proc = spawn('rundll32.exe', ['url.dll,FileProtocolHandler', safeUrl], {
        detached: true,
        stdio: 'ignore',
        shell: false,
        windowsHide: true
      });
      proc.unref();
      return { ok: true, browserName: 'System Default Browser', incognito: false };
    }

    const args = [];
    if (incognito && chosen.privateFlag) {
      args.push(chosen.privateFlag);
    }
    args.push(safeUrl);

    const proc = spawn(chosen.exe, args, {
      detached: true,
      stdio: 'ignore',
      shell: false
    });
    proc.unref();

    return {
      ok: true,
      browserName: chosen.name,
      incognito: Boolean(incognito && chosen.privateFlag)
    };
  } catch (err) {
    return { ok: false, error: `Failed to launch browser: ${err.message}` };
  }
}

export async function launchInMultipleBrowsers({
  url,
  browserIds = [],
  incognito = false,
  customBrowserPath = '',
  allowedOrigins = []
}) {
  const uniqueIds = [...new Set((browserIds || []).filter(Boolean))].slice(0, 6);
  if (uniqueIds.length === 0) {
    return { ok: false, error: 'No browsers selected for multi-browser launch.' };
  }
  const results = [];
  for (const id of uniqueIds) {
    const r = await launchInBrowser({
      url,
      browserId: id,
      incognito,
      customBrowserPath,
      allowedOrigins
    });
    results.push({ id, ...r });
  }
  const anyOk = results.some((r) => r.ok);
  return { ok: anyOk, results };
}