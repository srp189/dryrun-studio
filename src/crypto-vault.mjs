// File: src/crypto-vault.mjs
// Dry Run Studio v2.0.0 — Check it on localhost before it goes to cloud.
// Copyright (c) 2026 Dry Run Studio • MIT Open-Source License

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';

export const STUDIO_VERSION = '2.0.0';
export const STUDIO_NAME = 'Dry Run Studio';
export const DEFAULT_SYSTEM_SANDBOX = path.join(os.homedir(), 'Documents', 'DryRun_Sandbox');

export const APPDATA_DIR = path.join(
  process.env.APPDATA || path.join(os.homedir(), '.config'),
  'DryRunStudio'
);
export const VAULT_V2_FILE = path.join(APPDATA_DIR, 'projects-vault.v2.enc');
export const VAULT_V2_BAK = path.join(APPDATA_DIR, 'projects-vault.v2.enc.bak');
export const VAULT_V1_LEGACY = path.join(APPDATA_DIR, 'projects-vault.dat');
export const LOCK_FILE = path.join(APPDATA_DIR, 'studio.lock');

const DPAPI_APP_ENTROPY_B64 = Buffer.from('DryRunStudio::EnvelopeVault::v2::Entropy::2026', 'utf-8').toString('base64');
const VAULT_FORMAT_ID = 'DRYRUN-VAULT-V2';
const BACKUP_FORMAT_ID = 'DRYRUN-BACKUP-V2';

fs.mkdirSync(APPDATA_DIR, { recursive: true });

// ============================================================================
// 1. SAFE JSON PARSING & REAL-TIME SECRET REDACTION
// ============================================================================

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function safeJsonParse(rawText, fallback = null) {
  try {
    return JSON.parse(String(rawText || ''), (key, value) => {
      if (DANGEROUS_KEYS.has(key)) return undefined;
      return value;
    });
  } catch {
    return fallback;
  }
}

const SECRET_REDACTION_PATTERNS = [
  /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b/g,
  /\b(cfat_[A-Za-z0-9_-]{16,})\b/g,
  /\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b/g,
  /\b(AIza[0-9A-Za-z_-]{30,})\b/g,
  /\b(sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rzp_live_[A-Za-z0-9]{10,})\b/g,
  /(Authorization:\s*(?:Bearer|Basic)\s+)[^\s'"\r\n]+/gi,
  /(https?:\/\/)[^:\s/@]+:[^@\s/]+@/gi,
  /((?:postgres|postgresql|mongodb\+srv|mongodb|mysql|redis):\/\/)[^:\s/@]+:[^@\s/]+@/gi,
  /(-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----)[\s\S]*?(-----END [^\-]+-----)/g
];

export function redactSecrets(inputText, dynamicSecrets = []) {
  let out = String(inputText ?? '');
  for (const pat of SECRET_REDACTION_PATTERNS) {
    out = out.replace(pat, (match, p1, p2) => {
      if (match.startsWith('-----BEGIN')) return `${p1}\n[REDACTED]\n${p2}`;
      if (p1 && /:\/\/|Authorization:/i.test(p1)) return `${p1}[REDACTED]${match.endsWith('@') ? '@' : ''}`;
      return '[REDACTED]';
    });
  }
  if (Array.isArray(dynamicSecrets)) {
    for (const sec of dynamicSecrets) {
      if (typeof sec === 'string' && sec.length >= 6) {
        out = out.split(sec).join('[REDACTED]');
      }
    }
  }
  return out;
}

// ============================================================================
// 2. WINDOWS NTFS ACL LOCKDOWN & SINGLE-INSTANCE LOCK
// ============================================================================

export function lockAppDataAcl(targetDir = APPDATA_DIR) {
  if (process.platform !== 'win32') return false;
  try {
    fs.mkdirSync(targetDir, { recursive: true });
    const who = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], {
      encoding: 'utf-8', windowsHide: true, timeout: 5000
    });
    const m = who.match(/S-1-5-[0-9-]+/);
    if (!m) return false;
    const sid = m[0];
    execFileSync(
      'icacls.exe',
      [targetDir, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`, '*S-1-5-18:(OI)(CI)F', '/C', '/Q'],
      { stdio: 'ignore', windowsHide: true, timeout: 10000 }
    );
    try {
      execFileSync(
        'icacls.exe',
        [path.join(targetDir, '*'), '/reset', '/T', '/C', '/Q'],
        { stdio: 'ignore', windowsHide: true, timeout: 10000 }
      );
    } catch {}
    return true;
  } catch {
    return false;
  }
}

export function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export function checkExistingStudioInstance() {
  try {
    if (!fs.existsSync(LOCK_FILE)) return null;
    const data = safeJsonParse(fs.readFileSync(LOCK_FILE, 'utf-8'));
    if (data && isProcessAlive(Number(data.pid)) && Number(data.port) > 1024) {
      return { pid: Number(data.pid), port: Number(data.port), startedAt: data.startedAt };
    }
  } catch {}
  return null;
}

export function acquireStudioLock(port) {
  try {
    fs.mkdirSync(APPDATA_DIR, { recursive: true });
    const payload = JSON.stringify({
      pid: process.pid,
      port: Number(port),
      version: STUDIO_VERSION,
      startedAt: new Date().toISOString()
    });
    fs.writeFileSync(LOCK_FILE, payload, 'utf-8');
    return true;
  } catch {
    return false;
  }
}

export function releaseStudioLock() {
  try {
    if (!fs.existsSync(LOCK_FILE)) return;
    const data = safeJsonParse(fs.readFileSync(LOCK_FILE, 'utf-8'));
    if (!data || Number(data.pid) === process.pid) {
      fs.unlinkSync(LOCK_FILE);
    }
  } catch {}
}

// ============================================================================
// 3. KDF (ARGON2ID ON NODE 24.7+/26+, SCRYPT FALLBACK) & STDIN-ONLY DPAPI
// ============================================================================

export function getSupportedKdf() {
  return typeof crypto.argon2Sync === 'function' ? 'argon2id' : 'scrypt';
}

function deriveKeyFromPassphrase(passphrase, saltBuf, kdfName = getSupportedKdf()) {
  const passBuf = Buffer.from(String(passphrase), 'utf-8');
  try {
    if (kdfName === 'argon2id' && typeof crypto.argon2Sync === 'function') {
      return crypto.argon2Sync('argon2id', {
        message: passBuf,
        nonce: saltBuf,
        parallelism: 2,
        tagLength: 32,
        memory: 65536, // 64 MiB
        passes: 3
      });
    }
    return crypto.scryptSync(passBuf, saltBuf, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  } finally {
    passBuf.fill(0);
  }
}

function getWindowsUserContextId() {
  const host = os.hostname() || 'localhost';
  const user = process.env.USERNAME || os.userInfo().username || 'user';
  return `${host}\\${user}`.toLowerCase();
}

// Pipes secret bytes over STDIN only — NEVER exposed in Windows process CLI arguments
function dpapiProtectBytes(plainBuf, useAppEntropy = true) {
  if (process.platform !== 'win32') {
    throw new Error('Windows DPAPI is only available on Windows.');
  }
  const b64In = plainBuf.toString('base64');
  const entropyExpr = useAppEntropy
    ? `[Convert]::FromBase64String('${DPAPI_APP_ENTROPY_B64}')`
    : '$null';
  const ps = [
    'Add-Type -AssemblyName System.Security;',
    '$inStr = [Console]::In.ReadToEnd().Trim();',
    '$bytes = [Convert]::FromBase64String($inStr);',
    `$ent = ${entropyExpr};`,
    '$enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $ent, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);',
    '[Console]::Out.Write([Convert]::ToBase64String($enc));'
  ].join(' ');

  const out = execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', ps],
    { input: b64In, encoding: 'utf-8', windowsHide: true, timeout: 15000 }
  );
  return out.trim();
}

function dpapiUnprotectBytes(cipherB64, useAppEntropy = true) {
  if (process.platform !== 'win32') {
    throw new Error('Windows DPAPI is only available on Windows.');
  }
  const safeB64 = String(cipherB64 || '').replace(/[^A-Za-z0-9+/=]/g, '');
  if (!safeB64) throw new Error('Empty DPAPI payload.');
  const entropyExpr = useAppEntropy
    ? `[Convert]::FromBase64String('${DPAPI_APP_ENTROPY_B64}')`
    : '$null';
  const ps = [
    'Add-Type -AssemblyName System.Security;',
    '$inStr = [Console]::In.ReadToEnd().Trim();',
    '$enc = [Convert]::FromBase64String($inStr);',
    `$ent = ${entropyExpr};`,
    '$dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $ent, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);',
    '[Console]::Out.Write([Convert]::ToBase64String($dec));'
  ].join(' ');

  const out = execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', ps],
    { input: safeB64, encoding: 'utf-8', windowsHide: true, timeout: 15000 }
  );
  return Buffer.from(out.trim(), 'base64');
}

function aesGcmEncrypt(plainBuf, keyBuf, aadStr) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  if (aadStr) cipher.setAAD(Buffer.from(aadStr, 'utf-8'));
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ciphertext.toString('base64')
  };
}

function aesGcmDecrypt(encObj, keyBuf, aadStr) {
  const iv = Buffer.from(encObj.iv, 'base64');
  const tag = Buffer.from(encObj.tag, 'base64');
  const ciphertext = Buffer.from(encObj.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
  if (aadStr) decipher.setAAD(Buffer.from(aadStr, 'utf-8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function combineKeysHkdf(dpapiKeyBuf, pinKeyBuf, saltBuf) {
  const ikm = Buffer.concat([dpapiKeyBuf, pinKeyBuf]);
  try {
    return Buffer.from(
      crypto.hkdfSync('sha256', ikm, saltBuf, Buffer.from('DryRunStudio::VaultKeyWrap::v2', 'utf-8'), 32)
    );
  } finally {
    ikm.fill(0);
  }
}

// ============================================================================
// 4. VAULT DATA MODEL & STATE MANAGEMENT
// ============================================================================

export function createDefaultVaultData() {
  return {
    version: STUDIO_VERSION,
    globalSettings: {
      sandboxBaseDir: DEFAULT_SYSTEM_SANDBOX,
      firstTimeSetupDone: false,
      lastActiveRepoPath: '',
      preferredBrowserId: 'system-default',
      multiBrowserIds: [],
      customBrowserPath: '',
      theme: 'dark',
      clipboardAutoClearSec: 60,
      vaultIdleLockMin: 15,
      defaultBuildTimeoutSec: 300
    },
    globalDefaults: {},
    repositories: {}
  };
}

export const vaultState = {
  locked: false,
  pinEnabled: false,
  kdf: getSupportedKdf(),
  loadError: '',
  unlockedAtMs: 0,
  lastActivityMs: Date.now(),
  idleLockTimer: null,
  _pinKeyCache: null,
  _pinSaltCache: null,
  data: createDefaultVaultData()
};

function clearCachedPinKey() {
  if (Buffer.isBuffer(vaultState._pinKeyCache)) {
    vaultState._pinKeyCache.fill(0);
  }
  vaultState._pinKeyCache = null;
  vaultState._pinSaltCache = null;
}

export function touchVaultActivity() {
  vaultState.lastActivityMs = Date.now();
  if (vaultState.pinEnabled && !vaultState.locked) {
    scheduleIdleAutoLock();
  }
}

function scheduleIdleAutoLock() {
  if (vaultState.idleLockTimer) {
    clearTimeout(vaultState.idleLockTimer);
    vaultState.idleLockTimer = null;
  }
  if (!vaultState.pinEnabled || vaultState.locked) return;
  const mins = Math.max(1, Number(vaultState.data.globalSettings?.vaultIdleLockMin || 15));
  vaultState.idleLockTimer = setTimeout(() => {
    lockVault();
  }, mins * 60 * 1000);
}

export function lockVault() {
  if (!vaultState.pinEnabled) return false;
  clearCachedPinKey();
  vaultState.locked = true;
  vaultState.data = createDefaultVaultData();
  if (vaultState.idleLockTimer) {
    clearTimeout(vaultState.idleLockTimer);
    vaultState.idleLockTimer = null;
  }
  return true;
}

function normalizeVaultPayload(parsed) {
  const def = createDefaultVaultData();
  return {
    version: STUDIO_VERSION,
    globalSettings: {
      ...def.globalSettings,
      ...(parsed?.globalSettings || {})
    },
    globalDefaults: (parsed && typeof parsed.globalDefaults === 'object' && parsed.globalDefaults)
      ? parsed.globalDefaults
      : {},
    repositories: (parsed && typeof parsed.repositories === 'object' && parsed.repositories)
      ? parsed.repositories
      : {}
  };
}

function tryMigrateLegacyV1Vault() {
  if (!fs.existsSync(VAULT_V1_LEGACY)) return null;
  try {
    const rawCipher = fs.readFileSync(VAULT_V1_LEGACY, 'utf-8').trim();
    if (!rawCipher) return null;
    const plainBuf = dpapiUnprotectBytes(rawCipher, false);
    const parsed = safeJsonParse(plainBuf.toString('utf-8'));
    plainBuf.fill(0);
    if (!parsed) return null;
    return normalizeVaultPayload(parsed);
  } catch {
    return null;
  }
}

function writeAtomicVaultFile(envelopeJsonStr) {
  fs.mkdirSync(APPDATA_DIR, { recursive: true });
  const tmpFile = `${VAULT_V2_FILE}.tmp.${process.pid}`;
  fs.writeFileSync(tmpFile, envelopeJsonStr, 'utf-8');
  if (fs.existsSync(VAULT_V2_FILE)) {
    try { fs.copyFileSync(VAULT_V2_FILE, VAULT_V2_BAK); } catch {}
  }
  fs.renameSync(tmpFile, VAULT_V2_FILE);
}

export function loadVault() {
  lockAppDataAcl(APPDATA_DIR);
  vaultState.loadError = '';

  if (!fs.existsSync(VAULT_V2_FILE)) {
    const migrated = tryMigrateLegacyV1Vault();
    vaultState.data = migrated || createDefaultVaultData();
    vaultState.locked = false;
    vaultState.pinEnabled = false;
    if (migrated) saveVault();
    return { ok: true, locked: false, migrated: Boolean(migrated) };
  }

  let rawVaultText = '';
  try {
    rawVaultText = fs.readFileSync(VAULT_V2_FILE, 'utf-8');
  } catch (readErr) {
    vaultState.loadError = `Cannot read vault file (${readErr.code || readErr.message}).`;
    vaultState.locked = true;
    return { ok: false, locked: true, error: vaultState.loadError };
  }
  const envelope = safeJsonParse(rawVaultText);
  if (!envelope || envelope.format !== VAULT_FORMAT_ID) {
    // Never overwrite a corrupted vault — flag error safely
    vaultState.loadError = 'Vault file format unrecognized. Refusing to overwrite existing file.';
    vaultState.locked = true;
    return { ok: false, locked: true, error: vaultState.loadError };
  }

  vaultState.pinEnabled = Boolean(envelope.pinEnabled);
  vaultState.kdf = envelope.kdf || getSupportedKdf();

  if (envelope.pinEnabled) {
    vaultState.locked = true;
    vaultState.data = createDefaultVaultData();
    return { ok: true, locked: true, pinEnabled: true };
  }

  try {
    const aad = `${VAULT_FORMAT_ID}:${getWindowsUserContextId()}`;
    const dek = dpapiUnprotectBytes(envelope.wrappedDekDpapi, true);
    try {
      const plainBuf = aesGcmDecrypt(envelope.payload, dek, aad);
      const parsed = safeJsonParse(plainBuf.toString('utf-8'));
      plainBuf.fill(0);
      if (!parsed) throw new Error('Vault JSON corrupted after decryption.');
      vaultState.data = normalizeVaultPayload(parsed);
      vaultState.locked = false;
      vaultState.unlockedAtMs = Date.now();
      return { ok: true, locked: false };
    } finally {
      dek.fill(0);
    }
  } catch (err) {
    vaultState.loadError = `Failed to decrypt Vault v2: ${err.message}`;
    vaultState.locked = true;
    return { ok: false, locked: true, error: vaultState.loadError };
  }
}

export function unlockVaultWithPin(pinOrPassphrase) {
  if (!fs.existsSync(VAULT_V2_FILE)) {
    return { ok: false, error: 'Vault file not found.' };
  }
  let rawVaultText = '';
  try {
    rawVaultText = fs.readFileSync(VAULT_V2_FILE, 'utf-8');
  } catch (readErr) {
    vaultState.loadError = `Cannot read vault file (${readErr.code || readErr.message}).`;
    vaultState.locked = true;
    return { ok: false, locked: true, error: vaultState.loadError };
  }
  const envelope = safeJsonParse(rawVaultText);
  if (!envelope || envelope.format !== VAULT_FORMAT_ID || !envelope.pinEnabled) {
    return { ok: false, error: 'Vault is not PIN-locked.' };
  }

  let dpapiSecret = null;
  let pinKey = null;
  let kek = null;
  let dek = null;
  try {
    const saltBuf = Buffer.from(envelope.pinSalt, 'base64');
    const aad = `${VAULT_FORMAT_ID}:${getWindowsUserContextId()}`;
    dpapiSecret = dpapiUnprotectBytes(envelope.dpapiAnchor, true);
    pinKey = deriveKeyFromPassphrase(pinOrPassphrase, saltBuf, envelope.kdf || 'scrypt');
    kek = combineKeysHkdf(dpapiSecret, pinKey, saltBuf);
    dek = aesGcmDecrypt(envelope.wrappedDekPin, kek, `${aad}:dek`);
    const plainBuf = aesGcmDecrypt(envelope.payload, dek, aad);
    const parsed = safeJsonParse(plainBuf.toString('utf-8'));
    plainBuf.fill(0);
    if (!parsed) throw new Error('Invalid decrypted vault payload.');

    clearCachedPinKey();
    vaultState._pinKeyCache = Buffer.from(pinKey);
    vaultState._pinSaltCache = Buffer.from(saltBuf);
    vaultState.data = normalizeVaultPayload(parsed);
    vaultState.locked = false;
    vaultState.pinEnabled = true;
    vaultState.loadError = '';
    vaultState.unlockedAtMs = Date.now();
    scheduleIdleAutoLock();
    return { ok: true };
  } catch {
    return { ok: false, error: 'Incorrect Master PIN / Passphrase.' };
  } finally {
    if (dpapiSecret) dpapiSecret.fill(0);
    if (pinKey) pinKey.fill(0);
    if (kek) kek.fill(0);
    if (dek) dek.fill(0);
  }
}

export function saveVault() {
  if (vaultState.locked || vaultState.loadError) {
    return { ok: false, error: 'Cannot save while vault is locked or in error state.' };
  }

  const dek = crypto.randomBytes(32);
  let dpapiSecret = null;
  let kek = null;
  try {
    const aad = `${VAULT_FORMAT_ID}:${getWindowsUserContextId()}`;
    const plainBuf = Buffer.from(JSON.stringify(vaultState.data), 'utf-8');
    const payload = aesGcmEncrypt(plainBuf, dek, aad);
    plainBuf.fill(0);

    let envelope;
    if (vaultState.pinEnabled && Buffer.isBuffer(vaultState._pinKeyCache) && Buffer.isBuffer(vaultState._pinSaltCache)) {
      dpapiSecret = crypto.randomBytes(32);
      const dpapiAnchor = dpapiProtectBytes(dpapiSecret, true);
      kek = combineKeysHkdf(dpapiSecret, vaultState._pinKeyCache, vaultState._pinSaltCache);
      const wrappedDekPin = aesGcmEncrypt(dek, kek, `${aad}:dek`);
      envelope = {
        format: VAULT_FORMAT_ID,
        version: STUDIO_VERSION,
        pinEnabled: true,
        kdf: vaultState.kdf,
        pinSalt: vaultState._pinSaltCache.toString('base64'),
        dpapiAnchor,
        wrappedDekPin,
        payload,
        updatedAt: new Date().toISOString()
      };
    } else {
      const wrappedDekDpapi = dpapiProtectBytes(dek, true);
      envelope = {
        format: VAULT_FORMAT_ID,
        version: STUDIO_VERSION,
        pinEnabled: false,
        kdf: getSupportedKdf(),
        wrappedDekDpapi,
        payload,
        updatedAt: new Date().toISOString()
      };
    }

    writeAtomicVaultFile(JSON.stringify(envelope, null, 2));
    touchVaultActivity();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  } finally {
    dek.fill(0);
    if (dpapiSecret) dpapiSecret.fill(0);
    if (kek) kek.fill(0);
  }
}

export function setMasterPin(newPin) {
  if (vaultState.locked) return { ok: false, error: 'Unlock vault before changing Master PIN.' };
  const cleanPin = String(newPin || '');
  if (cleanPin.length < 6) {
    return { ok: false, error: 'Master PIN / Passphrase must be at least 6 characters.' };
  }
  const saltBuf = crypto.randomBytes(32);
  const kdf = getSupportedKdf();
  const pinKey = deriveKeyFromPassphrase(cleanPin, saltBuf, kdf);
  clearCachedPinKey();
  vaultState._pinKeyCache = pinKey;
  vaultState._pinSaltCache = saltBuf;
  vaultState.pinEnabled = true;
  vaultState.kdf = kdf;
  const saved = saveVault();
  if (saved.ok) scheduleIdleAutoLock();
  return saved;
}

export function removeMasterPin() {
  if (vaultState.locked) return { ok: false, error: 'Unlock vault first.' };
  clearCachedPinKey();
  vaultState.pinEnabled = false;
  if (vaultState.idleLockTimer) {
    clearTimeout(vaultState.idleLockTimer);
    vaultState.idleLockTimer = null;
  }
  return saveVault();
}

// ============================================================================
// 5. CROSS-PC ENCRYPTED BACKUP & RESTORE (.drvault — ZERO DPAPI LOCK-IN)
// ============================================================================

export function exportEncryptedBackup(passphrase) {
  if (vaultState.locked) return { ok: false, error: 'Unlock vault before exporting backup.' };
  const cleanPass = String(passphrase || '');
  if (cleanPass.length < 8) {
    return { ok: false, error: 'Backup passphrase must be at least 8 characters.' };
  }
  const saltBuf = crypto.randomBytes(32);
  const kdf = getSupportedKdf();
  const key = deriveKeyFromPassphrase(cleanPass, saltBuf, kdf);
  try {
    const plainBuf = Buffer.from(JSON.stringify(vaultState.data), 'utf-8');
    const payload = aesGcmEncrypt(plainBuf, key, BACKUP_FORMAT_ID);
    plainBuf.fill(0);
    const backupDoc = {
      format: BACKUP_FORMAT_ID,
      version: STUDIO_VERSION,
      kdf,
      salt: saltBuf.toString('base64'),
      exportedAt: new Date().toISOString(),
      payload
    };
    return { ok: true, content: JSON.stringify(backupDoc, null, 2) };
  } finally {
    key.fill(0);
  }
}

export function importEncryptedBackup(backupJsonStr, passphrase) {
  if (vaultState.locked) return { ok: false, error: 'Unlock vault before importing backup.' };
  const doc = safeJsonParse(backupJsonStr);
  if (!doc || doc.format !== BACKUP_FORMAT_ID || !doc.salt || !doc.payload) {
    return { ok: false, error: 'Invalid .drvault backup file.' };
  }
  const saltBuf = Buffer.from(doc.salt, 'base64');
  const key = deriveKeyFromPassphrase(String(passphrase || ''), saltBuf, doc.kdf || 'scrypt');
  try {
    const plainBuf = aesGcmDecrypt(doc.payload, key, BACKUP_FORMAT_ID);
    const parsed = safeJsonParse(plainBuf.toString('utf-8'));
    plainBuf.fill(0);
    if (!parsed || typeof parsed !== 'object') {
      return { ok: false, error: 'Backup payload is malformed.' };
    }
    const normalized = normalizeVaultPayload(parsed);
    // Merge global defaults and repositories cleanly without wiping unrelated local settings
    vaultState.data.globalDefaults = {
      ...(vaultState.data.globalDefaults || {}),
      ...(normalized.globalDefaults || {})
    };
    vaultState.data.repositories = {
      ...vaultState.data.repositories,
      ...normalized.repositories
    };
    const saved = saveVault();
    return saved.ok
      ? { ok: true, importedCount: Object.keys(normalized.repositories).length }
      : saved;
  } catch {
    return { ok: false, error: 'Wrong backup passphrase or tampered backup file.' };
  } finally {
    key.fill(0);
  }
}

// ============================================================================
// 6. REPOSITORY PROFILE & GLOBAL SETTINGS HELPERS
// ============================================================================

function normalizeRepoKey(repoPath) {
  return path.resolve(String(repoPath || '').trim()).toLowerCase();
}

export function getGlobalSettings() {
  return { ...vaultState.data.globalSettings };
}

export function updateGlobalSettings(updates) {
  if (vaultState.locked) return { ok: false, error: 'Vault is locked.' };
  vaultState.data.globalSettings = {
    ...vaultState.data.globalSettings,
    ...updates
  };
  return saveVault();
}

function _rawGetRepoProfile(repoPath, includeSecrets = false) {
  if (!repoPath || vaultState.locked) return null;
  const key = normalizeRepoKey(repoPath);
  const resolved = path.resolve(repoPath);
  const existing = vaultState.data.repositories[key] || {};
  const folderName = path.basename(resolved);

  const envMap = (existing.envOverrides && typeof existing.envOverrides === 'object')
    ? existing.envOverrides
    : {};

  const profile = {
    repoPath: resolved,
    folderName,
    pinned: Boolean(existing.pinned),
    sandboxOverrideDir: existing.sandboxOverrideDir || '',
    buildMode: existing.buildMode || 'auto',
    buildCommand: existing.buildCommand || '',
    outputDir: existing.outputDir || '',
    livePort: Number(existing.livePort || 0),
    spaFallback: Boolean(existing.spaFallback),
    safeModeIgnoreScripts: Boolean(existing.safeModeIgnoreScripts),
    gitRemoteName: existing.gitRemoteName || 'origin',
    gitRemoteUrl: existing.gitRemoteUrl || '',
    gitBranch: existing.gitBranch || '',
    hasGitPat: Boolean(existing.gitPatToken),
    cfAccountId: existing.cfAccountId || '',
    cfProjectName: existing.cfProjectName || folderName,
    cfCustomHostname: existing.cfCustomHostname || '',
    namedTunnelHost: existing.namedTunnelHost === '::1' ? '::1' : '127.0.0.1',
    namedTunnelPort: Number(existing.namedTunnelPort || 0),
    cfAutoSyncIngress: Boolean(existing.cfAutoSyncIngress),
    hasCfCredentials: Boolean(existing.cfAccountId && existing.cfApiToken),
    hasCfNamedTunnelToken: Boolean(existing.cfNamedTunnelToken),
    envKeyCount: Object.keys(envMap).length,
    envKeys: Object.keys(envMap),
    buildStatsHistory: Array.isArray(existing.buildStatsHistory) ? existing.buildStatsHistory.slice(-10) : [],
    lastTestedIso: existing.lastTestedIso || '',
    lastDeployedIso: existing.lastDeployedIso || ''
  };

  if (includeSecrets) {
    profile.gitPatToken = existing.gitPatToken || '';
    profile.cfApiToken = existing.cfApiToken || '';
    profile.cfNamedTunnelToken = existing.cfNamedTunnelToken || '';
    profile.envOverrides = { ...envMap };
  }

  return profile;
}

export function upsertRepoProfile(repoPath, updates = {}) {
  if (!repoPath || vaultState.locked) return null;
  const key = normalizeRepoKey(repoPath);
  const current = _rawGetRepoProfile(repoPath, true) || {};
  const merged = {
    ...current,
    ...updates,
    repoPath: path.resolve(repoPath)
  };

  // Preserve secrets when UI sends undefined or masked placeholder
  for (const secretField of ['cfApiToken', 'gitPatToken', 'cfNamedTunnelToken']) {
    if (updates[secretField] === undefined || updates[secretField] === '••••••••') {
      merged[secretField] = current[secretField] || '';
    }
  }
  if (updates.envOverrides === undefined) {
    merged.envOverrides = current.envOverrides || {};
  }

  // Strip derived display-only flags before saving
  delete merged.hasGitPat;
  delete merged.hasCfCredentials;
  delete merged.hasCfNamedTunnelToken;
  delete merged.envKeyCount;
  delete merged.envKeys;

  vaultState.data.repositories[key] = merged;
  vaultState.data.globalSettings.lastActiveRepoPath = merged.repoPath;
  saveVault();
  return getRepoProfile(repoPath, false);
}

export function deleteRepoProfile(repoPath) {
  if (!repoPath || vaultState.locked) return false;
  const key = normalizeRepoKey(repoPath);
  if (vaultState.data.repositories[key]) {
    delete vaultState.data.repositories[key];
    saveVault();
    return true;
  }
  return false;
}

export function listRepoProfiles() {
  if (vaultState.locked) return [];
  return Object.values(vaultState.data.repositories || {})
    .filter((r) => r && r.repoPath)
    .map((r) => getRepoProfile(r.repoPath, false));
}

export function recordBuildMetric(repoPath, metric) {
  if (!repoPath || vaultState.locked) return;
  const cur = getRepoProfile(repoPath, true);
  if (!cur) return;
  const history = Array.isArray(cur.buildStatsHistory) ? [...cur.buildStatsHistory] : [];
  history.push({
    ts: new Date().toISOString(),
    status: metric.status || 'UNKNOWN',
    durationSec: Number(metric.durationSec || 0),
    totalKB: Number(metric.totalKB || 0),
    jsKB: Number(metric.jsKB || 0),
    cssKB: Number(metric.cssKB || 0),
    imagesKB: Number(metric.imagesKB || 0),
    routes: Number(metric.routes || 0)
  });
  upsertRepoProfile(repoPath, { buildStatsHistory: history.slice(-10) });
}

export function collectActiveSecretsForRedaction() {
  if (vaultState.locked) return [];
  const list = [];
  const gd = vaultState.data?.globalDefaults;
  if (gd) {
    if (gd.gitPat) list.push(gd.gitPat);
    if (gd.cfApiToken) list.push(gd.cfApiToken);
    if (gd.cfNamedTunnelToken) list.push(gd.cfNamedTunnelToken);
  }
  for (const r of Object.values(vaultState.data.repositories || {})) {
    if (!r) continue;
    if (r.gitPatToken) list.push(r.gitPatToken);
    if (r.cfApiToken) list.push(r.cfApiToken);
    if (r.cfNamedTunnelToken) list.push(r.cfNamedTunnelToken);
    if (r.envOverrides && typeof r.envOverrides === 'object') {
      for (const v of Object.values(r.envOverrides)) {
        if (typeof v === 'string' && v.length >= 8) list.push(v);
      }
    }
  }
  return list;
}

export function getSandboxPaths(activeRepoPath = '') {
  const prof = activeRepoPath ? getRepoProfile(activeRepoPath, false) : null;
  const rawBase = (prof && prof.sandboxOverrideDir)
    ? prof.sandboxOverrideDir
    : (vaultState.data.globalSettings.sandboxBaseDir || DEFAULT_SYSTEM_SANDBOX);
  const base = path.resolve(rawBase);

  const lower = base.toLowerCase();
  const container = (
    lower.endsWith('sandbox') ||
    lower.endsWith('testbuild') ||
    lower.endsWith('sandboxbuild') ||
    lower.endsWith('_dryrun_sandbox_workspace')
  )
    ? base
    : path.join(base, '_DryRun_Sandbox_Workspace');

  return {
    base,
    container,
    workDir: path.join(container, '_ephemeral_sandbox_run'),
    lastStateDir: path.join(container, '_last_state'),
    engineCacheDir: path.join(container, '_engine_cache'),
    browserProfileDir: path.join(container, '_browser_ui_state'),
    cfLogsDir: path.join(container, '_cloud_error_logs'),
    backupsDir: path.join(container, '_backups'),
    exportsDir: path.join(container, '_exports')
  };
}

// ============================================================================
// GLOBAL ACCOUNT DEFAULTS & PER-PROJECT OVERRIDE INHERITANCE
// ============================================================================


let _ghTokenCache = { token: '', checkedAt: 0 };

export function getGhCliTokenCached(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && now - _ghTokenCache.checkedAt < 60000) {
    return _ghTokenCache.token;
  }
  let tok = '';
  try {
    tok = execFileSync('gh', ['auth', 'token'], {
      encoding: 'utf-8',
      windowsHide: true,
      timeout: 2000,
      stdio: ['ignore', 'pipe', 'ignore']
    }).trim();
  } catch {
    tok = '';
  }
  _ghTokenCache = { token: tok, checkedAt: now };
  return tok;
}

export function getGlobalDefaults(includeSecrets = false) {
  const store = vaultState.data || {};
  const g = store.globalDefaults || {};
  const base = {
    cfAccountId: String(g.cfAccountId || ''),
    cfCustomHostname: String(g.cfCustomHostname || ''),
    namedTunnelHost: g.namedTunnelHost === '::1' ? '::1' : '127.0.0.1',
    namedTunnelPort: Number(g.namedTunnelPort || 0),
    cfAutoSyncIngress: Boolean(g.cfAutoSyncIngress),
    hasGitPat: Boolean(g.gitPat),
    hasGhCliAuth: Boolean(getGhCliTokenCached()),
    hasCfApiToken: Boolean(g.cfApiToken),
    hasCfNamedTunnelToken: Boolean(g.cfNamedTunnelToken)
  };
  if (includeSecrets) {
    return {
      ...base,
      gitPat: String(g.gitPat || ''),
      cfApiToken: String(g.cfApiToken || ''),
      cfNamedTunnelToken: String(g.cfNamedTunnelToken || '')
    };
  }
  return base;
}

export function upsertGlobalDefaults(updates = {}) {
  if (vaultState.locked) {
    return { ok: false, error: 'Vault is locked. Unlock Vault first.' };
  }
  if (!vaultState.data) vaultState.data = createDefaultVaultData();
  const existing = vaultState.data.globalDefaults || {};
  const next = { ...existing };

  if (updates.cfAccountId !== undefined) next.cfAccountId = String(updates.cfAccountId || '').trim();
  if (updates.cfCustomHostname !== undefined) next.cfCustomHostname = String(updates.cfCustomHostname || '').trim();
  if (updates.namedTunnelHost !== undefined) next.namedTunnelHost = updates.namedTunnelHost === '::1' ? '::1' : '127.0.0.1';
  if (updates.namedTunnelPort !== undefined) {
    const np = Number(updates.namedTunnelPort || 0);
    next.namedTunnelPort = (np >= 1024 && np <= 65535) ? Math.floor(np) : 0;
  }
  if (updates.cfAutoSyncIngress !== undefined) next.cfAutoSyncIngress = Boolean(updates.cfAutoSyncIngress);

  // Only overwrite secrets when a new non-empty value is supplied (or explicit clear flag)
  if (updates.clearGitPat) next.gitPat = '';
  else if (typeof updates.gitPat === 'string' && updates.gitPat.trim()) next.gitPat = updates.gitPat.trim();

  if (updates.clearCfApiToken) next.cfApiToken = '';
  else if (typeof updates.cfApiToken === 'string' && updates.cfApiToken.trim()) next.cfApiToken = updates.cfApiToken.trim();

  if (updates.clearCfNamedTunnelToken) next.cfNamedTunnelToken = '';
  else if (typeof updates.cfNamedTunnelToken === 'string' && updates.cfNamedTunnelToken.trim()) next.cfNamedTunnelToken = updates.cfNamedTunnelToken.trim();

  vaultState.data.globalDefaults = next;
  const saved = saveVault();
  if (!saved.ok) return saved;
  return { ok: true, defaults: getGlobalDefaults(false) };
}

export function getRepoProfile(repoDir, includeSecrets = false) {
  const raw = _rawGetRepoProfile(repoDir, includeSecrets) || {};
  const g = getGlobalDefaults(includeSecrets);

  if (includeSecrets) {
    const ghTok = getGhCliTokenCached();
    const effGitPat = raw.gitPatToken || raw.gitPat || g.gitPat || ghTok || '';
    const effCfAcc = raw.cfAccountId || g.cfAccountId || '';
    const effCfApi = raw.cfApiToken || g.cfApiToken || '';
    const effCfTun = raw.cfNamedTunnelToken || g.cfNamedTunnelToken || '';
    return {
      ...raw,
      gitPatToken: effGitPat,
      gitPat: effGitPat,
      gitAuthSource: (raw.gitPatToken || raw.gitPat) ? 'project-pat' : (g.gitPat ? 'global-pat' : (ghTok ? 'gh-cli' : 'git-credential-manager')),
      hasGitPat: Boolean(effGitPat),
      cfAccountId: effCfAcc,
      cfApiToken: effCfApi,
      cfNamedTunnelToken: effCfTun,
      cfCustomHostname: raw.cfCustomHostname || g.cfCustomHostname || '',
      namedTunnelHost: raw.namedTunnelHost || g.namedTunnelHost || '127.0.0.1',
      namedTunnelPort: Number(raw.namedTunnelPort || g.namedTunnelPort || 0),
      cfAutoSyncIngress: raw.cfAutoSyncIngress !== undefined ? Boolean(raw.cfAutoSyncIngress) : Boolean(g.cfAutoSyncIngress),
      hasCfCredentials: Boolean(effCfAcc && effCfApi),
      hasCfNamedTunnelToken: Boolean(effCfTun)
    };
  }

  const effHasCfCreds = Boolean(raw.hasCfCredentials || ((raw.cfAccountId || g.cfAccountId) && g.hasCfApiToken));
  const effHasTunTok = Boolean(raw.hasCfNamedTunnelToken || g.hasCfNamedTunnelToken);
  const effHasGitPat = Boolean(raw.hasGitPat || g.hasGitPat || g.hasGhCliAuth);
  return {
    ...raw,
    hasGitPat: effHasGitPat,
    hasCfCredentials: effHasCfCreds,
    hasCfNamedTunnelToken: effHasTunTok,
    effectiveCfAccountId: raw.cfAccountId || g.cfAccountId || '',
    effectiveCfCustomHostname: raw.cfCustomHostname || g.cfCustomHostname || '',
    inherited: {
      cfAccountId: g.cfAccountId,
      cfCustomHostname: g.cfCustomHostname,
      namedTunnelHost: g.namedTunnelHost,
      cfAutoSyncIngress: g.cfAutoSyncIngress,
      hasGitPat: g.hasGitPat,
      hasGhCliAuth: g.hasGhCliAuth,
      hasCfApiToken: g.hasCfApiToken,
      hasCfNamedTunnelToken: g.hasCfNamedTunnelToken
    }
  };
}
