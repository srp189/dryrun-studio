// File: src/cloud-deployer.mjs
// Dry Run Studio v2.0.0 — Check it on localhost before it goes to cloud.
// Copyright (c) 2026 Dry Run Studio • MIT Open-Source License

import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import {
  getRepoProfile,
  upsertRepoProfile,
  listRepoProfiles,
  getSandboxPaths
} from './crypto-vault.mjs';
import {
  sandboxState,
  stripAnsiCodes,
  sendLog,
  sendStatus,
  runPreflightGuardOnSandbox,
  promoteSourceToRollingBaseline,
  stopFileWatcher
} from './sandbox-engine.mjs';
import { createExternalRepoBackup } from './repo-tools.mjs';

let cfPollTimer = null;
let isDeploying = false;

// ============================================================================
// 1. SAFE GIT EXECUTOR (CONFIG-ISOLATED + ENV-BASED PAT AUTH)
// ============================================================================

function buildGitAuthEnv(patToken = '', allowInteractivePrompt = false) {
  const env = {
    ...process.env,
    GIT_TERMINAL_PROMPT: allowInteractivePrompt ? '1' : '0'
  };
  if (patToken) {
    const basicAuth = Buffer.from(`x-access-token:${patToken}`, 'utf-8').toString('base64');
    // Passed via env vars only — NEVER exposed in Windows process command lines!
    env.GIT_CONFIG_COUNT = '1';
    env.GIT_CONFIG_KEY_0 = 'http.extraheader';
    env.GIT_CONFIG_VALUE_0 = `AUTHORIZATION: basic ${basicAuth}`;
  }
  return env;
}

export function runGitSafe(argsArray, cwdDir, {
  stream = true,
  safeReadOnly = false,
  patToken = '',
  allowPrompt = false
} = {}) {
  return new Promise((resolve) => {
    let stdoutBuf = '';
    let stderrBuf = '';

    const finalArgs = safeReadOnly
      ? ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=NUL', '-c', 'core.sshCommand=false', ...argsArray]
      : [...argsArray];

    const proc = spawn('git', finalArgs, {
      cwd: cwdDir || process.cwd(),
      shell: false,
      windowsHide: true,
      env: buildGitAuthEnv(patToken, allowPrompt)
    });

    proc.stdout.on('data', (chunk) => {
      const s = chunk.toString();
      stdoutBuf += s;
      if (stream) {
        s.split(/\r?\n/).forEach((line) => { if (line.trim()) sendLog(line, 'stdout', 'deploy'); });
      }
    });

    proc.stderr.on('data', (chunk) => {
      const s = chunk.toString();
      stderrBuf += s;
      if (stream) {
        s.split(/\r?\n/).forEach((line) => { if (line.trim()) sendLog(line, 'stderr', 'deploy'); });
      }
    });

    proc.on('error', (err) => resolve({ code: 1, stdout: stdoutBuf, stderr: err.message }));
    proc.on('close', (code) => resolve({ code: code ?? 0, stdout: stdoutBuf.trim(), stderr: stderrBuf.trim() }));
  });
}

export async function checkGitEnvironmentStatus() {
  const verRes = await runGitSafe(['--version'], process.cwd(), { stream: false, safeReadOnly: true });
  if (verRes.code !== 0 || !verRes.stdout.toLowerCase().includes('git version')) {
    return { gitInstalled: false, version: '', userName: '', userEmail: '', credentialHelper: '' };
  }
  const nameRes = await runGitSafe(['config', '--global', 'user.name'], process.cwd(), { stream: false, safeReadOnly: true });
  const emailRes = await runGitSafe(['config', '--global', 'user.email'], process.cwd(), { stream: false, safeReadOnly: true });
  const helperRes = await runGitSafe(['config', 'credential.helper'], process.cwd(), { stream: false, safeReadOnly: true });

  return {
    gitInstalled: true,
    version: verRes.stdout.replace(/^git version\s*/i, '').trim(),
    userName: nameRes.stdout || '',
    userEmail: emailRes.stdout || '',
    credentialHelper: helperRes.stdout || 'manager'
  };
}

export async function configureGitGlobalAuthor({ userName, userEmail }) {
  const cleanName = String(userName || '').trim();
  const cleanEmail = String(userEmail || '').trim();
  if (!cleanName || !cleanEmail) {
    return { ok: false, error: 'Both Git Author Name and Email are required.' };
  }
  await runGitSafe(['config', '--global', 'user.name', cleanName], process.cwd(), { stream: false });
  await runGitSafe(['config', '--global', 'user.email', cleanEmail], process.cwd(), { stream: false });
  await runGitSafe(['config', '--global', 'credential.helper', 'manager'], process.cwd(), { stream: false });
  sendLog(`[GIT SETUP] Configured global Git author: ${cleanName} <${cleanEmail}>`, 'success', 'deploy');
  return { ok: true, status: await checkGitEnvironmentStatus() };
}

export function installGitViaWinget() {
  return new Promise((resolve) => {
    sendLog('[GIT INSTALLER] Installing official Git for Windows via winget...', 'cmd', 'deploy');
    const proc = spawn(
      'winget.exe',
      ['install', '--id', 'Git.Git', '-e', '--source', 'winget', '--accept-package-agreements', '--accept-source-agreements'],
      { shell: false, windowsHide: true }
    );
    proc.stdout.on('data', (c) => c.toString().split(/\r?\n/).forEach((l) => l.trim() && sendLog(l, 'stdout', 'deploy')));
    proc.stderr.on('data', (c) => c.toString().split(/\r?\n/).forEach((l) => l.trim() && sendLog(l, 'stderr', 'deploy')));
    proc.on('error', (err) => {
      sendLog(`[GIT INSTALLER ERROR] ${err.message}`, 'error', 'deploy');
      resolve({ ok: false, error: err.message });
    });
    proc.on('close', (code) => {
      if (code === 0) {
        sendLog('[SUCCESS] Git for Windows installed! Restart Dry Run Studio if PATH requires refresh.', 'success', 'deploy');
        resolve({ ok: true });
      } else {
        sendLog(`[NOTICE] Winget exited with code ${code}. Install manually from https://git-scm.com/download/win`, 'stderr', 'deploy');
        resolve({ ok: false, code });
      }
    });
  });
}

export async function initGitRepositoryIfNeeded(repoDir, branch = 'main', remoteName = 'origin', remoteUrl = '') {
  const resolved = path.resolve(repoDir);
  const gitDir = path.join(resolved, '.git');
  if (!fs.existsSync(gitDir)) {
    sendLog(`[GIT INIT] Initializing new Git repository in ${resolved}...`, 'info', 'deploy');
    await runGitSafe(['init', '-b', branch || 'main'], resolved, { stream: true });
  }
  if (remoteUrl && remoteUrl.trim()) {
    const remCheck = await runGitSafe(['remote'], resolved, { stream: false, safeReadOnly: true });
    const list = remCheck.stdout.split(/\r?\n/).map((s) => s.trim());
    if (list.includes(remoteName)) {
      await runGitSafe(['remote', 'set-url', remoteName, remoteUrl.trim()], resolved, { stream: false });
    } else {
      await runGitSafe(['remote', 'add', remoteName, remoteUrl.trim()], resolved, { stream: false });
    }
  }
  return inspectGitRepositoryAndProfile(resolved, false);
}

// ============================================================================
// 2. REPO INSPECTOR (WITH PROACTIVE AHEAD / BEHIND GITHUB SYNC CHECK)
// ============================================================================

export async function inspectGitRepositoryAndProfile(repoDir, checkRemoteSync = true) {
  const gitEnv = await checkGitEnvironmentStatus();
  if (!repoDir || !fs.existsSync(repoDir)) {
    return { isGit: false, gitEnv, error: 'Repository folder does not exist.' };
  }

  const resolved = path.resolve(repoDir);
  const profile = getRepoProfile(resolved, false);
  const secretProfile = getRepoProfile(resolved, true);
  const gitFolder = path.join(resolved, '.git');

  if (!gitEnv.gitInstalled) {
    return { isGit: false, gitEnv, error: 'Git is not installed on this PC.', profile };
  }
  if (!fs.existsSync(gitFolder)) {
    return { isGit: false, gitEnv, error: 'No .git repository initialized in this project folder yet.', profile };
  }

  const branchRes = await runGitSafe(['rev-parse', '--abbrev-ref', 'HEAD'], resolved, { stream: false, safeReadOnly: true });
  const remoteRes = await runGitSafe(['remote', '-v'], resolved, { stream: false, safeReadOnly: true });
  const statusRes = await runGitSafe(['status', '--porcelain'], resolved, { stream: false, safeReadOnly: true });
  const hasLockFile = fs.existsSync(path.join(gitFolder, 'index.lock'));

  const remotes = [];
  const seenRemotes = new Set();
  remoteRes.stdout.split(/\r?\n/).forEach((line) => {
    const m = line.match(/^(\S+)\s+(\S+)\s+\(push\)/);
    if (m && !seenRemotes.has(m[1])) {
      seenRemotes.add(m[1]);
      remotes.push({ name: m[1], url: m[2].replace(/^https:\/\/[^@]+@/, 'https://') });
    }
  });

  const detectedBranch = (branchRes.code === 0 && branchRes.stdout && branchRes.stdout !== 'HEAD')
    ? branchRes.stdout
    : (profile?.gitBranch || 'main');
  const primaryRemote = remotes[0] || { name: 'origin', url: '' };

  const isAlreadySaved = listRepoProfiles().some((r) => path.resolve(r.repoPath).toLowerCase() === resolved.toLowerCase());
  const updatedProfile = isAlreadySaved
    ? upsertRepoProfile(resolved, {
        gitRemoteName: profile?.gitRemoteName || primaryRemote.name,
        gitRemoteUrl: primaryRemote.url || profile?.gitRemoteUrl || '',
        gitBranch: detectedBranch
      })
    : {
        ...(profile || {}),
        gitRemoteName: profile?.gitRemoteName || primaryRemote.name,
        gitRemoteUrl: primaryRemote.url || profile?.gitRemoteUrl || '',
        gitBranch: detectedBranch
      };

  // Proactive Ahead / Behind check against GitHub remote
  let ahead = 0;
  let behind = 0;
  let syncChecked = false;
  if (checkRemoteSync && primaryRemote.url) {
    const rName = updatedProfile?.gitRemoteName || primaryRemote.name || 'origin';
    const fetchRes = await runGitSafe(['fetch', '--quiet', rName, detectedBranch], resolved, {
      stream: false,
      safeReadOnly: true,
      patToken: secretProfile?.gitPatToken || ''
    });
    if (fetchRes.code === 0) {
      const cntRes = await runGitSafe(
        ['rev-list', '--left-right', '--count', `HEAD...${rName}/${detectedBranch}`],
        resolved,
        { stream: false, safeReadOnly: true }
      );
      if (cntRes.code === 0 && cntRes.stdout) {
        const parts = cntRes.stdout.trim().split(/\s+/).map(Number);
        if (parts.length === 2 && !Number.isNaN(parts[0]) && !Number.isNaN(parts[1])) {
          ahead = parts[0];
          behind = parts[1];
          syncChecked = true;
        }
      }
    }
  }

  const changedFiles = statusRes.stdout
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0)
    .map((l) => ({ code: l.slice(0, 2).trim(), file: l.slice(3).trim() }));

  return {
    isGit: true,
    gitEnv,
    branch: detectedBranch,
    remotes,
    changedFiles,
    hasLockFile,
    sync: { checked: syncChecked, ahead, behind },
    profile: updatedProfile
  };
}

// ============================================================================
// 3. PULL, PUSH & 3-TIER CONFLICT RECOVERY (WITH EXTERNAL .ZIP SAFETY BACKUP)
// ============================================================================

export async function pullFromGitHub({ repoDir, remoteName = 'origin', branch = '', rebase = true }) {
  const resolved = path.resolve(repoDir);
  const fullProfile = getRepoProfile(resolved, true);
  const targetBranch = branch || fullProfile?.gitBranch || 'main';
  const rName = remoteName || fullProfile?.gitRemoteName || 'origin';

  sendLog(`[GIT PULL] Pulling latest commits from ${rName}/${targetBranch} (${rebase ? 'rebase + autostash' : 'merge'})...`, 'cmd', 'deploy');
  const args = rebase
    ? ['pull', '--rebase', '--autostash', rName, targetBranch]
    : ['pull', rName, targetBranch];

  const res = await runGitSafe(args, resolved, {
    stream: true,
    patToken: fullProfile?.gitPatToken || '',
    allowPrompt: !fullProfile?.gitPatToken
  });

  if (res.code !== 0) {
    sendLog(`[GIT PULL ERROR] ${res.stderr || res.stdout}`, 'error', 'deploy');
    return { ok: false, error: res.stderr || res.stdout };
  }
  sendLog('[SUCCESS] Local repository synced with GitHub!', 'success', 'deploy');
  return { ok: true };
}

export async function executeGitPushWorkflow({
  repoDir,
  remoteName = 'origin',
  remoteUrl = '',
  branch = '',
  commitMessage = 'Update and deploy',
  cleanLockFirst = false,
  forceWithLease = false,
  autoPromoteBaseline = true
}) {
  if (isDeploying) return { ok: false, error: 'A deployment task is already running.' };
  isDeploying = true;

  try {
    const gitEnv = await checkGitEnvironmentStatus();
    if (!gitEnv.gitInstalled) {
      throw new Error('Git is not installed on this PC. Open Git & Auth Setup first.');
    }
    if (!gitEnv.userName || !gitEnv.userEmail) {
      throw new Error('Git Author Name and Email are not configured on this PC. Open Git & Auth Setup first.');
    }

    const resolvedRepo = path.resolve(repoDir);
    const fullProfile = getRepoProfile(resolvedRepo, true);

    if (!fs.existsSync(path.join(resolvedRepo, '.git'))) {
      if (remoteUrl || fullProfile?.gitRemoteUrl) {
        await initGitRepositoryIfNeeded(
          resolvedRepo,
          branch || fullProfile?.gitBranch || 'main',
          remoteName,
          remoteUrl || fullProfile?.gitRemoteUrl
        );
      } else {
        throw new Error(`No .git repository found in ${resolvedRepo}. Set a Git Remote URL in Project Profile.`);
      }
    }

    sendLog('================================================================', 'cmd', 'deploy');
    sendLog(`GITHUB PUSH WORKFLOW: ${path.basename(resolvedRepo)}`, 'cmd', 'deploy');
    sendLog('================================================================', 'cmd', 'deploy');

    const lockFile = path.join(resolvedRepo, '.git', 'index.lock');
    if (cleanLockFirst && fs.existsSync(lockFile)) {
      sendLog('[GIT RECOVERY] Removing stale .git/index.lock...', 'info', 'deploy');
      try { fs.unlinkSync(lockFile); } catch {}
    }

    const effectiveRemoteUrl = (remoteUrl || fullProfile?.gitRemoteUrl || '').trim();
    if (effectiveRemoteUrl) {
      const checkRem = await runGitSafe(['remote'], resolvedRepo, { stream: false, safeReadOnly: true });
      const existingRemotes = checkRem.stdout.split(/\r?\n/).map((s) => s.trim());
      if (existingRemotes.includes(remoteName)) {
        await runGitSafe(['remote', 'set-url', remoteName, effectiveRemoteUrl], resolvedRepo, { stream: false });
      } else {
        await runGitSafe(['remote', 'add', remoteName, effectiveRemoteUrl], resolvedRepo, { stream: false });
      }
    }

    // Pre-Flight Security Guard before pushing
    const secretIssues = runPreflightGuardOnSandbox(resolvedRepo).filter((i) => i.severity === 'HIGH');
    if (secretIssues.length > 0) {
      secretIssues.forEach((iss) => sendLog(`[SECURITY BLOCK] ${iss.rule} in ${iss.file}:${iss.line}`, 'error', 'deploy'));
      throw new Error(`Push blocked by Pre-Flight Security Guard (${secretIssues.length} critical issue(s)).`);
    }

    sendLog('[1/3] Staging repository changes (git add -A)...', 'info', 'deploy');
    const addRes = await runGitSafe(['add', '-A'], resolvedRepo, { stream: true });
    if (addRes.code !== 0) throw new Error(`git add failed: ${addRes.stderr}`);

    const statusCheck = await runGitSafe(['status', '--porcelain'], resolvedRepo, { stream: false, safeReadOnly: true });
    if (statusCheck.stdout.length > 0) {
      const safeMsg = String(commitMessage || 'Update and deploy').trim().slice(0, 200);
      sendLog(`[2/3] Creating commit: "${safeMsg}"...`, 'info', 'deploy');
      const commitRes = await runGitSafe(['commit', '-m', safeMsg], resolvedRepo, { stream: true });
      if (commitRes.code !== 0) throw new Error(`git commit failed: ${commitRes.stderr || commitRes.stdout}`);
    } else {
      sendLog('[2/3] Working tree clean — pushing existing commits...', 'info', 'deploy');
    }

    const targetBranch = branch || fullProfile?.gitBranch || 'main';
    const pushArgs = ['push', '-u', ...(forceWithLease ? ['--force-with-lease'] : []), remoteName, targetBranch];

    sendLog(`[3/3] Pushing to GitHub (${remoteName} -> ${targetBranch}${forceWithLease ? ' --force-with-lease' : ''})...`, 'cmd', 'deploy');
    const pushRes = await runGitSafe(pushArgs, resolvedRepo, {
      stream: true,
      patToken: fullProfile?.gitPatToken || '',
      allowPrompt: !fullProfile?.gitPatToken
    });

    if (pushRes.code !== 0) {
      const errOut = `${pushRes.stderr}\n${pushRes.stdout}`;
      const isRemoteAheadConflict = /non-fast-forward|fetch first|rejected|Updates were rejected|failed to push some refs/i.test(errOut);
      isDeploying = false;
      sendLog(`[GIT PUSH REJECTED] ${isRemoteAheadConflict ? 'GitHub has newer commits (e.g., from Web UI edits). Choose a recovery option.' : errOut}`, 'error', 'deploy');
      return { ok: false, conflict: isRemoteAheadConflict, error: pushRes.stderr || pushRes.stdout };
    }

    upsertRepoProfile(resolvedRepo, {
      gitRemoteName: remoteName,
      gitBranch: targetBranch,
      lastDeployedIso: new Date().toISOString()
    });

    sendLog('[SUCCESS] Repository pushed to GitHub!', 'success', 'deploy');
    if (autoPromoteBaseline) {
      await promoteSourceToRollingBaseline(resolvedRepo);
    }

    isDeploying = false;
    return { ok: true };
  } catch (err) {
    sendLog(`[GIT PUSH ERROR] ${err.message}`, 'error', 'deploy');
    isDeploying = false;
    return { ok: false, error: err.message };
  }
}

function validateDestructiveTargetSafety(resolvedRepo) {
  const lower = resolvedRepo.toLowerCase();
  const home = path.resolve(os.homedir()).toLowerCase();
  if (/^[a-z]:\\?$/i.test(resolvedRepo)) return 'Refusing to wipe a drive root directory.';
  if (lower === home || lower === path.join(home, 'desktop') || lower === path.join(home, 'documents')) {
    return 'Refusing to wipe user home / Desktop / Documents folder.';
  }
  return '';
}

// 3-Tier Git Conflict Recovery:
// - 'pull-rebase-push': Pulls remote edits via rebase+autostash, then retries push
// - 'hard-reset': Creates external .zip backup, then resets local repo cleanly to origin/<branch>
// - 'fresh-clone': Verifies remote, creates external .zip backup, clears folder, and clones fresh from GitHub
// - 'force-with-lease': Creates external .zip backup, then pushes with --force-with-lease
export async function recoverGitRepository({
  repoDir,
  strategy = 'pull-rebase-push',
  remoteName = 'origin',
  remoteUrl = '',
  branch = '',
  commitMessage = 'Update and deploy'
}) {
  const resolved = path.resolve(repoDir || '');
  const fullProfile = getRepoProfile(resolved, true);
  const targetBranch = branch || fullProfile?.gitBranch || 'main';
  const rName = remoteName || fullProfile?.gitRemoteName || 'origin';
  const effectiveUrl = (remoteUrl || fullProfile?.gitRemoteUrl || '').trim();
  const pat = fullProfile?.gitPatToken || '';

  if (strategy === 'pull-rebase-push') {
    const pullRes = await pullFromGitHub({ repoDir: resolved, remoteName: rName, branch: targetBranch, rebase: true });
    if (!pullRes.ok) {
      return { ok: false, error: `Rebase pull failed (manual conflict or diverged history): ${pullRes.error}` };
    }
    return executeGitPushWorkflow({ repoDir: resolved, remoteName: rName, remoteUrl: effectiveUrl, branch: targetBranch, commitMessage });
  }

  // Destructive strategies ALWAYS require safety check + external backup .zip first
  const safetyErr = validateDestructiveTargetSafety(resolved);
  if (safetyErr) return { ok: false, error: safetyErr };

  // Release file watcher so Windows doesn't throw EBUSY locks
  stopFileWatcher();

  const { backupsDir } = getSandboxPaths(resolved);
  sendLog('[SAFETY BACKUP] Creating external pre-recovery .zip snapshot outside repository...', 'info', 'deploy');
  const backup = await createExternalRepoBackup(resolved, backupsDir);
  if (!backup.ok) {
    return { ok: false, error: `Aborted destructive sync because safety backup failed: ${backup.error}` };
  }
  sendLog(`[SAFETY BACKUP] Saved snapshot -> ${backup.zipPath}`, 'success', 'deploy');

  if (strategy === 'force-with-lease') {
    await runGitSafe(['fetch', rName, targetBranch], resolved, { stream: false, patToken: pat, allowPrompt: !pat });
    return executeGitPushWorkflow({
      repoDir: resolved,
      remoteName: rName,
      remoteUrl: effectiveUrl,
      branch: targetBranch,
      commitMessage,
      forceWithLease: true
    });
  }

  if (strategy === 'hard-reset') {
    sendLog(`[FRESH SYNC] Fetching ${rName}/${targetBranch} and resetting local folder cleanly...`, 'cmd', 'deploy');
    const fetchRes = await runGitSafe(['fetch', rName, targetBranch], resolved, { stream: true, patToken: pat, allowPrompt: !pat });
    if (fetchRes.code !== 0) return { ok: false, error: `Fetch failed: ${fetchRes.stderr}` };

    const resetRes = await runGitSafe(['reset', '--hard', `${rName}/${targetBranch}`], resolved, { stream: true });
    if (resetRes.code !== 0) return { ok: false, error: `Reset failed: ${resetRes.stderr}` };

    await runGitSafe(['clean', '-fd'], resolved, { stream: true });
    await promoteSourceToRollingBaseline(resolved);
    sendLog('[SUCCESS] Local folder reset to exact GitHub server state!', 'success', 'deploy');
    return { ok: true, backupPath: backup.zipPath };
  }

  if (strategy === 'fresh-clone') {
    if (!effectiveUrl) {
      return { ok: false, error: 'Missing GitHub Remote URL. Configure it in Project Profile before running Fresh Clone.' };
    }
    // Verify remote is reachable BEFORE deleting anything locally!
    sendLog('[FRESH CLONE] Verifying remote repository reachability before cleaning local folder...', 'info', 'deploy');
    const lsCheck = await runGitSafe(['ls-remote', '--heads', effectiveUrl, targetBranch], path.dirname(resolved), {
      stream: false,
      safeReadOnly: true,
      patToken: pat,
      allowPrompt: !pat
    });
    if (lsCheck.code !== 0) {
      return { ok: false, error: `Remote unreachable or auth failed — local folder was NOT deleted. (${lsCheck.stderr})` };
    }

    sendLog(`[FRESH CLONE] Cleaning "${resolved}" and cloning fresh from GitHub...`, 'cmd', 'deploy');
    const parentDir = path.dirname(resolved);
    const tempCloneDir = path.join(parentDir, `_dryrun_reclone_${Date.now()}`);

    const cloneRes = await runGitSafe(['clone', '--branch', targetBranch, effectiveUrl, tempCloneDir], parentDir, {
      stream: true,
      patToken: pat,
      allowPrompt: !pat
    });
    if (cloneRes.code !== 0) {
      try { fs.rmSync(tempCloneDir, { recursive: true, force: true }); } catch {}
      return { ok: false, error: `Fresh git clone failed (original folder untouched): ${cloneRes.stderr}` };
    }

    try {
      fs.rmSync(resolved, { recursive: true, force: true });
      fs.renameSync(tempCloneDir, resolved);
    } catch (fsErr) {
      return { ok: false, error: `Cloned into ${tempCloneDir}, but could not replace locked folder "${resolved}": ${fsErr.message}` };
    }

    await promoteSourceToRollingBaseline(resolved);
    sendLog('[SUCCESS] Fresh clone complete! Local folder now matches GitHub 100%.', 'success', 'deploy');
    return { ok: true, backupPath: backup.zipPath };
  }

  return { ok: false, error: `Unknown recovery strategy: ${strategy}` };
}

// ============================================================================
// 4. COMMIT HISTORY INSPECTOR, 1-CLICK REVERT & GITHUB PAGES DEPLOY
// ============================================================================

export async function getGitCommitHistory(repoDir, limit = 15) {
  const resolved = path.resolve(repoDir || '');
  if (!resolved || !fs.existsSync(path.join(resolved, '.git'))) {
    return { ok: false, commits: [], error: 'Not a Git repository.' };
  }
  const safeLim = Math.min(50, Math.max(1, Number(limit || 15)));
  const res = await runGitSafe(
    ['log', `-n`, String(safeLim), '--pretty=format:%H%x1f%h%x1f%an%x1f%ad%x1f%s', '--date=short'],
    resolved,
    { stream: false, safeReadOnly: true }
  );
  if (res.code !== 0) return { ok: false, commits: [], error: res.stderr };

  const commits = res.stdout
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => {
      const [hash, shortHash, author, date, subject] = line.split('\x1f');
      return { hash, shortHash, author, date, subject };
    });
  return { ok: true, commits };
}

export async function revertGitCommit(repoDir, commitHash) {
  const resolved = path.resolve(repoDir || '');
  if (!/^[a-fA-F0-9]{7,40}$/.test(String(commitHash || ''))) {
    return { ok: false, error: 'Invalid commit hash.' };
  }
  sendLog(`[GIT REVERT] Creating safe revert commit for ${commitHash.slice(0, 8)}...`, 'cmd', 'deploy');
  const res = await runGitSafe(['revert', '--no-edit', commitHash], resolved, { stream: true });
  if (res.code !== 0) {
    return { ok: false, error: res.stderr || res.stdout };
  }
  sendLog(`[SUCCESS] Reverted commit ${commitHash.slice(0, 8)}. Push to sync with GitHub.`, 'success', 'deploy');
  return { ok: true };
}

export async function deployDistToGhPages({ repoDir, remoteName = 'origin', targetBranch = 'gh-pages' }) {
  const resolved = path.resolve(repoDir || '');
  const outDir = sandboxState.previewOutDir;
  if (!outDir || !fs.existsSync(outDir)) {
    return { ok: false, error: 'Run a static Dry Run build first before deploying to GitHub Pages.' };
  }
  const fullProfile = getRepoProfile(resolved, true);
  const remoteUrl = fullProfile?.gitRemoteUrl || '';
  if (!remoteUrl) {
    return { ok: false, error: 'Configure GitHub Remote URL in Project Profile first.' };
  }

  const { container } = getSandboxPaths(resolved);
  const stageDir = path.join(container, `_gh_pages_stage_${Date.now()}`);
  try {
    sendLog(`[GITHUB PAGES] Staging verified build output for branch "${targetBranch}"...`, 'cmd', 'deploy');
    fs.mkdirSync(stageDir, { recursive: true });
    fs.cpSync(outDir, stageDir, { recursive: true, dereference: false });
    // Ensure .nojekyll so _astro / underscore folders serve cleanly on GitHub Pages
    const noJekyll = path.join(stageDir, '.nojekyll');
    if (!fs.existsSync(noJekyll)) fs.writeFileSync(noJekyll, '', 'utf-8');

    await runGitSafe(['init', '-b', targetBranch], stageDir, { stream: false });
    await runGitSafe(['add', '-A'], stageDir, { stream: false });
    await runGitSafe(['commit', '-m', `Deploy verified build to ${targetBranch}`], stageDir, { stream: false });
    await runGitSafe(['remote', 'add', remoteName, remoteUrl], stageDir, { stream: false });

    const pushRes = await runGitSafe(['push', '--force', remoteName, targetBranch], stageDir, {
      stream: true,
      patToken: fullProfile?.gitPatToken || '',
      allowPrompt: !fullProfile?.gitPatToken
    });
    if (pushRes.code !== 0) {
      throw new Error(pushRes.stderr || pushRes.stdout);
    }
    sendLog(`[SUCCESS] Deployed verified static bundle to GitHub Pages branch "${targetBranch}"!`, 'success', 'deploy');
    await promoteSourceToRollingBaseline(resolved);
    return { ok: true };
  } catch (err) {
    sendLog(`[GITHUB PAGES ERROR] ${err.message}`, 'error', 'deploy');
    return { ok: false, error: err.message };
  } finally {
    try { fs.rmSync(stageDir, { recursive: true, force: true }); } catch {}
  }
}

// ============================================================================
// 5. CLOUDFLARE PAGES LIVE STAGE TRACKER & RETRY API
// ============================================================================

export function stopCloudflareLivePoller() {
  if (cfPollTimer) {
    clearInterval(cfPollTimer);
    cfPollTimer = null;
  }
}

export function cfApiRequest(method, apiPath, apiToken, bodyObj = null, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj ? JSON.stringify(bodyObj) : null;
    const req = https.request({
      hostname: 'api.cloudflare.com',
      port: 443,
      path: apiPath,
      method,
      headers: {
        'Authorization': `Bearer ${apiToken}`,
        'Content-Type': 'application/json',
        ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {})
      },
      timeout: timeoutMs
    }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        try {
          resolve({ statusCode: res.statusCode, data: JSON.parse(raw || '{}') });
        } catch {
          reject(new Error(`Invalid response from Cloudflare API (HTTP ${res.statusCode})`));
        }
      });
    });

    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Cloudflare API request timed out'));
    });
    if (payload) req.write(payload);
    req.end();
  });
}

export function startCloudflareLivePoller(accountId, projectName, apiToken, repoDir = '') {
  stopCloudflareLivePoller();

  const displayedStages = new Set();
  const startTimeMs = Date.now();
  let pollInFlight = false;
  let trackedDepId = '';
  let streamedLogCount = 0;
  let lastLogFetchMs = 0;
  let allFetchedLogLines = [];

  const fmtStageDur = (stageObj) => {
    const sMs = stageObj?.started_on ? new Date(stageObj.started_on).getTime() : 0;
    const eMs = stageObj?.ended_on ? new Date(stageObj.ended_on).getTime() : 0;
    const durSec = (sMs && eMs) ? Math.max(0, Math.round((eMs - sMs) / 1000)) : 0;
    return durSec >= 60 ? `${Math.floor(durSec / 60)}m ${durSec % 60}s` : `${durSec}s`;
  };

  const streamBuildSubsetLogs = async (depId, forceFetch = false) => {
    const now = Date.now();
    if (!forceFetch && now - lastLogFetchMs < 2500) return allFetchedLogLines;
    lastLogFetchMs = now;
    try {
      const logUrlPath = `/client/v4/accounts/${encodeURIComponent(accountId)}/pages/projects/${encodeURIComponent(projectName)}/deployments/${encodeURIComponent(depId)}/history/logs`;
      const logResp = await cfApiRequest('GET', logUrlPath, apiToken, null, 12000);
      const logEntries = logResp.data?.result?.data || [];
      if (!Array.isArray(logEntries) || logEntries.length === 0) return allFetchedLogLines;

      allFetchedLogLines = logEntries.map((item) => `${item.ts || ''}  ${stripAnsiCodes(item.line || '')}`);
      if (logEntries.length > streamedLogCount) {
        const fresh = logEntries.slice(streamedLogCount);
        for (const entry of fresh) {
          const cleanLine = stripAnsiCodes(entry.line || '').trimEnd();
          if (!cleanLine.trim()) continue;
          const isErrLine = /\b(error|failed|exception|fatal|err!|cannot find)\b/i.test(cleanLine);
          sendLog(`   \u2502 ${cleanLine}`, isErrLine ? 'stderr' : 'stdout', 'deploy');
        }
        streamedLogCount = logEntries.length;
      }
    } catch {}
    return allFetchedLogLines;
  };

  sendLog(`Connecting to Cloudflare Pages project "${projectName}" (Account: ${accountId.slice(0, 6)}...)...`, 'info', 'deploy');

  cfPollTimer = setInterval(async () => {
    if (pollInFlight) return;
    pollInFlight = true;

    try {
      const urlPath = `/client/v4/accounts/${encodeURIComponent(accountId)}/pages/projects/${encodeURIComponent(projectName)}/deployments`;
      const resp = await cfApiRequest('GET', urlPath, apiToken);

      if (!resp.data || !resp.data.success || !Array.isArray(resp.data.result) || resp.data.result.length === 0) {
        const errMsg = resp.data?.errors?.[0]?.message || 'Unable to fetch deployments. Verify Account ID, Project Name, and Token.';
        sendLog(`[CLOUDFLARE API ERROR] ${errMsg}`, 'error', 'deploy');
        stopCloudflareLivePoller();
        pollInFlight = false;
        return;
      }

      const dep = resp.data.result[0];
      const stages = dep.stages || [];
      const currentStageName = dep.latest_stage?.name || 'queued';
      const currentStatus = dep.latest_stage?.status || 'active';
      const shortCommit = dep.deployment_trigger?.metadata?.commit_hash?.slice(0, 7) || '';
      const commitMsg = dep.deployment_trigger?.metadata?.commit_message || '';

      if (dep.id !== trackedDepId) {
        trackedDepId = dep.id;
        displayedStages.clear();
        streamedLogCount = 0;
        lastLogFetchMs = 0;
        allFetchedLogLines = [];
        sendLog(`[CLOUDFLARE] Tracking deployment ${dep.id.slice(0, 8)}${shortCommit ? ` (${shortCommit})` : ''}${commitMsg ? ` \u2014 ${commitMsg}` : ''}`, 'cmd', 'deploy');
      }

      const elapsedSec = Math.floor((Date.now() - startTimeMs) / 1000);
      const elapsedFormatted = `${String(Math.floor(elapsedSec / 60)).padStart(2, '0')}:${String(elapsedSec % 60).padStart(2, '0')}`;

      const buildStage = stages.find((s) => s.name === 'build');
      const deployStage = stages.find((s) => s.name === 'deploy');
      const isTerminal = (currentStageName === 'deploy' && currentStatus === 'success') || currentStatus === 'failure' || currentStatus === 'canceled';
      const buildHasStarted = Boolean((buildStage && buildStage.started_on) || currentStageName === 'build' || currentStageName === 'deploy');

      // 1. Pre-build stages and 'build' stage start
      for (const s of stages) {
        if (s.name === 'deploy') continue;
        if (s.started_on && !displayedStages.has(s.name)) {
          sendLog(`[${new Date(s.started_on).toLocaleTimeString('en-IN', { hour12: false })}] Stage '${s.name}' started...`, 'info', 'deploy');
          displayedStages.add(s.name);
        }
        if (s.name !== 'build' && s.ended_on && !displayedStages.has(`${s.name}-done`)) {
          sendLog(`[${new Date(s.ended_on).toLocaleTimeString('en-IN', { hour12: false })}] Stage '${s.name}' completed in ${fmtStageDur(s)}`, s.status === 'failure' ? 'error' : 'success', 'deploy');
          displayedStages.add(`${s.name}-done`);
        }
      }

      // 2. Stream live Cloudflare build logs strictly as an indented subset under Stage 'build'
      const buildJustEnded = Boolean(buildStage && buildStage.ended_on && !displayedStages.has('build-done'));
      if (buildHasStarted && (!displayedStages.has('build-done') || isTerminal)) {
        await streamBuildSubsetLogs(dep.id, buildJustEnded || isTerminal);
      }

      // 3. Emit Stage 'build' completion after all subset build lines are printed
      if (buildStage && buildStage.ended_on && !displayedStages.has('build-done')) {
        sendLog(`[${new Date(buildStage.ended_on).toLocaleTimeString('en-IN', { hour12: false })}] Stage 'build' completed in ${fmtStageDur(buildStage)}`, buildStage.status === 'failure' ? 'error' : 'success', 'deploy');
        displayedStages.add('build-done');
      }

      // 4. Emit Stage 'deploy' after build & build-log subset finish
      if (deployStage) {
        if (deployStage.started_on && !displayedStages.has('deploy')) {
          sendLog(`[${new Date(deployStage.started_on).toLocaleTimeString('en-IN', { hour12: false })}] Stage 'deploy' started...`, 'info', 'deploy');
          displayedStages.add('deploy');
        }
        if (deployStage.ended_on && !displayedStages.has('deploy-done')) {
          sendLog(`[${new Date(deployStage.ended_on).toLocaleTimeString('en-IN', { hour12: false })}] Stage 'deploy' completed in ${fmtStageDur(deployStage)}`, deployStage.status === 'failure' ? 'error' : 'success', 'deploy');
          displayedStages.add('deploy-done');
        }
      }

      sendStatus('cf-progress', {
        deploymentId: dep.id,
        projectName,
        accountId,
        shortCommit,
        commitMessage: commitMsg,
        stageName: currentStageName,
        stageStatus: currentStatus,
        elapsed: elapsedFormatted,
        url: dep.url || `https://${projectName}.pages.dev`,
        stages
      });

      if (currentStageName === 'deploy' && currentStatus === 'success') {
        stopCloudflareLivePoller();
        sandboxState.buildHistory.lastCloudflareDeployment = {
          id: dep.id, projectName, status: 'SUCCESS', elapsed: elapsedFormatted, url: dep.url, logs: allFetchedLogLines.slice(-120)
        };
        sendLog(`SUCCESS: Cloudflare Deployment (${dep.id.slice(0, 8)}) live in ${elapsedFormatted}! -> ${dep.url || `https://${projectName}.pages.dev`}`, 'success', 'deploy');
        if (repoDir) {
          await promoteSourceToRollingBaseline(repoDir);
          upsertRepoProfile(repoDir, { lastDeployedIso: new Date().toISOString() });
        }
        sendStatus('cf-complete', { deploymentId: dep.id, url: dep.url, elapsed: elapsedFormatted });
      } else if (currentStatus === 'failure' || currentStatus === 'canceled') {
        stopCloudflareLivePoller();
        sendLog(`ERROR: Cloudflare Build ${currentStatus.toUpperCase()} at stage '${currentStageName}' (${elapsedFormatted}). Saving full log...`, 'error', 'deploy');

        try {
          const formattedLines = await streamBuildSubsetLogs(dep.id, true);
          const { cfLogsDir } = getSandboxPaths(repoDir || sandboxState.currentSourceDir);
          fs.mkdirSync(cfLogsDir, { recursive: true });
          const logFile = path.join(cfLogsDir, `cf-error-${projectName}-${Date.now()}.log`);
          fs.writeFileSync(logFile, formattedLines.join('\n'), 'utf-8');

          sandboxState.buildHistory.lastCloudflareDeployment = {
            id: dep.id, projectName, status: 'FAILED', failedStage: currentStageName,
            elapsed: elapsedFormatted, savedLogFile: logFile, logs: formattedLines.slice(-120)
          };
        } catch (logErr) {
          sendLog(`Unable to retrieve Cloudflare log history: ${logErr.message}`, 'stderr', 'deploy');
        }
        sendStatus('cf-failed', { deploymentId: dep.id, projectName, accountId, stageName: currentStageName, elapsed: elapsedFormatted });
      }
    } catch (err) {
      sendLog(`[CLOUDFLARE POLL WARNING] ${err.message}`, 'stderr', 'deploy');
    } finally {
      pollInFlight = false;
    }
  }, 1500);
}

// ============================================================================
// 6. CLOUDFLARE TUNNEL INGRESS AUTO-SYNC (RANDOM PORT ON START, 404 ON STOP)
// ============================================================================

export function decodeCloudflareTunnelToken(tunnelToken) {
  try {
    const clean = String(tunnelToken || '').trim();
    if (!clean) return null;
    const rawJson = Buffer.from(clean, 'base64').toString('utf-8');
    const parsed = JSON.parse(rawJson);
    if (parsed && typeof parsed.a === 'string' && typeof parsed.t === 'string') {
      return { accountId: parsed.a.trim(), tunnelId: parsed.t.trim() };
    }
  } catch {}
  return null;
}

function normalizeCustomHostname(hostname) {
  return String(hostname || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0];
}

export async function syncCloudflareTunnelIngress({
  apiToken,
  tunnelToken,
  accountId = '',
  hostname,
  bindHost = '127.0.0.1',
  port
}) {
  const cleanHost = normalizeCustomHostname(hostname);
  if (!cleanHost) return { ok: false, error: 'Custom Hostname is required in Project Profile.' };
  if (!apiToken) {
    return {
      ok: false,
      error: 'Cloudflare API Token is required in Project Profile (with Account -> Cloudflare Tunnel -> Edit permission).'
    };
  }

  const decoded = decodeCloudflareTunnelToken(tunnelToken);
  const effAccountId = decoded?.accountId || String(accountId || '').trim();
  const tunnelId = decoded?.tunnelId || '';
  if (!effAccountId || !tunnelId) {
    return {
      ok: false,
      error: 'Could not read Tunnel ID / Account ID from the saved Named Tunnel Token. Verify your eyJ... token in Project Profile.'
    };
  }

  const safeBind = bindHost === '::1' ? '[::1]' : '127.0.0.1';
  const serviceUrl = `http://${safeBind}:${port}`;
  const cfgPath = `/client/v4/accounts/${encodeURIComponent(effAccountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}/configurations`;

  try {
    sendLog(`[TUNNEL INGRESS] Syncing ${cleanHost} -> ${serviceUrl} via Cloudflare API...`, 'info', 'tunnel');
    const getResp = await cfApiRequest('GET', cfgPath, apiToken, null, 12000);
    if (!getResp.data || !getResp.data.success) {
      const apiMsg = getResp.data?.errors?.[0]?.message || `HTTP ${getResp.statusCode}`;
      return {
        ok: false,
        error: `Cloudflare Ingress read failed (${apiMsg}). Confirm your API Token has "Account -> Cloudflare Tunnel -> Edit" permission and your domain DNS is managed on Cloudflare.`
      };
    }

    const existingConfig = getResp.data?.result?.config || {};
    const existingIngress = Array.isArray(existingConfig.ingress) ? existingConfig.ingress : [];
    const catchAllRule = existingIngress.find((r) => !r.hostname && !r.path) || { service: 'http_status:404' };
    const otherRules = existingIngress.filter(
      (r) => (r.hostname || r.path) && normalizeCustomHostname(r.hostname) !== cleanHost
    );

    const nextIngress = [
      { hostname: cleanHost, service: serviceUrl, originRequest: {} },
      ...otherRules,
      catchAllRule
    ];

    const putResp = await cfApiRequest(
      'PUT',
      cfgPath,
      apiToken,
      { config: { ...existingConfig, ingress: nextIngress } },
      12000
    );
    if (!putResp.data || !putResp.data.success) {
      const apiMsg = putResp.data?.errors?.[0]?.message || `HTTP ${putResp.statusCode}`;
      return {
        ok: false,
        error: `Cloudflare Ingress update failed (${apiMsg}). Confirm "Account -> Cloudflare Tunnel -> Edit" permission.`
      };
    }

    sendLog(`[TUNNEL INGRESS] Synced ${cleanHost} -> ${serviceUrl} (random loopback port active).`, 'success', 'tunnel');
    return { ok: true, accountId: effAccountId, tunnelId, hostname: cleanHost, serviceUrl };
  } catch (err) {
    return { ok: false, error: `Cloudflare Ingress sync error: ${err.message}` };
  }
}

export async function clearCloudflareTunnelIngress({
  apiToken,
  tunnelToken,
  accountId = '',
  hostname,
  timeoutMs = 3500
}) {
  const cleanHost = normalizeCustomHostname(hostname);
  const decoded = decodeCloudflareTunnelToken(tunnelToken);
  const effAccountId = decoded?.accountId || String(accountId || '').trim();
  const tunnelId = decoded?.tunnelId || '';
  if (!apiToken || !cleanHost || !effAccountId || !tunnelId) return { ok: false };

  const cfgPath = `/client/v4/accounts/${encodeURIComponent(effAccountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}/configurations`;
  try {
    const getResp = await cfApiRequest('GET', cfgPath, apiToken, null, timeoutMs);
    if (!getResp.data || !getResp.data.success) return { ok: false };

    const existingConfig = getResp.data?.result?.config || {};
    const existingIngress = Array.isArray(existingConfig.ingress) ? existingConfig.ingress : [];
    const catchAllRule = existingIngress.find((r) => !r.hostname && !r.path) || { service: 'http_status:404' };
    const otherRules = existingIngress.filter(
      (r) => (r.hostname || r.path) && normalizeCustomHostname(r.hostname) !== cleanHost
    );

    const nextIngress = [...otherRules, catchAllRule];
    const putResp = await cfApiRequest(
      'PUT',
      cfgPath,
      apiToken,
      { config: { ...existingConfig, ingress: nextIngress } },
      timeoutMs
    );
    if (putResp.data && putResp.data.success) {
      sendLog(`[TUNNEL INGRESS] Removed ${cleanHost} route -> Cloudflare now returns 404.`, 'info', 'tunnel');
      return { ok: true };
    }
    return { ok: false };
  } catch {
    return { ok: false };
  }
}
