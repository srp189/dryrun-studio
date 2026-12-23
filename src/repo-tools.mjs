// File: src/repo-tools.mjs
// Dry Run Studio v2.0.0 — Polyglot Detector, Repo Tree, AI Context & Hygiene Engine
// Copyright (c) 2026 Dry Run Studio • MIT Open-Source License

import fs from 'node:fs';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { safeJsonParse, redactSecrets } from './crypto-vault.mjs';

const DEFAULT_IGNORE_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', 'out', '.astro', '.next', '.nuxt',
  '.svelte-kit', '.wrangler', 'dist-portable', '__pycache__', '.venv', 'venv',
  'target', 'vendor', '.idea', '.vscode', '_site', 'public'
]);

const TEXT_EXTENSIONS = new Set([
  '.astro', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.vue', '.svelte',
  '.html', '.htm', '.css', '.scss', '.sass', '.less', '.json', '.md', '.txt',
  '.xml', '.svg', '.yaml', '.yml', '.toml', '.ini', '.py', '.go', '.rs', '.php',
  '.rb', '.java', '.cs', '.dart', '.sh', '.bat', '.ps1', '.sql', '.graphql', '.env.example'
]);

// ============================================================================
// 1. SYMLINK-SAFE PATH CONTAINMENT
// ============================================================================

export function isPathStrictlyInside(rootDir, targetPath) {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function isRealPathStrictlyInside(rootDir, targetPath) {
  try {
    const realRoot = fs.realpathSync(rootDir);
    const realTarget = fs.realpathSync(targetPath);
    return isPathStrictlyInside(realRoot, realTarget);
  } catch {
    return false;
  }
}

// ============================================================================
// 2. NODE.JS EOL / CVE ADVISOR & BINARY CHECKER
// ============================================================================

export function checkNodeRuntimeSecurity() {
  const verStr = process.version.replace(/^v/, '');
  const [major, minor, patch] = verStr.split('.').map(Number);
  const issues = [];
  let status = 'OK';

  if (major < 22) {
    status = 'EOL';
    issues.push(`Node.js v${verStr} is End-of-Life. Upgrade to Node.js 22 LTS, 24 LTS, or 26 LTS.`);
  } else if (
    (major === 22 && minor < 24) ||
    (major === 24 && minor < 24) ||
    (major === 26 && (minor < 15 || (minor === 15 && patch < 1)))
  ) {
    status = 'OUTDATED';
    issues.push(`Node.js v${verStr} predates the December 2026 security patches. Recommended: >=22.24.0, >=24.24.0, or >=26.15.1.`);
  }

  return {
    version: process.version,
    status,
    argon2Native: typeof (globalThis.process) !== 'undefined' && (major > 24 || (major === 24 && minor >= 7)),
    issues
  };
}

export function checkBinaryAvailable(binName) {
  if (!binName) return true;
  if (!/^[a-zA-Z0-9._-]+$/.test(binName)) return false;
  try {
    execFileSync(process.platform === 'win32' ? 'where.exe' : 'which', [binName], {
      stdio: 'ignore',
      windowsHide: true,
      timeout: 3000
    });
    return true;
  } catch {
    return false;
  }
}

// ============================================================================
// 3. POLYGLOT PROJECT AUTO-DETECTOR (STATIC / POLYGLOT / LIVE SSR)
// ============================================================================

function detectPackageManager(repoDir) {
  if (fs.existsSync(path.join(repoDir, 'pnpm-lock.yaml'))) {
    return { pm: 'pnpm', installCmd: ['pnpm', 'install', '--frozen-lockfile'], runPrefix: ['pnpm', 'run'] };
  }
  if (fs.existsSync(path.join(repoDir, 'yarn.lock'))) {
    return { pm: 'yarn', installCmd: ['yarn', 'install', '--immutable'], runPrefix: ['yarn'] };
  }
  if (fs.existsSync(path.join(repoDir, 'bun.lockb')) || fs.existsSync(path.join(repoDir, 'bun.lock'))) {
    return { pm: 'bun', installCmd: ['bun', 'install', '--frozen-lockfile'], runPrefix: ['bun', 'run'] };
  }
  const hasLock = fs.existsSync(path.join(repoDir, 'package-lock.json'));
  return {
    pm: 'npm',
    installCmd: hasLock ? ['npm', 'ci', '--no-audit', '--no-fund'] : ['npm', 'install', '--no-audit', '--no-fund'],
    runPrefix: ['npm', 'run']
  };
}

export function detectProjectProfile(repoDir, savedProfile = null) {
  const resolved = path.resolve(repoDir);
  const exists = (rel) => fs.existsSync(path.join(resolved, rel));

  // Optional repo-level dryrun.json (prototype-pollution safe)
  let repoConfig = null;
  if (exists('dryrun.json')) {
    repoConfig = safeJsonParse(fs.readFileSync(path.join(resolved, 'dryrun.json'), 'utf-8'));
  }

  let detected = {
    mode: 'static', // 'static' | 'polyglot' | 'ssr'
    language: 'HTML/CSS/JS',
    framework: 'Static Site',
    packageManager: '',
    installCmd: null,
    buildScripts: [],
    selectedScript: 'build',
    defaultBuildCmd: '',
    outputDir: '.',
    liveCmd: '',
    livePort: 0,
    requiredBinary: '',
    wingetHint: '',
    suspiciousLifecycleScripts: []
  };

  // 1. Node.js / JS / TS ecosystem
  if (exists('package.json')) {
    const pkg = safeJsonParse(fs.readFileSync(path.join(resolved, 'package.json'), 'utf-8')) || {};
    const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    const scripts = pkg.scripts || {};
    const pmInfo = detectPackageManager(resolved);

    const buildScripts = Object.keys(scripts).filter((k) => /^build(:|$)|^generate$|^export$/i.test(k));
    const suspicious = [];
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
      if (scripts[hook]) {
        suspicious.push({ hook, command: String(scripts[hook]).slice(0, 140) });
      }
    }

    let fw = 'Node / Static';
    let outDir = 'dist';
    let mode = buildScripts.length > 0 ? 'polyglot' : 'ssr';
    let liveCmd = scripts.dev ? `${pmInfo.pm} run dev` : (scripts.start ? `${pmInfo.pm} start` : '');
    let livePort = 3000;

    if (allDeps.astro) { fw = `Astro ${allDeps.astro}`; outDir = 'dist'; livePort = 4321; }
    else if (allDeps.next) {
      fw = `Next.js ${allDeps.next}`;
      outDir = 'out';
      livePort = 3000;
      // Check if static export is configured or SSR
      const nextCfg = exists('next.config.mjs') ? fs.readFileSync(path.join(resolved, 'next.config.mjs'), 'utf-8')
        : (exists('next.config.js') ? fs.readFileSync(path.join(resolved, 'next.config.js'), 'utf-8') : '');
      if (!/output\s*:\s*['"]export['"]/.test(nextCfg) && !buildScripts.includes('export')) {
        mode = 'ssr';
        liveCmd = `${pmInfo.pm} run dev`;
      }
    } else if (allDeps.nuxt) { fw = `Nuxt ${allDeps.nuxt}`; outDir = '.output/public'; livePort = 3000; }
    else if (allDeps['@sveltejs/kit'] || allDeps.svelte) { fw = 'SvelteKit'; outDir = 'build'; livePort = 5173; }
    else if (allDeps['@angular/core']) { fw = 'Angular'; outDir = 'dist'; livePort = 4200; }
    else if (allDeps['@11ty/eleventy']) { fw = 'Eleventy'; outDir = '_site'; livePort = 8080; }
    else if (allDeps.vue) { fw = `Vue ${allDeps.vue}`; outDir = 'dist'; livePort = 5173; }
    else if (allDeps.react) { fw = `React ${allDeps.react}`; outDir = exists('vite.config.ts') || exists('vite.config.js') ? 'dist' : 'build'; livePort = 5173; }
    else if (allDeps.vite) { fw = `Vite ${allDeps.vite}`; outDir = 'dist'; livePort = 5173; }
    else if (allDeps.express || allDeps.fastify || allDeps.hono) {
      fw = allDeps.express ? 'Express SSR' : (allDeps.fastify ? 'Fastify' : 'Hono');
      mode = 'ssr';
      livePort = 3000;
    }

    const chosenScript = scripts.build ? 'build' : (buildScripts[0] || '');
    detected = {
      ...detected,
      mode,
      language: 'JavaScript / TypeScript',
      framework: fw,
      packageManager: pmInfo.pm,
      installCmd: pmInfo.installCmd,
      buildScripts,
      selectedScript: chosenScript,
      defaultBuildCmd: chosenScript ? `${pmInfo.pm} run ${chosenScript}` : '',
      outputDir: outDir,
      liveCmd,
      livePort,
      requiredBinary: pmInfo.pm === 'npm' ? 'node' : pmInfo.pm,
      wingetHint: pmInfo.pm === 'pnpm' ? 'winget install pnpm.pnpm' : (pmInfo.pm === 'bun' ? 'winget install Oven-sh.Bun' : 'winget install OpenJS.NodeJS.LTS'),
      suspiciousLifecycleScripts: suspicious
    };
  }
  // 2. Go / Hugo
  else if (exists('hugo.toml') || exists('hugo.yaml') || exists('hugo.json') || (exists('config.toml') && exists('layouts'))) {
    detected = {
      ...detected,
      mode: 'polyglot', language: 'Go', framework: 'Hugo',
      defaultBuildCmd: 'hugo --minify', outputDir: 'public',
      requiredBinary: 'hugo', wingetHint: 'winget install Hugo.Hugo.Extended'
    };
  }
  // 3. Rust / Zola
  else if (exists('zola.toml') || (exists('config.toml') && exists('templates'))) {
    detected = {
      ...detected,
      mode: 'polyglot', language: 'Rust', framework: 'Zola',
      defaultBuildCmd: 'zola build', outputDir: 'public',
      requiredBinary: 'zola', wingetHint: 'winget install getzola.zola'
    };
  }
  // 4. Python / MkDocs
  else if (exists('mkdocs.yml')) {
    detected = {
      ...detected,
      mode: 'polyglot', language: 'Python', framework: 'MkDocs',
      defaultBuildCmd: 'mkdocs build', outputDir: 'site',
      requiredBinary: 'mkdocs', wingetHint: 'pip install mkdocs'
    };
  }
  // 5. Ruby / Jekyll
  else if (exists('_config.yml') && exists('Gemfile')) {
    detected = {
      ...detected,
      mode: 'polyglot', language: 'Ruby', framework: 'Jekyll',
      defaultBuildCmd: 'bundle exec jekyll build', outputDir: '_site',
      requiredBinary: 'bundle', wingetHint: 'winget install RubyInstallerTeam.RubyWithDevKit'
    };
  }
  // 6. Dart / Flutter Web
  else if (exists('pubspec.yaml')) {
    detected = {
      ...detected,
      mode: 'polyglot', language: 'Dart', framework: 'Flutter Web',
      defaultBuildCmd: 'flutter build web', outputDir: 'build/web',
      requiredBinary: 'flutter', wingetHint: 'https://docs.flutter.dev/get-started/install/windows'
    };
  }
  // 7. PHP Live Server
  else if (exists('index.php') || exists('composer.json')) {
    detected = {
      ...detected,
      mode: 'ssr', language: 'PHP', framework: 'PHP Built-in Server',
      liveCmd: 'php -S 127.0.0.1:8085', livePort: 8085,
      requiredBinary: 'php', wingetHint: 'winget install PHP.PHP'
    };
  }
  // 8. Python Web Apps (Django / FastAPI / Flask)
  else if (exists('manage.py') || exists('app.py') || exists('main.py')) {
    const isDjango = exists('manage.py');
    detected = {
      ...detected,
      mode: 'ssr', language: 'Python', framework: isDjango ? 'Django' : 'Python Web (FastAPI/Flask)',
      liveCmd: isDjango ? 'python manage.py runserver 127.0.0.1:8000' : 'python -m uvicorn main:app --host 127.0.0.1 --port 8000',
      livePort: 8000, requiredBinary: 'python', wingetHint: 'winget install Python.Python.3.12'
    };
  }
  // 9. Go Live App
  else if (exists('go.mod') && exists('main.go')) {
    detected = {
      ...detected,
      mode: 'ssr', language: 'Go', framework: 'Go Web Server',
      liveCmd: 'go run .', livePort: 8080,
      requiredBinary: 'go', wingetHint: 'winget install GoLang.Go'
    };
  }
  // 10. Plain HTML / CSS / JS (Zero-Build Static)
  else if (exists('index.html') || exists('docs/index.html')) {
    detected = {
      ...detected,
      mode: 'static', language: 'HTML/CSS/JS', framework: 'Zero-Build Static',
      defaultBuildCmd: '', outputDir: exists('index.html') ? '.' : 'docs',
      requiredBinary: ''
    };
  }

  // Apply dryrun.json overrides if present
  if (repoConfig && typeof repoConfig === 'object') {
    if (['static', 'polyglot', 'ssr'].includes(repoConfig.mode)) detected.mode = repoConfig.mode;
    if (typeof repoConfig.buildCommand === 'string') detected.defaultBuildCmd = repoConfig.buildCommand;
    if (typeof repoConfig.outputDir === 'string') detected.outputDir = repoConfig.outputDir;
    if (typeof repoConfig.liveCommand === 'string') detected.liveCmd = repoConfig.liveCommand;
    if (Number(repoConfig.livePort) > 0) detected.livePort = Number(repoConfig.livePort);
  }

  // Apply user's encrypted vault profile overrides (highest priority)
  if (savedProfile) {
    if (savedProfile.buildMode && savedProfile.buildMode !== 'auto') detected.mode = savedProfile.buildMode;
    if (savedProfile.buildCommand) {
      if (detected.mode === 'ssr') detected.liveCmd = savedProfile.buildCommand;
      else detected.defaultBuildCmd = savedProfile.buildCommand;
    }
    if (savedProfile.outputDir) detected.outputDir = savedProfile.outputDir;
    if (Number(savedProfile.livePort) > 0) detected.livePort = Number(savedProfile.livePort);
  }

  detected.binaryAvailable = checkBinaryAvailable(detected.requiredBinary);
  return detected;
}

// ============================================================================
// 4. REPO TREE GENERATOR & .git/info/exclude LOCAL IGNORE MANAGER
// ============================================================================

function parseGitignoreNames(repoDir) {
  const ignored = new Set();
  const giPath = path.join(repoDir, '.gitignore');
  if (!fs.existsSync(giPath)) return ignored;
  try {
    const lines = fs.readFileSync(giPath, 'utf-8').split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#') || line.startsWith('!')) continue;
      const cleaned = line.replace(/^\/+|\/+$/g, '');
      if (cleaned && !cleaned.includes('*') && !cleaned.includes('/')) {
        ignored.add(cleaned);
      }
    }
  } catch {}
  return ignored;
}

export function ensureGitLocalExclude(repoDir, relativeFileName) {
  const gitInfoDir = path.join(path.resolve(repoDir), '.git', 'info');
  if (!fs.existsSync(path.join(path.resolve(repoDir), '.git'))) {
    return { ok: false, reason: 'Not a Git repository (no .git directory).' };
  }
  fs.mkdirSync(gitInfoDir, { recursive: true });
  const excludeFile = path.join(gitInfoDir, 'exclude');
  const cleanRel = String(relativeFileName || '').replace(/\\/g, '/').replace(/^\/+/, '');
  if (!cleanRel) return { ok: false, reason: 'Empty exclude pattern.' };

  const existing = fs.existsSync(excludeFile) ? fs.readFileSync(excludeFile, 'utf-8') : '';
  const lines = existing.split(/\r?\n/).map((l) => l.trim());
  if (lines.includes(cleanRel) || lines.includes('/' + cleanRel)) {
    return { ok: true, alreadyPresent: true, excludeFile };
  }

  const header = '# Dry Run Studio local excludes (never uploaded to GitHub)';
  const prefix = existing.endsWith('\n') || existing.length === 0 ? '' : '\n';
  const block = existing.includes(header)
    ? `${prefix}/${cleanRel}\n`
    : `${prefix}\n${header}\n/${cleanRel}\n`;

  fs.appendFileSync(excludeFile, block, 'utf-8');
  return { ok: true, alreadyPresent: false, excludeFile };
}

export function generateRepoTree(repoDir, {
  includeHidden = false,
  showSizes = true,
  showLineCounts = false,
  format = 'ascii', // 'ascii' | 'markdown'
  maxDepth = 10
} = {}) {
  const resolved = path.resolve(repoDir);
  const repoName = path.basename(resolved);
  const gitIgnored = parseGitignoreNames(resolved);

  let totalFiles = 0;
  let totalDirs = 0;
  let totalBytes = 0;
  const lines = [`${repoName}/`];

  function walk(dir, prefix, depth) {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    const filtered = entries
      .filter((e) => {
        if (e.isSymbolicLink()) return false;
        if (!includeHidden && e.name.startsWith('.') && e.name !== '.gitignore') return false;
        if (DEFAULT_IGNORE_DIRS.has(e.name)) return false;
        if (gitIgnored.has(e.name)) return false;
        return true;
      })
      .sort((a, b) => {
        if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
        return a.name.localeCompare(b.name);
      });

    filtered.forEach((entry, idx) => {
      const isLast = idx === filtered.length - 1;
      const connector = isLast ? '└── ' : '├── ';
      const nextPrefix = prefix + (isLast ? '    ' : '│   ');
      const fullPath = path.join(dir, entry.name);

      if (entry.isDirectory()) {
        totalDirs++;
        lines.push(`${prefix}${connector}${entry.name}/`);
        walk(fullPath, nextPrefix, depth + 1);
      } else if (entry.isFile()) {
        totalFiles++;
        let meta = '';
        try {
          const st = fs.statSync(fullPath);
          totalBytes += st.size;
          const parts = [];
          if (showSizes) {
            parts.push(st.size >= 1024 ? `${(st.size / 1024).toFixed(1)} KB` : `${st.size} B`);
          }
          if (showLineCounts && st.size <= 512 * 1024 && TEXT_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
            const lc = fs.readFileSync(fullPath, 'utf-8').split(/\r?\n/).length;
            parts.push(`${lc} lines`);
          }
          if (parts.length) meta = `  (${parts.join(', ')})`;
        } catch {}
        lines.push(`${prefix}${connector}${entry.name}${meta}`);
      }
    });
  }

  walk(resolved, '', 1);
  const treeBody = lines.join('\n');
  const summary = `Generated by Dry Run Studio • ${totalDirs} folders, ${totalFiles} files (${(totalBytes / 1024).toFixed(1)} KB)`;

  const content = format === 'markdown'
    ? `# Repository Tree: \`${repoName}\`\n\n\`\`\`text\n${treeBody}\n\`\`\`\n\n> ${summary}\n`
    : `${treeBody}\n\n${summary}\n`;

  return { content, totalFiles, totalDirs, totalKB: (totalBytes / 1024).toFixed(1), repoName };
}

export function exportRepoTree(repoDir, {
  saveLocation = 'outside', // 'outside' | 'inside-excluded' | 'custom'
  customOutDir = '',
  exportsDir = '',
  format = 'ascii',
  includeHidden = false,
  showSizes = true,
  showLineCounts = false
} = {}) {
  const resolvedRepo = path.resolve(repoDir);
  const repoName = path.basename(resolvedRepo).replace(/[^a-zA-Z0-9._-]/g, '_');
  const ext = format === 'markdown' ? 'md' : 'txt';
  const fileName = `RepoTree-${repoName}.${ext}`;
  const treeResult = generateRepoTree(resolvedRepo, { includeHidden, showSizes, showLineCounts, format });

  let targetDir;
  let gitExcludeInfo = null;

  if (saveLocation === 'inside-excluded') {
    targetDir = resolvedRepo;
    gitExcludeInfo = ensureGitLocalExclude(resolvedRepo, fileName);
  } else if (saveLocation === 'custom' && customOutDir) {
    targetDir = path.resolve(customOutDir);
    if (isPathStrictlyInside(resolvedRepo, targetDir)) {
      gitExcludeInfo = ensureGitLocalExclude(resolvedRepo, path.relative(resolvedRepo, path.join(targetDir, fileName)));
    }
  } else {
    targetDir = exportsDir ? path.resolve(exportsDir) : path.dirname(resolvedRepo);
  }

  fs.mkdirSync(targetDir, { recursive: true });
  const savedPath = path.join(targetDir, fileName);
  fs.writeFileSync(savedPath, treeResult.content, 'utf-8');

  return {
    ok: true,
    savedPath,
    fileName,
    gitExcluded: Boolean(gitExcludeInfo?.ok),
    content: treeResult.content,
    stats: { files: treeResult.totalFiles, dirs: treeResult.totalDirs, totalKB: treeResult.totalKB }
  };
}

// ============================================================================
// 5. REDACTED AI CONTEXT BUNDLE EXPORTER
// ============================================================================

export function exportAiContextBundle(repoDir, {
  saveLocation = 'outside', // 'outside' | 'inside-excluded'
  exportsDir = '',
  maxFileSizeKB = 250,
  maxTotalKB = 2048,
  extraSecrets = []
} = {}) {
  const resolvedRepo = path.resolve(repoDir);
  const repoName = path.basename(resolvedRepo).replace(/[^a-zA-Z0-9._-]/g, '_');
  const fileName = `AI-Context-${repoName}.md`;
  const tree = generateRepoTree(resolvedRepo, { showSizes: true, format: 'ascii' });
  const gitIgnored = parseGitignoreNames(resolvedRepo);

  const chunks = [
    `# AI Context Bundle — ${repoName}`,
    `> Generated by Dry Run Studio v2.0.0 • Sensitive tokens and secrets have been automatically redacted.`,
    ``,
    `## Repository Tree`,
    '```text',
    tree.content.trim(),
    '```',
    ``,
    `## Source Files`
  ];

  let includedCount = 0;
  let skippedCount = 0;
  let totalBytes = 0;
  const maxBytes = maxTotalKB * 1024;
  const maxSingle = maxFileSizeKB * 1024;

  function walk(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      if (DEFAULT_IGNORE_DIRS.has(e.name) || gitIgnored.has(e.name)) continue;
      if (e.name.startsWith('.env') && e.name !== '.env.example') { skippedCount++; continue; }
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name.startsWith('.')) continue;
        walk(full);
      } else if (e.isFile()) {
        const ext = path.extname(e.name).toLowerCase();
        if (!TEXT_EXTENSIONS.has(ext) && e.name !== 'LICENSE' && e.name !== 'CNAME') {
          skippedCount++;
          continue;
        }
        const st = fs.statSync(full);
        if (st.size > maxSingle || totalBytes + st.size > maxBytes) {
          skippedCount++;
          continue;
        }
        const rel = path.relative(resolvedRepo, full).replace(/\\/g, '/');
        const raw = fs.readFileSync(full, 'utf-8');
        const safeContent = redactSecrets(raw, extraSecrets);
        const lang = ext.replace('.', '') || 'text';
        chunks.push(``, `### \`${rel}\``, '```' + lang, safeContent, '```');
        totalBytes += st.size;
        includedCount++;
      }
    }
  }

  walk(resolvedRepo);
  const fullMd = chunks.join('\n');

  let targetDir = exportsDir ? path.resolve(exportsDir) : path.dirname(resolvedRepo);
  let gitExcluded = false;
  if (saveLocation === 'inside-excluded') {
    targetDir = resolvedRepo;
    gitExcluded = Boolean(ensureGitLocalExclude(resolvedRepo, fileName).ok);
  }
  fs.mkdirSync(targetDir, { recursive: true });
  const savedPath = path.join(targetDir, fileName);
  fs.writeFileSync(savedPath, fullMd, 'utf-8');

  return {
    ok: true,
    savedPath,
    fileName,
    gitExcluded,
    includedCount,
    skippedCount,
    sizeKB: (Buffer.byteLength(fullMd, 'utf-8') / 1024).toFixed(1)
  };
}

// ============================================================================
// 6. PRE-DESTRUCTIVE EXTERNAL BACKUP (.ZIP) & HYGIENE / HEADER AUDITORS
// ============================================================================

export function createExternalRepoBackup(repoDir, backupsDir) {
  return new Promise((resolve) => {
    const resolvedRepo = path.resolve(repoDir);
    const repoName = path.basename(resolvedRepo).replace(/[^a-zA-Z0-9._-]/g, '_');
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    fs.mkdirSync(backupsDir, { recursive: true });
    const zipPath = path.join(backupsDir, `backup-${repoName}-${stamp}.zip`);

    // Copy non-excluded source files into a temp staging folder then zip cleanly
    const stageDir = path.join(backupsDir, `_stage_${process.pid}_${Date.now()}`);
    try {
      fs.mkdirSync(stageDir, { recursive: true });
      const skipRoot = new Set(['node_modules', 'dist', 'build', 'out', '.astro', '.next', 'dist-portable']);
      for (const entry of fs.readdirSync(resolvedRepo, { withFileTypes: true })) {
        if (entry.isSymbolicLink() || skipRoot.has(entry.name)) continue;
        const s = path.join(resolvedRepo, entry.name);
        const d = path.join(stageDir, entry.name);
        if (entry.isDirectory()) fs.cpSync(s, d, { recursive: true, dereference: false });
        else if (entry.isFile()) fs.copyFileSync(s, d);
      }

      const ps = `Compress-Archive -Path (Join-Path $env:STAGE_DIR '*') -DestinationPath $env:ZIP_PATH -Force`;
      execFile(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', ps],
        { windowsHide: true, timeout: 60000, env: { ...process.env, STAGE_DIR: stageDir, ZIP_PATH: zipPath } },
        (err) => {
          try { fs.rmSync(stageDir, { recursive: true, force: true }); } catch {}
          if (err) return resolve({ ok: false, error: err.message });
          resolve({ ok: true, zipPath });
        }
      );
    } catch (err) {
      try { fs.rmSync(stageDir, { recursive: true, force: true }); } catch {}
      resolve({ ok: false, error: err.message });
    }
  });
}

export function checkRepoHygiene(repoDir) {
  const resolved = path.resolve(repoDir);
  const findings = [];
  const giPath = path.join(resolved, '.gitignore');
  const giContent = fs.existsSync(giPath) ? fs.readFileSync(giPath, 'utf-8') : '';

  // 1. Check .gitignore essentials
  const recommended = ['node_modules/', '.env', 'dist/', 'dist-portable/'];
  for (const r of recommended) {
    const bare = r.replace(/\/$/, '');
    if (fs.existsSync(path.join(resolved, bare)) && !giContent.includes(bare)) {
      findings.push({
        severity: 'HIGH',
        category: 'gitignore',
        message: `"${bare}" exists in repo but is not listed in .gitignore.`
      });
    }
  }

  // 2. Check suspicious .git/config keys (prevents malicious repo hook/fsmonitor execution)
  const gitConfigPath = path.join(resolved, '.git', 'config');
  if (fs.existsSync(gitConfigPath)) {
    const cfg = fs.readFileSync(gitConfigPath, 'utf-8');
    for (const badKey of ['fsmonitor', 'sshCommand', 'hooksPath', 'diff.external']) {
      if (new RegExp(`\\b${badKey}\\s*=`, 'i').test(cfg)) {
        findings.push({
          severity: 'HIGH',
          category: 'git-security',
          message: `Suspicious .git/config directive "${badKey}" detected. Inspect before running Git commands.`
        });
      }
    }
  }

  // 3. Scan for oversized files (>10 MB) outside ignored folders
  function walkLarge(dir, depth) {
    if (depth > 6) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isSymbolicLink() || DEFAULT_IGNORE_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walkLarge(full, depth + 1);
      else if (e.isFile()) {
        const st = fs.statSync(full);
        if (st.size > 10 * 1024 * 1024) {
          findings.push({
            severity: 'WARN',
            category: 'bloat',
            message: `Large file (${(st.size / (1024 * 1024)).toFixed(1)} MB): ${path.relative(resolved, full).replace(/\\/g, '/')}`
          });
        }
      }
    }
  }
  walkLarge(resolved, 0);

  return { findings, hasGitignore: fs.existsSync(giPath) };
}

export function auditSecurityHeaders(outDir) {
  const headersPath = path.join(outDir, '_headers');
  const checks = [
    { key: 'content-security-policy', label: 'Content-Security-Policy (CSP)', weight: 25, present: false },
    { key: 'strict-transport-security', label: 'Strict-Transport-Security (HSTS)', weight: 20, present: false },
    { key: 'x-content-type-options', label: 'X-Content-Type-Options', weight: 15, present: false },
    { key: 'x-frame-options', label: 'X-Frame-Options / frame-ancestors', weight: 15, present: false },
    { key: 'referrer-policy', label: 'Referrer-Policy', weight: 15, present: false },
    { key: 'permissions-policy', label: 'Permissions-Policy', weight: 10, present: false }
  ];

  let exists = false;
  if (fs.existsSync(headersPath)) {
    exists = true;
    const raw = fs.readFileSync(headersPath, 'utf-8').toLowerCase();
    for (const c of checks) {
      if (raw.includes(c.key) || (c.key === 'x-frame-options' && raw.includes('frame-ancestors'))) {
        c.present = true;
      }
    }
  }

  const score = checks.reduce((sum, c) => sum + (c.present ? c.weight : 0), 0);
  let grade = 'F';
  if (score >= 95) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 50) grade = 'C';
  else if (score >= 30) grade = 'D';

  return { exists, score, grade, checks };
}

export function generateHardenedHeadersTemplate() {
  return `# Generated by Dry Run Studio v2.0.0 — Hardened Cloudflare Pages Headers
/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
  Content-Security-Policy: default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
`;
}