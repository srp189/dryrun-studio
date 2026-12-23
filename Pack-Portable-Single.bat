@echo off
chcp 65001 >nul
setlocal
title Dry Run Studio - Single-File Portable Packager v2.0.0
color 0E
cd /d "%~dp0"

:: [BUILD-ID: dryrun-portable-packager-v2.0.0]
:: Copyright (c) 2026 Dry Run Studio - MIT Open-Source License

echo ====================================================================
echo  Building SHA-256 Verified Single-File Portable Edition:
echo  dist-portable\DryRun-Studio-v2.0.0-Portable.bat
echo ====================================================================

for %%F in (server.mjs crypto-vault.mjs browser-launcher.mjs qr-svg.mjs tunnel-engine.mjs tunnel-metrics.mjs repo-tools.mjs sandbox-engine.mjs cloud-deployer.mjs ui.html) do (
    if not exist "%~dp0src\%%F" (
        color 0C
        echo [ERROR] Missing src\%%F. Ensure all v2.0.0 src\ files are present before packing.
        pause
        exit /b 1
    )
)

set "PACK_ROOT=%~dp0"
set "PACK_SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c = [System.IO.File]::ReadAllText($env:PACK_SELF); $m = '::___PACKAGER_' + 'PS1___'; $idx = $c.LastIndexOf($m); if ($idx -lt 0) { throw 'Packager script marker missing' }; Invoke-Expression $c.Substring($idx + $m.Length)"
if errorlevel 1 (
    color 0C
    echo [ERROR] Portable packaging failed.
    pause
    exit /b 1
)

echo.
pause
exit /b 0

::___PACKAGER_PS1___
$ErrorActionPreference = 'Stop'
$root = $env:PACK_ROOT.TrimEnd('\')
$outDir = Join-Path $root 'dist-portable'
$tempZip = Join-Path $outDir '_bundle_temp.zip'
$outBat = Join-Path $outDir 'DryRun-Studio-v2.0.0-Portable.bat'

if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
if (Test-Path $tempZip) { Remove-Item $tempZip -Force }

$packItems = @(
  (Join-Path $root 'src'),
  (Join-Path $root 'LICENSE')
)
if (Test-Path (Join-Path $root 'assets')) {
  $packItems += (Join-Path $root 'assets')
}

Compress-Archive -Path $packItems -DestinationPath $tempZip -Force
$zipBytes = [System.IO.File]::ReadAllBytes($tempZip)
$sha = [BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash($zipBytes)).Replace('-', '').ToLower()
$b64 = [Convert]::ToBase64String($zipBytes)
Remove-Item $tempZip -Force

$verifyLines = @(
  '$ErrorActionPreference = "Stop"',
  '$raw = [System.IO.File]::ReadAllText($env:SELF_BAT)',
  '$hm = "::__PORTABLE_SHA256__::"',
  '$pm = "::__PORTABLE_ZIP_" + "PAYLOAD__::"',
  '$hIdx = $raw.LastIndexOf($hm)',
  '$pIdx = $raw.LastIndexOf($pm)',
  'if ($hIdx -lt 0 -or $pIdx -le $hIdx) { Write-Host "[SECURITY ERROR] Portable payload markers missing." -ForegroundColor Red; exit 8 }',
  '$expectedSha = $raw.Substring($hIdx + $hm.Length, $pIdx - ($hIdx + $hm.Length)).Trim().ToLower()',
  '$hashFile = Join-Path $env:RUNTIME_DIR ".sha256"',
  '$srvFile = Join-Path $env:RUNTIME_DIR "src\server.mjs"',
  'if ((Test-Path $hashFile) -and (Test-Path $srvFile) -and ((Get-Content $hashFile -Raw).Trim().ToLower() -eq $expectedSha)) {',
  '  Write-Host "[VERIFIED] Portable runtime cache matches SHA-256." -ForegroundColor Green',
  '  exit 0',
  '}',
  'Write-Host "Verifying SHA-256 and extracting Dry Run Studio v2.0.0..." -ForegroundColor Cyan',
  '$b64 = $raw.Substring($pIdx + $pm.Length).Trim()',
  '$bytes = [Convert]::FromBase64String($b64)',
  '$actualSha = [BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash($bytes)).Replace("-", "").ToLower()',
  'if ($actualSha -ne $expectedSha) { Write-Host "[SECURITY ERROR] Payload SHA-256 integrity mismatch." -ForegroundColor Red; exit 9 }',
  '$zip = Join-Path $env:RUNTIME_DIR "pkg.zip"',
  '[System.IO.File]::WriteAllBytes($zip, $bytes)',
  'Expand-Archive -Path $zip -DestinationPath $env:RUNTIME_DIR -Force',
  'Remove-Item $zip -Force',
  'Set-Content -Path $hashFile -Value $actualSha -NoNewline',
  'Write-Host "[VERIFIED] Extraction complete." -ForegroundColor Green'
)
$verifyPs = $verifyLines -join "`r`n"
$verifyEnc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($verifyPs))

$header = @(
  '@echo off',
  'chcp 65001 >nul',
  'setlocal EnableExtensions',
  'title Dry Run Studio v2.0.0 (Portable Edition)',
  'color 0B',
  'set ASTRO_TELEMETRY_DISABLED=1',
  'set NEXT_TELEMETRY_DISABLED=1',
  'set DO_NOT_TRACK=1',
  'set NO_UPDATE_NOTIFIER=1',
  'where node >nul 2>nul',
  'if errorlevel 1 ( echo [REQUIREMENT] Please install Node.js LTS from https://nodejs.org/ & start https://nodejs.org/ & pause & exit /b 1 )',
  'set "BASE_DIR=%APPDATA%\DryRunStudio"',
  'set "RUNTIME_DIR=%BASE_DIR%\runtime-v2"',
  'if not exist "%RUNTIME_DIR%" mkdir "%RUNTIME_DIR%"',
  'set "SELF_BAT=%~f0"',
  ('powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + $verifyEnc),
  'if errorlevel 1 ( color 0C & echo [ABORTED] Portable verification failed. & pause & exit /b 1 )',
  'node "%RUNTIME_DIR%\src\server.mjs" "%~dp0." "%~f0"',
  'exit /b %errorlevel%',
  '',
  '::__PORTABLE_SHA256__::',
  $sha,
  '::__PORTABLE_ZIP_PAYLOAD__::',
  $b64
) -join "`r`n"

[System.IO.File]::WriteAllText($outBat, $header, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('[SUCCESS] Created: ' + $outBat + ' (SHA-256: ' + $sha.Substring(0, 16) + '...)') -ForegroundColor Green