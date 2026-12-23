@echo off
setlocal EnableExtensions EnableDelayedExpansion
title Dry Run Studio v2.0.0 -- Check it on localhost before it goes to cloud

set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
cd /d "%APP_DIR%"

set "FROM_SHORTCUT=0"
set "FORCE_SHORTCUT=0"
set "APP_ARGS="
for %%A in (%*) do (
  if /i "%%~A"=="--shortcut" (
    set "FROM_SHORTCUT=1"
  ) else if /i "%%~A"=="--create-shortcut" (
    set "FORCE_SHORTCUT=1"
  ) else (
    set "APP_ARGS=!APP_ARGS! %%A"
  )
)

if not defined TARGET_MAJOR set "TARGET_MAJOR=26"
set "TARGET_MAJOR=%TARGET_MAJOR: =%"

echo ==================================================
echo   Dry Run Studio v2.0.0 - Check it on localhost before it goes to cloud
echo   Copyright (c) 2026 Dry Run Studio ^| MIT Open-Source License
echo ==================================================
echo.

call :resolve_node
if not defined NODE_EXE (
  echo [WARN] Node.js was not found on this PC.
  choice /C YN /N /M "Download and install Node.js LTS now? [Y=Install, N=Cancel]: "
  if errorlevel 2 (
    echo [ERROR] Node.js is required to start Dry Run Studio.
    pause
    exit /b 1
  )
  call :install_node install
  call :resolve_node
  if not defined NODE_EXE (
    echo [ERROR] Node.js still not detected. Open a new terminal or install from https://nodejs.org/
    pause
    exit /b 1
  )
) else (
  call :check_node_version
  if "!NODE_NEEDS_UPDATE!"=="1" (
    if "!FROM_SHORTCUT!"=="1" (
      echo [INFO] Node.js v!NODE_VER! detected ^(v!TARGET_MAJOR! LTS available^). Run Launch-Studio.bat directly to update.
    ) else (
      echo [INFO] Detected Node.js v!NODE_VER! ^(update available: v!TARGET_MAJOR! LTS^).
      choice /C US /N /M "Update Node.js now or skip? [U=Update, S=Skip]: "
      if errorlevel 2 (
        echo [INFO] Skipping Node.js update for this session.
      ) else (
        call :install_node upgrade
        call :resolve_node
      )
    )
  )
)

if not exist "%APP_DIR%\src\server.mjs" (
  echo [ERROR] Missing src\server.mjs in %APP_DIR%.
  pause
  exit /b 1
)
if not exist "%APP_DIR%\src\ui.html" (
  echo [ERROR] Missing src\ui.html in %APP_DIR%.
  pause
  exit /b 1
)

if "!FORCE_SHORTCUT!"=="1" (
  call :create_shortcut
)

call :check_cloudflared_notice

echo [LAUNCH] Starting Dry Run Studio v2.0.0...
"!NODE_EXE!" "%APP_DIR%\src\server.mjs" "%APP_DIR%" "%~f0" !APP_ARGS!
set "EXIT_CODE=%errorlevel%"
if not "!EXIT_CODE!"=="0" (
  echo.
  echo [ERROR] Dry Run Studio exited with code !EXIT_CODE!.
  pause
)
exit /b !EXIT_CODE!

:create_shortcut
"!NODE_EXE!" --input-type=module -e "import { createWindowsShortcuts } from './src/sandbox-engine.mjs'; const r = await createWindowsShortcuts({ targetBatPath: process.argv[1], workingDir: process.argv[2], iconPath: process.argv[3], createDesktop: true, createStartMenu: true }); console.log(r.ok ? '[OK] Pin-ready shortcuts created: ' + r.created + ' (' + r.exeLauncher + ')' : '[WARN] ' + r.error);" "%~f0" "%APP_DIR%" "%APP_DIR%\assets\dryrun-logo.ico"
exit /b 0

:resolve_node
set "NODE_EXE="
set "NODE_VER="
for /f "delims=" %%I in ('where.exe node 2^>nul') do (
  if not defined NODE_EXE if exist "%%~I" set "NODE_EXE=%%~I"
)
if not defined NODE_EXE if exist "C:\Program Files\nodejs\node.exe" set "NODE_EXE=C:\Program Files\nodejs\node.exe"
if not defined NODE_EXE if exist "%LOCALAPPDATA%\Programs\nodejs\node.exe" set "NODE_EXE=%LOCALAPPDATA%\Programs\nodejs\node.exe"
if defined NODE_EXE (
  for /f "usebackq tokens=* delims=" %%V in (`"!NODE_EXE!" -v 2^>nul`) do set "NODE_VER=%%V"
  if defined NODE_VER if /i "!NODE_VER:~0,1!"=="v" set "NODE_VER=!NODE_VER:~1!"
)
exit /b 0

:check_node_version
set "NODE_NEEDS_UPDATE=0"
set "CUR_MAJOR="
for /f "tokens=1 delims=." %%M in ("!NODE_VER!") do set "CUR_MAJOR=%%M"
if defined CUR_MAJOR (
  if !CUR_MAJOR! LSS !TARGET_MAJOR! set "NODE_NEEDS_UPDATE=1"
)
exit /b 0

:install_node
where.exe winget >nul 2>nul
if errorlevel 1 (
  echo [ERROR] winget is not available. Install Node.js LTS from https://nodejs.org/
  pause
  exit /b 1
)
echo [1/2] Updating winget sources...
winget source update --disable-interactivity >nul 2>&1
echo [2/2] Running winget for OpenJS.NodeJS.LTS...
if /i "%~1"=="upgrade" (
  winget upgrade --id OpenJS.NodeJS.LTS -e --source winget --accept-package-agreements --accept-source-agreements
  if errorlevel 1 (
    echo [INFO] Running standard install fallback...
    winget install --id OpenJS.NodeJS.LTS -e --source winget --accept-package-agreements --accept-source-agreements
  )
) else (
  winget install --id OpenJS.NodeJS.LTS -e --source winget --accept-package-agreements --accept-source-agreements
)
exit /b 0

:check_cloudflared_notice
where.exe cloudflared >nul 2>nul
if not errorlevel 1 exit /b 0
if exist "%LOCALAPPDATA%\Microsoft\WinGet\Links\cloudflared.exe" exit /b 0
echo [INFO] cloudflared not preinstalled yet. Install it from Share Link or skip for local previews.
exit /b 0
