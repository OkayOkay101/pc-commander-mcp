@echo off
setlocal
title Setup Permanent Free HTTPS URL + Windows Startup for PC Commander MCP
cd /d "%~dp0"
set "REPO_DIR=%~dp0"
if "%REPO_DIR:~-1%"=="\" set "REPO_DIR=%REPO_DIR:~0,-1%"

echo ==============================================================
echo   PC Commander MCP - Permanent Free HTTPS URL + Startup Setup
echo   1) Windows Startup shortcut -> PCCommanderMCP.vbs
echo   2) Tailscale Funnel (Free, Permanent, Auto-TLS, Reboots OK)
echo ==============================================================
echo.

echo [1/5] Installing Windows Startup shortcut and starting daemon...
powershell -NoProfile -Command "$d=$env:REPO_DIR; $ws=New-Object -ComObject WScript.Shell; $s=$ws.CreateShortcut((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\PCCommanderMCP.lnk')); $s.TargetPath='wscript.exe'; $s.Arguments=('\"' + (Join-Path $d 'PCCommanderMCP.vbs') + '\"'); $s.WorkingDirectory=$d; $s.Save()"
wscript.exe "%REPO_DIR%\PCCommanderMCP.vbs"

set "HEALTH_OK=0"
for /L %%i in (1,1,10) do (
  curl -sf http://127.0.0.1:8765/health >nul 2>&1 && (set "HEALTH_OK=1" & goto :health_done)
  timeout /t 1 /nobreak >nul
)
:health_done
if not "%HEALTH_OK%"=="1" (
  echo.
  echo ERROR: Local server failed /health check on http://127.0.0.1:8765/health after 10s.
  echo Check data\daemon.log and data\stderr.log before exposing Tailscale Funnel.
  pause
  exit /b 1
)
curl -sf http://127.0.0.1:8765/health
echo.
echo.

where tailscale >nul 2>&1
if %errorlevel% neq 0 (
  echo [2/5] Installing Tailscale via winget (approve UAC if prompted)...
  winget install --id Tailscale.Tailscale -e --accept-package-agreements --accept-source-agreements
  set "PATH=%PATH%;C:\Program Files\Tailscale"
) else (
  echo [2/5] Tailscale is already installed.
)

echo.
echo [3/5] Signing in to Tailscale (browser will open if not logged in)...
tailscale up

echo.
echo [4/5] Enabling permanent background HTTPS Funnel -> http://127.0.0.1:8765 ...
tailscale funnel --bg 8765

echo.
echo [5/5] Done! Current Funnel status:
echo --------------------------------------------------------------
tailscale funnel status
echo --------------------------------------------------------------
echo.
echo Set or rotate your Owner Password anytime with: change-password.bat
echo Next: Connect your MCP client to https://^<your-ts-net-url^>/mcp
echo.
pause
