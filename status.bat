@echo off
setlocal
title PC Commander MCP - Status
cd /d "%~dp0"
echo === Local Server Health (http://127.0.0.1:8765/health) ===
curl -s http://127.0.0.1:8765/health
echo.
echo.
echo === Tailscale Funnel Status ===
where tailscale >nul 2>&1 && tailscale funnel status || echo Tailscale not installed yet (run setup-permanent-url.bat)
echo.
echo Tip: To rotate your Owner Password, run change-password.bat
echo.
pause
