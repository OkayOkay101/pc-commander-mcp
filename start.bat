@echo off
setlocal
title PC Commander MCP (Self-Hosted) + Cloudflare Tunnel
cd /d "%~dp0"

where node >nul 2>&1
if %errorlevel% neq 0 (
  echo ERROR: Node.js not found in PATH. Install Node.js 20+ first.
  pause
  exit /b 1
)

echo Starting PC Commander MCP on http://127.0.0.1:8765/mcp ...
start "PC-Commander-MCP-Server" /MIN cmd /c "node server.mjs"
timeout /t 2 /nobreak >nul

echo Tip: Set or rotate your Owner Password with change-password.bat (passwords are never printed to console).
echo.

if defined CF_TUNNEL_TOKEN (
  echo Starting Named Cloudflare Tunnel via TUNNEL_TOKEN environment variable...
  set "TUNNEL_TOKEN=%CF_TUNNEL_TOKEN%"
  cloudflared tunnel run
) else (
  echo Starting Quick Cloudflare Tunnel (Copy the https://*.trycloudflare.com URL and append /mcp)...
  cloudflared tunnel --url http://127.0.0.1:8765
)
