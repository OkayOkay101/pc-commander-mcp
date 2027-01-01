# PC Commander MCP (`pc-commander-mcp`) — Setup & Configuration Guide

Self-hosted, zero-npm-dependency Node.js (ESM) Model Context Protocol (MCP) server for Windows exposing 34 tools over Streamable HTTP (`/mcp`) with OAuth 2.1 + PKCE (`S256`), fail-closed path/command policies, and Chrome CDP job auto-ping.

**Language:** [ภาษาไทย](SETUP_TH.md) | English | **Home:** [README (English)](../README_EN.md)

## Architecture Overview

- **Local Listener (`server.mjs`):** Binds strictly to `127.0.0.1:8765` (`HOST = '127.0.0.1'`, `PORT = MCP_PORT || 8765`) and is never exposed directly on `0.0.0.0` or LAN interfaces.
- **Remote Access (`setup-permanent-url.bat`, `start.bat`):** Exposed over HTTPS using **Tailscale Funnel** (free permanent URL with automatic TLS) or **Cloudflare Tunnel** (`cloudflared`).
- **Authentication (`server.mjs`, `change-password.mjs`):** OAuth 2.1 + PKCE (`S256`) + Dynamic Client Registration (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/oauth/register`, `/oauth/authorize`, `/oauth/token`) backed by an `scrypt`-hashed Owner Password in `data/auth.json` (git-ignored). Plaintext passwords are never printed to console or logs.
- **Background Daemon (`PCCommanderMCP.vbs`, `run-daemon.ps1`):** Launches silently at Windows login via `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\PCCommanderMCP.lnk`, guarded by a single-instance mutex (`Local\PCCommanderMCP_Daemon`), 5 MB log rotation (`daemon.log`, `stdout.log`, `stderr.log`), exponential crash backoff (5 s to 60 s), and a fast-crash circuit breaker (`MaxConsecutiveFastCrashes = 10`, reset after 60 s uptime).

## Prerequisites

| Component | Requirement | Source / Notes |
| :--- | :--- | :--- |
| **Operating System** | Windows 10 / 11 (primary) | Full feature set (PowerShell/CMD, VBS Startup daemon, clipboard, screenshots, Win32 PID tracking). Core filesystem/bash tools also run on Linux/macOS. |
| **Node.js** | `>= 20.0.0` (v22/v24+ recommended) | Declared in `package.json` (`engines.node`). Pure ESM with zero npm dependencies (`npm install` not required); native `WebSocket` is used in `lib/cdp_ping.mjs`. |
| **HTTPS Tunnel** | Tailscale or `cloudflared` | Required for remote MCP clients such as [Gemini Connectors](https://gemini.google.com/customize/connectors). |
| **Python (Optional)** | Python 3.12+ (`pymupdf`, `markdown-it-py`, `python-docx`) | Required only for PDF/DOCX operations in `lib/docs.mjs` (`read_file`, `write_file`, `write_pdf`, `edit_block`). |
| **Chrome (Optional)** | Google Chrome 136+ with CDP | Required only for `watch_job` with `notify.mode: "cdp_hybrid"` (`lib/cdp_ping.mjs`). |

## Step 1: Clone the Repository

Clone the repository into any permanent directory on your Windows PC. All bundled launcher scripts resolve paths dynamically (`%~dp0`, `$PSScriptRoot`, `WScript.ScriptFullName`), so no manual path edits are needed:

```powershell
git clone https://github.com/OkayOkay101/pc-commander-mcp.git C:\Users\<YourUser>\pc-commander-mcp
cd C:\Users\<YourUser>\pc-commander-mcp
```

## Step 2: Install Optional Python Dependencies (PDF & DOCX)

Skip this step if you do not need PDF or DOCX tools. Otherwise, create an isolated virtual environment and install the packages required by `lib/docs.mjs`:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install pymupdf markdown-it-py python-docx
```

`lib/docs.mjs` (`resolveDocsPython`) resolves the Python binary in this order:
1. `MCP_PYTHON` environment variable (if set and the file exists—point this to `C:\Users\<YourUser>\pc-commander-mcp\.venv\Scripts\python.exe` when using a venv).
2. `%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe` or `%LOCALAPPDATA%\Programs\Python\Python314\python.exe` on Windows.
3. `python` on `PATH`.

## Step 3: Environment Variables & First Boot

All environment variables are optional and fall back to the verified code defaults below:

| Variable | Default (Source) | Purpose |
| :--- | :--- | :--- |
| `MCP_PORT` | `8765` (`server.mjs`) | Localhost TCP port bound on `127.0.0.1`. |
| `MCP_DATA_DIR` | `<repo>\data` (`server.mjs`) | Directory storing `auth.json`, `config.json`, `jobs.json`, `audit.jsonl`, and daemon logs. |
| `MCP_OWNER_PASSWORD` | Random 12-byte token (`server.mjs`) | Initial Owner Password used only on first boot when `data/auth.json` does not exist. |
| `MCP_PUBLIC_URL` | Auto-detected from headers (`server.mjs`) | Overrides the public HTTPS base URL advertised in OAuth 2.1 metadata. |
| `MCP_PYTHON` | Auto-detected `python` (`lib/docs.mjs`) | Explicit path to `python.exe` for PDF and DOCX helpers. |
| `CF_TUNNEL_TOKEN` | *(unset)* (`start.bat`) | Cloudflare Named Tunnel token (forwarded via `TUNNEL_TOKEN` env var, never CLI args). |

### Local Smoke Test & Owner Password Setup

1. Set an initial Owner Password and start the server:

```powershell
$env:MCP_OWNER_PASSWORD = "YourStrongOwnerPassword!"
npm start
```

2. In a second terminal, verify the health endpoint:

```powershell
curl http://127.0.0.1:8765/health
```

Expected JSON response:

```json
{
  "status": "ok",
  "server": "pc-commander-mcp",
  "version": "1.3.0",
  "hostname": "YOUR-PC-NAME",
  "tools": 34,
  "activeSessions": 0,
  "mcpEndpoint": "http://127.0.0.1:8765/mcp"
}
```

3. Stop the foreground test server (`Ctrl+C`). To set or rotate your Owner Password at any time without breaking existing OAuth connections, run:

```powershell
npm run change-password
# or:
.\change-password.bat
```

`change-password.mjs` requires at least 8 characters (or generates a 24-character base64url password on empty Enter), writes an `scrypt` hash to `data/auth.json`, preserves existing OAuth clients/tokens, prunes `SelfTest` clients, and restarts the local server.

## Step 4: Expose Over HTTPS & Enable Auto-Start

### Option A: Tailscale Funnel + Windows Startup Daemon (Recommended)

Run the automated setup script from the repository root:

```powershell
.\setup-permanent-url.bat
```

What `setup-permanent-url.bat` executes:
1. **Startup shortcut & daemon:** Creates `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\PCCommanderMCP.lnk` targeting `wscript.exe "<repo>\PCCommanderMCP.vbs"` and starts it immediately.
2. **Local health gate:** Polls `http://127.0.0.1:8765/health` for up to 10 seconds and exits with an error if the local server is not healthy before exposing Funnel.
3. **Tailscale installation:** Installs Tailscale via `winget` (`Tailscale.Tailscale`) if not already in `PATH`.
4. **Tailnet login:** Runs `tailscale up` (opens browser sign-in if needed).
5. **Persistent HTTPS Funnel:** Runs `tailscale funnel --bg 8765`, exposing `https://<your-hostname>.<your-tailnet>.ts.net` → `http://127.0.0.1:8765`. If Funnel is not yet enabled on your tailnet, open the admin link printed by Tailscale and click **Enable**.
6. **Status output:** Displays `tailscale funnel status`.

Check server health and Funnel status anytime via `.\status.bat` or `curl https://<your-hostname>.<your-tailnet>.ts.net/health`.

> **ExecutionPolicy & Startup Flags:** `PCCommanderMCP.vbs` runs PowerShell with `-ExecutionPolicy RemoteSigned`. If you downloaded the repo as a ZIP instead of `git clone`, run `Unblock-File .\run-daemon.ps1` once. `run-daemon.ps1` also supports `-DelaySeconds <N>` and `-MaxConsecutiveFastCrashes <N>` (default `10`).

### Option B: Cloudflare Tunnel (`cloudflared`)

- **Quick Tunnel (temporary URL):** Run `.\start.bat` without `CF_TUNNEL_TOKEN`, then copy the generated `https://<random>.trycloudflare.com` URL and append `/mcp`.
- **Named Tunnel (permanent domain):** Set `$env:CF_TUNNEL_TOKEN = "<token>"` and run `.\start.bat` (forwarded internally via `TUNNEL_TOKEN` to `cloudflared tunnel run`).

## Step 5: Connect an MCP Client (Gemini Web)

1. Open [Gemini Connectors](https://gemini.google.com/customize/connectors) and click **+ Custom**.
2. Enter your MCP endpoint URL:
   ```text
   https://<your-hostname>.<your-tailnet>.ts.net/mcp
   ```
3. Leave **Client ID** and **Client Secret** blank (handled automatically via RFC 7591 Dynamic Client Registration + PKCE `S256`).
4. Click **Next**. On the **Authorize PC Commander MCP** browser prompt, enter your **Owner Password** and click **Approve Connection**.

### Enforced OAuth 2.1 Guardrails (`server.mjs`)

- **Token lifetimes:** Access tokens expire after 30 days; refresh tokens expire after 90 days.
- **Client cap:** Maximum 50 registered clients (`MAX_CLIENTS = 50`).
- **Rate limits:** `/oauth/authorize` blocks after 10 failed attempts per 15 minutes (per IP and globally); `/oauth/register` allows 10 registrations per hour per IP.
- **Redirect URIs:** Only `https://` or loopback `http://localhost`, `http://127.0.0.1`, and `http://[::1]` are accepted.

## Step 6: Security Policy & Audit Configuration (`data/config.json`)

On first run, `lib/config.mjs` creates `data/config.json` with these defaults:

```json
{
  "allowedDirectories": [],
  "blockedCommands": [],
  "defaultShell": "powershell",
  "fileReadLineLimit": 1000,
  "fileWriteLineLimit": 500
}
```

Edit `data/config.json` directly or update keys at runtime with `set_config_value`:

| Key | Allowed Values / Default (`lib/config.mjs`) | Behavior |
| :--- | :--- | :--- |
| `allowedDirectories` | Array of absolute paths (`[]`) | Empty allows all paths. When set, every file, search, and shell `cwd` path is restricted to canonicalized roots (`fs.realpathSync` blocks symlink escapes). |
| `blockedCommands` | Array of strings (`[]`) | Case-insensitive substrings blocked in `start_process` (e.g., `["format ", "rm -rf", "shutdown"]`). |
| `defaultShell` | `"powershell"`, `"cmd"`, `"bash"` (`"powershell"`) | Shell used by `start_process` when `shell` is omitted. |
| `fileReadLineLimit` | Integer `10`–`10000` (`1000`) | Default max lines returned per `read_file` call. |
| `fileWriteLineLimit` | Integer `10`–`10000` (`500`) | Line-count guardrail for `write_file`. |

- **Fail-Closed Guarantee:** If `data/config.json` is malformed or invalid, `lib/config.mjs` fails closed and refuses path/command operations until repaired.
- **Audit Logging:** Every tool call logs to `data/audit.jsonl` with sanitized payloads (`clipboard_set`, `interact_with_process`, and `write_file` record byte/character lengths instead of raw contents). Query via `get_recent_tool_calls` and `get_usage_stats`.
- **Threat Models:** See [ADR 0001](adr/0001-t3-security-hardening-and-tools.md) (v1.1.0) and [ADR 0002](adr/0002-t3-dc-feature-parity-v12.md) (v1.2.0).

## Step 7: Optional — Chrome CDP Auto-Ping (`watch_job`)

`lib/jobs.mjs` monitors background jobs via PID, output file stability (`min_bytes`, `stable_ms`), and/or log regex (`log_regex`, `error_regex`), with a strict cap of `MAX_ERROR_RETRIES = 1` per 30-minute lineage (`LINEAGE_WINDOW_MS`).

To enable automatic Gemini Web chat notifications (`notify.mode: "cdp_hybrid"`):

1. **Initial sign-in (headed):** Chrome 136+ requires a non-default `--user-data-dir` for remote debugging. Launch Chrome once and sign into [Gemini](https://gemini.google.com):

```powershell
Start-Process "C:\Program Files\Google\Chrome\Application\chrome.exe" -ArgumentList '--remote-debugging-port=9222','--user-data-dir=C:\chrome-cdp-profile'
```

2. **Background headless mode:** Close the window and relaunch headless:

```powershell
Start-Process "C:\Program Files\Google\Chrome\Application\chrome.exe" -ArgumentList '--headless=new','--remote-debugging-port=9222','--user-data-dir=C:\chrome-cdp-profile'
```

3. **Verify localhost CDP:**

```powershell
curl http://127.0.0.1:9222/json/list
```

`lib/cdp_ping.mjs` connects strictly to `127.0.0.1` and only targets validated `https://gemini.google.com/app/<id>` (or `/u/<n>/app/<id>`) tabs.

## Step 8: Verification & Tests

Run all 5 built-in Node.js test suites (`test_self.mjs`, `test_change_password.mjs`, `test_t3_security_and_tools.mjs`, `test_t3_v12_features.mjs`, `test_jobs_watcher.mjs`):

```powershell
npm test
```

## Project Layout & Built-In Tool Reference (34 Tools)

### Repository Layout

- `server.mjs` — HTTP/MCP Streamable HTTP server, OAuth 2.1 + PKCE, tool dispatcher.
- `lib/` — `config.mjs`, `diff.mjs`, `docs.mjs`, `search.mjs`, `jobs.mjs`, `cdp_ping.mjs`.
- `docs/adr/` — Security and architecture decision records (`0001`, `0002`).
- `setup-permanent-url.bat`, `start.bat`, `status.bat`, `change-password.bat`, `change-password.mjs`, `PCCommanderMCP.vbs`, `run-daemon.ps1` — Windows daemon, tunnel, and credential scripts.
- `data/` — Runtime state (`auth.json`, `config.json`, `jobs.json`, `audit.jsonl`, logs; git-ignored).

### Tool Inventory

| Category | Count | Tools |
| :--- | :---: | :--- |
| **Filesystem & Documents** | 15 | `read_file`, `read_multiple_files`, `write_file`, `write_pdf`, `edit_block`, `list_directory`, `create_directory`, `move_file`, `get_file_info`, `search_files`, `search_content`, `start_search`, `get_more_search_results`, `stop_search`, `list_searches` |
| **Shell & Processes** | 8 | `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions`, `list_processes`, `kill_process`, `get_system_info` |
| **Background Job Watcher** | 4 | `watch_job`, `get_job_status`, `list_jobs`, `cancel_job_watch` |
| **Configuration & Audit** | 4 | `get_config`, `set_config_value`, `get_recent_tool_calls`, `get_usage_stats` |
| **Desktop Utilities** | 3 | `take_screenshot`, `clipboard_get`, `clipboard_set` |

## Troubleshooting

- **PowerShell blocks `run-daemon.ps1` (`RemoteSigned`):** Run `Unblock-File .\run-daemon.ps1` if the repository was extracted from a ZIP archive.
- **Daemon stops restarting:** Inspect `data/daemon.log` and `data/stderr.log`. After 10 consecutive fast crashes (`< 60s` uptime each), `run-daemon.ps1` halts to prevent a crash loop.
- **Port `8765` already in use:** Restart cleanly via `npm run change-password` or terminate the listening PID:
  ```powershell
  Get-NetTCPConnection -LocalPort 8765 -State Listen | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
  ```
- **Tailscale Funnel unreachable:** Confirm `curl http://127.0.0.1:8765/health` responds locally first, then run `.\status.bat` or `tailscale funnel status` and verify Funnel is enabled in your tailnet ACLs.
- **HTTP `429` on `/oauth/authorize`:** Triggered after 10 failed passwords within 15 minutes. Run `npm run change-password` to reset the password and restart the daemon.
- **PDF/DOCX errors:** Test `python -X utf8 -c "import pymupdf, markdown_it, docx"` with the same interpreter configured in `MCP_PYTHON` (or `PATH`).
- **Fail-closed `config.json` error:** Fix the JSON syntax/value error in `data/config.json` (or delete it and restart to regenerate defaults).
- **`watch_job` CDP ping not delivered:** Verify `http://127.0.0.1:9222/json/list` responds, the Chrome profile is signed into Gemini, and the target `https://gemini.google.com/app/<id>` tab is open.

## Credits & License

- **License:** Released under the [MIT License](../LICENSE).
- **Third-Party Attribution ([THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)):** Selected tool interfaces and workflows—including streaming background search, character-level near-match diff diagnostics, configuration keys, and document helpers—were inspired by **[Desktop Commander MCP](https://github.com/wonderwhy-er/DesktopCommanderMCP)** (MIT License, Copyright © 2024–2025 Eduard Ruzga and Desktop Commander Contributors). The "Desktop Commander" name and logo remain the property of their respective owners and are not used as branding for this project.
