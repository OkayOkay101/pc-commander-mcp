# pc-commander-mcp

Self-hosted Model Context Protocol (MCP) server for Windows built with zero npm dependencies (Node.js 20+ ESM). Exposes 34 tools over Streamable HTTP (`/mcp`) with OAuth 2.1 + PKCE (`S256`), per-IP rate limiting, fail-closed directory/command policies, SSRF-hardened URL fetching, background job watching, and Chrome CDP auto-ping.

**Language:** [ภาษาไทย](README.md) | English
**Full Guides:** [คู่มือการติดตั้งและตั้งค่า (ภาษาไทย)](docs/SETUP_TH.md) | [Full Setup & Configuration Guide (English)](docs/SETUP.md)

## Features (v1.3.0 — 34 Tools)

- **Filesystem & Documents (15):** `read_file` (text, images, PDF, DOCX, SSRF-protected URLs), `read_multiple_files`, `write_file`, `write_pdf`, `edit_block` (with fuzzy near-match diff), `list_directory`, `create_directory`, `move_file`, `get_file_info`, `search_files`, `search_content`, `start_search`, `get_more_search_results`, `list_searches`, `stop_search`
- **Shell & Processes (8):** `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions`, `list_processes`, `kill_process`, `get_system_info`
- **Background Job Watcher & Chrome CDP (4):** `watch_job`, `get_job_status`, `list_jobs`, `cancel_job_watch`
- **Desktop, Config & Audit (7):** `take_screenshot`, `clipboard_get`, `clipboard_set`, `get_config`, `set_config_value`, `get_recent_tool_calls`, `get_usage_stats`

## Quick Start

1. Requires **Node.js 20+** (`engines.node` in `package.json`) on Windows (optional Python 3.12+ venv with `pymupdf`, `markdown-it-py`, `python-docx` for PDF/DOCX helpers).
2. Set your Owner Password before first start (or rotate it later with `npm run change-password` / `change-password.bat`):
   ```powershell
   $env:MCP_OWNER_PASSWORD = "YourStrongOwnerPassword!"
   npm start
   ```
   Runtime credentials (`data/auth.json`), config (`data/config.json`), and logs are stored in `data/` (excluded via `.gitignore`). Plaintext passwords are never printed to console or logs.
3. Expose securely over HTTPS and auto-start on boot: run `setup-permanent-url.bat` for Tailscale Funnel + Windows Startup shortcut, or `start.bat` for Cloudflare Tunnel (see the [Full Setup Guide (English)](docs/SETUP.md)).

## Tests

```powershell
npm test
```

## Project Layout

- `server.mjs` — HTTP/MCP Streamable HTTP server and OAuth 2.1 + PKCE handler
- `lib/` — Modules: `config.mjs`, `diff.mjs`, `docs.mjs`, `search.mjs`, `jobs.mjs`, `cdp_ping.mjs`
- `docs/` — Setup guides (`SETUP_TH.md`, `SETUP.md`) and ADRs (`docs/adr/`)
- `*.bat`, `PCCommanderMCP.vbs`, `run-daemon.ps1` — Windows daemon, tunnel, and password rotation scripts

## Architecture, Security & Credits

- [ADR 0001 — Security Hardening & Tools (v1.1.0)](docs/adr/0001-t3-security-hardening-and-tools.md)
- [ADR 0002 — Feature Parity & SSRF/Policy Hardening (v1.2.0)](docs/adr/0002-t3-dc-feature-parity-v12.md)
- **License:** [MIT License](LICENSE)
- **Third-Party Credits:** Selected tool interfaces and workflows were inspired by [Desktop Commander MCP](https://github.com/wonderwhy-er/DesktopCommanderMCP) (MIT License — see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))
