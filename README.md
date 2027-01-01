# pc-commander-mcp

Self-hosted Model Context Protocol (MCP) server for Windows built with zero npm dependencies (Node.js 20+ ESM). Exposes 34 tools over Streamable HTTP (`/mcp`) with OAuth 2.1 + PKCE (`S256`), per-IP rate limiting, fail-closed directory allowlists, SSRF-hardened URL fetching, background job watching, and Chrome CDP auto-ping.

## Features (v1.3.0 — 34 Tools)

- **Filesystem & Documents:** `read_file` (text, images, PDF, DOCX, SSRF-protected URLs), `read_multiple_files`, `write_file`, `write_pdf`, `edit_block` (with fuzzy near-match diff), `list_directory`, `create_directory`, `move_file`, `get_file_info`, `search_files`, `search_content`, `start_search`, `get_more_search_results`, `list_searches`, `stop_search`
- **Shell & Processes:** `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions`, `list_processes`, `kill_process`, `get_system_info`
- **Background Job Watcher & Chrome CDP:** `watch_job`, `get_job_status`, `list_jobs`, `cancel_job_watch`
- **Desktop & Config/Audit:** `take_screenshot`, `clipboard_get`, `clipboard_set`, `get_config`, `set_config_value`, `get_recent_tool_calls`, `get_usage_stats`

## Quick Start

1. Requires **Node.js 20+** on Windows. Optional Python 3.12+ with `pymupdf` and `python-docx` for PDF/DOCX helpers.
2. Set your owner password before first start (or rotate it later with `npm run change-password` / `change-password.bat`):
   ```powershell
   $env:MCP_OWNER_PASSWORD = "YourStrongOwnerPassword!"
   npm start
   ```
   Runtime credentials (`data/auth.json`), config (`data/config.json`), and logs are stored inside `data/` (excluded via `.gitignore`). Plaintext passwords are never printed to console or logs.
3. Expose securely over HTTPS (optional): run `setup-permanent-url.bat` for Tailscale Funnel + Windows Startup shortcut, or `start.bat` for Cloudflare Tunnel (`CF_TUNNEL_TOKEN` is passed via environment variable, never CLI args).

## Tests

```powershell
npm test
```

## Architecture & Security

- `docs/adr/0001-t3-security-hardening-and-tools.md` — v1.1.0 (21 tools) STRIDE threat model & OAuth 2.1/PKCE hardening.
- `docs/adr/0002-t3-dc-feature-parity-v12.md` — v1.2.0 (30 tools) SSRF, path-allowlist, and command-injection hardening.
- v1.3.0 adds 4 background job watcher & Chrome CDP tools (`watch_job`, `get_job_status`, `list_jobs`, `cancel_job_watch`) for 34 tools total (verified in `test_t3_security_and_tools.mjs`).
- License: MIT (`LICENSE`) with third-party attributions in `THIRD_PARTY_LICENSES.md`.
