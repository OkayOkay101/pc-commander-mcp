# ADR-0001: Tier 3 Security Hardening, Bug Fixes, and 5 New Tools for `pc-commander-mcp`

- **Date:** 2026-12-29
- **Status:** Accepted
- **Tier:** T3 (High-Stakes — Internet-exposed OAuth 2.1 + RCE MCP server via Tailscale Funnel)
- **Backup:** `<local-backup-dir>` (byte-verified)

## 1. Context & STRIDE Threat Model

`pc-commander-mcp` binds to `127.0.0.1:8765` and is exposed to the public internet over HTTPS via Tailscale Funnel (`https://<your-host>.<your-tailnet>.ts.net`). Because Tailscale Funnel has no built-in login wall and `.ts.net` hostnames appear in Certificate Transparency logs, `server.mjs` is the sole authentication and authorization boundary protecting full local OS command execution.

### Findings from Line-by-Line Audit of `server.mjs` (v1.0.0)

| ID | Severity | STRIDE | Finding | Fix |
| --- | --- | --- | --- | --- |
| SEC-01 | **CRITICAL** | Spoofing / EoP | `authState.tokens[tok]` and `authState.refreshTokens[rt]` do not check `Object.hasOwn`. Sending `Authorization: Bearer toString` or `refresh_token=constructor` bypasses authentication completely! | Use `Object.hasOwn` everywhere (`clients`, `tokens`, `refreshTokens`) and reject non-string/empty tokens. |
| SEC-02 | **CRITICAL** | Spoofing / Tampering | `/oauth/authorize` does not verify `client_id` exists in `authState.clients` or that `redirect_uri` is in the client's registered `redirect_uris` (open redirect + auth code theft + `javascript:` URI risk). | Require registered `client_id` and exact match in `client.redirect_uris` on both GET and POST `/oauth/authorize`; enforce `https:` (or `http://127.0.0.1` / `http://localhost`) in `/oauth/register`. |
| SEC-03 | **CRITICAL** | Spoofing | `/oauth/token` (`authorization_code`) skips PKCE if `code_challenge` was omitted, does not verify `redirect_uri` or `client_id`/`client_secret` binding, and compares PKCE hash with `!==` instead of `crypto.timingSafeEqual`. | Enforce mandatory PKCE `S256` on `/oauth/authorize` and `/oauth/token`; verify `redirect_uri` and `client_id` match pending code; verify `client_secret` if provided (Basic or form); use `timingSafeEqual`. |
| SEC-04 | **HIGH** | DoS / Brute Force | No rate limiting on `POST /oauth/authorize` (online password brute-force) or `POST /oauth/register` (unbounded DCR flooding of `auth.json`). | Add per-IP sliding-window rate limiter (`POST /oauth/authorize`: max 10 attempts / 15 min; `POST /oauth/register`: max 10 / hour, max 50 total clients). |
| SEC-05 | **HIGH** | Info Disclosure | Startup logs `authState.ownerPasswordPlainHint`; `/oauth/authorize` HTML lacks `X-Frame-Options: DENY`, `CSP`, and `Cache-Control: no-store`. | Remove password logging on startup; add strict security headers (`X-Frame-Options: DENY`, `Content-Security-Policy`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`). |
| BUG-01 | **MEDIUM** | Integrity | `toolEditBlock` accepts empty `old_string` (inserts `new_string` between every char). | Reject empty `old_string`. |
| BUG-02 | **MEDIUM** | DoS / Integrity | `toolForceTerminate` / `kill_process` does not validate `pid` (can pass `NaN`, `<=4`, or `process.pid` self-kill). | Validate positive integer `pid > 4` and forbid killing `process.pid`. |
| BUG-03 | **MEDIUM** | DoS | Unbounded memory growth in `sessions`, `pendingCodes`, `mcpSessions`; `toolReadFile` has no size guard; `toolSearch` has no depth cap. | Evict exited sessions (>50), expired `pendingCodes`, old `mcpSessions` (>200); cap `toolReadFile` at 20 MB; cap `toolSearch` depth at 20. |
| BUG-04 | **MEDIUM** | Integrity / Stability | Non-atomic `saveAuth()` (`writeFileSync` directly); malformed JSON on `/mcp` or `/oauth/register` returns 500 instead of 400 / JSON-RPC `-32700`; `interact_with_process` lacks `stdin` error handler; `auditLog` could log raw clipboard contents. | Atomic write (`auth.json.tmp` + `renameSync`); return 400 / `-32700` on invalid JSON; attach `stdin.on('error', () => {})`; redact `clipboard_set` text in `audit.jsonl`. |
| BUG-05 | **LOW** | Testability | `DATA_DIR` hardcoded to `./data`, causing tests to mutate live `data/auth.json`. | Support `MCP_DATA_DIR` env override (defaults to `./data`). |

## 2. Scope of 5 New Tools (In-Scope Only — No Admin Web UI)

1. `take_screenshot`: `{ monitor?: number (default 1, 0=all), max_width?: number (default 1920, range 320..3840), format?: 'png'|'jpeg' (default 'png'), save_path?: string }` -> Uses `execFile('python', ['-X', 'utf8', '-c', ...])` with `mss` + `PIL`, returns MCP `image` base64 block + text metadata.
2. `clipboard_get`: `{}` -> Uses `execFile('python', ['-X', 'utf8', '-c', 'import pyperclip, sys; sys.stdout.write(pyperclip.paste())'])`, returns UTF-8 text.
3. `clipboard_set`: `{ text: string }` -> Pipes `text` via `stdin` to `python -X utf8 -c "import pyperclip, sys; pyperclip.copy(sys.stdin.read())"` (zero shell injection, full Unicode/Thai support, redacted in `audit.jsonl`).
4. `list_processes`: `{ filter?: string, sort_by?: 'memory'|'cpu'|'name'|'pid' (default 'memory'), limit?: number (default 50, max 200) }` -> Uses `execFile('powershell.exe', ...)` to fetch process table as JSON, filters/sorts in Node.js (zero injection).
5. `kill_process`: `{ pid: number, force?: boolean (default true) }` -> Validates `pid > 4` and `pid !== process.pid`, uses `execFile('taskkill', ...)` on Windows.

## 3. Out-of-Scope
- Admin Web UI (`http://127.0.0.1:8765/admin`) — explicitly excluded by user.
- `ALLOWED_ROOTS` / command blocklist — not requested.

## 4. Verification Plan (T3)
1. **RED:** Write comprehensive `test_t3_security_and_tools.mjs` covering SEC-01..SEC-05, BUG-01..BUG-05, and all 5 new tools (using isolated `MCP_DATA_DIR` temp dir so live `data/auth.json` is never touched). Confirm RED against current `server.mjs`.
2. **GREEN:** Implement all security fixes, bug fixes, and 5 new tools in `server.mjs` (bump version to `1.1.0`). Confirm all tests in `test_t3_security_and_tools.mjs` and `test_change_password.mjs` PASS.
3. **Adversarial Review:** Run external `fusion_review` (OpenRouter MCP) on the diff/security posture + self-audit.
4. **Live Runtime Verify:** Restart daemon, confirm Google OAuth token in live `data/auth.json` is preserved, confirm `tools: 21`, confirm `Authorization: Bearer toString` returns `401` on live public HTTPS URL!
