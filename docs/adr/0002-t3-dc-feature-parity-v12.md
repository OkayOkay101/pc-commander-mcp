# ADR-0002: Tier 3 Feature Parity Upgrade (`pc-commander-mcp` v1.2.0)

- **Date:** 2026-12-29
- **Status:** Accepted
- **Tier:** T3 (High-Stakes — Internet-exposed OAuth 2.1 + RCE MCP server via Tailscale Funnel)
- **Backup:** `<local-backup-dir>` (byte-verified: `server.mjs` = 52,544 bytes)

## 1. Context & Design Decisions

Upgrade `pc-commander-mcp` from `v1.1.0` (21 tools) to `v1.2.0` (30 tools) by implementing high-value local capabilities inspired by Desktop Commander MCP (MIT License) while preserving all PC Commander native strengths (`take_screenshot`, `clipboard_get`/`set`, `get_system_info`, `cwd` in `start_process`, filtered `list_processes`, protected `kill_process`) and keeping **zero npm dependencies**.

### Architecture (Modular, Zero-npm-dependency)
- `lib/config.mjs`: Atomic `config.json` persistence, allowlisted keys (`allowedDirectories`, `blockedCommands`, `defaultShell`, `fileReadLineLimit`, `fileWriteLineLimit`), canonical path boundary guard (`assertPathAllowed`), and command blocklist guard (`assertCommandAllowed`).
- `lib/diff.mjs`: Fuzzy near-match window finder + character-level diff (`common_prefix{-removed-}{+added+}common_suffix`) for `edit_block` diagnostics.
- `lib/docs.mjs`: SSRF-hardened `fetchUrlSafe` + Python 3.12 (`pymupdf` 2.1, `python-docx` 1.2.0, stdlib `zipfile`) subprocess wrappers via `execFile` (zero shell injection) for PDF read/write/modify and DOCX read/create/XML-edit.
- `lib/search.mjs`: Bounded (`MAX_SEARCHES = 30`, 5-minute TTL) background streaming search engine (`start_search`, `get_more_search_results`, `stop_search`, `list_searches`) supporting regex, `literalSearch`, `filePattern`, `ignoreCase`, and `contextLines`.
- `server.mjs`: Integrates all 30 tools, REPL prompt early-exit + `verbose_timing`, `read_multiple_files` image support, `get_file_info` text/PDF metadata, and `audit.jsonl`-backed `get_recent_tool_calls` + `get_usage_stats`.

## 2. STRIDE Threat Model (New Attack Surfaces)

| ID | Severity | STRIDE | Threat | Mitigation |
| --- | --- | --- | --- | --- |
| T3-01 | **CRITICAL** | SSRF / Info Disclosure | `read_file(isUrl=true)` fetching internal services (`127.0.0.1`, `169.254.169.254`, RFC1918 LAN, `file://`, DNS rebinding / 302 redirect to localhost). | Allow only `http:`/`https:`, resolve DNS via `dns.lookup({ all: true })` and reject all private/loopback/link-local/multicast IPv4 & IPv6 addresses before connecting AND on every manual redirect hop (max 5 hops), 15s timeout, 5 MB body cap. |
| T3-02 | **HIGH** | EoP / Tampering | `set_config_value` prototype pollution (`__proto__`, `constructor`) or arbitrary config injection; `allowedDirectories` prefix bypass (`C:\app2` matching `C:\app`) or symlink escape. | Strict `hasOwn` key allowlist + type validation; canonical `path.resolve` + trailing separator check (case-insensitive on Windows) + `fsp.realpath` resolution for existing paths/parents. |
| T3-03 | **HIGH** | Command Injection | Passing file paths or markdown content into Python helpers for PDF/DOCX. | Strictly use `execFile('python', ['-X', 'utf8', '-c', script, ...args])` with JSON payload over `stdin` — never interpolate untrusted input into shell or Python source strings. |
| T3-04 | **MEDIUM** | DoS | Unbounded background search sessions or ReDoS patterns in `start_search`. | Cap concurrent searches (`MAX_SEARCHES = 30`), max depth (20), max results (1000), auto-cleanup after 5 minutes, and reject nested-quantifier regex patterns. |
| T3-05 | **MEDIUM** | Info Disclosure | `get_recent_tool_calls` leaking secrets from `audit.jsonl`. | `auditLog` already redacts `clipboard_set`, `interact_with_process`, and `write_file` payloads; `get_recent_tool_calls` enforces output cap and reads only `DATA_DIR/audit.jsonl`. |

## 3. Out-of-Scope
- Hosted cloud / multi-device relay tools (`list_devices`, `who_am_i`, `review_device_call`, `search_remote_support`).
- Excel (`.xlsx`) via `exceljs` (deferred to avoid npm `uuid` advisory GHSA-w5hq-g745-h8pq; can be added cleanly later once `openpyxl` is installed).

## 4. Verification Plan (T3)
1. **RED:** Write `test_t3_v12_features.mjs` covering all STRIDE mitigations + Phases 1–3; confirm FAIL against `v1.1.0`.
2. **GREEN:** Implement modules + `server.mjs` `v1.2.0`; confirm `test_t3_security_and_tools.mjs`, `test_change_password.mjs`, and `test_t3_v12_features.mjs` all PASS.
3. **Adversarial Audit:** Review all new code against T3-01..T3-05 and edge cases.
4. **Live Runtime Verify:** Restart daemon, verify live `/health` (`v1.2.0`, `30 tools`), verify live `Bearer toString` -> `401`, verify Google OAuth token in `data/auth.json` untouched.
