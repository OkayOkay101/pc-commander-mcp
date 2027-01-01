# pc-commander-mcp

เซิร์ฟเวอร์ Model Context Protocol (MCP) แบบโฮสต์เองบน Windows ที่พัฒนาด้วย Node.js (ESM) โดยไม่พึ่งพาแพ็กเกจ npm ภายนอก มาพร้อมเครื่องมือในตัว 34 ตัวผ่าน Streamable HTTP (`/mcp`), ระบบยืนยันตัวตน OAuth 2.1 + PKCE (`S256`), การจำกัดโฟลเดอร์และคำสั่งแบบ fail-closed, ตัวดึงข้อมูล URL ที่ป้องกัน SSRF, ระบบติดตามงานเบื้องหลัง และแจ้งเตือนผ่าน Chrome CDP

**ภาษา:** ภาษาไทย | [English](README_EN.md)
**คู่มือฉบับเต็ม:** [คู่มือการติดตั้งและตั้งค่า (ภาษาไทย)](docs/SETUP_TH.md) | [Full Setup Guide (English)](docs/SETUP.md)

## ฟีเจอร์หลัก (v1.3.0 — 34 เครื่องมือ)

- **ไฟล์และเอกสาร (15):** `read_file` (ข้อความ, รูปภาพ, PDF, DOCX, URL ที่ป้องกัน SSRF), `read_multiple_files`, `write_file`, `write_pdf`, `edit_block` (พร้อม fuzzy near-match diff), `list_directory`, `create_directory`, `move_file`, `get_file_info`, `search_files`, `search_content`, `start_search`, `get_more_search_results`, `list_searches`, `stop_search`
- **เชลล์และโปรเซส (8):** `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions`, `list_processes`, `kill_process`, `get_system_info`
- **ติดตามงานเบื้องหลังและ Chrome CDP (4):** `watch_job`, `get_job_status`, `list_jobs`, `cancel_job_watch`
- **เดสก์ท็อป, ตั้งค่า และ Audit (7):** `take_screenshot`, `clipboard_get`, `clipboard_set`, `get_config`, `set_config_value`, `get_recent_tool_calls`, `get_usage_stats`

## เริ่มต้นใช้งานอย่างรวดเร็ว

1. ต้องมี **Node.js 20+** (`engines.node` ใน `package.json`) บน Windows (หากใช้เครื่องมือ PDF/DOCX ให้สร้าง venv และติดตั้ง `pymupdf`, `markdown-it-py`, `python-docx` ด้วย Python 3.12+)
2. กำหนด Owner Password ก่อนรันครั้งแรก (หรือเปลี่ยนภายหลังด้วย `npm run change-password` / `change-password.bat`):
   ```powershell
   $env:MCP_OWNER_PASSWORD = "YourStrongOwnerPassword!"
   npm start
   ```
   ข้อมูลรหัสผ่านที่แฮชแล้ว (`data/auth.json`), การตั้งค่า (`data/config.json`) และ log จะถูกเก็บใน `data/` (อยู่ใน `.gitignore`) และไม่พิมพ์รหัสผ่านแบบข้อความธรรมดาลงคอนโซล
3. เปิดใช้งานผ่าน HTTPS และรันอัตโนมัติเมื่อเปิดเครื่อง: รัน `setup-permanent-url.bat` สำหรับ Tailscale Funnel + Windows Startup หรือ `start.bat` สำหรับ Cloudflare Tunnel (ดูขั้นตอนละเอียดใน [คู่มือการติดตั้ง (ภาษาไทย)](docs/SETUP_TH.md))

## การทดสอบ

```powershell
npm test
```

## โครงสร้างโปรเจกต์

- `server.mjs` — เซิร์ฟเวอร์ HTTP/MCP Streamable HTTP และ OAuth 2.1 + PKCE
- `lib/` — โมดูล `config.mjs`, `diff.mjs`, `docs.mjs`, `search.mjs`, `jobs.mjs`, `cdp_ping.mjs`
- `docs/` — คู่มือการติดตั้ง (`SETUP_TH.md`, `SETUP.md`) และเอกสาร ADR (`docs/adr/`)
- `*.bat`, `PCCommanderMCP.vbs`, `run-daemon.ps1` — สคริปต์รันเบื้องหลัง, ตั้งค่า Tunnel และเปลี่ยนรหัสผ่าน

## สถาปัตยกรรม ความปลอดภัย และเครดิต

- [ADR 0001 — Security Hardening & Tools (v1.1.0)](docs/adr/0001-t3-security-hardening-and-tools.md)
- [ADR 0002 — Feature Parity & SSRF/Policy Hardening (v1.2.0)](docs/adr/0002-t3-dc-feature-parity-v12.md)
- **สัญญาอนุญาต:** [MIT License](LICENSE)
- **เครดิตซอฟต์แวร์ภายนอก:** อินเทอร์เฟซเครื่องมือและเวิร์กโฟลว์บางส่วนได้รับแรงบันดาลใจจาก [Desktop Commander MCP](https://github.com/wonderwhy-er/DesktopCommanderMCP) (MIT License — ดูรายละเอียดใน [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))
