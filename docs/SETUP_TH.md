# PC Commander MCP (`pc-commander-mcp`) — คู่มือการติดตั้งและตั้งค่า

เซิร์ฟเวอร์ Model Context Protocol (MCP) แบบโฮสต์เองบน Windows ที่เขียนด้วย Node.js (ESM) โดยไม่พึ่งพาแพ็กเกจ npm ภายนอก มาพร้อมเครื่องมือในตัว 34 ตัวผ่าน Streamable HTTP (`/mcp`) รองรับ OAuth 2.1 + PKCE (`S256`), นโยบายจำกัดโฟลเดอร์และคำสั่งแบบ fail-closed รวมถึงการแจ้งเตือนงานเบื้องหลังผ่าน Chrome CDP

**ภาษา:** ภาษาไทย | [English](SETUP.md) | **หน้าแรก:** [README (ภาษาไทย)](../README.md)

## ภาพรวมสถาปัตยกรรม

- **พอร์ตภายในเครื่อง (`server.mjs`):** รับการเชื่อมต่อเฉพาะ `127.0.0.1:8765` (`HOST = '127.0.0.1'`, `PORT = MCP_PORT || 8765`) โดยไม่เปิดพอร์ตออก `0.0.0.0` หรือเครือข่าย LAN โดยตรง
- **การเชื่อมต่อระยะไกล (`setup-permanent-url.bat`, `start.bat`):** เปิดผ่าน HTTPS ด้วย **Tailscale Funnel** (แนะนำ: ได้ URL ถาวรฟรีพร้อม TLS อัตโนมัติ) หรือ **Cloudflare Tunnel** (`cloudflared`)
- **ระบบยืนยันตัวตน (`server.mjs`, `change-password.mjs`):** รองรับ OAuth 2.1 + PKCE (`S256`) + Dynamic Client Registration (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/oauth/register`, `/oauth/authorize`, `/oauth/token`) ป้องกันด้วย Owner Password ที่แฮชแบบ `scrypt` เก็บใน `data/auth.json` (อยู่ใน `.gitignore`) และไม่พิมพ์รหัสผ่านแบบข้อความธรรมดาลงคอนโซลหรือไฟล์ log
- **การทำงานเบื้องหลัง (`PCCommanderMCP.vbs`, `run-daemon.ps1`):** รันอัตโนมัติแบบซ่อนหน้าต่างเมื่อเข้าสู่ระบบ Windows ผ่านทางลัด `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\PCCommanderMCP.lnk` พร้อม mutex กันรันซ้อน (`Local\PCCommanderMCP_Daemon`), ระบบหมุนเวียน log เมื่อไฟล์เกิน 5 MB (`daemon.log`, `stdout.log`, `stderr.log`), การหน่วงเวลารีสตาร์ตแบบทวีคูณ (5 วินาทีถึง 60 วินาที) และตัวตัดวงจรเมื่อแครชติดกัน (`MaxConsecutiveFastCrashes = 10` รีเซ็ตเมื่อรันได้เกิน 60 วินาที)

## สิ่งที่ต้องเตรียมก่อนติดตั้ง

| องค์ประกอบ | ข้อกำหนด | แหล่งอ้างอิง / หมายเหตุ |
| :--- | :--- | :--- |
| **ระบบปฏิบัติการ** | Windows 10 / 11 (หลัก) | ใช้ฟีเจอร์ได้ครบทุกส่วน (PowerShell/CMD, VBS Startup daemon, คลิปบอร์ด, จับภาพหน้าจอ, ติดตาม PID บน Win32) ส่วนเครื่องมือไฟล์และ bash พื้นฐานรันบน Linux/macOS ได้ |
| **Node.js** | `>= 20.0.0` (แนะนำ v22/v24+) | ระบุใน `package.json` (`engines.node`) เป็น Node.js ESM ล้วน ไม่ต้องรัน `npm install` และใช้ `WebSocket` ในตัวสำหรับ `lib/cdp_ping.mjs` |
| **HTTPS Tunnel** | Tailscale หรือ `cloudflared` | จำเป็นสำหรับเชื่อมไคลเอนต์ระยะไกล เช่น [Gemini Connectors](https://gemini.google.com/customize/connectors) |
| **Python (ทางเลือก)** | Python 3.12+ (`pymupdf`, `markdown-it-py`, `python-docx`) | ใช้เฉพาะเมื่อต้องการอ่าน/เขียน/แก้ไขไฟล์ PDF และ DOCX ผ่าน `lib/docs.mjs` (`read_file`, `write_file`, `write_pdf`, `edit_block`) |
| **Chrome (ทางเลือก)** | Google Chrome 136+ ที่เปิด CDP | ใช้เฉพาะเมื่อเปิดแจ้งเตือนอัตโนมัติใน `watch_job` ด้วย `notify.mode: "cdp_hybrid"` (`lib/cdp_ping.mjs`) |

## ขั้นตอนที่ 1: โคลนคลังโค้ด

โคลนโปรเจกต์ลงในโฟลเดอร์ถาวรบนเครื่อง Windows สคริปต์เริ่มต้นทั้งหมด (`.bat`, `.vbs`, `.ps1`) อ่านพาธจากตำแหน่งไฟล์จริงโดยอัตโนมัติ (`%~dp0`, `$PSScriptRoot`, `WScript.ScriptFullName`) จึงไม่ต้องแก้พาธในไฟล์ด้วยตนเอง:

```powershell
git clone https://github.com/OkayOkay101/pc-commander-mcp.git C:\Users\<YourUser>\pc-commander-mcp
cd C:\Users\<YourUser>\pc-commander-mcp
```

## ขั้นตอนที่ 2: ติดตั้งแพ็กเกจ Python เสริม (สำหรับ PDF และ DOCX)

ข้ามขั้นตอนนี้ได้หากไม่ได้ใช้งานไฟล์ PDF หรือ DOCX หากต้องการใช้งาน ให้สร้าง virtual environment แล้วติดตั้งแพ็กเกจที่ `lib/docs.mjs` เรียกใช้:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install pymupdf markdown-it-py python-docx
```

`lib/docs.mjs` (`resolveDocsPython`) จะค้นหาตัวแปลภาษา Python ตามลำดับนี้:
1. ตัวแปรสภาพแวดล้อม `MCP_PYTHON` (หากตั้งค่าไว้และไฟล์มีอยู่จริง—ให้ชี้ไปที่ `C:\Users\<YourUser>\pc-commander-mcp\.venv\Scripts\python.exe` เมื่อใช้ venv)
2. `%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe` หรือ `%LOCALAPPDATA%\Programs\Python\Python314\python.exe` บน Windows
3. คำสั่ง `python` ใน `PATH`

## ขั้นตอนที่ 3: ตัวแปรสภาพแวดล้อมและการรันครั้งแรก

ตัวแปรสภาพแวดล้อมทุกตัวเป็นทางเลือกและมีค่าเริ่มต้นจากโค้ดดังนี้:

| ตัวแปร | ค่าเริ่มต้น (ไฟล์ต้นทาง) | หน้าที่ |
| :--- | :--- | :--- |
| `MCP_PORT` | `8765` (`server.mjs`) | พอร์ต TCP ภายในเครื่องที่ผูกกับ `127.0.0.1` |
| `MCP_DATA_DIR` | `<repo>\data` (`server.mjs`) | โฟลเดอร์เก็บ `auth.json`, `config.json`, `jobs.json`, `audit.jsonl` และไฟล์ log |
| `MCP_OWNER_PASSWORD` | สุ่มโทเค็น 12 ไบต์ (`server.mjs`) | รหัสผ่าน Owner เริ่มต้น ใช้เฉพาะการเปิดครั้งแรกเมื่อยังไม่มี `data/auth.json` |
| `MCP_PUBLIC_URL` | ตรวจจับจาก HTTP header (`server.mjs`) | กำหนด URL HTTPS สาธารณะที่ใช้ประกาศใน OAuth 2.1 metadata ด้วยตนเอง |
| `MCP_PYTHON` | ค้นหา `python` อัตโนมัติ (`lib/docs.mjs`) | พาธเต็มของ `python.exe` สำหรับตัวช่วยอ่าน/เขียน PDF และ DOCX |
| `CF_TUNNEL_TOKEN` | *(ไม่กำหนด)* (`start.bat`) | โทเค็น Cloudflare Named Tunnel (ส่งต่อผ่านตัวแปร `TUNNEL_TOKEN` ไม่ส่งเป็นอาร์กิวเมนต์ CLI) |

### ทดสอบการรันในเครื่องและตั้ง Owner Password

1. กำหนด Owner Password เริ่มต้นแล้วเปิดเซิร์ฟเวอร์:

```powershell
$env:MCP_OWNER_PASSWORD = "YourStrongOwnerPassword!"
npm start
```

2. เปิดเทอร์มินัลอีกหน้าต่างแล้วตรวจสอบสถานะที่ `/health`:

```powershell
curl http://127.0.0.1:8765/health
```

ตัวอย่างผลลัพธ์ JSON ที่ควรได้:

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

3. กด `Ctrl+C` เพื่อหยุดการทดสอบ หากต้องการเปลี่ยนหรือตั้ง Owner Password ใหม่ในภายหลังโดยไม่ทำให้การเชื่อมต่อ OAuth เดิมหลุด ให้รัน:

```powershell
npm run change-password
# หรือ:
.\change-password.bat
```

`change-password.mjs` กำหนดความยาวขั้นต่ำ 8 ตัวอักษร (หรือกด Enter เพื่อสุ่มรหัสผ่าน base64url ยาว 24 ตัวอักษร) แฮชด้วย `scrypt` ลง `data/auth.json`, คงสถานะ OAuth client/token เดิมไว้, ลบไคลเอนต์ `SelfTest` ออก และรีสตาร์ตเซิร์ฟเวอร์ในเครื่องให้อัตโนมัติ

## ขั้นตอนที่ 4: เปิดใช้งานผ่าน HTTPS และให้รันอัตโนมัติเมื่อเปิดเครื่อง

### ทางเลือก A: Tailscale Funnel + Windows Startup Daemon (แนะนำ)

รันสคริปต์ติดตั้งอัตโนมัติจากโฟลเดอร์หลักของโปรเจกต์:

```powershell
.\setup-permanent-url.bat
```

ลำดับการทำงานของ `setup-permanent-url.bat`:
1. **สร้างทางลัด Startup และเริ่ม daemon:** สร้างทางลัด `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\PCCommanderMCP.lnk` ชี้ไปยัง `wscript.exe "<repo>\PCCommanderMCP.vbs"` แล้วรันทันที
2. **ตรวจสุขภาพเซิร์ฟเวอร์ก่อนเปิด Funnel:** ทดสอบ `http://127.0.0.1:8765/health` นานสุด 10 วินาที หากไม่ผ่านจะหยุดทำงานพร้อมแจ้งเตือนก่อนเปิดพอร์ตออกอินเทอร์เน็ต
3. **ติดตั้ง Tailscale (หากยังไม่มี):** ติดตั้งผ่าน `winget` (`Tailscale.Tailscale`) อัตโนมัติ
4. **ลงชื่อเข้าใช้ tailnet:** รัน `tailscale up` (เปิดเบราว์เซอร์ให้ล็อกอินหากยังไม่ได้เข้าสู่ระบบ)
5. **เปิด HTTPS Funnel ถาวร:** รัน `tailscale funnel --bg 8765` เพื่อผูก `https://<your-hostname>.<your-tailnet>.ts.net` เข้ากับ `http://127.0.0.1:8765` หาก tailnet ยังไม่ได้เปิดสิทธิ์ Funnel ให้เปิดลิงก์ที่ Tailscale แสดงแล้วกด **Enable**
6. **แสดงสถานะ:** แสดงผลจาก `tailscale funnel status`

ตรวจสอบสถานะเซิร์ฟเวอร์และ Funnel ได้ตลอดเวลาผ่าน `.\status.bat` หรือ `curl https://<your-hostname>.<your-tailnet>.ts.net/health`

> **หมายเหตุเรื่อง ExecutionPolicy และพารามิเตอร์เสริม:** `PCCommanderMCP.vbs` เรียก PowerShell ด้วย `-ExecutionPolicy RemoteSigned` หากดาวน์โหลดโปรเจกต์แบบไฟล์ ZIP แทน `git clone` ให้รัน `Unblock-File .\run-daemon.ps1` หนึ่งครั้ง นอกจากนี้ `run-daemon.ps1` รองรับ `-DelaySeconds <N>` และ `-MaxConsecutiveFastCrashes <N>` (ค่าเริ่มต้น `10`)

### ทางเลือก B: Cloudflare Tunnel (`cloudflared`)

- **Quick Tunnel (URL ชั่วคราว):** รัน `.\start.bat` โดยไม่ตั้ง `CF_TUNNEL_TOKEN` จากนั้นคัดลอก URL `https://<random>.trycloudflare.com` ที่แสดงแล้วต่อท้ายด้วย `/mcp`
- **Named Tunnel (โดเมนถาวร):** ตั้งค่า `$env:CF_TUNNEL_TOKEN = "<token>"` แล้วรัน `.\start.bat` (สคริปต์ส่งต่อโทเค็นผ่านตัวแปร `TUNNEL_TOKEN` ให้ `cloudflared tunnel run` โดยตรง)

## ขั้นตอนที่ 5: เชื่อมต่อกับไคลเอนต์ MCP (Gemini Web)

1. เปิดหน้า [Gemini Connectors](https://gemini.google.com/customize/connectors) แล้วคลิก **+ Custom**
2. วาง URL ของปลายทาง MCP:
   ```text
   https://<your-hostname>.<your-tailnet>.ts.net/mcp
   ```
3. เว้นช่อง **Client ID** และ **Client Secret** ว่างไว้ (ระบบลงทะเบียนอัตโนมัติผ่าน RFC 7591 Dynamic Client Registration และ PKCE `S256`)
4. คลิก **Next** เมื่อหน้าเบราว์เซอร์ **Authorize PC Commander MCP** เปิดขึ้น ให้กรอก **Owner Password** แล้วกด **Approve Connection**

### มาตรการป้องกันของ OAuth 2.1 (`server.mjs`)

- **อายุโทเค็น:** Access token ใช้งานได้ 30 วัน และ refresh token ใช้งานได้ 90 วัน
- **จำนวนไคลเอนต์สูงสุด:** ลงทะเบียนได้สูงสุด 50 ไคลเอนต์ (`MAX_CLIENTS = 50`)
- **การจำกัดอัตราเรียกใช้:** `/oauth/authorize` บล็อกหลังกรอกรหัสผิดครบ 10 ครั้งใน 15 นาที (นับทั้งราย IP และภาพรวม) ส่วน `/oauth/register` จำกัด 10 ครั้งต่อชั่วโมงต่อ IP
- **Redirect URI ที่อนุญาต:** รับเฉพาะ `https://` หรือ loopback (`http://localhost`, `http://127.0.0.1`, `http://[::1]`)

## ขั้นตอนที่ 6: ตั้งค่านโยบายความปลอดภัยและระบบตรวจสอบ (`data/config.json`)

เมื่อเปิดใช้งานครั้งแรก `lib/config.mjs` จะสร้างไฟล์ `data/config.json` ด้วยค่าเริ่มต้นต่อไปนี้:

```json
{
  "allowedDirectories": [],
  "blockedCommands": [],
  "defaultShell": "powershell",
  "fileReadLineLimit": 1000,
  "fileWriteLineLimit": 500
}
```

แก้ไขไฟล์ `data/config.json` โดยตรงหรือเปลี่ยนค่าระหว่างทำงานผ่านเครื่องมือ `set_config_value` ได้ดังนี้:

| คีย์ | ค่าที่รองรับ / ค่าเริ่มต้น (`lib/config.mjs`) | การทำงาน |
| :--- | :--- | :--- |
| `allowedDirectories` | อาเรย์ของพาธเต็ม (`[]`) | หากเว้นว่างจะเข้าถึงได้ทุกพาธ เมื่อกำหนดค่าแล้ว ทุกคำสั่งอ่าน/เขียน/ค้นหาไฟล์และ `cwd` ของเชลล์จะถูกจำกัดให้อยู่ในโฟลเดอร์ที่อนุญาตเท่านั้น (ใช้ `fs.realpathSync` กันการหลุดขอบเขตผ่าน symlink) |
| `blockedCommands` | อาเรย์ของข้อความ (`[]`) | คำสั่งหรือคำย่อยที่ห้ามรันใน `start_process` โดยไม่สนตัวพิมพ์เล็ก-ใหญ่ (เช่น `["format ", "rm -rf", "shutdown"]`) |
| `defaultShell` | `"powershell"`, `"cmd"`, `"bash"` (`"powershell"`) | เชลล์หลักที่ `start_process` ใช้เมื่อไม่ได้ระบุ `shell` |
| `fileReadLineLimit` | จำนวนเต็ม `10`–`10000` (`1000`) | จำนวนบรรทัดสูงสุดต่อการเรียก `read_file` หนึ่งครั้ง |
| `fileWriteLineLimit` | จำนวนเต็ม `10`–`10000` (`500`) | เพดานจำนวนบรรทัดสำหรับ `write_file` |

- **หลักการ Fail-Closed:** หาก `data/config.json` เสียหายหรือรูปแบบ JSON ผิดพลาด `lib/config.mjs` จะปฏิเสธคำสั่งที่เกี่ยวข้องกับพาธและเชลล์ทั้งหมดทันทีจนกว่าจะแก้ไขไฟล์ให้ถูกต้อง
- **บันทึกการตรวจสอบ (Audit Log):** ทุกการเรียกเครื่องมือถูกบันทึกลง `data/audit.jsonl` โดยคัดกรองข้อมูลอ่อนไหว (`clipboard_set`, `interact_with_process`, และ `write_file` จะบันทึกเฉพาะความยาวข้อมูลแทนเนื้อหาจริง) ตรวจสอบย้อนหลังได้ผ่าน `get_recent_tool_calls` และ `get_usage_stats`
- **เอกสารด้านความปลอดภัย:** อ่านรายละเอียด threat model เพิ่มเติมได้ที่ [ADR 0001](adr/0001-t3-security-hardening-and-tools.md) (v1.1.0) และ [ADR 0002](adr/0002-t3-dc-feature-parity-v12.md) (v1.2.0)

## ขั้นตอนที่ 7: ทางเลือก — ตั้งค่า Chrome CDP สำหรับแจ้งเตือนงานอัตโนมัติ (`watch_job`)

`lib/jobs.mjs` ติดตามงานเบื้องหลังได้จาก PID, ความนิ่งของไฟล์ผลลัพธ์ (`min_bytes`, `stable_ms`) และ/หรือ regex ในไฟล์ log (`log_regex`, `error_regex`) พร้อมจำกัดการลองใหม่เมื่อเกิดข้อผิดพลาดไว้ไม่เกิน `MAX_ERROR_RETRIES = 1` รอบต่อช่วงเวลา 30 นาที (`LINEAGE_WINDOW_MS`)

หากต้องการให้แจ้งเตือนกลับไปยังแชต Gemini Web อัตโนมัติ (`notify.mode: "cdp_hybrid"`):

1. **ล็อกอินครั้งแรกแบบเปิดหน้าต่าง:** Chrome 136+ บังคับให้ระบุ `--user-data-dir` แยกจากโปรไฟล์หลักเมื่อเปิด remote debugging ให้รันคำสั่งนี้แล้วลงชื่อเข้าใช้ [Gemini](https://gemini.google.com):

```powershell
Start-Process "C:\Program Files\Google\Chrome\Application\chrome.exe" -ArgumentList '--remote-debugging-port=9222','--user-data-dir=C:\chrome-cdp-profile'
```

2. **โหมดทำงานเบื้องหลังแบบ headless:** เมื่อล็อกอินเสร็จแล้วให้ปิดหน้าต่างเดิมและเปิดใหม่ด้วยโหมด headless:

```powershell
Start-Process "C:\Program Files\Google\Chrome\Application\chrome.exe" -ArgumentList '--headless=new','--remote-debugging-port=9222','--user-data-dir=C:\chrome-cdp-profile'
```

3. **ตรวจสอบพอร์ต CDP ภายในเครื่อง:**

```powershell
curl http://127.0.0.1:9222/json/list
```

`lib/cdp_ping.mjs` เชื่อมต่อเฉพาะ `127.0.0.1` เท่านั้น และส่งข้อความเข้าเฉพาะแท็บที่ตรงรูปแบบ `https://gemini.google.com/app/<id>` (หรือ `/u/<n>/app/<id>`)

## ขั้นตอนที่ 8: การทดสอบระบบ

รันชุดทดสอบอัตโนมัติทั้ง 5 ชุด (`test_self.mjs`, `test_change_password.mjs`, `test_t3_security_and_tools.mjs`, `test_t3_v12_features.mjs`, `test_jobs_watcher.mjs`) ด้วยคำสั่งเดียว:

```powershell
npm test
```

## โครงสร้างโปรเจกต์และรายการเครื่องมือในตัว (34 ตัว)

### โครงสร้างโฟลเดอร์

- `server.mjs` — เซิร์ฟเวอร์ HTTP/MCP Streamable HTTP, ระบบ OAuth 2.1 + PKCE และตัวกระจายคำสั่งเครื่องมือ
- `lib/` — โมดูลย่อย `config.mjs`, `diff.mjs`, `docs.mjs`, `search.mjs`, `jobs.mjs`, `cdp_ping.mjs`
- `docs/adr/` — เอกสารบันทึกการตัดสินใจด้านสถาปัตยกรรมและความปลอดภัย (`0001`, `0002`)
- `setup-permanent-url.bat`, `start.bat`, `status.bat`, `change-password.bat`, `change-password.mjs`, `PCCommanderMCP.vbs`, `run-daemon.ps1` — สคริปต์จัดการ daemon, tunnel และรหัสผ่านบน Windows
- `data/` — ข้อมูลระหว่างทำงาน (`auth.json`, `config.json`, `jobs.json`, `audit.jsonl`, ไฟล์ log; อยู่ใน `.gitignore`)

### รายการเครื่องมือทั้งหมด

| หมวดหมู่ | จำนวน | รายชื่อเครื่องมือ |
| :--- | :---: | :--- |
| **ไฟล์และเอกสาร** | 15 | `read_file`, `read_multiple_files`, `write_file`, `write_pdf`, `edit_block`, `list_directory`, `create_directory`, `move_file`, `get_file_info`, `search_files`, `search_content`, `start_search`, `get_more_search_results`, `stop_search`, `list_searches` |
| **เชลล์และโปรเซส** | 8 | `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions`, `list_processes`, `kill_process`, `get_system_info` |
| **ติดตามงานเบื้องหลัง** | 4 | `watch_job`, `get_job_status`, `list_jobs`, `cancel_job_watch` |
| **ตั้งค่าและ Audit** | 4 | `get_config`, `set_config_value`, `get_recent_tool_calls`, `get_usage_stats` |
| **เครื่องมือเดสก์ท็อป** | 3 | `take_screenshot`, `clipboard_get`, `clipboard_set` |

## การแก้ปัญหาที่พบบ่อย

- **PowerShell บล็อก `run-daemon.ps1` (`RemoteSigned`):** หากแตกไฟล์มาจาก ZIP แทน `git clone` ให้รัน `Unblock-File .\run-daemon.ps1` หนึ่งครั้ง
- **Daemon หยุดรีสตาร์ตเอง:** ตรวจสอบ `data/daemon.log` และ `data/stderr.log` หากเซิร์ฟเวอร์แครชเร็วกว่า 60 วินาทีติดต่อกัน 10 ครั้ง `run-daemon.ps1` จะหยุดการทำงานเพื่อป้องกันการวนลูป
- **พอร์ต `8765` ถูกใช้งานอยู่แล้ว:** รีสตาร์ตผ่าน `npm run change-password` หรือสั่งปิด PID ที่ถือพอร์ตอยู่:
  ```powershell
  Get-NetTCPConnection -LocalPort 8765 -State Listen | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
  ```
- **เข้าถึงผ่าน Tailscale Funnel ไม่ได้:** ตรวจสอบก่อนว่า `curl http://127.0.0.1:8765/health` ตอบกลับปกติ จากนั้นรัน `.\status.bat` หรือ `tailscale funnel status` และเช็กว่าเปิดสิทธิ์ Funnel ใน tailnet ACL แล้ว
- **ขึ้นสถานะ `429` ที่ `/oauth/authorize`:** เกิดจากการกรอกรหัสผิดครบ 10 ครั้งภายใน 15 นาที ให้รัน `npm run change-password` เพื่อตั้งรหัสใหม่และรีสตาร์ต daemon
- **เครื่องมือ PDF/DOCX ทำงานผิดพลาด:** ทดสอบ `python -X utf8 -c "import pymupdf, markdown_it, docx"` ด้วยตัวแปลภาษา Python ตัวเดียวกับที่กำหนดใน `MCP_PYTHON` หรือ `PATH`
- **ขึ้นข้อผิดพลาด `config.json` เสียหาย (fail-closed):** แก้ไขโครงสร้าง JSON หรือค่าที่ไม่ถูกต้องใน `data/config.json` (หรือลบไฟล์แล้วรีสตาร์ตเซิร์ฟเวอร์เพื่อสร้างค่าเริ่มต้นใหม่)
- **ระบบแจ้งเตือน Chrome CDP ใน `watch_job` ไม่ทำงาน:** ตรวจสอบว่า `http://127.0.0.1:9222/json/list` ตอบกลับ, โปรไฟล์ Chrome ล็อกอิน Gemini อยู่ และเปิดแท็บ `https://gemini.google.com/app/<id>` เป้าหมายไว้

## เครดิตและสัญญาอนุญาต

- **สัญญาอนุญาต:** เผยแพร่ภายใต้สัญญาอนุญาต [MIT License](../LICENSE)
- **การให้เครดิตซอฟต์แวร์ภายนอก ([THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)):** อินเทอร์เฟซเครื่องมือและเวิร์กโฟลว์บางส่วน เช่น ระบบค้นหาแบบสตรีมเบื้องหลัง, การแสดงผล diff ระดับตัวอักษรเมื่อจับคู่ใกล้เคียง, คีย์การตั้งค่า และตัวช่วยจัดการเอกสาร ได้รับแรงบันดาลใจจาก **[Desktop Commander MCP](https://github.com/wonderwhy-er/DesktopCommanderMCP)** (สัญญาอนุญาต MIT, Copyright © 2024–2025 Eduard Ruzga and Desktop Commander Contributors) ทั้งนี้ชื่อและโลโก้ "Desktop Commander" ยังคงเป็นสิทธิ์ของเจ้าของเดิมและไม่ได้นำมาใช้เป็นแบรนด์ของโปรเจกต์นี้
