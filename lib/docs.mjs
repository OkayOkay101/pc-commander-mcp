/*
 * SSRF-hardened URL fetch + Python-backed PDF/DOCX document helpers for pc-commander-mcp
 * Design inspired by Desktop Commander MCP (MIT License — see THIRD_PARTY_LICENSES.md)
 */
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';

const MAX_URL_BYTES = 5 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const URL_TIMEOUT_MS = 15000;

function resolveDocsPython() {
  if (process.env.MCP_PYTHON && fs.existsSync(process.env.MCP_PYTHON)) {
    return process.env.MCP_PYTHON;
  }
  if (process.platform === 'win32') {
    const candidates = [
      path.join(os.homedir(), 'AppData', 'Local', 'Python', 'pythoncore-3.14-64', 'python.exe'),
      path.join(os.homedir(), 'AppData', 'Local', 'Programs', 'Python', 'Python314', 'python.exe'),
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
  }
  return 'python';
}

const DOCS_PYTHON = resolveDocsPython();

function execPythonJson(pyScript, payload, timeout = 30000) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      DOCS_PYTHON,
      ['-X', 'utf8', '-c', pyScript],
      { windowsHide: true, timeout, maxBuffer: 25 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error((stderr || err.message || String(err)).trim()));
          return;
        }
        try {
          resolve(JSON.parse(stdout.trim()));
        } catch (e) {
          reject(new Error(`Invalid JSON from Python helper: ${e.message}`));
        }
      },
    );
    if (child.stdin) {
      child.stdin.on('error', () => {});
      child.stdin.end(JSON.stringify(payload), 'utf8');
    }
  });
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function parseIpv6Bytes(ip) {
  const clean = String(ip || '').toLowerCase().trim();
  if (!clean || clean.includes('%')) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;

  function parseGroups(part, allowIpv4Tail) {
    if (part === '') return [];
    const tokens = part.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (!allowIpv4Tail || i !== tokens.length - 1) return null;
        if (net.isIP(tok) !== 4) return null;
        const octets = tok.split('.').map(Number);
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  }

  let hextets;
  if (halves.length === 2) {
    const left = parseGroups(halves[0], false);
    const right = parseGroups(halves[1], true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    hextets = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    hextets = parseGroups(halves[0], true);
    if (!hextets || hextets.length !== 8) return null;
  }

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (hextets[i] >> 8) & 0xff;
    bytes[i * 2 + 1] = hextets[i] & 0xff;
  }
  return bytes;
}

function isPrivateIpv6(ip) {
  const b = parseIpv6Bytes(ip);
  if (!b) return true; // fail closed
  const allZero = (start, end) => {
    for (let i = start; i < end; i++) {
      if (b[i] !== 0) return false;
    }
    return true;
  };
  const tailIpv4 = () => `${b[12]}.${b[13]}.${b[14]}.${b[15]}`;

  // ::/96 — unspecified (::), loopback (::1), and IPv4-compatible (e.g. ::127.0.0.1 / ::7f00:1)
  if (allZero(0, 12)) return true;
  // ::ffff:0:0/96 — IPv4-mapped IPv6
  if (allZero(0, 10) && b[10] === 0xff && b[11] === 0xff) {
    return isPrivateIpv4(tailIpv4());
  }
  // ::ffff:0:0:0/96 — IPv4-translated (SIIT)
  if (allZero(0, 8) && b[8] === 0xff && b[9] === 0xff && b[10] === 0 && b[11] === 0) {
    return isPrivateIpv4(tailIpv4());
  }
  // 64:ff9b::/96 (RFC 6052) and 64:ff9b:1::/48 (RFC 8215) — NAT64
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b) {
    if (allZero(4, 12)) return true;
    if (b[4] === 0x00 && b[5] === 0x01) return true;
  }
  // 100::/64 — discard-only (RFC 6666)
  if (b[0] === 0x01 && b[1] === 0x00 && allZero(2, 8)) return true;
  // 2001:db8::/32 — documentation (RFC 3849)
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true;
  // 2002::/16 — 6to4 (embeds IPv4 in bytes 2..5)
  if (b[0] === 0x20 && b[1] === 0x02) {
    return isPrivateIpv4(`${b[2]}.${b[3]}.${b[4]}.${b[5]}`);
  }
  // fc00::/7 — unique local address (ULA)
  if ((b[0] & 0xfe) === 0xfc) return true;
  // fe80::/10 — link-local; fec0::/10 — deprecated site-local
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0xc0) return true;
  // ff00::/8 — multicast
  if (b[0] === 0xff) return true;

  return false;
}

function isPrivateIp(ip) {
  const clean = String(ip || '').toLowerCase().replace(/^\[|\]$/g, '');
  const fam = net.isIP(clean);
  if (fam === 4) return isPrivateIpv4(clean);
  if (fam === 6) return isPrivateIpv6(clean);
  return true;
}

async function resolveAndValidatePublicUrl(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`Blocked URL protocol: ${u.protocol} (only http: and https: allowed)`);
  }
  const host = u.hostname.toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
    throw new Error(`Blocked internal hostname: ${host}`);
  }
  const bareHost = host.replace(/^\[|\]$/g, '');
  const literalFam = net.isIP(bareHost);
  if (literalFam) {
    if (isPrivateIp(bareHost)) {
      throw new Error(`Blocked private/loopback IP address: ${bareHost}`);
    }
    return { url: u, pinnedIp: bareHost, pinnedFamily: literalFam };
  }
  const records = await dns.lookup(bareHost, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS resolution returned no records for ${bareHost}`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new Error(`Blocked private/loopback DNS target (${rec.address}) for ${bareHost}`);
    }
  }
  return { url: u, pinnedIp: records[0].address, pinnedFamily: records[0].family };
}

function pinnedHttpGet(parsed, pinnedIp, pinnedFamily) {
  return new Promise((resolve, reject) => {
    const isHttps = parsed.protocol === 'https:';
    const mod = isHttps ? https : http;
    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: 'GET',
        servername: isHttps ? parsed.hostname : undefined,
        headers: {
          Host: parsed.host,
          'User-Agent': 'pc-commander-mcp/1.2.0',
          'Accept-Encoding': 'identity',
        },
        // Pin DNS resolution to the exact pre-validated IP to prevent DNS-rebinding TOCTOU
        lookup(_host, opts, cb) {
          if (opts && opts.all) {
            cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
          } else {
            cb(null, pinnedIp, pinnedFamily);
          }
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          resolve({ redirect: res.headers.location, status });
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > MAX_URL_BYTES) {
            req.destroy(new Error(`URL response exceeds ${MAX_URL_BYTES} bytes limit`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({ status, headers: res.headers, body: Buffer.concat(chunks) });
        });
        res.on('error', reject);
      },
    );
    req.setTimeout(URL_TIMEOUT_MS, () => {
      req.destroy(new Error(`Request timed out after ${URL_TIMEOUT_MS}ms`));
    });
    req.on('error', reject);
    req.end();
  });
}

export async function fetchUrlSafe(rawUrl) {
  let currentUrl = rawUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const { url: parsed, pinnedIp, pinnedFamily } = await resolveAndValidatePublicUrl(currentUrl);
    const res = await pinnedHttpGet(parsed, pinnedIp, pinnedFamily);
    if (res.redirect) {
      if (hop === MAX_REDIRECTS) throw new Error('Too many redirects');
      currentUrl = new URL(res.redirect, parsed).toString();
      continue;
    }
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`HTTP ${res.status} fetching ${parsed.toString()}`);
    }
    const buf = res.body;
    const ct = String(res.headers['content-type'] || 'text/plain').split(';')[0].trim().toLowerCase();
    if (ct.startsWith('image/')) {
      return {
        content: [
          { type: 'text', text: `URL Image: ${parsed.toString()} (${buf.length} bytes, ${ct})` },
          { type: 'image', data: buf.toString('base64'), mimeType: ct },
        ],
      };
    }
    return `[URL: ${parsed.toString()} | ${ct} | ${buf.length} bytes]\n${buf.toString('utf8')}`;
  }
  throw new Error('Redirect loop detected');
}

// ─── PDF Helpers (PyMuPDF + markdown-it-py) ──────────────────────────────────
const PY_READ_PDF = `
import json, sys
import pymupdf as fitz
req = json.loads(sys.stdin.read())
doc = fitz.open(req["path"])
total = len(doc)
off = int(req.get("offset", 0))
length = max(1, min(int(req.get("length", 5)), 50))
if off < 0:
    start = max(0, total + off)
    end = total
else:
    start = min(off, total)
    end = min(start + length, total)
pages = []
for i in range(start, end):
    text = doc[i].get_text("text").strip()
    pages.append(f"--- Page {i + 1} of {total} ---\\n{text}")
doc.close()
print(json.dumps({"totalPages": total, "start": start, "end": end, "text": "\\n\\n".join(pages)}))
`;

const PY_PDF_INFO = `
import json, sys
import pymupdf as fitz
req = json.loads(sys.stdin.read())
doc = fitz.open(req["path"])
n = len(doc)
doc.close()
print(json.dumps({"pageCount": n}))
`;

const PY_WRITE_PDF = `
import json, os, re, sys
import pymupdf as fitz
from markdown_it import MarkdownIt

req = json.loads(sys.stdin.read())
md = MarkdownIt("commonmark", {"html": True})
CSS = "body { font-family: sans-serif; font-size: 11pt; line-height: 1.45; } h1 { font-size: 18pt; } h2 { font-size: 14pt; } h3 { font-size: 12pt; } pre, code { font-family: monospace; background: #f3f4f6; }"

def render_md_to_doc(markdown_text):
    parts = re.split(r'<div\\s+style=["\\']page-break-before:\\s*always;?["\\']\\s*>\\s*</div>', markdown_text, flags=re.I)
    d = fitz.open()
    for part in parts:
        html_body = md.render(part.strip() or " ")
        page = d.new_page(width=595, height=842)
        rect = fitz.Rect(50, 50, 545, 792)
        page.insert_htmlbox(rect, html_body, css=CSS)
    return d

content = req["content"]
if isinstance(content, str):
    out_path = req.get("outputPath") or req["path"]
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    doc = render_md_to_doc(content)
    pages = len(doc)
    doc.save(out_path)
    doc.close()
    print(json.dumps({"outputPath": out_path, "pageCount": pages}))
elif isinstance(content, list):
    src_path = req["path"]
    out_path = req.get("outputPath")
    if not out_path or os.path.abspath(out_path) == os.path.abspath(src_path):
        raise ValueError("Modifying an existing PDF requires a different outputPath")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    doc = fitz.open(src_path)
    for op in content:
        t = op.get("type")
        if t == "delete":
            idxs = sorted(set(int(i) for i in op.get("pageIndexes", [])), reverse=True)
            for idx in idxs:
                if 0 <= idx < len(doc):
                    doc.delete_page(idx)
        elif t == "insert":
            at = max(0, min(int(op.get("pageIndex", len(doc))), len(doc)))
            if "markdown" in op:
                ins = render_md_to_doc(op["markdown"])
                doc.insert_pdf(ins, start_at=at)
                ins.close()
            elif "sourcePdfPath" in op:
                ins = fitz.open(op["sourcePdfPath"])
                doc.insert_pdf(ins, start_at=at)
                ins.close()
    pages = len(doc)
    doc.save(out_path)
    doc.close()
    print(json.dumps({"sourcePath": src_path, "outputPath": out_path, "pageCount": pages}))
else:
    raise ValueError("content must be a markdown string or an array of PDF operations")
`;

export async function readPdf(filePath, offset = 0, length = 5) {
  const res = await execPythonJson(PY_READ_PDF, { path: filePath, offset, length });
  return `[PDF: ${filePath} | Pages ${res.start + 1}-${res.end} of ${res.totalPages}]\n\n${res.text}`;
}

export async function getPdfInfo(filePath) {
  return execPythonJson(PY_PDF_INFO, { path: filePath });
}

export async function writePdf({ path: filePath, content, outputPath }) {
  const res = await execPythonJson(PY_WRITE_PDF, { path: filePath, content, outputPath });
  return `PDF written to ${res.outputPath} (${res.pageCount} page(s))`;
}

// ─── DOCX Helpers (python-docx + stdlib zipfile/minidom) ─────────────────────
const PY_READ_DOCX = `
import json, sys, zipfile
from xml.dom import minidom
from docx import Document

req = json.loads(sys.stdin.read())
p = req["path"]
off = int(req.get("offset", 0))
length = max(1, min(int(req.get("length", 1000)), 5000))

if off > 0:
    with zipfile.ZipFile(p, "r") as z:
        xml_bytes = z.read("word/document.xml")
    pretty = minidom.parseString(xml_bytes).toprettyxml(indent="  ")
    lines = [ln for ln in pretty.splitlines() if ln.strip()]
    start = off - 1
    sl = lines[start:start + length]
    print(json.dumps({"mode": "xml", "totalLines": len(lines), "start": off, "text": "\\n".join(sl)}))
else:
    doc = Document(p)
    out = []
    idx = 0
    for para in doc.paragraphs:
        t = para.text.strip()
        if t:
            st = para.style.name if para.style else "Normal"
            out.append(f"[{idx}] ({st}) {t}")
            idx += 1
    for tbl in doc.tables:
        rows = []
        for r in tbl.rows:
            rows.append(" | ".join(c.text.strip().replace("\\n", " ") for c in r.cells))
        out.append(f"[{idx}] (Table)\\n" + "\\n".join(rows))
        idx += 1
    print(json.dumps({"mode": "outline", "items": idx, "text": "\\n".join(out)}))
`;

const PY_WRITE_DOCX = `
import json, os, sys
from docx import Document

req = json.loads(sys.stdin.read())
p = req["path"]
content = req["content"]
os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
doc = Document()
for line in content.splitlines():
    s = line.strip()
    if not s:
        continue
    if s.startswith("### "):
        doc.add_heading(s[4:], level=3)
    elif s.startswith("## "):
        doc.add_heading(s[3:], level=2)
    elif s.startswith("# "):
        doc.add_heading(s[2:], level=1)
    else:
        doc.add_paragraph(line)
doc.save(p)
print(json.dumps({"path": p, "bytes": os.path.getsize(p)}))
`;

const PY_EDIT_DOCX = `
import json, os, sys, zipfile
req = json.loads(sys.stdin.read())
p = req["file_path"]
old_s = req["old_string"]
new_s = req["new_string"]
expected = int(req.get("expected_replacements", 1))

with zipfile.ZipFile(p, "r") as zin:
    names = zin.namelist()
    targets = ["word/document.xml"] + [n for n in names if (n.startswith("word/header") or n.startswith("word/footer")) and n.endswith(".xml")]
    data_map = {n: zin.read(n) for n in names}

total_count = 0
for t in targets:
    if t in data_map:
        txt = data_map[t].decode("utf-8")
        c = txt.count(old_s)
        total_count += c

if total_count == 0:
    raise ValueError(f"old_string not found in DOCX XML of {p}")
if total_count != expected:
    raise ValueError(f"Expected {expected} occurrences, found {total_count} in DOCX XML of {p}")

for t in targets:
    if t in data_map:
        txt = data_map[t].decode("utf-8")
        if old_s in txt:
            data_map[t] = txt.replace(old_s, new_s).encode("utf-8")

tmp = f"{p}.tmp.{os.getpid()}"
with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
    for n in names:
        zout.writestr(n, data_map[n])
os.replace(tmp, p)
print(json.dumps({"replaced": total_count, "path": p}))
`;

export async function readDocx(filePath, offset = 0, length = 1000) {
  const res = await execPythonJson(PY_READ_DOCX, { path: filePath, offset, length });
  if (res.mode === 'xml') {
    return `[DOCX XML: ${filePath} | from line ${res.start} (total: ${res.totalLines})]\n${res.text}`;
  }
  return `[DOCX Outline: ${filePath} | ${res.items} items]\n${res.text}`;
}

export async function writeDocx(filePath, content) {
  await fsp.mkdir(path.dirname(filePath), { recursive: true });
  const res = await execPythonJson(PY_WRITE_DOCX, { path: filePath, content });
  return `Successfully wrote DOCX (${res.bytes} bytes) to ${res.path}`;
}

export async function editDocxBlock({ file_path, old_string, new_string, expected_replacements = 1 }) {
  const res = await execPythonJson(PY_EDIT_DOCX, { file_path, old_string, new_string, expected_replacements });
  return `Replaced ${res.replaced} occurrence(s) in DOCX ${res.path}`;
}
