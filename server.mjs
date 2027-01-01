import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { spawn, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createConfigManager } from './lib/config.mjs';
import { buildNearMatchDiff } from './lib/diff.mjs';
import { fetchUrlSafe, readPdf, getPdfInfo, writePdf, readDocx, writeDocx, editDocxBlock } from './lib/docs.mjs';
import { createSearchManager, assertSafeRegex } from './lib/search.mjs';
import { createJobManager } from './lib/jobs.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.MCP_PORT || 8765);
const HOST = '127.0.0.1';
const DATA_DIR = process.env.MCP_DATA_DIR ? path.resolve(process.env.MCP_DATA_DIR) : path.join(__dirname, 'data');
const AUTH_FILE = path.join(DATA_DIR, 'auth.json');
const AUDIT_FILE = path.join(DATA_DIR, 'audit.jsonl');
const SERVER_NAME = 'pc-commander-mcp';
const SERVER_VERSION = '1.3.0';
const SUPPORTED_PROTOCOLS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const MAX_CLIENTS = 50;
const MAX_READ_BYTES = 20 * 1024 * 1024;
const MAX_SESSIONS = 50;
const MAX_MCP_SESSIONS = 200;

fs.mkdirSync(DATA_DIR, { recursive: true });
const configManager = createConfigManager(DATA_DIR);
const searchManager = createSearchManager({ assertPathAllowed: configManager.assertPathAllowed });

// ─── Auth, Security & OAuth 2.1 + PKCE + DCR Store ───────────────────────────
function hasOwn(obj, key) {
  return obj != null && typeof key === 'string' && Object.prototype.hasOwnProperty.call(obj, key);
}

function safeEqualStr(a, b) {
  const ha = crypto.createHash('sha256').update(String(a ?? '')).digest();
  const hb = crypto.createHash('sha256').update(String(b ?? '')).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function isSafeRedirectUri(uri) {
  if (typeof uri !== 'string' || uri.length === 0 || uri.length > 2048) return false;
  let parsed;
  try { parsed = new URL(uri); } catch { return false; }
  if (parsed.protocol === 'https:') return true;
  if (parsed.protocol === 'http:') {
    const h = parsed.hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
  }
  return false;
}

function createRateLimiter(maxHits, windowMs) {
  const buckets = new Map();
  function prune(arr, now) {
    const cutoff = now - windowMs;
    while (arr.length > 0 && arr[0] <= cutoff) arr.shift();
  }
  return {
    isLimited(key) {
      const now = Date.now();
      const arr = buckets.get(key);
      if (!arr) return false;
      prune(arr, now);
      if (arr.length === 0) { buckets.delete(key); return false; }
      return arr.length >= maxHits;
    },
    hit(key) {
      const now = Date.now();
      let arr = buckets.get(key);
      if (!arr) { arr = []; buckets.set(key, arr); }
      prune(arr, now);
      arr.push(now);
      if (buckets.size > 1000) {
        for (const [k, v] of buckets) {
          prune(v, now);
          if (v.length === 0) buckets.delete(k);
        }
      }
      return arr.length > maxHits;
    },
  };
}

const authorizeLimiter = createRateLimiter(10, 15 * 60 * 1000);
const registerLimiter = createRateLimiter(10, 60 * 60 * 1000);

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    const parts = fwd.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length > 0) return parts[parts.length - 1];
  }
  return req.socket?.remoteAddress || 'unknown';
}

function validateKillPid(pid) {
  const num = Number(pid);
  if (!Number.isInteger(num) || num <= 4) {
    throw new Error(`Invalid or protected PID: ${pid}`);
  }
  if (num === process.pid) {
    throw new Error(`Refusing to terminate pc-commander-mcp server itself (PID ${num})`);
  }
  return num;
}

function randomToken(bytes = 24) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString('hex');
}

function saveAuthObject(obj) {
  const tmp = `${AUTH_FILE}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), 'utf8');
  fs.renameSync(tmp, AUTH_FILE);
}

function loadOrInitAuth() {
  if (fs.existsSync(AUTH_FILE)) {
    const parsed = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf8'));
    parsed.clients = parsed.clients || {};
    parsed.tokens = parsed.tokens || {};
    parsed.refreshTokens = parsed.refreshTokens || {};
    return parsed;
  }
  const ownerPassword = process.env.MCP_OWNER_PASSWORD || randomToken(12);
  const salt = crypto.randomBytes(16).toString('hex');
  const state = {
    ownerPasswordSalt: salt,
    ownerPasswordHash: hashPassword(ownerPassword, salt),
    clients: {},       // client_id -> { client_id, client_secret, redirect_uris, client_name }
    tokens: {},        // access_token -> { client_id, scope, created_at, expires_at }
    refreshTokens: {}, // refresh_token -> { client_id, scope, created_at }
  };
  saveAuthObject(state);
  return state;
}

const authState = loadOrInitAuth();
const pendingCodes = new Map(); // code -> { client_id, redirect_uri, code_challenge, code_challenge_method, scope, expires_at }
const mcpSessions = new Map();  // sessionId -> { createdAt, protocolVersion }

function saveAuth() {
  saveAuthObject(authState);
}

function verifyPassword(input) {
  if (typeof input !== 'string' || !input) return false;
  const h = hashPassword(input, authState.ownerPasswordSalt);
  return crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(authState.ownerPasswordHash, 'hex'));
}

function verifyBearer(req) {
  const hdr = req.headers['authorization'] || '';
  if (!hdr.startsWith('Bearer ')) return null;
  const tok = hdr.slice(7).trim();
  if (!tok || !hasOwn(authState.tokens, tok)) return null;
  const entry = authState.tokens[tok];
  if (!entry || typeof entry !== 'object') return null;
  if (entry.expires_at && Date.now() > entry.expires_at) {
    delete authState.tokens[tok];
    saveAuth();
    return null;
  }
  return entry;
}

function getBaseUrl(req) {
  if (process.env.MCP_PUBLIC_URL) return process.env.MCP_PUBLIC_URL.replace(/\/+$/, '');
  const proto = (req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  const host = (req.headers['x-forwarded-host'] || req.headers['host'] || `${HOST}:${PORT}`).split(',')[0].trim();
  return `${proto}://${host}`;
}

function sanitizeArgsForAudit(tool, args) {
  if (!args || typeof args !== 'object') return '{}';
  if (tool === 'clipboard_set') {
    return JSON.stringify({ textLength: String(args.text ?? '').length });
  }
  if (tool === 'interact_with_process') {
    return JSON.stringify({ pid: args.pid, inputLength: String(args.input ?? '').length });
  }
  if (tool === 'write_file') {
    return JSON.stringify({ path: args.path, mode: args.mode || 'rewrite', contentLength: String(args.content ?? '').length });
  }
  return JSON.stringify(args).slice(0, 300);
}

function auditLog(tool, args, ok, ms, errMsg = '') {
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    tool,
    ok,
    ms,
    args: sanitizeArgsForAudit(tool, args),
    err: errMsg ? String(errMsg).slice(0, 200) : undefined,
  });
  fs.appendFile(AUDIT_FILE, line + '\n', () => {});
}

// ─── Process Session Manager ─────────────────────────────────────────────────
const sessions = new Map(); // pid -> { pid, proc, command, shell, lines: [], lastReadIdx: 0, exited: false, exitCode: null, startedAt }

function pushLines(sess, chunk) {
  const text = chunk.toString('utf8').replace(/\r\n/g, '\n');
  const parts = text.split('\n');
  for (let i = 0; i < parts.length; i++) {
    if (i === 0 && sess.partial && sess.lastReadIdx < sess.lines.length) {
      sess.lines[sess.lines.length - 1] += parts[0];
    } else if (i < parts.length - 1 || parts[i].length > 0) {
      sess.lines.push(parts[i]);
    }
  }
  sess.partial = !text.endsWith('\n') && parts[parts.length - 1].length > 0;
  if (sess.lines.length > 10000) {
    const drop = sess.lines.length - 10000;
    sess.lines.splice(0, drop);
    sess.lastReadIdx = Math.max(0, sess.lastReadIdx - drop);
  }
}

const REPL_PROMPT_RE = /^(?:>>>|\.\.\.|In \[\d+\]:|PS [A-Za-z]:\\[^>]*>|[A-Za-z]:\\[^>]*>|node>|mysql>|sqlite>|irb\([^)]+\):\d+:\d+[>*])\s*$/;

function hasReplPrompt(sess) {
  if (!sess.partial || sess.lines.length === 0) return false;
  const last = sess.lines[sess.lines.length - 1];
  return REPL_PROMPT_RE.test(last);
}

function waitForPromptOrExit(sess, exitPromise, waitMs) {
  const tStart = Date.now();
  return new Promise((resolve) => {
    let settled = false;
    let firstOutMs = null;
    const finish = (reason) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(poller);
      resolve({ reason, totalMs: Date.now() - tStart, firstOutMs });
    };
    const timer = setTimeout(() => finish('timeout'), waitMs);
    const onData = () => {
      if (firstOutMs === null) firstOutMs = Date.now() - tStart;
      if (hasReplPrompt(sess)) finish('early_exit_prompt');
    };
    const poller = setInterval(() => {
      if (sess.exited) { finish('process_exit'); return; }
      if (sess.lines.length > 0 && hasReplPrompt(sess)) finish('early_exit_prompt');
    }, 60);
    if (exitPromise) exitPromise.then(() => finish('process_exit'));
    sess.onChunk = onData;
  }).finally(() => { sess.onChunk = null; });
}

async function toolStartProcess({ command, shell, timeout_ms = 5000, cwd, verbose_timing = false }) {
  configManager.assertCommandAllowed(command);
  if (cwd) configManager.assertPathAllowed(cwd);
  const chosenShell = shell || configManager.getConfig().defaultShell || 'powershell';
  const isWin = process.platform === 'win32';
  const waitMs = Math.min(Math.max(Number(timeout_ms) || 5000, 200), 30000);
  let bin, args;
  if (isWin) {
    if (chosenShell === 'cmd') {
      bin = 'cmd.exe';
      args = ['/d', '/s', '/c', command];
    } else {
      bin = 'powershell.exe';
      args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', command];
    }
  } else {
    bin = '/bin/bash';
    args = ['-c', command];
  }
  const proc = spawn(bin, args, {
    cwd: cwd || os.homedir(),
    env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
    windowsHide: true,
  });
  const sess = {
    pid: proc.pid,
    proc,
    command,
    shell: chosenShell,
    lines: [],
    partial: false,
    lastReadIdx: 0,
    exited: false,
    exitCode: null,
    startedAt: new Date().toISOString(),
    onChunk: null,
  };
  if (sessions.size >= MAX_SESSIONS) {
    for (const [k, v] of sessions) {
      if (v.exited) { sessions.delete(k); if (sessions.size < MAX_SESSIONS) break; }
    }
    if (sessions.size >= MAX_SESSIONS) {
      throw new Error(`Maximum concurrent managed sessions (${MAX_SESSIONS}) reached. Terminate idle sessions first.`);
    }
  }
  sessions.set(proc.pid, sess);
  if (proc.stdin) proc.stdin.on('error', () => {});
  proc.stdout.on('data', (d) => { pushLines(sess, d); if (sess.onChunk) sess.onChunk(); });
  proc.stderr.on('data', (d) => { pushLines(sess, d); if (sess.onChunk) sess.onChunk(); });
  const exitPromise = new Promise((resolve) => {
    proc.on('close', (code) => {
      sess.exited = true;
      sess.exitCode = code;
      resolve('exited');
    });
    proc.on('error', (err) => {
      pushLines(sess, `[spawn error] ${err.message}\n`);
      sess.exited = true;
      sess.exitCode = -1;
      resolve('error');
    });
  });

  const timing = await waitForPromptOrExit(sess, exitPromise, waitMs);

  const out = sess.lines.slice(sess.lastReadIdx, sess.lastReadIdx + 500);
  sess.lastReadIdx += out.length;
  const status = sess.exited
    ? `Process ${sess.pid} finished (exit code ${sess.exitCode})`
    : timing.reason === 'early_exit_prompt'
      ? `Process ${sess.pid} waiting for input (REPL prompt detected)`
      : `Process ${sess.pid} still running in background (use read_process_output)`;
  const timingLine = verbose_timing
    ? `\nTiming: reason=${timing.reason} totalMs=${timing.totalMs} firstOutputMs=${timing.firstOutMs ?? 'none'}`
    : '';
  return `PID: ${sess.pid} | Shell: ${chosenShell}\nStatus: ${status}${timingLine}\n---\n${out.join('\n')}`;
}

async function toolReadProcessOutput({ pid, offset = 0, length = 500, timeout_ms = 2000 }) {
  const sess = sessions.get(Number(pid));
  if (!sess) throw new Error(`No managed session with PID ${pid}`);
  const off = Number(offset) || 0;
  const len = Math.min(Number(length) || 500, 2000);
  if (off === 0 && sess.lastReadIdx >= sess.lines.length && !sess.exited) {
    await new Promise((r) => setTimeout(r, Math.min(Number(timeout_ms) || 2000, 15000)));
  }
  let slice;
  if (off < 0) {
    slice = sess.lines.slice(off);
  } else if (off === 0) {
    slice = sess.lines.slice(sess.lastReadIdx, sess.lastReadIdx + len);
    sess.lastReadIdx += slice.length;
  } else {
    slice = sess.lines.slice(off, off + len);
  }
  const status = sess.exited ? `finished (exit code ${sess.exitCode})` : 'running';
  return `PID: ${sess.pid} | Status: ${status} | Total lines: ${sess.lines.length}\n---\n${slice.join('\n')}`;
}

async function toolInteractWithProcess({ pid, input, timeout_ms = 2000, wait_for_prompt = true, verbose_timing = false }) {
  const sess = sessions.get(Number(pid));
  if (!sess) throw new Error(`No managed session with PID ${pid}`);
  if (sess.exited) throw new Error(`Process ${pid} has already exited`);
  const prevLen = sess.lines.length;
  sess.proc.stdin.write(String(input) + '\n');
  const waitMs = Math.min(Math.max(Number(timeout_ms) || 2000, 100), 10000);
  let timing = { reason: 'no_wait', totalMs: 0, firstOutMs: null };
  if (wait_for_prompt) {
    const tStart = Date.now();
    timing = await new Promise((resolve) => {
      let settled = false;
      let firstOutMs = null;
      const finish = (reason) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearInterval(poller);
        resolve({ reason, totalMs: Date.now() - tStart, firstOutMs });
      };
      const timer = setTimeout(() => finish('timeout'), waitMs);
      const poller = setInterval(() => {
        if (sess.exited) { finish('process_exit'); return; }
        if (sess.lines.length > prevLen) {
          if (firstOutMs === null) firstOutMs = Date.now() - tStart;
          if (hasReplPrompt(sess)) finish('early_exit_prompt');
        }
      }, 50);
    });
  }
  const slice = sess.lines.slice(sess.lastReadIdx, sess.lastReadIdx + 500);
  sess.lastReadIdx += slice.length;
  const body = slice.join('\n') || '(no new output yet)';
  return verbose_timing
    ? `Timing: reason=${timing.reason} totalMs=${timing.totalMs} firstOutputMs=${timing.firstOutMs ?? 'none'}\n---\n${body}`
    : body;
}

async function toolForceTerminate({ pid }) {
  const num = validateKillPid(pid);
  const sess = sessions.get(num);
  if (process.platform === 'win32') {
    await new Promise((resolve) => {
      const k = spawn('taskkill', ['/PID', String(num), '/T', '/F'], { windowsHide: true });
      k.on('close', resolve);
      k.on('error', resolve);
    });
  } else if (sess) {
    sess.proc.kill('SIGKILL');
  } else {
    process.kill(num, 'SIGKILL');
  }
  if (sess) sess.exited = true;
  return `Terminated PID ${num}`;
}

function execFilePromise(file, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(file, args, { windowsHide: true, maxBuffer: 25 * 1024 * 1024, ...options }, (err, stdout, stderr) => {
      if (err) {
        const msg = (stderr || err.message || String(err)).trim();
        reject(new Error(msg));
        return;
      }
      resolve({ stdout, stderr });
    });
    if (options.stdinText !== undefined && child.stdin) {
      child.stdin.on('error', () => {});
      child.stdin.end(String(options.stdinText), 'utf8');
    }
  });
}

async function toolTakeScreenshot({ monitor = 1, max_width = 1920, format = 'png', save_path } = {}) {
  const mon = Math.max(0, Math.min(Number(monitor) || 0, 16));
  const maxW = Math.max(320, Math.min(Number(max_width) || 1920, 3840));
  const fmt = format === 'jpeg' ? 'jpeg' : 'png';
  const pyCode = [
    'import base64, io, json, sys, mss',
    'from PIL import Image',
    'mon = int(sys.argv[1]); max_w = int(sys.argv[2]); fmt = sys.argv[3]; save_p = sys.argv[4]',
    'with mss.mss() as sct:',
    '    idx = mon if mon < len(sct.monitors) else 1',
    '    raw = sct.grab(sct.monitors[idx])',
    '    img = Image.frombytes("RGB", raw.size, raw.rgb)',
    'if img.width > max_w:',
    '    h = max(1, int(img.height * max_w / img.width))',
    '    img = img.resize((max_w, h), Image.LANCZOS)',
    'buf = io.BytesIO()',
    'if fmt == "jpeg": img.save(buf, format="JPEG", quality=85)',
    'else: img.save(buf, format="PNG", optimize=True)',
    'data = buf.getvalue()',
    'if save_p:',
    '    with open(save_p, "wb") as f: f.write(data)',
    'print(json.dumps({"width": img.width, "height": img.height, "bytes": len(data), "b64": base64.b64encode(data).decode("ascii")}))',
  ].join('\n');

  if (save_path) {
    configManager.assertPathAllowed(save_path);
    await fsp.mkdir(path.dirname(save_path), { recursive: true });
  }
  const { stdout } = await execFilePromise('python', ['-X', 'utf8', '-c', pyCode, String(mon), String(maxW), fmt, save_path || ''], { timeout: 20000 });
  const parsed = JSON.parse(stdout.trim());
  const mime = fmt === 'jpeg' ? 'image/jpeg' : 'image/png';
  const summary = `Screenshot captured (monitor=${mon}, ${parsed.width}x${parsed.height}, ${parsed.bytes} bytes, ${mime})${save_path ? ` -> saved to ${save_path}` : ''}`;
  return {
    content: [
      { type: 'text', text: summary },
      { type: 'image', data: parsed.b64, mimeType: mime },
    ],
  };
}

async function toolClipboardGet() {
  const { stdout } = await execFilePromise('python', ['-X', 'utf8', '-c', 'import pyperclip, sys; sys.stdout.write(pyperclip.paste() or "")'], { timeout: 10000 });
  return stdout;
}

async function toolClipboardSet({ text }) {
  if (typeof text !== 'string') throw new Error('text must be a string');
  await execFilePromise('python', ['-X', 'utf8', '-c', 'import pyperclip, sys; pyperclip.copy(sys.stdin.read())'], {
    timeout: 10000,
    stdinText: text,
  });
  return `Copied ${text.length} character(s) to clipboard`;
}

async function toolListProcesses({ filter = '', sort_by = 'memory', limit = 50 } = {}) {
  const maxItems = Math.max(1, Math.min(Number(limit) || 50, 200));
  const psScript = 'Get-Process | Select-Object Id, ProcessName, @{N="CPU";E={[math]::Round([double]$_.CPU,2)}}, @{N="MemoryMB";E={[math]::Round($_.WorkingSet64/1MB,2)}}, MainWindowTitle | ConvertTo-Json -Compress';
  const { stdout } = await execFilePromise('powershell.exe', ['-NoProfile', '-Command', psScript], { timeout: 15000 });
  let list = JSON.parse(stdout.trim() || '[]');
  if (!Array.isArray(list)) list = [list];
  const f = String(filter || '').toLowerCase();
  if (f) {
    list = list.filter((p) => String(p.ProcessName || '').toLowerCase().includes(f) || String(p.MainWindowTitle || '').toLowerCase().includes(f));
  }
  const normalized = list.map((p) => ({
    pid: Number(p.Id),
    name: String(p.ProcessName || ''),
    cpu: Number(p.CPU || 0),
    memoryMB: Number(p.MemoryMB || 0),
    windowTitle: String(p.MainWindowTitle || ''),
  }));
  const sorters = {
    memory: (a, b) => b.memoryMB - a.memoryMB,
    cpu: (a, b) => b.cpu - a.cpu,
    name: (a, b) => a.name.localeCompare(b.name),
    pid: (a, b) => a.pid - b.pid,
  };
  normalized.sort(hasOwn(sorters, sort_by) ? sorters[sort_by] : sorters.memory);
  return JSON.stringify(normalized.slice(0, maxItems), null, 2);
}

async function toolKillProcess({ pid, force = true }) {
  const num = validateKillPid(pid);
  if (process.platform === 'win32') {
    const args = force ? ['/PID', String(num), '/T', '/F'] : ['/PID', String(num)];
    await execFilePromise('taskkill', args, { timeout: 10000 });
  } else {
    process.kill(num, force ? 'SIGKILL' : 'SIGTERM');
  }
  const sess = sessions.get(num);
  if (sess) sess.exited = true;
  return `Killed PID ${num} (force=${Boolean(force)})`;
}

// ─── Filesystem & System Tools ───────────────────────────────────────────────
const IMAGE_MIMES = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp' };

async function toolReadFile({ path: filePath, offset = 0, length, isUrl = false }) {
  if (typeof filePath !== 'string' || !filePath.trim()) throw new Error('path must be a non-empty string');
  if (isUrl) {
    return fetchUrlSafe(filePath);
  }
  configManager.assertPathAllowed(filePath);
  const st = await fsp.stat(filePath);
  if (st.size > MAX_READ_BYTES) {
    throw new Error(`File too large (${st.size} bytes; max ${MAX_READ_BYTES} bytes)`);
  }
  const ext = path.extname(filePath).toLowerCase();
  if (IMAGE_MIMES[ext]) {
    const buf = await fsp.readFile(filePath);
    return {
      content: [
        { type: 'text', text: `Image: ${filePath} (${buf.length} bytes)` },
        { type: 'image', data: buf.toString('base64'), mimeType: IMAGE_MIMES[ext] },
      ],
    };
  }
  if (ext === '.pdf') {
    return readPdf(filePath, Number(offset) || 0, length !== undefined ? Number(length) : 5);
  }
  if (ext === '.docx') {
    const defaultLim = configManager.getConfig().fileReadLineLimit;
    return readDocx(filePath, Number(offset) || 0, length !== undefined ? Number(length) : defaultLim);
  }
  const raw = await fsp.readFile(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const off = Number(offset) || 0;
  const defaultLen = configManager.getConfig().fileReadLineLimit || 1000;
  const len = Math.min(Number(length) || defaultLen, 5000);
  const slice = off < 0 ? lines.slice(off) : lines.slice(off, off + len);
  const startLine = off < 0 ? Math.max(0, lines.length + off) : off;
  return `[Reading ${slice.length} lines from line ${startLine} (total: ${lines.length})]\n` + slice.join('\n');
}

async function toolWriteFile({ path: filePath, content, mode = 'rewrite' }) {
  configManager.assertPathAllowed(filePath);
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.docx') {
    if (mode === 'append') {
      throw new Error('mode="append" is not supported for .docx files (use mode="rewrite" or edit_block)');
    }
    return writeDocx(filePath, String(content ?? ''));
  }
  await fsp.mkdir(path.dirname(filePath), { recursive: true });
  if (mode === 'append') {
    await fsp.appendFile(filePath, content, 'utf8');
  } else {
    await fsp.writeFile(filePath, content, 'utf8');
  }
  return `Successfully wrote (${mode}) ${Buffer.byteLength(content, 'utf8')} bytes to ${filePath}`;
}

async function toolEditBlock({ file_path, old_string, new_string, expected_replacements = 1 }) {
  configManager.assertPathAllowed(file_path);
  if (typeof old_string !== 'string' || old_string.length === 0) {
    throw new Error('old_string must be a non-empty string');
  }
  if (path.extname(file_path).toLowerCase() === '.docx') {
    return editDocxBlock({ file_path, old_string, new_string, expected_replacements });
  }
  const raw = await fsp.readFile(file_path, 'utf8');
  const count = raw.split(old_string).length - 1;
  if (count === 0) {
    const hint = buildNearMatchDiff(raw, old_string);
    throw new Error(`old_string not found in ${file_path}${hint}`);
  }
  if (count !== expected_replacements) {
    throw new Error(`Expected ${expected_replacements} occurrences, found ${count} in ${file_path}`);
  }
  const updated = raw.split(old_string).join(new_string);
  await fsp.writeFile(file_path, updated, 'utf8');
  return `Replaced ${count} occurrence(s) in ${file_path}`;
}

async function toolListDirectory({ path: dirPath, depth = 2 }) {
  configManager.assertPathAllowed(dirPath);
  const maxDepth = Math.min(Math.max(Number(depth) || 2, 1), 5);
  const out = [];
  async function walk(cur, d, prefix) {
    if (out.length >= 1000) return;
    const entries = await fsp.readdir(cur, { withFileTypes: true });
    for (const e of entries) {
      if (out.length >= 1000) break;
      const tag = e.isDirectory() ? '[DIR] ' : '[FILE]';
      out.push(`${prefix}${tag} ${e.name}`);
      if (e.isDirectory() && d < maxDepth && e.name !== 'node_modules' && e.name !== '.git') {
        try {
          await walk(path.join(cur, e.name), d + 1, prefix + '  ');
        } catch (err) {
          out.push(`${prefix}  [ERR] ${e.name}: ${err?.code || err?.message || 'unreadable'}`);
        }
      }
    }
  }
  await walk(dirPath, 1, '');
  return out.join('\n') || '(empty directory)';
}

async function toolSearch({ path: root, pattern, searchType = 'files', maxResults = 100 }) {
  configManager.assertPathAllowed(root);
  const limit = Math.min(Number(maxResults) || 100, 500);
  assertSafeRegex(pattern);
  let re;
  try { re = new RegExp(pattern, 'i'); } catch (e) { throw new Error(`Invalid regex pattern: ${e.message}`); }
  const results = [];
  async function walk(dir, depth) {
    if (results.length >= limit || depth > 20) return;
    let entries;
    try {
      entries = await fsp.readdir(dir, { withFileTypes: true });
    } catch (err) {
      if (err && !['EACCES', 'EPERM', 'ENOENT', 'ENOTDIR', 'EBUSY'].includes(err.code)) {
        throw err;
      }
      return;
    }
    for (const e of entries) {
      if (results.length >= limit) break;
      if (e.name === 'node_modules' || e.name === '.git' || e.name === '$RECYCLE.BIN') continue;
      const full = path.join(dir, e.name);
      try { configManager.assertPathAllowed(full); } catch { continue; }
      if (e.isSymbolicLink()) {
        let lst;
        try { lst = await fsp.stat(full); } catch { continue; }
        if (lst.isDirectory()) continue;
      }
      if (e.isDirectory()) {
        if (searchType === 'files' && re.test(e.name)) results.push(`[DIR] ${full}`);
        await walk(full, depth + 1);
      } else if (searchType === 'files') {
        if (re.test(e.name)) results.push(full);
      } else {
        try {
          const st = await fsp.stat(full);
          if (st.size > 2 * 1024 * 1024) continue;
          const text = await fsp.readFile(full, 'utf8');
          const lines = text.split(/\r?\n/);
          for (let i = 0; i < lines.length && results.length < limit; i++) {
            if (re.test(lines[i])) results.push(`${full}:${i + 1}: ${lines[i].trim().slice(0, 200)}`);
          }
        } catch (err) {
          if (err && !['EACCES', 'EPERM', 'ENOENT', 'EBUSY', 'EISDIR'].includes(err.code)) {
            throw err;
          }
        }
      }
    }
  }
  await walk(root, 0);
  return results.join('\n') || '(no matches)';
}

async function readAuditEntries() {
  if (!fs.existsSync(AUDIT_FILE)) return [];
  const raw = await fsp.readFile(AUDIT_FILE, 'utf8');
  const out = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line));
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    }
  }
  return out;
}

async function toolGetRecentToolCalls({ maxResults = 50, toolName, since } = {}) {
  const limit = Math.max(1, Math.min(Number(maxResults) || 50, 500));
  let entries = await readAuditEntries();
  if (toolName) entries = entries.filter((e) => e.tool === toolName);
  if (since) {
    const t = Date.parse(since);
    if (!Number.isNaN(t)) entries = entries.filter((e) => Date.parse(e.ts) >= t);
  }
  return JSON.stringify(entries.slice(-limit), null, 2);
}

async function toolGetUsageStats() {
  const entries = await readAuditEntries();
  const tools = Object.create(null);
  let okCount = 0;
  let errCount = 0;
  for (const e of entries) {
    if (e.ok) okCount += 1; else errCount += 1;
    const name = typeof e.tool === 'string' && e.tool.length > 0 ? e.tool : '(unknown)';
    let t = Object.prototype.hasOwnProperty.call(tools, name) ? tools[name] : null;
    if (!t) {
      t = { calls: 0, ok: 0, errors: 0, totalMs: 0 };
      tools[name] = t;
    }
    t.calls += 1;
    if (e.ok) t.ok += 1; else t.errors += 1;
    t.totalMs += Number(e.ms || 0);
  }
  for (const t of Object.values(tools)) {
    t.avgMs = t.calls ? Math.round(t.totalMs / t.calls) : 0;
    delete t.totalMs;
  }
  return JSON.stringify({
    totalCalls: entries.length,
    succeeded: okCount,
    failed: errCount,
    successRate: entries.length ? +((okCount / entries.length) * 100).toFixed(2) : 100,
    tools,
  }, null, 2);
}

// ─── Tool Registry ───────────────────────────────────────────────────────────
const TOOLS = [
  {
    name: 'read_file',
    description: 'Read a local text file (offset/length, negative offset for tail), image (PNG/JPG/GIF/WebP), PDF (paginated text), DOCX (outline or raw XML when offset > 0), or public URL (isUrl=true, SSRF-protected).',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        offset: { type: 'number', default: 0 },
        length: { type: 'number', default: 1000 },
        isUrl: { type: 'boolean', default: false },
      },
      required: ['path'],
    },
    handler: toolReadFile,
  },
  {
    name: 'read_multiple_files',
    description: 'Read multiple local text, document, or image files in a single call.',
    inputSchema: {
      type: 'object',
      properties: { paths: { type: 'array', items: { type: 'string' } } },
      required: ['paths'],
    },
    handler: async ({ paths }) => {
      const content = [];
      for (const p of paths) {
        try {
          const r = await toolReadFile({ path: p });
          if (typeof r === 'object' && Array.isArray(r?.content)) {
            content.push({ type: 'text', text: `=== ${p} ===` });
            content.push(...r.content);
          } else {
            content.push({ type: 'text', text: `=== ${p} ===\n${String(r)}` });
          }
        } catch (e) {
          content.push({ type: 'text', text: `=== ${p} ===\nERROR: ${e.message}` });
        }
      }
      return { content };
    },
  },
  {
    name: 'write_file',
    description: 'Write or append text content to a local file, or create a styled DOCX from Markdown headings (auto-creates parent directories).',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        content: { type: 'string' },
        mode: { type: 'string', enum: ['rewrite', 'append'], default: 'rewrite' },
      },
      required: ['path', 'content'],
    },
    handler: toolWriteFile,
  },
  {
    name: 'write_pdf',
    description: 'Create a new PDF from Markdown/HTML (supports page-break-before: always) or modify an existing PDF with delete/insert operations into a new outputPath.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        content: {
          anyOf: [
            { type: 'string' },
            { type: 'array', items: { type: 'object' } },
          ],
        },
        outputPath: { type: 'string' },
      },
      required: ['path', 'content'],
    },
    handler: async (args) => {
      configManager.assertPathAllowed(args.path);
      if (args.outputPath) configManager.assertPathAllowed(args.outputPath);
      if (Array.isArray(args.content)) {
        for (const op of args.content) {
          if (op?.sourcePdfPath) configManager.assertPathAllowed(op.sourcePdfPath);
        }
      }
      return writePdf(args);
    },
  },
  {
    name: 'edit_block',
    description: 'Perform surgical search-and-replace editing inside text files (with character-level near-match diff on miss) or DOCX XML.',
    inputSchema: {
      type: 'object',
      properties: {
        file_path: { type: 'string' },
        old_string: { type: 'string' },
        new_string: { type: 'string' },
        expected_replacements: { type: 'number', default: 1 },
      },
      required: ['file_path', 'old_string', 'new_string'],
    },
    handler: toolEditBlock,
  },
  {
    name: 'list_directory',
    description: 'List files and folders inside a directory up to a given depth.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, depth: { type: 'number', default: 2 } },
      required: ['path'],
    },
    handler: toolListDirectory,
  },
  {
    name: 'create_directory',
    description: 'Create a directory (and nested parent directories).',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' } },
      required: ['path'],
    },
    handler: async ({ path: p }) => {
      configManager.assertPathAllowed(p);
      await fsp.mkdir(p, { recursive: true });
      return `Created directory: ${p}`;
    },
  },
  {
    name: 'move_file',
    description: 'Move or rename a file or directory.',
    inputSchema: {
      type: 'object',
      properties: { source: { type: 'string' }, destination: { type: 'string' } },
      required: ['source', 'destination'],
    },
    handler: async ({ source, destination }) => {
      configManager.assertPathAllowed(source);
      configManager.assertPathAllowed(destination);
      await fsp.mkdir(path.dirname(destination), { recursive: true });
      await fsp.rename(source, destination);
      return `Moved ${source} -> ${destination}`;
    },
  },
  {
    name: 'get_file_info',
    description: 'Get metadata (size, timestamps, type, plus lineCount/lastLine/appendPosition for text files and pageCount for PDFs).',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' } },
      required: ['path'],
    },
    handler: async ({ path: p }) => {
      configManager.assertPathAllowed(p);
      const st = await fsp.stat(p);
      const info = {
        path: p,
        isFile: st.isFile(),
        isDirectory: st.isDirectory(),
        size: st.size,
        created: st.birthtime.toISOString(),
        modified: st.mtime.toISOString(),
      };
      if (st.isFile()) {
        const ext = path.extname(p).toLowerCase();
        if (ext === '.pdf') {
          try {
            const pi = await getPdfInfo(p);
            info.pageCount = pi.pageCount;
          } catch (err) {
            info.metadataWarning = `pdf metadata unavailable: ${err?.message || String(err)}`;
          }
        } else if (!IMAGE_MIMES[ext] && ext !== '.docx' && st.size <= 5 * 1024 * 1024) {
          try {
            const raw = await fsp.readFile(p, 'utf8');
            if (!raw.includes('\u0000')) {
              const lines = raw.length === 0 ? [] : raw.split(/\r?\n/);
              info.lineCount = lines.length;
              info.lastLine = Math.max(0, lines.length - 1);
              info.appendPosition = lines.length;
            }
          } catch (err) {
            info.metadataWarning = `text line count unavailable: ${err?.message || String(err)}`;
          }
        }
      }
      return JSON.stringify(info, null, 2);
    },
  },
  {
    name: 'search_files',
    description: 'Search recursively for files/folders matching a regex pattern.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, pattern: { type: 'string' }, maxResults: { type: 'number', default: 100 } },
      required: ['path', 'pattern'],
    },
    handler: (a) => toolSearch({ ...a, searchType: 'files' }),
  },
  {
    name: 'search_content',
    description: 'Search recursively inside text files for lines matching a regex pattern.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, pattern: { type: 'string' }, maxResults: { type: 'number', default: 100 } },
      required: ['path', 'pattern'],
    },
    handler: (a) => toolSearch({ ...a, searchType: 'content' }),
  },
  {
    name: 'start_search',
    description: 'Start a streaming background file or content search with regex/literal matching, filePattern glob filter, and contextLines.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        pattern: { type: 'string' },
        searchType: { type: 'string', enum: ['files', 'content'], default: 'files' },
        literalSearch: { type: 'boolean', default: false },
        filePattern: { type: 'string' },
        ignoreCase: { type: 'boolean', default: true },
        contextLines: { type: 'number', default: 0 },
        maxResults: { type: 'number', default: 500 },
        timeout_ms: { type: 'number', default: 3000 },
      },
      required: ['path', 'pattern'],
    },
    handler: (a) => searchManager.startSearch(a),
  },
  {
    name: 'get_more_search_results',
    description: 'Paginate results from a background search session started with start_search.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionId: { type: 'string' },
        offset: { type: 'number', default: 0 },
        length: { type: 'number', default: 100 },
      },
      required: ['sessionId'],
    },
    handler: (a) => searchManager.getMoreSearchResults(a),
  },
  {
    name: 'stop_search',
    description: 'Stop an active background search session.',
    inputSchema: {
      type: 'object',
      properties: { sessionId: { type: 'string' } },
      required: ['sessionId'],
    },
    handler: (a) => searchManager.stopSearch(a),
  },
  {
    name: 'list_searches',
    description: 'List active and recent background search sessions.',
    inputSchema: { type: 'object', properties: {} },
    handler: () => searchManager.listSearches(),
  },
  {
    name: 'start_process',
    description: 'Run a shell command (powershell, cmd, or bash) with background session support, smart REPL prompt early-exit, and optional verbose_timing.',
    inputSchema: {
      type: 'object',
      properties: {
        command: { type: 'string' },
        shell: { type: 'string', enum: ['powershell', 'cmd', 'bash'] },
        timeout_ms: { type: 'number', default: 5000 },
        cwd: { type: 'string' },
        verbose_timing: { type: 'boolean', default: false },
      },
      required: ['command'],
    },
    handler: toolStartProcess,
  },
  {
    name: 'read_process_output',
    description: 'Read buffered output from a managed background process by PID.',
    inputSchema: {
      type: 'object',
      properties: {
        pid: { type: 'number' },
        offset: { type: 'number', default: 0 },
        length: { type: 'number', default: 500 },
        timeout_ms: { type: 'number', default: 2000 },
      },
      required: ['pid'],
    },
    handler: toolReadProcessOutput,
  },
  {
    name: 'interact_with_process',
    description: 'Send input to stdin of a running managed process with optional REPL prompt early-exit and verbose_timing.',
    inputSchema: {
      type: 'object',
      properties: {
        pid: { type: 'number' },
        input: { type: 'string' },
        timeout_ms: { type: 'number', default: 2000 },
        wait_for_prompt: { type: 'boolean', default: true },
        verbose_timing: { type: 'boolean', default: false },
      },
      required: ['pid', 'input'],
    },
    handler: toolInteractWithProcess,
  },
  {
    name: 'get_config',
    description: 'Get the current pc-commander-mcp server configuration (allowedDirectories, blockedCommands, defaultShell, line limits).',
    inputSchema: { type: 'object', properties: {} },
    handler: () => JSON.stringify(configManager.getConfig(), null, 2),
  },
  {
    name: 'set_config_value',
    description: 'Update a single allowlisted pc-commander-mcp configuration key persistently.',
    inputSchema: {
      type: 'object',
      properties: {
        key: { type: 'string', enum: ['allowedDirectories', 'blockedCommands', 'defaultShell', 'fileReadLineLimit', 'fileWriteLineLimit'] },
        value: {},
      },
      required: ['key', 'value'],
    },
    handler: ({ key, value }) => JSON.stringify(configManager.setConfigValue(key, value), null, 2),
  },
  {
    name: 'get_recent_tool_calls',
    description: 'Read recent sanitized tool call history from audit.jsonl (filterable by toolName and since timestamp).',
    inputSchema: {
      type: 'object',
      properties: {
        maxResults: { type: 'number', default: 50 },
        toolName: { type: 'string' },
        since: { type: 'string' },
      },
    },
    handler: toolGetRecentToolCalls,
  },
  {
    name: 'get_usage_stats',
    description: 'Return aggregate tool call counts, success rate, and average latency from audit.jsonl.',
    inputSchema: { type: 'object', properties: {} },
    handler: toolGetUsageStats,
  },
  {
    name: 'force_terminate',
    description: 'Forcefully terminate a process (and its child tree on Windows) by PID.',
    inputSchema: {
      type: 'object',
      properties: { pid: { type: 'number' } },
      required: ['pid'],
    },
    handler: toolForceTerminate,
  },
  {
    name: 'list_sessions',
    description: 'List all active and recently finished managed command sessions.',
    inputSchema: { type: 'object', properties: {} },
    handler: async () => {
      const list = [...sessions.values()].map((s) => ({
        pid: s.pid, shell: s.shell, exited: s.exited, exitCode: s.exitCode,
        lines: s.lines.length, startedAt: s.startedAt, command: s.command.slice(0, 120),
      }));
      return JSON.stringify(list, null, 2);
    },
  },
  {
    name: 'get_system_info',
    description: 'Return hostname, OS, CPU count, RAM usage, uptime, and server version.',
    inputSchema: { type: 'object', properties: {} },
    handler: async () => JSON.stringify({
      hostname: os.hostname(),
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      cpus: os.cpus().length,
      totalMemGB: +(os.totalmem() / 1e9).toFixed(2),
      freeMemGB: +(os.freemem() / 1e9).toFixed(2),
      uptimeHours: +(os.uptime() / 3600).toFixed(2),
      homedir: os.homedir(),
      server: `${SERVER_NAME}@${SERVER_VERSION}`,
      quota: 'UNLIMITED (self-hosted)',
    }, null, 2),
  },
  {
    name: 'take_screenshot',
    description: 'Capture a screenshot of the PC monitor (PNG or JPEG) and return it as a viewable image (optionally saving to disk).',
    inputSchema: {
      type: 'object',
      properties: {
        monitor: { type: 'number', default: 1, description: 'Monitor index (1=primary, 0=all monitors combined)' },
        max_width: { type: 'number', default: 1920, description: 'Max output width in pixels (320-3840)' },
        format: { type: 'string', enum: ['png', 'jpeg'], default: 'png' },
        save_path: { type: 'string', description: 'Optional absolute file path to also save the screenshot' },
      },
    },
    handler: toolTakeScreenshot,
  },
  {
    name: 'clipboard_get',
    description: 'Read the current UTF-8 text from the Windows clipboard.',
    inputSchema: { type: 'object', properties: {} },
    handler: toolClipboardGet,
  },
  {
    name: 'clipboard_set',
    description: 'Write UTF-8 text (including Thai/Unicode) to the Windows clipboard.',
    inputSchema: {
      type: 'object',
      properties: { text: { type: 'string' } },
      required: ['text'],
    },
    handler: toolClipboardSet,
  },
  {
    name: 'list_processes',
    description: 'List running OS processes with PID, name, CPU, memory (MB), and window title.',
    inputSchema: {
      type: 'object',
      properties: {
        filter: { type: 'string', description: 'Optional case-insensitive substring filter on process name or window title' },
        sort_by: { type: 'string', enum: ['memory', 'cpu', 'name', 'pid'], default: 'memory' },
        limit: { type: 'number', default: 50, description: 'Max processes to return (1-200)' },
      },
    },
    handler: toolListProcesses,
  },
  {
    name: 'kill_process',
    description: 'Terminate a running OS process by PID (rejects system PIDs <= 4 and the MCP server itself).',
    inputSchema: {
      type: 'object',
      properties: {
        pid: { type: 'number' },
        force: { type: 'boolean', default: true },
      },
      required: ['pid'],
    },
    handler: toolKillProcess,
  },
  {
    name: 'watch_job',
    description: 'Register an Antigravity-style background job watcher (PID, output_file stability, and/or log_file regex) with optional local Chrome CDP auto-ping into Gemini chat and strict 1-round max error retry cap.',
    inputSchema: {
      type: 'object',
      properties: {
        label: { type: 'string', description: 'Short human-readable job label (max 80 chars after sanitization)' },
        pid: { type: 'integer', description: 'Managed session PID or existing external OS PID (> 4)' },
        output_file: { type: 'string', description: 'Output file path to wait for existence and stability' },
        min_bytes: { type: 'integer', default: 1, description: 'Minimum output file size in bytes (>= 0)' },
        stable_ms: { type: 'integer', default: 3000, description: 'Required unchanged duration in ms (500-60000)' },
        allow_existing: { type: 'boolean', default: false, description: 'Allow pre-existing unchanged output_file to satisfy trigger' },
        log_file: { type: 'string', description: 'Log file path to tail for log_regex / error_regex' },
        log_regex: { type: 'string', description: 'Completion regex pattern (max 256 chars, ReDoS-checked)' },
        error_regex: { type: 'string', description: 'Immediate-failure regex pattern (max 256 chars, ReDoS-checked)' },
        regex_flags: { type: 'string', default: 'i', description: 'Allowed unique flags from i,m,s,u' },
        match_mode: { type: 'string', enum: ['all', 'any'], default: 'all' },
        timeout_ms: { type: 'integer', default: 3600000, description: 'Max watch timeout in ms (1000-21600000)' },
        parent_job_id: { type: 'string', description: 'Previous job_id when retrying after failure/timeout' },
        manual_reset: { type: 'boolean', default: false, description: 'Reset halted lineage (requires manual_reset_reason >= 8 chars)' },
        manual_reset_reason: { type: 'string', description: 'Audit-logged reason for manual_reset' },
        notify: {
          type: 'object',
          properties: {
            mode: { type: 'string', enum: ['cdp_hybrid', 'state_only'] },
            chat_url: { type: 'string', description: 'Target Gemini Web chat URL (https://gemini.google.com/app/<id>)' },
            cdp_port: { type: 'integer', default: 9222, description: 'Localhost Chrome CDP port (1024-65535)' },
          },
        },
      },
    },
    handler: async (args) => JSON.stringify(await jobManager.watchJob(args), null, 2),
  },
  {
    name: 'get_job_status',
    description: 'Get full status, trigger progress, retry lineage, and CDP/fallback delivery state for a watched background job.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string' },
      },
      required: ['job_id'],
    },
    handler: async (args) => JSON.stringify(jobManager.getJobStatus(args), null, 2),
  },
  {
    name: 'list_jobs',
    description: 'List active and recent watched background jobs (filterable by status).',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ['running', 'done', 'failed', 'timeout', 'halted', 'cancelled', 'all'], default: 'all' },
        limit: { type: 'integer', default: 50, description: 'Max jobs to return (1-100)' },
      },
    },
    handler: async (args) => JSON.stringify(jobManager.listJobs(args), null, 2),
  },
  {
    name: 'cancel_job_watch',
    description: 'Cancel an active background job watcher (idempotent on terminal jobs; optionally terminates the watched PID with CreationDate PID-reuse guard).',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string' },
        terminate_process: { type: 'boolean', default: false },
      },
      required: ['job_id'],
    },
    handler: async (args) => JSON.stringify(await jobManager.cancelJobWatch(args), null, 2),
  },
];
const TOOL_MAP = new Map(TOOLS.map((t) => [t.name, t]));

// ─── JSON-RPC MCP Dispatcher ─────────────────────────────────────────────────
async function handleMcpRpc(msg, sessionId) {
  const { id, method, params } = msg;
  const isNotif = id === undefined || id === null;

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }
  if (method === 'initialize') {
    const clientVer = params?.protocolVersion;
    const protocolVersion = SUPPORTED_PROTOCOLS.includes(clientVer) ? clientVer : '2025-06-18';
    const sid = sessionId || randomToken(16);
    if (mcpSessions.size >= MAX_MCP_SESSIONS) {
      const oldestKey = mcpSessions.keys().next().value;
      if (oldestKey) mcpSessions.delete(oldestKey);
    }
    mcpSessions.set(sid, { createdAt: Date.now(), protocolVersion });
    return {
      _sessionId: sid,
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      },
    };
  }
  if (method === 'server/discover') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        supportedProtocolVersions: SUPPORTED_PROTOCOLS,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      },
    };
  }
  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })),
      },
    };
  }
  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    const tool = TOOL_MAP.get(name);
    if (!tool) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${name}` } };
    }
    const t0 = Date.now();
    try {
      const res = await tool.handler(args);
      auditLog(name, args, true, Date.now() - t0);
      const result = typeof res === 'object' && res?.content
        ? res
        : { content: [{ type: 'text', text: String(res) }] };
      return { jsonrpc: '2.0', id, result };
    } catch (err) {
      auditLog(name, args, false, Date.now() - t0, err.message);
      return {
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: `Error: ${err.message}` }] },
      };
    }
  }
  if (isNotif) return null;
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

// ─── HTTP Helpers ────────────────────────────────────────────────────────────
function readBody(req, maxBytes = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > maxBytes) { reject(new Error('Body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    ...extraHeaders,
  });
  res.end(body);
}

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ─── HTTP Server ─────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  res.on('error', () => {});
  try {
    const u = new URL(req.url, `http://${req.headers.host || `${HOST}:${PORT}`}`);
    const pathname = u.pathname;
    const baseUrl = getBaseUrl(req);

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name',
        'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
      });
      res.end();
      return;
    }

    // 1. OAuth 2.1 Protected Resource Metadata (RFC 9728)
    if (pathname === '/.well-known/oauth-protected-resource' || pathname === '/.well-known/oauth-protected-resource/mcp') {
      return sendJson(res, 200, {
        resource: `${baseUrl}/mcp`,
        authorization_servers: [baseUrl],
        bearer_methods_supported: ['header'],
        scopes_supported: ['mcp:tools'],
      });
    }

    // 2. OAuth 2.1 Authorization Server Metadata (RFC 8414)
    if (pathname === '/.well-known/oauth-authorization-server') {
      return sendJson(res, 200, {
        issuer: baseUrl,
        authorization_endpoint: `${baseUrl}/oauth/authorize`,
        token_endpoint: `${baseUrl}/oauth/token`,
        registration_endpoint: `${baseUrl}/oauth/register`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
        code_challenge_methods_supported: ['S256'],
        scopes_supported: ['mcp:tools'],
      });
    }

    // 3. Dynamic Client Registration (RFC 7591)
    if (pathname === '/oauth/register' && req.method === 'POST') {
      const ip = getClientIp(req);
      if (registerLimiter.hit(ip)) {
        return sendJson(res, 429, { error: 'too_many_requests', error_description: 'Registration rate limit exceeded' });
      }
      if (Object.keys(authState.clients).length >= MAX_CLIENTS) {
        return sendJson(res, 429, { error: 'client_limit_reached', error_description: 'Maximum registered clients reached' });
      }
      let body;
      try { body = JSON.parse((await readBody(req)) || '{}'); } catch {
        return sendJson(res, 400, { error: 'invalid_client_metadata', error_description: 'Invalid JSON body' });
      }
      const redirect_uris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
      if (redirect_uris.length === 0 || redirect_uris.length > 10 || !redirect_uris.every(isSafeRedirectUri)) {
        return sendJson(res, 400, { error: 'invalid_redirect_uri', error_description: 'redirect_uris must contain 1-10 valid https:// (or localhost http://) URIs' });
      }
      const client_id = 'cli_' + randomToken(16);
      const client_secret = 'sec_' + randomToken(24);
      authState.clients[client_id] = {
        client_id,
        client_secret,
        redirect_uris,
        client_name: String(body.client_name || 'MCP Client').slice(0, 120),
        created_at: Date.now(),
      };
      saveAuth();
      return sendJson(res, 201, {
        client_id,
        client_secret,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_secret_expires_at: 0,
        redirect_uris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: body.token_endpoint_auth_method || 'client_secret_post',
      });
    }

    // 4. OAuth 2.1 Authorize UI (GET + POST)
    if (pathname === '/oauth/authorize' && req.method === 'GET') {
      const q = Object.fromEntries(u.searchParams.entries());
      const client = hasOwn(authState.clients, q.client_id) ? authState.clients[q.client_id] : null;
      if (!client) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'Unknown client_id' });
      }
      if (!q.redirect_uri || !Array.isArray(client.redirect_uris) || !client.redirect_uris.includes(q.redirect_uri)) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'Unregistered redirect_uri' });
      }
      if (!q.code_challenge || (q.code_challenge_method && q.code_challenge_method !== 'S256')) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'PKCE S256 code_challenge is required' });
      }
      const html = `<!doctype html><html><head><meta charset="utf-8"><title>Approve PC Commander MCP</title>
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#1e293b;padding:28px;border-radius:14px;width:380px;box-shadow:0 12px 40px #0006}
input{width:100%;padding:10px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#fff;box-sizing:border-box;margin:10px 0 16px}
button{width:100%;padding:11px;border:0;border-radius:8px;background:#22c55e;color:#052e16;font-weight:700;cursor:pointer}
.meta{font-size:12px;color:#94a3b8;word-break:break-all;margin-bottom:14px}</style></head>
<body><form class="card" method="POST" action="/oauth/authorize">
<h2>Authorize PC Commander MCP</h2>
<div class="meta">Host: <b>${escapeHtml(os.hostname())}</b><br>Client: ${escapeHtml(client.client_name || q.client_id)}<br>Redirect: ${escapeHtml(q.redirect_uri)}</div>
<input type="hidden" name="client_id" value="${escapeHtml(q.client_id)}">
<input type="hidden" name="redirect_uri" value="${escapeHtml(q.redirect_uri)}">
<input type="hidden" name="state" value="${escapeHtml(q.state)}">
<input type="hidden" name="code_challenge" value="${escapeHtml(q.code_challenge)}">
<input type="hidden" name="code_challenge_method" value="S256">
<input type="hidden" name="scope" value="${escapeHtml(q.scope || 'mcp:tools')}">
<label>Owner Password</label>
<input type="password" name="password" autofocus required placeholder="Owner Password">
<button type="submit">Approve Connection</button>
</form></body></html>`;
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
      });
      res.end(html);
      return;
    }

    if (pathname === '/oauth/authorize' && req.method === 'POST') {
      const ip = getClientIp(req);
      if (authorizeLimiter.isLimited('global') || authorizeLimiter.isLimited(ip)) {
        res.writeHead(429, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
        res.end('Too many failed authorization attempts. Please wait 15 minutes.');
        return;
      }
      const form = new URLSearchParams(await readBody(req));
      const clientId = form.get('client_id') || '';
      const redirectUri = form.get('redirect_uri') || '';
      const codeChallenge = form.get('code_challenge') || '';
      const codeChallengeMethod = form.get('code_challenge_method') || 'S256';

      const client = hasOwn(authState.clients, clientId) ? authState.clients[clientId] : null;
      if (!client || !Array.isArray(client.redirect_uris) || !client.redirect_uris.includes(redirectUri)) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'Invalid client_id or redirect_uri' });
      }
      if (!codeChallenge || codeChallengeMethod !== 'S256') {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'PKCE S256 code_challenge is required' });
      }
      if (!verifyPassword(form.get('password'))) {
        authorizeLimiter.hit('global');
        authorizeLimiter.hit(ip);
        res.writeHead(403, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
        res.end('Invalid Owner Password');
        return;
      }
      const now = Date.now();
      for (const [k, v] of pendingCodes) {
        if (now > v.expires_at) pendingCodes.delete(k);
      }
      const code = 'code_' + randomToken(24);
      pendingCodes.set(code, {
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        scope: form.get('scope') || 'mcp:tools',
        expires_at: now + 5 * 60 * 1000,
      });
      const redir = new URL(redirectUri);
      redir.searchParams.set('code', code);
      if (form.get('state')) redir.searchParams.set('state', form.get('state'));
      res.writeHead(302, { Location: redir.toString(), 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    // 5. OAuth 2.1 Token Endpoint
    if (pathname === '/oauth/token' && req.method === 'POST') {
      const raw = await readBody(req);
      const ct = req.headers['content-type'] || '';
      let params;
      try {
        params = ct.includes('application/json')
          ? new URLSearchParams(JSON.parse(raw || '{}'))
          : new URLSearchParams(raw);
      } catch {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'Malformed token request body' });
      }

      // Extract optional Basic auth credentials
      let basicClientId = null;
      let basicClientSecret = null;
      const authHdr = req.headers['authorization'] || '';
      if (authHdr.startsWith('Basic ')) {
        const decoded = Buffer.from(authHdr.slice(6).trim(), 'base64').toString('utf8');
        const sep = decoded.indexOf(':');
        if (sep !== -1) {
          basicClientId = decoded.slice(0, sep);
          basicClientSecret = decoded.slice(sep + 1);
        }
      }

      const grantType = params.get('grant_type');
      const reqClientId = basicClientId || params.get('client_id') || '';
      const reqClientSecret = basicClientSecret || params.get('client_secret') || '';

      if (grantType === 'authorization_code') {
        const code = params.get('code') || '';
        const entry = pendingCodes.get(code);
        pendingCodes.delete(code);
        if (!entry || Date.now() > entry.expires_at) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'Invalid or expired code' });
        }
        if (!reqClientId || reqClientId !== entry.client_id) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'client_id required and must match' });
        }
        const client = hasOwn(authState.clients, entry.client_id) ? authState.clients[entry.client_id] : null;
        if (!client) {
          return sendJson(res, 400, { error: 'invalid_client', error_description: 'Unknown client' });
        }
        if (reqClientSecret && !safeEqualStr(reqClientSecret, client.client_secret)) {
          return sendJson(res, 401, { error: 'invalid_client', error_description: 'Invalid client_secret' });
        }
        const reqRedirectUri = params.get('redirect_uri') || '';
        if (!reqRedirectUri || reqRedirectUri !== entry.redirect_uri) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'redirect_uri required and must match' });
        }
        const verifier = params.get('code_verifier') || '';
        if (!entry.code_challenge || !verifier) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE code_verifier required' });
        }
        const computed = crypto.createHash('sha256').update(verifier).digest('base64url');
        if (!safeEqualStr(computed, entry.code_challenge)) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE verification failed' });
        }
        const access_token = 'at_' + randomToken(32);
        const refresh_token = 'rt_' + randomToken(32);
        authState.tokens[access_token] = {
          client_id: entry.client_id,
          scope: entry.scope,
          created_at: Date.now(),
          expires_at: Date.now() + 30 * 24 * 3600 * 1000,
        };
        authState.refreshTokens[refresh_token] = {
          client_id: entry.client_id,
          scope: entry.scope,
          created_at: Date.now(),
          expires_at: Date.now() + 90 * 24 * 3600 * 1000,
        };
        saveAuth();
        return sendJson(res, 200, {
          access_token,
          token_type: 'Bearer',
          expires_in: 30 * 24 * 3600,
          refresh_token,
          scope: entry.scope,
        }, { 'Cache-Control': 'no-store' });
      }

      if (grantType === 'refresh_token') {
        const rt = params.get('refresh_token') || '';
        if (!rt || !hasOwn(authState.refreshTokens, rt)) {
          return sendJson(res, 400, { error: 'invalid_grant' });
        }
        const entry = authState.refreshTokens[rt];
        if (entry.expires_at && Date.now() > entry.expires_at) {
          delete authState.refreshTokens[rt];
          saveAuth();
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'Refresh token expired' });
        }
        if (reqClientId && reqClientId !== entry.client_id) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'client_id mismatch' });
        }
        const client = hasOwn(authState.clients, entry.client_id) ? authState.clients[entry.client_id] : null;
        if (!client) {
          return sendJson(res, 400, { error: 'invalid_client', error_description: 'Unknown client' });
        }
        if (reqClientSecret && !safeEqualStr(reqClientSecret, client.client_secret)) {
          return sendJson(res, 401, { error: 'invalid_client', error_description: 'Invalid client_secret' });
        }
        const access_token = 'at_' + randomToken(32);
        authState.tokens[access_token] = {
          client_id: entry.client_id,
          scope: entry.scope,
          created_at: Date.now(),
          expires_at: Date.now() + 30 * 24 * 3600 * 1000,
        };
        saveAuth();
        return sendJson(res, 200, {
          access_token,
          token_type: 'Bearer',
          expires_in: 30 * 24 * 3600,
          refresh_token: rt,
          scope: entry.scope,
        }, { 'Cache-Control': 'no-store' });
      }
      return sendJson(res, 400, { error: 'unsupported_grant_type' });
    }

    // 6. Health & Local Status Page
    if (pathname === '/' || pathname === '/health') {
      return sendJson(res, 200, {
        status: 'ok',
        server: SERVER_NAME,
        version: SERVER_VERSION,
        hostname: os.hostname(),
        tools: TOOLS.length,
        activeSessions: sessions.size,
        mcpEndpoint: `${baseUrl}/mcp`,
      });
    }

    // 7. MCP Streamable HTTP Endpoint (/mcp)
    if (pathname === '/mcp') {
      if (!verifyBearer(req)) {
        return sendJson(res, 401, { error: 'unauthorized' }, {
          'WWW-Authenticate': `Bearer resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`,
        });
      }

      if (req.method === 'DELETE') {
        const sid = req.headers['mcp-session-id'];
        if (sid) mcpSessions.delete(sid);
        res.writeHead(204);
        res.end();
        return;
      }

      if (req.method === 'GET') {
        res.writeHead(405, { Allow: 'POST, DELETE' });
        res.end();
        return;
      }

      if (req.method === 'POST') {
        const raw = await readBody(req);
        let payload;
        try { payload = JSON.parse(raw); } catch {
          return sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
        }
        const sid = req.headers['mcp-session-id'];

        if (Array.isArray(payload)) {
          if (payload.length > 20) {
            return sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Batch size exceeds limit (20)' } });
          }
          const replies = (await Promise.all(payload.map((m) => handleMcpRpc(m, sid)))).filter(Boolean);
          if (replies.length === 0) { res.writeHead(202); res.end(); return; }
          return sendJson(res, 200, replies);
        }

        const reply = await handleMcpRpc(payload, sid);
        if (!reply) { res.writeHead(202); res.end(); return; }
        const extra = {};
        if (reply._sessionId) {
          extra['Mcp-Session-Id'] = reply._sessionId;
          delete reply._sessionId;
        }
        return sendJson(res, 200, reply, extra);
      }
    }

    sendJson(res, 404, { error: 'not_found' });
  } catch (err) {
    sendJson(res, 500, { error: err.message });
  }
});

const jobManager = createJobManager({
  dataDir: DATA_DIR,
  sessions,
  assertPathAllowed: configManager.assertPathAllowed,
  assertSafeRegex,
  validateKillPid,
  forceTerminate: toolForceTerminate,
  auditLog,
});

server.listen(PORT, HOST, () => {
  jobManager.reconcileOnStartup().catch((err) => {
    auditLog('jobs_startup_reconcile', {}, false, 0, err.message);
    console.error(`[${SERVER_NAME}] Job reconcile error: ${err.message}`);
  });
  console.error(`[${SERVER_NAME}] Listening on http://${HOST}:${PORT}/mcp`);
  console.error(`[${SERVER_NAME}] Tools loaded: ${TOOLS.length} | Quota: UNLIMITED | Version: ${SERVER_VERSION}`);
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    jobManager.shutdown();
    const forceTimer = setTimeout(() => process.exit(0), 3000);
    if (forceTimer.unref) forceTimer.unref();
    server.close(() => process.exit(0));
  });
}
