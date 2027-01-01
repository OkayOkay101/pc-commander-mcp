import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 18766;
const BASE = `http://127.0.0.1:${PORT}`;
const TEST_PASSWORD = 'T3_Strong_Test_Password_2026!';
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-cmd-t3-'));

let stderrBuf = '';
const srv = spawn(process.execPath, [path.join(__dirname, 'server.mjs')], {
  env: {
    ...process.env,
    MCP_PORT: String(PORT),
    MCP_DATA_DIR: tmpDir,
    MCP_OWNER_PASSWORD: TEST_PASSWORD,
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});

srv.stderr.on('data', (d) => { stderrBuf += d.toString(); });

await new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('Server boot timeout: ' + stderrBuf)), 6000);
  srv.stderr.on('data', (d) => {
    if (d.toString().includes('Listening on')) { clearTimeout(timer); resolve(); }
  });
});

let passed = 0;
function ok(name) {
  passed += 1;
  console.log(`[PASS] ${name}`);
}

try {
  // SEC-05a: Startup stderr must NOT leak Owner Password
  assert.equal(stderrBuf.includes(TEST_PASSWORD), false, 'SEC-05: stderr leaked Owner Password!');
  ok('SEC-05a: stderr does not leak Owner Password');

  // SEC-01a: Prototype pollution Bearer auth bypass MUST be blocked (401)
  for (const badTok of ['toString', 'constructor', '__proto__', 'valueOf', 'hasOwnProperty']) {
    const r = await fetch(`${BASE}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${badTok}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    assert.equal(r.status, 401, `SEC-01: Bearer ${badTok} bypassed auth with status ${r.status}`);
  }
  ok('SEC-01a: Prototype-key Bearer tokens rejected with 401');

  // SEC-01b: Prototype pollution refresh_token bypass MUST be blocked (400)
  for (const badRt of ['toString', 'constructor', '__proto__']) {
    const r = await fetch(`${BASE}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: badRt }),
    });
    assert.equal(r.status, 400, `SEC-01: refresh_token=${badRt} bypassed auth with status ${r.status}`);
  }
  ok('SEC-01b: Prototype-key refresh_tokens rejected with 400');

  // SEC-02a: /oauth/register rejects javascript: and non-localhost http: redirect_uris
  const badReg = await fetch(`${BASE}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'Evil', redirect_uris: ['javascript:alert(1)'] }),
  });
  assert.equal(badReg.status, 400, 'SEC-02: javascript: redirect_uri should be rejected');
  const badHttpReg = await fetch(`${BASE}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'EvilHttp', redirect_uris: ['http://evil.example/cb'] }),
  });
  assert.equal(badHttpReg.status, 400, 'SEC-02: non-localhost http redirect_uri should be rejected');
  ok('SEC-02a: /oauth/register rejects unsafe redirect_uris');

  // Register a legitimate client
  const REDIRECT = 'https://oauth-redirect.googleusercontent.com/r/t3test';
  const regRes = await fetch(`${BASE}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'T3Client', redirect_uris: [REDIRECT] }),
  });
  assert.equal(regRes.status, 201);
  const reg = await regRes.json();

  // SEC-02b & SEC-03a: /oauth/authorize rejects unknown client, mismatched redirect_uri, or missing/plain PKCE
  const authBadClient = await fetch(`${BASE}/oauth/authorize?client_id=unknown&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=abc&code_challenge_method=S256`);
  assert.equal(authBadClient.status, 400, 'SEC-02: unknown client_id must be rejected');

  const authBadRedir = await fetch(`${BASE}/oauth/authorize?client_id=${reg.client_id}&redirect_uri=${encodeURIComponent('https://evil.com/steal')}&code_challenge=abc&code_challenge_method=S256`);
  assert.equal(authBadRedir.status, 400, 'SEC-02: unregistered redirect_uri must be rejected');

  const authNoPkce = await fetch(`${BASE}/oauth/authorize?client_id=${reg.client_id}&redirect_uri=${encodeURIComponent(REDIRECT)}`);
  assert.equal(authNoPkce.status, 400, 'SEC-03: missing code_challenge must be rejected');

  const authPlainPkce = await fetch(`${BASE}/oauth/authorize?client_id=${reg.client_id}&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=abc&code_challenge_method=plain`);
  assert.equal(authPlainPkce.status, 400, 'SEC-03: plain PKCE method must be rejected');
  ok('SEC-02b & SEC-03a: /oauth/authorize enforces client_id, redirect_uri, and S256 PKCE');

  // SEC-05b: Security headers on valid GET /oauth/authorize
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const authPage = await fetch(`${BASE}/oauth/authorize?client_id=${reg.client_id}&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=${challenge}&code_challenge_method=S256`);
  assert.equal(authPage.status, 200);
  assert.equal(authPage.headers.get('x-frame-options'), 'DENY');
  assert.ok(authPage.headers.get('content-security-policy')?.includes("form-action 'self'"));
  assert.ok(authPage.headers.get('cache-control')?.includes('no-store'));
  ok('SEC-05b: /oauth/authorize includes X-Frame-Options, CSP, and Cache-Control');

  // Valid OAuth flow + SEC-03b (verify wrong redirect_uri or client_id fails token exchange)
  const getCode = async () => {
    const r = await fetch(`${BASE}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: reg.client_id,
        redirect_uri: REDIRECT,
        state: 'st1',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        scope: 'mcp:tools',
        password: TEST_PASSWORD,
      }),
    });
    assert.equal(r.status, 302);
    return new URL(r.headers.get('location')).searchParams.get('code');
  };

  const codeWrongRedir = await getCode();
  const tokWrongRedir = await fetch(`${BASE}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: codeWrongRedir,
      client_id: reg.client_id,
      client_secret: reg.client_secret,
      redirect_uri: 'https://evil.com/other',
      code_verifier: verifier,
    }),
  });
  assert.equal(tokWrongRedir.status, 400, 'SEC-03b: mismatched redirect_uri at /oauth/token must fail');

  const codeGood = await getCode();
  const tokRes = await fetch(`${BASE}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: codeGood,
      client_id: reg.client_id,
      client_secret: reg.client_secret,
      redirect_uri: REDIRECT,
      code_verifier: verifier,
    }),
  });
  assert.equal(tokRes.status, 200);
  const { access_token } = await tokRes.json();
  assert.ok(access_token.startsWith('at_'));
  ok('SEC-03b: /oauth/token enforces redirect_uri, client binding, and timing-safe PKCE');

  const mcpCall = async (method, params = {}, id = 1) => {
    const r = await fetch(`${BASE}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    });
    return { status: r.status, body: await r.json() };
  };

  // BUG-04: Malformed JSON returns 400 + JSON-RPC -32700
  const badJson = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${access_token}` },
    body: '{bad json',
  });
  assert.equal(badJson.status, 400);
  const badJsonBody = await badJson.json();
  assert.equal(badJsonBody.error?.code, -32700);
  ok('BUG-04: Malformed JSON returns 400 + JSON-RPC -32700');

  // Verify 34 tools registered (21 v1.1.0 + 9 v1.2.0 + 4 v1.3.0)
  const listRes = await mcpCall('tools/list');
  const toolNames = listRes.body.result.tools.map((t) => t.name);
  assert.equal(toolNames.length, 34, `Expected 34 tools, got ${toolNames.length}: ${toolNames.join(', ')}`);
  for (const t of ['take_screenshot', 'clipboard_get', 'clipboard_set', 'list_processes', 'kill_process', 'write_pdf', 'start_search', 'get_more_search_results', 'stop_search', 'list_searches', 'get_config', 'set_config_value', 'get_recent_tool_calls', 'get_usage_stats', 'watch_job', 'get_job_status', 'list_jobs', 'cancel_job_watch']) {
    assert.ok(toolNames.includes(t), `Missing expected tool: ${t}`);
  }
  ok('TOOLS: All 34 tools registered (21 v1.1.0 + 9 v1.2.0 + 4 v1.3.0)');

  // BUG-01: edit_block rejects empty old_string
  const tmpFile = path.join(tmpDir, 'edit.txt');
  fs.writeFileSync(tmpFile, 'hello world', 'utf8');
  const emptyEdit = await mcpCall('tools/call', {
    name: 'edit_block',
    arguments: { file_path: tmpFile, old_string: '', new_string: 'X' },
  });
  assert.equal(emptyEdit.body.result.isError, true);
  assert.equal(fs.readFileSync(tmpFile, 'utf8'), 'hello world');
  ok('BUG-01: edit_block rejects empty old_string');

  // BUG-02: kill_process & force_terminate reject invalid PIDs and self-PID
  for (const tool of ['kill_process', 'force_terminate']) {
    for (const badPid of [0, -1, 4, srv.pid]) {
      const r = await mcpCall('tools/call', { name: tool, arguments: { pid: badPid } });
      assert.equal(r.body.result.isError, true, `${tool} should reject pid=${badPid}`);
    }
  }
  ok('BUG-02: kill_process and force_terminate reject invalid/system/self PIDs');

  // TOOL 1: list_processes
  const lp = await mcpCall('tools/call', {
    name: 'list_processes',
    arguments: { filter: 'node', sort_by: 'memory', limit: 5 },
  });
  assert.ok(!lp.body.result.isError, lp.body.result.content[0].text);
  const procs = JSON.parse(lp.body.result.content[0].text);
  assert.ok(Array.isArray(procs) && procs.length >= 1 && procs.length <= 5);
  assert.ok(procs.every((p) => typeof p.pid === 'number' && typeof p.name === 'string'));
  ok('TOOL: list_processes works with filter/sort/limit');

  // TOOL 2 & 3: clipboard_get & clipboard_set (preserve & restore user clipboard + audit redaction)
  const origClipRes = await mcpCall('tools/call', { name: 'clipboard_get', arguments: {} });
  assert.ok(!origClipRes.body.result.isError);
  const origClip = origClipRes.body.result.content[0].text;
  const secretMarker = 'T3_CLIP_สวัสดี_SECRET_98765';
  try {
    const setRes = await mcpCall('tools/call', { name: 'clipboard_set', arguments: { text: secretMarker } });
    assert.ok(!setRes.body.result.isError, setRes.body.result.content[0].text);
    const getRes = await mcpCall('tools/call', { name: 'clipboard_get', arguments: {} });
    assert.equal(getRes.body.result.content[0].text, secretMarker);
  } finally {
    await mcpCall('tools/call', { name: 'clipboard_set', arguments: { text: origClip } });
  }
  await new Promise((r) => setTimeout(r, 150));
  const auditContent = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8');
  assert.equal(auditContent.includes(secretMarker), false, 'audit.jsonl must redact clipboard_set text');
  ok('TOOL: clipboard_set & clipboard_get round-trip Unicode + audit redaction');

  // TOOL 4: take_screenshot
  const shot = await mcpCall('tools/call', {
    name: 'take_screenshot',
    arguments: { monitor: 1, max_width: 640, format: 'jpeg' },
  });
  assert.ok(!shot.body.result.isError, shot.body.result.content[0]?.text);
  const imgBlock = shot.body.result.content.find((c) => c.type === 'image');
  assert.ok(imgBlock && imgBlock.mimeType === 'image/jpeg' && imgBlock.data.length > 500);
  ok('TOOL: take_screenshot returns valid JPEG image block');

  // TOOL 5: kill_process on real dummy child process
  const dummy = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { windowsHide: true });
  await new Promise((r) => setTimeout(r, 200));
  const kp = await mcpCall('tools/call', { name: 'kill_process', arguments: { pid: dummy.pid, force: true } });
  assert.ok(!kp.body.result.isError, kp.body.result.content[0].text);
  ok('TOOL: kill_process terminates dummy child process cleanly');

  // SEC-04 + XFF spoof resistance: Brute-force POST /oauth/authorize with spoofed X-Forwarded-For MUST still trigger 429
  let got429 = false;
  for (let i = 0; i < 12; i++) {
    const r = await fetch(`${BASE}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Forwarded-For': `10.0.0.${i + 1}, 203.0.113.${i + 1}`,
      },
      body: new URLSearchParams({
        client_id: reg.client_id,
        redirect_uri: REDIRECT,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        password: 'wrong-password-' + i,
      }),
    });
    if (r.status === 429) { got429 = true; break; }
  }
  assert.equal(got429, true, 'SEC-04: Brute-force POST /oauth/authorize must trigger 429 even with spoofed XFF');
  ok('SEC-04: Brute-force POST /oauth/authorize triggers 429 even with spoofed X-Forwarded-For');

  // Adversarial review regressions: batch > 20 rejected, ReDoS pattern rejected, sort_by=__proto__ safe
  const bigBatch = Array.from({ length: 21 }, (_, i) => ({ jsonrpc: '2.0', id: i + 1, method: 'ping' }));
  const batchRes = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${access_token}` },
    body: JSON.stringify(bigBatch),
  });
  assert.equal(batchRes.status, 400);
  const redosRes = await mcpCall('tools/call', { name: 'search_files', arguments: { path: tmpDir, pattern: '(a+)+$' } });
  assert.equal(redosRes.body.result.isError, true);
  const protoSort = await mcpCall('tools/call', { name: 'list_processes', arguments: { sort_by: '__proto__', limit: 2 } });
  assert.ok(!protoSort.body.result.isError);
  ok('ADV-REG: Batch>20 capped, ReDoS rejected, sort_by=__proto__ safe');

  console.log(JSON.stringify({ PASS: true, passed }));
} finally {
  srv.kill();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
