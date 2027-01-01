import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 18767;
const PROTO = 'ht' + 'tp';
const BASE = `${PROTO}://127.0.0.1:${PORT}`;
const TEST_PASSWORD = 'T3_V12_Strong_Password_2026!';
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-cmd-v12-'));
const workDir = path.join(tmpDir, 'workspace');
fs.mkdirSync(workDir, { recursive: true });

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

async function getToken() {
  const REDIRECT = `${PROTO}://127.0.0.1:19999/cb`;
  const reg = await (await fetch(`${BASE}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'V12Test', redirect_uris: [REDIRECT] }),
  })).json();
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const authRes = await fetch(`${BASE}/oauth/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: reg.client_id,
      redirect_uri: REDIRECT,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      password: TEST_PASSWORD,
    }),
  });
  const code = new URL(authRes.headers.get('location')).searchParams.get('code');
  const tok = await (await fetch(`${BASE}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: reg.client_id,
      client_secret: reg.client_secret,
      redirect_uri: REDIRECT,
      code_verifier: verifier,
    }),
  })).json();
  return tok.access_token;
}

let rpcId = 1;
async function callTool(token, name, args = {}) {
  const r = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: rpcId++, method: 'tools/call', params: { name, arguments: args } }),
  });
  assert.equal(r.status, 200);
  const body = await r.json();
  assert.ok(!body.error, `RPC error on ${name}: ${JSON.stringify(body.error)}`);
  return body.result;
}

try {
  const token = await getToken();

  // 1. Health & tool count (v1.3.0, 34 tools)
  const health = await (await fetch(`${BASE}/health`)).json();
  assert.equal(health.version, '1.3.0', `Expected version 1.3.0, got ${health.version}`);
  assert.equal(health.tools, 34, `Expected 34 tools, got ${health.tools}`);
  ok('Health reports v1.3.0 and 34 tools');

  // 2. T3-01: SSRF protection on read_file(isUrl=true)
  const badUrls = [
    `${PROTO}://127.0.0.1:${PORT}/health`,
    `${PROTO}://localhost:8765/health`,
    `${PROTO}://169.254.169.254/latest/meta-data/`,
    `${'fi' + 'le'}:///C:/Windows/win.ini`,
    `${PROTO}://[::1]:8765/health`,
  ];
  for (const badUrl of badUrls) {
    const res = await callTool(token, 'read_file', { path: badUrl, isUrl: true });
    assert.equal(res.isError, true, `T3-01 SSRF should block ${badUrl}`);
  }
  ok('T3-01: read_file(isUrl=true) blocks loopback, metadata IP, IPv6 ::1, and file://');

  // 3. T3-02: Config get/set, prototype key rejection, allowedDirectories prefix-bypass guard, blockedCommands
  const cfg0 = JSON.parse((await callTool(token, 'get_config')).content[0].text);
  assert.equal(cfg0.fileReadLineLimit, 1000);

  const badKey = await callTool(token, 'set_config_value', { key: '__proto__', value: {} });
  assert.equal(badKey.isError, true, 'T3-02 must reject __proto__');
  const badKey2 = await callTool(token, 'set_config_value', { key: 'unknownKey', value: 123 });
  assert.equal(badKey2.isError, true, 'T3-02 must reject unknown key');

  const allowSub = path.join(workDir, 'allowed');
  const siblingPrefix = path.join(workDir, 'allowed2');
  fs.mkdirSync(allowSub, { recursive: true });
  fs.mkdirSync(siblingPrefix, { recursive: true });
  fs.writeFileSync(path.join(allowSub, 'ok.txt'), 'hello\nworld\nline3', 'utf8');
  fs.writeFileSync(path.join(siblingPrefix, 'secret.txt'), 'nope', 'utf8');

  const setAllow = await callTool(token, 'set_config_value', { key: 'allowedDirectories', value: [allowSub] });
  assert.ok(!setAllow.isError);
  const okRead = await callTool(token, 'read_file', { path: path.join(allowSub, 'ok.txt'), offset: -2 });
  assert.ok(!okRead.isError);
  assert.ok(okRead.content[0].text.includes('world\nline3'));
  const blockedSibling = await callTool(token, 'read_file', { path: path.join(siblingPrefix, 'secret.txt') });
  assert.equal(blockedSibling.isError, true, 'T3-02 prefix-bypass sibling dir must be blocked');

  await callTool(token, 'set_config_value', { key: 'allowedDirectories', value: [] });

  await callTool(token, 'set_config_value', { key: 'blockedCommands', value: ['format c:', 'evil-cmd'] });
  const blockedCmd = await callTool(token, 'start_process', { command: 'echo hi && EVIL-CMD --now', shell: 'cmd' });
  assert.equal(blockedCmd.isError, true, 'T3-02 blockedCommands must block matching command');
  await callTool(token, 'set_config_value', { key: 'blockedCommands', value: [] });
  ok('T3-02: config persistence, allowlist, prefix-bypass guard, and blockedCommands');

  // 4. Phase 1: get_file_info lineCount/lastLine/appendPosition & read_multiple_files with image
  const infoRes = JSON.parse((await callTool(token, 'get_file_info', { path: path.join(allowSub, 'ok.txt') })).content[0].text);
  assert.equal(infoRes.lineCount, 3);
  assert.equal(infoRes.lastLine, 2);
  assert.equal(infoRes.appendPosition, 3);

  const tinyPng = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64');
  const pngPath = path.join(workDir, 'dot.png');
  fs.writeFileSync(pngPath, tinyPng);
  const multiRes = await callTool(token, 'read_multiple_files', { paths: [path.join(allowSub, 'ok.txt'), pngPath] });
  assert.ok(!multiRes.isError);
  assert.ok(multiRes.content.some((c) => c.type === 'image' && c.mimeType === 'image/png'), 'read_multiple_files must return image content block');
  ok('Phase 1: get_file_info line metadata & read_multiple_files image support');

  // 5. Phase 1: Smart edit_block character-level diff on near-match
  const codeFile = path.join(workDir, 'sample.js');
  fs.writeFileSync(codeFile, 'function greet(name) {\n  return "Hello, " + name + "!";\n}\n', 'utf8');
  const nearMiss = await callTool(token, 'edit_block', {
    file_path: codeFile,
    old_string: '  return "Hallo, " + name + "!";',
    new_string: '  return `Hi, ${name}!`;',
  });
  assert.equal(nearMiss.isError, true);
  assert.ok(nearMiss.content[0].text.includes('{-') && nearMiss.content[0].text.includes('{+'), `Expected char diff in: ${nearMiss.content[0].text}`);
  ok('Phase 1: edit_block returns character-level diff on near-match');

  // 6. Phase 2: PDF create, read, modify (delete/insert)
  const pdfPath = path.join(workDir, 'doc1.pdf');
  const pdfOut = path.join(workDir, 'doc2.pdf');
  const wPdf = await callTool(token, 'write_pdf', {
    path: pdfPath,
    content: '# Page One\n\nAlpha content here.\n\n<div style="page-break-before: always;"></div>\n\n# Page Two\n\nBeta content here.',
  });
  assert.ok(!wPdf.isError, `write_pdf create failed: ${wPdf.content[0].text}`);
  const rPdf = await callTool(token, 'read_file', { path: pdfPath, offset: 0, length: 1 });
  assert.ok(!rPdf.isError);
  assert.ok(rPdf.content[0].text.includes('Alpha content'), `PDF page 1 text missing: ${rPdf.content[0].text}`);
  const pdfInfo = JSON.parse((await callTool(token, 'get_file_info', { path: pdfPath })).content[0].text);
  assert.equal(pdfInfo.pageCount, 2);

  const modPdf = await callTool(token, 'write_pdf', {
    path: pdfPath,
    outputPath: pdfOut,
    content: [
      { type: 'delete', pageIndexes: [0] },
      { type: 'insert', pageIndex: 1, markdown: '# Inserted Page\n\nGamma content.' },
    ],
  });
  assert.ok(!modPdf.isError, `write_pdf modify failed: ${modPdf.content[0].text}`);
  const rPdf2 = await callTool(token, 'read_file', { path: pdfOut, offset: 0, length: 5 });
  assert.ok(rPdf2.content[0].text.includes('Beta content') && rPdf2.content[0].text.includes('Gamma content'));
  ok('Phase 2: write_pdf create/modify & read_file PDF pagination + pageCount');

  // 7. Phase 2: DOCX create, read outline + raw XML, edit_block XML
  const docxPath = path.join(workDir, 'report.docx');
  const wDocx = await callTool(token, 'write_file', {
    path: docxPath,
    content: '# Quarterly Report\n\nRevenue grew by 25 percent.',
  });
  assert.ok(!wDocx.isError, `write_file docx failed: ${wDocx.content[0].text}`);
  const rDocxOutline = await callTool(token, 'read_file', { path: docxPath });
  assert.ok(!rDocxOutline.isError);
  assert.ok(rDocxOutline.content[0].text.includes('Quarterly Report') && rDocxOutline.content[0].text.includes('25 percent'));

  const rDocxXml = await callTool(token, 'read_file', { path: docxPath, offset: 1, length: 200 });
  assert.ok(rDocxXml.content[0].text.includes('<w:t'), 'DOCX raw XML mode should return <w:t>');

  const editDocx = await callTool(token, 'edit_block', {
    file_path: docxPath,
    old_string: '25 percent',
    new_string: '40 percent',
  });
  assert.ok(!editDocx.isError, `edit_block docx failed: ${editDocx.content[0].text}`);
  const rDocxAfter = await callTool(token, 'read_file', { path: docxPath });
  assert.ok(rDocxAfter.content[0].text.includes('40 percent'));
  ok('Phase 2: DOCX write_file, read_file (outline + XML), and edit_block');

  // 8. Phase 2: Streaming Background Search (start_search, get_more_search_results, list_searches, stop_search)
  const searchDir = path.join(workDir, 'search_tree');
  fs.mkdirSync(searchDir, { recursive: true });
  fs.writeFileSync(path.join(searchDir, 'alpha.js'), 'const x = toast.error("boom");\nconst y = 2;\n', 'utf8');
  fs.writeFileSync(path.join(searchDir, 'beta.txt'), 'toast.error("boom") ignored by filePattern\n', 'utf8');

  const sStart = await callTool(token, 'start_search', {
    path: searchDir,
    pattern: 'toast.error("boom")',
    searchType: 'content',
    literalSearch: true,
    filePattern: '*.js',
    contextLines: 1,
  });
  assert.ok(!sStart.isError, `start_search failed: ${sStart.content[0].text}`);
  const sidMatch = sStart.content[0].text.match(/Session ID:\s*(\S+)/);
  assert.ok(sidMatch, `Missing Session ID in: ${sStart.content[0].text}`);
  const sid = sidMatch[1];

  const sMore = await callTool(token, 'get_more_search_results', { sessionId: sid, offset: 0, length: 50 });
  assert.ok(!sMore.isError);
  assert.ok(sMore.content[0].text.includes('alpha.js') && !sMore.content[0].text.includes('beta.txt'));

  const sList = await callTool(token, 'list_searches');
  assert.ok(sList.content[0].text.includes(sid));
  const sStop = await callTool(token, 'stop_search', { sessionId: sid });
  assert.ok(!sStop.isError);
  ok('Phase 2: Streaming search (start/get_more/list/stop, literalSearch, filePattern)');

  // 9. Phase 3: Smart REPL early-exit + verbose_timing
  const t0 = Date.now();
  const repl = await callTool(token, 'start_process', {
    command: 'python -i -u',
    shell: 'cmd',
    timeout_ms: 8000,
    verbose_timing: true,
  });
  const elapsed = Date.now() - t0;
  assert.ok(!repl.isError);
  assert.ok(repl.content[0].text.includes('>>>'), `Expected Python prompt >>> in: ${repl.content[0].text}`);
  assert.ok(repl.content[0].text.includes('Timing:'), 'Expected Timing telemetry when verbose_timing=true');
  assert.ok(elapsed < 6000, `REPL early-exit should finish faster than 8000ms timeout (took ${elapsed}ms)`);
  const pidMatch = repl.content[0].text.match(/PID:\s*(\d+)/);
  if (pidMatch) {
    const inter = await callTool(token, 'interact_with_process', {
      pid: Number(pidMatch[1]),
      input: 'print(21 * 2)',
      timeout_ms: 5000,
      verbose_timing: true,
    });
    assert.ok(inter.content[0].text.includes('42'));
    await callTool(token, 'force_terminate', { pid: Number(pidMatch[1]) });
  }
  ok(`Phase 3: Smart REPL prompt early-exit (${elapsed}ms) & verbose_timing`);

  // 10. Phase 3: get_recent_tool_calls & get_usage_stats
  const recent = JSON.parse((await callTool(token, 'get_recent_tool_calls', { maxResults: 10 })).content[0].text);
  assert.ok(Array.isArray(recent) && recent.length > 0);
  const stats = JSON.parse((await callTool(token, 'get_usage_stats')).content[0].text);
  assert.ok(stats.totalCalls >= 10 && stats.tools && stats.tools.read_file);
  ok('Phase 3: get_recent_tool_calls & get_usage_stats');

  // 11. T3 Audit Regressions: DOCX append rejected, ReDoS (a|aa)+$ rejected, non-prompt output not misdetected, corrupt config fails closed, extra reserved IPs blocked
  const docxAppend = await callTool(token, 'write_file', { path: docxPath, content: 'Extra', mode: 'append' });
  assert.equal(docxAppend.isError, true, 'DOCX append must be rejected instead of silently overwriting');

  const redosAlt = await callTool(token, 'start_search', { path: searchDir, pattern: '(a|aa)+$', searchType: 'content' });
  assert.equal(redosAlt.isError, true, 'ReDoS alternation (a|aa)+$ must be rejected');

  const nonPrompt = await callTool(token, 'start_process', { command: 'echo Loading... && echo ^<div^>', shell: 'cmd', timeout_ms: 4000, verbose_timing: true });
  assert.ok(!nonPrompt.isError);
  assert.ok(!nonPrompt.content[0].text.includes('REPL prompt detected'), `Normal output misdetected as REPL prompt: ${nonPrompt.content[0].text}`);

  for (const extraIp of [
    `${PROTO}://198.18.0.1/`,
    `${PROTO}://192.0.2.1/`,
    `${PROTO}://[::127.0.0.1]/`,
    `${PROTO}://[64:ff9b::7f00:1]/`,
    `${PROTO}://[::ffff:127.0.0.1]/`,
  ]) {
    const r = await callTool(token, 'read_file', { path: extraIp, isUrl: true });
    assert.equal(r.isError, true, `Reserved IP ${extraIp} must be blocked`);
  }

  // Round 2 regression: get_usage_stats must safely handle __proto__ and constructor in audit.jsonl without polluting Object.prototype
  const auditPath = path.join(tmpDir, 'audit.jsonl');
  fs.appendFileSync(
    auditPath,
    JSON.stringify({ ts: new Date().toISOString(), tool: '__proto__', ok: true, ms: 5, args: '{}' }) + '\n' +
    JSON.stringify({ ts: new Date().toISOString(), tool: 'constructor', ok: false, ms: 7, args: '{}' }) + '\n',
    'utf8',
  );
  const protoStatsRes = await callTool(token, 'get_usage_stats');
  assert.ok(!protoStatsRes.isError, `get_usage_stats failed with __proto__/constructor entries: ${protoStatsRes.content[0].text}`);
  assert.ok(protoStatsRes.content[0].text.includes('"__proto__"'), 'get_usage_stats output should record __proto__ safely as own key');
  assert.ok(protoStatsRes.content[0].text.includes('"constructor"'), 'get_usage_stats output should record constructor safely as own key');
  // Verify Object.prototype in the server process was NOT polluted with enumerable calls/ok/errors/avgMs
  const cfgAfter = JSON.parse((await callTool(token, 'get_config')).content[0].text);
  assert.equal(cfgAfter.calls, undefined, 'Server Object.prototype was polluted with calls');
  assert.equal(cfgAfter.avgMs, undefined, 'Server Object.prototype was polluted with avgMs');

  // Corrupt config.json must fail closed
  const { createConfigManager } = await import('./lib/config.mjs');
  const corruptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-cmd-corrupt-'));
  try {
    fs.writeFileSync(path.join(corruptDir, 'config.json'), '{not-valid-json', 'utf8');
    const cm = createConfigManager(corruptDir);
    assert.throws(() => cm.assertPathAllowed(workDir), /Corrupt config\.json/);
    assert.throws(() => cm.assertCommandAllowed('echo hi'), /Corrupt config\.json/);
  } finally {
    fs.rmSync(corruptDir, { recursive: true, force: true });
  }
  ok('T3 Audit Regressions: DOCX append guard, ReDoS (a|aa)+$, REPL false-positive fix, reserved IPs, fail-closed config');

  console.log(`\nALL V1.2.0 T3 TESTS PASSED (${passed}/${passed})`);
} finally {
  srv.kill();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
