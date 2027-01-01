import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

const PORT = await getFreePort();
const BASE = `http://127.0.0.1:${PORT}`;
const TEST_PASSWORD = 'SelfTest_Strong_Password_2026!';
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-cmd-self-'));

const srv = spawn(process.execPath, [path.join(__dirname, 'server.mjs')], {
  env: {
    ...process.env,
    MCP_PORT: String(PORT),
    MCP_DATA_DIR: tmpDir,
    MCP_OWNER_PASSWORD: TEST_PASSWORD,
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});

try {
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Server boot timeout')), 5000);
    const done = (err) => { clearTimeout(timer); err ? reject(err) : resolve(); };
    srv.on('error', (err) => done(err));
    srv.on('exit', (code) => done(new Error(`Server exited early with code ${code}`)));
    srv.stdout.resume();
    srv.stderr.on('data', (d) => {
      if (d.toString().includes('Listening on')) done(null);
    });
  });

  // 1. Health & Well-known OAuth discovery
  const health = await fetch(`${BASE}/health`).then((r) => r.json());
  const prm = await fetch(`${BASE}/.well-known/oauth-protected-resource`).then((r) => r.json());
  const asm = await fetch(`${BASE}/.well-known/oauth-authorization-server`).then((r) => r.json());
  assert.equal(health.status, 'ok', 'health.status must be ok');
  assert.ok(prm.authorization_servers?.length > 0, 'PRM authorization_servers required');
  assert.ok(asm.registration_endpoint, 'ASM registration_endpoint required');

  // 2. Unauthenticated /mcp must return 401 with WWW-Authenticate
  const unauth = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(unauth.status, 401);
  assert.ok(unauth.headers.get('www-authenticate')?.includes('resource_metadata'));

  // 3. Dynamic Client Registration (RFC 7591)
  const reg = await fetch(`${BASE}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'SelfTest', redirect_uris: ['https://oauth-redirect.googleusercontent.com/r/test'] }),
  }).then((r) => r.json());
  assert.ok(reg.client_id, 'DCR must return client_id');

  // 4. OAuth 2.1 Authorize + PKCE S256
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const authRes = await fetch(`${BASE}/oauth/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: reg.client_id,
      redirect_uri: 'https://oauth-redirect.googleusercontent.com/r/test',
      state: 'xyz',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      scope: 'mcp:tools',
      password: TEST_PASSWORD,
    }),
  });
  const loc = new URL(authRes.headers.get('location'));
  const code = loc.searchParams.get('code');
  assert.ok(code, 'No authorization code returned');

  // 5. Token Exchange
  const tok = await fetch(`${BASE}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      client_id: reg.client_id,
      redirect_uri: 'https://oauth-redirect.googleusercontent.com/r/test',
    }),
  }).then((r) => r.json());
  assert.ok(tok.access_token, 'Token exchange failed');

  // 6. MCP initialize + tools/list + tools/call (get_system_info + start_process)
  const rpc = async (method, params = {}, id = 1, sid = undefined) => {
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${tok.access_token}` };
    if (sid) headers['Mcp-Session-Id'] = sid;
    const r = await fetch(`${BASE}/mcp`, { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id, method, params }) });
    return { status: r.status, sid: r.headers.get('mcp-session-id'), body: await r.json() };
  };

  const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } }, 1);
  assert.equal(init.status, 200);
  assert.equal(init.body.result.protocolVersion, '2025-06-18');

  const tools = await rpc('tools/list', {}, 2, init.sid);
  assert.equal(tools.body.result.tools.length, 34, 'Expected 34 registered tools');

  const sysInfo = await rpc('tools/call', { name: 'get_system_info', arguments: {} }, 3, init.sid);
  assert.ok(JSON.parse(sysInfo.body.result.content[0].text).hostname, 'get_system_info must return hostname');

  const cmdRun = await rpc('tools/call', { name: 'start_process', arguments: { command: 'echo PC_COMMANDER_OK', shell: 'cmd' } }, 4, init.sid);
  const cmdOk = cmdRun.body.result.content[0].text.includes('PC_COMMANDER_OK');
  assert.equal(cmdOk, true, 'start_process must return PC_COMMANDER_OK');

  console.log(JSON.stringify({
    PASS: true,
    protocolVersion: init.body.result.protocolVersion,
    toolCount: tools.body.result.tools.length,
    cmdOutput: cmdOk,
  }, null, 2));
} finally {
  if (srv.exitCode === null && srv.signalCode === null) {
    srv.kill();
    await new Promise((resolve) => {
      const t = setTimeout(() => {
        try { srv.kill('SIGKILL'); } catch (err) { if (err?.code !== 'ESRCH') throw err; }
        resolve();
      }, 3000);
      srv.once('exit', () => { clearTimeout(t); resolve(); });
    });
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
