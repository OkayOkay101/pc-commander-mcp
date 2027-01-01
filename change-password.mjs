import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const AUTH_FILE = path.join(__dirname, 'data', 'auth.json');

export function rotatePasswordState(state, newPassword, { pruneSelfTest = true } = {}) {
  if (typeof newPassword !== 'string' || newPassword.length < 8) {
    throw new Error('Password must be at least 8 characters long.');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(newPassword, salt, 32).toString('hex');

  const next = {
    ...state,
    ownerPasswordSalt: salt,
    ownerPasswordHash: hash,
    clients: { ...(state.clients || {}) },
    tokens: { ...(state.tokens || {}) },
    refreshTokens: { ...(state.refreshTokens || {}) },
  };
  delete next.ownerPasswordPlainHint;

  if (pruneSelfTest) {
    const removedClientIds = new Set();
    for (const [cid, c] of Object.entries(next.clients)) {
      if (c && c.client_name === 'SelfTest') {
        removedClientIds.add(cid);
        delete next.clients[cid];
      }
    }
    for (const [tok, info] of Object.entries(next.tokens)) {
      if (info && removedClientIds.has(info.client_id)) {
        delete next.tokens[tok];
      }
    }
    for (const [ref, info] of Object.entries(next.refreshTokens)) {
      if (info && removedClientIds.has(info.client_id)) {
        delete next.refreshTokens[ref];
      }
    }
  }
  return next;
}

function readHiddenLine(prompt) {
  return new Promise((resolve) => {
    process.stdout.write(prompt);
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    if (stdin.isTTY) stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    let buf = '';
    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n') {
          stdin.removeListener('data', onData);
          if (stdin.isTTY) stdin.setRawMode(Boolean(wasRaw));
          stdin.pause();
          process.stdout.write('\n');
          resolve(buf);
          return;
        }
        if (c === '\u0003') {
          process.stdout.write('\nCancelled.\n');
          process.exit(1);
        }
        if (c === '\u0008' || c === '\u007f') {
          if (buf.length > 0) {
            buf = buf.slice(0, -1);
            process.stdout.write('\b \b');
          }
        } else {
          buf += c;
          process.stdout.write('*');
        }
      }
    };
    stdin.on('data', onData);
  });
}

function restartLocalServer() {
  let stopped = [];
  try {
    const out = execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-Command',
        "$c = Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue; if ($c) { $c | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue; $_.OwningProcess } }",
      ],
      { encoding: 'utf8' }
    ).trim();
    stopped = out ? out.split(/\s+/) : [];
  } catch (err) {
    process.stderr.write(`[WARN] Failed to stop existing local server: ${err?.message || err}\n`);
  }
  return stopped;
}

async function waitForHealth(timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch('http://127.0.0.1:8765/health');
      if (res.ok) return await res.json();
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return null;
}

async function main() {
  if (!fs.existsSync(AUTH_FILE)) {
    console.error(`auth.json not found at ${AUTH_FILE}`);
    process.exit(1);
  }

  console.log('==============================================================');
  console.log('  PC Commander MCP - Rotate Owner Password (Local Only)');
  console.log('  - Existing Google/Gemini OAuth tokens will be PRESERVED');
  console.log('  - Plaintext password hint will be REMOVED from auth.json');
  console.log('  - Old SelfTest client/tokens will be CLEANED UP');
  console.log('==============================================================\n');

  let newPassword = await readHiddenLine('Enter new Owner Password (min 8 chars, or press Enter to auto-generate): ');
  let generated = false;

  if (!newPassword) {
    newPassword = crypto.randomBytes(18).toString('base64url');
    generated = true;
  } else {
    if (newPassword.length < 8) {
      console.error('\nError: Password must be at least 8 characters.');
      process.exit(1);
    }
    const confirm = await readHiddenLine('Confirm new Owner Password: ');
    if (confirm !== newPassword) {
      console.error('\nError: Passwords do not match. No changes were made.');
      process.exit(1);
    }
  }

  const current = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf8'));
  const updated = rotatePasswordState(current, newPassword, { pruneSelfTest: true });
  fs.writeFileSync(AUTH_FILE, JSON.stringify(updated, null, 2), 'utf8');

  console.log('\n[OK] Updated data\\auth.json:');
  console.log(`     - Preserved OAuth clients: ${Object.values(updated.clients).map((c) => c.client_name || c.client_id).join(', ') || '(none)'}`);
  console.log(`     - Active tokens: ${Object.keys(updated.tokens).length} | Refresh tokens: ${Object.keys(updated.refreshTokens).length}`);
  console.log('     - ownerPasswordPlainHint: REMOVED');

  if (generated) {
    console.log('\n==============================================================');
    console.log('  NEW AUTO-GENERATED OWNER PASSWORD (save this now!):');
    console.log(`  ${newPassword}`);
    console.log('==============================================================');
  }

  console.log('\nRestarting pc-commander-mcp daemon to load new password...');
  const killed = restartLocalServer();
  if (killed.length > 0) {
    console.log(`Stopped previous server PID(s): ${killed.join(', ')} (watchdog will restart in ~5s)`);
  }

  const health = await waitForHealth(15000);
  if (health && health.status === 'ok') {
    console.log(`[OK] Server is back online: ${health.server}@${health.version} (${health.tools} tools)`);
  } else {
    console.log('[WARN] Server did not respond within 15s. Run PCCommanderMCP.vbs or status.bat to check.');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
