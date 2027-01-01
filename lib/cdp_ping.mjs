/*
 * Localhost-only Chrome CDP auto-ping module for pc-commander-mcp v1.3.0
 * Zero external dependencies — uses Node.js v24 native node:http + WebSocket.
 */
import http from 'node:http';

export const CHAT_URL_RE = /^https:\/\/gemini\.google\.com\/(?:u\/(\d+)\/)?app\/([a-zA-Z0-9_-]{8,64})(?:[/?#].*)?$/;
const STRIP_BIDI_RE = /[\u2028\u2029\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/g;
const chatLocks = new Map();

function stripUnsafeChars(input) {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    out += (code <= 0x1F || code === 0x7F) ? ' ' : input[i];
  }
  return out.replace(STRIP_BIDI_RE, ' ');
}

async function withChatLock(lockKey, fn) {
  const prev = chatLocks.get(lockKey) || Promise.resolve();
  let release;
  const current = new Promise((resolve) => { release = resolve; });
  const tail = prev.then(() => current, () => current);
  chatLocks.set(lockKey, tail);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (chatLocks.get(lockKey) === tail) {
      chatLocks.delete(lockKey);
    }
  }
}

export function parseChatUrl(chatUrl) {
  if (typeof chatUrl !== 'string') return null;
  const m = CHAT_URL_RE.exec(chatUrl.trim());
  if (!m) return null;
  const accountIndex = m[1] ?? null;
  const conversationId = m[2];
  return {
    accountIndex,
    conversationId,
    canonicalUrl: `https://gemini.google.com/app/${conversationId}`,
  };
}

export function sanitizeField(value, maxLen = 80) {
  if (value == null) return null;
  const cleaned = stripUnsafeChars(String(value)).replace(/\s+/g, ' ').trim();
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

export function buildPingPayload({
  event,
  job_id,
  label,
  exit_code = null,
  exit_verified = false,
  error_round = 0,
  retry_remaining = 1,
  output = null,
  bytes = null,
  log = null,
  next_action,
}) {
  const obj = {
    event,
    job_id: sanitizeField(job_id, 64),
    label: sanitizeField(label || 'background-job', 80),
    exit_code: typeof exit_code === 'number' && Number.isInteger(exit_code) ? exit_code : null,
    exit_verified: Boolean(exit_verified),
    error_round: error_round === 1 ? 1 : 0,
    retry_remaining: retry_remaining === 1 ? 1 : 0,
    output: output ? sanitizeField(output, 260) : null,
    bytes: typeof bytes === 'number' && Number.isFinite(bytes) ? Math.max(0, Math.floor(bytes)) : null,
    log: log ? sanitizeField(log, 260) : null,
    next_action,
  };
  return `[PC_JOB_EVENT] ${JSON.stringify(obj)}`;
}

export function httpGetLoopbackJson(port, reqPath, timeoutMs = 3000, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('aborted'));
      return;
    }
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: reqPath,
        method: 'GET',
        timeout: timeoutMs,
        headers: { Host: `127.0.0.1:${port}` },
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (c) => {
          total += c.length;
          if (total > 2 * 1024 * 1024) {
            req.destroy(new Error('CDP response too large'));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`CDP HTTP ${res.statusCode}`));
            return;
          }
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (e) {
            reject(new Error(`Invalid CDP JSON: ${e.message}`));
          }
        });
      },
    );
    const onAbort = () => req.destroy(new Error('aborted'));
    const wallTimer = setTimeout(() => req.destroy(new Error('CDP HTTP timeout')), timeoutMs);
    if (wallTimer.unref) wallTimer.unref();
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    req.on('timeout', () => req.destroy(new Error('CDP HTTP timeout')));
    req.on('error', (err) => {
      clearTimeout(wallTimer);
      if (signal) signal.removeEventListener('abort', onAbort);
      reject(err);
    });
    req.on('close', () => {
      clearTimeout(wallTimer);
      if (signal) signal.removeEventListener('abort', onAbort);
    });
    req.end();
  });
}

function sleepAbortable(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('aborted')); return; }
    const t = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(new Error('aborted'));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

function tabMatchesTarget(tab, target) {
  if (!tab || tab.type !== 'page' || typeof tab.url !== 'string') return false;
  const parsed = parseChatUrl(tab.url);
  if (!parsed) return false;
  if (parsed.conversationId !== target.conversationId) return false;
  if (target.accountIndex !== null && parsed.accountIndex !== target.accountIndex) return false;
  return true;
}

function safeCloseWs(ws) {
  if (ws && (ws.readyState === 0 || ws.readyState === 1)) {
    ws.close();
  }
}

function createCdpClient(wsUrl, { createWebSocket, signal, openTimeoutMs = 5000 } = {}) {
  const WS = createWebSocket || ((url) => new WebSocket(url));
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('aborted')); return; }
    let settled = false;
    let nextId = 1;
    const pending = new Map();
    const ws = WS(wsUrl);

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        safeCloseWs(ws);
        reject(new Error('CDP WebSocket open timeout'));
      }
    }, openTimeoutMs);

    const cleanupAll = (reason) => {
      for (const [, p] of pending) {
        clearTimeout(p.timer);
        p.reject(new Error(reason));
      }
      pending.clear();
    };

    const onAbort = () => {
      safeCloseWs(ws);
      cleanupAll('aborted');
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error('aborted'));
      }
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    ws.addEventListener('open', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        call(method, params = {}, callTimeoutMs = 5000) {
          return new Promise((res, rej) => {
            if (signal?.aborted) { rej(new Error('aborted')); return; }
            const id = nextId++;
            const t = setTimeout(() => {
              pending.delete(id);
              rej(new Error(`CDP call timeout: ${method}`));
            }, callTimeoutMs);
            pending.set(id, { resolve: res, reject: rej, timer: t });
            try {
              ws.send(JSON.stringify({ id, method, params }));
            } catch (e) {
              clearTimeout(t);
              pending.delete(id);
              rej(e);
            }
          });
        },
        close() {
          if (signal) signal.removeEventListener('abort', onAbort);
          cleanupAll('closed');
          safeCloseWs(ws);
        },
      });
    });

    ws.addEventListener('message', (ev) => {
      const raw = typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8');
      if (!raw || raw[0] !== '{') return;
      let msg;
      let parseFailed = false;
      try {
        msg = JSON.parse(raw);
      } catch (parseErr) {
        parseFailed = Boolean(parseErr);
      }
      if (parseFailed || !msg) return;
      if (typeof msg.id === 'number' && pending.has(msg.id)) {
        const p = pending.get(msg.id);
        pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else p.resolve(msg.result);
      }
    });

    ws.addEventListener('error', () => {
      cleanupAll('CDP WebSocket error');
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error('CDP WebSocket error'));
      }
    });

    ws.addEventListener('close', () => {
      if (signal) signal.removeEventListener('abort', onAbort);
      cleanupAll('CDP WebSocket closed');
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error('CDP WebSocket closed before open'));
      }
    });
  });
}

async function evalJson(client, expression) {
  const res = await client.call('Runtime.evaluate', {
    expression,
    returnByValue: true,
    awaitPromise: false,
  });
  if (res?.exceptionDetails) {
    throw new Error(res.exceptionDetails.text || 'Runtime.evaluate exception');
  }
  return res?.result?.value;
}

export const JS_IS_BUSY = `(() => {
  const sels = ['button[aria-label*="Stop"]', 'button[aria-label*="หยุด"]', '.stop-icon'];
  for (const s of sels) {
    const els = document.querySelectorAll(s);
    for (const el of els) {
      const r = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: 1, height: 1 };
      const st = window.getComputedStyle ? window.getComputedStyle(el) : { visibility: 'visible', display: 'block' };
      if (r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none') return true;
    }
  }
  return false;
})()`;

export function buildPreSendGuardExpr(target, jobId) {
  return `(() => {
    const href = String(location.href || '');
    const m = /^https:\\/\\/gemini\\.google\\.com\\/(?:u\\/(\\d+)\\/)?app\\/([a-zA-Z0-9_-]{8,64})(?:[/?#].*)?$/.exec(href);
    if (!m || m[2] !== ${JSON.stringify(target.conversationId)}) return { ok: false, reason: 'no_matching_tab' };
    const reqAcc = ${JSON.stringify(target.accountIndex)};
    if (reqAcc !== null && (m[1] ?? null) !== reqAcc) return { ok: false, reason: 'no_matching_tab' };

    const msgNodes = Array.from(document.querySelectorAll('user-query, .user-query-container, [data-message-author-role="user"]'));
    const recent = msgNodes.slice(-10);
    for (const n of recent) {
      if (String(n.textContent || '').includes(${JSON.stringify(jobId)})) {
        return { ok: true, alreadyPresent: true, beforeCount: msgNodes.length };
      }
    }

    const sels = ['rich-textarea div[contenteditable="true"]', 'div.ql-editor[contenteditable="true"]', 'textarea'];
    let editor = null;
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el) {
        const r = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: 1, height: 1 };
        if (r.width > 0 && r.height > 0) { editor = el; break; }
      }
    }
    if (!editor) return { ok: false, reason: 'composer_not_found' };
    const norm = (s) => String(s).replace(/\\r\\n/g, '\\n').replace(/\\u00a0/g, ' ').trim();
    const readText = (el) => norm(el.tagName === 'TEXTAREA' ? (el.value || '') : (el.textContent || ''));
    if (readText(editor).length > 0) return { ok: false, reason: 'user_draft_present' };
    editor.focus();
    return { ok: true, alreadyPresent: false, beforeCount: msgNodes.length };
  })()`;
}

export function buildVerifyInsertedExpr(target, expectedPayload) {
  return `(() => {
    const href = String(location.href || '');
    const m = /^https:\\/\\/gemini\\.google\\.com\\/(?:u\\/(\\d+)\\/)?app\\/([a-zA-Z0-9_-]{8,64})(?:[/?#].*)?$/.exec(href);
    if (!m || m[2] !== ${JSON.stringify(target.conversationId)}) return { ok: false, reason: 'no_matching_tab' };
    const sels = ['rich-textarea div[contenteditable="true"]', 'div.ql-editor[contenteditable="true"]', 'textarea'];
    let editor = null;
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el) {
        const r = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: 1, height: 1 };
        if (r.width > 0 && r.height > 0) { editor = el; break; }
      }
    }
    if (!editor) return { ok: false, reason: 'composer_not_found' };
    const norm = (s) => String(s).replace(/\\r\\n/g, '\\n').replace(/\\u00a0/g, ' ').trim();
    const readText = (el) => norm(el.tagName === 'TEXTAREA' ? (el.value || '') : (el.textContent || ''));
    if (readText(editor) !== norm(${JSON.stringify(expectedPayload)})) return { ok: false, reason: 'draft_race_detected' };
    return { ok: true };
  })()`;
}

export const JS_CLICK_SEND = `(() => {
  const sels = [
    'button.send-button:not([disabled])',
    'button[aria-label*="Send"]:not([disabled])',
    'button[aria-label*="ส่ง"]:not([disabled])'
  ];
  for (const s of sels) {
    const btn = document.querySelector(s);
    if (btn && btn.getAttribute('aria-disabled') !== 'true') {
      btn.click();
      return { clicked: true };
    }
  }
  return { clicked: false };
})()`;

export function buildConfirmExpr(beforeCount) {
  return `(() => {
    const sels = ['rich-textarea div[contenteditable="true"]', 'div.ql-editor[contenteditable="true"]', 'textarea'];
    let editor = null;
    for (const s of sels) {
      const el = document.querySelector(s);
      if (el) { editor = el; break; }
    }
    const readText = (el) => !el ? '' : (el.tagName === 'TEXTAREA' ? String(el.value || '') : String(el.textContent || '')).trim();
    const msgCount = document.querySelectorAll('user-query, .user-query-container, [data-message-author-role="user"]').length;
    return { cleared: readText(editor).length === 0, msgIncreased: msgCount > ${Number(beforeCount) || 0} };
  })()`;
}

export async function sendCdpPing({
  chatUrl,
  cdpPort = 9222,
  jobId,
  payload,
  signal,
  onBeforeSend,
  _deps = {},
}) {
  const target = parseChatUrl(chatUrl);
  if (!target) {
    return { state: 'fallback_queued', fallback_reason: 'no_matching_tab', matched_tabs_count: 0 };
  }
  const httpGet = _deps.httpGetJson || httpGetLoopbackJson;
  const busyIntervalMs = _deps.busyIntervalMs ?? 3000;
  const busyMaxAttempts = _deps.busyMaxAttempts ?? 20;
  const confirmTimeoutMs = _deps.confirmTimeoutMs ?? 4000;
  const confirmPollMs = _deps.confirmPollMs ?? 200;

  let tabs;
  try {
    tabs = await httpGet(cdpPort, '/json/list', 3000, signal);
  } catch (err) {
    if (err.message === 'aborted' || signal?.aborted) {
      return { state: 'fallback_queued', fallback_reason: 'cancelled_during_wait', matched_tabs_count: 0 };
    }
    return { state: 'fallback_queued', fallback_reason: 'cdp_unreachable', matched_tabs_count: 0 };
  }

  if (!Array.isArray(tabs)) {
    return { state: 'fallback_queued', fallback_reason: 'cdp_unreachable', matched_tabs_count: 0 };
  }

  const matched = tabs.filter((t) => tabMatchesTarget(t, target));
  if (matched.length === 0) {
    return { state: 'fallback_queued', fallback_reason: 'no_matching_tab', matched_tabs_count: 0 };
  }

  const chosen = matched[0];
  let wsValid = false;
  if (typeof chosen.webSocketDebuggerUrl === 'string') {
    try {
      const u = new URL(chosen.webSocketDebuggerUrl);
      wsValid =
        u.protocol === 'ws:' &&
        u.hostname === '127.0.0.1' &&
        u.port === String(cdpPort) &&
        u.pathname.startsWith('/devtools/page/') &&
        !u.pathname.includes('..');
    } catch (urlErr) {
      wsValid = !urlErr && false;
    }
  }
  if (!wsValid) {
    return { state: 'fallback_queued', fallback_reason: 'ws_invalid_url', matched_tabs_count: matched.length };
  }

  return withChatLock(target.canonicalUrl, async () => {
    let client;
    try {
      client = await createCdpClient(chosen.webSocketDebuggerUrl, { createWebSocket: _deps.createWebSocket, signal });
    } catch (err) {
      const reason = (err.message === 'aborted' || signal?.aborted) ? 'cancelled_during_wait' : 'cdp_unreachable';
      return { state: 'fallback_queued', fallback_reason: reason, matched_tabs_count: matched.length };
    }

    let submitFired = false;
    try {
      // 1. Wait for Gemini idle state
      let idle = false;
      for (let attempt = 0; attempt < busyMaxAttempts; attempt++) {
        if (signal?.aborted) {
          return { state: 'fallback_queued', fallback_reason: 'cancelled_during_wait', matched_tabs_count: matched.length };
        }
        const busy = await evalJson(client, JS_IS_BUSY);
        if (!busy) { idle = true; break; }
        if (attempt < busyMaxAttempts - 1) {
          await sleepAbortable(busyIntervalMs, signal);
        }
      }
      if (!idle) {
        return { state: 'fallback_queued', fallback_reason: 'chat_busy_timeout', matched_tabs_count: matched.length };
      }

      // 2. Single atomic pre-send guard: URL re-check + idempotency scan + empty composer + focus
      const guard = await evalJson(client, buildPreSendGuardExpr(target, jobId));
      if (!guard || !guard.ok) {
        return {
          state: 'fallback_queued',
          fallback_reason: guard?.reason || 'composer_not_found',
          matched_tabs_count: matched.length,
        };
      }
      if (guard.alreadyPresent) {
        return { state: 'delivered', fallback_reason: null, matched_tabs_count: matched.length, already_present: true };
      }

      // 3. Persist 'sending' latch before injecting
      if (onBeforeSend) await onBeforeSend();
      if (signal?.aborted) {
        return { state: 'fallback_queued', fallback_reason: 'cancelled_during_wait', matched_tabs_count: matched.length };
      }

      // 4. Insert sanitized payload via CDP Input.insertText
      await client.call('Input.insertText', { text: payload });

      // 5. Immediately verify inserted text matches payload verbatim (closes draft TOCTOU)
      const ver = await evalJson(client, buildVerifyInsertedExpr(target, payload));
      if (!ver || !ver.ok) {
        return {
          state: 'fallback_queued',
          fallback_reason: ver?.reason || 'draft_race_detected',
          matched_tabs_count: matched.length,
        };
      }

      // 6. Deterministic submit (click Send OR Enter — never both)
      submitFired = true;
      const clickRes = await evalJson(client, JS_CLICK_SEND);
      if (!clickRes?.clicked) {
        await client.call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
        await client.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
      }

      // 7. Wait for confirmation (composer cleared or message count increased)
      const deadline = Date.now() + confirmTimeoutMs;
      while (Date.now() <= deadline) {
        const conf = await evalJson(client, buildConfirmExpr(guard.beforeCount));
        if (conf?.cleared || conf?.msgIncreased) {
          return { state: 'delivered', fallback_reason: null, matched_tabs_count: matched.length };
        }
        try {
          await sleepAbortable(confirmPollMs, signal);
        } catch (sleepErr) {
          if (sleepErr.message === 'aborted' || signal?.aborted) break;
          throw sleepErr;
        }
      }
      return { state: 'delivery_ambiguous', fallback_reason: 'send_failed', matched_tabs_count: matched.length };
    } catch (err) {
      if (submitFired) {
        return { state: 'delivery_ambiguous', fallback_reason: 'send_failed', matched_tabs_count: matched.length };
      }
      const reason = (err.message === 'aborted' || signal?.aborted) ? 'cancelled_during_wait' : 'send_failed';
      return { state: 'fallback_queued', fallback_reason: reason, matched_tabs_count: matched.length };
    } finally {
      client.close();
    }
  });
}
