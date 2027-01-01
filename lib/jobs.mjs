/*
 * Hybrid Background Job Watcher & Auto-Ping Manager for pc-commander-mcp v1.3.0
 * Zero external dependencies — pure Node.js ESM.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { parseChatUrl, sanitizeField, buildPingPayload, sendCdpPing } from './cdp_ping.mjs';

export const MAX_ACTIVE_WATCHERS = 20;
export const MAX_PERSISTED_JOBS = 100;
export const MAX_LINEAGES = 500;
export const LINEAGE_WINDOW_MS = 30 * 60 * 1000;
export const LINEAGE_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_ERROR_RETRIES = 1;
const LOG_CHUNK_BYTES = 256 * 1024;
const LOG_MAX_LINE_BYTES = 16 * 1024;
const LOG_OVERLAP_CHARS = 4096;
const TERMINAL_STATUSES = new Set(['done', 'failed', 'timeout', 'halted', 'cancelled']);
const ALLOWED_REGEX_FLAGS = new Set(['i', 'm', 's', 'u']);
const WIN_DEVICE_RE = /(?:^|[\\/])(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.[^\\/]*)?[. ]*$/i;

export class JobError extends Error {
  constructor(code, message) {
    super(`[${code}] ${message}`);
    this.code = code;
  }
}

function assertSafeWinPath(p) {
  if (typeof p !== 'string' || !p.trim()) {
    throw new JobError('INVALID_REQUEST', 'File path must be a non-empty string');
  }
  if (p.startsWith('\\\\') || p.startsWith('//')) {
    throw new JobError('INVALID_REQUEST', 'Device, UNC, or raw namespace paths are not allowed');
  }
  // Reject NTFS Alternate Data Streams (colon after drive letter)
  const afterDrive = /^[A-Za-z]:/.test(p) ? p.slice(2) : p;
  if (afterDrive.includes(':')) {
    throw new JobError('INVALID_REQUEST', 'NTFS alternate data streams are not allowed');
  }
  if (WIN_DEVICE_RE.test(p)) {
    throw new JobError('INVALID_REQUEST', 'Windows reserved device names are not allowed');
  }
}

function computeLineageKey({ output_file, log_file, label, chat_url }) {
  const parsed = chat_url ? parseChatUrl(chat_url) : null;
  const tuple = [
    output_file ? path.resolve(output_file).toLowerCase() : '',
    log_file ? path.resolve(log_file).toLowerCase() : '',
    String(label || 'background-job').trim().toLowerCase(),
    parsed ? parsed.canonicalUrl : '',
  ];
  return crypto.createHash('sha256').update(JSON.stringify(tuple)).digest('hex').slice(0, 24);
}

function validateRegexFlags(flags) {
  if (flags === undefined) return 'i';
  if (typeof flags !== 'string') {
    throw new JobError('INVALID_REQUEST', 'regex_flags must be a string');
  }
  const seen = new Set();
  for (const ch of flags) {
    if (!ALLOWED_REGEX_FLAGS.has(ch) || seen.has(ch)) {
      throw new JobError('INVALID_REQUEST', `Invalid or duplicate regex flag "${ch}" (allowed: i,m,s,u)`);
    }
    seen.add(ch);
  }
  return flags;
}

function defaultQueryExternalPids(pids, timeoutMs = 5000) {
  const cleanPids = pids.filter((p) => Number.isInteger(p) && p > 4);
  if (cleanPids.length === 0) return Promise.resolve(new Map());
  if (process.platform !== 'win32') {
    const out = new Map();
    for (const p of cleanPids) {
      try {
        process.kill(p, 0);
        out.set(p, 'posix-alive');
      } catch (err) {
        if (err.code === 'EPERM') out.set(p, 'posix-alive');
      }
    }
    return Promise.resolve(out);
  }
  const filter = cleanPids.map((p) => `ProcessId=${p}`).join(' OR ');
  const ps = `$p = @(Get-CimInstance Win32_Process -Filter "${filter}" -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ pid = [int]$_.ProcessId; created = if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { '' } } }); ConvertTo-Json -InputObject $p -Compress`;
  return new Promise((resolve, reject) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ps],
      { windowsHide: true, timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024 },
      (err, stdout) => {
        if (err) {
          reject(new Error(err.message || 'Win32_Process query failed'));
          return;
        }
        const raw = String(stdout || '').trim();
        const map = new Map();
        if (!raw || raw === 'null') { resolve(map); return; }
        try {
          const parsed = JSON.parse(raw);
          const list = Array.isArray(parsed) ? parsed : [parsed];
          for (const item of list) {
            if (item && Number.isInteger(Number(item.pid))) {
              map.set(Number(item.pid), String(item.created || ''));
            }
          }
          resolve(map);
        } catch (e) {
          reject(new Error(`Invalid Win32_Process JSON: ${e.message}`));
        }
      },
    );
  });
}

function renameWithRetrySync(tmpPath, destPath) {
  const delays = [20, 50, 100];
  let lastErr;
  for (let i = 0; i <= delays.length; i++) {
    try {
      fs.renameSync(tmpPath, destPath);
      return;
    } catch (err) {
      lastErr = err;
      if ((err.code === 'EPERM' || err.code === 'EBUSY') && i < delays.length) {
        const end = Date.now() + delays[i];
        while (Date.now() < end) { /* brief sync backoff */ }
        continue;
      }
      break;
    }
  }
  if (fs.existsSync(tmpPath)) {
    try {
      fs.unlinkSync(tmpPath);
    } catch (unlinkErr) {
      if (unlinkErr.code !== 'ENOENT') {
        lastErr = new Error(`${lastErr.message} (cleanup failed: ${unlinkErr.message})`);
      }
    }
  }
  throw lastErr;
}

function decodeLogBuffer(buf, encoding, utf8Decoder) {
  if (encoding === 'utf-16be') {
    const swapped = Buffer.allocUnsafe(buf.length - (buf.length % 2));
    for (let i = 0; i < swapped.length; i += 2) {
      swapped[i] = buf[i + 1];
      swapped[i + 1] = buf[i];
    }
    return swapped.toString('utf16le');
  }
  if (encoding === 'utf-16le') {
    return buf.subarray(0, buf.length - (buf.length % 2)).toString('utf16le');
  }
  return utf8Decoder ? utf8Decoder.write(buf) : buf.toString('utf8');
}

export function createJobManager({
  dataDir,
  sessions,
  assertPathAllowed,
  assertSafeRegex,
  validateKillPid,
  forceTerminate,
  auditLog = () => {},
  sendPing = sendCdpPing,
  queryExternalPids = defaultQueryExternalPids,
  _intervals = {},
} = {}) {
  const jobsFile = path.join(dataDir, 'jobs.json');
  const pidPollMs = _intervals.pidPollMs ?? 3000;
  const managedPollMs = _intervals.managedPollMs ?? 500;
  const filePollMs = _intervals.filePollMs ?? 1500;
  const logPollMs = _intervals.logPollMs ?? 1500;
  const nowFn = _intervals.now ?? (() => Date.now());

  let store = { version: 1, jobs: {}, lineages: {} };
  const runtime = new Map(); // job_id -> { timers: [], abortController, logCarryover, regexes }
  let persistChain = Promise.resolve();
  let extPollTimer = null;
  let extPollInFlight = false;
  let closed = false;

  function loadStore() {
    fs.mkdirSync(dataDir, { recursive: true });
    if (!fs.existsSync(jobsFile)) {
      store = { version: 1, jobs: {}, lineages: {} };
      return;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(jobsFile, 'utf8'));
      if (!parsed || typeof parsed !== 'object' || typeof parsed.jobs !== 'object') {
        throw new Error('Invalid jobs.json structure');
      }
      store = {
        version: 1,
        jobs: parsed.jobs || {},
        lineages: parsed.lineages || {},
      };
    } catch (err) {
      const corruptPath = `${jobsFile}.corrupt.${Date.now()}.${crypto.randomBytes(2).toString('hex')}`;
      try {
        fs.renameSync(jobsFile, corruptPath);
      } catch (renameErr) {
        auditLog('jobs_store_corrupt_rename', { corruptPath }, false, 0, renameErr.message);
      }
      auditLog('jobs_store_recover', { corruptPath }, false, 0, err.message);
      store = { version: 1, jobs: {}, lineages: {} };
    }
  }

  function pruneLineages() {
    const now = nowFn();
    const entries = Object.entries(store.lineages);
    for (const [k, v] of entries) {
      const last = v.last_failure_at ? Date.parse(v.last_failure_at) : 0;
      if (last && now - last > LINEAGE_TTL_MS) {
        delete store.lineages[k];
      }
    }
    const remaining = Object.entries(store.lineages);
    if (remaining.length > MAX_LINEAGES) {
      remaining.sort((a, b) => {
        const haltedDiff = (a[1].halted ? 1 : 0) - (b[1].halted ? 1 : 0);
        if (haltedDiff !== 0) return haltedDiff;
        return Date.parse(a[1].last_failure_at || 0) - Date.parse(b[1].last_failure_at || 0);
      });
      const dropCount = remaining.length - MAX_LINEAGES;
      for (let i = 0; i < dropCount; i++) {
        delete store.lineages[remaining[i][0]];
      }
    }
  }

  function persistNow() {
    pruneLineages();
    const payload = JSON.stringify(store, null, 2);
    const writeSnapshot = () => {
      const tmp = `${jobsFile}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
      try {
        const fd = fs.openSync(tmp, 'w');
        try {
          fs.writeFileSync(fd, payload, 'utf8');
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        renameWithRetrySync(tmp, jobsFile);
      } catch (err) {
        auditLog('jobs_store_write', { jobsFile }, false, 0, err.message);
      }
    };
    persistChain = persistChain.then(writeSnapshot, writeSnapshot);
    return persistChain;
  }

  function activeWatcherCount() {
    let n = 0;
    for (const j of Object.values(store.jobs)) {
      if (j.status === 'running') n++;
    }
    return n;
  }

  function evictIfNeeded() {
    const keys = Object.keys(store.jobs);
    if (keys.length < MAX_PERSISTED_JOBS) return;
    const now = nowFn();
    const all = Object.values(store.jobs).sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));
    // 1. Evict oldest done/cancelled first
    for (const j of all) {
      if (Object.keys(store.jobs).length < MAX_PERSISTED_JOBS) return;
      if (j.status === 'done' || j.status === 'cancelled') {
        delete store.jobs[j.job_id];
      }
    }
    // 2. Evict expired failed/timeout/halted (> 30 min)
    for (const j of all) {
      if (Object.keys(store.jobs).length < MAX_PERSISTED_JOBS) return;
      if ((j.status === 'failed' || j.status === 'timeout' || j.status === 'halted') &&
          now - Date.parse(j.updated_at || j.created_at) > LINEAGE_WINDOW_MS) {
        delete store.jobs[j.job_id];
      }
    }
    // 3. Evict any remaining non-running oldest jobs
    for (const j of all) {
      if (Object.keys(store.jobs).length < MAX_PERSISTED_JOBS) return;
      if (j.status !== 'running') {
        delete store.jobs[j.job_id];
      }
    }
    if (Object.keys(store.jobs).length >= MAX_PERSISTED_JOBS) {
      throw new JobError('JOBS_LIMIT', `Maximum persisted jobs (${MAX_PERSISTED_JOBS}) reached with all running`);
    }
  }

  function clearJobRuntime(jobId) {
    const rt = runtime.get(jobId);
    if (!rt) return;
    for (const t of rt.timers) clearInterval(t);
    if (rt.timeoutTimer) clearTimeout(rt.timeoutTimer);
    rt.timers = [];
    rt.timeoutTimer = null;
  }

  function stopExternalPollerIfIdle() {
    let anyExt = false;
    for (const j of Object.values(store.jobs)) {
      if (j.status === 'running' && j.triggers.pid && !j.triggers.pid.managed && !j.triggers.pid.satisfied) {
        anyExt = true;
        break;
      }
    }
    if (!anyExt && extPollTimer) {
      clearInterval(extPollTimer);
      extPollTimer = null;
    }
  }

  function ensureExternalPoller() {
    if (extPollTimer || closed) return;
    extPollTimer = setInterval(async () => {
      if (extPollInFlight || closed) return;
      const targets = Object.values(store.jobs).filter(
        (j) => j.status === 'running' && j.triggers.pid && !j.triggers.pid.managed && !j.triggers.pid.satisfied,
      );
      if (targets.length === 0) {
        stopExternalPollerIfIdle();
        return;
      }
      extPollInFlight = true;
      try {
        const pidMap = await queryExternalPids(targets.map((j) => j.triggers.pid.pid));
        for (const job of targets) {
          if (job.status !== 'running') continue;
          const tp = job.triggers.pid;
          const curCreated = pidMap.get(tp.pid);
          if (curCreated === undefined || (tp.creation_date && curCreated !== tp.creation_date)) {
            tp.satisfied = true;
            tp.exited_at = new Date(nowFn()).toISOString();
            job.exit_code = null;
            job.exit_verified = false;
            job.process_still_running = false;
            job.updated_at = new Date(nowFn()).toISOString();
            evaluateSuccess(job);
          }
        }
      } catch (err) {
        // Keep previous state on PowerShell spawn error/timeout
        auditLog('jobs_ext_pid_poll', { count: targets.length }, false, 0, err.message);
      } finally {
        extPollInFlight = false;
      }
    }, pidPollMs);
    if (extPollTimer.unref) extPollTimer.unref();
  }

  function computeProcessStillRunning(job) {
    if (!job.triggers.pid) return false;
    if (job.triggers.pid.satisfied) return false;
    if (job.triggers.pid.managed) {
      const s = sessions?.get(job.triggers.pid.pid);
      return Boolean(s && !s.exited);
    }
    return true;
  }

  async function finalizeJob(job, kind, detail = {}) {
    if (TERMINAL_STATUSES.has(job.status)) return;
    clearJobRuntime(job.job_id);
    const nowIso = new Date(nowFn()).toISOString();
    job.updated_at = nowIso;
    job.process_still_running = detail.process_still_running ?? computeProcessStillRunning(job);

    let event;
    let next_action;
    let retry_remaining;

    if (kind === 'done') {
      job.status = 'done';
      event = 'DONE';
      next_action = 'CONTINUE_WORKFLOW';
      retry_remaining = 1;
    } else if (kind === 'failed' || kind === 'timeout') {
      const lin = store.lineages[job.lineage_key] || { failures_in_window: 0, last_failure_at: null, halted: false };
      if (job.error_round >= MAX_ERROR_RETRIES) {
        job.status = 'halted';
        lin.failures_in_window = 2;
        lin.halted = true;
        lin.last_failure_at = nowIso;
        event = 'HALTED';
        next_action = 'STOP_AND_ASK_USER';
        retry_remaining = 0;
      } else {
        job.status = kind; // 'failed' or 'timeout'
        lin.failures_in_window = 1;
        lin.halted = false;
        lin.last_failure_at = nowIso;
        event = kind === 'timeout' ? 'TIMEOUT' : 'FAILED';
        next_action = 'DEBUG_AND_RETRY_AT_MOST_ONCE';
        retry_remaining = 1;
      }
      store.lineages[job.lineage_key] = lin;
    } else {
      return;
    }

    const payload = buildPingPayload({
      event,
      job_id: job.job_id,
      label: job.label,
      exit_code: job.exit_code,
      exit_verified: job.exit_verified,
      error_round: job.error_round,
      retry_remaining,
      output: job.triggers.output_file?.path || null,
      bytes: job.triggers.output_file?.last_size ?? null,
      log: job.triggers.log_file?.path || null,
      next_action,
    });
    job.delivery.payload = payload;
    await persistNow();
    stopExternalPollerIfIdle();

    if (job.delivery.mode === 'state_only') {
      job.delivery.state = 'state_only';
      await persistNow();
      runtime.delete(job.job_id);
      return;
    }

    const rt = runtime.get(job.job_id);
    const signal = rt?.abortController?.signal;
    const res = await sendPing({
      chatUrl: job.delivery.chat_url,
      cdpPort: job.delivery.cdp_port,
      jobId: job.job_id,
      payload,
      signal,
      onBeforeSend: async () => {
        job.delivery.state = 'sending';
        job.updated_at = new Date(nowFn()).toISOString();
        await persistNow();
      },
    });

    if (job.status === 'cancelled' || (signal?.aborted && job.delivery.state === 'delivery_ambiguous')) {
      if (res.state === 'delivered' || res.state === 'delivery_ambiguous') {
        job.delivery.state = res.state;
      }
      job.delivery.matched_tabs_count = res.matched_tabs_count ?? 0;
      await persistNow();
      runtime.delete(job.job_id);
      return;
    }

    job.delivery.state = res.state;
    job.delivery.fallback_reason = res.fallback_reason ?? null;
    job.delivery.matched_tabs_count = res.matched_tabs_count ?? 0;
    if (res.state === 'delivered') {
      job.delivery.delivered_at = new Date(nowFn()).toISOString();
    }
    job.updated_at = new Date(nowFn()).toISOString();
    await persistNow();
    runtime.delete(job.job_id);
  }

  function evaluateSuccess(job) {
    if (job.status !== 'running') return;
    const checks = [];
    if (job.triggers.pid) checks.push(Boolean(job.triggers.pid.satisfied));
    if (job.triggers.output_file) checks.push(Boolean(job.triggers.output_file.satisfied));
    if (job.triggers.log_file && job.triggers.log_file.log_regex) checks.push(Boolean(job.triggers.log_file.satisfied));
    if (checks.length === 0) return;
    const ok = job.match_mode === 'any' ? checks.some(Boolean) : checks.every(Boolean);
    if (ok) {
      void finalizeJob(job, 'done');
    }
  }

  async function pollOutputFile(job, rt) {
    if (job.status !== 'running') return;
    if (rt?.filePollInFlight) return;
    const tf = job.triggers.output_file;
    if (!tf || tf.satisfied) return;
    if (rt) rt.filePollInFlight = true;
    try {
      assertPathAllowed(tf.path);
      const st = await fsp.stat(tf.path);
      if (!st.isFile()) {
        tf.stable_since = null;
        return;
      }
      const size = st.size;
      const mtimeMs = st.mtimeMs;
      if (!tf.allow_existing && tf.initial_existed) {
        if (mtimeMs <= tf.initial_mtime_ms && size === tf.initial_size) {
          tf.stable_since = null;
          return;
        }
      }
      if (size < tf.min_bytes) {
        tf.stable_since = null;
        tf.last_size = size;
        tf.last_mtime_ms = mtimeMs;
        return;
      }
      if (tf.last_size !== null && size < tf.last_size) {
        // File shrunk -> reset stability timer
        tf.stable_since = null;
      }
      if (tf.last_size === size && tf.last_mtime_ms === mtimeMs) {
        if (tf.stable_since === null) {
          tf.stable_since = nowFn();
        } else if (nowFn() - tf.stable_since >= tf.stable_ms) {
          tf.satisfied = true;
          job.updated_at = new Date(nowFn()).toISOString();
          evaluateSuccess(job);
          return;
        }
      } else {
        tf.last_size = size;
        tf.last_mtime_ms = mtimeMs;
        tf.stable_since = nowFn();
      }
    } catch {
      // ENOENT / transient lock -> reset stability
      tf.stable_since = null;
    } finally {
      if (rt) rt.filePollInFlight = false;
    }
  }

  async function pollLogFile(job, rt) {
    if (job.status !== 'running') return;
    if (rt?.logPollInFlight) return;
    const tl = job.triggers.log_file;
    if (!tl) return;
    if (rt) rt.logPollInFlight = true;
    try {
      assertPathAllowed(tl.path);
      const st = await fsp.stat(tl.path);
      if (!st.isFile()) return;
      if (st.size < tl.log_offset) {
        // Truncated or rotated
        tl.log_offset = 0;
        tl.encoding = null;
        rt.logCarryover = '';
        rt.utf8Decoder = new StringDecoder('utf8');
      }
      if (st.size === tl.log_offset) return;

      const fh = await fsp.open(tl.path, 'r');
      try {
        if (tl.log_offset === 0 && !tl.encoding && st.size >= 2) {
          const bom = Buffer.alloc(2);
          await fh.read(bom, 0, 2, 0);
          if (bom[0] === 0xFF && bom[1] === 0xFE) {
            tl.encoding = 'utf-16le';
            tl.log_offset = 2;
          } else if (bom[0] === 0xFE && bom[1] === 0xFF) {
            tl.encoding = 'utf-16be';
            tl.log_offset = 2;
          } else {
            tl.encoding = 'utf-8';
          }
        }
        const toRead = Math.min(LOG_CHUNK_BYTES, st.size - tl.log_offset);
        if (toRead <= 0) return;
        const buf = Buffer.allocUnsafe(toRead);
        const { bytesRead } = await fh.read(buf, 0, toRead, tl.log_offset);
        if (bytesRead <= 0) return;
        const enc = tl.encoding || 'utf-8';
        const usable = (enc === 'utf-16le' || enc === 'utf-16be') ? bytesRead - (bytesRead % 2) : bytesRead;
        if (usable <= 0) return;
        tl.log_offset += usable;

        const text = decodeLogBuffer(buf.subarray(0, usable), enc, rt.utf8Decoder).replace(/\r\n/g, '\n');
        let combined = (rt.logCarryover || '') + text;
        const segments = [];
        const lines = combined.split('\n');
        let tail = lines.pop() ?? '';
        for (const line of lines) {
          if (line.length <= LOG_MAX_LINE_BYTES) {
            segments.push(line);
          } else {
            for (let off = 0; off < line.length; off += LOG_MAX_LINE_BYTES - LOG_OVERLAP_CHARS) {
              segments.push(line.slice(off, off + LOG_MAX_LINE_BYTES));
              if (off + LOG_MAX_LINE_BYTES >= line.length) break;
            }
          }
        }
        if (tail.length > LOG_MAX_LINE_BYTES) {
          for (let off = 0; off < tail.length; off += LOG_MAX_LINE_BYTES - LOG_OVERLAP_CHARS) {
            segments.push(tail.slice(off, off + LOG_MAX_LINE_BYTES));
            if (off + LOG_MAX_LINE_BYTES >= tail.length) break;
          }
          tail = tail.slice(-LOG_OVERLAP_CHARS);
        }
        rt.logCarryover = tail;

        const candidates = tail ? [...segments, tail] : segments;
        for (const seg of candidates) {
          if (rt.errorRegex && rt.errorRegex.test(seg)) {
            tl.error_matched = true;
            await persistNow();
            void finalizeJob(job, 'failed', { process_still_running: computeProcessStillRunning(job) });
            return;
          }
          if (rt.logRegex && !tl.satisfied && rt.logRegex.test(seg)) {
            tl.satisfied = true;
            job.updated_at = new Date(nowFn()).toISOString();
            await persistNow();
            evaluateSuccess(job);
            if (job.status !== 'running') return;
          }
        }
        await persistNow();
      } finally {
        await fh.close();
      }
    } catch (err) {
      if (err.code === 'ENOENT') {
        tl.log_offset = 0;
        tl.encoding = null;
        rt.logCarryover = '';
        rt.utf8Decoder = new StringDecoder('utf8');
      }
    } finally {
      if (rt) rt.logPollInFlight = false;
    }
  }

  function startJobRuntime(job) {
    const rt = {
      timers: [],
      timeoutTimer: null,
      abortController: new AbortController(),
      logCarryover: '',
      utf8Decoder: new StringDecoder('utf8'),
      filePollInFlight: false,
      logPollInFlight: false,
      logRegex: job.triggers.log_file?.log_regex ? new RegExp(job.triggers.log_file.log_regex, job.triggers.log_file.regex_flags) : null,
      errorRegex: job.triggers.log_file?.error_regex ? new RegExp(job.triggers.log_file.error_regex, job.triggers.log_file.regex_flags) : null,
    };
    runtime.set(job.job_id, rt);

    // Timeout guard
    const remainingMs = Math.max(100, (Date.parse(job.created_at) + job.timeout_ms) - nowFn());
    rt.timeoutTimer = setTimeout(() => {
      if (job.status === 'running') {
        void finalizeJob(job, 'timeout');
      }
    }, remainingMs);
    if (rt.timeoutTimer.unref) rt.timeoutTimer.unref();

    // Managed PID watcher
    if (job.triggers.pid && job.triggers.pid.managed) {
      const t = setInterval(() => {
        if (job.status !== 'running') return;
        const sess = sessions?.get(job.triggers.pid.pid);
        if (!sess) {
          job.triggers.pid.satisfied = false;
          job.process_still_running = false;
          void finalizeJob(job, 'failed');
          return;
        }
        if (sess.exited) {
          job.exit_code = sess.exitCode;
          job.exit_verified = true;
          job.process_still_running = false;
          if (sess.exitCode === 0) {
            job.triggers.pid.satisfied = true;
            evaluateSuccess(job);
          } else {
            void finalizeJob(job, 'failed', { process_still_running: false });
          }
        }
      }, managedPollMs);
      if (t.unref) t.unref();
      rt.timers.push(t);
    } else if (job.triggers.pid && !job.triggers.pid.managed) {
      ensureExternalPoller();
    }

    // Output file watcher
    if (job.triggers.output_file) {
      const t = setInterval(() => { void pollOutputFile(job, rt); }, filePollMs);
      if (t.unref) t.unref();
      rt.timers.push(t);
      void pollOutputFile(job, rt);
    }

    // Log file watcher
    if (job.triggers.log_file) {
      const t = setInterval(() => { void pollLogFile(job, rt); }, logPollMs);
      if (t.unref) t.unref();
      rt.timers.push(t);
      void pollLogFile(job, rt);
    }
  }

  async function reconcileOnStartup() {
    loadStore();
    let dirty = false;
    const runningExternal = [];
    for (const job of Object.values(store.jobs)) {
      if (job.delivery?.state === 'sending') {
        job.delivery.state = 'delivery_ambiguous';
        job.delivery.fallback_reason = 'send_failed';
        dirty = true;
      }
      if (job.status === 'running') {
        if (job.triggers.pid?.managed && !sessions?.get(job.triggers.pid.pid)) {
          // Orphaned managed session across restart -> check CreationDate before adopting
          runningExternal.push(job);
        } else {
          startJobRuntime(job);
        }
      }
    }
    if (runningExternal.length > 0) {
      let pidMap = new Map();
      try {
        pidMap = await queryExternalPids(runningExternal.map((j) => j.triggers.pid.pid));
      } catch (err) {
        auditLog('jobs_startup_reconcile_pid', { count: runningExternal.length }, false, 0, err.message);
      }
      for (const job of runningExternal) {
        const expectedCreated = job.triggers.pid.creation_date;
        const curCreated = pidMap.get(job.triggers.pid.pid);
        if (expectedCreated && curCreated !== undefined && curCreated === expectedCreated) {
          job.triggers.pid.managed = false;
          dirty = true;
          startJobRuntime(job);
        } else {
          // Never adopt an unverified or reused PID across restart
          job.process_still_running = false;
          dirty = true;
          await finalizeJob(job, 'failed', { process_still_running: false });
        }
      }
    }
    if (dirty) await persistNow();
  }

  async function watchJob(args = {}) {
    const {
      label: rawLabel,
      pid,
      output_file,
      min_bytes = 1,
      stable_ms = 3000,
      allow_existing = false,
      log_file,
      log_regex,
      error_regex,
      regex_flags,
      match_mode = 'all',
      timeout_ms = 3600000,
      parent_job_id,
      manual_reset = false,
      manual_reset_reason,
      notify = {},
    } = args;

    if (activeWatcherCount() >= MAX_ACTIVE_WATCHERS) {
      throw new JobError('WATCHER_LIMIT', `Maximum active watchers (${MAX_ACTIVE_WATCHERS}) reached`);
    }

    // Validate triggers presence
    if ((log_regex || error_regex) && !log_file) {
      throw new JobError('INVALID_REQUEST', 'log_regex/error_regex requires log_file');
    }
    if (log_file && !log_regex && !error_regex) {
      throw new JobError('INVALID_REQUEST', 'log_file requires log_regex or error_regex');
    }
    if (pid === undefined && !output_file && !log_file) {
      throw new JobError('INVALID_REQUEST', 'At least one trigger (pid, output_file, or log_file) is required');
    }
    if (match_mode !== 'all' && match_mode !== 'any') {
      throw new JobError('INVALID_REQUEST', 'match_mode must be "all" or "any"');
    }

    // Validate numeric bounds (reject, never silent clamp)
    if (!Number.isInteger(min_bytes) || min_bytes < 0) {
      throw new JobError('OUT_OF_RANGE', 'min_bytes must be an integer >= 0');
    }
    if (!Number.isInteger(stable_ms) || stable_ms < 500 || stable_ms > 60000) {
      throw new JobError('OUT_OF_RANGE', 'stable_ms must be an integer between 500 and 60000');
    }
    if (!Number.isInteger(timeout_ms) || timeout_ms < 1000 || timeout_ms > 21600000) {
      throw new JobError('OUT_OF_RANGE', 'timeout_ms must be an integer between 1000 and 21600000');
    }

    // Validate notify config
    const notifyObj = notify && typeof notify === 'object' ? notify : {};
    const chatUrl = notifyObj.chat_url;
    let notifyMode = notifyObj.mode;
    if (notifyMode === undefined) {
      notifyMode = chatUrl ? 'cdp_hybrid' : 'state_only';
    }
    if (notifyMode !== 'cdp_hybrid' && notifyMode !== 'state_only') {
      throw new JobError('INVALID_REQUEST', 'notify.mode must be "cdp_hybrid" or "state_only"');
    }
    if (notifyMode === 'cdp_hybrid') {
      if (!chatUrl || !parseChatUrl(chatUrl)) {
        throw new JobError('INVALID_REQUEST', 'notify.mode "cdp_hybrid" requires a valid Gemini chat_url');
      }
    } else if (chatUrl && !parseChatUrl(chatUrl)) {
      throw new JobError('INVALID_REQUEST', 'Invalid Gemini chat_url format');
    }
    const cdpPort = notifyObj.cdp_port ?? 9222;
    if (!Number.isInteger(cdpPort) || cdpPort < 1024 || cdpPort > 65535) {
      throw new JobError('OUT_OF_RANGE', 'notify.cdp_port must be an integer between 1024 and 65535');
    }

    // Validate paths & regexes
    const triggers = {};
    if (output_file) {
      assertSafeWinPath(output_file);
      assertPathAllowed(output_file);
      let initExisted = false;
      let initSize = 0;
      let initMtime = 0;
      try {
        const st = await fsp.stat(output_file);
        if (st.isFile()) {
          initExisted = true;
          initSize = st.size;
          initMtime = st.mtimeMs;
        }
      } catch (err) {
        if (err.code !== 'ENOENT') {
          throw new JobError('INVALID_REQUEST', `Cannot stat output_file: ${err.message}`);
        }
      }
      triggers.output_file = {
        path: path.resolve(output_file),
        min_bytes,
        stable_ms,
        allow_existing: Boolean(allow_existing),
        initial_existed: initExisted,
        initial_size: initSize,
        initial_mtime_ms: initMtime,
        last_size: null,
        last_mtime_ms: null,
        stable_since: null,
        satisfied: false,
      };
    }

    if (log_file) {
      assertSafeWinPath(log_file);
      assertPathAllowed(log_file);
      const flags = validateRegexFlags(regex_flags);
      for (const [k, rx] of [['log_regex', log_regex], ['error_regex', error_regex]]) {
        if (rx !== undefined) {
          if (typeof rx !== 'string' || rx.length === 0) {
            throw new JobError('INVALID_REQUEST', `${k} must be a non-empty string`);
          }
          if (rx.length > 256) {
            throw new JobError('OUT_OF_RANGE', `${k} exceeds max length 256`);
          }
          try {
            assertSafeRegex(rx);
            const compiled = new RegExp(rx, flags);
            if (!compiled) throw new Error('Invalid regex');
          } catch (e) {
            throw new JobError('UNSAFE_REGEX', `${k}: ${e.message}`);
          }
        }
      }
      triggers.log_file = {
        path: path.resolve(log_file),
        log_regex: log_regex ?? null,
        error_regex: error_regex ?? null,
        regex_flags: flags,
        log_offset: 0,
        encoding: null,
        satisfied: false,
        error_matched: false,
      };
    }

    if (pid !== undefined) {
      if (!Number.isInteger(pid) || pid <= 4 || pid === process.pid) {
        throw new JobError('INVALID_REQUEST', `Invalid or protected PID: ${pid}`);
      }
      const managed = Boolean(sessions?.get(pid));
      if (managed) {
        let managedCreated = null;
        try {
          const pidMap = await queryExternalPids([pid]);
          managedCreated = pidMap.get(pid) ?? null;
        } catch (err) {
          auditLog('jobs_managed_pid_creation', { pid }, false, 0, err.message);
        }
        triggers.pid = { pid, managed: true, creation_date: managedCreated, satisfied: false };
      } else {
        let pidMap;
        try {
          pidMap = await queryExternalPids([pid]);
        } catch (e) {
          throw new JobError('INVALID_REQUEST', `Failed to verify external PID ${pid}: ${e.message}`);
        }
        if (!pidMap.has(pid)) {
          throw new JobError('NOT_FOUND', `External PID ${pid} does not exist at registration`);
        }
        triggers.pid = { pid, managed: false, creation_date: pidMap.get(pid), satisfied: false };
      }
    }

    // Re-check hard active watcher cap synchronously after all awaits (closes TOCTOU race)
    if (activeWatcherCount() >= MAX_ACTIVE_WATCHERS) {
      throw new JobError('WATCHER_LIMIT', `Maximum active watchers (${MAX_ACTIVE_WATCHERS}) reached`);
    }

    // Lineage & retry cap validation
    const label = sanitizeField(rawLabel || 'background-job', 80) || 'background-job';
    const lineageKey = computeLineageKey({
      output_file: triggers.output_file?.path,
      log_file: triggers.log_file?.path,
      label,
      chat_url: chatUrl,
    });

    for (const existing of Object.values(store.jobs)) {
      if (existing.status === 'running' && existing.lineage_key === lineageKey) {
        throw new JobError('LINEAGE_ALREADY_RUNNING', `Active watcher already running for lineage ${lineageKey} (job ${existing.job_id})`);
      }
    }

    let parent = null;
    if (parent_job_id !== undefined) {
      parent = store.jobs[parent_job_id];
      if (!parent) {
        throw new JobError('NOT_FOUND', `Unknown parent_job_id: ${parent_job_id}`);
      }
    }

    const now = nowFn();
    const lin = store.lineages[lineageKey];
    const withinWindow = Boolean(lin?.last_failure_at && (now - Date.parse(lin.last_failure_at)) <= LINEAGE_WINDOW_MS);
    const parentWithinWindow = Boolean(
      parent && (now - Date.parse(parent.updated_at || parent.created_at)) <= LINEAGE_WINDOW_MS,
    );
    const isHalted = Boolean((withinWindow && lin?.halted) || (parentWithinWindow && parent?.status === 'halted'));

    let errorRound = 0;
    if (manual_reset) {
      if (typeof manual_reset_reason !== 'string' || manual_reset_reason.trim().length < 8) {
        throw new JobError('INVALID_REQUEST', 'manual_reset: true requires manual_reset_reason (>= 8 chars)');
      }
      store.lineages[lineageKey] = { failures_in_window: 0, last_failure_at: null, halted: false };
      auditLog('watch_job_manual_reset', { lineageKey, reason: sanitizeField(manual_reset_reason, 120) }, true, 0);
      errorRound = 0;
    } else {
      if (isHalted) {
        throw new JobError('LINEAGE_HALTED', `Lineage ${lineageKey} is halted after reaching max_error_retries (${MAX_ERROR_RETRIES}). Ask the user or pass manual_reset with reason.`);
      }
      const fromParent = (parentWithinWindow && (parent.status === 'failed' || parent.status === 'timeout'))
        ? parent.error_round + 1
        : 0;
      const fromLineage = withinWindow ? (lin?.failures_in_window || 0) : 0;
      errorRound = Math.min(MAX_ERROR_RETRIES, Math.max(fromParent, fromLineage));
    }

    evictIfNeeded();

    const jobId = crypto.randomBytes(8).toString('hex');
    const nowIso = new Date(now).toISOString();
    const job = {
      job_id: jobId,
      label,
      status: 'running',
      match_mode,
      timeout_ms,
      error_round: errorRound,
      max_error_retries: MAX_ERROR_RETRIES,
      lineage_key: lineageKey,
      parent_job_id: parent_job_id ?? null,
      exit_code: null,
      exit_verified: false,
      process_still_running: Boolean(triggers.pid),
      triggers,
      delivery: {
        mode: notifyMode,
        state: notifyMode === 'state_only' ? 'state_only' : 'pending',
        chat_url: chatUrl ?? null,
        cdp_port: cdpPort,
        fallback_reason: null,
        matched_tabs_count: 0,
        delivered_at: null,
        payload: null,
      },
      created_at: nowIso,
      updated_at: nowIso,
    };

    store.jobs[jobId] = job;
    await persistNow();
    startJobRuntime(job);
    return structuredClone(job);
  }

  function getJobStatus({ job_id } = {}) {
    if (typeof job_id !== 'string' || !store.jobs[job_id]) {
      throw new JobError('NOT_FOUND', `Unknown job_id: ${job_id}`);
    }
    const job = store.jobs[job_id];
    job.process_still_running = computeProcessStillRunning(job);
    return structuredClone(job);
  }

  function listJobs({ status = 'all', limit = 50 } = {}) {
    const allowed = new Set(['running', 'done', 'failed', 'timeout', 'halted', 'cancelled', 'all']);
    if (!allowed.has(status)) {
      throw new JobError('INVALID_REQUEST', `Invalid status filter: ${status}`);
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw new JobError('OUT_OF_RANGE', 'limit must be an integer between 1 and 100');
    }
    const all = Object.values(store.jobs)
      .filter((j) => status === 'all' || j.status === status)
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
      .slice(0, limit)
      .map((j) => structuredClone(j));
    return {
      count: all.length,
      active_watchers: activeWatcherCount(),
      jobs: all,
    };
  }

  async function cancelJobWatch({ job_id, terminate_process = false } = {}) {
    if (typeof job_id !== 'string' || !store.jobs[job_id]) {
      throw new JobError('NOT_FOUND', `Unknown job_id: ${job_id}`);
    }
    const job = store.jobs[job_id];
    const rt = runtime.get(job_id);
    if (TERMINAL_STATUSES.has(job.status)) {
      const inFlightDelivery = Boolean(
        rt?.abortController &&
        !rt.abortController.signal.aborted &&
        (job.delivery?.state === 'pending' || job.delivery?.state === 'sending'),
      );
      if (inFlightDelivery) {
        rt.abortController.abort();
        if (job.delivery.state === 'sending') {
          job.delivery.state = 'delivery_ambiguous';
        }
        job.updated_at = new Date(nowFn()).toISOString();
        await persistNow();
        return {
          job_id: job.job_id,
          status: job.status,
          already_terminal: true,
          delivery_aborted: true,
          terminated: false,
        };
      }
      return {
        job_id: job.job_id,
        status: job.status,
        already_terminal: true,
        terminated: false,
      };
    }

    if (rt?.abortController) rt.abortController.abort();
    clearJobRuntime(job_id);

    job.status = 'cancelled';
    if (job.delivery.state === 'sending') {
      job.delivery.state = 'delivery_ambiguous';
    }
    job.updated_at = new Date(nowFn()).toISOString();

    let terminated = false;
    let terminate_skipped;
    if (terminate_process && job.triggers.pid) {
      const tp = job.triggers.pid;
      validateKillPid(tp.pid);
      if (tp.managed) {
        await forceTerminate({ pid: tp.pid });
        terminated = true;
        job.process_still_running = false;
      } else {
        const pidMap = await queryExternalPids([tp.pid]);
        const curCreated = pidMap.get(tp.pid);
        if (curCreated === undefined) {
          terminate_skipped = 'already_exited';
          job.process_still_running = false;
        } else if (tp.creation_date && curCreated !== tp.creation_date) {
          terminate_skipped = 'pid_reused';
        } else {
          if (process.platform === 'win32') {
            await new Promise((resolve) => {
              const k = spawn('taskkill', ['/PID', String(tp.pid), '/T', '/F'], { windowsHide: true });
              k.on('close', resolve);
              k.on('error', resolve);
            });
          } else {
            try {
              process.kill(tp.pid, 'SIGKILL');
            } catch (killErr) {
              if (killErr.code !== 'ESRCH') throw killErr;
            }
          }
          terminated = true;
          job.process_still_running = false;
        }
      }
    }

    await persistNow();
    runtime.delete(job_id);
    stopExternalPollerIfIdle();
    const out = { job_id: job.job_id, status: 'cancelled', terminated };
    if (terminate_skipped) out.terminate_skipped = terminate_skipped;
    return out;
  }

  function shutdown() {
    closed = true;
    if (extPollTimer) {
      clearInterval(extPollTimer);
      extPollTimer = null;
    }
    for (const [id, rt] of runtime) {
      if (rt.abortController) rt.abortController.abort();
      clearJobRuntime(id);
    }
    runtime.clear();
  }

  return {
    reconcileOnStartup,
    watchJob,
    getJobStatus,
    listJobs,
    cancelJobWatch,
    shutdown,
  };
}
