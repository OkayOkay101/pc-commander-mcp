/*
 * Streaming background search manager for pc-commander-mcp
 * Design inspired by Desktop Commander MCP (MIT License — see THIRD_PARTY_LICENSES.md)
 */
import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';

const MAX_SEARCHES = 30;
const SEARCH_TTL_MS = 5 * 60 * 1000;
const MAX_LINE_SCAN_CHARS = 4000;
const SKIP_DIRS = new Set(['node_modules', '.git', '$RECYCLE.BIN', 'System Volume Information']);

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function assertSafeRegex(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 200) {
    throw new Error('pattern must be a non-empty string (max 200 chars)');
  }
  // Reject nested quantifiers, quantified alternation groups (e.g. (a|aa)+$), and backreferences
  if (/\([^)]*[+*?][^)]*\)[+*?{]/.test(pattern)) {
    throw new Error('Unsafe nested-quantifier regex pattern rejected');
  }
  if (/\([^)]*\|[^)]*\)[+*?{]/.test(pattern)) {
    throw new Error('Unsafe quantified-alternation regex pattern rejected');
  }
  if (/([+*?]\s*\)[\s*+?{])/.test(pattern)) {
    throw new Error('Unsafe nested-quantifier regex pattern rejected');
  }
  if (/\\[1-9]/.test(pattern)) {
    throw new Error('Backreference regex patterns are rejected for ReDoS safety');
  }
  // Cap parenthesis nesting depth to 3
  let depth = 0;
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === '\\') { i += 1; continue; }
    if (pattern[i] === '(') {
      depth += 1;
      if (depth > 3) throw new Error('Regex group nesting depth exceeds limit (3)');
    } else if (pattern[i] === ')') {
      depth = Math.max(0, depth - 1);
    }
  }
}

function buildFileFilterRegex(filePattern) {
  if (!filePattern || typeof filePattern !== 'string') return null;
  const parts = filePattern
    .split('|')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((glob) => '^' + escapeRegex(glob).replace(/\\\*/g, '.*').replace(/\\\?/g, '.') + '$');
  if (parts.length === 0) return null;
  return new RegExp(parts.join('|'), 'i');
}

export function createSearchManager({ assertPathAllowed }) {
  const searches = new Map();

  function pruneOld() {
    const now = Date.now();
    for (const [id, s] of searches) {
      if (s.done && now - s.finishedAt > SEARCH_TTL_MS) {
        searches.delete(id);
      }
    }
    while (searches.size >= MAX_SEARCHES) {
      const oldest = searches.keys().next().value;
      if (!oldest) break;
      const s = searches.get(oldest);
      if (s) s.stopped = true;
      searches.delete(oldest);
    }
  }

  async function startSearch({
    path: root,
    pattern,
    searchType = 'files',
    literalSearch = false,
    filePattern = '',
    ignoreCase = true,
    contextLines = 0,
    maxResults = 500,
    timeout_ms = 3000,
  }) {
    assertPathAllowed(root);
    if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 200) {
      throw new Error('pattern must be a non-empty string (max 200 chars)');
    }
    if (!literalSearch) {
      assertSafeRegex(pattern);
    }
    const flags = ignoreCase ? 'i' : '';
    let re;
    try {
      re = new RegExp(literalSearch ? escapeRegex(pattern) : pattern, flags);
    } catch (e) {
      throw new Error(`Invalid regex pattern: ${e.message}`);
    }
    const fileRe = buildFileFilterRegex(filePattern);
    const limit = Math.max(1, Math.min(Number(maxResults) || 500, 1000));
    const ctx = Math.max(0, Math.min(Number(contextLines) || 0, 5));

    pruneOld();
    const id = 'srch_' + crypto.randomBytes(6).toString('hex');
    const sess = {
      id,
      root,
      pattern,
      searchType,
      results: [],
      done: false,
      stopped: false,
      startedAt: Date.now(),
      finishedAt: 0,
      error: null,
    };
    searches.set(id, sess);

    const runPromise = (async () => {
      try {
        async function walk(dir, depth) {
          if (sess.stopped || sess.results.length >= limit || depth > 20) return;
          let entries = null;
          try {
            entries = await fsp.readdir(dir, { withFileTypes: true });
          } catch (err) {
            if (err && !['EACCES', 'EPERM', 'ENOENT', 'ENOTDIR', 'EBUSY'].includes(err.code)) {
              sess.error = sess.error || err.message;
            }
          }
          if (!entries) return;
          for (const e of entries) {
            if (sess.stopped || sess.results.length >= limit) break;
            if (SKIP_DIRS.has(e.name)) continue;
            const full = path.join(dir, e.name);
            // Enforce canonical allowedDirectories boundary on every entry (blocks symlink escapes)
            try { assertPathAllowed(full); } catch { continue; }
            if (e.isSymbolicLink()) {
              // Symlink target is already verified inside allowedDirectories; inspect real stat
              let lst;
              try { lst = await fsp.stat(full); } catch { continue; }
              if (lst.isDirectory()) continue; // avoid symlink dir cycles
            }
            if (e.isDirectory()) {
              if (searchType === 'files' && (!fileRe || fileRe.test(e.name)) && re.test(e.name)) {
                sess.results.push(`[DIR] ${full}`);
              }
              await walk(full, depth + 1);
            } else {
              if (fileRe && !fileRe.test(e.name)) continue;
              if (searchType === 'files') {
                if (re.test(e.name)) sess.results.push(full);
              } else {
                try {
                  const st = await fsp.stat(full);
                  if (st.size > 2 * 1024 * 1024) continue;
                  const text = await fsp.readFile(full, 'utf8');
                  const lines = text.split(/\r?\n/);
                  for (let i = 0; i < lines.length && sess.results.length < limit; i++) {
                    if (sess.stopped) break;
                    const scanLine = lines[i].length > MAX_LINE_SCAN_CHARS
                      ? lines[i].slice(0, MAX_LINE_SCAN_CHARS)
                      : lines[i];
                    if (re.test(scanLine)) {
                      if (ctx > 0) {
                        const from = Math.max(0, i - ctx);
                        const to = Math.min(lines.length - 1, i + ctx);
                        const snippet = [];
                        for (let j = from; j <= to; j++) {
                          const marker = j === i ? '>' : ' ';
                          snippet.push(`${marker} ${j + 1}: ${lines[j].slice(0, 200)}`);
                        }
                        sess.results.push(`${full}:${i + 1}\n${snippet.join('\n')}`);
                      } else {
                        sess.results.push(`${full}:${i + 1}: ${lines[i].trim().slice(0, 200)}`);
                      }
                    }
                  }
                } catch (err) {
                  if (err && !['EACCES', 'EPERM', 'ENOENT', 'EBUSY', 'EISDIR'].includes(err.code)) {
                    sess.error = sess.error || err.message;
                  }
                }
              }
            }
          }
        }
        await walk(root, 0);
      } catch (err) {
        sess.error = err.message;
      } finally {
        sess.done = true;
        sess.finishedAt = Date.now();
      }
    })();

    const waitMs = Math.max(100, Math.min(Number(timeout_ms) || 3000, 5000));
    await Promise.race([runPromise, new Promise((r) => setTimeout(r, waitMs))]);

    const preview = sess.results.slice(0, 50);
    const status = sess.stopped ? 'stopped' : sess.done ? 'completed' : 'running';
    return [
      `Session ID: ${id}`,
      `Status: ${status} | Matches so far: ${sess.results.length}`,
      '---',
      preview.join('\n') || '(no matches yet)',
    ].join('\n');
  }

  function getMoreSearchResults({ sessionId, offset = 0, length = 100 }) {
    const sess = searches.get(sessionId);
    if (!sess) throw new Error(`Unknown search session: ${sessionId}`);
    const off = Number(offset) || 0;
    const len = Math.max(1, Math.min(Number(length) || 100, 500));
    const slice = off < 0 ? sess.results.slice(off) : sess.results.slice(off, off + len);
    const status = sess.stopped ? 'stopped' : sess.done ? 'completed' : 'running';
    return [
      `Session ID: ${sessionId} | Status: ${status} | Total: ${sess.results.length} | Showing: ${slice.length}`,
      '---',
      slice.join('\n') || '(no results in range)',
    ].join('\n');
  }

  function stopSearch({ sessionId }) {
    const sess = searches.get(sessionId);
    if (!sess) throw new Error(`Unknown search session: ${sessionId}`);
    sess.stopped = true;
    sess.done = true;
    sess.finishedAt = Date.now();
    return `Stopped search session ${sessionId} (total matches: ${sess.results.length})`;
  }

  function listSearches() {
    pruneOld();
    const list = [...searches.values()].map((s) => ({
      sessionId: s.id,
      searchType: s.searchType,
      pattern: s.pattern,
      root: s.root,
      status: s.stopped ? 'stopped' : s.done ? 'completed' : 'running',
      matches: s.results.length,
      runtimeMs: (s.done ? s.finishedAt : Date.now()) - s.startedAt,
    }));
    return JSON.stringify(list, null, 2);
  }

  return {
    startSearch,
    getMoreSearchResults,
    stopSearch,
    listSearches,
  };
}
