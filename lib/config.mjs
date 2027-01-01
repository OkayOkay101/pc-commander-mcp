/*
 * Configuration & security boundary manager for pc-commander-mcp
 * Design inspired by Desktop Commander MCP (MIT License — see THIRD_PARTY_LICENSES.md)
 */
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG = {
  allowedDirectories: [],
  blockedCommands: [],
  defaultShell: 'powershell',
  fileReadLineLimit: 1000,
  fileWriteLineLimit: 500,
};

const VALIDATORS = {
  allowedDirectories(val) {
    if (!Array.isArray(val) || !val.every((v) => typeof v === 'string' && v.trim().length > 0)) {
      throw new Error('allowedDirectories must be an array of non-empty directory paths');
    }
    return val.map((v) => path.resolve(v));
  },
  blockedCommands(val) {
    if (!Array.isArray(val) || !val.every((v) => typeof v === 'string' && v.trim().length > 0)) {
      throw new Error('blockedCommands must be an array of non-empty strings');
    }
    return val.map((v) => v.trim());
  },
  defaultShell(val) {
    if (!['powershell', 'cmd', 'bash'].includes(val)) {
      throw new Error('defaultShell must be one of: powershell, cmd, bash');
    }
    return val;
  },
  fileReadLineLimit(val) {
    const n = Number(val);
    if (!Number.isInteger(n) || n < 10 || n > 10000) {
      throw new Error('fileReadLineLimit must be an integer between 10 and 10000');
    }
    return n;
  },
  fileWriteLineLimit(val) {
    const n = Number(val);
    if (!Number.isInteger(n) || n < 10 || n > 10000) {
      throw new Error('fileWriteLineLimit must be an integer between 10 and 10000');
    }
    return n;
  },
};

function hasOwn(obj, key) {
  return obj != null && typeof key === 'string' && Object.prototype.hasOwnProperty.call(obj, key);
}

function resolveCanonicalPath(p) {
  const abs = path.resolve(p);
  try {
    return fs.realpathSync(abs);
  } catch {
    const tail = [];
    let cur = abs;
    while (true) {
      const parent = path.dirname(cur);
      if (parent === cur) return abs;
      tail.unshift(path.basename(cur));
      cur = parent;
      try {
        return path.join(fs.realpathSync(cur), ...tail);
      } catch (err) {
        if (err && err.code !== 'ENOENT' && err.code !== 'ENOTDIR' && err.code !== 'EACCES' && err.code !== 'EPERM') {
          throw err;
        }
      }
    }
  }
}

export function createConfigManager(dataDir) {
  const configFile = path.join(dataDir, 'config.json');
  let corruptError = null;

  function saveConfig(cfg) {
    const tmp = `${configFile}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2), 'utf8');
    fs.renameSync(tmp, configFile);
  }

  function loadConfig() {
    if (!fs.existsSync(configFile)) {
      const init = { ...DEFAULT_CONFIG };
      saveConfig(init);
      corruptError = null;
      return init;
    }
    try {
      const raw = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new Error('config.json root must be a JSON object');
      }
      const merged = { ...DEFAULT_CONFIG };
      for (const key of Object.keys(VALIDATORS)) {
        if (hasOwn(raw, key)) {
          merged[key] = VALIDATORS[key](raw[key]);
        }
      }
      corruptError = null;
      return merged;
    } catch (err) {
      // Fail closed: do NOT silently drop configured restrictions when config.json is corrupt
      corruptError = `Corrupt config.json (${err.message}). Policy enforcement is failing closed until repaired.`;
      return { ...DEFAULT_CONFIG };
    }
  }

  let state = loadConfig();

  function getConfig() {
    const out = {
      allowedDirectories: [...state.allowedDirectories],
      blockedCommands: [...state.blockedCommands],
      defaultShell: state.defaultShell,
      fileReadLineLimit: state.fileReadLineLimit,
      fileWriteLineLimit: state.fileWriteLineLimit,
    };
    if (corruptError) out._corruptError = corruptError;
    return out;
  }

  function setConfigValue(key, value) {
    if (typeof key !== 'string' || !hasOwn(VALIDATORS, key)) {
      throw new Error(`Invalid or disallowed config key: ${String(key)}. Allowed keys: ${Object.keys(VALIDATORS).join(', ')}`);
    }
    state[key] = VALIDATORS[key](value);
    corruptError = null;
    saveConfig(state);
    return getConfig();
  }

  function assertPathAllowed(targetPath) {
    if (corruptError) throw new Error(corruptError);
    if (!state.allowedDirectories || state.allowedDirectories.length === 0) return;
    if (typeof targetPath !== 'string' || !targetPath.trim()) {
      throw new Error('Path must be a non-empty string');
    }
    const isWin = process.platform === 'win32';
    const norm = (s) => (isWin ? s.toLowerCase() : s);
    const canonTarget = norm(resolveCanonicalPath(targetPath));

    for (const root of state.allowedDirectories) {
      const canonRoot = norm(resolveCanonicalPath(root));
      const rootWithSep = canonRoot.endsWith(path.sep) ? canonRoot : canonRoot + path.sep;
      if (canonTarget === canonRoot || canonTarget.startsWith(rootWithSep)) {
        return;
      }
    }
    throw new Error(`Access denied: path "${targetPath}" is outside allowedDirectories`);
  }

  function assertCommandAllowed(command) {
    if (corruptError) throw new Error(corruptError);
    if (!state.blockedCommands || state.blockedCommands.length === 0) return;
    const lower = String(command || '').toLowerCase();
    for (const blocked of state.blockedCommands) {
      if (blocked && lower.includes(blocked.toLowerCase())) {
        throw new Error(`Command blocked by policy (matched "${blocked}")`);
      }
    }
  }

  return {
    getConfig,
    setConfigValue,
    assertPathAllowed,
    assertCommandAllowed,
  };
}
