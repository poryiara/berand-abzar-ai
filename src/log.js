const SECRET_PATTERNS = [
  /\bAQ\.[A-Za-z0-9._-]{10,}/g,
  /\bghp_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAIza[0-9A-Za-z_-]{20,}/g,
  /Bearer\s+[A-Za-z0-9._~+/=-]{10,}/gi,
];

/** Remove anything that looks like an API key / token from a log line. */
export function redact(value) {
  let s = String(value ?? '');
  for (const re of SECRET_PATTERNS) s = s.replace(re, '[REDACTED]');
  return s;
}

/** Keep only the last 4 characters of an id for logs. */
export function maskId(id) {
  const s = String(id ?? '');
  if (s.length <= 4) return '***';
  return `***${s.slice(-4)}`;
}

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };

export function createLogger({ level = 'info', sink = console.log, name = 'app' } = {}) {
  const threshold = LEVELS[level] ?? LEVELS.info;
  const emit = (lvl, msg, fields = {}) => {
    if (LEVELS[lvl] < threshold) return;
    const entry = { ts: new Date().toISOString(), level: lvl, logger: name, msg: String(msg ?? '') };
    for (const [k, v] of Object.entries(fields || {})) {
      if (v === undefined) continue;
      entry[k] = v instanceof Error ? v.message : v;
    }
    let line;
    try {
      line = redact(JSON.stringify(entry));
    } catch {
      line = redact(JSON.stringify({ ts: entry.ts, level: lvl, logger: name, msg: entry.msg }));
    }
    sink(line);
  };
  return {
    debug: (msg, fields) => emit('debug', msg, fields),
    info: (msg, fields) => emit('info', msg, fields),
    warn: (msg, fields) => emit('warn', msg, fields),
    error: (msg, fields) => emit('error', msg, fields),
  };
}

export const silentLogger = {
  debug() {},
  info() {},
  warn() {},
  error() {},
};
