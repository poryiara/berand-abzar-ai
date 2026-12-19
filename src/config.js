import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Minimal .env loader (no dependencies). Existing process.env values win.
 */
export function loadEnvFile(file = path.join(PROJECT_ROOT, '.env')) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch {
    return false;
  }
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 1) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = trimmed.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = value;
  }
  return true;
}

function toInt(value, fallback) {
  const n = Number.parseInt(value ?? '', 10);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function toBool(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).trim().toLowerCase());
}

export function buildConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  const bridgeToken = (env.BRIDGE_TOKEN || '').trim();
  const bridgeRequested = toBool(env.BRIDGE_ENABLED, false);
  return {
    nodeEnv,
    isProduction: nodeEnv === 'production',
    host: env.HOST || '127.0.0.1',
    port: toInt(env.PORT, 3000),

    // AI
    geminiApiKey: (env.GEMINI_API_KEY || '').trim(),
    geminiModel: (env.GEMINI_MODEL || 'gemini-3.5-flash-lite').trim(),
    geminiTimeoutMs: toInt(env.GEMINI_TIMEOUT_MS, 12000),
    dailyAiLimit: toInt(env.DAILY_AI_LIMIT, 400),

    // Instagram / Meta
    igVerifyToken: env.IG_VERIFY_TOKEN || '',
    igAppSecret: env.IG_APP_SECRET || env.META_APP_SECRET || '',
    igAccessToken: env.IG_ACCESS_TOKEN || '',
    igAccountId: env.IG_ACCOUNT_ID || '',
    igApiBase: (env.IG_API_BASE || 'https://graph.instagram.com').replace(/\/+$/, ''),
    igApiVersion: env.IG_API_VERSION || 'v27.0',
    igSendEnabled: toBool(env.IG_SEND_ENABLED, true),
    allowUnsignedWebhooks: toBool(env.ALLOW_UNSIGNED_WEBHOOKS, false),
    maxMessageAgeSec: toInt(env.MAX_MESSAGE_AGE_SEC, 300),
    greetingCooldownMin: toInt(env.GREETING_COOLDOWN_MIN, 15),
    perSenderLimit: toInt(env.PER_SENDER_LIMIT, 8),
    perSenderWindowSec: toInt(env.PER_SENDER_WINDOW_SEC, 600),

    // Local demo
    demoEnabled: toBool(env.DEMO_ENABLED, false),
    demoKey: env.DEMO_KEY || '',
    demoAllowRemote: toBool(env.DEMO_ALLOW_REMOTE, false),

    // Local Instagram bridge (instagrapi) — the bridge posts incoming DMs here
    bridgeRequested,
    bridgeToken,
    bridgeEnabled: bridgeRequested && bridgeToken.length >= 24,
    bridgeAllowRemote: toBool(env.BRIDGE_ALLOW_REMOTE, false),

    logLevel: env.LOG_LEVEL || 'info',
  };
}
