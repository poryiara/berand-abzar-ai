import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PROJECT_ROOT } from './config.js';
import { extractEvents, verifySignature } from './instagram.js';
import { SITE_BUTTON } from './rules.js';
import { silentLogger } from './log.js';

const MAX_WEBHOOK_BYTES = 1_000_000;
const MAX_DEMO_BYTES = 16 * 1024;
const MAX_BRIDGE_BYTES = 32 * 1024;

function safeEqual(a, b) {
  const sa = String(a ?? '');
  const sb = String(b ?? '');
  if (sa.length !== sb.length) {
    // still compare digests to keep timing flat
    crypto.createHash('sha256').update(sa).digest();
    crypto.createHash('sha256').update(sb).digest();
    return false;
  }
  const ha = crypto.createHash('sha256').update(sa).digest();
  const hb = crypto.createHash('sha256').update(sb).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function isLoopback(address) {
  return address === '127.0.0.1' || address === '::1' || address === '::ffff:127.0.0.1';
}

function baseHeaders(extra = {}) {
  return {
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'cache-control': 'no-store',
    ...extra,
  };
}

function sendJson(res, status, body, extra = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, baseHeaders({
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    ...extra,
  }));
  res.end(payload);
}

function sendText(res, status, text, extra = {}) {
  res.writeHead(status, baseHeaders({
    'content-type': 'text/plain; charset=utf-8',
    'content-length': Buffer.byteLength(text),
    ...extra,
  }));
  res.end(text);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let finished = false;
    const fail = (err) => {
      if (finished) return;
      finished = true;
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.on('error', () => {}); // swallow late socket errors after rejecting
      req.resume(); // drain the rest without buffering
      reject(err);
    };
    const onData = (chunk) => {
      size += chunk.length;
      if (size > limit) {
        fail(Object.assign(new Error('payload_too_large'), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => {
      if (finished) return;
      finished = true;
      resolve(Buffer.concat(chunks));
    };
    const onError = (err) => fail(err);
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
  });
}

const staticTypes = {
  'index.html': ['text/html; charset=utf-8', true],
  'ig-login.html': ['text/html; charset=utf-8', true],
  'logo.jpg': ['image/jpeg', false],
};

/** Shape the reply of an externally-sent message (demo page / local bridge). */
function replyPayload(result) {
  const replied = result?.action === 'replied';
  const cta = replied && result.cta === true;
  return {
    reply: replied ? result.reply : null,
    intent: result?.intent || null,
    source: result?.source || null,
    reason: replied ? null : result?.reason || result?.action || null,
    cta,
    button: cta ? { ...SITE_BUTTON } : null,
  };
}

/**
 * Builds the HTTP request handler.
 * Routes:
 *   GET  /healthz   health probe
 *   GET  /webhook   Meta webhook verification
 *   POST /webhook   Instagram events (HMAC verified)
 *   GET  /          demo chat page (only when DEMO_ENABLED=true)
 *   POST /api/demo  demo chat API (only when DEMO_ENABLED=true, loopback by default)
 *   GET  /ig-login  simple Instagram login form (only when DEMO_ENABLED=true, loopback)
 *   POST /api/ig/login       start local Instagram login (username/password)
 *   POST /api/ig/login/code  submit the 2FA code for a pending login
 *   GET  /api/ig/status      whether a saved session exists (no secrets returned)
 *   POST /api/bridge/incoming  local Instagram bridge (BRIDGE_ENABLED + BRIDGE_TOKEN)
 */
export function createHandler({
  config,
  processor,
  store,
  log = silentLogger,
  awaitProcessing = false,
  publicDir = path.join(PROJECT_ROOT, 'public'),
  igLogin = null,
}) {
  let warnedUnsigned = false;

  async function handleWebhookGet(url, res) {
    const mode = url.searchParams.get('hub.mode');
    const token = url.searchParams.get('hub.verify_token');
    const challenge = url.searchParams.get('hub.challenge') || '';
    if (
      mode === 'subscribe' &&
      config.igVerifyToken &&
      token &&
      safeEqual(token, config.igVerifyToken)
    ) {
      sendText(res, 200, challenge);
      return;
    }
    sendText(res, 403, 'forbidden');
  }

  async function handleWebhookPost(req, res) {
    let raw;
    try {
      raw = await readBody(req, MAX_WEBHOOK_BYTES);
    } catch (err) {
      if (err.statusCode === 413) return sendJson(res, 413, { error: 'payload_too_large' });
      return sendJson(res, 400, { error: 'bad_request' });
    }

    const signature = req.headers['x-hub-signature-256'];
    if (config.igAppSecret) {
      if (!verifySignature({ rawBody: raw, signatureHeader: signature, appSecret: config.igAppSecret })) {
        log.warn('webhook rejected: bad signature');
        return sendJson(res, 401, { error: 'invalid_signature' });
      }
    } else if (config.allowUnsignedWebhooks && !config.isProduction) {
      if (!warnedUnsigned) {
        warnedUnsigned = true;
        log.warn('IG_APP_SECRET is empty: accepting unsigned webhooks (development only)');
      }
    } else {
      log.error('webhook rejected: IG_APP_SECRET is not configured');
      return sendJson(res, 503, { error: 'webhook_not_configured' });
    }

    let payload;
    try {
      payload = JSON.parse(raw.toString('utf8'));
    } catch {
      return sendJson(res, 400, { error: 'invalid_json' });
    }

    const events = extractEvents(payload, {
      now: Date.now(),
      maxAgeSec: config.maxMessageAgeSec,
      accountId: config.igAccountId,
    });

    const runEvents = async () => {
      for (const evt of events) {
        try {
          await processor.processEvent(evt);
        } catch (err) {
          log.error('event processing failed', { err: err.message });
        }
      }
    };

    // Acknowledge immediately (Meta expects a fast 200), then process.
    // `awaitProcessing` is only used by tests.
    if (awaitProcessing) {
      await runEvents();
      return sendText(res, 200, 'EVENT_RECEIVED');
    }
    sendText(res, 200, 'EVENT_RECEIVED');
    void runEvents();
  }

  function serveDemoFile(name, req, res) {
    const meta = staticTypes[name];
    if (!meta) return false;
    let buf;
    try {
      buf = fs.readFileSync(path.join(publicDir, name));
    } catch {
      return false;
    }
    const headers = baseHeaders({
      'content-type': meta[0],
      'content-length': buf.length,
    });
    if (name === 'index.html' || name === 'ig-login.html') {
      headers['content-security-policy'] =
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
      headers['x-frame-options'] = 'DENY';
      headers['permissions-policy'] = 'camera=(), microphone=(), geolocation=()';
    }
    res.writeHead(200, headers);
    res.end(buf);
    return true;
  }

  /** Local-only guard shared by the demo and Instagram-login pages. */
  function guardLocal(req, res, limitKey, limitCount, windowMs) {
    if (!config.demoAllowRemote && !isLoopback(req.socket.remoteAddress)) {
      sendJson(res, 403, { error: 'forbidden' });
      return false;
    }
    const origin = req.headers.origin;
    if (origin) {
      const host = req.headers.host || '';
      const allowed = [`http://${host}`, `https://${host}`];
      if (!allowed.includes(origin)) {
        sendJson(res, 403, { error: 'forbidden_origin' });
        return false;
      }
    }
    if (config.demoKey && !safeEqual(req.headers['x-demo-key'] || '', config.demoKey)) {
      sendJson(res, 401, { error: 'unauthorized' });
      return false;
    }
    const ip = String(req.socket.remoteAddress || 'local');
    const ipLimit = store.rateLimit(`${limitKey}:${ip}`, limitCount, windowMs);
    if (!ipLimit.allowed) {
      sendJson(res, 429, { error: 'rate_limited' });
      return false;
    }
    return true;
  }

  async function readJsonBody(req, res, limit) {
    let raw;
    try {
      raw = await readBody(req, limit);
    } catch (err) {
      if (err.statusCode === 413) sendJson(res, 413, { error: 'payload_too_large' });
      else sendJson(res, 400, { error: 'bad_request' });
      return null;
    }
    try {
      const parsed = JSON.parse(raw.toString('utf8') || '{}');
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return null;
    }
  }

  /** Step 1: start a local Instagram login (username/password -> maybe needs 2FA code). */
  async function handleIgLogin(req, res) {
    if (!guardLocal(req, res, 'iglogin', 20, 300_000)) return;
    if (!igLogin) {
      return sendJson(res, 503, {
        ok: false,
        error: 'login_unavailable',
        message: 'سرویس ورود محلی در دسترس نیست.',
      });
    }
    const body = await readJsonBody(req, res, 8192);
    if (!body) return;
    const username = typeof body.username === 'string' ? body.username.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const code = typeof body.code === 'string' ? body.code.trim() : '';
    if (!/^[A-Za-z0-9._]{1,60}$/.test(username) || password.length < 1 || password.length > 200) {
      return sendJson(res, 400, {
        ok: false,
        error: 'invalid_input',
        message: 'یوزرنیم یا پسورد معتبر نیست.',
      });
    }
    if (code && !/^\d{6,8}$/.test(code)) {
      return sendJson(res, 400, { ok: false, error: 'invalid_code', message: 'کد تایید باید ۶ تا ۸ رقم باشد.' });
    }
    const result = await igLogin.start({ username, password, code });
    log.info('ig login attempt finished', {
      username: username.slice(0, 2) + '***',
      ok: result.ok === true,
      needCode: result.need_code === true,
      error: result.error || null,
    });
    return sendJson(res, 200, result);
  }

  /** Step 2: deliver the 2FA code to the pending local login. */
  async function handleIgLoginCode(req, res) {
    if (!guardLocal(req, res, 'iglogin', 20, 300_000)) return;
    if (!igLogin) {
      return sendJson(res, 503, {
        ok: false,
        error: 'login_unavailable',
        message: 'سرویس ورود محلی در دسترس نیست.',
      });
    }
    const body = await readJsonBody(req, res, 4096);
    if (!body) return;
    const code = typeof body.code === 'string' ? body.code.trim() : '';
    if (!/^\d{6,8}$/.test(code)) {
      return sendJson(res, 400, { ok: false, error: 'invalid_code', message: 'کد تایید باید ۶ تا ۸ رقم باشد.' });
    }
    const result = await igLogin.submitCode(code);
    log.info('ig login code step finished', { ok: result.ok === true, error: result.error || null });
    return sendJson(res, 200, result);
  }

  function handleIgStatus(req, res) {
    if (!guardLocal(req, res, 'igstatus', 60, 60_000)) return;
    const status = igLogin ? igLogin.status() : { session: false, username: null, pending: false };
    return sendJson(res, 200, status);
  }

  async function handleDemoMessage(req, res) {
    // Loopback-only by default.
    if (!config.demoAllowRemote && !isLoopback(req.socket.remoteAddress)) {
      return sendJson(res, 403, { error: 'forbidden' });
    }
    // Block cross-origin browser calls.
    const origin = req.headers.origin;
    if (origin) {
      const host = req.headers.host || '';
      const allowed = [`http://${host}`, `https://${host}`];
      if (!allowed.includes(origin)) return sendJson(res, 403, { error: 'forbidden_origin' });
    }
    if (config.demoKey && !safeEqual(req.headers['x-demo-key'] || '', config.demoKey)) {
      return sendJson(res, 401, { error: 'unauthorized' });
    }

    const ip = String(req.socket.remoteAddress || 'local');
    const ipLimit = store.rateLimit(`demo-ip:${ip}`, 15, 60_000);
    if (!ipLimit.allowed) return sendJson(res, 429, { error: 'rate_limited' });

    let raw;
    try {
      raw = await readBody(req, MAX_DEMO_BYTES);
    } catch (err) {
      if (err.statusCode === 413) return sendJson(res, 413, { error: 'payload_too_large' });
      return sendJson(res, 400, { error: 'bad_request' });
    }

    let body;
    try {
      body = JSON.parse(raw.toString('utf8') || '{}');
    } catch {
      return sendJson(res, 400, { error: 'invalid_json' });
    }
    const message = typeof body.message === 'string' ? body.message.trim().slice(0, 1000) : '';
    if (!message) return sendJson(res, 400, { error: 'empty_message' });

    const result = await processor.processEvent(
      { mid: `demo_${crypto.randomUUID()}`, senderId: `demo:${ip}`, text: message },
      { sender: { send: async () => ({ dryRun: true }) } },
    );
    return sendJson(res, 200, replyPayload(result));
  }

  /**
   * Local bridge (unofficial Instagram login): the Python bridge posts customer DMs here
   * and sends the returned reply itself. Requires BRIDGE_TOKEN (>=24 chars) and loopback.
   */
  async function handleBridgeIncoming(req, res) {
    if (!config.bridgeAllowRemote && !isLoopback(req.socket.remoteAddress)) {
      return sendJson(res, 403, { error: 'forbidden' });
    }
    if (!safeEqual(req.headers['x-bridge-token'] || '', config.bridgeToken)) {
      return sendJson(res, 401, { error: 'unauthorized' });
    }
    const ip = String(req.socket.remoteAddress || 'local');
    const ipLimit = store.rateLimit(`bridge-ip:${ip}`, 300, 60_000);
    if (!ipLimit.allowed) return sendJson(res, 429, { error: 'rate_limited' });

    let raw;
    try {
      raw = await readBody(req, MAX_BRIDGE_BYTES);
    } catch (err) {
      if (err.statusCode === 413) return sendJson(res, 413, { error: 'payload_too_large' });
      return sendJson(res, 400, { error: 'bad_request' });
    }

    let body;
    try {
      body = JSON.parse(raw.toString('utf8') || '{}');
    } catch {
      return sendJson(res, 400, { error: 'invalid_json' });
    }
    const mid = typeof body.mid === 'string' ? body.mid.trim().slice(0, 200) : '';
    const senderId = typeof body.senderId === 'string' ? body.senderId.trim().slice(0, 100) : '';
    const text = typeof body.text === 'string' ? body.text.trim().slice(0, 1500) : '';
    if (!mid || !senderId || !text) return sendJson(res, 400, { error: 'invalid_event' });

    const result = await processor.processEvent(
      { mid, senderId, text },
      { sender: { send: async () => ({ dryRun: true }) } },
    );
    return sendJson(res, 200, replyPayload(result));
  }

  return async function handler(req, res) {
    let url;
    try {
      url = new URL(req.url, 'http://localhost');
    } catch {
      return sendJson(res, 400, { error: 'bad_request' });
    }
    const method = req.method || 'GET';

    try {
      if (url.pathname === '/healthz') {
        if (method !== 'GET' && method !== 'HEAD') return sendJson(res, 405, { error: 'method_not_allowed' });
        return sendJson(res, 200, { ok: true, service: 'berand-abzar-ai' });
      }

      if (url.pathname === '/webhook') {
        if (method === 'GET') return await handleWebhookGet(url, res);
        if (method === 'POST') return await handleWebhookPost(req, res);
        return sendJson(res, 405, { error: 'method_not_allowed' });
      }

      if (url.pathname === '/api/bridge/incoming') {
        if (!config.bridgeEnabled || !config.bridgeToken) return sendJson(res, 404, { error: 'not_found' });
        if (method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' });
        return await handleBridgeIncoming(req, res);
      }

      if (config.demoEnabled) {
        if ((method === 'GET' || method === 'HEAD') && (url.pathname === '/' || url.pathname === '/index.html')) {
          if (serveDemoFile('index.html', req, res)) return;
        }
        if ((method === 'GET' || method === 'HEAD') && url.pathname === '/logo.jpg') {
          if (serveDemoFile('logo.jpg', req, res)) return;
        }
        if ((method === 'GET' || method === 'HEAD') && (url.pathname === '/ig-login' || url.pathname === '/ig-login.html')) {
          if (!config.demoAllowRemote && !isLoopback(req.socket.remoteAddress)) {
            return sendJson(res, 403, { error: 'forbidden' });
          }
          if (serveDemoFile('ig-login.html', req, res)) return;
        }
        if (url.pathname === '/api/ig/status') {
          if (method !== 'GET') return sendJson(res, 405, { error: 'method_not_allowed' });
          return handleIgStatus(req, res);
        }
        if (url.pathname === '/api/ig/login') {
          if (method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' });
          return await handleIgLogin(req, res);
        }
        if (url.pathname === '/api/ig/login/code') {
          if (method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' });
          return await handleIgLoginCode(req, res);
        }
        if (url.pathname === '/api/demo') {
          if (method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' });
          return await handleDemoMessage(req, res);
        }
      } else if ((method === 'GET' || method === 'HEAD') && url.pathname === '/') {
        return sendJson(res, 200, { service: 'berand-abzar-ai', demo: 'disabled' });
      }

      return sendJson(res, 404, { error: 'not_found' });
    } catch (err) {
      log.error('request failed', { err: err.message, path: url.pathname });
      if (!res.headersSent) sendJson(res, 500, { error: 'internal_error' });
      else res.end();
    }
  };
}
