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
 *   POST /api/bridge/incoming  local Instagram bridge (BRIDGE_ENABLED + BRIDGE_TOKEN)
 */
export function createHandler({
  config,
  processor,
  store,
  log = silentLogger,
  awaitProcessing = false,
  publicDir = path.join(PROJECT_ROOT, 'public'),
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
    if (name === 'index.html') {
      headers['content-security-policy'] =
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
      headers['x-frame-options'] = 'DENY';
      headers['permissions-policy'] = 'camera=(), microphone=(), geolocation=()';
    }
    res.writeHead(200, headers);
    res.end(buf);
    return true;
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
