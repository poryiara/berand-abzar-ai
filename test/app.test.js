import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { buildConfig } from '../src/config.js';
import { MemoryStore } from '../src/store.js';
import { createBrain } from '../src/brain.js';
import { createProcessor } from '../src/processor.js';
import { createHandler } from '../src/app.js';
import { SITE_URL } from '../src/rules.js';

const APP_SECRET = 'test-app-secret';
const VERIFY_TOKEN = 'test-verify-token';

async function startTestServer(envOverrides = {}, { geminiHandler, igLogin = null } = {}) {
  const config = buildConfig({
    NODE_ENV: 'test',
    IG_APP_SECRET: APP_SECRET,
    IG_VERIFY_TOKEN: VERIFY_TOKEN,
    DEMO_ENABLED: 'true',
    PER_SENDER_LIMIT: '50',
    ...envOverrides,
  });
  const store = new MemoryStore();
  let aiCalls = 0;
  const gemini = {
    async generate() {
      aiCalls += 1;
      if (geminiHandler) return geminiHandler();
      return JSON.stringify({
        intent: 'price',
        should_reply: true,
        reply: `قیمت دریل‌ها به‌صورت به‌روز در سایت درج شده 🌹\n🌐 ${SITE_URL}`,
      });
    },
  };
  const brain = createBrain({ config, gemini, store });
  const sent = [];
  const sender = {
    sent,
    async send(id, text, opts = {}) {
      sent.push({ id, text, cta: opts.cta === true });
    },
  };
  const processor = createProcessor({ config, brain, store, sender });
  const handler = createHandler({ config, processor, store, awaitProcessing: true, igLogin });
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    base: `http://127.0.0.1:${port}`,
    sent,
    store,
    config,
    getAiCalls: () => aiCalls,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function sign(body, secret = APP_SECRET) {
  return 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
}

function webhookBody(mid, text, extra = {}) {
  return JSON.stringify({
    object: 'instagram',
    entry: [
      {
        id: '17841400001',
        time: Math.floor(Date.now() / 1000),
        messaging: [
          {
            sender: { id: 'cust1' },
            recipient: { id: '17841400001' },
            timestamp: Date.now(),
            message: { mid, text },
          },
        ],
      },
    ],
    ...extra,
  });
}

test('health endpoint responds with ok', async () => {
  const srv = await startTestServer();
  try {
    const res = await fetch(`${srv.base}/healthz`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true, service: 'berand-abzar-ai' });
  } finally {
    await srv.close();
  }
});

test('webhook verification GET checks the verify token', async () => {
  const srv = await startTestServer();
  try {
    const ok = await fetch(`${srv.base}/webhook?hub.mode=subscribe&hub.verify_token=${VERIFY_TOKEN}&hub.challenge=ch123`);
    assert.equal(ok.status, 200);
    assert.equal(await ok.text(), 'ch123');

    const bad = await fetch(`${srv.base}/webhook?hub.mode=subscribe&hub.verify_token=nope&hub.challenge=ch123`);
    assert.equal(bad.status, 403);

    const noToken = await fetch(`${srv.base}/webhook?hub.mode=subscribe&hub.challenge=ch123`);
    assert.equal(noToken.status, 403);
  } finally {
    await srv.close();
  }
});

test('webhook POST rejects missing or invalid signatures', async () => {
  const srv = await startTestServer();
  try {
    const body = webhookBody('m1', 'سلام');
    const missing = await fetch(`${srv.base}/webhook`, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
    assert.equal(missing.status, 401);

    const invalid = await fetch(`${srv.base}/webhook`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-hub-signature-256': sign(body, 'wrong-secret') },
      body,
    });
    assert.equal(invalid.status, 401);
    assert.equal(srv.sent.length, 0);
    assert.equal(srv.getAiCalls(), 0);
  } finally {
    await srv.close();
  }
});

test('signed webhook answers a price question and dedupes retries', async () => {
  const srv = await startTestServer();
  try {
    const body = webhookBody('mid-1', 'سلام، قیمت دریل چقدره؟');
    const headers = { 'content-type': 'application/json', 'x-hub-signature-256': sign(body) };

    const res = await fetch(`${srv.base}/webhook`, { method: 'POST', headers, body });
    assert.equal(res.status, 200);
    assert.equal(await res.text(), 'EVENT_RECEIVED');

    assert.equal(srv.sent.length, 1);
    assert.equal(srv.sent[0].id, 'cust1');
    assert.equal(srv.sent[0].cta, true);
    assert.ok(!srv.sent[0].text.includes(SITE_URL));
    assert.ok(srv.sent[0].text.includes('قیمت دریل‌ها'));
    assert.equal(srv.getAiCalls(), 1);

    // Meta retries the same event -> must be ignored
    const retry = await fetch(`${srv.base}/webhook`, { method: 'POST', headers, body });
    assert.equal(retry.status, 200);
    assert.equal(srv.sent.length, 1);
    assert.equal(srv.getAiCalls(), 1);
  } finally {
    await srv.close();
  }
});

test('acknowledgement-only DMs are not answered', async () => {
  const srv = await startTestServer();
  try {
    const body = webhookBody('mid-ack', 'مرسی');
    const res = await fetch(`${srv.base}/webhook`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-hub-signature-256': sign(body) },
      body,
    });
    assert.equal(res.status, 200);
    assert.equal(srv.sent.length, 0);
    assert.equal(srv.getAiCalls(), 0);
  } finally {
    await srv.close();
  }
});

test('webhook rejects unsigned requests when no app secret is configured', async () => {
  const srv = await startTestServer({ IG_APP_SECRET: '' });
  try {
    const body = webhookBody('mid-2', 'سلام');
    const res = await fetch(`${srv.base}/webhook`, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
    assert.equal(res.status, 503);
    assert.equal(srv.sent.length, 0);
  } finally {
    await srv.close();
  }
});

test('webhook payload larger than 1MB is rejected', async () => {
  const srv = await startTestServer();
  try {
    const big = 'x'.repeat(1_100_000);
    const res = await fetch(`${srv.base}/webhook`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-hub-signature-256': sign(big) },
      body: big,
    });
    assert.equal(res.status, 413);
  } finally {
    await srv.close();
  }
});

test('method not allowed on webhook', async () => {
  const srv = await startTestServer();
  try {
    const res = await fetch(`${srv.base}/webhook`, { method: 'DELETE' });
    assert.equal(res.status, 405);
  } finally {
    await srv.close();
  }
});

test('demo page and chat API work locally without touching Instagram', async () => {
  const srv = await startTestServer();
  try {
    const page = await fetch(`${srv.base}/`);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.ok(html.includes('دستیار هوشمند'));
    assert.ok(page.headers.get('content-security-policy').includes("default-src 'self'"));

    const logo = await fetch(`${srv.base}/logo.jpg`);
    assert.equal(logo.status, 200);
    assert.equal(logo.headers.get('content-type'), 'image/jpeg');

    const res = await fetch(`${srv.base}/api/demo`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: srv.base },
      body: JSON.stringify({ message: 'قیمت دریل چقدره؟' }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(!data.reply.includes(SITE_URL));
    assert.equal(data.intent, 'price');
    assert.equal(data.cta, true);
    assert.deepEqual(data.button, { title: 'مشاهده محصولات', url: SITE_URL });
    assert.equal(srv.sent.length, 0); // demo never sends Instagram DMs
    assert.ok(html.includes('cta')); // page renders the CTA button from data.cta
  } finally {
    await srv.close();
  }
});

test('demo API rejects cross-origin calls and empty messages', async () => {
  const srv = await startTestServer();
  try {
    const cross = await fetch(`${srv.base}/api/demo`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
      body: JSON.stringify({ message: 'سلام' }),
    });
    assert.equal(cross.status, 403);

    const empty = await fetch(`${srv.base}/api/demo`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: '   ' }),
    });
    assert.equal(empty.status, 400);
  } finally {
    await srv.close();
  }
});

test('demo is disabled by default and not served when DEMO_ENABLED is not set', async () => {
  const srv = await startTestServer({ DEMO_ENABLED: 'false' });
  try {
    const page = await fetch(`${srv.base}/`);
    assert.equal(page.status, 200);
    const data = await page.json();
    assert.equal(data.demo, 'disabled');

    const res = await fetch(`${srv.base}/api/demo`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: 'سلام' }),
    });
    assert.equal(res.status, 404);
  } finally {
    await srv.close();
  }
});

test('bridge endpoint requires the bridge token and returns reply + button info', async () => {
  const token = 'bridge-test-token-0123456789abcdef';
  const srv = await startTestServer({ BRIDGE_ENABLED: 'true', BRIDGE_TOKEN: token });
  try {
    const payload = JSON.stringify({ mid: 'ig-mid-1', senderId: 'ig-user-1', text: 'قیمت دریل چقدره؟' });

    const noToken = await fetch(`${srv.base}/api/bridge/incoming`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: payload,
    });
    assert.equal(noToken.status, 401);

    const wrongToken = await fetch(`${srv.base}/api/bridge/incoming`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bridge-token': 'wrong' },
      body: payload,
    });
    assert.equal(wrongToken.status, 401);

    const bad = await fetch(`${srv.base}/api/bridge/incoming`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bridge-token': token },
      body: JSON.stringify({ mid: 'ig-mid-bad' }),
    });
    assert.equal(bad.status, 400);

    const ok = await fetch(`${srv.base}/api/bridge/incoming`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bridge-token': token },
      body: payload,
    });
    assert.equal(ok.status, 200);
    const data = await ok.json();
    assert.equal(data.intent, 'price');
    assert.equal(data.cta, true);
    assert.deepEqual(data.button, { title: 'مشاهده محصولات', url: SITE_URL });
    assert.ok(!data.reply.includes(SITE_URL));
    assert.equal(srv.sent.length, 0); // the bridge sends the DM itself

    // Replayed bridge event (same mid) is ignored
    const replay = await fetch(`${srv.base}/api/bridge/incoming`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bridge-token': token },
      body: payload,
    });
    assert.equal(replay.status, 200);
    const replayData = await replay.json();
    assert.equal(replayData.reply, null);
    assert.equal(replayData.reason, 'duplicate');
  } finally {
    await srv.close();
  }
});

test('bridge endpoint stays off without a strong token or when disabled', async () => {
  for (const env of [
    { BRIDGE_ENABLED: 'false', BRIDGE_TOKEN: 'bridge-test-token-0123456789abcdef' },
    { BRIDGE_ENABLED: 'true', BRIDGE_TOKEN: '' },
    { BRIDGE_ENABLED: 'true', BRIDGE_TOKEN: 'too-short' },
  ]) {
    const srv = await startTestServer(env);
    try {
      const res = await fetch(`${srv.base}/api/bridge/incoming`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-bridge-token': env.BRIDGE_TOKEN || 'x' },
        body: JSON.stringify({ mid: 'm', senderId: 's', text: 'سلام' }),
      });
      assert.equal(res.status, 404, JSON.stringify(env));
    } finally {
      await srv.close();
    }
  }
});

test('local Instagram login page and API drive the login manager', async () => {
  const calls = [];
  const fakeManager = {
    async start({ username, password, code }) {
      calls.push({ op: 'start', username, password, code });
      if (code === '111111') return { ok: true, username };
      return { ok: false, need_code: true, message: 'کد تایید را وارد کن.' };
    },
    async submitCode(code) {
      calls.push({ op: 'code', code });
      if (code === '123456') return { ok: true, username: 'Poryia_r' };
      return { ok: false, error: 'bad_code', message: 'کد درست نیست.' };
    },
    status: () => ({ session: true, username: 'Poryia_r', pending: false }),
  };
  const srv = await startTestServer({}, { igLogin: fakeManager });
  try {
    const page = await fetch(`${srv.base}/ig-login`);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.ok(html.includes('ورود ربات به اینستاگرام'));
    assert.ok((page.headers.get('content-security-policy') || '').includes("default-src 'self'"));

    const status = await fetch(`${srv.base}/api/ig/status`);
    assert.equal(status.status, 200);
    assert.deepEqual(await status.json(), { session: true, username: 'Poryia_r', pending: false });

    const bad = await fetch(`${srv.base}/api/ig/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'bad name', password: 'x' }),
    });
    assert.equal(bad.status, 400);
    assert.equal(calls.length, 0);

    const first = await fetch(`${srv.base}/api/ig/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'Poryia_r', password: 'secret-pass' }),
    });
    assert.equal(first.status, 200);
    const firstData = await first.json();
    assert.equal(firstData.need_code, true);
    assert.deepEqual(calls[0], { op: 'start', username: 'Poryia_r', password: 'secret-pass', code: '' });

    const badCode = await fetch(`${srv.base}/api/ig/login/code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: 'abc' }),
    });
    assert.equal(badCode.status, 400);

    const okCode = await fetch(`${srv.base}/api/ig/login/code`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: '123456' }),
    });
    assert.equal(okCode.status, 200);
    assert.deepEqual(await okCode.json(), { ok: true, username: 'Poryia_r' });
  } finally {
    await srv.close();
  }
});

test('Instagram login API is unavailable without a manager and blocked from foreign origins', async () => {
  const srv = await startTestServer();
  try {
    const res = await fetch(`${srv.base}/api/ig/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'Poryia_r', password: 'x' }),
    });
    assert.equal(res.status, 503);

    const srv2 = await startTestServer({}, {
      igLogin: { start: async () => ({ ok: true }), submitCode: async () => ({ ok: true }), status: () => ({}) },
    });
    try {
      const csrf = await fetch(`${srv2.base}/api/ig/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
        body: JSON.stringify({ username: 'Poryia_r', password: 'x' }),
      });
      assert.equal(csrf.status, 403);
    } finally {
      await srv2.close();
    }
  } finally {
    await srv.close();
  }
});

test('demo API requires the demo key when DEMO_KEY is configured', async () => {
  const srv = await startTestServer({ DEMO_KEY: 'secret-demo-key' });
  try {
    const noKey = await fetch(`${srv.base}/api/demo`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: 'سلام' }),
    });
    assert.equal(noKey.status, 401);

    const withKey = await fetch(`${srv.base}/api/demo`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-demo-key': 'secret-demo-key' },
      body: JSON.stringify({ message: 'قیمت دریل چقدره؟' }),
    });
    assert.equal(withKey.status, 200);
  } finally {
    await srv.close();
  }
});
