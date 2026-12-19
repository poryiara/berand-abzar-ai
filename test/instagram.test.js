import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { extractEvents, verifySignature } from '../src/instagram.js';
import { buildOutgoingMessage, createInstagramSender } from '../src/instagram.js';
import { buildConfig } from '../src/config.js';
import { SITE_URL } from '../src/rules.js';

const SECRET = 'test-app-secret';

function sign(body, secret = SECRET) {
  return 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
}

test('verifySignature accepts only a valid HMAC for the raw body', () => {
  const body = Buffer.from('{"object":"instagram"}');
  const header = sign(body);
  assert.equal(verifySignature({ rawBody: body, signatureHeader: header, appSecret: SECRET }), true);
  assert.equal(verifySignature({ rawBody: Buffer.from('{"object":"instagram","x":1}'), signatureHeader: header, appSecret: SECRET }), false);
  assert.equal(verifySignature({ rawBody: body, signatureHeader: header, appSecret: 'wrong' }), false);
  assert.equal(verifySignature({ rawBody: body, signatureHeader: 'sha256=abc', appSecret: SECRET }), false);
  assert.equal(verifySignature({ rawBody: body, signatureHeader: header, appSecret: '' }), false);
  assert.equal(verifySignature({ rawBody: body, signatureHeader: undefined, appSecret: SECRET }), false);
  assert.equal(verifySignature({ rawBody: body, signatureHeader: sign(body, 'other'), appSecret: SECRET }), false);
});

function messagingPayload(messages, overrides = {}) {
  return {
    object: 'instagram',
    entry: [{ id: '17841400001', time: Math.floor(Date.now() / 1000), messaging: messages, ...overrides }],
  };
}

test('extractEvents parses entry[].messaging and ignores echoes/reads/attachment/stale', () => {
  const now = 1_800_000_000_000;
  const payload = {
    object: 'instagram',
    entry: [
      {
        id: '17841400001',
        messaging: [
          { sender: { id: 'cust1' }, recipient: { id: '17841400001' }, timestamp: now - 1000, message: { mid: 'm1', text: 'سلام، قیمت دریل؟' } },
          { sender: { id: '17841400001' }, recipient: { id: 'cust1' }, timestamp: now - 1000, message: { mid: 'm2', text: 'echo', is_echo: true } },
          { sender: { id: 'cust1' }, recipient: { id: '17841400001' }, timestamp: now - 1000, read: { watermark: now } },
          { sender: { id: 'cust1' }, recipient: { id: '17841400001' }, timestamp: now - 1000, message: { mid: 'm3', attachments: [{ type: 'image' }] } },
          { sender: { id: 'cust2' }, recipient: { id: '17841400001' }, timestamp: now - 10 * 60 * 1000, message: { mid: 'm4', text: 'قدیمی' } },
          { sender: { id: 'cust3' }, recipient: { id: '17841400001' }, timestamp: now + 60 * 60 * 1000, message: { mid: 'm5', text: 'آینده' } },
          { sender: { id: 'cust4' }, recipient: { id: 'other-account' }, timestamp: now - 1000, message: { mid: 'm6', text: 'حساب دیگر' } },
          { sender: { id: 'cust5' }, recipient: { id: '17841400001' }, timestamp: now - 500, reaction: { mid: 'm1', emoji: '❤️' } },
          { sender: { id: 'cust6' }, recipient: { id: '17841400001' }, timestamp: Math.floor(now / 1000) - 2, message: { mid: 'm7', text: 'seconds timestamp' } },
        ],
      },
    ],
  };

  const events = extractEvents(payload, { now, maxAgeSec: 300, accountId: '17841400001' });
  assert.deepEqual(events.map((e) => e.mid), ['m1', 'm7']);
  assert.equal(events[0].senderId, 'cust1');
  assert.equal(events[0].text, 'سلام، قیمت دریل؟');
  assert.equal(events[1].timestamp, (Math.floor(now / 1000) - 2) * 1000);
});

test('extractEvents parses changes[field=messages] payload shape', () => {
  const now = 1_800_000_000_000;
  const payload = {
    object: 'instagram',
    entry: [
      {
        id: '17841400001',
        changes: [
          {
            field: 'messages',
            value: {
              sender: { id: 'cust9' },
              recipient: { id: '17841400001' },
              timestamp: now - 1000,
              message: { mid: 'chg1', text: 'ساعت کاریتون چنده؟' },
            },
          },
          { field: 'comments', value: { id: 'comment1', text: 'سلام' } },
        ],
      },
    ],
  };
  const events = extractEvents(payload, { now, maxAgeSec: 300, accountId: '17841400001' });
  assert.equal(events.length, 1);
  assert.equal(events[0].mid, 'chg1');
  assert.equal(events[0].text, 'ساعت کاریتون چنده؟');
});

test('extractEvents handles postback quick replies and rejects other objects', () => {
  const now = 1_800_000_000_000;
  const payload = messagingPayload([
    { sender: { id: 'cust1' }, recipient: { id: '17841400001' }, timestamp: now, postback: { title: 'قیمت محصولات', payload: 'PRICE' } },
  ]);
  const events = extractEvents(payload, { now, maxAgeSec: 300 });
  assert.equal(events.length, 1);
  assert.equal(events[0].text, 'قیمت محصولات');
  assert.ok(events[0].mid.startsWith('pb_'));

  assert.deepEqual(extractEvents({ object: 'page', entry: [] }, { now }), []);
  assert.deepEqual(extractEvents(null, { now }), []);
});

test('sender is dry-run without a token and never calls fetch', async () => {
  let called = false;
  const config = buildConfig({ IG_SEND_ENABLED: 'true' });
  const sender = createInstagramSender({ config, fetchImpl: async () => { called = true; return {}; } });
  assert.equal(sender.enabled, false);
  const res = await sender.send('cust1', 'سلام');
  assert.equal(res.dryRun, true);
  assert.equal(called, false);
});

test('sender posts to the Instagram messages endpoint with the right payload', async () => {
  const calls = [];
  const config = buildConfig({
    IG_ACCESS_TOKEN: 'ig-test-token',
    IG_ACCOUNT_ID: '17841400001',
    IG_SEND_ENABLED: 'true',
    IG_API_VERSION: 'v23.0',
  });
  const sender = createInstagramSender({
    config,
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return { ok: true, status: 200, json: async () => ({ recipient_id: 'cust1', message_id: 'mid.1' }) };
    },
  });
  const res = await sender.send('cust1', 'سلام 🌹');
  assert.equal(res.message_id, 'mid.1');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://graph.instagram.com/v23.0/17841400001/messages');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers.authorization, 'Bearer ig-test-token');
  assert.deepEqual(JSON.parse(calls[0].init.body), { recipient: { id: 'cust1' }, message: { text: 'سلام 🌹' } });
});

test('CTA replies are sent as a URL button template with no raw link in the text', async () => {
  const calls = [];
  const config = buildConfig({
    IG_ACCESS_TOKEN: 'ig-test-token',
    IG_ACCOUNT_ID: '17841400001',
    IG_SEND_ENABLED: 'true',
  });
  const sender = createInstagramSender({
    config,
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return { ok: true, status: 200, json: async () => ({ recipient_id: 'cust1', message_id: 'mid.2' }) };
    },
  });
  const res = await sender.send('cust1', 'قیمت دریل‌ها در سایت درج شده 🌹', { cta: true });
  assert.equal(res.message_id, 'mid.2');
  const body = JSON.parse(calls[0].init.body);
  assert.deepEqual(body, {
    recipient: { id: 'cust1' },
    message: {
      attachment: {
        type: 'template',
        payload: {
          template_type: 'button',
          text: 'قیمت دریل‌ها در سایت درج شده 🌹',
          buttons: [{ type: 'web_url', url: SITE_URL, title: 'مشاهده محصولات' }],
        },
      },
    },
  });
});

test('button template text is capped at 640 chars and 1000 bytes', () => {
  const msg = buildOutgoingMessage('سلام '.repeat(300), { cta: true });
  const text = msg.attachment.payload.text;
  assert.ok(text.length <= 640, `chars: ${text.length}`);
  assert.ok(Buffer.byteLength(text, 'utf8') <= 1000, `bytes: ${Buffer.byteLength(text, 'utf8')}`);
});

test('sender throws a useful error when the Graph API fails', async () => {
  const config = buildConfig({ IG_ACCESS_TOKEN: 'ig-test-token', IG_SEND_ENABLED: 'true' });
  const sender = createInstagramSender({
    config,
    fetchImpl: async () => ({ ok: false, status: 400, json: async () => ({ error: { message: 'Invalid OAuth access token' } }) }),
  });
  await assert.rejects(() => sender.send('cust1', 'سلام'), /instagram_send_failed: Invalid OAuth access token/);
});
