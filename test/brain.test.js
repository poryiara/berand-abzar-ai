import test from 'node:test';
import assert from 'node:assert/strict';
import { buildConfig } from '../src/config.js';
import {
  FALLBACK_REPLIES,
  RESPONSE_SCHEMA,
  createBrain,
  parseJsonObject,
  sanitizeReply,
} from '../src/brain.js';
import { MemoryStore } from '../src/store.js';
import { SITE_URL } from '../src/rules.js';

const BASE_CONFIG = buildConfig({ GREETING_COOLDOWN_MIN: '15', DAILY_AI_LIMIT: '100' });

function fakeGemini(handler) {
  const calls = [];
  return {
    calls,
    model: 'fake',
    async generate(args) {
      calls.push(args);
      return handler(args);
    },
  };
}

function replyJson(obj) {
  return JSON.stringify(obj);
}

test('parseJsonObject handles plain JSON and fenced JSON', () => {
  assert.deepEqual(parseJsonObject('{"a":1}'), { a: 1 });
  assert.deepEqual(parseJsonObject('```json\n{"a":2}\n```'), { a: 2 });
  assert.deepEqual(parseJsonObject('متن {"intent":"price"} پایان'), { intent: 'price' });
  assert.equal(parseJsonObject('not json'), null);
});

test('AI answer is used, includes the prompt knowledge, and CTA text has no raw link', async () => {
  const gemini = fakeGemini(() =>
    replyJson({
      intent: 'price',
      should_reply: true,
      reply: 'قیمت دریل‌های شارژی به‌صورت به‌روز در سایت فروشگاه درج شده 🌹',
    }),
  );
  const store = new MemoryStore();
  const brain = createBrain({ config: BASE_CONFIG, gemini, store });

  const res = await brain.respond({ text: 'سلام، قیمت دریل شارژی چقدره؟', senderId: 'u1' });
  assert.equal(res.source, 'gemini');
  assert.equal(res.intent, 'price');
  assert.equal(res.cta, true);
  assert.ok(!res.reply.includes(SITE_URL));
  assert.ok(res.reply.includes('قیمت دریل‌های شارژی'));
  assert.equal(gemini.calls.length, 1);
  assert.ok(gemini.calls[0].systemInstruction.includes(SITE_URL));
  assert.ok(gemini.calls[0].systemInstruction.includes('۰۹۲۲۲۳۷۱۵۳۵'));
  assert.equal(gemini.calls[0].responseSchema, RESPONSE_SCHEMA);
  assert.equal(gemini.calls[0].contents.at(-1).parts[0].text, 'سلام، قیمت دریل شارژی چقدره؟');
});

test('irrelevant messages get no reply from the AI decision', async () => {
  const gemini = fakeGemini(() => replyJson({ intent: 'irrelevant', should_reply: false, reply: '' }));
  const brain = createBrain({ config: BASE_CONFIG, gemini, store: new MemoryStore() });
  const res = await brain.respond({ text: 'هوا امروز چطوره؟', senderId: 'u1' });
  assert.equal(res.reply, null);
  assert.equal(res.reason, 'not_relevant');
  assert.equal(res.source, 'gemini');
});

test('invented prices are blocked and replaced with the safe fallback', async () => {
  const gemini = fakeGemini(() =>
    replyJson({ intent: 'price', should_reply: true, reply: 'قیمت دریل ۲,۵۰۰,۰۰۰ تومان هست 🌐 https://Berandabzar.ir' }),
  );
  const brain = createBrain({ config: BASE_CONFIG, gemini, store: new MemoryStore() });
  const res = await brain.respond({ text: 'قیمت دریل؟', senderId: 'u1' });
  assert.equal(res.reply, FALLBACK_REPLIES.price);
  assert.ok(!res.reply.includes('تومان'));
});

test('invented raw numbers (prices/phones) are blocked', () => {
  assert.equal(sanitizeReply('دریل مدل X قیمتش 2500000 هست 🌐 https://Berandabzar.ir', 'price'), FALLBACK_REPLIES.price);
  assert.equal(sanitizeReply('با شماره ۰۹۱۲۳۴۵۶۷۸۹ تماس بگیرید', 'phone'), FALLBACK_REPLIES.phone);
});

test('official phone number is allowed for phone intent', () => {
  const reply = 'برای ارتباط مستقیم با ما تماس بگیرید:\n📞 ۰۹۲۲۲۳۷۱۵۳۵';
  assert.equal(sanitizeReply(reply, 'phone'), reply);
});

test('foreign links and handles are stripped and the official link kept for non-CTA intents', () => {
  const out = sanitizeReply(
    'برای خرید به https://evil-shop.com/offer و @fake_support یا shop.example.org پیام بدید. سایت ما: https://berandabzar.ir',
    'address',
  );
  assert.ok(out.includes(SITE_URL));
  assert.ok(!out.includes('evil-shop'));
  assert.ok(!out.includes('example.org'));
  assert.ok(!out.includes('fake_support'));
  assert.ok(!/http:\/\/berandabzar/.test(out));
});

test('CTA replies replace link wording with the button and never keep the URL', () => {
  const out = sanitizeReply(
    'برای دیدن قیمت و ثبت سفارش از لینک سایت استفاده کنید:\n🌐 https://berandabzar.ir',
    'price',
  );
  assert.equal(out, 'برای دیدن قیمت و ثبت سفارش از دکمه زیر استفاده کنید.');
  assert.ok(!out.includes(SITE_URL));
  assert.ok(!out.includes('🌐'));

  const addressed = sanitizeReply('روی لینک زیر بزنید: https://www.berandabzar.ir/products', 'website');
  assert.ok(addressed.includes('دکمه زیر'));
  assert.ok(!addressed.includes('berandabzar'));
  assert.ok(!addressed.includes('لینک'));
});

test('AI/system-prompt leaks are replaced with fallback', () => {
  assert.equal(sanitizeReply('من یک مدل زبانی هستم و system prompt من این است', 'greeting'), FALLBACK_REPLIES.greeting);
  assert.equal(sanitizeReply('من Gemini هستم 🌐 https://Berandabzar.ir', 'greeting'), FALLBACK_REPLIES.greeting);
});

test('official Instagram handle survives markdown cleanup', () => {
  const reply = 'آیدی رسمی ما:\n📱 @Berand_abzarr';
  assert.equal(sanitizeReply(reply, 'instagram'), reply);
  // handle followed by a period at the end of a sentence
  assert.equal(sanitizeReply('آیدی رسمی ما @Berand_abzarr.', 'instagram'), 'آیدی رسمی ما @Berand_abzarr.');
  // foreign handle is removed
  assert.ok(!sanitizeReply('آیدی ما @other_page است', 'instagram').includes('@other_page'));
});

test('markdown is removed and CTA replies carry no raw link', () => {
  const out = sanitizeReply(
    '**سلام** 🌹\n`به فروشگاه برند ابزار خوش اومدید`\n🌐 https://Berandabzar.ir',
    'greeting',
  );
  assert.ok(!out.includes('*'));
  assert.ok(!out.includes('`'));
  assert.ok(out.includes('سلام'));
  assert.ok(!out.includes(SITE_URL));
  assert.ok(!out.includes('🌐'));
});

test('non-Persian replies are rejected', () => {
  assert.equal(sanitizeReply('Hello! Visit our store now.', 'greeting'), FALLBACK_REPLIES.greeting);
});

test('overlong Persian CTA replies are capped to 640 chars / 1000 bytes and keep the link out', () => {
  const long = 'سلام '.repeat(400) + '🌐 https://Berandabzar.ir';
  const out = sanitizeReply(long, 'greeting');
  assert.ok(out.length <= 640, `too many chars: ${out.length}`);
  assert.ok(Buffer.byteLength(out, 'utf8') <= 1000, `too long: ${Buffer.byteLength(out, 'utf8')} bytes`);
  assert.ok(!out.includes(SITE_URL));
  assert.ok(out.includes('سلام'));
});

test('small invented prices like "۵۰۰ هزار" are blocked too', () => {
  assert.equal(sanitizeReply('قیمت دریل ۵۰۰ هزار تومان است 🌐 https://Berandabzar.ir', 'price'), FALLBACK_REPLIES.price);
  assert.equal(sanitizeReply('قیمت دریل ۵۰۰ هزار است', 'price'), FALLBACK_REPLIES.price);
  assert.equal(sanitizeReply('قیمت دریل ۴۵۰ است 🌐 https://Berandabzar.ir', 'price'), FALLBACK_REPLIES.price);
});

test('when AI fails, rules fallback answers common intents', async () => {
  const gemini = fakeGemini(() => {
    throw new Error('network down');
  });
  const brain = createBrain({ config: BASE_CONFIG, gemini, store: new MemoryStore() });
  const res = await brain.respond({ text: 'آدرس فروشگاه کجاست؟', senderId: 'u1' });
  assert.equal(res.source, 'rules');
  assert.equal(res.intent, 'address');
  assert.equal(res.reply, FALLBACK_REPLIES.address);
});

test('daily AI limit falls back to rules without calling the AI', async () => {
  const gemini = fakeGemini(() => replyJson({ intent: 'greeting', should_reply: true, reply: 'سلام' }));
  const config = buildConfig({ DAILY_AI_LIMIT: '0' });
  const brain = createBrain({ config, gemini, store: new MemoryStore() });
  const res = await brain.respond({ text: 'سلام', senderId: 'u1' });
  assert.equal(gemini.calls.length, 0);
  assert.equal(res.reply, FALLBACK_REPLIES.greeting);
});

test('acks and emoji-only messages never reach the AI', async () => {
  const gemini = fakeGemini(() => replyJson({ intent: 'greeting', should_reply: true, reply: 'سلام' }));
  const brain = createBrain({ config: BASE_CONFIG, gemini, store: new MemoryStore() });
  for (const text of ['مرسی', 'ممنون', '👍', '🌹🌹', '   ']) {
    const res = await brain.respond({ text, senderId: 'u1' });
    assert.equal(res.reply, null, `no reply for ${text}`);
  }
  assert.equal(gemini.calls.length, 0);
});

test('bare greetings are not answered twice within the cooldown', async () => {
  let clock = 1_000_000;
  const gemini = fakeGemini(() =>
    replyJson({ intent: 'greeting', should_reply: true, reply: `سلام، وقت شما هم بخیر 🌹\n🌐 ${SITE_URL}` }),
  );
  const store = new MemoryStore({ now: () => clock });
  const brain = createBrain({ config: BASE_CONFIG, gemini, store, now: () => clock });

  const first = await brain.respond({ text: 'سلام', senderId: 'u1' });
  assert.ok(first.reply);
  store.appendHistory('u1', 'سلام', first.reply);
  store.markGreeting('u1');

  clock += 5 * 60_000;
  const second = await brain.respond({ text: 'سلام', senderId: 'u1' });
  assert.equal(second.reply, null);
  assert.equal(second.reason, 'greeting_cooldown');

  // another customer still gets an answer
  const other = await brain.respond({ text: 'سلام', senderId: 'u2' });
  assert.ok(other.reply);

  clock += 16 * 60_000;
  const later = await brain.respond({ text: 'سلام', senderId: 'u1' });
  assert.ok(later.reply);
});

test('conversation history is passed to the AI and capped', async () => {
  const gemini = fakeGemini(() =>
    replyJson({ intent: 'product', should_reply: true, reply: `محصول موردنظر در سایت موجوده 🌐 ${SITE_URL}` }),
  );
  const store = new MemoryStore({ historyLimit: 4 });
  const brain = createBrain({ config: BASE_CONFIG, gemini, store });

  for (let i = 0; i < 4; i++) {
    const text = `پیام شماره ${i} درباره دریل`;
    const res = await brain.respond({ text, senderId: 'u1' });
    store.appendHistory('u1', text, res.reply);
  }
  await brain.respond({ text: 'قیمتش چنده؟', senderId: 'u1' });
  const lastCall = gemini.calls.at(-1);
  // 4 history messages + current user message
  assert.equal(lastCall.contents.length, 5);
  assert.equal(lastCall.contents[0].role, 'user');
  assert.equal(lastCall.contents.at(-1).parts[0].text, 'قیمتش چنده؟');
});

test('invalid intent from AI falls back to local intent detection', async () => {
  const gemini = fakeGemini(() =>
    replyJson({ intent: 'hack_the_store', should_reply: true, reply: 'قیمت‌ها در سایت ما موجود است 🌐 https://Berandabzar.ir' }),
  );
  const brain = createBrain({ config: BASE_CONFIG, gemini, store: new MemoryStore() });
  const res = await brain.respond({ text: 'قیمت دریل چنده؟', senderId: 'u1' });
  assert.equal(res.intent, 'price');
  assert.equal(res.cta, true);
  assert.ok(res.reply.includes('قیمت‌ها'));
  assert.ok(!res.reply.includes(SITE_URL));
});
