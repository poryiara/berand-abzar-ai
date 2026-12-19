import test from 'node:test';
import assert from 'node:assert/strict';
import { createGemini } from '../src/gemini.js';

function jsonResponse(status, body, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name) => headers[name.toLowerCase()] ?? null },
    json: async () => body,
  };
}

const OK_BODY = {
  candidates: [
    {
      finishReason: 'STOP',
      content: {
        parts: [{ text: 'hidden thought', thought: true }, { text: '{"intent":"price","should_reply":true,"reply":"سلام"}' }],
      },
    },
  ],
};

test('createGemini requires an api key', () => {
  assert.throws(() => createGemini({ apiKey: '' }), /gemini_api_key_missing/);
});

test('generate calls the Gemini REST API with key in header and parses non-thought text', async () => {
  const calls = [];
  const gemini = createGemini({
    apiKey: 'test-key',
    model: 'gemini-test',
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse(200, OK_BODY);
    },
  });

  const text = await gemini.generate({
    systemInstruction: 'sys',
    contents: [{ role: 'user', parts: [{ text: 'سلام' }] }],
    responseSchema: { type: 'OBJECT' },
    temperature: 0.3,
    maxOutputTokens: 123,
  });

  assert.equal(text, '{"intent":"price","should_reply":true,"reply":"سلام"}');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent');
  assert.equal(calls[0].init.headers['x-goog-api-key'], 'test-key');
  assert.ok(!calls[0].url.includes('test-key'));
  const body = JSON.parse(calls[0].init.body);
  assert.equal(body.systemInstruction.parts[0].text, 'sys');
  assert.equal(body.generationConfig.temperature, 0.3);
  assert.equal(body.generationConfig.maxOutputTokens, 123);
  assert.equal(body.generationConfig.responseMimeType, 'application/json');
  assert.deepEqual(body.generationConfig.responseSchema, { type: 'OBJECT' });
});

test('5xx errors are retried once', async () => {
  let count = 0;
  const gemini = createGemini({
    apiKey: 'test-key',
    fetchImpl: async () => {
      count += 1;
      return count === 1 ? jsonResponse(503, { error: { status: 'UNAVAILABLE' } }) : jsonResponse(200, OK_BODY);
    },
  });
  const text = await gemini.generate({ systemInstruction: 's', contents: [] });
  assert.ok(text.includes('"intent":"price"'));
  assert.equal(count, 2);
});

test('4xx errors are not retried', async () => {
  let count = 0;
  const gemini = createGemini({
    apiKey: 'test-key',
    fetchImpl: async () => {
      count += 1;
      return jsonResponse(400, { error: { status: 'INVALID_ARGUMENT' } });
    },
  });
  await assert.rejects(() => gemini.generate({ systemInstruction: 's', contents: [] }), /gemini_INVALID_ARGUMENT/);
  assert.equal(count, 1);
});

test('429 rate limit triggers cooldown and uses no further requests during it', async () => {
  let clock = 1_000_000;
  let count = 0;
  const gemini = createGemini({
    apiKey: 'test-key',
    now: () => clock,
    fetchImpl: async () => {
      count += 1;
      return jsonResponse(429, { error: { status: 'RESOURCE_EXHAUSTED' } }, { 'retry-after': '10' });
    },
  });

  await assert.rejects(() => gemini.generate({ systemInstruction: 's', contents: [] }), /gemini_rate_limited/);
  assert.equal(count, 1); // 429 is not retried

  await assert.rejects(() => gemini.generate({ systemInstruction: 's', contents: [] }), /gemini_cooldown/);
  assert.equal(count, 1); // no request during cooldown

  clock += 11_000;
  await assert.rejects(() => gemini.generate({ systemInstruction: 's', contents: [] }), /gemini_rate_limited/);
  assert.equal(count, 2); // cooldown over -> tries again
});

test('blocked prompts and malformed responses throw clean errors', async () => {
  const blocked = createGemini({
    apiKey: 'test-key',
    fetchImpl: async () => jsonResponse(200, { promptFeedback: { blockReason: 'SAFETY' } }),
  });
  await assert.rejects(() => blocked.generate({ systemInstruction: 's', contents: [] }), /gemini_blocked_SAFETY/);

  const empty = createGemini({
    apiKey: 'test-key',
    fetchImpl: async () => jsonResponse(200, { candidates: [{ finishReason: 'STOP', content: { parts: [{ text: '   ' }] } }] }),
  });
  await assert.rejects(() => empty.generate({ systemInstruction: 's', contents: [] }), /gemini_empty_text/);
});
