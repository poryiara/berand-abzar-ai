const API_ORIGIN = 'https://generativelanguage.googleapis.com';

/**
 * Small Gemini REST client. No SDK, no dependencies.
 * - Key is sent in the x-goog-api-key header (never in the URL or logs).
 * - Hard timeout.
 * - One retry on 5xx errors only.
 * - On 429 (rate limit) it cools down and lets the rules fallback answer instead
 *   of hammering the API and wasting time.
 */
export function createGemini({
  apiKey,
  model = 'gemini-3.5-flash-lite',
  timeoutMs = 12000,
  fetchImpl = globalThis.fetch,
  log = null,
  now = () => Date.now(),
} = {}) {
  if (!apiKey) throw new Error('gemini_api_key_missing');
  if (typeof fetchImpl !== 'function') throw new Error('fetch_unavailable');

  let cooldownUntil = 0;

  async function callOnce(body) {
    if (now() < cooldownUntil) {
      const err = new Error('gemini_cooldown');
      err.status = 429;
      err.retryable = false;
      throw err;
    }

    const url = `${API_ORIGIN}/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (res.status === 429) {
      const retryAfter = Number.parseInt(res.headers?.get?.('retry-after') ?? '', 10);
      const waitSec = Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter, 300) : 30;
      cooldownUntil = now() + waitSec * 1000;
      if (log) log.warn('gemini rate limited; using rules temporarily', { cooldownSec: waitSec });
      const err = new Error('gemini_rate_limited');
      err.status = 429;
      err.retryable = false;
      throw err;
    }

    let data = null;
    try {
      data = await res.json();
    } catch {
      // handled below
    }

    if (!res.ok) {
      const status = data?.error?.status || `http_${res.status}`;
      const err = new Error(`gemini_${status}`);
      err.status = res.status;
      err.retryable = res.status >= 500;
      throw err;
    }
    return data;
  }

  return {
    model,

    /**
     * @returns {Promise<string>} raw text of the first candidate
     */
    async generate({ systemInstruction, contents, responseSchema, temperature = 0.5, maxOutputTokens = 600 }) {
      const body = {
        systemInstruction: { parts: [{ text: systemInstruction }] },
        contents,
        generationConfig: {
          temperature,
          topP: 0.95,
          maxOutputTokens,
          candidateCount: 1,
          ...(responseSchema ? { responseMimeType: 'application/json', responseSchema } : {}),
        },
      };

      let data;
      try {
        data = await callOnce(body);
      } catch (err) {
        if (!err.retryable) throw err;
        if (log) log.warn('gemini transient failure, retrying', { err: err.message });
        data = await callOnce(body);
      }

      const candidate = data?.candidates?.[0];
      if (!candidate) {
        const blocked = data?.promptFeedback?.blockReason;
        throw new Error(blocked ? `gemini_blocked_${blocked}` : 'gemini_empty_response');
      }
      if (candidate.finishReason && !['STOP', 'MAX_TOKENS'].includes(candidate.finishReason)) {
        throw new Error(`gemini_finish_${candidate.finishReason}`);
      }
      const parts = candidate?.content?.parts;
      if (!Array.isArray(parts)) throw new Error('gemini_no_parts');
      const text = parts
        .map((p) => (typeof p?.text === 'string' && !p.thought ? p.text : ''))
        .join('')
        .trim();
      if (!text) throw new Error('gemini_empty_text');
      return text;
    },
  };
}
