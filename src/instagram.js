import crypto from 'node:crypto';
import { maskId, silentLogger } from './log.js';
import { SITE_BUTTON_TITLE, SITE_URL, truncateUtf8Bytes } from './rules.js';

const MAX_EVENTS_PER_PAYLOAD = 25;

/** Button-template text limit (Meta docs); titles are short labels. */
export const MAX_BUTTON_TEXT_CHARS = 640;

/**
 * Build the `message` object for the Send API:
 * - plain text by default
 * - a button template with a single URL button ("مشاهده محصولات") when `cta` is true
 */
export function buildOutgoingMessage(text, { cta = false } = {}) {
  if (cta) {
    let t = String(text ?? '').slice(0, MAX_BUTTON_TEXT_CHARS);
    t = truncateUtf8Bytes(t, 1000);
    return {
      attachment: {
        type: 'template',
        payload: {
          template_type: 'button',
          text: t,
          buttons: [{ type: 'web_url', url: SITE_URL, title: SITE_BUTTON_TITLE }],
        },
      },
    };
  }
  return { text: truncateUtf8Bytes(text, 1000) };
}

/** Verify Meta's X-Hub-Signature-256 header against the raw request body. */
export function verifySignature({ rawBody, signatureHeader, appSecret }) {
  if (!appSecret || typeof signatureHeader !== 'string') return false;
  const match = /^sha256=([0-9a-f]{64})$/i.exec(signatureHeader.trim());
  if (!match) return false;
  const expected = crypto.createHmac('sha256', appSecret).update(rawBody).digest();
  let given;
  try {
    given = Buffer.from(match[1], 'hex');
  } catch {
    return false;
  }
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

function collectRawEvents(entry) {
  const events = [];
  if (Array.isArray(entry?.messaging)) {
    for (const item of entry.messaging) events.push(item);
  }
  if (Array.isArray(entry?.changes)) {
    for (const change of entry.changes) {
      const field = String(change?.field || '');
      if (field !== 'messages' && field !== 'messaging') continue;
      const value = change?.value;
      if (Array.isArray(value)) events.push(...value);
      else if (value && typeof value === 'object') events.push(value);
    }
  }
  return events;
}

/**
 * Extract customer text messages from an Instagram webhook payload.
 * Supports both `entry[].messaging[]` and `entry[].changes[field=messages]`.
 * Ignores echoes, read receipts, reactions, attachments and stale/replayed events.
 */
export function extractEvents(payload, { now = Date.now(), maxAgeSec = 300, accountId = '' } = {}) {
  const out = [];
  if (!payload || typeof payload !== 'object' || payload.object !== 'instagram') return out;
  const entries = Array.isArray(payload.entry) ? payload.entry.slice(0, 20) : [];

  for (const entry of entries) {
    const entryId = String(entry?.id || '');
    if (accountId && entryId && entryId !== String(accountId)) continue;

    for (const raw of collectRawEvents(entry)) {
      if (!raw || typeof raw !== 'object') continue;

      const senderId = String(raw.sender?.id || '');
      if (!senderId) continue;

      let recipientId = String(raw.recipient?.id || entryId || '');
      if (raw.message?.is_echo) continue;
      if (recipientId && senderId === recipientId) continue; // own page message
      if (accountId && recipientId && recipientId !== String(accountId)) continue;

      let text = '';
      let mid = '';

      if (raw.message && typeof raw.message === 'object') {
        if (raw.message.is_deleted) continue;
        if (typeof raw.message.text !== 'string') continue; // attachments / stickers etc.
        text = raw.message.text;
        mid = String(raw.message.mid || '');
      } else if (raw.postback && typeof raw.postback === 'object') {
        text = String(raw.postback.title || raw.postback.payload || '');
        mid = String(raw.postback.mid || `pb_${raw.timestamp || ''}_${senderId}`);
      } else {
        continue; // reaction, read, delivery, etc.
      }

      text = text.replace(/\s+/g, ' ').trim().slice(0, 1500);
      if (!text || !mid) continue;

      let ts = Number(raw.timestamp) || 0;
      if (ts > 0 && ts < 1e12) ts *= 1000;
      if (ts > 0 && now - ts > maxAgeSec * 1000) continue; // stale / replayed
      if (ts > now + 5 * 60 * 1000) continue; // far-future clock

      out.push({ mid, senderId, recipientId, text, timestamp: ts || now });
      if (out.length >= MAX_EVENTS_PER_PAYLOAD) return out;
    }
  }
  return out;
}

/**
 * Sends a DM through the Instagram Messaging API.
 * Uses graph.instagram.com by default (Instagram API with Instagram Login).
 */
export function createInstagramSender({
  config,
  fetchImpl = globalThis.fetch,
  log = silentLogger,
  timeoutMs = 10_000,
}) {
  const enabled = Boolean(config.igSendEnabled && config.igAccessToken);

  async function send(recipientId, text, { cta = false } = {}) {
    if (!enabled) {
      log.warn('instagram send skipped (dry-run: IG_SEND_ENABLED=false or IG_ACCESS_TOKEN missing)', {
        recipient: maskId(recipientId),
      });
      return { dryRun: true };
    }
    const account = config.igAccountId || 'me';
    const url = `${config.igApiBase}/${encodeURIComponent(config.igApiVersion)}/${encodeURIComponent(account)}/messages`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${config.igAccessToken}`,
      },
      body: JSON.stringify({
        recipient: { id: recipientId },
        message: buildOutgoingMessage(text, { cta }),
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    let data = null;
    try {
      data = await res.json();
    } catch {
      // ignore non-JSON error bodies
    }
    if (!res.ok) {
      const detail = data?.error?.message ? String(data.error.message).slice(0, 200) : `http_${res.status}`;
      const err = new Error(`instagram_send_failed: ${detail}`);
      err.status = res.status;
      throw err;
    }
    return data || {};
  }

  return { send, enabled };
}
