import { maskId, silentLogger } from './log.js';

/**
 * Message pipeline for one incoming DM event:
 * dedupe -> per-sender rate limit -> brain -> send -> remember.
 */
export function createProcessor({ config, brain, store, sender, log = silentLogger }) {
  async function processEvent(evt, { sender: senderOverride } = {}) {
    const target = senderOverride || sender;
    const mid = String(evt?.mid || '');
    const senderId = String(evt?.senderId || '');
    const text = String(evt?.text || '').trim();
    if (!mid || !senderId || !text) return { action: 'ignored', reason: 'incomplete' };

    if (store.isDuplicate(mid)) return { action: 'ignored', reason: 'duplicate' };

    const limit = store.rateLimit(
      `sender:${senderId}`,
      config.perSenderLimit,
      config.perSenderWindowSec * 1000,
    );
    if (!limit.allowed) {
      log.warn('sender rate limited', { sender: maskId(senderId) });
      return { action: 'rate_limited', reason: 'sender_rate_limit' };
    }

    let result;
    try {
      result = await brain.respond({ text, senderId });
    } catch (err) {
      log.error('brain failed', { sender: maskId(senderId), err: err.message });
      return { action: 'error', reason: 'brain_failed' };
    }

    if (!result?.reply) {
      return {
        action: 'ignored',
        reason: result?.reason || 'no_reply',
        intent: result?.intent || null,
      };
    }

    const cta = result.cta === true;
    try {
      await target.send(senderId, result.reply, { cta });
    } catch (err) {
      log.error('send failed', { sender: maskId(senderId), err: err.message });
      return { action: 'error', reason: 'send_failed', intent: result.intent };
    }

    store.appendHistory(senderId, text, result.reply);
    if (result.intent === 'greeting') store.markGreeting(senderId);

    log.info('replied', {
      sender: maskId(senderId),
      intent: result.intent,
      source: result.source,
      cta,
      chars: result.reply.length,
    });
    return { action: 'replied', intent: result.intent, source: result.source, reply: result.reply, cta };
  }

  return { processEvent };
}
