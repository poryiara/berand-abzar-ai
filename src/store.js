/**
 * In-memory bounded store: conversation memory, dedupe, rate limits, daily AI budget.
 * Nothing is written to disk; all maps are size-capped to protect the phone / server.
 */
export class MemoryStore {
  constructor({
    now = () => Date.now(),
    maxSenders = 500,
    conversationTtlMs = 30 * 60 * 1000,
    historyLimit = 8,
    seenTtlMs = 10 * 60 * 1000,
    seenMax = 5000,
    rateMaxKeys = 2000,
  } = {}) {
    this.now = now;
    this.maxSenders = maxSenders;
    this.conversationTtlMs = conversationTtlMs;
    this.historyLimit = historyLimit;
    this.seenTtlMs = seenTtlMs;
    this.seenMax = seenMax;
    this.rateMaxKeys = rateMaxKeys;

    this.conversations = new Map();
    this.seen = new Map();
    this.rates = new Map();
    this.dailyAi = { date: '', count: 0 };
  }

  // ── Conversations ────────────────────────────────────────────
  _pruneConversations() {
    const cutoff = this.now() - this.conversationTtlMs;
    for (const [id, conv] of this.conversations) {
      if (conv.updatedAt < cutoff) this.conversations.delete(id);
    }
    while (this.conversations.size > this.maxSenders) {
      const oldestKey = this.conversations.keys().next().value;
      this.conversations.delete(oldestKey);
    }
  }

  getConversation(senderId) {
    this._pruneConversations();
    const conv = this.conversations.get(senderId);
    if (!conv) return { messages: [], lastGreetingAt: 0 };
    // refresh LRU position
    this.conversations.delete(senderId);
    this.conversations.set(senderId, conv);
    return {
      messages: conv.messages.map((m) => ({ role: m.role, text: m.text })),
      lastGreetingAt: conv.lastGreetingAt,
    };
  }

  appendHistory(senderId, userText, assistantText) {
    this._pruneConversations();
    const now = this.now();
    let conv = this.conversations.get(senderId);
    if (!conv) {
      conv = { messages: [], lastGreetingAt: 0, updatedAt: now };
    } else {
      this.conversations.delete(senderId);
    }
    const clean = (s) => String(s ?? '').slice(0, 900);
    conv.messages.push({ role: 'user', text: clean(userText) });
    conv.messages.push({ role: 'model', text: clean(assistantText) });
    if (conv.messages.length > this.historyLimit) {
      conv.messages = conv.messages.slice(conv.messages.length - this.historyLimit);
      // never start history with a model turn
      while (conv.messages.length && conv.messages[0].role !== 'user') conv.messages.shift();
    }
    conv.updatedAt = now;
    this.conversations.set(senderId, conv);
    while (this.conversations.size > this.maxSenders) {
      const oldestKey = this.conversations.keys().next().value;
      this.conversations.delete(oldestKey);
    }
  }

  markGreeting(senderId) {
    const conv = this.conversations.get(senderId);
    if (conv) conv.lastGreetingAt = this.now();
  }

  // ── Message dedupe ───────────────────────────────────────────
  _pruneSeen() {
    const cutoff = this.now() - this.seenTtlMs;
    for (const [mid, ts] of this.seen) {
      if (ts < cutoff) this.seen.delete(mid);
    }
    while (this.seen.size > this.seenMax) {
      this.seen.delete(this.seen.keys().next().value);
    }
  }

  isDuplicate(mid) {
    this._pruneSeen();
    const ts = this.seen.get(mid);
    if (ts !== undefined && this.now() - ts <= this.seenTtlMs) return true;
    this.seen.set(mid, this.now());
    this._pruneSeen();
    return false;
  }

  // ── Sliding-window rate limit ────────────────────────────────
  rateLimit(key, limit, windowMs) {
    const now = this.now();
    let arr = this.rates.get(key);
    if (!arr) arr = [];
    const cutoff = now - windowMs;
    while (arr.length && arr[0] <= cutoff) arr.shift();
    const allowed = limit > 0 && arr.length < limit;
    if (allowed) arr.push(now);
    this.rates.set(key, arr);
    while (this.rates.size > this.rateMaxKeys) {
      this.rates.delete(this.rates.keys().next().value);
    }
    return { allowed, used: arr.length, remaining: Math.max(0, limit - arr.length) };
  }

  // ── Daily AI budget ──────────────────────────────────────────
  consumeDailyAi(limit) {
    const date = new Date(this.now()).toISOString().slice(0, 10);
    if (this.dailyAi.date !== date) this.dailyAi = { date, count: 0 };
    if (limit <= 0 || this.dailyAi.count >= limit) return false;
    this.dailyAi.count += 1;
    return true;
  }

  aiUsedToday() {
    return this.dailyAi.count;
  }
}
