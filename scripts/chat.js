#!/usr/bin/env node
/**
 * Local chat simulator:
 *   npm run chat                -> interactive
 *   npm run chat -- "سلام"      -> one message
 * Uses the real Gemini API when GEMINI_API_KEY is set, otherwise the rules fallback.
 */
import process from 'node:process';
import readline from 'node:readline/promises';
import { buildConfig, loadEnvFile } from '../src/config.js';
import { createLogger, silentLogger } from '../src/log.js';
import { MemoryStore } from '../src/store.js';
import { createGemini } from '../src/gemini.js';
import { createBrain } from '../src/brain.js';
import { SITE_BUTTON } from '../src/rules.js';

loadEnvFile();
const config = buildConfig(process.env);
const verbose = process.argv.includes('--verbose');
const log = verbose ? createLogger({ level: 'debug', name: 'chat' }) : silentLogger;

const store = new MemoryStore();
const gemini = config.geminiApiKey
  ? createGemini({ apiKey: config.geminiApiKey, model: config.geminiModel, timeoutMs: config.geminiTimeoutMs, log })
  : null;
const brain = createBrain({ config, gemini, store, log });
const senderId = 'cli';

if (!gemini) console.log('(GEMINI_API_KEY ست نشده — فقط قوانین ثابت جواب می‌دهند)');
else console.log(`(مدل: ${config.geminiModel})`);

async function handle(text) {
  const result = await brain.respond({ text, senderId });
  if (result.reply) {
    console.log(`\nبرند ابزار:\n${result.reply}`);
    if (result.cta) console.log(`\n[دکمه: ${SITE_BUTTON.title} → ${SITE_BUTTON.url}]`);
    console.log('');
    store.appendHistory(senderId, text, result.reply);
    if (result.intent === 'greeting') store.markGreeting(senderId);
  } else {
    console.log(`\n(بدون پاسخ — ${result.reason || result.intent || 'نامشخص'})\n`);
  }
  if (verbose) console.log('  debug:', JSON.stringify({ intent: result.intent, source: result.source, reason: result.reason || null }));
}

const args = process.argv.slice(2).filter((a) => a !== '--verbose');
if (args.length > 0) {
  await handle(args.join(' '));
  process.exit(0);
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
console.log('برای خروج Ctrl+C یا خالی بگذارید و Enter بزنید.\n');
try {
  for (;;) {
    const line = (await rl.question('شما: ')).trim();
    if (!line) break;
    await handle(line);
  }
} catch {
  // Ctrl+C
}
rl.close();
process.exit(0);
