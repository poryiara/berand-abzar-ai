#!/usr/bin/env node
import http from 'node:http';
import { buildConfig, loadEnvFile } from './config.js';
import { createLogger } from './log.js';
import { MemoryStore } from './store.js';
import { createGemini } from './gemini.js';
import { createBrain } from './brain.js';
import { createInstagramSender } from './instagram.js';
import { createProcessor } from './processor.js';
import { createHandler } from './app.js';
import { createIgLoginManager } from './ig-login.js';

loadEnvFile();
const config = buildConfig(process.env);
const log = createLogger({ level: config.logLevel, name: 'berand-abzar-ai' });

// The browser demo is a local development tool only.
if (config.isProduction && config.demoEnabled) {
  config.demoEnabled = false;
  log.warn('DEMO_ENABLED is ignored in production');
}

if (!config.geminiApiKey) {
  log.warn('GEMINI_API_KEY is missing: running with fixed rules only');
}

if (!config.igAppSecret) {
  log.warn('IG_APP_SECRET is missing: webhook POST requests will be rejected');
}

if (config.igSendEnabled && !config.igAccessToken) {
  log.warn('IG_ACCESS_TOKEN is missing: running in dry-run mode (no Instagram messages are sent)');
}

if (!config.igSendEnabled) {
  log.warn('IG_SEND_ENABLED=false: dry-run mode (no Instagram messages are sent)');
}

if (config.bridgeRequested && !config.bridgeEnabled) {
  log.warn('BRIDGE_ENABLED needs BRIDGE_TOKEN with at least 24 characters: bridge endpoint disabled');
}

const store = new MemoryStore();
const gemini = config.geminiApiKey
  ? createGemini({
      apiKey: config.geminiApiKey,
      model: config.geminiModel,
      timeoutMs: config.geminiTimeoutMs,
      log,
    })
  : null;
const brain = createBrain({ config, gemini, store, log });
const sender = createInstagramSender({ config, log });
const processor = createProcessor({ config, brain, store, sender, log });
const igLogin = config.demoEnabled
  ? createIgLoginManager({ log })
  : null;
const handler = createHandler({ config, processor, store, log, igLogin });

const server = http.createServer((req, res) => {
  handler(req, res).catch((err) => {
    log.error('unhandled request error', { err: err.message });
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'internal_error' }));
    } else {
      res.end();
    }
  });
});
server.headersTimeout = 15_000;
server.requestTimeout = 30_000;
server.keepAliveTimeout = 5_000;

server.on('error', (err) => {
  log.error('server error', { err: err.message });
  process.exit(1);
});

server.listen(config.port, config.host, () => {
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : config.port;
  log.info('server started', {
    host: config.host,
    port,
    nodeEnv: config.nodeEnv,
    ai: Boolean(gemini),
    model: gemini ? config.geminiModel : null,
    demo: config.demoEnabled,
    igSend: sender.enabled,
    bridge: config.bridgeEnabled,
  });
  if (config.demoEnabled) {
    const hostForUrl = config.host === '0.0.0.0' ? '127.0.0.1' : config.host;
    console.log(`\n  صفحه آزمایشی ربات: http://${hostForUrl}:${port}/\n`);
    console.log(`  ورود به اینستاگرام: http://${hostForUrl}:${port}/ig-login\n`);
  }
});

let closing = false;
function shutdown(signal) {
  if (closing) return;
  closing = true;
  log.info('shutting down', { signal });
  if (igLogin) igLogin.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('unhandledRejection', (err) => {
  log.error('unhandled rejection', { err: err?.message || String(err) });
});
process.on('uncaughtException', (err) => {
  log.error('uncaught exception', { err: err?.message || String(err) });
});
