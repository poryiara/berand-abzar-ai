import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { PROJECT_ROOT, loadEnvFile } from './config.js';
import { silentLogger } from './log.js';

const DEFAULT_TIMEOUT_MS = 300_000;

/**
 * Manages one interactive Instagram login child process (instagrapi).
 * The password is passed over stdin only, never via argv/env/logs.
 */
export function createIgLoginManager({
  projectRoot = PROJECT_ROOT,
  pythonPath = null,
  scriptPath = null,
  sessionFile = null,
  log = silentLogger,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  // Pick up IG_BRIDGE_PROXY etc. from .env for the child (loadEnvFile keeps existing env).
  loadEnvFile(path.join(projectRoot, '.env'));

  const py = pythonPath || process.env.IG_LOGIN_PYTHON || path.join(projectRoot, '.venv', 'bin', 'python');
  const script = scriptPath || path.join(projectRoot, 'bridge', 'ig_login.py');
  const rawSession = sessionFile || process.env.IG_BRIDGE_SESSION_FILE || path.join('data', 'ig_session.json');
  const resolvedSession = path.isAbsolute(rawSession) ? rawSession : path.join(projectRoot, rawSession);

  let child = null;
  let buffer = '';
  let stderrTail = '';
  let timer = null;
  let mode = 'idle'; // idle | starting | waiting_code | verifying
  let firstResolve = null;
  let activeResolve = null;
  let earlyCode = '';
  let currentUser = '';

  function clearTimer() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function settle(result) {
    clearTimer();
    const resolve = activeResolve || firstResolve;
    firstResolve = null;
    activeResolve = null;
    mode = 'idle';
    if (resolve) resolve(result);
  }

  function killChild() {
    clearTimer();
    const c = child;
    child = null;
    buffer = '';
    if (c) {
      try {
        c.stdin.end();
      } catch {}
      try {
        c.kill('SIGTERM');
      } catch {}
      setTimeout(() => {
        try {
          c.kill('SIGKILL');
        } catch {}
      }, 1500).unref();
    }
  }

  function send(obj) {
    if (!child || !child.stdin || child.stdin.destroyed) return false;
    try {
      child.stdin.write(JSON.stringify(obj) + '\n');
      return true;
    } catch {
      return false;
    }
  }

  function armTimer(ms) {
    clearTimer();
    timer = setTimeout(() => {
      log.warn('ig login timed out', { mode });
      killChild();
      settle({
        ok: false,
        error: 'timeout',
        message: 'زمان ورود تمام شد؛ دوباره تلاش کن.',
      });
    }, ms);
    timer.unref?.();
  }

  function handleEvent(ev) {
    if (!ev || typeof ev !== 'object') return;
    if (ev.event === 'need_code') {
      if (earlyCode) {
        const code = earlyCode;
        earlyCode = '';
        mode = 'verifying';
        armTimer(timeoutMs);
        if (!send({ cmd: 'code', code })) {
          killChild();
          settle({ ok: false, error: 'bridge_down', message: 'ارتباط با سرویس ورود قطع شد.' });
        }
        return;
      }
      mode = 'waiting_code';
      armTimer(timeoutMs);
      settle({
        ok: false,
        need_code: true,
        message: typeof ev.message === 'string' ? ev.message : 'کد تایید را وارد کن.',
      });
      return;
    }
    if (ev.event === 'success') {
      const result = {
        ok: true,
        username: typeof ev.username === 'string' ? ev.username : currentUser,
      };
      killChild();
      settle(result);
      return;
    }
    if (ev.event === 'error') {
      const result = {
        ok: false,
        error: typeof ev.error === 'string' ? ev.error : 'login_failed',
        message: typeof ev.message === 'string' ? ev.message : 'ورود ناموفق بود.',
      };
      killChild();
      settle(result);
    }
  }

  function onStdout(chunk) {
    buffer += chunk.toString('utf8');
    if (buffer.length > 64 * 1024) buffer = buffer.slice(-16 * 1024);
    let idx;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      try {
        handleEvent(JSON.parse(line));
      } catch {
        // ignore non-protocol output
      }
    }
  }

  function start({ username, password, code = '' }) {
    cancel();
    currentUser = username;
    earlyCode = /^\d{6,8}$/.test(code) ? code : '';
    mode = 'starting';
    stderrTail = '';
    return new Promise((resolve) => {
      firstResolve = resolve;
      armTimer(timeoutMs);
      try {
        child = spawn(py, ['-u', script], {
          cwd: projectRoot,
          env: { ...process.env, IG_LOGIN_SESSION_FILE: resolvedSession, PYTHONIOENCODING: 'utf-8' },
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch (err) {
        log.error('ig login spawn failed', { err: err?.message || String(err) });
        settle({ ok: false, error: 'python_unavailable', message: 'سرویس ورود پایتون در دسترس نیست.' });
        return;
      }
      child.on('error', (err) => {
        log.error('ig login child error', { err: err?.message || String(err) });
        killChild();
        settle({ ok: false, error: 'python_unavailable', message: 'سرویس ورود پایتون در دسترس نیست.' });
      });
      child.stderr.on('data', (chunk) => {
        stderrTail = (stderrTail + chunk.toString('utf8')).slice(-4000);
      });
      child.on('exit', () => {
        if (mode === 'idle' || !child) return;
        clearTimer();
        log.warn('ig login helper exited', { stderrTail: stderrTail.slice(-300) });
        killChild();
        settle({ ok: false, error: 'login_failed', message: 'ورود ناموفق بود؛ دوباره تلاش کن.' });
      });
      child.stdout.on('data', onStdout);
      if (!send({ cmd: 'login', username, password })) {
        killChild();
        settle({ ok: false, error: 'python_unavailable', message: 'سرویس ورود پایتون در دسترس نیست.' });
      }
    });
  }

  function submitCode(code) {
    if (!child || mode !== 'waiting_code') {
      return Promise.resolve({
        ok: false,
        error: 'no_pending_login',
        message: 'اول یوزرنیم و پسورد را بزن، بعد کد تایید را وارد کن.',
      });
    }
    return new Promise((resolve) => {
      activeResolve = resolve;
      mode = 'verifying';
      armTimer(timeoutMs);
      if (!send({ cmd: 'code', code })) {
        killChild();
        settle({ ok: false, error: 'bridge_down', message: 'ارتباط با سرویس ورود قطع شد.' });
      }
    });
  }

  function cancel() {
    if (child) killChild();
    if (firstResolve || activeResolve) {
      settle({ ok: false, error: 'cancelled', message: 'ورود لغو شد.' });
    }
    mode = 'idle';
  }

  function status() {
    try {
      const data = JSON.parse(fs.readFileSync(resolvedSession, 'utf8'));
      const hasSession = Boolean(data && (data.authorization_data || data.cookies));
      const rawUser = data?.username;
      return {
        session: hasSession,
        username: typeof rawUser === 'string' && rawUser ? rawUser : null,
        pending: mode === 'waiting_code' || mode === 'verifying',
      };
    } catch {
      return { session: false, username: null, pending: mode === 'waiting_code' || mode === 'verifying' };
    }
  }

  function close() {
    cancel();
    killChild();
  }

  return { start, submitCode, cancel, status, close };
}
