#!/usr/bin/env python3
"""
Interactive Instagram login helper for the local HTML login page.

Speaks newline-delimited JSON on stdin/stdout so the Node server can drive the
instagrapi two-factor flow without restarting the login (the same client keeps
the challenge context alive while waiting for the 6-digit code).

Commands (stdin):
  {"cmd":"login","username":"...","password":"..."}
  {"cmd":"code","code":"123456"}
  {"cmd":"cancel"}

Events (stdout):
  {"event":"need_code","hint":"...","message":"..."}
  {"event":"success","username":"...","user_id":"..."}
  {"event":"error","error":"...","message":"..."}

The password only travels over the stdin pipe; the saved session file is
created atomically with mode 600 and never contains the password.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import queue
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SESSION_FILE = ROOT / "data" / "ig_session.json"
CODE_WAIT_SECONDS = 240


def emit(event: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(event, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _resolve_path(raw: str, default: Path) -> Path:
    path = Path(raw).expanduser() if raw.strip() else default
    if not path.is_absolute():
        path = ROOT / path
    return path


def _totp_code(secret: str) -> str:
    cleaned = secret.strip().replace(" ", "").upper()
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    key = base64.b32decode(cleaned + padding, casefold=True)
    counter = int(time.time() // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 10**6
    return f"{code:06d}"


def save_session(client: Any, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    settings = client.get_settings()
    if isinstance(settings, dict):
        settings.pop("password", None)
    tmp = path.with_name(path.name + ".tmp")
    old_umask = os.umask(0o077)
    try:
        tmp.write_text(json.dumps(settings, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    finally:
        os.umask(old_umask)


class CodeTimeout(Exception):
    pass


class LoginWorker:
    def __init__(self, session_file: Path):
        self.session_file = session_file
        self.code_event = threading.Event()
        self.code_value = ""
        self.code_lock = threading.Lock()
        self.waiting_for_code = False
        self.cancelled = False

    def provide_code(self, code: str) -> None:
        with self.code_lock:
            self.code_value = code.strip()
            self.code_event.set()

    def challenge_handler(self, _username: str, choice: Any) -> str:
        """Called by instagrapi while Instagram waits for the 2FA code."""
        hint = str(getattr(choice, "value", choice) or "")
        env_code = os.environ.get("IG_BRIDGE_2FA_CODE", "").strip()
        if env_code:
            return env_code
        totp_secret = os.environ.get("IG_BRIDGE_TOTP_SECRET", "").strip()
        if totp_secret:
            return _totp_code(totp_secret)
        with self.code_lock:
            if self.code_event.is_set() and self.code_value:
                return self.code_value
        self.waiting_for_code = True
        emit(
            {
                "event": "need_code",
                "hint": hint,
                "message": "کد تایید ۶ رقمی که اینستاگرام برای اکانت فرستاده را وارد کن (ایمیل، پیامک یا واتساپ).",
            }
        )
        if not self.code_event.wait(CODE_WAIT_SECONDS):
            raise CodeTimeout()
        self.waiting_for_code = False
        with self.code_lock:
            return self.code_value

    def run(self, username: str, password: str) -> None:
        try:
            self._login(username, password)
        except CodeTimeout:
            emit(
                {
                    "event": "error",
                    "error": "code_timeout",
                    "message": "زمان وارد کردن کد تایید تمام شد؛ دوباره دکمه ورود را بزن.",
                }
            )
        except Exception as exc:  # noqa: BLE001 - never leak secrets in the message
            emit(self._map_error(exc))

    def _login(self, username: str, password: str) -> None:
        from instagrapi import Client
        from instagrapi.exceptions import BadPassword, BadCredentials, ChallengeError, ChallengeRequired, PleaseWaitFewMinutes, TwoFactorRequired

        proxy = os.environ.get("IG_BRIDGE_PROXY", "").strip() or None
        client = Client(proxy=proxy)
        client.request_timeout = 30
        client.challenge_code_handler = self.challenge_handler

        try:
            client.login(username, password)
        except BadPassword as exc:
            raise exc
        except BadCredentials as exc:
            raise exc
        except ChallengeRequired as exc:
            raise exc
        except ChallengeError as exc:
            message = str(exc)
            if "profile-code" in message.lower() or "submission failed" in message.lower():
                emit(
                    {
                        "event": "error",
                        "error": "bad_code",
                        "message": "کد تایید درست نبود یا منقضی شده؛ یک بار دیگر ورود را بزن تا کد جدید بیاید.",
                    }
                )
                return
            raise exc
        except TwoFactorRequired as exc:
            if not self.waiting_for_code:
                # A two-step context we cannot resume; ask for a fresh try.
                emit(
                    {
                        "event": "error",
                        "error": "challenge_required",
                        "message": "اینستاگرام تایید دو مرحله‌ای خواست؛ دوباره ورود را بزن و کد تازه را وارد کن.",
                    }
                )
                return
            raise exc

        if not getattr(client, "user_id", None):
            emit(
                {
                    "event": "error",
                    "error": "login_failed",
                    "message": "ورود انجام نشد؛ دوباره تلاش کن.",
                }
            )
            return

        save_session(client, self.session_file)
        emit(
            {
                "event": "success",
                "username": str(getattr(client, "username", "") or username),
                "user_id": str(getattr(client, "user_id", "") or ""),
            }
        )

    def _map_error(self, exc: Exception) -> dict[str, Any]:
        name = type(exc).__name__
        text = str(exc).lower()
        if name in ("BadPassword", "BadCredentials") or "bad_password" in text or "invalid_user" in text:
            return {
                "event": "error",
                "error": "bad_credentials",
                "message": "یوزرنیم یا پسورد درست نیست. دوباره بررسی کن.",
            }
        if name == "PleaseWaitFewMinutes" or "please wait" in text:
            return {
                "event": "error",
                "error": "rate_limited",
                "message": "اینستاگرام موقتاً ورود را محدود کرده؛ چند دقیقه صبر کن و دوباره امتحان کن.",
            }
        if name == "ClientNeedsUpgradeError" or "needs_upgrade" in text or "out of date" in text:
            return {
                "event": "error",
                "error": "needs_upgrade",
                "message": "اینستاگرام ورود با این نسخه را موقتاً رد کرد؛ چند دقیقه بعد دوباره تلاش کن یا از روش sessionid استفاده کن.",
            }
        if name in ("ChallengeRequired", "ChallengeError", "ChallengeUnknownStep", "CaptchaChallengeRequired"):
            return {
                "event": "error",
                "error": "challenge_required",
                "message": "اینستاگرام یک بررسی امنیتی خواسته؛ از اپ اینستاگرام وارد شو، «این من بودم» را بزن و بعد دوباره تلاش کن.",
            }
        if name in ("TwoFactorRequired",):
            return {
                "event": "error",
                "error": "two_factor_required",
                "message": "کد تایید قبول نشد؛ دوباره ورود را بزن تا کد تازه فرستاده شود.",
            }
        return {
            "event": "error",
            "error": "login_failed",
            "message": f"ورود ناموفق بود ({name}).",
        }


def main() -> int:
    session_file = _resolve_path(os.environ.get("IG_LOGIN_SESSION_FILE", ""), DEFAULT_SESSION_FILE)
    commands: "queue.Queue[dict[str, Any] | None]" = queue.Queue()
    worker: LoginWorker | None = None
    worker_thread: threading.Thread | None = None
    done = threading.Event()

    def reader() -> None:
        try:
            for line in sys.stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    commands.put(json.loads(line))
                except ValueError:
                    continue
        finally:
            commands.put(None)

    threading.Thread(target=reader, daemon=True).start()

    while not done.is_set():
        try:
            cmd = commands.get(timeout=0.2)
        except queue.Empty:
            if worker_thread is not None and not worker_thread.is_alive():
                done.set()
            continue
        if cmd is None:
            break
        name = cmd.get("cmd")
        if name == "login":
            username = str(cmd.get("username") or "").strip()
            password = str(cmd.get("password") or "")
            if not username or not password:
                emit({"event": "error", "error": "bad_input", "message": "یوزرنیم و پسورد را وارد کن."})
                done.set()
                continue
            if worker_thread is not None and worker_thread.is_alive():
                worker.cancelled = True  # type: ignore[union-attr]
            worker = LoginWorker(session_file)
            worker_thread = threading.Thread(target=worker.run, args=(username, password), daemon=True)
            worker_thread.start()
        elif name == "code":
            code = str(cmd.get("code") or "").strip()
            if worker is not None and worker_thread is not None and worker_thread.is_alive():
                worker.provide_code(code)
        elif name == "cancel":
            done.set()

    # Give a tiny moment for the last event to flush before exiting.
    try:
        sys.stdout.flush()
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
