#!/usr/bin/env python3
"""
Local Instagram DM bridge (unofficial instagrapi client) for Berand Abzar AI.

What it does:
  1. Logs into the store's own Instagram account using (in order):
       - a saved session file  (data/ig_session.json)
       - IG_BRIDGE_SESSIONID   (the `sessionid` cookie; no password/2FA needed)
       - IG_BRIDGE_USERNAME + IG_BRIDGE_PASSWORD (optional TOTP/2FA code)
  2. Polls recent direct threads on a gentle interval.
  3. For every new incoming text DM, asks the local Node bot
     (POST $BRIDGE_URL/api/bridge/incoming with x-bridge-token).
  4. Sends the bot's reply back with instagrapi. CTA replies are sent as text
     with NO raw link; the link is then attached as a tappable link card
     ("مشاهده محصولات") or, depending on IG_BRIDGE_LINK_MODE, as a link message.

This uses Instagram's private API, not Meta's official Messaging API:
keep the poll interval sane, never commit data/ig_session.json, and treat the
session file like a password. Run: .venv/bin/python bridge/ig_bridge.py
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import signal
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib import request as urlrequest
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SESSION_FILE = ROOT / "data" / "ig_session.json"
DEFAULT_STATE_FILE = ROOT / "data" / "bridge_state.json"
DEFAULT_BRIDGE_URL = "http://127.0.0.1:3000"
DEFAULT_BUTTON_TITLE = "مشاهده محصولات"
DEFAULT_BUTTON_URL = "https://Berandabzar.ir"
MIN_BRIDGE_TOKEN_LEN = 24
SEEN_TTL_SEC = 3 * 24 * 3600
SEEN_MAX = 5000
MAX_SEND_ATTEMPTS = 3
POLL_MIN_SECONDS = 8
LINK_MODES = ("card", "text", "none")


class BridgeError(Exception):
    pass


class BridgeConfigError(BridgeError):
    pass


def log(message: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [bridge] {message}", flush=True)


def mask(value: Any) -> str:
    text = str(value or "")
    if not text:
        return "***"
    return f"***{text[-4:]}" if len(text) > 4 else "***"


def _int(value: Any, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _float(value: Any, default: float) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def _bool(value: Any, default: bool = False) -> bool:
    if value is None or str(value).strip() == "":
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def load_env_file(path: Path = ROOT / ".env") -> None:
    """Load KEY=VALUE lines from .env; real environment variables win."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ.setdefault(key, value)


def _resolve_path(raw: str, default: Path) -> Path:
    path = Path(raw).expanduser() if raw.strip() else default
    if not path.is_absolute():
        path = ROOT / path
    return path


class Config:
    def __init__(self, env: dict[str, str]):
        get = env.get
        self.bridge_url = (get("BRIDGE_URL") or DEFAULT_BRIDGE_URL).strip().rstrip("/")
        self.bridge_token = (get("BRIDGE_TOKEN") or "").strip()
        self.username = (get("IG_BRIDGE_USERNAME") or "").strip()
        self.password = get("IG_BRIDGE_PASSWORD") or ""
        self.sessionid = (get("IG_BRIDGE_SESSIONID") or "").strip()
        self.session_file = _resolve_path(get("IG_BRIDGE_SESSION_FILE") or "", DEFAULT_SESSION_FILE)
        self.state_file = _resolve_path(get("IG_BRIDGE_STATE_FILE") or "", DEFAULT_STATE_FILE)
        self.poll_seconds = max(POLL_MIN_SECONDS, _int(get("IG_BRIDGE_POLL_SECONDS"), 20))
        self.max_age_sec = max(1, _int(get("IG_BRIDGE_MAX_AGE_MIN"), 10)) * 60
        self.thread_limit = _clamp(_int(get("IG_BRIDGE_THREAD_LIMIT"), 15), 1, 50)
        self.thread_messages = _clamp(_int(get("IG_BRIDGE_THREAD_MESSAGES"), 10), 1, 50)
        self.include_requests = _bool(get("IG_BRIDGE_INCLUDE_REQUESTS"), True)
        link_mode = (get("IG_BRIDGE_LINK_MODE") or "card").strip().lower()
        self.link_mode = link_mode if link_mode in LINK_MODES else "card"
        self.dry_run = _bool(get("IG_BRIDGE_DRY_RUN"), False)
        self.totp_secret = (get("IG_BRIDGE_TOTP_SECRET") or "").strip().replace(" ", "")
        self.twofa_code = (get("IG_BRIDGE_2FA_CODE") or "").strip()
        self.challenge_code = (get("IG_BRIDGE_CHALLENGE_CODE") or "").strip()
        self.proxy = (get("IG_BRIDGE_PROXY") or "").strip()
        self.request_timeout = _clamp(_int(get("IG_BRIDGE_TIMEOUT_SEC"), 30), 5, 120)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Config":
        return cls(dict(os.environ if env is None else env))

    def validate(self) -> None:
        if len(self.bridge_token) < MIN_BRIDGE_TOKEN_LEN:
            raise BridgeConfigError(
                "BRIDGE_TOKEN is missing or shorter than 24 characters. "
                "Generate one with: openssl rand -hex 32"
            )
        if not self.bridge_url.startswith(("http://127.0.0.1", "http://localhost")):
            raise BridgeConfigError("BRIDGE_URL must point to the local Node server (127.0.0.1 / localhost)")
        if not (self.session_file.exists() or self.sessionid or (self.username and self.password)):
            raise BridgeConfigError(
                "No Instagram login configured. Set IG_BRIDGE_SESSIONID (easiest), or "
                "IG_BRIDGE_USERNAME + IG_BRIDGE_PASSWORD."
            )


def totp_code(secret: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP (SHA1) compatible with Google Authenticator secrets."""
    cleaned = secret.strip().replace(" ", "").upper()
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    key = base64.b32decode(cleaned + padding, casefold=True)
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code:0{digits}d}"


class SeenState:
    """Bounded, persistent set of handled Instagram message ids."""

    def __init__(self, path: Path, now_fn: Callable[[], float] = time.time):
        self.path = path
        self.now_fn = now_fn
        self.entries: dict[str, int] = {}
        self._dirty = False
        self.load()

    def load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        raw = data.get("seen") if isinstance(data, dict) else None
        if not isinstance(raw, dict):
            return
        for mid, ts in raw.items():
            if isinstance(mid, str) and mid and isinstance(ts, (int, float)):
                self.entries[mid] = int(ts)

    def prune(self, now: float | None = None) -> None:
        now = self.now_fn() if now is None else now
        cutoff = now - SEEN_TTL_SEC
        self.entries = {mid: ts for mid, ts in self.entries.items() if ts >= cutoff}
        if len(self.entries) > SEEN_MAX:
            newest = sorted(self.entries.items(), key=lambda item: item[1], reverse=True)[:SEEN_MAX]
            self.entries = dict(newest)

    def seen(self, mid: str) -> bool:
        ts = self.entries.get(mid)
        if ts is None:
            return False
        if self.now_fn() - ts > SEEN_TTL_SEC:
            return False
        return True

    def mark(self, mid: str, ts: float | None = None) -> None:
        self.entries[mid] = int(ts if ts is not None else self.now_fn())
        self._dirty = True

    def save(self) -> None:
        if not self._dirty and self.path.exists():
            self.prune()
            return
        self.prune()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        tmp = self.path.with_name(self.path.name + ".tmp")
        old_umask = os.umask(0o077)
        try:
            tmp.write_text(
                json.dumps({"seen": self.entries}, ensure_ascii=False, separators=(",", ":")),
                encoding="utf-8",
            )
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
            self._dirty = False
        finally:
            os.umask(old_umask)


def message_epoch(message: Any) -> float:
    ts = getattr(message, "timestamp", None)
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts.timestamp()
    if isinstance(ts, (int, float)):
        return float(ts)
    return 0.0


def message_text(message: Any) -> str:
    text = getattr(message, "text", None)
    if isinstance(text, str) and text.strip():
        return text.strip()
    link = getattr(message, "link", None)
    if link is not None:
        candidate = getattr(link, "text", None) or getattr(link, "url", None)
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return ""


def collect_candidates(
    threads: list[Any] | None,
    my_user_id: Any,
    now_ts: float,
    max_age_sec: float,
    seen_state: SeenState,
) -> list[dict[str, Any]]:
    """Incoming 1:1 text messages worth answering, oldest first."""
    events: list[dict[str, Any]] = []
    in_batch: set[str] = set()
    my_id = str(my_user_id or "")
    for thread in threads or []:
        if getattr(thread, "is_group", False):
            continue
        thread_id = str(getattr(thread, "id", "") or getattr(thread, "pk", "") or "")
        if not thread_id:
            continue
        for message in getattr(thread, "messages", None) or []:
            mid = str(getattr(message, "id", "") or "")
            if not mid or mid in in_batch:
                continue
            if getattr(message, "is_sent_by_viewer", False):
                continue
            user_id = str(getattr(message, "user_id", "") or "")
            if not user_id or (my_id and user_id == my_id):
                continue
            item_type = str(getattr(message, "item_type", "") or "").lower()
            if item_type not in ("text", "link"):
                continue
            text = message_text(message)
            if not text:
                continue
            ts = message_epoch(message)
            if ts <= 0 or ts < now_ts - max_age_sec or ts > now_ts + 300:
                continue
            if seen_state.seen(mid):
                continue
            in_batch.add(mid)
            events.append(
                {
                    "mid": mid,
                    "sender_id": user_id,
                    "thread_id": thread_id,
                    "text": text[:1500],
                    "timestamp": ts,
                }
            )
    events.sort(key=lambda event: event["timestamp"])
    return events


def save_session(client: Any, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    old_umask = os.umask(0o077)
    try:
        client.dump_settings(str(tmp))
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    finally:
        os.umask(old_umask)


def _challenge_handler(config: Config) -> Callable[[str, Any], str]:
    def handler(username: str, choice: Any) -> str:
        if config.challenge_code:
            return config.challenge_code
        label = getattr(choice, "value", choice)
        return input(f"کد تایید اینستاگرام برای {username} ({label}): ").strip()

    return handler


def login_client(config: Config, client_cls: Any, log_fn: Callable[[str], None] = log) -> Any:
    """Return an authenticated instagrapi Client (saved session -> sessionid -> password)."""
    # 1) Reuse a saved session when it still works.
    if config.session_file.exists():
        try:
            client = client_cls(proxy=config.proxy or None)
            client.request_timeout = config.request_timeout
            client.load_settings(str(config.session_file))
            client.account_info()  # raises LoginRequired if the session is dead
            log_fn(f"logged in from saved session ({mask(getattr(client, 'user_id', ''))})")
            return client
        except Exception as exc:  # noqa: BLE001 - any failure means "fall through to fresh login"
            log_fn(f"saved session not usable ({type(exc).__name__})")

    client = client_cls(proxy=config.proxy or None)
    client.request_timeout = config.request_timeout

    # 2) sessionid cookie: the simplest and most reliable way for personal accounts.
    if config.sessionid:
        client.login_by_sessionid(config.sessionid)
        save_session(client, config.session_file)
        log_fn(f"logged in with IG_BRIDGE_SESSIONID ({mask(getattr(client, 'username', '') or client.user_id)})")
        return client

    # 3) username + password (may hit a 2FA / challenge step).
    if config.username and config.password:
        client.challenge_code_handler = _challenge_handler(config)
        code = config.twofa_code
        if not code and config.totp_secret:
            code = totp_code(config.totp_secret)
        try:
            client.login(config.username, config.password, verification_code=code)
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ != "TwoFactorRequired":
                raise
            if not code and sys.stdin.isatty():
                code = input("کد تایید دو مرحله‌ای اینستاگرام: ").strip()
            if not code:
                raise
            client.login(config.username, config.password, verification_code=code)
        save_session(client, config.session_file)
        log_fn(f"logged in with username/password ({mask(getattr(client, 'user_id', ''))})")
        return client

    raise BridgeConfigError("No Instagram login available after session file was rejected.")


def fetch_threads(client: Any, config: Config, log_fn: Callable[[str], None] = log) -> list[Any]:
    threads = list(
        client.direct_threads(
            amount=config.thread_limit,
            thread_message_limit=config.thread_messages,
        )
    )
    if config.include_requests:
        known = {str(getattr(thread, "id", "")) for thread in threads}
        try:
            for thread in client.direct_pending_inbox(amount=min(config.thread_limit, 20)):
                thread_id = str(getattr(thread, "id", ""))
                if thread_id and thread_id not in known:
                    known.add(thread_id)
                    threads.append(thread)
        except Exception as exc:  # noqa: BLE001 - pending inbox is optional
            log_fn(f"pending inbox unavailable ({type(exc).__name__})")
    return threads


def ask_bot(
    config: Config,
    event: dict[str, Any],
    opener: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    open_url = opener or urlrequest.urlopen
    payload = json.dumps(
        {"mid": event["mid"], "senderId": event["sender_id"], "text": event["text"]},
        ensure_ascii=False,
    ).encode("utf-8")
    request = urlrequest.Request(
        f"{config.bridge_url}/api/bridge/incoming",
        data=payload,
        method="POST",
        headers={
            "content-type": "application/json; charset=utf-8",
            "accept": "application/json",
            "x-bridge-token": config.bridge_token,
        },
    )
    try:
        with open_url(request, timeout=30) as response:
            raw = response.read(64 * 1024)
    except HTTPError as exc:
        raise BridgeError(f"bot_http_{exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise BridgeError(f"bot_unreachable: {type(exc).__name__}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BridgeError("bot_bad_json") from exc
    if not isinstance(data, dict):
        raise BridgeError("bot_bad_response")
    return data


def _thread_ids(thread_id: Any) -> list[int]:
    return [int(str(thread_id))]


def send_text(client: Any, thread_id: Any, text: str) -> Any:
    clean = str(text or "").strip()[:1000]
    return client.direct_send(clean, thread_ids=_thread_ids(thread_id))


def send_link_card(client: Any, thread_id: Any, title: str, url: str) -> Any:
    """
    Send a link message with a custom caption ("مشاهده محصولات") and the URL as
    the link target. Mirror of instagrapi's own link branch in direct_send()
    with the caption decoupled from the URL so no raw link sits in the text.
    """
    token = client.generate_mutation_token()
    nav_chain = (
        "1qT:feed_timeline:1,1qT:feed_timeline:2,1qT:feed_timeline:3,"
        "7Az:direct_inbox:4,7Az:direct_inbox:5,5rG:direct_thread:7"
    )
    kwargs = {
        "action": "send_item",
        "is_x_transport_forward": "false",
        "send_silently": "false",
        "is_shh_mode": "0",
        "send_attribution": "message_button",
        "client_context": token,
        "device_id": client.android_device_id,
        "mutation_token": token,
        "_uuid": client.uuid,
        "btt_dual_send": "false",
        "nav_chain": nav_chain,
        "is_ae_dual_send": "false",
        "offline_threading_id": token,
        "link_text": str(title or DEFAULT_BUTTON_TITLE)[:100],
        "link_urls": json.dumps([url or DEFAULT_BUTTON_URL]),
        "thread_ids": json.dumps(_thread_ids(thread_id)),
    }
    return client.private_request(
        "direct_v2/threads/broadcast/link/",
        data=client.with_default_data(kwargs),
        with_signature=False,
        headers={"X-IG-Nav-Chain": nav_chain},
    )


def deliver_reply(
    client: Any,
    config: Config,
    thread_id: Any,
    payload: dict[str, Any],
    log_fn: Callable[[str], None] = log,
) -> None:
    """Send the bot's reply and, for CTA replies, the store link without putting it in the text."""
    reply = str(payload.get("reply") or "").strip()
    if not reply:
        raise BridgeError("empty_reply")
    if config.dry_run:
        log_fn(
            f"[dry-run] would reply to {mask(thread_id)} intent={payload.get('intent')} "
            f"cta={bool(payload.get('cta'))}"
        )
        return
    send_text(client, thread_id, reply)

    button = payload.get("button") if isinstance(payload.get("button"), dict) else {}
    url = str(button.get("url") or "")
    title = str(button.get("title") or DEFAULT_BUTTON_TITLE)
    if payload.get("cta") and url in (DEFAULT_BUTTON_URL, DEFAULT_BUTTON_URL + "/"):
        if config.link_mode == "card":
            try:
                send_link_card(client, thread_id, title, DEFAULT_BUTTON_URL)
            except Exception as exc:  # noqa: BLE001 - fall back to a plain link message
                log_fn(f"link card failed ({type(exc).__name__}); sending a link message instead")
                send_text(client, thread_id, f"{title}\n{DEFAULT_BUTTON_URL}")
        elif config.link_mode == "text":
            send_text(client, thread_id, f"{title}\n{DEFAULT_BUTTON_URL}")

    try:
        client.direct_send_seen(int(str(thread_id)))
    except Exception:  # noqa: BLE001 - marking as seen is best-effort
        pass


def run(config: Config, client_cls: Any, stop_event: threading.Event | None = None) -> None:
    stop = stop_event or threading.Event()
    state = SeenState(config.state_file)
    client = login_client(config, client_cls)
    log(
        f"bridge started: poll={config.poll_seconds}s max_age={config.max_age_sec // 60}min "
        f"link_mode={config.link_mode} dry_run={config.dry_run}"
    )
    pending: list[dict[str, Any]] = []
    ask_failures: dict[str, int] = {}

    while not stop.is_set():
        try:
            # Retry replies that failed to send because of a transient error.
            if pending:
                remaining: list[dict[str, Any]] = []
                for item in pending:
                    try:
                        deliver_reply(client, config, item["thread_id"], item["payload"])
                        state.mark(item["mid"])
                        state.save()
                        log(f"retried reply to {mask(item['thread_id'])} ok")
                    except Exception as exc:  # noqa: BLE001
                        item["attempts"] += 1
                        log(
                            f"send retry failed for {mask(item['thread_id'])} "
                            f"({type(exc).__name__}, attempt {item['attempts']})"
                        )
                        if item["attempts"] < MAX_SEND_ATTEMPTS:
                            remaining.append(item)
                        else:
                            state.mark(item["mid"])
                            state.save()
                pending = remaining

            now_ts = time.time()
            threads = fetch_threads(client, config)
            events = collect_candidates(threads, getattr(client, "user_id", ""), now_ts, config.max_age_sec, state)
            state.save()

            for event in events:
                try:
                    payload = ask_bot(config, event)
                except BridgeError as exc:
                    attempts = ask_failures.get(event["mid"], 0) + 1
                    ask_failures[event["mid"]] = attempts
                    log(f"bot request failed for {mask(event['sender_id'])} ({exc}; attempt {attempts})")
                    if attempts >= MAX_SEND_ATTEMPTS:
                        state.mark(event["mid"])
                        state.save()
                        ask_failures.pop(event["mid"], None)
                    continue
                ask_failures.pop(event["mid"], None)

                if payload.get("reply"):
                    try:
                        deliver_reply(client, config, event["thread_id"], payload)
                        state.mark(event["mid"])
                        log(
                            f"replied to {mask(event['sender_id'])} intent={payload.get('intent')} "
                            f"source={payload.get('source')} cta={bool(payload.get('cta'))}"
                        )
                    except Exception as exc:  # noqa: BLE001
                        log(f"send failed for {mask(event['thread_id'])} ({type(exc).__name__}); queued for retry")
                        pending.append(
                            {
                                "mid": event["mid"],
                                "thread_id": event["thread_id"],
                                "payload": payload,
                                "attempts": 1,
                            }
                        )
                    state.save()
                else:
                    state.mark(event["mid"])
                    state.save()
                    log(f"ignored message from {mask(event['sender_id'])} reason={payload.get('reason')}")
        except Exception as exc:  # noqa: BLE001 - keep the bridge alive across poll errors
            log(f"poll failed ({type(exc).__name__}: {str(exc)[:160]})")
            if type(exc).__name__ in ("LoginRequired", "ChallengeRequired", "ClientLoginRequired", "SessionExpired"):
                try:
                    client = login_client(config, client_cls)
                    log("re-login ok")
                except Exception as login_exc:  # noqa: BLE001
                    log(f"re-login failed ({type(login_exc).__name__}); check IG_BRIDGE_SESSIONID / username")
                    stop.wait(min(60, config.poll_seconds * 3))
                    continue

        stop.wait(config.poll_seconds)

    state.save()
    log("bridge stopped")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Berand Abzar local Instagram DM bridge (instagrapi)")
    parser.add_argument("--check", action="store_true", help="validate config and exit")
    parser.add_argument("--login-only", action="store_true", help="login, save the session file, then exit")
    args = parser.parse_args(argv)

    load_env_file()
    try:
        config = Config.from_env()
        config.validate()
    except BridgeConfigError as exc:
        print(f"Bridge config error: {exc}", file=sys.stderr)
        return 2

    try:
        from instagrapi import Client as client_cls
    except ImportError:
        print(
            "instagrapi is not installed. Run: python3 -m venv .venv && .venv/bin/pip install -r bridge/requirements.txt",
            file=sys.stderr,
        )
        return 2

    if args.check:
        print("Bridge config OK (BRIDGE_TOKEN, login method and BRIDGE_URL are set).")
        return 0

    if args.login_only:
        try:
            client = login_client(config, client_cls)
        except Exception as exc:  # noqa: BLE001
            print(f"Login failed: {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr)
            return 1
        print(f"Login OK ({mask(getattr(client, 'username', '') or getattr(client, 'user_id', ''))}); session saved.")
        return 0

    stop = threading.Event()

    def _stop(_signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    try:
        run(config, client_cls, stop)
    except BridgeConfigError as exc:
        print(f"Bridge config error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - top-level login failure
        print(f"Bridge failed to start: {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
