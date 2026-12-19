#!/usr/bin/env python3
"""
Two-phase Instagram login for headless CI runners (instagrapi CAA/Bloks flow).

GitHub Actions has no terminal to type a code into, and each workflow run is a
fresh machine. So the login is split in two phases that communicate through an
encrypted state file:

  Phase 1 -- ``request_login(username, password, method="auto", totp_secret="")``
    * Runs the normal Android CAA login.
    * No 2FA on the account  -> returns {"status": "logged_in", "client": ...}
    * 2FA required           -> opens the Bloks two-step entrypoint + method
      picker, detects which methods the account actually offers (SMS, WhatsApp,
      TOTP app, backup codes), picks one ("auto" = the most convenient available
      method, or the explicit ``method``), calls the method selection endpoint
      which makes Instagram send the code, and returns
      {"status": "need_code", "state": {...}, ...}.
    * If a TOTP secret is configured and TOTP is the chosen method, the code is
      generated and verified immediately, so no second phase is needed.

  Phase 2 -- ``verify_login(state, code)``
    * Restores the encrypted state (client settings + two-step context) into a
      fresh instagrapi Client, submits the code through the Bloks verify
      endpoint, applies the embedded login response and returns the logged-in
      client.

Every failure is raised as ``LoginError(code, message)`` where ``message`` is a
safe Persian user-facing sentence and never contains passwords, cookies or raw
Instagram payloads.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import time
from pathlib import Path
from typing import Any

STATE_VERSION = 1
STATE_MAX_AGE_SECONDS = 15 * 60
METHODS = ("totp", "sms", "whatsapp", "backup_codes")
METHOD_ALIASES = {
    "totp": "totp",
    "app": "totp",
    "authenticator": "totp",
    "sms": "sms",
    "text": "sms",
    "whatsapp": "whatsapp",
    "whats_app": "whatsapp",
    "wa": "whatsapp",
    "backup_codes": "backup_codes",
    "backup_code": "backup_codes",
    "backup": "backup_codes",
    "recovery": "backup_codes",
}
# Order used when method="auto" (a configured TOTP secret moves totp first).
AUTO_PRIORITY = ("sms", "whatsapp", "totp", "backup_codes")

DEFAULT_MESSAGES = {
    "bad_input": "یوزرنیم یا پسورد خالی است؛ Secret های IG_BRIDGE_USERNAME و IG_BRIDGE_PASSWORD را تنظیم کن.",
    "bad_method": "روش تایید انتخاب‌شده معتبر نیست. یکی از auto، whatsapp، sms، totp یا backup_codes را انتخاب کن.",
    "bad_code_format": "کد تایید معتبر نیست؛ کد را دوباره بررسی کن.",
    "bad_credentials": "یوزرنیم یا پسورد اینستاگرام درست نیست. Secret های IG_BRIDGE_USERNAME و IG_BRIDGE_PASSWORD را بررسی کن.",
    "two_factor_required": "اینستاگرام تایید دو مرحله‌ای خواسته اما پاسخ آن قابل ادامه نبود؛ چند دقیقه بعد دوباره IG Login را اجرا کن.",
    "code_rejected": "کد تایید درست نبود یا منقضی شده است. یک بار دیگر مرحله اول (بدون کد) را اجرا کن تا کد تازه فرستاده شود.",
    "method_unavailable": "این روش تایید برای این اکانت فعال نیست؛ روش دیگری را انتخاب کن.",
    "state_missing": "اطلاعات مرحله اول لاگین پیدا نشد. اول IG Login را بدون کد اجرا کن تا کد تایید فرستاده شود.",
    "state_expired": "زمان مرحله اول لاگین تمام شده است؛ IG Login را دوباره بدون کد اجرا کن تا کد تازه فرستاده شود.",
    "state_invalid": "اطلاعات ذخیره‌شده مرحله اول لاگین معتبر نیست؛ مرحله اول را دوباره اجرا کن.",
    "rate_limited": "اینستاگرام موقتاً ورود را محدود کرده است؛ چند دقیقه صبر کن و دوباره تلاش کن.",
    "challenge_required": "اینستاگرام یک بررسی امنیتی خواسته است. با اپلیکیشن اینستاگرام وارد شو، «این من بودم» را بزن و بعد دوباره IG Login را اجرا کن.",
    "needs_upgrade": "اینستاگرام ورود با این نسخه را رد کرد؛ کمی بعد دوباره تلاش کن.",
    "network": "اتصال به اینستاگرام برقرار نشد (ممکن است IP اجراکننده موقتاً مسدود باشد). کمی بعد دوباره تلاش کن.",
    "missing_dependency": "کتابخانه instagrapi نصب نیست؛ مرحله نصب وابستگی‌ها را بررسی کن.",
    "login_failed": "ورود به اینستاگرام انجام نشد؛ دوباره تلاش کن.",
}


class LoginError(Exception):
    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or DEFAULT_MESSAGES.get(code, "ورود به اینستاگرام انجام نشد.")
        super().__init__(self.message)


class _ChallengeCodeRequired(Exception):
    """Raised by the instagrapi challenge handler so it never blocks on input()."""


def _no_interactive_challenge(_username: str, _choice: Any) -> str:
    raise _ChallengeCodeRequired("interactive challenge code is not available in CI")


def normalize_method(raw: Any) -> str:
    value = str(raw or "auto").strip().lower().replace("-", "_").replace(" ", "_")
    if not value or value == "auto":
        return "auto"
    return METHOD_ALIASES.get(value, "")


def normalize_code(raw: Any) -> str:
    return re.sub(r"[\s-]+", "", str(raw or "").strip())


def totp_code(secret: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP (SHA1) compatible with authenticator-app secrets."""
    cleaned = re.sub(r"\s+", "", str(secret or "")).upper()
    if not cleaned:
        raise LoginError("bad_input", "کد TOTP قابل تولید نیست؛ Secret مربوط به Authenticator را بررسی کن.")
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        key = base64.b32decode(cleaned + padding, casefold=True)
    except Exception:  # noqa: BLE001
        raise LoginError("bad_input", "Secret اپ Authenticator معتبر نیست (باید Base32 باشد).") from None
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code:0{digits}d}"


def _new_client(proxy: str = "", request_timeout: int = 30) -> Any:
    try:
        from instagrapi import Client
    except ImportError:
        raise LoginError("missing_dependency") from None
    client = Client(proxy=(proxy or None))
    client.request_timeout = max(5, min(120, int(request_timeout or 30)))
    client.challenge_code_handler = _no_interactive_challenge
    # A fresh client must not silently reuse a cached session.
    client.username = ""
    return client


def _all_strings(value: Any, output: list[str], depth: int = 0) -> None:
    if depth > 12 or len(output) > 20000:
        return
    if isinstance(value, str):
        output.append(value)
    elif isinstance(value, dict):
        for child in value.values():
            _all_strings(child, output, depth + 1)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _all_strings(child, output, depth + 1)


def _all_text(*blobs: Any) -> str:
    strings: list[str] = []
    for blob in blobs:
        _all_strings(blob, strings)
    return "\n".join(strings).lower()


def _find_bool_flag(value: Any, key: str, depth: int = 0) -> bool | None:
    if depth > 10:
        return None
    if isinstance(value, dict):
        if key in value:
            raw = value[key]
            if isinstance(raw, bool):
                return raw
            if isinstance(raw, (int, float)):
                return bool(raw)
            if isinstance(raw, str):
                lowered = raw.strip().lower()
                if lowered in ("1", "true", "yes"):
                    return True
                if lowered in ("0", "false", "no"):
                    return False
        for child in value.values():
            found = _find_bool_flag(child, key, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for child in value:
            found = _find_bool_flag(child, key, depth + 1)
            if found is not None:
                return found
    return None


_METHOD_PATTERNS = {
    "totp": re.compile(r"(?<![a-z0-9])totp(?![a-z0-9])|authenticator|authentication_app|two_factor_authentication"),
    "sms": re.compile(r"(?<![a-z0-9])sms(?![a-z0-9])|two_factor_sms"),
    "whatsapp": re.compile(r"whatsapp|whats_app"),
    "backup_codes": re.compile(r"backup[_ -]?codes?|recovery[_ -]?codes?"),
}
_FLAG_KEYS = {
    "totp": ("totp_two_factor_on", "totp_enabled"),
    "sms": ("sms_two_factor_on", "sms_enabled"),
    "whatsapp": ("whatsapp_two_factor_on", "whatsapp_enabled"),
    "backup_codes": ("backup_codes_enabled", "has_backup_codes"),
}


def detect_methods(*blobs: Any) -> list[str]:
    """Return the two-step methods advertised by Bloks entrypoint/picker payloads.

    Only string *values* are inspected (never dict keys), so boolean flags such
    as ``"sms_two_factor_on": false`` cannot be mistaken for an available method.
    """
    text = _all_text(*blobs)
    flags: dict[str, bool | None] = {}
    for method in METHODS:
        flag: bool | None = None
        for key in _FLAG_KEYS.get(method, ()):
            for blob in blobs:
                found = _find_bool_flag(blob, key)
                if found is not None:
                    flag = found
                    break
            if flag is not None:
                break
        flags[method] = flag

    available: list[str] = []
    for method in METHODS:
        if flags.get(method) is False:
            continue
        if _METHOD_PATTERNS[method].search(text) or flags.get(method) is True:
            available.append(method)
    return available


def _find_context(value: Any, depth: int = 0) -> str:
    if depth > 8:
        return ""
    if isinstance(value, dict):
        raw = value.get("two_step_verification_context")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        for key, child in value.items():
            if key == "response":
                continue
            found = _find_context(child, depth + 1)
            if found:
                return found
    elif isinstance(value, (list, tuple)):
        for child in value:
            found = _find_context(child, depth + 1)
            if found:
                return found
    return ""


def _extract_context(exc: Exception) -> str:
    attr = getattr(exc, "two_step_verification_context", "")
    if isinstance(attr, str) and attr.strip():
        return attr.strip()
    try:
        return _find_context(vars(exc))
    except TypeError:
        return ""


def _looks_like_rejected_method(result: Any) -> bool:
    text = _all_text(result)
    for marker in (
        "invalid_method",
        "invalid method",
        "method_not_available",
        "method_unavailable",
        "unsupported_method",
        "unsupported method",
        "no_method_available",
        "method is not available",
        "method is not supported",
    ):
        if marker in text:
            return True
    return False


def _looks_like_rejected_code(result: Any) -> bool:
    text = _all_text(result)
    for marker in (
        "invalid_code",
        "invalid code",
        "wrong_code",
        "wrong code",
        "incorrect_code",
        "incorrect code",
        "code_expired",
        "code has expired",
        "expired_code",
        "bad_code",
    ):
        if marker in text:
            return True
    return False


def _map_exception(exc: Exception) -> LoginError:
    if isinstance(exc, LoginError):
        return exc
    if isinstance(exc, _ChallengeCodeRequired):
        return LoginError("challenge_required")
    name = type(exc).__name__
    text = str(exc).lower()
    if name in ("BadPassword", "BadCredentials") or any(
        marker in text
        for marker in (
            "bad_password",
            "invalid_user",
            "incorrect password",
            "password is incorrect",
            "invalid credentials",
            "wrong password",
            "invalid password",
        )
    ):
        return LoginError("bad_credentials")
    if name == "PleaseWaitFewMinutes" or "please wait" in text or "rate_limit" in text or "too many requests" in text:
        return LoginError("rate_limited")
    if name in (
        "ChallengeRequired",
        "ChallengeError",
        "ChallengeUnknownStep",
        "CaptchaChallengeRequired",
        "CheckpointRequired",
    ):
        return LoginError("challenge_required")
    if name in ("TwoFactorRequired",):
        return LoginError("two_factor_required")
    if name == "ClientNeedsUpgradeError" or "needs_upgrade" in text or "out of date" in text:
        return LoginError("needs_upgrade")
    if name in (
        "ConnectionError",
        "Timeout",
        "TimeoutError",
        "ClientConnectionError",
        "ClientRequestTimeout",
        "ClientIncompleteReadError",
        "URLError",
    ) or "timed out" in text or "connection" in text or "network" in text:
        return LoginError("network")
    return LoginError("login_failed", f"ورود ناموفق بود ({name}).")


def _choose_methods(
    requested: str,
    available: list[str],
    totp_secret: str = "",
) -> list[str]:
    """Return the ordered candidate list for method selection."""
    if requested != "auto":
        if available and requested not in available:
            names = "، ".join(available)
            raise LoginError(
                "method_unavailable",
                f"روش {requested} برای این اکانت فعال نیست. روش‌های موجود: {names}",
            )
        return [requested]

    priority = list(AUTO_PRIORITY)
    if totp_secret:
        priority = ["totp"] + [method for method in priority if method != "totp"]
    if available:
        candidates = [method for method in priority if method in available]
        if not candidates:
            candidates = list(available)
    else:
        candidates = priority
    return candidates


def build_state(
    client: Any,
    context: str,
    method: str,
    available: list[str],
    username: str,
    requested: str = "auto",
    now: float | None = None,
) -> dict[str, Any]:
    settings = client.get_settings()
    if isinstance(settings, dict):
        settings.pop("password", None)
    return {
        "version": STATE_VERSION,
        "created_at": int(now if now is not None else time.time()),
        "username": str(username or ""),
        "requested_method": str(requested or "auto"),
        "method": str(method),
        "available": list(available),
        "context": str(context),
        "settings": settings if isinstance(settings, dict) else {},
    }


def _validate_state(state: Any, now: float | None = None) -> dict[str, Any]:
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
        raise LoginError("state_invalid")
    context = state.get("context")
    settings = state.get("settings")
    created_at = state.get("created_at")
    if not isinstance(context, str) or not context.strip() or not isinstance(settings, dict) or not settings:
        raise LoginError("state_invalid")
    if not isinstance(created_at, (int, float)):
        raise LoginError("state_invalid")
    current = time.time() if now is None else now
    if current - float(created_at) > STATE_MAX_AGE_SECONDS or float(created_at) - current > 300:
        raise LoginError("state_expired")
    return state


def _finalize_login(client: Any, username: str = "") -> tuple[str, str]:
    user_id = ""
    try:
        raw_user_id = client.user_id
        user_id = str(raw_user_id) if raw_user_id is not None else ""
    except Exception:  # noqa: BLE001 - defensive: a malformed cookie must not crash
        user_id = ""
    if not user_id:
        raise LoginError("login_failed", "ورود انجام نشد؛ اینستاگرام نشست معتبری برنگرداند. دوباره تلاش کن.")
    # Emulate the app's post-login warm-up (feed requests). Best-effort only.
    login_flow = getattr(client, "login_flow", None)
    if callable(login_flow):
        try:
            login_flow()
        except Exception:  # noqa: BLE001 - warm-up must never invalidate a good login
            pass
    resolved_username = str(getattr(client, "username", "") or username or "")
    return resolved_username, user_id


def request_login(
    username: str,
    password: str,
    method: str = "auto",
    totp_secret: str = "",
    proxy: str = "",
    request_timeout: int = 30,
    now: float | None = None,
) -> dict[str, Any]:
    """Phase 1. Returns {"status": "logged_in"|"need_code", ...}."""
    username = str(username or "").strip()
    password = str(password or "")
    if not username or not password:
        raise LoginError("bad_input")
    requested = normalize_method(method)
    if not requested:
        raise LoginError("bad_method")
    totp_secret = str(totp_secret or "").strip()

    client = _new_client(proxy=proxy, request_timeout=request_timeout)
    try:
        client.login(username, password)
    except LoginError:
        raise
    except Exception as exc:  # noqa: BLE001
        if type(exc).__name__ != "TwoFactorRequired":
            raise _map_exception(exc) from None
        context = _extract_context(exc)
        if not context:
            raise _map_exception(exc) from None
        return _begin_two_step(client, username, context, requested, totp_secret, proxy, request_timeout, now)

    resolved_username, user_id = _finalize_login(client, username)
    return {
        "status": "logged_in",
        "client": client,
        "username": resolved_username,
        "user_id": user_id,
        "method": "",
        "available": [],
        "state": None,
    }


def _begin_two_step(
    client: Any,
    username: str,
    context: str,
    requested: str,
    totp_secret: str,
    proxy: str,
    request_timeout: int,
    now: float | None,
) -> dict[str, Any]:
    entry_result: Any = {}
    picker_result: Any = {}
    try:
        entry_result = client.bloks_two_step_verification_entrypoint(context)
        picker_result = client.bloks_two_step_verification_method_picker(context)
    except Exception as exc:  # noqa: BLE001
        raise _map_exception(exc) from None

    picker_methods = detect_methods(picker_result)
    entry_methods = detect_methods(entry_result)
    available = picker_methods or entry_methods
    stamp = time.time() if now is None else now
    totp_ready = False
    if totp_secret:
        try:
            totp_code(totp_secret, at=stamp)
            totp_ready = True
        except LoginError:
            totp_ready = False
    candidates = _choose_methods(requested, available, totp_secret if totp_ready else "")

    chosen = ""
    last_error: Exception | None = None
    for index, candidate in enumerate(candidates):
        is_last = index == len(candidates) - 1
        try:
            response = client.bloks_two_step_verification_select_method(context, selected_method=candidate)
        except LoginError:
            raise
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            if requested == "auto" and not is_last:
                continue
            raise _map_exception(exc) from None
        if requested == "auto" and not is_last and _looks_like_rejected_method(response):
            continue
        chosen = candidate
        break
    if not chosen:
        raise _map_exception(last_error) if last_error is not None else LoginError("method_unavailable")

    state = build_state(client, context, chosen, available, username, requested, now)
    auto_totp_failed = False

    if chosen == "totp" and totp_ready:
        try:
            verified = verify_login(
                state,
                totp_code(totp_secret, at=stamp),
                proxy=proxy,
                request_timeout=request_timeout,
                now=stamp,
            )
            verified["auto_totp_failed"] = False
            return verified
        except LoginError as exc:
            if exc.code != "code_rejected":
                raise
            # Wrong TOTP secret/clock: fall back to letting the user type a code.
            # The same state/context can still be verified in phase 2.
            auto_totp_failed = True

    return {
        "status": "need_code",
        "client": client,
        "username": username,
        "user_id": "",
        "method": chosen,
        "available": available,
        "state": state,
        "auto_totp_failed": auto_totp_failed,
    }


def verify_login(
    state: dict[str, Any],
    code: str,
    proxy: str = "",
    request_timeout: int = 30,
    now: float | None = None,
    challenge_method: str = "",
) -> dict[str, Any]:
    """Phase 2. Submit the two-step code using a state returned by phase 1."""
    state = _validate_state(state, now)
    context = str(state["context"])
    username = str(state.get("username") or "")
    method = str(state.get("method") or "totp")
    if method not in METHODS:
        method = "totp"
    available = [m for m in (state.get("available") or []) if m in METHODS]
    normalized = normalize_code(code)
    if not normalized or len(normalized) > 32:
        raise LoginError("bad_code_format")
    # Backup codes are not "sent"; the user may switch to them in phase 2.
    if normalize_method(challenge_method) == "backup_codes":
        method = "backup_codes"
    if method == "backup_codes" and not re.fullmatch(r"\d{8}", normalized):
        raise LoginError("bad_code_format", "کد پشتیبان ۸ رقم است؛ کد را دوباره بررسی کن.")

    client = _new_client(proxy=proxy, request_timeout=request_timeout)
    try:
        client.set_settings(state["settings"])
        client.username = username
    except Exception:  # noqa: BLE001
        raise LoginError("state_invalid") from None

    try:
        if method == "backup_codes":
            try:
                client.bloks_two_step_verification_enter_backup_code(context)
            except Exception:  # noqa: BLE001 - informational screen only
                pass
        result = client.bloks_two_step_verification_verify_code(context, normalized, challenge=method)
    except LoginError:
        raise
    except Exception as exc:  # noqa: BLE001
        name = type(exc).__name__
        text = str(exc).lower()
        if name in ("TwoFactorRequired", "ChallengeError", "ChallengeRequired") or any(
            marker in text for marker in ("code", "challenge", "verify", "two_step", "two-step")
        ):
            raise LoginError("code_rejected") from None
        raise _map_exception(exc) from None

    try:
        applied = bool(client.bloks_apply_login_response(result))
    except Exception:  # noqa: BLE001
        applied = False
    if not applied:
        if _looks_like_rejected_code(result):
            raise LoginError("code_rejected")
        raise LoginError("login_failed", "اینستاگرام کد را قبول نکرد یا پاسخ ورود کامل نبود؛ دوباره تلاش کن.")

    resolved_username, user_id = _finalize_login(client, username)
    return {
        "status": "logged_in",
        "client": client,
        "username": resolved_username or username,
        "user_id": user_id,
        "method": method,
        "available": available,
        "state": None,
    }


def login_with_code(
    username: str,
    password: str,
    code: str,
    method: str = "auto",
    totp_secret: str = "",
    proxy: str = "",
    request_timeout: int = 30,
    now: float | None = None,
) -> dict[str, Any]:
    """Fallback when a code is supplied but no saved phase-1 state exists.

    Runs phase 1 (which re-sends a fresh code with the chosen method) and then
    immediately verifies the supplied code against that fresh context.
    """
    normalized = normalize_code(code)
    if not normalized:
        raise LoginError("bad_code_format")
    first = request_login(
        username,
        password,
        method=method,
        totp_secret=totp_secret,
        proxy=proxy,
        request_timeout=request_timeout,
        now=now,
    )
    if first.get("status") == "logged_in":
        return first
    return verify_login(first["state"], normalized, proxy=proxy, request_timeout=request_timeout, now=now)


def save_session(client: Any, path: Path) -> None:
    """Write the instagrapi session JSON atomically with mode 600 (no password)."""
    path = Path(path)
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
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        os.umask(old_umask)
