#!/usr/bin/env python3
"""
Orchestrator for the `IG Login` GitHub Actions workflow.

One workflow run = one phase:

  Phase 1 (IG_LOGIN_CODE empty)
    Request login. If the account has no 2FA the encrypted Instagram session is
    stored on the `ig-session` branch and the bridge workflow is dispatched.
    If 2FA is required, a code is requested through the selected/auto-detected
    method and the encrypted pending state is stored on `ig-session`.

  Phase 2 (IG_LOGIN_CODE set)
    Download + decrypt the pending state, verify the code, store the encrypted
    session, delete the pending state, and dispatch the bridge workflow.

Environment (all secrets come from GitHub Actions Secrets; nothing is logged):
  GITHUB_TOKEN, GITHUB_REPOSITORY   provided by the workflow (scoped token)
  SESSION_ENC_KEY                   secret, 64 hex chars
  IG_BRIDGE_USERNAME / IG_BRIDGE_PASSWORD   secrets (phase 1 only)
  IG_BRIDGE_TOTP_SECRET             optional secret (auto-TOTP)
  IG_BRIDGE_PROXY                   optional secret
  IG_LOGIN_METHOD                   workflow input: auto|whatsapp|sms|totp|backup_codes
  IG_LOGIN_CODE                     workflow input: empty or the received code
  IG_LOGIN_BRIDGE_WORKFLOW          default "bridge.yml"
  IG_LOGIN_DATA_DIR                 default "data"
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent

if __package__ in (None, ""):  # executed as a script: bridge/ is sys.path[0]
    import ig_login  # type: ignore
    import session_crypto  # type: ignore
    import store_session  # type: ignore
else:  # imported as bridge.actions_login
    from . import ig_login, session_crypto, store_session  # type: ignore


class ActionError(Exception):
    """Safe orchestrator error."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass
class ActionDeps:
    request_login: Callable[..., dict[str, Any]] | None = None
    verify_login: Callable[..., dict[str, Any]] | None = None
    save_session: Callable[..., None] | None = None
    get_file: Callable[..., Any] | None = None
    put_file: Callable[..., str] | None = None
    delete_file: Callable[..., bool] | None = None
    dispatch: Callable[..., None] | None = None
    load_key: Callable[..., bytes] | None = None
    encrypt: Callable[..., bytes] | None = None
    decrypt: Callable[..., bytes] | None = None

    def __post_init__(self) -> None:
        # Resolve at instantiation time so tests can monkeypatch the modules.
        defaults = {
            "request_login": ig_login.request_login,
            "verify_login": ig_login.verify_login,
            "save_session": ig_login.save_session,
            "get_file": store_session.get_remote_file,
            "put_file": store_session.put_remote_file,
            "delete_file": store_session.delete_remote_file,
            "dispatch": store_session.dispatch_workflow,
            "load_key": session_crypto.load_key,
            "encrypt": session_crypto.encrypt_bytes,
            "decrypt": session_crypto.decrypt_bytes,
        }
        for name, value in defaults.items():
            if getattr(self, name) is None:
                setattr(self, name, value)


METHOD_LABELS = {
    "totp": "اپ Authenticator (TOTP)",
    "sms": "پیامک (SMS)",
    "whatsapp": "واتساپ",
    "backup_codes": "کد پشتیبان",
}


def method_label(method: str) -> str:
    return METHOD_LABELS.get(str(method or ""), str(method or "نامشخص"))


def _available_text(available: Any) -> str:
    if not isinstance(available, list) or not available:
        return "نامشخص"
    labels = [method_label(item) for item in available if isinstance(item, str)]
    return "، ".join(labels) if labels else "نامشخص"


def need_code_message(result: dict[str, Any], auto_totp_failed: bool = False) -> str:
    method = result.get("method") or ""
    available = result.get("available") or []
    if auto_totp_failed:
        head = (
            "کد خودکار اپ Authenticator پذیرفته نشد (ممکن است Secret یا ساعت دستگاه درست نباشد). "
            "همین workflow را دوباره اجرا کن و کد ۶ رقمی اپ Authenticator را در فیلد code وارد کن."
        )
    else:
        head = (
            f"کد تایید دو مرحله‌ای از روش «{method_label(method)}» برای اکانت اینستاگرام فرستاده شد. "
            "حالا همین workflow (IG Login) را دوباره اجرا کن و کد دریافتی را در فیلد code وارد کن."
        )
    return f"{head} روش‌های در دسترس این اکانت: {_available_text(available)}."


def success_message(result: dict[str, Any], dispatched: bool) -> str:
    username = str(result.get("username") or "")
    via = result.get("method") or ""
    text = "ورود به اینستاگرام موفق بود"
    if username:
        text += f" (@{username})"
    text += "."
    if via:
        text += f" روش تایید: {method_label(via)}."
    text += " نشست به‌صورت رمزنگاری‌شده در شاخه ig-session ذخیره شد."
    if dispatched:
        text += " ربات پاسخ‌گویی دایرکت‌مسیج (Instagram Bridge) هم راه‌اندازی شد."
    else:
        text += " اما اجرای خودکار ربات انجام نشد؛ از صفحه Actions، workflow «Instagram Bridge» را دستی Run کن."
    return text


def _resolve_data_dir(env: dict[str, str]) -> Path:
    raw = str(env.get("IG_LOGIN_DATA_DIR", "") or "data").strip()
    path = Path(raw).expanduser() if raw else ROOT / "data"
    if not path.is_absolute():
        path = ROOT / path
    return path


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    old_umask = os.umask(0o077)
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        os.umask(old_umask)


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _log(message: str) -> None:
    print(f"[ig-login] {message}", flush=True)


def run_action(
    env: dict[str, str] | None = None,
    deps: ActionDeps | None = None,
) -> dict[str, Any]:
    """Run one login phase. Returns the result dict (also written to disk)."""
    source = dict(os.environ if env is None else env)
    deps = deps or ActionDeps()
    data_dir = _resolve_data_dir(source)
    session_local = data_dir / "ig_session.json"
    result_file = data_dir / "ig_login_result.json"
    key = deps.load_key(source)
    cfg = store_session.StoreConfig.from_env(source)
    code = str(source.get("IG_LOGIN_CODE", "") or "").strip()
    method = str(source.get("IG_LOGIN_METHOD", "") or "auto").strip() or "auto"
    totp_secret = str(source.get("IG_BRIDGE_TOTP_SECRET", "") or "").strip()
    proxy = str(source.get("IG_BRIDGE_PROXY", "") or "").strip()
    timeout_raw = str(source.get("IG_LOGIN_TIMEOUT_SEC", "") or "30").strip()
    try:
        request_timeout = max(5, min(120, int(timeout_raw)))
    except ValueError:
        request_timeout = 30
    bridge_workflow = str(source.get("IG_LOGIN_BRIDGE_WORKFLOW", "") or "bridge.yml").strip()

    try:
        if code:
            _log("phase 2: fetching encrypted pending login state")
            found = deps.get_file(cfg, "ig_login_state.enc")
            if found is None:
                raise ActionError(
                    "state_missing",
                    "برای وارد کردن کد، اول باید مرحله اول اجرا شود. IG Login را یک بار بدون کد اجرا کن تا کد تایید فرستاده شود؛ بعد کد را وارد کن.",
                )
            raw_state, _sha = found
            try:
                state = json.loads(deps.decrypt(raw_state, key).decode("utf-8"))
            except Exception:  # noqa: BLE001 - wrong key / corrupted ciphertext / bad JSON
                raise ActionError(
                    "state_invalid",
                    "اطلاعات رمزنگاری‌شده مرحله اول قابل خواندن نبود. مرحله اول را دوباره بدون کد اجرا کن.",
                ) from None
            _log("phase 2: verifying the code")
            result = deps.verify_login(
                state,
                code,
                proxy=proxy,
                request_timeout=request_timeout,
                challenge_method=method,
            )
        else:
            _log("phase 1: logging in with the stored Instagram credentials")
            result = deps.request_login(
                str(source.get("IG_BRIDGE_USERNAME", "") or ""),
                str(source.get("IG_BRIDGE_PASSWORD", "") or ""),
                method=method,
                totp_secret=totp_secret,
                proxy=proxy,
                request_timeout=request_timeout,
            )
    except ig_login.LoginError as exc:
        raise ActionError(exc.code, exc.message) from None

    if result.get("status") == "need_code":
        auto_totp_failed = bool(result.get("auto_totp_failed"))
        state = result.get("state") or {}
        state_bytes = json.dumps(state, ensure_ascii=False).encode("utf-8")
        encrypted = deps.encrypt(state_bytes, key)
        deps.put_file(cfg, "ig_login_state.enc", encrypted, "Store pending Instagram login state (encrypted)")
        message = need_code_message(result, auto_totp_failed=auto_totp_failed)
        payload = {
            "status": "need_code",
            "phase": "request",
            "username": str(result.get("username") or ""),
            "method": str(result.get("method") or ""),
            "available": list(result.get("available") or []),
            "message": message,
            "timestamp": int(time.time()),
        }
        _write_json(result_file, payload)
        _unlink(session_local)
        _log(
            "2FA code requested "
            f"(method={payload['method'] or 'unknown'}, available={','.join(payload['available']) or 'unknown'})"
        )
        return payload

    if result.get("status") != "logged_in" or result.get("client") is None:
        raise ActionError("login_failed", ig_login.DEFAULT_MESSAGES["login_failed"])

    _log("login succeeded; storing the encrypted session")
    deps.save_session(result["client"], session_local)
    try:
        session_bytes = session_local.read_bytes()
    finally:
        _unlink(session_local)
    encrypted_session = deps.encrypt(session_bytes, key)
    deps.put_file(cfg, "ig_session.enc", encrypted_session, "Store encrypted Instagram session")

    try:
        deps.delete_file(cfg, "ig_login_state.enc", "Remove pending Instagram login state")
    except Exception as exc:  # noqa: BLE001 - cleanup must not fail a successful login
        _log(f"warning: could not remove pending state ({type(exc).__name__})")

    dispatched = False
    try:
        deps.dispatch(cfg, bridge_workflow, None)
        dispatched = True
    except Exception as exc:  # noqa: BLE001 - user can start the bridge manually
        _log(f"warning: could not dispatch {bridge_workflow} ({type(exc).__name__})")

    payload = {
        "status": "logged_in",
        "phase": "verify" if code else "request",
        "username": str(result.get("username") or ""),
        "user_id": str(result.get("user_id") or ""),
        "method": str(result.get("method") or ""),
        "dispatched": dispatched,
        "message": success_message(result, dispatched),
        "timestamp": int(time.time()),
    }
    _write_json(result_file, payload)
    _log("encrypted session stored; bridge " + ("dispatched" if dispatched else "NOT dispatched"))
    return payload


def main(argv: list[str] | None = None) -> int:
    env = dict(os.environ)
    data_dir = _resolve_data_dir(env)
    result_file = data_dir / "ig_login_result.json"
    try:
        payload = run_action(env)
    except ActionError as exc:
        message = exc.message
        print(f"Login error [{exc.code}]: {message}", file=sys.stderr, flush=True)
        try:
            _write_json(
                result_file,
                {
                    "status": "error",
                    "error_code": exc.code,
                    "message": message,
                    "timestamp": int(time.time()),
                },
            )
        except OSError:
            pass
        return 1
    except session_crypto.CryptoError as exc:
        message = f"خطای رمزنگاری: {exc}"
        print(f"Login error [crypto]: {message}", file=sys.stderr, flush=True)
        return 1
    except store_session.StoreError as exc:
        message = f"خطا در ارتباط با GitHub: {exc}"
        print(f"Login error [github]: {message}", file=sys.stderr, flush=True)
        return 1
    except Exception as exc:  # noqa: BLE001 - never print raw exception text (may hold cookies)
        message = f"خطای پیش‌بینی‌نشده در ورود ({type(exc).__name__})."
        print(f"Login error [unexpected]: {message}", file=sys.stderr, flush=True)
        try:
            _write_json(result_file, {"status": "error", "error_code": "unexpected", "message": message})
        except OSError:
            pass
        return 1
    print(payload.get("message", ""), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
