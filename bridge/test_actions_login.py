import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import actions_login  # noqa: E402
import ig_login  # noqa: E402
import session_crypto  # noqa: E402
import store_session  # noqa: E402

KEY_HEX = "ab" * 32
KEY = bytes.fromhex(KEY_HEX)
TOTP_SECRET = "JBSWY3DPEHPK3PXP"


class FakeRemote:
    def __init__(self, files=None):
        self.files = dict(files or {})
        self.puts = []
        self.deletes = []
        self.dispatches = []
        self.fail_dispatch = False
        self.fail_delete = False

    def get_file(self, cfg, name):
        if name in self.files:
            return self.files[name], f"sha-{name}"
        return None

    def put_file(self, cfg, name, data, message="Update"):
        self.files[name] = bytes(data)
        self.puts.append((name, bytes(data), message))
        return "commit-sha"

    def delete_file(self, cfg, name, message="Remove"):
        self.deletes.append(name)
        if self.fail_delete:
            raise store_session.StoreError("delete failed")
        return self.files.pop(name, None) is not None

    def dispatch(self, cfg, workflow, ref=None, inputs=None):
        if self.fail_dispatch:
            raise store_session.StoreError("dispatch failed")
        self.dispatches.append((workflow, ref, inputs))


class FakeLogin:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def request_login(self, username, password, method="auto", totp_secret="", proxy="", request_timeout=30, **kwargs):
        self.calls.append(
            {
                "username": username,
                "password": password,
                "method": method,
                "totp_secret": totp_secret,
                "proxy": proxy,
                "request_timeout": request_timeout,
            }
        )
        if self.error is not None:
            raise self.error
        return self.result

    def verify_login(self, state, code, proxy="", request_timeout=30, challenge_method="", **kwargs):
        self.calls.append(
            {
                "state": state,
                "code": code,
                "proxy": proxy,
                "request_timeout": request_timeout,
                "challenge_method": challenge_method,
            }
        )
        if self.error is not None:
            raise self.error
        return self.result


class FakeClient:
    def __init__(self):
        self.settings = {
            "cookies": {"ds_user_id": "123", "sessionid": "sid-value"},
            "authorization_data": {"ds_user_id": "123"},
            "password": "leak-me",
        }

    def get_settings(self):
        return json.loads(json.dumps(self.settings))


def fake_save_session(client, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    settings = client.get_settings()
    if isinstance(settings, dict):
        settings.pop("password", None)
    path.write_text(json.dumps(settings), encoding="utf-8")


def logged_in_result(method=""):
    return {
        "status": "logged_in",
        "client": FakeClient(),
        "username": "Poryia_r",
        "user_id": "123",
        "method": method,
        "available": [],
        "state": None,
    }


def need_code_result(method="sms", available=("sms", "totp"), auto_totp_failed=False):
    state = {
        "version": ig_login.STATE_VERSION,
        "created_at": 1_800_000_000,
        "username": "Poryia_r",
        "requested_method": "auto",
        "method": method,
        "available": list(available),
        "context": "ctx-1",
        "settings": {"cookies": {"ds_user_id": "123", "sessionid": "sid-value"}},
    }
    return {
        "status": "need_code",
        "client": None,
        "username": "Poryia_r",
        "user_id": "",
        "method": method,
        "available": list(available),
        "state": state,
        "auto_totp_failed": auto_totp_failed,
    }


def make_deps(remote, login):
    return actions_login.ActionDeps(
        request_login=login.request_login,
        verify_login=login.verify_login,
        save_session=fake_save_session,
        get_file=remote.get_file,
        put_file=remote.put_file,
        delete_file=remote.delete_file,
        dispatch=remote.dispatch,
        load_key=session_crypto.load_key,
        encrypt=session_crypto.encrypt_bytes,
        decrypt=session_crypto.decrypt_bytes,
    )


def base_env(tmp, **overrides):
    env = {
        "GITHUB_TOKEN": "test-token",
        "GITHUB_REPOSITORY": "brandabzar/berand-abzar-ai",
        "SESSION_ENC_KEY": KEY_HEX,
        "IG_BRIDGE_USERNAME": "Poryia_r",
        "IG_BRIDGE_PASSWORD": "pw-secret",
        "IG_LOGIN_METHOD": "auto",
        "IG_LOGIN_CODE": "",
        "IG_LOGIN_DATA_DIR": str(Path(tmp) / "data"),
        "IG_LOGIN_TIMEOUT_SEC": "25",
    }
    env.update(overrides)
    return env


class ActionsLoginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data_dir = self.root / "data"

    def tearDown(self):
        self.tmp.cleanup()

    def test_phase1_logged_in_stores_encrypted_session_and_dispatches(self):
        remote = FakeRemote()
        login = FakeLogin(result=logged_in_result())
        env = base_env(self.root)
        payload = actions_login.run_action(env, make_deps(remote, login))

        self.assertEqual(payload["status"], "logged_in")
        self.assertEqual(payload["phase"], "request")
        self.assertEqual(payload["username"], "Poryia_r")
        self.assertEqual(payload["user_id"], "123")
        self.assertTrue(payload["dispatched"])
        self.assertIn("موفق", payload["message"])
        self.assertIn("راه‌اندازی", payload["message"])

        self.assertEqual(sorted(remote.files.keys()), ["ig_session.enc"])
        decrypted = json.loads(session_crypto.decrypt_bytes(remote.files["ig_session.enc"], KEY).decode("utf-8"))
        self.assertEqual(decrypted["cookies"]["sessionid"], "sid-value")
        self.assertNotIn("password", decrypted)
        self.assertNotIn("leak-me", remote.files["ig_session.enc"].decode("latin-1"))
        self.assertIn("BAI1", remote.files["ig_session.enc"][:4].decode("ascii"))
        self.assertEqual(remote.dispatches, [("bridge.yml", None, None)])
        self.assertFalse((self.data_dir / "ig_session.json").exists())

        call = login.calls[0]
        self.assertEqual(call["username"], "Poryia_r")
        self.assertEqual(call["password"], "pw-secret")
        self.assertEqual(call["method"], "auto")
        self.assertEqual(call["totp_secret"], "")
        self.assertEqual(call["request_timeout"], 25)

        result_file = json.loads((self.data_dir / "ig_login_result.json").read_text(encoding="utf-8"))
        self.assertEqual(result_file["status"], "logged_in")
        self.assertEqual(result_file["message"], payload["message"])
        self.assertNotIn("pw-secret", json.dumps(result_file))
        self.assertNotIn("test-token", json.dumps(result_file))

    def test_phase1_need_code_stores_encrypted_state_only(self):
        remote = FakeRemote()
        login = FakeLogin(result=need_code_result())
        payload = actions_login.run_action(base_env(self.root), make_deps(remote, login))

        self.assertEqual(payload["status"], "need_code")
        self.assertEqual(payload["phase"], "request")
        self.assertEqual(payload["method"], "sms")
        self.assertEqual(payload["available"], ["sms", "totp"])
        self.assertIn("پیامک (SMS)", payload["message"])
        self.assertIn("code", payload["message"])

        self.assertEqual(sorted(remote.files.keys()), ["ig_login_state.enc"])
        state = json.loads(session_crypto.decrypt_bytes(remote.files["ig_login_state.enc"], KEY).decode("utf-8"))
        self.assertEqual(state["context"], "ctx-1")
        self.assertEqual(state["method"], "sms")
        self.assertEqual(remote.dispatches, [])
        self.assertEqual(remote.deletes, [])

    def test_phase1_auto_totp_failed_changes_message(self):
        remote = FakeRemote()
        login = FakeLogin(result=need_code_result(method="totp", available=("totp",), auto_totp_failed=True))
        payload = actions_login.run_action(base_env(self.root), make_deps(remote, login))
        self.assertEqual(payload["status"], "need_code")
        self.assertIn("کد خودکار", payload["message"])
        self.assertIn("Authenticator", payload["message"])

    def test_phase1_login_error_becomes_action_error(self):
        remote = FakeRemote()
        login = FakeLogin(error=ig_login.LoginError("bad_credentials"))
        with self.assertRaises(actions_login.ActionError) as ctx:
            actions_login.run_action(base_env(self.root), make_deps(remote, login))
        self.assertEqual(ctx.exception.code, "bad_credentials")
        self.assertEqual(ctx.exception.message, ig_login.DEFAULT_MESSAGES["bad_credentials"])
        self.assertNotIn("pw-secret", ctx.exception.message)
        self.assertEqual(remote.puts, [])
        self.assertEqual(remote.dispatches, [])

    def test_phase2_verifies_stores_session_deletes_state_and_dispatches(self):
        state = need_code_result()["state"]
        remote = FakeRemote(
            {"ig_login_state.enc": session_crypto.encrypt_bytes(json.dumps(state).encode("utf-8"), KEY)}
        )
        login = FakeLogin(result=logged_in_result(method="sms"))
        env = base_env(self.root, IG_LOGIN_CODE=" 123-456 ", IG_LOGIN_METHOD="auto")
        payload = actions_login.run_action(env, make_deps(remote, login))

        self.assertEqual(payload["status"], "logged_in")
        self.assertEqual(payload["phase"], "verify")
        self.assertEqual(payload["method"], "sms")
        self.assertTrue(payload["dispatched"])
        self.assertEqual(sorted(remote.files.keys()), ["ig_session.enc"])
        self.assertEqual(remote.deletes, ["ig_login_state.enc"])
        self.assertEqual(remote.dispatches, [("bridge.yml", None, None)])
        call = login.calls[0]
        self.assertEqual(call["state"], state)
        self.assertEqual(call["code"], "123-456")
        self.assertEqual(call["challenge_method"], "auto")
        decrypted = json.loads(session_crypto.decrypt_bytes(remote.files["ig_session.enc"], KEY).decode("utf-8"))
        self.assertEqual(decrypted["authorization_data"]["ds_user_id"], "123")

    def test_phase2_missing_state_fails_with_clear_message(self):
        remote = FakeRemote()
        login = FakeLogin(result=logged_in_result())
        with self.assertRaises(actions_login.ActionError) as ctx:
            actions_login.run_action(base_env(self.root, IG_LOGIN_CODE="123456"), make_deps(remote, login))
        self.assertEqual(ctx.exception.code, "state_missing")
        self.assertIn("بدون کد", ctx.exception.message)
        self.assertEqual(login.calls, [])
        self.assertEqual(remote.puts, [])
        self.assertEqual(remote.dispatches, [])

    def test_phase2_corrupted_state_fails_with_clear_message(self):
        remote = FakeRemote({"ig_login_state.enc": b"BAI1\x00not-real-ciphertext"})
        login = FakeLogin(result=logged_in_result())
        with self.assertRaises(actions_login.ActionError) as ctx:
            actions_login.run_action(base_env(self.root, IG_LOGIN_CODE="123456"), make_deps(remote, login))
        self.assertEqual(ctx.exception.code, "state_invalid")
        self.assertIn("مرحله اول", ctx.exception.message)
        self.assertEqual(login.calls, [])

    def test_phase2_verify_error_is_mapped_and_keeps_state(self):
        state = need_code_result()["state"]
        remote = FakeRemote(
            {"ig_login_state.enc": session_crypto.encrypt_bytes(json.dumps(state).encode("utf-8"), KEY)}
        )
        login = FakeLogin(error=ig_login.LoginError("code_rejected"))
        with self.assertRaises(actions_login.ActionError) as ctx:
            actions_login.run_action(base_env(self.root, IG_LOGIN_CODE="000000"), make_deps(remote, login))
        self.assertEqual(ctx.exception.code, "code_rejected")
        self.assertIn("ig_login_state.enc", remote.files)
        self.assertNotIn("ig_session.enc", remote.files)
        self.assertEqual(remote.deletes, [])
        self.assertEqual(remote.dispatches, [])

    def test_dispatch_failure_is_tolerated(self):
        remote = FakeRemote()
        remote.fail_dispatch = True
        login = FakeLogin(result=logged_in_result())
        payload = actions_login.run_action(base_env(self.root), make_deps(remote, login))
        self.assertEqual(payload["status"], "logged_in")
        self.assertFalse(payload["dispatched"])
        self.assertIn("دستی Run", payload["message"])
        self.assertIn("ig_session.enc", remote.files)

    def test_delete_failure_is_tolerated(self):
        state = need_code_result()["state"]
        remote = FakeRemote(
            {"ig_login_state.enc": session_crypto.encrypt_bytes(json.dumps(state).encode("utf-8"), KEY)}
        )
        remote.fail_delete = True
        login = FakeLogin(result=logged_in_result(method="sms"))
        payload = actions_login.run_action(base_env(self.root, IG_LOGIN_CODE="123456"), make_deps(remote, login))
        self.assertEqual(payload["status"], "logged_in")
        self.assertTrue(payload["dispatched"])

    def test_totp_secret_and_proxy_are_passed_but_never_written(self):
        remote = FakeRemote()
        login = FakeLogin(result=need_code_result(method="totp", available=("totp",)))
        env = base_env(
            self.root,
            IG_LOGIN_METHOD="totp",
            IG_BRIDGE_TOTP_SECRET=TOTP_SECRET,
            IG_BRIDGE_PROXY="http://proxy.local:8080",
        )
        actions_login.run_action(env, make_deps(remote, login))
        call = login.calls[0]
        self.assertEqual(call["totp_secret"], TOTP_SECRET)
        self.assertEqual(call["proxy"], "http://proxy.local:8080")
        self.assertEqual(call["method"], "totp")
        result_text = (self.data_dir / "ig_login_result.json").read_text(encoding="utf-8")
        state_text = session_crypto.decrypt_bytes(remote.files["ig_login_state.enc"], KEY).decode("utf-8")
        for text in (result_text, state_text):
            self.assertNotIn(TOTP_SECRET, text)
            self.assertNotIn("pw-secret", text)
            self.assertNotIn("test-token", text)

    def test_messages(self):
        self.assertEqual(actions_login.method_label("sms"), "پیامک (SMS)")
        self.assertEqual(actions_login.method_label("whatsapp"), "واتساپ")
        self.assertEqual(actions_login.method_label("totp"), "اپ Authenticator (TOTP)")
        self.assertEqual(actions_login.method_label("backup_codes"), "کد پشتیبان")
        self.assertEqual(actions_login.method_label("other"), "other")
        text = actions_login.need_code_message({"method": "sms", "available": []})
        self.assertIn("نامشخص", text)
        text2 = actions_login.need_code_message({"method": "sms", "available": ["sms", "whatsapp"]})
        self.assertIn("واتساپ", text2)
        self.assertIn("دستی Run", actions_login.success_message({"username": "u"}, dispatched=False))

    def test_main_success_prints_message_and_never_prints_secrets(self):
        remote = FakeRemote()
        login = FakeLogin(result=need_code_result())
        env = base_env(self.root, IG_LOGIN_CODE="")
        patches = [
            mock.patch.object(actions_login.ig_login, "request_login", login.request_login),
            mock.patch.object(actions_login.ig_login, "verify_login", login.verify_login),
            mock.patch.object(actions_login.store_session, "get_remote_file", remote.get_file),
            mock.patch.object(actions_login.store_session, "put_remote_file", remote.put_file),
            mock.patch.object(actions_login.store_session, "delete_remote_file", remote.delete_file),
            mock.patch.object(actions_login.store_session, "dispatch_workflow", remote.dispatch),
            mock.patch.dict(os.environ, env),
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = actions_login.main([])
        self.assertEqual(code, 0)
        output = stdout.getvalue()
        self.assertIn("پیامک (SMS)", output)
        self.assertNotIn("pw-secret", output)
        self.assertNotIn("test-token", output)
        self.assertNotIn("test-token", stderr.getvalue())
        result_file = json.loads((self.data_dir / "ig_login_result.json").read_text(encoding="utf-8"))
        self.assertEqual(result_file["status"], "need_code")

    def test_main_error_writes_result_file_and_exits_1(self):
        login = FakeLogin(error=ig_login.LoginError("bad_credentials"))
        env = base_env(self.root)
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(actions_login.ig_login, "request_login", login.request_login),
            mock.patch.dict(os.environ, env),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = actions_login.main([])
        self.assertEqual(code, 1)
        self.assertIn("bad_credentials", stderr.getvalue())
        self.assertIn(ig_login.DEFAULT_MESSAGES["bad_credentials"], stderr.getvalue())
        self.assertNotIn("pw-secret", stderr.getvalue())
        self.assertNotIn("pw-secret", stdout.getvalue())
        result_file = json.loads((self.data_dir / "ig_login_result.json").read_text(encoding="utf-8"))
        self.assertEqual(result_file["status"], "error")
        self.assertEqual(result_file["error_code"], "bad_credentials")
        self.assertNotIn("pw-secret", json.dumps(result_file))

    def test_main_crypto_error_exits_1(self):
        env = base_env(self.root)
        env.pop("SESSION_ENC_KEY")
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = actions_login.main([])
        self.assertEqual(code, 1)
        self.assertIn("خطای رمزنگاری", stderr.getvalue())
        self.assertFalse((self.data_dir / "ig_login_result.json").exists())

    def test_main_store_error_exits_1_without_leaking_token(self):
        login = FakeLogin(result=need_code_result())
        env = base_env(self.root)

        def broken_put(cfg, name, data, message="Update"):
            raise store_session.StoreError("GitHub API PUT /repos/x failed with HTTP 500")

        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(actions_login.ig_login, "request_login", login.request_login),
            mock.patch.object(actions_login.store_session, "put_remote_file", broken_put),
            mock.patch.dict(os.environ, env),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = actions_login.main([])
        self.assertEqual(code, 1)
        self.assertIn("خطا در ارتباط با GitHub", stderr.getvalue())
        self.assertNotIn("test-token", stderr.getvalue())

    def test_main_unexpected_error_hides_details(self):
        def boom(*args, **kwargs):
            raise RuntimeError("secret-detail-should-not-show")

        env = base_env(self.root)
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(actions_login.ig_login, "request_login", boom),
            mock.patch.dict(os.environ, env),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = actions_login.main([])
        self.assertEqual(code, 1)
        self.assertIn("RuntimeError", stderr.getvalue())
        self.assertNotIn("secret-detail-should-not-show", stderr.getvalue())
        result_file = json.loads((self.data_dir / "ig_login_result.json").read_text(encoding="utf-8"))
        self.assertEqual(result_file["error_code"], "unexpected")
        self.assertNotIn("secret-detail-should-not-show", json.dumps(result_file))


if __name__ == "__main__":
    unittest.main()
