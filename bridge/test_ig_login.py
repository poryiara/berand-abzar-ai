import copy
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ig_login  # noqa: E402

NOW = 1_800_000_000.0
TOTP_SECRET = "JBSWY3DPEHPK3PXP"


class TwoFactorRequired(Exception):
    def __init__(self, message="", two_step_verification_context=""):
        super().__init__(message)
        self.two_step_verification_context = two_step_verification_context


class BadPassword(Exception):
    pass


class BadCredentials(Exception):
    pass


class PleaseWaitFewMinutes(Exception):
    pass


class ChallengeRequired(Exception):
    pass


class ChallengeError(Exception):
    pass


class ClientError(Exception):
    pass


class FakeClient:
    """Stand-in for instagrapi.Client covering the calls ig_login makes."""

    def __init__(self, scenario, registry):
        self.scenario = scenario
        self.registry = registry
        self.proxy = None
        self.request_timeout = None
        self.challenge_code_handler = None
        self.username = ""
        self.password = ""
        self.settings = {}
        self._user_id = None
        self.calls = []
        registry.append(self)

    @property
    def user_id(self):
        return self._user_id

    def get_settings(self):
        if self.settings:
            return copy.deepcopy(self.settings)
        return {
            "cookies": {"ds_user_id": "123", "sessionid": "sid-value"},
            "authorization_data": {"ds_user_id": "123"},
            "password": "leak-me",
        }

    def set_settings(self, settings):
        if self.scenario.get("set_settings_error"):
            raise ClientError("bad settings")
        self.settings = copy.deepcopy(settings)
        ds_user_id = (settings.get("cookies") or {}).get("ds_user_id")
        if ds_user_id:
            self._user_id = int(ds_user_id)

    def login(self, username, password):
        self.calls.append(("login", username, password))
        behavior = self.scenario.get("login", "success")
        if behavior == "success":
            self.username = username
            self._user_id = 123
            self.settings = {
                "cookies": {"ds_user_id": "123", "sessionid": "sid-value"},
                "authorization_data": {"ds_user_id": "123"},
                "password": password,
            }
            return True
        if behavior == "two_factor":
            raise TwoFactorRequired("2fa", two_step_verification_context=self.scenario.get("context", "ctx-1"))
        if behavior == "two_factor_no_context":
            raise TwoFactorRequired("2fa", two_step_verification_context="")
        if behavior == "two_factor_nested":
            exc = TwoFactorRequired("2fa", two_step_verification_context="")
            exc.outcome = {"nested": [{"two_step_verification_context": "ctx-deep"}]}
            raise exc
        if behavior == "bad_password":
            raise BadPassword("bad password for user")
        if behavior == "bad_credentials":
            raise BadCredentials("invalid_user")
        if behavior == "rate_limited":
            raise PleaseWaitFewMinutes("please wait")
        if behavior == "challenge_required":
            raise ChallengeRequired("checkpoint")
        if behavior == "challenge_handler":
            handler = self.challenge_code_handler or ig_login._no_interactive_challenge
            handler(username, "EMAIL")
            return True
        if behavior == "network":
            raise ConnectionError("timed out")
        if behavior == "unknown":
            raise ClientError("sensitive-payload-should-not-leak")
        return True

    def bloks_two_step_verification_entrypoint(self, context):
        self.calls.append(("entrypoint", context))
        if self.scenario.get("entrypoint_error"):
            raise ClientError("entrypoint failed")
        return self.scenario.get("entry", {"text": "choose a two step verification method"})

    def bloks_two_step_verification_method_picker(self, context):
        self.calls.append(("picker", context))
        return self.scenario.get("picker", {})

    def bloks_two_step_verification_select_method(self, context, selected_method):
        self.calls.append(("select_method", context, selected_method))
        select_cfg = self.scenario.get("select", {})
        if selected_method in select_cfg.get("raise", {}):
            raise ClientError("select failed")
        if selected_method in select_cfg.get("reject", []):
            return {"message": "invalid_method"}
        return {"ok": True, "selected": selected_method}

    def bloks_two_step_verification_enter_backup_code(self, context):
        self.calls.append(("enter_backup_code", context))
        return {}

    def bloks_two_step_verification_verify_code(self, context, code, challenge="totp"):
        self.calls.append(("verify_code", context, code, challenge))
        if self.scenario.get("verify_raise"):
            raise ChallengeError(self.scenario["verify_raise"])
        mode = self.scenario.get("verify_result")
        if mode == "no_login":
            return {"message": "invalid_code"}
        if mode == "empty":
            return {}
        good = self.scenario.get("good_code")
        if self.scenario.get("accept_any_code") or (good is not None and code == good):
            return {"login_response": "ok"}
        return {"message": "invalid_code"}

    def bloks_apply_login_response(self, result):
        self.calls.append(("apply",))
        if isinstance(result, dict) and result.get("login_response") == "ok":
            self._user_id = 456
            return True
        return False

    def login_flow(self):
        self.calls.append(("login_flow",))
        if self.scenario.get("login_flow_error"):
            raise ClientError("flow failed")
        return True


class FakeInstagrapi:
    def __init__(self, scenario):
        self.scenario = scenario
        self.clients = []

    def new_client(self, proxy="", request_timeout=30):
        client = FakeClient(self.scenario, self.clients)
        client.proxy = proxy
        client.request_timeout = request_timeout
        return client

    def patch(self):
        return mock.patch.object(ig_login, "_new_client", side_effect=self.new_client)


def phase1(scenario, **kwargs):
    fake = FakeInstagrapi(scenario)
    kwargs.setdefault("now", NOW)
    kwargs.setdefault("request_timeout", 30)
    with fake.patch():
        result = ig_login.request_login("Poryia_r", "pw-secret", **kwargs)
    return fake, result


def make_state(scenario=None, **kwargs):
    scenario = scenario if scenario is not None else {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}}
    _fake, result = phase1(scenario, **kwargs)
    if result["status"] != "need_code":
        raise AssertionError("expected need_code")
    return result["state"]


def phase2(scenario, state, code, **kwargs):
    fake = FakeInstagrapi(scenario)
    kwargs.setdefault("now", NOW + 60)
    kwargs.setdefault("request_timeout", 30)
    with fake.patch():
        result = ig_login.verify_login(state, code, **kwargs)
    return fake, result


class DetectionTests(unittest.TestCase):
    def test_detect_methods_only_reads_string_values_and_respects_false_flags(self):
        self.assertEqual(ig_login.detect_methods({"sms_two_factor_on": False}), [])
        self.assertEqual(ig_login.detect_methods({"totp_two_factor_on": True}), ["totp"])
        self.assertEqual(ig_login.detect_methods({"text": "send code via WhatsApp or SMS"}), ["sms", "whatsapp"])
        self.assertEqual(ig_login.detect_methods({"text": "enter backup code"}), ["backup_codes"])
        self.assertEqual(ig_login.detect_methods({"text": "use authenticator app"}), ["totp"])
        self.assertEqual(ig_login.detect_methods({}), [])
        self.assertEqual(
            ig_login.detect_methods({"text": "sms and totp", "sms_two_factor_on": False}),
            ["totp"],
        )
        self.assertEqual(
            ig_login.detect_methods({"a": "totp"}, {"b": "whatsapp two_factor"}),
            ["totp", "whatsapp"],
        )

    def test_totp_matches_rfc6238_vector_and_normalizes_codes(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(ig_login.totp_code(secret, at=59), "287082")
        self.assertEqual(ig_login.normalize_code(" 123-456 "), "123456")
        self.assertEqual(ig_login.normalize_code(None), "")
        with self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.totp_code("not base32!!")
        self.assertEqual(ctx.exception.code, "bad_input")

    def test_normalize_method(self):
        self.assertEqual(ig_login.normalize_method(""), "auto")
        self.assertEqual(ig_login.normalize_method("Auto"), "auto")
        self.assertEqual(ig_login.normalize_method("WhatsApp"), "whatsapp")
        self.assertEqual(ig_login.normalize_method("backup-codes"), "backup_codes")
        self.assertEqual(ig_login.normalize_method("nonsense"), "")


class RequestLoginTests(unittest.TestCase):
    def test_success_without_two_factor(self):
        fake, result = phase1({"login": "success"}, proxy="http://proxy", request_timeout=25)
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(result["user_id"], "123")
        self.assertEqual(result["username"], "Poryia_r")
        self.assertEqual(result["method"], "")
        self.assertIsNone(result["state"])
        client = fake.clients[0]
        self.assertEqual(client.proxy, "http://proxy")
        self.assertEqual(client.request_timeout, 25)
        self.assertIn(("login_flow",), client.calls)

    def test_login_flow_failure_does_not_fail_login(self):
        fake, result = phase1({"login": "success", "login_flow_error": True})
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(fake.clients[0].user_id, 123)

    def test_need_code_auto_prefers_sms_and_builds_state_without_password(self):
        fake, result = phase1(
            {"login": "two_factor", "picker": {"methods": ["totp", "sms"]}},
            proxy="http://proxy",
            request_timeout=20,
        )
        self.assertEqual(result["status"], "need_code")
        self.assertEqual(result["method"], "sms")
        self.assertEqual(result["available"], ["totp", "sms"])
        self.assertFalse(result["auto_totp_failed"])
        state = result["state"]
        self.assertEqual(state["version"], ig_login.STATE_VERSION)
        self.assertEqual(state["created_at"], NOW)
        self.assertEqual(state["context"], "ctx-1")
        self.assertEqual(state["method"], "sms")
        self.assertEqual(state["available"], ["totp", "sms"])
        self.assertEqual(state["requested_method"], "auto")
        self.assertEqual(state["username"], "Poryia_r")
        self.assertIn("cookies", state["settings"])
        self.assertNotIn("password", state["settings"])
        json.dumps(state)  # must be serializable
        client = fake.clients[0]
        self.assertEqual(client.proxy, "http://proxy")
        self.assertEqual(client.request_timeout, 20)
        self.assertIn(("entrypoint", "ctx-1"), client.calls)
        self.assertIn(("picker", "ctx-1"), client.calls)
        self.assertIn(("select_method", "ctx-1", "sms"), client.calls)

    def test_auto_prefers_whatsapp_when_sms_missing(self):
        _fake, result = phase1({"login": "two_factor", "picker": {"text": "whatsapp"}})
        self.assertEqual(result["status"], "need_code")
        self.assertEqual(result["method"], "whatsapp")

    def test_auto_with_totp_secret_verifies_immediately(self):
        code = ig_login.totp_code(TOTP_SECRET, at=NOW)
        fake, result = phase1(
            {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}, "good_code": code},
            totp_secret=TOTP_SECRET,
        )
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(result["method"], "totp")
        self.assertEqual(result["user_id"], "456")
        self.assertEqual(result["auto_totp_failed"], False)
        first_client, second_client = fake.clients
        self.assertIn(("select_method", "ctx-1", "totp"), first_client.calls)
        self.assertIn(("verify_code", "ctx-1", code, "totp"), second_client.calls)
        self.assertIn(("apply",), second_client.calls)
        self.assertIn(("login_flow",), second_client.calls)

    def test_auto_totp_rejected_falls_back_to_need_code(self):
        actual = ig_login.totp_code(TOTP_SECRET, at=NOW)
        wrong = "000000" if actual != "000000" else "111111"
        _fake, result = phase1(
            {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}, "good_code": wrong},
            totp_secret=TOTP_SECRET,
        )
        self.assertEqual(result["status"], "need_code")
        self.assertEqual(result["method"], "totp")
        self.assertTrue(result["auto_totp_failed"])
        self.assertIsNotNone(result["state"])

    def test_malformed_totp_secret_is_ignored(self):
        _fake, result = phase1(
            {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}},
            totp_secret="not valid base32!!",
        )
        self.assertEqual(result["status"], "need_code")
        self.assertEqual(result["method"], "sms")
        self.assertFalse(result["auto_totp_failed"])

    def test_explicit_unavailable_method_is_rejected_before_select(self):
        fake = FakeInstagrapi({"login": "two_factor", "picker": {"methods": ["totp"]}})
        with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.request_login("Poryia_r", "pw-secret", method="sms", now=NOW)
        self.assertEqual(ctx.exception.code, "method_unavailable")
        self.assertIn("sms", ctx.exception.message)
        self.assertIn("totp", ctx.exception.message)
        self.assertNotIn(("select_method", "ctx-1", "sms"), fake.clients[0].calls)

    def test_explicit_method_attempted_when_detection_is_empty(self):
        _fake, result = phase1({"login": "two_factor", "picker": {}}, method="whatsapp")
        self.assertEqual(result["status"], "need_code")
        self.assertEqual(result["method"], "whatsapp")

    def test_auto_unknown_available_tries_sms_first(self):
        fake, result = phase1({"login": "two_factor", "picker": {}})
        self.assertEqual(result["status"], "need_code")
        self.assertEqual(result["method"], "sms")
        self.assertIn(("select_method", "ctx-1", "sms"), fake.clients[0].calls)

    def test_auto_falls_back_when_select_response_rejects_method(self):
        fake, result = phase1(
            {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}, "select": {"reject": ["sms"]}}
        )
        self.assertEqual(result["method"], "totp")
        client = fake.clients[0]
        self.assertIn(("select_method", "ctx-1", "sms"), client.calls)
        self.assertIn(("select_method", "ctx-1", "totp"), client.calls)

    def test_auto_falls_back_when_select_raises(self):
        fake, result = phase1(
            {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}, "select": {"raise": {"sms": "boom"}}}
        )
        self.assertEqual(result["method"], "totp")
        self.assertIn(("select_method", "ctx-1", "totp"), fake.clients[0].calls)

    def test_explicit_method_select_error_is_mapped(self):
        fake = FakeInstagrapi(
            {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}, "select": {"raise": {"sms": "boom"}}}
        )
        with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.request_login("Poryia_r", "pw-secret", method="sms", now=NOW)
        self.assertEqual(ctx.exception.code, "login_failed")

    def test_deeply_nested_two_step_context_is_extracted(self):
        fake, result = phase1({"login": "two_factor_nested", "picker": {"methods": ["sms"]}})
        self.assertEqual(result["status"], "need_code")
        self.assertIn(("entrypoint", "ctx-deep"), fake.clients[0].calls)

    def test_entrypoint_error_is_mapped(self):
        fake = FakeInstagrapi({"login": "two_factor", "entrypoint_error": True})
        with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.request_login("Poryia_r", "pw-secret", now=NOW)
        self.assertEqual(ctx.exception.code, "login_failed")

    def test_input_validation(self):
        fake = FakeInstagrapi({"login": "success"})
        with fake.patch():
            for username, password in (("", "pw"), ("user", "")):
                with self.assertRaises(ig_login.LoginError) as ctx:
                    ig_login.request_login(username, password)
                self.assertEqual(ctx.exception.code, "bad_input")
            with self.assertRaises(ig_login.LoginError) as ctx:
                ig_login.request_login("user", "pw", method="carrier-pigeon")
            self.assertEqual(ctx.exception.code, "bad_method")
        self.assertEqual(fake.clients, [])

    def test_error_mapping(self):
        cases = {
            "bad_password": "bad_credentials",
            "bad_credentials": "bad_credentials",
            "rate_limited": "rate_limited",
            "challenge_required": "challenge_required",
            "challenge_handler": "challenge_required",
            "network": "network",
            "unknown": "login_failed",
            "two_factor_no_context": "two_factor_required",
        }
        for behavior, expected in cases.items():
            with self.subTest(behavior=behavior):
                fake = FakeInstagrapi({"login": behavior})
                with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
                    ig_login.request_login("Poryia_r", "pw-secret", now=NOW)
                self.assertEqual(ctx.exception.code, expected)
                self.assertNotIn("pw-secret", ctx.exception.message)
                self.assertNotIn("sensitive-payload-should-not-leak", ctx.exception.message)
                self.assertTrue(ctx.exception.message.strip())


class VerifyLoginTests(unittest.TestCase):
    def test_verify_success_restores_settings_and_normalizes_code(self):
        state = make_state()
        scenario = {"login": "two_factor", "picker": {"methods": ["sms", "totp"]}, "good_code": "123456"}
        fake, result = phase2(scenario, state, "123 456", proxy="http://proxy", request_timeout=25)
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(result["user_id"], "456")
        self.assertEqual(result["username"], "Poryia_r")
        self.assertEqual(result["method"], "sms")
        self.assertEqual(result["available"], ["totp", "sms"])
        self.assertIsNone(result["state"])
        client = fake.clients[0]
        self.assertEqual(client.proxy, "http://proxy")
        self.assertEqual(client.request_timeout, 25)
        self.assertEqual(client.settings["cookies"]["sessionid"], "sid-value")
        self.assertIn(("verify_code", "ctx-1", "123456", "sms"), client.calls)
        self.assertIn(("apply",), client.calls)
        self.assertIn(("login_flow",), client.calls)

    def test_verify_login_flow_failure_still_succeeds(self):
        state = make_state()
        scenario = {"good_code": "123456", "login_flow_error": True}
        _fake, result = phase2(scenario, state, "123456")
        self.assertEqual(result["status"], "logged_in")

    def test_verify_code_rejected_from_exception(self):
        state = make_state()
        fake = FakeInstagrapi({"verify_raise": "invalid code"})
        with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.verify_login(state, "000000", now=NOW + 60)
        self.assertEqual(ctx.exception.code, "code_rejected")

    def test_verify_code_rejected_from_response_and_unknown_response(self):
        state = make_state()
        for scenario, expected in (
            ({"verify_result": "no_login"}, "code_rejected"),
            ({"verify_result": "empty"}, "login_failed"),
        ):
            with self.subTest(scenario=scenario):
                fake = FakeInstagrapi(scenario)
                with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
                    ig_login.verify_login(state, "123456", now=NOW + 60)
                self.assertEqual(ctx.exception.code, expected)

    def test_verify_state_validation(self):
        state = make_state()
        expired = dict(state, created_at=NOW - ig_login.STATE_MAX_AGE_SECONDS - 1)
        future = dict(state, created_at=NOW + 1000)
        bad_states = [
            expired,
            future,
            dict(state, version=2),
            dict(state, context=""),
            dict(state, settings={}),
            dict(state, created_at="yesterday"),
            "not-a-state",
            None,
        ]
        for bad in bad_states:
            with self.subTest(bad=str(bad)[:60]):
                fake = FakeInstagrapi({})
                with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
                    ig_login.verify_login(bad, "123456", now=NOW)
                self.assertIn(ctx.exception.code, ("state_expired", "state_invalid"))
                self.assertEqual(fake.clients, [])

    def test_verify_set_settings_failure_is_state_invalid(self):
        state = make_state()
        fake = FakeInstagrapi({"set_settings_error": True})
        with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.verify_login(state, "123456", now=NOW + 60)
        self.assertEqual(ctx.exception.code, "state_invalid")

    def test_verify_bad_code_format(self):
        state = make_state()
        fake = FakeInstagrapi({"accept_any_code": True})
        with fake.patch():
            for code in ("", "   ", "1" * 40):
                with self.assertRaises(ig_login.LoginError) as ctx:
                    ig_login.verify_login(state, code, now=NOW + 60)
                self.assertEqual(ctx.exception.code, "bad_code_format")
        backup_state = make_state({"login": "two_factor", "picker": {"methods": ["backup_codes"]}})
        with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.verify_login(backup_state, "123456", now=NOW + 60)
        self.assertEqual(ctx.exception.code, "bad_code_format")
        self.assertIn("۸", ctx.exception.message)

    def test_verify_state_method_backup_codes(self):
        state = make_state({"login": "two_factor", "picker": {"methods": ["backup_codes"]}})
        fake, result = phase2({"good_code": "12345678"}, state, "1234 5678")
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(result["method"], "backup_codes")
        client = fake.clients[0]
        self.assertIn(("enter_backup_code", "ctx-1"), client.calls)
        self.assertIn(("verify_code", "ctx-1", "12345678", "backup_codes"), client.calls)

    def test_verify_eight_digit_code_does_not_implicitly_switch_to_backup(self):
        state = make_state({"login": "two_factor", "picker": {"methods": ["sms", "backup_codes"]}})
        fake, result = phase2({"good_code": "12345678"}, state, "12345678")
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(result["method"], "sms")
        client = fake.clients[0]
        self.assertNotIn(("enter_backup_code", "ctx-1"), client.calls)
        self.assertIn(("verify_code", "ctx-1", "12345678", "sms"), client.calls)

    def test_verify_challenge_method_override_to_backup_codes(self):
        state = make_state({"login": "two_factor", "picker": {"methods": ["sms"]}})
        fake, result = phase2({"good_code": "12345678"}, state, "12345678", challenge_method="backup_codes")
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(result["method"], "backup_codes")
        client = fake.clients[0]
        self.assertIn(("enter_backup_code", "ctx-1"), client.calls)
        self.assertIn(("verify_code", "ctx-1", "12345678", "backup_codes"), client.calls)

    def test_verify_backup_override_requires_eight_digits(self):
        state = make_state({"login": "two_factor", "picker": {"methods": ["sms"]}})
        fake = FakeInstagrapi({"accept_any_code": True})
        with fake.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.verify_login(state, "123456", now=NOW + 60, challenge_method="backup_codes")
        self.assertEqual(ctx.exception.code, "bad_code_format")
        self.assertEqual(fake.clients, [])

    def test_login_with_code_fallback_requests_then_verifies(self):
        fake = FakeInstagrapi(
            {"login": "two_factor", "picker": {"methods": ["sms"]}, "good_code": "123456"}
        )
        with fake.patch():
            result = ig_login.login_with_code("Poryia_r", "pw-secret", "123-456", now=NOW)
        self.assertEqual(result["status"], "logged_in")
        self.assertEqual(len(fake.clients), 2)
        self.assertIn(("select_method", "ctx-1", "sms"), fake.clients[0].calls)
        self.assertIn(("verify_code", "ctx-1", "123456", "sms"), fake.clients[1].calls)
        client = fake.clients[0]
        _fake2 = FakeInstagrapi({"login": "success"})
        with _fake2.patch(), self.assertRaises(ig_login.LoginError) as ctx:
            ig_login.login_with_code("Poryia_r", "pw-secret", "  ")
        self.assertEqual(ctx.exception.code, "bad_code_format")
        self.assertEqual(client.proxy, "")


class ClientAndSessionTests(unittest.TestCase):
    def test_new_client_sets_timeout_and_non_interactive_challenge_handler(self):
        created = {}

        class StubClient:
            def __init__(self, proxy=None):
                self.proxy = proxy
                self.request_timeout = 1
                self.challenge_code_handler = None
                self.username = "cached"
                created["client"] = self

        fake_module = ModuleType("instagrapi")
        fake_module.Client = StubClient  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"instagrapi": fake_module}):
            client = ig_login._new_client(proxy="http://proxy", request_timeout=999)
            self.assertEqual(client.proxy, "http://proxy")
            self.assertEqual(client.request_timeout, 120)
            self.assertEqual(client.username, "")
            with self.assertRaises(ig_login._ChallengeCodeRequired):
                client.challenge_code_handler("user", "EMAIL")
        with mock.patch.dict(sys.modules, {"instagrapi": None}):
            with self.assertRaises(ig_login.LoginError) as ctx:
                ig_login._new_client()
            self.assertEqual(ctx.exception.code, "missing_dependency")

    def test_challenge_code_required_maps_to_challenge_required(self):
        exc = ig_login._ChallengeCodeRequired("stop")
        self.assertEqual(ig_login._map_exception(exc).code, "challenge_required")

    def test_save_session_writes_private_file_without_password(self):
        client = FakeClient({}, [])
        client.settings = {
            "cookies": {"ds_user_id": "123", "sessionid": "sid-value"},
            "password": "leak-me",
            "authorization_data": {"ds_user_id": "123"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data" / "ig_session.json"
            ig_login.save_session(client, path)
            raw = path.read_text(encoding="utf-8")
            saved = json.loads(raw)
            self.assertNotIn("password", saved)
            self.assertEqual(saved["cookies"]["sessionid"], "sid-value")
            self.assertNotIn("leak-me", raw)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(path.parent).st_mode), 0o700)

    def test_build_state_removes_password(self):
        client = FakeClient({}, [])
        client.settings = {"cookies": {"ds_user_id": "1"}, "password": "leak-me"}
        state = ig_login.build_state(client, "ctx", "sms", ["sms"], "user", "auto", NOW)
        self.assertNotIn("password", state["settings"])
        self.assertEqual(state["created_at"], NOW)


if __name__ == "__main__":
    unittest.main()
