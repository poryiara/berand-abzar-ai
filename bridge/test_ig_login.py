import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

BRIDGE_DIR = Path(__file__).resolve().parent
HELPER = BRIDGE_DIR / "ig_login.py"

FAKE_INSTAGRAPI = '''
from .client import Client
'''
FAKE_EXCEPTIONS = '''
class BadPassword(Exception): pass
class BadCredentials(Exception): pass
class ChallengeError(Exception): pass
class ChallengeRequired(Exception): pass
class PleaseWaitFewMinutes(Exception): pass
class TwoFactorRequired(Exception): pass
'''
FAKE_CLIENT = '''
from . import exceptions as ex
class Client:
    def __init__(self, proxy=None):
        self.proxy = proxy; self.user_id = None; self.username = None; self.request_timeout = 0
    def login(self, username, password):
        self.username = username
        if password == "wrong": raise ex.BadPassword("bad password")
        code = self.challenge_code_handler(username, "email")
        if code == "123456":
            self.user_id = "999"; return True
        raise ex.ChallengeError("CAA profile-code submission failed")
    def get_settings(self):
        return {"username": self.username, "user_id": self.user_id, "cookies": {"sessionid": "x"}, "password": "leak-me"}
'''


class IgLoginProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        pkg = self.root / "fakeig" / "instagrapi"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text(FAKE_INSTAGRAPI, encoding="utf-8")
        (pkg / "exceptions.py").write_text(FAKE_EXCEPTIONS, encoding="utf-8")
        (pkg / "client.py").write_text(FAKE_CLIENT, encoding="utf-8")
        self.session = self.root / "data" / "session.json"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(self.root / "fakeig") + os.pathsep + env.get("PYTHONPATH", "")
        env["IG_LOGIN_SESSION_FILE"] = str(self.session)
        env["PYTHONIOENCODING"] = "utf-8"
        env.pop("IG_BRIDGE_2FA_CODE", None)
        env.pop("IG_BRIDGE_TOTP_SECRET", None)
        self.env = env
        self.proc = None

    def tearDown(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.tmp.cleanup()

    def start_helper(self):
        self.proc = subprocess.Popen(
            [sys.executable, "-u", str(HELPER)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.env,
        )

    def send(self, payload):
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def read_event(self):
        line = self.proc.stdout.readline()
        self.assertTrue(line, "helper closed stdout without an event")
        return json.loads(line)

    def test_login_needs_code_then_saves_private_session_without_password(self):
        self.start_helper()
        self.send({"cmd": "login", "username": "Poryia_r", "password": "goodpass"})
        first = self.read_event()
        self.assertEqual(first["event"], "need_code")
        self.assertIn("message", first)

        self.send({"cmd": "code", "code": "123456"})
        second = self.read_event()
        self.assertEqual(second["event"], "success")
        self.assertEqual(second["username"], "Poryia_r")
        self.assertEqual(second["user_id"], "999")

        deadline = time.time() + 5
        while time.time() < deadline and not self.session.exists():
            time.sleep(0.05)
        self.assertTrue(self.session.exists())
        self.assertEqual(stat.S_IMODE(os.stat(self.session).st_mode), 0o600)
        saved = json.loads(self.session.read_text(encoding="utf-8"))
        self.assertNotIn("password", saved)
        self.assertIn("cookies", saved)
        self.assertNotIn("goodpass", self.session.read_text(encoding="utf-8"))

    def test_rejected_code_reports_bad_code(self):
        self.start_helper()
        self.send({"cmd": "login", "username": "Poryia_r", "password": "goodpass"})
        self.assertEqual(self.read_event()["event"], "need_code")
        self.send({"cmd": "code", "code": "000000"})
        event = self.read_event()
        self.assertEqual(event["event"], "error")
        self.assertEqual(event["error"], "bad_code")

    def test_wrong_password_reports_bad_credentials(self):
        self.start_helper()
        self.send({"cmd": "login", "username": "Poryia_r", "password": "wrong"})
        event = self.read_event()
        self.assertEqual(event["event"], "error")
        self.assertEqual(event["error"], "bad_credentials")
        self.assertNotIn("wrong", json.dumps(event))


if __name__ == "__main__":
    unittest.main()
