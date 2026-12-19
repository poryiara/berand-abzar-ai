import base64
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

import store_session  # noqa: E402

TOKEN = "test-token-abc123"
REPO = "owner/repo"


class FakeGitHubState:
    def __init__(self):
        self.branches = {"main": "main-sha-0"}
        self.files = {}  # (branch, name) -> bytes
        self.file_shas = {}  # (branch, name) -> sha
        self.sha_counter = 0
        self.commit_counter = 0
        self.ref_creations = 0
        self.requests = []
        self.dispatches = []


class FakeGitHubHandler(BaseHTTPRequestHandler):
    server_version = "FakeGitHub/1.0"

    @property
    def state(self):
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, format, *args):  # noqa: A002 - silence test server logs
        return

    def _send(self, code, payload=None):
        if payload is None:
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            return {}

    def _authorized(self):
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self._send(401, {"message": "Bad credentials"})
            return False
        return True

    def _handle(self, method):
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        self.state.requests.append((method, path))
        if not self._authorized():
            return

        prefix = f"/repos/{REPO}"
        if not path.startswith(prefix):
            self._send(404, {"message": "Not Found"})
            return
        rest = path[len(prefix):]

        ref_match = re.fullmatch(r"/git/ref/heads/(.+)", rest)
        if ref_match and method == "GET":
            branch = unquote(ref_match.group(1))
            if branch in self.state.branches:
                self._send(200, {"ref": f"refs/heads/{branch}", "object": {"sha": self.state.branches[branch]}})
            else:
                self._send(404, {"message": "Not Found"})
            return

        if rest == "/git/refs" and method == "POST":
            body = self._body()
            ref = str(body.get("ref") or "")
            sha = str(body.get("sha") or "")
            if not ref.startswith("refs/heads/") or sha not in self.state.branches.values():
                self._send(422, {"message": "Reference does not exist"})
                return
            branch = ref[len("refs/heads/"):]
            if branch in self.state.branches:
                self._send(422, {"message": "Reference already exists"})
                return
            self.state.branches[branch] = sha
            self.state.ref_creations += 1
            self._send(201, {"ref": ref, "object": {"sha": sha}})
            return

        contents_match = re.fullmatch(r"/contents/(.+)", rest)
        if contents_match:
            name = unquote(contents_match.group(1))
            body = self._body()
            if method == "GET":
                branch = (query.get("ref") or ["main"])[0]
                key = (branch, name)
                if branch not in self.state.branches or key not in self.state.files:
                    self._send(404, {"message": "Not Found"})
                    return
                data = self.state.files[key]
                encoded = base64.b64encode(data).decode("ascii")
                self._send(
                    200,
                    {
                        "name": name,
                        "path": name,
                        "sha": self.state.file_shas[key],
                        "size": len(data),
                        "encoding": "base64",
                        "content": "\n".join(encoded[i : i + 60] for i in range(0, len(encoded), 60)),
                    },
                )
                return
            branch = str(body.get("branch") or "")
            key = (branch, name)
            if branch not in self.state.branches:
                self._send(404, {"message": "Branch not found"})
                return
            if method == "PUT":
                if key in self.state.files:
                    if body.get("sha") != self.state.file_shas[key]:
                        self._send(409, {"message": "sha does not match"})
                        return
                elif body.get("sha"):
                    self._send(409, {"message": "sha does not match"})
                    return
                try:
                    data = base64.b64decode(str(body.get("content") or ""))
                except ValueError:
                    self._send(422, {"message": "content is not valid base64"})
                    return
                self.state.sha_counter += 1
                self.state.commit_counter += 1
                self.state.files[key] = data
                self.state.file_shas[key] = f"blob-{self.state.sha_counter}"
                self._send(
                    200,
                    {
                        "content": {"sha": self.state.file_shas[key]},
                        "commit": {"sha": f"commit-{self.state.commit_counter}"},
                    },
                )
                return
            if method == "DELETE":
                if key not in self.state.files:
                    self._send(404, {"message": "Not Found"})
                    return
                if body.get("sha") != self.state.file_shas[key]:
                    self._send(409, {"message": "sha does not match"})
                    return
                del self.state.files[key]
                del self.state.file_shas[key]
                self.state.commit_counter += 1
                self._send(200, {"commit": {"sha": f"commit-{self.state.commit_counter}"}})
                return

        dispatch_match = re.fullmatch(r"/actions/workflows/([^/]+)/dispatches", rest)
        if dispatch_match and method == "POST":
            body = self._body()
            self.state.dispatches.append({"workflow": unquote(dispatch_match.group(1)), **body})
            self._send(204)
            return

        self._send(404, {"message": "Not Found"})

    def do_GET(self):  # noqa: N802
        self._handle("GET")

    def do_POST(self):  # noqa: N802
        self._handle("POST")

    def do_PUT(self):  # noqa: N802
        self._handle("PUT")

    def do_DELETE(self):  # noqa: N802
        self._handle("DELETE")


class StoreSessionTests(unittest.TestCase):
    def setUp(self):
        self.state = FakeGitHubState()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHubHandler)
        self.httpd.state = self.state  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        port = self.httpd.server_address[1]
        self.api_base = f"http://127.0.0.1:{port}"
        self.cfg = store_session.StoreConfig(
            token=TOKEN,
            repo=REPO,
            branch="ig-session",
            api_base=self.api_base,
            default_branch="main",
            timeout=5,
        )

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def test_config_validation(self):
        good = {
            "GITHUB_TOKEN": TOKEN,
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_API_BASE": self.api_base,
        }
        cfg = store_session.StoreConfig.from_env(good)
        self.assertEqual(cfg.repo, REPO)
        self.assertEqual(cfg.branch, "ig-session")
        cases = [
            {},
            {**good, "GITHUB_TOKEN": "bad token"},
            {**good, "GITHUB_REPOSITORY": "nope"},
            {**good, "GITHUB_REPOSITORY": "a/b/c"},
            {**good, "IG_SESSION_BRANCH": "bad branch"},
            {**good, "IG_SESSION_BRANCH": "../evil"},
            {**good, "IG_SESSION_BRANCH": "/leading"},
            {**good, "GITHUB_API_BASE": "ftp://example.com"},
        ]
        for env in cases:
            with self.subTest(env=env.keys()):
                with self.assertRaises(store_session.StoreError):
                    store_session.StoreConfig.from_env(env)

    def test_ensure_branch_creates_from_default_once(self):
        self.assertNotIn("ig-session", self.state.branches)
        sha = store_session.ensure_session_branch(self.cfg)
        self.assertEqual(sha, "main-sha-0")
        self.assertEqual(self.state.branches["ig-session"], "main-sha-0")
        self.assertEqual(self.state.ref_creations, 1)
        self.assertEqual(store_session.ensure_session_branch(self.cfg), "main-sha-0")
        self.assertEqual(self.state.ref_creations, 1)
        self.assertEqual(self.state.branches["main"], "main-sha-0")

    def test_put_get_roundtrip_and_update(self):
        self.assertIsNone(store_session.get_remote_file(self.cfg, "ig_session.enc"))
        first = b"BAI1\x00\x01ciphertext-one"
        commit = store_session.put_remote_file(self.cfg, "ig_session.enc", first, "first")
        self.assertTrue(commit.startswith("commit-"))
        found = store_session.get_remote_file(self.cfg, "ig_session.enc")
        self.assertIsNotNone(found)
        self.assertEqual(found[0], first)
        self.assertTrue(found[1].startswith("blob-"))

        second = b"BAI1\x00\x02ciphertext-two"
        store_session.put_remote_file(self.cfg, "ig_session.enc", second, "second")
        found2 = store_session.get_remote_file(self.cfg, "ig_session.enc")
        self.assertEqual(found2[0], second)
        self.assertNotEqual(found2[1], found[1])
        self.assertEqual(len([k for k in self.state.files if k[1] == "ig_session.enc"]), 1)

    def test_delete_is_idempotent(self):
        store_session.put_remote_file(self.cfg, "ig_login_state.enc", b"state", "msg")
        self.assertTrue(store_session.delete_remote_file(self.cfg, "ig_login_state.enc"))
        self.assertIsNone(store_session.get_remote_file(self.cfg, "ig_login_state.enc"))
        self.assertFalse(store_session.delete_remote_file(self.cfg, "ig_login_state.enc"))

    def test_path_whitelist_rejects_everything_else_before_any_request(self):
        bad_names = [
            "../ig_session.enc",
            "README.md",
            "data/ig_session.enc",
            "ig_session.enc.bak",
            "ig_session.json",
            "",
            "ig_session.enc/../x",
        ]
        for name in bad_names:
            with self.subTest(name=name):
                with self.assertRaises(store_session.StoreError):
                    store_session.put_remote_file(self.cfg, name, b"x")
                with self.assertRaises(store_session.StoreError):
                    store_session.get_remote_file(self.cfg, name)
                with self.assertRaises(store_session.StoreError):
                    store_session.delete_remote_file(self.cfg, name)
        self.assertEqual(self.state.requests, [])

    def test_unauthorized_error_never_leaks_token(self):
        bad_cfg = store_session.StoreConfig(
            token="wrong-token-value",
            repo=REPO,
            branch="ig-session",
            api_base=self.api_base,
            default_branch="main",
            timeout=5,
        )
        with self.assertRaises(store_session.StoreError) as ctx:
            store_session.get_remote_file(bad_cfg, "ig_session.enc")
        text = str(ctx.exception)
        self.assertIn("HTTP 401", text)
        self.assertNotIn("wrong-token-value", text)

    def test_dispatch_workflow_and_validation(self):
        store_session.dispatch_workflow(self.cfg, "bridge.yml")
        self.assertEqual(self.state.dispatches, [{"workflow": "bridge.yml", "ref": "main"}])
        store_session.dispatch_workflow(self.cfg, "ig-login.yml", ref="main", inputs={"code": "", "method": "auto"})
        self.assertEqual(
            self.state.dispatches[1],
            {"workflow": "ig-login.yml", "ref": "main", "inputs": {"code": "", "method": "auto"}},
        )
        for bad in ("../evil.yml", "bridge.sh", "", "a/b.yml"):
            with self.assertRaises(store_session.StoreError):
                store_session.dispatch_workflow(self.cfg, bad)
        with self.assertRaises(store_session.StoreError):
            store_session.dispatch_workflow(self.cfg, "bridge.yml", ref="a..b")
        self.assertEqual(len(self.state.dispatches), 2)

    def test_cli_flow(self):
        env = {
            "GITHUB_TOKEN": TOKEN,
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_API_BASE": self.api_base,
        }
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env):
            root = Path(tmp)
            src = root / "session.enc"
            dst = root / "downloaded.enc"
            src.write_bytes(b"encrypted-session-bytes")
            self.assertEqual(store_session.main([]), 2)
            self.assertEqual(store_session.main(["put", "ig_session.enc", str(src), "store"]), 0)
            self.assertEqual(store_session.main(["get", "ig_session.enc", str(dst)]), 0)
            self.assertEqual(dst.read_bytes(), b"encrypted-session-bytes")
            self.assertEqual(store_session.main(["ensure"]), 0)
            self.assertEqual(store_session.main(["dispatch", "bridge.yml"]), 0)
            self.assertEqual(store_session.main(["delete", "ig_session.enc"]), 0)
            self.assertEqual(store_session.main(["get", "ig_session.enc", str(dst)]), 4)
            self.assertEqual(store_session.main(["put", "evil.txt", str(src)]), 1)
            self.assertEqual(store_session.main(["put", "ig_session.enc"]), 2)
            self.assertEqual(len(self.state.dispatches), 1)

    def test_create_branch_race_is_handled(self):
        # Simulate the branch being created by another run between GET and POST.
        original = store_session._request

        def racing_request(cfg, method, path, payload=None, allow_404=False):
            if method == "POST" and path == f"/repos/{REPO}/git/refs":
                self.state.branches["ig-session"] = self.state.branches["main"]
                self.state.ref_creations += 1
                raise store_session.StoreError(
                    f"GitHub API POST {path} failed with HTTP 422 (Reference already exists)"
                )
            return original(cfg, method, path, payload, allow_404=allow_404)

        with mock.patch.object(store_session, "_request", side_effect=racing_request):
            sha = store_session.ensure_session_branch(self.cfg)
        self.assertEqual(sha, "main-sha-0")
        self.assertEqual(self.state.branches["ig-session"], "main-sha-0")


if __name__ == "__main__":
    unittest.main()
