#!/usr/bin/env python3
"""
Store the *encrypted* Instagram session/state in the repo's `ig-session` branch
and trigger workflows through the GitHub REST API.

Design constraints:
  * The repo is public, so only ciphertext (see session_crypto.py) is uploaded.
  * Only two remote paths are ever written: ig_session.enc and
    ig_login_state.enc. Anything else is rejected before a request is made.
  * The GitHub token is read from the environment and never printed.
  * Uses only the standard library (urllib) so it runs with zero installs.

CLI:
  python bridge/store_session.py get <name> <dst>
  python bridge/store_session.py put <name> <src> [message]
  python bridge/store_session.py delete <name> [message]
  python bridge/store_session.py ensure
  python bridge/store_session.py dispatch <workflow-file> [ref]

`get` exits 4 when the remote file does not exist.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ALLOWED_PATHS = ("ig_session.enc", "ig_login_state.enc")
DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_BRANCH = "ig-session"
DEFAULT_BASE_BRANCH = "main"
MAX_REMOTE_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
WORKFLOW_RE = re.compile(r"^[A-Za-z0-9._-]+\.ya?ml$")


class StoreError(Exception):
    """Safe error: never contains the token or file contents."""


@dataclass(frozen=True)
class StoreConfig:
    token: str
    repo: str
    branch: str = DEFAULT_BRANCH
    api_base: str = DEFAULT_API_BASE
    default_branch: str = DEFAULT_BASE_BRANCH
    timeout: int = 30

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "StoreConfig":
        source = os.environ if env is None else env
        token = str(source.get("GITHUB_TOKEN", "") or "").strip()
        repo = str(source.get("GITHUB_REPOSITORY", "") or "").strip()
        branch = str(source.get("IG_SESSION_BRANCH", "") or DEFAULT_BRANCH).strip()
        api_base = str(source.get("GITHUB_API_BASE", "") or DEFAULT_API_BASE).strip()
        default_branch = str(source.get("IG_SESSION_DEFAULT_BRANCH", "") or DEFAULT_BASE_BRANCH).strip()
        if not token or re.search(r"\s", token):
            raise StoreError("GITHUB_TOKEN is missing")
        if not REPO_RE.fullmatch(repo):
            raise StoreError("GITHUB_REPOSITORY must look like owner/repo")
        if not BRANCH_RE.fullmatch(branch) or ".." in branch or branch.startswith("/") or branch.endswith("/"):
            raise StoreError("IG_SESSION_BRANCH is not a valid branch name")
        if not BRANCH_RE.fullmatch(default_branch) or ".." in default_branch:
            raise StoreError("IG_SESSION_DEFAULT_BRANCH is not a valid branch name")
        if not api_base.startswith(("https://", "http://")):
            raise StoreError("GITHUB_API_BASE must be an http(s) URL")
        return cls(
            token=token,
            repo=repo,
            branch=branch,
            api_base=api_base.rstrip("/"),
            default_branch=default_branch,
        )


def _check_name(name: str) -> str:
    if name not in ALLOWED_PATHS:
        raise StoreError(f"remote path is not allowed: {name!r}")
    return name


def _error_detail(raw: bytes) -> str:
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
        message = str(data.get("message") or "")
    except (ValueError, AttributeError):
        message = ""
    message = re.sub(r"\s+", " ", message).strip()[:160]
    return message


def _request(
    cfg: StoreConfig,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    allow_404: bool = False,
) -> tuple[int, Any]:
    url = f"{cfg.api_base}{path}"
    headers = {
        "Authorization": f"Bearer {cfg.token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "berand-abzar-ai-bridge",
    }
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=cfg.timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES)
            status = int(getattr(response, "status", 200))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(4096)
        except Exception:  # noqa: BLE001
            raw = b""
        if allow_404 and exc.code == 404:
            return 404, None
        detail = _error_detail(raw)
        suffix = f" ({detail})" if detail else ""
        raise StoreError(f"GitHub API {method} {path.split('?')[0]} failed with HTTP {exc.code}{suffix}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise StoreError(f"GitHub API unreachable ({type(exc).__name__})") from None
    if not raw:
        return status, None
    try:
        return status, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise StoreError("GitHub API returned a non-JSON response") from None


def _repo_path(cfg: StoreConfig, suffix: str) -> str:
    return f"/repos/{cfg.repo}{suffix}"


def _ref_path(cfg: StoreConfig, branch: str) -> str:
    encoded = urllib.parse.quote(branch, safe="/")
    return _repo_path(cfg, f"/git/ref/heads/{encoded}")


def _get_meta(cfg: StoreConfig, name: str) -> dict[str, Any] | None:
    _check_name(name)
    query = urllib.parse.quote(cfg.branch, safe="")
    status, data = _request(
        cfg,
        "GET",
        _repo_path(cfg, f"/contents/{name}?ref={query}"),
        allow_404=True,
    )
    if status == 404 or data is None:
        return None
    if not isinstance(data, dict):
        raise StoreError("unexpected contents response")
    return data


def get_remote_file(cfg: StoreConfig, name: str) -> tuple[bytes, str] | None:
    """Return (ciphertext, blob_sha) for an allowed remote path, or None."""
    meta = _get_meta(cfg, name)
    if meta is None:
        return None
    if meta.get("encoding") != "base64" or not isinstance(meta.get("content"), str):
        raise StoreError("remote file is too large or has an unexpected encoding")
    try:
        content = base64.b64decode(meta["content"], validate=False)
    except ValueError:
        raise StoreError("remote file content is not valid base64") from None
    if len(content) > MAX_REMOTE_BYTES:
        raise StoreError("remote file is too large")
    return content, str(meta.get("sha") or "")


def ensure_session_branch(cfg: StoreConfig) -> str:
    """Create the ig-session branch from main if needed; return its head sha."""
    status, data = _request(cfg, "GET", _ref_path(cfg, cfg.branch), allow_404=True)
    if status != 404 and isinstance(data, dict):
        obj = data.get("object") or {}
        if isinstance(obj, dict) and obj.get("sha"):
            return str(obj["sha"])
    status, base = _request(cfg, "GET", _ref_path(cfg, cfg.default_branch), allow_404=True)
    if status == 404 or not isinstance(base, dict):
        raise StoreError(f"base branch {cfg.default_branch!r} was not found")
    base_sha = str(((base.get("object") or {}) if isinstance(base, dict) else {}).get("sha") or "")
    if not base_sha:
        raise StoreError("base branch sha was not found")
    created: Any = None
    create_error: StoreError | None = None
    try:
        status, created = _request(
            cfg,
            "POST",
            _repo_path(cfg, "/git/refs"),
            {"ref": f"refs/heads/{cfg.branch}", "sha": base_sha},
            allow_404=False,
        )
    except StoreError as exc:
        create_error = exc
    if isinstance(created, dict):
        sha = str(((created.get("object") or {}) if isinstance(created, dict) else {}).get("sha") or "")
        if sha:
            return sha
    # Another run may have created the branch at the same moment (HTTP 422).
    status, data = _request(cfg, "GET", _ref_path(cfg, cfg.branch), allow_404=True)
    if isinstance(data, dict):
        sha = str(((data.get("object") or {}) if isinstance(data, dict) else {}).get("sha") or "")
        if sha:
            return sha
    if create_error is not None:
        raise create_error
    raise StoreError("could not create the session branch")


def put_remote_file(cfg: StoreConfig, name: str, data: bytes, message: str = "Update encrypted Instagram data") -> str:
    """Create/update an allowed remote file on the ig-session branch."""
    _check_name(name)
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_REMOTE_BYTES:
        raise StoreError("payload is empty or too large")
    ensure_session_branch(cfg)
    content_b64 = base64.b64encode(bytes(data)).decode("ascii")
    last_error: StoreError | None = None
    for _attempt in range(2):
        meta = _get_meta(cfg, name)
        payload: dict[str, Any] = {
            "message": str(message or "Update encrypted Instagram data")[:200],
            "content": content_b64,
            "branch": cfg.branch,
        }
        if meta is not None and meta.get("sha"):
            payload["sha"] = str(meta["sha"])
        try:
            _status, response = _request(cfg, "PUT", _repo_path(cfg, f"/contents/{name}"), payload)
        except StoreError as exc:
            last_error = exc
            if "HTTP 409" in str(exc) or "HTTP 422" in str(exc):
                continue
            raise
        if isinstance(response, dict):
            commit = response.get("commit") if isinstance(response.get("commit"), dict) else {}
            return str(commit.get("sha") or "")
        return ""
    raise last_error or StoreError("could not write remote file")


def delete_remote_file(cfg: StoreConfig, name: str, message: str = "Remove encrypted Instagram state") -> bool:
    """Delete an allowed remote file; returns False when it was already absent."""
    _check_name(name)
    meta = _get_meta(cfg, name)
    if meta is None:
        return False
    payload = {
        "message": str(message or "Remove encrypted Instagram state")[:200],
        "sha": str(meta.get("sha") or ""),
        "branch": cfg.branch,
    }
    try:
        _request(cfg, "DELETE", _repo_path(cfg, f"/contents/{name}"), payload)
    except StoreError as exc:
        # 404 means someone else removed it first; treat as success.
        if "HTTP 404" in str(exc):
            return False
        raise
    return True


def dispatch_workflow(
    cfg: StoreConfig,
    workflow_file: str,
    ref: str | None = None,
    inputs: dict[str, str] | None = None,
) -> None:
    """Trigger a workflow_dispatch run (uses the Actions token, not the user token)."""
    if not WORKFLOW_RE.fullmatch(str(workflow_file or "")):
        raise StoreError("invalid workflow file name")
    target_ref = ref or cfg.default_branch
    if not BRANCH_RE.fullmatch(target_ref) or ".." in target_ref:
        raise StoreError("invalid ref")
    clean_inputs: dict[str, str] = {}
    for key, value in (inputs or {}).items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", str(key)):
            raise StoreError("invalid workflow input name")
        clean_inputs[str(key)] = str(value)
    payload: dict[str, Any] = {"ref": target_ref}
    if clean_inputs:
        payload["inputs"] = clean_inputs
    encoded = urllib.parse.quote(workflow_file, safe="")
    _request(cfg, "POST", _repo_path(cfg, f"/actions/workflows/{encoded}/dispatches"), payload)


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    old_umask = os.umask(0o077)
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        os.umask(old_umask)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: store_session.py <get|put|delete|ensure|dispatch> ...", file=sys.stderr)
        return 2
    cmd = args[0]
    try:
        cfg = StoreConfig.from_env()
        if cmd == "get" and len(args) == 3:
            name = _check_name(args[1])
            found = get_remote_file(cfg, name)
            if found is None:
                print(f"{name}: not found on {cfg.branch}", file=sys.stderr)
                return 4
            content, _sha = found
            _write_private(Path(args[2]), content)
            print(f"{name}: downloaded ({len(content)} bytes)")
            return 0
        if cmd == "put" and len(args) in (3, 4):
            name = _check_name(args[1])
            data = Path(args[2]).read_bytes()
            message = args[3] if len(args) == 4 else f"Update {name}"
            sha = put_remote_file(cfg, name, data, message)
            print(f"{name}: uploaded ({len(data)} bytes, commit {sha[:10] or 'unknown'})")
            return 0
        if cmd == "delete" and len(args) in (2, 3):
            name = _check_name(args[1])
            message = args[2] if len(args) == 3 else f"Remove {name}"
            removed = delete_remote_file(cfg, name, message)
            print(f"{name}: {'deleted' if removed else 'already absent'}")
            return 0
        if cmd == "ensure" and len(args) == 1:
            sha = ensure_session_branch(cfg)
            print(f"branch {cfg.branch} ready ({sha[:10] or 'unknown'})")
            return 0
        if cmd == "dispatch" and len(args) in (2, 3):
            ref = args[2] if len(args) == 3 else None
            dispatch_workflow(cfg, args[1], ref=ref)
            print(f"dispatched {args[1]}")
            return 0
    except StoreError as exc:
        print(f"Store error: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("Store error: local file operation failed", file=sys.stderr)
        return 1
    print("usage: store_session.py <get|put|delete|ensure|dispatch> ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
