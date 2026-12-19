#!/usr/bin/env python3
"""
Authenticated encryption for the Instagram session / pending-login state.

Files are encrypted with XSalsa20-Poly1305 (PyNaCl SecretBox) using the
SESSION_ENC_KEY secret (64 hex characters = 32 bytes). Only ciphertext ever
leaves the runner (it is stored on the `ig-session` branch of the public repo);
the key lives exclusively in GitHub Actions Secrets.

CLI:
  python bridge/session_crypto.py genkey
  python bridge/session_crypto.py encrypt <src> <dst>
  python bridge/session_crypto.py decrypt <src> <dst>

File layout: MAGIC (4 bytes) || nonce (24 bytes) || ciphertext+MAC.
"""

from __future__ import annotations

import os
import re
import secrets
import sys
from pathlib import Path

MAGIC = b"BAI1"
KEY_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_FILE_BYTES = 2 * 1024 * 1024


class CryptoError(Exception):
    """Safe error whose message never contains key material or plaintext."""


def load_key(env: dict[str, str] | None = None) -> bytes:
    raw = str((env if env is not None else os.environ).get("SESSION_ENC_KEY", "")).strip()
    if not KEY_HEX_RE.fullmatch(raw):
        raise CryptoError("SESSION_ENC_KEY is missing or is not 64 hex characters")
    return bytes.fromhex(raw)


def generate_key() -> str:
    return secrets.token_hex(32)


def _box(key: bytes):
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise CryptoError("encryption key must be 32 bytes")
    from nacl.secret import SecretBox

    return SecretBox(bytes(key))


def encrypt_bytes(data: bytes, key: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise CryptoError("data must be bytes")
    if len(data) > MAX_FILE_BYTES:
        raise CryptoError("payload is too large")
    # SecretBox.encrypt() generates a fresh random 24-byte nonce.
    return MAGIC + bytes(_box(key).encrypt(bytes(data)))


def decrypt_bytes(blob: bytes, key: bytes) -> bytes:
    if not isinstance(blob, (bytes, bytearray)) or not bytes(blob).startswith(MAGIC):
        raise CryptoError("encrypted file has an unknown format")
    box = _box(key)
    try:
        return box.decrypt(bytes(blob)[len(MAGIC):])
    except Exception:  # noqa: BLE001 - CryptoError/ValueError: keep details out
        raise CryptoError("could not decrypt (wrong key or corrupted file)") from None


def _atomic_write(path: Path, data: bytes) -> None:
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


def _read_limited(path: Path) -> bytes:
    try:
        size = path.stat().st_size
    except OSError:
        raise CryptoError("input file not found") from None
    if size > MAX_FILE_BYTES:
        raise CryptoError("input file is too large")
    try:
        return path.read_bytes()
    except OSError:
        raise CryptoError("could not read input file") from None


def encrypt_file(src: Path, dst: Path, key: bytes) -> None:
    _atomic_write(dst, encrypt_bytes(_read_limited(src), key))


def decrypt_file(src: Path, dst: Path, key: bytes) -> None:
    _atomic_write(dst, decrypt_bytes(_read_limited(src), key))


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: session_crypto.py <genkey|encrypt|decrypt> ...", file=sys.stderr)
        return 2
    cmd = args[0]
    try:
        if cmd == "genkey":
            print(generate_key())
            return 0
        if cmd in ("encrypt", "decrypt") and len(args) == 3:
            key = load_key()
            src, dst = Path(args[1]), Path(args[2])
            if cmd == "encrypt":
                encrypt_file(src, dst, key)
            else:
                decrypt_file(src, dst, key)
            return 0
    except CryptoError as exc:
        print(f"Crypto error: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("Crypto error: file operation failed", file=sys.stderr)
        return 1
    print("usage: session_crypto.py <genkey|encrypt|decrypt> ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
