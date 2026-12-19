import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import session_crypto  # noqa: E402

KEY_HEX = "11" * 32
KEY = bytes.fromhex(KEY_HEX)
OTHER_KEY = bytes.fromhex("22" * 32)


class SessionCryptoTests(unittest.TestCase):
    def test_generate_key_is_valid_hex_32_bytes(self):
        key_hex = session_crypto.generate_key()
        self.assertEqual(len(key_hex), 64)
        self.assertRegex(key_hex, r"^[0-9a-f]{64}$")
        self.assertNotEqual(key_hex, session_crypto.generate_key())
        self.assertEqual(len(session_crypto.load_key({"SESSION_ENC_KEY": key_hex})), 32)

    def test_load_key_rejects_bad_values(self):
        for env in ({}, {"SESSION_ENC_KEY": ""}, {"SESSION_ENC_KEY": "abcd"}, {"SESSION_ENC_KEY": "zz" * 32}):
            with self.subTest(env=env):
                with self.assertRaises(session_crypto.CryptoError):
                    session_crypto.load_key(env)

    def test_roundtrip_uses_magic_and_random_nonce(self):
        plaintext = b'{"cookies":{"sessionid":"secret-value"}}'
        first = session_crypto.encrypt_bytes(plaintext, KEY)
        second = session_crypto.encrypt_bytes(plaintext, KEY)
        self.assertTrue(first.startswith(session_crypto.MAGIC))
        self.assertNotEqual(first, second)
        self.assertNotIn(b"secret-value", first)
        self.assertEqual(session_crypto.decrypt_bytes(first, KEY), plaintext)
        self.assertEqual(session_crypto.decrypt_bytes(second, KEY), plaintext)

    def test_decrypt_with_wrong_key_fails_without_leaking(self):
        blob = session_crypto.encrypt_bytes(b"top secret session", KEY)
        with self.assertRaises(session_crypto.CryptoError) as ctx:
            session_crypto.decrypt_bytes(blob, OTHER_KEY)
        text = str(ctx.exception)
        self.assertNotIn("top secret", text)
        self.assertNotIn(KEY_HEX, text)
        self.assertNotIn("22" * 32, text)

    def test_decrypt_rejects_bad_format_and_tampering(self):
        with self.assertRaises(session_crypto.CryptoError):
            session_crypto.decrypt_bytes(b"plain json", KEY)
        blob = bytearray(session_crypto.encrypt_bytes(b"data", KEY))
        blob[-1] ^= 0x01
        with self.assertRaises(session_crypto.CryptoError):
            session_crypto.decrypt_bytes(bytes(blob), KEY)

    def test_encrypt_rejects_oversized_payloads(self):
        with self.assertRaises(session_crypto.CryptoError):
            session_crypto.encrypt_bytes(b"x" * (session_crypto.MAX_FILE_BYTES + 1), KEY)

    def test_file_helpers_roundtrip_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "session.json"
            enc = root / "session.enc"
            out = root / "session.out.json"
            src.write_text('{"ok": true}', encoding="utf-8")
            session_crypto.encrypt_file(src, enc, KEY)
            self.assertNotEqual(enc.read_bytes(), src.read_bytes())
            session_crypto.decrypt_file(enc, out, KEY)
            self.assertEqual(out.read_text(encoding="utf-8"), '{"ok": true}')
            if os.name != "nt":
                self.assertEqual(enc.stat().st_mode & 0o777, 0o600)
                self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_cli_roundtrip_genkey(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "plain.txt"
            enc = root / "plain.enc"
            out = root / "plain.out.txt"
            src.write_text("hello", encoding="utf-8")
            old = os.environ.get("SESSION_ENC_KEY")
            os.environ["SESSION_ENC_KEY"] = KEY_HEX
            try:
                self.assertEqual(session_crypto.main(["encrypt", str(src), str(enc)]), 0)
                self.assertEqual(session_crypto.main(["decrypt", str(enc), str(out)]), 0)
                self.assertEqual(out.read_text(encoding="utf-8"), "hello")
                self.assertEqual(session_crypto.main(["decrypt", str(enc)]), 2)
                self.assertEqual(session_crypto.main([]), 2)
            finally:
                if old is None:
                    os.environ.pop("SESSION_ENC_KEY", None)
                else:
                    os.environ["SESSION_ENC_KEY"] = old


if __name__ == "__main__":
    unittest.main()
