import importlib.util
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

BRIDGE_PATH = Path(__file__).resolve().parent / "ig_bridge.py"
_spec = importlib.util.spec_from_file_location("ig_bridge", BRIDGE_PATH)
bridge = importlib.util.module_from_spec(_spec)
sys.modules["ig_bridge"] = bridge
_spec.loader.exec_module(bridge)


def make_message(mid, user_id, text, ts, item_type="text", sent_by_viewer=False, link=None):
    return SimpleNamespace(
        id=mid,
        user_id=str(user_id),
        text=text,
        timestamp=datetime.fromtimestamp(ts, tz=timezone.utc),
        item_type=item_type,
        is_sent_by_viewer=sent_by_viewer,
        link=link,
    )


def make_thread(thread_id, messages, is_group=False):
    return SimpleNamespace(id=str(thread_id), messages=messages, is_group=is_group)


class BridgeHelperTests(unittest.TestCase):
    def test_totp_matches_rfc6238_vector(self):
        # RFC 6238 test secret (ASCII "12345678901234567890"), time = 59s -> 8 digits 94287082
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(bridge.totp_code(secret, at=59, digits=8), "94287082")
        self.assertEqual(bridge.totp_code(secret, at=59), "287082")

    def test_collect_candidates_filters_and_sorts(self):
        now = 1_800_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            seen = bridge.SeenState(Path(tmp) / "state.json", now_fn=lambda: now)
            seen.mark("seen", now - 30)
            threads = [
                make_thread("g1", [make_message("grp", "222", "سلام", now - 20)], is_group=True),
                make_thread(
                    "t1",
                    [
                        make_message("mine", "999", "سلام", now - 40),
                        make_message("seen", "222", "سلام", now - 35),
                        make_message("old", "222", "سلام", now - 3600),
                        make_message("photo", "222", None, now - 30, item_type="media"),
                        make_message("newer", "222", "قیمت دریل؟", now - 10),
                        make_message("linkmsg", "333", None, now - 25, item_type="link", link=SimpleNamespace(text="سایت", url="https://x")),
                        make_message("echo", "222", "echo", now - 15, sent_by_viewer=True),
                    ],
                ),
                make_thread("t2", [make_message("seen", "444", "باشه", now - 30)]),
            ]
            events = bridge.collect_candidates(threads, "999", now, 600, seen)
            self.assertEqual([e["mid"] for e in events], ["linkmsg", "newer"])
            self.assertEqual(events[0]["text"], "سایت")
            self.assertEqual(events[1]["thread_id"], "t1")
            self.assertEqual(events[1]["sender_id"], "222")

    def test_seen_state_persists_with_private_permissions_and_prunes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data" / "state.json"
            now = [1_000_000.0]
            state = bridge.SeenState(path, now_fn=lambda: now[0])
            state.mark("m1", now[0] - 10)
            state.mark("m2", now[0] - 5)
            state.save()
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            loaded = bridge.SeenState(path, now_fn=lambda: now[0])
            self.assertTrue(loaded.seen("m1"))
            self.assertTrue(loaded.seen("m2"))

            now[0] += bridge.SEEN_TTL_SEC + 100
            self.assertFalse(loaded.seen("m1"))
            loaded.mark("m3", now[0])
            loaded.save()
            reloaded = bridge.SeenState(path, now_fn=lambda: now[0])
            self.assertEqual(set(reloaded.entries), {"m3"})

    def test_config_validation_and_link_mode(self):
        good = {
            "BRIDGE_TOKEN": "a" * 32,
            "IG_BRIDGE_SESSIONID": "123456789%3Aabcdefghijklmnopqrstuvwxyz0123456789",
            "IG_BRIDGE_LINK_MODE": "text",
            "IG_BRIDGE_POLL_SECONDS": "2",
        }
        cfg = bridge.Config(good)
        cfg.validate()
        self.assertEqual(cfg.poll_seconds, bridge.POLL_MIN_SECONDS)
        self.assertEqual(cfg.link_mode, "text")
        self.assertEqual(bridge.Config({**good, "IG_BRIDGE_LINK_MODE": "weird"}).link_mode, "card")

        with self.assertRaises(bridge.BridgeConfigError):
            bridge.Config({**good, "BRIDGE_TOKEN": "short"}).validate()
        with self.assertRaises(bridge.BridgeConfigError):
            bridge.Config({"BRIDGE_TOKEN": "a" * 32}).validate()
        with self.assertRaises(bridge.BridgeConfigError):
            bridge.Config({**good, "BRIDGE_URL": "http://evil.example"}).validate()

    def test_deliver_reply_sends_text_then_button_card_without_link_in_text(self):
        sent = []
        requests = []

        class FakeClient:
            android_device_id = "android-1"
            uuid = "uuid-1"

            def direct_send(self, text, thread_ids=None):
                sent.append((text, list(thread_ids or [])))
                return {"ok": True}

            def generate_mutation_token(self):
                return "mut-1"

            def with_default_data(self, data):
                return {"_uuid": self.uuid, **data}

            def private_request(self, endpoint, data=None, with_signature=True, headers=None):
                requests.append((endpoint, data, with_signature, headers))
                return {"status": "ok"}

            def direct_send_seen(self, thread_id):
                return True

        cfg = bridge.Config(
            {
                "BRIDGE_TOKEN": "a" * 32,
                "IG_BRIDGE_SESSIONID": "x" * 40,
                "IG_BRIDGE_LINK_MODE": "card",
            }
        )
        payload = {
            "reply": "قیمت دریل در سایت درج شده 🌹 از دکمه زیر استفاده کنید.",
            "cta": True,
            "intent": "price",
            "button": {"title": "مشاهده محصولات", "url": "https://Berandabzar.ir"},
        }
        bridge.deliver_reply(FakeClient(), cfg, "555", payload, log_fn=lambda _: None)
        self.assertEqual(sent, [(payload["reply"], [555])])
        self.assertNotIn("Berandabzar", sent[0][0])
        self.assertEqual(len(requests), 1)
        endpoint, data, with_signature, _ = requests[0]
        self.assertEqual(endpoint, "direct_v2/threads/broadcast/link/")
        self.assertFalse(with_signature)
        self.assertEqual(data["link_text"], "مشاهده محصولات")
        self.assertEqual(json.loads(data["link_urls"]), ["https://Berandabzar.ir"])
        self.assertEqual(json.loads(data["thread_ids"]), [555])

    def test_deliver_reply_card_failure_falls_back_to_link_message(self):
        sent = []

        class FakeClient:
            android_device_id = "android-1"
            uuid = "uuid-1"

            def direct_send(self, text, thread_ids=None):
                sent.append(text)
                return {"ok": True}

            def generate_mutation_token(self):
                return "mut-1"

            def with_default_data(self, data):
                return data

            def private_request(self, *args, **kwargs):
                raise RuntimeError("link endpoint rejected")

            def direct_send_seen(self, thread_id):
                return True

        cfg = bridge.Config(
            {"BRIDGE_TOKEN": "a" * 32, "IG_BRIDGE_SESSIONID": "x" * 40, "IG_BRIDGE_LINK_MODE": "card"}
        )
        payload = {
            "reply": "پاسخ بدون لینک",
            "cta": True,
            "button": {"title": "مشاهده محصولات", "url": "https://Berandabzar.ir"},
        }
        bridge.deliver_reply(FakeClient(), cfg, "555", payload, log_fn=lambda _: None)
        self.assertEqual(sent[0], "پاسخ بدون لینک")
        self.assertEqual(sent[1], "مشاهده محصولات\nhttps://Berandabzar.ir")

    def test_deliver_reply_link_mode_none_sends_only_text_and_dry_run_sends_nothing(self):
        sent = []

        class FakeClient:
            android_device_id = "a"
            uuid = "u"

            def direct_send(self, text, thread_ids=None):
                sent.append(text)
                return {}

            def direct_send_seen(self, thread_id):
                return True

        payload = {"reply": "پاسخ", "cta": True, "button": {"title": "م", "url": "https://Berandabzar.ir"}}
        cfg = bridge.Config(
            {"BRIDGE_TOKEN": "a" * 32, "IG_BRIDGE_SESSIONID": "x" * 40, "IG_BRIDGE_LINK_MODE": "none"}
        )
        bridge.deliver_reply(FakeClient(), cfg, "7", payload, log_fn=lambda _: None)
        self.assertEqual(sent, ["پاسخ"])

        dry = bridge.Config(
            {
                "BRIDGE_TOKEN": "a" * 32,
                "IG_BRIDGE_SESSIONID": "x" * 40,
                "IG_BRIDGE_DRY_RUN": "true",
            }
        )
        bridge.deliver_reply(FakeClient(), dry, "7", payload, log_fn=lambda _: None)
        self.assertEqual(sent, ["پاسخ"])

    def test_ask_bot_posts_event_with_token(self):
        captured = {}

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _limit):
                return json.dumps({"reply": "سلام", "cta": True}).encode("utf-8")

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["body"] = json.loads(req.data.decode("utf-8"))
            captured["timeout"] = timeout
            return FakeResponse()

        cfg = bridge.Config({"BRIDGE_TOKEN": "b" * 32, "IG_BRIDGE_SESSIONID": "x" * 40})
        event = {"mid": "m1", "sender_id": "42", "thread_id": "7", "text": "سلام", "timestamp": 1}
        with mock.patch.object(bridge.urlrequest, "urlopen", fake_urlopen):
            data = bridge.ask_bot(cfg, event)
        self.assertEqual(data["reply"], "سلام")
        self.assertEqual(captured["url"], "http://127.0.0.1:3000/api/bridge/incoming")
        self.assertEqual(captured["headers"]["x-bridge-token"], "b" * 32)
        self.assertEqual(captured["body"], {"mid": "m1", "senderId": "42", "text": "سلام"})

    def test_collect_candidates_skips_future_and_unseen_old_messages(self):
        now = 1_800_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            seen = bridge.SeenState(Path(tmp) / "s.json", now_fn=lambda: now)
            thread = make_thread(
                "t1",
                [
                    make_message("future", "2", "سلام", now + 3600),
                    make_message("old", "2", "سلام", now - 601),
                    make_message("edge", "2", "سلام", now - 599),
                ],
            )
            events = bridge.collect_candidates([thread], "1", now, 600, seen)
            self.assertEqual([e["mid"] for e in events], ["edge"])


if __name__ == "__main__":
    unittest.main()
