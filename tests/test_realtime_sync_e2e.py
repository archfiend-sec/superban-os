import asyncio
import json
import shutil
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from core.db import DatabaseManager
from core.engine import SuperBanEngine
from core.sentinel import SentinelShield
from web.app import OPERATOR_SESSIONS, OWNER_TOKENS, create_app


class _AsyncAsgiTester:
    """In-process ASGI HTTP + full-duplex WebSocket harness using asyncio queues."""

    def __init__(self, app):
        self.app = app

    async def http(self, method: str, path: str, headers=None, json_data=None):
        req_headers = {k.lower(): v for k, v in (headers or {}).items()}
        body = b""
        if json_data is not None:
            body = json.dumps(json_data).encode("utf-8")
            req_headers["content-type"] = "application/json"
            req_headers["content-length"] = str(len(body))
        req_headers.setdefault("host", "testserver")
        raw_headers = [(k.encode("latin1"), v.encode("latin1")) for k, v in req_headers.items()]

        query_string = ""
        if "?" in path:
            path, query_string = path.split("?", 1)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": query_string.encode("ascii"),
            "headers": raw_headers,
            "client": ("127.0.0.1", 50123),
            "server": ("127.0.0.1", 80),
        }
        status = 500
        resp_body = bytearray()
        sent = False

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg):
            nonlocal status
            if msg["type"] == "http.response.start":
                status = msg["status"]
            elif msg["type"] == "http.response.body":
                resp_body.extend(msg.get("body", b""))

        await self.app(scope, receive, send)
        return status, json.loads(resp_body.decode("utf-8"))

    async def open_ws(self, path: str = "/ws", headers=None):
        req_headers = {k.lower(): v for k, v in (headers or {}).items()}
        req_headers.setdefault("host", "testserver")
        raw_headers = [(k.encode("latin1"), v.encode("latin1")) for k, v in req_headers.items()]
        query_string = ""
        if "?" in path:
            path, query_string = path.split("?", 1)

        scope = {
            "type": "websocket",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": query_string.encode("ascii"),
            "headers": raw_headers,
            "client": ("127.0.0.1", 50124),
            "server": ("127.0.0.1", 80),
        }

        in_q = asyncio.Queue()
        out_q = asyncio.Queue()
        await in_q.put({"type": "websocket.connect"})

        async def receive():
            return await in_q.get()

        async def send(msg):
            await out_q.put(msg)

        task = asyncio.create_task(self.app(scope, receive, send))
        first = await asyncio.wait_for(out_q.get(), timeout=2.0)
        return first, in_q, out_q, task


class TestRealtimeSyncE2E(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.db = DatabaseManager(Path(self.tmpdir) / "sync_test.db")
        self.client = MagicMock()
        self.client.is_connected.return_value = True
        self.client.is_user_authorized = AsyncMock(return_value=True)
        self.client.on = MagicMock(return_value=lambda f: f)
        self.client.remove_event_handler = MagicMock()
        self.client.get_me = AsyncMock(return_value=SimpleNamespace(id=555000, first_name="Sensor", username="sensor"))
        self.client.get_dialogs = AsyncMock(return_value=[])
        self.client.get_entity = AsyncMock(return_value=None)
        self.engine = SuperBanEngine(self.client, self.db)
        self.app = create_app(self.engine)
        self.asgi = _AsyncAsgiTester(self.app)

        self.token = "e2e_sync_owner_token_001"
        OPERATOR_SESSIONS[self.token] = {"username": "owner", "role": "owner", "expires": time.time() + 3600}
        OWNER_TOKENS[self.token] = time.time() + 3600

    async def asyncTearDown(self):
        self.engine.stop_mtproto_watchdog()
        OPERATOR_SESSIONS.pop(self.token, None)
        OWNER_TOKENS.pop(self.token, None)
        self.db.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    async def test_01_handler_rebinding_tracks_and_cleans_active_handlers(self):
        c1 = MagicMock()
        c1.on = MagicMock(return_value=lambda f: f)
        c1.remove_event_handler = MagicMock()
        c2 = MagicMock()
        c2.on = MagicMock(return_value=lambda f: f)
        c2.remove_event_handler = MagicMock()

        sentinel = SentinelShield(c1, self.db, engine=self.engine)
        self.assertGreaterEqual(len(sentinel._active_handlers), 6)

        sentinel.attach_client(c2)
        self.assertGreaterEqual(c1.remove_event_handler.call_count, 6)
        self.assertGreaterEqual(c2.on.call_count, 6)
        self.assertGreaterEqual(len(sentinel._active_handlers), 6)

    async def test_02_persist_before_broadcast_and_media_separation(self):
        call_order = []
        orig_save = self.db.save_intercepted_message

        async def tracked_save(*args, **kwargs):
            call_order.append("db_save")
            return await orig_save(*args, **kwargs)

        self.db.save_intercepted_message = tracked_save

        emitted = []

        def capture_cb(evt):
            if evt["type"] == "live_chat_message":
                call_order.append("ws_emit")
            emitted.append(evt)

        self.engine.sentinel.register_callback(capture_cb)

        async def slow_media_download(*args, **kwargs):
            await asyncio.sleep(0.25)
            return None

        ev = MagicMock()
        ev.id = 4201
        ev.chat_id = -100111222333
        ev.sender_id = 9001
        ev.raw_text = "Live persistent message with slow media"
        ev.out = False
        ev.is_reply = False
        ev.action = None
        ev.date = datetime.utcnow()
        ev.sender = SimpleNamespace(id=9001, first_name="Alice", last_name="Dev", username="alice", bot=False, premium=False, verified=False)
        ev.chat = SimpleNamespace(title="Alpha Sync Group")
        ev.media = True
        ev.photo = True
        ev.sticker = None
        ev.gif = None
        ev.video = None
        ev.video_note = None
        ev.voice = None
        ev.audio = None
        ev.poll = None
        ev.document = None
        ev.contact = None
        ev.geo = None
        ev.venue = None
        ev.file = SimpleNamespace(size=1024, ext=".jpg", name="pic.jpg", mime_type="image/jpeg", emoji="")
        ev.download_media = AsyncMock(side_effect=slow_media_download)

        t0 = time.perf_counter()
        await self.engine.sentinel._process_incoming_message(ev)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        self.assertLess(elapsed_ms, 180.0, f"Broadcast blocked too long waiting for media: {elapsed_ms}ms")
        self.assertEqual(call_order[:2], ["db_save", "ws_emit"])
        live_evts = [e for e in emitted if e["type"] == "live_chat_message"]
        self.assertEqual(len(live_evts), 1)
        self.assertTrue(live_evts[0]["data"]["persisted"])
        self.assertEqual(live_evts[0]["data"]["origin"], "TELEGRAM_INBOUND")

        stored = await self.db.get_stored_messages(-100111222333, limit=10)
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["group_id"], -100111222333)
        self.assertEqual(stored[0]["group_title"], "Alpha Sync Group")
        self.assertEqual(stored[0]["origin"], "TELEGRAM_INBOUND")

    async def test_03_outbound_correlation_and_duplicate_text_allowance(self):
        gid = -100777888999
        self.engine.record_outbound_message(gid, 9001, source="counter_threat_warning")
        self.assertTrue(self.engine.is_recorded_outbound(777888999, 9001))

        captured = []
        self.engine.sentinel.register_callback(lambda e: captured.append(e))

        def make_ev(mid, is_out, txt):
            ev = MagicMock()
            ev.id = mid
            ev.chat_id = gid
            ev.sender_id = 555000 if is_out else 12345
            ev.raw_text = txt
            ev.out = is_out
            ev.is_reply = False
            ev.action = None
            ev.media = None
            ev.date = datetime.utcnow()
            ev.sender = SimpleNamespace(id=ev.sender_id, first_name="Bot" if is_out else "Bob", last_name="", username="bob", bot=False, premium=False, verified=False)
            ev.chat = SimpleNamespace(title="Correlated Group")
            return ev

        await self.engine.sentinel._process_incoming_message(make_ev(9001, True, "Ping check"))
        await self.engine.sentinel._process_incoming_message(make_ev(9002, False, "Ping check"))

        msgs = [e["data"] for e in captured if e["type"] == "live_chat_message"]
        self.assertEqual(len(msgs), 2)
        self.assertEqual(msgs[0]["origin"], "WEBSITE_OUTBOUND")
        self.assertEqual(msgs[1]["origin"], "TELEGRAM_INBOUND")

    async def test_04_uncaptured_edit_and_cross_group_overlap_storage(self):
        # Two groups sharing message_id=50 MUST stay isolated and sorted cleanly
        await self.db.save_intercepted_message(-1001001, "Group One", 50, 11, "U1", "u1", "G1 #50")
        await self.db.save_intercepted_message(-1002002, "Group Two", 50, 22, "U2", "u2", "G2 #50")
        await self.db.save_intercepted_message(-1001001, "Group One", 51, 11, "U1", "u1", "G1 #51")

        delta_g1 = await self.db.get_stored_messages(-1001001, limit=20, after_id=50)
        self.assertEqual([m["message_id"] for m in delta_g1], [51])
        self.assertEqual(delta_g1[0]["group_id"], -1001001)

        g2 = await self.db.get_stored_messages(-1002002, limit=20)
        self.assertEqual(len(g2), 1)
        self.assertEqual(g2[0]["text"], "G2 #50")

        # Edit on previously uncaptured message ID=999 still upserts cleanly
        rec = await self.db.upsert_edited_message(-1001001, "Group One", 999, 11, "U1", "u1", "Edited text 999")
        self.assertIsNotNone(rec)
        self.assertTrue(rec["is_edited"])
        self.assertEqual(rec["new_text"], "Edited text 999")

    async def test_05_ws_subscription_filtering_seq_replay_and_health(self):
        first, in_q, out_q, task = await self.asgi.open_ws(f"/ws?token={self.token}")
        try:
            self.assertEqual(first["type"], "websocket.accept")
            init_msg = json.loads((await asyncio.wait_for(out_q.get(), timeout=2.0))["text"])
            self.assertEqual(init_msg["type"], "initial")
            start_seq = init_msg["current_seq"]

            # Subscribe WS strictly to group -100111
            await in_q.put({"type": "websocket.receive", "text": json.dumps({"type": "subscribe", "scope": "current", "group_id": -100111})})
            await asyncio.sleep(0.05)

            # Broadcast for foreign group -100999 (filtered out from WS!) and target -100111 (delivered!)
            await self.engine.sentinel.emit_sentinel_event("live_chat_message", {"group_id": -100999, "message_id": 10, "text": "Foreign msg"})
            await self.engine.sentinel.emit_sentinel_event("live_chat_message", {"group_id": -100111, "message_id": 11, "text": "Target msg"})

            delivered = json.loads((await asyncio.wait_for(out_q.get(), timeout=2.0))["text"])
            self.assertEqual(delivered["data"]["message_id"], 11)
            self.assertEqual(delivered["data"]["text"], "Target msg")
            self.assertGreater(delivered["seq"], start_seq)

            # Switch to ALL GROUPS scope and verify seq replay catches earlier missed seq if reconnected
            await in_q.put({"type": "websocket.disconnect", "code": 1000})
            await asyncio.wait_for(task, timeout=2.0)

            first2, in_q2, out_q2, task2 = await self.asgi.open_ws(f"/ws?token={self.token}&since_seq={start_seq}")
            try:
                self.assertEqual(first2["type"], "websocket.accept")
                init2 = json.loads((await asyncio.wait_for(out_q2.get(), timeout=2.0))["text"])
                replay1 = json.loads((await asyncio.wait_for(out_q2.get(), timeout=2.0))["text"])
                replay2 = json.loads((await asyncio.wait_for(out_q2.get(), timeout=2.0))["text"])
                self.assertEqual(init2["type"], "initial")
                self.assertEqual({replay1["data"]["message_id"], replay2["data"]["message_id"]}, {10, 11})
            finally:
                await in_q2.put({"type": "websocket.disconnect", "code": 1000})
                await asyncio.wait_for(task2, timeout=2.0)
        finally:
            if not task.done():
                await in_q.put({"type": "websocket.disconnect", "code": 1000})
                await asyncio.wait_for(task, timeout=2.0)

        status_code, health = await self.asgi.http("GET", "/api/system/health", headers={"X-Owner-Token": self.token})
        self.assertEqual(status_code, 200)
        self.assertIn("sync_status", health)
        self.assertIn("websocket_clients", health)
        self.assertIn("last_ws_broadcast_at", health)
        self.assertIsNotNone(health["last_ws_broadcast_at"])

    def test_06_frontend_sync_integrity_assertions(self):
        html_path = Path(__file__).resolve().parent.parent / "web" / "static" / "index.html"
        html = html_path.read_text(encoding="utf-8")
        self.assertIn("function wiretapCompositeKey(gid, mid)", html)
        self.assertIn("function findWiretapCard(gid, mid)", html)
        self.assertIn("function insertWiretapCardSorted(stream, card)", html)
        self.assertIn("id=\"wiretap-new-msg-pill\"", html)
        self.assertIn("function handleWiretapMessagesDeleted(data)", html)
        self.assertIn("async function syncWiretapCatchup()", html)
        self.assertNotIn("MTPROTO SENSOR // ONLINE", html)
        self.assertNotIn("100% HEALTHY", html)


if __name__ == "__main__":
    unittest.main()
