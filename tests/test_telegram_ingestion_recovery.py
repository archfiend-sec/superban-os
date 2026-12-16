import asyncio
import json
import shutil
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from telethon import TelegramClient
from telethon.errors import AuthKeyDuplicatedError, ChannelPrivateError, FloodWaitError
from telethon.sessions import StringSession
from telethon.tl.functions.updates import GetStateRequest

from core.db import DatabaseManager
from core.engine import SuperBanEngine, TelegramConnectionState
from core.sentinel import SentinelShield
from web.app import OWNER_TOKENS, create_app
from tests.test_realtime_sync_e2e import _AsyncAsgiTester


class _FakeAuthorizableSession:
    def __init__(self, has_key: bool = True):
        self.auth_key = b"fake-auth-key-32bytes-0123456789" if has_key else None
        self.dc_id = 4
        self.server_address = "149.154.167.91"
        self.port = 443


class _FakeTelethonClient:
    """Deterministic Telethon mock supporting liveness RPCs, history pagination, handlers, and fault injection."""

    def __init__(self, connected: bool = True, authorized: bool = True, has_key: bool = True):
        self._connected = connected
        self._authorized = authorized
        self.session = _FakeAuthorizableSession(has_key=has_key)
        self.connect_calls = 0
        self.disconnect_calls = 0
        self.ping_calls = 0
        self.catch_up_calls = 0
        self.connect_error = None
        self.ping_error = None
        self._updates_error = None
        self._updates_handle = None
        self._handlers = []
        self._groups = {}
        self._server_history = {}
        self.events_log = []

    def is_connected(self):
        return self._connected

    async def is_user_authorized(self):
        return self._authorized

    async def connect(self):
        self.connect_calls += 1
        self.events_log.append("connect")
        await asyncio.sleep(0.01)
        if self.connect_error is not None:
            raise self.connect_error
        self._connected = True
        self._updates_error = None
        self._updates_handle = None

    async def disconnect(self):
        self.disconnect_calls += 1
        self.events_log.append("disconnect")
        self._connected = False

    async def __call__(self, request):
        if isinstance(request, GetStateRequest):
            self.ping_calls += 1
            if self.ping_error is not None:
                raise self.ping_error
            return SimpleNamespace(pts=100, qts=0, seq=1)
        return SimpleNamespace()

    async def catch_up(self):
        self.catch_up_calls += 1

    async def get_me(self):
        return SimpleNamespace(id=999001, first_name="KageBot", username="kage_userbot", phone="+15550199")

    async def get_entity(self, target):
        gid = int(target)
        return self._groups.get(gid) or SimpleNamespace(id=abs(gid), title=f"Group {gid}")

    async def get_dialogs(self):
        return []

    def on(self, builder):
        def _decorator(fn):
            self._handlers.append((fn, builder))
            return fn
        return _decorator

    def remove_event_handler(self, callback, event=None):
        self._handlers = [h for h in self._handlers if h[0] is not callback]

    def list_event_handlers(self):
        return list(self._handlers)

    async def iter_messages(self, entity, min_id=None, max_id=None, limit=None):
        eid = getattr(entity, "id", entity)
        # Match either negative normalized supergroup key or raw entity id
        rows = None
        for cand in (eid, -int(f"100{abs(int(eid))}") if abs(int(eid)) < 10**11 else eid, -abs(int(eid))):
            if cand in self._server_history:
                rows = self._server_history[cand]
                break
        if rows is None:
            rows = []
        if isinstance(rows, Exception):
            raise rows
        matched = []
        for m in sorted(rows, key=lambda x: x.id, reverse=True):
            if min_id is not None and m.id <= min_id:
                continue
            if max_id is not None and m.id >= max_id:
                continue
            matched.append(m)
            if limit is not None and len(matched) >= limit:
                break
        for m in matched:
            yield m


def _make_tg_msg(msg_id: int, gid: int, text: str, sender_id: int = 501, minutes_ago: int = 0):
    dt = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return SimpleNamespace(
        id=msg_id,
        chat_id=gid,
        sender_id=sender_id,
        sender=SimpleNamespace(id=sender_id, first_name=f"User{sender_id}", last_name="", username=f"u{sender_id}", bot=False, premium=False, verified=False),
        chat=SimpleNamespace(id=abs(gid), title=f"Group {gid}"),
        raw_text=text,
        message=text,
        text=text,
        date=dt,
        media=None,
        action=None,
        reply_to=None,
    )


class TestTelegramIngestionRecovery(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="kage_ingest_recovery_")
        self.db_path = Path(self.tmpdir) / "kage_recovery.db"
        self.db = DatabaseManager(db_path=str(self.db_path))
        self.client = _FakeTelethonClient(connected=True, authorized=True)
        self.engine = SuperBanEngine(self.client, self.db)
        self.engine.get_group_entity = lambda gid: asyncio.sleep(0, result=SimpleNamespace(id=gid, title=f"Group {gid}"))
        self.engine.sync_metrics["telegram_authorized"] = True
        self.engine.sync_metrics["connection_state"] = TelegramConnectionState.CONNECTED

    async def asyncTearDown(self):
        await self.engine.async_shutdown(timeout=2.0)
        self.db.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    async def test_01_temporary_disconnect_reconnect_and_gap_reconciliation(self):
        """Scenario 1: Temporary network drop auto-reconnects and reconciles missed messages cleanly."""
        gid = -100111222
        await self.db.save_intercepted_message(gid, "Alpha Group", 10, 501, "Alice", "alice", "before disconnect")

        # Simulate network disconnect while messages 11..13 arrive on Telegram
        self.client._connected = False
        self.client._server_history[gid] = [
            _make_tg_msg(10, gid, "before disconnect", minutes_ago=5),
            _make_tg_msg(11, gid, "missed during outage #1", minutes_ago=4),
            _make_tg_msg(12, gid, "missed during outage #2", minutes_ago=3),
            _make_tg_msg(13, gid, "missed during outage #3", minutes_ago=2),
        ]

        ok = await self.engine.ensure_connected(force_verify=True)
        self.assertTrue(ok)
        self.assertEqual(self.engine.sync_metrics["connection_state"], TelegramConnectionState.CONNECTED)

        rec = await self.engine.reconcile_recent_group_gaps(max_groups=10, page_limit=100)
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["saved"], 3)

        stored = await self.db.get_stored_messages(gid, limit=20)
        ids = sorted(m["message_id"] for m in stored)
        self.assertEqual(ids, [10, 11, 12, 13])

    async def test_02_half_open_socket_and_dead_update_loop_recovery(self):
        """Scenario 2: Half-open TCP socket (ping timeout or dead _updates_handle) is detected and repaired."""
        # Case A: ping RPC timeout even though is_connected() and is_user_authorized() return True
        self.engine.sync_metrics["last_heartbeat_at"] = time.time() - 120.0
        self.engine.sync_metrics["last_telegram_update_at"] = time.time() - 120.0
        self.client.ping_error = asyncio.TimeoutError("half-open NAT socket stall")

        with self.assertRaises(asyncio.TimeoutError):
            await self.engine._verify_mtproto_liveness(self.client, force_rpc=False)

        # Watchdog loop detects dead update loop / half-open socket, disconnects cleanly, and reconnects
        self.client.ping_error = None
        dead_task = asyncio.create_task(asyncio.sleep(0))
        await dead_task
        self.client._updates_handle = dead_task  # Simulate terminated update receiver task
        self.engine.start_mtproto_watchdog(interval=0.03)
        await asyncio.sleep(0.15)
        self.engine.stop_mtproto_watchdog()
        self.assertGreaterEqual(self.client.disconnect_calls, 1)
        self.assertGreaterEqual(self.client.connect_calls, 1)
        self.assertEqual(self.engine.sync_metrics["connection_state"], TelegramConnectionState.CONNECTED)
        self.assertTrue(self.engine.sync_metrics["handler_healthy"])

    async def test_03_floodwait_honored_without_retry_hammering(self):
        """Scenario 3: FloodWait enters WAITING_FOR_FLOODWAIT and blocks immediate duplicate connect calls."""
        self.client._connected = False
        self.client.connect_error = FloodWaitError(request=None, capture=45)

        ok = await self.engine.ensure_connected()
        self.assertFalse(ok)
        self.assertEqual(self.engine.sync_metrics["connection_state"], TelegramConnectionState.WAITING_FOR_FLOODWAIT)
        self.assertGreater(self.engine.sync_metrics["current_retry_delay"], 0)
        calls_after_fw = self.client.connect_calls

        # Calling ensure_connected again during active FloodWait must NOT hit client.connect()
        ok2 = await self.engine.ensure_connected()
        self.assertFalse(ok2)
        self.assertEqual(self.client.connect_calls, calls_after_fw)

        # Once FloodWait expires, reconnect succeeds cleanly
        self.engine._reconnect_flood_wait_until = time.time() - 1.0
        self.client.connect_error = None
        ok3 = await self.engine.ensure_connected()
        self.assertTrue(ok3)
        self.assertEqual(self.engine.sync_metrics["connection_state"], TelegramConnectionState.CONNECTED)

    async def test_04_process_restart_reconciles_from_persistent_checkpoint(self):
        """Scenario 4: Process restart preserves checkpoint and backfills messages missed during downtime."""
        gid = -100333444
        await self.db.save_intercepted_message(gid, "Restart Group", 50, 777, "Bob", "bob", "pre-restart #50")
        await self.engine.async_shutdown(timeout=1.5)
        self.db.close()

        # Boot brand new DatabaseManager + SuperBanEngine against same DB
        fresh_db = DatabaseManager(db_path=str(self.db_path))
        fresh_client = _FakeTelethonClient(connected=True, authorized=True)
        fresh_client._server_history[gid] = [
            _make_tg_msg(50, gid, "pre-restart #50", minutes_ago=10),
            _make_tg_msg(51, gid, "downtime msg #51", minutes_ago=8),
            _make_tg_msg(52, gid, "downtime msg #52", minutes_ago=6),
        ]
        fresh_engine = SuperBanEngine(fresh_client, fresh_db)
        fresh_engine.get_group_entity = lambda g: asyncio.sleep(0, result=SimpleNamespace(id=g, title="Restart Group"))
        try:
            res = await fresh_engine.reconcile_recent_group_gaps(max_groups=10, page_limit=100)
            self.assertEqual(res["saved"], 2)
            msgs = await fresh_db.get_stored_messages(gid, limit=10)
            self.assertEqual(sorted(m["message_id"] for m in msgs), [50, 51, 52])
        finally:
            await fresh_engine.async_shutdown(timeout=1.5)
            fresh_db.close()
            # Re-open self.db for asyncTearDown safety
            self.db = DatabaseManager(db_path=str(self.db_path))
            self.engine.db = self.db

    async def test_05_repeated_reconciliation_no_duplicates_and_inaccessible_reporting(self):
        """Scenario 5: Repeated reconciliations prevent duplicates and report inaccessible channels honestly."""
        gid_ok = -100555111
        gid_priv = -100555222
        await self.db.save_intercepted_message(gid_ok, "Open", 100, 1, "A", "a", "base 100")
        await self.db.save_intercepted_message(gid_priv, "Locked", 200, 1, "A", "a", "base 200")

        self.client._server_history[gid_ok] = [
            _make_tg_msg(100, gid_ok, "base 100", minutes_ago=5),
            _make_tg_msg(101, gid_ok, "missed 101", minutes_ago=3),
        ]
        self.client._server_history[gid_priv] = ChannelPrivateError(request=None)

        r1 = await self.engine.reconcile_recent_group_gaps()
        self.assertEqual(r1["saved"], 1)
        self.assertEqual(r1["status"], "partial")
        self.assertEqual(len(r1["inaccessible_groups"]), 1)
        self.assertEqual(r1["inaccessible_groups"][0]["group_id"], gid_priv)

        # Second reconciliation run must not duplicate message #101
        r2 = await self.engine.reconcile_recent_group_gaps()
        self.assertEqual(r2["saved"], 0)
        stored_ok = await self.db.get_stored_messages(gid_ok, limit=10)
        self.assertEqual(len(stored_ok), 2)

    async def test_06_db_outage_queues_and_recovers_without_silent_drop(self):
        """Scenario 6: Temporary DB outage raises cleanly, queues message, and persists once DB recovers."""
        gid = -100666777
        orig_save = self.db.save_intercepted_message
        fail_state = {"fail": True}

        async def _flaky_save(*args, **kwargs):
            if fail_state["fail"]:
                raise sqlite3.OperationalError("database is locked")
            return await orig_save(*args, **kwargs)

        self.db.save_intercepted_message = _flaky_save

        ev = SimpleNamespace(
            id=808,
            chat_id=gid,
            sender_id=42,
            raw_text="critical message during DB stall",
            message="critical message during DB stall",
            text="critical message during DB stall",
            date=datetime.now(timezone.utc),
            media=None,
            action=None,
            reply_to=None,
            out=False,
            get_sender=lambda: asyncio.sleep(0, result=SimpleNamespace(id=42, first_name="Tester", last_name="", username="tester", bot=False, premium=False, verified=False)),
            get_chat=lambda: asyncio.sleep(0, result=SimpleNamespace(id=gid, title="DB Outage Chat")),
        )
        await self.engine.sentinel._process_incoming_message(ev)
        # Should be safely queued once in _ingestion_retry_queue
        self.assertGreaterEqual(self.engine.sentinel._ingestion_retry_queue.qsize(), 1)
        self.assertIn((gid, 808), self.engine.sentinel._retry_queued_keys)

        # Restore DB and let bounded retry worker commit it
        fail_state["fail"] = False
        await asyncio.wait_for(self.engine.sentinel._ingestion_retry_queue.join(), timeout=5.0)

        msgs = await self.db.get_stored_messages(gid, limit=10)
        self.assertEqual([m["message_id"] for m in msgs], [808])
        self.assertNotIn((gid, 808), self.engine.sentinel._retry_queued_keys)

    async def test_07_ws_disconnect_keeps_telegram_ingestion_alive_and_catches_up(self):
        """Scenario 7: Browser WebSocket disconnect never stops Telegram ingestion or resets MTProto client."""
        app = create_app(self.engine)
        tester = _AsyncAsgiTester(app)
        OWNER_TOKENS["recovery-test-token"] = time.time() + 3600
        try:
            # Verify initial WS connect & disconnect cleanly
            disconnects_before = self.client.disconnect_calls
            await self.engine.sentinel.emit_sentinel_event("live_chat_message", {
                "group_id": -100777888,
                "message_id": 901,
                "user_id": 11,
                "text": "ingested while 0 WS clients",
                "persisted": True,
                "date": "2026-12-16 10:00:00",
            })
            # MTProto client must NOT be restarted or disconnected when WS has 0 connected browsers
            self.assertEqual(self.client.disconnect_calls, disconnects_before)
            self.assertEqual(self.engine.sync_metrics["connection_state"], TelegramConnectionState.CONNECTED)

            status, health = await tester.http("GET", "/api/system/health", headers={"X-Owner-Token": "recovery-test-token"})
            self.assertEqual(status, 200)
            self.assertTrue(health["telegram_connected"])
            self.assertEqual(health["connection_state"], TelegramConnectionState.CONNECTED)
            self.assertFalse(health["ws_broadcast_healthy"])  # 0 WS clients cleanly distinguished from TG health

            ih_status, ih_data = await tester.http("GET", "/api/messages/ingestion/health", headers={"X-Owner-Token": "recovery-test-token"})
            self.assertEqual(ih_status, 200)
            self.assertEqual(ih_data["connection_health"]["connection_state"], TelegramConnectionState.CONNECTED)

            rec_status, rec_data = await tester.http("POST", "/api/messages/ingestion/reconcile", headers={"X-Owner-Token": "recovery-test-token"})
            self.assertEqual(rec_status, 200)
            self.assertIn(rec_data["status"], ("completed", "partial"))
        finally:
            OWNER_TOKENS.pop("recovery-test-token", None)

    async def test_08_concurrent_historical_scan_coexists_with_live_ingestion(self):
        """Scenario 8: Concurrent 10M historical scan never duplicates handlers or stalls on deferred reconciliation."""
        gid = -100888999
        self.engine._active_deep_scans_in_flight.add(gid)
        try:
            # Reconciliation should defer cleanly while deep scan is actively running
            rec = await self.engine.reconcile_recent_group_gaps()
            self.assertEqual(rec["status"], "deferred")

            # Re-running attach_client during watchdog/scan never adds duplicate Sentinel handlers
            before_count = len(self.client.list_event_handlers())
            self.engine.sentinel.attach_client(self.client)
            self.engine.sentinel.attach_client(self.client)
            after_count = len(self.client.list_event_handlers())
            self.assertEqual(before_count, after_count)
        finally:
            self.engine._active_deep_scans_in_flight.discard(gid)

    async def test_09_multi_group_independent_checkpoints(self):
        """Scenario 9: Multiple active groups maintain independent checkpoints & recovered histories."""
        g1, g2 = -100901001, -100902002
        await self.db.save_intercepted_message(g1, "Cell A", 10, 1, "U1", "u1", "A-10")
        await self.db.save_intercepted_message(g2, "Cell B", 500, 2, "U2", "u2", "B-500")
        self.client._server_history[g1] = [_make_tg_msg(10, g1, "A-10"), _make_tg_msg(11, g1, "A-11")]
        self.client._server_history[g2] = [_make_tg_msg(500, g2, "B-500"), _make_tg_msg(501, g2, "B-501"), _make_tg_msg(502, g2, "B-502")]

        res = await self.engine.reconcile_recent_group_gaps()
        self.assertEqual(res["saved"], 3)
        cps = {cp["group_id"]: cp["last_message_id"] for cp in await self.db.get_ingestion_checkpoints()}
        self.assertEqual(cps[g1], 11)
        self.assertEqual(cps[g2], 502)

    async def test_10_quiet_idle_group_stays_connected_with_heartbeat(self):
        """Scenario 10: Long quiet period with no incoming messages remains CONNECTED/LIVE via RPC heartbeat."""
        self.engine.sync_metrics["last_telegram_update_at"] = time.time() - 3600.0
        self.engine.sync_metrics["last_heartbeat_at"] = time.time() - 120.0
        self.client.ping_error = None

        live_ok, is_auth, err = await self.engine._verify_mtproto_liveness(self.client)
        self.assertTrue(live_ok)
        self.assertTrue(is_auth)
        self.assertIsNone(err)
        self.assertGreaterEqual(self.client.ping_calls, 1)

        app = create_app(self.engine)
        tester = _AsyncAsgiTester(app)
        OWNER_TOKENS["idle-test-token"] = time.time() + 3600
        try:
            code, data = await tester.http("GET", "/api/system/health", headers={"X-Owner-Token": "idle-test-token"})
            self.assertEqual(code, 200)
            self.assertEqual(data["sync_status"], "LIVE")
            self.assertEqual(data["connection_state"], TelegramConnectionState.CONNECTED)
        finally:
            OWNER_TOKENS.pop("idle-test-token", None)

    async def test_11_prolonged_disconnection_recovers_over_500_messages(self):
        """Scenario 11: Prolonged disconnect (>500 missed messages) recovers all accessible gap messages via pagination."""
        gid = -100121212
        await self.db.save_intercepted_message(gid, "Mega Room", 100, 1, "S", "s", "before gap")
        await self.db.save_intercepted_message(gid, "Mega Room", 752, 1, "S", "s", "after gap")
        # Server holds 651 missed messages (#101..#751) exceeding old limit=500 cap
        self.client._server_history[gid] = [
            _make_tg_msg(mid, gid, f"missed #{mid}", minutes_ago=1)
            for mid in range(101, 752)
        ]

        res = await self.engine.recover_coverage_gap(gid, 101, 751)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["recovered"], 651)
        self.assertEqual(res["saved"], 651)

        health = await self.db.get_ingestion_health(group_id=gid)
        self.assertEqual(health["total_ingested_messages"], 653)
        self.assertEqual(health["known_coverage_gaps"][0]["status"], "recovered")

    async def test_12_auth_invalidation_capped_failures_and_serialized_session_switch(self):
        """Scenario 12: Auth invalidation halts reconnects (AUTHENTICATION_REQUIRED), import_session avoids dual active sessions, and concurrent connect() is serialized."""
        # A. Concurrent ensure_connected() calls serialize cleanly under _connection_lock
        self.client._connected = False
        results = await asyncio.gather(
            self.engine.ensure_connected(),
            self.engine.ensure_connected(),
            self.engine.ensure_connected(),
        )
        self.assertEqual(results, [True, True, True])
        self.assertEqual(self.client.connect_calls, 1)

        # A2. Watchdog caps transient consecutive failures -> transitions to FAILED (no infinite retry loop)
        self.engine._mtproto_reconnect_failures = 0
        self.engine.max_reconnect_failures = 2
        self.client._connected = False
        self.client.connect_error = ConnectionError("network unreachable")
        await self.engine.ensure_connected()
        await self.engine.ensure_connected()
        self.engine.start_mtproto_watchdog(interval=0.02)
        await asyncio.sleep(0.08)
        self.engine.stop_mtproto_watchdog()
        self.assertEqual(self.engine.sync_metrics["connection_state"], TelegramConnectionState.FAILED)
        self.assertEqual(self.engine.sync_metrics["recovery_status"], "reconnect_exhausted")
        self.engine.max_reconnect_failures = 12

        # B. AuthKeyDuplicatedError transitions permanently to AUTHENTICATION_REQUIRED
        self.client._connected = False
        self.client.connect_error = AuthKeyDuplicatedError(request=None)
        ok = await self.engine.ensure_connected()
        self.assertFalse(ok)
        self.assertTrue(self.engine._permanent_auth_error)
        self.assertEqual(self.engine.sync_metrics["connection_state"], TelegramConnectionState.AUTHENTICATION_REQUIRED)

        # C. import_session disconnects previous client BEFORE connecting new session (no dual-session overlap)
        app = create_app(self.engine)
        tester = _AsyncAsgiTester(app)
        OWNER_TOKENS["session-switch-token"] = time.time() + 3600
        try:
            events_order = []
            prev_client = self.engine.client
            prev_client._connected = True
            orig_prev_disc = prev_client.disconnect

            async def _tracked_prev_disc():
                events_order.append("prev_disconnect")
                await orig_prev_disc()

            prev_client.disconnect = _tracked_prev_disc

            new_client = _FakeTelethonClient(connected=False, authorized=True)
            orig_new_conn = new_client.connect

            async def _tracked_new_conn():
                events_order.append("new_connect")
                await orig_new_conn()

            new_client.connect = _tracked_new_conn

            dummy_str = "1BJWap1sBuzAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
            with patch("web.app.TelegramClient", return_value=new_client), \
                 patch("web.app.Config.save_string_session"), \
                 patch("web.app.Config.save_phone"):
                status, data = await tester.http(
                    "POST",
                    "/api/auth/import_session",
                    headers={"X-Owner-Token": "session-switch-token"},
                    json_data={"session_string": dummy_str},
                )
            self.assertEqual(status, 200)
            self.assertEqual(data["status"], "authorized")
            self.assertEqual(events_order, ["prev_disconnect", "new_connect"])
            self.assertIs(self.engine.client, new_client)
        finally:
            OWNER_TOKENS.pop("session-switch-token", None)

    async def test_13_forensic_timeline_sanitization_and_stage_timestamps(self):
        """Scenario 13: Persistent forensic events redact secrets & expose all 4 pipeline timestamps."""
        app = create_app(self.engine)
        tester = _AsyncAsgiTester(app)
        OWNER_TOKENS["forensic-token"] = time.time() + 3600
        try:
            # Record event with sensitive-looking session, hash, and phone
            secret_msg = (
                "Failed with session 1BJWap1sBuzAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM "
                "api_hash=0123456789abcdef0123456789abcdef phone +15559876543"
            )
            await self.db.record_forensic_event(
                "TEST_REDACTION",
                process_id=12345,
                worker_id="test-worker-1",
                failure_class="A_MTPROTO_DISCONNECT",
                error_message=secret_msg,
            )

            # Process real message through Sentinel -> DB -> WebSocket broadcast
            ev = SimpleNamespace(
                id=1901,
                chat_id=-100190100,
                sender_id=420,
                raw_text="pipeline timestamp telemetry check",
                message="pipeline timestamp telemetry check",
                text="pipeline timestamp telemetry check",
                date=datetime.now(timezone.utc),
                media=None,
                action=None,
                reply_to=None,
                out=False,
                get_sender=lambda: asyncio.sleep(0, result=SimpleNamespace(id=420, first_name="Forensic", last_name="User", username="forensic_u", bot=False, premium=False, verified=False)),
                get_chat=lambda: asyncio.sleep(0, result=SimpleNamespace(id=-100190100, title="Telemetry Group")),
            )
            await self.engine.sentinel._process_incoming_message(ev)

            status, data = await tester.http(
                "GET",
                "/api/messages/ingestion/forensics",
                headers={"X-Owner-Token": "forensic-token"},
            )
            self.assertEqual(status, 200)
            ts = data["pipeline_timestamps"]
            self.assertIsNotNone(ts["telegram_update_received_at"])
            self.assertIsNotNone(ts["message_processing_started_at"])
            self.assertIsNotNone(ts["database_committed_at"])
            self.assertIsNotNone(ts["website_broadcast_at"])

            redacted_events = [e for e in data["events"] if e["event_type"] == "TEST_REDACTION"]
            self.assertEqual(len(redacted_events), 1)
            err_txt = redacted_events[0]["error_message"]
            self.assertIn("[REDACTED_SESSION]", err_txt)
            self.assertIn("[REDACTED_CRED]", err_txt)
            self.assertIn("[REDACTED_PHONE]", err_txt)
            self.assertNotIn("1BJWap1sBuz", err_txt)
            self.assertNotIn("15559876543", err_txt)
        finally:
            OWNER_TOKENS.pop("forensic-token", None)

    async def test_14_telethon_internal_reconnect_ping_and_zombie_handle_repair(self):
        """Scenario 14: Telethon MTProtoSender._reconnect ping reset, auto-reconnect GetState/catch_up, and zombie _updates_handle detection."""
        real_tc = TelegramClient(StringSession(), 123456, "0123456789abcdef0123456789abcdef")
        try:
            self.engine.set_client(real_tc)
            self.assertTrue(getattr(real_tc, "_kage_telethon_patched", False))

            # 1. Verify patched MTProtoSender._reconnect clears stuck _ping so 60s keepalive loop cannot storm
            called_orig = {"cnt": 0}
            real_tc._sender._ping = 777666555

            async def _fake_inner_reconnect(last_error):
                called_orig["cnt"] += 1
                real_tc._sender._ping = 123123  # Simulate un-cleared ping state

            # Wrap original inside already-patched closure test: invoke helper directly cleanly
            real_tc2 = TelegramClient(StringSession(), 123456, "0123456789abcdef0123456789abcdef")
            real_tc2._sender._reconnect = _fake_inner_reconnect
            real_tc2._sender._ping = 999888
            self.engine._patch_telethon_client_reliability(real_tc2)
            await real_tc2._sender._reconnect(ConnectionError("simulated tcp reset"))
            self.assertEqual(called_orig["cnt"], 1)
            self.assertIsNone(real_tc2._sender._ping)

            # 2. Verify mid-connect timeout zombie state (is_connected=True while _updates_handle is None) is detected
            real_tc._sender._user_connected = True
            real_tc._updates_handle = None
            live_ok, is_auth, reason = await self.engine._verify_mtproto_liveness(real_tc)
            self.assertFalse(live_ok)
            self.assertIn("_updates_handle is None", reason)

            # 3. Verify silent MTProto session_id change triggers GetStateRequest + catch_up
            real_tc._updates_handle = asyncio.create_task(asyncio.sleep(10))
            real_tc._sender._state._id = 1001
            self.engine._last_mtproto_session_id = 1000  # Different from current 1001
            real_tc.is_user_authorized = lambda: asyncio.sleep(0, result=True)
            rpc_calls = []

            async def _fake_call(sender, req, ordered=False, flood_sleep_threshold=None):
                rpc_calls.append(type(req).__name__)
                return SimpleNamespace(pts=1)

            async def _fake_catch_up():
                rpc_calls.append("catch_up")

            real_tc._call = _fake_call
            real_tc.catch_up = _fake_catch_up
            live_ok2, is_auth2, reason2 = await self.engine._verify_mtproto_liveness(real_tc)
            self.assertTrue(live_ok2)
            self.assertTrue(is_auth2)
            self.assertIsNone(reason2)
            self.assertEqual(self.engine._last_mtproto_session_id, 1001)
            self.assertIn("GetStateRequest", rpc_calls)
            self.assertIn("catch_up", rpc_calls)
            real_tc._updates_handle.cancel()
        finally:
            real_tc._sender._user_connected = False

    async def test_15_pytgcalls_client_reset_and_serialized_api_connect(self):
        """Scenario 15: Switching client clears stale PyTgCalls binding and /api/auth/status + /api/dialogs use ensure_connected."""
        self.engine.call_py = SimpleNamespace(marker="stale_pytgcalls")
        self.engine._call_py_started = True
        new_client = _FakeTelethonClient(connected=True, authorized=True)
        await self.engine.switch_client(new_client, disconnect_previous=True)
        self.assertIsNone(self.engine.call_py)
        self.assertFalse(self.engine._call_py_started)

        app = create_app(self.engine)
        tester = _AsyncAsgiTester(app)
        OWNER_TOKENS["api-lock-token"] = time.time() + 3600
        try:
            new_client._connected = False
            ensure_calls = {"n": 0}
            orig_ensure = self.engine.ensure_connected

            async def _counted_ensure(*args, **kwargs):
                ensure_calls["n"] += 1
                return await orig_ensure(*args, **kwargs)

            self.engine.ensure_connected = _counted_ensure
            s1, d1 = await tester.http("GET", "/api/auth/status", headers={"X-Owner-Token": "api-lock-token"})
            self.assertEqual(s1, 200)
            self.assertEqual(ensure_calls["n"], 1)

            new_client._connected = False
            s2, d2 = await tester.http("GET", "/api/dialogs", headers={"X-Owner-Token": "api-lock-token"})
            self.assertEqual(s2, 200)
            self.assertEqual(ensure_calls["n"], 3)
            self.assertEqual(new_client.connect_calls, 2)  # Reconnected cleanly via ensure_connected(), never bypassed lock
        finally:
            OWNER_TOKENS.pop("api-lock-token", None)


if __name__ == "__main__":
    unittest.main()
