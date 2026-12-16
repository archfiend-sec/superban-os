import asyncio
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("SUPERBAN_CONFIG_DIR", "/tmp/test_kage_ws_history")
os.environ.setdefault("TELEGRAM_OWNER_PIN", "1704")

from core.db import DatabaseManager
from core.engine import SuperBanEngine
from core.sentinel import SentinelShield
from web.app import OPERATOR_SESSIONS, OWNER_TOKENS, create_app


class _AsgiHarness:
    """In-process ASGI HTTP + full-duplex WebSocket test client."""

    def __init__(self, app):
        self.app = app

    async def request(self, method: str, path: str, headers=None, json_data=None):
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
        resp_headers = {}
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
                for hk, hv in msg.get("headers", []):
                    resp_headers[hk.decode("latin1").lower()] = hv.decode("latin1")
            elif msg["type"] == "http.response.body":
                resp_body.extend(msg.get("body", b""))

        await self.app(scope, receive, send)
        parsed = json.loads(resp_body.decode("utf-8")) if resp_body else None
        return status, resp_headers, parsed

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


async def _ws_recv_json(out_q, timeout=2.0):
    pkt = await asyncio.wait_for(out_q.get(), timeout=timeout)
    if pkt["type"] == "websocket.send":
        return json.loads(pkt["text"]) if "text" in pkt else pkt
    return pkt


class TestWebSocketAndHistoryRecovery(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.db = DatabaseManager(Path(self.tmpdir) / "ws_history_test.db")
        self.client = MagicMock()
        self.client.is_connected.return_value = True
        self.client.is_user_authorized = AsyncMock(return_value=True)
        self.client.on = MagicMock(return_value=lambda f: f)
        self.client.remove_event_handler = MagicMock()
        self.client.get_me = AsyncMock(return_value=SimpleNamespace(id=555111, first_name="KageSensor", username="kage_sensor"))
        self.client.get_dialogs = AsyncMock(return_value=[])
        self.client.get_entity = AsyncMock(return_value=None)
        self.client.get_messages = AsyncMock(return_value=[])
        self.client.disconnect = AsyncMock()
        self.engine = SuperBanEngine(self.client, self.db)
        self.app = create_app(self.engine)
        self.asgi = _AsgiHarness(self.app)

        self.token = "ws_history_owner_tok_001"
        OPERATOR_SESSIONS[self.token] = {"username": "owner", "role": "owner", "expires": time.time() + 3600}
        OWNER_TOKENS[self.token] = time.time() + 3600

    async def asyncTearDown(self):
        self.engine.stop_mtproto_watchdog()
        if hasattr(self.engine, "async_shutdown"):
            await self.engine.async_shutdown(timeout=1.0)
        OPERATOR_SESSIONS.pop(self.token, None)
        OWNER_TOKENS.pop(self.token, None)
        self.db.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    async def test_01_ws_interruption_reconnect_replay_and_restart_resync(self):
        """Scenario 1: WS disconnect does not touch MTProto; reconnect replays missed events and detects boot_id changes."""
        first, in_q, out_q, task = await self.asgi.open_ws(f"/ws?token={self.token}")
        self.assertEqual(first["type"], "websocket.accept")
        init_pkt = await _ws_recv_json(out_q)
        self.assertEqual(init_pkt["type"], "initial")
        boot_id = init_pkt.get("boot_id")
        self.assertTrue(boot_id)
        seq0 = init_pkt["current_seq"]

        await in_q.put({"type": "websocket.receive", "text": json.dumps({"type": "subscribe", "scope": "current", "group_id": -10011223344, "ack": True})})
        sub_ack = await _ws_recv_json(out_q)
        self.assertEqual(sub_ack["type"], "subscribed")
        self.assertEqual(sub_ack["scope"], "current")

        # Disconnect WS cleanly -> must NEVER disconnect Telegram MTProto client
        await in_q.put({"type": "websocket.disconnect", "code": 1006})
        await asyncio.wait_for(task, timeout=2.0)
        self.client.disconnect.assert_not_awaited()

        # Broadcast a new message while WS client is away (via registered engine listener / broadcast_ws)
        await self.engine.emit_telemetry("live_chat_message", {
            "group_id": -10011223344,
            "data": {"group_id": -10011223344, "message_id": 8801, "text": "missed during WS drop"},
        })

        # Reconnect with matching boot_id & since_seq -> replayed automatically
        first2, in_q2, out_q2, task2 = await self.asgi.open_ws(
            f"/ws?token={self.token}&since_seq={seq0}&boot_id={boot_id}"
        )
        self.assertEqual(first2["type"], "websocket.accept")
        init2 = await _ws_recv_json(out_q2)
        self.assertEqual(init2["type"], "initial")
        replayed = await _ws_recv_json(out_q2)
        self.assertEqual(replayed["type"], "live_chat_message")
        self.assertEqual(replayed["data"]["message_id"], 8801)
        await in_q2.put({"type": "websocket.receive", "text": json.dumps({"type": "resume", "since_seq": seq0, "boot_id": boot_id, "ack": True})})
        _ = await _ws_recv_json(out_q2)  # replayed message
        resumed = await _ws_recv_json(out_q2)
        self.assertEqual(resumed["type"], "resumed")
        self.assertEqual(resumed["replayed"], 1)

        await in_q2.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task2, timeout=2.0)

        # Reconnect after server boot_id change -> resync_required triggers durable DB catchup
        first3, in_q3, out_q3, task3 = await self.asgi.open_ws(
            f"/ws?token={self.token}&since_seq=1&boot_id=previous_boot_xyz"
        )
        self.assertEqual(first3["type"], "websocket.accept")
        _ = await _ws_recv_json(out_q3)  # initial
        resync = await _ws_recv_json(out_q3)
        self.assertEqual(resync["type"], "resync_required")
        self.assertEqual(resync["reason"], "server_restarted")
        await in_q3.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task3, timeout=2.0)

    async def test_02_backend_unavailability_and_recovery_health(self):
        """Scenario 2 & 5: /health/ready and /api/system/health accurately distinguish DB failure vs recovery."""
        st, hdrs, body = await self.asgi.request("GET", "/health/ready")
        self.assertEqual(st, 200)
        self.assertTrue(body["ready"])
        self.assertEqual(body["database"], "ok")

        with patch.object(self.db, "check_health", AsyncMock(return_value={"healthy": False, "error": "PG pool exhausted"})):
            st_down, _, body_down = await self.asgi.request("GET", "/health/ready")
            self.assertEqual(st_down, 503)
            self.assertFalse(body_down["ready"])
            self.assertEqual(body_down["database"], "error")

            st_sys, _, sys_down = await self.asgi.request(
                "GET", "/api/system/health", headers={"X-Owner-Token": self.token}
            )
            self.assertEqual(st_sys, 200)
            self.assertFalse(sys_down["database_healthy"])
            self.assertIn("websocket_state", sys_down)
            self.assertTrue(sys_down.get("mtproto_listener_independent"))

        st_rec, _, body_rec = await self.asgi.request("GET", "/health/ready")
        self.assertEqual(st_rec, 200)
        self.assertTrue(body_rec["ready"])

    async def test_03_telegram_disconnected_serves_cached_db_history_and_keeps_ws_open(self):
        """Scenario 3: When Telegram is disconnected, /api/messages returns cached DB history with fallback headers and WS stays alive."""
        gid = -10099887766
        await self.db.save_intercepted_message(
            group_id=gid,
            group_title="English Chatting Global | International Chat Hub",
            message_id=4041,
            user_id=123456,
            full_name="Alice",
            username="alice_dev",
            text="Cached offline message",
            media_type="text",
            date_sent=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        )

        # Open a live WS session first
        first, in_q, out_q, task = await self.asgi.open_ws(f"/ws?token={self.token}")
        self.assertEqual(first["type"], "websocket.accept")
        _ = await _ws_recv_json(out_q)

        self.client.is_connected.return_value = False
        st, hdrs, data = await self.asgi.request(
            "GET",
            f"/api/messages?group_id={gid}&limit=40",
            headers={"X-Owner-Token": self.token, "X-Correlation-ID": "corr_tg_off_01"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-history-source"), "database_fallback")
        self.assertEqual(hdrs.get("x-history-degraded"), "true")
        self.assertEqual(hdrs.get("x-telegram-connected"), "false")
        self.assertEqual(hdrs.get("x-correlation-id"), "corr_tg_off_01")
        self.assertTrue(isinstance(data, list) and len(data) == 1 and data[0]["text"] == "Cached offline message")

        # Confirm WS stays alive and responds to ping without interruption
        await in_q.put({"type": "websocket.receive", "text": "ping"})
        pong = await asyncio.wait_for(out_q.get(), timeout=2.0)
        self.assertEqual(pong.get("text"), "pong")
        await in_q.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task, timeout=2.0)

    async def test_04_and_05_history_failure_and_db_unavailable_classified_honestly(self):
        """Scenario 4 & 5: Empty/failed history returns explicit structured subsystem JSON without crashing WS or restarting Telegram."""
        gid = -10077665544
        first, in_q, out_q, task = await self.asgi.open_ws(f"/ws?token={self.token}")
        self.assertEqual(first["type"], "websocket.accept")
        _ = await _ws_recv_json(out_q)

        # Case A: Telegram disconnected & DB has no cached history -> 503 with TELEGRAM subsystem + correlation ID
        self.client.is_connected.return_value = False
        st, hdrs, err_body = await self.asgi.request(
            "GET",
            f"/api/messages?group_id={gid}&limit=40",
            headers={"X-Owner-Token": self.token, "X-Correlation-ID": "hist_err_001"},
        )
        self.assertEqual(st, 503)
        self.assertEqual(err_body["subsystem"], "TELEGRAM")
        self.assertEqual(err_body["error_code"], "HISTORY_FETCH_FAILED")
        self.assertEqual(err_body["correlation_id"], "hist_err_001")
        self.assertEqual(hdrs.get("x-history-source"), "error")

        # Case B: Database failure -> 503 DATABASE_UNAVAILABLE
        self.client.is_connected.return_value = True
        with patch.object(self.engine, "get_group_entity", AsyncMock(return_value=None)), \
             patch.object(self.db, "get_stored_messages", AsyncMock(side_effect=RuntimeError("database is locked"))):
            st_db, _, db_body = await self.asgi.request(
                "GET",
                f"/api/messages?group_id={gid}&limit=40",
                headers={"X-Owner-Token": self.token, "X-Correlation-ID": "db_err_002"},
            )
            self.assertEqual(st_db, 503)
            self.assertEqual(db_body["subsystem"], "DATABASE")
            self.assertEqual(db_body["error_code"], "DATABASE_UNAVAILABLE")
            self.assertEqual(db_body["correlation_id"], "db_err_002")

        # Confirm WS remained connected the entire time
        await in_q.put({"type": "websocket.receive", "text": "ping"})
        pong = await asyncio.wait_for(out_q.get(), timeout=2.0)
        self.assertEqual(pong.get("text"), "pong")
        await in_q.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task, timeout=2.0)

    async def test_07_multiple_group_subscriptions_isolation(self):
        """Scenario 7: Concurrent WS subscribers receive only their subscribed group's messages cleanly."""
        _, in_a, out_a, task_a = await self.asgi.open_ws(f"/ws?token={self.token}")
        _, in_b, out_b, task_b = await self.asgi.open_ws(f"/ws?token={self.token}")
        _ = await _ws_recv_json(out_a)
        _ = await _ws_recv_json(out_b)

        await in_a.put({"type": "websocket.receive", "text": json.dumps({"type": "subscribe", "scope": "current", "group_id": -100111, "ack": True})})
        await in_b.put({"type": "websocket.receive", "text": json.dumps({"type": "subscribe", "scope": "current", "group_id": -100222, "ack": True})})
        ack_a = await _ws_recv_json(out_a)
        ack_b = await _ws_recv_json(out_b)
        self.assertEqual(ack_a["group_id"], -100111)
        self.assertEqual(ack_b["group_id"], -100222)

        await self.engine.emit_telemetry("live_chat_message", {
            "group_id": -100111,
            "data": {"group_id": -100111, "message_id": 10, "text": "Only Group A"},
        })
        msg_a = await _ws_recv_json(out_a)
        self.assertEqual(msg_a["data"]["text"], "Only Group A")
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(out_b.get(), timeout=0.25)

        await in_a.put({"type": "websocket.disconnect", "code": 1000})
        await in_b.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.gather(task_a, task_b)

    async def test_08_concurrent_historical_scan_and_live_ingestion_with_diagnostics(self):
        """Scenario 8: Live MTProto entity + history fetch + concurrent scan preserve ingestion & expose diagnostics."""
        gid = -10055443322
        entity = SimpleNamespace(id=55443322, title="Global Chat")
        self.engine._dialogs_cache = [{"id": gid, "title": "Global Chat", "entity": entity}]

        live_msg = SimpleNamespace(
            id=9501,
            sender_id=4242,
            sender=SimpleNamespace(id=4242, first_name="Nova", last_name="", username="nova_k", bot=False, premium=False, verified=False),
            raw_text="Live msg during historical scan",
            message="Live msg during historical scan",
            text="Live msg during historical scan",
            media=None,
            photo=None,
            document=None,
            sticker=None,
            video=None,
            voice=None,
            audio=None,
            gif=None,
            reactions=None,
            date=datetime.utcnow(),
            reply_to=None,
            out=False,
        )
        self.client.get_messages = AsyncMock(return_value=[live_msg])

        # Simulate active historical scan alongside live ingestion
        self.engine.active_deep_scans[gid] = {"status": "running", "processed": 500}
        first, in_q, out_q, task = await self.asgi.open_ws(f"/ws?token={self.token}")
        self.assertEqual(first["type"], "websocket.accept")
        _ = await _ws_recv_json(out_q)

        st, hdrs, msgs = await self.asgi.request(
            "GET",
            f"/api/messages?group_id={gid}&limit=20",
            headers={"X-Owner-Token": self.token, "X-Correlation-ID": "live_scan_99"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-history-source"), "mtproto")
        self.assertEqual(hdrs.get("x-correlation-id"), "live_scan_99")
        self.assertEqual(msgs[0]["message_id"], 9501)

        # Verify health & forensics report history + WS + MTProto metrics separately
        st_f, _, forensics = await self.asgi.request(
            "GET", "/api/messages/ingestion/forensics", headers={"X-Owner-Token": self.token}
        )
        self.assertEqual(st_f, 200)
        self.assertEqual(forensics["websocket_state"], "CONNECTED")
        self.assertTrue(forensics["pipeline_timestamps"]["last_successful_history_request_at"] > 0)
        self.assertEqual(forensics["pipeline_timestamps"]["last_history_correlation_id"], "live_scan_99")

        await in_q.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task, timeout=2.0)

    def test_06_frontend_subsystem_alerts_abort_isolation_and_ws_dedup_runtime(self):
        """Scenario 4 & 6 (JS Runtime): Verify actual frontend JS handles caller AbortError without SERVER OFFLINE, deduplicates subsystem alerts, and prevents duplicate WS sockets."""
        html = Path("web/static/index.html").read_text(encoding="utf-8")
        # Extract the WebSocket section and the connectivity banner + fetch wrapper section cleanly
        m_ws = re.search(r"let wsHeartbeatTimer = null;.*?// Active nav highlighting", html, re.S)
        m_conn = re.search(r"// Global Frontend Resilience:.*?let currentOperatorRole = 'operator';", html, re.S)
        self.assertIsNotNone(m_ws)
        self.assertIsNotNone(m_conn)

        jsc = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"
        js_harness = r"""
        var setTimeout = function() { return 1; };
        var clearTimeout = function() {};
        var setInterval = function() { return 1; };
        var clearInterval = function() {};
        var window = {
          location: { protocol: 'https:', host: 'superban-os.onrender.com' },
          addEventListener: function() {},
          _rawCalls: 0
        };
        var navigator = { onLine: true };
        var document = {
          hidden: false,
          _els: {},
          body: { appendChild: function(el) { document._els[el.id] = el; } },
          getElementById: function(id) { return document._els[id] || null; },
          createElement: function(tag) {
            return {
              id: '', style: { cssText: '' }, _attrs: {}, innerHTML: '',
              setAttribute: function(k, v) { this._attrs[k] = v; },
              getAttribute: function(k) { return this._attrs[k] || ''; }
            };
          }
        };
        var console = { warn: function() {}, error: function() {}, debug: function() {} };
        var isOwnerVerified = true;
        var ws = null;
        var lastServerSeq = 0;
        var wsHasConnectedOnce = false;
        var wsLastDisconnectedAt = 0;
        var lastBackendHealth = {};
        var wiretapScope = 'current';
        var uiUpdates = 0;
        var catchupCount = 0;
        function escapeHtml(s) { return String(s || ''); }
        function getStoredOwnerToken() { return 'tok_js_test'; }
        function getActiveGroupId() { return -1001234; }
        function updateWiretapSyncStatusUI() { uiUpdates++; }
        function syncWiretapCatchup() { catchupCount++; }
        function sendWsSubscribe() {}
        function setStoredOwnerToken() {}
        function clearStoredOwnerToken() {}
        function showOwnerLockscreen() {}
        var _sockets = [];
        function WebSocket(uri) {
          this.uri = uri;
          this.readyState = 0; // CONNECTING
          this.sent = [];
          this.closedWith = null;
          _sockets.push(this);
        }
        WebSocket.CONNECTING = 0;
        WebSocket.OPEN = 1;
        WebSocket.CLOSING = 2;
        WebSocket.CLOSED = 3;
        WebSocket.prototype.send = function(x) { this.sent.push(x); };
        WebSocket.prototype.close = function(c, r) { this.readyState = 3; this.closedWith = { c: c, r: r }; };

        var Headers = function() { this.map = {}; };
        Headers.prototype.has = function(k) { return k in this.map; };
        Headers.prototype.append = function(k, v) { this.map[k] = v; };
        var AbortError = function(msg) { this.name = 'AbortError'; this.message = msg; };
        window.fetch = function(url, opts) {
          if (opts && opts.signal && opts.signal._aborted) {
            return Promise.reject(new AbortError('Aborted'));
          }
          return Promise.resolve({ ok: false, status: 502, headers: { get: function() { return null; } }, clone: function() { return this; }, json: function() { return Promise.resolve({}); } });
        };
        """ + m_conn.group(0) + "\n" + m_ws.group(0) + r"""
        // 1. Test subsystem alert isolation, priority & deduplication
        reportSubsystemIssue('HISTORY', 'HISTORY REQUEST FAILED', 'Timeout after 15s');
        reportSubsystemIssue('HISTORY', 'HISTORY REQUEST FAILED', 'Timeout after 15s');
        var banner = document.getElementById('kage-connectivity-banner');
        if (!banner || banner.getAttribute('data-state') !== 'HISTORY REQUEST FAILED') {
          throw new Error('Expected HISTORY REQUEST FAILED banner');
        }
        // Resolving HISTORY with no other issues transitions to CONNECTION RESTORED
        resolveSubsystemIssue('HISTORY', 'History loaded');
        if (banner.getAttribute('data-state') !== 'RESTORED') {
          throw new Error('Expected RESTORED banner state, got ' + banner.getAttribute('data-state'));
        }
        // DATABASE takes higher priority than WEBSOCKET
        reportSubsystemIssue('WEBSOCKET', 'WEBSOCKET RECONNECTING', 'reconnecting...');
        reportSubsystemIssue('DATABASE', 'DATABASE UNAVAILABLE', 'locked');
        if (banner.getAttribute('data-state') !== 'DATABASE UNAVAILABLE') {
          throw new Error('Expected DATABASE UNAVAILABLE priority');
        }
        resolveSubsystemIssue('DATABASE');
        if (banner.getAttribute('data-state') !== 'WEBSOCKET RECONNECTING') {
          throw new Error('Expected WEBSOCKET RECONNECTING still active');
        }

        // 2. Test duplicate WS socket guard & superseded socket isolation
        initWebSocket(false);
        initWebSocket(false); // must NOT spawn a 2nd socket while CONNECTING
        if (_sockets.length !== 1) {
          throw new Error('Duplicate WS created when CONNECTING: ' + _sockets.length);
        }
        var oldSock = _sockets[0];
        initWebSocket(true); // force reset (refresh / explicit reset) marks old socket manual close
        if (_sockets.length !== 2 || !oldSock._kageManualClose) {
          throw new Error('Force reset did not close/mark superseded socket properly');
        }
        // Late onclose on superseded oldSock must NOT clear active ws or overwrite wsVerified
        _sockets[1].readyState = WebSocket.OPEN;
        _sockets[1].onopen();
        _sockets[1].onmessage({ data: JSON.stringify({ type: 'initial', boot_id: 'b1', current_seq: 5 }) });
        if (!wsVerified) throw new Error('Expected wsVerified after initial handshake');
        oldSock.onclose({ code: 1006, reason: 'stale' });
        if (!wsVerified) throw new Error('Stale socket onclose cleared active wsVerified!');

        // 3. Test caller AbortError in wrapped window.fetch does NOT increment _kageConsecutiveFailures
        resolveSubsystemIssue('WEBSOCKET');
        _kageConsecutiveFailures = 0;
        var abortSignal = { _aborted: true };
        var threw = false;
        window.fetch('/api/messages?group_id=1', { signal: abortSignal, _kageCallerAbort: true }).then(
          function() { throw new Error('Should have rejected'); },
          function(err) {
            threw = true;
            if (_kageConsecutiveFailures !== 0) {
              throw new Error('Caller AbortError polluted _kageConsecutiveFailures: ' + _kageConsecutiveFailures);
            }
            print('JS_RUNTIME_OK');
          }
        );
        """
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(js_harness)
            js_path = tf.name
        try:
            res = subprocess.run([jsc, js_path], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, f"JSC runtime check failed: {res.stdout}\n{res.stderr}")
            self.assertIn("JS_RUNTIME_OK", res.stdout)
        finally:
            os.unlink(js_path)


if __name__ == "__main__":
    unittest.main()
