import asyncio
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("SUPERBAN_CONFIG_DIR", "/tmp/test_kage_api_stability")
os.environ.setdefault("TELEGRAM_OWNER_PIN", "1704")

from core.db import DatabaseManager
from core.engine import SuperBanEngine
from core.sentinel import SentinelShield
from web.app import OPERATOR_SESSIONS, OWNER_TOKENS, create_app


class _AsgiHarness:
    """In-process ASGI HTTP harness verifying non-blocking API responses under load and lock contention."""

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


class ApiReachabilityAndStabilityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "kage_api_stability.db")
        self.db = DatabaseManager(db_path=self.db_path)
        await self.db.ainit()

        self.client = MagicMock()
        self.client.is_connected.return_value = True
        self.client.is_user_authorized = AsyncMock(return_value=True)
        self.client.on = MagicMock(return_value=lambda f: f)
        self.client.remove_event_handler = MagicMock()
        self.client.get_me = AsyncMock(
            return_value=SimpleNamespace(id=999111, first_name="KageBot", phone="000", username="kagebot")
        )
        self.client.get_dialogs = AsyncMock(return_value=[])

        self.engine = SuperBanEngine(self.client, self.db)
        if self.engine.sentinel._retry_worker_task:
            self.engine.sentinel._retry_worker_task.cancel()
            try:
                await self.engine.sentinel._retry_worker_task
            except asyncio.CancelledError:
                pass

        self.token = "test-api-reachability-tok"
        OPERATOR_SESSIONS[self.token] = {"username": "owner", "role": "owner", "expires": time.time() + 3600}
        OWNER_TOKENS[self.token] = time.time() + 3600
        self.app = create_app(self.engine)
        self.asgi = _AsgiHarness(self.app)

    async def asyncTearDown(self):
        OPERATOR_SESSIONS.pop(self.token, None)
        OWNER_TOKENS.pop(self.token, None)
        if hasattr(self.engine, "stop_mtproto_watchdog"):
            self.engine.stop_mtproto_watchdog()
        if getattr(self.engine, "sentinel", None):
            await self.engine.sentinel.shutdown(timeout=0.5)
        await self.db.aclose()
        self.tmpdir.cleanup()

    async def test_01_o1_latest_ingestion_timestamp_and_nonblocking_wal_reads_under_write_lock(self):
        """Hot-path reads (/api/system/health, get_web_session, watchlist, siphon) do not stall when write lock is held."""
        # Populate 1,000 messages to verify O(1) tail timestamp query
        batch = [
            {
                "group_id": -10033344455,
                "group_title": "Busy Group",
                "message_id": i,
                "user_id": 1000 + (i % 20),
                "full_name": f"User {i % 20}",
                "username": f"u{i % 20}",
                "text": f"msg {i}",
                "date_sent": datetime(2026, 12, 18, 10, 0, i % 60, tzinfo=timezone.utc),
            }
            for i in range(1, 1001)
        ]
        saved = await self.db.batch_save_intercepted_messages(batch)
        self.assertEqual(saved, 1000)

        await self.db.create_web_session("wal_ro_session_tok", "owner", "owner", time.time() + 3600, "127.0.0.1", "ua")
        OPERATOR_SESSIONS["wal_ro_session_tok"] = {"username": "owner", "role": "owner", "expires": time.time() + 3600}

        try:
            # Simulate a concurrent historical scan batch holding self.lock while RO WAL queries execute
            await self.db.lock.acquire()
            try:
                t0 = time.perf_counter()
                ts = await asyncio.wait_for(self.db.get_latest_ingestion_timestamp(), timeout=0.6)
                sess = await asyncio.wait_for(self.db.get_web_session("wal_ro_session_tok"), timeout=0.6)
                rules = await asyncio.wait_for(self.db.get_siphon_rules(), timeout=0.6)
                wl = await asyncio.wait_for(self.db.get_watchlist(include_inactive=False), timeout=0.6)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0

                self.assertIsNotNone(ts)
                self.assertIsNotNone(sess)
                self.assertEqual(sess["username"], "owner")
                self.assertEqual(rules, [])
                self.assertEqual(wl, [])
                self.assertLess(elapsed_ms, 500.0)

                # Clear in-memory session cache so middleware must resolve via non-blocking WAL read while lock held!
                OPERATOR_SESSIONS.pop("wal_ro_session_tok", None)
                st_sys, _, body_sys = await self.asgi.request(
                    "GET", "/api/system/health", headers={"X-Owner-Token": "wal_ro_session_tok"}
                )
                self.assertEqual(st_sys, 200)
                self.assertTrue(body_sys["backend_healthy"])
                self.assertTrue(body_sys["database_healthy"])
                self.assertEqual(body_sys["database_state"], "DATABASE DEGRADED")
            finally:
                self.db.lock.release()
        finally:
            OPERATOR_SESSIONS.pop("wal_ro_session_tok", None)

    async def test_02_chunked_member_reputation_upsert_and_batched_activity_flush(self):
        """Large reputation upserts chunk cleanly, and Sentinel activity writes batch into single DB flush."""
        members = [
            {
                "user_id": 50000 + i,
                "username": f"mem_{i}",
                "full_name": f"Member {i}",
                "message_count": 10 + (i % 50),
                "reputation_score": 60,
            }
            for i in range(600)
        ]
        await self.db.batch_upsert_member_reputation(-10099881122, members)
        norm_gid = self.db.normalize_gid(-10099881122)
        rep_cnt = await self.db._db_fetchone(
            "SELECT COUNT(*) FROM group_member_reputation WHERE group_id = ?", (norm_gid,)
        )
        self.assertEqual(rep_cnt[0], 600)

        # Send 20 live messages -> verify Sentinel buffers activity increments & flushes once cleanly
        gid = -10099881122
        fake_chat = SimpleNamespace(id=99881122, title="Activity Burst Room", username=None, megagroup=True)
        fake_sender = SimpleNamespace(id=7771, first_name="Burst", last_name="Op", username="burst_op")
        for mid in range(1, 21):
            evt = SimpleNamespace(
                id=mid,
                chat_id=gid,
                sender_id=7771,
                raw_text=f"Burst message #{mid}",
                date=datetime.now(timezone.utc),
                out=False,
                media=None,
                reply_to=None,
                action=None,
                chat=fake_chat,
                sender=fake_sender,
                get_chat=AsyncMock(return_value=fake_chat),
                get_sender=AsyncMock(return_value=fake_sender),
            )
            await self.engine.sentinel._process_incoming_message(evt)

        self.assertGreaterEqual(sum(self.engine.sentinel._activity_buffer.values()), 20)
        await self.engine.sentinel._flush_activity_buffer()
        self.assertEqual(len(self.engine.sentinel._activity_buffer), 0)

        tot_row = await self.db._db_fetchone(
            "SELECT SUM(message_count) FROM activity_analytics WHERE group_id = ?", (gid,)
        )
        self.assertEqual(tot_row[0], 20)

    async def test_03_middleware_session_lookup_and_mtproto_endpoints_stay_bounded(self):
        """Stalled session DB queries or hung MTProto sockets do not hang API requests forever."""
        async def hung_session(_tok):
            await asyncio.sleep(10.0)
            return None

        with patch.object(self.db, "get_web_session", side_effect=hung_session):
            t0 = time.perf_counter()
            st, _, body = await self.asgi.request(
                "GET", "/api/system/health", headers={"X-Owner-Token": "uncached_hung_tok"}
            )
            elapsed = time.perf_counter() - t0
            self.assertEqual(st, 401)
            self.assertLess(elapsed, 4.0)

        # Hung MTProto client on /api/status must timeout gracefully cleanly
        async def hung_auth():
            await asyncio.sleep(10.0)
            return True

        with patch.object(self.client, "is_user_authorized", side_effect=hung_auth):
            t1 = time.perf_counter()
            st_s, _, body_s = await self.asgi.request(
                "GET", "/api/status", headers={"X-Owner-Token": self.token}
            )
            elapsed_s = time.perf_counter() - t1
            self.assertEqual(st_s, 200)
            self.assertFalse(body_s["authorized"])
            self.assertLess(elapsed_s, 6.0)

    def test_04_frontend_js_liveness_verification_distinguishes_degraded_reconnecting_offline(self):
        """Verify UI probes /health/live before blaming SERVER OFFLINE and distinguishes API DEGRADED vs OFFLINE."""
        html_path = Path(__file__).resolve().parent.parent / "web" / "static" / "index.html"
        html_text = html_path.read_text(encoding="utf-8")

        jsc_path = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"
        if not os.path.exists(jsc_path):
            self.skipTest("macOS jsc not present")

        scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", html_text)
        main_script = max(scripts, key=len)

        m_banner = re.search(
            r"(let _kageConsecutiveFailures = 0;[\s\S]*?function updateServiceConnectivityUI[\s\S]*?\n  \})",
            main_script,
        )
        m_hud = re.search(
            r"(function updateWiretapSyncStatusUI\(\) \{[\s\S]*?healthBtnTxt\.title = diagTip;\s*\}\s*\})",
            main_script,
        )
        m_poll = re.search(
            r"(let _kageHealthConsecutiveErrors = 0;[\s\S]*?finally \{\s*_kageHealthPollInFlight = false;\s*\}\s*\})",
            main_script,
        )
        self.assertIsNotNone(m_banner)
        self.assertIsNotNone(m_hud)
        self.assertIsNotNone(m_poll)

        harness = """
        const domNodes = {
          'health-tg-status': { innerText: '' },
          'health-tg-dot': { className: '' },
          'health-backend-status': { innerText: '' },
          'health-be-dot': { className: '' },
          'health-jobs-status': { innerText: '' },
          'health-jobs-dot': { className: '' },
          'health-sync-time': { innerText: '' },
          'hud-ingest-status': { innerText: '', style: {}, title: '' },
          'wiretap-ingestion-health-txt': { innerText: '', title: '' },
        };
        const document = {
          hidden: false,
          body: { appendChild: (el) => { domNodes[el.id] = el; } },
          getElementById: (id) => domNodes[id] || null,
          querySelector: () => null,
          createElement: () => ({ id: '', style: {}, attrs: {}, setAttribute: function(k, v){ this.attrs[k] = v; }, getAttribute: function(k){ return this.attrs[k] || ''; } }),
        };
        const navigator = { onLine: true };
        const WebSocket = { OPEN: 1, CONNECTING: 0 };
        let setTimeout = (fn, ms) => { if (ms === 900 && typeof fn === 'function') fn(); return 1; };
        let clearTimeout = () => {};
        let setInterval = () => 1;
        let window = { addEventListener: () => {} };
        let isOwnerVerified = true;
        let ws = { readyState: 1 };
        let wsVerified = true;
        let lastBackendHealth = {};
        function escapeHtml(s) { return String(s || ''); }

        let _sysHealthMode = 'ok';
        let _liveAlive = true;
        function _rawFetch(url) {
          if (String(url).startsWith('/health/live')) {
            if (!_liveAlive) return Promise.reject(new Error('Connection refused'));
            return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ status: 'alive' }) });
          }
          return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) });
        }
        function fetch(url) {
          if (String(url).startsWith('/api/system/health')) {
            if (_sysHealthMode === 'timeout') return Promise.reject(new Error('Timeout'));
            if (_sysHealthMode === '502') return Promise.resolve({ ok: false, status: 502, json: () => Promise.resolve({}) });
            return Promise.resolve({
              ok: true,
              status: 200,
              json: () => Promise.resolve({
                backend_healthy: true,
                database_healthy: true,
                database_state: 'DATABASE CONNECTED',
                database: { latency_ms: 0.4 },
                telegram_connected: true,
                telegram_authorized: true,
                active_jobs_count: 0,
                last_sync: 'Live'
              })
            });
          }
          return _rawFetch(url);
        }
        """

        test_js = (
            harness
            + m_banner.group(1)
            + "\n"
            + m_hud.group(1)
            + "\n"
            + m_poll.group(1)
            + """
            (async () => {
              // 1. If /api/system/health returns 502 or times out WHILE /health/live is alive -> SERVER DEGRADED (NOT SERVER OFFLINE)
              _sysHealthMode = 'timeout';
              _liveAlive = true;
              await pollSystemHealth();
              if (domNodes['hud-ingest-status'].innerText !== 'API DEGRADED') {
                throw new Error('Expected API DEGRADED when /health/live alive, got ' + domNodes['hud-ingest-status'].innerText);
              }
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'SERVER DEGRADED') {
                throw new Error('Expected SERVER DEGRADED banner when liveness is alive');
              }

              // 2. If BOTH /api/system/health AND /health/live fail -> SERVER RECONNECTING then SERVER OFFLINE
              _sysHealthMode = 'timeout';
              _liveAlive = false;
              await pollSystemHealth(); // attempt 1 + confirm retry -> _kageHealthConsecutiveErrors = 2 -> SERVER RECONNECTING
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'SERVER RECONNECTING') {
                throw new Error('Expected SERVER RECONNECTING banner, got ' + domNodes['kage-connectivity-banner'].getAttribute('data-state'));
              }
              if (domNodes['hud-ingest-status'].innerText !== 'SERVER RETRY') {
                throw new Error('Expected SERVER RETRY HUD, got ' + domNodes['hud-ingest-status'].innerText);
              }

              await pollSystemHealth(); // attempt 3 -> confirmed SERVER OFFLINE
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'SERVER OFFLINE') {
                throw new Error('Expected SERVER OFFLINE banner, got ' + domNodes['kage-connectivity-banner'].getAttribute('data-state'));
              }
              if (domNodes['hud-ingest-status'].innerText !== 'SERVER OFFLINE') {
                throw new Error('Expected SERVER OFFLINE HUD, got ' + domNodes['hud-ingest-status'].innerText);
              }

              // 3. Recovery ONLY after verified 200 OK from /api/system/health
              _sysHealthMode = 'ok';
              _liveAlive = true;
              await pollSystemHealth();
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'RESTORED') {
                throw new Error('Expected RESTORED banner after 200 OK health');
              }
              if (domNodes['hud-ingest-status'].innerText !== 'LIVE') {
                throw new Error('Expected LIVE HUD after verified health recovery, got ' + domNodes['hud-ingest-status'].innerText);
              }
              print('API_REACHABILITY_JS_OK');
            })().catch(e => { print('JS_FAIL: ' + (e && e.stack ? e.stack : e)); quit(1); });
            """
        )
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(test_js)
            tmp_js = tf.name
        try:
            res = subprocess.run([jsc_path, tmp_js], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, f"JS runtime check failed: {res.stdout}\n{res.stderr}")
            self.assertIn("API_REACHABILITY_JS_OK", res.stdout)
        finally:
            os.unlink(tmp_js)


if __name__ == "__main__":
    unittest.main()
