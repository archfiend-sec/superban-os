import asyncio
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("SUPERBAN_CONFIG_DIR", "/tmp/test_kage_db_resilience")
os.environ.setdefault("TELEGRAM_OWNER_PIN", "1704")

from core.db import DatabaseManager
from core.engine import SuperBanEngine
from core.pg_adapter import PostgresPoolWrapper, sanitize_db_error
from core.sentinel import SentinelShield
from web.app import OPERATOR_SESSIONS, OWNER_TOKENS, create_app


class _AsgiHarness:
    """Minimal in-process ASGI HTTP harness for verifying health and recovery endpoints."""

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


class DatabaseResilienceAndRecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "kage_resilience.db")
        self.db = DatabaseManager(db_path=self.db_path)
        await self.db.ainit()

        self.client = MagicMock()
        self.client.is_connected.return_value = True
        self.client.is_user_authorized = AsyncMock(return_value=True)
        self.client.on = MagicMock(return_value=lambda f: f)
        self.client.add_event_handler = MagicMock()
        self.client.remove_event_handler = MagicMock()

        self.engine = SuperBanEngine(self.client, self.db)
        if self.engine.sentinel._retry_worker_task:
            self.engine.sentinel._retry_worker_task.cancel()
            try:
                await self.engine.sentinel._retry_worker_task
            except asyncio.CancelledError:
                pass

        self.token = "test-db-resilience-token"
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

    async def test_01_sanitize_db_error_masks_credentials_and_handles_empty_timeout(self):
        secret_err = RuntimeError(
            "could not connect using postgresql://kage_user:SuperSecretPass99@db.internal:5432/kagedb"
        )
        msg, code = sanitize_db_error(secret_err)
        self.assertNotIn("SuperSecretPass99", msg)
        self.assertIn("***", msg)
        self.assertIsNone(code)

        # Bare asyncio.TimeoutError has str(exc) == "", which must NEVER propagate blank
        to_err = asyncio.TimeoutError()
        to_msg, _ = sanitize_db_error(to_err)
        self.assertTrue(len(to_msg) > 5)
        self.assertIn("TimeoutError", to_msg)

        sql_err = Exception("relation missing")
        setattr(sql_err, "sqlstate", "42P01")
        s_msg, s_code = sanitize_db_error(sql_err)
        self.assertEqual(s_code, "42P01")
        self.assertIn("SQLSTATE 42P01", s_msg)

    async def test_02_pg_pool_disconnect_reconnection_and_recovered_lifecycle(self):
        """Scenario 1 & 5: PG socket drop -> RECONNECTING -> reset broken pool -> RECOVERED -> CONNECTED."""
        pg = PostgresPoolWrapper("postgresql://kage:VerySecret123@pg.internal:5432/kage")
        closed_pools = []
        pool_calls = {"count": 0}

        class _MockPool:
            def __init__(self, idx, broken=False):
                self.idx = idx
                self.broken = broken

            def get_size(self):
                return 2

            def get_idle_size(self):
                return 2

            def get_max_size(self):
                return 8

            class _Ctx:
                def __init__(self, outer):
                    self.outer = outer

                async def __aenter__(self):
                    if self.outer.broken:
                        raise ConnectionResetError("connection was closed by server postgres://kage:VerySecret123@host/db")
                    return SimpleNamespace(
                        fetchval=AsyncMock(side_effect=[1, 1024 * 1024]),
                    )

                async def __aexit__(self, *args):
                    return False

            def acquire(self, timeout=None):
                return self._Ctx(self)

            async def close(self):
                closed_pools.append(self.idx)

        async def fake_ensure_pool():
            if pg.pool is None:
                pool_calls["count"] += 1
                # Pool #1 fails socket read, triggering automatic reset -> Pool #2 succeeds
                pg.pool = _MockPool(pool_calls["count"], broken=(pool_calls["count"] == 1))
            return pg.pool

        pg.ensure_pool = fake_ensure_pool

        h1 = await pg.get_health()
        self.assertTrue(h1["healthy"])
        self.assertEqual(closed_pools, [1])
        self.assertGreaterEqual(h1["retry_count"], 1)
        self.assertEqual(h1["db_state"], "DATABASE RECOVERED")
        self.assertIsNotNone(h1["recovery_timestamp"])
        self.assertEqual(h1["pool"]["max_size"], 8)

        # Simulated hard outage (all pools fail) -> DATABASE UNAVAILABLE with masked error
        pg.pool = _MockPool(99, broken=True)
        async def fail_ensure():
            if pg.pool is None:
                pg.pool = _MockPool(100, broken=True)
            return pg.pool
        pg.ensure_pool = fail_ensure

        h2 = await pg.get_health()
        self.assertFalse(h2["healthy"])
        self.assertEqual(h2["db_state"], "DATABASE UNAVAILABLE")
        self.assertNotIn("VerySecret123", h2["error"])
        self.assertIsNotNone(h2["last_failed_query_at"])

        # Reconnect after outage -> DATABASE RECOVERED
        pg.pool = _MockPool(101, broken=False)
        pg.ensure_pool = AsyncMock(return_value=pg.pool)
        h3 = await pg.get_health()
        self.assertTrue(h3["healthy"])
        self.assertEqual(h3["db_state"], "DATABASE RECOVERED")

    async def test_03_pg_pool_exhaustion_reports_degraded_without_hanging(self):
        """Scenario 2: Pool exhaustion (all connections in use) fails fast with explicit error & pool usage."""
        pg = PostgresPoolWrapper("postgresql://kage:pass@pg.internal:5432/kage", max_size=4)

        class _SaturatedPool:
            def get_size(self):
                return 4

            def get_idle_size(self):
                return 0

            def get_max_size(self):
                return 4

            class _SlowCtx:
                async def __aenter__(self):
                    await asyncio.sleep(5.0)
                    return None

                async def __aexit__(self, *args):
                    return False

            def acquire(self, timeout=None):
                return self._SlowCtx()

            async def close(self):
                pass

        pg.pool = _SaturatedPool()
        pg.ensure_pool = AsyncMock(return_value=pg.pool)

        h = await pg.get_health()
        self.assertFalse(h["healthy"])
        self.assertTrue(h["degraded"])
        self.assertEqual(h["db_state"], "DATABASE DEGRADED")
        self.assertIn("4/4 in use", h["error"])
        self.assertEqual(h["pool"], {"size": 4, "idle": 0, "in_use": 4, "max_size": 4})

    async def test_04_health_endpoints_never_emit_blank_error_and_separate_liveness(self):
        """Scenario 3: Bare asyncio.TimeoutError keeps /health/live=200, /health/ready=503 non-blank, /api/system/health honest."""
        # Liveness endpoints always return 200 regardless of DB stall
        st_l, _, body_l = await self.asgi.request("GET", "/health/live")
        self.assertEqual(st_l, 200)
        self.assertEqual(body_l["status"], "alive")

        with patch.object(self.db, "check_health", AsyncMock(side_effect=asyncio.TimeoutError())):
            st_r, _, body_r = await self.asgi.request("GET", "/health/ready")
            self.assertEqual(st_r, 503)
            self.assertFalse(body_r["ready"])
            self.assertEqual(body_r["db_state"], "DATABASE UNAVAILABLE")
            self.assertTrue(len(body_r["db_error"]) > 5)

            st_s, _, body_s = await self.asgi.request(
                "GET", "/api/system/health", headers={"X-Owner-Token": self.token}
            )
            self.assertEqual(st_s, 200)
            self.assertTrue(body_s["backend_healthy"])
            self.assertFalse(body_s["database_healthy"])
            self.assertEqual(body_s["database_state"], "DATABASE UNAVAILABLE")
            self.assertIn("TimeoutError", body_s["database"]["error"])

            # /health/live must remain unaffected
            st_l2, _, _ = await self.asgi.request("GET", "/health/live")
            self.assertEqual(st_l2, 200)

    async def test_05_sqlite_contention_during_scan_uses_wal_ro_probe_and_stays_ready(self):
        """Scenario 8: Holding self.lock during batch write triggers DATABASE DEGRADED via non-blocking WAL probe, not UNAVAILABLE."""
        await self.db.save_intercepted_message(
            group_id=-10011223344,
            group_title="Scan Group",
            message_id=101,
            user_id=501,
            full_name="Tester",
            username="tester",
            text="Seed row before contention",
        )

        # Acquire self.lock for 1.2s simulating heavy historical batch commit
        await self.db.lock.acquire()
        try:
            health = await self.db.check_health()
            self.assertTrue(health["healthy"])
            self.assertTrue(health["degraded"])
            self.assertEqual(health["db_state"], "DATABASE DEGRADED")
            self.assertIn("Write lock busy", health["warning"])

            # Verify /health/ready stays 200 degraded (does not cause Render restart/outage panic)
            st_r, _, body_r = await self.asgi.request("GET", "/health/ready")
            self.assertEqual(st_r, 200)
            self.assertTrue(body_r["ready"])
            self.assertEqual(body_r["database"], "degraded")
            self.assertEqual(body_r["db_state"], "DATABASE DEGRADED")
        finally:
            self.db.lock.release()

        # After contention clears -> DATABASE RECOVERED
        health_after = await self.db.check_health()
        self.assertTrue(health_after["healthy"])
        self.assertFalse(health_after["degraded"])
        self.assertEqual(health_after["db_state"], "DATABASE RECOVERED")

    async def test_06_failed_batch_transaction_rolls_back_and_recovers(self):
        """Scenario 4: Transaction failure rolls back cleanly without corrupting checkpoints, then recovers."""
        # Seed initial message #10
        saved = await self.db.batch_save_intercepted_messages([
            {
                "group_id": -100555666,
                "group_title": "Tx Test Group",
                "message_id": 10,
                "user_id": 77,
                "full_name": "Alpha",
                "username": "alpha",
                "text": "Valid message 10",
            }
        ])
        self.assertEqual(saved, 1)

        # Fail during checkpoint update inside batch_save_intercepted_messages -> triggers rollback & exception
        real_exec = self.db._db_execute
        async def failing_checkpoint_exec(sql, params=(), commit=True):
            if "message_ingestion_checkpoints" in sql:
                raise sqlite3.OperationalError("database disk image lock error")
            return await real_exec(sql, params, commit=commit)

        with patch.object(self.db, "_db_execute", side_effect=failing_checkpoint_exec):
            with self.assertRaises(sqlite3.OperationalError):
                await self.db.batch_save_intercepted_messages([
                    {
                        "group_id": -100555666,
                        "group_title": "Tx Test Group",
                        "message_id": 11,
                        "user_id": 78,
                        "full_name": "Beta",
                        "username": "beta",
                        "text": "Rolled back message 11",
                    }
                ])

        # Message #11 must NOT be committed because batch rolled back
        row11 = await self.db._db_fetchone(
            "SELECT message_id FROM intercepted_messages WHERE group_id = ? AND message_id = ?",
            (-100555666, 11),
        )
        self.assertIsNone(row11)
        self.assertGreaterEqual(self.db._failed_transactions, 1)

        # Retry batch normally -> commits and transitions DB state cleanly
        saved_retry = await self.db.batch_save_intercepted_messages([
            {
                "group_id": -100555666,
                "group_title": "Tx Test Group",
                "message_id": 11,
                "user_id": 78,
                "full_name": "Beta",
                "username": "beta",
                "text": "Committed after rollback",
            }
        ])
        self.assertEqual(saved_retry, 1)

    async def test_07_restart_recovery_preserves_checkpoints_and_messages(self):
        """Scenario 6 & 7: Restarting DatabaseManager on same storage preserves committed data & recovers stalled scans."""
        await self.db.create_scan_job("job_restart_1", "10m_historical", -100444333, "Restart Group", 50000)
        await self.db.batch_save_intercepted_messages([
            {
                "group_id": -100444333,
                "group_title": "Restart Group",
                "message_id": i,
                "user_id": 900 + i,
                "full_name": f"User {i}",
                "username": f"u_{i}",
                "text": f"Persisted before restart #{i}",
            }
            for i in range(1, 6)
        ])
        await self.db.update_scan_job_progress(
            "job_restart_1",
            status="PROCESSING",
            phase="RETRIEVING",
            processed_count=5,
            retrieved_count=5,
            persisted_count=5,
            cursor_offset_id=1,
            min_msg_id=1,
            max_msg_id=5,
        )
        await self.db.aclose()

        # Re-open a fresh DatabaseManager instance simulating Render container restart
        restarted_db = DatabaseManager(db_path=self.db_path)
        await restarted_db.ainit()
        try:
            h = await restarted_db.check_health()
            self.assertTrue(h["healthy"])
            self.assertEqual(h["db_state"], "DATABASE CONNECTED")

            job = await restarted_db.get_scan_job("job_restart_1")
            self.assertIsNotNone(job)
            self.assertEqual(job["cursor_offset_id"], 1)
            self.assertEqual(job["persisted_count"], 5)

            cnt_row = await restarted_db._db_fetchone(
                "SELECT COUNT(*) FROM intercepted_messages WHERE group_id = ?", (-100444333,)
            )
            self.assertEqual(cnt_row[0], 5)
        finally:
            await restarted_db.aclose()
            # Recreate self.db cleanly for asyncTearDown
            self.db = DatabaseManager(db_path=self.db_path)
            await self.db.ainit()

    async def test_08_live_ingestion_buffers_during_db_outage_and_recovers_all_messages(self):
        """Scenario 9 & 10: Live Telegram messages during DB outage do not crash Sentinel and drain completely upon DB recovery."""
        sentinel = SentinelShield(self.client, self.db, engine=self.engine)
        sentinel._retry_worker_task.cancel()
        try:
            await sentinel._retry_worker_task
        except asyncio.CancelledError:
            pass

        emitted = []
        sentinel.register_callback(lambda payload: emitted.append(payload))

        gid = -10077788899
        fake_chat = SimpleNamespace(id=77788899, title="Live Ingestion Resilience Room", username=None, megagroup=True)
        fake_sender = SimpleNamespace(id=4242, first_name="Resilient", last_name="Op", username="res_op")

        orig_save = self.db.save_intercepted_message
        db_outage = True

        async def flaky_save(*args, **kwargs):
            if db_outage:
                raise asyncio.TimeoutError()
            return await orig_save(*args, **kwargs)

        reconcile_mock = AsyncMock(return_value={"status": "ok", "recovered": 0, "saved": 0})
        self.engine.reconcile_recent_group_gaps = reconcile_mock

        with patch.object(self.db, "save_intercepted_message", side_effect=flaky_save):
            for mid in range(2001, 2006):
                evt = SimpleNamespace(
                    id=mid,
                    chat_id=gid,
                    sender_id=4242,
                    raw_text=f"Message during outage #{mid}",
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
                await sentinel._process_incoming_message(evt)

            # Live WS events kept flowing, and all 5 messages are durably tracked in retry pipeline
            self.assertEqual(len(emitted), 5)
            self.assertEqual(len(sentinel._retry_queued_keys), 5)

            # Simulate overflow flag having been set, then restore DB and let retry worker drain everything
            sentinel._needs_db_gap_reconcile = True
            db_outage = False
            with patch("core.sentinel.asyncio.sleep", new=AsyncMock(return_value=None)):
                await asyncio.wait_for(sentinel._ingestion_retry_queue.join(), timeout=3.0)

        await sentinel.shutdown(timeout=1.0)
        # All 5 messages must now be durably committed in SQLite with 0 loss or duplication, and gap reconcile triggered
        rows = await self.db._db_fetchall(
            "SELECT message_id, processing_status FROM intercepted_messages WHERE group_id = ? ORDER BY message_id ASC",
            (gid,),
        )
        self.assertEqual([r[0] for r in rows], [2001, 2002, 2003, 2004, 2005])
        self.assertTrue(all(r[1] == "recovered" for r in rows))
        self.assertTrue(reconcile_mock.await_count >= 1)

    def test_09_frontend_js_database_state_machine_and_syntax_clean(self):
        """Verify inline UI scripts parse cleanly and accurately handle UNAVAILABLE -> RECONNECTING -> DEGRADED -> RECOVERED states."""
        html_path = Path(__file__).resolve().parent.parent / "web" / "static" / "index.html"
        html_text = html_path.read_text(encoding="utf-8")

        jsc_path = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"
        if not os.path.exists(jsc_path):
            self.skipTest("macOS jsc not present")

        import re
        scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", html_text)
        main_script = max(scripts, key=len)

        # Verify syntax check via JavaScriptCore parser (new Function compiles full script without side effects)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(f"new Function({json.dumps(main_script)});\nprint('SYNTAX_OK');\n")
            tmp_js = tf.name
        try:
            res = subprocess.run([jsc_path, tmp_js], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"JS syntax error: {res.stderr}\n{res.stdout}")
            self.assertIn("SYNTAX_OK", res.stdout)
        finally:
            os.unlink(tmp_js)

        # Extract connectivity banner + reportSubsystemIssue + resolveSubsystemIssue + updateWiretapSyncStatusUI + pollSystemHealth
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
        let setTimeout = () => 1;
        let clearTimeout = () => {};
        let setInterval = () => 1;
        let window = { addEventListener: () => {} };
        let isOwnerVerified = true;
        let ws = { readyState: 1 };
        let wsVerified = true;
        let lastBackendHealth = {};
        function escapeHtml(s) { return String(s || ''); }
        let _mockHealthPayload = {};
        function fetch() {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: () => Promise.resolve(_mockHealthPayload),
          });
        }
        """
        m_banner = re.search(
            r"(let _kageConsecutiveFailures = 0;[\s\S]*?function updateServiceConnectivityUI[\s\S]*?\n  \})",
            main_script,
        )
        m_hud = re.search(
            r"(function updateWiretapSyncStatusUI\(\) \{[\s\S]*?healthBtnTxt\.title = diagTip;\s*\}\s*\})",
            main_script,
        )
        m_poll = re.search(
            r"(async function pollSystemHealth\(\) \{[\s\S]*?beDot\.className = \"health-dot error\";\s*\}\s*\}\s*\})",
            main_script,
        )
        self.assertIsNotNone(m_banner)
        self.assertIsNotNone(m_hud)
        self.assertIsNotNone(m_poll)

        test_script = (
            harness
            + m_banner.group(1)
            + "\n"
            + m_hud.group(1)
            + "\n"
            + m_poll.group(1)
            + """
            (async () => {
              _mockHealthPayload = {
                backend_healthy: true,
                database_healthy: false,
                database_state: 'DATABASE UNAVAILABLE',
                database: { error: 'PoolTimeoutError: Pool acquisition timed out (4/4 in use)', pool: { in_use: 4, max_size: 4 }, retry_count: 2 },
                telegram_connected: true,
                telegram_authorized: true,
                active_jobs_count: 1,
                last_sync: 'Live'
              };
              await pollSystemHealth();
              if (domNodes['hud-ingest-status'].innerText !== 'DB UNAVAILABLE') throw new Error('Expected DB UNAVAILABLE, got ' + domNodes['hud-ingest-status'].innerText);
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'DATABASE UNAVAILABLE') throw new Error('Expected UNAVAILABLE banner');
              if (!domNodes['kage-connectivity-banner'].innerHTML.includes('4/4 in use')) throw new Error('Missing sanitized pool error in banner');

              _mockHealthPayload = {
                backend_healthy: true,
                database_healthy: false,
                database_state: 'DATABASE RECONNECTING',
                database: { error: 'ConnectionResetError', retry_count: 3 },
                telegram_connected: true,
                telegram_authorized: true,
                active_jobs_count: 1,
                last_sync: 'Live'
              };
              await pollSystemHealth();
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'DATABASE RECONNECTING') throw new Error('Expected RECONNECTING banner');
              if (domNodes['hud-ingest-status'].innerText !== 'DB RECONNECTING') throw new Error('Expected DB RECONNECTING HUD, got ' + domNodes['hud-ingest-status'].innerText);

              _mockHealthPayload = {
                backend_healthy: true,
                database_healthy: true,
                database_degraded: true,
                database_state: 'DATABASE DEGRADED',
                database: { degraded: true, warning: 'Write lock busy (concurrent scan or batch write active)', latency_ms: 1.4 },
                telegram_connected: true,
                telegram_authorized: true,
                active_jobs_count: 1,
                last_sync: 'Live'
              };
              await pollSystemHealth();
              if (domNodes['hud-ingest-status'].innerText !== 'DB DEGRADED') throw new Error('Expected DB DEGRADED, got ' + domNodes['hud-ingest-status'].innerText);
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'DATABASE DEGRADED') throw new Error('Expected DEGRADED banner');

              _mockHealthPayload = {
                backend_healthy: true,
                database_healthy: true,
                database_degraded: false,
                database_state: 'DATABASE RECOVERED',
                database: { latency_ms: 0.4, recovery_timestamp: '2026-12-17T12:00:00', pool: { in_use: 1, max_size: 8 } },
                telegram_connected: true,
                telegram_authorized: true,
                active_jobs_count: 0,
                last_sync: 'Live'
              };
              await pollSystemHealth();
              if (domNodes['kage-connectivity-banner'].getAttribute('data-state') !== 'RESTORED') throw new Error('Expected RESTORED banner');
              if (!domNodes['kage-connectivity-banner'].innerHTML.includes('DATABASE RECOVERED')) throw new Error('Expected DATABASE RECOVERED text');
              if (domNodes['hud-ingest-status'].innerText !== 'LIVE') throw new Error('Expected LIVE after recovery, got ' + domNodes['hud-ingest-status'].innerText);
              print('JS_STATE_MACHINE_OK');
            })().catch(e => { print('JS_FAIL: ' + (e && e.stack ? e.stack : e)); quit(1); });
            """
        )
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf2:
            tf2.write(test_script)
            tmp_test_js = tf2.name
        try:
            run_js = subprocess.run([jsc_path, tmp_test_js], capture_output=True, text=True)
            self.assertEqual(run_js.returncode, 0, f"JS runtime check failed: {run_js.stderr}\n{run_js.stdout}")
            self.assertIn("JS_STATE_MACHINE_OK", run_js.stdout)
        finally:
            os.unlink(tmp_test_js)


if __name__ == "__main__":
    unittest.main()
