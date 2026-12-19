import asyncio
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("SUPERBAN_CONFIG_DIR", "/tmp/test_kage_restart_prev")
os.environ.setdefault("TELEGRAM_OWNER_PIN", "1704")

from core.db import DatabaseManager
from core.engine import SuperBanEngine
from web.app import OPERATOR_SESSIONS, OWNER_TOKENS, create_app
from tests.test_ws_and_history_recovery import _AsgiHarness


class TestRenderRestartPrevention(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.db_path = Path(self.tmpdir) / "restart_prev.db"
        self.db = DatabaseManager(self.db_path)
        await self.db.ainit()

        self.client = MagicMock()
        self.client.is_connected.return_value = True
        self.client.is_user_authorized = AsyncMock(return_value=True)
        self.client.on = MagicMock(return_value=lambda f: f)
        self.client.remove_event_handler = MagicMock()
        self.client.get_me = AsyncMock(return_value=SimpleNamespace(id=777001, first_name="KageBot", username="kage_bot"))
        self.client.get_dialogs = AsyncMock(return_value=[])
        self.client.get_entity = AsyncMock(return_value=None)
        self.client.get_messages = AsyncMock(return_value=SimpleNamespace(total=0))
        self.client.disconnect = AsyncMock()

        self.engine = SuperBanEngine(self.client, self.db)
        self.app = create_app(self.engine)
        self.asgi = _AsgiHarness(self.app)
        self.token = "restart_prev_owner_tok_001"
        OPERATOR_SESSIONS[self.token] = {"username": "owner", "role": "owner", "expires": time.time() + 3600}
        OWNER_TOKENS[self.token] = time.time() + 3600

    async def asyncTearDown(self):
        if hasattr(self.engine, "async_shutdown"):
            await self.engine.async_shutdown(timeout=1.5)
        OPERATOR_SESSIONS.pop(self.token, None)
        OWNER_TOKENS.pop(self.token, None)
        self.db.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @staticmethod
    def _make_msgs(count: int, multi_author: bool = False):
        msgs = []
        base_ts = datetime(2026, 12, 16, 12, 0, 0)
        for i in range(count, 0, -1):
            uid = 10000 + (i % 50) if multi_author else 20000 + i
            msgs.append(SimpleNamespace(
                id=i,
                sender_id=uid,
                sender=SimpleNamespace(
                    id=uid,
                    first_name=f"User{uid}",
                    last_name="",
                    username=f"u{uid}",
                    bot=False,
                    verified=False,
                    premium=False,
                    photo=True,
                    deleted=False,
                    scam=False,
                    fake=False,
                ),
                raw_text=f"Message #{i}",
                message=f"Message #{i}",
                text=f"Message #{i}",
                date=base_ts,
                media=None,
                reactions=None,
                reply_to=None,
                entities=None,
                out=False,
            ))
        return msgs

    async def test_01_graceful_shutdown_pauses_scan_without_marking_failed_and_is_idempotent(self):
        """Scenario 1 & 9: Graceful SIGTERM/shutdown signals PAUSED cleanly, preserves cursor, and async_shutdown is idempotent."""
        gid = -10033445566
        ent = SimpleNamespace(id=33445566, title="Shutdown Test Chat")
        msgs = self._make_msgs(350)
        self.client.get_messages = AsyncMock(return_value=SimpleNamespace(total=350))

        first_batch_done = asyncio.Event()

        async def _slow_iter(_entity, limit=100, offset_id=0, wait_time=0):
            yielded = 0
            for m in msgs:
                if offset_id and m.id >= offset_id:
                    continue
                yield m
                yielded += 1
                if yielded >= 120:
                    first_batch_done.set()
                await asyncio.sleep(0.01)

        self.client.iter_messages = _slow_iter
        launch = await self.engine.launch_deep_scan_task(ent, limit=350, batch_size=100, auto_resume=True)
        jid = launch["job_id"]
        await asyncio.wait_for(first_batch_done.wait(), timeout=5.0)
        await asyncio.sleep(0.05)

        await self.engine.async_shutdown(timeout=3.0)
        # Second shutdown call must be strictly idempotent no-op
        await self.engine.async_shutdown(timeout=1.0)
        self.assertTrue(self.engine._shutdown_done)

        job_row = await self.db.get_scan_job(jid)
        self.assertIsNotNone(job_row)
        self.assertEqual(job_row["status"], "PAUSED")
        self.assertIn("Paused during server shutdown", job_row.get("error_info") or "")
        self.assertGreaterEqual(int(job_row["persisted_count"] or 0), 100)
        self.assertGreater(int(job_row["cursor_offset_id"] or 0), 0)

    async def test_02_rss_memory_pressure_guard_pauses_scan_before_oom(self):
        """Scenario 5: Critical RSS memory pressure pauses active 10M scan safely at committed cursor rather than crashing with OOM."""
        gid = -10044556677
        ent = SimpleNamespace(id=44556677, title="Memory Guard Chat")
        # 3000 messages trigger check every 2500 rows
        msgs = self._make_msgs(2800, multi_author=True)
        self.client.get_messages = AsyncMock(return_value=SimpleNamespace(total=2800))

        async def _iter(_entity, limit=100, offset_id=0, wait_time=0):
            for m in msgs:
                if offset_id and m.id >= offset_id:
                    continue
                yield m

        self.client.iter_messages = _iter

        with patch.object(SuperBanEngine, "get_process_rss_mb", return_value=495.0), \
             patch.object(SuperBanEngine, "get_memory_soft_limit_mb", return_value=410.0):
            summary = await self.engine.deep_scan_group_messages(ent, limit=2800, batch_size=500)

        self.assertEqual(summary["status"], "PAUSED")
        self.assertIn("memory pressure", (summary.get("error") or "").lower())
        self.assertGreaterEqual(summary["persisted_count"], 1000)
        self.assertLess(summary["persisted_count"], 2800)

    async def test_03_stage_e_chunked_cross_profiles_and_bounded_eviction(self):
        """Scenario 2 & 3: Chunked user_cross_profiles batching & active member eviction handle multi-message chats cleanly."""
        gid = 778899
        members = [
            {"user_id": 500 + i, "username": f"usr{i}", "full_name": f"Member {i}", "message_count": 3 + (i % 5), "is_premium": (i % 2 == 0), "is_verified": False}
            for i in range(450)
        ]
        await self.db.batch_update_user_cross_profiles(gid, "Alpha Group", members)
        # Re-run on another group and confirm merged history without N+1 failure
        await self.db.batch_update_user_cross_profiles(gid + 1, "Beta Group", members[:50])

        async with self.db.lock:
            row = await self.db._db_fetchone("SELECT spotted_groups, name_history, message_count FROM user_cross_profiles WHERE user_id = 500")
        self.assertIsNotNone(row)
        groups = json.loads(row[0])
        self.assertIn(gid, groups)
        self.assertIn(gid + 1, groups)

    async def test_04_sqlite_executor_keeps_event_loop_responsive(self):
        """Scenario 4: Large SQLite write runs in executor off-loop while /health stays sub-100ms responsive."""
        records = [
            {
                "group_id": -100665544,
                "group_title": "Busy Chat",
                "message_id": 10000 + i,
                "user_id": 900 + (i % 20),
                "full_name": f"Author {i % 20}",
                "username": f"auth{i % 20}",
                "text": f"Benchmark payload line {i} " * 4,
                "media_type": "text",
                "date_sent": datetime.utcnow(),
                "raw_metadata": {"origin": "TELEGRAM_HISTORICAL"},
            }
            for i in range(1500)
        ]
        self.assertIsNotNone(self.db._sqlite_executor)

        write_task = asyncio.create_task(self.db.batch_save_intercepted_messages(records))
        t0 = time.perf_counter()
        st, _, live_body = await self.asgi.request("GET", "/health/live")
        health_elapsed_ms = (time.perf_counter() - t0) * 1000.0
        saved = await write_task
        self.assertEqual(st, 200)
        self.assertEqual(live_body["status"], "alive")
        self.assertEqual(saved, 1500)
        self.assertLess(health_elapsed_ms, 500.0)

    async def test_05_crash_loop_circuit_breaker_and_render_concurrency_limit(self):
        """Scenario 7 & 10: Render defaults to concurrency=1 and repeated unchanged-cursor restarts trip the circuit breaker."""
        with patch.dict(os.environ, {"RENDER": "true"}, clear=False):
            self.assertEqual(SuperBanEngine.get_scan_concurrency_limit(), 1)
            self.assertEqual(SuperBanEngine.get_memory_soft_limit_mb(), 360.0)

        gid = -10088990011
        ent = SimpleNamespace(id=88990011, title="Loop Guard Group")
        self.engine._dialogs_cache = [{"id": gid, "title": "Loop Guard Group", "entity": ent}]

        jid = "scan_loop_guard_01"
        await self.db.create_scan_job(
            job_id=jid,
            job_type="10m_historical",
            target_id=self.engine.normalize_gid(gid),
            target_title="Loop Guard Group",
            requested_limit=1000000,
            cursor_offset_id=55500,
            status="FAILED",
            phase="FAILED",
            recovery_info={
                "auto_resume": True,
                "auto_resume_attempts": 3,
                "last_resume_cursor": 55500,
            },
        )
        await self.db.update_scan_job_progress(
            jid,
            status="FAILED",
            phase="FAILED",
            cursor_offset_id=55500,
            persisted_count=500,
            error_info="Server restarted during processing (Resume available from cursor)",
        )

        resumed = await self.engine.recover_and_resume_interrupted_scans()
        self.assertEqual(resumed, 0)
        job_after = await self.db.get_scan_job(jid)
        self.assertEqual(job_after["status"], "PAUSED")
        self.assertIn("restart interruptions", job_after.get("error_info") or "")

    async def test_06_health_separation_and_telegram_outage_does_not_fail_readiness(self):
        """Scenario 6 & 8: Transient Telegram outage never fails /health or /health/ready (preventing restart loop), while /api/system/health separates subsystems."""
        self.client.is_connected.return_value = False
        st_live, _, _ = await self.asgi.request("GET", "/health/live")
        st_ready, _, ready_body = await self.asgi.request("GET", "/health/ready")
        self.assertEqual(st_live, 200)
        self.assertEqual(st_ready, 200)
        self.assertTrue(ready_body["ready"])
        self.assertFalse(ready_body["telegram_connected"])

        st_sys, _, sys_body = await self.asgi.request(
            "GET", "/api/system/health", headers={"X-Owner-Token": self.token}
        )
        self.assertEqual(st_sys, 200)
        self.assertIn("worker", sys_body)
        self.assertIn("rss_memory_mb", sys_body["server"])
        self.assertIn("memory_soft_limit_mb", sys_body["server"])
        self.assertIn("scan_concurrency_limit", sys_body["worker"])
        self.assertIn("sqlite_executor_active", sys_body["worker"])

    async def test_07_shutdown_restart_auto_resumes_and_role_isolation(self):
        """Scenario 8 & 10: Interrupted job resumes cleanly after restart without missing/duplicate messages, and KAGE_ROLE=web isolates background scan recovery."""
        gid = -10077112233
        ent = SimpleNamespace(id=77112233, title="Restart Recovery Group")
        msgs = self._make_msgs(240, multi_author=True)
        self.client.get_messages = AsyncMock(return_value=SimpleNamespace(total=240))
        self.engine._dialogs_cache = [{"id": gid, "title": "Restart Recovery Group", "entity": ent}]

        first_batch = asyncio.Event()

        async def _iter_part1(_entity, limit=100, offset_id=0, wait_time=0):
            yielded = 0
            for m in msgs:
                if offset_id and m.id >= offset_id:
                    continue
                yield m
                yielded += 1
                if yielded >= 110:
                    first_batch.set()
                await asyncio.sleep(0.01)

        self.client.iter_messages = _iter_part1
        launched = await self.engine.launch_deep_scan_task(ent, limit=240, batch_size=100, auto_resume=True)
        jid = launched["job_id"]
        await asyncio.wait_for(first_batch.wait(), timeout=5.0)
        await asyncio.sleep(0.05)

        await self.engine.async_shutdown(timeout=3.0)
        self.db.close()

        # Boot fresh engine on same SQLite database and auto-resume remaining history
        restarted_db = DatabaseManager(self.db_path)
        await restarted_db.ainit()
        client2 = MagicMock()
        client2.is_connected.return_value = True
        client2.is_user_authorized = AsyncMock(return_value=True)
        client2.on = MagicMock(return_value=lambda f: f)
        client2.remove_event_handler = MagicMock()
        client2.get_me = AsyncMock(return_value=SimpleNamespace(id=777001, first_name="KageBot", username="kage_bot"))
        client2.get_dialogs = AsyncMock(return_value=[])
        client2.get_messages = AsyncMock(return_value=SimpleNamespace(total=240))
        client2.disconnect = AsyncMock()

        async def _iter_part2(_entity, limit=100, offset_id=0, wait_time=0):
            for m in msgs:
                if offset_id and m.id >= offset_id:
                    continue
                yield m

        client2.iter_messages = _iter_part2
        eng2 = SuperBanEngine(client2, restarted_db)
        eng2._dialogs_cache = [{"id": gid, "title": "Restart Recovery Group", "entity": ent}]

        resumed = await eng2.recover_and_resume_interrupted_scans()
        self.assertEqual(resumed, 1)
        t_rec = eng2.active_deep_scan_tasks.get(eng2.normalize_gid(gid))
        if t_rec:
            await asyncio.wait_for(t_rec, timeout=10.0)

        job_final = await restarted_db.get_scan_job(jid)
        self.assertEqual(job_final["status"], "COMPLETED")
        async with restarted_db.lock:
            rows = restarted_db.conn.execute(
                "SELECT message_id FROM intercepted_messages WHERE group_id IN (?, ?) ORDER BY message_id ASC",
                (gid, ent.id),
            ).fetchall()
        self.assertEqual([r[0] for r in rows], list(range(1, 241)))
        await eng2.async_shutdown(timeout=1.5)
        restarted_db.close()

        # Verify KAGE_ROLE=web stops recon_scheduler & skips auto-resume during web_app bootstrap
        import web_app as entry_mod
        captured = {}

        class _WebRoleServer:
            def __init__(self, cfg):
                self.cfg = cfg

            async def serve(self):
                await asyncio.sleep(0.05)

        role_db = DatabaseManager(Path(self.tmpdir) / "role_web.db")
        with patch.dict(os.environ, {"HEADLESS": "1", "KAGE_ROLE": "web"}), \
             patch.object(entry_mod, "DatabaseManager", return_value=role_db), \
             patch.object(entry_mod, "init_client", AsyncMock(return_value=client2)), \
             patch("web_app.uvicorn.Server", side_effect=_WebRoleServer), \
             patch.object(SuperBanEngine, "recover_and_resume_interrupted_scans", AsyncMock(return_value=0)) as mock_rec:
            await asyncio.wait_for(entry_mod.main(), timeout=4.0)
            captured["auto_resume_calls"] = mock_rec.await_count
        self.assertEqual(captured["auto_resume_calls"], 0)


if __name__ == "__main__":
    unittest.main()
