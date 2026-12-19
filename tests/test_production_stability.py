import asyncio
import gzip
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from core.config import Config
from core.db import DatabaseManager
from core.engine import SuperBanEngine
from tests.test_realtime_sync_e2e import _AsyncAsgiTester
from tests.test_security_hardening import InProcessAsgiClient
from web.app import create_app


class TestProductionStabilityAndResilience(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "stability_test.db"
        self.db = DatabaseManager(self.db_path)

        self.mock_client = MagicMock()
        self.mock_client.is_connected = MagicMock(return_value=True)
        self.mock_client.is_user_authorized = AsyncMock(return_value=True)
        self.mock_client.get_me = AsyncMock(return_value=MagicMock(id=999111, username="sensor_prod"))
        self.mock_client.on = MagicMock(return_value=lambda f: f)

        self.engine = SuperBanEngine(client=self.mock_client, db=self.db)
        self.app = create_app(self.engine)
        self.http_client = InProcessAsgiClient(self.app)
        self.ws_client = _AsyncAsgiTester(self.app)

    async def asyncTearDown(self):
        try:
            await self.engine.async_shutdown(timeout=2.0)
        except Exception:
            pass
        try:
            self.db.close()
        except Exception:
            pass
        self.temp_dir.cleanup()

    async def _issue_owner_token(self) -> str:
        Config.save_owner_pin("1704")
        res = await self.http_client.request("POST", "/api/owner/verify", json_data={"pin": "1704"})
        self.assertEqual(res.status, 200)
        return res.json()["token"]

    def test_01_render_and_docker_deployment_hardening(self):
        render_yaml = (PROJECT_ROOT / "render.yaml").read_text(encoding="utf-8")
        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        reqs = (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
        web_app_py = (PROJECT_ROOT / "web_app.py").read_text(encoding="utf-8")

        self.assertIn("healthCheckPath: /health", render_yaml)
        self.assertIn("PIP_NO_CACHE_DIR=1", dockerfile)
        self.assertIn("HEALTHCHECK", dockerfile)

        for line in [l.strip() for l in reqs.splitlines() if l.strip() and not l.strip().startswith("#")]:
            self.assertIn("<", line, f"Dependency '{line}' missing upper bound")

        self.assertIn("_async_telegram_bootstrap", web_app_py)
        self.assertIn("timeout_graceful_shutdown=20", web_app_py)
        self.assertIn("entity_cache_limit=_ENTITY_CACHE_LIMIT", web_app_py)
        self.assertIn("async_shutdown", web_app_py)

    async def test_02_liveness_readiness_and_system_observability(self):
        h = await self.http_client.request("GET", "/health")
        self.assertEqual(h.status, 200)
        self.assertEqual(h.text, "OK")

        live = await self.http_client.request("GET", "/health/live")
        self.assertEqual(live.status, 200)
        self.assertEqual(live.json()["status"], "alive")

        ready = await self.http_client.request("GET", "/ready")
        self.assertEqual(ready.status, 200)
        self.assertTrue(ready.json()["ready"])
        self.assertEqual(ready.json()["database"], "ok")

        tok = await self._issue_owner_token()
        sys_h = await self.http_client.request("GET", "/api/system/health", headers={"X-Owner-Token": tok})
        self.assertEqual(sys_h.status, 200)
        payload = sys_h.json()
        self.assertIn("server", payload)
        self.assertIn("database", payload)
        self.assertIn("realtime", payload)
        self.assertIn("background_jobs", payload)
        self.assertTrue(payload["database"]["healthy"])
        self.assertGreaterEqual(payload["server"]["uptime_sec"], 0.0)
        self.assertGreater(payload["server"]["requests_total"], 0)

        self.db.close()
        ready_down = await self.http_client.request("GET", "/health/ready")
        self.assertEqual(ready_down.status, 503)
        self.assertFalse(ready_down.json()["ready"])
        live_still = await self.http_client.request("GET", "/health/live")
        self.assertEqual(live_still.status, 200)

    async def test_03_database_pragmas_concurrency_backup_and_recovery(self):
        async with self.db.lock:
            self.db.cursor.execute("PRAGMA journal_mode;")
            self.assertEqual(self.db.cursor.fetchone()[0].lower(), "wal")
            self.db.cursor.execute("PRAGMA cache_size;")
            self.assertEqual(self.db.cursor.fetchone()[0], -16000)

        async def _write_msg(idx: int):
            await self.db.save_intercepted_message(
                group_id=-100424242,
                group_title="Stress Group",
                message_id=1000 + idx,
                user_id=5000 + (idx % 10),
                full_name=f"User {idx % 10}",
                username=f"user_{idx % 10}",
                text=f"Concurrent message #{idx}",
                origin="TELEGRAM_INBOUND",
            )

        await asyncio.gather(*[_write_msg(i) for i in range(80)])
        health = await self.db.check_health()
        self.assertTrue(health["healthy"])
        self.assertEqual(health["failed_transactions"], 0)

        playable_mp3 = Path(self.temp_dir.name) / "rec_playable.mp3"
        playable_mp3.write_bytes(b"\xff\xfb\x90\x00" + b"\x01" * 1024)
        async with self.db.lock:
            self.db.cursor.execute(
                """INSERT INTO vc_recordings (id, group_id, state, file_path)
                   VALUES ('rec_crash_playable', -1001, 'UPLOADING', ?)""",
                (str(playable_mp3),),
            )
            self.db.cursor.execute(
                """INSERT INTO vc_recordings (id, group_id, state, file_path)
                   VALUES ('rec_crash_empty', -1001, 'RECORDING', '/tmp/does_not_exist_rec.mp3')"""
            )
            self.db.conn.commit()
        self.db.close()

        restarted_db = DatabaseManager(self.db_path)
        rec_p = await restarted_db.get_vc_recording("rec_crash_playable")
        rec_e = await restarted_db.get_vc_recording("rec_crash_empty")
        self.assertEqual(rec_p["state"], "FAILED")
        self.assertIn("Retry Upload", rec_p["error_message"])
        self.assertEqual(rec_e["state"], "FAILED")

        backup_path = Path(self.temp_dir.name) / "backups" / "verified_backup.db"
        bkp_res = await restarted_db.create_safe_backup(backup_path)
        self.assertTrue(bkp_res["success"])
        self.assertTrue(backup_path.exists())
        bkp_conn = sqlite3.connect(str(backup_path))
        try:
            ic = bkp_conn.execute("PRAGMA integrity_check;").fetchone()
            self.assertEqual(ic[0], "ok")
            cnt = bkp_conn.execute("SELECT COUNT(*) FROM intercepted_messages WHERE group_id = -100424242").fetchone()[0]
            self.assertEqual(cnt, 80)
        finally:
            bkp_conn.close()
            restarted_db.close()

    async def test_04_memory_cache_bounds_and_gzip_streaming_safety(self):
        sentinel = self.engine.sentinel
        for i in range(3200):
            sentinel._sender_cache[i] = {"full_name": f"User {i}"}
            sentinel._trim_cache(sentinel._sender_cache, 2500, 300)
        self.assertLessEqual(len(sentinel._sender_cache), 2500)

        for g in range(500):
            sentinel._chat_title_cache[g] = f"Chat {g}"
            sentinel._trim_cache(sentinel._chat_title_cache, 400, 50)
        self.assertLessEqual(len(sentinel._chat_title_cache), 400)

        tok = await self._issue_owner_token()
        self.engine.get_group_entity = AsyncMock(side_effect=lambda gid: MagicMock(id=gid, title=f"Grp {gid}"))
        self.engine.inspect_group_members = AsyncMock(return_value=[{"id": 1, "username": "u1"}])
        for gid in range(1, 13):
            res = await self.http_client.request(
                "POST",
                "/api/scan",
                headers={"X-Owner-Token": tok},
                json_data={"group_id": gid, "limit": 50},
            )
            self.assertEqual(res.status, 200)

        # Verify large HTML/JSON uses GZip cleanly
        big_html_res = await self.http_client.request("GET", "/", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(big_html_res.status, 200)
        self.assertEqual(big_html_res.headers.get("content-encoding"), "gzip")
        decompressed = gzip.decompress(big_html_res.body).decode("utf-8")
        self.assertIn("KAGE - SuperBan OS", decompressed)

    async def test_05_asgi_lifespan_graceful_shutdown_closes_ws_and_cancels_tasks(self):
        tok = await self._issue_owner_token()
        cancelled = []

        async def _dummy_job():
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

        life_in = asyncio.Queue()
        life_out = asyncio.Queue()
        await life_in.put({"type": "lifespan.startup"})
        life_task = asyncio.create_task(
            self.app({"type": "lifespan", "asgi": {"version": "3.0"}}, life_in.get, life_out.put)
        )
        startup_evt = await asyncio.wait_for(life_out.get(), timeout=2.0)
        self.assertEqual(startup_evt["type"], "lifespan.startup.complete")

        task = asyncio.create_task(_dummy_job())
        self.engine.active_siphon_tasks["siphon_shutdown_test"] = task
        await asyncio.sleep(0)

        first, ws_in, ws_out, ws_task = await self.ws_client.open_ws(f"/ws?token={tok}")
        self.assertEqual(first["type"], "websocket.accept")
        init_pkt = await asyncio.wait_for(ws_out.get(), timeout=2.0)
        self.assertEqual(init_pkt["type"], "websocket.send")

        await life_in.put({"type": "lifespan.shutdown"})
        shutdown_evt = await asyncio.wait_for(life_out.get(), timeout=3.0)
        self.assertEqual(shutdown_evt["type"], "lifespan.shutdown.complete")
        await life_task

        self.assertTrue(cancelled, "Active background siphon task must cancel cleanly during lifespan shutdown")
        self.assertTrue(getattr(self.db, "_closed", False), "DatabaseManager must flush WAL and close inside lifespan shutdown")

        # WebSocket should receive close frame (code 1001 Server restarting)
        ws_close_pkt = await asyncio.wait_for(ws_out.get(), timeout=2.0)
        self.assertEqual(ws_close_pkt["type"], "websocket.close")
        self.assertEqual(ws_close_pkt.get("code"), 1001)

        await ws_in.put({"type": "websocket.disconnect", "code": 1001})
        try:
            await asyncio.wait_for(ws_task, timeout=1.0)
        except Exception:
            ws_task.cancel()

    def test_06_frontend_stability_error_boundaries_and_backoff(self):
        html = (PROJECT_ROOT / "web" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("archfiend", html)
        self.assertNotIn("1704", html)
        self.assertIn("Optional 3D Sanctuary renderer disabled:", html)
        self.assertIn("Chart.js CDN unavailable", html)
        self.assertIn("function scheduleWsReconnect", html)
        self.assertIn("wsReconnectTimer", html)
        self.assertIn("if (document.hidden) return;", html)
        self.assertIn("function updateServiceConnectivityUI", html)
        self.assertIn("KAGE runtime boundary caught error:", html)
        self.assertIn("KAGE promise boundary caught rejection:", html)
        self.assertIn("if (!isOwnerVerified) return;\n    if (document.hidden) return;", html)
        self.assertIn("function isValidGroupIdVal", html)
        self.assertIn("function formatApiDetail", html)

    async def test_07_fast_app_bind_despite_slow_telegram_init(self):
        """Verify FastAPI/uvicorn server bootstrap starts serving /health without waiting for slow MTProto handshake."""
        import web_app as entry_mod
        from unittest.mock import patch

        slow_init_started = asyncio.Event()
        slow_init_release = asyncio.Event()

        async def _slow_init_client():
            slow_init_started.set()
            await slow_init_release.wait()
            c = MagicMock()
            c.is_connected.return_value = False
            c.is_user_authorized = AsyncMock(return_value=False)
            c.disconnect = AsyncMock()
            return c

        served_ok = {}

        class _FakeServer:
            def __init__(self, cfg):
                self.cfg = cfg

            async def serve(self):
                # Wait briefly so background bootstrap starts, then confirm /health serves immediately while init_client is still blocked!
                await asyncio.wait_for(slow_init_started.wait(), timeout=2.0)
                client = InProcessAsgiClient(self.cfg.app)
                h = await client.request("GET", "/health")
                ready = await client.request("GET", "/ready")
                served_ok["health"] = h.status
                served_ok["ready"] = ready.status
                served_ok["timeout_graceful_shutdown"] = self.cfg.timeout_graceful_shutdown
                slow_init_release.set()

        temp_db = DatabaseManager(Path(self.temp_dir.name) / "fastbind.db")
        with patch.dict(os.environ, {"HEADLESS": "1"}), \
             patch.object(entry_mod, "DatabaseManager", return_value=temp_db), \
             patch.object(entry_mod, "init_client", side_effect=_slow_init_client), \
             patch("web_app.uvicorn.Server", side_effect=_FakeServer):
            await asyncio.wait_for(entry_mod.main(), timeout=3.0)

        self.assertEqual(served_ok.get("health"), 200)
        self.assertEqual(served_ok.get("ready"), 200)
        self.assertEqual(served_ok.get("timeout_graceful_shutdown"), 20)


if __name__ == "__main__":
    unittest.main()
