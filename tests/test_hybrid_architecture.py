import asyncio
import json
import os
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.db import DatabaseManager
from core.engine import SuperBanEngine
from core.hybrid import (
    RENDER_SAFE_SCAN_LIMIT,
    choose_execution_target,
    is_job_heavy,
    validate_replay_headers,
)
from web.app import OPERATOR_SESSIONS, create_app
from worker.mac_worker import get_system_resources


class _AsgiResp:
    def __init__(self, status: int, headers: dict, body: bytes):
        self.status_code = status
        self.headers = headers
        self.body = body

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class _InProcessClient:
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
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": [(k.encode("latin1"), v.encode("latin1")) for k, v in req_headers.items()],
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 80),
            "scheme": "http",
        }
        status = 500
        resp_headers = {}
        chunks = []

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(msg):
            nonlocal status
            if msg["type"] == "http.response.start":
                status = msg["status"]
                for k, v in msg.get("headers", []):
                    resp_headers[k.decode("latin1").lower()] = v.decode("latin1")
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await self.app(scope, receive, send)
        return _AsgiResp(status, resp_headers, b"".join(chunks))


class TestHybridArchitecture(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hybrid_test.db")
        self.db = DatabaseManager(db_path=self.db_path)
        self.mock_client = MagicMock()
        self.mock_client.is_connected.return_value = True
        self.mock_engine = MagicMock(spec=SuperBanEngine)
        self.mock_engine.client = self.mock_client
        self.mock_engine.db = self.db
        self.mock_engine.process_role = "web"
        self.mock_engine.active_deep_scans = {}
        self.mock_engine.get_process_rss_mb.return_value = 140.0
        self.mock_engine.get_memory_soft_limit_mb.return_value = 360.0
        self.mock_engine.register_listener = MagicMock()
        self.mock_engine.sentinel = MagicMock()
        self.mock_engine.sentinel.register_callback = MagicMock()
        self.app = create_app(self.mock_engine)
        self.client = _InProcessClient(self.app)

        self.owner_tok = f"hyb_owner_{secrets.token_hex(8)}"
        self.op_tok = f"hyb_op_{secrets.token_hex(8)}"
        OPERATOR_SESSIONS[self.owner_tok] = {"username": "owner", "role": "owner", "expires": time.time() + 3600}
        OPERATOR_SESSIONS[self.op_tok] = {"username": "op", "role": "operator", "expires": time.time() + 3600}
        self.owner_h = {"X-Owner-Token": self.owner_tok}
        self.op_h = {"X-Owner-Token": self.op_tok}

    def tearDown(self):
        OPERATOR_SESSIONS.pop(self.owner_tok, None)
        OPERATOR_SESSIONS.pop(self.op_tok, None)
        self.db.close()
        self.tmp.cleanup()

    def _worker_headers(self, worker_id: str, token: str, nonce: str = None, ts: float = None):
        return {
            "Authorization": f"Bearer {token}",
            "X-Worker-ID": worker_id,
            "X-Worker-Timestamp": f"{ts if ts is not None else time.time():.3f}",
            "X-Worker-Nonce": nonce or secrets.token_hex(10),
        }

    def test_routing_rules_never_fallback_heavy_jobs_to_render(self):
        self.assertTrue(is_job_heavy("HISTORICAL_SCAN", {"limit": 10_000_000}))
        self.assertTrue(is_job_heavy("EXPORT_LARGE", {}))
        self.assertFalse(is_job_heavy("HEALTH_PROBE", {}))
        self.assertFalse(is_job_heavy("HISTORICAL_SCAN", {"limit": RENDER_SAFE_SCAN_LIMIT}))

        # Mac offline + 10M scan in AUTO -> WAITING_FOR_WORKER (mac_mini)
        d1 = choose_execution_target("HISTORICAL_SCAN", "AUTO", {"limit": 10_000_000}, workers=[])
        self.assertFalse(d1["rejected"])
        self.assertEqual(d1["target_role"], "mac_mini")
        self.assertEqual(d1["initial_status"], "WAITING_FOR_WORKER")

        # 10M scan forced to RENDER -> rejected
        d2 = choose_execution_target("HISTORICAL_SCAN", "RENDER", {"limit": 10_000_000}, workers=[])
        self.assertTrue(d2["rejected"])

        # Light job in AUTO with no Mac -> RENDER
        d3 = choose_execution_target("HEALTH_PROBE", "AUTO", {}, workers=[])
        self.assertEqual(d3["target_role"], "render")
        self.assertEqual(d3["initial_status"], "QUEUED")

        # Light job in AUTO with idle Mac -> MAC_MINI
        d4 = choose_execution_target(
            "HEALTH_PROBE",
            "AUTO",
            {},
            workers=[{"role": "mac_mini", "status": "IDLE", "revoked": False, "avail_ram_mb": 4096}],
        )
        self.assertEqual(d4["target_role"], "mac_mini")

    async def test_enrollment_rbac_auth_replay_rotation_and_revocation(self):
        # Operator blocked from /api/hybrid/*
        r_op = await self.client.request("GET", "/api/hybrid/overview", headers=self.op_h)
        self.assertEqual(r_op.status_code, 403)

        # Enroll worker (owner only)
        r_en = await self.client.request(
            "POST", "/api/hybrid/workers/enroll", headers=self.owner_h, json_data={"name": "Mac mini Studio"}
        )
        self.assertEqual(r_en.status_code, 200)
        en = r_en.json()
        wid = en["worker"]["worker_id"]
        tok = en["worker_token"]
        self.assertTrue(tok.startswith("kagew_"))

        # DB must NOT store plaintext token
        stored = await self.db.get_hybrid_worker_with_hash(wid)
        self.assertNotEqual(stored["token_hash"], tok)

        # Owner token rejected on /api/worker/*
        r_bad = await self.client.request(
            "POST", "/api/worker/register", headers={"Authorization": f"Bearer {self.owner_tok}", "X-Worker-ID": wid}, json_data={}
        )
        self.assertEqual(r_bad.status_code, 401)

        # Incompatible worker version rejected with 426
        r_old = await self.client.request(
            "POST",
            "/api/worker/register",
            headers=self._worker_headers(wid, tok),
            json_data={"version": "0.1.0", "cpu_cores": 12, "total_ram_mb": 16384, "avail_ram_mb": 8192},
        )
        self.assertEqual(r_old.status_code, 426)

        # Valid registration succeeds
        fixed_nonce = secrets.token_hex(12)
        wh = self._worker_headers(wid, tok, nonce=fixed_nonce)
        r_reg = await self.client.request(
            "POST",
            "/api/worker/register",
            headers=wh,
            json_data={"version": "1.0.0", "platform": "Darwin-arm64", "cpu_cores": 12, "total_ram_mb": 16384, "avail_ram_mb": 8192},
        )
        self.assertEqual(r_reg.status_code, 200)
        self.assertEqual(r_reg.json()["worker"]["status"], "IDLE")

        # Replayed nonce rejected
        r_replay = await self.client.request("POST", "/api/worker/register", headers=wh, json_data={"version": "1.0.0"})
        self.assertEqual(r_replay.status_code, 401)

        # Rotate token -> old invalidated, new accepted
        r_rot = await self.client.request("POST", f"/api/hybrid/workers/{wid}/rotate_token", headers=self.owner_h)
        new_tok = r_rot.json()["worker_token"]
        r_old_tok = await self.client.request(
            "POST", "/api/worker/heartbeat", headers=self._worker_headers(wid, tok), json_data={"status": "IDLE"}
        )
        self.assertEqual(r_old_tok.status_code, 401)
        r_new_tok = await self.client.request(
            "POST", "/api/worker/heartbeat", headers=self._worker_headers(wid, new_tok), json_data={"status": "IDLE"}
        )
        self.assertEqual(r_new_tok.status_code, 200)

        # Revoke -> 403
        await self.client.request("POST", f"/api/hybrid/workers/{wid}/revoke", headers=self.owner_h)
        r_rev = await self.client.request(
            "POST", "/api/worker/heartbeat", headers=self._worker_headers(wid, new_tok), json_data={"status": "IDLE"}
        )
        self.assertEqual(r_rev.status_code, 403)

    async def test_offline_recovery_fencing_batch_ingest_and_deep_scan_guard(self):
        # 1. Submit 10M scan while Mac is offline on Render -> WAITING_FOR_WORKER (HTTP 202)
        with patch.dict(os.environ, {"RENDER": "true"}, clear=False):
            r_ds = await self.client.request(
                "POST",
                "/api/messages/deep_scan",
                headers=self.owner_h,
                json_data={"group_id": -100123456, "limit": 10_000_000},
            )
            self.assertEqual(r_ds.status_code, 202)
            self.assertEqual(r_ds.json()["hybrid_status"], "WAITING_FOR_WORKER")
            self.assertEqual(r_ds.json()["target_role"], "mac_mini")
            jid = r_ds.json()["job_id"]

            # Forcing RENDER mode for 10M rejected
            r_rej = await self.client.request(
                "POST",
                "/api/messages/deep_scan",
                headers=self.owner_h,
                json_data={"group_id": -100123456, "limit": 10_000_000, "execution_mode": "RENDER"},
            )
            self.assertEqual(r_rej.status_code, 409)

        # 2. Enroll & bring Mac online
        en = (await self.client.request("POST", "/api/hybrid/workers/enroll", headers=self.owner_h, json_data={"name": "Mac1"})).json()
        wid, tok = en["worker"]["worker_id"], en["worker_token"]
        await self.client.request(
            "POST",
            "/api/worker/register",
            headers=self._worker_headers(wid, tok),
            json_data={"version": "1.0.0", "cpu_cores": 12, "total_ram_mb": 16384, "avail_ram_mb": 8192},
        )

        # 3. Claim atomically (second claim returns None)
        c1 = (await self.client.request("POST", "/api/worker/jobs/claim", headers=self._worker_headers(wid, tok), json_data={})).json()["job"]
        self.assertIsNotNone(c1)
        self.assertEqual(c1["job_id"], jid)
        fence1 = c1["fencing_token"]
        self.assertEqual(fence1, 1)
        c2 = (await self.client.request("POST", "/api/worker/jobs/claim", headers=self._worker_headers(wid, tok), json_data={})).json()["job"]
        self.assertIsNone(c2)

        # 4. Ingest bounded message batch via API (idempotent!) & commit checkpoint
        batch = [
            {
                "group_id": -100123456,
                "group_title": "Test Hybrid",
                "message_id": 5000 + i,
                "user_id": 42,
                "full_name": "Tester",
                "username": "tester",
                "text": f"hybrid msg {i}",
                "origin": "MAC_MINI_WORKER",
            }
            for i in range(5)
        ]
        r_ing = await self.client.request(
            "POST",
            f"/api/worker/jobs/{jid}/messages",
            headers=self._worker_headers(wid, tok),
            json_data={"fencing_token": fence1, "messages": batch},
        )
        self.assertEqual(r_ing.status_code, 200)
        self.assertEqual(r_ing.json()["persisted"], 5)

        r_cp = await self.client.request(
            "POST",
            f"/api/worker/jobs/{jid}/checkpoint",
            headers=self._worker_headers(wid, tok),
            json_data={
                "fencing_token": fence1,
                "checkpoint": {"cursor_offset_id": 5000},
                "progress": {"percent": 0.05},
                "retrieved_count": 5,
                "persisted_count": 5,
                "analysed_count": 5,
            },
        )
        self.assertEqual(r_cp.status_code, 200)

        # 5. Simulate Mac power loss (expire heartbeat & job lease)
        async with self.db.lock:
            await self.db._db_execute(
                "UPDATE hybrid_workers SET lease_expires_at = ? WHERE worker_id = ?",
                (time.time() - 10.0, wid),
            )
            await self.db._db_execute(
                "UPDATE hybrid_jobs SET lease_expires_at = ? WHERE job_id = ?",
                (time.time() - 10.0, jid),
            )
        reap = await self.db.reap_stale_hybrid_workers()
        self.assertEqual(reap["workers_offlined"], 1)
        self.assertEqual(reap["jobs_recovery_pending"], 1)

        job_after = await self.db.get_hybrid_job(jid)
        self.assertEqual(job_after["status"], "RECOVERY_PENDING")
        self.assertEqual(job_after["checkpoint"]["cursor_offset_id"], 5000)

        # 6. Mac reconnects & reclaims -> fencing_token increments 1 -> 2
        await self.client.request(
            "POST",
            "/api/worker/register",
            headers=self._worker_headers(wid, tok),
            json_data={"version": "1.0.0", "cpu_cores": 12, "total_ram_mb": 16384, "avail_ram_mb": 8192},
        )
        reclaimed = (await self.client.request("POST", "/api/worker/jobs/claim", headers=self._worker_headers(wid, tok), json_data={})).json()["job"]
        self.assertEqual(reclaimed["fencing_token"], 2)
        self.assertEqual(reclaimed["checkpoint"]["cursor_offset_id"], 5000)

        # 7. Stale worker with fence=1 is strictly rejected (409)
        r_stale = await self.client.request(
            "POST",
            f"/api/worker/jobs/{jid}/checkpoint",
            headers=self._worker_headers(wid, tok),
            json_data={"fencing_token": 1, "checkpoint": {"cursor_offset_id": 1}},
        )
        self.assertEqual(r_stale.status_code, 409)

        # 8. Complete cleanly with fence=2
        r_done = await self.client.request(
            "POST",
            f"/api/worker/jobs/{jid}/complete",
            headers=self._worker_headers(wid, tok),
            json_data={"fencing_token": 2, "result": {"ok": True}, "retrieved_count": 5, "persisted_count": 5, "analysed_count": 5},
        )
        self.assertEqual(r_done.status_code, 200)
        self.assertEqual((await self.db.get_hybrid_job(jid))["status"], "COMPLETED")

    async def test_telegram_session_lease_single_owner(self):
        e1 = (await self.client.request("POST", "/api/hybrid/workers/enroll", headers=self.owner_h, json_data={"name": "MacA"})).json()
        e2 = (await self.client.request("POST", "/api/hybrid/workers/enroll", headers=self.owner_h, json_data={"name": "MacB"})).json()
        w1, t1 = e1["worker"]["worker_id"], e1["worker_token"]
        w2, t2 = e2["worker"]["worker_id"], e2["worker_token"]

        r1 = await self.client.request(
            "POST", "/api/worker/session_lease/acquire", headers=self._worker_headers(w1, t1), json_data={"session_key": "userbot_1", "ttl_sec": 60}
        )
        self.assertEqual(r1.status_code, 200)
        self.assertTrue(r1.json()["granted"])

        # Second node denied while lease active
        r2 = await self.client.request(
            "POST", "/api/worker/session_lease/acquire", headers=self._worker_headers(w2, t2), json_data={"session_key": "userbot_1", "ttl_sec": 60}
        )
        self.assertEqual(r2.status_code, 409)

        # Release -> second node acquires with incremented fence
        await self.client.request(
            "POST", "/api/worker/session_lease/release", headers=self._worker_headers(w1, t1), json_data={"session_key": "userbot_1"}
        )
        r3 = await self.client.request(
            "POST", "/api/worker/session_lease/acquire", headers=self._worker_headers(w2, t2), json_data={"session_key": "userbot_1", "ttl_sec": 60}
        )
        self.assertEqual(r3.status_code, 200)
        self.assertEqual(r3.json()["owner_worker_id"], w2)

    def test_mac_worker_real_system_resources(self):
        info = get_system_resources()
        self.assertGreaterEqual(info["cpu_cores"], 1)
        self.assertGreater(info["total_ram_mb"], 0)
        self.assertGreater(info["avail_ram_mb"], 0)

    def test_frontend_hybrid_panel_present(self):
        html = (Path(__file__).resolve().parent.parent / "web" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="hybrid-modal"', html)
        self.assertIn("openHybridModal()", html)
        self.assertIn("/api/hybrid/overview", html)
        self.assertNotIn("kagew_", html.split("One-Time Token")[0])


if __name__ == "__main__":
    unittest.main()
