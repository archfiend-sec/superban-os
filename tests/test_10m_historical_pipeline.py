import asyncio
import json
import ssl
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from telethon.errors import FloodWaitError
from telethon.tl.types import Channel

from core.db import DatabaseManager
from core.engine import SuperBanEngine
from core.pg_adapter import (
    PG_SCHEMA_STATEMENTS,
    coerce_pg_param_by_type,
    is_postgres_url,
    parse_pg_dsn_and_ssl,
    translate_sqlite_to_pg,
)
from web.app import OPERATOR_SESSIONS, create_app


class _AsgiResponse:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class _InProcessAsgiClient:
    def __init__(self, app):
        self.app = app

    async def request(self, method, path, headers=None, json_data=None):
        req_headers = {"host": "testserver"}
        for k, v in (headers or {}).items():
            req_headers[k.lower()] = v
        body = b""
        if json_data is not None:
            body = json.dumps(json_data).encode("utf-8")
            req_headers["content-type"] = "application/json"
            req_headers["content-length"] = str(len(body))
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
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 80),
            "scheme": "http",
        }
        res_status = None
        res_headers = {}
        res_body = []

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(msg):
            nonlocal res_status
            if msg["type"] == "http.response.start":
                res_status = msg["status"]
                for k, v in msg.get("headers", []):
                    res_headers[k.decode("latin1").lower()] = v.decode("latin1")
            elif msg["type"] == "http.response.body":
                res_body.append(msg.get("body", b""))

        await self.app(scope, receive, send)
        return _AsgiResponse(res_status, res_headers, b"".join(res_body))


class FakePgParamType:
    def __init__(self, name: str):
        self.name = name


class FakePreparedStmt:
    def __init__(self, param_names, status_tag="INSERT 0 1"):
        self._params = [FakePgParamType(n) for n in param_names]
        self._status = status_tag

    def get_parameters(self):
        return self._params

    def get_statusmsg(self):
        return self._status

    async def fetch(self, *args):
        return []

    async def fetchval(self, *args):
        return 42

    async def fetchrow(self, *args):
        return None


class FakePgConnection:
    def __init__(self, executed_log):
        self.executed_log = executed_log

    class _Tx:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    def transaction(self):
        return self._Tx()

    async def execute(self, sql, *args):
        self.executed_log.append(("execute", sql, args))
        return "INSERT 0 1"

    async def executemany(self, sql, rows):
        self.executed_log.append(("executemany", sql, len(rows)))

    async def prepare(self, sql):
        self.executed_log.append(("prepare", sql))
        n_params = sql.count("$")
        if "SELECT pg_database_size" in sql:
            return FakePreparedStmt([], "SELECT 1")
        if "scan_jobs" in sql and "INSERT INTO" in sql:
            names = [
                "text", "text", "int8", "text", "int8", "int4", "text", "text",
                "timestamp", "timestamp", "timestamp", "timestamp", "text", "int8", "text",
            ]
            return FakePreparedStmt(names[:n_params], "INSERT 0 1")
        return FakePreparedStmt(["text"] * n_params, "UPDATE 1")

    async def fetchval(self, sql, *args):
        self.executed_log.append(("fetchval", sql, len(args)))
        if "SELECT pg_database_size" in sql:
            return 10 * 1024 * 1024
        if "UNNEST" in sql:
            return len(args[0]) if args else 0
        return 1

    async def fetchrow(self, sql, *args):
        self.executed_log.append(("fetchrow", sql, args))
        if "SELECT 1" in sql:
            return (1,)
        if "COUNT(*)" in sql:
            return (5,)
        return None

    async def fetch(self, sql, *args):
        self.executed_log.append(("fetch", sql, args))
        return []


class FakePgPool:
    def __init__(self):
        self.log = []

    class _Acquire:
        def __init__(self, log):
            self.conn = FakePgConnection(log)

        async def __aenter__(self):
            return self.conn

        async def __aexit__(self, exc_type, exc, tb):
            return False

    def acquire(self):
        return self._Acquire(self.log)

    async def close(self):
        self.log.append(("pool_close",))


class Test10MHistoricalPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_10m.db"
        self.db = DatabaseManager(self.db_path)

    def tearDown(self):
        try:
            self.db.close()
        except Exception:
            pass
        self.tmp_dir.cleanup()

    def test_01_pg_adapter_dsn_ssl_and_schema_integrity(self):
        self.assertTrue(is_postgres_url("postgres://u:p@host/db"))
        self.assertTrue(is_postgres_url("postgresql://u:p@host/db"))
        self.assertFalse(is_postgres_url("sqlite:///foo.db"))
        self.assertFalse(is_postgres_url(""))

        dsn, ssl_opt = parse_pg_dsn_and_ssl("postgres://user:pass@pg.render.com:5432/kage?sslmode=require")
        self.assertTrue(dsn.startswith("postgresql://"))
        self.assertNotIn("sslmode=", dsn)
        self.assertIsInstance(ssl_opt, ssl.SSLContext)

        full_ddl = "\n".join(PG_SCHEMA_STATEMENTS)
        self.assertIn("group_id BIGINT", full_ddl)
        self.assertIn("message_id BIGINT", full_ddl)
        self.assertIn("user_id BIGINT", full_ddl)
        self.assertIn("cursor_offset_id BIGINT", full_ddl)
        self.assertIn("historical_group_cursors", full_ddl)
        self.assertIn("scan_job_failures", full_ddl)
        self.assertNotIn("idx_intercepted_grp_msg", full_ddl)
        self.assertIn("idx_intercepted_deleted", full_ddl)

        cur = self.db.conn.cursor()
        idx_names = {r[1] for r in cur.execute("PRAGMA index_list('intercepted_messages')").fetchall()}
        self.assertNotIn("idx_intercepted_grp_msg", idx_names)
        self.assertIn("idx_intercepted_deleted", idx_names)

    def test_02_pg_adapter_sql_translation_and_coercion(self):
        sql = "INSERT OR IGNORE INTO foo (a, b, c) VALUES (?, 'why?', ?)"
        pg_sql = translate_sqlite_to_pg(sql)
        self.assertIn("$1", pg_sql)
        self.assertIn("$2", pg_sql)
        self.assertIn("'why?'", pg_sql)
        self.assertIn("ON CONFLICT DO NOTHING", pg_sql)
        self.assertNotIn("INSERT OR IGNORE", pg_sql)

        subq = translate_sqlite_to_pg("SELECT COUNT(*) FROM (SELECT id FROM t WHERE x = ?)")
        self.assertIn("AS _subq", subq)
        self.assertIn("$1", subq)

        dt = coerce_pg_param_by_type("2026-12-15T10:30:00Z", "timestamp")
        self.assertIsInstance(dt, datetime)
        self.assertIsNone(dt.tzinfo)
        self.assertEqual(coerce_pg_param_by_type("-1001234567890", "bigint"), -1001234567890)
        self.assertEqual(coerce_pg_param_by_type(True, "smallint"), 1)

    def test_03_dual_backend_database_manager_postgres_double(self):
        fake_pool = FakePgPool()
        fake_asyncpg = SimpleNamespace(create_pool=AsyncMock(return_value=fake_pool))

        async def _run():
            with patch("core.pg_adapter.asyncpg", fake_asyncpg):
                pg_db = DatabaseManager(database_url="postgres://kage:secret@db.internal:5432/kagedb?sslmode=require")
                self.assertEqual(pg_db.backend, "postgres")
                await pg_db.ainit()
                ins = await pg_db.batch_save_intercepted_messages([
                    {
                        "group_id": -1001890044567,
                        "group_title": "PG Test Room",
                        "message_id": 100 + i,
                        "user_id": 500 + i,
                        "full_name": f"Op {i}",
                        "username": f"op_{i}",
                        "text": f"Payload {i}",
                        "date_sent": datetime.now(timezone.utc),
                    }
                    for i in range(5)
                ])
                self.assertEqual(ins, 5)
                await pg_db.create_scan_job("job_pg_1", "10m_historical", -1001890044567, "PG Test Room", 10000000)
                counts = await pg_db.get_sentinel_db_counts()
                self.assertEqual(counts, (5, 5, 5))
                health = await pg_db.check_health()
                self.assertTrue(health["healthy"])
                self.assertEqual(health["backend"], "postgres")
                await pg_db.aclose()
                self.assertTrue(any(item[0] == "pool_close" for item in fake_pool.log))

        asyncio.run(_run())

    def _make_fake_msgs(self, count: int, start_id: int = 1):
        base_dt = datetime(2026, 12, 1, 12, 0, 0)
        msgs = []
        for offset in range(count):
            mid = start_id + count - 1 - offset
            uid = 1000 + (mid % 12)
            sender = SimpleNamespace(
                id=uid,
                first_name="User",
                last_name=f"{uid}",
                username=f"user_{uid}",
                bot=(uid == 1011),
                verified=(uid == 1000),
                premium=(uid in (1000, 1001)),
                photo=True,
                deleted=False,
                scam=False,
                fake=False,
            )
            msg = SimpleNamespace(
                id=mid,
                sender_id=uid,
                sender=sender,
                raw_text=f"Intel report message #{mid}",
                message=f"Intel report message #{mid}",
                text=f"Intel report message #{mid}",
                media=object() if (mid % 4 == 0) else None,
                reactions=SimpleNamespace(results=[SimpleNamespace(count=2)]) if (mid % 5 == 0) else None,
                reply_to=SimpleNamespace(reply_to_msg_id=max(1, mid - 1)) if (mid > 1 and mid % 3 == 0) else None,
                entities=None,
                date=base_dt - timedelta(seconds=offset * 10),
                out=False,
            )
            msgs.append(msg)
        return msgs

    def test_04_stage_separation_and_10m_limit_support(self):
        async def _run():
            mock_client = MagicMock()
            mock_client.is_connected.return_value = True
            mock_client.is_user_authorized = AsyncMock(return_value=True)
            all_msgs = self._make_fake_msgs(250, start_id=1)
            mock_client.get_messages = AsyncMock(return_value=SimpleNamespace(total=250))

            async def _iter(entity, limit=100, offset_id=0, wait_time=0):
                yielded = 0
                for m in all_msgs:
                    if offset_id and m.id >= offset_id:
                        continue
                    yield m
                    yielded += 1
                    if yielded >= limit:
                        break

            mock_client.iter_messages = _iter
            engine = SuperBanEngine(mock_client, self.db)
            group = SimpleNamespace(id=-100999888777, title="Mega 10M Test")

            summary = await engine.deep_scan_group_messages(group, limit=500000, batch_size=100)
            self.assertEqual(summary["status"], "COMPLETED")
            self.assertEqual(summary["job_type"], "500k_archive")
            self.assertEqual(summary["target_limit"], 500000)
            self.assertEqual(summary["total_available"], 250)
            self.assertTrue(summary["target_known"])
            self.assertEqual(summary["retrieved_count"], 250)
            self.assertEqual(summary["persisted_count"], 250)
            self.assertEqual(summary["analysed_count"], 250)
            self.assertEqual(summary["pending_analysis_count"], 0)
            self.assertEqual(summary["unique_members"], 12)

            job = await self.db.get_scan_job(summary["job_id"])
            self.assertEqual(job["status"], "COMPLETED")
            self.assertEqual(job["cursor_offset_id"], 1)
            self.assertEqual(job["analysed_count"], 250)

            cur = await self.db.get_historical_group_cursor(999888777)
            self.assertIsNotNone(cur)
            self.assertEqual(cur["cursor_offset_id"], 1)
            self.assertEqual(cur["highest_msg_id"], 250)
            self.assertEqual(cur["lowest_msg_id"], 1)

        asyncio.run(_run())

    def test_05_pause_and_resume_zero_duplicates_zero_gaps(self):
        async def _run():
            mock_client = MagicMock()
            mock_client.is_connected.return_value = True
            mock_client.is_user_authorized = AsyncMock(return_value=True)
            all_msgs = self._make_fake_msgs(500, start_id=1)
            mock_client.get_messages = AsyncMock(return_value=SimpleNamespace(total=500))
            seen_offsets = []

            engine = SuperBanEngine(mock_client, self.db)
            group = SimpleNamespace(id=-100444555666, title="Pause Resume Room")
            mock_client.get_entity = AsyncMock(return_value=group)

            async def _iter(entity, limit=100, offset_id=0, wait_time=0):
                seen_offsets.append(offset_id)
                yielded = 0
                for m in all_msgs:
                    if offset_id and m.id >= offset_id:
                        continue
                    yield m
                    yielded += 1
                    if offset_id == 0 and yielded == 210:
                        await engine.pause_deep_scan(-100444555666)
                    if yielded >= limit:
                        break

            mock_client.iter_messages = _iter
            first_run = await engine.deep_scan_group_messages(group, limit=500, batch_size=100)
            self.assertEqual(first_run["status"], "PAUSED")
            self.assertGreater(first_run["persisted_count"], 0)
            paused_cursor = first_run["cursor_offset_id"]
            self.assertGreater(paused_cursor, 1)

            resumed_run = await engine.resume_deep_scan(-100444555666, job_id=first_run["job_id"])
            self.assertEqual(resumed_run["status"], "COMPLETED")
            self.assertEqual(seen_offsets[0], 0)
            self.assertEqual(seen_offsets[1], paused_cursor)
            self.assertEqual(resumed_run["retrieved_count"], 500)
            self.assertEqual(resumed_run["persisted_count"], 500)
            self.assertEqual(resumed_run["analysed_count"], 500)

            rows = self.db.conn.execute(
                "SELECT message_id FROM intercepted_messages ORDER BY message_id ASC"
            ).fetchall()
            self.assertEqual([r[0] for r in rows], list(range(1, 501)))

        asyncio.run(_run())

    def test_06_floodwait_and_crash_restart_recovery(self):
        async def _run():
            mock_client = MagicMock()
            mock_client.is_connected.return_value = True
            mock_client.is_user_authorized = AsyncMock(return_value=True)
            all_msgs = self._make_fake_msgs(300, start_id=1)
            mock_client.get_messages = AsyncMock(return_value=SimpleNamespace(total=300))
            attempts = {"n": 0}

            async def _iter_flood(entity, limit=100, offset_id=0, wait_time=0):
                attempts["n"] += 1
                yielded = 0
                for m in all_msgs:
                    if offset_id and m.id >= offset_id:
                        continue
                    yield m
                    yielded += 1
                    if attempts["n"] == 1 and yielded == 120:
                        raise FloodWaitError(request=None, capture=1)
                    if yielded >= limit:
                        break

            mock_client.iter_messages = _iter_flood
            engine = SuperBanEngine(mock_client, self.db)
            group = SimpleNamespace(id=-100777111222, title="FloodWait Test Room")

            with patch("core.engine.asyncio.sleep", new=AsyncMock(return_value=None)):
                summary = await engine.deep_scan_group_messages(group, limit=300, batch_size=100)

            self.assertEqual(summary["status"], "COMPLETED")
            self.assertGreaterEqual(attempts["n"], 2)
            self.assertEqual(summary["persisted_count"], 300)
            self.assertEqual(summary["analysed_count"], 300)
            rows = self.db.conn.execute(
                "SELECT message_id FROM intercepted_messages ORDER BY message_id ASC"
            ).fetchall()
            self.assertEqual([r[0] for r in rows], list(range(1, 301)))

            # Also verify simulated server restart recovery & cursor preservation
            crashed_job = await self.db.create_scan_job("job_crash_1", "100k_reputation", -100777111222, "Crash Room", 500)
            await self.db.update_scan_job_progress("job_crash_1", status="PROCESSING", retrieved_count=100, persisted_count=100, cursor_offset_id=201)
            restarted_db = DatabaseManager(self.db_path)
            recovered = await restarted_db.get_scan_job("job_crash_1")
            self.assertEqual(recovered["status"], "FAILED")
            self.assertEqual(recovered["cursor_offset_id"], 201)
            resumable = await restarted_db.get_resumable_scan_job_for_target(-100777111222)
            self.assertIsNotNone(resumable)
            self.assertEqual(resumable["job_id"], "job_crash_1")
            restarted_db.close()

        asyncio.run(_run())

    def test_07_canonical_channel_storage_deduplicates_with_sentinel(self):
        async def _run():
            await self.db.batch_save_intercepted_messages([{
                "group_id": -1001890044567,
                "group_title": "Live + Historical Channel",
                "message_id": 500,
                "user_id": 42,
                "full_name": "Live User",
                "username": "liveu",
                "text": "Live message 500",
                "date_sent": datetime.now(timezone.utc),
                "event_type": "message",
            }])

            chan = Channel(
                id=1890044567,
                title="Live + Historical Channel",
                photo=MagicMock(),
                date=datetime.now(timezone.utc),
            )
            mock_client = MagicMock()
            mock_client.is_connected.return_value = True
            mock_client.is_user_authorized = AsyncMock(return_value=True)
            mock_client.get_messages = AsyncMock(return_value=SimpleNamespace(total=2))
            fake_msgs = self._make_fake_msgs(2, start_id=499)

            async def _iter(entity, limit=100, offset_id=0, wait_time=0):
                for m in fake_msgs:
                    yield m

            mock_client.iter_messages = _iter
            engine = SuperBanEngine(mock_client, self.db)
            summary = await engine.deep_scan_group_messages(chan, limit=100, batch_size=100)
            self.assertEqual(summary["storage_group_id"], -1001890044567)
            self.assertEqual(summary["newly_inserted_count"], 1)

            cnt = self.db.conn.execute("SELECT COUNT(*) FROM intercepted_messages").fetchone()[0]
            self.assertEqual(cnt, 2)

        asyncio.run(_run())

    def test_08_api_10m_endpoints_pause_resume_history_cursors(self):
        mock_client = MagicMock()
        mock_client.is_connected.return_value = True
        mock_client.is_user_authorized = AsyncMock(return_value=True)
        group = SimpleNamespace(id=-100333222111, title="API 10M Group")

        engine = SuperBanEngine(mock_client, self.db)
        engine.get_group_entity = AsyncMock(return_value=group)
        engine.deep_scan_group_messages = AsyncMock(return_value={"status": "COMPLETED", "job_id": "job_mock"})

        app = create_app(engine)
        client = _InProcessAsgiClient(app)
        token = "test_10m_owner_token"
        OPERATOR_SESSIONS[token] = {"username": "archfiend000", "role": "owner", "expires": 9999999999.0}
        headers = {"Authorization": f"Bearer {token}"}

        async def _run():
            res_start = await client.request(
                "POST",
                "/api/messages/deep_scan",
                headers=headers,
                json_data={"group_id": -100333222111, "limit": 10000000},
            )
            self.assertEqual(res_start.status, 200)
            d = res_start.json()
            self.assertEqual(d["target_limit"], 10000000)
            await asyncio.sleep(0.05)

            res_sched = await client.request(
                "POST",
                "/api/recon/schedule",
                headers=headers,
                json_data={
                    "group_id": -100333222111,
                    "is_enabled": False,
                    "schedule_time": "04:00",
                    "timezone": "UTC",
                    "frequency": "daily",
                    "target_limit": 5000000,
                },
            )
            self.assertEqual(res_sched.status, 200)
            self.assertEqual(res_sched.json()["schedule"]["target_limit"], 5000000)

            res_pause = await client.request(
                "POST",
                "/api/messages/deep_scan/pause",
                headers=headers,
                json_data={"group_id": -100333222111},
            )
            self.assertEqual(res_pause.status, 200)
            self.assertTrue(res_pause.json()["paused"])

            res_hist = await client.request("GET", "/api/messages/deep_scan/history", headers=headers)
            self.assertEqual(res_hist.status, 200)
            self.assertIn("jobs", res_hist.json())

            res_cur = await client.request("GET", "/api/messages/deep_scan/cursors", headers=headers)
            self.assertEqual(res_cur.status, 200)
            self.assertIn("cursors", res_cur.json())

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
