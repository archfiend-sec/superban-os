import asyncio
import json
import os
import re
import sys
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from core.config import Config
from core.db import DatabaseManager
from core.engine import SuperBanEngine
from core.sentinel import SentinelShield
from tests.test_pentest_validation import InProcessAsgiClient
from web.app import create_app, OPERATOR_SESSIONS, OWNER_TOKENS


class TestFullHealthAuditFixes(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "audit_test.db"
        self.db = DatabaseManager(self.db_path)

        self.mock_client = MagicMock()
        self.mock_client.is_connected = MagicMock(return_value=True)
        self.mock_client.is_user_authorized = AsyncMock(return_value=True)
        self.mock_client.get_me = AsyncMock(return_value=MagicMock(id=999999, username="sensor_bot"))
        self.mock_client.on = MagicMock(return_value=lambda f: f)

        self.engine = SuperBanEngine(client=self.mock_client, db=self.db)
        self.app = create_app(self.engine)
        self.client = InProcessAsgiClient(self.app)

    async def asyncTearDown(self):
        try:
            self.db.conn.close()
        except Exception:
            pass
        self.temp_dir.cleanup()

    async def _issue_owner_token(self) -> str:
        Config.save_owner_pin("1704")
        res = await self.client.request("POST", "/api/owner/verify", json_data={"pin": "1704"})
        self.assertEqual(res.status, 200)
        tok = res.json()["token"]
        return tok

    async def test_01_db_indexes_polymorphic_ids_and_bounded_syndicate_query(self):
        async with self.db.lock:
            self.db.cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_intercepted_grp_date'"
            )
            self.assertIsNotNone(self.db.cursor.fetchone(), "Missing idx_intercepted_grp_date index")

            now = datetime(2026, 12, 5, 4, 0, 0, tzinfo=timezone.utc)
            self.db.cursor.execute(
                """
                INSERT INTO intercepted_messages
                (group_id, group_title, message_id, user_id, full_name, username, text, date_sent, ingestion_timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (-1001890777888, "Alpha Group", 101, 1111, "Alice", "alice", "=CMD() hello", now.isoformat(), "2026-12-05T05:00:00Z"),
            )
            self.db.cursor.execute(
                """
                INSERT INTO intercepted_messages
                (group_id, group_title, message_id, user_id, full_name, username, text, date_sent, ingestion_timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (-1001890777888, "Alpha Group", 102, 2222, "Bob", "bob", "co-occurring reply", (now + timedelta(seconds=15)).isoformat(), "2026-12-05T05:01:00Z"),
            )
            self.db.cursor.execute(
                """
                INSERT INTO intercepted_messages
                (group_id, group_title, message_id, user_id, full_name, username, text, is_deleted, original_text, date_sent)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (-1001890777888, "Alpha Group", 103, 3333, "=EVIL()", "@cmd", "=HYPERLINK(\"http://x\")", "+cmd", now.isoformat()),
            )
            self.db.cursor.execute(
                """
                INSERT INTO extracted_entities (group_id, group_title, message_id, sender_id, sender_name, entity_type, entity_value, context, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (1890777888, "Alpha Group", 104, 3333, "@bad", "phishing_url", "=2+2", "+context", "2026-12-05T05:02:00Z"),
            )
            self.db.cursor.execute(
                """
                INSERT INTO vc_talker_telemetry (group_id, call_id, user_id, full_name, username, total_spoke_sec, last_spoke_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (1890777888, "call_1", 1111, "Alice", "alice", 42.5, now.isoformat()),
            )
            self.db.conn.commit()

        latest = await self.db.get_latest_ingestion_timestamp()
        self.assertEqual(latest, "2026-12-05T05:01:00Z")

        # Polymorphic negative vs positive channel IDs (-1001890777888 vs 1890777888)
        lb = await self.db.get_vc_talker_leaderboard(-1001890777888)
        self.assertEqual(len(lb), 1)
        self.assertEqual(lb[0]["user_id"], 1111)

        ents = await self.db.get_extracted_entities(group_id=-1001890777888)
        self.assertEqual(ents["total"], 1)

        hits = await self.db.global_forensic_search("reply", group_id=1890777888)
        self.assertEqual(len(hits), 1)

        # Bounded syndicate detection still detects pairs
        rings = await self.db.detect_syndicate_rings(time_window_sec=60, min_cooccurrences=1)
        self.assertTrue(len(rings) >= 1)

    async def test_02_system_health_and_csv_sanitization_and_osint(self):
        tok = await self._issue_owner_token()
        headers = {"X-Owner-Token": tok}

        async with self.db.lock:
            self.db.cursor.execute(
                """
                INSERT INTO intercepted_messages
                (group_id, group_title, message_id, user_id, full_name, username, text, is_deleted, original_text, date_sent, ingestion_timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (-100555, "Test", 1, 901, "+evil_user", "@evil", "=SUM(A1:A2)", "-old", "2026-12-05T01:00:00Z", "2026-12-05T05:10:00Z"),
            )
            self.db.cursor.execute(
                """
                INSERT INTO extracted_entities (group_id, group_title, message_id, sender_id, sender_name, entity_type, entity_value, context, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (-100555, "=TestGrp", 2, 901, "@evil_sender", "ioc", "=cmd|' /C calc'!A0", "+formula", "2026-12-05T05:10:00Z"),
            )
            self.db.cursor.execute(
                """
                INSERT INTO group_member_reputation (group_id, user_id, username, full_name, message_count, reputation_score, reputation_tier)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (555, 901, "evil_rep", "Rep User", 125, 88, "TRUSTED VETERAN"),
            )
            self.db.conn.commit()

        health_res = await self.client.request("GET", "/api/system/health", headers=headers)
        self.assertEqual(health_res.status, 200)
        self.assertEqual(health_res.json()["last_sync"], "2026-12-05T05:10:00Z")

        ent_csv = await self.client.request("GET", "/api/export/entities", headers=headers)
        self.assertEqual(ent_csv.status, 200)
        self.assertIn("'=cmd|", ent_csv.text)
        self.assertIn("'@evil_sender", ent_csv.text)

        ghost_csv = await self.client.request("GET", "/api/export/ghost", headers=headers)
        self.assertEqual(ghost_csv.status, 200)
        self.assertIn("'=SUM(A1:A2)", ghost_csv.text)
        self.assertIn("'-old", ghost_csv.text)

        # OSINT fallback lookup without group_id uses thread-safe get_top_reputation_group_for_user
        self.mock_client.get_entity = AsyncMock(side_effect=Exception("Not cached"))
        osint_res = await self.client.request("GET", "/api/osint/user?user_id=901", headers=headers)
        self.assertEqual(osint_res.status, 200)
        self.assertIsNotNone(osint_res.json().get("group_reputation"))

    async def test_03_rbac_qr_and_media_path_traversal_protection(self):
        # Owner token vs non-owner operator token
        op_token = "test_operator_token_12345"
        import time
        OPERATOR_SESSIONS[op_token] = {
            "username": "field_op",
            "role": "operator",
            "expires": time.time() + 3600,
        }
        try:
            qr_res = await self.client.request(
                "POST", "/api/auth/qr/start", headers={"X-Owner-Token": op_token}
            )
            self.assertEqual(qr_res.status, 403, "Operators must be blocked from QR master session login")

            owner_tok = await self._issue_owner_token()
            disp_res = await self.client.request(
                "POST",
                "/api/dispatcher/jobs",
                headers={"X-Owner-Token": owner_tok},
                json_data={
                    "title": "Bad",
                    "message_text": "hello",
                    "group_ids": [-1001],
                    "media_path": "../../.env",
                },
            )
            self.assertEqual(disp_res.status, 403, "Path traversal on dispatcher media_path must be blocked")

            vc_res = await self.client.request(
                "POST",
                "/api/vc/transcribe",
                headers={"X-Owner-Token": owner_tok},
                json_data={"group_id": -1001, "audio_path": str(ROOT_DIR / "ultimate_config.json")},
            )
            self.assertEqual(vc_res.status, 403, "Secret config access via /api/vc/transcribe must be blocked")
        finally:
            OPERATOR_SESSIONS.pop(op_token, None)

    async def test_04_engine_dialogs_cache_list_and_vc_listeners_and_siphon_date(self):
        # 1. VC event listeners attached during __init__ even before set_client()
        self.assertTrue(len(self.engine._vc_bound_client_ids) == 1)
        prev_calls = self.mock_client.on.call_count
        self.engine.set_client(self.mock_client)
        self.assertEqual(self.mock_client.on.call_count, prev_calls, "set_client should not duplicate VC listeners on same client")

        # 2. _dialogs_cache as list works in get_authorized_sources and sync_surveillance_radar
        mock_ent = MagicMock(id=445566, title="Cached List Chat", participants_count=42, broadcast=False)
        self.engine._dialogs_cache = [
            {
                "id": -100445566,
                "title": "Cached List Chat",
                "entity": mock_ent,
                "is_channel": False,
                "is_group": True,
                "members_count": 42,
            }
        ]
        self.mock_client.get_dialogs = AsyncMock(side_effect=RuntimeError("Offline fallback test"))
        sources = await self.engine.get_authorized_sources()
        self.assertEqual(len(sources), 1)
        self.assertEqual(sources[0]["id"], -100445566)

        self.mock_client.get_messages = AsyncMock(return_value=[])
        self.engine.get_dialogs = AsyncMock(return_value=[])
        radar_state = await self.engine.sync_surveillance_radar()
        self.assertEqual(radar_state.get("status"), "COMPLETED")

        # 3. Siphon honors date_since cutoff
        recent_msg = MagicMock(
            id=2, message="fresh", sender_id=10, photo=None, video=None, document=None, voice=None, sticker=None,
            sender=MagicMock(first_name="A", last_name="", username="a"),
            date=datetime(2026, 12, 4, tzinfo=timezone.utc),
        )
        old_msg = MagicMock(
            id=1, message="stale", sender_id=11, photo=None, video=None, document=None, voice=None, sticker=None,
            sender=MagicMock(first_name="B", last_name="", username="b"),
            date=datetime(2026, 11, 1, tzinfo=timezone.utc),
        )

        async def _fake_iter(*args, **kwargs):
            for m in (recent_msg, old_msg):
                yield m

        self.mock_client.iter_messages = _fake_iter
        await self.db.create_siphon_job("job_date", "Date Test", 445566, "Cached List Chat", 10, date_since="2026-12-01")
        await self.engine._run_siphon_collection_loop("job_date", mock_ent, 10, "2026-12-01", "all")
        job_row = await self.db.get_siphon_job("job_date")
        self.assertEqual(job_row["collected_count"], 1, "Siphon must stop before messages older than date_since")

    async def test_05_sentinel_revoke_clears_db_web_sessions(self):
        handlers = []

        def capture_on(event_builder):
            def _dec(fn):
                handlers.append(fn)
                return fn
            return _dec

        mock_client = MagicMock()
        mock_client.is_connected = MagicMock(return_value=True)
        mock_client.on = MagicMock(side_effect=capture_on)
        mock_db = MagicMock()
        mock_db.revoke_operator_clearance = AsyncMock(return_value=True)
        mock_db.delete_web_sessions_for_user = AsyncMock()
        mock_engine = MagicMock()
        mock_engine.notify_owner_clearance_revoked = AsyncMock()

        SentinelShield(mock_client, mock_db, engine=mock_engine)
        dm_handler = next(h for h in handlers if h.__name__ == "on_private_dm_companion")

        event = MagicMock()
        event.is_private = True
        event.chat_id = 8312795263
        event.sender_id = 8312795263
        event.raw_text = "/revoke rogue_op"
        event.reply = AsyncMock()

        with unittest.mock.patch.object(Config, "get_owner_telegram_id", return_value=8312795263):
            await dm_handler(event)

        mock_db.revoke_operator_clearance.assert_awaited_with("rogue_op")
        mock_db.delete_web_sessions_for_user.assert_awaited_with("rogue_op")
        mock_engine.notify_owner_clearance_revoked.assert_awaited_with("rogue_op")

    def test_06_frontend_vc_handlers_deduplication_and_responsive_css(self):
        html_path = ROOT_DIR / "web" / "static" / "index.html"
        html = html_path.read_text(encoding="utf-8")

        # Secret hygiene
        self.assertNotIn("archfiend", html)
        self.assertNotIn("1704", html)

        # Dead 404 backend call removed
        self.assertNotIn("/api/crypto/dexscreener", html)
        self.assertIn("lookupDexScreenerToken", html)

        # Duplicate stub removal
        sweeper_defs = re.findall(r"function openSweeperModal\s*\(", html)
        self.assertEqual(len(sweeper_defs), 1, "Duplicate openSweeperModal overwrote real modal handler")

        # All 9 VC handlers present
        for fn_name in [
            "launchVoiceChat",
            "terminateVoiceChat",
            "promptEditVCTitle",
            "toggleVCJoinMuted",
            "silenceAllVC",
            "copyVCInviteLink",
            "massInviteToVC",
            "editVCParticipant",
            "setVCParticipantVolume",
        ]:
            self.assertRegex(html, rf"function {fn_name}\s*\(", f"Missing JS handler {fn_name}")

        # Health & startup unauthenticated 401 guard
        self.assertIn("async function pollSystemHealth() {\n    if (!isOwnerVerified) return;", html)

        # Gateway footer must wrap cleanly on mobile without ellipsis truncation
        footer_match = re.search(r"\.owner-lockscreen-footer\s*\{([^}]*)\}", html)
        self.assertIsNotNone(footer_match)
        self.assertIn("white-space: normal", footer_match.group(1))

        # Tablet layout cascade fix present after desktop rule
        self.assertIn("@media (min-width: 768px) and (max-width: 850px)", html)
        self.assertIn("width: 240px !important;", html)

        # Dashboard layout refinement checks
        self.assertIn("--nav-h: 56px;", html)
        self.assertIn("function showCurrentTargetDetail()", html)
        self.assertIn("_kageTabScrollPositions", html)
        self.assertIn('class="recon-user-cell"', html)
        self.assertIn('class="recon-actions-cell"', html)
        self.assertNotIn('<td style="padding: 11px 14px; display: flex;', html)


if __name__ == "__main__":
    unittest.main()
