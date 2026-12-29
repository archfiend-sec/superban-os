import asyncio
from concurrent.futures import ThreadPoolExecutor
import os
import re
import sqlite3
import json
import logging
import threading
import time
import weakref
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import List, Dict, Any, Set, Optional, Tuple

from core.config import Config
from core.pg_adapter import (
    PostgresPoolWrapper,
    is_postgres_url,
    sanitize_db_error,
    translate_sqlite_to_pg,
)

logger = logging.getLogger("DatabaseManager")

DB_FILE = Path(__file__).resolve().parent.parent / "ultimate_manager.db"


class DatabaseManager:
    """Async-safe, dual-backend persistence layer (SQLite WAL default + PostgreSQL via DATABASE_URL)."""

    def __init__(self, db_path: Optional[Path] = None, database_url: Optional[str] = None):
        env_url = database_url if database_url is not None else (Config.get_database_url() if db_path is None else "")
        self.database_url = (env_url or "").strip()
        self.backend = "postgres" if is_postgres_url(self.database_url) else "sqlite"

        self._closed = False
        self._startup_recovered = False
        self._failed_transactions = 0
        try:
            loop = asyncio.get_event_loop()
            if loop.is_closed():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        self._loop_locks: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
        self._fallback_lock: Optional[asyncio.Lock] = None
        self._sqlite_executor: Optional[ThreadPoolExecutor] = None
        self._ro_executor: Optional[ThreadPoolExecutor] = None
        self._ro_conn: Optional[sqlite3.Connection] = None
        self._ro_lock = threading.Lock()
        self._watchlist_cache: Dict[bool, Tuple[float, List[Dict[str, Any]]]] = {}
        self._siphon_cache: Optional[Tuple[float, List[Dict[str, Any]]]] = None

        if self.backend == "postgres":
            self.db_path = "postgresql"
            self.pg: Optional[PostgresPoolWrapper] = PostgresPoolWrapper(self.database_url)
            self.conn = None
            self.cursor = None
        else:
            resolved_path = db_path if db_path is not None else Config.get_sqlite_db_path()
            self.db_path = str(resolved_path or DB_FILE)
            self.pg = None
            constrained = any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO"))
            self._sqlite_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="kage_sqlite")
            self._ro_executor = ThreadPoolExecutor(max_workers=1 if constrained else 2, thread_name_prefix="kage_sqlite_ro")
            self.conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=15.0)
            self.cursor = self.conn.cursor()

            # Enable Write-Ahead Logging (WAL) & container-aware bounded cache pragmas for 512MB stability
            self.cursor.execute("PRAGMA journal_mode=WAL;")
            self.cursor.execute("PRAGMA synchronous=NORMAL;")
            self.cursor.execute("PRAGMA busy_timeout=10000;")
            self.cursor.execute(f"PRAGMA cache_size={-4000 if constrained else -16000};")
            self.cursor.execute(f"PRAGMA temp_store={'FILE' if constrained else 'MEMORY'};")
            self.cursor.execute(f"PRAGMA wal_autocheckpoint={1000};")
            self.conn.commit()

            self.init_schema()
            self._startup_recovered = True

    @property
    def lock(self) -> asyncio.Lock:
        try:
            loop = asyncio.get_running_loop()
            lk = self._loop_locks.get(loop)
            if lk is None:
                lk = asyncio.Lock()
                self._loop_locks[loop] = lk
            return lk
        except RuntimeError:
            if self._fallback_lock is None:
                self._fallback_lock = asyncio.Lock()
            return self._fallback_lock

    @lock.setter
    def lock(self, value: asyncio.Lock):
        try:
            loop = asyncio.get_running_loop()
            self._loop_locks[loop] = value
        except RuntimeError:
            self._fallback_lock = value

    async def ainit(self):
        """Asynchronous backend initialization (required for PostgreSQL pool/schema + idempotent startup recovery)."""
        if self._closed:
            return
        if self.backend == "postgres" and self.pg is not None:
            await self.pg.init_schema()
            if not self._startup_recovered:
                await self.recover_stalled_jobs_on_startup()
                await self.sync_owner_clearances()
                self._startup_recovered = True
        elif not self._startup_recovered:
            await self.recover_stalled_jobs_on_startup()
            await self.sync_owner_clearances()
            self._startup_recovered = True

    async def _ensure_ready(self):
        if self.backend == "postgres" and self.pg is not None and not self.pg._schema_initialized:
            await self.ainit()

    async def _run_sqlite_in_thread(self, fn):
        """Execute synchronous SQLite work on a dedicated single worker thread so the event loop never stalls."""
        ex = getattr(self, "_sqlite_executor", None)
        if ex is None or getattr(self, "_closed", False):
            return fn()
        try:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(ex, fn)
        except RuntimeError:
            return fn()

    @staticmethod
    def _sqlite_execute_sync(cur, conn, sql: str, params: Tuple = (), commit: bool = True) -> int:
        cur.execute(sql, params)
        if commit:
            conn.commit()
        return cur.rowcount

    @staticmethod
    def _sqlite_executemany_sync(cur, conn, sql: str, seq_of_params: List[Tuple], commit: bool = True) -> int:
        cur.executemany(sql, seq_of_params)
        if commit:
            conn.commit()
        return cur.rowcount

    @staticmethod
    def _sqlite_insert_id_sync(cur, conn, sql: str, params: Tuple = ()) -> int:
        cur.execute(sql, params)
        conn.commit()
        return int(cur.lastrowid or 0)

    @staticmethod
    def _sqlite_fetchone_sync(cur, sql: str, params: Tuple = ()) -> Optional[Tuple]:
        cur.execute(sql, params)
        return cur.fetchone()

    @staticmethod
    def _sqlite_fetchall_sync(cur, sql: str, params: Tuple = ()) -> List[Tuple]:
        cur.execute(sql, params)
        return cur.fetchall()

    def _ensure_db_telemetry(self) -> None:
        if hasattr(self, "_db_state"):
            return
        self._db_state: str = "DATABASE CONNECTED"
        self._last_successful_query_at: Optional[str] = None
        self._last_failed_query_at: Optional[str] = None
        self._last_error: Optional[str] = None
        self._last_error_code: Optional[str] = None
        self._db_retry_count: int = 0
        self._db_consecutive_failures: int = 0
        self._recovery_timestamp: Optional[str] = None
        self._db_was_unhealthy: bool = False
        self._db_recovered_until_mono: float = 0.0

    @staticmethod
    def _now_db_iso() -> str:
        return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()

    def _record_db_success(self) -> None:
        if self.backend == "postgres" and self.pg is not None:
            self.pg._record_success()
            return
        self._ensure_db_telemetry()
        now_iso = self._now_db_iso()
        now_m = time.monotonic()
        self._last_successful_query_at = now_iso
        self._db_consecutive_failures = 0
        if self._db_was_unhealthy:
            self._db_was_unhealthy = False
            self._recovery_timestamp = now_iso
            self._db_state = "DATABASE RECOVERED"
            self._db_recovered_until_mono = now_m + 15.0
            self._last_error = None
            self._last_error_code = None
        elif self._db_state == "DATABASE RECOVERED" and now_m < self._db_recovered_until_mono:
            pass
        else:
            self._db_state = "DATABASE CONNECTED"
            self._last_error = None
            self._last_error_code = None

    def _record_db_failure(
        self,
        exc: Exception,
        state: Optional[str] = None,
        increment_retry: bool = False,
    ) -> Tuple[str, Optional[str]]:
        if self.backend == "postgres" and self.pg is not None:
            return self.pg._record_failure(exc, state=state or "DATABASE UNAVAILABLE", increment_retry=increment_retry)
        self._ensure_db_telemetry()
        err_msg, code = sanitize_db_error(exc)
        if not code:
            errno = getattr(exc, "sqlite_errno", None)
            errname = getattr(exc, "sqlite_errorname", None)
            code = str(errname or errno) if (errname or errno) else None
        low = err_msg.lower()
        inferred = state or (
            "DATABASE DEGRADED"
            if ("locked" in low or "busy" in low or "write lock" in low)
            else "DATABASE UNAVAILABLE"
        )
        self._last_failed_query_at = self._now_db_iso()
        self._last_error = err_msg
        self._last_error_code = code
        if inferred != "DATABASE DEGRADED":
            self._db_consecutive_failures += 1
        if increment_retry:
            self._db_retry_count += 1
        self._db_was_unhealthy = True
        self._db_recovered_until_mono = 0.0
        self._db_state = inferred
        return err_msg, code

    def get_db_status_snapshot(self) -> Dict[str, Any]:
        if self.backend == "postgres" and self.pg is not None:
            return self.pg.get_status_snapshot()
        self._ensure_db_telemetry()
        lock_busy = False
        try:
            lock_busy = bool(self.lock.locked())
        except Exception:
            lock_busy = False
        return {
            "db_state": self._db_state,
            "last_successful_query_at": self._last_successful_query_at,
            "last_failed_query_at": self._last_failed_query_at,
            "last_error": self._last_error,
            "error_code": self._last_error_code,
            "retry_count": int(self._db_retry_count),
            "consecutive_failures": int(self._db_consecutive_failures),
            "recovery_timestamp": self._recovery_timestamp,
            "pool": {
                "size": 1 if self.conn is not None else 0,
                "idle": 0 if lock_busy else (1 if self.conn is not None else 0),
                "in_use": 1 if lock_busy else 0,
                "max_size": 1,
            },
        }

    def _has_file_wal_reader(self) -> bool:
        return bool(
            self.backend == "sqlite"
            and not getattr(self, "_closed", False)
            and getattr(self, "db_path", None)
            and str(self.db_path) != ":memory:"
            and os.path.exists(self.db_path)
            and getattr(self, "_ro_executor", None) is not None
        )

    def _get_or_open_ro_conn_sync(self) -> sqlite3.Connection:
        if self._ro_conn is None:
            constrained = any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO"))
            conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, check_same_thread=False, timeout=1.5)
            conn.execute("PRAGMA query_only=ON;")
            conn.execute("PRAGMA busy_timeout=1500;")
            conn.execute("PRAGMA cache_size=-2000;")
            conn.execute(f"PRAGMA temp_store={'FILE' if constrained else 'MEMORY'};")
            self._ro_conn = conn
        return self._ro_conn

    def _reset_ro_conn_sync(self) -> None:
        old = getattr(self, "_ro_conn", None)
        self._ro_conn = None
        if old is not None:
            try:
                old.close()
            except Exception:
                pass

    def _sqlite_ro_probe_sync(self) -> bool:
        """Non-blocking WAL read-only probe used when write lock is busy during heavy batch commits."""
        if not self.db_path or str(self.db_path) == ":memory:":
            return False
        # Never block behind a slow query holding _ro_lock; use a tiny short-lived probe conn instead
        acquired = self._ro_lock.acquire(blocking=False)
        if acquired:
            try:
                conn = self._get_or_open_ro_conn_sync()
                conn.execute("SELECT 1").fetchone()
                return True
            except Exception:
                self._reset_ro_conn_sync()
            finally:
                self._ro_lock.release()
        ro_conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=0.6)
        try:
            ro_conn.execute("PRAGMA query_only=ON;")
            ro_conn.execute("PRAGMA busy_timeout=600;")
            ro_conn.execute("PRAGMA cache_size=-500;")
            ro_conn.execute("SELECT 1").fetchone()
            return True
        finally:
            ro_conn.close()

    async def _ro_fetchone(self, sql: str, params: Tuple = ()) -> Optional[Tuple]:
        """Execute a pure read query on WAL mode=ro without contending with write lock self.lock."""
        if self._has_file_wal_reader():
            ex = self._ro_executor
            loop = asyncio.get_running_loop()

            def _run():
                with self._ro_lock:
                    try:
                        conn = self._get_or_open_ro_conn_sync()
                        return conn.execute(sql, params).fetchone()
                    except Exception:
                        self._reset_ro_conn_sync()
                        raise

            try:
                return await asyncio.wait_for(loop.run_in_executor(ex, _run), timeout=1.5)
            except Exception:
                pass
        async with self.lock:
            return await self._db_fetchone(sql, params)

    async def _ro_fetchall(self, sql: str, params: Tuple = ()) -> List[Tuple]:
        """Execute a pure read list query on WAL mode=ro without contending with write lock self.lock."""
        if self._has_file_wal_reader():
            ex = self._ro_executor
            loop = asyncio.get_running_loop()

            def _run():
                with self._ro_lock:
                    try:
                        conn = self._get_or_open_ro_conn_sync()
                        return conn.execute(sql, params).fetchall()
                    except Exception:
                        self._reset_ro_conn_sync()
                        raise

            try:
                return await asyncio.wait_for(loop.run_in_executor(ex, _run), timeout=2.0)
            except Exception:
                pass
        async with self.lock:
            return await self._db_fetchall(sql, params)

    async def _db_execute(self, sql: str, params: Tuple = (), commit: bool = True) -> int:
        if self.backend == "postgres" and self.pg is not None:
            await self._ensure_ready()
            pg_sql = translate_sqlite_to_pg(sql)
            return await self.pg.execute(pg_sql, params)
        try:
            res = await self._run_sqlite_in_thread(
                lambda: self._sqlite_execute_sync(self.cursor, self.conn, sql, params, commit=commit)
            )
            self._record_db_success()
            return res
        except Exception as exc:
            self._record_db_failure(exc)
            raise

    async def _db_executemany(self, sql: str, seq_of_params: List[Tuple], commit: bool = True) -> int:
        if not seq_of_params:
            return 0
        if self.backend == "postgres" and self.pg is not None:
            await self._ensure_ready()
            pg_sql = translate_sqlite_to_pg(sql)
            return await self.pg.executemany(pg_sql, seq_of_params)
        try:
            res = await self._run_sqlite_in_thread(
                lambda: self._sqlite_executemany_sync(self.cursor, self.conn, sql, seq_of_params, commit=commit)
            )
            self._record_db_success()
            return res
        except Exception as exc:
            self._record_db_failure(exc)
            raise

    async def _db_insert_id(self, sql: str, params: Tuple = ()) -> int:
        if self.backend == "postgres" and self.pg is not None:
            await self._ensure_ready()
            pg_sql = translate_sqlite_to_pg(sql, return_id=True)
            return await self.pg.insert_returning_id(pg_sql, params)
        try:
            res = await self._run_sqlite_in_thread(
                lambda: self._sqlite_insert_id_sync(self.cursor, self.conn, sql, params)
            )
            self._record_db_success()
            return res
        except Exception as exc:
            self._record_db_failure(exc)
            raise

    async def _db_fetchone(self, sql: str, params: Tuple = ()) -> Optional[Tuple]:
        if self.backend == "postgres" and self.pg is not None:
            await self._ensure_ready()
            pg_sql = translate_sqlite_to_pg(sql)
            return await self.pg.fetchone(pg_sql, params)
        try:
            res = await self._run_sqlite_in_thread(
                lambda: self._sqlite_fetchone_sync(self.cursor, sql, params)
            )
            self._record_db_success()
            return res
        except Exception as exc:
            self._record_db_failure(exc)
            raise

    async def _db_fetchall(self, sql: str, params: Tuple = ()) -> List[Tuple]:
        if self.backend == "postgres" and self.pg is not None:
            await self._ensure_ready()
            pg_sql = translate_sqlite_to_pg(sql)
            return await self.pg.fetchall(pg_sql, params)
        try:
            res = await self._run_sqlite_in_thread(
                lambda: self._sqlite_fetchall_sync(self.cursor, sql, params)
            )
            self._record_db_success()
            return res
        except Exception as exc:
            self._record_db_failure(exc)
            raise

    def init_schema(self):
        self.cursor.executescript('''
            CREATE TABLE IF NOT EXISTS banned_users (
                user_id INTEGER,
                username TEXT,
                first_name TEXT,
                group_id INTEGER,
                group_name TEXT,
                action TEXT DEFAULT 'ban',
                reason TEXT,
                duration INTEGER DEFAULT 0, -- 0 for permanent, or seconds
                banned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN,
                PRIMARY KEY (user_id, group_id, action)
            );
            
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                group_id INTEGER,
                group_name TEXT,
                action TEXT DEFAULT 'ban',
                total_members INTEGER,
                processed INTEGER DEFAULT 0,
                success_count INTEGER DEFAULT 0,
                failed_count INTEGER DEFAULT 0,
                status TEXT, -- 'in_progress', 'paused', 'aborted', 'completed'
                mode TEXT,
                started_at TIMESTAMP,
                updated_at TIMESTAMP,
                completed_at TIMESTAMP
            );
            
            CREATE TABLE IF NOT EXISTS whitelist (
                user_id INTEGER PRIMARY KEY,
                username TEXT,
                note TEXT,
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            
            CREATE TABLE IF NOT EXISTS warnings (
                user_id INTEGER,
                group_id INTEGER,
                reason TEXT,
                strikes INTEGER DEFAULT 1,
                last_warned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id, group_id)
            );
            
            CREATE TABLE IF NOT EXISTS scraped_leads (
                user_id INTEGER PRIMARY KEY,
                username TEXT,
                full_name TEXT,
                is_premium BOOLEAN,
                last_seen TEXT,
                source_group_id INTEGER,
                source_group_title TEXT,
                scraped_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER,
                level TEXT,
                message TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS defcon_config (
                group_id INTEGER PRIMARY KEY,
                level INTEGER DEFAULT 5, -- 5: Peace, 4: Guarded, 3: Elevated, 2: Raid Imminent, 1: Nuclear Lockdown
                slowmode_seconds INTEGER DEFAULT 0,
                auto_captcha BOOLEAN DEFAULT 0,
                auto_kick_spammers BOOLEAN DEFAULT 1,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS ai_threat_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER,
                user_id INTEGER,
                username TEXT,
                threat_type TEXT, -- 'CRYPTO_DRAINER', 'IMPERSONATOR', 'ZERO_DAY_PHISH', 'TOXIC_RAID'
                confidence INTEGER DEFAULT 95,
                reason TEXT,
                action_taken TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS broadcast_campaigns (
                id TEXT PRIMARY KEY,
                title TEXT,
                group_id INTEGER,
                message_template TEXT,
                total_targets INTEGER DEFAULT 0,
                sent_count INTEGER DEFAULT 0,
                failed_count INTEGER DEFAULT 0,
                status TEXT DEFAULT 'pending', -- 'pending', 'running', 'paused', 'completed'
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS activity_analytics (
                group_id INTEGER,
                hour INTEGER, -- 0-23
                day INTEGER,  -- 0-6 (Mon-Sun)
                message_count INTEGER DEFAULT 0,
                PRIMARY KEY (group_id, hour, day)
            );

            -- ═══════════════════════════════════════════════════════
            --   SOVEREIGN INTELLIGENCE & GHOST VAULT SUITE
            -- ═══════════════════════════════════════════════════════
            CREATE TABLE IF NOT EXISTS intercepted_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER,
                group_title TEXT,
                message_id INTEGER,
                user_id INTEGER,
                full_name TEXT,
                username TEXT,
                text TEXT,
                media_type TEXT,
                media_path TEXT,
                file_name TEXT,
                file_size INTEGER DEFAULT 0,
                file_hash TEXT,
                is_deleted BOOLEAN DEFAULT 0,
                is_edited BOOLEAN DEFAULT 0,
                original_text TEXT,
                date_sent TIMESTAMP,
                date_deleted TIMESTAMP,
                date_edited TIMESTAMP,
                event_type TEXT DEFAULT 'message',
                ingestion_timestamp TIMESTAMP,
                processing_status TEXT DEFAULT 'completed',
                processing_result TEXT DEFAULT 'ok',
                reply_to_msg_id INTEGER,
                raw_metadata TEXT DEFAULT '{}',
                UNIQUE(group_id, message_id)
            );
            CREATE INDEX IF NOT EXISTS idx_intercepted_user ON intercepted_messages(user_id);
            CREATE INDEX IF NOT EXISTS idx_intercepted_sent ON intercepted_messages(date_sent);
            CREATE INDEX IF NOT EXISTS idx_intercepted_grp_date ON intercepted_messages(group_id, date_sent);
            CREATE INDEX IF NOT EXISTS idx_intercepted_deleted ON intercepted_messages(group_id, id) WHERE is_deleted = 1;
            CREATE INDEX IF NOT EXISTS idx_intercepted_edited ON intercepted_messages(group_id, id) WHERE is_edited = 1;

            CREATE TABLE IF NOT EXISTS historical_group_cursors (
                group_id INTEGER PRIMARY KEY,
                group_title TEXT,
                cursor_offset_id INTEGER DEFAULT 0,
                highest_msg_id INTEGER DEFAULT 0,
                lowest_msg_id INTEGER DEFAULT 0,
                total_available INTEGER DEFAULT 0,
                retrieved_count INTEGER DEFAULT 0,
                persisted_count INTEGER DEFAULT 0,
                analysed_count INTEGER DEFAULT 0,
                failed_count INTEGER DEFAULT 0,
                skipped_count INTEGER DEFAULT 0,
                last_successful_at TIMESTAMP,
                scan_status TEXT DEFAULT 'IDLE',
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS scan_job_failures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL,
                group_id INTEGER NOT NULL,
                message_id INTEGER DEFAULT 0,
                stage TEXT DEFAULT 'retrieval',
                error_message TEXT,
                retry_count INTEGER DEFAULT 0,
                resolved INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_scan_fail_job ON scan_job_failures(job_id, resolved);

            CREATE TABLE IF NOT EXISTS message_ingestion_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT,
                group_id INTEGER,
                group_title TEXT,
                message_id INTEGER,
                status TEXT,
                detail TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_ingestion_audit_grp_msg ON message_ingestion_audit(group_id, message_id);

            CREATE TABLE IF NOT EXISTS message_ingestion_checkpoints (
                group_id INTEGER PRIMARY KEY,
                last_message_id INTEGER DEFAULT 0,
                last_event_timestamp TIMESTAMP,
                last_ingestion_timestamp TIMESTAMP,
                total_ingested INTEGER DEFAULT 0,
                failed_count INTEGER DEFAULT 0,
                backlog_estimate INTEGER DEFAULT 0,
                known_coverage_gaps TEXT DEFAULT '[]'
            );

            CREATE TABLE IF NOT EXISTS ingestion_forensic_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                process_id INTEGER DEFAULT 0,
                process_started_at TIMESTAMP,
                worker_id TEXT DEFAULT '',
                client_instance_id TEXT DEFAULT '',
                mtproto_session_id TEXT DEFAULT '',
                event_type TEXT NOT NULL,
                failure_class TEXT DEFAULT '',
                connection_state TEXT DEFAULT '',
                exception_class TEXT DEFAULT '',
                error_message TEXT DEFAULT '',
                reconnect_attempt INTEGER DEFAULT 0,
                reconnect_result TEXT DEFAULT '',
                queue_size INTEGER DEFAULT 0,
                processing_state TEXT DEFAULT '',
                metadata TEXT DEFAULT '{}',
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_forensic_events_ts ON ingestion_forensic_events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_forensic_events_type ON ingestion_forensic_events(event_type);

            CREATE TABLE IF NOT EXISTS surveillance_watchlists (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_type TEXT, -- 'keyword' or 'user'
                value TEXT,
                note TEXT,
                alert_count INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(target_type, value)
            );

            CREATE TABLE IF NOT EXISTS surveillance_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                watchlist_id INTEGER,
                target_type TEXT,
                trigger_val TEXT,
                group_id INTEGER,
                group_title TEXT,
                user_id INTEGER,
                full_name TEXT,
                username TEXT,
                message_text TEXT,
                action_context TEXT, -- 'message' or 'vc_speaking' or 'vc_join'
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS user_cross_profiles (
                user_id INTEGER PRIMARY KEY,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                current_name TEXT,
                current_username TEXT,
                name_history TEXT DEFAULT '[]',
                username_history TEXT DEFAULT '[]',
                spotted_groups TEXT DEFAULT '[]',
                message_count INTEGER DEFAULT 0,
                vc_participations INTEGER DEFAULT 0,
                is_premium BOOLEAN DEFAULT 0,
                is_verified BOOLEAN DEFAULT 0,
                phone TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS vc_talker_telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER,
                call_id TEXT,
                user_id INTEGER,
                full_name TEXT,
                username TEXT,
                total_spoke_sec REAL DEFAULT 0,
                last_spoke_at TIMESTAMP,
                UNIQUE(group_id, call_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS vc_recordings (
                id TEXT PRIMARY KEY,
                group_id INTEGER NOT NULL,
                group_title TEXT,
                call_id TEXT,
                call_title TEXT,
                started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                paused_at TIMESTAMP,
                resumed_at TIMESTAMP,
                stopped_at TIMESTAMP,
                duration_sec REAL DEFAULT 0,
                file_path TEXT,
                file_size_bytes INTEGER DEFAULT 0,
                media_format TEXT DEFAULT 'audio/mp3',
                state TEXT DEFAULT 'RECORDING',
                destination TEXT DEFAULT 'me',
                telegram_message_id INTEGER,
                error_message TEXT,
                upload_attempts INTEGER DEFAULT 0,
                last_upload_attempt TIMESTAMP,
                metadata_json TEXT DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_vc_rec_grp ON vc_recordings(group_id);
            CREATE INDEX IF NOT EXISTS idx_vc_rec_state ON vc_recordings(state);

            CREATE TABLE IF NOT EXISTS extracted_entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER,
                group_title TEXT,
                message_id INTEGER,
                sender_id INTEGER,
                sender_name TEXT,
                entity_type TEXT, -- 'crypto_sol', 'crypto_eth', 'crypto_btc', 'crypto_ton', 'url', 'tg_invite', 'cashtag', 'email'
                entity_value TEXT,
                context TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_entities_type ON extracted_entities(entity_type);
            CREATE INDEX IF NOT EXISTS idx_entities_val ON extracted_entities(entity_value);
            CREATE INDEX IF NOT EXISTS idx_entities_grp ON extracted_entities(group_id);

            CREATE TABLE IF NOT EXISTS interaction_network (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER,
                source_user_id INTEGER,
                source_name TEXT,
                target_user_id INTEGER,
                target_name TEXT,
                interaction_type TEXT, -- 'reply', 'mention'
                message_id INTEGER,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_inter_grp ON interaction_network(group_id);
            CREATE INDEX IF NOT EXISTS idx_inter_src ON interaction_network(source_user_id);
            CREATE INDEX IF NOT EXISTS idx_inter_tgt ON interaction_network(target_user_id);

            CREATE TABLE IF NOT EXISTS siphon_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_name TEXT,
                match_type TEXT, -- 'keyword', 'crypto', 'user', 'all_deleted'
                match_value TEXT,
                destination TEXT DEFAULT 'me',
                is_active BOOLEAN DEFAULT 1,
                siphoned_count INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS siphon_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id INTEGER,
                rule_name TEXT,
                group_id INTEGER,
                group_title TEXT,
                sender_name TEXT,
                matched_text TEXT,
                destination TEXT DEFAULT 'me',
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS operator_clearances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                pin_hash TEXT NOT NULL,
                role TEXT DEFAULT 'operator', -- 'owner' or 'operator'
                status TEXT DEFAULT 'active', -- 'active' or 'revoked'
                assigned_by TEXT DEFAULT 'system',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS security_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                username TEXT,
                client_ip TEXT,
                detail TEXT,
                severity TEXT DEFAULT 'INFO',
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS web_sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'operator',
                expires REAL NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                client_ip TEXT,
                user_agent TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_web_sessions_expires ON web_sessions(expires);

            -- ═══════════════════════════════════════════════════════
            --   100K DEEP SCAN REPUTATION & MEMBER INTELLIGENCE
            -- ═══════════════════════════════════════════════════════
            CREATE TABLE IF NOT EXISTS group_member_reputation (
                group_id INTEGER,
                user_id INTEGER,
                username TEXT,
                full_name TEXT,
                message_count INTEGER DEFAULT 0,
                media_count INTEGER DEFAULT 0,
                reactions_received INTEGER DEFAULT 0,
                replies_received INTEGER DEFAULT 0,
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                avg_message_len REAL DEFAULT 0,
                reputation_score INTEGER DEFAULT 50,
                reputation_tier TEXT DEFAULT 'NEUTRAL CITIZEN',
                reputation_color TEXT DEFAULT '#38bdf8',
                risk_flags TEXT DEFAULT '[]',
                is_premium BOOLEAN DEFAULT 0,
                is_verified BOOLEAN DEFAULT 0,
                has_photo BOOLEAN DEFAULT 1,
                is_bot BOOLEAN DEFAULT 0,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (group_id, user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_gmr_rep ON group_member_reputation(group_id, reputation_score DESC);
            CREATE INDEX IF NOT EXISTS idx_gmr_msg ON group_member_reputation(group_id, message_count DESC);
            CREATE INDEX IF NOT EXISTS idx_gmr_user ON group_member_reputation(user_id);

            -- ═══════════════════════════════════════════════════════
            --   PERSISTENT SCAN JOBS LIFECYCLE (ZERO-LOSS AUDIT)
            -- ═══════════════════════════════════════════════════════
            CREATE TABLE IF NOT EXISTS scan_jobs (
                job_id TEXT PRIMARY KEY,
                job_type TEXT DEFAULT 'reputation_scan',
                target_id INTEGER NOT NULL,
                target_title TEXT,
                requested_limit INTEGER DEFAULT 100000,
                batch_size INTEGER DEFAULT 500,
                speed_mode TEXT DEFAULT 'turbo',
                processed_count INTEGER DEFAULT 0,
                total_available INTEGER DEFAULT 0,
                percent REAL DEFAULT 0.0,
                speed REAL DEFAULT 0.0,
                eta_seconds INTEGER DEFAULT 0,
                unique_members INTEGER DEFAULT 0,
                status TEXT DEFAULT 'IDLE',
                started_at TIMESTAMP,
                completed_at TIMESTAMP,
                heartbeat_at TIMESTAMP,
                error_info TEXT,
                cancellation_status TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_scan_jobs_target ON scan_jobs(target_id, status);
            CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);

            -- ═══════════════════════════════════════════════════════
            --   AUTOMATED RECONNAISSANCE SCHEDULES & EXECUTIONS
            -- ═══════════════════════════════════════════════════════
            CREATE TABLE IF NOT EXISTS recon_schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER UNIQUE NOT NULL,
                group_title TEXT,
                is_enabled BOOLEAN DEFAULT 0,
                schedule_time TEXT DEFAULT '04:00',
                timezone TEXT DEFAULT 'UTC',
                frequency TEXT DEFAULT 'daily',
                target_limit INTEGER DEFAULT 100000,
                last_run_at TIMESTAMP,
                last_run_status TEXT,
                last_run_job_id TEXT,
                last_run_slot TEXT,
                next_run_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_recon_sched_enabled ON recon_schedules(is_enabled, next_run_at);
            CREATE INDEX IF NOT EXISTS idx_recon_sched_gid ON recon_schedules(group_id);

            CREATE TABLE IF NOT EXISTS recon_schedule_executions (
                execution_id TEXT PRIMARY KEY,
                schedule_id INTEGER,
                group_id INTEGER NOT NULL,
                group_title TEXT,
                job_id TEXT,
                scheduled_time TIMESTAMP,
                actual_start_time TIMESTAMP,
                completion_time TIMESTAMP,
                execution_type TEXT DEFAULT 'scheduled',
                messages_fetched INTEGER DEFAULT 0,
                messages_processed INTEGER DEFAULT 0,
                unique_members_profiled INTEGER DEFAULT 0,
                failed_messages INTEGER DEFAULT 0,
                execution_duration_sec REAL DEFAULT 0.0,
                final_status TEXT DEFAULT 'SCHEDULED',
                error_details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_recon_exec_sched ON recon_schedule_executions(schedule_id);
            CREATE INDEX IF NOT EXISTS idx_recon_exec_gid ON recon_schedule_executions(group_id);
            CREATE INDEX IF NOT EXISTS idx_recon_exec_status ON recon_schedule_executions(final_status);
            CREATE INDEX IF NOT EXISTS idx_recon_exec_created ON recon_schedule_executions(created_at DESC);

            CREATE TABLE IF NOT EXISTS siphon_collection_jobs (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                group_id INTEGER NOT NULL,
                group_title TEXT,
                scope_limit INTEGER DEFAULT 1000,
                date_since TEXT,
                message_types TEXT DEFAULT 'all',
                status TEXT DEFAULT 'pending',
                collected_count INTEGER DEFAULT 0,
                processed_count INTEGER DEFAULT 0,
                pending_count INTEGER DEFAULT 0,
                failed_count INTEGER DEFAULT 0,
                error_message TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_siphon_jobs_gid ON siphon_collection_jobs(group_id);
            CREATE INDEX IF NOT EXISTS idx_siphon_jobs_status ON siphon_collection_jobs(status);

            CREATE TABLE IF NOT EXISTS siphon_collected_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL,
                group_id INTEGER NOT NULL,
                group_title TEXT,
                message_id INTEGER NOT NULL,
                sender_id INTEGER,
                sender_name TEXT,
                sender_username TEXT,
                message_text TEXT,
                message_type TEXT DEFAULT 'text',
                collected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                processed_status TEXT DEFAULT 'processed',
                UNIQUE(group_id, message_id) ON CONFLICT IGNORE
            );
            CREATE INDEX IF NOT EXISTS idx_siphon_rec_job ON siphon_collected_records(job_id);
            CREATE INDEX IF NOT EXISTS idx_siphon_rec_gid ON siphon_collected_records(group_id);
            CREATE INDEX IF NOT EXISTS idx_siphon_rec_sender ON siphon_collected_records(sender_id);
            CREATE INDEX IF NOT EXISTS idx_siphon_rec_type ON siphon_collected_records(message_type);

            CREATE TABLE IF NOT EXISTS multi_group_dispatch_jobs (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                message_text TEXT NOT NULL,
                media_path TEXT,
                batch_size INTEGER DEFAULT 5,
                sending_interval_sec REAL DEFAULT 3.0,
                total_targets INTEGER DEFAULT 0,
                successful_count INTEGER DEFAULT 0,
                failed_count INTEGER DEFAULT 0,
                pending_count INTEGER DEFAULT 0,
                status TEXT DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_dispatch_jobs_status ON multi_group_dispatch_jobs(status);

            CREATE TABLE IF NOT EXISTS multi_group_dispatch_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL,
                group_id INTEGER NOT NULL,
                group_title TEXT,
                status TEXT DEFAULT 'pending',
                message_id INTEGER,
                error_message TEXT,
                attempt_count INTEGER DEFAULT 0,
                delivered_at TIMESTAMP,
                UNIQUE(job_id, group_id) ON CONFLICT REPLACE
            );
            CREATE INDEX IF NOT EXISTS idx_dispatch_deliv_job ON multi_group_dispatch_deliveries(job_id);
            CREATE INDEX IF NOT EXISTS idx_dispatch_deliv_status ON multi_group_dispatch_deliveries(status);

            CREATE TABLE IF NOT EXISTS threat_intel_indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_type TEXT NOT NULL,
                indicator_value TEXT NOT NULL,
                group_id INTEGER NOT NULL,
                group_title TEXT,
                message_id INTEGER,
                sender_id INTEGER,
                sender_name TEXT,
                severity TEXT DEFAULT 'MEDIUM',
                context TEXT,
                is_acknowledged INTEGER DEFAULT 0,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMP,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                occurrence_count INTEGER DEFAULT 1,
                UNIQUE(indicator_type, indicator_value, group_id) ON CONFLICT REPLACE
            );
            CREATE INDEX IF NOT EXISTS idx_threat_ind_type ON threat_intel_indicators(indicator_type);
            CREATE INDEX IF NOT EXISTS idx_threat_ind_sev ON threat_intel_indicators(severity);
            CREATE INDEX IF NOT EXISTS idx_threat_ind_ack ON threat_intel_indicators(is_acknowledged);
            CREATE INDEX IF NOT EXISTS idx_threat_ind_gid ON threat_intel_indicators(group_id);

            -- ═══════════════════════════════════════════════════════
            --   HYBRID DISTRIBUTED EXECUTION (RENDER + MAC MINI)
            -- ═══════════════════════════════════════════════════════
            CREATE TABLE IF NOT EXISTS hybrid_workers (
                worker_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT DEFAULT 'mac_mini',
                status TEXT DEFAULT 'OFFLINE',
                version TEXT DEFAULT '1.0.0',
                platform TEXT DEFAULT 'darwin',
                cpu_cores INTEGER DEFAULT 0,
                cpu_percent REAL DEFAULT 0.0,
                total_ram_mb REAL DEFAULT 0.0,
                avail_ram_mb REAL DEFAULT 0.0,
                current_workload TEXT DEFAULT '',
                capabilities_json TEXT DEFAULT '{}',
                token_hash TEXT NOT NULL,
                token_prefix TEXT DEFAULT '',
                revoked INTEGER DEFAULT 0,
                last_heartbeat_at REAL DEFAULT 0.0,
                lease_expires_at REAL DEFAULT 0.0,
                registered_at REAL DEFAULT 0.0,
                updated_at REAL DEFAULT 0.0
            );

            CREATE TABLE IF NOT EXISTS hybrid_jobs (
                job_id TEXT PRIMARY KEY,
                job_type TEXT NOT NULL,
                execution_mode TEXT DEFAULT 'AUTO',
                target_role TEXT DEFAULT 'mac_mini',
                assigned_worker_id TEXT,
                fencing_token INTEGER DEFAULT 0,
                status TEXT DEFAULT 'QUEUED',
                priority INTEGER DEFAULT 100,
                params_json TEXT DEFAULT '{}',
                progress_json TEXT DEFAULT '{}',
                checkpoint_json TEXT DEFAULT '{}',
                result_json TEXT DEFAULT '{}',
                retrieved_count INTEGER DEFAULT 0,
                persisted_count INTEGER DEFAULT 0,
                analysed_count INTEGER DEFAULT 0,
                failed_count INTEGER DEFAULT 0,
                retry_count INTEGER DEFAULT 0,
                max_retries INTEGER DEFAULT 5,
                wait_reason TEXT DEFAULT '',
                failure_reason TEXT DEFAULT '',
                created_by TEXT DEFAULT 'owner',
                created_at REAL DEFAULT 0.0,
                started_at REAL DEFAULT 0.0,
                last_heartbeat_at REAL DEFAULT 0.0,
                lease_expires_at REAL DEFAULT 0.0,
                completed_at REAL DEFAULT 0.0,
                updated_at REAL DEFAULT 0.0
            );
            CREATE INDEX IF NOT EXISTS idx_hybrid_jobs_status_prio ON hybrid_jobs(status, target_role, priority, created_at);
            CREATE INDEX IF NOT EXISTS idx_hybrid_jobs_worker ON hybrid_jobs(assigned_worker_id, status);

            CREATE TABLE IF NOT EXISTS hybrid_worker_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                worker_id TEXT NOT NULL,
                job_id TEXT DEFAULT '',
                level TEXT DEFAULT 'INFO',
                message TEXT NOT NULL,
                created_at REAL DEFAULT 0.0
            );
            CREATE INDEX IF NOT EXISTS idx_hybrid_worker_logs_wid ON hybrid_worker_logs(worker_id, id DESC);

            CREATE TABLE IF NOT EXISTS telegram_session_leases (
                session_key TEXT PRIMARY KEY,
                owner_worker_id TEXT NOT NULL,
                owner_role TEXT DEFAULT 'render',
                fencing_token INTEGER DEFAULT 1,
                lease_expires_at REAL DEFAULT 0.0,
                updated_at REAL DEFAULT 0.0
            );
        ''')
        self.conn.commit()

        # Auto-recover stalled scan jobs and scheduled executions from previous server crash/restart
        try:
            self.cursor.execute("DROP INDEX IF EXISTS idx_intercepted_grp_msg;")
            self.conn.commit()
        except Exception:
            pass

        # Idempotent additive migration for 10M checkpoint/stage tracking columns on scan_jobs
        for col_name, col_type in [
            ("phase", "TEXT DEFAULT 'IDLE'"),
            ("cursor_offset_id", "INTEGER DEFAULT 0"),
            ("min_msg_id", "INTEGER DEFAULT 0"),
            ("max_msg_id", "INTEGER DEFAULT 0"),
            ("last_committed_batch", "INTEGER DEFAULT 0"),
            ("retrieved_count", "INTEGER DEFAULT 0"),
            ("persisted_count", "INTEGER DEFAULT 0"),
            ("analysed_count", "INTEGER DEFAULT 0"),
            ("pending_analysis_count", "INTEGER DEFAULT 0"),
            ("failed_count", "INTEGER DEFAULT 0"),
            ("skipped_count", "INTEGER DEFAULT 0"),
            ("retry_count", "INTEGER DEFAULT 0"),
            ("last_checkpoint_at", "TIMESTAMP"),
            ("analysis_cursor_id", "INTEGER DEFAULT 0"),
            ("target_known", "INTEGER DEFAULT 0"),
            ("recovery_info", "TEXT DEFAULT '{}'"),
        ]:
            try:
                self.cursor.execute(f"ALTER TABLE scan_jobs ADD COLUMN {col_name} {col_type};")
                self.conn.commit()
            except Exception:
                pass

        try:
            now_iso = datetime.now().isoformat()
            self.cursor.execute('''
                UPDATE scan_jobs
                SET status = 'FAILED',
                    phase = 'FAILED',
                    error_info = 'Server restarted during processing (Resume available from cursor)',
                    completed_at = ?,
                    updated_at = ?
                WHERE status IN ('CONNECTING', 'PROCESSING', 'VALIDATING', 'QUEUED', 'STARTING', 'RUNNING', 'RETRIEVING', 'ANALYSING', 'VERIFYING', 'RETRYING', 'WAITING_FOR_TELEGRAM', 'RETRYING_CONNECTION', 'DATABASE_RETRY', 'RECOVERING_JOB', 'STOPPING')
            ''', (now_iso, now_iso))
            self.cursor.execute('''
                UPDATE recon_schedule_executions
                SET final_status = 'FAILED',
                    error_details = 'Server restarted during scheduled scan processing',
                    completion_time = ?
                WHERE final_status IN ('STARTING', 'RUNNING', 'SCHEDULED')
            ''', (now_iso,))
            self.cursor.execute('''
                UPDATE recon_schedules
                SET last_run_status = 'FAILED',
                    updated_at = ?
                WHERE last_run_status IN ('STARTING', 'RUNNING')
            ''', (now_iso,))
            self.cursor.execute('''
                UPDATE siphon_collection_jobs
                SET status = 'stopped',
                    updated_at = ?
                WHERE status = 'running'
            ''', (now_iso,))
            self.cursor.execute('''
                UPDATE multi_group_dispatch_jobs
                SET status = 'stopped'
                WHERE status = 'running'
            ''')
            self.cursor.execute('''
                SELECT id, file_path FROM vc_recordings
                WHERE state IN ('RECORDING', 'PAUSED', 'FINALIZING', 'UPLOADING')
            ''')
            interrupted_recs = self.cursor.fetchall()
            for rec_id, rec_path in interrupted_recs:
                has_playable = bool(rec_path and os.path.exists(rec_path) and os.path.getsize(rec_path) > 512)
                err_note = (
                    "Server restarted before upload completed (Retry Upload available)"
                    if has_playable
                    else "Server restarted during active recording"
                )
                self.cursor.execute(
                    '''UPDATE vc_recordings
                       SET state = 'FAILED',
                           stopped_at = COALESCE(stopped_at, ?),
                           file_size_bytes = CASE WHEN ? > 0 THEN ? ELSE file_size_bytes END,
                           error_message = COALESCE(NULLIF(error_message, ''), ?)
                       WHERE id = ?''',
                    (
                        now_iso,
                        os.path.getsize(rec_path) if has_playable else 0,
                        os.path.getsize(rec_path) if has_playable else 0,
                        err_note,
                        rec_id,
                    ),
                )
            self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_sec_audit_ts ON security_audit_logs(timestamp DESC);")
            self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(timestamp DESC);")
            self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_grp ON audit_log(group_id);")
            self.conn.commit()
        except Exception:
            pass

        # Idempotent migration for Ghost Media Vault and Complete Message Ingestion columns in intercepted_messages
        for col_name, col_type in [
            ("media_path", "TEXT"),
            ("file_name", "TEXT"),
            ("file_size", "INTEGER DEFAULT 0"),
            ("file_hash", "TEXT"),
            ("event_type", "TEXT DEFAULT 'message'"),
            ("ingestion_timestamp", "TIMESTAMP"),
            ("processing_status", "TEXT DEFAULT 'completed'"),
            ("processing_result", "TEXT DEFAULT 'ok'"),
            ("reply_to_msg_id", "INTEGER"),
            ("raw_metadata", "TEXT DEFAULT '{}'"),
        ]:
            try:
                self.cursor.execute(f"ALTER TABLE intercepted_messages ADD COLUMN {col_name} {col_type};")
                self.conn.commit()
            except Exception:
                pass

        # Idempotent migration for 100k AI Archetype, Circadian & Social Graph columns in group_member_reputation
        for col_name, col_type in [
            ("hourly_activity", "TEXT DEFAULT '[]'"),
            ("persona_archetype", "TEXT DEFAULT 'CITIZEN'"),
            ("top_associates", "TEXT DEFAULT '[]'")
        ]:
            try:
                self.cursor.execute(f"ALTER TABLE group_member_reputation ADD COLUMN {col_name} {col_type};")
                self.conn.commit()
            except Exception:
                pass

        # Idempotent migration for Surveillance Radar Watchlist & Alert tables
        for tbl, col_name, col_type in [
            ("surveillance_watchlists", "is_active", "INTEGER DEFAULT 1"),
            ("surveillance_watchlists", "updated_at", "TIMESTAMP DEFAULT NULL"),
            ("surveillance_alerts", "message_id", "INTEGER DEFAULT 0"),
            ("surveillance_alerts", "is_acknowledged", "INTEGER DEFAULT 0"),
            ("surveillance_alerts", "detected_at", "TIMESTAMP DEFAULT NULL")
        ]:
            try:
                self.cursor.execute(f"ALTER TABLE {tbl} ADD COLUMN {col_name} {col_type};")
                self.conn.commit()
            except Exception:
                pass

        # Dedicated persistent sync state and idempotency index for Surveillance Radar
        try:
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS surveillance_sync_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    status TEXT DEFAULT 'IDLE',
                    last_sync_time TIMESTAMP,
                    rules_checked INTEGER DEFAULT 0,
                    messages_scanned INTEGER DEFAULT 0,
                    alerts_generated INTEGER DEFAULT 0,
                    target_scope TEXT DEFAULT 'ALL_AUTHORIZED',
                    error_detail TEXT DEFAULT '',
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            ''')
            self.cursor.execute('''
                INSERT OR IGNORE INTO surveillance_sync_state (id, status, rules_checked, messages_scanned, alerts_generated)
                VALUES (1, 'IDLE', 0, 0, 0);
            ''')
            self.cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_surv_alerts_idempotency ON surveillance_alerts (watchlist_id, group_id, message_id);
            ''')
            self.cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_surv_alerts_ts ON surveillance_alerts (timestamp DESC);
            ''')
            self.conn.commit()
        except Exception:
            pass

        # Seed or sync master owner clearance
        try:
            from core.config import Config
            owner_user = Config.get_owner_username()
            owner_hash = Config.get_owner_pin()
            if owner_hash:
                owner_aliases = set(filter(None, [owner_user, "owner", "archfiend", "archfiend000"]))
                for u in owner_aliases:
                    self.cursor.execute(
                        '''INSERT INTO operator_clearances (username, pin_hash, role, status, assigned_by)
                           VALUES (?, ?, 'owner', 'active', 'system')
                           ON CONFLICT(username) DO UPDATE SET
                               pin_hash = excluded.pin_hash,
                               role = 'owner',
                               status = 'active',
                               updated_at = CURRENT_TIMESTAMP''',
                        (u, owner_hash)
                    )
                self.conn.commit()
        except Exception:
            pass

    @staticmethod
    def normalize_gid(gid: Any) -> int:
        """Canonicalize any Telegram group ID to positive integer without -100 or minus prefix."""
        if gid is None:
            return 0
        s = str(gid).replace("-100", "").replace("-", "").strip()
        try:
            return int(s) if s else 0
        except (ValueError, TypeError):
            return 0

    @staticmethod
    def get_group_id_variants(gid: Any) -> List[int]:
        """Return all common representations of a group ID to ensure 100% database match hit rate:
           e.g. for gid=-1001890044567 -> [-1001890044567, 1890044567, 1001890044567, -1890044567]
        """
        if gid is None:
            return [0]
        norm = DatabaseManager.normalize_gid(gid)
        if not norm:
            return [0]
        raw = 0
        try:
            raw = int(gid)
        except Exception:
            pass
        cands = [norm, -1000000000000 - norm if norm < 1000000000000 else int(f"-100{norm}"), int(f"100{norm}"), -norm]
        if raw:
            cands.insert(0, raw)
        seen = set()
        res = []
        for x in cands:
            if x not in seen:
                seen.add(x)
                res.append(x)
        return res

    async def log_action(self, user_id: int, username: str, first_name: str, group_id: int,
                         group_name: str, action: str, success: bool, reason: str = "", duration: int = 0):
        async with self.lock:
            try:
                await self._db_execute(
                    '''INSERT INTO banned_users
                    (user_id, username, first_name, group_id, group_name, action, success, reason, duration, banned_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(user_id, group_id, action) DO UPDATE SET
                        username = excluded.username,
                        first_name = excluded.first_name,
                        group_name = excluded.group_name,
                        success = excluded.success,
                        reason = excluded.reason,
                        duration = excluded.duration,
                        banned_at = excluded.banned_at''',
                    (user_id, username or '', first_name or '', group_id, group_name or '',
                     action, 1 if success else 0, reason, duration, datetime.now())
                )
            except Exception:
                pass

    async def add_warning(self, user_id: int, group_id: int, reason: str = "Spam / Policy Violation") -> int:
        async with self.lock:
            row = await self._db_fetchone('SELECT strikes FROM warnings WHERE user_id = ? AND group_id = ?', (user_id, group_id))
            strikes = (row[0] + 1) if row else 1
            await self._db_execute(
                '''INSERT INTO warnings (user_id, group_id, reason, strikes, last_warned_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id, group_id) DO UPDATE SET
                    reason = excluded.reason,
                    strikes = excluded.strikes,
                    last_warned_at = excluded.last_warned_at''',
                (user_id, group_id, reason, strikes, datetime.now())
            )
            return strikes

    async def get_warnings(self, group_id: int) -> List[Dict[str, Any]]:
        async with self.lock:
            rows = await self._db_fetchall('SELECT user_id, reason, strikes, last_warned_at FROM warnings WHERE group_id = ? ORDER BY strikes DESC', (group_id,))
            return [{"user_id": r[0], "reason": r[1], "strikes": r[2], "last_warned_at": str(r[3]) if r[3] else None} for r in rows]

    async def clear_warning(self, user_id: int, group_id: int):
        async with self.lock:
            await self._db_execute('DELETE FROM warnings WHERE user_id = ? AND group_id = ?', (user_id, group_id))

    async def save_scraped_leads(self, leads: List[Dict[str, Any]], group_id: int, group_title: str) -> int:
        async with self.lock:
            now_dt = datetime.now()
            tuples = [
                (l["id"], l.get("username", ""), l.get("full_name", ""), 1 if l.get("is_premium", False) else 0,
                 str(l.get("last_seen", "") or ""), group_id, group_title, now_dt)
                for l in leads if l.get("id")
            ]
            if not tuples:
                return 0
            await self._db_executemany(
                '''INSERT INTO scraped_leads
                (user_id, username, full_name, is_premium, last_seen, source_group_id, source_group_title, scraped_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    username = excluded.username,
                    full_name = excluded.full_name,
                    is_premium = excluded.is_premium,
                    last_seen = excluded.last_seen,
                    source_group_id = excluded.source_group_id,
                    source_group_title = excluded.source_group_title,
                    scraped_at = excluded.scraped_at''',
                tuples
            )
            return len(tuples)

    async def get_scraped_leads(self, limit: int = 200) -> List[Dict[str, Any]]:
        async with self.lock:
            rows = await self._db_fetchall('SELECT user_id, username, full_name, is_premium, last_seen, source_group_title, scraped_at FROM scraped_leads ORDER BY scraped_at DESC LIMIT ?', (limit,))
            return [{
                "user_id": r[0], "username": r[1], "full_name": r[2],
                "is_premium": bool(r[3]), "last_seen": r[4], "source_group": r[5], "scraped_at": str(r[6]) if r[6] else None
            } for r in rows]

    async def start_session(self, session_id: str, group_id: int, group_name: str,
                            total: int, mode: str, action: str = "ban"):
        async with self.lock:
            now = datetime.now()
            await self._db_execute(
                '''INSERT INTO sessions
                (session_id, group_id, group_name, action, total_members, status, mode, started_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'in_progress', ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    group_id = excluded.group_id,
                    group_name = excluded.group_name,
                    action = excluded.action,
                    total_members = excluded.total_members,
                    status = excluded.status,
                    mode = excluded.mode,
                    started_at = excluded.started_at,
                    updated_at = excluded.updated_at''',
                (session_id, group_id, group_name, action, total, mode, now, now)
            )

    async def update_session_progress(self, session_id: str, processed: int, success: int, failed: int, status: str = "in_progress"):
        async with self.lock:
            await self._db_execute(
                '''UPDATE sessions
                SET processed = ?, success_count = ?, failed_count = ?, status = ?, updated_at = ?
                WHERE session_id = ?''',
                (processed, success, failed, status, datetime.now(), session_id)
            )

    async def complete_session(self, session_id: str, status: str = "completed"):
        async with self.lock:
            now = datetime.now()
            await self._db_execute(
                '''UPDATE sessions
                SET status = ?, completed_at = ?, updated_at = ?
                WHERE session_id = ?''',
                (status, now, now, session_id)
            )

    async def get_processed_user_ids(self, group_id: int, action: str = "ban") -> Set[int]:
        async with self.lock:
            rows = await self._db_fetchall('SELECT user_id FROM banned_users WHERE group_id = ? AND action = ?', (group_id, action))
            return {r[0] for r in rows}

    async def get_incomplete_sessions(self) -> List[Dict[str, Any]]:
        async with self.lock:
            rows = await self._db_fetchall(
                "SELECT session_id, group_id, group_name, action, total_members, processed, success_count, failed_count, status, mode, started_at "
                "FROM sessions WHERE status IN ('in_progress', 'paused') ORDER BY updated_at DESC"
            )
            columns = ["session_id", "group_id", "group_name", "action", "total_members", "processed", "success_count", "failed_count", "status", "mode", "started_at"]
            return [dict(zip(columns, row)) for row in rows]

    async def get_whitelist(self) -> Set[int]:
        async with self.lock:
            rows = await self._db_fetchall('SELECT user_id FROM whitelist')
            return {r[0] for r in rows}

    async def add_to_whitelist(self, user_id: int, username: str = "", note: str = ""):
        async with self.lock:
            await self._db_execute(
                '''INSERT INTO whitelist (user_id, username, note) VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET username = excluded.username, note = excluded.note''',
                (user_id, username, note)
            )

    async def remove_from_whitelist(self, user_id: int):
        async with self.lock:
            await self._db_execute('DELETE FROM whitelist WHERE user_id = ?', (user_id,))

    async def get_stats(self) -> Dict[str, Any]:
        async with self.lock:
            row = await self._db_fetchone('SELECT COUNT(*), SUM(CASE WHEN success=1 THEN 1 ELSE 0 END) FROM banned_users')
            total, success = row if row else (0, 0)
            row_s = await self._db_fetchone("SELECT COUNT(*) FROM sessions WHERE status = 'completed'")
            completed_sessions = row_s[0] if row_s else 0
            row_w = await self._db_fetchone('SELECT COUNT(*) FROM whitelist')
            whitelist_count = row_w[0] if row_w else 0
            row_l = await self._db_fetchone('SELECT COUNT(*) FROM scraped_leads')
            scraped_leads_count = row_l[0] if row_l else 0

            return {
                "total_actions": total or 0,
                "successful_actions": success or 0,
                "failed_actions": (total or 0) - (success or 0),
                "completed_sessions": completed_sessions or 0,
                "whitelisted_users": whitelist_count or 0,
                "scraped_leads": scraped_leads_count or 0
            }

    async def log_audit(self, group_id: int, level: str, message: str):
        async with self.lock:
            try:
                await self._db_execute(
                    'INSERT INTO audit_log (group_id, level, message) VALUES (?, ?, ?)',
                    (group_id, level, message)
                )
            except Exception:
                pass

    async def set_defcon(self, group_id: int, level: int, slowmode_seconds: int = 0) -> int:
        async with self.lock:
            await self._db_execute(
                '''INSERT INTO defcon_config (group_id, level, slowmode_seconds, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(group_id) DO UPDATE SET
                    level=excluded.level,
                    slowmode_seconds=excluded.slowmode_seconds,
                    updated_at=excluded.updated_at''',
                (group_id, level, slowmode_seconds, datetime.now())
            )
            return level

    async def get_defcon(self, group_id: int) -> Dict[str, Any]:
        async with self.lock:
            row = await self._db_fetchone('SELECT level, slowmode_seconds, auto_captcha, auto_kick_spammers, updated_at FROM defcon_config WHERE group_id = ?', (group_id,))
            if row:
                return {
                    "group_id": group_id, "level": row[0], "slowmode_seconds": row[1],
                    "auto_captcha": bool(row[2]), "auto_kick_spammers": bool(row[3]),
                    "updated_at": str(row[4])
                }
            return {
                "group_id": group_id, "level": 5, "slowmode_seconds": 0,
                "auto_captcha": False, "auto_kick_spammers": True,
                "updated_at": str(datetime.now())
            }

    async def log_ai_threat(self, group_id: int, user_id: int, username: str, threat_type: str, confidence: int, reason: str, action: str):
        async with self.lock:
            try:
                await self._db_execute(
                    '''INSERT INTO ai_threat_logs (group_id, user_id, username, threat_type, confidence, reason, action_taken, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                    (group_id, user_id, username or '', threat_type, confidence, reason, action, datetime.now())
                )
            except Exception:
                pass

    async def get_ai_threat_logs(self, group_id: int, limit: int = 30) -> List[Dict[str, Any]]:
        async with self.lock:
            rows = await self._db_fetchall(
                '''SELECT id, user_id, username, threat_type, confidence, reason, action_taken, timestamp
                FROM ai_threat_logs WHERE group_id = ? ORDER BY id DESC LIMIT ?''',
                (group_id, limit)
            )
            return [{
                "id": r[0], "user_id": r[1], "username": r[2], "threat_type": r[3],
                "confidence": r[4], "reason": r[5], "action_taken": r[6], "timestamp": str(r[7])
            } for r in rows]

    async def batch_record_activity(self, counts: Dict[Tuple[int, int, int], int]):
        """Flush aggregated activity heatmap deltas in a single short lock/transaction."""
        if not counts:
            return
        items = [
            (int(gid), int(hr), int(day), int(inc), int(inc))
            for (gid, hr, day), inc in counts.items()
            if gid and int(inc or 0) > 0
        ]
        if not items:
            return
        async with self.lock:
            try:
                await self._db_executemany(
                    '''INSERT INTO activity_analytics (group_id, hour, day, message_count)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(group_id, hour, day) DO UPDATE SET message_count = activity_analytics.message_count + excluded.message_count''',
                    [(g, h, d, c) for g, h, d, c, _ in items],
                )
            except Exception:
                pass

    async def record_activity(self, group_id: int, hour: int, day: int, increment: int = 1):
        async with self.lock:
            try:
                await self._db_execute(
                    '''INSERT INTO activity_analytics (group_id, hour, day, message_count)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(group_id, hour, day) DO UPDATE SET message_count = activity_analytics.message_count + ?''',
                    (group_id, hour, day, increment, increment)
                )
            except Exception:
                pass

    async def get_activity_heatmap(self, group_id: int) -> List[Dict[str, Any]]:
        async with self.lock:
            rows = await self._db_fetchall(
                'SELECT hour, day, message_count FROM activity_analytics WHERE group_id = ?',
                (group_id,)
            )
            return [{"hour": r[0], "day": r[1], "count": r[2]} for r in rows]

    async def create_broadcast(self, campaign_id: str, title: str, group_id: int, template: str, total: int):
        async with self.lock:
            await self._db_execute(
                '''INSERT INTO broadcast_campaigns
                (id, title, group_id, message_template, total_targets, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'running', ?)
                ON CONFLICT(id) DO UPDATE SET
                    title = excluded.title,
                    group_id = excluded.group_id,
                    message_template = excluded.message_template,
                    total_targets = excluded.total_targets,
                    status = excluded.status,
                    created_at = excluded.created_at''',
                (campaign_id, title, group_id, template, total, datetime.now())
            )

    async def update_broadcast_progress(self, campaign_id: str, sent: int, failed: int, status: str = 'running'):
        async with self.lock:
            now = datetime.now() if status == 'completed' else None
            await self._db_execute(
                '''UPDATE broadcast_campaigns
                SET sent_count = ?, failed_count = ?, status = ?, completed_at = COALESCE(?, completed_at)
                WHERE id = ?''',
                (sent, failed, status, now, campaign_id)
            )

    async def get_broadcast_campaigns(self, limit: int = 20) -> List[Dict[str, Any]]:
        async with self.lock:
            rows = await self._db_fetchall(
                '''SELECT id, title, group_id, total_targets, sent_count, failed_count, status, created_at, completed_at
                FROM broadcast_campaigns ORDER BY created_at DESC LIMIT ?''',
                (limit,)
            )
            return [{
                "id": r[0], "title": r[1], "group_id": r[2], "total": r[3],
                "sent": r[4], "failed": r[5], "status": r[6], "created_at": str(r[7]), "completed_at": str(r[8])
            } for r in rows]

    # ═══════════════════════════════════════════════════════
    #   GHOST VAULT & MESSAGE INTERCEPTION (ANTI-DELETE/EDIT)
    # ═══════════════════════════════════════════════════════
    @staticmethod
    def _clean_str(val, default="") -> str:
        if val is None:
            return default
        if isinstance(val, str):
            return val
        if hasattr(val, '_mock_name') or hasattr(val, 'mock_calls'):
            return default
        try:
            s = str(val)
            if 'MagicMock' in s or 'Mock' in s:
                return default
            return s
        except Exception:
            return default

    @staticmethod
    def _clean_int(val, default=0) -> int:
        if isinstance(val, int):
            return val
        try:
            return int(val)
        except Exception:
            return default

    @staticmethod
    def _clean_optional_int(val) -> Optional[int]:
        if val is None:
            return None
        if isinstance(val, int):
            return val
        try:
            return int(val)
        except Exception:
            return None

    @staticmethod
    def _to_naive_dt(val: Any) -> datetime:
        """Normalize int/float/str/aware datetime to naive UTC datetime compatible with both SQLite and PostgreSQL."""
        now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
        if val is None:
            return now_dt
        if isinstance(val, datetime):
            if val.tzinfo is not None:
                return val.astimezone(timezone.utc).replace(tzinfo=None)
            return val
        if isinstance(val, (int, float)):
            return datetime.fromtimestamp(val, tz=timezone.utc).replace(tzinfo=None)
        try:
            dt = datetime.fromisoformat(str(val).replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except Exception:
            return now_dt

    async def save_intercepted_message(self, group_id: int, group_title: str, message_id: int,
                                       user_id: int, full_name: str, username: str,
                                       text: str, media_type: str = "",
                                       media_path: str = "", file_name: str = "",
                                       file_size: int = 0, file_hash: str = "",
                                       date_sent: Optional[Any] = None,
                                       event_type: str = "message",
                                       processing_status: str = "completed",
                                       processing_result: str = "ok",
                                       reply_to_msg_id: Optional[int] = None,
                                       raw_metadata: Optional[Dict[str, Any]] = None,
                                       origin: str = "TELEGRAM_INBOUND"):
        """Store incoming message snapshot with checkpoint tracking, origin correlation, and auditable deduplication."""
        async with self.lock:
            try:
                c_gid = self._clean_int(group_id)
                c_mid = self._clean_int(message_id)
                c_uid = self._clean_int(user_id)
                c_gtitle = self._clean_str(group_title)
                c_fname = self._clean_str(full_name, "Anonymous")
                c_uname = self._clean_str(username)
                c_text = self._clean_str(text)
                c_mtype = self._clean_str(media_type)
                c_mpath = self._clean_str(media_path)
                c_filename = self._clean_str(file_name)
                c_fsize = self._clean_int(file_size)
                c_fhash = self._clean_str(file_hash)
                c_event_type = self._clean_str(event_type, "message")
                c_proc_status = self._clean_str(processing_status, "completed")
                c_proc_result = self._clean_str(processing_result, "ok")
                c_reply_to = self._clean_optional_int(reply_to_msg_id)
                c_origin = self._clean_str(origin, "TELEGRAM_INBOUND")

                event_ts = self._to_naive_dt(date_sent)
                now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
                safe_meta = {"origin": c_origin}
                if isinstance(raw_metadata, dict):
                    for mk, mv in raw_metadata.items():
                        safe_meta[str(mk)] = self._clean_str(mv) if not isinstance(mv, (int, float, bool, list, dict)) else mv
                raw_meta_str = json.dumps(safe_meta)

                inserted = False
                for attempt in range(3):
                    try:
                        rc = await self._db_execute(
                            '''INSERT OR IGNORE INTO intercepted_messages
                            (group_id, group_title, message_id, user_id, full_name, username, text, media_type,
                             media_path, file_name, file_size, file_hash, date_sent, event_type, ingestion_timestamp,
                             processing_status, processing_result, reply_to_msg_id, raw_metadata)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                            (c_gid, c_gtitle, c_mid, c_uid, c_fname,
                             c_uname, c_text, c_mtype,
                             c_mpath, c_filename, c_fsize, c_fhash,
                             event_ts, c_event_type, now_dt, c_proc_status,
                             c_proc_result, c_reply_to, raw_meta_str),
                            commit=False,
                        )
                        inserted = (rc > 0)
                        break
                    except sqlite3.OperationalError as op_err:
                        if ("locked" in str(op_err).lower() or "busy" in str(op_err).lower()) and attempt < 2:
                            await asyncio.sleep(0.05 * (2 ** attempt))
                            continue
                        raise

                # Checkpoint & Coverage Gap Tracking
                if c_gid:
                    cp = await self._db_fetchone(
                        '''SELECT last_message_id, total_ingested, known_coverage_gaps FROM message_ingestion_checkpoints WHERE group_id = ?''',
                        (c_gid,)
                    )
                    if cp:
                        last_id, tot, gaps_str = cp[0] or 0, cp[1] or 0, cp[2] or '[]'
                        try:
                            gaps = json.loads(gaps_str)
                            if not isinstance(gaps, list):
                                gaps = []
                        except Exception:
                            gaps = []
                        if c_mid > (last_id + 1) and last_id > 0:
                            gap_entry = {
                                "start_id": last_id + 1,
                                "end_id": c_mid - 1,
                                "detected_at": now_dt.isoformat(),
                                "status": "unrecovered"
                            }
                            if not any(g.get("start_id") == gap_entry["start_id"] and g.get("end_id") == gap_entry["end_id"] for g in gaps):
                                gaps.append(gap_entry)
                                if len(gaps) > 150:
                                    gaps = gaps[-150:]
                        new_max = max(last_id, c_mid)
                        await self._db_execute(
                            '''UPDATE message_ingestion_checkpoints
                               SET last_message_id = ?, last_event_timestamp = ?, last_ingestion_timestamp = ?,
                                   total_ingested = total_ingested + ?, known_coverage_gaps = ?
                               WHERE group_id = ?''',
                            (new_max, event_ts, now_dt, 1 if inserted else 0, json.dumps(gaps), c_gid),
                            commit=False,
                        )
                    else:
                        await self._db_execute(
                            '''INSERT INTO message_ingestion_checkpoints
                               (group_id, last_message_id, last_event_timestamp, last_ingestion_timestamp, total_ingested, known_coverage_gaps)
                               VALUES (?, ?, ?, ?, ?, '[]')
                               ON CONFLICT(group_id) DO UPDATE SET
                                   last_message_id = CASE WHEN excluded.last_message_id > message_ingestion_checkpoints.last_message_id THEN excluded.last_message_id ELSE message_ingestion_checkpoints.last_message_id END,
                                   total_ingested = message_ingestion_checkpoints.total_ingested + excluded.total_ingested''',
                            (c_gid, c_mid, event_ts, now_dt, 1 if inserted else 0),
                            commit=False,
                        )

                # Audit Log
                audit_status = "success" if inserted else "deduplicated"
                audit_detail = f"Message #{c_mid} {'ingested' if inserted else 'deduplicated'} ({c_event_type})"
                await self._db_execute(
                    '''INSERT INTO message_ingestion_audit
                    (event_type, group_id, group_title, message_id, status, detail, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?)''',
                    (c_event_type, c_gid, c_gtitle, c_mid, audit_status, audit_detail, now_dt),
                    commit=True,
                )
                return inserted
            except Exception as e:
                if self.backend == "sqlite" and self.conn is not None:
                    try:
                        self.conn.rollback()
                    except Exception:
                        pass
                self._failed_transactions = getattr(self, "_failed_transactions", 0) + 1
                self._last_db_error = str(e)
                logger.error(f"save_intercepted_message error: {e}")
                raise

    async def update_intercepted_message_media(self, group_id: Any, message_id: int,
                                               media_path: str = "", file_size: int = 0, file_hash: str = ""):
        """Update downloaded media metadata for an already-persisted intercepted message."""
        if not message_id:
            return
        async with self.lock:
            try:
                variants = self.get_group_id_variants(group_id) if group_id else [0]
                placeholders = ",".join("?" for _ in variants)
                await self._db_execute(
                    f'''UPDATE intercepted_messages
                    SET media_path = CASE WHEN ? != '' THEN ? ELSE media_path END,
                        file_size = CASE WHEN ? > 0 THEN ? ELSE file_size END,
                        file_hash = CASE WHEN ? != '' THEN ? ELSE file_hash END
                    WHERE group_id IN ({placeholders}) AND message_id = ?''',
                    tuple([
                        self._clean_str(media_path), self._clean_str(media_path),
                        self._clean_int(file_size), self._clean_int(file_size),
                        self._clean_str(file_hash), self._clean_str(file_hash),
                        *variants, self._clean_int(message_id)
                    ])
                )
            except Exception as e:
                logger.debug(f"update_intercepted_message_media note: {e}")

    async def batch_save_intercepted_messages(self, records: List[Dict[str, Any]]) -> int:
        """High-performance batch upsert for historical message scans with accurate persistence accounting & checkpoints."""
        if not records:
            return 0
        inserted_count = 0
        now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
        async with self.lock:
            try:
                val_tuples = []
                group_stats: Dict[int, Dict[str, Any]] = {}
                for r in records:
                    gid = self._clean_int(r.get("group_id", 0))
                    mid = self._clean_int(r.get("message_id", 0))
                    if not gid or not mid:
                        continue
                    d_sent = self._to_naive_dt(r.get("date_sent") or r.get("date") or now_dt)
                    meta_obj = r.get("raw_metadata")
                    if isinstance(meta_obj, dict):
                        meta_str = json.dumps(meta_obj)
                    elif isinstance(meta_obj, str) and meta_obj.strip():
                        meta_str = meta_obj
                    else:
                        meta_str = json.dumps({"origin": self._clean_str(r.get("origin", "TELEGRAM_INBOUND"), "TELEGRAM_INBOUND")})

                    val_tuples.append((
                        gid,
                        self._clean_str(r.get("group_title", "")),
                        mid,
                        self._clean_int(r.get("user_id", 0)),
                        self._clean_str(r.get("full_name") or r.get("sender_name"), "Anonymous"),
                        self._clean_str(r.get("username") or r.get("sender_username")),
                        self._clean_str(r.get("text") or r.get("raw_text")),
                        self._clean_str(r.get("media_type")),
                        self._clean_str(r.get("media_path")),
                        self._clean_str(r.get("file_name")),
                        self._clean_int(r.get("file_size", 0)),
                        self._clean_str(r.get("file_hash")),
                        d_sent,
                        self._clean_str(r.get("event_type", "historical"), "historical"),
                        now_dt,
                        self._clean_str(r.get("processing_status", "completed"), "completed"),
                        self._clean_str(r.get("processing_result", "ok"), "ok"),
                        self._clean_optional_int(r.get("reply_to_msg_id")),
                        meta_str
                    ))
                    if gid not in group_stats:
                        group_stats[gid] = {"max_mid": mid, "min_mid": mid, "count": 1, "last_date": d_sent}
                    else:
                        group_stats[gid]["max_mid"] = max(group_stats[gid]["max_mid"], mid)
                        group_stats[gid]["min_mid"] = min(group_stats[gid]["min_mid"], mid)
                        group_stats[gid]["count"] += 1
                        if d_sent > group_stats[gid]["last_date"]:
                            group_stats[gid]["last_date"] = d_sent

                if not val_tuples:
                    return 0

                if self.backend == "postgres" and self.pg is not None:
                    await self._ensure_ready()
                    inserted_count = await self.pg.bulk_insert_intercepted_messages(val_tuples)
                else:
                    last_sqlite_err: Optional[Exception] = None
                    for attempt in range(5):
                        try:
                            inserted_count = await self._db_executemany(
                                '''INSERT OR IGNORE INTO intercepted_messages
                                (group_id, group_title, message_id, user_id, full_name, username, text, media_type,
                                 media_path, file_name, file_size, file_hash, date_sent, event_type, ingestion_timestamp,
                                 processing_status, processing_result, reply_to_msg_id, raw_metadata)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                                val_tuples,
                                commit=False,
                            )
                            last_sqlite_err = None
                            break
                        except sqlite3.OperationalError as op_err:
                            last_sqlite_err = op_err
                            if ("locked" in str(op_err).lower() or "busy" in str(op_err).lower()) and attempt < 4:
                                await asyncio.sleep(0.05 * (2 ** attempt))
                                continue
                            raise
                    if last_sqlite_err is not None:
                        raise last_sqlite_err

                # Update checkpoints per group using actual persisted count when single-group batch
                single_gid = len(group_stats) == 1
                for gid, stat in group_stats.items():
                    delta_inc = inserted_count if single_gid else stat["count"]
                    chk = await self._db_fetchone(
                        '''SELECT last_message_id, total_ingested FROM message_ingestion_checkpoints WHERE group_id = ?''',
                        (gid,)
                    )
                    if chk:
                        new_max = max(chk[0] or 0, stat["max_mid"])
                        await self._db_execute(
                            '''UPDATE message_ingestion_checkpoints
                               SET last_message_id = ?, last_event_timestamp = ?, last_ingestion_timestamp = ?,
                                   total_ingested = total_ingested + ?
                               WHERE group_id = ?''',
                            (new_max, stat["last_date"], now_dt, max(0, int(delta_inc)), gid),
                            commit=(self.backend == "postgres"),
                        )
                    else:
                        await self._db_execute(
                            '''INSERT INTO message_ingestion_checkpoints
                               (group_id, last_message_id, last_event_timestamp, last_ingestion_timestamp, total_ingested, known_coverage_gaps)
                               VALUES (?, ?, ?, ?, ?, '[]')
                               ON CONFLICT(group_id) DO UPDATE SET
                                   last_message_id = CASE WHEN excluded.last_message_id > message_ingestion_checkpoints.last_message_id THEN excluded.last_message_id ELSE message_ingestion_checkpoints.last_message_id END,
                                   total_ingested = message_ingestion_checkpoints.total_ingested + excluded.total_ingested''',
                            (gid, stat["max_mid"], stat["last_date"], now_dt, max(0, int(delta_inc))),
                            commit=(self.backend == "postgres"),
                        )

                if self.backend == "sqlite" and self.conn is not None:
                    await self._run_sqlite_in_thread(self.conn.commit)
            except Exception as e:
                if self.backend == "sqlite" and self.conn is not None:
                    try:
                        await self._run_sqlite_in_thread(self.conn.rollback)
                    except Exception:
                        pass
                self._failed_transactions = getattr(self, "_failed_transactions", 0) + 1
                logger.error(f"batch_save_intercepted_messages error: {e}")
                raise
        return inserted_count

    async def resolve_coverage_gap(self, group_id: int, start_id: int, end_id: int,
                                   status: str = "recovered", detail: str = ""):
        """Mark a known coverage gap as resolved or update its recovery state in checkpoints."""
        async with self.lock:
            try:
                c_gid = self._clean_int(group_id)
                row = await self._db_fetchone(
                    '''SELECT known_coverage_gaps FROM message_ingestion_checkpoints WHERE group_id = ?''',
                    (c_gid,)
                )
                if row and row[0]:
                    try:
                        gaps = json.loads(row[0])
                        if not isinstance(gaps, list):
                            gaps = []
                    except Exception:
                        gaps = []
                    now_iso = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
                    new_gaps = []
                    for g in gaps:
                        if g.get("start_id") == start_id and g.get("end_id") == end_id:
                            g["status"] = status
                            if status == "recovered":
                                g["recovered_at"] = now_iso
                            if detail:
                                g["detail"] = self._clean_str(detail)[:240]
                        new_gaps.append(g)
                    if len(new_gaps) > 150:
                        new_gaps = new_gaps[-150:]
                    await self._db_execute(
                        '''UPDATE message_ingestion_checkpoints SET known_coverage_gaps = ? WHERE group_id = ?''',
                        (json.dumps(new_gaps), c_gid)
                    )
            except Exception as e:
                logger.debug(f"resolve_coverage_gap error: {e}")

    async def record_coverage_gap(self, group_id: int, start_id: int, end_id: int,
                                  status: str = "unrecovered", detail: str = ""):
        """Persist a newly detected or inaccessible gap interval in checkpoints cleanly without duplicates."""
        async with self.lock:
            try:
                c_gid = self._clean_int(group_id)
                s_id = self._clean_int(start_id)
                e_id = self._clean_int(end_id)
                if not c_gid or e_id < s_id:
                    return
                now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
                row = await self._db_fetchone(
                    '''SELECT known_coverage_gaps FROM message_ingestion_checkpoints WHERE group_id = ?''',
                    (c_gid,)
                )
                entry = {
                    "start_id": s_id,
                    "end_id": e_id,
                    "detected_at": now_dt.isoformat(),
                    "status": self._clean_str(status, "unrecovered"),
                }
                if detail:
                    entry["detail"] = self._clean_str(detail)[:240]
                if row:
                    try:
                        gaps = json.loads(row[0] or "[]")
                        if not isinstance(gaps, list):
                            gaps = []
                    except Exception:
                        gaps = []
                    updated = False
                    for g in gaps:
                        if g.get("start_id") == s_id and g.get("end_id") == e_id:
                            g["status"] = entry["status"]
                            if detail:
                                g["detail"] = entry["detail"]
                            updated = True
                            break
                    if not updated:
                        gaps.append(entry)
                    if len(gaps) > 150:
                        gaps = gaps[-150:]
                    await self._db_execute(
                        '''UPDATE message_ingestion_checkpoints SET known_coverage_gaps = ? WHERE group_id = ?''',
                        (json.dumps(gaps), c_gid)
                    )
                else:
                    await self._db_execute(
                        '''INSERT INTO message_ingestion_checkpoints
                           (group_id, last_message_id, last_event_timestamp, last_ingestion_timestamp, total_ingested, known_coverage_gaps)
                           VALUES (?, 0, ?, ?, 0, ?)
                           ON CONFLICT(group_id) DO UPDATE SET known_coverage_gaps = excluded.known_coverage_gaps''',
                        (c_gid, now_dt, now_dt, json.dumps([entry]))
                    )
            except Exception as e:
                logger.debug(f"record_coverage_gap error: {e}")

    async def get_ingestion_checkpoints(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve persisted per-group message checkpoints for startup/reconnect reconciliation."""
        async with self.lock:
            try:
                rows = await self._db_fetchall(
                    '''SELECT group_id, last_message_id, last_event_timestamp, last_ingestion_timestamp, total_ingested, known_coverage_gaps
                       FROM message_ingestion_checkpoints
                       ORDER BY COALESCE(last_ingestion_timestamp, last_event_timestamp) DESC
                       LIMIT ?''',
                    (max(1, min(int(limit or 50), 200)),)
                )
                result = []
                for r in rows:
                    try:
                        gaps = json.loads(r[5] or "[]")
                        if not isinstance(gaps, list):
                            gaps = []
                    except Exception:
                        gaps = []
                    result.append({
                        "group_id": r[0],
                        "last_message_id": r[1] or 0,
                        "last_event_timestamp": str(r[2]) if r[2] else None,
                        "last_ingestion_timestamp": str(r[3]) if r[3] else None,
                        "total_ingested": r[4] or 0,
                        "known_coverage_gaps": gaps,
                    })
                return result
            except Exception as e:
                logger.debug(f"get_ingestion_checkpoints error: {e}")
                return []

    @staticmethod
    def _sanitize_forensic_text(val: Optional[Any], max_len: int = 400) -> str:
        """Sanitize forensic strings so credentials, MTProto session strings, tokens, and phone numbers are never stored."""
        if val is None:
            return ""
        s = str(val).replace("\x00", "")
        s = re.sub(r"\b1[A-Za-z0-9+/=_-]{40,}\b", "[REDACTED_SESSION]", s)
        s = re.sub(r"(?:session_string|api_hash|owner_pin|password|token|authorization)\s*[=:]\s*['\"]?[^\s'\";]+", "[REDACTED_CRED]", s, flags=re.IGNORECASE)
        s = re.sub(r"\b[0-9a-fA-F]{32,}\b", "[REDACTED_HEX]", s)
        s = re.sub(r"\+\d{7,15}\b", "+[REDACTED_PHONE]", s)
        return s[:max_len]

    async def record_forensic_event(
        self,
        event_type: str,
        *,
        process_id: int = 0,
        process_started_at: Optional[Any] = None,
        worker_id: str = "",
        client_instance_id: str = "",
        mtproto_session_id: str = "",
        failure_class: str = "",
        connection_state: str = "",
        exception_class: str = "",
        error_message: str = "",
        reconnect_attempt: int = 0,
        reconnect_result: str = "",
        queue_size: int = 0,
        processing_state: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Persist a sanitized, structured ingestion lifecycle/diagnostic event for post-mortem analysis."""
        if getattr(self, "_closed", False):
            return
        async with self.lock:
            try:
                now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
                proc_ts = self._to_naive_dt(process_started_at) if process_started_at else None
                safe_meta = {}
                if isinstance(metadata, dict):
                    for k, v in metadata.items():
                        safe_meta[self._sanitize_forensic_text(k, 64)] = (
                            self._sanitize_forensic_text(v, 240)
                            if isinstance(v, str)
                            else v
                        )
                await self._db_execute(
                    '''INSERT INTO ingestion_forensic_events
                       (process_id, process_started_at, worker_id, client_instance_id, mtproto_session_id,
                        event_type, failure_class, connection_state, exception_class, error_message,
                        reconnect_attempt, reconnect_result, queue_size, processing_state, metadata, timestamp)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        self._clean_int(process_id),
                        proc_ts,
                        self._sanitize_forensic_text(worker_id, 128),
                        self._sanitize_forensic_text(client_instance_id, 64),
                        self._sanitize_forensic_text(mtproto_session_id, 64),
                        self._sanitize_forensic_text(event_type, 80),
                        self._sanitize_forensic_text(failure_class, 64),
                        self._sanitize_forensic_text(connection_state, 64),
                        self._sanitize_forensic_text(exception_class, 80),
                        self._sanitize_forensic_text(error_message, 400),
                        self._clean_int(reconnect_attempt),
                        self._sanitize_forensic_text(reconnect_result, 120),
                        self._clean_int(queue_size),
                        self._sanitize_forensic_text(processing_state, 120),
                        json.dumps(safe_meta),
                        now_dt,
                    ),
                )
                self._forensic_write_counter = getattr(self, "_forensic_write_counter", 0) + 1
                if (self._forensic_write_counter % 100) == 0:
                    if self.backend == "postgres":
                        await self._db_execute(
                            '''DELETE FROM ingestion_forensic_events
                               WHERE id NOT IN (
                                   SELECT id FROM ingestion_forensic_events ORDER BY id DESC LIMIT 4000
                               )'''
                        )
                    else:
                        cutoff = await self._db_fetchone(
                            '''SELECT id FROM ingestion_forensic_events ORDER BY id DESC LIMIT 1 OFFSET 4000'''
                        )
                        if cutoff and cutoff[0] is not None:
                            await self._db_execute(
                                '''DELETE FROM ingestion_forensic_events WHERE id <= ?''',
                                (cutoff[0],),
                            )
            except Exception as e:
                logger.debug(f"record_forensic_event note: {e}")

    def record_forensic_event_sync(
        self,
        event_type: str,
        *,
        process_id: int = 0,
        worker_id: str = "",
        failure_class: str = "",
        connection_state: str = "",
        error_message: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Best-effort synchronous forensic insert for OS signal handlers (SIGTERM/SIGINT) on SQLite."""
        if getattr(self, "_closed", False) or self.backend != "sqlite" or self.conn is None:
            return
        try:
            now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
            self.cursor.execute(
                '''INSERT INTO ingestion_forensic_events
                   (process_id, worker_id, event_type, failure_class, connection_state, error_message, metadata, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                (
                    self._clean_int(process_id),
                    self._sanitize_forensic_text(worker_id, 128),
                    self._sanitize_forensic_text(event_type, 80),
                    self._sanitize_forensic_text(failure_class, 64),
                    self._sanitize_forensic_text(connection_state, 64),
                    self._sanitize_forensic_text(error_message, 400),
                    json.dumps(metadata or {}),
                    now_dt,
                ),
            )
            self.conn.commit()
        except Exception:
            pass

    async def get_forensic_events(
        self,
        limit: int = 100,
        event_type: Optional[str] = None,
        failure_class: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve sanitized recent ingestion forensic events newest-first."""
        async with self.lock:
            try:
                clauses: List[str] = []
                params: List[Any] = []
                if event_type:
                    clauses.append("event_type = ?")
                    params.append(self._clean_str(event_type))
                if failure_class:
                    clauses.append("failure_class = ?")
                    params.append(self._clean_str(failure_class))
                where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
                safe_limit = max(1, min(int(limit or 100), 500))
                params.append(safe_limit)
                rows = await self._db_fetchall(
                    f'''SELECT id, process_id, process_started_at, worker_id, client_instance_id,
                               mtproto_session_id, event_type, failure_class, connection_state,
                               exception_class, error_message, reconnect_attempt, reconnect_result,
                               queue_size, processing_state, metadata, timestamp
                        FROM ingestion_forensic_events{where_sql}
                        ORDER BY id DESC LIMIT ?''',
                    tuple(params),
                )
                out = []
                for r in rows:
                    try:
                        meta_obj = json.loads(r[15] or "{}")
                    except Exception:
                        meta_obj = {}
                    out.append({
                        "id": r[0],
                        "process_id": r[1],
                        "process_started_at": str(r[2]) if r[2] else None,
                        "worker_id": r[3] or "",
                        "client_instance_id": r[4] or "",
                        "mtproto_session_id": r[5] or "",
                        "event_type": r[6],
                        "failure_class": r[7] or "",
                        "connection_state": r[8] or "",
                        "exception_class": r[9] or "",
                        "error_message": r[10] or "",
                        "reconnect_attempt": r[11] or 0,
                        "reconnect_result": r[12] or "",
                        "queue_size": r[13] or 0,
                        "processing_state": r[14] or "",
                        "metadata": meta_obj,
                        "timestamp": str(r[16]) if r[16] else None,
                    })
                return out
            except Exception as e:
                logger.debug(f"get_forensic_events error: {e}")
                return []

    async def log_ingestion_audit(self, event_type: str, group_id: int, group_title: str,
                                  message_id: int, status: str, detail: str = ""):
        """Log auditable record of ingestion events, deduplications, failures, and recoveries."""
        async with self.lock:
            try:
                await self._db_execute(
                    '''INSERT INTO message_ingestion_audit
                    (event_type, group_id, group_title, message_id, status, detail, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?)''',
                    (event_type, group_id, group_title or "", message_id, status, detail, datetime.now())
                )
            except Exception:
                pass

    async def get_ingestion_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent message ingestion audit logs."""
        async with self.lock:
            try:
                rows = await self._db_fetchall(
                    '''SELECT id, event_type, group_id, group_title, message_id, status, detail, timestamp
                    FROM message_ingestion_audit
                    ORDER BY id DESC LIMIT ?''',
                    (limit,)
                )
                return [{
                    "id": r[0], "event_type": r[1], "group_id": r[2], "group_title": r[3],
                    "message_id": r[4], "status": r[5], "detail": r[6], "timestamp": str(r[7])
                } for r in rows]
            except Exception as e:
                logger.debug(f"get_ingestion_audit_logs error: {e}")
                return []

    async def get_ingestion_health(self, group_id: Optional[int] = None) -> Dict[str, Any]:
        """Audit ingestion health, coverage status, backlog and gaps using partial indexes."""
        async with self.lock:
            where_gid = ""
            params: List[Any] = []
            gid_placeholders = ""
            variants: List[int] = []
            if group_id:
                variants = self.get_group_id_variants(group_id)
                gid_placeholders = ",".join("?" for _ in variants)
                where_gid = f" WHERE group_id IN ({gid_placeholders})"
                params.extend(variants)

            row_m = await self._db_fetchone(f"SELECT COUNT(*) FROM intercepted_messages{where_gid}", tuple(params))
            total_messages = (row_m[0] or 0) if row_m else 0

            row_e = await self._db_fetchone("SELECT COUNT(*) FROM intercepted_messages WHERE is_edited = 1" + (f" AND group_id IN ({gid_placeholders})" if group_id else ""), tuple(params) if group_id else ())
            total_edits = (row_e[0] or 0) if row_e else 0

            row_d = await self._db_fetchone("SELECT COUNT(*) FROM intercepted_messages WHERE is_deleted = 1" + (f" AND group_id IN ({gid_placeholders})" if group_id else ""), tuple(params) if group_id else ())
            total_deletions = (row_d[0] or 0) if row_d else 0

            # O(1) bounded tail lookup instead of full-table MAX(COALESCE(...)) scan
            max_id_row = await self._db_fetchone(f"SELECT MAX(id) FROM intercepted_messages{where_gid}", tuple(params))
            max_id_val = int(max_id_row[0] or 0) if (max_id_row and max_id_row[0]) else 0
            if max_id_val > 0:
                tail_floor = max(0, max_id_val - 200)
                tail_where = (where_gid + " AND id >= ?") if where_gid else " WHERE id >= ?"
                row_l = await self._db_fetchone(
                    f"SELECT MAX(COALESCE(ingestion_timestamp, date_sent)) FROM intercepted_messages{tail_where}",
                    tuple([*params, tail_floor]),
                )
                last_ingestion = row_l[0] if row_l else None
            else:
                last_ingestion = None

            row_f = await self._db_fetchone("SELECT COUNT(*) FROM message_ingestion_audit WHERE status = 'failed'")
            total_failures = (row_f[0] or 0) if row_f else 0

            fail_rows = await self._db_fetchall("SELECT id, event_type, group_id, message_id, status, detail, timestamp FROM message_ingestion_audit WHERE status = 'failed' ORDER BY id DESC LIMIT 10")
            recent_failures = [{
                "id": r[0], "event_type": r[1], "group_id": r[2], "message_id": r[3],
                "status": r[4], "detail": r[5], "timestamp": str(r[6])
            } for r in fail_rows]

            cp_query = "SELECT group_id, last_message_id, last_event_timestamp, last_ingestion_timestamp, total_ingested, known_coverage_gaps FROM message_ingestion_checkpoints"
            cp_params: List[Any] = []
            if group_id:
                cp_query += f" WHERE group_id IN ({gid_placeholders})"
                cp_params.extend(variants)
            cp_rows = await self._db_fetchall(cp_query, tuple(cp_params))
            checkpoints = []
            all_gaps = []
            for r in cp_rows:
                try:
                    gaps = json.loads(r[5] or '[]')
                except Exception:
                    gaps = []
                checkpoints.append({
                    "group_id": r[0],
                    "last_message_id": r[1],
                    "last_event_timestamp": str(r[2]) if r[2] else None,
                    "last_ingestion_timestamp": str(r[3]) if r[3] else None,
                    "total_ingested": r[4],
                    "gaps_count": len(gaps)
                })
                for g in gaps:
                    all_gaps.append({
                        "group_id": r[0],
                        **g
                    })

            status = "HEALTHY"
            if total_failures > 50 or len(all_gaps) > 10:
                status = "DEGRADED"

            return {
                "status": status,
                "total_ingested_messages": total_messages,
                "total_edits_captured": total_edits,
                "total_deletions_captured": total_deletions,
                "last_successful_ingestion": str(last_ingestion) if last_ingestion else None,
                "backlog_size": 0,
                "processing_failures_count": total_failures,
                "recent_failures": recent_failures,
                "known_coverage_gaps": all_gaps,
                "checkpoints": checkpoints,
                "disclaimer": "Deleted messages are preserved when intercepted prior to deletion; historical messages before account authorization cannot be retrieved by Telegram MTProto."
            }

    async def _resolve_active_group_variants(self, group_id: Any) -> List[int]:
        """Resolve only group_id representations present in intercepted_messages (avoids IN + TEMP B-TREE sorts at 1M-10M scale)."""
        variants = self.get_group_id_variants(group_id)
        active: List[int] = []
        for v in variants:
            hit = await self._db_fetchone(
                "SELECT 1 FROM intercepted_messages WHERE group_id = ? LIMIT 1",
                (v,),
            )
            if hit:
                active.append(v)
        return active

    async def get_stored_messages(self, group_id: Optional[int] = None, limit: int = 50, offset: int = 0, after_id: int = 0, before_id: int = 0) -> List[Dict[str, Any]]:
        """Retrieve persisted messages with O(log N) keyset (after_id / before_id) or bounded offset pagination."""
        clamped_limit = max(1, min(int(limit), 1000))
        clamped_offset = max(0, int(offset))
        async with self.lock:
            select_prefix = '''
                SELECT id, group_id, group_title, message_id, user_id, full_name, username, text,
                       media_type, media_path, file_name, file_size, file_hash, is_deleted, is_edited,
                       original_text, date_sent, date_deleted, date_edited, event_type,
                       reply_to_msg_id, processing_status, raw_metadata
                FROM intercepted_messages
            '''

            async def _fetch_for_gid(single_gid: Optional[int], lim: int, off: int) -> List[Tuple[Any, ...]]:
                params: List[Any] = []
                conds = []
                if single_gid is not None:
                    conds.append("group_id = ?")
                    params.append(single_gid)
                if after_id and int(after_id) > 0:
                    conds.append("message_id > ?")
                    params.append(int(after_id))
                if before_id and int(before_id) > 0:
                    conds.append("message_id < ?")
                    params.append(int(before_id))
                q = select_prefix
                if conds:
                    q += " WHERE " + " AND ".join(conds)
                if before_id and int(before_id) > 0:
                    q += " ORDER BY message_id DESC LIMIT ?"
                    params.append(lim)
                else:
                    q += " ORDER BY message_id DESC LIMIT ? OFFSET ?"
                    params.extend([lim, off])
                return await self._db_fetchall(q, tuple(params))

            if group_id:
                active_vars = await self._resolve_active_group_variants(group_id)
                if not active_vars:
                    rows = []
                elif len(active_vars) == 1:
                    rows = await _fetch_for_gid(active_vars[0], clamped_limit, clamped_offset)
                else:
                    merged: Dict[int, Tuple[Any, ...]] = {}
                    per_lim = clamped_limit + clamped_offset
                    for v in active_vars:
                        for r in await _fetch_for_gid(v, per_lim, 0):
                            mid_k = int(r[3] or 0)
                            if mid_k not in merged:
                                merged[mid_k] = r
                    rows = sorted(merged.values(), key=lambda x: int(x[3] or 0), reverse=True)[clamped_offset:clamped_offset + clamped_limit]
            else:
                rows = await _fetch_for_gid(None, clamped_limit, clamped_offset)
            result = []
            for r in reversed(rows):
                r_gid = r[1] or group_id or 0
                r_gtitle = r[2] or ""
                m_id = r[3]
                u_id = r[4]
                d_sent_str = str(r[16]) if r[16] else ""
                ts = 0.0
                if r[16]:
                    try:
                        ts = datetime.fromisoformat(str(r[16])).timestamp()
                    except Exception:
                        ts = time.time()
                meta = {}
                if len(r) > 22 and r[22]:
                    try:
                        meta = json.loads(r[22]) if isinstance(r[22], str) else {}
                    except Exception:
                        meta = {}
                m_type = r[8] or None
                m_url = None
                if m_type and r_gid and m_id:
                    raw_gid_s = str(abs(int(r_gid)))
                    bare_gid = raw_gid_s.replace("100", "", 1) if raw_gid_s.startswith("100") and len(raw_gid_s) > 5 else raw_gid_s
                    m_url = f"/api/media/preview/{bare_gid}/{m_id}"
                is_del = bool(r[13])
                is_ed = bool(r[14])
                result.append({
                    "id": r[0],
                    "group_id": r_gid,
                    "group_title": r_gtitle,
                    "message_id": m_id,
                    "user_id": u_id,
                    "is_self": meta.get("origin") == "WEBSITE_OUTBOUND",
                    "origin": meta.get("origin", "TELEGRAM_INBOUND"),
                    "full_name": r[5] or "Anonymous",
                    "username": r[6] or "",
                    "text": r[7] or "",
                    "raw_text": r[7] or "",
                    "date": d_sent_str[11:19] if len(d_sent_str) >= 19 else d_sent_str,
                    "timestamp": ts,
                    "is_threat": bool(meta.get("is_threat", False)),
                    "threat_type": meta.get("threat_type"),
                    "confidence": 0,
                    "reason": None,
                    "has_media": bool(m_type and m_type != "text"),
                    "media_type": m_type if (m_type and m_type != "text") else None,
                    "media_emoji": meta.get("media_emoji") or ("📎" if (m_type and m_type != "text") else None),
                    "file_name": r[10] or None,
                    "media_url": m_url if (m_type and m_type != "text") else None,
                    "is_reply": bool(r[20]),
                    "reply_to_msg_id": r[20],
                    "reply_to_sender": None,
                    "reply_to_text": None,
                    "reply_to_media_type": None,
                    "reactions": [],
                    "recent_reactors": [],
                    "is_deleted": is_del,
                    "is_edited": is_ed,
                    "original_text": r[15] or "",
                    "event_type": r[19] or "message",
                    "processing_status": r[21] or "completed"
                })
            return result

    async def mark_messages_deleted(self, group_id: Optional[int], message_ids: List[int]) -> List[Dict[str, Any]]:
        """Intercept deleted messages and mark them in the Ghost Vault."""
        if not message_ids:
            return []
        intercepted = []
        async with self.lock:
            try:
                placeholders = ','.join('?' * len(message_ids))
                if group_id:
                    variants = self.get_group_id_variants(group_id)
                    gid_placeholders = ','.join('?' for _ in variants)
                    rows = await self._db_fetchall(
                        f'''SELECT id, message_id, user_id, full_name, username, text, media_type,
                                   media_path, file_name, file_size, file_hash, date_sent, group_id, group_title
                        FROM intercepted_messages WHERE group_id IN ({gid_placeholders}) AND message_id IN ({placeholders})''',
                        tuple(list(variants) + list(message_ids))
                    )
                else:
                    rows = await self._db_fetchall(
                        f'''SELECT id, message_id, user_id, full_name, username, text, media_type,
                                   media_path, file_name, file_size, file_hash, date_sent, group_id, group_title
                        FROM intercepted_messages WHERE message_id IN ({placeholders})''',
                        tuple(message_ids)
                    )
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                matched_ids = []
                for r in rows:
                    matched_ids.append(r[0])
                    intercepted.append({
                        "id": r[0],
                        "message_id": r[1],
                        "group_id": r[12] or group_id,
                        "group_title": r[13] or "",
                        "user_id": r[2],
                        "full_name": r[3],
                        "sender_name": r[3],
                        "username": r[4],
                        "sender_username": r[4],
                        "text": r[5] or "",
                        "message_text": r[5] or "",
                        "original_text": r[5] or "",
                        "media_type": r[6] or "",
                        "media_path": r[7] or "",
                        "file_name": r[8] or "",
                        "file_size": r[9] or 0,
                        "file_hash": r[10] or "",
                        "date_sent": str(r[11]) if r[11] else "",
                        "timestamp": str(r[11]) if r[11] else "",
                        "date_deleted": now_str,
                        "deleted_at": now_str,
                        "is_deleted": True,
                        "is_edited": False
                    })

                if matched_ids:
                    id_placeholders = ','.join('?' * len(matched_ids))
                    now_dt = datetime.now()
                    await self._db_execute(
                        f'''UPDATE intercepted_messages
                        SET is_deleted = 1, date_deleted = ?, event_type = 'delete', processing_status = 'deleted'
                        WHERE id IN ({id_placeholders})''',
                        tuple([now_dt] + matched_ids),
                        commit=False,
                    )
                    audit_tuples = [
                        ("delete", rec.get("group_id", 0), rec.get("group_title", ""), rec.get("message_id", 0),
                         "success", f"Marked deleted message #{rec.get('message_id')}", now_dt)
                        for rec in intercepted
                    ]
                    await self._db_executemany(
                        '''INSERT INTO message_ingestion_audit
                        (event_type, group_id, group_title, message_id, status, detail, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?, ?)''',
                        audit_tuples,
                        commit=True,
                    )
            except Exception as e:
                logger.debug(f"mark_messages_deleted error: {e}")
        return intercepted

    async def mark_message_edited(self, group_id: Optional[int], message_id: int, new_text: str) -> Optional[Dict[str, Any]]:
        """Track edited messages preserving the original unedited text."""
        result = None
        async with self.lock:
            try:
                if group_id:
                    variants = self.get_group_id_variants(group_id)
                    gid_placeholders = ','.join('?' for _ in variants)
                    row = await self._db_fetchone(
                        f'''SELECT id, text, user_id, full_name, username, date_sent, group_id, group_title
                        FROM intercepted_messages WHERE group_id IN ({gid_placeholders}) AND message_id = ?''',
                        tuple(list(variants) + [message_id])
                    )
                else:
                    row = await self._db_fetchone(
                        '''SELECT id, text, user_id, full_name, username, date_sent, group_id, group_title
                        FROM intercepted_messages WHERE message_id = ?''',
                        (message_id,)
                    )
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                if row:
                    db_id = row[0]
                    orig_text = row[1] or ""
                    eff_gid = row[6] or group_id
                    gtitle = row[7] or ""
                    now_dt = datetime.now()
                    await self._db_execute(
                        '''UPDATE intercepted_messages
                        SET is_edited = 1, original_text = COALESCE(original_text, ?), text = ?, date_edited = ?,
                            event_type = 'edit', processing_status = 'edited'
                        WHERE id = ?''',
                        (orig_text, new_text or "", now_dt, db_id),
                        commit=False,
                    )
                    await self._db_execute(
                        '''INSERT INTO message_ingestion_audit
                        (event_type, group_id, group_title, message_id, status, detail, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?, ?)''',
                        ("edit", eff_gid, gtitle, message_id, "success", f"Intercepted edited message #{message_id}", now_dt),
                        commit=True,
                    )
                    result = {
                        "id": db_id,
                        "group_id": eff_gid,
                        "group_title": gtitle,
                        "message_id": message_id,
                        "user_id": row[2],
                        "full_name": row[3],
                        "sender_name": row[3],
                        "username": row[4],
                        "sender_username": row[4],
                        "original_text": orig_text,
                        "new_text": new_text or "",
                        "text": new_text or "",
                        "message_text": new_text or "",
                        "date_sent": str(row[5]) if row[5] else "",
                        "timestamp": str(row[5]) if row[5] else "",
                        "date_edited": now_str,
                        "edited_at": now_str,
                        "is_edited": True,
                        "is_deleted": False
                    }
            except Exception as e:
                logger.debug(f"mark_message_edited error: {e}")
        return result

    async def upsert_edited_message(self, group_id: int, group_title: str, message_id: int,
                                    user_id: int, full_name: str, username: str,
                                    new_text: str, date_sent: Optional[Any] = None) -> Optional[Dict[str, Any]]:
        """Persist an edit event even if the original message arrived before capture started."""
        existing = await self.mark_message_edited(group_id, message_id, new_text)
        if existing:
            return existing
        try:
            await self.save_intercepted_message(
                group_id=group_id or 0,
                group_title=group_title or "",
                message_id=message_id,
                user_id=user_id or 0,
                full_name=full_name or "Anonymous",
                username=username or "",
                text="",
                media_type="text",
                date_sent=date_sent,
                event_type="edit",
                processing_status="edited",
                processing_result="ok",
            )
            return await self.mark_message_edited(group_id, message_id, new_text)
        except Exception as e:
            logger.debug(f"upsert_edited_message error: {e}")
            return None

    async def get_ghost_messages(self, group_id: Optional[int] = None, filter_mode: str = 'all', limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve deleted and edited messages from the Ghost Vault."""
        async with self.lock:
            query = "SELECT id, group_id, group_title, message_id, user_id, full_name, username, text, media_type, media_path, file_name, file_size, file_hash, is_deleted, is_edited, original_text, date_sent, date_deleted, date_edited FROM intercepted_messages WHERE "
            params = []
            
            conds = []
            if group_id:
                variants = self.get_group_id_variants(group_id)
                gid_placeholders = ",".join("?" for _ in variants)
                conds.append(f"group_id IN ({gid_placeholders})")
                params.extend(variants)
            
            if filter_mode == 'deleted':
                conds.append("is_deleted = 1")
            elif filter_mode == 'edited':
                conds.append("is_edited = 1")
            else:
                conds.append("(is_deleted = 1 OR is_edited = 1)")
                
            query += " AND ".join(conds)
            query += " ORDER BY COALESCE(date_deleted, date_edited, date_sent) DESC LIMIT ?"
            params.append(limit)

            rows = await self._db_fetchall(query, tuple(params))
            return [{
                "id": r[0],
                "group_id": r[1],
                "group_title": r[2] or "",
                "message_id": r[3],
                "user_id": r[4],
                "full_name": r[5] or "Anonymous",
                "sender_name": r[5] or "Anonymous",
                "username": r[6] or "",
                "sender_username": r[6] or "",
                "text": r[7] or "",
                "message_text": r[7] or "",
                "new_text": r[7] or "",
                "media_type": r[8] or "",
                "media_path": r[9] or "",
                "file_name": r[10] or "",
                "file_size": r[11] or 0,
                "file_hash": r[12] or "",
                "is_deleted": bool(r[13]),
                "is_edited": bool(r[14]),
                "original_text": r[15] or "",
                "date_sent": str(r[16]) if r[16] else "",
                "timestamp": str(r[16]) if r[16] else "",
                "date_deleted": str(r[17]) if r[17] else "",
                "deleted_at": str(r[17]) if r[17] else "",
                "date_edited": str(r[18]) if r[18] else "",
                "edited_at": str(r[18]) if r[18] else ""
            } for r in rows]

    async def get_ghost_message_by_id(self, ghost_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve a specific intercepted message by its database primary key ID or message_id."""
        async with self.lock:
            sql = "SELECT id, group_id, group_title, message_id, user_id, full_name, username, text, media_type, media_path, file_name, file_size, file_hash, is_deleted, is_edited, original_text, date_sent, date_deleted, date_edited FROM intercepted_messages WHERE id = ? OR message_id = ? ORDER BY id DESC LIMIT 1"
            r = await self._db_fetchone(sql, (ghost_id, ghost_id))
            if not r:
                return None
            return {
                "id": r[0],
                "group_id": r[1],
                "group_title": r[2] or "",
                "message_id": r[3],
                "user_id": r[4],
                "full_name": r[5] or "Anonymous",
                "sender_name": r[5] or "Anonymous",
                "username": r[6] or "",
                "sender_username": r[6] or "",
                "text": r[7] or "",
                "message_text": r[7] or "",
                "new_text": r[7] or "",
                "media_type": r[8] or "",
                "media_path": r[9] or "",
                "file_name": r[10] or "",
                "file_size": r[11] or 0,
                "file_hash": r[12] or "",
                "is_deleted": bool(r[13]),
                "is_edited": bool(r[14]),
                "original_text": r[15] or "",
                "date_sent": str(r[16]) if r[16] else "",
                "timestamp": str(r[16]) if r[16] else "",
                "date_deleted": str(r[17]) if r[17] else "",
                "deleted_at": str(r[17]) if r[17] else "",
                "date_edited": str(r[18]) if r[18] else "",
                "edited_at": str(r[18]) if r[18] else ""
            }

    async def get_ghost_overlay_for_messages(self, group_id: Optional[int], message_ids: List[int]) -> Dict[int, Dict[str, Any]]:
        """Look up ghost vault status (is_deleted, is_edited, original_text) for a batch of message IDs."""
        if not message_ids:
            return {}
        result = {}
        async with self.lock:
            try:
                placeholders = ','.join('?' * len(message_ids))
                if group_id:
                    variants = self.get_group_id_variants(group_id)
                    gid_placeholders = ','.join('?' for _ in variants)
                    rows = await self._db_fetchall(
                        f'''SELECT id, message_id, is_deleted, is_edited, original_text, text, date_deleted, date_edited
                        FROM intercepted_messages
                        WHERE group_id IN ({gid_placeholders}) AND message_id IN ({placeholders}) AND (is_deleted = 1 OR is_edited = 1)''',
                        tuple(list(variants) + list(message_ids))
                    )
                else:
                    rows = await self._db_fetchall(
                        f'''SELECT id, message_id, is_deleted, is_edited, original_text, text, date_deleted, date_edited
                        FROM intercepted_messages
                        WHERE message_id IN ({placeholders}) AND (is_deleted = 1 OR is_edited = 1)''',
                        tuple(message_ids)
                    )
                for r in rows:
                    result[r[1]] = {
                        "id": r[0],
                        "message_id": r[1],
                        "is_deleted": bool(r[2]),
                        "is_edited": bool(r[3]),
                        "original_text": r[4] or "",
                        "new_text": r[5] or "",
                        "text": r[5] or "",
                        "message_text": r[5] or "",
                        "date_deleted": str(r[6]) if r[6] else "",
                        "deleted_at": str(r[6]) if r[6] else "",
                        "date_edited": str(r[7]) if r[7] else "",
                        "edited_at": str(r[7]) if r[7] else ""
                    }
            except Exception as e:
                logger.debug(f"get_ghost_overlay_for_messages error: {e}")
        return result

    # ═══════════════════════════════════════════════════════
    #   SHADOW NETWORK & SYNDICATE SHILL RING ANALYSIS
    # ═══════════════════════════════════════════════════════
    async def detect_syndicate_rings(self, time_window_sec: int = 120, min_cooccurrences: int = 2) -> List[Dict[str, Any]]:
        """Detect coordinated shill rings and user syndicates who post within tight time windows across groups."""
        async with self.lock:
            try:
                sql = '''
                    WITH recent_msgs AS (
                        SELECT user_id, full_name, username, group_id, group_title, date_sent,
                               CAST(strftime('%s', date_sent) AS INTEGER) AS ts_epoch
                        FROM intercepted_messages
                        WHERE user_id IS NOT NULL AND user_id > 0 AND date_sent IS NOT NULL
                        ORDER BY id DESC
                        LIMIT 1500
                    )
                    SELECT
                        m1.user_id AS u1_id, MAX(m1.full_name) AS u1_name, MAX(m1.username) AS u1_user,
                        m2.user_id AS u2_id, MAX(m2.full_name) AS u2_name, MAX(m2.username) AS u2_user,
                        m1.group_id, MAX(m1.group_title) AS group_title,
                        COUNT(*) AS co_count,
                        MIN(m1.date_sent) as first_seen,
                        MAX(m1.date_sent) as last_seen
                    FROM recent_msgs m1
                    JOIN recent_msgs m2 ON m1.group_id = m2.group_id
                        AND m1.user_id < m2.user_id
                        AND abs(m1.ts_epoch - m2.ts_epoch) <= ?
                    GROUP BY m1.user_id, m2.user_id, m1.group_id
                    HAVING COUNT(*) >= ?
                    ORDER BY co_count DESC LIMIT 50
                '''
                rows = await self._db_fetchall(sql, (time_window_sec, min_cooccurrences))
                
                pair_map = {}
                for r in rows:
                    u1_id, u1_name, u1_user, u2_id, u2_name, u2_user, gid, gtitle, count, fseen, lseen = r
                    key = (u1_id, u2_id)
                    if key not in pair_map:
                        pair_map[key] = {
                            "user1": {"id": u1_id, "name": u1_name, "username": u1_user},
                            "user2": {"id": u2_id, "name": u2_name, "username": u2_user},
                            "groups": [],
                            "total_cooccurrences": 0,
                            "first_seen": str(fseen),
                            "last_seen": str(lseen)
                        }
                    pair_map[key]["total_cooccurrences"] += count
                    pair_map[key]["groups"].append({"id": gid, "title": gtitle or f"Group {gid}", "count": count})
                
                syndicates = []
                for (u1, u2), data in pair_map.items():
                    grp_count = len(data["groups"])
                    total_co = data["total_cooccurrences"]
                    score = min(99, int(35 + (grp_count * 20) + (total_co * 5)))
                    
                    shared_rows = await self._db_fetchall('''
                        SELECT DISTINCT e1.entity_value, e1.entity_type
                        FROM extracted_entities e1
                        JOIN extracted_entities e2 ON e1.entity_value = e2.entity_value
                        WHERE e1.sender_id = ? AND e2.sender_id = ?
                        LIMIT 5
                    ''', (u1, u2))
                    shared = [{"value": er[0], "type": er[1]} for er in shared_rows]
                    if shared:
                        score = min(99, score + 15)
                    
                    data["syndicate_score"] = score
                    data["shared_entities"] = shared
                    data["classification"] = "COORDINATED SHILL RING" if score >= 75 else "SUSPECTED ASSOCIATES"
                    syndicates.append(data)
                
                syndicates.sort(key=lambda s: s["syndicate_score"], reverse=True)
                return syndicates
            except Exception as e:
                return []

    # ═══════════════════════════════════════════════════════
    #   CIRCADIAN SLEEP-CYCLE & TIMEZONE ESTIMATION PROFILER
    # ═══════════════════════════════════════════════════════
    async def get_user_sleep_cycle_profile(self, user_id: int) -> Dict[str, Any]:
        """Calculate circadian rhythm, hourly UTC message activity distribution, and estimated timezone."""
        async with self.lock:
            try:
                rows = await self._db_fetchall('''
                    SELECT strftime('%H', date_sent) AS hr, COUNT(*)
                    FROM intercepted_messages
                    WHERE user_id = ?
                    GROUP BY hr
                ''', (user_id,))
                
                hour_counts = {int(h): c for h, c in rows if h is not None}
                full_dist = [hour_counts.get(h, 0) for h in range(24)]
                total_msgs = sum(full_dist)
                
                # If live wiretap has < 3 messages, check 100k indexed reputation table for rich 100k hourly telemetry!
                if total_msgs < 3:
                    try:
                        rep_row = await self._db_fetchone('''
                            SELECT hourly_activity, message_count
                            FROM group_member_reputation
                            WHERE user_id = ?
                            ORDER BY message_count DESC LIMIT 1
                        ''', (user_id,))
                        if rep_row and rep_row[0]:
                            raw_h = json.loads(rep_row[0] or '[]')
                            if isinstance(raw_h, list) and len(raw_h) == 24 and sum(raw_h) > 0:
                                full_dist = [int(x) for x in raw_h]
                                total_msgs = sum(full_dist)
                    except Exception as he:
                        logger.debug(f"Sleep cycle 100k fallback note: {he}")

                if total_msgs < 3:
                    return {
                        "user_id": user_id,
                        "hourly_distribution": full_dist,
                        "total_messages": total_msgs,
                        "sleep_window_utc": "Insufficient telemetry",
                        "estimated_timezone": "Unknown (Requires >= 3 messages)",
                        "confidence": 10,
                        "peak_hour_utc": 0
                    }
                
                # Find minimum 7-hour contiguous inactivity window (sleep valley)
                min_sum = float('inf')
                best_start = 0
                window_size = 7
                for start in range(24):
                    cur_sum = sum(full_dist[(start + offset) % 24] for offset in range(window_size))
                    if cur_sum < min_sum:
                        min_sum = cur_sum
                        best_start = start
                
                sleep_start = best_start
                sleep_end = (best_start + window_size) % 24
                
                # Human circadian midpoint around 03:30 local time
                midpoint_utc = (sleep_start + (window_size / 2.0)) % 24
                raw_offset = 3.5 - midpoint_utc
                while raw_offset > 14:
                    raw_offset -= 24
                while raw_offset < -12:
                    raw_offset += 24
                
                offset_round = round(raw_offset * 2) / 2
                sign = "+" if offset_round >= 0 else "-"
                abs_val = abs(offset_round)
                hrs = int(abs_val)
                mins = int((abs_val - hrs) * 60)
                tz_str = f"UTC{sign}{hrs:02d}:{mins:02d}"
                
                tz_region = "Global"
                if offset_round in [-5, -4]:
                    tz_region = "Americas (EST/EDT/Atlantic)"
                elif offset_round in [-8, -7]:
                    tz_region = "Americas (PST/PDT/MST)"
                elif offset_round in [0, 1]:
                    tz_region = "Europe / UK / W. Africa"
                elif offset_round in [2, 3]:
                    tz_region = "Eastern Europe / Middle East / E. Africa"
                elif offset_round == 5.5:
                    tz_region = "India / South Asia (IST)"
                elif offset_round in [7, 8]:
                    tz_region = "East Asia / China / Singapore / WA"
                elif offset_round in [9, 10]:
                    tz_region = "Japan / Korea / Eastern Australia"
                
                peak_hr = full_dist.index(max(full_dist))
                confidence = min(95, int(40 + min(45, total_msgs * 2)))
                
                return {
                    "user_id": user_id,
                    "hourly_distribution": full_dist,
                    "total_messages": total_msgs,
                    "sleep_window_utc": f"{sleep_start:02d}:00 - {sleep_end:02d}:00 UTC",
                    "estimated_timezone": f"{tz_str} ({tz_region})",
                    "utc_offset_hours": offset_round,
                    "confidence": confidence,
                    "peak_hour_utc": peak_hr
                }
            except Exception as e:
                return {
                    "user_id": user_id,
                    "hourly_distribution": [0]*24,
                    "total_messages": 0,
                    "sleep_window_utc": "Error",
                    "estimated_timezone": "Error",
                    "confidence": 0,
                    "peak_hour_utc": 0
                }

    # ═══════════════════════════════════════════════════════
    #   SURVEILLANCE WATCHLIST & REAL-TIME ALERTS
    # ═══════════════════════════════════════════════════════
    async def add_watchlist_item(self, target_type: str, value: str, note: str = "", is_active: int = 1) -> Dict[str, Any]:
        """Add a validated keyword or target user ID / username to active surveillance."""
        t_type = str(target_type).strip().lower()
        if t_type not in ("keyword", "user"):
            raise ValueError("Unsupported target_type: must be 'keyword' or 'user'")

        val_raw = str(value).strip()
        if not val_raw:
            raise ValueError("Target value cannot be empty.")

        if t_type == "keyword":
            val_clean = val_raw.lower()
            if len(val_clean) < 2 or len(val_clean) > 100:
                raise ValueError("Keyword must be between 2 and 100 characters.")
        else: # user
            val_clean = val_raw.lstrip("@").strip()
            if not val_clean:
                raise ValueError("User target cannot be empty.")
            # If numeric, must be positive user ID; otherwise validate username format
            if val_clean.isdigit():
                val_clean = str(int(val_clean))
            else:
                import re
                if not re.match(r"^[A-Za-z0-9_]{3,32}$", val_clean):
                    raise ValueError("Username target must be 3-32 characters (letters, numbers, underscores) or numeric User ID.")
                val_clean = val_clean.lower()

        async with self.lock:
            existing = await self._db_fetchone(
                'SELECT id, target_type, value, note, alert_count, is_active, created_at FROM surveillance_watchlists WHERE target_type = ? AND value = ?',
                (t_type, val_clean)
            )
            if existing:
                raise ValueError(f"Surveillance rule already exists for [{t_type.upper()}] '{val_clean}' (Rule #{existing[0]}).")

            now_dt = datetime.now()
            new_id = await self._db_insert_id(
                '''INSERT INTO surveillance_watchlists (target_type, value, note, alert_count, is_active, created_at, updated_at)
                VALUES (?, ?, ?, 0, ?, ?, ?)''',
                (t_type, val_clean, str(note).strip()[:250], 1 if is_active else 0, now_dt, now_dt)
            )
            self._watchlist_cache.clear()
            return {
                "id": new_id,
                "target_type": t_type,
                "value": val_clean,
                "note": str(note).strip()[:250],
                "alert_count": 0,
                "is_active": 1 if is_active else 0,
                "created_at": str(now_dt),
                "updated_at": str(now_dt)
            }

    async def update_watchlist_item(self, item_id: int, value: Optional[str] = None, note: Optional[str] = None, is_active: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """Update an existing surveillance rule's properties."""
        async with self.lock:
            row = await self._db_fetchone('SELECT id, target_type, value, note, alert_count, is_active, created_at FROM surveillance_watchlists WHERE id = ?', (item_id,))
            if not row:
                return None

            cur_type = row[1]
            new_val = row[2]
            new_note = row[3]
            new_active = row[5]

            if value is not None:
                val_raw = str(value).strip()
                if not val_raw:
                    raise ValueError("Target value cannot be empty.")
                if cur_type == "keyword":
                    new_val = val_raw.lower()
                    if len(new_val) < 2 or len(new_val) > 100:
                        raise ValueError("Keyword must be between 2 and 100 characters.")
                else:
                    new_val = val_raw.lstrip("@").strip()
                    if not new_val.isdigit():
                        import re
                        if not re.match(r"^[A-Za-z0-9_]{3,32}$", new_val):
                            raise ValueError("Username target must be 3-32 characters or numeric User ID.")
                        new_val = new_val.lower()

            if note is not None:
                new_note = str(note).strip()[:250]
            if is_active is not None:
                new_active = 1 if is_active else 0

            now_dt = datetime.now()
            await self._db_execute(
                '''UPDATE surveillance_watchlists
                SET value = ?, note = ?, is_active = ?, updated_at = ?
                WHERE id = ?''',
                (new_val, new_note, new_active, now_dt, item_id)
            )
            self._watchlist_cache.clear()
            return {
                "id": item_id,
                "target_type": cur_type,
                "value": new_val,
                "note": new_note,
                "alert_count": row[4],
                "is_active": new_active,
                "created_at": str(row[6]),
                "updated_at": str(now_dt)
            }

    async def toggle_watchlist_item(self, item_id: int) -> Optional[Dict[str, Any]]:
        """Toggle active/paused status of a surveillance rule."""
        async with self.lock:
            row = await self._db_fetchone('SELECT id, target_type, value, note, alert_count, is_active, created_at FROM surveillance_watchlists WHERE id = ?', (item_id,))
            if not row:
                return None
            cur_active = row[5] if row[5] is not None else 1
            new_active = 0 if cur_active else 1
            now_dt = datetime.now()
            await self._db_execute('UPDATE surveillance_watchlists SET is_active = ?, updated_at = ? WHERE id = ?', (new_active, now_dt, item_id))
            self._watchlist_cache.clear()
            return {
                "id": item_id,
                "target_type": row[1],
                "value": row[2],
                "note": row[3],
                "alert_count": row[4],
                "is_active": new_active,
                "created_at": str(row[6]),
                "updated_at": str(now_dt)
            }

    async def get_watchlist(self, include_inactive: bool = True) -> List[Dict[str, Any]]:
        """Fetch surveillance watchlist rules with active state and short read cache."""
        cache_k = bool(include_inactive)
        now_m = time.monotonic()
        cached = self._watchlist_cache.get(cache_k)
        if cached and (now_m - cached[0]) < 15.0:
            return list(cached[1])
        sql = 'SELECT id, target_type, value, note, alert_count, COALESCE(is_active, 1), created_at, updated_at FROM surveillance_watchlists'
        if not include_inactive:
            sql += ' WHERE COALESCE(is_active, 1) = 1'
        sql += ' ORDER BY id DESC'
        rows = await self._ro_fetchall(sql)
        items = [{
            "id": r[0],
            "target_type": r[1],
            "value": r[2],
            "note": r[3] or "",
            "alert_count": r[4] or 0,
            "is_active": bool(r[5]),
            "created_at": str(r[6]),
            "updated_at": str(r[7] if len(r) > 7 and r[7] else r[6])
        } for r in rows]
        self._watchlist_cache[cache_k] = (time.monotonic(), items)
        return list(items)

    async def delete_watchlist_item(self, item_id: int) -> bool:
        """Remove a watchlist rule and keep associated alert history intact."""
        async with self.lock:
            rc = await self._db_execute('DELETE FROM surveillance_watchlists WHERE id = ?', (item_id,))
            self._watchlist_cache.clear()
            return rc > 0

    async def log_surveillance_alert(self, watchlist_id: Optional[int], target_type: str, trigger_val: str,
                                     group_id: int, group_title: str, user_id: int,
                                     full_name: str, username: str, message_text: str,
                                     message_id: int = 0, action_context: str = "message") -> Optional[int]:
        """Record a surveillance hit with strict idempotency and accurate source attributes."""
        async with self.lock:
            try:
                if message_id and watchlist_id:
                    existing = await self._db_fetchone(
                        'SELECT id FROM surveillance_alerts WHERE watchlist_id = ? AND group_id = ? AND message_id = ? LIMIT 1',
                        (watchlist_id, group_id, message_id)
                    )
                    if existing:
                        return existing[0]

                safe_name = str(full_name).strip() if (full_name and str(full_name).strip()) else "Unknown User"
                safe_user = str(username).strip().lstrip("@") if (username and str(username).strip()) else ""
                safe_grp = str(group_title).strip() if (group_title and str(group_title).strip()) else f"Entity #{group_id}"
                safe_msg = str(message_text).strip() if (message_text and str(message_text).strip()) else "[Media or attachment without text content]"
                now_dt = datetime.now()

                alert_id = await self._db_insert_id(
                    '''INSERT INTO surveillance_alerts
                    (watchlist_id, target_type, trigger_val, group_id, group_title, message_id, user_id, full_name, username, message_text, action_context, is_acknowledged, timestamp, detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)''',
                    (watchlist_id or 0, target_type, str(trigger_val).strip(), group_id, safe_grp,
                     message_id or 0, user_id or 0, safe_name, safe_user, safe_msg, action_context, now_dt, now_dt)
                )
                if watchlist_id:
                    await self._db_execute(
                        'UPDATE surveillance_watchlists SET alert_count = alert_count + 1 WHERE id = ?',
                        (watchlist_id,)
                    )
                    self._watchlist_cache.clear()
                return alert_id
            except Exception as e:
                logger.debug(f"Error logging surveillance alert: {e}")
                return None

    async def get_surveillance_alerts(self, limit: int = 50, offset: int = 0,
                                     rule_id: Optional[int] = None, keyword: Optional[str] = None,
                                     group_id: Optional[int] = None, unack_only: bool = False) -> Dict[str, Any]:
        """Fetch logged surveillance hits with multi-criteria filtering and total counts."""
        async with self.lock:
            conditions = []
            params = []

            if rule_id is not None and rule_id > 0:
                conditions.append("watchlist_id = ?")
                params.append(rule_id)
            if group_id is not None and group_id != 0:
                norm_gid = self.normalize_gid(group_id)
                conditions.append("(group_id = ? OR group_id = ? OR group_id = ?)")
                params.extend([group_id, -abs(group_id), -1000000000000 - norm_gid if norm_gid < 10000000000 else group_id])
            if unack_only:
                conditions.append("COALESCE(is_acknowledged, 0) = 0")
            if keyword and keyword.strip():
                kw = f"%{keyword.strip().lower()}%"
                conditions.append("(LOWER(trigger_val) LIKE ? OR LOWER(message_text) LIKE ? OR LOWER(full_name) LIKE ? OR LOWER(username) LIKE ?)")
                params.extend([kw, kw, kw, kw])

            where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

            count_sql = f"SELECT COUNT(*) FROM surveillance_alerts {where_clause}"
            cnt_row = await self._db_fetchone(count_sql, tuple(params))
            total_count = cnt_row[0] if cnt_row else 0

            data_sql = f'''
                SELECT id, watchlist_id, target_type, trigger_val, group_id, group_title,
                       COALESCE(message_id, 0), user_id, full_name, username, message_text,
                       action_context, COALESCE(is_acknowledged, 0), timestamp
                FROM surveillance_alerts
                {where_clause}
                ORDER BY timestamp DESC
                LIMIT ? OFFSET ?
            '''
            rows = await self._db_fetchall(data_sql, tuple(params + [max(1, min(limit, 200)), max(0, offset)]))

            alerts = [{
                "id": r[0],
                "watchlist_id": r[1],
                "target_type": r[2],
                "trigger_val": r[3],
                "group_id": r[4],
                "group_title": r[5] or f"Entity #{r[4]}",
                "message_id": r[6],
                "user_id": r[7],
                "full_name": r[8] or "Unknown User",
                "username": r[9] or "",
                "message_text": r[10] or "",
                "action_context": r[11] or "message",
                "is_acknowledged": bool(r[12]),
                "timestamp": str(r[13])
            } for r in rows]

            return {
                "total": total_count,
                "alerts": alerts,
                "limit": limit,
                "offset": offset
            }

    async def acknowledge_surveillance_alert(self, alert_id: int) -> bool:
        """Mark a single surveillance alert as acknowledged."""
        async with self.lock:
            rc = await self._db_execute('UPDATE surveillance_alerts SET is_acknowledged = 1 WHERE id = ?', (alert_id,))
            return rc > 0

    async def acknowledge_all_surveillance_alerts(self, rule_id: Optional[int] = None) -> int:
        """Mark all surveillance alerts (or alerts for a specific rule) as acknowledged."""
        async with self.lock:
            if rule_id:
                return await self._db_execute('UPDATE surveillance_alerts SET is_acknowledged = 1 WHERE watchlist_id = ?', (rule_id,))
            return await self._db_execute('UPDATE surveillance_alerts SET is_acknowledged = 1 WHERE COALESCE(is_acknowledged, 0) = 0')

    async def clear_surveillance_alerts(self, rule_id: Optional[int] = None) -> int:
        """Clear surveillance alert logs without modifying source Telegram messages."""
        async with self.lock:
            if rule_id:
                return await self._db_execute('DELETE FROM surveillance_alerts WHERE watchlist_id = ?', (rule_id,))
            return await self._db_execute('DELETE FROM surveillance_alerts')

    async def get_surveillance_sync_state(self) -> Dict[str, Any]:
        """Fetch persistent status of the surveillance radar synchronization engine."""
        async with self.lock:
            row = await self._db_fetchone('''
                SELECT status, last_sync_time, rules_checked, messages_scanned, alerts_generated,
                       target_scope, error_detail, updated_at
                FROM surveillance_sync_state WHERE id = 1
            ''')
            if not row:
                return {
                    "status": "IDLE",
                    "last_sync_time": None,
                    "rules_checked": 0,
                    "messages_scanned": 0,
                    "alerts_generated": 0,
                    "target_scope": "ALL_AUTHORIZED",
                    "error_detail": "",
                    "updated_at": None
                }
            return {
                "status": row[0] or "IDLE",
                "last_sync_time": str(row[1]) if row[1] else None,
                "rules_checked": row[2] or 0,
                "messages_scanned": row[3] or 0,
                "alerts_generated": row[4] or 0,
                "target_scope": row[5] or "ALL_AUTHORIZED",
                "error_detail": row[6] or "",
                "updated_at": str(row[7]) if row[7] else None
            }

    async def update_surveillance_sync_state(self, status: str, last_sync_time: Optional[datetime] = None,
                                           rules_checked: int = 0, messages_scanned: int = 0,
                                           alerts_generated: int = 0, target_scope: str = "ALL_AUTHORIZED",
                                           error_detail: str = ""):
        """Persist surveillance sync job state and metrics across application restarts."""
        async with self.lock:
            now_dt = datetime.now()
            sync_dt = last_sync_time
            if sync_dt is None and status in ("COMPLETED", "PARTIALLY_COMPLETED"):
                sync_dt = now_dt

            if sync_dt is not None:
                await self._db_execute('''
                    UPDATE surveillance_sync_state
                    SET status = ?, last_sync_time = ?, rules_checked = ?, messages_scanned = ?,
                        alerts_generated = ?, target_scope = ?, error_detail = ?, updated_at = ?
                    WHERE id = 1
                ''', (status, sync_dt, rules_checked, messages_scanned, alerts_generated, target_scope, error_detail, now_dt))
            else:
                await self._db_execute('''
                    UPDATE surveillance_sync_state
                    SET status = ?, rules_checked = ?, messages_scanned = ?,
                        alerts_generated = ?, target_scope = ?, error_detail = ?, updated_at = ?
                    WHERE id = 1
                ''', (status, rules_checked, messages_scanned, alerts_generated, target_scope, error_detail, now_dt))

    # ═══════════════════════════════════════════════════════
    #   CROSS-GROUP OSINT & PERSONA TRACKING
    # ═══════════════════════════════════════════════════════
    async def update_user_cross_profile(self, user_id: int, full_name: str, username: str,
                                        group_id: int, group_title: str, 
                                        is_premium: bool = False, is_verified: bool = False, 
                                        phone: str = "", is_vc: bool = False):
        """Update persistent multi-group intelligence on any observed user."""
        if not user_id:
            return
        async with self.lock:
            try:
                row = await self._db_fetchone(
                    'SELECT name_history, username_history, spotted_groups, message_count, vc_participations FROM user_cross_profiles WHERE user_id = ?',
                    (user_id,)
                )
                now = datetime.now()
                prem_i = 1 if is_premium else 0
                ver_i = 1 if is_verified else 0

                if row:
                    names = json.loads(row[0] or '[]')
                    usernames = json.loads(row[1] or '[]')
                    groups = json.loads(row[2] or '[]')
                    msg_count = row[3] + (0 if is_vc else 1)
                    vc_count = row[4] + (1 if is_vc else 0)

                    if full_name and full_name not in names:
                        names.append(full_name)
                    if username and username not in usernames:
                        usernames.append(username)

                    grp_entry = {"id": group_id, "title": group_title}
                    if not any(g.get("id") == group_id for g in groups if isinstance(g, dict)):
                        groups.append(grp_entry)

                    await self._db_execute(
                        '''UPDATE user_cross_profiles
                        SET last_seen = ?, current_name = ?, current_username = ?,
                            name_history = ?, username_history = ?, spotted_groups = ?,
                            message_count = ?, vc_participations = ?,
                            is_premium = COALESCE(?, is_premium),
                            is_verified = COALESCE(?, is_verified),
                            phone = CASE WHEN ? != '' THEN ? ELSE phone END
                        WHERE user_id = ?''',
                        (now, full_name, username, json.dumps(names), json.dumps(usernames),
                         json.dumps(groups), msg_count, vc_count, prem_i, ver_i,
                         phone, phone, user_id)
                    )
                else:
                    names = [full_name] if full_name else []
                    usernames = [username] if username else []
                    groups = [{"id": group_id, "title": group_title}]
                    msg_count = 0 if is_vc else 1
                    vc_count = 1 if is_vc else 0

                    await self._db_execute(
                        '''INSERT INTO user_cross_profiles
                        (user_id, first_seen, last_seen, current_name, current_username,
                         name_history, username_history, spotted_groups, message_count, vc_participations,
                         is_premium, is_verified, phone)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (user_id, now, now, full_name or "", username or "",
                         json.dumps(names), json.dumps(usernames), json.dumps(groups),
                         msg_count, vc_count, prem_i, ver_i, phone or "")
                    )
            except Exception:
                pass

    async def get_user_cross_profile(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve full cross-group OSINT dossier for a target user."""
        async with self.lock:
            r = await self._db_fetchone(
                '''SELECT user_id, first_seen, last_seen, current_name, current_username,
                          name_history, username_history, spotted_groups, message_count,
                          vc_participations, is_premium, is_verified, phone
                FROM user_cross_profiles WHERE user_id = ?''',
                (user_id,)
            )
            if not r:
                return None
            return {
                "user_id": r[0],
                "first_seen": str(r[1]),
                "last_seen": str(r[2]),
                "current_name": r[3],
                "current_username": r[4],
                "name_history": json.loads(r[5] or '[]'),
                "username_history": json.loads(r[6] or '[]'),
                "spotted_groups": json.loads(r[7] or '[]'),
                "message_count": r[8],
                "vc_participations": r[9],
                "is_premium": bool(r[10]),
                "is_verified": bool(r[11]),
                "phone": r[12]
            }

    # ═══════════════════════════════════════════════════════
    #   VC SPEAKER TELEMETRY & TALKER LEADERBOARD
    # ═══════════════════════════════════════════════════════
    async def record_vc_speaker_activity(self, group_id: int, call_id: str, user_id: int,
                                         full_name: str, username: str, delta_sec: float = 2.0):
        """Accumulate live speech duration for VC participants."""
        if not user_id:
            return
        async with self.lock:
            try:
                now_dt = datetime.now()
                await self._db_execute(
                    '''INSERT INTO vc_talker_telemetry (group_id, call_id, user_id, full_name, username, total_spoke_sec, last_spoke_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(group_id, call_id, user_id) DO UPDATE SET
                        total_spoke_sec = vc_talker_telemetry.total_spoke_sec + ?,
                        full_name = ?,
                        username = ?,
                        last_spoke_at = ?''',
                    (group_id, str(call_id), user_id, full_name or "", username or "", delta_sec, now_dt,
                     delta_sec, full_name or "", username or "", now_dt)
                )
            except Exception:
                pass

    async def get_latest_ingestion_timestamp(self) -> Optional[str]:
        """O(1) non-blocking lookup of most recent intercepted message or checkpoint timestamp."""
        try:
            cands: List[str] = []
            cp_row = await self._ro_fetchone(
                "SELECT MAX(last_ingestion_timestamp) FROM message_ingestion_checkpoints WHERE last_ingestion_timestamp IS NOT NULL"
            )
            if cp_row and cp_row[0]:
                cands.append(str(cp_row[0]))
            max_id_row = await self._ro_fetchone("SELECT MAX(id) FROM intercepted_messages")
            max_id_val = int(max_id_row[0] or 0) if (max_id_row and max_id_row[0]) else 0
            if max_id_val > 0:
                tail_floor = max(0, max_id_val - 200)
                tail_row = await self._ro_fetchone(
                    "SELECT MAX(COALESCE(ingestion_timestamp, date_sent)) FROM intercepted_messages WHERE id >= ?",
                    (tail_floor,),
                )
                if tail_row and tail_row[0]:
                    cands.append(str(tail_row[0]))
            if cands:
                return max(cands)
        except Exception as e:
            logger.debug(f"get_latest_ingestion_timestamp error: {e}")
        return None

    async def get_top_reputation_group_for_user(self, user_id: int) -> Optional[int]:
        """Thread-safe lookup of the group where a user has highest message activity."""
        async with self.lock:
            try:
                row = await self._db_fetchone(
                    "SELECT group_id FROM group_member_reputation WHERE user_id = ? ORDER BY message_count DESC LIMIT 1",
                    (user_id,)
                )
                if row and row[0] is not None:
                    return int(row[0])
            except Exception as e:
                logger.debug(f"get_top_reputation_group_for_user error: {e}")
        return None

    async def get_recent_entity_markers(self, group_id: int, limit: int = 5) -> List[str]:
        """Thread-safe polymorphic group lookup for recent extracted IOC markers."""
        async with self.lock:
            try:
                variants = self.get_group_id_variants(group_id)
                placeholders = ", ".join(["?"] * len(variants))
                rows = await self._db_fetchall(
                    f"SELECT entity_type, entity_value FROM extracted_entities WHERE group_id IN ({placeholders}) ORDER BY id DESC LIMIT ?",
                    tuple([*variants, limit])
                )
                return [f"{r[0]}: {r[1]}" for r in rows]
            except Exception as e:
                logger.debug(f"get_recent_entity_markers error: {e}")
        return []

    async def get_vc_talker_leaderboard(self, group_id: int, call_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Fetch cumulative talk-time leaderboard for active voice chamber."""
        async with self.lock:
            variants = self.get_group_id_variants(group_id)
            placeholders = ", ".join(["?"] * len(variants))
            params: List[Any] = list(variants)
            query = f"SELECT user_id, full_name, username, total_spoke_sec, last_spoke_at FROM vc_talker_telemetry WHERE group_id IN ({placeholders})"
            if call_id:
                query += " AND call_id = ?"
                params.append(str(call_id))
            query += " ORDER BY total_spoke_sec DESC LIMIT 20"

            rows = await self._db_fetchall(query, tuple(params))
            
            total_room_speech = sum(r[3] for r in rows) or 1.0
            return [{
                "user_id": r[0],
                "full_name": r[1],
                "username": r[2],
                "total_spoke_sec": round(r[3], 1),
                "share_pct": round((r[3] / total_room_speech) * 100, 1),
                "last_spoke_at": str(r[4])
            } for r in rows]

    # =========================================================================
    #  VOICE CHAMBER FULL-SESSION CONTINUOUS RECORDINGS
    # =========================================================================
    async def create_vc_recording(
        self,
        rec_id: str,
        group_id: int,
        group_title: str = "",
        call_id: str = "",
        call_title: str = "",
        file_path: Optional[str] = None,
        destination: str = "me",
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Initialize and persist a new continuous voice chat recording session."""
        async with self.lock:
            now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
            now_iso = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            meta_str = json.dumps(metadata or {})
            await self._db_execute(
                '''INSERT INTO vc_recordings
                (id, group_id, group_title, call_id, call_title, started_at, state, destination, file_path, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, 'RECORDING', ?, ?, ?)''',
                (rec_id, group_id, group_title, str(call_id or ""), call_title, now_dt, destination, file_path or "", meta_str)
            )
            return {
                "id": rec_id,
                "group_id": group_id,
                "group_title": group_title,
                "call_id": str(call_id or ""),
                "call_title": call_title,
                "started_at": now_iso,
                "state": "RECORDING",
                "destination": destination,
                "file_path": file_path or "",
                "duration_sec": 0.0,
                "file_size_bytes": 0,
                "telegram_message_id": None
            }

    async def update_vc_recording_state(
        self,
        rec_id: str,
        state: str,
        duration_sec: Optional[float] = None,
        file_size_bytes: Optional[int] = None,
        file_path: Optional[str] = None,
        telegram_message_id: Optional[int] = None,
        error_message: Optional[str] = None,
        upload_attempts: Optional[int] = None
    ) -> bool:
        """Update recording lifecycle state, metrics and upload references."""
        async with self.lock:
            now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
            updates = ["state = ?"]
            params: List[Any] = [state]

            if state == "PAUSED":
                updates.append("paused_at = ?")
                params.append(now_dt)
            elif state == "RECORDING":
                updates.append("resumed_at = ?")
                params.append(now_dt)
            elif state in ("STOPPED", "FINALIZING", "UPLOADING", "COMPLETED", "FAILED"):
                updates.append("stopped_at = COALESCE(stopped_at, ?)")
                params.append(now_dt)

            if duration_sec is not None:
                updates.append("duration_sec = ?")
                params.append(round(duration_sec, 2))
            if file_size_bytes is not None:
                updates.append("file_size_bytes = ?")
                params.append(int(file_size_bytes))
            if file_path is not None:
                updates.append("file_path = ?")
                params.append(file_path)
            if telegram_message_id is not None:
                updates.append("telegram_message_id = ?")
                params.append(telegram_message_id)
            if error_message is not None:
                updates.append("error_message = ?")
                params.append(error_message)
            if upload_attempts is not None:
                updates.append("upload_attempts = ?")
                params.append(upload_attempts)
                updates.append("last_upload_attempt = ?")
                params.append(now_dt)

            params.append(rec_id)
            sql = f"UPDATE vc_recordings SET {', '.join(updates)} WHERE id = ?"
            rc = await self._db_execute(sql, tuple(params))
            return rc > 0

    async def get_vc_recording(self, rec_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a specific recording session by ID."""
        async with self.lock:
            r = await self._db_fetchone(
                '''SELECT id, group_id, group_title, call_id, call_title, started_at, paused_at, resumed_at, stopped_at,
                          duration_sec, file_path, file_size_bytes, media_format, state, destination, telegram_message_id,
                          error_message, upload_attempts, last_upload_attempt, metadata_json
                   FROM vc_recordings WHERE id = ?''',
                (rec_id,)
            )
            if not r:
                return None
            return {
                "id": r[0], "group_id": r[1], "group_title": r[2], "call_id": r[3], "call_title": r[4],
                "started_at": str(r[5]) if r[5] else None, "paused_at": str(r[6]) if r[6] else None,
                "resumed_at": str(r[7]) if r[7] else None, "stopped_at": str(r[8]) if r[8] else None,
                "duration_sec": r[9] or 0.0, "file_path": r[10] or "", "file_size_bytes": r[11] or 0,
                "media_format": r[12] or "audio/mp3", "state": r[13], "destination": r[14] or "me",
                "telegram_message_id": r[15], "error_message": r[16], "upload_attempts": r[17] or 0,
                "last_upload_attempt": str(r[18]) if r[18] else None,
                "metadata": json.loads(r[19]) if r[19] else {}
            }

    async def get_active_vc_recording(self, group_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve the currently active or finalizing recording session for a group."""
        async with self.lock:
            r = await self._db_fetchone(
                '''SELECT id, group_id, group_title, call_id, call_title, started_at, paused_at, resumed_at, stopped_at,
                          duration_sec, file_path, file_size_bytes, media_format, state, destination, telegram_message_id,
                          error_message, upload_attempts, last_upload_attempt, metadata_json
                   FROM vc_recordings WHERE group_id = ? AND state IN ('RECORDING', 'PAUSED', 'FINALIZING', 'UPLOADING')
                   ORDER BY started_at DESC LIMIT 1''',
                (group_id,)
            )
            if not r:
                return None
            return {
                "id": r[0], "group_id": r[1], "group_title": r[2], "call_id": r[3], "call_title": r[4],
                "started_at": str(r[5]) if r[5] else None, "paused_at": str(r[6]) if r[6] else None,
                "resumed_at": str(r[7]) if r[7] else None, "stopped_at": str(r[8]) if r[8] else None,
                "duration_sec": r[9] or 0.0, "file_path": r[10] or "", "file_size_bytes": r[11] or 0,
                "media_format": r[12] or "audio/mp3", "state": r[13], "destination": r[14] or "me",
                "telegram_message_id": r[15], "error_message": r[16], "upload_attempts": r[17] or 0,
                "last_upload_attempt": str(r[18]) if r[18] else None,
                "metadata": json.loads(r[19]) if r[19] else {}
            }

    async def list_vc_recordings(self, group_id: Optional[int] = None, limit: int = 20) -> List[Dict[str, Any]]:
        """List recording sessions filtered by group or globally."""
        async with self.lock:
            query = '''SELECT id, group_id, group_title, call_id, call_title, started_at, paused_at, resumed_at, stopped_at,
                              duration_sec, file_path, file_size_bytes, media_format, state, destination, telegram_message_id,
                              error_message, upload_attempts, last_upload_attempt
                       FROM vc_recordings '''
            params: List[Any] = []
            if group_id is not None:
                query += "WHERE group_id = ? "
                params.append(group_id)
            query += "ORDER BY started_at DESC LIMIT ?"
            params.append(limit)
            rows = await self._db_fetchall(query, tuple(params))
            return [{
                "id": r[0], "group_id": r[1], "group_title": r[2], "call_id": r[3], "call_title": r[4],
                "started_at": str(r[5]) if r[5] else None, "paused_at": str(r[6]) if r[6] else None,
                "resumed_at": str(r[7]) if r[7] else None, "stopped_at": str(r[8]) if r[8] else None,
                "duration_sec": r[9] or 0.0, "file_path": r[10] or "", "file_size_bytes": r[11] or 0,
                "media_format": r[12] or "audio/mp3", "state": r[13], "destination": r[14] or "me",
                "telegram_message_id": r[15], "error_message": r[16], "upload_attempts": r[17] or 0,
                "last_upload_attempt": str(r[18]) if r[18] else None
            } for r in rows]

    # =========================================================================
    #  SIGNAL & IOC ENTITY RADAR
    # =========================================================================
    async def save_extracted_entities(self, entities: List[Dict[str, Any]]):
        if not entities:
            return
        async with self.lock:
            try:
                now_dt = datetime.now()
                tuples = [
                    (e.get("group_id", 0), e.get("group_title", ""), e.get("message_id", 0),
                     e.get("sender_id", 0), e.get("sender_name", ""), e.get("entity_type", ""),
                     e.get("entity_value", ""), (e.get("context", "") or "")[:250], now_dt)
                    for e in entities
                ]
                await self._db_executemany(
                    '''INSERT INTO extracted_entities
                    (group_id, group_title, message_id, sender_id, sender_name, entity_type, entity_value, context, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    tuples
                )
            except Exception as err:
                logger.error(f"Error saving extracted entities: {err}")

    async def get_extracted_entities(self, group_id: Optional[int] = None, entity_type: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        async with self.lock:
            query = "SELECT id, group_id, group_title, message_id, sender_id, sender_name, entity_type, entity_value, context, timestamp FROM extracted_entities WHERE 1=1"
            params: List[Any] = []
            variants: List[int] = []
            if group_id:
                variants = self.get_group_id_variants(group_id)
                placeholders = ", ".join(["?"] * len(variants))
                query += f" AND group_id IN ({placeholders})"
                params.extend(variants)
            if entity_type and entity_type != 'all':
                query += " AND entity_type = ?"
                params.append(entity_type)
            query += " ORDER BY id DESC LIMIT ?"
            params.append(limit)

            rows = await self._db_fetchall(query, tuple(params))
            items = [{
                "id": r[0],
                "group_id": r[1],
                "group_title": r[2],
                "message_id": r[3],
                "sender_id": r[4],
                "sender_name": r[5],
                "entity_type": r[6],
                "entity_value": r[7],
                "context": r[8],
                "timestamp": str(r[9])
            } for r in rows]

            stats_query = "SELECT entity_type, COUNT(*) FROM extracted_entities"
            stats_params: List[Any] = []
            if variants:
                placeholders = ", ".join(["?"] * len(variants))
                stats_query += f" WHERE group_id IN ({placeholders})"
                stats_params.extend(variants)
            stats_query += " GROUP BY entity_type"
            stat_rows = await self._db_fetchall(stats_query, tuple(stats_params))
            stats = {r[0]: r[1] for r in stat_rows}

            return {
                "items": items,
                "stats": stats,
                "total": sum(stats.values())
            }

    # =========================================================================
    #  SOCIAL INTERACTION & RELATIONSHIP NETWORK GRAPH
    # =========================================================================
    async def record_social_interaction(self, group_id: int, source_user_id: int, source_name: str, 
                                        target_user_id: int, target_name: str, interaction_type: str, message_id: int):
        if not source_user_id or not target_user_id or source_user_id == target_user_id:
            return
        async with self.lock:
            try:
                await self._db_execute(
                    '''INSERT INTO interaction_network
                    (group_id, source_user_id, source_name, target_user_id, target_name, interaction_type, message_id, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                    (group_id, source_user_id, source_name or f"User #{source_user_id}",
                     target_user_id, target_name or f"User #{target_user_id}",
                     interaction_type, message_id, datetime.now())
                )
            except Exception as err:
                logger.error(f"Error recording social interaction: {err}")

    async def batch_record_social_interactions(self, interactions: List[Tuple]):
        """Batch persist interaction edges in bounded chunks so live writes & HTTP health never starve."""
        if not interactions:
            return
        chunk_size = 1000
        for idx in range(0, len(interactions), chunk_size):
            batch = interactions[idx:idx + chunk_size]
            async with self.lock:
                try:
                    cleaned = [
                        (r[0], r[1], r[2], r[3], r[4], r[5], r[6], self._to_naive_dt(r[7] if len(r) > 7 else None))
                        for r in batch
                    ]
                    await self._db_executemany(
                        '''INSERT INTO interaction_network
                        (group_id, source_user_id, source_name, target_user_id, target_name, interaction_type, message_id, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                        cleaned
                    )
                except Exception as err:
                    logger.error(f"Error batch recording social interactions: {err}")
            if idx + chunk_size < len(interactions):
                await asyncio.sleep(0)

    async def batch_update_user_cross_profiles(self, group_id: int, group_title: str, member_list: List[Dict[str, Any]]):
        """Chunked bulk upsert for user_cross_profiles avoiding N+1 queries and unbounded lock holds."""
        if not member_list:
            return
        chunk_size = 200
        now = datetime.now()
        for idx in range(0, len(member_list), chunk_size):
            chunk = member_list[idx:idx + chunk_size]
            uids = [int(m["user_id"]) for m in chunk if m.get("user_id") is not None]
            if not uids:
                continue
            async with self.lock:
                try:
                    ph = ",".join("?" for _ in uids)
                    existing_rows = await self._db_fetchall(
                        f'''SELECT user_id, first_seen, name_history, username_history, spotted_groups, message_count
                            FROM user_cross_profiles WHERE user_id IN ({ph})''',
                        tuple(uids),
                    )
                    existing_map = {int(r[0]): r for r in existing_rows}
                    upsert_rows: List[Tuple[Any, ...]] = []
                    for m in chunk:
                        uid = int(m["user_id"])
                        fn = m.get("full_name", "") or "User"
                        un = m.get("username", "") or ""
                        msg_cnt = int(m.get("message_count", 0) or 0)
                        is_prem = int(bool(m.get("is_premium", False)))
                        is_ver = int(bool(m.get("is_verified", False)))
                        prev = existing_map.get(uid)
                        if prev:
                            f_seen = prev[1] or now
                            names = json.loads(prev[2] or '[]')
                            usernames = json.loads(prev[3] or '[]')
                            groups = json.loads(prev[4] or '[]')
                            total_msg = max(int(prev[5] or 0), msg_cnt)
                            if fn and fn not in names:
                                names.append(fn)
                                if len(names) > 50:
                                    names = names[-50:]
                            if un and un not in usernames:
                                usernames.append(un)
                                if len(usernames) > 50:
                                    usernames = usernames[-50:]
                            if group_id and group_id not in groups:
                                groups.append(group_id)
                                if len(groups) > 50:
                                    groups = groups[-50:]
                        else:
                            f_seen = now
                            names = [fn] if fn else []
                            usernames = [un] if un else []
                            groups = [group_id] if group_id else []
                            total_msg = msg_cnt
                        upsert_rows.append((
                            uid, f_seen, now, fn, un,
                            json.dumps(names), json.dumps(usernames), json.dumps(groups),
                            total_msg, is_prem, is_ver,
                        ))
                    await self._db_executemany(
                        '''INSERT INTO user_cross_profiles
                        (user_id, first_seen, last_seen, current_name, current_username,
                         name_history, username_history, spotted_groups, message_count,
                         vc_participations, is_premium, is_verified, phone)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, '')
                        ON CONFLICT(user_id) DO UPDATE SET
                            last_seen = excluded.last_seen,
                            current_name = excluded.current_name,
                            current_username = excluded.current_username,
                            name_history = excluded.name_history,
                            username_history = excluded.username_history,
                            spotted_groups = excluded.spotted_groups,
                            message_count = CASE WHEN excluded.message_count > user_cross_profiles.message_count THEN excluded.message_count ELSE user_cross_profiles.message_count END,
                            is_premium = excluded.is_premium,
                            is_verified = excluded.is_verified''',
                        upsert_rows,
                    )
                except Exception as e:
                    logger.error(f"Error in batch_update_user_cross_profiles: {e}")
            if idx + chunk_size < len(member_list):
                await asyncio.sleep(0)

    async def get_social_graph(self, group_id: Optional[int] = None, limit: int = 150) -> Dict[str, Any]:
        async with self.lock:
            query = '''
                SELECT source_user_id, MAX(source_name), target_user_id, MAX(target_name), COUNT(*) as weight
                FROM interaction_network
                WHERE 1=1
            '''
            params: List[Any] = []
            if group_id:
                try:
                    raw_str = str(group_id).replace("-100", "").replace("-", "").strip()
                    norm_gid = int(raw_str) if raw_str.isdigit() else 0
                except Exception:
                    norm_gid = 0
                query += " AND (group_id = ? OR group_id = ? OR group_id = ?)"
                params.extend([int(group_id), norm_gid, int(f"-100{norm_gid}") if norm_gid else int(group_id)])
            query += " GROUP BY source_user_id, target_user_id ORDER BY weight DESC LIMIT ?"
            params.append(limit)

            rows = await self._db_fetchall(query, tuple(params))

            nodes_dict = {}
            links = []

            for r in rows:
                s_id, s_name, t_id, t_name, w = r[0], r[1], r[2], r[3], r[4]
                clean_s = re.sub(r'[\u200B-\u200D\uFEFF\u2060\u200E\u200F\u0000-\u001F\u007F-\u009F]', '', str(s_name or '')).strip()
                if not clean_s or clean_s.lower() in ("none", "null", "undefined"):
                    clean_s = f"User #{s_id}"

                clean_t = re.sub(r'[\u200B-\u200D\uFEFF\u2060\u200E\u200F\u0000-\u001F\u007F-\u009F]', '', str(t_name or '')).strip()
                if not clean_t or clean_t.lower() in ("none", "null", "undefined"):
                    clean_t = f"User #{t_id}"

                if s_id not in nodes_dict:
                    nodes_dict[s_id] = {"id": s_id, "user_id": s_id, "label": clean_s, "degree": 0}
                if t_id not in nodes_dict:
                    nodes_dict[t_id] = {"id": t_id, "user_id": t_id, "label": clean_t, "degree": 0}

                nodes_dict[s_id]["degree"] += w
                nodes_dict[t_id]["degree"] += w

                links.append({
                    "source": s_id,
                    "target": t_id,
                    "weight": w
                })

            # Check if any nodes have placeholder/missing names and enrich from user_cross_profiles
            missing_uids = [
                uid for uid, n in nodes_dict.items()
                if not n.get("label") or n["label"] == f"User #{uid}" or n["label"].lower() in ("none", "null")
            ]
            if missing_uids:
                try:
                    placeholders = ",".join("?" for _ in missing_uids)
                    enrich_rows = await self._db_fetchall(
                        f"SELECT user_id, current_name, current_username FROM user_cross_profiles WHERE user_id IN ({placeholders})",
                        tuple(missing_uids)
                    )
                    for row in enrich_rows:
                        uid = row[0]
                        cname = re.sub(r'[\u200B-\u200D\uFEFF\u2060\u200E\u200F\u0000-\u001F\u007F-\u009F]', '', str(row[1] or '')).strip()
                        cuser = re.sub(r'[\u200B-\u200D\uFEFF\u2060\u200E\u200F\u0000-\u001F\u007F-\u009F]', '', str(row[2] or '')).strip().lstrip('@')
                        resolved = cname or (f"@{cuser}" if cuser else f"User #{uid}")
                        if resolved and uid in nodes_dict:
                            nodes_dict[uid]["label"] = resolved
                except Exception:
                    pass

            nodes_list = list(nodes_dict.values())
            nodes_list.sort(key=lambda n: n["degree"], reverse=True)

            return {
                "nodes": nodes_list,
                "links": links,
                "top_influencers": nodes_list[:8],
                "edge_count": len(links),
                "node_count": len(nodes_list)
            }

    # =========================================================================
    #  AUTONOMOUS SIGNAL SIPHON & FORWARDING MATRIX
    # =========================================================================
    async def add_siphon_rule(self, rule_name: str, match_type: str, match_value: str, destination: str = "me") -> Dict[str, Any]:
        async with self.lock:
            now_dt = datetime.now()
            now = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            new_id = await self._db_insert_id(
                '''INSERT INTO siphon_rules (rule_name, match_type, match_value, destination, is_active, siphoned_count, created_at)
                VALUES (?, ?, ?, ?, 1, 0, ?)''',
                (rule_name, match_type, match_value, destination, now_dt)
            )
            self._siphon_cache = None
            return {
                "id": new_id,
                "rule_name": rule_name,
                "match_type": match_type,
                "match_value": match_value,
                "destination": destination,
                "is_active": True,
                "siphoned_count": 0,
                "created_at": now
            }

    async def get_siphon_rules(self) -> List[Dict[str, Any]]:
        now_m = time.monotonic()
        if self._siphon_cache and (now_m - self._siphon_cache[0]) < 15.0:
            return list(self._siphon_cache[1])
        rows = await self._ro_fetchall("SELECT id, rule_name, match_type, match_value, destination, is_active, siphoned_count, created_at FROM siphon_rules ORDER BY id DESC")
        items = [{
            "id": r[0],
            "rule_name": r[1],
            "match_type": r[2],
            "match_value": r[3],
            "destination": r[4],
            "is_active": bool(r[5]),
            "siphoned_count": r[6],
            "created_at": str(r[7])
        } for r in rows]
        self._siphon_cache = (time.monotonic(), items)
        return list(items)

    async def delete_siphon_rule(self, rule_id: int) -> bool:
        async with self.lock:
            rc = await self._db_execute("DELETE FROM siphon_rules WHERE id = ?", (rule_id,))
            self._siphon_cache = None
            return rc > 0

    async def toggle_siphon_rule(self, rule_id: int, is_active: bool) -> bool:
        async with self.lock:
            rc = await self._db_execute("UPDATE siphon_rules SET is_active = ? WHERE id = ?", (1 if is_active else 0, rule_id))
            self._siphon_cache = None
            return rc > 0

    async def log_siphon_event(self, rule_id: int, rule_name: str, group_id: int, group_title: str,
                               sender_name: str, matched_text: str, destination: str = "me"):
        async with self.lock:
            try:
                now_dt = datetime.now()
                await self._db_execute(
                    '''INSERT INTO siphon_logs (rule_id, rule_name, group_id, group_title, sender_name, matched_text, destination, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                    (rule_id, rule_name, group_id, group_title, sender_name, matched_text[:300], destination, now_dt),
                    commit=False,
                )
                await self._db_execute("UPDATE siphon_rules SET siphoned_count = siphoned_count + 1 WHERE id = ?", (rule_id,))
            except Exception as err:
                logger.error(f"Error logging siphon event: {err}")

    async def get_siphon_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        async with self.lock:
            rows = await self._db_fetchall("SELECT id, rule_id, rule_name, group_id, group_title, sender_name, matched_text, destination, timestamp FROM siphon_logs ORDER BY id DESC LIMIT ?", (limit,))
            return [{
                "id": r[0],
                "rule_id": r[1],
                "rule_name": r[2],
                "group_id": r[3],
                "group_title": r[4],
                "sender_name": r[5],
                "matched_text": r[6],
                "destination": r[7],
                "timestamp": str(r[8])
            } for r in rows]

    async def global_forensic_search(self, query: str, group_id: Optional[int] = None, limit: int = 100) -> List[Dict[str, Any]]:
        async with self.lock:
            sql = '''
                SELECT id, group_id, group_title, message_id, user_id, full_name, username,
                       text, is_deleted, is_edited, original_text, date_sent, date_deleted, date_edited
                FROM intercepted_messages
                WHERE (text LIKE ? OR original_text LIKE ? OR full_name LIKE ? OR username LIKE ?)
            '''
            q_like = f"%{query}%"
            params: List[Any] = [q_like, q_like, q_like, q_like]
            if group_id:
                variants = self.get_group_id_variants(group_id)
                placeholders = ", ".join(["?"] * len(variants))
                sql += f" AND group_id IN ({placeholders})"
                params.extend(variants)
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)

            rows = await self._db_fetchall(sql, tuple(params))
            return [{
                "id": r[0],
                "group_id": r[1],
                "group_title": r[2],
                "message_id": r[3],
                "user_id": r[4],
                "full_name": r[5],
                "username": r[6],
                "text": r[7],
                "message_text": r[7],
                "is_deleted": bool(r[8]),
                "is_edited": bool(r[9]),
                "original_text": r[10],
                "date_sent": str(r[11]),
                "date_deleted": str(r[12]) if r[12] else "",
                "date_edited": str(r[13]) if r[13] else ""
            } for r in rows]

    # =========================================================================
    #  MULTI-OPERATOR RBAC & CLEARANCE REGISTRY
    # =========================================================================
    async def get_operator_clearance(self, username: str) -> Optional[Dict[str, Any]]:
        """Fetch active or revoked operator clearance by normalized Telegram username."""
        clean_user = str(username or "").strip().lstrip('@').lower()
        if not clean_user:
            return None
        async with self.lock:
            r = await self._db_fetchone(
                '''SELECT id, username, pin_hash, role, status, assigned_by, created_at, updated_at
                   FROM operator_clearances WHERE username = ?''',
                (clean_user,)
            )
            if not r:
                return None
            return {
                "id": r[0],
                "username": r[1],
                "pin_hash": r[2],
                "role": r[3],
                "status": r[4],
                "assigned_by": r[5],
                "created_at": str(r[6]),
                "updated_at": str(r[7])
            }

    async def list_operator_clearances(self) -> List[Dict[str, Any]]:
        """List all registered operators with access levels and creation timestamps."""
        async with self.lock:
            rows = await self._db_fetchall(
                '''SELECT id, username, role, status, assigned_by, created_at, updated_at
                   FROM operator_clearances ORDER BY CASE WHEN role = 'owner' THEN 0 ELSE 1 END, id ASC'''
            )
            return [{
                "id": r[0],
                "username": r[1],
                "role": r[2],
                "status": r[3],
                "assigned_by": r[4],
                "created_at": str(r[5]),
                "updated_at": str(r[6])
            } for r in rows]

    async def save_operator_clearance(self, username: str, pin_hash: str, role: str = 'operator', assigned_by: str = 'system') -> Dict[str, Any]:
        """Grant or update an operator clearance record."""
        clean_user = str(username or "").strip().lstrip('@').lower()
        async with self.lock:
            await self._db_execute(
                '''INSERT INTO operator_clearances (username, pin_hash, role, status, assigned_by, updated_at)
                   VALUES (?, ?, ?, 'active', ?, CURRENT_TIMESTAMP)
                   ON CONFLICT(username) DO UPDATE SET
                       pin_hash = excluded.pin_hash,
                       role = excluded.role,
                       status = 'active',
                       assigned_by = excluded.assigned_by,
                       updated_at = CURRENT_TIMESTAMP''',
                (clean_user, pin_hash, role, assigned_by)
            )
            return {
                "username": clean_user,
                "role": role,
                "status": "active",
                "assigned_by": assigned_by
            }

    async def revoke_operator_clearance(self, username: str) -> bool:
        """Revoke clearance for a given operator (cannot revoke master owner)."""
        from core.config import Config
        clean_user = str(username or "").strip().lstrip('@').lower()
        if clean_user == Config.get_owner_username() or clean_user == "owner":
            return False
        async with self.lock:
            rc = await self._db_execute(
                '''UPDATE operator_clearances
                   SET status = 'revoked', updated_at = CURRENT_TIMESTAMP
                   WHERE username = ? AND role != 'owner' ''',
                (clean_user,)
            )
            return rc > 0

    async def delete_operator_clearance(self, username: str) -> bool:
        """Permanently remove an operator clearance (cannot delete master owner)."""
        from core.config import Config
        clean_user = str(username or "").strip().lstrip('@').lower()
        if clean_user == Config.get_owner_username() or clean_user == "owner":
            return False
        async with self.lock:
            rc = await self._db_execute(
                '''DELETE FROM operator_clearances WHERE username = ? AND role != 'owner' ''',
                (clean_user,)
            )
            return rc > 0

    async def record_security_event(self, event_type: str, username: str = "", client_ip: str = "", detail: str = "", severity: str = "INFO"):
        """Record a structured security event into the persistent audit trail."""
        async with self.lock:
            try:
                await self._db_execute(
                    '''INSERT INTO security_audit_logs (event_type, username, client_ip, detail, severity, timestamp)
                       VALUES (?, ?, ?, ?, ?, ?)''',
                    (event_type, username or "", client_ip or "", detail or "", severity, datetime.now())
                )
            except Exception as e:
                logger.debug(f"Failed to record security audit log: {e}")

    async def get_security_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve recent security audit log records with strict limit clamping."""
        async with self.lock:
            try:
                clamped_limit = max(1, min(int(limit), 500))
                rows = await self._db_fetchall(
                    '''SELECT id, event_type, username, client_ip, detail, severity, timestamp
                       FROM security_audit_logs
                       ORDER BY id DESC LIMIT ?''',
                    (clamped_limit,)
                )
                return [
                    {
                        "id": r[0],
                        "event_type": r[1],
                        "username": r[2],
                        "client_ip": r[3],
                        "detail": r[4],
                        "severity": r[5],
                        "timestamp": str(r[6])
                    }
                    for r in rows
                ]
            except Exception as e:
                logger.error(f"Error fetching security audit logs: {e}")
                return []

    async def create_web_session(self, token: str, username: str, role: str, expires: float, client_ip: str = "", user_agent: str = ""):
        """Persist an authenticated operator/owner web session."""
        if not token:
            return
        async with self.lock:
            await self._db_execute(
                '''INSERT INTO web_sessions (token, username, role, expires, created_at, client_ip, user_agent)
                   VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?)
                   ON CONFLICT(token) DO UPDATE SET
                       username = excluded.username,
                       role = excluded.role,
                       expires = excluded.expires,
                       client_ip = excluded.client_ip,
                       user_agent = excluded.user_agent''',
                (token, username, role, float(expires), client_ip or "", user_agent or "")
            )

    async def get_web_session(self, token: str) -> Optional[Dict[str, Any]]:
        """Retrieve an active web session without contending with write lock under SQLite WAL."""
        if not token:
            return None
        now = time.time()
        r = await self._ro_fetchone(
            '''SELECT token, username, role, expires, created_at, client_ip, user_agent
               FROM web_sessions WHERE token = ? AND expires >= ?''',
            (token, now)
        )
        if not r:
            return None
        return {
            "token": r[0],
            "username": r[1],
            "role": r[2],
            "expires": float(r[3]),
            "created_at": str(r[4]),
            "client_ip": r[5],
            "user_agent": r[6]
        }

    async def delete_web_session(self, token: str) -> bool:
        """Invalidate a specific web session token."""
        if not token:
            return False
        async with self.lock:
            rc = await self._db_execute('''DELETE FROM web_sessions WHERE token = ?''', (token,))
            return rc > 0

    async def delete_web_sessions_for_user(self, username: str) -> int:
        """Invalidate all web sessions for a user upon credential reset or revocation."""
        clean_user = str(username or "").strip().lstrip('@').lower()
        if not clean_user:
            return 0
        async with self.lock:
            return await self._db_execute('''DELETE FROM web_sessions WHERE username = ?''', (clean_user,))

    async def prune_expired_web_sessions(self) -> int:
        """Purge all expired web sessions."""
        now = time.time()
        async with self.lock:
            return await self._db_execute('''DELETE FROM web_sessions WHERE expires < ?''', (now,))

    async def batch_upsert_member_reputation(self, group_id_or_members: Any, members: Optional[List[Dict[str, Any]]] = None):
        """Batch upsert aggregated member reputation data from deep message scan."""
        if members is None and isinstance(group_id_or_members, list):
            members = group_id_or_members
            group_id = int(members[0].get("group_id", 0) if members else 0)
        else:
            group_id = int(group_id_or_members)

        if not members:
            return
        norm_gid = self.normalize_gid(group_id)
        chunk_size = 250
        now_dt = datetime.now()
        for idx in range(0, len(members), chunk_size):
            chunk = members[idx:idx + chunk_size]
            records = []
            for m in chunk:
                f_dt = self._to_naive_dt(m.get("first_seen") or now_dt)
                l_dt = self._to_naive_dt(m.get("last_seen") or now_dt)
                records.append((
                    norm_gid,
                    m["user_id"],
                    m.get("username", "") or "",
                    m.get("full_name", "") or "User",
                    m.get("message_count", 0),
                    m.get("media_count", 0),
                    m.get("reactions_received", 0),
                    m.get("replies_received", 0),
                    f_dt,
                    l_dt,
                    float(m.get("avg_message_len", 0.0)),
                    int(m.get("reputation_score", 50)),
                    m.get("reputation_tier", "NEUTRAL CITIZEN"),
                    m.get("reputation_color", "#38bdf8"),
                    json.dumps(m.get("risk_flags", [])),
                    int(bool(m.get("is_premium", False))),
                    int(bool(m.get("is_verified", False))),
                    int(bool(m.get("has_photo", True))),
                    int(bool(m.get("is_bot", False))),
                    now_dt,
                    json.dumps(m.get("hourly_activity") or ([0] * 24)),
                    str(m.get("persona_archetype") or "ACTIVE CITIZEN // 市民"),
                    json.dumps(m.get("top_associates") or [])
                ))
            async with self.lock:
                try:
                    await self._db_executemany(
                        '''INSERT INTO group_member_reputation
                        (group_id, user_id, username, full_name, message_count, media_count,
                         reactions_received, replies_received, first_seen, last_seen,
                         avg_message_len, reputation_score, reputation_tier, reputation_color,
                         risk_flags, is_premium, is_verified, has_photo, is_bot, last_updated,
                         hourly_activity, persona_archetype, top_associates)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(group_id, user_id) DO UPDATE SET
                            username = excluded.username,
                            full_name = excluded.full_name,
                            message_count = excluded.message_count,
                            media_count = excluded.media_count,
                            reactions_received = excluded.reactions_received,
                            replies_received = excluded.replies_received,
                            first_seen = CASE WHEN group_member_reputation.first_seen IS NULL OR excluded.first_seen < group_member_reputation.first_seen THEN excluded.first_seen ELSE group_member_reputation.first_seen END,
                            last_seen = CASE WHEN group_member_reputation.last_seen IS NULL OR excluded.last_seen > group_member_reputation.last_seen THEN excluded.last_seen ELSE group_member_reputation.last_seen END,
                            avg_message_len = excluded.avg_message_len,
                            reputation_score = excluded.reputation_score,
                            reputation_tier = excluded.reputation_tier,
                            reputation_color = excluded.reputation_color,
                            risk_flags = excluded.risk_flags,
                            is_premium = excluded.is_premium,
                            is_verified = excluded.is_verified,
                            has_photo = excluded.has_photo,
                            is_bot = excluded.is_bot,
                            last_updated = excluded.last_updated,
                            hourly_activity = excluded.hourly_activity,
                            persona_archetype = excluded.persona_archetype,
                            top_associates = excluded.top_associates''',
                        records
                    )
                except Exception as e:
                    logger.error(f"Failed to batch upsert member reputation chunk: {e}")
            if idx + chunk_size < len(members):
                await asyncio.sleep(0)

    async def get_group_member_reputation(self, group_id: int, user_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve accurate history reputation record for a specific member."""
        async with self.lock:
            try:
                variants = self.get_group_id_variants(group_id)
                gid_placeholders = ",".join("?" for _ in variants)
                params = list(variants) + [user_id]
                r = await self._db_fetchone(
                    f'''SELECT group_id, user_id, username, full_name, message_count, media_count,
                               reactions_received, replies_received, first_seen, last_seen,
                               avg_message_len, reputation_score, reputation_tier, reputation_color,
                               risk_flags, is_premium, is_verified, has_photo, is_bot, last_updated,
                               hourly_activity, persona_archetype, top_associates
                        FROM group_member_reputation
                        WHERE group_id IN ({gid_placeholders}) AND user_id = ?
                        ORDER BY message_count DESC LIMIT 1''',
                    tuple(params)
                )
                if not r:
                    return None
                return {
                    "group_id": r[0],
                    "user_id": r[1],
                    "username": r[2],
                    "full_name": r[3],
                    "message_count": r[4],
                    "media_count": r[5],
                    "reactions_received": r[6],
                    "replies_received": r[7],
                    "first_seen": str(r[8]),
                    "last_seen": str(r[9]),
                    "avg_message_len": r[10],
                    "reputation_score": r[11],
                    "reputation_tier": r[12],
                    "reputation_color": r[13],
                    "risk_flags": json.loads(r[14] or '[]'),
                    "is_premium": bool(r[15]),
                    "is_verified": bool(r[16]),
                    "has_photo": bool(r[17]),
                    "is_bot": bool(r[18]),
                    "last_updated": str(r[19]),
                    "hourly_activity": json.loads(r[20] or '[]') if len(r) > 20 and r[20] else ([0] * 24),
                    "persona_archetype": r[21] if len(r) > 21 and r[21] else "ACTIVE CITIZEN // 市民",
                    "top_associates": json.loads(r[22] or '[]') if len(r) > 22 and r[22] else []
                }
            except Exception as e:
                logger.error(f"Error fetching member reputation: {e}")
                return None

    async def get_multiple_member_reputations(self, group_id: int, user_ids: List[int]) -> Dict[int, Dict[str, Any]]:
        """Batch retrieve reputation records for multiple members (e.g. for wiretap rendering)."""
        if not user_ids:
            return {}
        async with self.lock:
            try:
                clean_ids = [int(u) for u in user_ids if u]
                if not clean_ids:
                    return {}
                variants = self.get_group_id_variants(group_id)
                gid_placeholders = ",".join("?" for _ in variants)
                uid_placeholders = ",".join("?" for _ in clean_ids)
                params = list(variants) + clean_ids
                rows = await self._db_fetchall(
                    f'''SELECT user_id, username, full_name, message_count, media_count,
                               reactions_received, replies_received, first_seen, last_seen,
                               reputation_score, reputation_tier, reputation_color,
                               is_premium, is_verified, has_photo, is_bot
                        FROM group_member_reputation
                        WHERE group_id IN ({gid_placeholders}) AND user_id IN ({uid_placeholders})
                        ORDER BY message_count DESC''',
                    tuple(params)
                )
                res = {}
                for r in rows:
                    uid = r[0]
                    if uid not in res:
                        res[uid] = {
                            "user_id": r[0],
                            "username": r[1],
                            "full_name": r[2],
                            "message_count": r[3],
                            "media_count": r[4],
                            "reactions_received": r[5],
                            "replies_received": r[6],
                            "first_seen": str(r[7]),
                            "last_seen": str(r[8]),
                            "reputation_score": r[9],
                            "reputation_tier": r[10],
                            "reputation_color": r[11],
                            "is_premium": bool(r[12]),
                            "is_verified": bool(r[13]),
                            "has_photo": bool(r[14]),
                            "is_bot": bool(r[15])
                        }
                return res
            except Exception as e:
                logger.error(f"Error fetching multiple member reputations: {e}")
                return {}

    async def get_group_members_ranked(self, group_id: int, sort_by: str = "reputation",
                                       filter_mode: str = "all", limit: int = 200,
                                       offset: int = 0, query: str = "") -> List[Dict[str, Any]]:
        """Retrieve ranked members based on 100k message scan intelligence."""
        async with self.lock:
            try:
                clamped_limit = max(1, min(int(limit), 1000))
                clamped_offset = max(0, int(offset))
                
                order_clause = "reputation_score DESC, message_count DESC"
                if sort_by == "messages":
                    order_clause = "message_count DESC, reputation_score DESC"
                elif sort_by == "recent":
                    order_clause = "last_seen DESC"
                elif sort_by == "reactions":
                    order_clause = "reactions_received DESC, message_count DESC"

                variants = self.get_group_id_variants(group_id)
                gid_placeholders = ",".join("?" for _ in variants)
                where_clauses = [f"group_id IN ({gid_placeholders})"]
                params: List[Any] = list(variants)

                if filter_mode == "top_chatters":
                    where_clauses.append("message_count >= 10")
                elif filter_mode == "verified":
                    where_clauses.append("reputation_score >= 80")
                elif filter_mode == "premium":
                    where_clauses.append("is_premium = 1")
                elif filter_mode == "risky":
                    where_clauses.append("(reputation_score < 40 OR is_bot = 1)")
                elif filter_mode == "lurkers":
                    where_clauses.append("message_count <= 2")

                if query:
                    clean_q = f"%{query.strip().lstrip('@')}%"
                    where_clauses.append("(username LIKE ? OR full_name LIKE ? OR CAST(user_id AS TEXT) LIKE ?)")
                    params.extend([clean_q, clean_q, clean_q])

                where_sql = " AND ".join(where_clauses)
                params.extend([clamped_limit, clamped_offset])

                rows = await self._db_fetchall(
                    f'''SELECT user_id, username, full_name, message_count, media_count,
                               reactions_received, replies_received, first_seen, last_seen,
                               avg_message_len, reputation_score, reputation_tier, reputation_color,
                               risk_flags, is_premium, is_verified, has_photo, is_bot, last_updated,
                               persona_archetype, top_associates
                        FROM group_member_reputation
                        WHERE {where_sql}
                        ORDER BY {order_clause}
                        LIMIT ? OFFSET ?''',
                    tuple(params)
                )
                return [
                    {
                        "user_id": r[0],
                        "username": r[1],
                        "full_name": r[2],
                        "message_count": r[3],
                        "media_count": r[4],
                        "reactions_received": r[5],
                        "replies_received": r[6],
                        "first_seen": str(r[7]),
                        "last_seen": str(r[8]),
                        "avg_message_len": r[9],
                        "reputation_score": r[10],
                        "reputation_tier": r[11],
                        "reputation_color": r[12],
                        "risk_flags": json.loads(r[13] or '[]'),
                        "is_premium": bool(r[14]),
                        "is_verified": bool(r[15]),
                        "has_photo": bool(r[16]),
                        "is_bot": bool(r[17]),
                        "last_updated": str(r[18]),
                        "persona_archetype": r[19] if len(r) > 19 and r[19] else "ACTIVE CITIZEN // 市民",
                        "top_associates": json.loads(r[20] or '[]') if len(r) > 20 and r[20] else []
                    }
                    for r in rows
                ]
            except Exception as e:
                logger.error(f"Error fetching ranked members: {e}")
                return []

    async def get_group_reputation_summary(self, group_id: int) -> Dict[str, Any]:
        """Aggregate high-level reputation metrics across the group."""
        async with self.lock:
            try:
                variants = self.get_group_id_variants(group_id)
                gid_placeholders = ",".join("?" for _ in variants)
                row_agg = await self._db_fetchone(
                    f'''SELECT COUNT(*), COALESCE(SUM(message_count), 0),
                              COALESCE(AVG(reputation_score), 50),
                              COALESCE(SUM(reactions_received), 0)
                       FROM group_member_reputation WHERE group_id IN ({gid_placeholders})''',
                    tuple(variants)
                )
                tot_members, tot_msgs, avg_score, tot_reactions = row_agg or (0, 0, 50, 0)

                tier_rows = await self._db_fetchall(
                    f'''SELECT reputation_tier, COUNT(*)
                       FROM group_member_reputation WHERE group_id IN ({gid_placeholders})
                       GROUP BY reputation_tier''',
                    tuple(variants)
                )
                tiers = {r[0]: r[1] for r in tier_rows}

                top_rows = await self._db_fetchall(
                    f'''SELECT user_id, full_name, username, message_count, reputation_score, reputation_tier, reputation_color
                       FROM group_member_reputation WHERE group_id IN ({gid_placeholders})
                       ORDER BY message_count DESC LIMIT 5''',
                    tuple(variants)
                )
                top_chatters = [
                    {
                        "user_id": r[0],
                        "full_name": r[1],
                        "username": r[2],
                        "message_count": r[3],
                        "reputation_score": r[4],
                        "reputation_tier": r[5],
                        "reputation_color": r[6]
                    }
                    for r in top_rows
                ]

                norm_gid = self.normalize_gid(group_id)
                return {
                    "group_id": norm_gid or group_id,
                    "total_members_profiled": tot_members,
                    "total_messages_indexed": tot_msgs,
                    "avg_reputation_score": round(float(avg_score), 1),
                    "total_reactions": tot_reactions,
                    "tiers": tiers,
                    "top_chatters": top_chatters
                }
            except Exception as e:
                logger.error(f"Error fetching reputation summary: {e}")
                return {"group_id": group_id, "total_members_profiled": 0, "total_messages_indexed": 0}

    # ═══════════════════════════════════════════════════════
    #   SCAN JOBS LIFECYCLE MANAGEMENT (AUDIT & RECOVERY)
    # ═══════════════════════════════════════════════════════
    _SCAN_JOB_SELECT_COLS = """
        job_id, job_type, target_id, target_title, requested_limit,
        batch_size, speed_mode, processed_count, total_available,
        percent, speed, eta_seconds, unique_members, status,
        started_at, completed_at, heartbeat_at, error_info,
        cancellation_status, created_at, updated_at,
        COALESCE(phase, status) AS phase,
        COALESCE(cursor_offset_id, 0) AS cursor_offset_id,
        COALESCE(min_msg_id, 0) AS min_msg_id,
        COALESCE(max_msg_id, 0) AS max_msg_id,
        COALESCE(last_committed_batch, 0) AS last_committed_batch,
        COALESCE(retrieved_count, 0) AS retrieved_count,
        COALESCE(persisted_count, 0) AS persisted_count,
        COALESCE(analysed_count, 0) AS analysed_count,
        COALESCE(pending_analysis_count, 0) AS pending_analysis_count,
        COALESCE(failed_count, 0) AS failed_count,
        COALESCE(skipped_count, 0) AS skipped_count,
        COALESCE(retry_count, 0) AS retry_count,
        last_checkpoint_at,
        COALESCE(analysis_cursor_id, 0) AS analysis_cursor_id,
        COALESCE(target_known, 0) AS target_known,
        COALESCE(recovery_info, '{}') AS recovery_info
    """

    async def create_scan_job(
        self,
        job_id: str,
        job_type: str,
        target_id: int,
        target_title: str,
        requested_limit: int,
        batch_size: int = 500,
        speed_mode: str = "turbo",
        cursor_offset_id: int = 0,
        phase: str = "VALIDATING",
        status: str = "VALIDATING",
        recovery_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        norm_gid = self.normalize_gid(target_id)
        now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
        now_iso = now_dt.isoformat()
        rec_obj = recovery_info if isinstance(recovery_info, dict) else {}
        rec_json = json.dumps(rec_obj)
        job_record = {
            "job_id": job_id,
            "job_type": job_type,
            "target_id": norm_gid,
            "target_title": target_title,
            "requested_limit": int(requested_limit),
            "batch_size": int(batch_size),
            "speed_mode": speed_mode,
            "processed_count": 0,
            "total_available": 0,
            "percent": 0.0,
            "speed": 0.0,
            "eta_seconds": 0,
            "unique_members": 0,
            "status": status,
            "phase": phase or status,
            "cursor_offset_id": int(cursor_offset_id or 0),
            "min_msg_id": 0,
            "max_msg_id": 0,
            "last_committed_batch": 0,
            "retrieved_count": 0,
            "persisted_count": 0,
            "analysed_count": 0,
            "pending_analysis_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "retry_count": 0,
            "last_checkpoint_at": None,
            "analysis_cursor_id": 0,
            "target_known": False,
            "recovery_info": rec_obj,
            "started_at": now_iso,
            "completed_at": None,
            "heartbeat_at": now_iso,
            "error_info": None,
            "cancellation_status": None,
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        async with self.lock:
            try:
                await self._db_execute(
                    '''INSERT INTO scan_jobs (
                        job_id, job_type, target_id, target_title, requested_limit,
                        batch_size, speed_mode, processed_count, total_available,
                        percent, speed, eta_seconds, unique_members, status,
                        started_at, completed_at, heartbeat_at, error_info,
                        cancellation_status, created_at, updated_at,
                        phase, cursor_offset_id, min_msg_id, max_msg_id,
                        last_committed_batch, retrieved_count, persisted_count,
                        analysed_count, pending_analysis_count, failed_count,
                        skipped_count, retry_count, last_checkpoint_at,
                        analysis_cursor_id, target_known, recovery_info
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 0.0, 0.0, 0, 0, ?, ?, NULL, ?, NULL, NULL, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 0, ?)
                    ON CONFLICT(job_id) DO UPDATE SET
                        job_type = excluded.job_type,
                        target_id = excluded.target_id,
                        target_title = excluded.target_title,
                        requested_limit = excluded.requested_limit,
                        batch_size = excluded.batch_size,
                        speed_mode = excluded.speed_mode,
                        status = excluded.status,
                        phase = excluded.phase,
                        cursor_offset_id = excluded.cursor_offset_id,
                        heartbeat_at = excluded.heartbeat_at,
                        updated_at = excluded.updated_at,
                        recovery_info = excluded.recovery_info''',
                    (
                        job_id, job_type, norm_gid, target_title, int(requested_limit),
                        int(batch_size), speed_mode, status,
                        now_iso, now_iso, now_iso, now_iso,
                        phase or status, int(cursor_offset_id or 0), rec_json
                    ),
                )
                return job_record
            except Exception as e:
                logger.error(f"Error creating scan job {job_id}: {e}")
                return job_record

    async def update_scan_job_progress(
        self,
        job_id: str,
        status: Optional[str] = None,
        processed_count: Optional[int] = None,
        total_available: Optional[int] = None,
        percent: Optional[float] = None,
        speed: Optional[float] = None,
        eta_seconds: Optional[int] = None,
        unique_members: Optional[int] = None,
        error_info: Optional[str] = None,
        cancellation_status: Optional[str] = None,
        phase: Optional[str] = None,
        cursor_offset_id: Optional[int] = None,
        min_msg_id: Optional[int] = None,
        max_msg_id: Optional[int] = None,
        last_committed_batch: Optional[int] = None,
        retrieved_count: Optional[int] = None,
        persisted_count: Optional[int] = None,
        analysed_count: Optional[int] = None,
        pending_analysis_count: Optional[int] = None,
        failed_count: Optional[int] = None,
        skipped_count: Optional[int] = None,
        retry_count: Optional[int] = None,
        last_checkpoint_at: Optional[str] = None,
        analysis_cursor_id: Optional[int] = None,
        target_known: Optional[bool] = None,
        recovery_info: Optional[Dict[str, Any]] = None,
    ) -> bool:
        now_iso = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        fields = ["updated_at = ?", "heartbeat_at = ?"]
        params: List[Any] = [now_iso, now_iso]

        if status is not None:
            fields.append("status = ?")
            params.append(status)
            if status in ("COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED"):
                fields.append("completed_at = ?")
                params.append(now_iso)
            elif status in (
                "VALIDATING", "QUEUED", "CONNECTING", "PROCESSING", "STARTING", "RUNNING",
                "RETRIEVING", "ANALYSING", "VERIFYING", "RETRYING",
                "WAITING_FOR_TELEGRAM", "RETRYING_CONNECTION", "DATABASE_RETRY", "RECOVERING_JOB"
            ):
                fields.append("completed_at = NULL")
        if phase is not None:
            fields.append("phase = ?")
            params.append(str(phase))
        if processed_count is not None:
            fields.append("processed_count = ?")
            params.append(int(processed_count))
        if total_available is not None:
            fields.append("total_available = ?")
            params.append(int(total_available))
        if percent is not None:
            fields.append("percent = ?")
            params.append(float(percent))
        if speed is not None:
            fields.append("speed = ?")
            params.append(float(speed))
        if eta_seconds is not None:
            fields.append("eta_seconds = ?")
            params.append(int(eta_seconds))
        if unique_members is not None:
            fields.append("unique_members = ?")
            params.append(int(unique_members))
        if error_info is not None:
            fields.append("error_info = ?")
            params.append(str(error_info))
        if cancellation_status is not None:
            fields.append("cancellation_status = ?")
            params.append(str(cancellation_status))
        if cursor_offset_id is not None:
            fields.append("cursor_offset_id = ?")
            params.append(int(cursor_offset_id))
        if min_msg_id is not None:
            fields.append("min_msg_id = ?")
            params.append(int(min_msg_id))
        if max_msg_id is not None:
            fields.append("max_msg_id = ?")
            params.append(int(max_msg_id))
        if last_committed_batch is not None:
            fields.append("last_committed_batch = ?")
            params.append(int(last_committed_batch))
        if retrieved_count is not None:
            fields.append("retrieved_count = ?")
            params.append(int(retrieved_count))
        if persisted_count is not None:
            fields.append("persisted_count = ?")
            params.append(int(persisted_count))
        if analysed_count is not None:
            fields.append("analysed_count = ?")
            params.append(int(analysed_count))
        if pending_analysis_count is not None:
            fields.append("pending_analysis_count = ?")
            params.append(int(pending_analysis_count))
        if failed_count is not None:
            fields.append("failed_count = ?")
            params.append(int(failed_count))
        if skipped_count is not None:
            fields.append("skipped_count = ?")
            params.append(int(skipped_count))
        if retry_count is not None:
            fields.append("retry_count = ?")
            params.append(int(retry_count))
        if last_checkpoint_at is not None:
            fields.append("last_checkpoint_at = ?")
            params.append(last_checkpoint_at)
        if analysis_cursor_id is not None:
            fields.append("analysis_cursor_id = ?")
            params.append(int(analysis_cursor_id))
        if target_known is not None:
            fields.append("target_known = ?")
            params.append(1 if target_known else 0)
        if recovery_info is not None:
            fields.append("recovery_info = ?")
            params.append(json.dumps(recovery_info) if isinstance(recovery_info, dict) else str(recovery_info))

        params.append(job_id)
        sql = f"UPDATE scan_jobs SET {', '.join(fields)} WHERE job_id = ?"

        async with self.lock:
            try:
                await self._db_execute(sql, tuple(params))
                return True
            except Exception as e:
                logger.error(f"Error updating scan job {job_id}: {e}")
                return False

    async def get_scan_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        async with self.lock:
            try:
                row = await self._db_fetchone(
                    f"SELECT {self._SCAN_JOB_SELECT_COLS} FROM scan_jobs WHERE job_id = ?",
                    (job_id,),
                )
                return self._row_to_scan_job(row) if row else None
            except Exception as e:
                logger.error(f"Error getting scan job {job_id}: {e}")
                return None

    async def get_active_scan_job_for_target(self, target_id: int) -> Optional[Dict[str, Any]]:
        norm_gid = self.normalize_gid(target_id)
        abs_gid = abs(int(target_id)) if str(target_id).lstrip("-").isdigit() else norm_gid
        async with self.lock:
            try:
                row = await self._db_fetchone(
                    f'''SELECT {self._SCAN_JOB_SELECT_COLS}
                    FROM scan_jobs
                    WHERE target_id IN (?, ?)
                      AND status IN ('VALIDATING', 'QUEUED', 'CONNECTING', 'PROCESSING',
                                     'STARTING', 'RUNNING', 'RETRIEVING', 'ANALYSING', 'VERIFYING',
                                     'RETRYING', 'WAITING_FOR_TELEGRAM', 'RETRYING_CONNECTION',
                                     'DATABASE_RETRY', 'RECOVERING_JOB', 'STOPPING')
                    ORDER BY updated_at DESC LIMIT 1''',
                    (norm_gid, abs_gid),
                )
                return self._row_to_scan_job(row) if row else None
            except Exception as e:
                logger.error(f"Error getting active scan job for target {target_id}: {e}")
                return None

    async def get_latest_scan_job_for_target(self, target_id: int) -> Optional[Dict[str, Any]]:
        norm_gid = self.normalize_gid(target_id)
        abs_gid = abs(int(target_id)) if str(target_id).lstrip("-").isdigit() else norm_gid
        async with self.lock:
            try:
                row = await self._db_fetchone(
                    f'''SELECT {self._SCAN_JOB_SELECT_COLS}
                    FROM scan_jobs
                    WHERE target_id IN (?, ?)
                    ORDER BY updated_at DESC LIMIT 1''',
                    (norm_gid, abs_gid),
                )
                return self._row_to_scan_job(row) if row else None
            except Exception as e:
                logger.error(f"Error getting latest scan job for target {target_id}: {e}")
                return None

    async def get_resumable_scan_job_for_target(self, target_id: int) -> Optional[Dict[str, Any]]:
        norm_gid = self.normalize_gid(target_id)
        abs_gid = abs(int(target_id)) if str(target_id).lstrip("-").isdigit() else norm_gid
        async with self.lock:
            try:
                row = await self._db_fetchone(
                    f'''SELECT {self._SCAN_JOB_SELECT_COLS}
                    FROM scan_jobs
                    WHERE target_id IN (?, ?)
                      AND status IN ('PAUSED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLED')
                      AND (COALESCE(cursor_offset_id, 0) > 0 OR COALESCE(persisted_count, 0) > 0)
                    ORDER BY updated_at DESC LIMIT 1''',
                    (norm_gid, abs_gid),
                )
                return self._row_to_scan_job(row) if row else None
            except Exception as e:
                logger.error(f"Error getting resumable scan job for target {target_id}: {e}")
                return None

    async def list_scan_jobs(self, target_id: Optional[int] = None, limit: int = 20) -> List[Dict[str, Any]]:
        clamped_limit = max(1, min(int(limit), 100))
        async with self.lock:
            try:
                if target_id is not None:
                    norm_gid = self.normalize_gid(target_id)
                    abs_gid = abs(int(target_id)) if str(target_id).lstrip("-").isdigit() else norm_gid
                    rows = await self._db_fetchall(
                        f'''SELECT {self._SCAN_JOB_SELECT_COLS}
                        FROM scan_jobs
                        WHERE target_id IN (?, ?)
                        ORDER BY updated_at DESC LIMIT ?''',
                        (norm_gid, abs_gid, clamped_limit),
                    )
                else:
                    rows = await self._db_fetchall(
                        f'''SELECT {self._SCAN_JOB_SELECT_COLS}
                        FROM scan_jobs
                        ORDER BY updated_at DESC LIMIT ?''',
                        (clamped_limit,),
                    )
                return [self._row_to_scan_job(r) for r in rows]
            except Exception as e:
                logger.error(f"Error listing scan jobs: {e}")
                return []

    async def pause_scan_job(self, job_id: str, reason: str = "User paused scan") -> bool:
        return await self.update_scan_job_progress(
            job_id,
            status="PAUSED",
            phase="PAUSED",
            cancellation_status=reason,
        )

    async def cancel_scan_job(self, job_id: str, reason: str = "User aborted scan") -> bool:
        return await self.update_scan_job_progress(
            job_id,
            status="CANCELLED",
            phase="CANCELLED",
            cancellation_status=reason,
        )

    async def recover_stalled_scan_jobs(self) -> int:
        now_iso = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        async with self.lock:
            try:
                recovered = await self._db_execute(
                    '''UPDATE scan_jobs
                    SET status = 'FAILED',
                        phase = 'FAILED',
                        error_info = 'Server restarted during processing (Resume available from cursor)',
                        completed_at = ?,
                        updated_at = ?
                    WHERE status IN ('CONNECTING', 'PROCESSING', 'VALIDATING', 'QUEUED',
                                     'STARTING', 'RUNNING', 'RETRIEVING', 'ANALYSING', 'VERIFYING',
                                     'RETRYING', 'WAITING_FOR_TELEGRAM', 'RETRYING_CONNECTION',
                                     'DATABASE_RETRY', 'RECOVERING_JOB', 'STOPPING')''',
                    (now_iso, now_iso),
                )
                if recovered > 0:
                    logger.info(f"Auto-recovered {recovered} stalled scan jobs into FAILED state.")
                return recovered
            except Exception as e:
                logger.error(f"Error recovering stalled scan jobs: {e}")
                return 0

    async def recover_stalled_jobs_on_startup(self) -> int:
        """Dual-backend startup recovery for interrupted jobs across all background tables."""
        now_iso = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        total_recovered = 0
        async with self.lock:
            try:
                total_recovered += await self._db_execute(
                    '''UPDATE scan_jobs
                    SET status = 'FAILED',
                        phase = 'FAILED',
                        error_info = 'Server restarted during processing (Resume available from cursor)',
                        completed_at = ?,
                        updated_at = ?
                    WHERE status IN ('CONNECTING', 'PROCESSING', 'VALIDATING', 'QUEUED',
                                     'STARTING', 'RUNNING', 'RETRIEVING', 'ANALYSING', 'VERIFYING',
                                     'RETRYING', 'WAITING_FOR_TELEGRAM', 'RETRYING_CONNECTION',
                                     'DATABASE_RETRY', 'RECOVERING_JOB', 'STOPPING')''',
                    (now_iso, now_iso),
                )
                await self._db_execute(
                    '''UPDATE recon_schedule_executions
                    SET final_status = 'FAILED',
                        error_details = 'Server restarted during scheduled scan processing',
                        completion_time = ?
                    WHERE final_status IN ('STARTING', 'RUNNING', 'SCHEDULED')''',
                    (now_iso,),
                )
                await self._db_execute(
                    '''UPDATE recon_schedules
                    SET last_run_status = 'FAILED',
                        updated_at = ?
                    WHERE last_run_status IN ('STARTING', 'RUNNING')''',
                    (now_iso,),
                )
                await self._db_execute(
                    '''UPDATE siphon_collection_jobs
                    SET status = 'stopped',
                        updated_at = ?
                    WHERE status = 'running' ''',
                    (now_iso,),
                )
                await self._db_execute(
                    '''UPDATE multi_group_dispatch_jobs
                    SET status = 'stopped'
                    WHERE status = 'running' ''',
                )
            except Exception as e:
                logger.warning(f"recover_stalled_jobs_on_startup note: {e}")
        return total_recovered

    async def sync_owner_clearances(self):
        """Synchronize master owner clearances asynchronously for dual backends."""
        try:
            owner_user = Config.get_owner_username()
            owner_hash = Config.get_owner_pin()
            if not owner_hash:
                return
            owner_aliases = set(filter(None, [owner_user, "owner", "archfiend", "archfiend000"]))
            now_dt = self._to_naive_dt(datetime.now(timezone.utc))
            async with self.lock:
                for u in owner_aliases:
                    await self._db_execute(
                        '''INSERT INTO operator_clearances (username, pin_hash, role, status, assigned_by, updated_at)
                           VALUES (?, ?, 'owner', 'active', 'system', ?)
                           ON CONFLICT(username) DO UPDATE SET
                               pin_hash = excluded.pin_hash,
                               role = 'owner',
                               status = 'active',
                               updated_at = excluded.updated_at''',
                        (u, owner_hash, now_dt),
                    )
        except Exception as e:
            logger.warning(f"sync_owner_clearances note: {e}")

    def _row_to_scan_job(self, row: Tuple) -> Dict[str, Any]:
        rec_raw = row[36] if len(row) > 36 else "{}"
        if isinstance(rec_raw, dict):
            rec_obj = rec_raw
        else:
            try:
                parsed = json.loads(rec_raw or "{}")
                rec_obj = parsed if isinstance(parsed, dict) else {}
            except Exception:
                rec_obj = {}
        return {
            "job_id": row[0],
            "job_type": row[1],
            "target_id": row[2],
            "target_title": row[3],
            "requested_limit": row[4],
            "batch_size": row[5],
            "speed_mode": row[6],
            "processed_count": row[7],
            "total_available": row[8],
            "percent": row[9],
            "speed": row[10],
            "eta_seconds": row[11],
            "unique_members": row[12],
            "status": row[13],
            "started_at": str(row[14]) if row[14] else None,
            "completed_at": str(row[15]) if row[15] else None,
            "heartbeat_at": str(row[16]) if row[16] else None,
            "error_info": row[17],
            "cancellation_status": row[18],
            "created_at": str(row[19]) if row[19] else None,
            "updated_at": str(row[20]) if row[20] else None,
            "phase": (row[21] if len(row) > 21 and row[21] else row[13]),
            "cursor_offset_id": int(row[22] or 0) if len(row) > 22 else 0,
            "min_msg_id": int(row[23] or 0) if len(row) > 23 else 0,
            "max_msg_id": int(row[24] or 0) if len(row) > 24 else 0,
            "last_committed_batch": int(row[25] or 0) if len(row) > 25 else 0,
            "retrieved_count": int(row[26] or 0) if len(row) > 26 else 0,
            "persisted_count": int(row[27] or 0) if len(row) > 27 else 0,
            "analysed_count": int(row[28] or 0) if len(row) > 28 else 0,
            "pending_analysis_count": int(row[29] or 0) if len(row) > 29 else 0,
            "failed_count": int(row[30] or 0) if len(row) > 30 else 0,
            "skipped_count": int(row[31] or 0) if len(row) > 31 else 0,
            "retry_count": int(row[32] or 0) if len(row) > 32 else 0,
            "last_checkpoint_at": str(row[33]) if len(row) > 33 and row[33] else None,
            "analysis_cursor_id": int(row[34] or 0) if len(row) > 34 else 0,
            "target_known": bool(row[35]) if len(row) > 35 else False,
            "recovery_info": rec_obj,
        }

    # ═══════════════════════════════════════════════════════
    #   HISTORICAL GROUP CURSORS & FAILURE RECOVERY (10M PIPELINE)
    # ═══════════════════════════════════════════════════════
    async def upsert_historical_group_cursor(
        self,
        group_id: int,
        group_title: str = "",
        cursor_offset_id: Optional[int] = None,
        highest_msg_id: Optional[int] = None,
        lowest_msg_id: Optional[int] = None,
        total_available: Optional[int] = None,
        retrieved_delta: int = 0,
        persisted_delta: int = 0,
        analysed_delta: int = 0,
        failed_delta: int = 0,
        skipped_delta: int = 0,
        scan_status: Optional[str] = None,
    ) -> Dict[str, Any]:
        norm_gid = self.normalize_gid(group_id)
        now_dt = self._to_naive_dt(datetime.now(timezone.utc))
        async with self.lock:
            try:
                existing = await self._db_fetchone(
                    '''SELECT group_title, cursor_offset_id, highest_msg_id, lowest_msg_id,
                              total_available, retrieved_count, persisted_count,
                              analysed_count, failed_count, skipped_count, scan_status
                       FROM historical_group_cursors WHERE group_id = ?''',
                    (norm_gid,),
                )
                if existing:
                    new_title = group_title or existing[0] or ""
                    new_cursor = int(cursor_offset_id) if cursor_offset_id is not None else int(existing[1] or 0)
                    prev_hi = int(existing[2] or 0)
                    new_hi = max(prev_hi, int(highest_msg_id or 0))
                    prev_lo = int(existing[3] or 0)
                    cand_lo = int(lowest_msg_id or 0)
                    if cand_lo > 0 and prev_lo > 0:
                        new_lo = min(prev_lo, cand_lo)
                    else:
                        new_lo = cand_lo or prev_lo
                    new_tot = max(int(existing[4] or 0), int(total_available or 0))
                    new_ret = int(existing[5] or 0) + max(0, int(retrieved_delta))
                    new_per = int(existing[6] or 0) + max(0, int(persisted_delta))
                    new_ana = int(existing[7] or 0) + max(0, int(analysed_delta))
                    new_fail = int(existing[8] or 0) + max(0, int(failed_delta))
                    new_skip = int(existing[9] or 0) + max(0, int(skipped_delta))
                    new_status = scan_status or existing[10] or "IDLE"
                    await self._db_execute(
                        '''UPDATE historical_group_cursors
                           SET group_title = ?, cursor_offset_id = ?, highest_msg_id = ?,
                               lowest_msg_id = ?, total_available = ?, retrieved_count = ?,
                               persisted_count = ?, analysed_count = ?, failed_count = ?,
                               skipped_count = ?, last_successful_at = ?, scan_status = ?, updated_at = ?
                           WHERE group_id = ?''',
                        (
                            new_title, new_cursor, new_hi, new_lo, new_tot,
                            new_ret, new_per, new_ana, new_fail, new_skip,
                            now_dt, new_status, now_dt, norm_gid,
                        ),
                    )
                else:
                    new_title = group_title or ""
                    new_cursor = int(cursor_offset_id or 0)
                    new_hi = int(highest_msg_id or 0)
                    new_lo = int(lowest_msg_id or 0)
                    new_tot = int(total_available or 0)
                    new_ret = max(0, int(retrieved_delta))
                    new_per = max(0, int(persisted_delta))
                    new_ana = max(0, int(analysed_delta))
                    new_fail = max(0, int(failed_delta))
                    new_skip = max(0, int(skipped_delta))
                    new_status = scan_status or "IDLE"
                    await self._db_execute(
                        '''INSERT INTO historical_group_cursors (
                               group_id, group_title, cursor_offset_id, highest_msg_id, lowest_msg_id,
                               total_available, retrieved_count, persisted_count, analysed_count,
                               failed_count, skipped_count, last_successful_at, scan_status, updated_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (
                            norm_gid, new_title, new_cursor, new_hi, new_lo, new_tot,
                            new_ret, new_per, new_ana, new_fail, new_skip,
                            now_dt, new_status, now_dt,
                        ),
                    )
                return {
                    "group_id": norm_gid,
                    "group_title": new_title,
                    "cursor_offset_id": new_cursor,
                    "highest_msg_id": new_hi,
                    "lowest_msg_id": new_lo,
                    "total_available": new_tot,
                    "retrieved_count": new_ret,
                    "persisted_count": new_per,
                    "analysed_count": new_ana,
                    "failed_count": new_fail,
                    "skipped_count": new_skip,
                    "last_successful_at": now_dt.isoformat(),
                    "scan_status": new_status,
                }
            except Exception as e:
                logger.error(f"Error upserting historical_group_cursors for {group_id}: {e}")
                return {"group_id": norm_gid, "error": str(e)}

    async def get_historical_group_cursor(self, group_id: int) -> Optional[Dict[str, Any]]:
        norm_gid = self.normalize_gid(group_id)
        async with self.lock:
            try:
                r = await self._db_fetchone(
                    '''SELECT group_id, group_title, cursor_offset_id, highest_msg_id, lowest_msg_id,
                              total_available, retrieved_count, persisted_count, analysed_count,
                              failed_count, skipped_count, last_successful_at, scan_status, updated_at
                       FROM historical_group_cursors WHERE group_id = ?''',
                    (norm_gid,),
                )
                if not r:
                    return None
                return {
                    "group_id": r[0], "group_title": r[1], "cursor_offset_id": int(r[2] or 0),
                    "highest_msg_id": int(r[3] or 0), "lowest_msg_id": int(r[4] or 0),
                    "total_available": int(r[5] or 0), "retrieved_count": int(r[6] or 0),
                    "persisted_count": int(r[7] or 0), "analysed_count": int(r[8] or 0),
                    "failed_count": int(r[9] or 0), "skipped_count": int(r[10] or 0),
                    "last_successful_at": str(r[11]) if r[11] else None,
                    "scan_status": r[12],
                    "updated_at": str(r[13]) if r[13] else None,
                }
            except Exception as e:
                logger.error(f"Error reading historical cursor for {group_id}: {e}")
                return None

    async def list_historical_group_cursors(self, limit: int = 100) -> List[Dict[str, Any]]:
        async with self.lock:
            try:
                rows = await self._db_fetchall(
                    '''SELECT group_id, group_title, cursor_offset_id, highest_msg_id, lowest_msg_id,
                              total_available, retrieved_count, persisted_count, analysed_count,
                              failed_count, skipped_count, last_successful_at, scan_status, updated_at
                       FROM historical_group_cursors ORDER BY updated_at DESC LIMIT ?''',
                    (max(1, min(int(limit), 500)),),
                )
                return [
                    {
                        "group_id": r[0], "group_title": r[1], "cursor_offset_id": int(r[2] or 0),
                        "highest_msg_id": int(r[3] or 0), "lowest_msg_id": int(r[4] or 0),
                        "total_available": int(r[5] or 0), "retrieved_count": int(r[6] or 0),
                        "persisted_count": int(r[7] or 0), "analysed_count": int(r[8] or 0),
                        "failed_count": int(r[9] or 0), "skipped_count": int(r[10] or 0),
                        "last_successful_at": str(r[11]) if r[11] else None,
                        "scan_status": r[12],
                        "updated_at": str(r[13]) if r[13] else None,
                    }
                    for r in rows
                ]
            except Exception as e:
                logger.error(f"Error listing historical cursors: {e}")
                return []

    async def log_scan_failure(
        self,
        job_id: str,
        group_id: int,
        message_id: int = 0,
        stage: str = "retrieval",
        error_message: str = "",
        retry_count: int = 0,
    ) -> int:
        norm_gid = self.normalize_gid(group_id)
        now_dt = self._to_naive_dt(datetime.now(timezone.utc))
        async with self.lock:
            try:
                return await self._db_insert_id(
                    '''INSERT INTO scan_job_failures (
                           job_id, group_id, message_id, stage, error_message, retry_count, resolved, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)''',
                    (job_id, norm_gid, int(message_id or 0), str(stage or "retrieval"), str(error_message or "")[:1000], int(retry_count or 0), now_dt),
                )
            except Exception as e:
                logger.error(f"Error logging scan failure for {job_id}: {e}")
                return 0

    async def get_scan_failures(
        self,
        job_id: str,
        unresolved_only: bool = True,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        async with self.lock:
            try:
                cond = "WHERE job_id = ? AND resolved = 0" if unresolved_only else "WHERE job_id = ?"
                rows = await self._db_fetchall(
                    f'''SELECT id, job_id, group_id, message_id, stage, error_message, retry_count, resolved, created_at
                        FROM scan_job_failures {cond}
                        ORDER BY id DESC LIMIT ?''',
                    (job_id, max(1, min(int(limit), 500))),
                )
                return [
                    {
                        "id": r[0], "job_id": r[1], "group_id": r[2], "message_id": r[3],
                        "stage": r[4], "error_message": r[5], "retry_count": r[6],
                        "resolved": bool(r[7]), "created_at": str(r[8]) if r[8] else None,
                    }
                    for r in rows
                ]
            except Exception as e:
                logger.error(f"Error fetching scan failures for {job_id}: {e}")
                return []

    async def mark_scan_failures_resolved(self, job_id: str, failure_ids: Optional[List[int]] = None) -> int:
        async with self.lock:
            try:
                if failure_ids:
                    total = 0
                    for i in range(0, len(failure_ids), 200):
                        chunk = [int(x) for x in failure_ids[i:i + 200]]
                        ph = ",".join("?" for _ in chunk)
                        total += await self._db_execute(
                            f"UPDATE scan_job_failures SET resolved = 1 WHERE job_id = ? AND id IN ({ph})",
                            tuple([job_id] + chunk),
                        )
                    return total
                return await self._db_execute(
                    "UPDATE scan_job_failures SET resolved = 1 WHERE job_id = ? AND resolved = 0",
                    (job_id,),
                )
            except Exception as e:
                logger.error(f"Error marking scan failures resolved for {job_id}: {e}")
                return 0

    async def get_historical_messages_keyset(
        self,
        group_id: int,
        after_id: int = 0,
        limit: int = 5000,
        min_msg_id: int = 0,
        max_msg_id: int = 0,
    ) -> List[Tuple[Any, ...]]:
        """Stream stored group messages using O(log N) (group_id, message_id) index seek — zero temp sort even at 10M rows."""
        clamped_limit = max(1, min(int(limit), 20000))
        lower_mid = max(int(after_id or 0), max(0, int(min_msg_id or 0) - 1))
        async with self.lock:
            try:
                active_vars = await self._resolve_active_group_variants(group_id)
                if not active_vars:
                    return []

                async def _query_var(v: int) -> List[Tuple[Any, ...]]:
                    conds = ["group_id = ?", "message_id > ?"]
                    params: List[Any] = [v, lower_mid]
                    if max_msg_id and int(max_msg_id) > 0:
                        conds.append("message_id <= ?")
                        params.append(int(max_msg_id))
                    params.append(clamped_limit)
                    return await self._db_fetchall(
                        f'''SELECT message_id, message_id, user_id, full_name, username, date_sent, text,
                                   COALESCE(file_size, 0), reply_to_msg_id, media_type, COALESCE(raw_metadata, '{{}}')
                            FROM intercepted_messages
                            WHERE {' AND '.join(conds)}
                            ORDER BY message_id ASC
                            LIMIT ?''',
                        tuple(params),
                    )

                if len(active_vars) == 1:
                    return await _query_var(active_vars[0])
                merged: Dict[int, Tuple[Any, ...]] = {}
                for v in active_vars:
                    for row in await _query_var(v):
                        mid = int(row[1])
                        if mid not in merged:
                            merged[mid] = row
                return sorted(merged.values(), key=lambda x: int(x[1]))[:clamped_limit]
            except Exception as e:
                logger.error(f"Error streaming keyset messages for {group_id}: {e}")
                return []

    async def get_reply_sender_map_for_ids(self, group_id: int, message_ids: List[int]) -> Dict[int, int]:
        """Resolve reply_to_msg_id -> sender user_id using O(log N) active-variant seek in bounded chunks."""
        clean_ids = list({int(x) for x in message_ids if x})
        if not clean_ids:
            return {}
        out: Dict[int, int] = {}
        async with self.lock:
            try:
                active_vars = await self._resolve_active_group_variants(group_id)
                if not active_vars:
                    return {}
                if len(active_vars) == 1:
                    g_cond = "group_id = ?"
                    g_params = [active_vars[0]]
                else:
                    g_ph = ",".join("?" for _ in active_vars)
                    g_cond = f"group_id IN ({g_ph})"
                    g_params = list(active_vars)
                for i in range(0, len(clean_ids), 400):
                    chunk = clean_ids[i:i + 400]
                    m_ph = ",".join("?" for _ in chunk)
                    rows = await self._db_fetchall(
                        f'''SELECT message_id, user_id
                            FROM intercepted_messages
                            WHERE {g_cond} AND message_id IN ({m_ph}) AND user_id > 0''',
                        tuple(g_params + chunk),
                    )
                    for mid, uid in rows:
                        if mid and uid:
                            out[int(mid)] = int(uid)
            except Exception as e:
                logger.debug(f"get_reply_sender_map_for_ids note: {e}")
        return out

    async def get_committed_group_msg_bounds(
        self,
        group_id: int,
        min_msg_id: int = 0,
        max_msg_id: int = 0,
    ) -> Tuple[int, int, int]:
        """Return (row_count, min_message_id, max_message_id) actually committed for a group."""
        async with self.lock:
            try:
                active_vars = await self._resolve_active_group_variants(group_id)
                if not active_vars:
                    return (0, 0, 0)
                total_cnt = 0
                global_min = 0
                global_max = 0
                for v in active_vars:
                    conds = ["group_id = ?"]
                    params: List[Any] = [v]
                    if min_msg_id and int(min_msg_id) > 0:
                        conds.append("message_id >= ?")
                        params.append(int(min_msg_id))
                    if max_msg_id and int(max_msg_id) > 0:
                        conds.append("message_id <= ?")
                        params.append(int(max_msg_id))
                    row = await self._db_fetchone(
                        f"SELECT COUNT(*), MIN(message_id), MAX(message_id) FROM intercepted_messages WHERE {' AND '.join(conds)}",
                        tuple(params),
                    )
                    if row:
                        cnt = int(row[0] or 0)
                        mn = int(row[1] or 0)
                        mx = int(row[2] or 0)
                        total_cnt += cnt
                        if mn > 0:
                            global_min = mn if global_min == 0 else min(global_min, mn)
                        if mx > global_max:
                            global_max = mx
                return (total_cnt, global_min, global_max)
            except Exception as e:
                logger.debug(f"get_committed_group_msg_bounds note: {e}")
                return (0, 0, 0)

    async def get_interrupted_resumable_jobs(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Find interrupted auto-resumable scan jobs after a process restart so backend can recover them safely."""
        clamped = max(1, min(int(limit), 50))
        async with self.lock:
            try:
                rows = await self._db_fetchall(
                    f'''SELECT {self._SCAN_JOB_SELECT_COLS}
                        FROM scan_jobs
                        WHERE (
                            (
                                status = 'FAILED'
                                AND COALESCE(phase, '') != 'PERMISSION_DENIED'
                                AND COALESCE(error_info, '') NOT LIKE '%authentication/session invalid%'
                                AND (
                                      error_info LIKE 'Server restarted during processing%'
                                   OR error_info LIKE 'Worker stopped%'
                                   OR error_info LIKE 'Scan worker%'
                                )
                            )
                            OR (
                                status = 'PAUSED'
                                AND (
                                      error_info LIKE 'Paused during server shutdown%'
                                   OR cancellation_status LIKE 'Paused during server shutdown%'
                                )
                            )
                          )
                          AND recovery_info LIKE '%"auto_resume": true%'
                          AND (COALESCE(cursor_offset_id, 0) > 0 OR COALESCE(persisted_count, 0) > 0)
                        ORDER BY updated_at DESC
                        LIMIT ?''',
                    (clamped,),
                )
                return [self._row_to_scan_job(r) for r in rows]
            except Exception as e:
                logger.debug(f"get_interrupted_resumable_jobs note: {e}")
                return []

    async def get_sentinel_db_counts(self) -> Tuple[int, int, int]:
        """Return (total_intercepted, total_ghosts, active_operator_count) across SQLite & PostgreSQL."""
        async with self.lock:
            try:
                r1 = await self._db_fetchone("SELECT COUNT(*) FROM intercepted_messages")
                r2 = await self._db_fetchone("SELECT COUNT(*) FROM intercepted_messages WHERE is_deleted = 1")
                r3 = await self._db_fetchone("SELECT COUNT(*) FROM operator_clearances WHERE status = 'active'")
                return (
                    int(r1[0] or 0) if r1 else 0,
                    int(r2[0] or 0) if r2 else 0,
                    int(r3[0] or 0) if r3 else 0,
                )
            except Exception as e:
                logger.warning(f"get_sentinel_db_counts note: {e}")
                return (0, 0, 0)

    async def get_recent_entities_summary(self, limit: int = 6) -> List[Tuple[str, str, str]]:
        """Return recent extracted entity tuples across SQLite & PostgreSQL."""
        async with self.lock:
            try:
                rows = await self._db_fetchall(
                    "SELECT entity_type, entity_value, group_title FROM extracted_entities ORDER BY id DESC LIMIT ?",
                    (max(1, min(int(limit), 50)),),
                )
                return [(str(r[0] or ""), str(r[1] or ""), str(r[2] or "")) for r in rows]
            except Exception as e:
                logger.debug(f"get_recent_entities_summary note: {e}")
                return []

    # ═══════════════════════════════════════════════════════
    #   AUTOMATED RECONNAISSANCE SCHEDULES & EXECUTIONS
    # ═══════════════════════════════════════════════════════
    def _row_to_recon_schedule(self, row: Tuple) -> Dict[str, Any]:
        return {
            "id": row[0],
            "group_id": row[1],
            "group_title": row[2],
            "is_enabled": bool(row[3]),
            "schedule_time": row[4],
            "timezone": row[5],
            "frequency": row[6],
            "target_limit": row[7],
            "last_run_at": str(row[8]) if row[8] else None,
            "last_run_status": row[9],
            "last_run_job_id": row[10],
            "last_run_slot": row[11],
            "next_run_at": str(row[12]) if row[12] else None,
            "created_at": str(row[13]) if row[13] else None,
            "updated_at": str(row[14]) if row[14] else None,
        }

    def _row_to_recon_execution(self, row: Tuple) -> Dict[str, Any]:
        return {
            "execution_id": row[0],
            "schedule_id": row[1],
            "group_id": row[2],
            "group_title": row[3],
            "job_id": row[4],
            "scheduled_time": str(row[5]) if row[5] else None,
            "actual_start_time": str(row[6]) if row[6] else None,
            "completion_time": str(row[7]) if row[7] else None,
            "execution_type": row[8],
            "messages_fetched": row[9],
            "messages_processed": row[10],
            "unique_members_profiled": row[11],
            "failed_messages": row[12],
            "execution_duration_sec": row[13],
            "final_status": row[14],
            "error_details": row[15],
            "created_at": str(row[16]) if row[16] else None,
        }

    async def get_recon_schedule(self, group_id: int = 0) -> Optional[Dict[str, Any]]:
        norm_gid = self.normalize_gid(group_id) if group_id else 0
        abs_gid = abs(int(group_id)) if group_id and str(group_id).lstrip("-").isdigit() else norm_gid
        async with self.lock:
            try:
                if not group_id:
                    row = await self._db_fetchone('''
                        SELECT id, group_id, group_title, is_enabled, schedule_time, timezone,
                               frequency, target_limit, last_run_at, last_run_status,
                               last_run_job_id, last_run_slot, next_run_at, created_at, updated_at
                        FROM recon_schedules
                        ORDER BY is_enabled DESC, updated_at DESC LIMIT 1
                    ''')
                else:
                    row = await self._db_fetchone('''
                        SELECT id, group_id, group_title, is_enabled, schedule_time, timezone,
                               frequency, target_limit, last_run_at, last_run_status,
                               last_run_job_id, last_run_slot, next_run_at, created_at, updated_at
                        FROM recon_schedules
                        WHERE group_id IN (?, ?)
                        ORDER BY updated_at DESC LIMIT 1
                    ''', (norm_gid, abs_gid))
                if not row:
                    return None
                return self._row_to_recon_schedule(row)
            except Exception as e:
                logger.error(f"Error getting recon schedule for {group_id}: {e}")
                return None

    async def upsert_recon_schedule(
        self,
        group_id: int,
        is_enabled: bool,
        schedule_time: str,
        timezone: str,
        frequency: str = "daily",
        target_limit: int = 100000,
        group_title: Optional[str] = None,
        next_run_at: Optional[str] = None
    ) -> Dict[str, Any]:
        norm_gid = self.normalize_gid(group_id)
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                await self._db_execute('''
                    INSERT INTO recon_schedules (
                        group_id, group_title, is_enabled, schedule_time, timezone,
                        frequency, target_limit, next_run_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(group_id) DO UPDATE SET
                        group_title = COALESCE(excluded.group_title, recon_schedules.group_title),
                        is_enabled = excluded.is_enabled,
                        schedule_time = excluded.schedule_time,
                        timezone = excluded.timezone,
                        frequency = excluded.frequency,
                        target_limit = excluded.target_limit,
                        next_run_at = excluded.next_run_at,
                        updated_at = excluded.updated_at
                ''', (
                    norm_gid, group_title, int(is_enabled), schedule_time, timezone,
                    frequency, target_limit, next_run_at, now_iso
                ))
            except Exception as e:
                logger.error(f"Error upserting recon schedule for {group_id}: {e}")
        return await self.get_recon_schedule(norm_gid) or {}

    async def get_all_due_schedules(self, now_utc_iso: Optional[str] = None) -> List[Dict[str, Any]]:
        now_str = now_utc_iso or datetime.now(timezone.utc).isoformat()
        async with self.lock:
            try:
                rows = await self._db_fetchall('''
                    SELECT id, group_id, group_title, is_enabled, schedule_time, timezone,
                           frequency, target_limit, last_run_at, last_run_status,
                           last_run_job_id, last_run_slot, next_run_at, created_at, updated_at
                    FROM recon_schedules
                    WHERE is_enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?
                    ORDER BY next_run_at ASC
                ''', (now_str,))
                return [self._row_to_recon_schedule(r) for r in rows]
            except Exception as e:
                logger.error(f"Error fetching due recon schedules: {e}")
                return []

    async def acquire_schedule_slot_lock(self, schedule_id: int, slot: str, now_iso: Optional[str] = None) -> bool:
        now_val = now_iso or datetime.now().isoformat()
        async with self.lock:
            try:
                rc = await self._db_execute('''
                    UPDATE recon_schedules
                    SET last_run_slot = ?,
                        last_run_at = ?,
                        last_run_status = 'STARTING',
                        updated_at = ?
                    WHERE id = ? AND (last_run_slot IS NULL OR last_run_slot != ?)
                ''', (slot, now_val, now_val, schedule_id, slot))
                return rc > 0
            except Exception as e:
                logger.error(f"Error acquiring schedule slot lock for {schedule_id}: {e}")
                return False

    async def update_recon_schedule_run(
        self,
        schedule_id: int,
        last_run_status: str,
        last_run_job_id: Optional[str] = None,
        next_run_at: Optional[str] = None
    ) -> bool:
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                await self._db_execute('''
                    UPDATE recon_schedules
                    SET last_run_status = ?,
                        last_run_job_id = COALESCE(?, last_run_job_id),
                        next_run_at = COALESCE(?, next_run_at),
                        updated_at = ?
                    WHERE id = ?
                ''', (last_run_status, last_run_job_id, next_run_at, now_iso, schedule_id))
                return True
            except Exception as e:
                logger.error(f"Error updating recon schedule run {schedule_id}: {e}")
                return False

    async def create_recon_schedule_execution(
        self,
        execution_id: str,
        schedule_id: Optional[int],
        group_id: int,
        group_title: Optional[str],
        scheduled_time: Optional[str],
        actual_start_time: str,
        execution_type: str = "scheduled",
        final_status: str = "STARTING"
    ) -> Dict[str, Any]:
        norm_gid = self.normalize_gid(group_id)
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                await self._db_execute('''
                    INSERT INTO recon_schedule_executions (
                        execution_id, schedule_id, group_id, group_title,
                        scheduled_time, actual_start_time, execution_type,
                        final_status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    execution_id, schedule_id, norm_gid, group_title,
                    scheduled_time, actual_start_time, execution_type,
                    final_status, now_iso
                ))
            except Exception as e:
                logger.error(f"Error creating recon execution {execution_id}: {e}")
        return {
            "execution_id": execution_id,
            "schedule_id": schedule_id,
            "group_id": norm_gid,
            "group_title": group_title,
            "scheduled_time": scheduled_time,
            "actual_start_time": actual_start_time,
            "execution_type": execution_type,
            "final_status": final_status
        }

    async def update_recon_schedule_execution(
        self,
        execution_id: str,
        final_status: str,
        messages_fetched: int = 0,
        messages_processed: int = 0,
        unique_members_profiled: int = 0,
        failed_messages: int = 0,
        execution_duration_sec: float = 0.0,
        error_details: Optional[str] = None,
        job_id: Optional[str] = None,
        completion_time: Optional[str] = None
    ) -> bool:
        async with self.lock:
            try:
                await self._db_execute('''
                    UPDATE recon_schedule_executions
                    SET final_status = ?,
                        messages_fetched = ?,
                        messages_processed = ?,
                        unique_members_profiled = ?,
                        failed_messages = ?,
                        execution_duration_sec = ?,
                        error_details = ?,
                        job_id = COALESCE(?, job_id),
                        completion_time = COALESCE(?, completion_time)
                    WHERE execution_id = ?
                ''', (
                    final_status, messages_fetched, messages_processed,
                    unique_members_profiled, failed_messages, execution_duration_sec,
                    error_details, job_id, completion_time, execution_id
                ))
                return True
            except Exception as e:
                logger.error(f"Error updating recon execution {execution_id}: {e}")
                return False

    async def get_recon_schedule_executions(self, group_id: int, limit: int = 20) -> List[Dict[str, Any]]:
        norm_gid = self.normalize_gid(group_id)
        abs_gid = abs(int(group_id)) if str(group_id).lstrip("-").isdigit() else norm_gid
        clamped_limit = max(1, min(int(limit), 100))
        async with self.lock:
            try:
                rows = await self._db_fetchall('''
                    SELECT execution_id, schedule_id, group_id, group_title, job_id,
                           scheduled_time, actual_start_time, completion_time,
                           execution_type, messages_fetched, messages_processed,
                           unique_members_profiled, failed_messages,
                           execution_duration_sec, final_status, error_details, created_at
                    FROM recon_schedule_executions
                    WHERE group_id IN (?, ?)
                    ORDER BY created_at DESC LIMIT ?
                ''', (norm_gid, abs_gid, clamped_limit))
                return [self._row_to_recon_execution(r) for r in rows]
            except Exception as e:
                logger.error(f"Error getting recon executions for {group_id}: {e}")
                return []

    # ═══════════════════════════════════════════════════════
    #   AUTONOMOUS SIPHON MATRIX (AUTHORIZED INGESTION WORKSPACE)
    # ═══════════════════════════════════════════════════════
    async def create_siphon_job(self, job_id: str, title: str, group_id: int, group_title: str,
                                  scope_limit: int = 1000, date_since: Optional[str] = None,
                                  message_types: str = 'all') -> Dict[str, Any]:
        norm_gid = self.normalize_gid(group_id)
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                await self._db_execute('''
                    INSERT INTO siphon_collection_jobs
                    (id, title, group_id, group_title, scope_limit, date_since, message_types,
                     status, collected_count, processed_count, pending_count, failed_count,
                     created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'running', 0, 0, ?, 0, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        title = excluded.title,
                        group_id = excluded.group_id,
                        group_title = excluded.group_title,
                        scope_limit = excluded.scope_limit,
                        date_since = excluded.date_since,
                        message_types = excluded.message_types,
                        status = 'running',
                        collected_count = 0,
                        processed_count = 0,
                        pending_count = excluded.pending_count,
                        failed_count = 0,
                        updated_at = excluded.updated_at
                ''', (job_id, title, norm_gid, group_title, scope_limit, date_since, message_types,
                      scope_limit, now_iso, now_iso))
                return {
                    "id": job_id, "title": title, "group_id": norm_gid, "group_title": group_title,
                    "scope_limit": scope_limit, "date_since": date_since, "message_types": message_types,
                    "status": "running", "collected_count": 0, "processed_count": 0,
                    "pending_count": scope_limit, "failed_count": 0, "created_at": now_iso
                }
            except Exception as e:
                logger.error(f"Error creating siphon job {job_id}: {e}")
                raise

    async def update_siphon_job_progress(self, job_id: str, collected: int, processed: int,
                                          pending: int, failed: int,
                                          status: Optional[str] = None,
                                          error: Optional[str] = None) -> bool:
        now_iso = datetime.now().isoformat()
        completed_at = now_iso if status in ('completed', 'failed', 'stopped') else None
        async with self.lock:
            try:
                if status:
                    await self._db_execute('''
                        UPDATE siphon_collection_jobs
                        SET collected_count = ?, processed_count = ?, pending_count = ?, failed_count = ?,
                            status = ?, error_message = COALESCE(?, error_message),
                            updated_at = ?, completed_at = COALESCE(?, completed_at)
                        WHERE id = ?
                    ''', (collected, processed, pending, failed, status, error, now_iso, completed_at, job_id))
                else:
                    await self._db_execute('''
                        UPDATE siphon_collection_jobs
                        SET collected_count = ?, processed_count = ?, pending_count = ?, failed_count = ?,
                            updated_at = ?
                        WHERE id = ?
                    ''', (collected, processed, pending, failed, now_iso, job_id))
                return True
            except Exception as e:
                logger.error(f"Error updating siphon job {job_id}: {e}")
                return False

    async def get_siphon_jobs(self, limit: int = 50) -> List[Dict[str, Any]]:
        async with self.lock:
            try:
                rows = await self._db_fetchall('''
                    SELECT id, title, group_id, group_title, scope_limit, date_since,
                           message_types, status, collected_count, processed_count,
                           pending_count, failed_count, error_message, created_at,
                           updated_at, completed_at
                    FROM siphon_collection_jobs
                    ORDER BY created_at DESC LIMIT ?
                ''', (limit,))
                return [{
                    "id": r[0], "title": r[1], "group_id": r[2], "group_title": r[3],
                    "scope_limit": r[4], "date_since": r[5], "message_types": r[6],
                    "status": r[7], "collected_count": r[8], "processed_count": r[9],
                    "pending_count": r[10], "failed_count": r[11], "error_message": r[12],
                    "created_at": str(r[13]) if r[13] else None,
                    "updated_at": str(r[14]) if r[14] else None,
                    "completed_at": str(r[15]) if r[15] else None
                } for r in rows]
            except Exception as e:
                logger.error(f"Error getting siphon jobs: {e}")
                return []

    async def get_siphon_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        async with self.lock:
            try:
                r = await self._db_fetchone('''
                    SELECT id, title, group_id, group_title, scope_limit, date_since,
                           message_types, status, collected_count, processed_count,
                           pending_count, failed_count, error_message, created_at,
                           updated_at, completed_at
                    FROM siphon_collection_jobs
                    WHERE id = ?
                ''', (job_id,))
                if not r:
                    return None
                return {
                    "id": r[0], "title": r[1], "group_id": r[2], "group_title": r[3],
                    "scope_limit": r[4], "date_since": r[5], "message_types": r[6],
                    "status": r[7], "collected_count": r[8], "processed_count": r[9],
                    "pending_count": r[10], "failed_count": r[11], "error_message": r[12],
                    "created_at": str(r[13]) if r[13] else None,
                    "updated_at": str(r[14]) if r[14] else None,
                    "completed_at": str(r[15]) if r[15] else None
                }
            except Exception as e:
                logger.error(f"Error getting siphon job {job_id}: {e}")
                return None

    async def save_siphon_collected_record(self, job_id: str, group_id: int, group_title: str,
                                           message_id: int, sender_id: Optional[int],
                                           sender_name: Optional[str], sender_username: Optional[str],
                                           message_text: Optional[str], message_type: str = 'text') -> bool:
        norm_gid = self.normalize_gid(group_id)
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                rc = await self._db_execute('''
                    INSERT OR IGNORE INTO siphon_collected_records
                    (job_id, group_id, group_title, message_id, sender_id, sender_name,
                     sender_username, message_text, message_type, collected_at, processed_status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'processed')
                ''', (job_id, norm_gid, group_title, message_id, sender_id, sender_name,
                      sender_username, message_text, message_type, now_iso))
                return rc > 0
            except Exception as e:
                logger.error(f"Error saving siphon record {group_id}:{message_id}: {e}")
                return False

    async def get_siphon_records(self, job_id: Optional[str] = None, group_id: Optional[int] = None,
                                  message_type: Optional[str] = None, sender: Optional[str] = None,
                                  limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        query = ['SELECT id, job_id, group_id, group_title, message_id, sender_id, sender_name, sender_username, message_text, message_type, collected_at, processed_status FROM siphon_collected_records WHERE 1=1']
        params: List[Any] = []
        if job_id:
            query.append('AND job_id = ?')
            params.append(job_id)
        if group_id:
            norm_gid = self.normalize_gid(group_id)
            query.append('AND group_id = ?')
            params.append(norm_gid)
        if message_type and message_type != 'all':
            query.append('AND message_type = ?')
            params.append(message_type)
        if sender:
            query.append('AND (sender_name LIKE ? OR sender_username LIKE ? OR CAST(sender_id AS TEXT) LIKE ?)')
            s_pat = f"%{sender}%"
            params.extend([s_pat, s_pat, s_pat])
        query.append('ORDER BY collected_at DESC LIMIT ? OFFSET ?')
        params.extend([max(1, min(limit, 200)), max(0, offset)])

        async with self.lock:
            try:
                rows = await self._db_fetchall(" ".join(query), tuple(params))
                return [{
                    "id": r[0], "job_id": r[1], "group_id": r[2], "group_title": r[3],
                    "message_id": r[4], "sender_id": r[5], "sender_name": r[6],
                    "sender_username": r[7], "message_text": r[8], "message_type": r[9],
                    "collected_at": str(r[10]), "processed_status": r[11]
                } for r in rows]
            except Exception as e:
                logger.error(f"Error getting siphon records: {e}")
                return []

    async def set_siphon_job_status(self, job_id: str, status: str, error: Optional[str] = None) -> bool:
        now_iso = datetime.now().isoformat()
        completed_at = now_iso if status in ('completed', 'failed', 'stopped') else None
        async with self.lock:
            try:
                rc = await self._db_execute('''
                    UPDATE siphon_collection_jobs
                    SET status = ?, error_message = COALESCE(?, error_message),
                        updated_at = ?, completed_at = COALESCE(?, completed_at)
                    WHERE id = ?
                ''', (status, error, now_iso, completed_at, job_id))
                return rc > 0
            except Exception as e:
                logger.error(f"Error setting siphon job status {job_id}: {e}")
                return False

    # ═══════════════════════════════════════════════════════
    #   MULTI-GROUP DISPATCHER PERSISTENCE
    # ═══════════════════════════════════════════════════════
    async def create_dispatch_job(self, job_id: str, title: str, message_text: str,
                                   group_ids: List[int], batch_size: int = 5,
                                   sending_interval_sec: float = 3.0,
                                   media_path: Optional[str] = None) -> Dict[str, Any]:
        now_iso = datetime.now().isoformat()
        total = len(group_ids)
        async with self.lock:
            try:
                await self._db_execute('''
                    INSERT INTO multi_group_dispatch_jobs
                    (id, title, message_text, media_path, batch_size, sending_interval_sec,
                     total_targets, successful_count, failed_count, pending_count, status, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 'running', ?)
                ''', (job_id, title, message_text, media_path, batch_size, sending_interval_sec,
                      total, total, now_iso), commit=False)
                delivery_rows = [(job_id, self.normalize_gid(gid)) for gid in group_ids]
                if delivery_rows:
                    await self._db_executemany('''
                        INSERT INTO multi_group_dispatch_deliveries
                        (job_id, group_id, status, attempt_count)
                        VALUES (?, ?, 'pending', 0)
                        ON CONFLICT(job_id, group_id) DO UPDATE SET
                            status = excluded.status,
                            attempt_count = excluded.attempt_count
                    ''', delivery_rows, commit=False)
                if self.backend == "sqlite" and self.conn is not None:
                    self.conn.commit()
                return {
                    "id": job_id, "title": title, "total_targets": total, "status": "running",
                    "batch_size": batch_size, "sending_interval_sec": sending_interval_sec,
                    "created_at": now_iso
                }
            except Exception as e:
                logger.error(f"Error creating dispatch job {job_id}: {e}")
                raise

    async def update_dispatch_delivery_result(self, job_id: str, group_id: int, status: str,
                                              message_id: Optional[int] = None,
                                              error: Optional[str] = None) -> bool:
        norm_gid = self.normalize_gid(group_id)
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                await self._db_execute('''
                    UPDATE multi_group_dispatch_deliveries
                    SET status = ?, message_id = ?, error_message = ?,
                        attempt_count = attempt_count + 1, delivered_at = ?
                    WHERE job_id = ? AND group_id = ?
                ''', (status, message_id, error, now_iso, job_id, norm_gid))
                return True
            except Exception as e:
                logger.error(f"Error updating dispatch delivery {job_id}:{group_id}: {e}")
                return False

    async def update_dispatch_job_progress(self, job_id: str, successful: int, failed: int,
                                           pending: int, status: Optional[str] = None) -> bool:
        now_iso = datetime.now().isoformat()
        completed_at = now_iso if status in ('completed', 'stopped', 'failed') else None
        async with self.lock:
            try:
                if status:
                    await self._db_execute('''
                        UPDATE multi_group_dispatch_jobs
                        SET successful_count = ?, failed_count = ?, pending_count = ?,
                            status = ?, completed_at = COALESCE(?, completed_at)
                        WHERE id = ?
                    ''', (successful, failed, pending, status, completed_at, job_id))
                else:
                    await self._db_execute('''
                        UPDATE multi_group_dispatch_jobs
                        SET successful_count = ?, failed_count = ?, pending_count = ?
                        WHERE id = ?
                    ''', (successful, failed, pending, job_id))
                return True
            except Exception as e:
                logger.error(f"Error updating dispatch job progress {job_id}: {e}")
                return False

    async def get_dispatch_jobs(self, limit: int = 50) -> List[Dict[str, Any]]:
        async with self.lock:
            try:
                rows = await self._db_fetchall('''
                    SELECT id, title, message_text, media_path, batch_size,
                           sending_interval_sec, total_targets, successful_count,
                           failed_count, pending_count, status, created_at, completed_at
                    FROM multi_group_dispatch_jobs
                    ORDER BY created_at DESC LIMIT ?
                ''', (limit,))
                return [{
                    "id": r[0], "title": r[1], "message_text": r[2], "media_path": r[3],
                    "batch_size": r[4], "sending_interval_sec": r[5], "total_targets": r[6],
                    "successful_count": r[7], "failed_count": r[8], "pending_count": r[9],
                    "status": r[10], "created_at": str(r[11]) if r[11] else None,
                    "completed_at": str(r[12]) if r[12] else None
                } for r in rows]
            except Exception as e:
                logger.error(f"Error getting dispatch jobs: {e}")
                return []

    async def get_dispatch_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        async with self.lock:
            try:
                r = await self._db_fetchone('''
                    SELECT id, title, message_text, media_path, batch_size,
                           sending_interval_sec, total_targets, successful_count,
                           failed_count, pending_count, status, created_at, completed_at
                    FROM multi_group_dispatch_jobs
                    WHERE id = ?
                ''', (job_id,))
                if not r:
                    return None
                return {
                    "id": r[0], "title": r[1], "message_text": r[2], "media_path": r[3],
                    "batch_size": r[4], "sending_interval_sec": r[5], "total_targets": r[6],
                    "successful_count": r[7], "failed_count": r[8], "pending_count": r[9],
                    "status": r[10], "created_at": str(r[11]) if r[11] else None,
                    "completed_at": str(r[12]) if r[12] else None
                }
            except Exception as e:
                logger.error(f"Error getting dispatch job {job_id}: {e}")
                return None

    async def get_dispatch_deliveries(self, job_id: str) -> List[Dict[str, Any]]:
        async with self.lock:
            try:
                rows = await self._db_fetchall('''
                    SELECT id, job_id, group_id, group_title, status, message_id,
                           error_message, attempt_count, delivered_at
                    FROM multi_group_dispatch_deliveries
                    WHERE job_id = ?
                    ORDER BY id ASC
                ''', (job_id,))
                return [{
                    "id": r[0], "job_id": r[1], "group_id": r[2], "group_title": r[3],
                    "status": r[4], "message_id": r[5], "error_message": r[6],
                    "attempt_count": r[7], "delivered_at": str(r[8]) if r[8] else None
                } for r in rows]
            except Exception as e:
                logger.error(f"Error getting dispatch deliveries for {job_id}: {e}")
                return []

    async def set_dispatch_job_status(self, job_id: str, status: str) -> bool:
        now_iso = datetime.now().isoformat()
        completed_at = now_iso if status in ('completed', 'stopped') else None
        async with self.lock:
            try:
                rc = await self._db_execute('''
                    UPDATE multi_group_dispatch_jobs
                    SET status = ?, completed_at = COALESCE(?, completed_at)
                    WHERE id = ?
                ''', (status, completed_at, job_id))
                return rc > 0
            except Exception as e:
                logger.error(f"Error setting dispatch job status {job_id}: {e}")
                return False

    # ═══════════════════════════════════════════════════════
    #   THREAT INTELLIGENCE RADAR (GENUINE IOC PERSISTENCE)
    # ═══════════════════════════════════════════════════════
    async def record_threat_indicator(self, indicator_type: str, indicator_value: str,
                                      group_id: int, group_title: str,
                                      message_id: Optional[int] = None,
                                      sender_id: Optional[int] = None,
                                      sender_name: Optional[str] = None,
                                      severity: str = 'MEDIUM',
                                      context: str = '') -> bool:
        norm_gid = self.normalize_gid(group_id)
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                await self._db_execute('''
                    INSERT INTO threat_intel_indicators
                    (indicator_type, indicator_value, group_id, group_title, message_id,
                     sender_id, sender_name, severity, context, is_acknowledged,
                     first_seen, last_seen, occurrence_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 1)
                    ON CONFLICT(indicator_type, indicator_value, group_id) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        occurrence_count = threat_intel_indicators.occurrence_count + 1,
                        context = COALESCE(excluded.context, threat_intel_indicators.context),
                        severity = excluded.severity
                ''', (indicator_type, indicator_value, norm_gid, group_title, message_id,
                      sender_id, sender_name, severity, context, now_iso, now_iso))
                return True
            except Exception as e:
                logger.error(f"Error recording threat indicator: {e}")
                return False

    async def get_threat_indicators(self, indicator_type: Optional[str] = None,
                                    severity: Optional[str] = None,
                                    acknowledged: Optional[bool] = None,
                                    search: Optional[str] = None,
                                    limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        query = ['SELECT id, indicator_type, indicator_value, group_id, group_title, message_id, sender_id, sender_name, severity, context, is_acknowledged, acknowledged_by, acknowledged_at, first_seen, last_seen, occurrence_count FROM threat_intel_indicators WHERE 1=1']
        params: List[Any] = []
        if indicator_type and indicator_type != 'all':
            query.append('AND indicator_type = ?')
            params.append(indicator_type)
        if severity and severity != 'all':
            query.append('AND severity = ?')
            params.append(severity)
        if acknowledged is not None:
            query.append('AND is_acknowledged = ?')
            params.append(1 if acknowledged else 0)
        if search:
            query.append('AND (indicator_value LIKE ? OR sender_name LIKE ? OR context LIKE ? OR group_title LIKE ?)')
            pat = f"%{search}%"
            params.extend([pat, pat, pat, pat])
        query.append('ORDER BY last_seen DESC LIMIT ? OFFSET ?')
        params.extend([max(1, min(limit, 200)), max(0, offset)])

        async with self.lock:
            try:
                rows = await self._db_fetchall(" ".join(query), tuple(params))
                return [{
                    "id": r[0], "indicator_type": r[1], "indicator_value": r[2],
                    "group_id": r[3], "group_title": r[4], "message_id": r[5],
                    "sender_id": r[6], "sender_name": r[7], "severity": r[8],
                    "context": r[9], "is_acknowledged": bool(r[10]),
                    "acknowledged_by": r[11],
                    "acknowledged_at": str(r[12]) if r[12] else None,
                    "first_seen": str(r[13]) if r[13] else None,
                    "last_seen": str(r[14]) if r[14] else None,
                    "occurrence_count": r[15]
                } for r in rows]
            except Exception as e:
                logger.error(f"Error getting threat indicators: {e}")
                return []

    async def acknowledge_threat_indicator(self, indicator_id: int, operator: str = "Master Owner") -> bool:
        now_iso = datetime.now().isoformat()
        async with self.lock:
            try:
                rc = await self._db_execute('''
                    UPDATE threat_intel_indicators
                    SET is_acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
                    WHERE id = ?
                ''', (operator, now_iso, indicator_id))
                return rc > 0
            except Exception as e:
                logger.error(f"Error acknowledging indicator {indicator_id}: {e}")
                return False

    async def get_threat_indicator_stats(self) -> Dict[str, Any]:
        async with self.lock:
            try:
                r1 = await self._db_fetchone('SELECT COUNT(*) FROM threat_intel_indicators')
                r2 = await self._db_fetchone("SELECT COUNT(*) FROM threat_intel_indicators WHERE severity = 'CRITICAL'")
                r3 = await self._db_fetchone("SELECT COUNT(*) FROM threat_intel_indicators WHERE severity = 'HIGH'")
                r4 = await self._db_fetchone('SELECT COUNT(*) FROM threat_intel_indicators WHERE is_acknowledged = 0')
                type_rows = await self._db_fetchall('SELECT indicator_type, COUNT(*) FROM threat_intel_indicators GROUP BY indicator_type')
                return {
                    "total": int(r1[0] or 0) if r1 else 0,
                    "critical": int(r2[0] or 0) if r2 else 0,
                    "high": int(r3[0] or 0) if r3 else 0,
                    "unacknowledged": int(r4[0] or 0) if r4 else 0,
                    "by_type": {str(r[0]): int(r[1]) for r in type_rows},
                }
            except Exception as e:
                logger.error(f"Error getting threat indicator stats: {e}")
                return {"total": 0, "critical": 0, "high": 0, "unacknowledged": 0, "by_type": {}}

    # ═══════════════════════════════════════════════════════
    #   SYSTEM CLUTTER INSPECTION & SAFE MAINTENANCE
    # ═══════════════════════════════════════════════════════
    async def inspect_system_clutter(self) -> Dict[str, Any]:
        """Audit database for duplicates, orphaned records, stale temporary records, and disk usage."""
        cutoff_30 = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=30)).isoformat()
        cutoff_14 = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=14)).isoformat()
        async with self.lock:
            try:
                # 1. Duplicate message check
                r_dup = await self._db_fetchone('''
                    SELECT COUNT(*) FROM (
                        SELECT group_id, message_id FROM intercepted_messages
                        GROUP BY group_id, message_id HAVING COUNT(*) > 1
                    ) AS _dup_msgs
                ''')
                dup_msgs = int(r_dup[0] or 0) if r_dup else 0

                # 2. Duplicate audit/security log records
                r_sec = await self._db_fetchone('''
                    SELECT COUNT(*) FROM (
                        SELECT event_type, username, detail, timestamp FROM security_audit_logs
                        GROUP BY event_type, username, detail, timestamp HAVING COUNT(*) > 1
                    ) AS _dup_logs
                ''')
                dup_sec_logs = int(r_sec[0] or 0) if r_sec else 0

                # 3. Orphaned schedule executions (where schedule no longer exists)
                r_orp = await self._db_fetchone('''
                    SELECT COUNT(*) FROM recon_schedule_executions
                    WHERE schedule_id IS NOT NULL AND schedule_id NOT IN (SELECT id FROM recon_schedules)
                ''')
                orphaned_execs = int(r_orp[0] or 0) if r_orp else 0

                # 4. Expired/stale sessions older than 30 days
                r_sess = await self._db_fetchone(
                    'SELECT COUNT(*) FROM sessions WHERE started_at < ?',
                    (cutoff_30,),
                )
                stale_sessions = int(r_sess[0] or 0) if r_sess else 0

                # 5. Failed scan jobs older than 14 days
                r_scans = await self._db_fetchone(
                    "SELECT COUNT(*) FROM scan_jobs WHERE status = 'FAILED' AND created_at < ?",
                    (cutoff_14,),
                )
                failed_old_scans = int(r_scans[0] or 0) if r_scans else 0

                # 6. Database storage statistics
                db_size_bytes = 0
                page_count = 0
                page_size = 0
                if self.backend == "postgres" and self.pg is not None:
                    try:
                        r_sz = await self._db_fetchone("SELECT pg_database_size(current_database())")
                        db_size_bytes = int(r_sz[0] or 0) if r_sz else 0
                        page_size = 8192
                        page_count = db_size_bytes // page_size
                    except Exception:
                        pass
                else:
                    if self.db_path and self.db_path != ":memory:" and os.path.exists(self.db_path):
                        db_size_bytes = os.path.getsize(self.db_path)
                    rpc = await self._db_fetchone('PRAGMA page_count')
                    page_count = int(rpc[0] or 0) if rpc else 0
                    rps = await self._db_fetchone('PRAGMA page_size')
                    page_size = int(rps[0] or 0) if rps else 0

                return {
                    "backend": self.backend,
                    "duplicate_messages": dup_msgs,
                    "duplicate_security_logs": dup_sec_logs,
                    "orphaned_schedule_executions": orphaned_execs,
                    "stale_sessions": stale_sessions,
                    "failed_old_scan_jobs": failed_old_scans,
                    "total_clutter_records": dup_msgs + dup_sec_logs + orphaned_execs + stale_sessions + failed_old_scans,
                    "db_size_bytes": db_size_bytes,
                    "db_size_mb": round(db_size_bytes / (1024 * 1024), 2),
                    "page_count": page_count,
                    "page_size": page_size,
                    "status": "ready"
                }
            except Exception as e:
                logger.error(f"Error inspecting system clutter: {e}")
                return {"error": str(e), "total_clutter_records": 0}

    async def cleanup_system_clutter(self, options: Dict[str, bool], operator: str = "Master Owner") -> Dict[str, Any]:
        """Safely clean confirmed clutter categories with transaction protection."""
        purged: Dict[str, int] = {}
        cutoff_30 = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=30)).isoformat()
        cutoff_14 = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=14)).isoformat()
        async with self.lock:
            try:
                # 1. Clean duplicate messages if requested (keep the one with largest ID)
                if options.get("duplicate_messages"):
                    purged["duplicate_messages"] = await self._db_execute('''
                        DELETE FROM intercepted_messages
                        WHERE id NOT IN (
                            SELECT MAX(id) FROM intercepted_messages GROUP BY group_id, message_id
                        )
                    ''', commit=False)

                # 2. Clean duplicate security logs
                if options.get("duplicate_security_logs"):
                    purged["duplicate_security_logs"] = await self._db_execute('''
                        DELETE FROM security_audit_logs
                        WHERE id NOT IN (
                            SELECT MAX(id) FROM security_audit_logs GROUP BY event_type, username, detail, timestamp
                        )
                    ''', commit=False)

                # 3. Clean orphaned schedule executions
                if options.get("orphaned_schedule_executions"):
                    purged["orphaned_schedule_executions"] = await self._db_execute('''
                        DELETE FROM recon_schedule_executions
                        WHERE schedule_id IS NOT NULL AND schedule_id NOT IN (SELECT id FROM recon_schedules)
                    ''', commit=False)

                # 4. Clean stale sessions older than 30 days
                if options.get("stale_sessions"):
                    purged["stale_sessions"] = await self._db_execute(
                        'DELETE FROM sessions WHERE started_at < ?',
                        (cutoff_30,),
                        commit=False,
                    )

                # 5. Clean old failed scan jobs older than 14 days
                if options.get("failed_old_scan_jobs"):
                    purged["failed_old_scan_jobs"] = await self._db_execute(
                        "DELETE FROM scan_jobs WHERE status = 'FAILED' AND created_at < ?",
                        (cutoff_14,),
                        commit=False,
                    )

                if self.backend == "sqlite" and self.conn is not None:
                    self.conn.commit()

                # Audit log the cleanup action
                now_iso = datetime.now().isoformat()
                total_purged = sum(purged.values())
                await self._db_execute('''
                    INSERT INTO security_audit_logs
                    (event_type, username, client_ip, detail, severity, timestamp)
                    VALUES ('SYSTEM_MAINTENANCE_CLEANUP', ?, '127.0.0.1', ?, 'INFO', ?)
                ''', (operator, f"Purged {total_purged} clutter records: {json.dumps(purged)}", now_iso))

                return {"success": True, "purged": purged, "total_purged": total_purged}
            except Exception as e:
                logger.error(f"Error cleaning system clutter: {e}")
                return {"success": False, "error": str(e)}

    async def check_health(self) -> Dict[str, Any]:
        """Verify live SQLite or PostgreSQL responsiveness with lock-contention isolation & telemetry."""
        self._ensure_db_telemetry()
        if getattr(self, "_closed", False):
            err = "Database connection closed"
            return {
                "healthy": False,
                "backend": self.backend,
                "error": err,
                **self.get_db_status_snapshot(),
                "db_state": "DATABASE UNAVAILABLE",
            }
        if self.backend == "postgres" and self.pg is not None:
            res = await self.pg.get_health()
            res["failed_transactions"] = getattr(self, "_failed_transactions", 0)
            if not res.get("healthy"):
                self._failed_transactions = res["failed_transactions"] + 1
                res["failed_transactions"] = self._failed_transactions
            return res

        t0 = time.perf_counter()
        db_bytes = os.path.getsize(self.db_path) if (self.db_path and self.db_path != ":memory:" and os.path.exists(self.db_path)) else 0
        wal_path = f"{self.db_path}-wal"
        wal_bytes = os.path.getsize(wal_path) if (self.db_path != ":memory:" and os.path.exists(wal_path)) else 0

        lock_acquired = False
        try:
            await asyncio.wait_for(self.lock.acquire(), timeout=0.8)
            lock_acquired = True
            await asyncio.wait_for(self._db_fetchone("SELECT 1"), timeout=1.0)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self._record_db_success()
            return {
                "healthy": True,
                "degraded": False,
                "backend": "sqlite",
                "latency_ms": latency_ms,
                "db_size_mb": round(db_bytes / (1024 * 1024), 2),
                "wal_size_mb": round(wal_bytes / (1024 * 1024), 2),
                "failed_transactions": getattr(self, "_failed_transactions", 0),
                **self.get_db_status_snapshot(),
            }
        except asyncio.TimeoutError as to_err:
            # Write lock held by a batch commit or WAL checkpoint; run non-blocking WAL read probe
            if not lock_acquired and self.db_path and str(self.db_path) != ":memory:" and os.path.exists(self.db_path):
                try:
                    loop = asyncio.get_running_loop()
                    ro_ok = await asyncio.wait_for(loop.run_in_executor(None, self._sqlite_ro_probe_sync), timeout=1.0)
                    if ro_ok:
                        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                        busy_warn = "Write lock busy (concurrent scan or batch write active)"
                        self._record_db_failure(TimeoutError(busy_warn), state="DATABASE DEGRADED", increment_retry=False)
                        snap = self.get_db_status_snapshot()
                        snap["pool"]["in_use"] = 1
                        snap["pool"]["idle"] = 0
                        return {
                            "healthy": True,
                            "degraded": True,
                            "warning": busy_warn,
                            "backend": "sqlite",
                            "latency_ms": latency_ms,
                            "db_size_mb": round(db_bytes / (1024 * 1024), 2),
                            "wal_size_mb": round(wal_bytes / (1024 * 1024), 2),
                            "failed_transactions": getattr(self, "_failed_transactions", 0),
                            **snap,
                        }
                except Exception as ro_err:
                    to_err = ro_err  # fall through to failed state with real probe error
            err_msg, _ = self._record_db_failure(
                TimeoutError("SQLite write lock/query timed out (>0.8s)") if not str(to_err) else to_err,
                state="DATABASE UNAVAILABLE",
            )
            self._failed_transactions = getattr(self, "_failed_transactions", 0) + 1
            return {
                "healthy": False,
                "degraded": False,
                "backend": "sqlite",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "error": err_msg,
                "failed_transactions": self._failed_transactions,
                **self.get_db_status_snapshot(),
            }
        except Exception as e:
            err_msg, _ = self._record_db_failure(e, state="DATABASE UNAVAILABLE")
            self._failed_transactions = getattr(self, "_failed_transactions", 0) + 1
            return {
                "healthy": False,
                "degraded": False,
                "backend": "sqlite",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "error": err_msg,
                "failed_transactions": self._failed_transactions,
                **self.get_db_status_snapshot(),
            }
        finally:
            if lock_acquired:
                try:
                    self.lock.release()
                except RuntimeError:
                    pass

    async def checkpoint_wal(self, mode: str = "PASSIVE") -> Dict[str, Any]:
        """Safely flush WAL frames into the main SQLite database file (no-op on PostgreSQL)."""
        if self.backend == "postgres":
            return {"success": True, "mode": "POSTGRES_MANAGED", "result": []}
        allowed_modes = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
        safe_mode = mode.upper() if isinstance(mode, str) and mode.upper() in allowed_modes else "PASSIVE"
        if getattr(self, "_closed", False):
            return {"success": False, "error": "Database closed"}
        try:
            async with self.lock:
                def _chk_sync():
                    self.cursor.execute(f"PRAGMA wal_checkpoint({safe_mode});")
                    row = self.cursor.fetchone()
                    if self.conn is not None:
                        self.conn.commit()
                    return row
                row = await self._run_sqlite_in_thread(_chk_sync)
            return {"success": True, "mode": safe_mode, "result": list(row) if row else []}
        except Exception as e:
            self._failed_transactions = getattr(self, "_failed_transactions", 0) + 1
            logger.warning(f"WAL checkpoint ({safe_mode}) note: {e}")
            return {"success": False, "error": str(e)}

    async def create_safe_backup(self, dest_path: Optional[Path] = None) -> Dict[str, Any]:
        """Create a consistent online backup using SQLite's native backup API under lock."""
        if self.backend == "postgres":
            return {"success": False, "error": "PostgreSQL backups are managed via pg_dump or Render provider snapshots"}
        if self.db_path == ":memory:":
            return {"success": False, "error": "Cannot backup in-memory database to file"}
        if dest_path is None:
            backup_dir = Path(self.db_path).resolve().parent / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            dest_path = backup_dir / f"kage_backup_{stamp}.db"
        dest_file = Path(dest_path)
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            async with self.lock:
                def _backup_sync():
                    self.cursor.execute("PRAGMA wal_checkpoint(FULL);")
                    self.conn.commit()
                    dst_conn = sqlite3.connect(str(dest_file))
                    try:
                        self.conn.backup(dst_conn)
                    finally:
                        dst_conn.close()
                await self._run_sqlite_in_thread(_backup_sync)
            try:
                os.chmod(dest_file, 0o600)
            except Exception:
                pass
            return {
                "success": True,
                "path": str(dest_file),
                "size_bytes": os.path.getsize(dest_file),
            }
        except Exception as e:
            self._failed_transactions = getattr(self, "_failed_transactions", 0) + 1
            logger.error(f"SQLite backup failed: {e}")
            return {"success": False, "error": str(e)}

    # ═══════════════════════════════════════════════════════════════════════
    #   HYBRID DISTRIBUTED EXECUTION STORE (WORKERS, JOBS, LOGS, LEASES)
    # ═══════════════════════════════════════════════════════════════════════
    @staticmethod
    def _row_to_worker(row: Tuple) -> Dict[str, Any]:
        caps = {}
        try:
            caps = json.loads(row[11] or "{}")
        except Exception:
            caps = {}
        return {
            "worker_id": row[0],
            "name": row[1],
            "role": row[2],
            "status": row[3],
            "version": row[4],
            "platform": row[5],
            "cpu_cores": int(row[6] or 0),
            "cpu_percent": round(float(row[7] or 0.0), 1),
            "total_ram_mb": round(float(row[8] or 0.0), 1),
            "avail_ram_mb": round(float(row[9] or 0.0), 1),
            "current_workload": row[10] or "",
            "capabilities": caps if isinstance(caps, dict) else {},
            "token_prefix": row[12] or "",
            "revoked": bool(row[13]),
            "last_heartbeat_at": float(row[14] or 0.0),
            "lease_expires_at": float(row[15] or 0.0),
            "registered_at": float(row[16] or 0.0),
            "updated_at": float(row[17] or 0.0),
        }

    _WORKER_COLS = (
        "worker_id, name, role, status, version, platform, cpu_cores, cpu_percent, "
        "total_ram_mb, avail_ram_mb, current_workload, capabilities_json, token_prefix, "
        "revoked, last_heartbeat_at, lease_expires_at, registered_at, updated_at"
    )

    @staticmethod
    def _row_to_hybrid_job(row: Tuple) -> Dict[str, Any]:
        def _jload(raw):
            try:
                val = json.loads(raw or "{}")
                return val if isinstance(val, dict) else {}
            except Exception:
                return {}
        return {
            "job_id": row[0],
            "job_type": row[1],
            "execution_mode": row[2],
            "target_role": row[3],
            "assigned_worker_id": row[4],
            "fencing_token": int(row[5] or 0),
            "status": row[6],
            "priority": int(row[7] or 100),
            "params": _jload(row[8]),
            "progress": _jload(row[9]),
            "checkpoint": _jload(row[10]),
            "result": _jload(row[11]),
            "retrieved_count": int(row[12] or 0),
            "persisted_count": int(row[13] or 0),
            "analysed_count": int(row[14] or 0),
            "failed_count": int(row[15] or 0),
            "retry_count": int(row[16] or 0),
            "max_retries": int(row[17] or 5),
            "wait_reason": row[18] or "",
            "failure_reason": row[19] or "",
            "created_by": row[20] or "owner",
            "created_at": float(row[21] or 0.0),
            "started_at": float(row[22] or 0.0),
            "last_heartbeat_at": float(row[23] or 0.0),
            "lease_expires_at": float(row[24] or 0.0),
            "completed_at": float(row[25] or 0.0),
            "updated_at": float(row[26] or 0.0),
        }

    _HYBRID_JOB_COLS = (
        "job_id, job_type, execution_mode, target_role, assigned_worker_id, fencing_token, "
        "status, priority, params_json, progress_json, checkpoint_json, result_json, "
        "retrieved_count, persisted_count, analysed_count, failed_count, retry_count, "
        "max_retries, wait_reason, failure_reason, created_by, created_at, started_at, "
        "last_heartbeat_at, lease_expires_at, completed_at, updated_at"
    )

    async def create_hybrid_worker(
        self,
        worker_id: str,
        name: str,
        token_hash: str,
        token_prefix: str,
        role: str = "mac_mini",
    ) -> Dict[str, Any]:
        now = time.time()
        async with self.lock:
            await self._db_execute(
                '''INSERT INTO hybrid_workers
                   (worker_id, name, role, status, token_hash, token_prefix, revoked, registered_at, updated_at)
                   VALUES (?, ?, ?, 'OFFLINE', ?, ?, 0, ?, ?)''',
                (worker_id, name[:80], role, token_hash, token_prefix, now, now),
            )
            row = await self._db_fetchone(
                f"SELECT {self._WORKER_COLS} FROM hybrid_workers WHERE worker_id = ?",
                (worker_id,),
            )
        return self._row_to_worker(row)

    async def get_hybrid_worker_with_hash(self, worker_id: str) -> Optional[Dict[str, Any]]:
        row = await self._ro_fetchone(
            f"SELECT {self._WORKER_COLS}, token_hash FROM hybrid_workers WHERE worker_id = ?",
            (worker_id,),
        )
        if not row:
            return None
        d = self._row_to_worker(row[:-1])
        d["token_hash"] = row[-1]
        return d

    async def list_hybrid_workers(self) -> List[Dict[str, Any]]:
        rows = await self._ro_fetchall(
            f"SELECT {self._WORKER_COLS} FROM hybrid_workers ORDER BY registered_at ASC"
        )
        return [self._row_to_worker(r) for r in (rows or [])]

    async def register_hybrid_worker(
        self,
        worker_id: str,
        version: str,
        platform: str,
        cpu_cores: int,
        total_ram_mb: float,
        avail_ram_mb: float,
        capabilities: Dict[str, Any],
        ttl_sec: float = 45.0,
    ) -> Optional[Dict[str, Any]]:
        now = time.time()
        async with self.lock:
            await self._db_execute(
                '''UPDATE hybrid_workers
                   SET status = 'IDLE', version = ?, platform = ?, cpu_cores = ?,
                       total_ram_mb = ?, avail_ram_mb = ?, capabilities_json = ?,
                       current_workload = '', last_heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                   WHERE worker_id = ? AND revoked = 0''',
                (
                    str(version)[:32],
                    str(platform)[:48],
                    int(cpu_cores or 0),
                    float(total_ram_mb or 0.0),
                    float(avail_ram_mb or 0.0),
                    json.dumps(capabilities or {}),
                    now,
                    now + ttl_sec,
                    now,
                    worker_id,
                ),
            )
            row = await self._db_fetchone(
                f"SELECT {self._WORKER_COLS} FROM hybrid_workers WHERE worker_id = ?",
                (worker_id,),
            )
        return self._row_to_worker(row) if row else None

    async def heartbeat_hybrid_worker(
        self,
        worker_id: str,
        status: str,
        cpu_percent: float,
        avail_ram_mb: float,
        total_ram_mb: float,
        current_workload: str = "",
        ttl_sec: float = 45.0,
        job_lease_ttl: float = 60.0,
    ) -> Dict[str, Any]:
        now = time.time()
        async with self.lock:
            await self._db_execute(
                '''UPDATE hybrid_workers
                   SET status = ?, cpu_percent = ?, avail_ram_mb = ?, total_ram_mb = ?,
                       current_workload = ?, last_heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                   WHERE worker_id = ? AND revoked = 0''',
                (
                    status,
                    float(cpu_percent or 0.0),
                    float(avail_ram_mb or 0.0),
                    float(total_ram_mb or 0.0),
                    str(current_workload or "")[:160],
                    now,
                    now + ttl_sec,
                    now,
                    worker_id,
                ),
            )
            await self._db_execute(
                '''UPDATE hybrid_jobs
                   SET last_heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                   WHERE assigned_worker_id = ? AND status IN ('ASSIGNED', 'RUNNING')''',
                (now, now + job_lease_ttl, now, worker_id),
            )
            job_rows = await self._db_fetchall(
                '''SELECT job_id, status, fencing_token FROM hybrid_jobs
                   WHERE assigned_worker_id = ? AND status IN ('ASSIGNED', 'RUNNING', 'PAUSED', 'CANCELLED')''',
                (worker_id,),
            )
        return {
            "ok": True,
            "server_time": now,
            "active_jobs": [
                {"job_id": r[0], "status": r[1], "fencing_token": int(r[2] or 0)}
                for r in (job_rows or [])
            ],
        }

    async def rotate_hybrid_worker_token(self, worker_id: str, new_hash: str, new_prefix: str) -> bool:
        now = time.time()
        async with self.lock:
            rc = await self._db_execute(
                '''UPDATE hybrid_workers
                   SET token_hash = ?, token_prefix = ?, revoked = 0, updated_at = ?
                   WHERE worker_id = ?''',
                (new_hash, new_prefix, now, worker_id),
            )
        return rc > 0

    async def revoke_hybrid_worker(self, worker_id: str, reason: str = "Worker credential revoked by owner") -> bool:
        now = time.time()
        async with self.lock:
            rc = await self._db_execute(
                '''UPDATE hybrid_workers
                   SET revoked = 1, status = 'OFFLINE', lease_expires_at = 0.0, current_workload = '', updated_at = ?
                   WHERE worker_id = ?''',
                (now, worker_id),
            )
            await self._db_execute(
                '''UPDATE hybrid_jobs
                   SET status = 'RECOVERY_PENDING', wait_reason = ?, lease_expires_at = 0.0, updated_at = ?
                   WHERE assigned_worker_id = ? AND status IN ('ASSIGNED', 'RUNNING')''',
                (reason[:240], now, worker_id),
            )
            await self._db_execute(
                "DELETE FROM telegram_session_leases WHERE owner_worker_id = ?",
                (worker_id,),
            )
        return rc > 0

    async def disconnect_hybrid_worker(self, worker_id: str, reason: str = "Worker disconnected safely") -> bool:
        now = time.time()
        async with self.lock:
            rc = await self._db_execute(
                '''UPDATE hybrid_workers
                   SET status = 'OFFLINE', lease_expires_at = 0.0, current_workload = '', updated_at = ?
                   WHERE worker_id = ?''',
                (now, worker_id),
            )
            await self._db_execute(
                '''UPDATE hybrid_jobs
                   SET status = 'PAUSED', wait_reason = ?, lease_expires_at = 0.0, updated_at = ?
                   WHERE assigned_worker_id = ? AND status IN ('ASSIGNED', 'RUNNING')''',
                (reason[:240], now, worker_id),
            )
            await self._db_execute(
                "DELETE FROM telegram_session_leases WHERE owner_worker_id = ?",
                (worker_id,),
            )
        return rc > 0

    async def reap_stale_hybrid_workers(self) -> Dict[str, int]:
        """Detect expired worker heartbeats, mark workers OFFLINE, and move interrupted jobs to RECOVERY_PENDING."""
        now = time.time()
        async with self.lock:
            stale_rows = await self._db_fetchall(
                '''SELECT worker_id FROM hybrid_workers
                   WHERE status != 'OFFLINE' AND lease_expires_at > 0 AND lease_expires_at < ?''',
                (now,),
            )
            stale_ids = [r[0] for r in (stale_rows or [])]
            jobs_recovered = 0
            for wid in stale_ids:
                await self._db_execute(
                    '''UPDATE hybrid_workers
                       SET status = 'OFFLINE', current_workload = '', updated_at = ?
                       WHERE worker_id = ?''',
                    (now, wid),
                )
                rc = await self._db_execute(
                    '''UPDATE hybrid_jobs
                       SET status = 'RECOVERY_PENDING',
                           wait_reason = 'Worker heartbeat expired — checkpoint preserved, waiting for worker to reconnect',
                           lease_expires_at = 0.0, updated_at = ?
                       WHERE assigned_worker_id = ? AND status IN ('ASSIGNED', 'RUNNING')''',
                    (now, wid),
                )
                jobs_recovered += rc
            rc_orphan = await self._db_execute(
                '''UPDATE hybrid_jobs
                   SET status = 'RECOVERY_PENDING',
                       wait_reason = 'Job lease expired — checkpoint preserved, waiting for eligible worker',
                       lease_expires_at = 0.0, updated_at = ?
                   WHERE status IN ('ASSIGNED', 'RUNNING') AND lease_expires_at > 0 AND lease_expires_at < ?''',
                (now, now),
            )
            await self._db_execute(
                "DELETE FROM telegram_session_leases WHERE lease_expires_at > 0 AND lease_expires_at < ?",
                (now,),
            )
        return {"workers_offlined": len(stale_ids), "jobs_recovery_pending": jobs_recovered + rc_orphan}

    async def create_hybrid_job(
        self,
        job_id: str,
        job_type: str,
        execution_mode: str,
        target_role: str,
        status: str,
        params: Dict[str, Any],
        priority: int = 100,
        wait_reason: str = "",
        created_by: str = "owner",
        max_retries: int = 5,
    ) -> Dict[str, Any]:
        now = time.time()
        async with self.lock:
            await self._db_execute(
                '''INSERT INTO hybrid_jobs
                   (job_id, job_type, execution_mode, target_role, status, priority,
                    params_json, wait_reason, created_by, max_retries, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                (
                    job_id,
                    job_type,
                    execution_mode,
                    target_role,
                    status,
                    int(priority),
                    json.dumps(params or {}),
                    str(wait_reason or "")[:300],
                    str(created_by or "owner")[:64],
                    int(max_retries),
                    now,
                    now,
                ),
            )
            row = await self._db_fetchone(
                f"SELECT {self._HYBRID_JOB_COLS} FROM hybrid_jobs WHERE job_id = ?",
                (job_id,),
            )
        return self._row_to_hybrid_job(row)

    async def get_hybrid_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        row = await self._ro_fetchone(
            f"SELECT {self._HYBRID_JOB_COLS} FROM hybrid_jobs WHERE job_id = ?",
            (job_id,),
        )
        return self._row_to_hybrid_job(row) if row else None

    async def list_hybrid_jobs(self, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        clamped = max(1, min(int(limit or 50), 200))
        if status:
            rows = await self._ro_fetchall(
                f"SELECT {self._HYBRID_JOB_COLS} FROM hybrid_jobs WHERE status = ? ORDER BY priority ASC, created_at DESC LIMIT ?",
                (status.upper(), clamped),
            )
        else:
            rows = await self._ro_fetchall(
                f"SELECT {self._HYBRID_JOB_COLS} FROM hybrid_jobs ORDER BY created_at DESC LIMIT ?",
                (clamped,),
            )
        return [self._row_to_hybrid_job(r) for r in (rows or [])]

    async def claim_next_hybrid_job(
        self,
        worker_id: str,
        worker_role: str = "mac_mini",
        capabilities: Optional[List[str]] = None,
        lease_ttl: float = 60.0,
    ) -> Optional[Dict[str, Any]]:
        """Atomically claim one eligible waiting job with a strictly monotonic fencing_token."""
        now = time.time()
        cap_set = {str(c).upper() for c in (capabilities or [])}
        async with self.lock:
            rows = await self._db_fetchall(
                '''SELECT job_id, job_type, fencing_token, status, assigned_worker_id
                   FROM hybrid_jobs
                   WHERE target_role = ?
                     AND status IN ('RECOVERY_PENDING', 'QUEUED', 'WAITING_FOR_WORKER')
                   ORDER BY
                     CASE status WHEN 'RECOVERY_PENDING' THEN 0 WHEN 'QUEUED' THEN 1 ELSE 2 END,
                     priority ASC, created_at ASC
                   LIMIT 20''',
                (worker_role,),
            )
            for r in (rows or []):
                jid, jtype, old_token, cur_status, _prev_owner = r[0], r[1], int(r[2] or 0), r[3], r[4]
                if cap_set and str(jtype).upper() not in cap_set:
                    continue
                new_token = old_token + 1
                rc = await self._db_execute(
                    '''UPDATE hybrid_jobs
                       SET assigned_worker_id = ?, fencing_token = ?, status = 'ASSIGNED',
                           wait_reason = '', started_at = CASE WHEN started_at > 0 THEN started_at ELSE ? END,
                           last_heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                       WHERE job_id = ? AND status = ? AND fencing_token = ?''',
                    (worker_id, new_token, now, now, now + lease_ttl, now, jid, cur_status, old_token),
                )
                if rc == 1:
                    row = await self._db_fetchone(
                        f"SELECT {self._HYBRID_JOB_COLS} FROM hybrid_jobs WHERE job_id = ?",
                        (jid,),
                    )
                    return self._row_to_hybrid_job(row) if row else None
        return None

    async def checkpoint_hybrid_job(
        self,
        job_id: str,
        worker_id: str,
        fencing_token: int,
        checkpoint: Optional[Dict[str, Any]] = None,
        progress: Optional[Dict[str, Any]] = None,
        retrieved_count: Optional[int] = None,
        persisted_count: Optional[int] = None,
        analysed_count: Optional[int] = None,
        failed_count: Optional[int] = None,
        lease_ttl: float = 60.0,
    ) -> Dict[str, Any]:
        """Fencing-token-guarded checkpoint commit. Rejects stale/zombie workers."""
        now = time.time()
        async with self.lock:
            row = await self._db_fetchone(
                "SELECT assigned_worker_id, fencing_token, status, checkpoint_json, progress_json, retrieved_count, persisted_count, analysed_count, failed_count FROM hybrid_jobs WHERE job_id = ?",
                (job_id,),
            )
            if not row:
                return {"ok": False, "code": 404, "detail": "Job not found"}
            if row[0] != worker_id or int(row[1] or 0) != int(fencing_token):
                return {"ok": False, "code": 409, "detail": "Stale worker or fencing token mismatch"}
            if row[2] in ("PAUSED", "CANCELLED"):
                return {"ok": False, "code": 409, "detail": f"Job is {row[2]}", "status": row[2]}

            await self._db_execute(
                '''UPDATE hybrid_jobs
                   SET status = 'RUNNING',
                       checkpoint_json = ?, progress_json = ?,
                       retrieved_count = ?, persisted_count = ?, analysed_count = ?, failed_count = ?,
                       last_heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                   WHERE job_id = ? AND assigned_worker_id = ? AND fencing_token = ?''',
                (
                    json.dumps(checkpoint) if checkpoint is not None else (row[3] or "{}"),
                    json.dumps(progress) if progress is not None else (row[4] or "{}"),
                    int(retrieved_count) if retrieved_count is not None else int(row[5] or 0),
                    int(persisted_count) if persisted_count is not None else int(row[6] or 0),
                    int(analysed_count) if analysed_count is not None else int(row[7] or 0),
                    int(failed_count) if failed_count is not None else int(row[8] or 0),
                    now,
                    now + lease_ttl,
                    now,
                    job_id,
                    worker_id,
                    int(fencing_token),
                ),
            )
        return {"ok": True, "status": "RUNNING", "fencing_token": int(fencing_token)}

    async def complete_hybrid_job(
        self,
        job_id: str,
        worker_id: str,
        fencing_token: int,
        result: Optional[Dict[str, Any]] = None,
        checkpoint: Optional[Dict[str, Any]] = None,
        retrieved_count: Optional[int] = None,
        persisted_count: Optional[int] = None,
        analysed_count: Optional[int] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        async with self.lock:
            row = await self._db_fetchone(
                "SELECT assigned_worker_id, fencing_token, checkpoint_json, retrieved_count, persisted_count, analysed_count FROM hybrid_jobs WHERE job_id = ?",
                (job_id,),
            )
            if not row:
                return {"ok": False, "code": 404, "detail": "Job not found"}
            if row[0] != worker_id or int(row[1] or 0) != int(fencing_token):
                return {"ok": False, "code": 409, "detail": "Stale worker or fencing token mismatch"}
            await self._db_execute(
                '''UPDATE hybrid_jobs
                   SET status = 'COMPLETED', result_json = ?, checkpoint_json = ?,
                       retrieved_count = ?, persisted_count = ?, analysed_count = ?,
                       wait_reason = '', failure_reason = '', lease_expires_at = 0.0,
                       completed_at = ?, updated_at = ?
                   WHERE job_id = ? AND assigned_worker_id = ? AND fencing_token = ?''',
                (
                    json.dumps(result or {}),
                    json.dumps(checkpoint) if checkpoint is not None else (row[2] or "{}"),
                    int(retrieved_count) if retrieved_count is not None else int(row[3] or 0),
                    int(persisted_count) if persisted_count is not None else int(row[4] or 0),
                    int(analysed_count) if analysed_count is not None else int(row[5] or 0),
                    now,
                    now,
                    job_id,
                    worker_id,
                    int(fencing_token),
                ),
            )
        return {"ok": True, "status": "COMPLETED"}

    async def fail_hybrid_job(
        self,
        job_id: str,
        worker_id: str,
        fencing_token: int,
        reason: str,
        retryable: bool = True,
    ) -> Dict[str, Any]:
        now = time.time()
        async with self.lock:
            row = await self._db_fetchone(
                "SELECT assigned_worker_id, fencing_token, retry_count, max_retries FROM hybrid_jobs WHERE job_id = ?",
                (job_id,),
            )
            if not row:
                return {"ok": False, "code": 404, "detail": "Job not found"}
            if row[0] != worker_id or int(row[1] or 0) != int(fencing_token):
                return {"ok": False, "code": 409, "detail": "Stale worker or fencing token mismatch"}
            retries = int(row[2] or 0) + 1
            max_r = int(row[3] or 5)
            new_status = "RECOVERY_PENDING" if (retryable and retries < max_r) else "FAILED"
            await self._db_execute(
                '''UPDATE hybrid_jobs
                   SET status = ?, retry_count = ?, failure_reason = ?,
                       wait_reason = ?, lease_expires_at = 0.0, updated_at = ?
                   WHERE job_id = ? AND assigned_worker_id = ? AND fencing_token = ?''',
                (
                    new_status,
                    retries,
                    str(reason or "")[:300],
                    "Waiting to retry from last committed checkpoint" if new_status == "RECOVERY_PENDING" else "",
                    now,
                    job_id,
                    worker_id,
                    int(fencing_token),
                ),
            )
        return {"ok": True, "status": new_status, "retry_count": retries}

    async def transition_hybrid_job_control(self, job_id: str, action: str) -> Optional[Dict[str, Any]]:
        """Owner control transitions: pause, resume, cancel, retry."""
        now = time.time()
        act = str(action or "").lower()
        async with self.lock:
            row = await self._db_fetchone(
                f"SELECT {self._HYBRID_JOB_COLS} FROM hybrid_jobs WHERE job_id = ?",
                (job_id,),
            )
            if not row:
                return None
            cur = self._row_to_hybrid_job(row)
            status = cur["status"]
            if act == "pause" and status in ("QUEUED", "WAITING_FOR_WORKER", "ASSIGNED", "RUNNING", "RECOVERY_PENDING"):
                await self._db_execute(
                    "UPDATE hybrid_jobs SET status = 'PAUSED', wait_reason = 'Paused by owner', lease_expires_at = 0.0, updated_at = ? WHERE job_id = ?",
                    (now, job_id),
                )
            elif act in ("resume", "retry") and status in ("PAUSED", "FAILED", "RECOVERY_PENDING", "WAITING_FOR_WORKER"):
                next_st = "RECOVERY_PENDING" if (cur["checkpoint"] or cur["persisted_count"] > 0) else "WAITING_FOR_WORKER"
                if cur["target_role"] == "render":
                    next_st = "QUEUED"
                await self._db_execute(
                    "UPDATE hybrid_jobs SET status = ?, failure_reason = '', wait_reason = 'Ready for eligible worker', updated_at = ? WHERE job_id = ?",
                    (next_st, now, job_id),
                )
            elif act == "cancel" and status not in ("COMPLETED", "CANCELLED"):
                await self._db_execute(
                    "UPDATE hybrid_jobs SET status = 'CANCELLED', wait_reason = '', lease_expires_at = 0.0, completed_at = ?, updated_at = ? WHERE job_id = ?",
                    (now, now, job_id),
                )
            row2 = await self._db_fetchone(
                f"SELECT {self._HYBRID_JOB_COLS} FROM hybrid_jobs WHERE job_id = ?",
                (job_id,),
            )
        return self._row_to_hybrid_job(row2) if row2 else None

    async def append_hybrid_worker_log(self, worker_id: str, message: str, level: str = "INFO", job_id: str = "") -> None:
        now = time.time()
        async with self.lock:
            await self._db_execute(
                "INSERT INTO hybrid_worker_logs (worker_id, job_id, level, message, created_at) VALUES (?, ?, ?, ?, ?)",
                (worker_id, str(job_id or "")[:64], str(level or "INFO").upper()[:12], str(message or "")[:400], now),
            )
            self._hlog_counter = getattr(self, "_hlog_counter", 0) + 1
            if (self._hlog_counter % 50) == 0:
                if self.backend == "postgres":
                    await self._db_execute(
                        "DELETE FROM hybrid_worker_logs WHERE id NOT IN (SELECT id FROM hybrid_worker_logs ORDER BY id DESC LIMIT 1000)"
                    )
                else:
                    cut = await self._db_fetchone("SELECT id FROM hybrid_worker_logs ORDER BY id DESC LIMIT 1 OFFSET 1000")
                    if cut and cut[0] is not None:
                        await self._db_execute("DELETE FROM hybrid_worker_logs WHERE id <= ?", (cut[0],))

    async def get_hybrid_worker_logs(self, worker_id: Optional[str] = None, limit: int = 80) -> List[Dict[str, Any]]:
        clamped = max(1, min(int(limit or 80), 200))
        if worker_id:
            rows = await self._ro_fetchall(
                "SELECT id, worker_id, job_id, level, message, created_at FROM hybrid_worker_logs WHERE worker_id = ? ORDER BY id DESC LIMIT ?",
                (worker_id, clamped),
            )
        else:
            rows = await self._ro_fetchall(
                "SELECT id, worker_id, job_id, level, message, created_at FROM hybrid_worker_logs ORDER BY id DESC LIMIT ?",
                (clamped,),
            )
        return [
            {"id": r[0], "worker_id": r[1], "job_id": r[2] or "", "level": r[3], "message": r[4], "created_at": float(r[5] or 0.0)}
            for r in (rows or [])
        ]

    async def acquire_session_lease(
        self,
        session_key: str,
        owner_worker_id: str,
        owner_role: str = "mac_mini",
        ttl_sec: float = 90.0,
    ) -> Dict[str, Any]:
        """Single-owner Telegram session lease preventing concurrent duplicate MTProto auth-key use."""
        now = time.time()
        async with self.lock:
            row = await self._db_fetchone(
                "SELECT owner_worker_id, owner_role, fencing_token, lease_expires_at FROM telegram_session_leases WHERE session_key = ?",
                (session_key,),
            )
            if row:
                cur_owner, cur_role, cur_tok, exp = row[0], row[1], int(row[2] or 0), float(row[3] or 0.0)
                if cur_owner == owner_worker_id:
                    await self._db_execute(
                        "UPDATE telegram_session_leases SET lease_expires_at = ?, updated_at = ? WHERE session_key = ?",
                        (now + ttl_sec, now, session_key),
                    )
                    return {"granted": True, "session_key": session_key, "owner_worker_id": owner_worker_id, "fencing_token": cur_tok, "lease_expires_at": now + ttl_sec}
                if exp > now:
                    return {"granted": False, "session_key": session_key, "owner_worker_id": cur_owner, "owner_role": cur_role, "lease_expires_at": exp}
                new_tok = cur_tok + 1
                await self._db_execute(
                    "UPDATE telegram_session_leases SET owner_worker_id = ?, owner_role = ?, fencing_token = ?, lease_expires_at = ?, updated_at = ? WHERE session_key = ?",
                    (owner_worker_id, owner_role, new_tok, now + ttl_sec, now, session_key),
                )
                return {"granted": True, "session_key": session_key, "owner_worker_id": owner_worker_id, "fencing_token": new_tok, "lease_expires_at": now + ttl_sec}
            await self._db_execute(
                "INSERT INTO telegram_session_leases (session_key, owner_worker_id, owner_role, fencing_token, lease_expires_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)",
                (session_key, owner_worker_id, owner_role, now + ttl_sec, now),
            )
        return {"granted": True, "session_key": session_key, "owner_worker_id": owner_worker_id, "fencing_token": 1, "lease_expires_at": now + ttl_sec}

    async def release_session_lease(self, session_key: str, owner_worker_id: Optional[str] = None) -> bool:
        async with self.lock:
            if owner_worker_id:
                rc = await self._db_execute(
                    "DELETE FROM telegram_session_leases WHERE session_key = ? AND owner_worker_id = ?",
                    (session_key, owner_worker_id),
                )
            else:
                rc = await self._db_execute(
                    "DELETE FROM telegram_session_leases WHERE session_key = ?",
                    (session_key,),
                )
        return rc > 0

    async def list_session_leases(self) -> List[Dict[str, Any]]:
        now = time.time()
        rows = await self._ro_fetchall(
            "SELECT session_key, owner_worker_id, owner_role, fencing_token, lease_expires_at, updated_at FROM telegram_session_leases ORDER BY session_key ASC"
        )
        return [
            {
                "session_key": r[0],
                "owner_worker_id": r[1],
                "owner_role": r[2],
                "fencing_token": int(r[3] or 0),
                "lease_expires_at": float(r[4] or 0.0),
                "active": float(r[4] or 0.0) > now,
                "updated_at": float(r[5] or 0.0),
            }
            for r in (rows or [])
        ]

    async def aclose(self):
        """Asynchronous clean shutdown closing PostgreSQL pool or SQLite WAL connection."""
        if getattr(self, "_closed", False):
            return
        if self.backend == "postgres" and self.pg is not None:
            self._closed = True
            await self.pg.close()
        else:
            self.close()

    def close(self):
        if getattr(self, "_closed", False):
            return
        self._closed = True
        ex = getattr(self, "_sqlite_executor", None)
        self._sqlite_executor = None
        if ex is not None:
            try:
                ex.shutdown(wait=True, cancel_futures=False)
            except Exception:
                pass
        ro_ex = getattr(self, "_ro_executor", None)
        self._ro_executor = None
        if ro_ex is not None:
            try:
                ro_ex.shutdown(wait=True, cancel_futures=False)
            except Exception:
                pass
        with self._ro_lock:
            self._reset_ro_conn_sync()
        try:
            if self.conn:
                try:
                    self.cursor.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                    self.conn.commit()
                except Exception:
                    pass
                self.conn.close()
        except Exception:
            pass
