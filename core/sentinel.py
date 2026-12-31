import asyncio
import functools
import time
import logging
import re
import hashlib
import html
import os
import secrets
import shutil
from pathlib import Path
from collections import defaultdict, deque
from typing import Dict, Any, Optional, Callable, List, Set

from telethon import TelegramClient, events
from telethon.tl import types
from telethon.tl.functions.channels import EditBannedRequest
from telethon.tl.functions.messages import EditChatDefaultBannedRightsRequest
from telethon.tl.types import ChatBannedRights
from telethon.errors import RPCError

from core.forensics import ForensicInspector
from core.config import Config
from core.media import extract_media_info, extract_reply_info, extract_reactions_info, extract_reactions_from_obj

logger = logging.getLogger("SentinelShield")

SPAM_LINK_REGEX = re.compile(r'(https?://[^\s]+|t\.me/(\+|joinchat/|[a-zA-Z0-9_]+))', re.IGNORECASE)
CRYPTO_SCAM_REGEX = re.compile(r'(airdrop|giveaway|presale|claim free|private sale|send eth|deposit|doubler|guaranteed profit|\bseed phrase\b|\bpermit2\b|\bphantom\b|\bmetamask\b|\bwallet connect\b)', re.IGNORECASE)
ZERO_DAY_REGEX = re.compile(r'(bit\.ly|tinyurl\.com|rb\.gy|is\.gd|is\.gd|cutt\.ly|grabify|iplogger|t\.m[e\u0435])', re.IGNORECASE)
IMPERSONATION_KEYWORDS = ['admin', 'support', 'helpdesk', 'moderator', 'official', 'announcement', 'service']

# Signal & IOC Extraction Radar Expressions
SOL_REGEX = re.compile(r'\b[1-9A-HJ-NP-Za-km-z]{32,44}\b')
ETH_REGEX = re.compile(r'\b0x[a-fA-F0-9]{40}\b')
BTC_REGEX = re.compile(r'\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b')
TON_REGEX = re.compile(r'\b(?:EQ|UQ)[0-9a-zA-Z_-]{46}\b')
TG_INVITE_REGEX = re.compile(r'(?:https?:\/\/)?(?:www\.)?t\.me\/(?:\+|joinchat\/)[a-zA-Z0-9_-]+')
CASHTAG_REGEX = re.compile(r'\$([A-Za-z0-9]{2,10})\b')
URL_REGEX = re.compile(r'https?:\/\/[^\s<>"]+')
EMAIL_REGEX = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b')

class SentinelShield:
    """Autonomous Real-Time Defensive Guardian for Telegram Groups."""

    def __init__(self, client: TelegramClient, db, engine=None):
        self.client = client
        self.db = db
        self.engine = engine
        self.active_groups: Dict[int, Dict[str, Any]] = {}
        self.recent_joins: Dict[int, deque] = defaultdict(lambda: deque(maxlen=30))
        
        self.stats = {
            "spammers_blocked_on_join": 0,
            "spam_messages_nuked": 0,
            "raids_deflected": 0,
            "active_shields": 0,
            "background_errors": 0,
            "dropped_overflow": 0,
            "permanent_db_failures": 0,
        }
        
        # Sub-Millisecond In-Memory Caches for Zero-Latency Event Dispatch (bounded for 512MB containers)
        self._sender_cache: Dict[int, Dict[str, Any]] = {}
        self._chat_title_cache: Dict[int, str] = {}
        self._member_rep_cache: Dict[Tuple[int, int], Tuple[float, Dict[str, Any]]] = {}
        self._recent_msg_cache: Dict[int, Dict[str, Any]] = {}
        self._bg_tasks: Set[asyncio.Task] = set()

        # Durable Ingestion Queue & Background Retry Task (strictly bounded for 512MB containers)
        _constrained = any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO"))
        self._ingestion_retry_queue: asyncio.Queue = asyncio.Queue(maxsize=300 if _constrained else 2000)
        self._retry_queued_keys: Set[Tuple[int, int]] = set()
        self._retry_max_attempts: int = 10
        self._needs_db_gap_reconcile: bool = False
        self._retry_worker_task = None
        self._activity_buffer: Dict[Tuple[int, int, int], int] = defaultdict(int)
        self._activity_flush_task = None
        self._sender_cache_cap: int = 400 if _constrained else 1500
        self._chat_title_cache_cap: int = 100 if _constrained else 400
        self._member_rep_cache_cap: int = 400 if _constrained else 2000
        self._recent_msg_cache_cap: int = 250 if _constrained else 1200
        self._ensure_retry_worker()

        self.event_callbacks: List[Callable[[Dict[str, Any]], Any]] = []
        self._handlers_registered = False
        self._active_handlers: List[Any] = []
        self._bound_client_ids: Set[int] = set()
        self._init_handlers()
        if self.client and self._handlers_registered:
            self._bound_client_ids.add(id(self.client))

    @staticmethod
    def _trim_cache(cache_dict: Dict[Any, Any], max_size: int, trim_count: int = 250):
        if len(cache_dict) > max_size:
            for k in list(cache_dict.keys())[:trim_count]:
                cache_dict.pop(k, None)

    def _spawn_guarded_task(self, coro) -> Optional[asyncio.Task]:
        try:
            task = asyncio.create_task(coro)
        except Exception:
            try:
                coro.close()
            except Exception:
                pass
            return None
        self._bg_tasks.add(task)

        def _on_done(t: asyncio.Task):
            self._bg_tasks.discard(t)
            if not t.cancelled():
                exc = t.exception()
                if exc:
                    self.stats["background_errors"] = int(self.stats.get("background_errors", 0)) + 1
                    if self.engine and hasattr(self.engine, "sync_metrics"):
                        self.engine.sync_metrics["failed_operations"] = int(self.engine.sync_metrics.get("failed_operations", 0)) + 1
                    logger.debug(f"Sentinel background task error ({type(exc).__name__}): {exc}")

        task.add_done_callback(_on_done)
        return task

    async def shutdown(self, timeout: float = 3.0):
        """Gracefully detach handlers, drain retry queue briefly, flush buffered activity, and cancel background tasks."""
        self.detach_client(self.client)
        if self._activity_flush_task and not self._activity_flush_task.done():
            self._activity_flush_task.cancel()
            try:
                await asyncio.wait_for(self._activity_flush_task, timeout=0.5)
            except Exception:
                pass
        if getattr(self, "_activity_buffer", None):
            try:
                await asyncio.wait_for(self._flush_activity_buffer(), timeout=min(1.0, timeout))
            except Exception:
                pass
        if self._retry_worker_task and not self._retry_worker_task.done():
            try:
                if not self._ingestion_retry_queue.empty():
                    await asyncio.wait_for(self._ingestion_retry_queue.join(), timeout=min(1.5, timeout))
            except Exception:
                pass
            self._retry_worker_task.cancel()
            try:
                await asyncio.wait_for(self._retry_worker_task, timeout=1.0)
            except Exception:
                pass
        pending = [t for t in list(self._bg_tasks) if not t.done()]
        for t in pending:
            t.cancel()
        if pending:
            try:
                await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=min(1.5, timeout))
            except Exception:
                pass
        self._bg_tasks.clear()

    def _buffer_activity(self, group_id: int, hour: int, day: int) -> None:
        if not self.db or not group_id:
            return
        self._activity_buffer[(int(group_id), int(hour), int(day))] += 1
        if len(self._activity_buffer) >= 50:
            self._spawn_guarded_task(self._flush_activity_buffer())
        elif not self._activity_flush_task or self._activity_flush_task.done():
            try:
                loop = asyncio.get_running_loop()
                if loop and loop.is_running():
                    self._activity_flush_task = asyncio.create_task(self._activity_flush_loop())
            except RuntimeError:
                pass

    async def _flush_activity_buffer(self) -> None:
        if not self.db or not self._activity_buffer:
            return
        snapshot = dict(self._activity_buffer)
        self._activity_buffer.clear()
        try:
            if hasattr(self.db, "batch_record_activity"):
                await asyncio.wait_for(self.db.batch_record_activity(snapshot), timeout=3.0)
            elif hasattr(self.db, "record_activity"):
                for (gid, hr, dy), inc in snapshot.items():
                    await self.db.record_activity(gid, hr, dy, increment=inc)
        except Exception:
            pass

    async def _activity_flush_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(3.0)
                if not self._activity_buffer:
                    break
                await self._flush_activity_buffer()
        except asyncio.CancelledError:
            pass

    def _ensure_retry_worker(self):
        if self._retry_worker_task and not self._retry_worker_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            if loop and loop.is_running():
                self._retry_worker_task = asyncio.create_task(self._ingestion_retry_worker())
        except RuntimeError:
            pass

    def _enqueue_retry_message(self, payload: Dict[str, Any], force: bool = False) -> bool:
        """Safely enqueue a message for bounded persistent retry with deduplication & backpressure accounting."""
        self._ensure_retry_worker()
        key = (int(payload.get("group_id") or 0), int(payload.get("message_id") or 0))
        if not force and key != (0, 0) and key in self._retry_queued_keys:
            return True
        try:
            self._ingestion_retry_queue.put_nowait(payload)
            if key != (0, 0):
                self._retry_queued_keys.add(key)
            return True
        except asyncio.QueueFull:
            self.stats["dropped_overflow"] = int(self.stats.get("dropped_overflow", 0)) + 1
            self._needs_db_gap_reconcile = True
            if self.engine and hasattr(self.engine, "sync_metrics"):
                self.engine.sync_metrics["failed_operations"] = int(self.engine.sync_metrics.get("failed_operations", 0)) + 1
            logger.error(f"Ingestion retry queue full (maxsize={self._ingestion_retry_queue.maxsize}); failed to enqueue msg #{payload.get('message_id')} (gap reconciliation scheduled)")
            return False

    async def _ingestion_retry_worker(self):
        while True:
            item = None
            key = (0, 0)
            requeued = False
            try:
                item = await self._ingestion_retry_queue.get()
                key = (int(item.get("group_id") or 0), int(item.get("message_id") or 0))
                retry_count = int(item.get("_retry_count", 0))
                await asyncio.sleep(min(0.25 * (2 ** min(retry_count, 6)), 16.0))
                try:
                    if self.db:
                        if hasattr(self.db, "_ensure_ready"):
                            await self.db._ensure_ready()
                        await self.db.save_intercepted_message(
                            group_id=item["group_id"],
                            group_title=item["group_title"],
                            message_id=item["message_id"],
                            user_id=item["user_id"],
                            full_name=item["full_name"],
                            username=item["username"],
                            text=item["text"],
                            media_type=item.get("media_type", ""),
                            media_path=item.get("media_path", ""),
                            file_name=item.get("file_name", ""),
                            file_size=item.get("file_size", 0),
                            file_hash=item.get("file_hash", ""),
                            date_sent=item.get("date_sent"),
                            event_type=item.get("event_type", "message"),
                            processing_status="recovered",
                            processing_result=item.get("processing_result", "retry_success"),
                            reply_to_msg_id=item.get("reply_to_msg_id"),
                            raw_metadata=item.get("raw_metadata"),
                            origin=item.get("origin", "TELEGRAM_INBOUND"),
                        )
                        if self.engine and hasattr(self.engine, "sync_metrics"):
                            self.engine.sync_metrics["last_message_persisted_at"] = time.time()
                        await self.db.log_ingestion_audit(
                            item.get("event_type", "message"), item["group_id"], item["group_title"],
                            item["message_id"], "recovered", f"Ingested on retry attempt #{retry_count + 1}"
                        )
                        if getattr(self, "_needs_db_gap_reconcile", False) and self.engine and hasattr(self.engine, "reconcile_recent_group_gaps") and hasattr(self.engine, "_track_bg_task"):
                            self._needs_db_gap_reconcile = False
                            self.engine._track_bg_task(self.engine.reconcile_recent_group_gaps(max_groups=12, page_limit=200))
                except Exception as e:
                    if self.engine and hasattr(self.engine, "sync_metrics"):
                        self.engine.sync_metrics["failed_operations"] = int(self.engine.sync_metrics.get("failed_operations", 0)) + 1
                    now_f = time.time()
                    err_txt = f"{type(e).__name__}: {str(e).strip() or 'Database operation timed out'}"
                    if self.engine and hasattr(self.engine, "record_forensic") and (now_f - getattr(self, "_last_db_forensic_at", 0.0)) >= 10.0:
                        self._last_db_forensic_at = now_f
                        self.engine.record_forensic(
                            "DB_WRITE_FAILURE",
                            failure_class="D_DB_PERSISTENCE_FAILURE",
                            exception_class=type(e).__name__,
                            error_message=err_txt,
                            reconnect_result=f"retry_attempt_{retry_count + 1}",
                        )
                    if retry_count + 1 < getattr(self, "_retry_max_attempts", 10):
                        item["_retry_count"] = retry_count + 1
                        try:
                            self._ingestion_retry_queue.put_nowait(item)
                            requeued = True
                        except asyncio.QueueFull:
                            self.stats["dropped_overflow"] = int(self.stats.get("dropped_overflow", 0)) + 1
                            self._needs_db_gap_reconcile = True
                            logger.error(f"Retry requeue overflow for msg #{item.get('message_id')}: {err_txt}")
                    else:
                        self.stats["permanent_db_failures"] = int(self.stats.get("permanent_db_failures", 0)) + 1
                        self._needs_db_gap_reconcile = True
                        logger.error(f"Permanent ingestion failure for msg #{item['message_id']} after {retry_count + 1} attempts: {err_txt}")
                        if self.db:
                            try:
                                await self.db.log_ingestion_audit(
                                    item.get("event_type", "message"), item["group_id"], item["group_title"],
                                    item["message_id"], "failed", f"Failed after {retry_count + 1} retries: {err_txt}"
                                )
                            except Exception:
                                pass
                finally:
                    if not requeued and key != (0, 0):
                        self._retry_queued_keys.discard(key)
                    self._ingestion_retry_queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug(f"Ingestion retry worker error: {e}")
                await asyncio.sleep(1.0)

    def register_callback(self, cb: Callable[[Dict[str, Any]], Any]):
        self.event_callbacks.append(cb)

    def detach_client(self, client: Optional[TelegramClient] = None):
        """Remove registered SentinelShield event handlers cleanly from client."""
        target = client or self.client
        if not target:
            self._handlers_registered = False
            self._active_handlers = []
            return
        try:
            for handler in getattr(self, "_active_handlers", []):
                if isinstance(handler, tuple) and len(handler) == 2:
                    try:
                        target.remove_event_handler(handler[0], handler[1])
                    except TypeError:
                        target.remove_event_handler(handler[0])
                else:
                    target.remove_event_handler(handler)
        except Exception:
            pass
        if target is self.client:
            self._active_handlers = []
            self._handlers_registered = False
        if hasattr(self, "_bound_client_ids"):
            self._bound_client_ids.discard(id(target))

    def attach_client(self, client: TelegramClient):
        """Dynamically rebind SentinelShield event handlers idempotently to an active Telegram client."""
        self._ensure_retry_worker()
        if not client:
            return
        if self.client is client and self._handlers_registered:
            # Verify handlers were not unexpectedly stripped from client (if Telethon inspectable)
            list_fn = getattr(client, "list_event_handlers", None)
            if callable(list_fn):
                try:
                    existing = list_fn()
                    if isinstance(existing, (list, tuple)) and len(existing) == 0 and self._active_handlers:
                        logger.warning("⚠️ SentinelShield handlers were cleared on active client; rebinding.")
                    else:
                        return
                except Exception:
                    return
            else:
                return

        if self.client and self._handlers_registered:
            self.detach_client(self.client)

        self._active_handlers = []
        self.client = client
        self._handlers_registered = False
        self._init_handlers()
        if self._handlers_registered:
            if not hasattr(self, "_bound_client_ids"):
                self._bound_client_ids = set()
            self._bound_client_ids.add(id(client))
            if self.engine and hasattr(self.engine, "record_forensic"):
                self.engine.record_forensic(
                    "HANDLER_REGISTERED",
                    reconnect_result=f"handlers_count_{len(self._active_handlers)}",
                )
        logger.info("🛡️ SentinelShield event handlers successfully bound to active Telegram client.")

    async def emit_sentinel_event(self, event_type: str, data: Dict[str, Any]):
        payload = {"type": event_type, "data": data, "timestamp": time.time()}
        for cb in self.event_callbacks:
            try:
                res = cb(payload)
                if asyncio.iscoroutine(res):
                    await res
            except Exception:
                pass

    def _init_handlers(self):
        if self._handlers_registered:
            return

        def _bind_handler(event_builder, fn):
            @functools.wraps(fn)
            async def _tracked_handler(event):
                metrics_obj = getattr(self.engine, "sync_metrics", None) if self.engine else None
                if isinstance(metrics_obj, dict):
                    now_rx = time.time()
                    metrics_obj["last_telegram_update_at"] = now_rx
                    metrics_obj["last_heartbeat_at"] = now_rx
                return await fn(event)

            wrapped = self.client.on(event_builder)(_tracked_handler)
            self._active_handlers.append((wrapped or _tracked_handler, event_builder))
            return wrapped or _tracked_handler

        async def on_chat_action(event):
            if self.engine and hasattr(self.engine, "mark_telegram_update"):
                self.engine.mark_telegram_update()
            group_id = event.chat_id

            if event.user_joined or event.user_added or event.user_left:
                try:
                    user = await event.get_user()
                    u_name = f"{getattr(user, 'first_name', '')} {getattr(user, 'last_name', '')}".strip() or "User"
                    action_type = "joined" if (event.user_joined or event.user_added) else "left"
                    chat = await event.get_chat()
                    group_title = getattr(chat, 'title', '') or ''
                    await self.emit_sentinel_event("live_chat_action", {
                        "group_id": group_id,
                        "group_title": group_title,
                        "user_id": user.id if user else 0,
                        "action": action_type,
                        "full_name": u_name,
                        "username": getattr(user, 'username', '') if user else '',
                        "date": time.strftime("%H:%M:%S", time.gmtime()),
                        "timestamp": time.time()
                    })
                except Exception:
                    pass

            if group_id not in self.active_groups:
                return

            opts = self.active_groups[group_id]
            if event.user_joined or event.user_added:
                user = await event.get_user()
                if not user:
                    return

                now = time.time()
                self.recent_joins[group_id].append(now)

                # Raid Detection: >5 joins within 4 seconds
                joins_in_window = [t for t in self.recent_joins[group_id] if now - t <= 4.0]
                if len(joins_in_window) >= opts.get("raid_threshold", 5):
                    logger.critical(f"🚨 RAID DETECTED in group {group_id}! Auto-lockdown engaging.")
                    self.stats["raids_deflected"] += 1
                    await self.emit_sentinel_event("raid_detected", {
                        "group_id": group_id, "joins_in_window": len(joins_in_window)
                    })
                    if opts.get("auto_lockdown_on_raid", True):
                        await self.lockdown_group(group_id)

                # Auto-Bouncer: evaluate user profile on join
                if opts.get("auto_ban_scammers", True):
                    profile = ForensicInspector.inspect_user(user)
                    if profile["is_suspicious"] or profile["is_deleted"] or profile["is_fake"]:
                        try:
                            rights = ChatBannedRights(until_date=None, view_messages=True)
                            await self.client(EditBannedRequest(channel=event.chat, participant=user.id, banned_rights=rights))
                            self.stats["spammers_blocked_on_join"] += 1
                            logger.info(f"🛡️ Sentinel auto-banned scammer on join: {user.id} ({profile['full_name']})")
                            await self.emit_sentinel_event("spammer_intercepted", {
                                "group_id": group_id, "user": profile, "reasons": profile["reasons"]
                            })
                        except Exception as e:
                            logger.debug(f"Sentinel bouncer failed: {e}")

        _bind_handler(events.ChatAction, on_chat_action)

        async def on_new_message(event):
            # Non-blocking concurrent pipeline: Telethon update loop returns instantly
            self._spawn_guarded_task(self._process_incoming_message(event))
        _bind_handler(events.NewMessage, on_new_message)

        async def on_message_deleted(event):
            if self.engine and hasattr(self.engine, "mark_telegram_update"):
                self.engine.mark_telegram_update()
            group_id = getattr(event, 'chat_id', None)
            if not group_id:
                peer = getattr(event, 'peer_id', None) or getattr(getattr(event, 'message', None), 'peer_id', None)
                if peer:
                    if hasattr(peer, 'channel_id'):
                        group_id = -1000000000000 - peer.channel_id if peer.channel_id > 0 else peer.channel_id
                    elif hasattr(peer, 'chat_id'):
                        group_id = -peer.chat_id if peer.chat_id > 0 else peer.chat_id
                    elif hasattr(peer, 'user_id'):
                        group_id = peer.user_id
                else:
                    orig_upd = getattr(event, 'original_update', None)
                    chan_id = getattr(orig_upd, 'channel_id', None)
                    if chan_id:
                        group_id = -1000000000000 - chan_id if chan_id > 0 else chan_id
            deleted_ids = list(getattr(event, 'deleted_ids', []) or [])
            if deleted_ids:
                records = []
                if self.db:
                    try:
                        records = await self.db.mark_messages_deleted(group_id, deleted_ids)
                        if records:
                            eff_gid = group_id or (records[0].get("group_id") if records else 0)
                            logger.info(f"👻 Ghost Vault intercepted {len(records)} deleted messages in group {eff_gid}!")
                            await self.emit_sentinel_event("ghost_messages_deleted", {
                                "group_id": eff_gid,
                                "count": len(records),
                                "records": records,
                                "timestamp": time.strftime("%H:%M:%S", time.localtime())
                            })
                            for rec in records:
                                self._spawn_guarded_task(self._check_deleted_siphon(rec))
                        # Record audit for unintercepted deletions (observable but uncaptured before deletion)
                        matched_mids = {r.get("message_id") for r in records} if records else set()
                        for did in deleted_ids:
                            if did not in matched_mids:
                                await self.db.log_ingestion_audit(
                                    "delete", group_id or 0, "", did, "untracked",
                                    "Observable deletion event for unintercepted message"
                                )
                    except Exception as e:
                        logger.debug(f"Ghost Vault delete hook note: {e}")

                eff_del_gid = group_id or (records[0].get("group_id") if records else 0)
                await self.emit_sentinel_event("wiretap_messages_deleted", {
                    "group_id": eff_del_gid or 0,
                    "deleted_ids": deleted_ids,
                    "records": records or [],
                    "timestamp": time.strftime("%H:%M:%S", time.localtime())
                })
        _bind_handler(events.MessageDeleted, on_message_deleted)

        async def on_message_edited(event):
            if self.engine and hasattr(self.engine, "mark_telegram_update"):
                self.engine.mark_telegram_update()
            group_id = getattr(event, 'chat_id', None)
            if not group_id:
                peer = getattr(event, 'peer_id', None) or getattr(getattr(event, 'message', None), 'peer_id', None)
                if peer:
                    if hasattr(peer, 'channel_id'):
                        group_id = -1000000000000 - peer.channel_id if peer.channel_id > 0 else peer.channel_id
                    elif hasattr(peer, 'chat_id'):
                        group_id = -peer.chat_id if peer.chat_id > 0 else peer.chat_id
                    elif hasattr(peer, 'user_id'):
                        group_id = peer.user_id

            msg_raw = getattr(event, 'raw_text', None)
            if msg_raw is None:
                msg_raw = getattr(event, 'text', '') or getattr(getattr(event, 'message', None), 'message', '') or ''
            raw_text = msg_raw if isinstance(msg_raw, str) else str(msg_raw or '')

            if self.db and getattr(event, 'id', None):
                try:
                    record = await self.db.mark_message_edited(group_id, event.id, raw_text)
                    if not record and hasattr(self.db, "upsert_edited_message"):
                        snd = getattr(event, 'sender', None)
                        snd_id = getattr(event, 'sender_id', None) or getattr(snd, 'id', 0) or 0
                        cached_s = self._sender_cache.get(snd_id, {}) if snd_id else {}
                        fn_s = f"{getattr(snd, 'first_name', '') or ''} {getattr(snd, 'last_name', '') or ''}".strip() if snd else ""
                        full_nm = fn_s or cached_s.get("full_name") or (f"User #{snd_id}" if snd_id else "Anonymous")
                        uname = (getattr(snd, 'username', '') if snd else "") or cached_s.get("username") or ""
                        g_title = (getattr(getattr(event, 'chat', None), 'title', '') or '') or self._chat_title_cache.get(group_id or 0, "")
                        record = await self.db.upsert_edited_message(
                            group_id=group_id or 0,
                            group_title=g_title,
                            message_id=event.id,
                            user_id=snd_id,
                            full_name=full_nm,
                            username=uname,
                            new_text=raw_text,
                            date_sent=getattr(event, 'date', None),
                        )
                    if record:
                        eff_gid = group_id or record.get("group_id", 0)
                        logger.info(f"👻 Ghost Vault intercepted edited message #{event.id} in group {eff_gid}!")
                        await self.emit_sentinel_event("ghost_message_edited", {
                            "group_id": eff_gid,
                            "record": record,
                            "timestamp": time.strftime("%H:%M:%S", time.localtime())
                        })
                    else:
                        await self.db.log_ingestion_audit(
                            "edit", group_id or 0, "", event.id, "untracked",
                            "Edit observable on unintercepted message"
                        )
                except Exception as e:
                    logger.debug(f"Ghost Vault edit hook note: {e}")
        _bind_handler(events.MessageEdited, on_message_edited)

        async def on_message_reactions_updated(update):
            """Real-time reaction telemetry dispatched to live wiretap HUD."""
            try:
                if self.engine and hasattr(self.engine, "mark_telegram_update"):
                    self.engine.mark_telegram_update()
                peer = getattr(update, 'peer', None)
                msg_id = getattr(update, 'msg_id', 0)
                reactions_obj = getattr(update, 'reactions', None)
                if not peer or not msg_id:
                    return

                group_id = 0
                if hasattr(peer, 'channel_id'):
                    group_id = -1000000000000 - peer.channel_id if peer.channel_id > 0 else peer.channel_id
                elif hasattr(peer, 'chat_id'):
                    group_id = -peer.chat_id
                elif hasattr(peer, 'user_id'):
                    group_id = peer.user_id

                rx_info = extract_reactions_from_obj(reactions_obj)
                await self.emit_sentinel_event("message_reactions_updated", {
                    "group_id": group_id,
                    "message_id": msg_id,
                    "reactions": rx_info.get("reactions", []),
                    "recent_reactors": rx_info.get("recent_reactors", []),
                    "timestamp": time.strftime("%H:%M:%S", time.localtime())
                })
            except Exception as e:
                logger.debug(f"Reaction update hook notice: {e}")
        _bind_handler(events.Raw(types.UpdateMessageReactions), on_message_reactions_updated)

        # ═══════════════════════════════════════════════════════════════
        #   PLAN I: TELEGRAM COMPANION CONTROLLER FOR MASTER OWNER
        # ═══════════════════════════════════════════════════════════════
        async def on_private_dm_companion(event):
            """Plan I: Non-Admin Remote Control in Telegram DM for Master Owner."""
            # Fast check: Process private DMs only (positive chat_id, is_private, or PeerUser)
            is_dm = bool(
                getattr(event, 'is_private', False) or
                (getattr(event, 'chat_id', None) is not None and event.chat_id > 0) or
                isinstance(getattr(event, 'peer_id', None), types.PeerUser) or
                isinstance(getattr(getattr(event, 'message', None), 'peer_id', None), types.PeerUser)
            )
            if not is_dm:
                return

            raw_text = (event.raw_text or "").strip()
            if not raw_text.startswith('/'):
                return

            owner_id = Config.get_owner_telegram_id()  # 8312795263
            owner_user = Config.get_owner_username()

            async def reply_safe(text: str):
                try:
                    await event.reply(text, parse_mode='html')
                except Exception as ex_rep:
                    logger.warning(f"event.reply failed ({ex_rep}), falling back to direct send_message")
                    target = event.chat_id or event.sender_id or owner_id or owner_user
                    try:
                        await self.client.send_message(target, text, parse_mode='html')
                    except Exception as ex_send:
                        logger.error(f"Failed to send companion reply to {target}: {ex_send}")

            try:
                sender_id = event.sender_id or event.chat_id

                is_owner = False
                # Check 1: Cryptographic MTProto sender/chat ID match for Master Owner
                if sender_id and sender_id == owner_id:
                    is_owner = True
                elif event.chat_id and event.chat_id == owner_id:
                    is_owner = True

                # Check 2: Check self-chat or Saved Messages ('me')
                if not is_owner:
                    try:
                        me = await self.client.get_me()
                        me_id = getattr(me, 'id', None)
                        if me_id and (sender_id == me_id or event.chat_id == me_id):
                            is_owner = True
                    except Exception:
                        pass

                # Check 3: Check username
                sender_username = ""
                if not is_owner:
                    try:
                        sender = await event.get_sender()
                        if sender:
                            sender_username = (getattr(sender, 'username', '') or '').strip().lstrip('@').lower()
                            if sender_username == owner_user:
                                is_owner = True
                    except Exception as ex_ent:
                        logger.debug(f"Could not resolve sender entity: {ex_ent}")

                # Strict Owner Gatekeeper
                if not is_owner:
                    logger.warning(f"Unauthorized DM command from sender_id={sender_id}, username={sender_username}: {raw_text}")
                    await reply_safe(
                        "⛔ <b>SUPERBAN OS // ACCESS DENIED</b>\n"
                        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        "This companion terminal is restricted strictly to <b>Master Owner</b>."
                    )
                    return

                parts = raw_text.split()
                cmd = parts[0].lower().split('@')[0]

                if cmd in ['/start', '/help']:
                    help_msg = (
                        "👑 <b>SUPERBAN OS // COMPANION COMMAND CENTER</b>\n"
                        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        "Welcome, Master Owner. You have full non-admin remote control:\n\n"
                        "• 📊 <code>/status</code> — Live War Room telemetry, monitored groups & stats\n"
                        "• 🔑 <code>/assign &lt;@user&gt; &lt;4-digit-code&gt;</code> — Grant new operator clearance\n"
                        "• 🚫 <code>/revoke &lt;@user&gt;</code> — Terminate operator clearance instantly\n"
                        "• 👥 <code>/operators</code> — List active operator credentials & roles\n"
                        "• 📡 <code>/radar</code> — Latest high-yield crypto alpha & drainer alerts\n"
                        "• 👻 <code>/ghost</code> — Intercepted deleted messages vault overview\n"
                        "• 🎙️ <code>/vc</code> — Live voice chat tracking & talker telemetry\n"
                        "• 🚨 <code>/report &lt;group_id&gt; &lt;msg_id&gt; [reason]</code> — 1-Click MTProto report to TG T&S\n"
                        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        "🔒 <i>Zero group admin privileges required. Operating with supreme MTProto capabilities.</i>"
                    )
                    await reply_safe(help_msg)

                elif cmd == '/status':
                    active_grp_count = len(self.active_groups)
                    total_intercepted = 0
                    total_ghosts = 0
                    operator_count = 0
                    if self.db:
                        try:
                            if hasattr(self.db, "get_sentinel_db_counts"):
                                total_intercepted, total_ghosts, operator_count = await self.db.get_sentinel_db_counts()
                            elif hasattr(self.db, "_ro_fetchone"):
                                r1 = await self.db._ro_fetchone("SELECT COUNT(*) FROM intercepted_messages")
                                r2 = await self.db._ro_fetchone("SELECT COUNT(*) FROM intercepted_messages WHERE is_deleted = 1")
                                r3 = await self.db._ro_fetchone("SELECT COUNT(*) FROM operator_clearances WHERE status = 'active'")
                                total_intercepted = int(r1[0] or 0) if r1 else 0
                                total_ghosts = int(r2[0] or 0) if r2 else 0
                                operator_count = int(r3[0] or 0) if r3 else 0
                            elif hasattr(self.db, "cursor") and self.db.cursor is not None:
                                async with self.db.lock:
                                    self.db.cursor.execute("SELECT COUNT(*) FROM intercepted_messages")
                                    total_intercepted = self.db.cursor.fetchone()[0]
                                    self.db.cursor.execute("SELECT COUNT(*) FROM intercepted_messages WHERE is_deleted = 1")
                                    total_ghosts = self.db.cursor.fetchone()[0]
                                    self.db.cursor.execute("SELECT COUNT(*) FROM operator_clearances WHERE status = 'active'")
                                    operator_count = self.db.cursor.fetchone()[0]
                        except Exception as dbe:
                            logger.warning(f"Status DB query note: {dbe}")
                    
                    status_msg = (
                        "⚡ <b>SUPERBAN OS // TACTICAL STATUS REPORT</b>\n"
                        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        f"👑 <b>Master Owner:</b> @{owner_user} [Clearance Active]\n"
                        f"🛡️ <b>Monitored Groups:</b> <code>{active_grp_count}</code> groups active\n"
                        f"📡 <b>Wiretapped Interceptions:</b> <code>{total_intercepted}</code> messages\n"
                        f"👻 <b>Ghost Vault Recoveries:</b> <code>{total_ghosts}</code> deleted items\n"
                        f"🎖️ <b>Active Clearances:</b> <code>{operator_count}</code> authorized operators\n"
                        f"⏱️ <b>System Uptime:</b> Operational & Healthy\n"
                        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        "✅ <i>All 5 Non-Admin Superpowers Active & Defending.</i>"
                    )
                    await reply_safe(status_msg)

                elif cmd == '/assign':
                    if len(parts) < 3:
                        await reply_safe(
                            "⚠️ <b>Usage:</b> <code>/assign &lt;@username&gt; &lt;4-digit-code&gt;</code>\n"
                            "<i>Example: /assign @shadow_agent 4812</i>"
                        )
                        return
                    target_user = parts[1].strip().lstrip('@').lower()
                    target_pin = parts[2].strip()
                    if not target_pin.isdigit() or len(target_pin) != 4:
                        await reply_safe("❌ Error: Assigned code must be exactly 4 digits (e.g. <code>4812</code>).")
                        return
                    
                    pin_hash = Config.hash_pin(target_pin)
                    if self.db:
                        await self.db.save_operator_clearance(target_user, pin_hash, role='operator', assigned_by='owner')
                    if hasattr(self, 'engine') and self.engine:
                        await self.engine.notify_owner_clearance_issued(target_user, target_pin, role='operator')
                        try:
                            await self.engine.send_telegram_dm(
                                target_user,
                                f"🛡️ <b>SUPERBAN OS CLEARANCE GRANTED</b>\n"
                                f"Master Owner has authorized your username @{target_user} with 4-digit code: <code>{target_pin}</code>."
                            )
                        except Exception:
                            pass
                    
                    await reply_safe(
                        f"✅ <b>CLEARANCE GRANTED BY MASTER OWNER</b>\n"
                        f"━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        f"👤 <b>Operator:</b> @{target_user}\n"
                        f"🔑 <b>Assigned PIN:</b> <code>{target_pin}</code>\n"
                        f"🎖️ <b>Role:</b> OPERATOR (Active)\n"
                        f"━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        f"<i>Credentials dispatched to operator and backed up in Saved Messages.</i>"
                    )

                elif cmd == '/revoke':
                    if len(parts) < 2:
                        await reply_safe("⚠️ <b>Usage:</b> <code>/revoke &lt;@username&gt;</code>")
                        return
                    target_user = parts[1].strip().lstrip('@').lower()
                    if target_user == Config.get_owner_username() or target_user == 'owner':
                        await reply_safe("❌ Cannot revoke Master Owner.")
                        return
                    
                    revoked = False
                    if self.db:
                        revoked = await self.db.revoke_operator_clearance(target_user)
                        if hasattr(self.db, 'delete_web_sessions_for_user'):
                            await self.db.delete_web_sessions_for_user(target_user)
                    if hasattr(self, 'engine') and self.engine:
                        await self.engine.notify_owner_clearance_revoked(target_user)
                    
                    try:
                        from web.app import OPERATOR_SESSIONS
                        tokens_to_kill = [t for t, d in OPERATOR_SESSIONS.items() if d.get('username') == target_user]
                        for t in tokens_to_kill:
                            OPERATOR_SESSIONS.pop(t, None)
                    except Exception:
                        pass

                    if revoked:
                        await reply_safe(f"🚫 <b>REVOKED:</b> Operator @{target_user} clearance terminated and active sessions killed.")
                    else:
                        await reply_safe(f"⚠️ Operator @{target_user} not found or already revoked.")

                elif cmd == '/operators':
                    ops = []
                    if self.db:
                        ops = await self.db.list_operator_clearances()
                    if not ops:
                        await reply_safe("ℹ️ No operators registered.")
                        return
                    
                    lines_out = ["🎖️ <b>SUPERBAN OS // AUTHORIZED OPERATORS</b>", "━━━━━━━━━━━━━━━━━━━━━━━━━━"]
                    for o in ops:
                        status_emoji = "🟢" if o.get('status') == 'active' else "🔴"
                        role_badge = "👑 OWNER" if o.get('role') == 'owner' else "🛡️ OPERATOR"
                        lines_out.append(f"{status_emoji} <b>@{o.get('username')}</b> — {role_badge} [{o.get('status').upper()}]")
                    lines_out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━")
                    await reply_safe("\n".join(lines_out))

                elif cmd == '/radar':
                    recent_entities = []
                    if self.db:
                        try:
                            if hasattr(self.db, "get_recent_entities_summary"):
                                recent_entities = await self.db.get_recent_entities_summary(limit=6)
                            elif hasattr(self.db, "_ro_fetchall"):
                                recent_entities = await self.db._ro_fetchall(
                                    "SELECT entity_type, entity_value, group_title FROM extracted_entities ORDER BY id DESC LIMIT 6"
                                )
                            elif hasattr(self.db, "cursor") and self.db.cursor is not None:
                                async with self.db.lock:
                                    self.db.cursor.execute(
                                        "SELECT entity_type, entity_value, group_title FROM extracted_entities ORDER BY id DESC LIMIT 6"
                                    )
                                    recent_entities = self.db.cursor.fetchall()
                        except Exception:
                            pass
                    
                    lines_out = ["📡 <b>SUPERBAN OS // ALPHA & THREAT RADAR</b>", "━━━━━━━━━━━━━━━━━━━━━━━━━━"]
                    if recent_entities:
                        for r in recent_entities:
                            lines_out.append(f"• <code>[{r[0]}]</code> <b>{r[1]}</b> ({r[2] or 'Global'})")
                    else:
                        lines_out.append("<i>No high-frequency alpha markers recorded in recent window.</i>")
                    lines_out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━")
                    await reply_safe("\n".join(lines_out))

                elif cmd == '/ghost':
                    ghosts = []
                    if self.db:
                        ghosts = await self.db.get_ghost_messages(filter_mode='deleted', limit=3)
                    
                    lines_out = [
                        "👻 <b>SUPERBAN OS // GHOST VAULT INTERCEPTIONS</b>",
                        "━━━━━━━━━━━━━━━━━━━━━━━━━━"
                    ]
                    if ghosts:
                        for g in ghosts:
                            lines_out.append(f"• <b>{g.get('full_name')}</b> (@{g.get('username') or 'anon'}) in <i>{g.get('group_title')}</i>:")
                            text_preview = (g.get('text') or '[Media/Empty]')[:80]
                            lines_out.append(f"  <blockquote>{text_preview}</blockquote>")
                    else:
                        lines_out.append("<i>Zero deleted messages recovered yet. Standing by.</i>")
                    lines_out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━")
                    await reply_safe("\n".join(lines_out))

                elif cmd == '/vc':
                    vc_info = getattr(self.engine, 'active_vc_session', None) if hasattr(self, 'engine') and self.engine else None
                    if vc_info:
                        msg = (
                            "🎙️ <b>VOICE CHAMBER APEX ACTIVE</b>\n"
                            "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                            f"👥 <b>Group ID:</b> <code>{vc_info.get('group_id')}</code>\n"
                            f"🔊 <b>Status:</b> Listening & WebRTC Streaming\n"
                            f"🎤 <b>Live Audio Buffer:</b> /tmp/vc_stream_{vc_info.get('clean_group_id', 'live')}.mp3"
                        )
                    else:
                        msg = "🎙️ <b>VOICE CHAMBER:</b> No active voice call currently joined. Standing by."
                    await reply_safe(msg)

                elif cmd == '/report':
                    if len(parts) < 3:
                        await reply_safe("⚠️ <b>Usage:</b> <code>/report &lt;group_id&gt; &lt;msg_id&gt; [reason]</code>")
                        return
                    try:
                        rep_gid = int(parts[1])
                        rep_mid = int(parts[2])
                        rep_reason = parts[3] if len(parts) > 3 else "spam"
                        if hasattr(self, 'engine') and self.engine:
                            res = await self.engine.report_threat_to_telegram(rep_gid, rep_mid, reason=rep_reason)
                            if res.get("success"):
                                await reply_safe(f"🚨 <b>MTProto Report Dispatched:</b> Msg #{rep_mid} in {rep_gid} reported to Telegram Trust & Safety as <code>{rep_reason}</code>.")
                            else:
                                await reply_safe(f"❌ Failed to report: {res.get('error')}")
                    except Exception as ex:
                        await reply_safe(f"❌ Syntax Error: {ex}")

            except Exception as ex_err:
                logger.error(f"Companion controller error: {ex_err}", exc_info=True)
                try:
                    await reply_safe(f"⚠️ <b>Execution Error:</b> {html.escape(str(ex_err))}")
                except Exception:
                    pass

        _bind_handler(events.NewMessage, on_private_dm_companion)
        self._handlers_registered = True

    async def _bg_enrich_message(self, event, group_id: int, sender_id: Optional[int], message_id: int):
        """Asynchronously resolve sender and chat entities in background without blocking real-time wiretap."""
        try:
            updated_sender = False
            full_name = None
            username = None
            if sender_id and sender_id not in self._sender_cache:
                try:
                    s = await asyncio.wait_for(event.get_sender(), timeout=0.8)
                    if s:
                        fn = f"{getattr(s, 'first_name', '') or ''} {getattr(s, 'last_name', '') or ''}".strip() or getattr(s, 'title', '') or 'User'
                        un = getattr(s, 'username', '') or ''
                        is_b = bool(getattr(s, 'bot', False))
                        is_p = bool(getattr(s, 'premium', False))
                        is_v = bool(getattr(s, 'verified', False))
                        self._sender_cache[sender_id] = {
                            "full_name": fn,
                            "username": un,
                            "is_bot": is_b,
                            "is_premium": is_p,
                            "is_verified": is_v
                        }
                        self._trim_cache(self._sender_cache, getattr(self, "_sender_cache_cap", 1200), 150)
                        full_name = fn
                        username = un
                        updated_sender = True
                except Exception:
                    pass

            if group_id and group_id not in self._chat_title_cache:
                try:
                    c = await asyncio.wait_for(event.get_chat(), timeout=0.8)
                    if c and getattr(c, 'title', None):
                        self._chat_title_cache[group_id] = c.title
                        self._trim_cache(self._chat_title_cache, 400, 50)
                except Exception:
                    pass

            if updated_sender and full_name:
                await self.emit_sentinel_event("message_sender_resolved", {
                    "group_id": group_id,
                    "message_id": message_id,
                    "user_id": sender_id,
                    "full_name": full_name,
                    "username": username
                })
        except Exception:
            pass

    async def _process_incoming_message(self, event):
        try:
            if self.engine and hasattr(self.engine, "sync_metrics"):
                now_proc = time.time()
                self.engine.sync_metrics["last_processing_started_at"] = now_proc
                if not self.engine.sync_metrics.get("last_telegram_update_at"):
                    self.engine.sync_metrics["last_telegram_update_at"] = now_proc
            group_id = getattr(event, 'chat_id', None)
            if group_id is None:
                peer = getattr(event, 'peer_id', None) or getattr(getattr(event, 'message', None), 'peer_id', None)
                if peer:
                    if hasattr(peer, 'channel_id'):
                        group_id = -1000000000000 - peer.channel_id if peer.channel_id > 0 else peer.channel_id
                    elif hasattr(peer, 'chat_id'):
                        group_id = -peer.chat_id if peer.chat_id > 0 else peer.chat_id
                    elif hasattr(peer, 'user_id'):
                        group_id = peer.user_id
            group_id = group_id or 0

            # Buffer analytics heatmap increments (flushed in batch every ~3s instead of 1 transaction per message)
            now_dt = time.localtime()
            if self.db and group_id:
                self._buffer_activity(group_id, now_dt.tm_hour, now_dt.tm_wday)

            sender = getattr(event, 'sender', None)
            raw_sid = getattr(event, 'sender_id', None)
            sender_id = raw_sid if isinstance(raw_sid, int) else (getattr(sender, 'id', None) if isinstance(getattr(sender, 'id', None), int) else None)

            # Retrieve userbot ID for stealth self-masking (in-memory lookup, 0ms)
            my_id = None
            if self.engine and hasattr(self.engine, '_me_id') and isinstance(self.engine._me_id, int):
                my_id = self.engine._me_id
            elif hasattr(self, '_me_id') and isinstance(self._me_id, int):
                my_id = self._me_id

            is_self = bool(
                getattr(event, 'out', None) is True or
                getattr(getattr(event, 'message', None), 'out', None) is True or
                (isinstance(my_id, int) and isinstance(sender_id, int) and my_id > 0 and sender_id == my_id)
            )

            # Instant group title resolution from memory cache or event (0ms)
            group_title = ""
            chat = getattr(event, 'chat', None)
            if chat and getattr(chat, 'title', None):
                group_title = chat.title
                self._chat_title_cache[group_id] = group_title
            elif group_id in self._chat_title_cache:
                group_title = self._chat_title_cache[group_id]
            elif self.engine and hasattr(self.engine, '_dialogs_cache') and self.engine._dialogs_cache:
                for d in self.engine._dialogs_cache:
                    if d.get("id") == group_id:
                        group_title = d.get("title", "")
                        self._chat_title_cache[group_id] = group_title
                        break
            if not group_title and group_id:
                group_title = f"Entity #{group_id}"

            # Instant reply resolution from memory ring-buffer or quote header (0ms)
            reply_info = None
            is_reply = bool(getattr(event, 'is_reply', False))
            raw_reply_id = getattr(event, 'reply_to_msg_id', None) if is_reply else None
            reply_to_id = raw_reply_id if (isinstance(raw_reply_id, int) and not isinstance(raw_reply_id, bool)) else None
            if is_reply and reply_to_id:
                if reply_to_id in self._recent_msg_cache:
                    c_msg = self._recent_msg_cache[reply_to_id]
                    reply_info = {
                        "reply_to_msg_id": reply_to_id,
                        "reply_to_sender": c_msg.get("sender", "User"),
                        "reply_to_text": c_msg.get("text", ""),
                        "reply_to_media_type": c_msg.get("media_type")
                    }
                else:
                    reply_hdr = getattr(event, 'reply_to', None) or getattr(getattr(event, 'message', None), 'reply_to', None)
                    quote_text = getattr(reply_hdr, 'quote_text', None)
                    if quote_text:
                        reply_info = {
                            "reply_to_msg_id": reply_to_id,
                            "reply_to_sender": "Replied Message",
                            "reply_to_text": quote_text,
                            "reply_to_media_type": None
                        }
                    else:
                        reply_info = {
                            "reply_to_msg_id": reply_to_id,
                            "reply_to_sender": "Replied Message",
                            "reply_to_text": f"Message #{reply_to_id}",
                            "reply_to_media_type": None
                        }

            # Fast reputation resolution from memory cache (0ms)
            now_ts = time.time()
            effective_uid = sender_id or 0
            cache_key = (group_id, effective_uid)
            member_rep = None
            if cache_key in self._member_rep_cache:
                c_time, c_data = self._member_rep_cache[cache_key]
                if now_ts - c_time < 300:
                    member_rep = c_data

            first_name = ""
            last_name = ""
            username = ""
            full_name = "Anonymous"
            is_bot = False
            is_premium = False
            is_verified = False

            if sender:
                first_name = getattr(sender, 'first_name', '') or ''
                last_name = getattr(sender, 'last_name', '') or ''
                first_name_str = first_name if isinstance(first_name, str) else ''
                last_name_str = last_name if isinstance(last_name, str) else ''
                full_name = f"{first_name_str} {last_name_str}".strip() or (getattr(sender, 'title', '') if isinstance(getattr(sender, 'title', None), str) else '') or "User"
                u_val = getattr(sender, 'username', '')
                username = u_val if isinstance(u_val, str) else ''
                is_bot = bool(getattr(sender, 'bot', False))
                is_premium = bool(getattr(sender, 'premium', False))
                is_verified = bool(getattr(sender, 'verified', False))
                if sender_id:
                    self._sender_cache[sender_id] = {
                        "full_name": full_name,
                        "username": username,
                        "is_bot": is_bot,
                        "is_premium": is_premium,
                        "is_verified": is_verified
                    }
                    self._trim_cache(self._sender_cache, getattr(self, "_sender_cache_cap", 1200), 150)
            elif sender_id and sender_id in self._sender_cache:
                c = self._sender_cache[sender_id]
                sender = c.get("sender")
                full_name = c["full_name"]
                username = c["username"]
                is_bot = c["is_bot"]
                is_premium = c["is_premium"]
                is_verified = c["is_verified"]
            elif sender_id:
                full_name = f"User #{sender_id}"

            if is_self:
                full_name = "🛡️ [STEALTH SENSOR]"
                username = "PROTECTED"

            text = event.raw_text or ""
            is_threat = False
            threat_type = "NORMAL"
            trigger_reason = ""
            confidence = 0

            # Pre-evaluate threat categories synchronously (< 0.05ms)
            if ZERO_DAY_REGEX.search(text):
                is_threat = True
                threat_type = "ZERO_DAY_PHISH"
                trigger_reason = "Homoglyph / Obfuscated shortlink phishing detected"
                confidence = 98
            elif CRYPTO_SCAM_REGEX.search(text):
                is_threat = True
                threat_type = "CRYPTO_DRAINER"
                trigger_reason = "Airdrop / Wallet drainer signature matched"
                confidence = 95
            elif SPAM_LINK_REGEX.search(text):
                is_threat = True
                threat_type = "UNAUTHORIZED_INVITE"
                trigger_reason = "Unauthorized channel invite / external link"
                confidence = 92

            # Extract rich media metadata instantaneously without blocking live wiretap delivery
            media_info = extract_media_info(getattr(event, 'message', None) or event, group_id=group_id)
            display_text = text or media_info.get("fallback_text", "")
            file_name = media_info.get("file_name", "")
            reactions_info = extract_reactions_info(getattr(event, 'message', None) or event)
            user_profile = ForensicInspector.inspect_user(sender, member_stats=member_rep)

            msg_dt = getattr(event, 'date', None) or getattr(getattr(event, 'message', None), 'date', None)
            msg_ts = msg_dt.timestamp() if msg_dt else time.time()
            msg_date_str = msg_dt.strftime("%H:%M:%S") if msg_dt else time.strftime("%H:%M:%S", time.gmtime())

            msg_id = getattr(event, 'id', 0) or getattr(getattr(event, 'message', None), 'id', 0)

            # Cache lightweight quote preview (capped text length) in bounded ring buffer
            self._recent_msg_cache[msg_id] = {
                "sender": full_name,
                "text": (display_text or "")[:240],
                "media_type": media_info.get("media_type")
            }
            _msg_cap = getattr(self, "_recent_msg_cache_cap", 1200)
            if len(self._recent_msg_cache) > _msg_cap:
                old_keys = list(self._recent_msg_cache.keys())[:max(100, len(self._recent_msg_cache) - _msg_cap + 100)]
                for k in old_keys:
                    self._recent_msg_cache.pop(k, None)

            if self.engine and hasattr(self.engine, "mark_telegram_update"):
                self.engine.mark_telegram_update(msg_ts)

            is_outbound = bool(
                is_self or
                (self.engine and hasattr(self.engine, "is_recorded_outbound") and self.engine.is_recorded_outbound(group_id, msg_id))
            )
            msg_origin = "WEBSITE_OUTBOUND" if is_outbound else "TELEGRAM_INBOUND"
            resolved_media_type = media_info.get("media_type") or ("media" if getattr(event, "media", None) else "text")
            resolved_event_type = "threat" if is_threat else ("service" if getattr(event, 'action', None) else "message")
            raw_meta = {
                "media_emoji": media_info.get("media_emoji"),
                "is_threat": is_threat,
                "threat_type": threat_type,
                "origin": msg_origin,
            }

            # Durable Persist-Before-Broadcast (bounded wait to prevent DB contention from blocking live feed)
            persisted_before_emit = False
            if self.db:
                try:
                    await asyncio.wait_for(
                        self.db.save_intercepted_message(
                            group_id=group_id,
                            group_title=group_title,
                            message_id=msg_id,
                            user_id=sender_id or 0,
                            full_name=full_name,
                            username=username,
                            text=display_text,
                            media_type=resolved_media_type,
                            media_path="",
                            file_name=file_name,
                            file_size=0,
                            file_hash="",
                            date_sent=getattr(event, 'date', None),
                            event_type=resolved_event_type,
                            processing_status="completed",
                            processing_result=threat_type if is_threat else "ok",
                            reply_to_msg_id=reply_to_id,
                            raw_metadata=raw_meta,
                            origin=msg_origin,
                        ),
                        timeout=1.5,
                    )
                    persisted_before_emit = True
                    if self.engine and hasattr(self.engine, "sync_metrics"):
                        self.engine.sync_metrics["last_message_persisted_at"] = time.time()
                except Exception as pre_err:
                    err_txt = f"{type(pre_err).__name__}: {str(pre_err).strip() or 'Database write timed out'}"
                    logger.warning(f"Fast pre-broadcast DB save deferred for #{msg_id} ({type(pre_err).__name__}); queueing durable retry")
                    now_f = time.time()
                    if self.engine and hasattr(self.engine, "record_forensic") and (now_f - getattr(self, "_last_db_forensic_at", 0.0)) >= 10.0:
                        self._last_db_forensic_at = now_f
                        self.engine.record_forensic(
                            "DB_WRITE_FAILURE",
                            failure_class="D_DB_PERSISTENCE_FAILURE",
                            exception_class=type(pre_err).__name__,
                            error_message=err_txt,
                            reconnect_result="queued_for_retry",
                        )
                    self._enqueue_retry_message({
                        "group_id": group_id,
                        "group_title": group_title,
                        "message_id": msg_id,
                        "user_id": sender_id or 0,
                        "full_name": full_name,
                        "username": username,
                        "text": display_text,
                        "media_type": resolved_media_type,
                        "file_name": file_name,
                        "date_sent": getattr(event, 'date', None),
                        "event_type": resolved_event_type,
                        "processing_result": threat_type if is_threat else "ok",
                        "reply_to_msg_id": reply_to_id,
                        "raw_metadata": raw_meta,
                        "origin": msg_origin,
                    })

            # ⚡ PERSISTED LIVE BROADCAST: Emit message to wiretap stream!
            await self.emit_sentinel_event("live_chat_message", {
                "message_id": msg_id,
                "group_id": group_id,
                "group_title": group_title,
                "user_id": effective_uid,
                "is_self": is_self,
                "origin": msg_origin,
                "persisted": persisted_before_emit,
                "captured_at": time.time(),
                "full_name": full_name,
                "username": username,
                "text": display_text,
                "raw_text": text,
                "date": msg_date_str,
                "timestamp": msg_ts,
                "is_threat": is_threat,
                "threat_type": threat_type,
                "confidence": confidence,
                "reason": trigger_reason,
                "message_count": 0 if is_self else (member_rep.get("message_count", 1) if member_rep else 1),
                "trust_score": 100 if is_self else user_profile.get("trust_score", 70),
                "trust_level": "IMMUNE SENSOR" if is_self else ("BOT / SERVICE" if is_bot else user_profile.get("trust_level", "NEUTRAL CITIZEN")),
                "trust_color": "#10b981" if is_self else user_profile.get("trust_color", "#38bdf8"),
                "vintage": user_profile.get("vintage", ""),
                "is_premium": is_premium,
                "is_verified": is_verified,
                "has_media": media_info["has_media"],
                "media_type": media_info["media_type"],
                "media_emoji": media_info["media_emoji"],
                "mime_type": media_info.get("mime_type", ""),
                "is_video": media_info.get("is_video", False),
                "file_name": file_name or media_info["file_name"],
                "media_url": media_info["media_url"],
                "duration": media_info.get("duration", 0),
                "waveform": media_info.get("waveform", []),
                "is_reply": bool(reply_info),
                "reply_to_msg_id": reply_info["reply_to_msg_id"] if reply_info else None,
                "reply_to_sender": reply_info["reply_to_sender"] if reply_info else None,
                "reply_to_text": reply_info["reply_to_text"] if reply_info else None,
                "reply_to_media_type": reply_info["reply_to_media_type"] if reply_info else None,
                "reactions": reactions_info.get("reactions", []),
                "recent_reactors": reactions_info.get("recent_reactors", [])
            })

            # Background async enrichment: If sender or title needs resolution, resolve in background
            if (not sender and sender_id and sender_id not in self._sender_cache) or not group_title:
                self._spawn_guarded_task(self._bg_enrich_message(event, group_id, sender_id, msg_id))
            self._trim_cache(self._chat_title_cache, getattr(self, "_chat_title_cache_cap", 400), 50)
            self._trim_cache(self._member_rep_cache, getattr(self, "_member_rep_cache_cap", 2000), 250)

            # Ghost Media Vault preservation runs asynchronously without delaying DB row or live WS
            async def _bg_save_media_vault(ev, gid, gtitle, snd_id, fname, dtext, minfo, already_persisted):
                m_path = ""
                f_size = 0
                f_hash = ""
                raw_gid = str(abs(int(gid))) if gid else ""
                bare_gid = raw_gid.replace("100", "", 1) if raw_gid.startswith("100") and len(raw_gid) > 5 else raw_gid
                task_key = f"{bare_gid}_{ev.id}"

                if ev.media:
                    try:
                        f_sz = getattr(getattr(ev, 'file', None), 'size', 0) or 0
                        if f_sz <= 25 * 1024 * 1024:
                            vdir = Path(__file__).resolve().parent.parent / "media_vault"
                            vdir.mkdir(parents=True, exist_ok=True)
                            ext = getattr(getattr(ev, 'file', None), 'ext', '') or '.bin'
                            clean_ext = ext if ext.startswith('.') else f".{ext}"
                            is_sticker = minfo.get("media_type") == "sticker" or getattr(ev, 'sticker', None)
                            is_tgs = is_sticker and (clean_ext == '.tgs' or 'tgsticker' in (minfo.get("mime_type") or ''))

                            # For stickers and animated media, proactively pre-fetch high-res thumbnail first
                            t_fn = vdir / f"thumb_{bare_gid}_{ev.id}.jpg"
                            if (is_sticker or minfo.get("media_type") in ("gif", "video", "video_note")) and not t_fn.exists():
                                tmp_tfn = vdir / f"thumb_{bare_gid}_{ev.id}_{secrets.token_hex(4)}.tmp"
                                try:
                                    t_dl = await ev.download_media(file=str(tmp_tfn), thumb=-1)
                                    if not t_dl:
                                        t_dl = await ev.download_media(file=str(tmp_tfn), thumb=0)
                                    if not t_dl and getattr(getattr(ev, 'media', None), 'document', None):
                                        doc = ev.media.document
                                        if getattr(doc, 'thumbs', None) and len(doc.thumbs) > 0:
                                            for th in reversed(doc.thumbs):
                                                try:
                                                    t_dl = await ev.client.download_media(th, file=str(tmp_tfn))
                                                    if t_dl:
                                                        break
                                                except Exception:
                                                    pass
                                    if t_dl and Path(t_dl).exists() and Path(t_dl).stat().st_size > 0:
                                        os.replace(t_dl, t_fn)
                                        if is_tgs:
                                            p_jpg = vdir / f"preview_{bare_gid}_{ev.id}.jpg"
                                            if not p_jpg.exists():
                                                try:
                                                    import shutil
                                                    shutil.copy2(t_fn, p_jpg)
                                                except Exception:
                                                    pass
                                    elif Path(tmp_tfn).exists():
                                        tmp_tfn.unlink(missing_ok=True)
                                except Exception:
                                    if Path(tmp_tfn).exists():
                                        tmp_tfn.unlink(missing_ok=True)

                            # Atomic download to avoid serving partial files to concurrent web requests
                            fn = f"preview_{bare_gid}_{ev.id}{clean_ext}"
                            tf = vdir / fn
                            tmp_tf = vdir / f"preview_{bare_gid}_{ev.id}_{secrets.token_hex(4)}.tmp"
                            dl = await ev.download_media(file=str(tmp_tf))
                            if dl and Path(dl).exists() and Path(dl).stat().st_size > 0:
                                os.replace(dl, tf)
                                dl = str(tf)
                                m_path = str(dl)
                                f_size = Path(dl).stat().st_size
                                hasher = hashlib.sha256()
                                with open(dl, "rb") as mf:
                                    while chunk := mf.read(65536):
                                        hasher.update(chunk)
                                f_hash = hasher.hexdigest()

                                # Also save ghost_ for anti-delete vault consistency
                                g_fn = vdir / f"ghost_{bare_gid}_{ev.id}{clean_ext}"
                                if not g_fn.exists():
                                    try:
                                        import shutil
                                        shutil.copy2(dl, g_fn)
                                    except Exception:
                                        pass

                                # Background transcode voice note / audio to browser-compatible MP3
                                if (minfo.get("media_type") in ("voice", "audio") or clean_ext in ('.ogg', '.oga', '.opus')) and self.engine and hasattr(self.engine, '_transcode_to_mp3'):
                                    target_mp3 = vdir / f"preview_{bare_gid}_{ev.id}.mp3"
                                    self._spawn_guarded_task(self.engine._transcode_to_mp3(Path(dl), target_mp3))
                            elif Path(tmp_tf).exists():
                                tmp_tf.unlink(missing_ok=True)
                    except Exception as me:
                        logger.debug(f"Ghost media vault background note: {me}")
                    finally:
                        if self.engine and hasattr(self.engine, '_media_download_tasks'):
                            self.engine._media_download_tasks.pop(task_key, None)
                if self.db and m_path and already_persisted and hasattr(self.db, "update_intercepted_message_media"):
                    try:
                        await self.db.update_intercepted_message_media(gid, ev.id, m_path, f_size, f_hash)
                    except Exception as mu_err:
                        logger.debug(f"Media metadata update note: {mu_err}")
                if m_path and minfo.get("media_url"):
                    try:
                        await self.emit_sentinel_event("message_media_ready", {
                            "group_id": gid,
                            "message_id": ev.id,
                            "media_type": minfo.get("media_type"),
                            "media_url": minfo.get("media_url"),
                            "file_size": f_size,
                        })
                    except Exception:
                        pass
                if self.db and not already_persisted and (m_path or (int(gid or 0), int(ev.id or 0)) not in getattr(self, "_retry_queued_keys", set())):
                    try:
                        await self.db.save_intercepted_message(
                            group_id=gid,
                            group_title=gtitle,
                            message_id=ev.id,
                            user_id=snd_id,
                            full_name=full_name,
                            username=username,
                            text=dtext,
                            media_type=minfo.get("media_type") or ("media" if ev.media else "text"),
                            media_path=m_path,
                            file_name=fname or file_name,
                            file_size=f_size,
                            file_hash=f_hash,
                            date_sent=getattr(ev, 'date', None),
                            event_type="threat" if is_threat else ("service" if getattr(ev, 'action', None) else "message"),
                            processing_status="completed",
                            processing_result=threat_type if is_threat else "ok",
                            reply_to_msg_id=reply_to_id,
                            raw_metadata={
                                "media_emoji": minfo.get("media_emoji"),
                                "is_threat": is_threat,
                                "threat_type": threat_type,
                                "origin": msg_origin,
                            },
                            origin=msg_origin,
                        )
                        if m_path and hasattr(self.db, "update_intercepted_message_media"):
                            await self.db.update_intercepted_message_media(gid, ev.id, m_path, f_size, f_hash)
                    except Exception as ie:
                        logger.warning(f"Error saving message #{ev.id} to db, pushing to retry queue: {ie}")
                        self._enqueue_retry_message({
                            "group_id": gid,
                            "group_title": gtitle,
                            "message_id": ev.id,
                            "user_id": snd_id,
                            "full_name": full_name,
                            "username": username,
                            "text": dtext,
                            "media_type": minfo.get("media_type") or ("media" if ev.media else "text"),
                            "media_path": m_path,
                            "file_name": fname or file_name,
                            "file_size": f_size,
                            "file_hash": f_hash,
                            "date_sent": getattr(ev, 'date', None),
                            "event_type": "threat" if is_threat else ("service" if getattr(ev, 'action', None) else "message"),
                            "reply_to_msg_id": reply_to_id,
                            "origin": msg_origin,
                        })

            if event.media or not persisted_before_emit:
                raw_gid_val = str(abs(int(group_id))) if group_id else ""
                bare_gid_val = raw_gid_val.replace("100", "", 1) if raw_gid_val.startswith("100") and len(raw_gid_val) > 5 else raw_gid_val
                task_k = f"{bare_gid_val}_{msg_id}"
                bg_media_task = self._spawn_guarded_task(
                    _bg_save_media_vault(event, group_id, group_title, sender_id or 0, file_name, display_text, media_info, persisted_before_emit)
                )
                if bg_media_task and self.engine and event.media:
                    if not hasattr(self.engine, '_media_download_tasks'):
                        self.engine._media_download_tasks = {}
                    self.engine._media_download_tasks[task_k] = bg_media_task

            # Background OSINT & Intelligence tracking tasks (STRICT OPSEC: Skip userbot)
            extracted_entities = self._extract_entities(text, group_id, group_title, msg_id, sender_id or 0, full_name)
            if self.db and not is_self:
                self._spawn_guarded_task(self.db.update_user_cross_profile(
                    sender_id or 0, full_name, username, group_id, group_title,
                    is_premium, is_verified
                ))
                self._spawn_guarded_task(self._check_surveillance(
                    group_id, group_title, sender_id or 0, full_name, username, text, msg_id=msg_id
                ))
                if extracted_entities:
                    self._spawn_guarded_task(self.db.save_extracted_entities(extracted_entities))
                    self._spawn_guarded_task(self.emit_sentinel_event("entity_discovered", {
                        "group_id": group_id,
                        "group_title": group_title,
                        "sender_id": sender_id or 0,
                        "sender_name": full_name,
                        "entities": extracted_entities,
                        "timestamp": time.strftime("%H:%M:%S", time.localtime())
                    }))
                self._spawn_guarded_task(self._track_interaction(event, group_id, sender_id or 0, full_name, text))
                self._spawn_guarded_task(self._check_siphon(
                    group_id, group_title, sender_id or 0, full_name, username, text, msg_id, extracted_entities
                ))

            if group_id not in self.active_groups:
                return

            opts = self.active_groups[group_id]
            defcon = opts.get("defcon", 5)

            # DEFCON 1: NUCLEAR LOCKDOWN
            if defcon == 1:
                try:
                    await event.delete()
                    return
                except Exception:
                    pass

            # Threat Category 1: Zero-Day Phishing & Homoglyphs
            if ZERO_DAY_REGEX.search(text):
                is_threat = True
                threat_type = "ZERO_DAY_PHISH"
                trigger_reason = "Homoglyph / Obfuscated shortlink phishing detected"
                confidence = 98

            # Threat Category 2: Crypto Wallet Drainers & Presales
            elif CRYPTO_SCAM_REGEX.search(text):
                is_threat = True
                threat_type = "CRYPTO_DRAINER"
                trigger_reason = "Airdrop / Wallet drainer signature matched"
                confidence = 95

            # Threat Category 3: Unauthorized Invites (DEFCON 2+ blocks all links)
            elif SPAM_LINK_REGEX.search(text):
                if defcon <= 3 or opts.get("anti_spam_messages", True):
                    is_threat = True
                    threat_type = "UNAUTHORIZED_INVITE"
                    trigger_reason = "Unauthorized channel invite / external link"
                    confidence = 92

            # Threat Category 4: Impersonator & Admin Spoofing
            sender_display = f"{first_name} {last_name} {username}".lower()
            if any(k in sender_display for k in IMPERSONATION_KEYWORDS):
                is_admin = False
                try:
                    perms = await self.client.get_permissions(event.chat, sender)
                    if perms and perms.is_admin:
                        is_admin = True
                except Exception:
                    pass
                if not is_admin:
                    is_threat = True
                    threat_type = "IMPERSONATOR"
                    trigger_reason = f"Impersonation keyword in profile: {sender_display}"
                    confidence = 96

            if is_threat:
                action_taken = "FLAGGED"
                try:
                    await event.delete()
                    self.stats["spam_messages_nuked"] += 1
                    action_taken = "DELETED"

                    if opts.get("ban_message_spammers", True) or defcon <= 3:
                        rights = ChatBannedRights(until_date=None, view_messages=True)
                        await self.client(EditBannedRequest(channel=event.chat, participant=effective_uid, banned_rights=rights))
                        action_taken = "BANNED"
                except Exception as del_err:
                    action_taken = "FLAGGED_AUTOREACT"
                    try:
                        from telethon.tl.functions.messages import SendReactionRequest
                        from telethon.tl.types import ReactionEmoji
                        await self.client(SendReactionRequest(peer=event.chat, msg_id=event.id, reaction=[ReactionEmoji(emoticon="🤡")]))
                        logger.info(f"🤡 Non-admin reaction dropped on threat msg #{event.id} in group {group_id}")
                    except Exception as react_err:
                        logger.debug(f"Threat reaction notice: {react_err}")

                try:
                    logger.warning(f"🚨 Neural Threat [{threat_type}] intercepted from {effective_uid}: {trigger_reason} -> {action_taken}")
                    await self.db.log_ai_threat(
                        group_id, effective_uid, username,
                        threat_type, confidence, trigger_reason, action_taken
                    )
                    # Real traceable Threat Intel Indicator recording
                    sev = "CRITICAL" if confidence >= 95 else ("HIGH" if confidence >= 80 else "MEDIUM")
                    await self.db.record_threat_indicator(
                        indicator_type=threat_type.lower(),
                        indicator_value=text[:160],
                        group_id=group_id,
                        group_title=group_title,
                        message_id=event.id,
                        sender_id=effective_uid,
                        sender_name=f"{first_name} {last_name}".strip() or username or f"User #{effective_uid}",
                        severity=sev,
                        context=trigger_reason
                    )
                    await self.emit_sentinel_event("ai_threat_neutralized", {
                        "group_id": group_id, "user_id": effective_uid,
                        "threat_type": threat_type, "confidence": confidence,
                        "reason": trigger_reason, "action": action_taken, "text": text[:120]
                    })

                    # High-confidence drainer alert sent directly to Saved Messages
                    if confidence >= 95 and is_threat:
                        try:
                            alert_card = (
                                f"🚨 <b>[SUPERBAN OS // THREAT RADAR]</b>\n"
                                f"━━━━━━━━━━━━━━━━━━━━━\n"
                                f"👥 <b>Group:</b> {group_title} (<code>{group_id}</code>)\n"
                                f"👤 <b>Author:</b> {full_name} (@{username} / <code>{effective_uid}</code>)\n"
                                f"⚡ <b>Detected Threat:</b> <code>{threat_type}</code> ({confidence}%)\n"
                                f"🔍 <b>Trigger:</b> <i>{trigger_reason}</i>\n"
                                f"🎯 <b>Action:</b> <code>{action_taken}</code>\n"
                                f"━━━━━━━━━━━━━━━━━━━━━\n"
                                f"<blockquote>{text[:200]}</blockquote>"
                            )
                            await self.client.send_message('me', alert_card, parse_mode='html')
                        except Exception:
                            pass

                        # Plan H: Autonomous MTProto Report directly to Telegram Trust & Safety
                        if hasattr(self, 'engine') and self.engine:
                            try:
                                self._spawn_guarded_task(self.engine.report_threat_to_telegram(
                                    group_id, event.id, reason="spam",
                                    details=f"Automated threat neutralization: {threat_type} (confidence: {confidence}%)"
                                ))
                                await self.emit_sentinel_event("threat_reported_to_telegram", {
                                    "group_id": group_id, "message_id": event.id, "threat_type": threat_type, "confidence": confidence
                                })
                            except Exception as rep_err:
                                logger.debug(f"Auto MTProto report note: {rep_err}")
                except Exception as e:
                    logger.debug(f"Failed to record threat: {e}")
        except Exception as ex:
            logger.debug(f"Sentinel process incoming message error: {ex}")

    async def _check_surveillance(self, group_id: int, group_title: str, user_id: int, 
                                  full_name: str, username: str, text: str, msg_id: int = 0):
        """Cross-examine incoming events against active surveillance watchlists."""
        try:
            watchlist = await self.db.get_watchlist(include_inactive=False)
            if not watchlist:
                return

            text_lower = (text or "").lower()
            u_lower = (username or "").lower().lstrip("@")
            uid_str = str(user_id) if user_id else ""

            for rule in watchlist:
                if not rule.get("is_active", True):
                    continue

                target_type = rule.get("target_type")
                val = str(rule.get("value", "")).strip().lower()
                if not val:
                    continue

                matched = False
                if target_type == "keyword":
                    if val in text_lower:
                        matched = True
                elif target_type == "user":
                    val_clean = val.lstrip("@")
                    if (val_clean == uid_str and uid_str != "") or (u_lower and val_clean == u_lower):
                        matched = True

                if matched:
                    logger.warning(f"🚨 SURVEILLANCE HIT [{target_type}:{val}] triggered by {full_name or user_id} in {group_title}!")
                    safe_full_name = str(full_name).strip() if (full_name and str(full_name).strip()) else "Unknown User"
                    safe_msg_text = str(text).strip() if (text and str(text).strip()) else "[Media or attachment without text content]"
                    alert_id = await self.db.log_surveillance_alert(
                        watchlist_id=rule.get("id"),
                        target_type=target_type,
                        trigger_val=val,
                        group_id=group_id,
                        group_title=group_title or f"Entity #{group_id}",
                        user_id=user_id or 0,
                        full_name=safe_full_name,
                        username=u_lower,
                        message_text=safe_msg_text,
                        message_id=msg_id,
                        action_context="message"
                    )
                    if alert_id:
                        await self.emit_sentinel_event("surveillance_target_hit", {
                            "id": alert_id,
                            "watchlist_id": rule.get("id"),
                            "target_type": target_type,
                            "trigger_val": val,
                            "group_id": group_id,
                            "group_title": group_title or f"Entity #{group_id}",
                            "message_id": msg_id,
                            "user_id": user_id or 0,
                            "full_name": safe_full_name,
                            "username": u_lower,
                            "message_text": safe_msg_text,
                            "action_context": "message",
                            "is_acknowledged": False,
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
                        })
        except Exception as e:
            logger.debug(f"Surveillance check note: {e}")

    def _extract_entities(self, text: str, group_id: int, group_title: str, 
                          message_id: int, sender_id: int, sender_name: str) -> List[Dict[str, Any]]:
        """Extract security indicators: Telegram invites, URLs, and cashtags/mentions (Crypto tracking stripped)."""
        if not text:
            return []
        entities = []
        seen = set()

        # Telegram Invites
        for inv in TG_INVITE_REGEX.findall(text):
            if inv.lower() not in seen:
                seen.add(inv.lower())
                entities.append({
                    "group_id": group_id, "group_title": group_title, "message_id": message_id,
                    "sender_id": sender_id, "sender_name": sender_name,
                    "entity_type": "tg_invite", "entity_value": inv, "context": text
                })

        # Cashtags ($TICKER)
        for tag in CASHTAG_REGEX.findall(text):
            tag_clean = tag.upper()
            if tag_clean not in seen:
                seen.add(tag_clean)
                entities.append({
                    "group_id": group_id, "group_title": group_title, "message_id": message_id,
                    "sender_id": sender_id, "sender_name": sender_name,
                    "entity_type": "cashtag", "entity_value": f"${tag_clean}", "context": text
                })

        # URLs
        for url in URL_REGEX.findall(text):
            if url.lower() not in seen and not any(url in e["entity_value"] for e in entities):
                seen.add(url.lower())
                entities.append({
                    "group_id": group_id, "group_title": group_title, "message_id": message_id,
                    "sender_id": sender_id, "sender_name": sender_name,
                    "entity_type": "url", "entity_value": url, "context": text
                })

        # Emails
        for em in EMAIL_REGEX.findall(text):
            if em.lower() not in seen:
                seen.add(em.lower())
                entities.append({
                    "group_id": group_id, "group_title": group_title, "message_id": message_id,
                    "sender_id": sender_id, "sender_name": sender_name,
                    "entity_type": "email", "entity_value": em, "context": text
                })

        return entities

    async def _track_interaction(self, event, group_id: int, source_user_id: int, source_name: str, text: str):
        """Map directional social communication and mentions."""
        try:
            # 1. Replies
            if event.is_reply:
                reply_msg = await asyncio.wait_for(event.get_reply_message(), timeout=3.0)
                if reply_msg and reply_msg.sender_id and reply_msg.sender_id != source_user_id:
                    reply_sender = await asyncio.wait_for(reply_msg.get_sender(), timeout=3.0)
                    target_name = ""
                    if reply_sender:
                        fn = getattr(reply_sender, 'first_name', '') or ''
                        ln = getattr(reply_sender, 'last_name', '') or ''
                        target_name = f"{fn} {ln}".strip() or getattr(reply_sender, 'username', '') or f"User #{reply_msg.sender_id}"
                    await self.db.record_social_interaction(
                        group_id, source_user_id, source_name, reply_msg.sender_id, target_name, "reply", event.id
                    )

            # 2. @mentions
            mentions = re.findall(r'@([a-zA-Z0-9_]{4,32})', text or "")
            for m in set(mentions):
                await self.db.record_social_interaction(
                    group_id, source_user_id, source_name, 0, f"@{m}", "mention", event.id
                )
        except Exception as e:
            logger.debug(f"Social interaction track note: {e}")

    async def _check_siphon(self, group_id: int, group_title: str, user_id: int, 
                            full_name: str, username: str, text: str, message_id: int, 
                            entities: List[Dict[str, Any]]):
        """Autonomous Siphon Matrix: delivers high-priority intelligence straight to Telegram Saved Messages."""
        try:
            rules = await self.db.get_siphon_rules()
            if not rules:
                return

            text_lower = (text or "").lower()
            uid_str = str(user_id)
            u_lower = (username or "").lower()

            for rule in rules:
                if not rule.get("is_active"):
                    continue

                m_type = rule.get("match_type")
                m_val = str(rule.get("match_value", "")).lower()
                dest = rule.get("destination", "me")
                rule_name = rule.get("rule_name", "Siphon Trigger")
                rule_id = rule.get("id")

                matched = False
                matched_snippet = text

                if m_type == "keyword" and m_val in text_lower:
                    matched = True
                elif m_type == "user" and (m_val == uid_str or m_val == u_lower or m_val.lstrip('@') == u_lower.lstrip('@')):
                    matched = True
                elif m_type == "invite":
                    invite_entities = [e for e in entities if e["entity_type"] == "tg_invite"]
                    if invite_entities:
                        matched = True
                        matched_snippet = f"[INVITE] {invite_entities[0]['entity_value']}\n{text}"
                elif m_type == "url":
                    url_entities = [e for e in entities if e["entity_type"] == "url"]
                    if url_entities:
                        matched = True
                        matched_snippet = f"[URL] {url_entities[0]['entity_value']}\n{text}"

                if matched:
                    logger.warning(f"🛸 SIPHON TRIGGERED [{rule_name}] -> Forwarding to {dest}!")
                    await self.db.log_siphon_event(
                        rule_id, rule_name, group_id, group_title, full_name, matched_snippet, dest
                    )
                    await self.emit_sentinel_event("siphon_triggered", {
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "group_title": group_title,
                        "sender_name": full_name,
                        "matched_text": matched_snippet,
                        "destination": dest,
                        "timestamp": time.strftime("%H:%M:%S", time.localtime())
                    })

                    memo = (
                        f"🛸 <b>[SUPERBAN OS // AUTONOMOUS SIPHON]</b>\n"
                        f"🎯 <b>Rule:</b> {rule_name} (<code>{m_type}</code>)\n"
                        f"👥 <b>Group:</b> {group_title} (<code>{group_id}</code>)\n"
                        f"👤 <b>Target:</b> {full_name} (@{username or 'no_user'} | ID: <code>{user_id}</code>)\n"
                        f"───────────────────\n"
                        f"💬 <b>Intercepted:</b>\n"
                        f"{matched_snippet}\n"
                        f"───────────────────\n"
                        f"⏱ <i>{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())}</i>"
                    )
                    try:
                        await self.client.send_message(dest, memo, parse_mode="html")
                    except Exception as err:
                        logger.error(f"Failed to deliver siphon memo to {dest}: {err}")
        except Exception as e:
            logger.debug(f"Siphon check note: {e}")

    async def _check_deleted_siphon(self, rec: Dict[str, Any]):
        """Siphon deleted messages to Telegram Saved Messages."""
        try:
            rules = await self.db.get_siphon_rules()
            deleted_rules = [r for r in rules if r.get("is_active") and r.get("match_type") == "all_deleted"]
            if not deleted_rules:
                return

            dest = deleted_rules[0].get("destination", "me")
            rule_id = deleted_rules[0].get("id")
            rule_name = deleted_rules[0].get("rule_name", "Deleted Message Wiretap")

            memo = (
                f"🚨 <b>[GHOST VAULT // DELETED MESSAGE SIPHON]</b>\n"
                f"👥 <b>Group:</b> {rec.get('group_title')} (<code>{rec.get('group_id')}</code>)\n"
                f"👤 <b>Sender:</b> {rec.get('full_name')} (@{rec.get('username') or 'no_user'} | ID: <code>{rec.get('user_id')}</code>)\n"
                f"───────────────────\n"
                f"🚨 <b>DELETED TEXT PRESERVED:</b>\n"
                f"{rec.get('original_text') or rec.get('message_text') or '(empty)'}\n"
                f"───────────────────\n"
                f"⏱ <i>Deleted at: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())}</i>"
            )
            await self.db.log_siphon_event(
                rule_id, rule_name, rec.get("group_id", 0), rec.get("group_title", ""),
                rec.get("full_name", ""), rec.get("original_text") or rec.get("message_text") or "", dest
            )
            await self.client.send_message(dest, memo, parse_mode="html")
        except Exception as e:
            logger.debug(f"Deleted siphon note: {e}")

    async def set_defcon_level(self, group_id: int, level: int, slowmode_seconds: int = 0) -> int:
        """Apply DEFCON defense protocol to group."""
        if group_id not in self.active_groups:
            self.enable_shield(group_id)
        
        self.active_groups[group_id]["defcon"] = level
        await self.db.set_defcon(group_id, level, slowmode_seconds)

        if level == 1:
            await self.lockdown_group(group_id)
            self.active_groups[group_id]["raid_threshold"] = 2
        elif level == 2:
            self.active_groups[group_id]["raid_threshold"] = 3
            self.active_groups[group_id]["auto_ban_scammers"] = True
        elif level == 5:
            await self.unlock_group(group_id)
            self.active_groups[group_id]["raid_threshold"] = 5

        logger.critical(f"🛡️ DEFCON {level} engaged for group {group_id}")
        await self.emit_sentinel_event("defcon_changed", {"group_id": group_id, "level": level})
        return level

    async def get_defcon_level(self, group_id: int) -> Dict[str, Any]:
        return await self.db.get_defcon(group_id)

    def enable_shield(self, group_id: int, options: Optional[Dict[str, Any]] = None):
        default_opts = {
            "auto_ban_scammers": True,
            "auto_lockdown_on_raid": True,
            "anti_spam_messages": True,
            "ban_message_spammers": True,
            "raid_threshold": 5
        }
        if options:
            default_opts.update(options)
        self.active_groups[group_id] = default_opts
        self.stats["active_shields"] = len(self.active_groups)
        logger.info(f"🛡️ Sentinel Shield ENABLED for group {group_id}")

    def disable_shield(self, group_id: int):
        if group_id in self.active_groups:
            del self.active_groups[group_id]
            self.stats["active_shields"] = len(self.active_groups)
            logger.info(f"Sentinel Shield disabled for group {group_id}")

    def is_shield_active(self, group_id: int) -> bool:
        return group_id in self.active_groups

    async def lockdown_group(self, group_id: int) -> bool:
        """Lock down chat: mute all standard members immediately."""
        try:
            entity = await self.client.get_entity(group_id)
            rights = ChatBannedRights(
                until_date=None,
                send_messages=True,
                send_media=True,
                send_stickers=True,
                send_gifs=True,
                send_games=True,
                send_inline=True,
                embed_links=True
            )
            await self.client(EditChatDefaultBannedRightsRequest(peer=entity, banned_rights=rights))
            logger.warning(f"🔒 Group {group_id} has entered TOTAL LOCKDOWN.")
            await self.emit_sentinel_event("lockdown_engaged", {"group_id": group_id})
            return True
        except Exception as e:
            logger.error(f"Failed to lockdown group {group_id}: {e}")
            return False

    async def unlock_group(self, group_id: int) -> bool:
        """Unlock chat: restore standard messaging privileges."""
        try:
            entity = await self.client.get_entity(group_id)
            rights = ChatBannedRights(
                until_date=None,
                send_messages=False,
                send_media=False,
                send_stickers=False,
                send_gifs=False,
                send_games=False,
                send_inline=False,
                embed_links=False
            )
            await self.client(EditChatDefaultBannedRightsRequest(peer=entity, banned_rights=rights))
            logger.info(f"🔓 Group {group_id} has been UNLOCKED.")
            await self.emit_sentinel_event("lockdown_released", {"group_id": group_id})
            return True
        except Exception as e:
            logger.error(f"Failed to unlock group {group_id}: {e}")
            return False

    async def analyze_chat_activity(self, group_entity, limit: int = 1500) -> Dict[str, Any]:
        """Deep scan chat message history to extract top chatters and community activity."""
        user_counts = defaultdict(int)
        user_last_msg = {}
        total_msgs = 0

        async for msg in self.client.iter_messages(group_entity, limit=limit):
            total_msgs += 1
            if msg.from_id:
                sender_id = getattr(msg.from_id, 'user_id', None)
                if sender_id:
                    user_counts[sender_id] += 1
                    if sender_id not in user_last_msg:
                        user_last_msg[sender_id] = msg.date

        # Resolve top chatters
        sorted_chatters = sorted(user_counts.items(), key=lambda x: x[1], reverse=True)[:30]
        leaderboard = []

        for uid, count in sorted_chatters:
            try:
                u = await self.client.get_entity(uid)
                leaderboard.append({
                    "user_id": uid,
                    "name": f"{getattr(u, 'first_name', '')} {getattr(u, 'last_name', '')}".strip() or "Anonymous",
                    "username": getattr(u, 'username', '') or '',
                    "message_count": count,
                    "share_pct": round((count / total_msgs * 100), 1) if total_msgs else 0
                })
            except Exception:
                leaderboard.append({
                    "user_id": uid, "name": f"User {uid}", "username": "",
                    "message_count": count, "share_pct": round((count / total_msgs * 100), 1) if total_msgs else 0
                })

        return {
            "total_analyzed": total_msgs,
            "unique_chatters": len(user_counts),
            "leaderboard": leaderboard
        }
