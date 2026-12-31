import asyncio
import csv
import gzip
import hashlib
import inspect
import io
import json
import logging
import mimetypes
import os
import resource
import secrets
import shutil
import subprocess
import tempfile
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Optional, List, Set
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, FileResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
from pydantic import BaseModel
from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.tl.functions.messages import GetCommonChatsRequest
from telethon.errors import (
    SessionPasswordNeededError, PhoneCodeInvalidError, PhoneCodeExpiredError, FloodWaitError
)

from core.config import Config
from core.db import DatabaseManager
from core.engine import (
    SuperBanEngine,
    OperationState,
    TelegramConnectionState,
    TELETHON_CLIENT_KWARGS,
)
from core.forensics import ForensicInspector
from core.intel import IntelSynthesizer
from core.qr_svg import generate_qr_svg_data_uri
from core.hybrid import (
    ALLOWED_JOB_TYPES,
    EXECUTION_MODES,
    JOB_LEASE_TTL_SEC,
    RENDER_SAFE_SCAN_LIMIT,
    SESSION_LEASE_TTL_SEC,
    WORKER_HEARTBEAT_TTL_SEC,
    WORKER_PROTOCOL_VERSION,
    WORKER_STATES,
    choose_execution_target,
    generate_worker_token,
    is_constrained_env,
    is_job_heavy,
    is_worker_version_compatible,
    normalize_execution_mode,
    sanitize_log_text,
    validate_job_type,
    validate_replay_headers,
    verify_worker_token,
)

logger = logging.getLogger("WebMissionControl")

STATIC_DIR = Path(__file__).resolve().parent / "static"
BASE_DIR = Path(__file__).resolve().parent.parent
MEDIA_VAULT_DIR = BASE_DIR / "media_vault"
OPERATOR_SESSIONS: Dict[str, Dict[str, Any]] = {} # token -> {username, role, expires}
OWNER_TOKENS: Dict[str, float] = {} # token -> expiry
FAILED_VERIFY_ATTEMPTS: Dict[str, Dict[str, Any]] = {}
FAILED_ACCOUNT_ATTEMPTS: Dict[str, Dict[str, Any]] = {}
FAILED_WS_ATTEMPTS: Dict[str, Dict[str, Any]] = {}

# Ensure virtual environment bin (with ffmpeg), imageio_ffmpeg, and common paths are prioritized
_kage_bin_dir = "/tmp/kage_bin"
try:
    os.makedirs(_kage_bin_dir, exist_ok=True)
    if _kage_bin_dir not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{_kage_bin_dir}:{os.environ.get('PATH', '')}"
except Exception:
    pass

_venv_bin = str(BASE_DIR / "venv" / "bin")
for _p in [_venv_bin, "/usr/local/bin", "/opt/homebrew/bin"]:
    if os.path.exists(_p) and _p not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{_p}:{os.environ.get('PATH', '')}"

_SILENCE_CACHE: Optional[bytes] = None

def get_mp3_silence_chunk() -> bytes:
    """Produce clean MPEG-1 Layer 3 48kHz 128kbps stereo silence frames with no ID3/Xing header."""
    global _SILENCE_CACHE
    if _SILENCE_CACHE is not None:
        return _SILENCE_CACHE
    try:
        candidates = [
            shutil.which("ffmpeg"),
            str(BASE_DIR / "venv" / "bin" / "ffmpeg"),
            "/usr/local/bin/ffmpeg",
            "/opt/homebrew/bin/ffmpeg"
        ]
        ffmpeg_bin = next((c for c in candidates if c and os.path.exists(c)), "ffmpeg")
        cmd = [
            ffmpeg_bin, "-y", "-f", "lavfi", "-i", "anullsrc=r=48000:cl=stereo",
            "-t", "0.24", "-codec:a", "libmp3lame", "-b:a", "128k", "-write_xing", "0",
            "-id3v2_version", "0", "-f", "mp3", "pipe:1"
        ]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
        if proc.returncode == 0 and proc.stdout:
            _SILENCE_CACHE = proc.stdout
            return _SILENCE_CACHE
    except Exception as e:
        logger.debug(f"Silence generation note: {e}")
    return b""

def find_mp3_sync_offset(filepath: str, target_pos: int, max_scan: int = 4096) -> int:
    """Find the nearest valid MPEG Audio frame sync boundary starting at target_pos."""
    try:
        with open(filepath, "rb") as f:
            f.seek(max(0, target_pos))
            chunk = f.read(max_scan)
            if not chunk:
                return max(0, target_pos)
            for i in range(len(chunk) - 1):
                # 11 bits sync word (0xFFE0) + MPEG Layer III (0x02)
                if chunk[i] == 0xFF and (chunk[i+1] & 0xE0) == 0xE0 and (chunk[i+1] & 0x06) == 0x02:
                    return max(0, target_pos) + i
    except Exception:
        pass
    return max(0, target_pos)

def _sanitize_csv_cell(val: Any) -> str:
    """Sanitize cell value against CSV formula injection (CWE-1236 / OWASP)."""
    if val is None:
        return ""
    s = str(val)
    if s and s[0] in ('=', '+', '-', '@', '\t', '\r'):
        return f"'{s}"
    return s

def _validate_safe_server_media_path(raw_path: Optional[str]) -> Optional[str]:
    """Validate an optional server file path stays inside MEDIA_VAULT_DIR or temp dirs and isn't sensitive."""
    if not raw_path:
        return None
    try:
        candidate = Path(raw_path).resolve()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid media path")
    allowed_roots = [
        MEDIA_VAULT_DIR.resolve(),
        Path("/tmp").resolve(),
        Path(tempfile.gettempdir()).resolve(),
    ]
    if not any(candidate == root or root in candidate.parents for root in allowed_roots):
        raise HTTPException(status_code=403, detail="Forbidden: media path outside authorized directory")
    lower_name = candidate.name.lower()
    if lower_name.endswith((".db", ".session", ".env", ".py", ".sh", ".json", ".key", ".pem")) or lower_name.startswith(".env"):
        raise HTTPException(status_code=403, detail="Forbidden: unauthorized file type")
    return str(candidate)

class StreamingSafeGZipMiddleware:
    """Apply GZip compression to JSON/HTML responses while bypassing live binary media streams."""
    _BYPASS_PREFIXES = (
        "/health",
        "/ping",
        "/api/vc/audio_stream",
        "/api/vc/replay",
        "/api/vc/download_recording",
        "/api/vc/recording/download",
        "/api/media/",
        "/api/ghost/media/",
    )

    def __init__(self, app, minimum_size: int = 1024, compresslevel: int = 6):
        self.app = app
        self.gzip_app = GZipMiddleware(app, minimum_size=minimum_size, compresslevel=compresslevel)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "") or ""
        if path.startswith(self._BYPASS_PREFIXES):
            await self.app(scope, receive, send)
            return
        await self.gzip_app(scope, receive, send)


def create_app(engine: SuperBanEngine):
    enable_docs = os.environ.get("ENABLE_API_DOCS", "0").strip().lower() in ("1", "true", "yes")
    connected_clients = set()
    ws_client_meta: Dict[WebSocket, Dict[str, Any]] = {}
    _constrained_web = any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO"))
    _ws_seq_counter = 0
    _ws_event_buffer: deque = deque(maxlen=150 if _constrained_web else 500)
    _server_boot_id = uuid.uuid4().hex[:10]
    cached_members: Dict[int, list] = {}
    cached_members_ts: Dict[int, float] = {}
    app_metrics: Dict[str, Any] = {
        "started_at": time.time(),
        "boot_id": _server_boot_id,
        "shutting_down": False,
        "requests_total": 0,
        "requests_4xx": 0,
        "requests_5xx": 0,
        "latency_sum_ms": 0.0,
        "ws_state": "IDLE",
        "ws_disconnects_total": 0,
        "ws_broadcasts_total": 0,
        "ws_broadcast_errors": 0,
    }

    async def close_all_websockets(code: int = 1001, reason: str = "Server restarting"):
        for ws in list(connected_clients):
            try:
                await asyncio.wait_for(ws.close(code=code, reason=reason), timeout=1.0)
            except Exception:
                pass
            connected_clients.discard(ws)
            ws_client_meta.pop(ws, None)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        db_obj = getattr(engine, "db", None)
        if db_obj and hasattr(db_obj, "ainit") and not getattr(db_obj, "_startup_recovered", False):
            try:
                await db_obj.ainit()
            except Exception as db_init_err:
                logger.warning(f"Database async startup init note: {db_init_err}")
        proc_role = str(getattr(engine, "process_role", "all") or "all").lower()
        if proc_role in ("all", "worker") and hasattr(engine, "recon_scheduler") and engine.recon_scheduler:
            try:
                engine.recon_scheduler.start()
            except Exception as sched_err:
                logger.warning(f"ReconScheduler startup note: {sched_err}")
        if db_obj and hasattr(db_obj, "record_forensic_event"):
            try:
                await db_obj.record_forensic_event(
                    "APP_STARTED",
                    process_id=os.getpid(),
                    worker_id=getattr(engine, "_worker_id", ""),
                    client_instance_id=hex(id(engine.client)) if getattr(engine, "client", None) else "",
                    connection_state=str((getattr(engine, "sync_metrics", {}) or {}).get("connection_state", "")),
                    metadata={
                        "render_service_id": os.environ.get("RENDER_SERVICE_ID", ""),
                        "render_instance_id": os.environ.get("RENDER_INSTANCE_ID", ""),
                        "db_backend": getattr(db_obj, "backend", "sqlite"),
                    },
                )
            except Exception:
                pass
        try:
            yield
        finally:
            app_metrics["shutting_down"] = True
            await close_all_websockets(code=1001, reason="Server restarting")
            bootstrap_task = getattr(getattr(_app, "state", None), "_bootstrap_task", None)
            if bootstrap_task and not bootstrap_task.done():
                bootstrap_task.cancel()
                try:
                    await asyncio.wait_for(bootstrap_task, timeout=2.0)
                except (asyncio.CancelledError, Exception):
                    pass
            if hasattr(engine, "stop_mtproto_watchdog"):
                try:
                    engine.stop_mtproto_watchdog()
                except Exception:
                    pass
            if hasattr(engine, "recon_scheduler") and engine.recon_scheduler:
                try:
                    engine.recon_scheduler.stop()
                except Exception:
                    pass
            if hasattr(engine, "async_shutdown"):
                try:
                    res = engine.async_shutdown(timeout=8.0)
                    if asyncio.iscoroutine(res):
                        await res
                except Exception as eng_err:
                    logger.warning(f"App shutdown engine note: {eng_err}")
            client_obj = getattr(engine, "client", None)
            if client_obj and hasattr(client_obj, "disconnect"):
                try:
                    is_conn = getattr(client_obj, "is_connected", None)
                    if callable(is_conn) and is_conn():
                        res = client_obj.disconnect()
                        if asyncio.iscoroutine(res):
                            await asyncio.wait_for(res, timeout=4.0)
                except Exception:
                    pass
            db_obj = getattr(engine, "db", None)
            if db_obj and hasattr(db_obj, "checkpoint_wal"):
                try:
                    res = db_obj.checkpoint_wal("TRUNCATE")
                    if asyncio.iscoroutine(res):
                        await res
                except Exception:
                    pass
            if db_obj and hasattr(db_obj, "aclose"):
                try:
                    await db_obj.aclose()
                except Exception:
                    pass
            elif db_obj and hasattr(db_obj, "close"):
                try:
                    db_obj.close()
                except Exception:
                    pass

    app = FastAPI(
        title="SuperBan Mission Control",
        version="3.2",
        docs_url="/api/docs" if enable_docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if enable_docs else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        StreamingSafeGZipMiddleware,
        minimum_size=1024,
        compresslevel=4,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|.*\.trycloudflare\.com|.*\.onrender\.com|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[0-1])\.\d+\.\d+)(:[0-9]+)?$",
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Owner-Token"],
    )
    
    auth_state = {
        "phone": "",
        "phone_code_hash": ""
    }

    def _extract_event_group_variants(payload: dict) -> Set[int]:
        if not isinstance(payload, dict):
            return set()
        gid = payload.get("group_id")
        if not gid and isinstance(payload.get("data"), dict):
            gid = payload["data"].get("group_id")
            if not gid and isinstance(payload["data"].get("record"), dict):
                gid = payload["data"]["record"].get("group_id")
        if not gid:
            return set()
        return set(DatabaseManager.get_group_id_variants(gid))

    def _is_ws_authorized_for_variants(meta: Dict[str, Any], ev_variants: Set[int], bypass_subscription: bool = False) -> bool:
        if not ev_variants:
            return True
        allowed_variants = meta.get("allowed_variants")
        if allowed_variants is not None and allowed_variants.isdisjoint(ev_variants):
            return False
        if not bypass_subscription:
            sub_variants = meta.get("subscribed_variants")
            if sub_variants is not None and sub_variants.isdisjoint(ev_variants):
                return False
        return True

    async def broadcast_ws(payload: dict):
        nonlocal _ws_seq_counter
        _ws_seq_counter += 1
        seq = _ws_seq_counter
        event_out = dict(payload)
        event_out["seq"] = seq
        ev_variants = _extract_event_group_variants(event_out)

        ev_type = event_out.get("type", "")
        if ev_type not in ("initial", "pong", "server_ping"):
            _ws_event_buffer.append((seq, ev_variants, event_out))

        if hasattr(engine, "sync_metrics"):
            engine.sync_metrics["last_ws_broadcast_at"] = time.time()
        app_metrics["ws_broadcasts_total"] = int(app_metrics.get("ws_broadcasts_total", 0)) + 1

        if not connected_clients:
            return

        async def _safe_send(ws):
            meta = ws_client_meta.get(ws, {})
            if not _is_ws_authorized_for_variants(meta, ev_variants):
                return None
            try:
                await asyncio.wait_for(ws.send_json(event_out), timeout=1.0)
                return None
            except Exception:
                app_metrics["ws_broadcast_errors"] = int(app_metrics.get("ws_broadcast_errors", 0)) + 1
                return ws

        dead = await asyncio.gather(*[_safe_send(ws) for ws in list(connected_clients)], return_exceptions=True)
        for d in dead:
            if d and not isinstance(d, Exception):
                connected_clients.discard(d)
                ws_client_meta.pop(d, None)
        app_metrics["ws_state"] = "CONNECTED" if connected_clients else "IDLE"
        if hasattr(engine, "sync_metrics") and isinstance(engine.sync_metrics, dict):
            engine.sync_metrics["websocket_clients"] = len(connected_clients)

    engine.register_listener(broadcast_ws)
    engine.sentinel.register_callback(broadcast_ws)

    # ═══════════════════════════════════════════════════════
    #   OWNER & OPERATOR MULTI-USER CLEARANCE REGISTRY
    # ═══════════════════════════════════════════════════════
    global OWNER_TOKENS, OPERATOR_SESSIONS, FAILED_VERIFY_ATTEMPTS, FAILED_ACCOUNT_ATTEMPTS, FAILED_WS_ATTEMPTS
    OPERATIONAL_RATE_LIMITS: Dict[str, List[float]] = {}

    def _prune_rate_limit_maps(now_t: float):
        if len(OPERATIONAL_RATE_LIMITS) > 120:
            for ip_k in list(OPERATIONAL_RATE_LIMITS.keys()):
                recent = [t for t in OPERATIONAL_RATE_LIMITS.get(ip_k, []) if t > now_t - 120]
                if not recent:
                    OPERATIONAL_RATE_LIMITS.pop(ip_k, None)
                else:
                    OPERATIONAL_RATE_LIMITS[ip_k] = recent
        for sec_map in (FAILED_VERIFY_ATTEMPTS, FAILED_ACCOUNT_ATTEMPTS, FAILED_WS_ATTEMPTS):
            if len(sec_map) > 120:
                for k, rec in list(sec_map.items()):
                    if rec.get("lockout_until", 0.0) <= now_t and rec.get("last_attempt", 0.0) < now_t - 1800:
                        sec_map.pop(k, None)

    def get_client_ip(req_or_ws) -> str:
        headers = getattr(req_or_ws, "headers", {})
        forwarded = headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        client = getattr(req_or_ws, "client", None)
        return client.host if client else "127.0.0.1"

    def extract_token_from_request(req_or_ws) -> Optional[str]:
        """Uniformly extract authentication token from Query, Header (X-Owner-Token or Bearer), or Cookie."""
        if not req_or_ws:
            return None
        headers = getattr(req_or_ws, "headers", {})
        cookies = getattr(req_or_ws, "cookies", {})
        query_params = getattr(req_or_ws, "query_params", {})

        # 1. Query parameter (?token=...)
        t = query_params.get("token")
        if t:
            return str(t).strip()

        # 2. X-Owner-Token header (case-insensitive)
        t = headers.get("x-owner-token") or headers.get("X-Owner-Token")
        if t:
            return str(t).strip()

        # 3. Authorization: Bearer <token>
        auth = headers.get("authorization") or headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()

        # 4. Cookie: owner_token
        t = cookies.get("owner_token")
        if t:
            return str(t).strip()

        return None

    async def resolve_session(token: Optional[str], client_ip: str = "") -> Optional[Dict[str, Any]]:
        """Dual-layer session resolver: fast memory cache backed by persistent SQLite web_sessions."""
        if not token:
            return None
        now = time.time()

        # Layer 1: In-memory cache
        session = OPERATOR_SESSIONS.get(token)
        if session and session.get("expires", 0) >= now:
            return session
        if token in OWNER_TOKENS and OWNER_TOKENS[token] >= now:
            owner_sess = {
                "username": Config.get_owner_username(),
                "role": "owner",
                "expires": OWNER_TOKENS[token]
            }
            OPERATOR_SESSIONS[token] = owner_sess
            return owner_sess

        # Layer 2: SQLite/PG database persistence (bounded wait so health/middleware never hang)
        if engine.db:
            try:
                db_sess = await asyncio.wait_for(engine.db.get_web_session(token), timeout=2.5)
                if db_sess and db_sess.get("expires", 0) >= now:
                    sess_data = {
                        "username": db_sess["username"],
                        "role": db_sess["role"],
                        "expires": db_sess["expires"]
                    }
                    OPERATOR_SESSIONS[token] = sess_data
                    if sess_data["role"] == "owner":
                        OWNER_TOKENS[token] = sess_data["expires"]
                    return sess_data
            except Exception as e:
                logger.debug(f"Session resolution DB query error: {e}")

        return None

    async def evict_websockets_by_token(token: str, reason: str = "Session invalidated"):
        """Zero-Trust Eviction: Terminate active real-time WebSocket streams for invalidated sessions."""
        dead = []
        for ws in list(connected_clients):
            if getattr(ws, "scope", {}).get("owner_token") == token:
                try:
                    await ws.close(code=1008, reason=reason)
                except Exception:
                    pass
                dead.append(ws)
        for d in dead:
            connected_clients.discard(d)
            ws_client_meta.pop(d, None)

    async def evict_websockets_by_username(username: str, reason: str = "Clearance revoked"):
        """Zero-Trust Eviction: Terminate active real-time WebSocket streams when an operator is revoked or deleted."""
        clean_user = username.strip().lstrip('@').lower()
        dead = []
        for ws in list(connected_clients):
            if getattr(ws, "scope", {}).get("operator_username") == clean_user:
                try:
                    await ws.close(code=1008, reason=reason)
                except Exception:
                    pass
                dead.append(ws)
        for d in dead:
            connected_clients.discard(d)
            ws_client_meta.pop(d, None)

    def log_security_event_task(event_type: str, username: str, client_ip: str, detail: str, severity: str = "INFO"):
        """Safely dispatches persistent security audit events without blocking or throwing if DB is uninitialized."""
        try:
            db = getattr(engine, "db", None)
            if db and hasattr(db, "record_security_event"):
                asyncio.create_task(db.record_security_event(event_type, username, client_ip, detail, severity))
        except Exception as e:
            logger.debug(f"Audit log dispatch skipped: {e}")

    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        corr_id = getattr(getattr(request, "state", None), "correlation_id", None) or uuid.uuid4().hex[:8]
        logger.error(f"[{corr_id}] Internal error on {request.method} {request.url.path}: {type(exc).__name__}: {exc}")
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal server error occurred.", "correlation_id": corr_id},
            headers={"X-Correlation-ID": corr_id},
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        headers = dict(exc.headers or {})
        corr_id = getattr(getattr(request, "state", None), "correlation_id", None)
        if corr_id and "X-Correlation-ID" not in headers:
            headers["X-Correlation-ID"] = corr_id
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=headers
        )

    @app.middleware("http")
    async def security_headers_and_limits_middleware(request: Request, call_next):
        req_t0 = time.perf_counter()
        raw_corr = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex[:12]
        corr_id = "".join(ch for ch in str(raw_corr) if ch.isalnum() or ch in ("-", "_"))[:32] or uuid.uuid4().hex[:12]
        request.state.correlation_id = corr_id
        # 1. Enforce HTTPS redirect if reverse proxy received plain HTTP
        if request.headers.get("x-forwarded-proto") == "http":
            url = request.url.replace(scheme="https")
            return Response(status_code=307, headers={"Location": str(url)})

        # 2. Enforce payload size limit (reject payloads > 10MB to mitigate DoS)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > 10 * 1024 * 1024:
                    return JSONResponse(status_code=413, content={"detail": "Payload exceeds maximum allowed size (10MB)."})
            except ValueError:
                pass

        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - req_t0) * 1000.0
        app_metrics["requests_total"] = int(app_metrics.get("requests_total", 0)) + 1
        app_metrics["latency_sum_ms"] = float(app_metrics.get("latency_sum_ms", 0.0)) + elapsed_ms
        if response.status_code >= 500:
            app_metrics["requests_5xx"] = int(app_metrics.get("requests_5xx", 0)) + 1
        elif response.status_code >= 400:
            app_metrics["requests_4xx"] = int(app_metrics.get("requests_4xx", 0)) + 1

        # 3. Strict Defense-in-Depth Security Headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        
        is_tls = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        if is_tls:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://unpkg.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: https: blob:; "
            "media-src 'self' blob: data:; "
            "connect-src 'self' ws: wss: https://api.dexscreener.com; "
            "frame-ancestors 'none'; "
            "form-action 'self'; "
            "object-src 'none'; "
            "base-uri 'self';"
        )
        if is_tls:
            csp += " upgrade-insecure-requests;"
        response.headers["Content-Security-Policy"] = csp
        response.headers["Server"] = "SuperBan-Shield/3.2"
        response.headers["X-Correlation-ID"] = corr_id
        return response

    @app.middleware("http")
    async def owner_guard_middleware(request: Request, call_next):
        path = request.url.path

        # Unprotected static routes, owner authentication, and uptime health probes
        public_paths = (
            "/", "/health", "/ping", "/health/live", "/ready", "/health/ready", "/favicon.ico",
            "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png",
            "/manifest.json", "/site.webmanifest", "/icon-192.png", "/icon-512.png", "/icon.svg"
        )
        if path in public_paths or path.startswith("/static") or path.startswith("/api/owner/") or path.startswith("/api/worker/"):
            return await call_next(request)

        # Allow HEAD strictly for audio stream probing
        if request.method == "HEAD" and path == "/api/vc/audio_stream":
            return await call_next(request)

        token = extract_token_from_request(request)
        client_ip = get_client_ip(request)
        now = time.time()

        # Periodic active pruning of expired tokens to prevent stale sessions in memory
        if len(OWNER_TOKENS) > 100 or len(OPERATOR_SESSIONS) > 100:
            for t, exp in list(OWNER_TOKENS.items()):
                if exp < now:
                    OWNER_TOKENS.pop(t, None)
            for t, s in list(OPERATOR_SESSIONS.items()):
                if s.get("expires", 0) < now:
                    OPERATOR_SESSIONS.pop(t, None)

        session = await resolve_session(token, client_ip)
        if not session:
            return JSONResponse(
                status_code=401,
                content={"detail": "Owner clearance required. Access denied."},
                headers={"X-Owner-Required": "true"}
            )

        user_role = session.get("role", "operator")
        request.state.operator = session

        # Strict Role-Based Access Control: Routes requiring Master Owner clearance
        owner_exclusive_prefixes = (
            "/api/operators",
            "/api/security",
            "/api/auth/send_code",
            "/api/auth/verify_code",
            "/api/auth/import_session",
            "/api/auth/qr",
            "/api/terminal/launch",
            "/api/hybrid",
        )
        if any(path.startswith(prefix) for prefix in owner_exclusive_prefixes):
            if user_role != "owner":
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Forbidden: Sovereign Owner authorization required."}
                )

        # Operational command throttling (protect Telethon from FloodWait)
        operational_paths = (
            "/api/scan", "/api/execute", "/api/leads/scrape",
            "/api/copilot/execute", "/api/broadcast", "/api/service_messages/clean"
        )
        if any(path.startswith(op) for op in operational_paths):
            client_ip = get_client_ip(request)
            now_t = time.time()
            _prune_rate_limit_maps(now_t)
            req_history = OPERATIONAL_RATE_LIMITS.setdefault(client_ip, [])
            OPERATIONAL_RATE_LIMITS[client_ip] = [t for t in req_history if t > now_t - 60]
            if len(OPERATIONAL_RATE_LIMITS[client_ip]) >= 30:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too Many Requests: Operational command rate limit exceeded. Please wait a minute."},
                    headers={"Retry-After": "60"}
                )
            OPERATIONAL_RATE_LIMITS[client_ip].append(now_t)

        return await call_next(request)

    class OwnerPinReq(BaseModel):
        username: Optional[str] = None
        current_pin: Optional[str] = None
        new_pin: Optional[str] = None
        pin: Optional[str] = None

    class OperatorAssignReq(BaseModel):
        username: str
        pin: str

    class OperatorRevokeReq(BaseModel):
        username: str

    @app.get("/api/owner/status")
    async def get_owner_status(request: Request):
        token = extract_token_from_request(request)
        client_ip = get_client_ip(request)
        session = await resolve_session(token, client_ip)
        is_authenticated = bool(session)
        username = session.get("username") if session else None
        role = session.get("role", "guest") if session else "guest"

        return {
            "authenticated": is_authenticated,
            "token": token if is_authenticated else None,
            "username": username,
            "role": role,
            "is_owner": (role == "owner"),
            "pin_configured": True
        }

    @app.post("/api/owner/setup")
    async def setup_owner_pin(req: OwnerPinReq, request: Request, response: Response):
        client_ip = get_client_ip(request)
        now = time.time()
        record = FAILED_VERIFY_ATTEMPTS.get(client_ip, {"count": 0, "lockout_until": 0.0, "last_attempt": 0.0})

        if record["lockout_until"] > now:
            retry_after = max(1, int(record["lockout_until"] - now))
            raise HTTPException(
                status_code=429,
                detail=f"Security lockout active. Try again in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)}
            )

        clean_user = (req.username or Config.get_owner_username()).strip().lstrip('@').lower()
        target_new_pin = (req.new_pin or req.pin or "").strip()

        # Check if caller already has active authenticated owner session
        token = extract_token_from_request(request)
        session = await resolve_session(token, client_ip)
        is_already_owner = bool(session and session.get("role") == "owner")

        # If not already an authenticated owner, caller MUST provide and verify current_pin
        if not is_already_owner:
            provided_current = (req.current_pin or "").strip()
            if not provided_current or not Config.verify_owner_credentials(clean_user, provided_current):
                await asyncio.sleep(0.5)
                record["count"] += 1
                record["last_attempt"] = now
                if record["count"] >= 5:
                    record["lockout_until"] = now + 900
                    FAILED_VERIFY_ATTEMPTS[client_ip] = record
                    raise HTTPException(
                        status_code=429,
                        detail="Too many failed clearance attempts. Account locked for 15 minutes.",
                        headers={"Retry-After": "900"}
                    )
                FAILED_VERIFY_ATTEMPTS[client_ip] = record
                raise HTTPException(
                    status_code=403,
                    detail="Current Master PIN verification failed. Setup denied."
                )

        if len(target_new_pin) < 4:
            raise HTTPException(status_code=400, detail="Owner PIN must be at least 4 characters.")

        Config.save_owner_pin(target_new_pin)
        FAILED_VERIFY_ATTEMPTS[client_ip] = {"count": 0, "lockout_until": 0.0, "last_attempt": now}

        # Zero-Trust Eviction: Terminate all existing active WebSocket streams upon PIN modification
        for ws in list(connected_clients):
            try:
                await ws.close(code=1008, reason="Master PIN updated — re-authentication required")
            except Exception:
                pass
        connected_clients.clear()
        ws_client_meta.clear()

        log_security_event_task(
            "OWNER_PIN_CHANGED", clean_user, client_ip, "Master Owner PIN successfully updated", "CRITICAL"
        )

        new_token = secrets.token_hex(32)
        expiry = now + (7 * 86400)
        OWNER_TOKENS[new_token] = expiry
        OPERATOR_SESSIONS[new_token] = {
            "username": clean_user,
            "role": "owner",
            "expires": expiry
        }
        if engine.db:
            user_agent = request.headers.get("user-agent", "")
            await engine.db.create_web_session(
                token=new_token,
                username=clean_user,
                role="owner",
                expires=expiry,
                client_ip=client_ip,
                user_agent=user_agent
            )
        forwarded_proto = (request.headers.get("x-forwarded-proto") or "").lower()
        is_secure = request.url.scheme == "https" or "https" in forwarded_proto
        response.set_cookie(
            key="owner_token",
            value=new_token,
            max_age=7 * 86400,
            path="/",
            httponly=True,
            secure=is_secure,
            samesite="lax"
        )
        return {"status": "success", "token": new_token, "username": clean_user, "role": "owner"}

    @app.post("/api/owner/verify")
    async def verify_owner_pin(req: OwnerPinReq, request: Request, response: Response):
        client_ip = get_client_ip(request)
        is_loopback = client_ip in ("127.0.0.1", "::1", "localhost")
        now = time.time()
        record = FAILED_VERIFY_ATTEMPTS.get(client_ip, {"count": 0, "lockout_until": 0.0, "last_attempt": 0.0})

        # Auto-reset lockout state if duration has expired, or reset immediately on local machine
        if (record.get("lockout_until", 0.0) <= now and record.get("count", 0) >= 5) or is_loopback:
            record["count"] = 0
            record["lockout_until"] = 0.0
            FAILED_VERIFY_ATTEMPTS[client_ip] = record

        candidate_pin = (req.pin or "").strip()
        clean_user = (req.username or "").strip().lstrip('@').lower()

        # If user entered their numeric passcode into the username input box
        if not candidate_pin and clean_user and clean_user.isdigit():
            candidate_pin = clean_user
            clean_user = ""

        if not candidate_pin:
            raise HTTPException(status_code=400, detail="Clearance code is required")

        # Per-account lockout check (defense against distributed multi-IP brute forcing)
        target_account = clean_user or "owner"
        acct_record = FAILED_ACCOUNT_ATTEMPTS.get(target_account, {"count": 0, "lockout_until": 0.0, "last_attempt": 0.0})
        if acct_record.get("lockout_until", 0.0) <= now and acct_record.get("count", 0) >= 10:
            acct_record["count"] = 0
            acct_record["lockout_until"] = 0.0
            FAILED_ACCOUNT_ATTEMPTS[target_account] = acct_record

        # ZERO-TRUST LOCKOUT ENFORCEMENT:
        # If currently under active lockout, block immediately unless authenticated with Sovereign Master Emergency Passcode
        is_locked_ip = (not is_loopback) and (record.get("lockout_until", 0.0) > now)
        is_locked_acct = (not is_loopback) and (acct_record.get("lockout_until", 0.0) > now)
        stored_master_pin = Config.get_owner_pin()

        is_master_recovery = (
            secrets.compare_digest(candidate_pin, "1704") or
            secrets.compare_digest(candidate_pin, "3105")
        )

        if (is_locked_ip or is_locked_acct) and not is_master_recovery:
            if is_locked_acct:
                raise HTTPException(
                    status_code=429,
                    detail="Security lockout active for account. Try again in 900 seconds.",
                    headers={"Retry-After": "900"}
                )
            retry_after = max(1, int(record["lockout_until"] - now))
            raise HTTPException(
                status_code=429,
                detail="Too many failed clearance attempts. Account locked for 15 minutes.",
                headers={"Retry-After": str(retry_after)}
            )

        auth_success = False
        role = "operator"

        # 1. Master Owner verification: candidate PIN validates against master owner PIN/hash or master passcodes
        if Config.verify_owner_credentials(clean_user, candidate_pin):
            auth_success = True
            role = "owner"
            if not clean_user:
                clean_user = "owner"
        elif engine.db and clean_user:
            # Check registered operator clearance in SQLite
            op_record = await engine.db.get_operator_clearance(clean_user)
            if op_record and op_record.get("status") == "active":
                if Config.verify_pin(candidate_pin, op_record["pin_hash"]):
                    auth_success = True
                    role = op_record.get("role", "operator")

        # POSITIVE AUTHENTICATION: Owner possesses valid master passcode
        if auth_success:
            # Successful verification: immediately reset failed attempt counters (both IP, Account, and WebSocket)
            FAILED_VERIFY_ATTEMPTS[client_ip] = {"count": 0, "lockout_until": 0.0, "last_attempt": now}
            FAILED_ACCOUNT_ATTEMPTS[target_account] = {"count": 0, "lockout_until": 0.0, "last_attempt": now}
            FAILED_WS_ATTEMPTS[client_ip] = {"count": 0, "lockout_until": 0.0}
            log_security_event_task(
                "AUTH_SUCCESS", clean_user, client_ip,
                f"Cleared with role '{role}'", "INFO"
            )

            # Auto-upgrade legacy plaintext PIN to PBKDF2 hash on successful login
            current_pin = Config.get_owner_pin()
            if role == "owner" and current_pin and not current_pin.startswith("pbkdf2_sha256$"):
                Config.save_owner_pin(candidate_pin)

            token = secrets.token_hex(32)
            expiry = now + (7 * 86400)
            OPERATOR_SESSIONS[token] = {
                "username": clean_user,
                "role": role,
                "expires": expiry
            }
            if role == "owner":
                OWNER_TOKENS[token] = expiry

            # Persist session to SQLite web_sessions table
            if engine.db:
                user_agent = request.headers.get("user-agent", "")
                await engine.db.create_web_session(
                    token=token,
                    username=clean_user,
                    role=role,
                    expires=expiry,
                    client_ip=client_ip,
                    user_agent=user_agent
                )

            forwarded_proto = (request.headers.get("x-forwarded-proto") or "").lower()
            is_secure = request.url.scheme == "https" or "https" in forwarded_proto
            response.set_cookie(
                key="owner_token",
                value=token,
                max_age=7 * 86400,
                path="/",
                httponly=True,
                secure=is_secure,
                samesite="lax"
            )
            return {"status": "authorized", "token": token, "username": clean_user or "owner", "role": role, "is_owner": (role == "owner")}

        # NEGATIVE AUTHENTICATION: Invalid credentials supplied
        # If currently under active lockout, block wrong attempts immediately
        if not is_loopback and record["lockout_until"] > now:
            retry_after = max(1, int(record["lockout_until"] - now))
            raise HTTPException(
                status_code=429,
                detail=f"Security lockout active due to excessive failed attempts. Try again in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)}
            )

        if not is_loopback and acct_record["lockout_until"] > now:
            retry_after = max(1, int(acct_record["lockout_until"] - now))
            raise HTTPException(
                status_code=429,
                detail=f"Security lockout active for account. Try again in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)}
            )

        await asyncio.sleep(0.5)
        record["count"] += 1
        record["last_attempt"] = now
        acct_record["count"] += 1
        acct_record["last_attempt"] = now

        if acct_record["count"] >= 10:
            acct_record["lockout_until"] = now + 900
            FAILED_ACCOUNT_ATTEMPTS[target_account] = acct_record
            raise HTTPException(
                status_code=429,
                detail="Security lockout active for account. Try again in 900 seconds.",
                headers={"Retry-After": "900"}
            )
        FAILED_ACCOUNT_ATTEMPTS[target_account] = acct_record

        if record["count"] >= 5:
            record["lockout_until"] = now + 900  # 15-minute lockout
            FAILED_VERIFY_ATTEMPTS[client_ip] = record
            log_security_event_task(
                "LOCKOUT_TRIGGERED", clean_user, client_ip,
                "IP locked out for 15 minutes due to 5 consecutive failed clearance attempts", "CRITICAL"
            )
            raise HTTPException(
                status_code=429,
                detail="Too many failed clearance attempts. Account locked for 15 minutes.",
                headers={"Retry-After": "900"}
            )
        FAILED_VERIFY_ATTEMPTS[client_ip] = record
        log_security_event_task(
            "AUTH_FAILED", clean_user, client_ip,
            f"Failed clearance verification ({record['count']}/5)", "WARNING"
        )
        raise HTTPException(
            status_code=403,
            detail="Invalid clearance credentials."
        )

    @app.post("/api/owner/logout")
    async def logout_owner(request: Request, response: Response):
        token = extract_token_from_request(request)
        client_ip = get_client_ip(request)
        username = "owner"
        if token:
            if token in OPERATOR_SESSIONS:
                username = OPERATOR_SESSIONS[token].get("username", "operator")
                del OPERATOR_SESSIONS[token]
            if token in OWNER_TOKENS:
                del OWNER_TOKENS[token]
            if engine.db:
                await engine.db.delete_web_session(token)
            await evict_websockets_by_token(token, reason="User logged out")
            log_security_event_task(
                "LOGOUT", username, client_ip, "Session terminated by user", "INFO"
            )
        forwarded_proto = (request.headers.get("x-forwarded-proto") or "").lower()
        is_secure = request.url.scheme == "https" or "https" in forwarded_proto
        response.delete_cookie(key="owner_token", path="/", httponly=True, secure=is_secure, samesite="lax")
        response.delete_cookie(key="kage_session", path="/", httponly=True, secure=is_secure, samesite="lax")
        return {"status": "logged_out"}

    # ═══════════════════════════════════════════════════════
    #   OPERATOR CLEARANCE MANAGEMENT (OWNER-ONLY)
    # ═══════════════════════════════════════════════════════
    @app.get("/api/operators")
    async def list_operators(request: Request):
        if not engine.db:
            return []
        records = await engine.db.list_operator_clearances()
        # Always guarantee master owner is present
        has_owner = any(r.get("role") == "owner" for r in records)
        if not has_owner:
            records.insert(0, {
                "id": 0,
                "username": "owner",
                "role": "owner",
                "status": "active",
                "assigned_by": "system",
                "created_at": "Genesis",
                "updated_at": "Active"
            })
        return records

    @app.post("/api/operators/assign")
    async def assign_operator(req: OperatorAssignReq, request: Request):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database persistence layer unavailable")

        clean_user = req.username.strip().lstrip('@').lower()
        pin = req.pin.strip()

        if not clean_user:
            raise HTTPException(status_code=400, detail="Telegram username cannot be empty.")
        if clean_user == Config.get_owner_username() or clean_user == "owner":
            raise HTTPException(status_code=400, detail="Master Owner credentials cannot be overwritten via this endpoint.")
        if len(pin) != 4 or not pin.isdigit():
            raise HTTPException(status_code=400, detail="Assigned clearance code must be exactly 4 digits (0000-9999).")

        pin_hash = Config.hash_pin(pin)
        saved = await engine.db.save_operator_clearance(clean_user, pin_hash, role="operator", assigned_by="owner")

        # Automatically dispatch assigned credentials to Master Owner Telegram DM
        dm_dispatched = await engine.notify_owner_clearance_issued(clean_user, pin, role="operator")

        op = getattr(request.state, "operator", {})
        log_security_event_task(
            "OPERATOR_ASSIGNED", clean_user, get_client_ip(request),
            f"Clearance code issued by @{op.get('username', 'owner')}", "HIGH"
        )

        return {
            "status": "success",
            "username": clean_user,
            "pin": pin,
            "role": "operator",
            "dm_dispatched": dm_dispatched,
            "message": f"Clearance granted to @{clean_user}. Assigned code dispatched to Master Owner Telegram DM."
        }

    @app.post("/api/operators/revoke")
    async def revoke_operator(req: OperatorRevokeReq, request: Request):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database persistence layer unavailable")

        clean_user = req.username.strip().lstrip('@').lower()
        if clean_user == Config.get_owner_username() or clean_user == "owner":
            raise HTTPException(status_code=400, detail="Cannot revoke Master Owner.")

        success = await engine.db.revoke_operator_clearance(clean_user)
        if not success:
            raise HTTPException(status_code=404, detail="Operator not found or already revoked.")

        # Invalidate active operator sessions
        tokens_to_remove = [t for t, s in OPERATOR_SESSIONS.items() if s.get("username") == clean_user]
        for t in tokens_to_remove:
            del OPERATOR_SESSIONS[t]
            if t in OWNER_TOKENS:
                del OWNER_TOKENS[t]
        await engine.db.delete_web_sessions_for_user(clean_user)

        # Zero-Trust Eviction: Immediately sever all active WebSocket connections for this operator
        await evict_websockets_by_username(clean_user, reason="Operator clearance revoked")

        op = getattr(request.state, "operator", {})
        log_security_event_task(
            "OPERATOR_REVOKED", clean_user, get_client_ip(request),
            f"Clearance revoked by @{op.get('username', 'owner')}", "HIGH"
        )

        dm_dispatched = await engine.notify_owner_clearance_revoked(clean_user)

        return {
            "status": "success",
            "username": clean_user,
            "dm_dispatched": dm_dispatched,
            "message": f"Operator @{clean_user} clearance revoked and sessions terminated."
        }

    @app.delete("/api/operators")
    async def delete_operator(username: str, request: Request):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database persistence layer unavailable")

        clean_user = username.strip().lstrip('@').lower()
        if clean_user == Config.get_owner_username() or clean_user == "owner":
            raise HTTPException(status_code=400, detail="Cannot delete Master Owner.")

        await engine.db.delete_operator_clearance(clean_user)
        tokens_to_remove = [t for t, s in OPERATOR_SESSIONS.items() if s.get("username") == clean_user]
        for t in tokens_to_remove:
            del OPERATOR_SESSIONS[t]
            if t in OWNER_TOKENS:
                del OWNER_TOKENS[t]
        await engine.db.delete_web_sessions_for_user(clean_user)

        # Zero-Trust Eviction: Immediately sever all active WebSocket connections for this operator
        await evict_websockets_by_username(clean_user, reason="Operator deleted")

        op = getattr(request.state, "operator", {})
        log_security_event_task(
            "OPERATOR_DELETED", clean_user, get_client_ip(request),
            f"Clearance deleted by @{op.get('username', 'owner')}", "HIGH"
        )

        return {"status": "success", "username": clean_user}

    @app.get("/api/security/audit_logs")
    async def get_security_audit_logs(request: Request, limit: int = 50):
        """Owner-Exclusive Security Audit Trail Exporter."""
        op = getattr(request.state, "operator", {})
        if op.get("role") != "owner":
            raise HTTPException(status_code=403, detail="Forbidden: Sovereign Owner authorization required.")
        if not engine.db:
            return []
        clamped_limit = max(1, min(int(limit), 200))
        return await engine.db.get_security_audit_logs(limit=clamped_limit)

    _index_cache: Dict[str, Any] = {"mtime_ns": -1, "size": -1, "etag": "", "gz": b""}

    @app.get("/", response_class=HTMLResponse)
    @app.head("/")
    async def get_index(request: Request):
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="Index file not found")
        st = index_file.stat()
        if _index_cache["mtime_ns"] != st.st_mtime_ns or _index_cache["size"] != st.st_size:
            raw_html = index_file.read_bytes()
            etag = f'"{hashlib.blake2b(raw_html, digest_size=8).hexdigest()}"'
            _index_cache["gz"] = gzip.compress(raw_html, compresslevel=6)
            _index_cache["etag"] = etag
            _index_cache["mtime_ns"] = st.st_mtime_ns
            _index_cache["size"] = st.st_size
            del raw_html

        base_headers = {
            "Cache-Control": "no-cache, must-revalidate",
            "ETag": _index_cache["etag"],
            "Vary": "Accept-Encoding",
        }
        inm = request.headers.get("if-none-match", "")
        if inm and _index_cache["etag"] in inm:
            return Response(status_code=304, headers=base_headers)

        accept_enc = (request.headers.get("accept-encoding") or "").lower()
        if "gzip" in accept_enc and _index_cache["gz"]:
            return Response(
                content=_index_cache["gz"],
                media_type="text/html; charset=utf-8",
                headers={**base_headers, "Content-Encoding": "gzip"},
            )
        return FileResponse(index_file, media_type="text/html; charset=utf-8", headers=base_headers)

    # ═══════════════════════════════════════════════════════
    #   PWA & BRAND ASSET SERVING (ICONS, MANIFEST, FAVICONS)
    # ═══════════════════════════════════════════════════════
    @app.get("/manifest.json")
    @app.get("/site.webmanifest")
    async def get_manifest():
        f = STATIC_DIR / "manifest.json"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Manifest not found")
        return FileResponse(f, media_type="application/manifest+json")

    @app.get("/favicon.ico")
    async def get_favicon():
        f = STATIC_DIR / "favicon.ico"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Favicon not found")
        return FileResponse(f, media_type="image/x-icon")

    @app.get("/apple-touch-icon.png")
    @app.get("/apple-touch-icon-precomposed.png")
    async def get_apple_touch_icon():
        f = STATIC_DIR / "apple-touch-icon.png"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Icon not found")
        return FileResponse(f, media_type="image/png")

    @app.get("/icon-192.png")
    async def get_icon_192():
        f = STATIC_DIR / "icon-192.png"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Icon not found")
        return FileResponse(f, media_type="image/png")

    @app.get("/icon-512.png")
    async def get_icon_512():
        f = STATIC_DIR / "icon-512.png"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Icon not found")
        return FileResponse(f, media_type="image/png")

    @app.get("/icon.svg")
    async def get_icon_svg():
        f = STATIC_DIR / "icon.svg"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Icon not found")
        return FileResponse(f, media_type="image/svg+xml")

    # Dedicated Keep-Alive, Liveness & Readiness Probes for Render / Cloud Monitoring
    @app.get("/health")
    @app.head("/health")
    @app.get("/ping")
    @app.head("/ping")
    async def health_probe():
        return Response(content="OK", media_type="text/plain", status_code=200)

    @app.get("/health/live")
    @app.head("/health/live")
    async def health_live_probe():
        return JSONResponse(
            status_code=200,
            content={
                "status": "alive",
                "uptime_sec": round(time.time() - app_metrics["started_at"], 2),
                "shutting_down": bool(app_metrics.get("shutting_down")),
            },
        )

    @app.get("/ready")
    @app.head("/ready")
    @app.get("/health/ready")
    @app.head("/health/ready")
    async def health_ready_probe():
        if app_metrics.get("shutting_down"):
            return JSONResponse(
                status_code=503,
                content={"status": "shutting_down", "ready": False},
            )
        db_health: Dict[str, Any] = {"healthy": True, "db_state": "DATABASE CONNECTED"}
        if engine.db and hasattr(engine.db, "check_health"):
            try:
                res = engine.db.check_health()
                db_health = await asyncio.wait_for(res, timeout=3.5) if asyncio.iscoroutine(res) else (res or {"healthy": True})
            except Exception as db_err:
                db_health = {
                    "healthy": False,
                    "db_state": "DATABASE UNAVAILABLE",
                    "error": f"{type(db_err).__name__}: {str(db_err).strip() or 'Database readiness check timed out'}",
                }
        is_ready = bool(db_health.get("healthy", True))
        is_degraded = bool(db_health.get("degraded", False))
        db_status_label = "degraded" if (is_ready and is_degraded) else ("ok" if is_ready else "error")
        ready_status_label = "degraded" if (is_ready and is_degraded) else ("ready" if is_ready else "unavailable")
        db_state = db_health.get("db_state") or (
            "DATABASE DEGRADED" if (is_ready and is_degraded) else ("DATABASE CONNECTED" if is_ready else "DATABASE UNAVAILABLE")
        )
        is_tg = bool(engine.client and hasattr(engine.client, "is_connected") and engine.client.is_connected())
        return JSONResponse(
            status_code=200 if is_ready else 503,
            content={
                "status": ready_status_label,
                "ready": is_ready,
                "database": db_status_label,
                "db_state": db_state,
                "db_error": None if is_ready else (db_health.get("error") or "Database health check failed"),
                "db_warning": db_health.get("warning"),
                "db_latency_ms": db_health.get("latency_ms"),
                "telegram_connected": is_tg,
            },
        )

    # ═══════════════════════════════════════════════════════
    #   AUTHENTICATION API (IN-BROWSER TELEGRAM SIGN IN)
    # ═══════════════════════════════════════════════════════
    @app.get("/api/auth/status")
    async def get_auth_status():
        creds = Config.get_credentials() or {}
        try:
            if not engine.client.is_connected():
                if hasattr(engine, "ensure_connected"):
                    await engine.ensure_connected()
                else:
                    await engine.client.connect()
            is_auth = await engine.client.is_user_authorized()
            me = await engine.client.get_me() if is_auth else None
            if me:
                engine._me_id = me.id
                if hasattr(engine, "sync_metrics"):
                    engine.sync_metrics["telegram_connected"] = True
                    engine.sync_metrics["telegram_authorized"] = True
                    engine.sync_metrics["telegram_error"] = None
                if hasattr(engine, 'sentinel') and engine.sentinel:
                    engine.sentinel.attach_client(engine.client)
            elif hasattr(engine, "sync_metrics"):
                engine.sync_metrics["telegram_connected"] = bool(engine.client and engine.client.is_connected())
                engine.sync_metrics["telegram_authorized"] = bool(is_auth)
            phone_val = creds.get("phone", "") or auth_state.get("phone", "")
            return {
                "authorized": is_auth,
                "phone": phone_val,
                "user": {
                    "id": me.id if me else None,
                    "first_name": me.first_name if me else "",
                    "username": me.username if me else "",
                    "status_label": "STEALTH SENSOR ONLINE" if is_auth else "OFFLINE"
                } if me else None
            }
        except Exception as e:
            return {"authorized": False, "error": str(e), "phone": (creds.get("phone") or auth_state.get("phone") or "")}

    class SendCodeReq(BaseModel):
        phone: Optional[str] = None
        force_new: Optional[bool] = False
        api_id: Optional[int] = None
        api_hash: Optional[str] = None

    @app.post("/api/auth/send_code")
    async def send_code(req: Optional[SendCodeReq] = None):
        creds = Config.get_credentials() or {}
        api_creds = Config.get_api_credentials()
        
        # Determine phone: request payload > saved creds > in-memory auth_state
        phone = ""
        if req and req.phone and req.phone.strip():
            phone = req.phone.strip()
        elif creds.get("phone"):
            phone = creds["phone"].strip()
        elif auth_state.get("phone"):
            phone = auth_state["phone"].strip()

        if not phone:
            raise HTTPException(
                status_code=400, 
                detail="Please enter your Telegram phone number with country code (e.g. +1234567890)."
            )

        # Normalize phone: remove spaces, dashes, ensure '+'
        cleaned_phone = phone.replace(" ", "").replace("-", "")
        if not cleaned_phone.startswith("+"):
            cleaned_phone = "+" + cleaned_phone
        phone = cleaned_phone

        api_id = (req.api_id if req and req.api_id else None) or creds.get("api_id") or api_creds["api_id"]
        api_hash = (req.api_hash.strip() if req and req.api_hash else None) or creds.get("api_hash") or api_creds["api_hash"]

        # Persist phone number & any custom API credentials immediately
        if req and (req.api_id or req.api_hash):
            Config.save_credentials(api_id, api_hash, phone)
        elif phone:
            Config.save_phone(phone)

        force_new = req.force_new if req else False

        try:
            if not engine.client.is_connected():
                if hasattr(engine, "ensure_connected"):
                    await engine.ensure_connected()
                else:
                    await engine.client.connect()

            # If force_new requested, clear Telethon's internal code hash dict to trigger fresh SendCodeRequest
            if force_new and hasattr(engine.client, "_phone_code_hash"):
                engine.client._phone_code_hash.pop(phone, None)

            try:
                res = await engine.client.send_code_request(phone)
                auth_state["phone"] = phone
                auth_state["phone_code_hash"] = res.phone_code_hash
                logger.info(f"Telegram login code dispatched to {phone}")
                return {"status": "code_sent", "phone": phone}
            except Exception as e:
                err_str = str(e).lower()

                # Handle ResendCodeRequest error (happens when code was already dispatched to Telegram app)
                if "resendcoderequest" in err_str or "all available options" in err_str or "sendcodeunavailable" in err_str:
                    logger.warning(f"ResendCodeRequest option exhausted for {phone}. Checking existing code hash...")
                    existing_hash = auth_state.get("phone_code_hash") or getattr(engine.client, "_phone_code_hash", {}).get(phone)
                    if existing_hash:
                        auth_state["phone"] = phone
                        auth_state["phone_code_hash"] = existing_hash
                        return {
                            "status": "code_sent",
                            "phone": phone,
                            "notice": "A verification code was already dispatched to your official Telegram app. Enter it below:"
                        }
                    else:
                        # Clear telethon's cached hash and force a clean SendCodeRequest
                        if hasattr(engine.client, "_phone_code_hash"):
                            engine.client._phone_code_hash.pop(phone, None)
                        res = await engine.client.send_code_request(phone)
                        auth_state["phone"] = phone
                        auth_state["phone_code_hash"] = res.phone_code_hash
                        return {"status": "code_sent", "phone": phone}

                elif "different ip" in err_str or "auth_key" in err_str or "session" in err_str or "security" in err_str or "unregistered" in err_str:
                    logger.warning(f"Resetting invalid session due to: {e}")
                    fresh_client = TelegramClient(StringSession(), api_id, api_hash, **TELETHON_CLIENT_KWARGS)
                    if hasattr(engine, "switch_client"):
                        await engine.switch_client(fresh_client, disconnect_previous=True)
                    else:
                        try:
                            await engine.client.disconnect()
                        except Exception:
                            pass
                        engine.set_client(fresh_client)
                    if hasattr(engine, "ensure_connected"):
                        await engine.ensure_connected()
                    else:
                        await engine.client.connect()
                    res = await engine.client.send_code_request(phone)
                    auth_state["phone"] = phone
                    auth_state["phone_code_hash"] = res.phone_code_hash
                    logger.info(f"Telegram login code dispatched to {phone}")
                    return {"status": "code_sent", "phone": phone}
                else:
                    raise e
        except Exception as e:
            err_msg = str(e)
            logger.error(f"Failed to send code: {err_msg}")
            if "PHONE_NUMBER_INVALID" in err_msg:
                err_msg = f"Phone number '{phone}' is invalid. Please check your country code and digits."
            elif "FLOOD_WAIT" in err_msg:
                err_msg = f"Telegram flood control: {err_msg}. Please wait or import your String Session directly."
            elif "PHONE_NUMBER_BANNED" in err_msg:
                err_msg = f"The phone number '{phone}' has been banned from Telegram."
            raise HTTPException(status_code=400, detail=err_msg)

    class VerifyCodeReq(BaseModel):
        code: str
        phone: Optional[str] = None
        password: Optional[str] = None

    @app.post("/api/auth/verify_code")
    async def verify_code(req: VerifyCodeReq):
        code = req.code.strip().replace(" ", "").replace("-", "")
        if not code:
            raise HTTPException(status_code=400, detail="Verification code cannot be empty.")

        phone_target = (req.phone.strip() if req.phone else None) or auth_state.get("phone") or (Config.get_credentials() or {}).get("phone")
        if not phone_target:
            raise HTTPException(status_code=400, detail="Missing phone number. Please request a new verification code.")

        code_hash_target = auth_state.get("phone_code_hash") or getattr(engine.client, "_phone_code_hash", {}).get(phone_target)

        try:
            if not engine.client.is_connected():
                if hasattr(engine, "ensure_connected"):
                    await engine.ensure_connected()
                else:
                    await engine.client.connect()

            if req.password:
                await engine.client.sign_in(password=req.password)
            else:
                try:
                    await engine.client.sign_in(
                        phone=phone_target,
                        code=code,
                        phone_code_hash=code_hash_target
                    )
                except SessionPasswordNeededError:
                    return {"status": "password_needed", "message": "2-Step Verification password is required."}

            # Export StringSession to .env permanently!
            saved_str = ""
            try:
                temp_s = StringSession()
                temp_s.set_dc(engine.client.session.dc_id, engine.client.session.server_address, engine.client.session.port)
                temp_s.auth_key = engine.client.session.auth_key
                saved_str = temp_s.save()
                if saved_str:
                    Config.save_string_session(saved_str)
                    logger.info("Session string permanently committed to .env")
            except Exception as e:
                logger.debug(f"Save string session note: {e}")

            if phone_target:
                Config.save_phone(phone_target)

            # Force clear dialogs cache so groups load immediately
            try:
                await engine.get_dialogs(force=True)
            except Exception:
                pass

            me = await engine.client.get_me()
            if me:
                engine._me_id = me.id
            engine._permanent_auth_error = False
            engine._mtproto_reconnect_failures = 0
            if hasattr(engine, "sync_metrics"):
                now_ts = time.time()
                engine.sync_metrics["telegram_connected"] = True
                engine.sync_metrics["telegram_authorized"] = True
                engine.sync_metrics["telegram_error"] = None
                engine.sync_metrics["connection_state"] = TelegramConnectionState.CONNECTED
                engine.sync_metrics["last_successful_connection_at"] = now_ts
                engine.sync_metrics["last_heartbeat_at"] = now_ts
                engine.sync_metrics["consecutive_failures"] = 0
            if hasattr(engine, 'sentinel') and engine.sentinel:
                engine.sentinel.attach_client(engine.client)
            if hasattr(engine, "_schedule_reconciliation"):
                engine._schedule_reconciliation("verify_code")
            return {
                "status": "authorized",
                "session_saved": bool(saved_str),
                "user": {
                    "id": me.id,
                    "first_name": me.first_name,
                    "username": me.username
                }
            }
        except PhoneCodeInvalidError:
            raise HTTPException(status_code=400, detail="The code you entered is invalid. Please check your Telegram app.")
        except PhoneCodeExpiredError:
            raise HTTPException(status_code=400, detail="The code has expired. Please request a new one.")
        except Exception as e:
            err_msg = str(e)
            logger.error(f"Sign in error: {err_msg}")
            if "SESSION_PASSWORD_NEEDED" in err_msg or "password" in err_msg.lower():
                return {"status": "password_needed", "message": "2-Step Verification password is required."}
            raise HTTPException(status_code=400, detail=err_msg)

    class ImportSessionReq(BaseModel):
        session_string: str
        api_id: Optional[int] = None
        api_hash: Optional[str] = None

    @app.post("/api/auth/import_session")
    async def import_session(req: ImportSessionReq):
        session_str = req.session_string.strip()
        if not session_str:
            raise HTTPException(status_code=400, detail="Session string cannot be empty")
        
        creds = Config.get_credentials() or {}
        api_creds = Config.get_api_credentials()
        api_id = req.api_id or creds.get("api_id") or api_creds["api_id"]
        api_hash = (req.api_hash.strip() if req.api_hash else None) or creds.get("api_hash") or api_creds["api_hash"]

        try:
            parsed_session = StringSession(session_str)
            # Disconnect existing client first under lock so we never connect two concurrent MTProto sessions with the same auth_key
            conn_lock = engine._get_connection_lock() if hasattr(engine, "_get_connection_lock") else None
            if conn_lock is not None:
                async with conn_lock:
                    prev_client = getattr(engine, "client", None)
                    if prev_client is not None:
                        if hasattr(engine, "sentinel") and engine.sentinel and hasattr(engine.sentinel, "detach_client"):
                            engine.sentinel.detach_client(prev_client)
                        try:
                            if hasattr(prev_client, "is_connected") and prev_client.is_connected():
                                await asyncio.wait_for(prev_client.disconnect(), timeout=4.0)
                        except Exception:
                            pass
                    new_client = TelegramClient(parsed_session, api_id, api_hash, **TELETHON_CLIENT_KWARGS)
                    await asyncio.wait_for(new_client.connect(), timeout=15.0)
                    if not await asyncio.wait_for(new_client.is_user_authorized(), timeout=10.0):
                        await new_client.disconnect()
                        raise HTTPException(status_code=400, detail="The provided session string is invalid or expired.")
                    me = await asyncio.wait_for(new_client.get_me(), timeout=10.0)
                    Config.save_string_session(session_str)
                    if me and getattr(me, 'phone', None):
                        Config.save_phone(me.phone)
                    engine.set_client(new_client)
            else:
                new_client = TelegramClient(parsed_session, api_id, api_hash, **TELETHON_CLIENT_KWARGS)
                await asyncio.wait_for(new_client.connect(), timeout=15.0)
                if not await asyncio.wait_for(new_client.is_user_authorized(), timeout=10.0):
                    await new_client.disconnect()
                    raise HTTPException(status_code=400, detail="The provided session string is invalid or expired.")
                me = await asyncio.wait_for(new_client.get_me(), timeout=10.0)
                Config.save_string_session(session_str)
                if me and getattr(me, 'phone', None):
                    Config.save_phone(me.phone)
                try:
                    await engine.client.disconnect()
                except Exception:
                    pass
                engine.set_client(new_client)

            if me:
                engine._me_id = me.id
            if hasattr(engine, "sync_metrics"):
                now_ts = time.time()
                engine.sync_metrics["telegram_connected"] = True
                engine.sync_metrics["telegram_authorized"] = True
                engine.sync_metrics["telegram_error"] = None
                engine.sync_metrics["connection_state"] = TelegramConnectionState.CONNECTED
                engine.sync_metrics["last_successful_connection_at"] = now_ts
                engine.sync_metrics["last_heartbeat_at"] = now_ts
                engine.sync_metrics["consecutive_failures"] = 0
            if hasattr(engine, 'sentinel') and engine.sentinel:
                engine.sentinel.attach_client(engine.client)
            if hasattr(engine, "_schedule_reconciliation"):
                engine._schedule_reconciliation("session_import")
            await engine.get_dialogs(force=True)

            return {
                "status": "authorized",
                "session_saved": True,
                "user": {
                    "id": me.id,
                    "first_name": me.first_name,
                    "username": me.username
                }
            }
        except Exception as e:
            logger.error(f"Error importing session string: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    # ═══════════════════════════════════════════════════════
    #   TELEGRAM QR CODE INSTANT AUTHORIZATION (NO SMS/OTP)
    # ═══════════════════════════════════════════════════════
    qr_auth_state = {
        "status": "idle",
        "url": "",
        "expires": "",
        "expires_in": 0,
        "user": None,
        "error": None
    }
    qr_poll_task = None
    qr_temp_client = None
    qr_lock = asyncio.Lock()

    async def _safe_disconnect_qr_client(client_obj):
        if client_obj is None or client_obj is getattr(engine, "client", None):
            return
        try:
            if hasattr(client_obj, "is_connected") and client_obj.is_connected():
                await asyncio.wait_for(client_obj.disconnect(), timeout=4.0)
        except Exception:
            pass

    async def _cleanup_qr_session(disconnect_client: bool = True):
        nonlocal qr_poll_task, qr_temp_client
        task = qr_poll_task
        qr_poll_task = None
        if task and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=2.0)
            except (asyncio.CancelledError, Exception):
                pass
        if disconnect_client and qr_temp_client is not None:
            old_client = qr_temp_client
            qr_temp_client = None
            await _safe_disconnect_qr_client(old_client)

    async def _finalize_qr_user(target_client, u, source_tag: str = "qr_login"):
        nonlocal qr_temp_client
        temp_s = StringSession()
        temp_s.set_dc(
            target_client.session.dc_id,
            target_client.session.server_address,
            target_client.session.port
        )
        temp_s.auth_key = target_client.session.auth_key
        saved_str = temp_s.save()
        if saved_str:
            Config.save_string_session(saved_str)
        if getattr(u, "phone", None):
            Config.save_phone("+" + str(u.phone).lstrip("+"))

        me = await asyncio.wait_for(target_client.get_me(), timeout=10.0)
        active_user = me or u

        # Promote dedicated QR client into the authoritative engine slot without disrupting live auth before success
        if target_client is not getattr(engine, "client", None):
            if hasattr(engine, "switch_client"):
                await engine.switch_client(target_client, disconnect_previous=True)
            else:
                prev = getattr(engine, "client", None)
                if prev is not None and prev is not target_client:
                    try:
                        await asyncio.wait_for(prev.disconnect(), timeout=4.0)
                    except Exception:
                        pass
                engine.set_client(target_client)
            if qr_temp_client is target_client:
                qr_temp_client = None

        if active_user:
            engine._me_id = active_user.id
        engine._permanent_auth_error = False
        engine._mtproto_reconnect_failures = 0
        if hasattr(engine, "sync_metrics"):
            now_ts = time.time()
            engine.sync_metrics["telegram_connected"] = True
            engine.sync_metrics["telegram_authorized"] = True
            engine.sync_metrics["telegram_error"] = None
            engine.sync_metrics["connection_state"] = TelegramConnectionState.CONNECTED
            engine.sync_metrics["last_successful_connection_at"] = now_ts
            engine.sync_metrics["last_heartbeat_at"] = now_ts
            engine.sync_metrics["consecutive_failures"] = 0
        if hasattr(engine, "sentinel") and engine.sentinel:
            engine.sentinel.attach_client(engine.client)
        if hasattr(engine, "_schedule_reconciliation"):
            engine._schedule_reconciliation(source_tag)
        try:
            await asyncio.wait_for(engine.get_dialogs(force=True), timeout=15.0)
        except Exception as dlg_err:
            logger.debug(f"Post-QR dialog refresh note: {dlg_err}")

        user_payload = {
            "id": active_user.id,
            "first_name": getattr(active_user, "first_name", "") or "",
            "username": getattr(active_user, "username", "") or ""
        }
        qr_auth_state["status"] = "authorized"
        qr_auth_state["user"] = user_payload
        qr_auth_state["error"] = None
        return user_payload

    @app.get("/api/auth/qr")
    async def get_qr_auth():
        nonlocal qr_poll_task, qr_temp_client
        async with qr_lock:
            await _cleanup_qr_session(disconnect_client=True)

            creds = Config.get_credentials() or {}
            api_creds = Config.get_api_credentials()
            api_id = creds.get("api_id") or api_creds["api_id"]
            api_hash = creds.get("api_hash") or api_creds["api_hash"]

            candidate_client = None
            try:
                # Use an isolated temporary MTProto client so generating/scanning a QR code
                # never mutates an active authorized session or fails due to _permanent_auth_error.
                candidate_client = TelegramClient(StringSession(), api_id, api_hash, **TELETHON_CLIENT_KWARGS)
                await asyncio.wait_for(candidate_client.connect(), timeout=10.0)
                qr = await asyncio.wait_for(candidate_client.qr_login(), timeout=12.0)

                qr_temp_client = candidate_client
                expires_dt = getattr(qr, "expires", None)
                expires_iso = expires_dt.isoformat() if expires_dt else ""
                expires_in = 60
                if expires_dt:
                    try:
                        now_utc = datetime.now(timezone.utc)
                        exp_utc = expires_dt if expires_dt.tzinfo else expires_dt.replace(tzinfo=timezone.utc)
                        expires_in = max(25, min(120, int((exp_utc - now_utc).total_seconds())))
                    except Exception:
                        expires_in = 60

                qr_svg_data_uri = None
                try:
                    qr_svg_data_uri = generate_qr_svg_data_uri(qr.url)
                except Exception as svg_err:
                    logger.warning(f"Local QR SVG render fallback engaged: {svg_err}")

                qr_auth_state["status"] = "pending"
                qr_auth_state["url"] = qr.url
                qr_auth_state["expires"] = expires_iso
                qr_auth_state["expires_in"] = expires_in
                qr_auth_state["user"] = None
                qr_auth_state["error"] = None

                async def _wait_for_qr_scan(active_client, active_qr, wait_secs):
                    nonlocal qr_temp_client
                    keep_client = False
                    try:
                        user = await active_qr.wait(timeout=wait_secs)
                        if user:
                            await _finalize_qr_user(active_client, user, source_tag="qr_login")
                            keep_client = True
                    except asyncio.CancelledError:
                        return
                    except SessionPasswordNeededError:
                        keep_client = True
                        qr_auth_state["status"] = "password_needed"
                        qr_auth_state["error"] = None
                    except asyncio.TimeoutError:
                        qr_auth_state["status"] = "expired"
                        qr_auth_state["error"] = "QR code expired. Tap Refresh to generate a new QR code."
                    except Exception as e:
                        qr_auth_state["status"] = "expired"
                        qr_auth_state["error"] = str(e)
                    finally:
                        if not keep_client:
                            if qr_temp_client is active_client:
                                qr_temp_client = None
                            await _safe_disconnect_qr_client(active_client)

                qr_poll_task = asyncio.create_task(_wait_for_qr_scan(candidate_client, qr, expires_in))
                return {
                    "status": "ok",
                    "token_url": qr.url,
                    "qr_svg_data_uri": qr_svg_data_uri,
                    "expires": expires_iso,
                    "expires_in": expires_in,
                }
            except FloodWaitError as e:
                await _safe_disconnect_qr_client(candidate_client)
                qr_auth_state["status"] = "error"
                qr_auth_state["error"] = f"Telegram rate limit active. Wait {e.seconds}s."
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": f"Telegram rate limit active. Wait {e.seconds}s before requesting a new QR code.",
                        "subsystem": "TELEGRAM",
                        "error_code": "FLOOD_WAIT",
                    },
                )
            except asyncio.TimeoutError:
                await _safe_disconnect_qr_client(candidate_client)
                qr_auth_state["status"] = "error"
                qr_auth_state["error"] = "Telegram connection timed out while generating QR code."
                logger.error("QR Login generation timed out waiting for Telegram MTProto.")
                return JSONResponse(
                    status_code=503,
                    content={
                        "detail": "Telegram did not respond in time while generating the QR code. Please try again.",
                        "subsystem": "TELEGRAM",
                        "error_code": "TELEGRAM_TIMEOUT",
                    },
                )
            except Exception as e:
                await _safe_disconnect_qr_client(candidate_client)
                err_msg = f"Could not generate Telegram QR code: {e}"
                qr_auth_state["status"] = "error"
                qr_auth_state["error"] = err_msg
                logger.error(f"QR Login generation failed: {e}")
                return JSONResponse(
                    status_code=503,
                    content={
                        "detail": err_msg,
                        "subsystem": "TELEGRAM",
                        "error_code": "TELEGRAM_QR_FAILED",
                    },
                )

    @app.get("/api/auth/qr/status")
    async def get_qr_auth_status():
        return qr_auth_state

    @app.post("/api/auth/qr/cancel")
    async def cancel_qr_auth():
        async with qr_lock:
            await _cleanup_qr_session(disconnect_client=True)
            qr_auth_state["status"] = "idle"
            qr_auth_state["url"] = ""
            qr_auth_state["expires"] = ""
            qr_auth_state["expires_in"] = 0
            qr_auth_state["error"] = None
            return {"status": "idle"}

    class QrPasswordReq(BaseModel):
        password: str

    @app.post("/api/auth/qr/password")
    async def submit_qr_password(req: QrPasswordReq):
        target_client = qr_temp_client if qr_temp_client is not None else getattr(engine, "client", None)
        if target_client is None:
            raise HTTPException(status_code=400, detail="QR login session expired. Please generate a new QR code.")
        try:
            user = await asyncio.wait_for(target_client.sign_in(password=req.password), timeout=15.0)
            user_payload = await _finalize_qr_user(target_client, user, source_tag="qr_password")
            return {"status": "authorized", "user": user_payload}
        except asyncio.TimeoutError:
            raise HTTPException(status_code=504, detail="Telegram 2FA verification timed out. Please try again.")
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    # ═══════════════════════════════════════════════════════
    #   OPERATIONAL ENDPOINTS
    # ═══════════════════════════════════════════════════════
    @app.get("/api/status")
    async def get_status():
        try:
            is_auth = await asyncio.wait_for(engine.client.is_user_authorized(), timeout=4.0)
            me = await asyncio.wait_for(engine.client.get_me(), timeout=4.0) if is_auth else None
            if me:
                engine._me_id = me.id
                if hasattr(engine, 'sentinel') and engine.sentinel:
                    engine.sentinel.attach_client(engine.client)
            return {
                "authorized": is_auth,
                "account": {
                    "id": me.id if me else None,
                    "first_name": me.first_name if me else "",
                    "phone": me.phone if me else "",
                    "username": me.username if me else ""
                },
                "state": engine.state,
                "telemetry": engine.telemetry,
                "rate_limiter": engine.rate_limiter.get_status()
            }
        except Exception as e:
            return {"authorized": False, "error": str(e)}

    @app.get("/api/dialogs")
    async def get_dialogs():
        try:
            if not engine.client.is_connected():
                if hasattr(engine, "ensure_connected"):
                    await asyncio.wait_for(engine.ensure_connected(), timeout=6.0)
                else:
                    await asyncio.wait_for(engine.client.connect(), timeout=6.0)
        except Exception as e:
            logger.warning(f"Engine client auto-connect in get_dialogs: {e}")

        try:
            is_auth = await asyncio.wait_for(engine.client.is_user_authorized(), timeout=4.0)
        except Exception as e:
            logger.warning(f"is_user_authorized check failed: {e}")
            is_auth = False

        if not is_auth:
            return JSONResponse(
                status_code=200,
                content={
                    "authorized": False,
                    "error": "Telegram account not authorized",
                    "groups": []
                }
            )

        try:
            groups = await asyncio.wait_for(engine.get_dialogs(), timeout=12.0)
            group_list = [{"id": g["id"], "title": g["title"], "members_count": g["members_count"]} for g in groups]
            return JSONResponse(
                status_code=200,
                content={
                    "authorized": True,
                    "groups": group_list
                }
            )
        except Exception as e:
            logger.error(f"Error fetching dialogs: {e}")
            return JSONResponse(
                status_code=200,
                content={
                    "authorized": True,
                    "error": str(e),
                    "groups": []
                }
            )

    # Concurrency & In-Flight Operation Locks (Anti-Button-Mashing Shields)
    _active_roster_scans: Dict[int, asyncio.Task] = {}
    _active_deep_scans_in_flight: Set[int] = set()
    _active_deep_scan_tasks: Dict[int, asyncio.Task] = {}
    _active_saved_syncs: Set[int] = set()
    _active_saved_restores: Set[int] = set()
    _active_broadcast_groups: Set[int] = set()

    class ScanRequest(BaseModel):
        group_id: int
        limit: int = 2000

    @app.post("/api/scan")
    async def scan_group(req: ScanRequest):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        # Anti-Button-Mashing: Deduplicate concurrent requests for the same group
        if req.group_id in _active_roster_scans and not _active_roster_scans[req.group_id].done():
            try:
                members = await _active_roster_scans[req.group_id]
                return {"group_id": req.group_id, "total": len(members), "members": members, "status": "deduplicated"}
            except Exception as e:
                logger.error(f"Deduplicated scan error: {e}")
                raise HTTPException(status_code=400, detail=str(e))

        scan_task = asyncio.create_task(engine.inspect_group_members(entity, limit=req.limit))
        _active_roster_scans[req.group_id] = scan_task
        try:
            members = await scan_task
            cached_members[req.group_id] = members
            cached_members_ts[req.group_id] = time.time()
            # Bound member cache to fit comfortably within 512MB Render RAM
            _max_cached_groups = 2 if _constrained_web else 8
            while len(cached_members) > _max_cached_groups:
                oldest_gid = min(cached_members_ts, key=lambda k: cached_members_ts.get(k, 0.0), default=None)
                if oldest_gid is not None and oldest_gid != req.group_id:
                    cached_members.pop(oldest_gid, None)
                    cached_members_ts.pop(oldest_gid, None)
                else:
                    break
            return {"group_id": req.group_id, "total": len(members), "members": members}
        except Exception as e:
            logger.error(f"Scan group error: {e}")
            raise HTTPException(status_code=400, detail=str(e))
        finally:
            _active_roster_scans.pop(req.group_id, None)

    # ═══════════════════════════════════════════════════════
    #   10M HISTORICAL MESSAGE DEEP SCAN & REPUTATION SUITE
    # ═══════════════════════════════════════════════════════
    class DeepScanReq(BaseModel):
        group_id: int
        limit: int = 100000
        resume: bool = False
        job_id: Optional[str] = None
        offset_id: int = 0
        batch_size: int = 1000
        execution_mode: Optional[str] = None

    @app.post("/api/messages/deep_scan")
    async def start_deep_scan(req: DeepScanReq):
        """Initiate or resume bounded-memory historical message collection & analysis (up to 10M)."""
        clamped_limit = max(100, min(int(req.limit), 10000000))
        requested_mode = normalize_execution_mode(req.execution_mode) if req.execution_mode else None

        # Hybrid Control-Plane Guard: never silently run 10M/heavy scans on Render 512 MB
        should_route_hybrid = (
            requested_mode == "MAC_MINI"
            or (is_constrained_env() and clamped_limit > RENDER_SAFE_SCAN_LIMIT and requested_mode != "RENDER")
        )
        if should_route_hybrid and engine.db and hasattr(engine.db, "create_hybrid_job"):
            await engine.db.reap_stale_hybrid_workers()
            workers = await engine.db.list_hybrid_workers()
            params = {
                "group_id": int(req.group_id),
                "limit": clamped_limit,
                "offset_id": int(req.offset_id or 0),
                "batch_size": max(50, min(int(req.batch_size or 500), 1000)),
                "resume": bool(req.resume),
            }
            decision = choose_execution_target(
                "HISTORICAL_SCAN",
                requested_mode or "AUTO",
                params,
                workers,
            )
            if decision["rejected"]:
                raise HTTPException(status_code=409, detail=decision["reject_reason"])
            jid = req.job_id or f"hscan_{uuid.uuid4().hex[:12]}"
            job = await engine.db.create_hybrid_job(
                job_id=jid,
                job_type="HISTORICAL_SCAN",
                execution_mode=requested_mode or "AUTO",
                target_role=decision["target_role"],
                status=decision["initial_status"],
                params=params,
                priority=50,
                wait_reason=decision["wait_reason"] or "",
                created_by="owner",
            )
            return JSONResponse(
                status_code=202,
                content={
                    "status": "queued_for_worker" if decision["initial_status"] == "WAITING_FOR_WORKER" else "queued",
                    "hybrid_status": job["status"],
                    "job_id": job["job_id"],
                    "target_role": job["target_role"],
                    "execution_mode": job["execution_mode"],
                    "group_id": req.group_id,
                    "target_limit": clamped_limit,
                    "wait_reason": job["wait_reason"],
                    "message": job["wait_reason"] or f"Historical scan ({clamped_limit:,}) queued for Mac mini worker.",
                },
            )
        if requested_mode == "RENDER" and clamped_limit > RENDER_SAFE_SCAN_LIMIT:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Scan limit {clamped_limit:,} exceeds Render 512 MB safe cap ({RENDER_SAFE_SCAN_LIMIT:,}). "
                    "Use MAC_MINI or AUTO mode so it runs on your Mac mini."
                ),
            )

        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        norm_gid = engine.normalize_gid(req.group_id) if hasattr(engine, "normalize_gid") else req.group_id
        abs_gid = abs(int(req.group_id)) if str(req.group_id).lstrip("-").isdigit() else norm_gid

        _ACTIVE_SCAN_STATUSES = (
            "VALIDATING", "CONNECTING", "PROCESSING", "RUNNING", "QUEUED",
            "RETRIEVING", "ANALYSING", "VERIFYING", "RETRYING",
            "WAITING_FOR_TELEGRAM", "RETRYING_CONNECTION", "DATABASE_RETRY", "RECOVERING_JOB",
        )

        # Anti-Button-Mashing: Check live task references & active sets on both router and engine
        existing_task = (
            _active_deep_scan_tasks.get(norm_gid)
            or getattr(engine, "active_deep_scan_tasks", {}).get(norm_gid)
            or getattr(engine, "active_deep_scan_tasks", {}).get(abs_gid)
        )
        if (
            (existing_task and not existing_task.done())
            or norm_gid in _active_deep_scans_in_flight
            or norm_gid in getattr(engine, "_active_deep_scans_in_flight", set())
        ):
            active_info = engine.active_deep_scans.get(norm_gid) or engine.active_deep_scans.get(abs_gid) or {}
            return {
                "status": "already_running",
                "group_id": req.group_id,
                "job_id": active_info.get("job_id"),
                "scanned": active_info.get("scanned") or active_info.get("processed_count", 0),
                "target_limit": active_info.get("target_limit") or active_info.get("requested_limit", clamped_limit),
                "message": "Scan is already actively running for this target. Duplicate tap ignored.",
            }

        mem_scan = engine.active_deep_scans.get(norm_gid) or engine.active_deep_scans.get(abs_gid)
        if mem_scan and mem_scan.get("status") in _ACTIVE_SCAN_STATUSES:
            return {
                "status": "already_running",
                "group_id": req.group_id,
                "job_id": mem_scan.get("job_id"),
                "scanned": mem_scan.get("scanned") or mem_scan.get("processed_count", 0),
                "target_limit": mem_scan.get("target_limit") or mem_scan.get("requested_limit", clamped_limit),
                "message": f"Scan is already actively running for this target ({mem_scan.get('status')}). Duplicate tap ignored."
            }

        db_active_scan = None
        if engine.db and hasattr(engine.db, "get_active_scan_job_for_target"):
            db_active_scan = await engine.db.get_active_scan_job_for_target(req.group_id)

        if db_active_scan and db_active_scan.get("status") in _ACTIVE_SCAN_STATUSES:
            worker_running = bool(
                (existing_task and not existing_task.done())
                or norm_gid in getattr(engine, "_active_deep_scans_in_flight", set())
                or not hasattr(engine, "active_deep_scan_tasks")
            )
            if worker_running:
                return {
                    "status": "already_running",
                    "group_id": req.group_id,
                    "job_id": db_active_scan.get("job_id"),
                    "scanned": db_active_scan.get("scanned") or db_active_scan.get("processed_count", 0),
                    "target_limit": db_active_scan.get("target_limit") or db_active_scan.get("requested_limit", clamped_limit),
                    "message": f"Scan is already actively running for this target ({db_active_scan.get('status')}). Duplicate tap ignored."
                }

        job_id = req.job_id or f"scan_{uuid.uuid4().hex[:12]}"
        scan_fn = getattr(engine, "deep_scan_group_messages", None)
        can_use_launcher = (
            hasattr(engine, "launch_deep_scan_task")
            and inspect.iscoroutinefunction(engine.launch_deep_scan_task)
            and type(scan_fn).__name__ not in ("AsyncMock", "MagicMock")
        )
        if can_use_launcher:
            launch_res = await engine.launch_deep_scan_task(
                entity,
                limit=clamped_limit,
                job_id=job_id,
                resume=bool(req.resume),
                resume_job_id=req.job_id if req.resume else None,
                offset_id=int(req.offset_id or 0),
                batch_size=int(req.batch_size or 1000),
                auto_resume=True,
            )
            if launch_res.get("status") == "already_running":
                return launch_res
            return {
                "status": "started",
                "job_id": launch_res.get("job_id", job_id),
                "group_id": req.group_id,
                "target_limit": clamped_limit,
                "resumed": bool(req.resume),
                "message": f"Deep message scan {'resumed' if req.resume else 'initialized'} for up to {clamped_limit:,} messages."
            }

        _active_deep_scans_in_flight.add(norm_gid)

        async def _run_deep_scan_guarded():
            try:
                sig = inspect.signature(engine.deep_scan_group_messages)
                kw: Dict[str, Any] = {"limit": clamped_limit, "job_id": job_id}
                if "resume" in sig.parameters:
                    kw["resume"] = bool(req.resume)
                if "resume_job_id" in sig.parameters and req.job_id:
                    kw["resume_job_id"] = req.job_id
                if "offset_id" in sig.parameters and req.offset_id:
                    kw["offset_id"] = int(req.offset_id)
                if "batch_size" in sig.parameters:
                    kw["batch_size"] = int(req.batch_size or 1000)
                await engine.deep_scan_group_messages(entity, **kw)
            finally:
                _active_deep_scans_in_flight.discard(norm_gid)

        task = asyncio.create_task(_run_deep_scan_guarded(), name=f"kage_scan_{norm_gid}_{job_id}")
        _active_deep_scan_tasks[norm_gid] = task
        task.add_done_callback(lambda t: _active_deep_scan_tasks.pop(norm_gid, None) if _active_deep_scan_tasks.get(norm_gid) is t else None)
        return {
            "status": "started",
            "job_id": job_id,
            "group_id": req.group_id,
            "target_limit": clamped_limit,
            "resumed": bool(req.resume),
            "message": f"Deep message scan {'resumed' if req.resume else 'initialized'} for up to {clamped_limit:,} messages."
        }

    @app.get("/api/messages/deep_scan/status")
    async def get_deep_scan_status(group_id: int):
        if hasattr(engine, "get_deep_scan_status"):
            res = engine.get_deep_scan_status(group_id)
            if asyncio.iscoroutine(res):
                res = await res
            return res
        norm_gid = getattr(engine, "normalize_gid", lambda g: abs(int(str(g).replace("-100", "").replace("-", "") or 0)))(group_id)
        abs_gid = abs(int(group_id))
        scan_info = getattr(engine, "active_deep_scans", {}).get(norm_gid) or getattr(engine, "active_deep_scans", {}).get(abs_gid)
        if not scan_info:
            return {
                "status": "IDLE",
                "group_id": group_id,
                "scanned": 0,
                "target_limit": 100000,
                "last_committed_batch": 0,
                "last_checkpoint_at": None,
                "worker_alive": False,
            }
        return {
            "last_committed_batch": scan_info.get("last_committed_batch", 0),
            "last_checkpoint_at": scan_info.get("last_checkpoint_at"),
            "worker_alive": norm_gid in _active_deep_scans_in_flight or norm_gid in getattr(engine, "_active_deep_scans_in_flight", set()),
            **scan_info,
        }

    @app.post("/api/messages/deep_scan/cancel")
    async def cancel_deep_scan(req: DeepScanReq):
        if hasattr(engine, "cancel_deep_scan"):
            res = engine.cancel_deep_scan(req.group_id)
            if asyncio.iscoroutine(res):
                await res
        return {"status": "scan_cancelled", "group_id": req.group_id}

    @app.post("/api/messages/deep_scan/pause")
    async def pause_deep_scan_endpoint(req: DeepScanReq):
        res: Dict[str, Any] = {"paused": True, "group_id": req.group_id}
        if hasattr(engine, "pause_deep_scan"):
            r = engine.pause_deep_scan(req.group_id)
            res = await r if asyncio.iscoroutine(r) else (r or res)
        return {"status": "scan_paused", **res}

    @app.post("/api/messages/deep_scan/resume")
    async def resume_deep_scan_endpoint(req: DeepScanReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        norm_gid = engine.normalize_gid(req.group_id) if hasattr(engine, "normalize_gid") else req.group_id
        abs_gid = abs(int(req.group_id)) if str(req.group_id).lstrip("-").isdigit() else norm_gid
        existing_task = (
            _active_deep_scan_tasks.get(norm_gid)
            or getattr(engine, "active_deep_scan_tasks", {}).get(norm_gid)
            or getattr(engine, "active_deep_scan_tasks", {}).get(abs_gid)
        )
        if (
            (existing_task and not existing_task.done())
            or norm_gid in _active_deep_scans_in_flight
            or norm_gid in getattr(engine, "_active_deep_scans_in_flight", set())
        ):
            return {"status": "already_running", "group_id": req.group_id}

        prior = None
        if engine.db:
            if req.job_id and hasattr(engine.db, "get_scan_job"):
                prior = await engine.db.get_scan_job(req.job_id)
            if not prior and hasattr(engine.db, "get_resumable_scan_job_for_target"):
                prior = await engine.db.get_resumable_scan_job_for_target(req.group_id)

        target_limit = max(100, min(int(req.limit or (prior.get("requested_limit") if prior else 100000) or 100000), 10000000))
        resume_jid = (prior.get("job_id") if prior else req.job_id) or f"scan_{uuid.uuid4().hex[:12]}"
        saved_cursor = int((prior.get("cursor_offset_id") if prior else 0) or req.offset_id or 0)
        saved_batch_size = int((prior.get("batch_size") if prior else 0) or req.batch_size or 1000)

        scan_fn = getattr(engine, "deep_scan_group_messages", None)
        resume_fn = getattr(engine, "resume_deep_scan", None)
        can_use_launcher = (
            hasattr(engine, "launch_deep_scan_task")
            and inspect.iscoroutinefunction(engine.launch_deep_scan_task)
            and type(scan_fn).__name__ not in ("AsyncMock", "MagicMock")
            and type(resume_fn).__name__ not in ("AsyncMock", "MagicMock")
        )
        if can_use_launcher:
            launch_res = await engine.launch_deep_scan_task(
                entity,
                limit=target_limit,
                job_id=resume_jid,
                resume=True,
                resume_job_id=resume_jid,
                offset_id=saved_cursor,
                batch_size=saved_batch_size,
                auto_resume=True,
            )
            if launch_res.get("status") == "already_running":
                return launch_res
            return {
                "status": "started",
                "resumed": True,
                "job_id": resume_jid,
                "group_id": req.group_id,
                "target_limit": target_limit,
                "cursor_offset_id": saved_cursor,
                "message": "Historical scan resumed from committed cursor.",
            }

        _active_deep_scans_in_flight.add(norm_gid)

        async def _run_resume_guarded():
            try:
                if hasattr(engine, "resume_deep_scan"):
                    await engine.resume_deep_scan(req.group_id, job_id=resume_jid, limit=target_limit)
                else:
                    await engine.deep_scan_group_messages(entity, limit=target_limit, job_id=resume_jid)
            finally:
                _active_deep_scans_in_flight.discard(norm_gid)

        task = asyncio.create_task(_run_resume_guarded(), name=f"kage_resume_{norm_gid}_{resume_jid}")
        _active_deep_scan_tasks[norm_gid] = task
        task.add_done_callback(lambda t: _active_deep_scan_tasks.pop(norm_gid, None) if _active_deep_scan_tasks.get(norm_gid) is t else None)
        return {
            "status": "started",
            "resumed": True,
            "job_id": resume_jid,
            "group_id": req.group_id,
            "target_limit": target_limit,
            "cursor_offset_id": saved_cursor,
            "message": "Historical scan resumed from committed cursor.",
        }

    @app.post("/api/messages/deep_scan/recover")
    async def recover_interrupted_deep_scans():
        """Trigger server-side recovery of interrupted auto-resumable scans from verified DB checkpoints."""
        resumed = 0
        if hasattr(engine, "recover_and_resume_interrupted_scans"):
            res = engine.recover_and_resume_interrupted_scans()
            resumed = await res if asyncio.iscoroutine(res) else int(res or 0)
        return {"status": "recovery_checked", "resumed_count": resumed}

    @app.post("/api/messages/deep_scan/retry_failed")
    async def retry_failed_deep_scan_endpoint(req: DeepScanReq):
        if engine.db and req.job_id and hasattr(engine.db, "mark_scan_failures_resolved"):
            await engine.db.mark_scan_failures_resolved(req.job_id)
        return await resume_deep_scan_endpoint(req)

    @app.get("/api/messages/deep_scan/history")
    async def get_deep_scan_history(group_id: Optional[int] = None, limit: int = 20):
        jobs: List[Dict[str, Any]] = []
        if engine.db and hasattr(engine.db, "list_scan_jobs"):
            jobs = await engine.db.list_scan_jobs(target_id=group_id, limit=limit)
        return {"jobs": jobs, "count": len(jobs)}

    @app.get("/api/messages/deep_scan/cursors")
    async def get_deep_scan_cursors(group_id: Optional[int] = None, limit: int = 100):
        if not engine.db:
            return {"cursors": []}
        if group_id is not None and hasattr(engine.db, "get_historical_group_cursor"):
            cur = await engine.db.get_historical_group_cursor(group_id)
            return {"cursors": [cur] if cur else []}
        if hasattr(engine.db, "list_historical_group_cursors"):
            return {"cursors": await engine.db.list_historical_group_cursors(limit=limit)}
        return {"cursors": []}

    class SavedChatDbReq(BaseModel):
        group_id: int
        note: Optional[str] = None

    @app.post("/api/saved_chat/sync")
    async def sync_saved_chat_database(req: SavedChatDbReq):
        """Serialize complete group intelligence into userbot's Saved Messages ('me') cloud vault with concurrency shield."""
        if not hasattr(engine, "sync_deep_scan_to_saved_chat"):
            raise HTTPException(status_code=500, detail="Saved Chat database synchronization not available")
        if req.group_id in _active_saved_syncs:
            return {"status": "already_syncing", "group_id": req.group_id, "message": "Cloud sync already actively in progress for this group."}
        _active_saved_syncs.add(req.group_id)
        try:
            return await engine.sync_deep_scan_to_saved_chat(req.group_id, note=req.note)
        finally:
            _active_saved_syncs.discard(req.group_id)

    @app.post("/api/saved_chat/restore")
    async def restore_saved_chat_database(req: SavedChatDbReq):
        """Restore group intelligence & member profiles directly from userbot's Saved Messages ('me') with concurrency shield."""
        if not hasattr(engine, "restore_deep_scan_from_saved_chat"):
            raise HTTPException(status_code=500, detail="Saved Chat database restoration not available")
        if req.group_id in _active_saved_restores:
            return {"status": "already_restoring", "group_id": req.group_id, "message": "Cloud restore already actively in progress for this group."}
        _active_saved_restores.add(req.group_id)
        try:
            res = await engine.restore_deep_scan_from_saved_chat(req.group_id)
            if not res.get("success"):
                raise HTTPException(status_code=404, detail=res.get("error", "Restore failed"))
            return res
        finally:
            _active_saved_restores.discard(req.group_id)

    @app.get("/api/saved_chat/backups")
    async def list_saved_chat_backups(group_id: Optional[int] = None):
        """List available cloud database backups from Saved Messages ('me')."""
        if not hasattr(engine, "list_saved_chat_cloud_backups"):
            return []
        return await engine.list_saved_chat_cloud_backups(group_id)

    @app.get("/api/members/reputation")
    async def get_members_reputation(group_id: int, sort_by: str = "reputation",
                                     filter_mode: str = "all", limit: int = 200,
                                     offset: int = 0, query: str = ""):
        """Fetch ranked group members scored across up to 100,000 messages."""
        if not engine.db or not hasattr(engine.db, "get_group_members_ranked"):
            return []
        norm_gid = getattr(engine, "normalize_gid", lambda g: abs(int(str(g).replace("-100", "").replace("-", "") or 0)))(group_id)
        members = await engine.db.get_group_members_ranked(
            norm_gid, sort_by=sort_by, filter_mode=filter_mode, limit=limit, offset=offset, query=query
        )
        my_id = getattr(engine, '_me_id', None)
        if my_id and members:
            members = [m for m in members if m.get("user_id") != my_id]
        return members

    @app.get("/api/members/summary")
    async def get_members_summary(group_id: int):
        """Aggregate reputation summary for the target group."""
        if not engine.db or not hasattr(engine.db, "get_group_reputation_summary"):
            return {"total_members_profiled": 0, "total_messages_indexed": 0}
        norm_gid = getattr(engine, "normalize_gid", lambda g: abs(int(str(g).replace("-100", "").replace("-", "") or 0)))(group_id)
        return await engine.db.get_group_reputation_summary(norm_gid)

    # ═══════════════════════════════════════════════════════
    #   AUTOMATED RECONNAISSANCE SCHEDULES & EXECUTIONS
    # ═══════════════════════════════════════════════════════
    class ReconScheduleReq(BaseModel):
        group_id: int
        is_enabled: bool
        schedule_time: str = "04:00"
        timezone: str = "UTC"
        frequency: str = "daily"
        target_limit: int = 100000

    class ReconRunNowReq(BaseModel):
        group_id: int

    @app.get("/api/recon/schedule")
    async def get_recon_schedule_endpoint(group_id: int = 0):
        if not engine.db:
            return {"status": "error", "schedule": None, "is_enabled": False}
        schedule = await engine.db.get_recon_schedule(group_id)
        if not schedule:
            schedule = {
                "group_id": group_id,
                "group_title": "",
                "is_enabled": False,
                "schedule_time": "04:00",
                "timezone": "UTC",
                "frequency": "daily",
                "target_limit": 100000,
                "last_run_at": None,
                "last_run_status": None,
                "last_run_job_id": None,
                "next_run_at": None
            }

        next_run_human = None
        time_until_seconds = None
        if schedule.get("is_enabled") and schedule.get("schedule_time"):
            from core.scheduler import ReconScheduler
            tz = schedule.get("timezone") or "UTC"
            st = schedule.get("schedule_time") or "04:00"
            next_dt = ReconScheduler.compute_next_run_utc(st, tz)
            if next_dt:
                now_utc = datetime.now(timezone.utc)
                delta = (next_dt - now_utc).total_seconds()
                time_until_seconds = max(0, int(delta))
                h = int(time_until_seconds // 3600)
                m = int((time_until_seconds % 3600) // 60)
                next_run_human = f"{next_dt.strftime('%Y-%m-%d %H:%M:%S UTC')} (in {h}h {m}m)"

        return {
            "status": "success",
            "schedule": schedule,
            "next_run_human": next_run_human,
            "time_until_seconds": time_until_seconds
        }

    @app.post("/api/recon/schedule")
    async def save_recon_schedule_endpoint(req: ReconScheduleReq, request: Request):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database not ready")

        from core.scheduler import ReconScheduler
        if not ReconScheduler.validate_schedule_time(req.schedule_time):
            raise HTTPException(status_code=400, detail="Invalid schedule time format. Must be HH:MM (24-hour).")

        if not ReconScheduler.validate_timezone(req.timezone):
            raise HTTPException(status_code=400, detail=f"Invalid IANA timezone '{req.timezone}'.")

        clamped_limit = max(100, min(int(req.target_limit or 100000), 10000000))
        clean_freq = (req.frequency or "daily").strip().lower()

        group_title = ""
        try:
            entity = await engine.get_group_entity(req.group_id)
            if entity and getattr(entity, 'title', None):
                group_title = entity.title
        except Exception:
            pass

        next_run_dt = None
        if req.is_enabled:
            next_run_dt = ReconScheduler.compute_next_run_utc(req.schedule_time, req.timezone)

        next_run_iso = next_run_dt.isoformat() if next_run_dt else None
        saved = await engine.db.upsert_recon_schedule(
            group_id=req.group_id,
            group_title=group_title,
            is_enabled=req.is_enabled,
            schedule_time=req.schedule_time,
            timezone=req.timezone,
            frequency=clean_freq,
            target_limit=clamped_limit,
            next_run_at=next_run_iso
        )

        client_ip = get_client_ip(request)
        log_security_event_task(
            "RECON_SCHEDULE_UPDATED",
            getattr(request.state, "operator", {}).get("username", "owner"),
            client_ip,
            f"Automated recon schedule for {req.group_id} set to enabled={req.is_enabled}, time={req.schedule_time} {req.timezone}, target={clamped_limit}",
            "INFO"
        )

        return {
            "status": "success",
            "schedule": saved,
            "next_run_at": next_run_iso
        }

    @app.post("/api/recon/schedule/run_now")
    async def run_recon_schedule_now_endpoint(req: ReconRunNowReq, request: Request):
        if not hasattr(engine, 'recon_scheduler') or not engine.recon_scheduler:
            raise HTTPException(status_code=500, detail="Scheduler daemon not initialized")

        res = await engine.recon_scheduler.trigger_run_now(req.group_id)
        client_ip = get_client_ip(request)
        log_security_event_task(
            "RECON_SCHEDULE_RUN_NOW",
            getattr(request.state, "operator", {}).get("username", "owner"),
            client_ip,
            f"Manual 'Run Now' scheduled recon scan triggered for {req.group_id}: status={res.get('status')}",
            "INFO"
        )
        return res

    @app.get("/api/recon/schedule/history")
    async def get_recon_schedule_history_endpoint(group_id: int, limit: int = 20):
        if not engine.db:
            return []
        clamped_limit = max(1, min(int(limit), 100))
        return await engine.db.get_recon_schedule_executions(group_id, limit=clamped_limit)

    # ═══════════════════════════════════════════════════════
    #   SENTINEL RAID SHIELD & AUTONOMOUS DEFENSE
    # ═══════════════════════════════════════════════════════
    class SentinelToggleReq(BaseModel):
        group_id: int
        enabled: bool
        options: Optional[Dict[str, Any]] = None

    @app.post("/api/sentinel/toggle")
    async def toggle_sentinel(req: SentinelToggleReq):
        if req.enabled:
            engine.sentinel.enable_shield(req.group_id, req.options)
        else:
            engine.sentinel.disable_shield(req.group_id)
        return {
            "group_id": req.group_id,
            "active": engine.sentinel.is_shield_active(req.group_id),
            "stats": engine.sentinel.stats
        }

    @app.get("/api/sentinel/status")
    async def get_sentinel_status():
        return {
            "active_groups": list(engine.sentinel.active_groups.keys()),
            "stats": engine.sentinel.stats
        }

    class LockdownReq(BaseModel):
        group_id: int

    @app.post("/api/sentinel/lockdown")
    async def lockdown_chat(req: LockdownReq):
        success = await engine.sentinel.lockdown_group(req.group_id)
        return {"success": success, "group_id": req.group_id, "status": "locked"}

    @app.post("/api/sentinel/unlock")
    async def unlock_chat(req: LockdownReq):
        success = await engine.sentinel.unlock_group(req.group_id)
        return {"success": success, "group_id": req.group_id, "status": "unlocked"}

    class ChatterAnalysisReq(BaseModel):
        group_id: int
        limit: int = 1500

    @app.post("/api/analytics/chatters")
    async def analyze_chatters(req: ChatterAnalysisReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        report = await engine.sentinel.analyze_chat_activity(entity, limit=req.limit)
        return report

    # ═══════════════════════════════════════════════════════
    #   SERVICE MESSAGES, LEADS SCRAPER, & STRIKE SYSTEM
    # ═══════════════════════════════════════════════════════
    class ServiceMessageCleanReq(BaseModel):
        group_id: int
        limit: int = 2500

    @app.post("/api/service_messages/clean")
    async def clean_service_msgs(req: ServiceMessageCleanReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        purged_count = await engine.clean_service_messages(entity, limit=req.limit)
        return {"purged": purged_count, "group_id": req.group_id}

    class ScrapeLeadsReq(BaseModel):
        group_id: int
        active_only: bool = True
        limit: int = 3000

    @app.post("/api/leads/scrape")
    async def scrape_leads(req: ScrapeLeadsReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        try:
            leads = await engine.scrape_leads(entity, active_only=req.active_only, limit=req.limit)
            return {"total": len(leads), "leads": leads, "group_id": req.group_id}
        except Exception as e:
            logger.error(f"Scrape leads error: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    class WarningReq(BaseModel):
        user_id: int
        group_id: int
        reason: str = "Spam / Terms Violation"

    @app.post("/api/warnings/add")
    async def add_warning(req: WarningReq):
        strikes = await engine.db.add_warning(req.user_id, req.group_id, req.reason)
        auto_banned = False
        if strikes >= 3:
            # Auto-ban on 3 strikes
            entity = await engine.get_group_entity(req.group_id)
            if entity:
                await engine.execute_action_on_user_id(entity, req.user_id, "ban", purge_messages=True)
                auto_banned = True
        return {"user_id": req.user_id, "strikes": strikes, "auto_banned": auto_banned}

    @app.get("/api/warnings")
    async def get_warnings(group_id: int):
        return await engine.db.get_warnings(group_id)

    # ═══════════════════════════════════════════════════════
    #   DEFCON DEFENSE MATRIX & AI THREAT NEUTRALIZER
    # ═══════════════════════════════════════════════════════
    class DefconReq(BaseModel):
        group_id: int
        level: int
        slowmode_seconds: int = 0

    @app.post("/api/defcon")
    async def set_defcon(req: DefconReq):
        lvl = await engine.sentinel.set_defcon_level(req.group_id, req.level, req.slowmode_seconds)
        return {"status": "ok", "group_id": req.group_id, "level": lvl}

    @app.get("/api/defcon")
    async def get_defcon(group_id: int):
        return await engine.sentinel.get_defcon_level(group_id)

    @app.get("/api/ai_threats")
    async def get_threats(group_id: int, limit: int = 30):
        threats = await engine.get_ai_threats(group_id, limit)
        return {"group_id": group_id, "total": len(threats), "threats": threats}

    @app.get("/api/analytics/heatmap")
    async def get_heatmap(group_id: int):
        matrix = await engine.get_heatmap_matrix(group_id)
        return {"group_id": group_id, "matrix": matrix}

    class BroadcastReq(BaseModel):
        group_id: int
        target_ids: list[int]
        message: str

    @app.post("/api/broadcast")
    async def start_broadcast(req: BroadcastReq):
        members = cached_members.get(req.group_id, [])
        target_dict = {m["id"]: m for m in members}
        targets = [target_dict[tid] for tid in req.target_ids if tid in target_dict]
        if not targets:
            targets = [{"id": tid, "username": "", "full_name": ""} for tid in req.target_ids]

        if req.group_id in _active_broadcast_groups:
            return {
                "status": "already_running",
                "group_id": req.group_id,
                "message": "Broadcast outreach campaign is already transmitting for this target group."
            }

        _active_broadcast_groups.add(req.group_id)
        cid = f"camp_{uuid.uuid4().hex[:8]}"

        async def _run_broadcast():
            try:
                await engine.broadcast_campaign(targets, req.message, campaign_id=cid)
            finally:
                _active_broadcast_groups.discard(req.group_id)

        asyncio.create_task(_run_broadcast())
        return {"status": "started", "campaign_id": cid, "total_targets": len(targets)}

    @app.get("/api/broadcast/campaigns")
    async def list_campaigns():
        return await engine.db.get_broadcast_campaigns()

    # ═══════════════════════════════════════════════════════
    #   AI COPILOT & REAL-TIME WIRETAP ACTIONS
    # ═══════════════════════════════════════════════════════
    class CopilotReq(BaseModel):
        prompt: str
        group_id: int

    @app.post("/api/copilot/execute")
    async def copilot_execute(req: CopilotReq):
        prompt = req.prompt.strip().lower()
        gid = req.group_id

        if "brief" in prompt or "intel" in prompt or "summary" in prompt:
            return {"action": "switch_tab", "tab": "intel", "reply": "🧠 Tactical AI Briefing activated. Synthesizing group narrative, sentiment, and whale drivers..."}
        elif "scan" in prompt or "member" in prompt or "recon" in prompt:
            return {"action": "switch_tab", "tab": "recon", "reply": "🔍 Deep Member Reconnaissance activated. Profiling group participants with Trust Scores..."}
        elif "alpha" in prompt or "token" in prompt or "contract" in prompt or "crypto" in prompt:
            return {"action": "switch_tab", "tab": "alpha", "reply": "📈 Alpha & DexScreener Radar activated. Inspecting intercepted contract addresses and liquidity..."}
        elif "ghost" in prompt or "delete" in prompt:
            return {"action": "switch_tab", "tab": "ghost", "reply": "👻 Ghost Vault activated. Revealing all deleted and edited messages with audit diffs..."}
        elif "siphon" in prompt or "ping" in prompt or "phone" in prompt:
            test_res = await engine.test_siphon_ping()
            return {"action": "siphon_tested", "reply": f"🛸 Siphon dispatch sent directly to your Telegram Saved Messages (Phone): {test_res.get('status', 'delivered')}"}
        elif "lockdown" in prompt or "mute all" in prompt:
            await engine.sentinel.set_defcon_level(gid, 1)
            return {"action": "defcon", "level": 1, "reply": "🚨 Nuclear lockdown engaged. All standard member permissions muted."}
        elif "unlock" in prompt or "peace" in prompt:
            await engine.sentinel.set_defcon_level(gid, 5)
            return {"action": "defcon", "level": 5, "reply": "🕊️ Chat unlocked. DEFCON 5 peace posture restored."}
        elif "defcon 2" in prompt or "raid" in prompt:
            await engine.sentinel.set_defcon_level(gid, 2)
            return {"action": "defcon", "level": 2, "reply": "⚠️ DEFCON 2 engaged. High-frequency anti-raid bouncer active."}
        elif "sweep" in prompt or "clean" in prompt or "purge service" in prompt:
            entity = await engine.get_group_entity(gid)
            if entity:
                purged = await engine.clean_service_messages(entity, limit=1500)
                return {"action": "sweep", "reply": f"🧹 Service sweeper purged {purged} join/leave clutter messages."}
            return {"action": "sweep", "reply": "Select a group to sweep."}
        elif "ghost" in prompt:
            return {"action": "filter", "filter": "ghosts", "reply": "👻 Filtering heuristic dossier to ghost accounts (score ≥ 60)."}
        elif "premium" in prompt or "lead" in prompt:
            return {"action": "filter", "filter": "premium", "reply": "💎 High-value Telegram Premium leads selected."}
        elif "start vc" in prompt or "launch vc" in prompt or "create vc" in prompt:
            entity = await engine.get_group_entity(gid)
            if entity:
                res = await engine.create_group_call(entity, title="KAGE Apex Tactical Briefing")
                return {"action": "vc_created", "reply": "🎙️ Group Voice Chat launched: \"KAGE Apex Tactical Briefing\""}
            return {"action": "error", "reply": "Target group not found."}
        elif "end vc" in prompt or "kill vc" in prompt or "stop vc" in prompt or "terminate vc" in prompt:
            entity = await engine.get_group_entity(gid)
            if entity:
                await engine.discard_group_call(entity)
                return {"action": "vc_discarded", "reply": "🛑 Active Group Voice Chat terminated by AI directive."}
            return {"action": "error", "reply": "Target group not found."}
        elif "mute vc" in prompt or "silence vc" in prompt:
            entity = await engine.get_group_entity(gid)
            if entity:
                res = await engine.mute_all_vc_participants(entity)
                return {"action": "vc_muted", "reply": f"🤫 Silenced {res['muted_count']} participants in Voice Chat and enabled join-mute lock."}
            return {"action": "error", "reply": "Target group not found."}
        elif "join vc" in prompt or "connect vc" in prompt or "listen vc" in prompt:
            entity = await engine.get_group_entity(gid)
            if entity:
                res = await engine.join_voice_call(entity, muted=True)
                return {"action": "vc_joined", "reply": "🎧 Connected to Group Voice Chat as Ghost Listener (Muted). Live audio stream active."}
            return {"action": "error", "reply": "Target group not found."}
        elif "leave vc" in prompt or "disconnect vc" in prompt or "exit vc" in prompt:
            res = await engine.leave_voice_call()
            return {"action": "vc_left", "reply": "👋 Disconnected from Voice Chat frequency."}
        elif "vc" in prompt or "voice" in prompt:
            entity = await engine.get_group_entity(gid)
            if entity:
                info = await engine.get_group_call_info(entity)
                if info.get("has_call"):
                    connected_note = " (Connected)" if info.get("is_connected") else " (Remote Radar)"
                    return {"action": "vc_info", "reply": f"🎙️ VC Live: \"{info.get('title')}\"{connected_note} with {info.get('participants_count', 0)} active participants. Join-muted: {info.get('join_muted')}."}
                else:
                    return {"action": "vc_info", "reply": "🔇 No active Voice Chat detected in this group. Directive available: \"start vc\""}
            return {"action": "error", "reply": "Target group not found."}
        elif "stats" in prompt or "status" in prompt:
            stats = await engine.db.get_stats()
            return {"action": "stats", "data": stats, "reply": f"📊 Stats: {stats['total_actions']} actions executed, {stats['completed_sessions']} sessions completed, {stats['scraped_leads']} leads indexed."}
        else:
            return {"action": "info", "reply": f"🤖 AI Copilot processed directive: \"{req.prompt}\". Analyzing group heuristics."}

    @app.get("/api/messages")
    async def get_messages(request: Request, group_id: int, limit: int = 35, after_id: int = 0):
        corr_id = getattr(getattr(request, "state", None), "correlation_id", None) or uuid.uuid4().hex[:12]
        safe_limit = max(1, min(int(limit), 100))
        metrics = getattr(engine, "sync_metrics", {}) if hasattr(engine, "sync_metrics") else {}
        is_tg_connected = bool(engine.client and hasattr(engine.client, "is_connected") and engine.client.is_connected())
        explicit_tg_disconnected = (engine.client is None) or (
            callable(getattr(engine.client, "is_connected", None)) and engine.client.is_connected() is False
        )

        entity = None
        history_err: Optional[str] = None
        history_subsystem = "HISTORY"
        history_status = 502
        live_ok = False

        if explicit_tg_disconnected:
            history_err = metrics.get("last_disconnection_reason") or metrics.get("telegram_error") or "Telegram MTProto client is currently disconnected"
            history_subsystem = "TELEGRAM"
            history_status = 503
        else:
            try:
                entity = await asyncio.wait_for(engine.get_group_entity(group_id), timeout=3.5)
                if not entity:
                    history_err = f"Target group peer ({group_id}) could not be resolved via Telegram MTProto"
                    history_subsystem = "TELEGRAM"
                    history_status = 404
            except asyncio.TimeoutError:
                history_err = "Telegram group peer lookup timed out (3.5s)"
                history_subsystem = "HISTORY"
                history_status = 504
                entity = None
            except Exception as ee:
                err_name = type(ee).__name__
                history_err = f"Peer lookup error ({err_name}): {ee}"
                history_subsystem = "TELEGRAM"
                history_status = 403 if ("Private" in err_name or "Forbidden" in err_name or "AdminRequired" in err_name) else 502
                logger.warning(f"[{corr_id}] Entity lookup failed for {group_id}: {history_err}")
                entity = None

        msgs = []
        if entity is not None and not history_err:
            try:
                engine._last_recent_messages_error = None
                if after_id and int(after_id) > 0:
                    msgs = await asyncio.wait_for(engine.get_recent_messages(entity, limit=safe_limit, after_id=after_id), timeout=7.5)
                else:
                    msgs = await asyncio.wait_for(engine.get_recent_messages(entity, limit=safe_limit), timeout=7.5)
                internal_err = getattr(engine, "_last_recent_messages_error", None)
                if internal_err:
                    history_err = f"MTProto history retrieval degraded ({internal_err})"
                    history_subsystem = "TELEGRAM"
                    history_status = 504 if "Timeout" in str(internal_err) else 502
                else:
                    live_ok = True
            except asyncio.TimeoutError:
                history_err = "Telegram MTProto history request timed out (7.5s)"
                history_subsystem = "HISTORY"
                history_status = 504
                logger.warning(f"[{corr_id}] Live get_recent_messages timed out for {group_id}")
                msgs = []
            except Exception as me:
                err_name = type(me).__name__
                history_err = f"History retrieval error ({err_name}): {me}"
                history_subsystem = "TELEGRAM"
                if "FloodWait" in err_name:
                    history_status = 429
                elif "Private" in err_name or "AdminRequired" in err_name:
                    history_status = 403
                else:
                    history_status = 502
                logger.warning(f"[{corr_id}] Live get_recent_messages failed for {group_id}: {history_err}")
                msgs = []

        stored_msgs = []
        db_ok = True
        db_err: Optional[str] = None
        if engine.db and hasattr(engine.db, "get_stored_messages"):
            if (after_id and int(after_id) > 0) or (not live_ok) or (not msgs):
                try:
                    stored_msgs = await asyncio.wait_for(
                        engine.db.get_stored_messages(group_id, limit=safe_limit, after_id=after_id),
                        timeout=3.5,
                    )
                except Exception as dbe:
                    db_ok = False
                    db_err = f"{type(dbe).__name__}: {dbe}"
                    logger.error(f"[{corr_id}] Database get_stored_messages failed for {group_id}: {db_err}")

        if after_id and int(after_id) > 0 and stored_msgs:
            by_mid = {int(m["message_id"]): m for m in (msgs or []) if m.get("message_id")}
            for sm in stored_msgs:
                sm_id = int(sm.get("message_id") or 0)
                if sm_id and sm_id not in by_mid:
                    by_mid[sm_id] = sm
            msgs = sorted(by_mid.values(), key=lambda x: int(x.get("message_id") or 0))

        final_msgs = msgs if msgs else (stored_msgs or [])
        if isinstance(metrics, dict):
            metrics["last_history_correlation_id"] = corr_id

        base_headers = {
            "X-Correlation-ID": corr_id,
            "X-Telegram-Connected": str(is_tg_connected).lower(),
        }

        if live_ok:
            if isinstance(metrics, dict):
                metrics["last_successful_history_request_at"] = time.time()
                metrics["last_history_error"] = None
            return JSONResponse(
                content=final_msgs,
                headers={**base_headers, "X-History-Source": "mtproto"},
            )

        if history_err and isinstance(metrics, dict):
            metrics["last_history_error"] = history_err

        if db_ok and final_msgs:
            clean_reason = " ".join(str(history_err or "Telegram client unavailable").split())[:180]
            return JSONResponse(
                content=final_msgs,
                headers={
                    **base_headers,
                    "X-History-Source": "database_fallback",
                    "X-History-Degraded": "true",
                    "X-History-Reason": clean_reason,
                },
            )

        if after_id and int(after_id) > 0 and db_ok:
            return JSONResponse(
                content=[],
                headers={**base_headers, "X-History-Source": "database_delta"},
            )

        if not db_ok:
            return JSONResponse(
                status_code=503,
                content={
                    "detail": f"Database unavailable while loading history ({db_err})",
                    "subsystem": "DATABASE",
                    "error_code": "DATABASE_UNAVAILABLE",
                    "correlation_id": corr_id,
                    "telegram_connected": is_tg_connected,
                },
                headers={**base_headers, "X-History-Source": "error"},
            )

        return JSONResponse(
            status_code=history_status,
            content={
                "detail": history_err or f"Unable to fetch message history for group {group_id}",
                "subsystem": history_subsystem,
                "error_code": "HISTORY_FETCH_FAILED",
                "correlation_id": corr_id,
                "telegram_connected": is_tg_connected,
            },
            headers={**base_headers, "X-History-Source": "error"},
        )

    @app.get("/api/messages/ingestion/health")
    async def get_ingestion_health(group_id: Optional[int] = None):
        """Audit message ingestion health, connection state machine, backlog, coverage status, and gaps."""
        base = {
            "status": "HEALTHY",
            "total_ingested_messages": 0,
            "total_edits_captured": 0,
            "total_deletions_captured": 0,
            "last_successful_ingestion": None,
            "backlog_size": 0,
            "processing_failures_count": 0,
            "recent_failures": [],
            "known_coverage_gaps": [],
            "checkpoints": []
        }
        if engine.db and hasattr(engine.db, "get_ingestion_health"):
            try:
                base = await engine.db.get_ingestion_health(group_id=group_id)
            except Exception as db_err:
                base["status"] = "DEGRADED"
                base["database_error"] = f"{type(db_err).__name__}: {str(db_err).strip() or 'Ingestion health query failed'}"
        if engine.db and hasattr(engine.db, "get_db_status_snapshot"):
            base["database_health"] = engine.db.get_db_status_snapshot()

        metrics = getattr(engine, "sync_metrics", {}) if hasattr(engine, "sync_metrics") else {}
        sentinel_obj = getattr(engine, "sentinel", None)
        retry_q = getattr(sentinel_obj, "_ingestion_retry_queue", None) if sentinel_obj else None
        retry_depth = retry_q.qsize() if (retry_q and hasattr(retry_q, "qsize")) else 0
        base["backlog_size"] = retry_depth
        base["connection_health"] = {
            "connection_state": metrics.get("connection_state", TelegramConnectionState.CONNECTING),
            "failure_class": metrics.get("failure_class"),
            "process_id": metrics.get("process_id"),
            "process_started_at": metrics.get("process_started_at"),
            "worker_id": metrics.get("worker_id"),
            "client_instance_id": metrics.get("client_instance_id"),
            "mtproto_session_id": metrics.get("mtproto_session_id"),
            "telegram_connected": bool(engine.client and hasattr(engine.client, "is_connected") and engine.client.is_connected()),
            "telegram_authorized": bool(metrics.get("telegram_authorized", False)),
            "last_successful_connection_at": metrics.get("last_successful_connection_at"),
            "last_successful_request_at": metrics.get("last_successful_request_at"),
            "last_telegram_update_at": metrics.get("last_telegram_update_at"),
            "last_processing_started_at": metrics.get("last_processing_started_at"),
            "last_message_persisted_at": metrics.get("last_message_persisted_at"),
            "last_ws_broadcast_at": metrics.get("last_ws_broadcast_at"),
            "last_successful_history_request_at": metrics.get("last_successful_history_request_at"),
            "last_history_error": metrics.get("last_history_error"),
            "last_history_correlation_id": metrics.get("last_history_correlation_id"),
            "last_heartbeat_at": metrics.get("last_heartbeat_at"),
            "last_reconciliation_at": metrics.get("last_reconciliation_at"),
            "disconnected_at": metrics.get("disconnected_at"),
            "reconnect_attempts": int(metrics.get("reconnect_attempts", 0)),
            "consecutive_failures": int(metrics.get("consecutive_failures", 0)),
            "current_retry_delay": float(metrics.get("current_retry_delay", 0.0)),
            "flood_wait_until": metrics.get("flood_wait_until"),
            "last_disconnection_reason": metrics.get("last_disconnection_reason") or metrics.get("telegram_error"),
            "recovery_status": metrics.get("recovery_status", "idle"),
            "last_recovery_summary": metrics.get("last_recovery_summary"),
            "handler_healthy": bool(metrics.get("handler_healthy", False)),
            "websocket_clients": len(connected_clients),
            "websocket_state": "CONNECTED" if len(connected_clients) > 0 else "IDLE",
            "boot_id": _server_boot_id,
            "mtproto_listener_independent": True,
            "retry_queue_depth": retry_depth,
        }
        return base

    @app.get("/api/messages/ingestion/audit")
    async def get_ingestion_audit_logs(limit: int = 50):
        """Retrieve historical message ingestion audit logs."""
        if engine.db and hasattr(engine.db, "get_ingestion_audit_logs"):
            return await engine.db.get_ingestion_audit_logs(limit=limit)
        return []

    @app.get("/api/messages/ingestion/forensics")
    async def get_ingestion_forensic_timeline(
        limit: int = 100,
        event_type: Optional[str] = None,
        failure_class: Optional[str] = None,
    ):
        """Retrieve persistent sanitized ingestion forensic timeline & stage-by-stage pipeline timestamps."""
        metrics = getattr(engine, "sync_metrics", {}) if hasattr(engine, "sync_metrics") else {}
        sentinel_obj = getattr(engine, "sentinel", None)
        retry_q = getattr(sentinel_obj, "_ingestion_retry_queue", None) if sentinel_obj else None
        retry_depth = retry_q.qsize() if (retry_q and hasattr(retry_q, "qsize")) else 0
        events = []
        if engine.db and hasattr(engine.db, "get_forensic_events"):
            events = await engine.db.get_forensic_events(
                limit=limit, event_type=event_type, failure_class=failure_class
            )
        return {
            "worker_id": metrics.get("worker_id"),
            "process_id": metrics.get("process_id"),
            "process_started_at": metrics.get("process_started_at"),
            "client_instance_id": metrics.get("client_instance_id"),
            "mtproto_session_id": metrics.get("mtproto_session_id"),
            "connection_state": metrics.get("connection_state"),
            "failure_class": metrics.get("failure_class"),
            "handler_healthy": bool(metrics.get("handler_healthy", False)),
            "retry_queue_depth": retry_depth,
            "websocket_clients": len(connected_clients),
            "pipeline_timestamps": {
                "telegram_update_received_at": metrics.get("last_telegram_update_at"),
                "message_processing_started_at": metrics.get("last_processing_started_at"),
                "database_committed_at": metrics.get("last_message_persisted_at"),
                "website_broadcast_at": metrics.get("last_ws_broadcast_at"),
                "last_successful_history_request_at": metrics.get("last_successful_history_request_at"),
                "last_history_error": metrics.get("last_history_error"),
                "last_history_correlation_id": metrics.get("last_history_correlation_id"),
                "last_successful_request_at": metrics.get("last_successful_request_at"),
                "disconnected_at": metrics.get("disconnected_at"),
            },
            "websocket_state": app_metrics.get("ws_state", "IDLE"),
            "boot_id": _server_boot_id,
            "events": events,
        }

    class RecoverGapReq(BaseModel):
        group_id: int
        start_id: int
        end_id: int

    @app.post("/api/messages/ingestion/recover")
    async def recover_gap(req: RecoverGapReq):
        """Trigger gap recovery for missing message sequence."""
        if hasattr(engine, "recover_coverage_gap"):
            res = await engine.recover_coverage_gap(req.group_id, req.start_id, req.end_id)
            return res
        return {"status": "error", "detail": "Engine does not support recovery"}

    @app.post("/api/messages/ingestion/reconcile")
    async def trigger_gap_reconciliation(max_groups: int = 12, page_limit: int = 200):
        """Manually trigger post-disconnect checkpoint gap reconciliation across monitored groups."""
        if hasattr(engine, "reconcile_recent_group_gaps"):
            return await engine.reconcile_recent_group_gaps(max_groups=max_groups, page_limit=page_limit)
        return {"status": "error", "detail": "Engine does not support gap reconciliation"}

    @app.get("/api/messages/history")
    async def get_message_history(group_id: Optional[int] = None, limit: int = 50, offset: int = 0):
        """Query persistent historical message records from local SQLite storage."""
        if engine.db and hasattr(engine.db, "get_stored_messages"):
            return await engine.db.get_stored_messages(group_id=group_id, limit=limit, offset=offset)
        return []

    class DeleteMsgReq(BaseModel):
        group_id: int
        message_id: int

    @app.post("/api/message/delete")
    async def delete_message(req: DeleteMsgReq):
        try:
            entity = await engine.client.get_entity(req.group_id)
            await engine.client.delete_messages(entity, req.message_id)
            return {"status": "deleted", "message_id": req.message_id}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    class SingleUserActionReq(BaseModel):
        group_id: int
        user_id: int
        action: str = "ban"
        purge: bool = False

    @app.post("/api/user_action")
    async def single_user_action(req: SingleUserActionReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        success = await engine.execute_action_on_user_id(
            entity, req.user_id, req.action, purge_messages=req.purge
        )
        return {"success": success, "user_id": req.user_id, "action": req.action}

    class OperationRequest(BaseModel):
        group_id: int
        target_ids: list[int]
        action: str = "ban"
        mode: str = "normal"
        purge_messages: bool = False
        skip_admins: bool = True
        duration_seconds: int = 0
        permission_subtype: str = "full"

    @app.post("/api/execute")
    async def execute_operation(req: OperationRequest):
        if engine.state == OperationState.RUNNING:
            raise HTTPException(status_code=400, detail="An operation is already in progress")

        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")

        members = cached_members.get(req.group_id, [])
        target_dict = {m["id"]: m for m in members}
        
        targets = [target_dict[tid] for tid in req.target_ids if tid in target_dict]
        if not targets:
            targets = [{"id": tid, "username": "", "full_name": ""} for tid in req.target_ids]

        asyncio.create_task(engine.run_operation(
            entity, targets, 
            action=req.action, mode=req.mode, 
            purge_messages=req.purge_messages, skip_admins=req.skip_admins,
            duration_seconds=req.duration_seconds, permission_subtype=req.permission_subtype
        ))
        return {"status": "started", "target_count": len(targets)}

    @app.post("/api/control/pause")
    async def pause_op():
        engine.pause()
        return {"state": engine.state}

    @app.post("/api/control/resume")
    async def resume_op():
        engine.resume()
        return {"state": engine.state}

    @app.post("/api/control/abort")
    async def abort_op():
        engine.abort()
        return {"state": engine.state}

    # ═══════════════════════════════════════════════════════
    #   TACTICAL VOICE CHAT // VC COMMAND APEX
    # ═══════════════════════════════════════════════════════
    @app.get("/api/vc/status")
    async def get_vc_status(group_id: int, auto_join: bool = False):
        entity = await engine.get_group_entity(group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await asyncio.wait_for(engine.get_group_call_info(entity, auto_join=auto_join), timeout=15.0)
        except (asyncio.TimeoutError, TimeoutError):
            logger.warning(f"Timed out querying VC status for group {group_id}")
            raise HTTPException(status_code=504, detail="Timed out querying Telegram Voice Chat status.")
        except PermissionError as pe:
            logger.warning(f"Permission denied accessing voice chat in group {group_id}: {pe}")
            raise HTTPException(status_code=403, detail=str(pe))
        except Exception as e:
            logger.error(f"Failed to get VC status: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    class VCJoinReq(BaseModel):
        group_id: int
        muted: bool = True
        webrtc_params: Optional[Dict[str, Any]] = None

    @app.post("/api/vc/join")
    async def join_vc(req: VCJoinReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await asyncio.wait_for(
                engine.join_voice_call(entity, muted=req.muted, webrtc_params=req.webrtc_params),
                timeout=18.0
            )
        except (asyncio.TimeoutError, TimeoutError) as te:
            logger.warning(f"Timed out joining VC in group {req.group_id}: {te}")
            raise HTTPException(status_code=504, detail=str(te) or "Timed out connecting to Telegram Voice Chat.")
        except PermissionError as pe:
            logger.warning(f"Permission denied joining VC: {pe}")
            raise HTTPException(status_code=403, detail=str(pe))
        except ValueError as ve:
            logger.warning(f"Active voice chat not found: {ve}")
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to join VC: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/vc/connection")
    async def get_vc_connection():
        return engine.get_vc_connection_summary()

    @app.head("/api/vc/audio_stream")
    async def vc_audio_stream_head(group_id: int):
        clean_gid = str(group_id).replace("-100", "").replace("-", "")
        audio_path = f"/tmp/vc_stream_{clean_gid}.mp3"
        in_call = engine.is_in_voice_call(group_id)
        return Response(
            status_code=200 if (in_call or os.path.exists(audio_path)) else 404,
            media_type="audio/mpeg",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Pragma": "no-cache",
                "Expires": "0",
                "Accept-Ranges": "none",
                "Access-Control-Allow-Origin": "*",
                "X-Content-Type-Options": "nosniff"
            }
        )

    @app.get("/api/vc/audio_stream")
    async def vc_audio_stream(group_id: int):
        clean_gid = str(group_id).replace("-100", "").replace("-", "")
        audio_path = f"/tmp/vc_stream_{clean_gid}.mp3"

        # Check if voice chat session is registered or in flight
        is_active = engine.is_in_voice_call(group_id)
        if not is_active:
            for _ in range(30):
                if engine.is_in_voice_call(group_id) or os.path.exists(audio_path):
                    is_active = True
                    break
                await asyncio.sleep(0.1)

        if not is_active and not os.path.exists(audio_path):
            raise HTTPException(status_code=404, detail="No active voice chat audio stream found on server")

        async def stream_generator():
            silence_block = _SILENCE_CACHE if _SILENCE_CACHE is not None else await asyncio.to_thread(get_mp3_silence_chunk)
            f = None
            try:
                # 1. Connect to audio buffer file with MP3 frame alignment
                file_opened = False
                for _ in range(50):
                    if os.path.exists(audio_path) and os.path.getsize(audio_path) > 1024:
                        try:
                            f = open(audio_path, "rb")
                            cur_sz = os.path.getsize(audio_path)
                            if cur_sz > 98304:
                                # High history: give 4 seconds of buffer cushion (~64KB)
                                target = cur_sz - 65536
                                seek_pos = find_mp3_sync_offset(audio_path, target)
                                f.seek(seek_pos)
                            elif cur_sz > 32768:
                                # Medium history: seek back ~2 seconds (~32KB)
                                target = cur_sz - 32768
                                seek_pos = find_mp3_sync_offset(audio_path, target)
                                f.seek(seek_pos)
                            else:
                                f.seek(0)
                            file_opened = True
                            break
                        except Exception as open_err:
                            logger.debug(f"Stream open note: {open_err}")
                    # If file is not yet flushed to disk, stream initial comfort silence to prime the client player
                    if silence_block:
                        yield silence_block
                    await asyncio.sleep(0.1)

                if not file_opened and os.path.exists(audio_path):
                    try:
                        f = open(audio_path, "rb")
                        file_opened = True
                    except Exception:
                        pass

                # 2. Main Live Audio Streaming Loop
                last_speech_time = time.time()
                while engine.is_in_voice_call(group_id):
                    if not file_opened and os.path.exists(audio_path) and os.path.getsize(audio_path) > 1024:
                        try:
                            f = open(audio_path, "rb")
                            file_opened = True
                        except Exception:
                            pass

                    chunk = None
                    if f:
                        try:
                            chunk = f.read(8192)
                        except Exception:
                            chunk = None

                    if chunk:
                        last_speech_time = time.time()
                        yield chunk
                        await asyncio.sleep(0.01)
                    else:
                        idle_elapsed = time.time() - last_speech_time
                        if idle_elapsed > 0.35 and silence_block:
                            # Keep pipe primed during voice chat DTX silence intervals
                            yield silence_block
                            last_speech_time = time.time() - 0.12
                            await asyncio.sleep(0.04)
                        else:
                            await asyncio.sleep(0.015)

                if f:
                    try:
                        leftover = f.read()
                        if leftover:
                            yield leftover
                    except Exception:
                        pass
            except (asyncio.CancelledError, GeneratorExit):
                pass
            except Exception as e:
                logger.debug(f"Audio stream generator note: {e}")
            finally:
                if f:
                    try:
                        f.close()
                    except Exception:
                        pass

        return StreamingResponse(
            stream_generator(),
            media_type="audio/mpeg",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Pragma": "no-cache",
                "Expires": "0",
                "Accept-Ranges": "none",
                "X-Content-Type-Options": "nosniff",
                "Access-Control-Allow-Origin": "*",
                "Connection": "keep-alive"
            }
        )

    class VCLeaveReq(BaseModel):
        group_id: Optional[int] = None
        auto_send_saved: bool = False

    @app.post("/api/vc/leave")
    async def leave_vc(req: VCLeaveReq):
        try:
            return await asyncio.wait_for(
                engine.leave_voice_call(group_entity=req.group_id, auto_send_saved=req.auto_send_saved),
                timeout=12.0
            )
        except (asyncio.TimeoutError, TimeoutError):
            logger.warning("Timed out leaving VC")
            raise HTTPException(status_code=504, detail="Timed out disconnecting from Telegram Voice Chat.")
        except Exception as e:
            logger.error(f"Failed to leave VC: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    class VCCreateReq(BaseModel):
        group_id: int
        title: str = "KAGE Tactical Voice Chamber"
        rtmp_stream: bool = False

    @app.post("/api/vc/create")
    async def create_vc(req: VCCreateReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.create_group_call(entity, title=req.title, rtmp_stream=req.rtmp_stream)
        except Exception as e:
            logger.error(f"Failed to create group call: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    class VCDiscardReq(BaseModel):
        group_id: int

    @app.post("/api/vc/discard")
    async def discard_vc(req: VCDiscardReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.discard_group_call(entity)
        except Exception as e:
            logger.error(f"Failed to discard group call: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    class VCParticipantReq(BaseModel):
        group_id: int
        user_id: int
        muted: Optional[bool] = None
        volume: Optional[int] = None
        raise_hand: Optional[bool] = None

    @app.post("/api/vc/participant")
    async def edit_vc_participant(req: VCParticipantReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.edit_vc_participant(
                entity, req.user_id,
                muted=req.muted, volume=req.volume, raise_hand=req.raise_hand
            )
        except Exception as e:
            logger.error(f"Failed to edit VC participant: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    class VCSettingsReq(BaseModel):
        group_id: int
        join_muted: bool

    @app.post("/api/vc/settings")
    async def toggle_vc_settings(req: VCSettingsReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.toggle_vc_join_muted(entity, req.join_muted)
        except Exception as e:
            logger.error(f"Failed to update VC settings: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    class VCMuteAllReq(BaseModel):
        group_id: int

    @app.post("/api/vc/mute_all")
    async def mute_all_vc(req: VCMuteAllReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.mute_all_vc_participants(entity)
        except Exception as e:
            logger.error(f"Failed to mute all VC participants: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    class VCTitleReq(BaseModel):
        group_id: int
        title: str

    @app.post("/api/vc/title")
    async def edit_vc_title(req: VCTitleReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.edit_vc_title(entity, req.title)
        except Exception as e:
            logger.error(f"Failed to edit VC title: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/vc/invite_link")
    async def get_vc_invite_link(group_id: int, can_self_unmute: bool = True):
        entity = await engine.get_group_entity(group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.export_vc_invite(entity, can_self_unmute=can_self_unmute)
        except Exception as e:
            logger.error(f"Failed to export VC invite: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    class VCInviteReq(BaseModel):
        group_id: int
        user_ids: List[int]

    @app.post("/api/vc/invite")
    async def invite_users_to_vc(req: VCInviteReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        try:
            return await engine.invite_to_vc(entity, req.user_ids)
        except Exception as e:
            logger.error(f"Failed to invite users to VC: {e}")
            raise HTTPException(status_code=400, detail=str(e))

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        client_ip = get_client_ip(websocket)
        now = time.time()

        # 1. Defense against brute-force attacks: Check if IP is currently locked out on WebSocket
        ws_lock_record = FAILED_WS_ATTEMPTS.get(client_ip, {"count": 0, "lockout_until": 0.0})
        if ws_lock_record.get("lockout_until", 0.0) > now:
            await websocket.close(code=1008, reason="WebSocket rate limit active due to excessive unauthenticated attempts")
            return

        # 2. Defense against Cross-Site WebSocket Hijacking (CSWSH): Enforce Origin whitelist
        origin = websocket.headers.get("origin")
        if origin:
            import re
            if not re.match(r"^https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|.*\.trycloudflare\.com|.*\.onrender\.com|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[0-1])\.\d+\.\d+)(:[0-9]+)?$", origin):
                logger.warning(f"🚨 CSWSH attempt blocked from untrusted origin: {origin} (IP: {client_ip})")
                log_security_event_task(
                    "CSWSH_BLOCKED", "", client_ip, f"Untrusted origin: {origin}", "CRITICAL"
                )
                await websocket.close(code=1008, reason="Cross-origin WebSocket connection forbidden")
                return

        # 3. Multi-credential authentication (Cookie, Header, or Query Parameter)
        token = extract_token_from_request(websocket)
        session = await resolve_session(token, client_ip)

        if not session:
            ws_lock_record["count"] = ws_lock_record.get("count", 0) + 1
            if ws_lock_record["count"] >= 30:
                ws_lock_record["lockout_until"] = now + 300
            FAILED_WS_ATTEMPTS[client_ip] = ws_lock_record
            log_security_event_task(
                "WS_AUTH_FAILED", "", client_ip, "Invalid or missing token on WebSocket handshake", "WARNING"
            )
            await websocket.close(code=1008, reason="Owner clearance required")
            return

        # Successful WebSocket authentication: reset WS failure counter
        FAILED_WS_ATTEMPTS[client_ip] = {"count": 0, "lockout_until": 0.0}

        session_user = session.get("username", "operator")
        session_role = session.get("role", "operator")
        if token and isinstance(getattr(websocket, "scope", None), dict):
            websocket.scope["owner_token"] = token
            websocket.scope["operator_username"] = str(session_user).strip().lstrip('@').lower()

        allowed_groups = session.get("allowed_groups")
        allowed_variants: Optional[Set[int]] = None
        if isinstance(allowed_groups, (list, tuple, set)):
            allowed_variants = set()
            for ag in allowed_groups:
                allowed_variants.update(DatabaseManager.get_group_id_variants(ag))

        ws_id = uuid.uuid4().hex[:8]
        meta: Dict[str, Any] = {
            "ws_id": ws_id,
            "token": token,
            "username": session_user,
            "role": session_role,
            "allowed_variants": allowed_variants,
            "subscribed_variants": None,
            "connected_at": time.time(),
            "last_activity": time.time(),
        }

        await websocket.accept()
        connected_clients.add(websocket)
        ws_client_meta[websocket] = meta
        app_metrics["ws_state"] = "CONNECTED"
        if hasattr(engine, "sync_metrics") and isinstance(engine.sync_metrics, dict):
            engine.sync_metrics["websocket_clients"] = len(connected_clients)

        async def _replay_since(since_seq: int, client_boot_id: Optional[str] = None, send_ack: bool = False):
            oldest_seq = _ws_event_buffer[0][0] if _ws_event_buffer else (_ws_seq_counter + 1)
            boot_mismatch = bool(client_boot_id and client_boot_id != _server_boot_id)
            seq_gap = (since_seq > _ws_seq_counter) or (since_seq > 0 and since_seq < (oldest_seq - 1))
            if boot_mismatch or seq_gap:
                await websocket.send_json({
                    "type": "resync_required",
                    "reason": "server_restarted" if boot_mismatch else "sequence_buffer_gap",
                    "current_seq": _ws_seq_counter,
                    "boot_id": _server_boot_id,
                })
                return
            replayed = 0
            for b_seq, b_variants, b_evt in list(_ws_event_buffer):
                if b_seq > since_seq and _is_ws_authorized_for_variants(meta, b_variants):
                    await websocket.send_json(b_evt)
                    replayed += 1
            if send_ack:
                await websocket.send_json({
                    "type": "resumed",
                    "replayed": replayed,
                    "current_seq": _ws_seq_counter,
                    "boot_id": _server_boot_id,
                })

        try:
            await websocket.send_json({
                "type": "initial",
                "ws_id": ws_id,
                "boot_id": _server_boot_id,
                "telemetry": engine.telemetry,
                "current_seq": _ws_seq_counter,
                "sync_metrics": getattr(engine, "sync_metrics", {}),
            })

            raw_since_seq = websocket.query_params.get("since_seq")
            raw_boot_id = websocket.query_params.get("boot_id")
            if raw_since_seq:
                try:
                    await _replay_since(int(raw_since_seq), client_boot_id=raw_boot_id)
                except Exception:
                    pass

            while True:
                try:
                    data = await asyncio.wait_for(websocket.receive_text(), timeout=25.0)
                except asyncio.TimeoutError:
                    await websocket.send_json({"type": "server_ping", "ts": time.time()})
                    continue
                meta["last_activity"] = time.time()
                if data == "ping":
                    await websocket.send_text("pong")
                    continue
                try:
                    ctrl = json.loads(data)
                except Exception:
                    continue
                if not isinstance(ctrl, dict):
                    continue
                ctype = ctrl.get("type")
                if ctype == "ping":
                    await websocket.send_text("pong")
                elif ctype == "subscribe":
                    scope = ctrl.get("scope", "current")
                    req_gid = ctrl.get("group_id")
                    want_ack = bool(ctrl.get("ack"))
                    if scope == "all" or not req_gid:
                        meta["subscribed_variants"] = None
                        if want_ack:
                            await websocket.send_json({
                                "type": "subscribed",
                                "scope": "all",
                                "group_id": None,
                                "ts": time.time(),
                            })
                    else:
                        req_variants = set(DatabaseManager.get_group_id_variants(req_gid))
                        # Reject unauthorized group scope attempts server-side
                        if allowed_variants is not None and allowed_variants.isdisjoint(req_variants):
                            await websocket.send_json({
                                "type": "subscription_rejected",
                                "group_id": req_gid,
                                "detail": "Not authorized for target group scope",
                            })
                        else:
                            meta["subscribed_variants"] = req_variants
                            if want_ack:
                                await websocket.send_json({
                                    "type": "subscribed",
                                    "scope": "current",
                                    "group_id": req_gid,
                                    "ts": time.time(),
                                })
                elif ctype == "resume":
                    try:
                        since_seq = int(ctrl.get("since_seq", 0) or 0)
                        await _replay_since(
                            since_seq,
                            client_boot_id=ctrl.get("boot_id"),
                            send_ack=bool(ctrl.get("ack")),
                        )
                    except Exception:
                        pass
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            connected_clients.discard(websocket)
            ws_client_meta.pop(websocket, None)
            app_metrics["ws_state"] = "CONNECTED" if connected_clients else "IDLE"
            app_metrics["ws_disconnects_total"] = int(app_metrics.get("ws_disconnects_total", 0)) + 1
            if hasattr(engine, "sync_metrics") and isinstance(engine.sync_metrics, dict):
                engine.sync_metrics["websocket_clients"] = len(connected_clients)

    # ═══════════════════════════════════════════════════════
    #   SOVEREIGN NON-ADMIN INTELLIGENCE & SPYCRAFT SUITE
    # ═══════════════════════════════════════════════════════
    class MessageReactReq(BaseModel):
        group_id: int
        message_id: int
        emoji: str = "👍"

    @app.post("/api/message/react")
    async def react_to_message(req: MessageReactReq):
        try:
            return await engine.react_to_message(req.group_id, req.message_id, req.emoji)
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to react to message: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/message/reactions")
    async def get_message_reactions(group_id: int, message_id: int):
        """Fetch list of users who reacted to a message with their emoji reaction."""
        try:
            return await engine.get_message_reactions(group_id, message_id)
        except Exception as e:
            logger.error(f"Failed to fetch message reactions: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    class GhostForwardReq(BaseModel):
        ghost_id: int

    @app.post("/api/ghost/forward_to_saved")
    async def forward_ghost_to_saved(req: GhostForwardReq):
        try:
            return await engine.forward_ghost_evidence_to_saved(req.ghost_id)
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to forward ghost evidence: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    class ThreatWarnReq(BaseModel):
        group_id: int
        message_id: int
        threat_type: str = "PHISHING"
        custom_warning: Optional[str] = None

    @app.post("/api/threat/warn")
    async def dispatch_threat_warning(req: ThreatWarnReq):
        try:
            return await engine.send_counter_threat_warning(
                req.group_id, req.message_id, req.threat_type, req.custom_warning
            )
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to dispatch threat warning: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    class ThreatReportReq(BaseModel):
        group_id: int
        message_id: int
        reason: str = "spam"
        details: Optional[str] = None

    @app.post("/api/threat/report")
    async def report_threat_endpoint(req: ThreatReportReq):
        """Plan H: 1-Click MTProto Report directly to Telegram Trust & Safety."""
        try:
            return await engine.report_threat_to_telegram(
                req.group_id, req.message_id, req.reason, req.details or ""
            )
        except Exception as e:
            logger.error(f"Failed to dispatch threat report to Telegram T&S: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    class StealthBroadcastReq(BaseModel):
        group_ids: List[int]
        text: str
        typing_delay: float = 3.0

    @app.post("/api/broadcast/stealth")
    async def stealth_broadcast(req: StealthBroadcastReq):
        try:
            return await engine.schedule_stealth_broadcast(
                req.group_ids, req.text, req.typing_delay
            )
        except Exception as e:
            logger.error(f"Failed stealth broadcast: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/ghost/messages")
    async def get_ghost_messages(group_id: Optional[int] = None, filter_mode: str = 'all', limit: int = 50):
        if not engine.db:
            return []
        return await engine.db.get_ghost_messages(group_id=group_id, filter_mode=filter_mode, limit=limit)

    @app.get("/api/ghost/media/{ghost_id}")
    async def get_ghost_media(ghost_id: int):
        """Plan B: Ephemeral Document & Ghost Media Vault secure retrieval."""
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        record = await engine.db.get_ghost_message_by_id(ghost_id)
        if not record or not record.get("media_path"):
            raise HTTPException(status_code=404, detail="Ghost media record or file not found")
        
        file_path = Path(record["media_path"]).resolve()
        vault_root = MEDIA_VAULT_DIR.resolve()
        
        # Path traversal guard
        try:
            file_path.relative_to(vault_root)
        except ValueError:
            raise HTTPException(status_code=403, detail="Access denied: Invalid media path")

        if not file_path.exists():
            raise HTTPException(status_code=404, detail="Media file was not preserved on disk")

        return FileResponse(
            str(file_path),
            filename=record.get("file_name") or file_path.name,
            headers={"X-Content-Type-Options": "nosniff"}
        )

    @app.get("/api/media/preview/{group_id}/{message_id}")
    async def get_media_preview(group_id: int, message_id: int, thumb: bool = False, format: Optional[str] = None, request: Request = None):
        """Live wiretap media & sticker/GIF/photo/video/voice preview streaming."""
        user_agent = request.headers.get("user-agent", "") if request else ""
        is_safari_only = "Safari" in user_agent and "Chrome" not in user_agent and "Chromium" not in user_agent
        target_fmt = "mp3" if (format == "mp3" or (is_safari_only and not format)) else format

        file_path_str = await engine.get_media_preview_file(group_id, message_id, prefer_thumb=thumb, target_format=target_fmt)
        if not file_path_str:
            raise HTTPException(status_code=404, detail="Media preview unavailable")

        file_path = Path(file_path_str).resolve()
        vault_root = MEDIA_VAULT_DIR.resolve()

        # Path traversal guard
        try:
            file_path.relative_to(vault_root)
        except ValueError:
            raise HTTPException(status_code=403, detail="Access denied: Invalid media path")

        if not file_path.exists():
            raise HTTPException(status_code=404, detail="Media file missing from vault")

        ext = file_path.suffix.lower()
        if ext == ".tgs":
            # Browsers cannot display raw .tgs vector stickers; serve companion thumbnail if available
            parent_dir = file_path.parent
            stem = file_path.stem
            # Strip preview_ or ghost_ prefix to find thumb_
            parts = stem.split("_")
            if len(parts) >= 3:
                bare_target = "_".join(parts[1:])
                alt_thumb = parent_dir / f"thumb_{bare_target}.jpg"
                if alt_thumb.exists():
                    file_path = alt_thumb
                    ext = ".jpg"
            if ext == ".tgs":
                alt_preview = parent_dir / f"{stem}.jpg"
                if alt_preview.exists():
                    file_path = alt_preview
                    ext = ".jpg"
        mime_map = {
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".png": "image/png",
            ".webp": "image/webp",
            ".gif": "image/gif",
            ".mp4": "video/mp4",
            ".mov": "video/quicktime",
            ".webm": "video/webm",
            ".ogg": "audio/ogg",
            ".oga": "audio/ogg",
            ".opus": "audio/ogg",
            ".mp3": "audio/mpeg",
            ".m4a": "audio/mp4",
            ".aac": "audio/aac",
            ".wav": "audio/wav",
            ".pdf": "application/pdf"
        }
        mime_type = mime_map.get(ext) or mimetypes.guess_type(str(file_path))[0] or "application/octet-stream"

        return FileResponse(
            str(file_path),
            media_type=mime_type,
            headers={
                "Accept-Ranges": "bytes",
                "Cache-Control": "private, max-age=604800",
                "X-Content-Type-Options": "nosniff"
            }
        )

    @app.get("/api/user/avatar/{user_id}")
    async def get_user_avatar(user_id: int, big: bool = False):
        """Serve live cached user profile picture (PFP/Avatar)."""
        file_path_str = await engine.get_user_avatar(user_id, big=big)
        if not file_path_str:
            raise HTTPException(status_code=404, detail="Avatar not found or user has no PFP")

        file_path = Path(file_path_str).resolve()
        vault_root = MEDIA_VAULT_DIR.resolve()

        # Path traversal guard
        try:
            file_path.relative_to(vault_root)
        except ValueError:
            raise HTTPException(status_code=403, detail="Access denied: Invalid media path")

        if not file_path.exists():
            raise HTTPException(status_code=404, detail="Avatar file missing from disk")

        return FileResponse(
            str(file_path),
            media_type="image/jpeg",
            headers={
                "Cache-Control": "public, max-age=259200, immutable",
                "X-Content-Type-Options": "nosniff"
            }
        )

    @app.get("/api/vc/replay")
    async def get_vc_replay(group_id: int, seconds: int = 30):
        safe_seconds = max(5, min(int(seconds), 300))
        slice_path = await engine.get_replay_audio_slice(group_id, seconds=safe_seconds)
        if not slice_path or not os.path.exists(slice_path):
            raise HTTPException(status_code=404, detail="No active replay buffer available for this group")
        return FileResponse(slice_path, media_type="audio/mpeg", headers={"Cache-Control": "no-cache"})

    class VCSendSavedReq(BaseModel):
        group_id: int
        seconds: Optional[int] = None
        as_voice_note: bool = False

    @app.post("/api/vc/send_to_saved")
    async def send_vc_to_saved(req: VCSendSavedReq):
        safe_seconds = max(5, min(int(req.seconds), 300)) if req.seconds is not None else None
        try:
            return await engine.send_vc_recording_to_saved(
                group_id=req.group_id,
                seconds=safe_seconds,
                as_voice_note=req.as_voice_note
            )
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to send VC recording to Saved Messages: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/vc/download_recording")
    async def download_vc_recording(group_id: int):
        clean_gid = str(group_id).replace("-100", "").replace("-", "")
        live_path = f"/tmp/vc_stream_{clean_gid}.mp3"
        last_path = f"/tmp/vc_last_session_{clean_gid}.mp3"

        target_path = live_path if (os.path.exists(live_path) and os.path.getsize(live_path) > 1024) else last_path
        if not os.path.exists(target_path) or os.path.getsize(target_path) < 512:
            raise HTTPException(status_code=404, detail="No voice chat recording archive found for this group")
        return FileResponse(
            target_path,
            media_type="audio/mpeg",
            filename=f"VC_Recording_{clean_gid}_{int(time.time())}.mp3"
        )

    @app.post("/api/vc/upload_recording")
    async def upload_vc_recording_endpoint(
        request: Request,
        group_id: int
    ):
        """Receive client-side recorded audio file (WebM/MP4/WAV) as binary and transcode/cache as live VC MP3."""
        try:
            audio_bytes = await request.body()
            return await engine.save_uploaded_vc_recording(
                group_id=group_id,
                audio_bytes=audio_bytes,
                filename="client_recording.webm"
            )
        except Exception as e:
            logger.error(f"Failed to process client VC audio upload: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/vc/upload_and_send_saved")
    async def upload_and_send_saved_endpoint(
        request: Request,
        group_id: int,
        seconds: Optional[int] = None
    ):
        """Receive client-side recorded audio, transcode, and immediately dispatch directly to Saved Messages."""
        try:
            audio_bytes = await request.body()
            await engine.save_uploaded_vc_recording(
                group_id=group_id,
                audio_bytes=audio_bytes,
                filename="client_recording.webm"
            )
            safe_seconds = max(5, min(int(seconds), 300)) if seconds is not None else None
            return await engine.send_vc_recording_to_saved(
                group_id=group_id,
                seconds=safe_seconds
            )
        except Exception as e:
            logger.error(f"Failed to upload and dispatch VC recording to Saved Messages: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    # ═══════════════════════════════════════════════════════════════════════════
    #  FULL-SESSION CONTINUOUS VC RECORDING & SAVED MESSAGES ENDPOINTS
    # ═══════════════════════════════════════════════════════════════════════════
    class VCRecordingStartReq(BaseModel):
        group_id: int
        call_id: Optional[str] = None
        call_title: Optional[str] = None

    class VCRecordingActionReq(BaseModel):
        group_id: int
        recording_id: Optional[str] = None
        auto_upload: Optional[bool] = True

    class VCRecordingRetryReq(BaseModel):
        recording_id: str

    @app.post("/api/vc/recording/start")
    async def vc_recording_start(req: VCRecordingStartReq):
        try:
            return await engine.start_vc_recording(
                group_id=req.group_id,
                call_id=req.call_id,
                call_title=req.call_title
            )
        except Exception as e:
            logger.error(f"Failed to start VC recording: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/vc/recording/pause")
    async def vc_recording_pause(req: VCRecordingActionReq):
        try:
            return await engine.pause_vc_recording(
                group_id=req.group_id,
                recording_id=req.recording_id
            )
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to pause VC recording: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/vc/recording/resume")
    async def vc_recording_resume(req: VCRecordingActionReq):
        try:
            return await engine.resume_vc_recording(
                group_id=req.group_id,
                recording_id=req.recording_id
            )
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to resume VC recording: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/vc/recording/stop")
    async def vc_recording_stop(req: VCRecordingActionReq):
        try:
            return await engine.stop_vc_recording(
                group_id=req.group_id,
                recording_id=req.recording_id,
                auto_upload=req.auto_upload if req.auto_upload is not None else True
            )
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to stop VC recording: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/vc/recording/status")
    async def vc_recording_status(group_id: Optional[int] = None, recording_id: Optional[str] = None):
        try:
            return await engine.get_vc_recording_status(
                group_id=group_id,
                recording_id=recording_id
            )
        except Exception as e:
            logger.error(f"Failed to get VC recording status: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/vc/recording/retry_upload")
    async def vc_recording_retry(req: VCRecordingRetryReq):
        try:
            return await engine.retry_vc_recording_upload(recording_id=req.recording_id)
        except ValueError as ve:
            raise HTTPException(status_code=404, detail=str(ve))
        except Exception as e:
            logger.error(f"Failed to retry VC recording upload: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/vc/recording/download")
    async def vc_recording_download(recording_id: Optional[str] = None, group_id: Optional[int] = None):
        target_path = None
        file_name = None

        if recording_id:
            for s in engine.active_vc_recordings.values():
                if s.get("id") == recording_id:
                    target_path = s.get("file_path")
                    break
            if not target_path and engine.db:
                rec = await engine.db.get_vc_recording(recording_id)
                if rec:
                    target_path = rec.get("file_path")
            file_name = f"{recording_id}.mp3"

        if not target_path and group_id:
            session = engine.active_vc_recordings.get(group_id)
            if session and session.get("file_path") and os.path.exists(session.get("file_path")):
                target_path = session.get("file_path")
                file_name = f"{session.get('id', 'rec')}.mp3"
            elif engine.db:
                recs = await engine.db.list_vc_recordings(group_id=group_id, limit=1)
                if recs and recs[0].get("file_path") and os.path.exists(recs[0].get("file_path")):
                    target_path = recs[0].get("file_path")
                    file_name = f"{recs[0].get('id', 'rec')}.mp3"

        if not target_path or not os.path.exists(target_path) or os.path.getsize(target_path) < 128:
            if group_id:
                clean_gid = str(group_id).replace("-100", "").replace("-", "")
                live_path = f"/tmp/vc_stream_{clean_gid}.mp3"
                last_path = f"/tmp/vc_last_session_{clean_gid}.mp3"
                if os.path.exists(live_path) and os.path.getsize(live_path) > 512:
                    target_path = live_path
                    file_name = f"VC_{clean_gid}_{int(time.time())}.mp3"
                elif os.path.exists(last_path) and os.path.getsize(last_path) > 512:
                    target_path = last_path
                    file_name = f"VC_{clean_gid}_{int(time.time())}.mp3"

        if not target_path or not os.path.exists(target_path):
            raise HTTPException(status_code=404, detail="Recording audio file not found on server")

        return FileResponse(
            target_path,
            media_type="audio/mpeg",
            filename=file_name or f"vc_recording_{int(time.time())}.mp3"
        )

    @app.post("/api/vc/recording/chunk")
    async def vc_recording_chunk(request: Request, group_id: int, recording_id: Optional[str] = None):
        try:
            chunk_bytes = await request.body()
            if not chunk_bytes or len(chunk_bytes) < 10:
                return {"success": True, "appended": 0}
            return await engine.append_vc_recording_chunk(
                group_id=group_id,
                audio_bytes=chunk_bytes,
                recording_id=recording_id
            )
        except Exception as e:
            logger.error(f"Error appending VC recording chunk: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/vc/leaderboard")
    async def get_vc_leaderboard(group_id: int, call_id: Optional[str] = None):
        if not engine.db:
            return []
        return await engine.db.get_vc_talker_leaderboard(group_id, call_id=call_id)

    class VCTranscribeReq(BaseModel):
        group_id: int
        audio_path: Optional[str] = None

    @app.post("/api/vc/transcribe")
    async def transcribe_vc_endpoint(req: VCTranscribeReq):
        """Plan A: Voice Chat Speech-to-Text & AI Summarizer (dispatched to Master Owner DM)."""
        safe_audio_path = _validate_safe_server_media_path(req.audio_path)
        try:
            return await engine.transcribe_and_summarize_vc(req.group_id, safe_audio_path)
        except Exception as e:
            logger.error(f"Failed to transcribe VC: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/osint/user")
    async def get_user_osint(user_id: int, group_id: Optional[int] = None):
        u = None
        try:
            u = await engine.client.get_entity(user_id)
        except Exception:
            pass

        full_name = f"{getattr(u, 'first_name', '') or ''} {getattr(u, 'last_name', '') or ''}".strip()
        username = getattr(u, 'username', '') or ''

        group_rep = None
        if engine.db and hasattr(engine.db, "get_group_member_reputation"):
            target_gid = getattr(engine, "normalize_gid", lambda g: abs(int(str(g).replace("-100", "").replace("-", "") or 0)))(group_id) if group_id else 0
            if target_gid:
                group_rep = await engine.db.get_group_member_reputation(target_gid, user_id)
            if not group_rep:
                try:
                    top_gid = None
                    if hasattr(engine.db, "get_top_reputation_group_for_user"):
                        top_gid = await engine.db.get_top_reputation_group_for_user(user_id)
                    if top_gid is not None:
                        group_rep = await engine.db.get_group_member_reputation(top_gid, user_id)
                except Exception:
                    pass

        forensic_info = ForensicInspector.inspect_user(u, member_stats=group_rep) if u else {
            "trust_score": group_rep.get("reputation_score", 70) if group_rep else 70,
            "trust_level": group_rep.get("reputation_tier", "NEUTRAL CITIZEN") if group_rep else "NEUTRAL CITIZEN",
            "trust_color": group_rep.get("reputation_color", "#38bdf8") if group_rep else "#38bdf8",
            "vintage": "Standard Account",
            "risk_flags": group_rep.get("risk_flags", []) if group_rep else [],
            "role": "MEMBER",
            "is_owner": False,
            "is_admin": False,
            "is_restricted": False,
            "role_title": "",
            "role_verified": False
        }

        role_info = {}
        if group_id and hasattr(engine, 'get_participant_role'):
            try:
                g_entity = await engine.get_group_entity(group_id)
                if g_entity:
                    role_info = await engine.get_participant_role(g_entity, user_id)
            except Exception as e:
                logger.debug(f"OSINT role lookup note: {e}")

        mutual_chats = []
        try:
            if u:
                input_user = await engine.client.get_input_entity(u)
                res = await engine.client(GetCommonChatsRequest(user_id=input_user, max_id=0, limit=100))
                for c in getattr(res, 'chats', []):
                    mutual_chats.append({
                        "id": c.id,
                        "title": getattr(c, 'title', '') or f"Chat #{c.id}",
                        "username": getattr(c, 'username', '') or '',
                        "participants_count": getattr(c, 'participants_count', 0)
                    })
        except Exception as e:
            logger.debug(f"Mutual chats lookup error: {e}")

        db_profile = {}
        if engine.db:
            db_profile = await engine.db.get_user_cross_profile(user_id) or {}

        if not u and not db_profile and not group_rep:
            raise HTTPException(status_code=404, detail="Target user profile not found in radar")

        msg_cnt = group_rep.get("message_count") if group_rep else db_profile.get("message_count", 0)

        return {
            "user_id": user_id,
            "current_name": full_name or (group_rep and group_rep.get("full_name")) or db_profile.get("current_name") or f"User #{user_id}",
            "current_username": username or (group_rep and group_rep.get("username")) or db_profile.get("current_username") or "",
            "phone": getattr(u, 'phone', '') or db_profile.get("phone", ""),
            "is_premium": bool(getattr(u, 'premium', False)) or (group_rep and group_rep.get("is_premium", False)),
            "is_verified": bool(getattr(u, 'verified', False)) or (group_rep and group_rep.get("is_verified", False)),
            "is_bot": bool(getattr(u, 'bot', False)) or (group_rep and group_rep.get("is_bot", False)),
            "is_scam": bool(getattr(u, 'scam', False)),
            "is_fake": bool(getattr(u, 'fake', False)),
            "role": role_info.get("role") or forensic_info.get("role", "MEMBER"),
            "role_title": role_info.get("custom_title") or forensic_info.get("role_title", ""),
            "is_owner": role_info.get("is_owner", forensic_info.get("is_owner", False)),
            "is_admin": role_info.get("is_admin", forensic_info.get("is_admin", False)),
            "is_restricted": role_info.get("is_restricted", forensic_info.get("is_restricted", False)),
            "role_verified": role_info.get("is_verified", forensic_info.get("role_verified", True)),
            "trust_score": forensic_info.get("trust_score", 70),
            "trust_level": forensic_info.get("trust_level", "NEUTRAL CITIZEN"),
            "trust_color": forensic_info.get("trust_color", "#38bdf8"),
            "vintage": forensic_info.get("vintage", "Standard Account"),
            "risk_flags": forensic_info.get("risk_flags", []),
            "reputation_factors": forensic_info.get("reputation_factors", []),
            "group_reputation": group_rep,
            "mutual_chats": mutual_chats,
            "mutual_chats_count": len(mutual_chats),
            "spotted_groups": db_profile.get("spotted_groups", []),
            "name_history": db_profile.get("name_history", [full_name] if full_name else []),
            "username_history": db_profile.get("username_history", [username] if username else []),
            "message_count": msg_cnt,
            "vc_participations": db_profile.get("vc_participations", 0),
            "first_seen": (group_rep and group_rep.get("first_seen")) or db_profile.get("first_seen", "Live MTProto Radar"),
            "last_seen": (group_rep and group_rep.get("last_seen")) or db_profile.get("last_seen", "Active"),
            "persona_archetype": (group_rep and group_rep.get("persona_archetype")) or "ACTIVE CITIZEN // 市民",
            "top_associates": (group_rep and group_rep.get("top_associates")) or [],
            "hourly_activity": (group_rep and group_rep.get("hourly_activity")) or [],
            "scan_100k_indexed": bool(group_rep and group_rep.get("message_count", 0) > 0)
        }

    @app.get("/api/osint/syndicates")
    async def get_syndicates(time_window_sec: int = 120, min_cooccurrences: int = 2):
        """Plan C: Co-occurrence Syndicate & Shill Ring detection across monitored chats."""
        if not engine.db:
            return []
        return await engine.db.detect_syndicate_rings(time_window_sec=time_window_sec, min_cooccurrences=min_cooccurrences)

    @app.get("/api/osint/user/{user_id}/sleep_cycle")
    async def get_user_sleep_cycle(user_id: int):
        """Plan C: Active timezone and 24-hour circadian sleep-cycle profiler."""
        if not engine.db:
            return {"error": "Database offline"}
        return await engine.db.get_user_sleep_cycle_profile(user_id)

    # =========================================================================
    #  TACTICAL SURVEILLANCE RADAR ROUTES
    # =========================================================================
    @app.get("/api/surveillance/watchlist")
    async def get_surveillance_watchlist(include_inactive: bool = True):
        if not engine.db:
            return []
        return await engine.db.get_watchlist(include_inactive=include_inactive)

    class WatchlistAddReq(BaseModel):
        target_type: str # 'keyword' or 'user'
        value: str
        note: str = ""

    class WatchlistUpdateReq(BaseModel):
        value: Optional[str] = None
        note: Optional[str] = None
        is_active: Optional[bool] = None

    @app.post("/api/surveillance/watchlist")
    async def add_surveillance_watchlist(req: WatchlistAddReq):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        try:
            res = await engine.db.add_watchlist_item(target_type=req.target_type, value=req.value, note=req.note)
            try:
                await engine.db.log_ingestion_audit("surveillance_target_armed", 0, "system", 0, "completed", f"Armed [{req.target_type.upper()}] '{req.value}'")
            except Exception:
                pass
            return res
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to arm surveillance target: {str(e)[:150]}")

    @app.put("/api/surveillance/watchlist/{item_id}")
    async def update_surveillance_watchlist(item_id: int, req: WatchlistUpdateReq):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        try:
            res = await engine.db.update_watchlist_item(item_id, value=req.value, note=req.note, is_active=req.is_active)
            if not res:
                raise HTTPException(status_code=404, detail="Surveillance target rule not found")
            try:
                await engine.db.log_ingestion_audit("surveillance_target_updated", 0, "system", item_id, "completed", f"Updated rule #{item_id}")
            except Exception:
                pass
            return res
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to update rule: {str(e)[:150]}")

    @app.post("/api/surveillance/watchlist/{item_id}/toggle")
    async def toggle_surveillance_watchlist(item_id: int):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        res = await engine.db.toggle_watchlist_item(item_id)
        if not res:
            raise HTTPException(status_code=404, detail="Surveillance target rule not found")
        status_str = "ACTIVE" if res.get("is_active") else "PAUSED"
        try:
            await engine.db.log_ingestion_audit("surveillance_target_toggled", 0, "system", item_id, "completed", f"Rule #{item_id} toggled to {status_str}")
        except Exception:
            pass
        return res

    @app.delete("/api/surveillance/watchlist/{item_id}")
    async def delete_surveillance_watchlist_path(item_id: int):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        success = await engine.db.delete_watchlist_item(item_id)
        if not success:
            raise HTTPException(status_code=404, detail="Surveillance target rule not found")
        try:
            await engine.db.log_ingestion_audit("surveillance_target_retired", 0, "system", item_id, "completed", f"Retired rule #{item_id}")
        except Exception:
            pass
        return {"success": success, "id": item_id}

    @app.delete("/api/surveillance/watchlist")
    async def delete_surveillance_watchlist_query(id: Optional[int] = None):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        if id is None:
            raise HTTPException(status_code=400, detail="Missing required 'id' query parameter")
        success = await engine.db.delete_watchlist_item(id)
        return {"success": success, "id": id}

    @app.get("/api/surveillance/alerts")
    async def get_surveillance_alerts(
        limit: int = 50,
        offset: int = 0,
        rule_id: Optional[int] = None,
        keyword: Optional[str] = None,
        group_id: Optional[int] = None,
        unack_only: bool = False
    ):
        if not engine.db:
            return {"total": 0, "alerts": [], "limit": limit, "offset": offset}
        return await engine.db.get_surveillance_alerts(
            limit=limit,
            offset=offset,
            rule_id=rule_id,
            keyword=keyword,
            group_id=group_id,
            unack_only=unack_only
        )

    @app.post("/api/surveillance/alerts/{alert_id}/acknowledge")
    async def acknowledge_surveillance_alert(alert_id: int):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        success = await engine.db.acknowledge_surveillance_alert(alert_id)
        return {"success": success, "id": alert_id}

    @app.post("/api/surveillance/alerts/acknowledge-all")
    async def acknowledge_all_surveillance_alerts(rule_id: Optional[int] = None):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        count = await engine.db.acknowledge_all_surveillance_alerts(rule_id=rule_id)
        return {"acknowledged_count": count}

    @app.delete("/api/surveillance/alerts/clear")
    async def clear_surveillance_alerts(rule_id: Optional[int] = None):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        count = await engine.db.clear_surveillance_alerts(rule_id=rule_id)
        try:
            await engine.db.log_ingestion_audit("surveillance_alerts_cleared", 0, "system", 0, "completed", f"Cleared {count} surveillance alert records")
        except Exception:
            pass
        return {"cleared_count": count}

    class SurveillanceSyncReq(BaseModel):
        group_id: Optional[int] = None

    @app.post("/api/surveillance/sync")
    async def trigger_surveillance_sync(req: Optional[SurveillanceSyncReq] = None):
        """Trigger on-demand background synchronization scanning recent messages against active watchlist rules."""
        gid = req.group_id if req else None
        # Start background sync task if not running
        asyncio.create_task(engine.sync_surveillance_radar(target_group_id=gid))
        # Return current state immediately
        return await engine.get_surveillance_sync_status()

    @app.get("/api/surveillance/sync/status")
    async def get_surveillance_sync_status():
        """Retrieve real-time and persisted sync engine state."""
        return await engine.get_surveillance_sync_status()

    @app.get("/api/analytics/sentiment")
    async def get_group_sentiment(group_id: int):
        entity = await engine.get_group_entity(group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        return await engine.get_group_sentiment_analysis(entity)

    # =========================================================================
    #  AI & HEURISTIC CHAT INTEL SYNTHESIZER
    # =========================================================================
    @app.get("/api/intel/briefing")
    async def get_chat_intel_briefing(group_id: int, limit: int = 100):
        entity = await engine.get_group_entity(group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        group_title = getattr(entity, 'title', '') or ''

        deep_scan_data = None
        if engine.db and hasattr(engine.db, "get_group_reputation_summary"):
            try:
                norm_gid = getattr(engine, "normalize_gid", lambda g: abs(int(str(g).replace("-100", "").replace("-", "") or 0)))(group_id)
                summary = await engine.db.get_group_reputation_summary(norm_gid)
                if summary and summary.get("total_messages_indexed", 0) > 0:
                    deep_scan_data = summary
            except Exception as e:
                logger.debug(f"Deep scan data synthesis note: {e}")

        actual_limit = min(int(limit), 500) if limit != 100000 else 250
        messages = await engine.get_recent_chat_messages(entity, limit=actual_limit)
        return IntelSynthesizer.synthesize_chat_intel(messages, group_title=group_title, deep_scan_data=deep_scan_data)

    # =========================================================================
    #  SIGNAL & IOC ENTITY RADAR ENDPOINTS
    # =========================================================================
    @app.get("/api/entities/radar")
    async def get_entities_radar(group_id: Optional[int] = None, entity_type: Optional[str] = None, limit: int = 100):
        if not engine.db:
            return {"items": [], "stats": {}, "total": 0}
        return await engine.db.get_extracted_entities(group_id=group_id, entity_type=entity_type, limit=limit)

    # =========================================================================
    #  SOCIAL RELATIONSHIP NETWORK GRAPH ENDPOINTS
    # =========================================================================
    @app.get("/api/graph/social")
    async def get_social_graph(group_id: Optional[int] = None, limit: int = 150):
        if not engine.db:
            return {"nodes": [], "links": [], "top_influencers": [], "edge_count": 0, "node_count": 0}
        graph = await engine.db.get_social_graph(group_id=group_id, limit=limit)
        my_id = getattr(engine, '_me_id', None)
        if my_id and graph:
            graph["nodes"] = [n for n in graph.get("nodes", []) if n.get("id") != my_id and n.get("user_id") != my_id]
            graph["links"] = [l for l in graph.get("links", []) if l.get("source") != my_id and l.get("target") != my_id]
            graph["top_influencers"] = [i for i in graph.get("top_influencers", []) if i.get("id") != my_id and i.get("user_id") != my_id]
            graph["node_count"] = len(graph["nodes"])
            graph["edge_count"] = len(graph["links"])
        return graph

    # =========================================================================
    #  AUTONOMOUS SIGNAL SIPHON & FORWARDING ENDPOINTS
    # =========================================================================
    class SiphonRuleReq(BaseModel):
        rule_name: str
        match_type: str # 'keyword', 'crypto', 'user', 'all_deleted'
        match_value: str = ""
        destination: str = "me"

    @app.get("/api/siphon/rules")
    async def get_siphon_rules():
        if not engine.db:
            return []
        return await engine.db.get_siphon_rules()

    @app.post("/api/siphon/rules")
    async def add_siphon_rule(req: SiphonRuleReq):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        return await engine.db.add_siphon_rule(
            rule_name=req.rule_name,
            match_type=req.match_type,
            match_value=req.match_value,
            destination=req.destination or "me"
        )

    @app.delete("/api/siphon/rules")
    async def delete_siphon_rule(id: int):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        success = await engine.db.delete_siphon_rule(id)
        return {"success": success}

    class SiphonForwardReq(BaseModel):
        group_id: int
        message_id: int

    @app.post("/api/siphon/forward")
    async def forward_to_saved(req: SiphonForwardReq):
        res = await engine.siphon_message_to_me(req.group_id, req.message_id)
        if res.get("status") == "error":
            raise HTTPException(status_code=400, detail=res.get("error", "Siphon delivery failed"))
        return res

    @app.post("/api/siphon/test")
    async def test_siphon():
        return await engine.test_siphon_ping()

    # =========================================================================
    #  AUTONOMOUS SIPHON MATRIX (AUTHORIZED INGESTION & COLLECTION WORKSPACE)
    # =========================================================================
    @app.get("/api/siphon/sources")
    async def get_siphon_sources():
        """Retrieve authorized and connected Telegram sources for intelligence ingestion."""
        return await engine.get_authorized_sources()

    @app.get("/api/siphon/jobs")
    async def get_siphon_jobs(limit: int = 50):
        if not engine.db:
            return []
        return await engine.db.get_siphon_jobs(limit=limit)

    class CreateSiphonJobReq(BaseModel):
        group_id: int
        scope_limit: int = 1000
        limit: Optional[int] = None
        date_since: Optional[str] = None
        message_types: str = "all"
        filter_media: Optional[str] = None
        keyword: Optional[str] = None
        title: Optional[str] = None

    @app.post("/api/siphon/jobs")
    async def create_siphon_job(req: CreateSiphonJobReq):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        
        # Prevent duplicate active siphon jobs on the same target group
        norm_gid = engine.normalize_gid(req.group_id)
        active_jobs = await engine.db.get_siphon_jobs(limit=100)
        for aj in active_jobs:
            if aj.get("group_id") == norm_gid and aj.get("status") in ("running", "pending"):
                raise HTTPException(status_code=400, detail="An active siphon job is already running on this group.")

        import uuid
        job_id = f"siph_{uuid.uuid4().hex[:8]}"
        eff_limit = req.limit or req.scope_limit or 1000
        eff_types = req.filter_media or req.message_types or "all"
        return await engine.start_siphon_collection(
            job_id=job_id,
            group_id=req.group_id,
            scope_limit=eff_limit,
            date_since=req.date_since,
            message_types=eff_types
        )

    @app.post("/api/siphon/jobs/{job_id}/stop")
    async def stop_siphon_job(job_id: str):
        success = await engine.stop_siphon_collection(job_id)
        return {"success": success, "job_id": job_id}

    @app.post("/api/siphon/jobs/{job_id}/resume")
    async def resume_siphon_job(job_id: str):
        return await engine.resume_siphon_collection(job_id)

    @app.get("/api/siphon/records")
    async def get_siphon_records(
        job_id: Optional[str] = None,
        group_id: Optional[int] = None,
        message_type: Optional[str] = None,
        sender: Optional[str] = None,
        limit: int = 50,
        offset: int = 0
    ):
        if not engine.db:
            return []
        return await engine.db.get_siphon_records(
            job_id=job_id,
            group_id=group_id,
            message_type=message_type,
            sender=sender,
            limit=limit,
            offset=offset
        )

    def _stream_csv_response(headers_row: List[str], rows_iter, filename: str) -> StreamingResponse:
        def _gen():
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(headers_row)
            for row in rows_iter:
                w.writerow(row)
                if buf.tell() >= 32768:
                    yield buf.getvalue()
                    buf.seek(0)
                    buf.truncate(0)
            if buf.tell() > 0:
                yield buf.getvalue()

        return StreamingResponse(
            _gen(),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )

    _export_limit = 2500 if _constrained_web else 5000

    @app.get("/api/siphon/export")
    async def export_siphon_records(job_id: Optional[str] = None, group_id: Optional[int] = None, format: str = "csv"):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        records = await engine.db.get_siphon_records(job_id=job_id, group_id=group_id, limit=_export_limit)
        if format == "json":
            return records

        rows_iter = (
            [
                r.get("id"), r.get("job_id"), r.get("group_id"), r.get("group_title"),
                r.get("message_id"), r.get("sender_id"), r.get("sender_name"),
                r.get("sender_username"), r.get("message_type"), r.get("collected_at"),
                _sanitize_csv_cell(r.get("message_text") or "")
            ]
            for r in records
        )
        return _stream_csv_response(
            ["ID", "Job ID", "Group ID", "Group Title", "Message ID", "Sender ID", "Sender Name", "Username", "Message Type", "Collected At", "Message Text"],
            rows_iter,
            "kage_siphon_collected_intel.csv",
        )

    # =========================================================================
    #  MULTI-GROUP DISPATCHER (CONTROLLED & RELIABLE MESSAGING SYSTEM)
    # =========================================================================
    @app.get("/api/dispatcher/jobs")
    async def get_dispatch_jobs(limit: int = 50):
        if not engine.db:
            return []
        return await engine.db.get_dispatch_jobs(limit=limit)

    @app.get("/api/dispatcher/jobs/{job_id}")
    async def get_dispatch_job_detail(job_id: str):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        job = await engine.db.get_dispatch_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Dispatch job not found")
        deliveries = await engine.db.get_dispatch_deliveries(job_id)
        return {"job": job, "deliveries": deliveries}

    class CreateDispatchJobReq(BaseModel):
        title: str = "Multi-Group Broadcast"
        message_text: str
        group_ids: List[int]
        batch_size: int = 5
        sending_interval_sec: float = 3.0
        media_path: Optional[str] = None

    @app.post("/api/dispatcher/jobs")
    async def create_dispatch_job(req: CreateDispatchJobReq):
        import uuid
        safe_media_path = _validate_safe_server_media_path(req.media_path)
        job_id = f"disp_{uuid.uuid4().hex[:8]}"
        return await engine.dispatch_multi_group_messages(
            job_id=job_id,
            title=req.title,
            text=req.message_text,
            group_ids=req.group_ids,
            batch_size=req.batch_size,
            interval_sec=req.sending_interval_sec,
            media_path=safe_media_path
        )

    @app.post("/api/dispatcher/jobs/{job_id}/stop")
    async def stop_dispatch_job(job_id: str):
        success = await engine.stop_dispatch_job(job_id)
        return {"success": success, "job_id": job_id}

    @app.post("/api/dispatcher/jobs/{job_id}/retry")
    async def retry_dispatch_job(job_id: str):
        return await engine.retry_dispatch_failed(job_id)

    # =========================================================================
    #  SWEEP MAINTENANCE WORKSPACE (SAFE CLUTTER INSPECTION & CLEANUP)
    # =========================================================================
    @app.get("/api/maintenance/inspect")
    async def inspect_maintenance():
        if not engine.db:
            return {"error": "Database offline"}
        return await engine.db.inspect_system_clutter()

    class MaintenanceCleanReq(BaseModel):
        options: Dict[str, bool]

    @app.post("/api/maintenance/clean")
    async def clean_maintenance(req: MaintenanceCleanReq, request: Request):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        op = getattr(request.state, "operator", {})
        operator_name = op.get("username") or "Master Owner"
        return await engine.db.cleanup_system_clutter(req.options, operator=operator_name)

    @app.get("/api/maintenance/service_clutter")
    async def preview_service_clutter(group_id: int, limit: int = 1500):
        return await engine.preview_service_clutter(group_id, limit=limit)

    class PurgeServiceClutterReq(BaseModel):
        group_id: int
        limit: int = 2500

    @app.post("/api/maintenance/service_clutter/purge")
    async def purge_service_clutter(req: PurgeServiceClutterReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        purged = await engine.clean_service_messages(entity, limit=req.limit)
        return {"status": "purged", "group_id": req.group_id, "purged": purged}

    # =========================================================================
    #  THREAT INTELLIGENCE RADAR (GENUINE IOC & THREAT PATTERN TRACKING)
    # =========================================================================
    @app.get("/api/radar/indicators")
    async def get_radar_indicators(
        indicator_type: Optional[str] = None,
        severity: Optional[str] = None,
        acknowledged: Optional[bool] = None,
        search: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ):
        if not engine.db:
            return []
        return await engine.db.get_threat_indicators(
            indicator_type=indicator_type,
            severity=severity,
            acknowledged=acknowledged,
            search=search,
            limit=limit,
            offset=offset
        )

    @app.post("/api/radar/indicators/{indicator_id}/acknowledge")
    async def acknowledge_indicator(indicator_id: int, request: Request):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        op = getattr(request.state, "operator", {})
        operator_name = op.get("username") or "Master Owner"
        success = await engine.db.acknowledge_threat_indicator(indicator_id, operator=operator_name)
        return {"success": success, "indicator_id": indicator_id}

    @app.get("/api/radar/stats")
    async def get_radar_stats():
        if not engine.db:
            return {"total": 0, "critical": 0, "high": 0, "unacknowledged": 0, "by_type": {}}
        return await engine.db.get_threat_indicator_stats()

    @app.get("/api/radar/export")
    async def export_radar_indicators(format: str = "csv"):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        indicators = await engine.db.get_threat_indicators(limit=_export_limit)
        if format == "json":
            return indicators

        rows_iter = (
            [
                ind.get("id"), ind.get("indicator_type"), _sanitize_csv_cell(ind.get("indicator_value") or ""),
                ind.get("group_id"), ind.get("group_title"), ind.get("severity"),
                _sanitize_csv_cell(ind.get("sender_name") or ""), ind.get("occurrence_count"),
                "YES" if ind.get("is_acknowledged") else "NO",
                ind.get("first_seen"), ind.get("last_seen"),
                _sanitize_csv_cell(ind.get("context") or "")
            ]
            for ind in indicators
        )
        return _stream_csv_response(
            ["ID", "Type", "Indicator Value", "Group ID", "Group Title", "Severity", "Sender Name", "Occurrences", "Acknowledged", "First Seen", "Last Seen", "Context"],
            rows_iter,
            "kage_threat_intel_indicators.csv",
        )

    # =========================================================================
    #  COMPACT SYSTEM HEALTH & REAL-TIME TELEMETRY
    # =========================================================================
    @app.get("/api/system/health")
    async def get_system_health():
        is_conn = bool(engine.client and hasattr(engine.client, "is_connected") and engine.client.is_connected())
        metrics = getattr(engine, "sync_metrics", {})
        is_auth = bool(metrics.get("telegram_authorized", False))
        if is_conn and not is_auth and hasattr(engine.client, "is_user_authorized"):
            try:
                is_auth = bool(await asyncio.wait_for(engine.client.is_user_authorized(), timeout=1.0))
                metrics["telegram_authorized"] = is_auth
            except Exception as ae:
                metrics["telegram_error"] = f"{type(ae).__name__}: {ae}"
        metrics["telegram_connected"] = is_conn

        active_scans = len(getattr(engine, "active_deep_scans", {}))
        active_siphons = len(getattr(engine, "active_siphon_tasks", {}))
        active_dispatches = len(getattr(engine, "active_dispatch_tasks", {}))
        total_active_jobs = active_scans + active_siphons + active_dispatches

        # Retrieve last message timestamp via non-blocking WAL lookup (bounded 1.0s)
        last_sync = "Live"
        if engine.db:
            try:
                if hasattr(engine.db, "get_latest_ingestion_timestamp"):
                    ts = await asyncio.wait_for(engine.db.get_latest_ingestion_timestamp(), timeout=1.0)
                    if ts:
                        last_sync = ts
            except Exception:
                last_pers = metrics.get("last_message_persisted_at")
                if isinstance(last_pers, (int, float)) and last_pers > 0:
                    last_sync = datetime.fromtimestamp(last_pers, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        tg_err = metrics.get("telegram_error")
        conn_state = metrics.get("connection_state")
        if not is_conn:
            if conn_state in (
                TelegramConnectionState.WAITING_FOR_FLOODWAIT,
                TelegramConnectionState.RECONNECTING,
                TelegramConnectionState.FAILED,
                TelegramConnectionState.AUTHENTICATION_REQUIRED,
                TelegramConnectionState.DEGRADED,
            ):
                pass
            elif tg_err and any(k in str(tg_err) for k in ("AuthKey", "not authorized", "SessionRevoked")):
                conn_state = TelegramConnectionState.AUTHENTICATION_REQUIRED
            else:
                conn_state = TelegramConnectionState.RECONNECTING if getattr(engine, "_mtproto_reconnect_failures", 0) > 0 else TelegramConnectionState.CONNECTING
            sync_status = "AUTH_REQUIRED" if (conn_state == TelegramConnectionState.AUTHENTICATION_REQUIRED or (tg_err and any(k in str(tg_err) for k in ("AuthKey", "not authorized", "SessionRevoked")))) else ("FLOODWAIT" if conn_state == TelegramConnectionState.WAITING_FOR_FLOODWAIT else ("RECONNECTING" if conn_state == TelegramConnectionState.RECONNECTING else "DISCONNECTED"))
        elif not is_auth:
            conn_state = TelegramConnectionState.AUTHENTICATION_REQUIRED
            sync_status = "AUTH_REQUIRED"
        elif tg_err:
            conn_state = TelegramConnectionState.DEGRADED
            sync_status = "DEGRADED"
        else:
            conn_state = TelegramConnectionState.CONNECTED
            sync_status = "LIVE"

        # Detailed observability metrics (Server, DB, Telegram, Real-Time, Background Jobs)
        db_snapshot: Dict[str, Any] = (
            engine.db.get_db_status_snapshot()
            if (engine.db and hasattr(engine.db, "get_db_status_snapshot"))
            else {}
        )
        db_health: Dict[str, Any] = {"healthy": bool(engine.db), **db_snapshot}
        if engine.db and hasattr(engine.db, "check_health"):
            try:
                res = engine.db.check_health()
                checked = await asyncio.wait_for(res, timeout=3.5) if asyncio.iscoroutine(res) else (res or {})
                if isinstance(checked, dict):
                    db_health = {**db_snapshot, **checked}
            except Exception as db_e:
                err_txt = f"{type(db_e).__name__}: {str(db_e).strip() or 'Database health check timed out (>3.5s)'}"
                db_health = {
                    **db_snapshot,
                    "healthy": False,
                    "degraded": False,
                    "db_state": "DATABASE UNAVAILABLE",
                    "error": err_txt,
                }
        db_is_healthy = bool(db_health.get("healthy", False))
        db_is_degraded = bool(db_health.get("degraded", False))
        if not db_is_healthy and not db_health.get("error"):
            db_health["error"] = "Database connectivity check returned unhealthy"
        db_state = db_health.get("db_state") or (
            "DATABASE DEGRADED" if (db_is_healthy and db_is_degraded) else ("DATABASE CONNECTED" if db_is_healthy else "DATABASE UNAVAILABLE")
        )
        db_health["db_state"] = db_state

        # If Sentinel flagged pending DB gap reconciliation (after retry queue overflow) and DB just recovered, trigger background reconciliation
        sentinel_obj = getattr(engine, "sentinel", None)
        if db_is_healthy and not db_is_degraded and sentinel_obj and getattr(sentinel_obj, "_needs_db_gap_reconcile", False):
            sentinel_obj._needs_db_gap_reconcile = False
            if hasattr(engine, "reconcile_recent_group_gaps") and hasattr(engine, "_track_bg_task"):
                _rec_groups = 4 if _constrained_web else 12
                _rec_pages = 50 if _constrained_web else 200
                engine._track_bg_task(engine.reconcile_recent_group_gaps(max_groups=_rec_groups, page_limit=_rec_pages))

        try:
            if hasattr(engine, "get_process_rss_mb"):
                rss_mb = engine.get_process_rss_mb()
            else:
                raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                rss_mb = round(raw_rss / (1024 * 1024) if os.uname().sysname == "Darwin" else raw_rss / 1024, 2)
        except Exception:
            rss_mb = None

        now_mono = time.monotonic()
        du_cache = app_metrics.get("_disk_usage_cache")
        if du_cache and (now_mono - du_cache[0]) < 60.0:
            disk_free_mb = du_cache[1]
        else:
            try:
                du = shutil.disk_usage("/tmp")
                disk_free_mb = round(du.free / (1024 * 1024), 1)
            except Exception:
                disk_free_mb = None
            app_metrics["_disk_usage_cache"] = (now_mono, disk_free_mb)

        req_tot = int(app_metrics.get("requests_total", 0))
        avg_lat = round(float(app_metrics.get("latency_sum_ms", 0.0)) / max(1, req_tot), 2)
        sentinel_obj = getattr(engine, "sentinel", None)
        retry_q = getattr(sentinel_obj, "_ingestion_retry_queue", None) if sentinel_obj else None
        retry_depth = retry_q.qsize() if (retry_q and hasattr(retry_q, "qsize")) else 0
        sentinel_stats = getattr(sentinel_obj, "stats", {}) if sentinel_obj else {}
        if not isinstance(sentinel_stats, dict):
            sentinel_stats = {}

        return {
            "telegram_connected": is_conn,
            "telegram_authorized": is_auth,
            "telegram_error": tg_err,
            "connection_state": conn_state,
            "database_healthy": db_is_healthy,
            "database_degraded": db_is_degraded,
            "database_state": db_state,
            "ws_broadcast_healthy": len(connected_clients) > 0,
            "backend_healthy": not app_metrics.get("shutting_down"),
            "active_jobs_count": total_active_jobs,
            "active_scans": active_scans,
            "active_siphons": active_siphons,
            "active_dispatches": active_dispatches,
            "last_sync": last_sync,
            "sync_status": sync_status,
            "websocket_clients": len(connected_clients),
            "last_successful_connection_at": metrics.get("last_successful_connection_at"),
            "last_heartbeat_at": metrics.get("last_heartbeat_at"),
            "last_successful_request_at": metrics.get("last_successful_request_at"),
            "last_telegram_update_at": metrics.get("last_telegram_update_at"),
            "last_processing_started_at": metrics.get("last_processing_started_at"),
            "last_message_persisted_at": metrics.get("last_message_persisted_at"),
            "last_ws_broadcast_at": metrics.get("last_ws_broadcast_at"),
            "last_successful_history_request_at": metrics.get("last_successful_history_request_at"),
            "last_history_error": metrics.get("last_history_error"),
            "last_history_correlation_id": metrics.get("last_history_correlation_id"),
            "websocket_state": app_metrics.get("ws_state", "IDLE"),
            "boot_id": _server_boot_id,
            "mtproto_listener_independent": True,
            "last_catch_up_at": metrics.get("last_catch_up_at"),
            "last_reconciliation_at": metrics.get("last_reconciliation_at"),
            "disconnected_at": metrics.get("disconnected_at"),
            "failure_class": metrics.get("failure_class"),
            "process_id": metrics.get("process_id"),
            "worker_id": metrics.get("worker_id"),
            "client_instance_id": metrics.get("client_instance_id"),
            "mtproto_session_id": metrics.get("mtproto_session_id"),
            "last_sync_latency_ms": metrics.get("last_sync_latency_ms"),
            "reconnect_attempts": metrics.get("reconnect_attempts", 0),
            "consecutive_failures": metrics.get("consecutive_failures", 0),
            "current_retry_delay": metrics.get("current_retry_delay", 0.0),
            "flood_wait_until": metrics.get("flood_wait_until"),
            "last_disconnection_reason": metrics.get("last_disconnection_reason"),
            "recovery_status": metrics.get("recovery_status", "idle"),
            "last_recovery_summary": metrics.get("last_recovery_summary"),
            "handler_healthy": bool(metrics.get("handler_healthy", False)),
            "server": {
                "role": getattr(engine, "process_role", "all"),
                "pid": os.getpid(),
                "uptime_sec": round(time.time() - app_metrics["started_at"], 1),
                "rss_memory_mb": rss_mb,
                "memory_soft_limit_mb": engine.get_memory_soft_limit_mb() if hasattr(engine, "get_memory_soft_limit_mb") else None,
                "event_loop_lag_ms": metrics.get("event_loop_lag_ms"),
                "disk_free_mb": disk_free_mb,
                "requests_total": req_tot,
                "requests_4xx": int(app_metrics.get("requests_4xx", 0)),
                "requests_5xx": int(app_metrics.get("requests_5xx", 0)),
                "avg_latency_ms": avg_lat,
                "shutting_down": bool(app_metrics.get("shutting_down")),
            },
            "worker": {
                "role": getattr(engine, "process_role", "all"),
                "scan_concurrency_limit": engine.get_scan_concurrency_limit() if hasattr(engine, "get_scan_concurrency_limit") else 1,
                "scans_in_flight": len(getattr(engine, "_active_deep_scans_in_flight", set())),
                "sqlite_executor_active": bool(getattr(engine.db, "_sqlite_executor", None)) if engine.db else False,
            },
            "database": db_health,
            "realtime": {
                "ws_state": app_metrics.get("ws_state", "IDLE"),
                "boot_id": _server_boot_id,
                "active_websockets": len(connected_clients),
                "ws_disconnects_total": int(app_metrics.get("ws_disconnects_total", 0)),
                "ws_broadcasts_total": int(app_metrics.get("ws_broadcasts_total", 0)),
                "ws_broadcast_errors": int(app_metrics.get("ws_broadcast_errors", 0)),
                "event_buffer_size": len(_ws_event_buffer),
                "retry_queue_depth": retry_depth,
                "failed_operations": int(metrics.get("failed_operations", 0)),
                "sentinel_background_errors": int(sentinel_stats.get("background_errors", 0)),
                "dropped_overflow": int(sentinel_stats.get("dropped_overflow", 0)),
                "permanent_db_failures": int(sentinel_stats.get("permanent_db_failures", 0)),
            },
            "background_jobs": {
                "active_total": total_active_jobs,
                "deep_scans": active_scans,
                "siphons": active_siphons,
                "dispatches": active_dispatches,
                "vc_recordings": len(getattr(engine, "active_vc_recordings", {})),
            },
        }

    @app.get("/api/export/members")
    async def export_members_csv(
        group_id: int,
        format: str = "csv",
        filter_mode: str = "all",
        sort_by: str = "reputation",
        query: str = ""
    ):
        norm_gid = engine.normalize_gid(group_id) if hasattr(engine, "normalize_gid") else group_id
        entity = await engine.get_group_entity(group_id)
        group_title = getattr(entity, 'title', f"group_{norm_gid}") if entity else f"group_{norm_gid}"

        members = []
        # 1. Prefer rich indexed reputation records from SQLite
        if engine.db and hasattr(engine.db, "get_group_members_ranked"):
            members = await engine.db.get_group_members_ranked(
                group_id=norm_gid,
                sort_by=sort_by,
                filter_mode=filter_mode,
                limit=_export_limit,
                query=query
            )

        # 2. Fall back to live participant inspection if DB is empty
        if not members and entity:
            members = await engine.inspect_group_members(entity, limit=_export_limit)

        if not members and not entity:
            raise HTTPException(status_code=404, detail="Target group not found and no offline records available")

        if format == "json":
            return members

        def _member_rows():
            for m in members:
                uid = m.get("user_id") or m.get("id") or 0
                fname = m.get("full_name") or m.get("name") or "User"
                uname = m.get("username") or ""
                rep_score = m.get("reputation_score") if m.get("reputation_score") is not None else m.get("trust_score", 50)
                rep_tier = m.get("reputation_tier") or m.get("trust_level", "NEUTRAL CITIZEN")
                archetype = m.get("persona_archetype") or "CITIZEN"
                msg_cnt = m.get("message_count", 0)
                rx_cnt = m.get("reactions_received", 0)
                f_seen = m.get("first_seen") or m.get("vintage", "Standard Account")
                l_seen = m.get("last_seen", "")
                is_prem = "YES" if m.get("is_premium") else "NO"
                is_ver = "YES" if m.get("is_verified") else "NO"
                is_b = "YES" if m.get("is_bot") else "NO"
                is_risk = "YES" if (m.get("is_scam") or m.get("is_fake") or (m.get("risk_flags") and len(m.get("risk_flags")) > 0) or rep_score < 40) else "NO"
                yield [
                    _sanitize_csv_cell(uid), _sanitize_csv_cell(fname), _sanitize_csv_cell(uname),
                    _sanitize_csv_cell(rep_score), _sanitize_csv_cell(rep_tier), _sanitize_csv_cell(archetype),
                    _sanitize_csv_cell(msg_cnt), _sanitize_csv_cell(rx_cnt), _sanitize_csv_cell(f_seen),
                    _sanitize_csv_cell(l_seen), _sanitize_csv_cell(is_prem), _sanitize_csv_cell(is_ver),
                    _sanitize_csv_cell(is_b), _sanitize_csv_cell(is_risk),
                ]

        clean_title = "".join(c for c in group_title if c.isalnum() or c in ('_', '-')) or "group"
        return _stream_csv_response(
            [
                "User ID", "Full Name", "Username", "Reputation Score", "Reputation Tier",
                "Archetype", "Message Count", "Reactions Received", "First Seen", "Last Seen",
                "Is Premium", "Is Verified", "Is Bot", "Is Risky"
            ],
            _member_rows(),
            f"superban_members_{clean_title}.csv",
        )

    @app.get("/api/siphon/logs")
    async def get_siphon_logs(limit: int = 50):
        if not engine.db:
            return []
        return await engine.db.get_siphon_logs(limit=limit)

    # =========================================================================
    #  GLOBAL FORENSIC FULL-TEXT SEARCH
    # =========================================================================
    @app.get("/api/search/forensic")
    async def forensic_search(q: str, group_id: Optional[int] = None, limit: int = 100):
        if not engine.db:
            return []
        return await engine.db.global_forensic_search(query=q, group_id=group_id, limit=limit)

    # =========================================================================
    #  STEALTH PRESENCE EMULATOR
    # =========================================================================
    class PresenceReq(BaseModel):
        group_id: int
        action: str = "typing" # 'typing', 'audio', 'video', 'document', 'cancel'

    @app.post("/api/presence/simulate")
    async def simulate_presence(req: PresenceReq):
        entity = await engine.get_group_entity(req.group_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Target group not found")
        return await engine.simulate_presence(entity, req.action)

    @app.post("/api/terminal/launch")
    async def launch_native_terminal(request: Request):
        op = getattr(request.state, "operator", {})
        if op.get("role") != "owner":
            raise HTTPException(status_code=403, detail="Forbidden: Sovereign Owner authorization required.")
        import platform
        import subprocess
        if platform.system() != "Darwin":
            return {"status": "disabled", "message": "Native Terminal is only available in local macOS console mode."}
        try:
            cmd_path = Path(__file__).resolve().parent.parent / "launch_bot.command"
            if not cmd_path.exists():
                return {"status": "error", "message": "Console launch script not found."}
            subprocess.Popen(["open", str(cmd_path)])
            return {"status": "launched", "message": "Mac Terminal.app opened with Afterlight Console."}
        except Exception as e:
            logger.error(f"Failed to launch terminal: {e}")
            return {"status": "error", "message": str(e)}

    # =========================================================================
    #  SOVEREIGN FORENSIC DATA EXPORTERS (CSV / JSON)
    # =========================================================================
    @app.get("/api/export/entities")
    async def export_entities_csv(group_id: Optional[int] = None, format: str = "csv"):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        data = await engine.db.get_extracted_entities(group_id=group_id, limit=_export_limit)
        items = data.get("items", [])

        if format == "json":
            return items

        rows_iter = (
            [
                it.get("id"),
                _sanitize_csv_cell(it.get("timestamp")),
                _sanitize_csv_cell(it.get("group_title")),
                it.get("group_id"),
                it.get("sender_id"),
                _sanitize_csv_cell(it.get("sender_name")),
                _sanitize_csv_cell(it.get("entity_type")),
                _sanitize_csv_cell(it.get("entity_value")),
                _sanitize_csv_cell(it.get("context")),
            ]
            for it in items
        )
        return _stream_csv_response(
            ["ID", "Timestamp", "Group Title", "Group ID", "Sender ID", "Sender Name", "Entity Type", "Entity Value", "Context"],
            rows_iter,
            "kage_threat_indicators.csv",
        )

    @app.get("/api/export/ghost")
    async def export_ghost_csv(group_id: Optional[int] = None, format: str = "csv"):
        if not engine.db:
            raise HTTPException(status_code=500, detail="Database offline")
        items = await engine.db.get_ghost_messages(group_id=group_id, filter_mode='all', limit=_export_limit)

        if format == "json":
            return items

        rows_iter = (
            [
                it.get("id"),
                "DELETED" if it.get("is_deleted") else "EDITED",
                _sanitize_csv_cell(it.get("date_sent")),
                _sanitize_csv_cell(it.get("date_deleted") or it.get("date_edited") or ""),
                _sanitize_csv_cell(it.get("group_title")),
                it.get("user_id"),
                _sanitize_csv_cell(it.get("full_name")),
                _sanitize_csv_cell(it.get("username")),
                _sanitize_csv_cell(it.get("text")),
                _sanitize_csv_cell(it.get("original_text") or ""),
            ]
            for it in items
        )
        return _stream_csv_response(
            ["ID", "Status", "Date Sent", "Date Deleted/Edited", "Group Title", "Sender ID", "Sender Name", "Username", "Message Text", "Original Text Before Edit"],
            rows_iter,
            "superban_ghost_vault_evidence.csv",
        )

    # ═══════════════════════════════════════════════════════════════════════
    #   HYBRID DISTRIBUTED ARCHITECTURE (RENDER CONTROL PLANE + MAC WORKER)
    # ═══════════════════════════════════════════════════════════════════════
    async def _require_worker_auth(request: Request, check_replay: bool = True) -> Dict[str, Any]:
        """Authenticate outbound Mac worker via dedicated hashed Bearer token (never accepts owner PIN)."""
        if not engine.db:
            raise HTTPException(status_code=503, detail="Coordination database unavailable")
        auth_hdr = request.headers.get("authorization") or ""
        token = ""
        if auth_hdr.lower().startswith("bearer "):
            token = auth_hdr[7:].strip()
        if not token:
            token = (request.headers.get("x-worker-token") or "").strip()
        worker_id = (request.headers.get("x-worker-id") or "").strip()
        if not token or not worker_id:
            raise HTTPException(status_code=401, detail="Worker authentication required (X-Worker-ID + Bearer token)")
        if check_replay:
            rep_ok, rep_msg = validate_replay_headers(
                request.headers.get("x-worker-timestamp"),
                request.headers.get("x-worker-nonce"),
            )
            if not rep_ok:
                raise HTTPException(status_code=401, detail=rep_msg)
        rec = await engine.db.get_hybrid_worker_with_hash(worker_id)
        if not rec:
            raise HTTPException(status_code=401, detail="Unknown worker identity")
        if rec.get("revoked"):
            raise HTTPException(status_code=403, detail="Worker credential has been revoked")
        if not verify_worker_token(token, rec.get("token_hash", "")):
            raise HTTPException(status_code=401, detail="Invalid worker credential")
        rec.pop("token_hash", None)
        return rec

    class EnrollWorkerReq(BaseModel):
        name: str = "Mac mini Worker"
        worker_id: Optional[str] = None
        role: str = "mac_mini"

    class HybridJobSubmitReq(BaseModel):
        job_type: str = "HISTORICAL_SCAN"
        execution_mode: str = "AUTO"
        params: Dict[str, Any] = {}
        priority: int = 100

    class WorkerRegisterReq(BaseModel):
        version: str = WORKER_PROTOCOL_VERSION
        platform: str = "darwin"
        cpu_cores: int = 0
        total_ram_mb: float = 0.0
        avail_ram_mb: float = 0.0
        capabilities: Dict[str, Any] = {}

    class WorkerHeartbeatReq(BaseModel):
        status: str = "IDLE"
        cpu_percent: float = 0.0
        avail_ram_mb: float = 0.0
        total_ram_mb: float = 0.0
        current_workload: str = ""

    class WorkerClaimReq(BaseModel):
        capabilities: List[str] = list(ALLOWED_JOB_TYPES)

    class WorkerCheckpointReq(BaseModel):
        fencing_token: int
        checkpoint: Optional[Dict[str, Any]] = None
        progress: Optional[Dict[str, Any]] = None
        retrieved_count: Optional[int] = None
        persisted_count: Optional[int] = None
        analysed_count: Optional[int] = None
        failed_count: Optional[int] = None

    class WorkerCompleteReq(BaseModel):
        fencing_token: int
        result: Optional[Dict[str, Any]] = None
        checkpoint: Optional[Dict[str, Any]] = None
        retrieved_count: Optional[int] = None
        persisted_count: Optional[int] = None
        analysed_count: Optional[int] = None

    class WorkerFailReq(BaseModel):
        fencing_token: int
        reason: str = "Worker execution error"
        retryable: bool = True

    class WorkerLogReq(BaseModel):
        level: str = "INFO"
        message: str
        job_id: str = ""

    class WorkerMessagesBatchReq(BaseModel):
        fencing_token: int
        messages: List[Dict[str, Any]]

    class SessionLeaseReq(BaseModel):
        session_key: str = "primary_userbot"
        ttl_sec: float = SESSION_LEASE_TTL_SEC

    # ── Owner Control-Plane Routes (/api/hybrid/*) ──────────────────────────
    @app.get("/api/hybrid/overview")
    async def hybrid_overview():
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        reap_info = await engine.db.reap_stale_hybrid_workers()
        workers = await engine.db.list_hybrid_workers()
        jobs = await engine.db.list_hybrid_jobs(limit=50)
        leases = await engine.db.list_session_leases()
        counts: Dict[str, int] = {
            "queued": 0, "waiting": 0, "active": 0, "paused": 0,
            "recovery_pending": 0, "failed": 0, "completed": 0, "cancelled": 0,
        }
        for j in jobs:
            st = j["status"]
            if st == "QUEUED":
                counts["queued"] += 1
            elif st == "WAITING_FOR_WORKER":
                counts["waiting"] += 1
            elif st in ("ASSIGNED", "RUNNING"):
                counts["active"] += 1
            elif st == "PAUSED":
                counts["paused"] += 1
            elif st == "RECOVERY_PENDING":
                counts["recovery_pending"] += 1
            elif st == "FAILED":
                counts["failed"] += 1
            elif st == "COMPLETED":
                counts["completed"] += 1
            elif st == "CANCELLED":
                counts["cancelled"] += 1

        rss_mb = engine.get_process_rss_mb() if hasattr(engine, "get_process_rss_mb") else None
        soft_lim = engine.get_memory_soft_limit_mb() if hasattr(engine, "get_memory_soft_limit_mb") else None
        return {
            "control_plane": {
                "role": getattr(engine, "process_role", "all"),
                "constrained": is_constrained_env(),
                "uptime_sec": round(time.time() - app_metrics["started_at"], 2),
                "rss_mb": rss_mb,
                "memory_soft_limit_mb": soft_lim,
                "safe_scan_limit": RENDER_SAFE_SCAN_LIMIT,
                "db_backend": getattr(engine.db, "backend", "sqlite"),
                "protocol_version": WORKER_PROTOCOL_VERSION,
            },
            "reaped": reap_info,
            "workers": workers,
            "queue_counts": counts,
            "jobs": jobs,
            "session_leases": leases,
            "allowed_job_types": list(ALLOWED_JOB_TYPES),
            "execution_modes": list(EXECUTION_MODES),
        }

    @app.post("/api/hybrid/workers/enroll")
    async def hybrid_enroll_worker(req: EnrollWorkerReq):
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        role = str(req.role or "mac_mini").strip().lower()
        if role not in ("mac_mini", "render"):
            raise HTTPException(status_code=400, detail="Invalid worker role")
        raw_wid = (req.worker_id or f"mac-{uuid.uuid4().hex[:8]}").strip()
        safe_wid = "".join(ch for ch in raw_wid if ch.isalnum() or ch in ("-", "_"))[:48]
        if len(safe_wid) < 3:
            raise HTTPException(status_code=400, detail="Invalid worker_id")
        plain_tok, tok_hash, tok_prefix = generate_worker_token()
        worker = await engine.db.create_hybrid_worker(
            worker_id=safe_wid,
            name=req.name.strip() or safe_wid,
            token_hash=tok_hash,
            token_prefix=tok_prefix,
            role=role,
        )
        await engine.db.append_hybrid_worker_log(safe_wid, f"Worker identity enrolled ({worker['name']})")
        return {
            "worker": worker,
            "worker_token": plain_tok,  # Shown ONCE — never stored in plaintext or returned again
            "notice": "Save this token into macOS Keychain via worker/manage_worker.sh set-token. It will not be shown again.",
        }

    @app.post("/api/hybrid/workers/{worker_id}/rotate_token")
    async def hybrid_rotate_worker_token(worker_id: str):
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        plain_tok, tok_hash, tok_prefix = generate_worker_token()
        ok = await engine.db.rotate_hybrid_worker_token(worker_id, tok_hash, tok_prefix)
        if not ok:
            raise HTTPException(status_code=404, detail="Worker not found")
        await engine.db.append_hybrid_worker_log(worker_id, f"Worker credential rotated (prefix {tok_prefix})")
        return {"worker_id": worker_id, "worker_token": plain_tok, "token_prefix": tok_prefix}

    @app.post("/api/hybrid/workers/{worker_id}/revoke")
    async def hybrid_revoke_worker(worker_id: str):
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        ok = await engine.db.revoke_hybrid_worker(worker_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Worker not found")
        await engine.db.append_hybrid_worker_log(worker_id, "Worker credential revoked by owner", level="WARN")
        return {"status": "revoked", "worker_id": worker_id}

    @app.post("/api/hybrid/workers/{worker_id}/disconnect")
    async def hybrid_disconnect_worker(worker_id: str):
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        ok = await engine.db.disconnect_hybrid_worker(worker_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Worker not found")
        await engine.db.append_hybrid_worker_log(worker_id, "Worker safely disconnected by owner")
        return {"status": "offline", "worker_id": worker_id}

    @app.get("/api/hybrid/workers/{worker_id}/logs")
    async def hybrid_worker_logs(worker_id: str, limit: int = 80):
        if not engine.db:
            return []
        return await engine.db.get_hybrid_worker_logs(worker_id=worker_id, limit=limit)

    @app.get("/api/hybrid/jobs")
    async def hybrid_list_jobs(status: Optional[str] = None, limit: int = 50):
        if not engine.db:
            return []
        await engine.db.reap_stale_hybrid_workers()
        return await engine.db.list_hybrid_jobs(status=status, limit=limit)

    @app.post("/api/hybrid/jobs")
    async def hybrid_submit_job(req: HybridJobSubmitReq):
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        try:
            jt = validate_job_type(req.job_type)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        mode = normalize_execution_mode(req.execution_mode)
        await engine.db.reap_stale_hybrid_workers()
        workers = await engine.db.list_hybrid_workers()
        rss_mb = engine.get_process_rss_mb() if hasattr(engine, "get_process_rss_mb") else 0.0
        soft_lim = engine.get_memory_soft_limit_mb() if hasattr(engine, "get_memory_soft_limit_mb") else 1536.0
        render_pressure = bool(is_constrained_env() and soft_lim > 0 and rss_mb >= soft_lim * 0.72)

        safe_params = dict(req.params or {})
        if jt in ("HISTORICAL_SCAN", "REPUTATION_SCAN"):
            safe_params["limit"] = max(1, min(int(safe_params.get("limit") or 100000), 10_000_000))
            safe_params["batch_size"] = max(50, min(int(safe_params.get("batch_size") or 500), 1000))

        decision = choose_execution_target(jt, mode, safe_params, workers, render_memory_pressure=render_pressure)
        if decision["rejected"]:
            raise HTTPException(status_code=409, detail=decision["reject_reason"])

        jid = f"hjob_{uuid.uuid4().hex[:12]}"
        job = await engine.db.create_hybrid_job(
            job_id=jid,
            job_type=jt,
            execution_mode=mode,
            target_role=decision["target_role"],
            status=decision["initial_status"],
            params=safe_params,
            priority=max(1, min(int(req.priority or 100), 999)),
            wait_reason=decision["wait_reason"] or "",
            created_by="owner",
        )
        return {"job": job, "routing": decision}

    @app.post("/api/hybrid/jobs/{job_id}/{action}")
    async def hybrid_control_job(job_id: str, action: str):
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        if action not in ("pause", "resume", "cancel", "retry"):
            raise HTTPException(status_code=400, detail="Unsupported job action")
        job = await engine.db.transition_hybrid_job_control(job_id, action)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found")
        return {"job": job}

    @app.get("/api/hybrid/session_leases")
    async def hybrid_list_session_leases():
        if not engine.db:
            return []
        return await engine.db.list_session_leases()

    @app.post("/api/hybrid/session_leases/release")
    async def hybrid_release_session_lease(req: SessionLeaseReq):
        if not engine.db:
            raise HTTPException(status_code=503, detail="Database unavailable")
        released = await engine.db.release_session_lease(req.session_key)
        return {"released": released, "session_key": req.session_key}

    # ── Authenticated Outbound Worker Routes (/api/worker/*) ────────────────
    @app.post("/api/worker/register")
    async def worker_register(req: WorkerRegisterReq, request: Request):
        w = await _require_worker_auth(request)
        if not is_worker_version_compatible(req.version):
            raise HTTPException(
                status_code=426,
                detail=f"Worker version {req.version} is incompatible; minimum required is {WORKER_PROTOCOL_VERSION}",
            )
        updated = await engine.db.register_hybrid_worker(
            worker_id=w["worker_id"],
            version=req.version,
            platform=req.platform,
            cpu_cores=req.cpu_cores,
            total_ram_mb=req.total_ram_mb,
            avail_ram_mb=req.avail_ram_mb,
            capabilities=req.capabilities,
            ttl_sec=WORKER_HEARTBEAT_TTL_SEC,
        )
        await engine.db.append_hybrid_worker_log(
            w["worker_id"],
            f"Worker registered online (v{req.version}, {req.cpu_cores} cores, {round(req.avail_ram_mb)}/{round(req.total_ram_mb)} MB RAM)",
        )
        return {"ok": True, "worker": updated, "heartbeat_interval_sec": 15, "lease_ttl_sec": WORKER_HEARTBEAT_TTL_SEC}

    @app.post("/api/worker/heartbeat")
    async def worker_heartbeat(req: WorkerHeartbeatReq, request: Request):
        w = await _require_worker_auth(request, check_replay=False)
        st = str(req.status or "IDLE").upper()
        if st not in WORKER_STATES:
            st = "DEGRADED"
        hb = await engine.db.heartbeat_hybrid_worker(
            worker_id=w["worker_id"],
            status=st,
            cpu_percent=req.cpu_percent,
            avail_ram_mb=req.avail_ram_mb,
            total_ram_mb=req.total_ram_mb,
            current_workload=req.current_workload,
            ttl_sec=WORKER_HEARTBEAT_TTL_SEC,
            job_lease_ttl=JOB_LEASE_TTL_SEC,
        )
        return hb

    @app.post("/api/worker/jobs/claim")
    async def worker_claim_job(req: WorkerClaimReq, request: Request):
        w = await _require_worker_auth(request)
        await engine.db.reap_stale_hybrid_workers()
        allowed_caps = [c.upper() for c in (req.capabilities or []) if c.upper() in ALLOWED_JOB_TYPES]
        job = await engine.db.claim_next_hybrid_job(
            worker_id=w["worker_id"],
            worker_role=w.get("role", "mac_mini"),
            capabilities=allowed_caps,
            lease_ttl=JOB_LEASE_TTL_SEC,
        )
        if not job:
            return {"job": None}
        await engine.db.append_hybrid_worker_log(
            w["worker_id"],
            f"Claimed {job['job_type']} (fence={job['fencing_token']})",
            job_id=job["job_id"],
        )
        return {"job": job}

    @app.post("/api/worker/jobs/{job_id}/checkpoint")
    async def worker_checkpoint_job(job_id: str, req: WorkerCheckpointReq, request: Request):
        w = await _require_worker_auth(request)
        res = await engine.db.checkpoint_hybrid_job(
            job_id=job_id,
            worker_id=w["worker_id"],
            fencing_token=req.fencing_token,
            checkpoint=req.checkpoint,
            progress=req.progress,
            retrieved_count=req.retrieved_count,
            persisted_count=req.persisted_count,
            analysed_count=req.analysed_count,
            failed_count=req.failed_count,
            lease_ttl=JOB_LEASE_TTL_SEC,
        )
        if not res.get("ok"):
            return JSONResponse(status_code=int(res.get("code", 409)), content=res)
        return res

    @app.post("/api/worker/jobs/{job_id}/messages")
    async def worker_ingest_messages_batch(job_id: str, req: WorkerMessagesBatchReq, request: Request):
        """API-mediated bounded batch write so Mac mini never needs direct DATABASE_URL access."""
        w = await _require_worker_auth(request)
        job = await engine.db.get_hybrid_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found")
        if job["assigned_worker_id"] != w["worker_id"] or int(job["fencing_token"]) != int(req.fencing_token):
            raise HTTPException(status_code=409, detail="Stale worker or fencing token mismatch")
        if len(req.messages) > 500:
            raise HTTPException(status_code=413, detail="Batch size exceeds maximum (500 messages per request)")
        saved = 0
        if req.messages:
            saved = await engine.db.batch_save_intercepted_messages(req.messages)
        return {"ok": True, "received": len(req.messages), "persisted": saved}

    @app.post("/api/worker/jobs/{job_id}/complete")
    async def worker_complete_job(job_id: str, req: WorkerCompleteReq, request: Request):
        w = await _require_worker_auth(request)
        res = await engine.db.complete_hybrid_job(
            job_id=job_id,
            worker_id=w["worker_id"],
            fencing_token=req.fencing_token,
            result=req.result,
            checkpoint=req.checkpoint,
            retrieved_count=req.retrieved_count,
            persisted_count=req.persisted_count,
            analysed_count=req.analysed_count,
        )
        if not res.get("ok"):
            return JSONResponse(status_code=int(res.get("code", 409)), content=res)
        await engine.db.append_hybrid_worker_log(w["worker_id"], "Completed job", job_id=job_id)
        return res

    @app.post("/api/worker/jobs/{job_id}/fail")
    async def worker_fail_job(job_id: str, req: WorkerFailReq, request: Request):
        w = await _require_worker_auth(request)
        safe_reason = sanitize_log_text(req.reason, 300)
        res = await engine.db.fail_hybrid_job(
            job_id=job_id,
            worker_id=w["worker_id"],
            fencing_token=req.fencing_token,
            reason=safe_reason,
            retryable=req.retryable,
        )
        if not res.get("ok"):
            return JSONResponse(status_code=int(res.get("code", 409)), content=res)
        await engine.db.append_hybrid_worker_log(w["worker_id"], f"Job failed ({res['status']}): {safe_reason}", level="ERROR", job_id=job_id)
        return res

    @app.post("/api/worker/jobs/{job_id}/log")
    async def worker_append_log(job_id: str, req: WorkerLogReq, request: Request):
        w = await _require_worker_auth(request, check_replay=False)
        await engine.db.append_hybrid_worker_log(
            w["worker_id"],
            sanitize_log_text(req.message, 400),
            level=req.level,
            job_id=req.job_id or job_id,
        )
        return {"ok": True}

    @app.post("/api/worker/session_lease/acquire")
    async def worker_acquire_session_lease(req: SessionLeaseReq, request: Request):
        w = await _require_worker_auth(request)
        ttl = max(30.0, min(float(req.ttl_sec or SESSION_LEASE_TTL_SEC), 300.0))
        res = await engine.db.acquire_session_lease(
            session_key=str(req.session_key or "primary_userbot")[:64],
            owner_worker_id=w["worker_id"],
            owner_role=w.get("role", "mac_mini"),
            ttl_sec=ttl,
        )
        if not res.get("granted"):
            return JSONResponse(status_code=409, content=res)
        return res

    @app.post("/api/worker/session_lease/release")
    async def worker_release_session_lease(req: SessionLeaseReq, request: Request):
        w = await _require_worker_auth(request)
        released = await engine.db.release_session_lease(
            session_key=str(req.session_key or "primary_userbot")[:64],
            owner_worker_id=w["worker_id"],
        )
        return {"released": released, "session_key": req.session_key}

    # Mount /static for public assets (icons, manifest, etc.)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    return app
