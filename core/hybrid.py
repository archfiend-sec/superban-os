"""KAGE Hybrid Execution Architecture — core coordination, routing, and security primitives.

Zero heavy dependencies (stdlib only) so Render's 512 MB control plane stays lightweight.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from collections import deque
from typing import Any, Deque, Dict, Optional, Set, Tuple

# ── Worker & Job State Enums (string constants for clean DB/JSON interop) ────

WORKER_STATES = (
    "ONLINE",
    "IDLE",
    "BUSY",
    "DEGRADED",
    "RECONNECTING",
    "OFFLINE",
    "UPDATING",
)

HEALTHY_WORKER_STATES = ("ONLINE", "IDLE")
CLAIMABLE_WORKER_STATES = ("ONLINE", "IDLE", "DEGRADED")

JOB_STATES = (
    "QUEUED",
    "WAITING_FOR_WORKER",
    "ASSIGNED",
    "RUNNING",
    "PAUSED",
    "RECOVERY_PENDING",
    "FAILED",
    "COMPLETED",
    "CANCELLED",
)

ACTIVE_JOB_STATES = ("ASSIGNED", "RUNNING")
WAITING_JOB_STATES = ("QUEUED", "WAITING_FOR_WORKER", "RECOVERY_PENDING")
TERMINAL_JOB_STATES = ("COMPLETED", "CANCELLED")

EXECUTION_MODES = ("RENDER", "MAC_MINI", "AUTO")

# Explicitly allowlisted job types (NO arbitrary shell commands permitted)
ALLOWED_JOB_TYPES = (
    "HEALTH_PROBE",
    "HISTORICAL_SCAN",
    "REPUTATION_SCAN",
    "MESSAGE_ANALYSIS",
    "EXPORT_LARGE",
)

# Conservative Render 512 MB threshold: scans larger than this NEVER run on Render
RENDER_SAFE_SCAN_LIMIT = 100_000
WORKER_HEARTBEAT_TTL_SEC = 45.0
JOB_LEASE_TTL_SEC = 60.0
SESSION_LEASE_TTL_SEC = 90.0
MIN_WORKER_AVAIL_RAM_MB = {
    "HEALTH_PROBE": 64,
    "HISTORICAL_SCAN": 512,
    "REPUTATION_SCAN": 512,
    "MESSAGE_ANALYSIS": 384,
    "EXPORT_LARGE": 256,
}

# Minimum supported worker protocol version
MIN_WORKER_VERSION = "1.0.0"
WORKER_PROTOCOL_VERSION = "1.0.0"

# Bounded replay-protection nonce cache (timestamp skew max 300s)
_MAX_NONCE_HISTORY = 2000
_SEEN_NONCES: Deque[Tuple[float, str]] = deque(maxlen=_MAX_NONCE_HISTORY)
_SEEN_NONCE_SET: Set[str] = set()
_NONCE_MAX_SKEW_SEC = 300.0


def is_constrained_env() -> bool:
    return any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO"))


def generate_worker_token() -> Tuple[str, str, str]:
    """Return (plaintext_token, sha256_hex_hash, display_prefix)."""
    plaintext = "kagew_" + secrets.token_urlsafe(32)
    token_hash = hash_worker_token(plaintext)
    return plaintext, token_hash, plaintext[:12]


def hash_worker_token(plaintext: str) -> str:
    return hashlib.sha256(str(plaintext or "").encode("utf-8")).hexdigest()


def verify_worker_token(plaintext: str, stored_hash: str) -> bool:
    if not plaintext or not stored_hash:
        return False
    return hmac.compare_digest(hash_worker_token(plaintext), str(stored_hash))


def validate_replay_headers(timestamp_hdr: Optional[str], nonce_hdr: Optional[str]) -> Tuple[bool, str]:
    """Optional-or-strict replay protection for mutating worker requests."""
    if not timestamp_hdr and not nonce_hdr:
        return True, "ok"
    if not timestamp_hdr or not nonce_hdr:
        return False, "Incomplete replay headers (require both X-Worker-Timestamp and X-Worker-Nonce)"
    try:
        ts = float(timestamp_hdr)
    except ValueError:
        return False, "Invalid X-Worker-Timestamp"
    now = time.time()
    if abs(now - ts) > _NONCE_MAX_SKEW_SEC:
        return False, "Worker request timestamp outside allowed clock skew window"
    nonce = str(nonce_hdr).strip()
    if len(nonce) < 8 or len(nonce) > 128:
        return False, "Invalid X-Worker-Nonce length"
    # Prune expired nonces from front of bounded deque
    while _SEEN_NONCES and (now - _SEEN_NONCES[0][0]) > _NONCE_MAX_SKEW_SEC:
        _, old_n = _SEEN_NONCES.popleft()
        _SEEN_NONCE_SET.discard(old_n)
    if nonce in _SEEN_NONCE_SET:
        return False, "Replayed worker request nonce detected"
    if len(_SEEN_NONCES) >= _MAX_NONCE_HISTORY:
        _, evicted = _SEEN_NONCES.popleft()
        _SEEN_NONCE_SET.discard(evicted)
    _SEEN_NONCES.append((now, nonce))
    _SEEN_NONCE_SET.add(nonce)
    return True, "ok"


def _parse_version(ver: str) -> Tuple[int, int, int]:
    parts = str(ver or "0.0.0").split(".")
    out = []
    for i in range(3):
        try:
            out.append(int("".join(ch for ch in parts[i] if ch.isdigit()) or "0"))
        except Exception:
            out.append(0)
    return out[0], out[1], out[2]


def is_worker_version_compatible(version: str) -> bool:
    return _parse_version(version) >= _parse_version(MIN_WORKER_VERSION)


def sanitize_log_text(text: Any, max_len: int = 400) -> str:
    """Strip probable secrets/session strings before persisting worker logs."""
    s = str(text or "")
    for marker in ("kagew_", "postgresql://", "postgres://", "TELEGRAM_STRING_SESSION"):
        if marker in s:
            s = s.replace(marker, "[REDACTED]_")
    return s[:max_len]


def is_job_heavy(job_type: str, params: Optional[Dict[str, Any]] = None) -> bool:
    """Classify whether a job exceeds safe Render 512 MB execution limits."""
    jt = str(job_type or "").upper()
    p = params or {}
    if jt == "EXPORT_LARGE":
        return True
    if jt == "HEALTH_PROBE":
        return False
    if jt in ("HISTORICAL_SCAN", "REPUTATION_SCAN"):
        try:
            lim = int(p.get("limit") or p.get("requested_limit") or 100_000)
        except Exception:
            lim = 100_000
        return lim > RENDER_SAFE_SCAN_LIMIT
    if jt == "MESSAGE_ANALYSIS":
        try:
            lim = int(p.get("limit") or 5_000)
        except Exception:
            lim = 5_000
        return lim > 2_500
    return True


def normalize_execution_mode(mode: Optional[str]) -> str:
    m = str(mode or "AUTO").strip().upper().replace("-", "_").replace(" ", "_")
    if m in ("MAC", "MACMINI", "LOCAL"):
        return "MAC_MINI"
    if m in EXECUTION_MODES:
        return m
    return "AUTO"


def validate_job_type(job_type: Optional[str]) -> str:
    jt = str(job_type or "").strip().upper()
    if jt not in ALLOWED_JOB_TYPES:
        raise ValueError(f"Unsupported job type '{job_type}'. Allowed: {', '.join(ALLOWED_JOB_TYPES)}")
    return jt


def choose_execution_target(
    job_type: str,
    execution_mode: str,
    params: Optional[Dict[str, Any]],
    workers: list,
    render_memory_pressure: bool = False,
) -> Dict[str, Any]:
    """Deterministically route a job without ever silently falling back heavy jobs to Render.

    Returns dict with keys:
      target_role: 'render' | 'mac_mini'
      initial_status: 'QUEUED' | 'WAITING_FOR_WORKER'
      wait_reason: Optional[str]
      rejected: bool
      reject_reason: Optional[str]
    """
    jt = validate_job_type(job_type)
    mode = normalize_execution_mode(execution_mode)
    heavy = is_job_heavy(jt, params)
    min_ram = MIN_WORKER_AVAIL_RAM_MB.get(jt, 256)

    eligible_macs = [
        w for w in (workers or [])
        if str(w.get("role") or "mac_mini").lower() == "mac_mini"
        and not bool(w.get("revoked"))
        and str(w.get("status") or "OFFLINE").upper() in CLAIMABLE_WORKER_STATES
        and (
            float(w.get("avail_ram_mb") or 0) == 0
            or float(w.get("avail_ram_mb") or 0) >= min_ram
        )
    ]
    mac_available = len(eligible_macs) > 0

    if mode == "RENDER":
        if heavy:
            return {
                "target_role": "render",
                "initial_status": "FAILED",
                "wait_reason": None,
                "rejected": True,
                "reject_reason": (
                    f"{jt} exceeds Render 512 MB safe limits (max {RENDER_SAFE_SCAN_LIMIT:,} messages). "
                    "Select MAC_MINI or AUTO mode."
                ),
            }
        if render_memory_pressure:
            return {
                "target_role": "render",
                "initial_status": "QUEUED",
                "wait_reason": "Render memory pressure active — waiting briefly before execution",
                "rejected": False,
                "reject_reason": None,
            }
        return {
            "target_role": "render",
            "initial_status": "QUEUED",
            "wait_reason": None,
            "rejected": False,
            "reject_reason": None,
        }

    if mode == "MAC_MINI":
        if mac_available:
            return {
                "target_role": "mac_mini",
                "initial_status": "QUEUED",
                "wait_reason": None,
                "rejected": False,
                "reject_reason": None,
            }
        return {
            "target_role": "mac_mini",
            "initial_status": "WAITING_FOR_WORKER",
            "wait_reason": "Mac mini worker is offline or below RAM threshold. Job durably queued and will NOT fall back to Render.",
            "rejected": False,
            "reject_reason": None,
        }

    # AUTO mode: heavy jobs ALWAYS target Mac mini (never fall back to Render!)
    if heavy:
        if mac_available:
            return {
                "target_role": "mac_mini",
                "initial_status": "QUEUED",
                "wait_reason": None,
                "rejected": False,
                "reject_reason": None,
            }
        return {
            "target_role": "mac_mini",
            "initial_status": "WAITING_FOR_WORKER",
            "wait_reason": (
                f"Heavy job ({jt}) requires Mac mini worker; Mac is currently offline. "
                "Queued durably — will resume automatically when Mac mini comes online (never falls back to Render 512 MB)."
            ),
            "rejected": False,
            "reject_reason": None,
        }

    # Lightweight job in AUTO mode: prefer idle Mac mini, else Render (if healthy)
    idle_macs = [w for w in eligible_macs if str(w.get("status") or "").upper() in HEALTHY_WORKER_STATES]
    if idle_macs:
        return {
            "target_role": "mac_mini",
            "initial_status": "QUEUED",
            "wait_reason": None,
            "rejected": False,
            "reject_reason": None,
        }
    return {
        "target_role": "render",
        "initial_status": "QUEUED",
        "wait_reason": "Render memory pressure active — waiting briefly" if render_memory_pressure else None,
        "rejected": False,
        "reject_reason": None,
    }
