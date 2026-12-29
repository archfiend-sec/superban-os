#!/usr/bin/env python3
"""KAGE Optional macOS Heavy-Duty Worker Agent.

Communicates exclusively via outbound authenticated HTTPS with the Render control plane.
- Zero public inbound ports required on your home network.
- Single-instance lock prevents duplicate worker processes.
- Token stored in macOS Keychain (or KAGE_WORKER_TOKEN env var); never logged.
- Only explicitly allowlisted job types can execute (no arbitrary shell execution).
- Lazy-imports Telethon only when a Telegram scan runs with a dedicated Mac session.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import platform
import secrets
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

WORKER_VERSION = "1.0.0"
KEYCHAIN_ACCOUNT = "kage-mac-worker"
LOCK_FILE = Path(os.environ.get("KAGE_WORKER_LOCK", "/tmp/kage_mac_worker.lock"))
CAPABILITIES = [
    "HEALTH_PROBE",
    "HISTORICAL_SCAN",
    "REPUTATION_SCAN",
    "MESSAGE_ANALYSIS",
    "EXPORT_LARGE",
]

logger = logging.getLogger("KageMacWorker")


def _redact(text: Any) -> str:
    s = str(text or "")
    tok = os.environ.get("KAGE_WORKER_TOKEN", "")
    if tok and tok in s:
        s = s.replace(tok, "[REDACTED]")
    for marker in ("kagew_", "TELEGRAM_WORKER_SESSION", "TELEGRAM_STRING_SESSION"):
        if marker in s:
            s = s.replace(marker, "[REDACTED]")
    return s[:400]


def read_keychain_token(worker_id: str) -> str:
    env_tok = os.environ.get("KAGE_WORKER_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if platform.system() != "Darwin":
        return ""
    try:
        res = subprocess.run(
            ["security", "find-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", worker_id, "-w"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def get_system_resources() -> Dict[str, Any]:
    """Read real macOS CPU & RAM telemetry using stdlib / sysctl / vm_stat."""
    cores = os.cpu_count() or 1
    cpu_pct = 0.0
    try:
        load1, _, _ = os.getloadavg()
        cpu_pct = round(min(100.0, (load1 / max(1, cores)) * 100.0), 1)
    except Exception:
        cpu_pct = 0.0

    total_mb = 0.0
    avail_mb = 0.0
    if platform.system() == "Darwin":
        try:
            r = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=3, check=False)
            if r.returncode == 0 and r.stdout.strip().isdigit():
                total_mb = int(r.stdout.strip()) / (1024.0 * 1024.0)
        except Exception:
            pass
        try:
            v = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=3, check=False)
            if v.returncode == 0:
                page_size = 4096
                free_pages = 0
                inactive_pages = 0
                speculative_pages = 0
                for line in v.stdout.splitlines():
                    if "page size of" in line:
                        nums = [int(x) for x in line.split() if x.isdigit()]
                        if nums:
                            page_size = nums[0]
                    elif line.startswith("Pages free:"):
                        free_pages = int("".join(c for c in line.split(":")[1] if c.isdigit()) or 0)
                    elif line.startswith("Pages inactive:"):
                        inactive_pages = int("".join(c for c in line.split(":")[1] if c.isdigit()) or 0)
                    elif line.startswith("Pages speculative:"):
                        speculative_pages = int("".join(c for c in line.split(":")[1] if c.isdigit()) or 0)
                avail_mb = ((free_pages + inactive_pages + speculative_pages) * page_size) / (1024.0 * 1024.0)
        except Exception:
            pass
    else:
        try:
            meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
            for line in meminfo.splitlines():
                if line.startswith("MemTotal:"):
                    total_mb = int(line.split()[1]) / 1024.0
                elif line.startswith("MemAvailable:"):
                    avail_mb = int(line.split()[1]) / 1024.0
        except Exception:
            pass

    return {
        "cpu_cores": int(cores),
        "cpu_percent": cpu_pct,
        "total_ram_mb": round(total_mb, 1),
        "avail_ram_mb": round(avail_mb, 1),
    }


class ControlPlaneClient:
    """Thin outbound HTTPS client with replay headers and bounded timeouts."""

    def __init__(self, base_url: str, worker_id: str, token: str, verify_tls: bool = True):
        self.base_url = base_url.rstrip("/")
        self.worker_id = worker_id
        self._token = token
        self.ssl_ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()

    def post(self, path: str, payload: Dict[str, Any], timeout: float = 20.0) -> Tuple[int, Dict[str, Any]]:
        url = self.base_url + path
        body = json.dumps(payload or {}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._token}",
            "X-Worker-ID": self.worker_id,
            "X-Worker-Timestamp": f"{time.time():.3f}",
            "X-Worker-Nonce": secrets.token_hex(12),
            "User-Agent": f"KageMacWorker/{WORKER_VERSION}",
        }
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ssl_ctx) as resp:
                raw = resp.read().decode("utf-8") or "{}"
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as he:
            raw = he.read().decode("utf-8", errors="ignore") or "{}"
            try:
                data = json.loads(raw)
            except Exception:
                data = {"detail": _redact(raw)}
            return he.code, data


class MacWorkerAgent:
    def __init__(
        self,
        base_url: str,
        worker_id: str,
        token: str,
        poll_interval: float = 6.0,
        heartbeat_interval: float = 15.0,
    ):
        self.api = ControlPlaneClient(base_url, worker_id, token)
        self.worker_id = worker_id
        self.poll_interval = max(3.0, poll_interval)
        self.heartbeat_interval = max(5.0, heartbeat_interval)
        self._stop_event = threading.Event()
        self._state_lock = threading.Lock()
        self._current_status = "IDLE"
        self._current_workload = ""
        self._active_job_id: Optional[str] = None
        self._active_cancel_flag = threading.Event()
        self._active_cancel_reason = ""
        self._hb_thread: Optional[threading.Thread] = None

    def request_stop(self, reason: str = "Worker shutting down"):
        self._active_cancel_reason = reason
        self._active_cancel_flag.set()
        self._stop_event.set()

    def _set_workload(self, status: str, workload: str = "", job_id: Optional[str] = None):
        with self._state_lock:
            self._current_status = status
            self._current_workload = workload
            self._active_job_id = job_id

    def _log_remote(self, message: str, level: str = "INFO", job_id: str = ""):
        safe = _redact(message)
        logger.log(getattr(logging, level.upper(), logging.INFO), safe)
        if job_id:
            try:
                self.api.post(f"/api/worker/jobs/{job_id}/log", {"level": level, "message": safe, "job_id": job_id}, timeout=8.0)
            except Exception:
                pass

    def _heartbeat_loop(self):
        while not self._stop_event.wait(self.heartbeat_interval):
            with self._state_lock:
                st = self._current_status
                wl = self._current_workload
                active_jid = self._active_job_id
            res_info = get_system_resources()
            try:
                code, data = self.api.post(
                    "/api/worker/heartbeat",
                    {
                        "status": st,
                        "cpu_percent": res_info["cpu_percent"],
                        "avail_ram_mb": res_info["avail_ram_mb"],
                        "total_ram_mb": res_info["total_ram_mb"],
                        "current_workload": wl,
                    },
                    timeout=10.0,
                )
                if code == 403:
                    logger.error("Worker credential revoked — stopping agent safely.")
                    self.request_stop("Credential revoked")
                    return
                if code == 200 and active_jid:
                    for aj in data.get("active_jobs", []):
                        if aj.get("job_id") == active_jid and aj.get("status") in ("PAUSED", "CANCELLED"):
                            self._active_cancel_reason = f"Job {aj['status']} by control plane"
                            self._active_cancel_flag.set()
            except Exception as e:
                logger.warning(f"Heartbeat delayed: {_redact(e)}")

    def _register_until_online(self) -> bool:
        backoff = 2.0
        while not self._stop_event.is_set():
            res_info = get_system_resources()
            try:
                code, data = self.api.post(
                    "/api/worker/register",
                    {
                        "version": WORKER_VERSION,
                        "platform": f"{platform.system()}-{platform.machine()}",
                        "cpu_cores": res_info["cpu_cores"],
                        "total_ram_mb": res_info["total_ram_mb"],
                        "avail_ram_mb": res_info["avail_ram_mb"],
                        "capabilities": {"job_types": CAPABILITIES},
                    },
                    timeout=15.0,
                )
                if code == 200 and data.get("ok"):
                    logger.info(
                        f"Registered worker '{self.worker_id}' online "
                        f"({res_info['cpu_cores']} cores, {round(res_info['avail_ram_mb'])}/{round(res_info['total_ram_mb'])} MB RAM)"
                    )
                    hb_sec = float(data.get("heartbeat_interval_sec") or 15.0)
                    self.heartbeat_interval = max(5.0, hb_sec)
                    return True
                if code in (401, 403, 426):
                    logger.error(f"Registration rejected (HTTP {code}): {_redact(data.get('detail'))}")
                    return False
                logger.warning(f"Registration retry in {backoff:.0f}s (HTTP {code})")
            except Exception as e:
                logger.warning(f"Control plane unreachable ({_redact(e)}); retrying in {backoff:.0f}s")
            self._stop_event.wait(backoff)
            backoff = min(60.0, backoff * 2.0)
        return False

    def _execute_health_probe(self, job: Dict[str, Any]) -> None:
        jid = job["job_id"]
        fence = int(job["fencing_token"])
        res_info = get_system_resources()
        self.api.post(
            f"/api/worker/jobs/{jid}/checkpoint",
            {
                "fencing_token": fence,
                "checkpoint": {"step": "probe_verified", "ts": time.time()},
                "progress": {"percent": 50.0, "stage": "PROBING"},
                "retrieved_count": 1,
                "persisted_count": 1,
                "analysed_count": 1,
            },
        )
        self.api.post(
            f"/api/worker/jobs/{jid}/complete",
            {
                "fencing_token": fence,
                "result": {
                    "ok": True,
                    "worker_id": self.worker_id,
                    "version": WORKER_VERSION,
                    "system": res_info,
                },
                "checkpoint": {"step": "done", "ts": time.time()},
                "retrieved_count": 1,
                "persisted_count": 1,
                "analysed_count": 1,
            },
        )
        self._log_remote(f"Completed HEALTH_PROBE on {self.worker_id}", job_id=jid)

    async def _execute_telegram_scan(self, job: Dict[str, Any]) -> None:
        """Execute a bounded, checkpointed Telegram historical scan using an explicit Mac-owned session."""
        jid = job["job_id"]
        fence = int(job["fencing_token"])
        params = job.get("params") or {}
        ckpt = job.get("checkpoint") or {}
        group_id = int(params.get("group_id") or 0)
        target_limit = max(1, min(int(params.get("limit") or 100000), 10_000_000))
        batch_size = max(50, min(int(params.get("batch_size") or 500), 500))
        offset_id = int(ckpt.get("cursor_offset_id") or params.get("offset_id") or 0)
        retrieved = int(job.get("retrieved_count") or 0)
        persisted = int(job.get("persisted_count") or 0)
        analysed = int(job.get("analysed_count") or 0)

        session_str = os.environ.get("TELEGRAM_WORKER_SESSION", "").strip()
        api_id = os.environ.get("TELEGRAM_API_ID", "").strip()
        api_hash = os.environ.get("TELEGRAM_API_HASH", "").strip()
        session_key = os.environ.get("TELEGRAM_SESSION_KEY", "mac_historical_worker").strip()

        if not session_str or not api_id or not api_hash:
            self.api.post(
                f"/api/worker/jobs/{jid}/fail",
                {
                    "fencing_token": fence,
                    "reason": (
                        "Mac worker Telegram credentials not configured. Set TELEGRAM_API_ID, "
                        "TELEGRAM_API_HASH, and dedicated TELEGRAM_WORKER_SESSION in worker env."
                    ),
                    "retryable": False,
                },
            )
            return

        # Acquire explicit single-owner session lease before connecting MTProto
        code, lease = self.api.post("/api/worker/session_lease/acquire", {"session_key": session_key, "ttl_sec": 90})
        if code != 200 or not lease.get("granted"):
            self.api.post(
                f"/api/worker/jobs/{jid}/fail",
                {
                    "fencing_token": fence,
                    "reason": f"Session lease '{session_key}' currently owned by {lease.get('owner_worker_id', 'another node')}",
                    "retryable": True,
                },
            )
            return

        client = None
        try:
            from telethon import TelegramClient
            from telethon.errors import FloodWaitError
            from telethon.sessions import StringSession

            client = TelegramClient(StringSession(session_str), int(api_id), api_hash)
            await asyncio.wait_for(client.connect(), timeout=15.0)
            if not await asyncio.wait_for(client.is_user_authorized(), timeout=10.0):
                self.api.post(
                    f"/api/worker/jobs/{jid}/fail",
                    {"fencing_token": fence, "reason": "Mac worker Telegram session is unauthorized/expired", "retryable": False},
                )
                return

            entity = await asyncio.wait_for(client.get_entity(group_id), timeout=15.0)
            group_title = getattr(entity, "title", str(group_id))
            self._log_remote(f"Scanning '{group_title}' from cursor #{offset_id} (target {target_limit:,})", job_id=jid)

            while retrieved < target_limit and not self._active_cancel_flag.is_set():
                want = min(batch_size, target_limit - retrieved)
                try:
                    msgs = await asyncio.wait_for(client.get_messages(entity, limit=want, offset_id=offset_id), timeout=25.0)
                except FloodWaitError as fw:
                    wait_s = min(int(fw.seconds) + 1, 300)
                    self._log_remote(f"FloodWait {wait_s}s — preserving cursor #{offset_id}", level="WARN", job_id=jid)
                    await asyncio.sleep(wait_s)
                    continue

                if not msgs:
                    break

                batch_payload: List[Dict[str, Any]] = []
                min_mid = offset_id or None
                for m in msgs:
                    if not m or not getattr(m, "id", None):
                        continue
                    mid = int(m.id)
                    min_mid = mid if min_mid is None else min(min_mid, mid)
                    batch_payload.append({
                        "group_id": group_id,
                        "group_title": group_title,
                        "message_id": mid,
                        "user_id": int(getattr(m, "sender_id", 0) or 0),
                        "full_name": "",
                        "username": "",
                        "text": str(getattr(m, "raw_text", "") or ""),
                        "media_type": type(m.media).__name__ if getattr(m, "media", None) else "",
                        "date_sent": m.date.isoformat() if getattr(m, "date", None) else None,
                        "event_type": "historical",
                        "origin": "MAC_MINI_WORKER",
                    })

                if not batch_payload:
                    break

                ing_code, ing_data = self.api.post(
                    f"/api/worker/jobs/{jid}/messages",
                    {"fencing_token": fence, "messages": batch_payload},
                    timeout=30.0,
                )
                if ing_code == 409:
                    self._log_remote("Fencing token rejected during batch write — stopping stale execution", level="WARN", job_id=jid)
                    return
                if ing_code != 200:
                    raise RuntimeError(f"Batch ingest HTTP {ing_code}: {ing_data.get('detail', '')}")

                retrieved += len(batch_payload)
                persisted += int(ing_data.get("persisted") or 0)
                analysed += len(batch_payload)
                offset_id = int(min_mid or offset_id)

                pct = round(min(100.0, (retrieved / max(1, target_limit)) * 100.0), 2)
                cp_code, cp_data = self.api.post(
                    f"/api/worker/jobs/{jid}/checkpoint",
                    {
                        "fencing_token": fence,
                        "checkpoint": {"cursor_offset_id": offset_id, "group_id": group_id, "updated_at": time.time()},
                        "progress": {"percent": pct, "stage": "RETRIEVING_AND_PERSISTING"},
                        "retrieved_count": retrieved,
                        "persisted_count": persisted,
                        "analysed_count": analysed,
                    },
                )
                if cp_code == 409:
                    self._log_remote(f"Checkpoint stopped ({cp_data.get('detail')})", level="WARN", job_id=jid)
                    return

                # Renew session lease opportunistically
                self.api.post("/api/worker/session_lease/acquire", {"session_key": session_key, "ttl_sec": 90})
                await asyncio.sleep(0.35)

            if self._active_cancel_flag.is_set():
                self._log_remote(f"Scan paused cleanly at cursor #{offset_id} ({self._active_cancel_reason})", level="WARN", job_id=jid)
                return

            self.api.post(
                f"/api/worker/jobs/{jid}/complete",
                {
                    "fencing_token": fence,
                    "result": {"group_id": group_id, "group_title": group_title, "final_cursor": offset_id},
                    "checkpoint": {"cursor_offset_id": offset_id, "group_id": group_id, "completed": True},
                    "retrieved_count": retrieved,
                    "persisted_count": persisted,
                    "analysed_count": analysed,
                },
            )
            self._log_remote(f"Completed scan for '{group_title}': retrieved={retrieved:,}, persisted={persisted:,}", job_id=jid)
        finally:
            if client is not None:
                try:
                    await asyncio.wait_for(client.disconnect(), timeout=4.0)
                except Exception:
                    pass
            try:
                self.api.post("/api/worker/session_lease/release", {"session_key": session_key}, timeout=6.0)
            except Exception:
                pass

    def _run_job(self, job: Dict[str, Any]) -> None:
        jid = job["job_id"]
        jtype = str(job.get("job_type") or "").upper()
        fence = int(job.get("fencing_token") or 0)
        self._active_cancel_flag.clear()
        self._active_cancel_reason = ""
        self._set_workload("BUSY", f"{jtype} ({jid})", jid)
        try:
            if jtype == "HEALTH_PROBE":
                self._execute_health_probe(job)
            elif jtype in ("HISTORICAL_SCAN", "REPUTATION_SCAN"):
                asyncio.run(self._execute_telegram_scan(job))
            else:
                self.api.post(
                    f"/api/worker/jobs/{jid}/fail",
                    {
                        "fencing_token": fence,
                        "reason": f"Job type '{jtype}' requires operator-configured handler module on Mac worker.",
                        "retryable": False,
                    },
                )
        except Exception as e:
            err_txt = _redact(f"{type(e).__name__}: {e}")
            self._log_remote(f"Job error: {err_txt}", level="ERROR", job_id=jid)
            try:
                self.api.post(
                    f"/api/worker/jobs/{jid}/fail",
                    {"fencing_token": fence, "reason": err_txt, "retryable": True},
                )
            except Exception:
                pass
        finally:
            self._set_workload("IDLE", "", None)

    def run_forever(self) -> int:
        if not self._register_until_online():
            return 1
        self._hb_thread = threading.Thread(target=self._heartbeat_loop, daemon=True, name="kage_worker_hb")
        self._hb_thread.start()

        backoff = self.poll_interval
        while not self._stop_event.is_set():
            try:
                code, data = self.api.post("/api/worker/jobs/claim", {"capabilities": CAPABILITIES}, timeout=12.0)
                if code == 403:
                    logger.error("Worker revoked; exiting.")
                    break
                if code == 401:
                    logger.warning("Re-registering after 401...")
                    if not self._register_until_online():
                        break
                    continue
                if code == 200 and data.get("job"):
                    backoff = self.poll_interval
                    self._run_job(data["job"])
                    continue
                backoff = self.poll_interval
            except Exception as e:
                logger.warning(f"Poll interrupted ({_redact(e)}); backing off {backoff:.0f}s")
                backoff = min(60.0, max(self.poll_interval, backoff * 1.6))
            self._stop_event.wait(backoff)
        return 0


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-7s | KageMacWorker: %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
    base_url = os.environ.get("KAGE_CONTROL_PLANE_URL", "https://superban-os.onrender.com").strip()
    worker_id = os.environ.get("KAGE_WORKER_ID", "").strip()
    if not worker_id:
        logger.error("Set KAGE_WORKER_ID to the enrolled worker identity.")
        return 2
    token = read_keychain_token(worker_id)
    if not token:
        logger.error("No worker token found. Store it via: ./worker/manage_worker.sh set-token <worker_id>")
        return 2

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock_fh = open(LOCK_FILE, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        logger.error(f"Another KAGE Mac worker instance is already running (lock: {LOCK_FILE}).")
        return 3
    lock_fh.write(f"{os.getpid()}\n")
    lock_fh.flush()

    agent = MacWorkerAgent(base_url=base_url, worker_id=worker_id, token=token)

    def _sig_handler(_signum, _frame):
        logger.info("Shutdown signal received — pausing active job safely.")
        agent.request_stop("Mac worker shutdown")

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)
    try:
        return agent.run_forever()
    finally:
        try:
            lock_fh.close()
            LOCK_FILE.unlink(missing_ok=True)
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
