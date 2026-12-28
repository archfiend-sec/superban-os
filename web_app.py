import os
import sys
import time
import asyncio
import faulthandler
import logging
import signal
import webbrowser
import uvicorn
from telethon import TelegramClient
from telethon.network import connection
from telethon.sessions import StringSession, MemorySession
from telethon.crypto import AuthKey

from core.config import Config, SESSION_FILE
from core.db import DatabaseManager
from core.engine import SuperBanEngine, TELETHON_CLIENT_KWARGS, TelegramConnectionState
from web.app import create_app

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(levelname)-7s | %(name)s: %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("WebLauncher")

_IPV6_DC_MAP = {
    1: "2001:b28:f23d:f001::a",
    2: "2001:67c:4e8:f002::a",
    3: "2001:b28:f23d:f003::a",
    4: "2001:67c:4e8:f004::a",
    5: "2001:b28:f23c:f005::a",
}


_ENTITY_CACHE_LIMIT = 500 if any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO")) else 1000


async def _connect_with_ipv6_fallback(session_obj, api_id: int, api_hash: str):
    """Connect using standard MTProto TCP, falling back cleanly to IPv6 DC only on network timeout."""
    client = TelegramClient(
        session_obj,
        api_id,
        api_hash,
        entity_cache_limit=_ENTITY_CACHE_LIMIT,
        **TELETHON_CLIENT_KWARGS,
    )
    try:
        await asyncio.wait_for(client.connect(), timeout=15.0)
        return client
    except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError) as net_err:
        try:
            await client.disconnect()
        except Exception:
            pass
        dc_id = getattr(session_obj, "dc_id", None)
        auth_key = getattr(session_obj, "auth_key", None)
        ipv6_addr = _IPV6_DC_MAP.get(dc_id)
        if ipv6_addr and auth_key:
            logger.warning(f"IPv4 MTProto connection failed ({type(net_err).__name__}); retrying DC{dc_id} over IPv6...")
            v6_sess = MemorySession()
            v6_sess.set_dc(dc_id, ipv6_addr, 443)
            v6_sess.auth_key = AuthKey(data=auth_key.key) if hasattr(auth_key, "key") else auth_key
            v6_client = TelegramClient(
                v6_sess,
                api_id,
                api_hash,
                use_ipv6=True,
                connection=connection.ConnectionTcpAbridged,
                entity_cache_limit=_ENTITY_CACHE_LIMIT,
                **TELETHON_CLIENT_KWARGS,
            )
            await asyncio.wait_for(v6_client.connect(), timeout=15.0)
            return v6_client
        raise net_err


async def init_client():
    creds = Config.get_credentials()
    if not creds:
        creds = Config.get_api_credentials()
        creds["phone"] = ""

    last_connect_err = None
    string_session = Config.get_string_session()
    if string_session:
        try:
            sess = StringSession(string_session)
            client = await _connect_with_ipv6_fallback(sess, creds["api_id"], creds["api_hash"])
            if await asyncio.wait_for(client.is_user_authorized(), timeout=10.0):
                print("⚡ Restored Telegram session instantly from TELEGRAM_STRING_SESSION!")
                client._kage_connect_error = None
                return client
            else:
                last_connect_err = "TELEGRAM_STRING_SESSION is not authorized"
                print("⚠️ Provided string session is not authorized.")
                await client.disconnect()
        except Exception as e:
            last_connect_err = f"{type(e).__name__}: {e}"
            print(f"⚠️ String session error: {e}")

    try:
        client = TelegramClient(
            str(SESSION_FILE),
            creds["api_id"],
            creds["api_hash"],
            entity_cache_limit=_ENTITY_CACHE_LIMIT,
            **TELETHON_CLIENT_KWARGS,
        )
        await asyncio.wait_for(client.connect(), timeout=15.0)
        if await asyncio.wait_for(client.is_user_authorized(), timeout=10.0):
            print("⚡ Restored permanent session file!")
            client._kage_connect_error = None
            return client
        else:
            if not last_connect_err:
                last_connect_err = "Local session file is not authorized"
            await client.disconnect()
    except Exception as e:
        if not last_connect_err:
            last_connect_err = f"{type(e).__name__}: {e}"
        print(f"⚠️ Session file error: {e}")

    print("ℹ️  Starting fresh session client for in-browser authentication...\n")
    client = TelegramClient(
        StringSession(),
        creds["api_id"],
        creds["api_hash"],
        entity_cache_limit=_ENTITY_CACHE_LIMIT,
        **TELETHON_CLIENT_KWARGS,
    )
    try:
        await asyncio.wait_for(client.connect(), timeout=12.0)
    except Exception as e:
        if not last_connect_err:
            last_connect_err = f"{type(e).__name__}: {e}"
        logger.warning(f"Fresh unauthenticated client could not connect on startup: {e}")
    client._kage_connect_error = last_connect_err
    return client

async def main():
    try:
        faulthandler.enable(all_threads=True)
    except Exception:
        pass

    port = int(os.environ.get("PORT", 8000))
    host = os.environ.get("HOST", "0.0.0.0")
    kage_role = str(os.environ.get("KAGE_ROLE", "all") or "all").strip().lower()
    if kage_role not in ("all", "web", "ingestor", "worker"):
        kage_role = "all"

    db = DatabaseManager()
    try:
        await asyncio.wait_for(db.ainit(), timeout=10.0)
    except Exception as init_err:
        logger.warning(f"Database pre-bind init note: {init_err}")

    # Bind $PORT immediately with a lightweight client so Render health checks never time out
    # while MTProto sockets negotiate in the background.
    creds = Config.get_credentials() or Config.get_api_credentials()
    placeholder_client = TelegramClient(
        StringSession(),
        creds["api_id"],
        creds["api_hash"],
        entity_cache_limit=_ENTITY_CACHE_LIMIT,
        **TELETHON_CLIENT_KWARGS,
    )
    engine = SuperBanEngine(placeholder_client, db)
    engine.process_role = kage_role
    if hasattr(engine, "sync_metrics") and isinstance(engine.sync_metrics, dict):
        engine.sync_metrics["process_role"] = kage_role
        engine.sync_metrics["rss_memory_mb"] = engine.get_process_rss_mb() if hasattr(engine, "get_process_rss_mb") else None
        engine.sync_metrics["memory_soft_limit_mb"] = engine.get_memory_soft_limit_mb() if hasattr(engine, "get_memory_soft_limit_mb") else None

    if kage_role == "web":
        # Dedicated web role skips local scheduler/auto-scan worker startup to isolate HTTP responsiveness
        if hasattr(engine, "recon_scheduler") and engine.recon_scheduler:
            engine.recon_scheduler.stop()

    app = create_app(engine)

    loop = asyncio.get_running_loop()

    def _handle_loop_exception(_loop, context):
        exc = context.get("exception")
        msg = str(context.get("message") or (f"{type(exc).__name__}: {exc}" if exc else "Unhandled asyncio exception"))
        logger.error(f"Unhandled asyncio loop exception: {msg}", exc_info=exc)
        if hasattr(engine, "record_forensic"):
            engine.record_forensic(
                "UNHANDLED_LOOP_EXCEPTION",
                failure_class="E_UNHANDLED_EXCEPTION",
                exception_class=type(exc).__name__ if exc else "LoopError",
                error_message=msg[:300],
            )

    try:
        loop.set_exception_handler(_handle_loop_exception)
    except Exception:
        pass

    _constrained_runtime = any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO"))

    async def _runtime_health_monitor_loop():
        poll_interval = 10.0 if _constrained_runtime else 30.0
        while not getattr(engine, "_shutting_down", False):
            try:
                await asyncio.sleep(poll_interval)
                if getattr(engine, "_shutting_down", False):
                    break
                t0 = time.perf_counter()
                await asyncio.sleep(0.05)
                lag_ms = max(0.0, round(((time.perf_counter() - t0) - 0.05) * 1000.0, 2))
                rss_mb = engine.get_process_rss_mb() if hasattr(engine, "get_process_rss_mb") else None
                soft_lim = engine.get_memory_soft_limit_mb() if hasattr(engine, "get_memory_soft_limit_mb") else None
                if hasattr(engine, "sync_metrics") and isinstance(engine.sync_metrics, dict):
                    engine.sync_metrics["event_loop_lag_ms"] = lag_ms
                    if rss_mb is not None:
                        engine.sync_metrics["rss_memory_mb"] = rss_mb
                    if soft_lim is not None:
                        engine.sync_metrics["memory_soft_limit_mb"] = soft_lim
                if rss_mb is not None and soft_lim is not None and hasattr(engine, "release_memory_pressure"):
                    aggressive_at = soft_lim * (0.69 if _constrained_runtime else 0.80)
                    soft_at = soft_lim * (0.58 if _constrained_runtime else 0.70)
                    if rss_mb >= aggressive_at:
                        mem_st = engine.release_memory_pressure(aggressive=True)
                        logger.warning(f"⚠️ Runtime memory pressure detected (RSS={mem_st['rss_mb']}MB / soft={mem_st['limit_mb']}MB, lag={lag_ms}ms) — trimmed caches, GC & malloc_trim")
                    elif rss_mb >= soft_at:
                        engine.release_memory_pressure(aggressive=False)
            except asyncio.CancelledError:
                break
            except Exception as mon_err:
                logger.debug(f"Runtime monitor note: {mon_err}")

    runtime_monitor_task = asyncio.create_task(_runtime_health_monitor_loop(), name="kage_runtime_monitor")

    async def _async_telegram_bootstrap():
        _cancelled = False
        try:
            if kage_role == "worker":
                # Dedicated worker uses DB-backed state + optional lightweight Telegram client for scan polling
                pass
            real_client = await init_client()
            # Preserve browser-initiated session if operator authenticated before bootstrap finished
            if placeholder_client and placeholder_client.is_connected():
                try:
                    if await placeholder_client.is_user_authorized():
                        if real_client and real_client is not placeholder_client:
                            await real_client.disconnect()
                        real_client = placeholder_client
                except Exception:
                    pass

            if real_client is not placeholder_client:
                await engine.switch_client(real_client, disconnect_previous=True)

            startup_err = getattr(real_client, "_kage_connect_error", None)
            if startup_err:
                engine.sync_metrics["telegram_error"] = startup_err

            if real_client and real_client.is_connected() and await asyncio.wait_for(real_client.is_user_authorized(), timeout=8.0):
                me = await asyncio.wait_for(real_client.get_me(), timeout=8.0)
                now_ts = time.time()
                if me:
                    engine._me_id = me.id
                engine.sync_metrics["telegram_connected"] = True
                engine.sync_metrics["telegram_authorized"] = True
                engine.sync_metrics["telegram_error"] = None
                engine.sync_metrics["connection_state"] = TelegramConnectionState.CONNECTED
                engine.sync_metrics["last_successful_connection_at"] = now_ts
                engine.sync_metrics["last_heartbeat_at"] = now_ts
                if me:
                    logger.info(f"⚡ MTProto Session Active: {getattr(me, 'first_name', '')} (@{getattr(me, 'username', '')}) [ID: {getattr(me, 'id', '')}]")

                try:
                    await engine.get_dialogs(force=True)
                except Exception as de:
                    logger.debug(f"Startup dialog warm-up note: {de}")
                if kage_role in ("all", "ingestor") and hasattr(real_client, "catch_up"):
                    try:
                        await asyncio.wait_for(real_client.catch_up(), timeout=10.0)
                        engine.sync_metrics["last_catch_up_at"] = time.time()
                    except Exception as ce:
                        logger.debug(f"Startup catch_up note: {ce}")
                try:
                    owner_id = Config.get_owner_telegram_id()
                    await asyncio.wait_for(real_client.get_input_entity(owner_id), timeout=6.0)
                except Exception:
                    pass
                if kage_role in ("all", "ingestor") and hasattr(engine, "_schedule_reconciliation"):
                    engine._schedule_reconciliation("startup")
                if kage_role in ("all", "worker") and hasattr(engine, "recover_and_resume_interrupted_scans"):
                    if hasattr(engine, "_track_bg_task"):
                        engine._track_bg_task(engine.recover_and_resume_interrupted_scans())
                    else:
                        asyncio.create_task(engine.recover_and_resume_interrupted_scans())
        except asyncio.CancelledError:
            _cancelled = True
            raise
        except Exception as e:
            engine.sync_metrics["telegram_error"] = f"{type(e).__name__}: {e}"
            logger.warning(f"Telegram background bootstrap notice: {e}")
        finally:
            if not _cancelled:
                if hasattr(engine, "release_memory_pressure"):
                    try:
                        engine.release_memory_pressure(aggressive=False)
                    except Exception:
                        pass
                engine.start_mtproto_watchdog()

    bootstrap_task = asyncio.create_task(_async_telegram_bootstrap())
    app.state._bootstrap_task = bootstrap_task

    display_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
    url = f"http://{display_host}:{port}"
    print("═" * 65)
    print("  🛸 SUPERBAN OS v6.0 SOVEREIGN APEX // WEB MISSION CONTROL")
    print(f"  👉 Dashboard Active: {url}")
    print("═" * 65 + "\n")

    # Automatically launch user's browser if not in headless/Docker/Render/CI mode
    if not any(os.environ.get(flag) for flag in ("HEADLESS", "DOCKER", "RENDER", "CI", "KAGE_NO_BROWSER")):
        try:
            webbrowser.open(url)
        except Exception:
            pass

    config = uvicorn.Config(
        app=app,
        host=host,
        port=port,
        log_level="info",
        timeout_graceful_shutdown=20,
        timeout_keep_alive=15,
        ws_ping_interval=20.0,
        ws_ping_timeout=20.0,
        limit_concurrency=64 if _constrained_runtime else 250,
        backlog=128 if _constrained_runtime else 512,
    )
    server = uvicorn.Server(config)
    if engine.db and hasattr(engine.db, "record_forensic_event"):
        try:
            await engine.db.record_forensic_event(
                "PROCESS_BOOT",
                process_id=os.getpid(),
                worker_id=getattr(engine, "_worker_id", ""),
                client_instance_id=hex(id(placeholder_client)),
                connection_state=str((getattr(engine, "sync_metrics", {}) or {}).get("connection_state", "")),
                error_message="WebLauncher process boot",
                metadata={
                    "render_service_id": os.environ.get("RENDER_SERVICE_ID", ""),
                    "render_instance_id": os.environ.get("RENDER_INSTANCE_ID", ""),
                    "render_git_commit": (os.environ.get("RENDER_GIT_COMMIT") or "")[:12],
                    "db_backend": getattr(db, "backend", "sqlite"),
                },
            )
        except Exception:
            pass
    try:
        if kage_role in ("all", "web"):
            await server.serve()
        else:
            if hasattr(engine, "recon_scheduler") and engine.recon_scheduler and kage_role == "worker":
                engine.recon_scheduler.start()
            stop_ev = asyncio.Event()
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop_ev.set)
                except Exception:
                    pass
            logger.info(f"🚀 Running headless KAGE role '{kage_role}' (isolated from HTTP web service).")
            await stop_ev.wait()
    finally:
        if runtime_monitor_task and not runtime_monitor_task.done():
            runtime_monitor_task.cancel()
            try:
                await asyncio.wait_for(runtime_monitor_task, timeout=1.5)
            except (asyncio.CancelledError, Exception):
                pass
        if bootstrap_task and not bootstrap_task.done():
            bootstrap_task.cancel()
            try:
                await asyncio.wait_for(bootstrap_task, timeout=2.0)
            except (asyncio.CancelledError, Exception):
                pass
        engine.stop_mtproto_watchdog()
        if hasattr(engine, "async_shutdown") and not getattr(engine, "_shutdown_done", False):
            try:
                await engine.async_shutdown(timeout=10.0)
            except Exception as shut_err:
                logger.warning(f"Engine shutdown note: {shut_err}")
        try:
            if engine.client and engine.client.is_connected():
                await asyncio.wait_for(engine.client.disconnect(), timeout=4.0)
        except Exception:
            pass
        if hasattr(db, "aclose") and not getattr(db, "_closed", False):
            await db.aclose()
        elif not getattr(db, "_closed", False):
            db.close()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")
