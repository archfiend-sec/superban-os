import os
import sys
import asyncio
import logging
import webbrowser
import uvicorn
from telethon import TelegramClient
from telethon.network import connection
from telethon.sessions import StringSession, MemorySession
from telethon.crypto import AuthKey

from core.config import Config, SESSION_FILE
from core.db import DatabaseManager
from core.engine import SuperBanEngine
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


async def _connect_with_ipv6_fallback(session_obj, api_id: int, api_hash: str):
    """Connect using standard MTProto TCP, falling back cleanly to IPv6 DC only on network timeout."""
    client = TelegramClient(session_obj, api_id, api_hash, timeout=10)
    try:
        await asyncio.wait_for(client.connect(), timeout=12.0)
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
                timeout=10,
            )
            await asyncio.wait_for(v6_client.connect(), timeout=12.0)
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
        client = TelegramClient(str(SESSION_FILE), creds["api_id"], creds["api_hash"], timeout=10)
        await asyncio.wait_for(client.connect(), timeout=12.0)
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
    client = TelegramClient(StringSession(), creds["api_id"], creds["api_hash"], timeout=10)
    try:
        await asyncio.wait_for(client.connect(), timeout=10.0)
    except Exception as e:
        if not last_connect_err:
            last_connect_err = f"{type(e).__name__}: {e}"
        logger.warning(f"Fresh unauthenticated client could not connect on startup: {e}")
    client._kage_connect_error = last_connect_err
    return client

async def main():
    port = int(os.environ.get("PORT", 8000))
    host = os.environ.get("HOST", "0.0.0.0")
    client = await init_client()
    db = DatabaseManager()
    engine = SuperBanEngine(client, db)
    app = create_app(engine)

    startup_err = getattr(client, "_kage_connect_error", None)
    if startup_err:
        engine.sync_metrics["telegram_error"] = startup_err

    # Warm up MTProto update listener, catch up missed updates, and populate entity cache
    if client and client.is_connected() and await client.is_user_authorized():
        try:
            me = await client.get_me()
            if me:
                engine._me_id = me.id
                engine.sync_metrics["telegram_connected"] = True
                engine.sync_metrics["telegram_authorized"] = True
                engine.sync_metrics["telegram_error"] = None
                logger.info(f"⚡ MTProto Session Active: {getattr(me, 'first_name', '')} (@{getattr(me, 'username', '')}) [ID: {getattr(me, 'id', '')}]")

            async def _startup_warm_and_catchup():
                try:
                    await engine.get_dialogs(force=True)
                except Exception as de:
                    logger.debug(f"Startup dialog warm-up note: {de}")
                if hasattr(client, "catch_up"):
                    try:
                        await asyncio.wait_for(client.catch_up(), timeout=10.0)
                        engine.sync_metrics["last_catch_up_at"] = asyncio.get_running_loop().time()
                    except Exception as ce:
                        logger.debug(f"Startup catch_up note: {ce}")
                try:
                    owner_id = Config.get_owner_telegram_id()
                    await client.get_input_entity(owner_id)
                except Exception:
                    pass

            asyncio.create_task(_startup_warm_and_catchup())
        except Exception as e:
            engine.sync_metrics["telegram_error"] = f"{type(e).__name__}: {e}"
            logger.warning(f"Telegram startup warmup notice: {e}")

    engine.start_mtproto_watchdog()

    display_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
    url = f"http://{display_host}:{port}"
    print("═" * 65)
    print("  🛸 SUPERBAN OS v6.0 SOVEREIGN APEX // WEB MISSION CONTROL")
    print(f"  👉 Dashboard Active: {url}")
    print("═" * 65 + "\n")

    # Automatically launch user's browser if not in headless/Docker mode
    if not os.environ.get("HEADLESS") and not os.environ.get("DOCKER"):
        try:
            webbrowser.open(url)
        except Exception:
            pass

    config = uvicorn.Config(app=app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()

    engine.stop_mtproto_watchdog()
    try:
        if engine.client and engine.client.is_connected():
            await engine.client.disconnect()
    except Exception:
        pass
    db.close()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")
