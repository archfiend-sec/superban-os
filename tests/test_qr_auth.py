import asyncio
import base64
import datetime
import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from telethon.crypto import AuthKey
from telethon.errors import FloodWaitError, SessionPasswordNeededError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import Config
from core.engine import SuperBanEngine
from core.qr_svg import (
    _EXP,
    _FORMAT_MASK,
    _LOG,
    _VERSION_SPECS_M,
    _gf_mul,
    _mask_bit,
    generate_qr_svg,
    generate_qr_svg_data_uri,
)
from web.app import OPERATOR_SESSIONS, create_app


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


def _svg_to_matrix(svg: str, border: int = 4):
    vb = re.search(r'viewBox="0 0 (\d+) (\d+)"', svg)
    assert vb is not None, "Missing viewBox in QR SVG"
    full = int(vb.group(1))
    assert full == int(vb.group(2))
    size = full - border * 2
    mat = [[0] * size for _ in range(size)]
    path_m = re.search(r'<path d="([^"]*)"', svg)
    assert path_m is not None, "Missing <path> in QR SVG"
    for mx, my, mw in re.findall(r"M(\d+),(\d+)h(\d+)v1h-\d+z", path_m.group(1)):
        x, y, w = int(mx), int(my), int(mw)
        assert border <= y < border + size
        assert border <= x and x + w <= border + size
        for dx in range(w):
            mat[y - border][x - border + dx] = 1
    return mat


def _bch_format_syndrome(bits: int) -> int:
    rem = bits
    for i in range(14, 9, -1):
        if rem & (1 << i):
            rem ^= 0x537 << (i - 10)
    return rem


def _rs_syndrome_zero(codeword_block, ec_count: int) -> bool:
    for i in range(ec_count):
        root = _EXP[i]
        acc = 0
        for byte in codeword_block:
            acc = _gf_mul(acc, root) ^ byte
        if acc != 0:
            return False
    return True


def _decode_qr_svg(svg: str) -> str:
    mat = _svg_to_matrix(svg, border=4)
    size = len(mat)
    version = (size - 17) // 4
    assert 17 + 4 * version == size

    # Read ISO/IEC 18004 vertical (col 8) and horizontal (row 8) format copies (bit 0 = LSB, bit 14 = MSB)
    fmt_vert = 0
    fmt_horiz = 0
    for i in range(15):
        if i < 6:
            vb = mat[i][8]
        elif i < 8:
            vb = mat[i + 1][8]
        else:
            vb = mat[size - 15 + i][8]
        fmt_vert |= vb << i

        if i < 8:
            hb = mat[8][size - 1 - i]
        elif i < 9:
            hb = mat[8][7]
        else:
            hb = mat[8][14 - i]
        fmt_horiz |= hb << i
    assert fmt_vert == fmt_horiz, f"Format copies mismatch: {fmt_vert:#x} vs {fmt_horiz:#x}"
    fmt_a = fmt_vert

    unmasked_fmt = fmt_a ^ _FORMAT_MASK
    assert _bch_format_syndrome(unmasked_fmt) == 0, "Format BCH syndrome non-zero"
    data_fmt = unmasked_fmt >> 10
    ecc_bits = (data_fmt >> 3) & 0b11
    mask_pattern = data_fmt & 0b111
    assert ecc_bits == 0b00, f"Expected ECC Level M (00), got {ecc_bits:02b}"

    # Verify finder patterns and dark module
    assert mat[4 * version + 9][8] == 1, "Dark module missing"
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        assert mat[top][left] == 1
        assert mat[top + 3][left + 3] == 1
        assert mat[top + 1][left + 1] == 0

    # Mark function modules identically to spec
    is_func = [[False] * size for _ in range(size)]
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    is_func[r][c] = True
    for i in range(8, size - 8):
        is_func[6][i] = True
        is_func[i][6] = True
    align = _VERSION_SPECS_M[version][5]
    for ar in align:
        for ac in align:
            if (ar <= 8 and ac <= 8) or (ar <= 8 and ac >= size - 9) or (ar >= size - 9 and ac <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    is_func[ar + dr][ac + dc] = True
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
    for i in range(7):
        is_func[size - 1 - i][8] = True
    is_func[4 * version + 9][8] = True
    if version >= 7:
        for i in range(18):
            a = size - 11 + (i % 3)
            b = i // 3
            is_func[a][b] = True
            is_func[b][a] = True

    # Read zigzag bits and unmask
    bits = []
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        row_iter = range(size - 1, -1, -1) if upward else range(size)
        for r in row_iter:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    b = mat[r][c] ^ (1 if _mask_bit(mask_pattern, r, c) else 0)
                    bits.append(b)
        col -= 2
        upward = not upward

    ec_cw, g1_n, g1_d, g2_n, g2_d, _ = _VERSION_SPECS_M[version]
    total_cw = g1_n * (g1_d + ec_cw) + g2_n * (g2_d + ec_cw)
    all_cw = []
    for i in range(total_cw):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i * 8 + j]
        all_cw.append(val)

    # De-interleave data & EC blocks
    block_data_lens = [g1_d] * g1_n + [g2_d] * g2_n
    data_blocks = [[] for _ in block_data_lens]
    ec_blocks = [[] for _ in block_data_lens]
    idx = 0
    max_data = max(block_data_lens)
    for pos in range(max_data):
        for bi, blen in enumerate(block_data_lens):
            if pos < blen:
                data_blocks[bi].append(all_cw[idx])
                idx += 1
    for pos in range(ec_cw):
        for bi in range(len(block_data_lens)):
            ec_blocks[bi].append(all_cw[idx])
            idx += 1

    # Verify RS syndromes for EVERY block
    raw_data = []
    for bi in range(len(block_data_lens)):
        full_blk = data_blocks[bi] + ec_blocks[bi]
        assert _rs_syndrome_zero(full_blk, ec_cw), f"RS syndrome failed for block {bi} (version {version})"
        raw_data.extend(data_blocks[bi])

    # Parse Byte-mode bitstream
    dbits = []
    for cw in raw_data:
        for i in range(7, -1, -1):
            dbits.append((cw >> i) & 1)

    def _read(start, length):
        v = 0
        for k in range(length):
            v = (v << 1) | dbits[start + k]
        return v

    mode = _read(0, 4)
    assert mode == 0b0100, f"Expected Byte mode 0100, got {mode:04b}"
    cc_len = 8 if version <= 9 else 16
    length = _read(4, cc_len)
    pos = 4 + cc_len
    out = bytearray()
    for _ in range(length):
        out.append(_read(pos, 8))
        pos += 8
    return out.decode("utf-8")


class TestQrSvgEncoder(unittest.TestCase):
    def test_roundtrip_iso18004_versions_1_to_10(self):
        samples = [
            "tg://login?token=A",
            "https://example.com",
            "tg://login?token=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
            "tg://login?token=" + "x" * 70,
            "tg://login?token=" + "y" * 120,
            "tg://login?token=" + "z" * 185,
        ]
        for s in samples:
            with self.subTest(payload_len=len(s)):
                svg = generate_qr_svg(s)
                decoded = _decode_qr_svg(svg)
                self.assertEqual(decoded, s)

    def test_data_uri_format(self):
        url = "tg://login?token=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcDE"
        uri = generate_qr_svg_data_uri(url)
        self.assertTrue(uri.startswith("data:image/svg+xml;base64,"))
        svg = base64.b64decode(uri.split(",", 1)[1]).decode("utf-8")
        self.assertEqual(_decode_qr_svg(svg), url)


class TestQrAuthEndpoints(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.live_client = MagicMock()
        self.live_client.is_connected.return_value = True
        self.live_client.is_user_authorized = AsyncMock(return_value=True)
        self.live_client.qr_login = AsyncMock(side_effect=AssertionError("Must not call qr_login on live engine.client"))
        self.live_client.disconnect = AsyncMock()

        self.mock_engine = MagicMock(spec=SuperBanEngine)
        self.mock_engine.client = self.live_client
        self.mock_engine._permanent_auth_error = True
        self.mock_engine._mtproto_reconnect_failures = 3
        self.mock_engine.sync_metrics = {}
        self.mock_engine.db = None
        self.mock_engine.register_listener = MagicMock()
        self.mock_engine.sentinel = MagicMock()
        self.mock_engine.sentinel.register_callback = MagicMock()
        self.mock_engine.sentinel.attach_client = MagicMock()
        self.mock_engine.get_dialogs = AsyncMock(return_value=[])
        self.mock_engine.switch_client = AsyncMock()

        self.app = create_app(self.mock_engine)
        self.client = _InProcessClient(self.app)
        self.owner_token = "test_qr_owner_token_123"
        OPERATOR_SESSIONS[self.owner_token] = {
            "username": "archfiend000",
            "role": "owner",
            "expires": 9999999999.0,
        }
        self.headers = {"X-Owner-Token": self.owner_token}

    def _make_mock_qr_client(self, wait_coro):
        temp_client = MagicMock()
        temp_client.connect = AsyncMock()
        temp_client.disconnect = AsyncMock()
        temp_client.is_connected.return_value = True
        temp_client.session = MagicMock()
        temp_client.session.dc_id = 4
        temp_client.session.server_address = "149.154.167.91"
        temp_client.session.port = 443
        temp_client.session.auth_key = AuthKey(data=b"1" * 256)

        qr_obj = MagicMock()
        qr_obj.url = "tg://login?token=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcDE"
        qr_obj.expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=45)
        qr_obj.wait = AsyncMock(side_effect=wait_coro)
        temp_client.qr_login = AsyncMock(return_value=qr_obj)
        return temp_client

    @patch("web.app.TelegramClient")
    async def test_qr_endpoint_uses_isolated_client_and_returns_svg(self, mock_tg_cls):
        gate = asyncio.Event()

        async def _wait(timeout=None):
            await gate.wait()
            return None

        temp_client = self._make_mock_qr_client(_wait)
        mock_tg_cls.return_value = temp_client

        res = await self.client.request("GET", "/api/auth/qr", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["qr_svg_data_uri"].startswith("data:image/svg+xml;base64,"))
        svg = base64.b64decode(data["qr_svg_data_uri"].split(",", 1)[1]).decode("utf-8")
        self.assertEqual(_decode_qr_svg(svg), data["token_url"])
        self.live_client.qr_login.assert_not_called()

        # Cancel cleanly disconnects temp client and resets state
        cancel_res = await self.client.request("POST", "/api/auth/qr/cancel", headers=self.headers)
        self.assertEqual(cancel_res.status_code, 200)
        self.assertEqual(cancel_res.json()["status"], "idle")
        temp_client.disconnect.assert_awaited()

    @patch("web.app.TelegramClient")
    async def test_qr_endpoint_handles_timeout_and_floodwait(self, mock_tg_cls):
        timeout_client = MagicMock()
        timeout_client.connect = AsyncMock(side_effect=asyncio.TimeoutError())
        timeout_client.disconnect = AsyncMock()
        timeout_client.is_connected.return_value = True
        mock_tg_cls.return_value = timeout_client

        res = await self.client.request("GET", "/api/auth/qr", headers=self.headers)
        self.assertEqual(res.status_code, 503)
        data = res.json()
        self.assertEqual(data["subsystem"], "TELEGRAM")
        self.assertEqual(data["error_code"], "TELEGRAM_TIMEOUT")
        timeout_client.disconnect.assert_awaited()

        fw_err = FloodWaitError(request=None, capture=17)
        fw_client = MagicMock()
        fw_client.connect = AsyncMock()
        fw_client.qr_login = AsyncMock(side_effect=fw_err)
        fw_client.disconnect = AsyncMock()
        fw_client.is_connected.return_value = True
        mock_tg_cls.return_value = fw_client

        res2 = await self.client.request("GET", "/api/auth/qr", headers=self.headers)
        self.assertEqual(res2.status_code, 429)
        self.assertEqual(res2.json()["subsystem"], "TELEGRAM")
        self.assertIn("17s", res2.json()["detail"])
        fw_client.disconnect.assert_awaited()

    @patch("web.app.Config.save_phone")
    @patch("web.app.Config.save_string_session")
    @patch("web.app.TelegramClient")
    async def test_qr_2fa_password_uses_temp_client_and_switches(self, mock_tg_cls, mock_save_session, mock_save_phone):
        async def _wait_2fa(timeout=None):
            raise SessionPasswordNeededError(request=None)

        temp_client = self._make_mock_qr_client(_wait_2fa)
        mock_user = MagicMock()
        mock_user.id = 556677
        mock_user.first_name = "QrUser"
        mock_user.username = "qr_user"
        mock_user.phone = "+15550001111"
        temp_client.sign_in = AsyncMock(return_value=mock_user)
        temp_client.get_me = AsyncMock(return_value=mock_user)
        mock_tg_cls.return_value = temp_client

        res = await self.client.request("GET", "/api/auth/qr", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        await asyncio.sleep(0.05)

        st = (await self.client.request("GET", "/api/auth/qr/status", headers=self.headers)).json()
        self.assertEqual(st["status"], "password_needed")
        # Must NOT disconnect temp_client before 2FA finishes
        temp_client.disconnect.assert_not_awaited()

        pw_res = await self.client.request(
            "POST",
            "/api/auth/qr/password",
            headers=self.headers,
            json_data={"password": "secret-2fa-password"},
        )
        self.assertEqual(pw_res.status_code, 200)
        self.assertEqual(pw_res.json()["status"], "authorized")
        temp_client.sign_in.assert_awaited_with(password="secret-2fa-password")
        mock_save_session.assert_called_once()
        self.mock_engine.switch_client.assert_awaited_with(temp_client, disconnect_previous=True)

    def test_frontend_qr_and_fetch_guards(self):
        html = (Path(__file__).resolve().parent.parent / "web" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn(".loading-spin {", html)
        self.assertIn("@keyframes kageSpin", html)
        self.assertNotIn("api.qrserver.com", html)
        self.assertIn("data.qr_svg_data_uri", html)
        self.assertIn("const isAuthReq = urlStr.startsWith('/api/auth/');", html)
        self.assertIn("!isAuthReq", html)
        self.assertIn("_stopQrPollingAndCancel(true);", html)


if __name__ == "__main__":
    unittest.main()
