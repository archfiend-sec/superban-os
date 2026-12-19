"""Pure-Python ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level M, Versions 1-10).

Zero external dependencies and tiny memory footprint (<50 KB per call) so Telegram
QR login tokens are rendered 100% locally without third-party CDNs or token leaks.
"""

from __future__ import annotations

import base64
from typing import List, Optional, Tuple

# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator_poly(degree: int) -> List[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        factor = _EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, factor)
        poly = next_poly
    return poly


def _rs_encode(data: List[int], ec_count: int) -> List[int]:
    gen = _rs_generator_poly(ec_count)
    res = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data):]


# ISO/IEC 18004 ECC Level M parameters for Versions 1..10:
# version -> (ec_codewords_per_block, group1_blocks, group1_data_cw, group2_blocks, group2_data_cw, alignment_centers)
_VERSION_SPECS_M = {
    1: (10, 1, 16, 0, 0, ()),
    2: (16, 1, 28, 0, 0, (6, 18)),
    3: (26, 1, 44, 0, 0, (6, 22)),
    4: (18, 2, 32, 0, 0, (6, 26)),
    5: (24, 2, 43, 0, 0, (6, 30)),
    6: (16, 4, 27, 0, 0, (6, 34)),
    7: (18, 4, 31, 0, 0, (6, 22, 38)),
    8: (22, 2, 38, 2, 39, (6, 24, 42)),
    9: (22, 3, 36, 2, 37, (6, 26, 46)),
    10: (26, 4, 43, 1, 44, (6, 28, 50)),
}

# Total remainder bits after interleaving for Versions 1..10
_REMAINDER_BITS = {
    1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0,
}

# BCH(15, 5) generator 0x537, mask 0x5412; ECC Level M indicator bits = 00
_FORMAT_MASK = 0x5412
_ECC_M_BITS = 0b00

# BCH(18, 6) generator 0x1F25 for Versions >= 7
_VERSION_GEN = 0x1F25


def _bch_format_bits(ecc_bits: int, mask_pattern: int) -> int:
    data = (ecc_bits << 3) | mask_pattern
    rem = data << 10
    for i in range(14, 9, -1):
        if rem & (1 << i):
            rem ^= 0x537 << (i - 10)
    return ((data << 10) | rem) ^ _FORMAT_MASK


def _bch_version_bits(version: int) -> int:
    rem = version << 12
    for i in range(17, 11, -1):
        if rem & (1 << i):
            rem ^= _VERSION_GEN << (i - 12)
    return (version << 12) | rem


def _choose_version(byte_len: int) -> int:
    for version in range(1, 11):
        _, g1_n, g1_d, g2_n, g2_d, _ = _VERSION_SPECS_M[version]
        total_data_cw = g1_n * g1_d + g2_n * g2_d
        # Byte mode indicator (4 bits) + char count (8 bits for V1-9, 16 bits for V10)
        header_bits = 4 + (8 if version <= 9 else 16)
        max_bytes = (total_data_cw * 8 - header_bits) // 8
        if byte_len <= max_bytes:
            return version
    raise ValueError(f"QR payload too long ({byte_len} bytes; max 213 bytes for Version 10-M)")


def _encode_codewords(payload: bytes, version: int) -> List[int]:
    ec_cw, g1_n, g1_d, g2_n, g2_d, _ = _VERSION_SPECS_M[version]
    total_data_cw = g1_n * g1_d + g2_n * g2_d

    bits: List[int] = []

    def _append_bits(val: int, count: int) -> None:
        for i in range(count - 1, -1, -1):
            bits.append((val >> i) & 1)

    # Mode: Byte (0100)
    _append_bits(0b0100, 4)
    # Character count indicator
    _append_bits(len(payload), 8 if version <= 9 else 16)
    # Payload bytes
    for b in payload:
        _append_bits(b, 8)
    # Terminator (up to 4 zero bits)
    max_bits = total_data_cw * 8
    terminator_len = min(4, max_bits - len(bits))
    _append_bits(0, terminator_len)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw: List[int] = []
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        data_cw.append(byte)

    # Pad codewords alternating 0xEC, 0x11
    pad_toggle = False
    while len(data_cw) < total_data_cw:
        data_cw.append(0x11 if pad_toggle else 0xEC)
        pad_toggle = not pad_toggle

    # Split into blocks and compute Reed-Solomon EC codewords
    data_blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    offset = 0
    for _ in range(g1_n):
        blk = data_cw[offset:offset + g1_d]
        offset += g1_d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_cw))
    for _ in range(g2_n):
        blk = data_cw[offset:offset + g2_d]
        offset += g2_d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_cw))

    # Interleave data codewords, then EC codewords
    result: List[int] = []
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for blk in data_blocks:
            if i < len(blk):
                result.append(blk[i])
    for i in range(ec_cw):
        for blk in ec_blocks:
            result.append(blk[i])
    return result


def _make_base_matrix(version: int) -> Tuple[List[List[int]], List[List[bool]]]:
    size = 17 + 4 * version
    modules = [[0] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, val: int) -> None:
        modules[r][c] = 1 if val else 0
        is_func[r][c] = True

    def _place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    if 0 <= dr <= 6 and 0 <= dc <= 6:
                        on_border = dr in (0, 6) or dc in (0, 6)
                        in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                        _set_func(r, c, 1 if (on_border or in_center) else 0)
                    else:
                        _set_func(r, c, 0)

    _place_finder(0, 0)
    _place_finder(0, size - 7)
    _place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if (i % 2 == 0) else 0
        _set_func(6, i, bit)
        _set_func(i, 6, bit)

    # Alignment patterns (skip corners overlapping finder patterns)
    align = _VERSION_SPECS_M[version][5]
    for ar in align:
        for ac in align:
            if (ar <= 8 and ac <= 8) or (ar <= 8 and ac >= size - 9) or (ar >= size - 9 and ac <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dist = max(abs(dr), abs(dc))
                    _set_func(ar + dr, ac + dc, 1 if dist in (0, 2) else 0)

    # Reserve format info areas
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
    for i in range(7):
        is_func[size - 1 - i][8] = True

    # Dark module
    _set_func(4 * version + 9, 8, 1)

    # Version info (Versions >= 7)
    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            a = size - 11 + (i % 3)
            b = i // 3
            _set_func(a, b, bit)
            _set_func(b, a, bit)

    return modules, is_func


def _apply_format_bits(modules: List[List[int]], size: int, mask_pattern: int) -> None:
    fmt = _bch_format_bits(_ECC_M_BITS, mask_pattern)
    # ISO/IEC 18004 Section 7.9.1 & Figure 25 (bit 0 = LSB, bit 14 = MSB):
    # Copy 1 (vertical along col 8, top-left then bottom-left)
    # Copy 2 (horizontal along row 8, top-right then top-left)
    for i in range(15):
        bit = (fmt >> i) & 1
        # Vertical strip (col 8)
        if i < 6:
            modules[i][8] = bit
        elif i < 8:
            modules[i + 1][8] = bit
        else:
            modules[size - 15 + i][8] = bit
        # Horizontal strip (row 8)
        if i < 8:
            modules[8][size - 1 - i] = bit
        elif i < 9:
            modules[8][7] = bit
        else:
            modules[8][14 - i] = bit


def _mask_bit(mask_pattern: int, r: int, c: int) -> bool:
    if mask_pattern == 0:
        return (r + c) % 2 == 0
    if mask_pattern == 1:
        return r % 2 == 0
    if mask_pattern == 2:
        return c % 3 == 0
    if mask_pattern == 3:
        return (r + c) % 3 == 0
    if mask_pattern == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_pattern == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_pattern == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty_score(modules: List[List[int]]) -> int:
    size = len(modules)
    score = 0

    # Rule 1: Runs of >= 5 identical modules in row/col
    for r in range(size):
        run = 1
        for c in range(1, size):
            if modules[r][c] == modules[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)

    for c in range(size):
        run = 1
        for r in range(1, size):
            if modules[r][c] == modules[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)

    # Rule 2: 2x2 blocks of same color
    for r in range(size - 1):
        for c in range(size - 1):
            v = modules[r][c]
            if v == modules[r][c + 1] == modules[r + 1][c] == modules[r + 1][c + 1]:
                score += 3

    # Rule 3: Finder-like 1:1:3:1:1 patterns with 4 light modules on either side
    pat1 = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
    pat2 = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
    for r in range(size):
        row = modules[r]
        for c in range(size - 10):
            seg = tuple(row[c:c + 11])
            if seg == pat1 or seg == pat2:
                score += 40
    for c in range(size):
        for r in range(size - 10):
            seg = tuple(modules[r + k][c] for k in range(11))
            if seg == pat1 or seg == pat2:
                score += 40

    # Rule 4: Dark/light ratio balance
    dark = sum(sum(row) for row in modules)
    total = size * size
    pct = (dark * 100) / total
    score += int(abs(pct - 50) // 5) * 10

    return score


def encode_qr_matrix(text: str) -> List[List[int]]:
    """Encode UTF-8 text into a QR code bit matrix (1=dark, 0=light)."""
    payload = text.encode("utf-8")
    version = _choose_version(len(payload))
    codewords = _encode_codewords(payload, version)
    data_bits: List[int] = []
    for cw in codewords:
        for i in range(7, -1, -1):
            data_bits.append((cw >> i) & 1)
    data_bits.extend([0] * _REMAINDER_BITS[version])

    base_modules, is_func = _make_base_matrix(version)
    size = len(base_modules)

    # Zigzag bit placement
    bit_idx = 0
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
                    if bit_idx < len(data_bits):
                        base_modules[r][c] = data_bits[bit_idx]
                        bit_idx += 1
        col -= 2
        upward = not upward

    best_matrix: Optional[List[List[int]]] = None
    best_score = 10**9
    for mask in range(8):
        cand = [row[:] for row in base_modules]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_bit(mask, r, c):
                    cand[r][c] ^= 1
        _apply_format_bits(cand, size, mask)
        sc = _penalty_score(cand)
        if sc < best_score:
            best_score = sc
            best_matrix = cand

    return best_matrix if best_matrix is not None else base_modules


def generate_qr_svg(text: str, dark: str = "#0c101a", light: str = "#ffffff", border: int = 4) -> str:
    """Render a UTF-8 string as a compact, crisp SVG QR code."""
    matrix = encode_qr_matrix(text)
    size = len(matrix)
    full = size + border * 2
    path_parts: List[str] = []
    for r, row in enumerate(matrix):
        y = r + border
        c = 0
        while c < size:
            if row[c]:
                start = c
                while c < size and row[c]:
                    c += 1
                width = c - start
                path_parts.append(f"M{start + border},{y}h{width}v1h-{width}z")
            else:
                c += 1
    path_d = "".join(path_parts)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {full} {full}" '
        f'width="200" height="200" shape-rendering="crispEdges">'
        f'<rect width="{full}" height="{full}" fill="{light}"/>'
        f'<path d="{path_d}" fill="{dark}"/>'
        f'</svg>'
    )


def generate_qr_svg_data_uri(text: str, dark: str = "#0c101a", light: str = "#ffffff", border: int = 4) -> str:
    """Return a CSP-safe base64 SVG data URI for direct <img src="..."> rendering."""
    svg = generate_qr_svg(text, dark=dark, light=light, border=border)
    b64 = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"
