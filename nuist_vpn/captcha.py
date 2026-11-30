"""Save and preview PNG captchas in the terminal using only the Python standard library.

This module never solves or bypasses captchas; it simply presents the image to the
human user so they can enter the verification code themselves.
"""

from __future__ import annotations

import struct
import tempfile
import zlib
from pathlib import Path


def save_captcha_png(png_bytes: bytes, directory: Path | None = None) -> Path:
    """Persist PNG bytes to a file and return its path."""
    target_dir = directory or Path(tempfile.gettempdir())
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / "nuist-vpn-captcha.png"
    path.write_bytes(png_bytes)
    return path


def decode_png_rgb(png_bytes: bytes) -> tuple[int, int, list[list[tuple[int, int, int]]]]:
    """Decode an 8-bit non-interlaced PNG into (width, height, rows of RGB tuples).

    Supports color types 0 (grayscale), 2 (RGB), 3 (indexed palette), 4 (GA), and 6 (RGBA).
    """
    if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("Not a valid PNG image")

    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    palette: list[tuple[int, int, int]] = []
    idat = bytearray()

    while pos + 8 <= len(png_bytes):
        length, chunk_type = struct.unpack("!I4s", png_bytes[pos : pos + 8])
        pos += 8
        data = png_bytes[pos : pos + length]
        pos += length + 4  # skip CRC

        if chunk_type == b"IHDR":
            width, height, bit_depth, color_type, _comp, _filt, interlace = struct.unpack(
                "!IIBBBBB", data
            )
        elif chunk_type == b"PLTE":
            palette = [(data[i], data[i + 1], data[i + 2]) for i in range(0, len(data), 3)]
        elif chunk_type == b"IDAT":
            idat.extend(data)
        elif chunk_type == b"IEND":
            break

    if width <= 0 or height <= 0:
        raise ValueError("PNG missing IHDR dimensions")
    if bit_depth != 8 or interlace != 0:
        raise ValueError(f"Unsupported PNG format (bit_depth={bit_depth}, interlace={interlace})")

    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in channels_map:
        raise ValueError(f"Unsupported PNG color type {color_type}")
    bpp = channels_map[color_type]

    raw = zlib.decompress(bytes(idat))
    stride = width * bpp
    expected = height * (stride + 1)
    if len(raw) < expected:
        raise ValueError("Truncated PNG image data")

    prev = bytearray(stride)
    rows: list[list[tuple[int, int, int]]] = []

    offset = 0
    for _ in range(height):
        filt = raw[offset]
        offset += 1
        cur = bytearray(raw[offset : offset + stride])
        offset += stride

        if filt == 1:  # Sub
            for i in range(bpp, stride):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif filt == 2:  # Up
            for i in range(stride):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif filt == 3:  # Average
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif filt == 4:  # Paeth
            for i in range(stride):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                cur[i] = (cur[i] + pr) & 0xFF
        elif filt != 0:
            raise ValueError(f"Unsupported PNG filter {filt}")

        row: list[tuple[int, int, int]] = []
        if color_type == 2:  # RGB
            for i in range(0, stride, 3):
                row.append((cur[i], cur[i + 1], cur[i + 2]))
        elif color_type == 6:  # RGBA -> composite over white
            for i in range(0, stride, 4):
                r, g, b, a = cur[i], cur[i + 1], cur[i + 2], cur[i + 3]
                row.append((
                    (r * a + 255 * (255 - a)) // 255,
                    (g * a + 255 * (255 - a)) // 255,
                    (b * a + 255 * (255 - a)) // 255,
                ))
        elif color_type == 0:  # Grayscale
            for v in cur:
                row.append((v, v, v))
        elif color_type == 4:  # Grayscale + Alpha
            for i in range(0, stride, 2):
                v, a = cur[i], cur[i + 1]
                c = (v * a + 255 * (255 - a)) // 255
                row.append((c, c, c))
        elif color_type == 3:  # Indexed
            for idx in cur:
                row.append(palette[idx] if idx < len(palette) else (255, 255, 255))

        rows.append(row)
        prev = cur

    return width, height, rows


def render_png_ansi(png_bytes: bytes, max_width: int = 90) -> str:
    """Render a PNG to a compact ANSI 24-bit half-block string for terminal display."""
    width, height, rows = decode_png_rgb(png_bytes)

    scale = max(1, (width + max_width - 1) // max_width)
    sampled_w = max(1, width // scale)
    sampled_h = max(2, height // scale)

    def sample(x: int, y: int) -> tuple[int, int, int]:
        sx = min(width - 1, x * scale)
        sy = min(height - 1, y * scale)
        return rows[sy][sx]

    lines: list[str] = []
    for y in range(0, sampled_h, 2):
        parts: list[str] = []
        for x in range(sampled_w):
            tr, tg, tb = sample(x, y)
            if y + 1 < sampled_h:
                br, bg, bb = sample(x, y + 1)
            else:
                br, bg, bb = 255, 255, 255
            parts.append(f"\x1b[38;2;{tr};{tg};{tb};48;2;{br};{bg};{bb}m▀")
        parts.append("\x1b[0m")
        lines.append("".join(parts))
    return "\n".join(lines)
