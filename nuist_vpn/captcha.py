"""Save PNG captchas and render a compact ANSI terminal preview (stdlib only)."""

from __future__ import annotations

import struct
import tempfile
import zlib
from pathlib import Path

_BPP = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def save_captcha_png(png_bytes: bytes, directory: Path | None = None) -> Path:
    path = (directory or Path(tempfile.gettempdir())) / "nuist-vpn-captcha.png"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png_bytes)
    return path


def decode_png_rgb(png: bytes) -> tuple[int, int, list[list[tuple[int, int, int]]]]:
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("Not a valid PNG image")
    pos, w, h, depth, ctype, interlace = 8, 0, 0, 0, 0, 0
    palette: list[tuple[int, int, int]] = []
    idat = bytearray()
    while pos + 8 <= len(png):
        ln, tag = struct.unpack("!I4s", png[pos : pos + 8])
        data, pos = png[pos + 8 : pos + 8 + ln], pos + 12 + ln
        if tag == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack("!IIBBBBB", data)
        elif tag == b"PLTE":
            palette = [(data[i], data[i + 1], data[i + 2]) for i in range(0, len(data), 3)]
        elif tag == b"IDAT":
            idat.extend(data)
        elif tag == b"IEND":
            break
    if not w or not h or depth != 8 or interlace != 0 or ctype not in _BPP:
        raise ValueError("Unsupported PNG format")

    bpp, stride = _BPP[ctype], w * _BPP[ctype]
    raw = zlib.decompress(bytes(idat))
    prev, rows, off = bytearray(stride), [], 0
    for _ in range(h):
        filt, cur, off = raw[off], bytearray(raw[off + 1 : off + 1 + stride]), off + 1 + stride
        for i in range(stride):
            a = cur[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if filt == 1:
                cur[i] = (cur[i] + a) & 0xFF
            elif filt == 2:
                cur[i] = (cur[i] + b) & 0xFF
            elif filt == 3:
                cur[i] = (cur[i] + ((a + b) >> 1)) & 0xFF
            elif filt == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                cur[i] = (cur[i] + (a if pa <= pb and pa <= pc else (b if pb <= pc else c))) & 0xFF
            elif filt != 0:
                raise ValueError(f"Unsupported PNG filter {filt}")
        if ctype == 2:
            rows.append([(cur[i], cur[i + 1], cur[i + 2]) for i in range(0, stride, 3)])
        elif ctype == 6:
            rows.append([tuple((cur[i + k] * cur[i + 3] + 255 * (255 - cur[i + 3])) // 255 for k in range(3)) for i in range(0, stride, 4)])
        elif ctype == 0:
            rows.append([(v, v, v) for v in cur])
        elif ctype == 4:
            rows.append([((cur[i] * cur[i + 1] + 255 * (255 - cur[i + 1])) // 255,) * 3 for i in range(0, stride, 2)])
        else:
            rows.append([palette[idx] if idx < len(palette) else (255, 255, 255) for idx in cur])
        prev = cur
    return w, h, rows


def render_png_ansi(png: bytes, max_width: int = 90) -> str:
    w, h, rows = decode_png_rgb(png)
    step = max(1, (w + max_width - 1) // max_width)
    sw, sh = max(1, w // step), max(2, h // step)
    px = lambda x, y: rows[min(h - 1, y * step)][min(w - 1, x * step)]
    lines = []
    for y in range(0, sh, 2):
        cells = [
            f"\x1b[38;2;{tr};{tg};{tb};48;2;{br};{bg};{bb}m▀"
            for x in range(sw)
            for (tr, tg, tb), (br, bg, bb) in [(px(x, y), px(x, y + 1) if y + 1 < sh else (255, 255, 255))]
        ]
        lines.append("".join(cells) + "\x1b[0m")
    return "\n".join(lines)
