import struct
import unittest
import zlib

from nuist_vpn.captcha import decode_png_rgb, render_png_ansi


def _make_rgb_png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    row = b"\x00" + bytes(rgb) * width
    idat = zlib.compress(row * height)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


class CaptchaTests(unittest.TestCase):
    def test_decode_and_render_png(self) -> None:
        png = _make_rgb_png(4, 4, (12, 34, 56))
        w, h, rows = decode_png_rgb(png)
        self.assertEqual((w, h), (4, 4))
        self.assertEqual(rows[0][0], (12, 34, 56))

        ansi = render_png_ansi(png)
        self.assertIn("\x1b[38;2;12;34;56;48;2;12;34;56m▀", ansi)
        self.assertEqual(len(ansi.splitlines()), 2)
