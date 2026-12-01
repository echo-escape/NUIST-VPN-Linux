"""Pure-Python AES-128-CBC + PKCS#7 for Enlink login password encryption."""

from __future__ import annotations

import base64

_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_SHIFT = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _expand_key(key: bytes) -> list[bytes]:
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = w[i - 1]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 4 - 1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [bytes(sum(w[r * 4 : r * 4 + 4], [])) for r in range(11)]


def _encrypt_block(block: bytes, rks: list[bytes]) -> bytes:
    s = [a ^ b for a, b in zip(block, rks[0])]
    for rnd in range(1, 11):
        s = [_SBOX[s[i]] for i in _SHIFT]
        if rnd < 10:
            m = [0] * 16
            for c in range(0, 16, 4):
                a, b, d, e = s[c : c + 4]
                t = a ^ b ^ d ^ e
                m[c : c + 4] = [
                    a ^ t ^ _xtime(a ^ b),
                    b ^ t ^ _xtime(b ^ d),
                    d ^ t ^ _xtime(d ^ e),
                    e ^ t ^ _xtime(e ^ a),
                ]
            s = m
        s = [a ^ b for a, b in zip(s, rks[rnd])]
    return bytes(s)


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad = block_size - (len(data) % block_size)
    return data + bytes([pad]) * pad


def aes_128_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("AES-128-CBC requires 16-byte key and IV")
    rks, prev, out = _expand_key(key), iv, bytearray()
    padded = pkcs7_pad(plaintext)
    for i in range(0, len(padded), 16):
        prev = _encrypt_block(bytes(a ^ b for a, b in zip(padded[i : i + 16], prev)), rks)
        out.extend(prev)
    return bytes(out)


def encrypt_enlink_password(password: str, key_str: str) -> str:
    """Encrypt login password with AES-128-CBC (PKCS#7) using reversed key as IV."""
    key = key_str.encode("utf-8")
    if len(key) != 16:
        raise ValueError(f"Enlink session key must be 16 UTF-8 bytes, got {len(key)}")
    return base64.b64encode(aes_128_cbc_encrypt(password.encode("utf-8"), key, key[::-1])).decode("ascii")
