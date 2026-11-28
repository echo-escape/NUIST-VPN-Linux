"""处理已建立的 Enlink 隧道中的 IPv4 数据帧。"""

import asyncio
import struct
from typing import BinaryIO


_IPV4_FRAME = 4
_KEEPALIVE_FRAME = 2
_RECEIVE_HEADER_BYTES = 8
_SEND_HEADER = struct.Struct("!BBH8s")
_SEND_HEADER_SUFFIX = bytes.fromhex("0000000000000029")
_MAX_FRAME_BYTES = 65_535
KEEPALIVE_REQUEST = bytes.fromhex("0101000c0000000003000000")


def encode_ipv4(packet: bytes) -> bytes:
    """将 IPv4 数据包封装成客户端发往网关的数据帧。"""
    _validate_ipv4(packet)
    frame_length = _SEND_HEADER.size + len(packet)
    if frame_length > _MAX_FRAME_BYTES:
        raise ValueError("IPv4 packet exceeds the Enlink frame size limit")
    header = _SEND_HEADER.pack(1, _IPV4_FRAME, frame_length, _SEND_HEADER_SUFFIX)
    return header + packet


def read_ipv4(stream: BinaryIO) -> bytes | None:
    """读取网关发回的一帧。收到保活帧时返回 None。"""
    header = _read_exactly(stream, _RECEIVE_HEADER_BYTES)
    payload = _read_exactly(stream, _receive_payload_size(header))
    return _decode_ipv4(header, payload)


async def read_ipv4_async(stream: asyncio.StreamReader) -> bytes | None:
    """从 asyncio 隧道数据流中异步读取同样格式的一帧。"""
    header = await stream.readexactly(_RECEIVE_HEADER_BYTES)
    try:
        payload = await stream.readexactly(_receive_payload_size(header))
    except asyncio.IncompleteReadError as error:
        raise EOFError("Gateway closed during the Enlink frame payload") from error
    return _decode_ipv4(header, payload)


def _receive_payload_size(header: bytes) -> int:
    frame_length = int.from_bytes(header[2:4], "big")
    if frame_length < _RECEIVE_HEADER_BYTES:
        raise ValueError("Enlink frame length is smaller than its header")
    return frame_length - _RECEIVE_HEADER_BYTES


def _decode_ipv4(header: bytes, payload: bytes) -> bytes | None:
    if header[1] == _KEEPALIVE_FRAME:
        return None
    if header[1] != _IPV4_FRAME:
        raise ValueError(f"Unsupported Enlink data frame type {header[1]}")
    _validate_ipv4(payload)
    return payload


def _read_exactly(stream: BinaryIO, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = stream.read(size - len(result))
        if not chunk:
            raise EOFError("Enlink data stream ended before the frame was complete")
        result.extend(chunk)
    return bytes(result)


def _validate_ipv4(packet: bytes) -> None:
    if len(packet) < 20 or packet[0] >> 4 != 4:
        raise ValueError("Expected an IPv4 packet")
    header_bytes = (packet[0] & 0x0F) * 4
    if not 20 <= header_bytes <= len(packet):
        raise ValueError("Invalid IPv4 header length")
    if int.from_bytes(packet[2:4], "big") != len(packet):
        raise ValueError("IPv4 length does not match the data frame")
