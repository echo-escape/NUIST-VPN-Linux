"""Enlink TLS tunnel wire protocol: auth handshake, session TLVs, and data frames."""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from typing import BinaryIO

FRAME_VERSION = 0x01
FRAME_TYPE_CONTROL = 0x01
FRAME_TYPE_KEEPALIVE_REPLY = 0x02
FRAME_TYPE_IPV4 = 0x04
FRAME_TYPE_IPV6 = 0x08

_SEND_HEADER = struct.Struct("!BBH4s4s")
_AUTH_FLAGS = b"\x01\x00\x00\x00"
_DATA_FLAGS = b"\x00\x00\x00\x29"
_KEEPALIVE_FLAGS = b"\x03\x00\x00\x00"
_ZERO4 = b"\x00\x00\x00\x00"

_SESSION_REPLY_HEADER_SIZE = 12
_SESSION_REPLY_PREFIX = b"\x01\x02"
_RECV_HEADER_SIZE = 8
_MAX_FRAME_BYTES = 65_535

# Session configuration TLV tags confirmed from EnUEP (main.setupTun)
_TLV_IPV4 = 0x0B
_TLV_NETMASK = 0x0C
_TLV_GATEWAY_IPV4 = 0x23
_TLV_DNS_IPV4 = 0x24
_TLV_IPV6 = 0x35
_TLV_DNS_IPV6 = 0x36
_TLV_END = 0xFF

KEEPALIVE_REQUEST = _SEND_HEADER.pack(
    FRAME_VERSION, FRAME_TYPE_CONTROL, _SEND_HEADER.size, _ZERO4, _KEEPALIVE_FLAGS
)

_AUTH_REJECTION_MESSAGES = {
    "8000": "session expired or invalid",
    "8009": "user logged in elsewhere or session replaced",
    "800B": "gateway rejected client authorization",
}


class ProtocolError(ValueError):
    """Raised when a malformed Enlink frame or session payload is encountered."""


class TunnelAuthError(PermissionError):
    """Raised when the Enlink gateway rejects a TLS tunnel auth handshake."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SessionConfig:
    """Network configuration assigned by the Enlink gateway after TLS auth."""

    ipv4: IPv4Address
    netmask: IPv4Address | None = None
    gateway_ipv4: IPv4Address | None = None
    dns_ipv4: str | None = None
    ipv6: IPv6Address | None = None
    dns_ipv6: IPv6Address | None = None


@dataclass(frozen=True, slots=True)
class GatewayFrame:
    """A single decoded frame received from the Enlink TLS tunnel."""

    frame_type: int
    payload: bytes


def encode_auth_request(username: str, token: str) -> bytes:
    """Build the initial TLS tunnel authentication packet (`main.auth`)."""
    user_bytes = username.encode("utf-8")
    token_bytes = token.encode("utf-8")
    if not user_bytes:
        raise ValueError("Username must not be empty")
    if not token_bytes:
        raise ValueError("Session token must not be empty")
    if len(user_bytes) > 0xFF or len(token_bytes) > 0xFF:
        raise ValueError("Username or session token exceeds 255-byte TLV limit")

    body = (
        b"\x01\x00" + bytes((len(user_bytes),)) + user_bytes
        + b"\x02\x00" + bytes((len(token_bytes),)) + token_bytes
        + bytes((_TLV_END,))
    )
    total_length = _SEND_HEADER.size + len(body)
    if total_length > _MAX_FRAME_BYTES:
        raise ValueError("Auth request exceeds Enlink frame size limit")
    header = _SEND_HEADER.pack(
        FRAME_VERSION, FRAME_TYPE_CONTROL, total_length, _ZERO4, _AUTH_FLAGS
    )
    return header + body


def parse_session_reply(header: bytes, payload: bytes) -> SessionConfig:
    """Parse a 12-byte gateway session reply header and its TLV payload."""
    if len(header) != _SESSION_REPLY_HEADER_SIZE:
        raise ProtocolError(f"Expected 12-byte session header, got {len(header)}")
    if header[:2] != _SESSION_REPLY_PREFIX:
        raise ProtocolError(f"Unexpected session reply prefix: {header[:2].hex()}")

    status = header[8]
    error_code = header[10:12].hex().upper()
    if status != 1 or error_code != "0000":
        detail = _AUTH_REJECTION_MESSAGES.get(error_code, "gateway denied tunnel session")
        raise TunnelAuthError(
            error_code,
            f"Gateway rejected TLS tunnel auth (status={status}, code={error_code}: {detail})",
        )

    if not payload or payload[-1] != _TLV_END:
        raise ProtocolError("Gateway session configuration is missing the 0xFF terminator")

    ipv4: IPv4Address | None = None
    netmask: IPv4Address | None = None
    gateway_ipv4: IPv4Address | None = None
    dns_ipv4: str | None = None
    ipv6: IPv6Address | None = None
    dns_ipv6: IPv6Address | None = None

    cursor = 0
    end = len(payload) - 1
    while cursor < end:
        if cursor + 3 > end:
            raise ProtocolError("Truncated TLV header in gateway session configuration")
        tag = payload[cursor]
        length = int.from_bytes(payload[cursor + 1 : cursor + 3], "big")
        val_start = cursor + 3
        val_end = val_start + length
        if val_end > end:
            raise ProtocolError(
                f"TLV 0x{tag:02x} length ({length}) exceeds gateway configuration payload"
            )
        value = payload[val_start:val_end]

        if tag == _TLV_IPV4:
            if length != 4:
                raise ProtocolError(f"Invalid IPv4 TLV length: {length}")
            addr = IPv4Address(value)
            if addr.is_unspecified or addr.is_multicast:
                raise ProtocolError(f"Gateway assigned unusable IPv4 address: {addr}")
            if ipv4 is not None and addr != ipv4:
                raise ProtocolError("Gateway returned conflicting IPv4 addresses")
            ipv4 = addr
        elif tag == _TLV_NETMASK and length == 4:
            netmask = IPv4Address(value)
        elif tag == _TLV_GATEWAY_IPV4 and length == 4:
            gateway_ipv4 = IPv4Address(value)
        elif tag == _TLV_DNS_IPV4 and length > 0:
            dns_ipv4 = value.decode("ascii", errors="replace").strip("\x00")
        elif tag == _TLV_IPV6 and length == 16:
            ipv6 = IPv6Address(value)
        elif tag == _TLV_DNS_IPV6 and length == 16:
            dns_ipv6 = IPv6Address(value)

        cursor = val_end

    if ipv4 is None:
        raise ProtocolError("Gateway session configuration did not include an IPv4 address")

    return SessionConfig(
        ipv4=ipv4,
        netmask=netmask,
        gateway_ipv4=gateway_ipv4,
        dns_ipv4=dns_ipv4,
        ipv6=ipv6,
        dns_ipv6=dns_ipv6,
    )


async def read_session_reply(reader: asyncio.StreamReader) -> SessionConfig:
    """Read and parse the gateway's initial TLS session reply."""
    header = await reader.readexactly(_SESSION_REPLY_HEADER_SIZE)
    total_length = int.from_bytes(header[2:4], "big")
    payload_size = total_length - _SESSION_REPLY_HEADER_SIZE
    if payload_size < 1:
        # Check auth error before complaining about missing TLV payload
        if header[:2] == _SESSION_REPLY_PREFIX and (header[8] != 1 or header[10:12] != b"\x00\x00"):
            parse_session_reply(header, b"")
        raise ProtocolError(f"Invalid gateway session reply length: {total_length}")
    payload = await reader.readexactly(payload_size)
    return parse_session_reply(header, payload)


def validate_ipv4_packet(packet: bytes) -> None:
    """Validate basic IPv4 header invariants."""
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        raise ProtocolError("Expected an IPv4 packet")
    ihl = (packet[0] & 0x0F) * 4
    if not (20 <= ihl <= len(packet)):
        raise ProtocolError("Invalid IPv4 header length")
    if int.from_bytes(packet[2:4], "big") != len(packet):
        raise ProtocolError("IPv4 total length does not match packet size")


def encode_ipv4_frame(packet: bytes) -> bytes:
    """Wrap an outbound IPv4 packet in an Enlink client data frame."""
    validate_ipv4_packet(packet)
    frame_length = _SEND_HEADER.size + len(packet)
    if frame_length > _MAX_FRAME_BYTES:
        raise ProtocolError("IPv4 packet exceeds the Enlink frame size limit")
    header = _SEND_HEADER.pack(
        FRAME_VERSION, FRAME_TYPE_IPV4, frame_length, _ZERO4, _DATA_FLAGS
    )
    return header + packet


def _payload_size_from_header(header: bytes) -> int:
    frame_length = int.from_bytes(header[2:4], "big")
    if frame_length < _RECV_HEADER_SIZE:
        raise ProtocolError(f"Enlink frame length ({frame_length}) is smaller than 8-byte header")
    return frame_length - _RECV_HEADER_SIZE


def read_frame_sync(stream: BinaryIO) -> GatewayFrame:
    """Read one gateway frame synchronously from a binary stream."""
    header = _read_exactly_sync(stream, _RECV_HEADER_SIZE)
    payload_size = _payload_size_from_header(header)
    payload = _read_exactly_sync(stream, payload_size) if payload_size else b""
    frame_type = header[1]
    if frame_type == FRAME_TYPE_IPV4:
        validate_ipv4_packet(payload)
    return GatewayFrame(frame_type=frame_type, payload=payload)


async def read_frame_async(reader: asyncio.StreamReader) -> GatewayFrame | None:
    """Read one gateway frame asynchronously. Returns None on clean EOF at frame boundary."""
    try:
        header = await reader.readexactly(_RECV_HEADER_SIZE)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise EOFError("Gateway closed mid-frame header") from exc

    payload_size = _payload_size_from_header(header)
    if payload_size:
        try:
            payload = await reader.readexactly(payload_size)
        except asyncio.IncompleteReadError as exc:
            raise EOFError("Gateway closed mid-frame payload") from exc
    else:
        payload = b""

    frame_type = header[1]
    if frame_type == FRAME_TYPE_IPV4:
        validate_ipv4_packet(payload)
    return GatewayFrame(frame_type=frame_type, payload=payload)


def _read_exactly_sync(stream: BinaryIO, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = stream.read(size - len(buf))
        if not chunk:
            raise EOFError("Stream ended before Enlink frame was complete")
        buf.extend(chunk)
    return bytes(buf)
