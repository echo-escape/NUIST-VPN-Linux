"""Unified Enlink TLS wire protocol and resilient async tunnel transport."""

from __future__ import annotations

import asyncio
import inspect
import logging
import ssl
import struct
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from typing import BinaryIO

logger = logging.getLogger(__name__)

FRAME_VERSION = 0x01
FRAME_TYPE_CONTROL = 0x01
FRAME_TYPE_KEEPALIVE_REPLY = 0x02
FRAME_TYPE_IPV4 = 0x04
FRAME_TYPE_IPV6 = 0x08

_SEND_HDR = struct.Struct("!BBH4s4s")
_ZERO4 = b"\x00\x00\x00\x00"
KEEPALIVE_REQUEST = _SEND_HDR.pack(FRAME_VERSION, FRAME_TYPE_CONTROL, 12, _ZERO4, b"\x03\x00\x00\x00")

_REJECTION_REASONS = {
    "8000": "session expired or invalid",
    "8009": "user logged in elsewhere or session replaced",
    "800B": "gateway rejected client authorization",
}

DEFAULT_KEEPALIVE_INTERVAL = 3.0
DEFAULT_DEAD_PEER_TIMEOUT = 15.0
DEFAULT_CONNECT_TIMEOUT = 15.0
DEFAULT_AUTH_ATTEMPTS = 5


class ProtocolError(ValueError):
    """Malformed Enlink frame or session configuration."""


class TunnelTimeoutError(TimeoutError):
    """Gateway stopped replying to keepalives/data within the watchdog window."""


class TunnelAuthError(PermissionError):
    """Gateway rejected the TLS tunnel authentication packet."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SessionConfig:
    ipv4: IPv4Address
    netmask: IPv4Address | None = None
    gateway_ipv4: IPv4Address | None = None
    dns_ipv4: str | None = None
    ipv6: IPv6Address | None = None
    dns_ipv6: IPv6Address | None = None


@dataclass(frozen=True, slots=True)
class GatewayFrame:
    frame_type: int
    payload: bytes


def encode_auth_request(username: str, token: str) -> bytes:
    """Build EnUEP `main.auth` TLS authentication frame."""
    u, t = username.encode("utf-8"), token.encode("utf-8")
    if not u or not t or len(u) > 255 or len(t) > 255:
        raise ValueError("Username and token must be 1..255 UTF-8 bytes")
    body = b"\x01\x00" + bytes((len(u),)) + u + b"\x02\x00" + bytes((len(t),)) + t + b"\xff"
    return _SEND_HDR.pack(FRAME_VERSION, FRAME_TYPE_CONTROL, 12 + len(body), _ZERO4, b"\x01\x00\x00\x00") + body


def parse_session_reply(header: bytes, payload: bytes) -> SessionConfig:
    """Parse 12-byte Enlink session reply header + TLV payload."""
    if len(header) != 12 or header[:2] != b"\x01\x02":
        raise ProtocolError("Not a valid Enlink gateway session reply")
    status, err = header[8], header[10:12].hex().upper()
    if status != 1 or err != "0000":
        raise TunnelAuthError(err, f"Gateway rejected TLS auth (status={status}, code={err}: {_REJECTION_REASONS.get(err, 'denied')})")
    if not payload or payload[-1] != 0xFF:
        raise ProtocolError("Gateway session configuration missing 0xFF terminator")

    ipv4 = netmask = gw = ipv6 = dns6 = None
    dns4: str | None = None
    pos, end = 0, len(payload) - 1
    while pos < end:
        if pos + 3 > end:
            raise ProtocolError("Truncated TLV header in gateway configuration")
        tag, ln = payload[pos], int.from_bytes(payload[pos + 1 : pos + 3], "big")
        val_end = pos + 3 + ln
        if val_end > end:
            raise ProtocolError(f"TLV 0x{tag:02x} length ({ln}) exceeds payload bounds")
        val = payload[pos + 3 : val_end]
        if tag == 0x0B:
            if ln != 4:
                raise ProtocolError(f"Invalid IPv4 TLV length: {ln}")
            addr = IPv4Address(val)
            if addr.is_unspecified or addr.is_multicast:
                raise ProtocolError(f"Unusable assigned IPv4: {addr}")
            if ipv4 is not None and addr != ipv4:
                raise ProtocolError("Conflicting assigned IPv4 addresses")
            ipv4 = addr
        elif tag == 0x0C and ln == 4:
            netmask = IPv4Address(val)
        elif tag == 0x23 and ln == 4:
            gw = IPv4Address(val)
        elif tag == 0x24 and ln > 0:
            dns4 = val.decode("ascii", errors="replace").strip("\x00")
        elif tag == 0x35 and ln == 16:
            ipv6 = IPv6Address(val)
        elif tag == 0x36 and ln == 16:
            dns6 = IPv6Address(val)
        pos = val_end

    if ipv4 is None:
        raise ProtocolError("Gateway session configuration omitted client IPv4")
    return SessionConfig(ipv4=ipv4, netmask=netmask, gateway_ipv4=gw, dns_ipv4=dns4, ipv6=ipv6, dns_ipv6=dns6)


async def read_session_reply(reader: asyncio.StreamReader) -> SessionConfig:
    header = await reader.readexactly(12)
    payload_len = int.from_bytes(header[2:4], "big") - 12
    if payload_len < 1:
        if header[:2] == b"\x01\x02" and (header[8] != 1 or header[10:12] != b"\x00\x00"):
            parse_session_reply(header, b"")
        raise ProtocolError("Gateway session reply missing configuration payload")
    return parse_session_reply(header, await reader.readexactly(payload_len))


def validate_ipv4_packet(packet: bytes) -> None:
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        raise ProtocolError("Expected an IPv4 packet")
    ihl = (packet[0] & 0x0F) * 4
    if not (20 <= ihl <= len(packet)) or int.from_bytes(packet[2:4], "big") != len(packet):
        raise ProtocolError("Invalid IPv4 header or total length")


def encode_ipv4_frame(packet: bytes) -> bytes:
    validate_ipv4_packet(packet)
    frame_len = 12 + len(packet)
    if frame_len > 65_535:
        raise ProtocolError("IPv4 packet exceeds Enlink frame size limit")
    return _SEND_HDR.pack(FRAME_VERSION, FRAME_TYPE_IPV4, frame_len, _ZERO4, b"\x00\x00\x00\x29") + packet


def _payload_size(header: bytes) -> int:
    frame_len = int.from_bytes(header[2:4], "big")
    if frame_len < 8:
        raise ProtocolError(f"Enlink frame length ({frame_len}) is smaller than 8-byte header")
    return frame_len - 8


def read_frame_sync(stream: BinaryIO) -> GatewayFrame:
    def exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = stream.read(n - len(buf))
            if not chunk:
                raise EOFError("Stream ended before Enlink frame completed")
            buf.extend(chunk)
        return bytes(buf)

    hdr = exact(8)
    size = _payload_size(hdr)
    payload = exact(size) if size else b""
    if hdr[1] == FRAME_TYPE_IPV4:
        validate_ipv4_packet(payload)
    return GatewayFrame(hdr[1], payload)


async def read_frame_async(reader: asyncio.StreamReader) -> GatewayFrame | None:
    try:
        hdr = await reader.readexactly(8)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise EOFError("Gateway closed mid-frame header") from exc
    size = _payload_size(hdr)
    try:
        payload = await reader.readexactly(size) if size else b""
    except asyncio.IncompleteReadError as exc:
        raise EOFError("Gateway closed mid-frame payload") from exc
    if hdr[1] == FRAME_TYPE_IPV4:
        validate_ipv4_packet(payload)
    return GatewayFrame(hdr[1], payload)


async def open_verified_tls(
    hostname: str,
    port: int,
    *,
    connect_ip: str | None = None,
    timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    ctx = ssl_context or ssl.create_default_context()
    if ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
        raise ValueError("TLS context must enforce certificate and hostname verification")
    async with asyncio.timeout(timeout):
        return await asyncio.open_connection(connect_ip or hostname, port, ssl=ctx, server_hostname=hostname)


async def authorize_tls_session(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    username: str,
    token: str,
    *,
    attempts: int = DEFAULT_AUTH_ATTEMPTS,
    retry_delay: float = 1.0,
    timeout: float = 10.0,
) -> SessionConfig:
    packet = encode_auth_request(username, token)
    for attempt in range(1, max(1, attempts) + 1):
        writer.write(packet)
        await writer.drain()
        try:
            async with asyncio.timeout(timeout):
                return await read_session_reply(reader)
        except TunnelAuthError:
            if attempt >= attempts:
                raise
            await asyncio.sleep(retry_delay)
    raise AssertionError("unreachable")


class EnlinkTunnel:
    """Single verified TLS Enlink tunnel with serialized TX, keepalive watchdog, and IPv4 dispatch."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        config: SessionConfig,
        *,
        keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL,
        dead_peer_timeout: float = DEFAULT_DEAD_PEER_TIMEOUT,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.config = config
        self.keepalive_interval = keepalive_interval
        self.dead_peer_timeout = dead_peer_timeout
        self._tx_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=2048)

    @property
    def peer_ip(self) -> IPv4Address | None:
        peer = self.writer.get_extra_info("peername")
        try:
            return IPv4Address(peer[0]) if peer and peer[0] else None
        except ValueError:
            return None

    @classmethod
    async def connect(
        cls,
        hostname: str,
        port: int,
        username: str,
        token: str,
        *,
        connect_ip: str | None = None,
        timeout: float = DEFAULT_CONNECT_TIMEOUT,
        auth_attempts: int = DEFAULT_AUTH_ATTEMPTS,
        keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL,
        dead_peer_timeout: float = DEFAULT_DEAD_PEER_TIMEOUT,
        ssl_context: ssl.SSLContext | None = None,
    ) -> EnlinkTunnel:
        reader, writer = await open_verified_tls(
            hostname, port, connect_ip=connect_ip, timeout=timeout, ssl_context=ssl_context
        )
        try:
            cfg = await authorize_tls_session(reader, writer, username, token, attempts=auth_attempts)
            return cls(
                reader, writer, cfg, keepalive_interval=keepalive_interval, dead_peer_timeout=dead_peer_timeout
            )
        except BaseException:
            await _close_writer(writer)
            raise

    @classmethod
    async def probe(
        cls,
        hostname: str,
        port: int,
        username: str,
        token: str,
        *,
        connect_ip: str | None = None,
        keepalive_timeout: float = 3.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> tuple[SessionConfig, bool]:
        """Verify TLS auth + keepalive reply without creating any interface (cross-platform)."""
        tunnel = await cls.connect(
            hostname, port, username, token, connect_ip=connect_ip, ssl_context=ssl_context
        )
        try:
            acked = False
            if keepalive_timeout > 0:
                tunnel.writer.write(KEEPALIVE_REQUEST)
                await tunnel.writer.drain()
                with suppress(TimeoutError, EOFError, OSError):
                    async with asyncio.timeout(keepalive_timeout):
                        while (frame := await read_frame_async(tunnel.reader)) is not None:
                            if frame.frame_type == FRAME_TYPE_KEEPALIVE_REPLY:
                                acked = True
                                break
            return tunnel.config, acked
        finally:
            await tunnel.close()

    def send_ipv4(self, packet: bytes) -> None:
        try:
            self._tx_queue.put_nowait(encode_ipv4_frame(packet))
        except (ProtocolError, asyncio.QueueFull) as exc:
            logger.debug("Dropped outbound IPv4 packet: %s", exc)

    async def send_ipv4_async(self, packet: bytes) -> None:
        try:
            frame = encode_ipv4_frame(packet)
        except ProtocolError as exc:
            logger.debug("Dropped malformed outbound IPv4 packet: %s", exc)
            return
        await self._tx_queue.put(frame)

    async def run(
        self,
        on_ipv4: Callable[[bytes], None | Awaitable[None]],
        *,
        stop_event: asyncio.Event | None = None,
        extra_coros: Sequence[Awaitable[None]] = (),
    ) -> None:
        """Run TX, RX, keepalive watchdog, and optional extra coroutines until first finishes."""
        loop = asyncio.get_running_loop()
        last_rx = loop.time()

        async def tx_loop() -> None:
            while True:
                self.writer.write(await self._tx_queue.get())
                await self.writer.drain()

        async def rx_loop() -> None:
            nonlocal last_rx
            while (frame := await read_frame_async(self.reader)) is not None:
                last_rx = loop.time()
                if frame.frame_type == FRAME_TYPE_IPV4:
                    res = on_ipv4(frame.payload)
                    if inspect.isawaitable(res):
                        await res
                elif frame.frame_type not in (FRAME_TYPE_KEEPALIVE_REPLY, FRAME_TYPE_IPV6):
                    logger.debug("Ignoring unknown frame type 0x%02x", frame.frame_type)

        async def keepalive_loop() -> None:
            while True:
                await asyncio.sleep(self.keepalive_interval)
                idle = loop.time() - last_rx
                if self.dead_peer_timeout > 0 and idle > self.dead_peer_timeout:
                    raise TunnelTimeoutError(f"No gateway frame for {idle:.1f}s (timeout={self.dead_peer_timeout:.1f}s)")
                with suppress(asyncio.QueueFull):
                    self._tx_queue.put_nowait(KEEPALIVE_REQUEST)

        tasks = [
            asyncio.create_task(tx_loop()),
            asyncio.create_task(rx_loop()),
            asyncio.create_task(keepalive_loop()),
            *(asyncio.create_task(c) for c in extra_coros),
        ]
        if stop_event is not None:
            tasks.append(asyncio.create_task(stop_event.wait()))

        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                t.result()
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def close(self) -> None:
        await _close_writer(self.writer)


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), timeout=3.0)
