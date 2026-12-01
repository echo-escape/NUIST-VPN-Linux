"""Local TCP port forwarder (-L) and RFC 1928 SOCKS5 proxy (-D) over `UserspaceNetStack`."""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address

from nuist_vpn.netstack import TcpStream, UserspaceNetStack

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ForwardSpec:
    bind_host: str
    bind_port: int
    remote_host: str
    remote_port: int


def parse_forward_spec(spec: str) -> ForwardSpec:
    parts = spec.strip().split(":")
    if len(parts) == 3:
        bh, bp_s, rh, rp_s = "127.0.0.1", *parts
    elif len(parts) == 4:
        bh, bp_s, rh, rp_s = parts[0] or "127.0.0.1", parts[1], parts[2], parts[3]
    else:
        raise ValueError(f"Invalid forward spec {spec!r}; use [bind_host:]bind_port:remote_host:remote_port")
    if not (bp_s.isdigit() and rp_s.isdigit() and 1 <= int(bp_s) <= 65535 and 1 <= int(rp_s) <= 65535 and rh):
        raise ValueError(f"Invalid host or port in forward spec {spec!r}")
    return ForwardSpec(bh, int(bp_s), rh, int(rp_s))


def parse_bind_address(spec: str) -> tuple[str, int]:
    host, port_s = (spec.strip().rsplit(":", 1) if ":" in spec else ("127.0.0.1", spec.strip()))
    if not (port_s.isdigit() and 1 <= int(port_s) <= 65535):
        raise ValueError(f"Invalid bind address {spec!r}")
    return host or "127.0.0.1", int(port_s)


async def resolve_target_ipv4(host: str, stack: UserspaceNetStack, campus_dns: IPv4Address | None) -> IPv4Address:
    try:
        return IPv4Address(host)
    except ValueError:
        pass
    if campus_dns is not None:
        with suppress(OSError):
            return await stack.resolve_a(host, campus_dns)
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"Cannot resolve IPv4 for {host}")
    return IPv4Address(infos[0][4][0])


async def pipe_tcp_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, remote: TcpStream) -> None:
    async def tx() -> None:
        try:
            while data := await reader.read(16_384):
                remote.write(data)
                await remote.drain()
            remote.write_eof()
        except (ConnectionError, OSError):
            remote.abort()

    async def rx() -> None:
        try:
            while data := await remote.read(16_384):
                writer.write(data)
                await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
        except (ConnectionError, OSError):
            pass

    tasks = (asyncio.create_task(tx()), asyncio.create_task(rx()))
    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        remote.close()
        writer.close()
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)


async def start_tcp_forwarder(
    spec: ForwardSpec,
    get_stack: Callable[[], UserspaceNetStack | None],
    campus_dns: IPv4Address | None = None,
) -> asyncio.Server:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        stack = get_stack()
        if stack is None:
            return writer.close()
        try:
            dst = await resolve_target_ipv4(spec.remote_host, stack, campus_dns)
            remote = await stack.open_tcp(dst, spec.remote_port)
        except Exception as exc:
            logger.warning("Forward -> %s:%d failed: %s", spec.remote_host, spec.remote_port, exc)
            return writer.close()
        await pipe_tcp_stream(reader, writer, remote)

    return await asyncio.start_server(handle, spec.bind_host, spec.bind_port)


async def start_socks5_server(
    bind_host: str,
    bind_port: int,
    get_stack: Callable[[], UserspaceNetStack | None],
    campus_dns: IPv4Address | None = None,
) -> asyncio.Server:
    async def fail(writer: asyncio.StreamWriter, reply_code: int) -> None:
        writer.write(bytes((5, reply_code, 0, 1, 0, 0, 0, 0, 0, 0)))
        await writer.drain()
        writer.close()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ver, n = await reader.readexactly(2)
            if ver != 5 or 0 not in await reader.readexactly(n):
                writer.write(b"\x05\xff")
                return writer.close()
            writer.write(b"\x05\x00")
            await writer.drain()

            ver, cmd, _, atyp = await reader.readexactly(4)
            if ver != 5 or cmd != 1:
                return await fail(writer, 7)
            if atyp == 1:
                host = str(IPv4Address(await reader.readexactly(4)))
            elif atyp == 3:
                ln = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(ln)).decode("utf-8")
            else:
                return await fail(writer, 8)
            dport = struct.unpack("!H", await reader.readexactly(2))[0]

            stack = get_stack()
            if stack is None:
                return await fail(writer, 3)
            try:
                dst = await resolve_target_ipv4(host, stack, campus_dns)
                remote = await stack.open_tcp(dst, dport)
            except Exception as exc:
                logger.warning("SOCKS5 CONNECT %s:%d failed: %s", host, dport, exc)
                return await fail(writer, 4)

            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await pipe_tcp_stream(reader, writer, remote)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, UnicodeDecodeError):
            writer.close()

    return await asyncio.start_server(handle, bind_host, bind_port)
