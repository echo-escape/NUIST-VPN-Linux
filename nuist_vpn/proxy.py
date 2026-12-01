"""Local TCP port forwarder and SOCKS5 proxy backed by `UserspaceTunnel`."""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address

from nuist_vpn.netstack import TcpStream, UserspaceTunnel

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ForwardSpec:
    """Local-to-remote TCP port forwarding specification (`-L`)."""

    bind_host: str
    bind_port: int
    remote_host: str
    remote_port: int


def parse_forward_spec(spec: str) -> ForwardSpec:
    """Parse `[bind_host:]bind_port:remote_host:remote_port` into a `ForwardSpec`."""
    parts = spec.strip().split(":")
    if len(parts) == 3:
        bind_host = "127.0.0.1"
        bind_port_s, remote_host, remote_port_s = parts
    elif len(parts) == 4:
        bind_host, bind_port_s, remote_host, remote_port_s = parts
        bind_host = bind_host or "127.0.0.1"
    else:
        raise ValueError(
            f"Invalid forward spec {spec!r}; expected [bind_host:]bind_port:remote_host:remote_port"
        )
    try:
        bind_port = int(bind_port_s)
        remote_port = int(remote_port_s)
    except ValueError as exc:
        raise ValueError(f"Invalid port number in forward spec {spec!r}") from exc
    if not (1 <= bind_port <= 65_535 and 1 <= remote_port <= 65_535):
        raise ValueError(f"Port out of range in forward spec {spec!r}")
    if not remote_host:
        raise ValueError(f"Missing remote host in forward spec {spec!r}")
    return ForwardSpec(
        bind_host=bind_host,
        bind_port=bind_port,
        remote_host=remote_host,
        remote_port=remote_port,
    )


def parse_bind_address(spec: str) -> tuple[str, int]:
    """Parse `[host:]port` into `(host, port)`."""
    text = spec.strip()
    if ":" in text:
        host, port_s = text.rsplit(":", 1)
        host = host or "127.0.0.1"
    else:
        host, port_s = "127.0.0.1", text
    try:
        port = int(port_s)
    except ValueError as exc:
        raise ValueError(f"Invalid bind address {spec!r}") from exc
    if not (1 <= port <= 65_535):
        raise ValueError(f"Port out of range in bind address {spec!r}")
    return host, port


async def resolve_target_ipv4(
    host: str,
    tunnel: UserspaceTunnel,
    campus_dns: IPv4Address | None,
) -> IPv4Address:
    """Resolve `host` to an IPv4Address, preferring campus internal DNS over the tunnel."""
    try:
        return IPv4Address(host)
    except ValueError:
        pass

    if campus_dns is not None:
        try:
            return await tunnel.resolve_a(host, campus_dns)
        except OSError as exc:
            logger.debug("Campus DNS %s lookup failed for %s: %s", campus_dns, host, exc)

    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"Could not resolve IPv4 address for {host}")
    return IPv4Address(infos[0][4][0])


async def pipe_tcp_stream(
    local_reader: asyncio.StreamReader,
    local_writer: asyncio.StreamWriter,
    remote: TcpStream,
) -> None:
    """Bidirectionally pipe bytes between an asyncio local socket and a userspace `TcpStream`."""

    async def local_to_remote() -> None:
        try:
            while True:
                data = await local_reader.read(16_384)
                if not data:
                    remote.write_eof()
                    return
                remote.write(data)
                await remote.drain()
        except (ConnectionError, OSError):
            remote.abort()

    async def remote_to_local() -> None:
        try:
            while True:
                data = await remote.read(16_384)
                if not data:
                    if local_writer.can_write_eof():
                        local_writer.write_eof()
                    return
                local_writer.write(data)
                await local_writer.drain()
        except (ConnectionError, OSError):
            return

    t1 = asyncio.create_task(local_to_remote())
    t2 = asyncio.create_task(remote_to_local())
    try:
        await asyncio.gather(t1, t2, return_exceptions=True)
    finally:
        for t in (t1, t2):
            if not t.done():
                t.cancel()
        remote.close()
        local_writer.close()
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(local_writer.wait_closed(), timeout=2.0)


async def start_tcp_forwarder(
    spec: ForwardSpec,
    get_tunnel: Callable[[], UserspaceTunnel | None],
    campus_dns: IPv4Address | None = None,
) -> asyncio.Server:
    """Start a local TCP listener forwarding connections to `spec.remote_host:spec.remote_port`."""

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tunnel = get_tunnel()
        if tunnel is None:
            writer.close()
            return
        peer = writer.get_extra_info("peername")
        try:
            dst_ip = await resolve_target_ipv4(spec.remote_host, tunnel, campus_dns)
            remote = await tunnel.open_tcp(dst_ip, spec.remote_port)
        except Exception as exc:
            logger.warning(
                "Forward %s -> %s:%d failed: %s",
                peer,
                spec.remote_host,
                spec.remote_port,
                exc,
            )
            writer.close()
            return
        logger.debug("Forward %s <-> %s:%d connected", peer, dst_ip, spec.remote_port)
        await pipe_tcp_stream(reader, writer, remote)

    return await asyncio.start_server(handle_client, spec.bind_host, spec.bind_port)


async def start_socks5_server(
    bind_host: str,
    bind_port: int,
    get_tunnel: Callable[[], UserspaceTunnel | None],
    campus_dns: IPv4Address | None = None,
) -> asyncio.Server:
    """Start a local RFC 1928 SOCKS5 CONNECT proxy backed by the userspace Enlink tunnel."""

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            # 1. Method negotiation
            hdr = await reader.readexactly(2)
            ver, nmethods = hdr[0], hdr[1]
            if ver != 5:
                writer.close()
                return
            methods = await reader.readexactly(nmethods)
            if 0x00 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                writer.close()
                return
            writer.write(b"\x05\x00")
            await writer.drain()

            # 2. Request header
            req = await reader.readexactly(4)
            ver, cmd, _rsv, atyp = req
            if ver != 5 or cmd != 0x01:  # Only CONNECT supported
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            if atyp == 0x01:  # IPv4
                raw_ip = await reader.readexactly(4)
                host = str(IPv4Address(raw_ip))
            elif atyp == 0x03:  # Domain name
                domain_len = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(domain_len)).decode("utf-8", errors="strict")
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            dport = struct.unpack("!H", await reader.readexactly(2))[0]

            tunnel = get_tunnel()
            if tunnel is None:
                writer.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            try:
                dst_ip = await resolve_target_ipv4(host, tunnel, campus_dns)
                remote = await tunnel.open_tcp(dst_ip, dport)
            except Exception as exc:
                logger.warning("SOCKS5 CONNECT %s:%d failed: %s", host, dport, exc)
                writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            # Success reply (bound addr 0.0.0.0:0)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            logger.debug("SOCKS5 CONNECT %s (%s):%d established", host, dst_ip, dport)
            await pipe_tcp_stream(reader, writer, remote)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, UnicodeDecodeError):
            writer.close()

    return await asyncio.start_server(handle_client, bind_host, bind_port)
