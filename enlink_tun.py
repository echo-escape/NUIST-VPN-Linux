"""在 Linux 上通过已认证的 Enlink TLS 隧道转发 IPv4 流量。"""

import asyncio
import os
import ssl
import struct
import subprocess
import sys
from contextlib import contextmanager
from ipaddress import IPv4Address
from typing import Iterator

from enlink_frames import KEEPALIVE_REQUEST, encode_ipv4, read_ipv4_async


_TUNSETIFF = 0x400454CA
# 创建 TUN 接口，省略 TUN 的包信息头，并禁止附加到已有接口。
_TUN_FLAGS = 0x0001 | 0x1000 | 0x8000
_IFREQ = struct.Struct("16sH22x")
_MTU = 1400
_KEEPALIVE_INTERVAL = 3


async def run_linux_tunnel(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    assigned_address: IPv4Address,
    target_address: IPv4Address,
) -> None:
    """网关授权 TLS 会话后，只转发与指定主机相关的流量。

    调用方传入网关分配的地址，并负责关闭 TLS 数据流。
    函数退出时会关闭临时接口，Linux 会自动移除该接口的主机路由。
    """
    if sys.platform != "linux":
        raise OSError("The Enlink TUN interface requires Linux")
    if not isinstance(assigned_address, IPv4Address) or not isinstance(target_address, IPv4Address):
        raise ValueError("The assigned address and target must be IPv4 addresses")
    if assigned_address == target_address:
        raise ValueError("The target cannot be the address assigned to the TUN interface")

    tls = writer.get_extra_info("ssl_object")
    if tls is None or tls.context.verify_mode != ssl.CERT_REQUIRED or not tls.context.check_hostname:
        raise ValueError("The Enlink stream must use TLS with server verification")
    peer = writer.get_extra_info("peername")
    if peer and peer[0] == str(target_address):
        raise ValueError("The target route would intercept the gateway connection")

    with _open_tun() as (fd, interface):
        commands = (
            ("ip", "-4", "address", "add", f"{assigned_address}/32", "dev", interface),
            ("ip", "link", "set", "dev", interface, "mtu", str(_MTU), "up"),
            (
                "ip", "-4", "route", "add", f"{target_address}/32",
                "dev", interface, "src", str(assigned_address),
            ),
        )
        for command in commands:
            subprocess.run(command, check=True, timeout=5)
        await _relay(fd, reader, writer, assigned_address.packed, target_address.packed)


@contextmanager
def _open_tun() -> Iterator[tuple[int, str]]:
    import fcntl

    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        request = bytearray(_IFREQ.pack(b"nuist%d", _TUN_FLAGS))
        fcntl.ioctl(fd, _TUNSETIFF, request)
        name = bytes(request[:16]).split(b"\0", 1)[0].decode("ascii")
        yield fd, name
    finally:
        os.close(fd)


async def _relay(
    fd: int,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    assigned: bytes,
    target: bytes,
) -> None:
    tasks = (
        asyncio.create_task(_send_to_gateway(fd, writer, assigned, target)),
        asyncio.create_task(_receive_from_gateway(fd, reader, target, assigned)),
        asyncio.create_task(_send_keepalives(writer)),
    )
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _send_to_gateway(
    fd: int, writer: asyncio.StreamWriter, source: bytes, destination: bytes
) -> None:
    while packet := await _read_packet(fd):
        if packet[0] >> 4 == 4 and packet[12:20] == source + destination:
            writer.write(encode_ipv4(packet))
            await writer.drain()


async def _send_keepalives(writer: asyncio.StreamWriter) -> None:
    while True:
        await asyncio.sleep(_KEEPALIVE_INTERVAL)
        writer.write(KEEPALIVE_REQUEST)
        await writer.drain()


async def _receive_from_gateway(
    fd: int, reader: asyncio.StreamReader, source: bytes, destination: bytes
) -> None:
    while True:
        try:
            packet = await read_ipv4_async(reader)
        except asyncio.IncompleteReadError as error:
            if not error.partial:
                return
            raise EOFError("Gateway closed during the Enlink frame header") from error
        if packet is not None and packet[12:20] == source + destination:
            await _write_packet(fd, packet)


async def _read_packet(fd: int) -> bytes:
    while True:
        try:
            return os.read(fd, 65_535)
        except BlockingIOError:
            await _wait_for_device(fd, writable=False)


async def _write_packet(fd: int, packet: bytes) -> None:
    while True:
        try:
            if os.write(fd, packet) != len(packet):
                raise OSError("The TUN interface accepted an incomplete IPv4 packet")
            return
        except BlockingIOError:
            await _wait_for_device(fd, writable=True)


async def _wait_for_device(fd: int, *, writable: bool) -> None:
    loop = asyncio.get_running_loop()
    ready = loop.create_future()
    subscribe = loop.add_writer if writable else loop.add_reader
    unsubscribe = loop.remove_writer if writable else loop.remove_reader

    def signal() -> None:
        if not ready.done():
            ready.set_result(None)

    subscribe(fd, signal)
    try:
        await ready
    finally:
        unsubscribe(fd)
