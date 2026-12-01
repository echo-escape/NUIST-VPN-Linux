"""Linux TUN adapter on top of `EnlinkTunnel` with high-priority policy routing."""

from __future__ import annotations

import asyncio
import logging
import os
import ssl
import struct
import sys
from collections.abc import Awaitable, Callable, Sequence
from contextlib import contextmanager, suppress
from ipaddress import IPv4Address, IPv4Network
from typing import Iterator

from nuist_vpn.tunnel import EnlinkTunnel, SessionConfig

logger = logging.getLogger(__name__)

_TUNSETIFF = 0x400454CA
_TUN_FLAGS = 0x0001 | 0x1000 | 0x8000  # IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL
_IFREQ = struct.Struct("16sH22x")

DEFAULT_MTU = 1400
DEFAULT_POLICY_TABLE = 51822
DEFAULT_POLICY_PRIORITY = 100


def normalize_targets(raw_targets: Sequence[str | IPv4Address | IPv4Network]) -> tuple[IPv4Network, ...]:
    if not raw_targets:
        raise ValueError("At least one IPv4 target address or CIDR is required")
    seen: dict[IPv4Network, None] = {}
    for item in raw_targets:
        net = item if isinstance(item, IPv4Network) else (
            IPv4Network((item, 32)) if isinstance(item, IPv4Address) else IPv4Network(str(item).strip(), strict=False)
        )
        seen[net] = None
    return tuple(seen)


async def run_tun_on_tunnel(
    tunnel: EnlinkTunnel,
    targets: tuple[IPv4Network, ...],
    *,
    mtu: int = DEFAULT_MTU,
    interface_template: str = "nuist%d",
    policy_route: bool = True,
    policy_table: int = DEFAULT_POLICY_TABLE,
    policy_priority: int = DEFAULT_POLICY_PRIORITY,
    on_ready: Callable[[SessionConfig, str], Awaitable[None]] | None = None,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Attach a temporary Linux TUN device to an authenticated `EnlinkTunnel`."""
    if sys.platform != "linux":
        raise OSError("Linux TUN forwarding requires running on Linux")

    tls = tunnel.writer.get_extra_info("ssl_object")
    if tls is None or tls.context.verify_mode != ssl.CERT_REQUIRED or not tls.context.check_hostname:
        raise ValueError("Enlink tunnel stream must use verified TLS")

    assigned = tunnel.config.ipv4
    peer_ip = tunnel.peer_ip
    for net in targets:
        if peer_ip is not None and peer_ip in net:
            raise ValueError(f"Target route {net} includes gateway IP {peer_ip} (routing loop)")
        if assigned in net:
            raise ValueError(f"Target route {net} contains assigned TUN address {assigned}")

    matchers = tuple((int(n.network_address), int(n.netmask)) for n in targets)
    assigned_bytes = assigned.packed

    def in_targets(ip_bytes: bytes) -> bool:
        ip_int = int.from_bytes(ip_bytes, "big")
        return any((ip_int & mask) == net_i for net_i, mask in matchers)

    with _open_tun(interface_template) as (fd, iface):
        rules = await _configure_interface(
            iface, assigned, targets, mtu, policy_route=policy_route, table=policy_table, pref=policy_priority
        )
        try:
            if on_ready is not None:
                await on_ready(tunnel.config, iface)

            async def tun_to_tunnel() -> None:
                while pkt := await _read_fd(fd):
                    if len(pkt) >= 20 and (pkt[0] >> 4) == 4 and pkt[12:16] == assigned_bytes and in_targets(pkt[16:20]):
                        await tunnel.send_ipv4_async(pkt)

            async def tunnel_to_tun(pkt: bytes) -> None:
                if pkt[16:20] == assigned_bytes and in_targets(pkt[12:16]):
                    await _write_fd(fd, pkt)

            await tunnel.run(tunnel_to_tun, stop_event=stop_event, extra_coros=(tun_to_tunnel(),))
        finally:
            await _cleanup_policy_rules(rules)


async def _configure_interface(
    iface: str,
    assigned: IPv4Address,
    targets: tuple[IPv4Network, ...],
    mtu: int,
    *,
    policy_route: bool,
    table: int,
    pref: int,
) -> list[tuple[str, ...]]:
    await _run_ip(("ip", "-4", "address", "add", f"{assigned}/32", "dev", iface))
    await _run_ip(("ip", "link", "set", "dev", iface, "mtu", str(mtu), "up"))
    for net in targets:
        await _run_ip(("ip", "-4", "route", "replace", str(net), "dev", iface, "src", str(assigned)))

    rules: list[tuple[str, ...]] = []
    if not policy_route:
        return rules
    try:
        for net in targets:
            await _run_ip(("ip", "-4", "route", "replace", str(net), "dev", iface, "src", str(assigned), "table", str(table)))
            spec = ("to", str(net), "lookup", str(table), "pref", str(pref))
            await _run_ip(("ip", "-4", "rule", "add", *spec))
            rules.append(spec)
    except (OSError, TimeoutError) as exc:
        logger.warning("Policy routing setup failed (%s); falling back to main table.", exc)
        await _cleanup_policy_rules(rules)
        rules.clear()
    return rules


async def _cleanup_policy_rules(rules: list[tuple[str, ...]]) -> None:
    for spec in reversed(rules):
        with suppress(OSError, TimeoutError):
            await _run_ip(("ip", "-4", "rule", "del", *spec))


async def _run_ip(cmd: tuple[str, ...]) -> None:
    proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        async with asyncio.timeout(5.0):
            _, stderr = await proc.communicate()
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"Command timed out: {' '.join(cmd)}")
    if proc.returncode != 0:
        raise OSError(f"Command failed ({proc.returncode}): {' '.join(cmd)}: {stderr.decode(errors='replace').strip()}")


@contextmanager
def _open_tun(template: str = "nuist%d") -> Iterator[tuple[int, str]]:
    import fcntl

    try:
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    except PermissionError as exc:
        raise PermissionError("Cannot open /dev/net/tun: run with sudo or grant CAP_NET_ADMIN") from exc
    try:
        raw = template.encode("ascii")
        if len(raw) > 15:
            raise ValueError("Interface template must be <= 15 ASCII bytes")
        req = bytearray(_IFREQ.pack(raw, _TUN_FLAGS))
        fcntl.ioctl(fd, _TUNSETIFF, req)
        yield fd, bytes(req[:16]).split(b"\0", 1)[0].decode("ascii")
    finally:
        os.close(fd)


async def _wait_fd(fd: int, *, writable: bool) -> None:
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    add, rem = (loop.add_writer, loop.remove_writer) if writable else (loop.add_reader, loop.remove_reader)
    add(fd, lambda: fut.done() or fut.set_result(None))
    try:
        await fut
    finally:
        rem(fd)


async def _read_fd(fd: int) -> bytes:
    while True:
        try:
            return os.read(fd, 65_535)
        except BlockingIOError:
            await _wait_fd(fd, writable=False)


async def _write_fd(fd: int, packet: bytes) -> None:
    while True:
        try:
            if os.write(fd, packet) != len(packet):
                raise OSError("Incomplete write to TUN device")
            return
        except BlockingIOError:
            await _wait_fd(fd, writable=True)
