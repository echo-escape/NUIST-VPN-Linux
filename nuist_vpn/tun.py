"""Linux TUN interface and resilient Enlink TLS tunnel data plane."""

from __future__ import annotations

import asyncio
import logging
import os
import ssl
import struct
import sys
from collections.abc import Awaitable, Callable, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Iterator

from nuist_vpn.protocol import (
    FRAME_TYPE_IPV4,
    FRAME_TYPE_IPV6,
    FRAME_TYPE_KEEPALIVE_REPLY,
    KEEPALIVE_REQUEST,
    ProtocolError,
    SessionConfig,
    TunnelAuthError,
    encode_auth_request,
    encode_ipv4_frame,
    read_frame_async,
    read_session_reply,
)

logger = logging.getLogger(__name__)

_TUNSETIFF = 0x400454CA
# IFF_TUN (0x0001) | IFF_NO_PI (0x1000) | IFF_TUN_EXCL (0x8000)
_TUN_FLAGS = 0x0001 | 0x1000 | 0x8000
_IFREQ = struct.Struct("16sH22x")

DEFAULT_MTU = 1400
DEFAULT_KEEPALIVE_INTERVAL = 3.0
DEFAULT_DEAD_PEER_TIMEOUT = 15.0
DEFAULT_CONNECT_TIMEOUT = 15.0
DEFAULT_AUTH_ATTEMPTS = 5
DEFAULT_POLICY_TABLE = 51822
DEFAULT_POLICY_PRIORITY = 100


class TunnelTimeoutError(TimeoutError):
    """Raised when the gateway stops responding to keepalives/data within the watchdog window."""


@dataclass(frozen=True, slots=True)
class TunnelOptions:
    """Configuration for establishing and maintaining a Linux Enlink TUN tunnel."""

    gateway_hostname: str
    gateway_port: int
    targets: tuple[IPv4Network, ...]
    connect_ip: str | None = None
    mtu: int = DEFAULT_MTU
    keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL
    dead_peer_timeout: float = DEFAULT_DEAD_PEER_TIMEOUT
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    auth_attempts: int = DEFAULT_AUTH_ATTEMPTS
    interface_template: str = "nuist%d"
    policy_route: bool = True
    policy_table: int = DEFAULT_POLICY_TABLE
    policy_priority: int = DEFAULT_POLICY_PRIORITY


def normalize_targets(raw_targets: Sequence[str | IPv4Address | IPv4Network]) -> tuple[IPv4Network, ...]:
    """Normalize IPv4 addresses or CIDR strings into deduplicated `IPv4Network` objects."""
    if not raw_targets:
        raise ValueError("At least one IPv4 target address or CIDR is required")
    result: list[IPv4Network] = []
    seen: set[IPv4Network] = set()
    for item in raw_targets:
        if isinstance(item, IPv4Network):
            net = item
        elif isinstance(item, IPv4Address):
            net = IPv4Network((item, 32))
        else:
            net = IPv4Network(str(item).strip(), strict=False)
        if net not in seen:
            seen.add(net)
            result.append(net)
    return tuple(result)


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
    """Send Enlink TLS auth request and parse the gateway's `SessionConfig` reply."""
    auth_packet = encode_auth_request(username, token)
    last_error: Exception | None = None

    for attempt in range(1, max(1, attempts) + 1):
        writer.write(auth_packet)
        await writer.drain()
        try:
            async with asyncio.timeout(timeout):
                return await read_session_reply(reader)
        except TunnelAuthError as exc:
            last_error = exc
            if attempt >= attempts:
                raise
            logger.debug(
                "Gateway auth attempt %d/%d rejected (%s); retrying in %.1fs",
                attempt,
                attempts,
                exc.code,
                retry_delay,
            )
            await asyncio.sleep(retry_delay)

    assert last_error is not None
    raise last_error


async def open_verified_tls(
    gateway_hostname: str,
    gateway_port: int,
    *,
    connect_ip: str | None = None,
    timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a verified TLS stream to the Enlink gateway, preserving SNI when dialing by IP."""
    tls_ctx = ssl_context or ssl.create_default_context()
    if tls_ctx.verify_mode != ssl.CERT_REQUIRED or not tls_ctx.check_hostname:
        raise ValueError("TLS context must require server certificate and hostname verification")
    dial_host = connect_ip or gateway_hostname
    async with asyncio.timeout(timeout):
        return await asyncio.open_connection(
            dial_host,
            gateway_port,
            ssl=tls_ctx,
            server_hostname=gateway_hostname,
        )


def _validate_tls_stream(writer: asyncio.StreamWriter, targets: tuple[IPv4Network, ...]) -> None:
    tls = writer.get_extra_info("ssl_object")
    if tls is None or tls.context.verify_mode != ssl.CERT_REQUIRED or not tls.context.check_hostname:
        raise ValueError("Enlink tunnel stream must use TLS with server certificate & hostname verification")
    peer = writer.get_extra_info("peername")
    if peer and peer[0]:
        try:
            peer_ip = IPv4Address(peer[0])
        except ValueError:
            peer_ip = None
        if peer_ip is not None:
            for net in targets:
                if peer_ip in net:
                    raise ValueError(
                        f"Target route {net} includes the VPN gateway IP {peer_ip}, which would cause a routing loop"
                    )


async def probe_tls_handshake(
    gateway_hostname: str,
    gateway_port: int,
    username: str,
    token: str,
    *,
    connect_ip: str | None = None,
    timeout: float = DEFAULT_CONNECT_TIMEOUT,
    auth_attempts: int = DEFAULT_AUTH_ATTEMPTS,
    keepalive_timeout: float = 3.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[SessionConfig, bool]:
    """Verify TLS tunnel auth and keepalive echo without creating a TUN interface.

    Works on Windows, macOS, and Linux. Returns `(session_config, keepalive_acked)`.
    """
    reader, writer = await open_verified_tls(
        gateway_hostname,
        gateway_port,
        connect_ip=connect_ip,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    try:
        session_cfg = await authorize_tls_session(
            reader,
            writer,
            username,
            token,
            attempts=auth_attempts,
        )
        keepalive_acked = False
        if keepalive_timeout > 0:
            writer.write(KEEPALIVE_REQUEST)
            await writer.drain()
            with suppress(TimeoutError, EOFError, OSError):
                async with asyncio.timeout(keepalive_timeout):
                    while True:
                        frame = await read_frame_async(reader)
                        if frame is None:
                            break
                        if frame.frame_type == FRAME_TYPE_KEEPALIVE_REPLY:
                            keepalive_acked = True
                            break
        return session_cfg, keepalive_acked
    finally:
        writer.close()
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=5.0)


async def connect_and_run_tunnel(
    options: TunnelOptions,
    username: str,
    token: str,
    *,
    on_session_ready: Callable[[SessionConfig, str], Awaitable[None]] | None = None,
    stop_event: asyncio.Event | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> None:
    """Dial TLS, authenticate with the gateway, create the Linux TUN interface, and relay traffic."""
    if sys.platform != "linux":
        raise OSError("Linux TUN forwarding requires running on Linux (e.g. Arch Linux)")

    reader, writer = await open_verified_tls(
        options.gateway_hostname,
        options.gateway_port,
        connect_ip=options.connect_ip,
        timeout=options.connect_timeout,
        ssl_context=ssl_context,
    )
    try:
        session_cfg = await authorize_tls_session(
            reader,
            writer,
            username,
            token,
            attempts=options.auth_attempts,
        )
        await run_linux_tunnel(
            reader,
            writer,
            session_cfg,
            options.targets,
            mtu=options.mtu,
            keepalive_interval=options.keepalive_interval,
            dead_peer_timeout=options.dead_peer_timeout,
            interface_template=options.interface_template,
            policy_route=options.policy_route,
            policy_table=options.policy_table,
            policy_priority=options.policy_priority,
            on_session_ready=on_session_ready,
            stop_event=stop_event,
        )
    finally:
        writer.close()
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=5.0)


async def run_linux_tunnel(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    session_cfg: SessionConfig,
    targets: tuple[IPv4Network, ...],
    *,
    mtu: int = DEFAULT_MTU,
    keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL,
    dead_peer_timeout: float = DEFAULT_DEAD_PEER_TIMEOUT,
    interface_template: str = "nuist%d",
    policy_route: bool = True,
    policy_table: int = DEFAULT_POLICY_TABLE,
    policy_priority: int = DEFAULT_POLICY_PRIORITY,
    on_session_ready: Callable[[SessionConfig, str], Awaitable[None]] | None = None,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Create a temporary Linux TUN device, install target routes, and relay Enlink frames."""
    if sys.platform != "linux":
        raise OSError("Linux TUN forwarding requires running on Linux")

    _validate_tls_stream(writer, targets)
    assigned = session_cfg.ipv4
    for net in targets:
        if assigned in net:
            raise ValueError(f"Target route {net} contains the assigned TUN address {assigned}")

    with _open_tun(interface_template) as (fd, interface):
        installed_rules = await _configure_interface(
            interface,
            assigned,
            targets,
            mtu,
            policy_route=policy_route,
            policy_table=policy_table,
            policy_priority=policy_priority,
        )
        try:
            logger.info(
                "TUN interface %s is up (ip=%s, mtu=%d, routes=%s, policy_rules=%d)",
                interface,
                assigned,
                mtu,
                ", ".join(str(n) for n in targets),
                len(installed_rules),
            )
            if on_session_ready is not None:
                await on_session_ready(session_cfg, interface)
            await _relay(
                fd,
                reader,
                writer,
                assigned,
                targets,
                keepalive_interval=keepalive_interval,
                dead_peer_timeout=dead_peer_timeout,
                stop_event=stop_event,
            )
        finally:
            await _cleanup_policy_rules(installed_rules)


async def _configure_interface(
    interface: str,
    assigned: IPv4Address,
    targets: tuple[IPv4Network, ...],
    mtu: int,
    *,
    policy_route: bool = True,
    policy_table: int = DEFAULT_POLICY_TABLE,
    policy_priority: int = DEFAULT_POLICY_PRIORITY,
) -> list[tuple[str, ...]]:
    commands: list[tuple[str, ...]] = [
        ("ip", "-4", "address", "add", f"{assigned}/32", "dev", interface),
        ("ip", "link", "set", "dev", interface, "mtu", str(mtu), "up"),
    ]
    for net in targets:
        commands.append(
            ("ip", "-4", "route", "replace", str(net), "dev", interface, "src", str(assigned))
        )
    for cmd in commands:
        await _run_ip_command(cmd)

    installed_rules: list[tuple[str, ...]] = []
    if not policy_route:
        return installed_rules

    # High-priority policy rules ensure target traffic enters `nuist0` even when
    # FlClash / mihomo / sing-box TUN installs its own ip-rule table.
    table_str = str(policy_table)
    pref_str = str(policy_priority)
    try:
        for net in targets:
            await _run_ip_command(
                (
                    "ip",
                    "-4",
                    "route",
                    "replace",
                    str(net),
                    "dev",
                    interface,
                    "src",
                    str(assigned),
                    "table",
                    table_str,
                )
            )
            rule_spec = ("to", str(net), "lookup", table_str, "pref", pref_str)
            await _run_ip_command(("ip", "-4", "rule", "add", *rule_spec))
            installed_rules.append(rule_spec)
    except (OSError, TimeoutError) as exc:
        logger.warning(
            "Policy routing setup failed (%s); falling back to main table routes.",
            exc,
        )
        await _cleanup_policy_rules(installed_rules)
        installed_rules.clear()

    return installed_rules


async def _cleanup_policy_rules(installed_rules: list[tuple[str, ...]]) -> None:
    for rule_spec in reversed(installed_rules):
        with suppress(OSError, TimeoutError):
            await _run_ip_command(("ip", "-4", "rule", "del", *rule_spec))


async def _run_ip_command(cmd: tuple[str, ...]) -> None:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(5.0):
            _, stderr = await proc.communicate()
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"Command timed out: {' '.join(cmd)}")
    if proc.returncode != 0:
        err_text = stderr.decode("utf-8", errors="replace").strip()
        raise OSError(f"Command failed ({proc.returncode}): {' '.join(cmd)}: {err_text}")


@contextmanager
def _open_tun(interface_template: str = "nuist%d") -> Iterator[tuple[int, str]]:
    import fcntl

    try:
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    except PermissionError as exc:
        raise PermissionError(
            "Cannot open /dev/net/tun: run with sudo or grant CAP_NET_ADMIN"
        ) from exc

    try:
        name_bytes = interface_template.encode("ascii")
        if len(name_bytes) > 15:
            raise ValueError("Linux interface name template must be <= 15 ASCII bytes")
        request = bytearray(_IFREQ.pack(name_bytes, _TUN_FLAGS))
        try:
            fcntl.ioctl(fd, _TUNSETIFF, request)
        except PermissionError as exc:
            raise PermissionError(
                "TUNSETIFF denied: run with sudo or grant CAP_NET_ADMIN"
            ) from exc
        name = bytes(request[:16]).split(b"\0", 1)[0].decode("ascii")
        yield fd, name
    finally:
        os.close(fd)


def _compile_target_matchers(targets: tuple[IPv4Network, ...]) -> tuple[tuple[int, int], ...]:
    """Precompute (network_int, netmask_int) pairs for fast hot-path packet filtering."""
    return tuple((int(net.network_address), int(net.netmask)) for net in targets)


def _matches_any_target(ip_int: int, matchers: tuple[tuple[int, int], ...]) -> bool:
    for net_int, mask_int in matchers:
        if (ip_int & mask_int) == net_int:
            return True
    return False


async def _relay(
    fd: int,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    assigned: IPv4Address,
    targets: tuple[IPv4Network, ...],
    *,
    keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL,
    dead_peer_timeout: float = DEFAULT_DEAD_PEER_TIMEOUT,
    stop_event: asyncio.Event | None = None,
) -> None:
    write_lock = asyncio.Lock()
    loop = asyncio.get_running_loop()
    last_rx = [loop.time()]
    assigned_bytes = assigned.packed
    matchers = _compile_target_matchers(targets)

    tasks: list[asyncio.Task[None]] = [
        asyncio.create_task(
            _send_to_gateway(fd, writer, write_lock, assigned_bytes, matchers),
            name="enlink-tx",
        ),
        asyncio.create_task(
            _receive_from_gateway(fd, reader, assigned_bytes, matchers, last_rx),
            name="enlink-rx",
        ),
        asyncio.create_task(
            _keepalive_and_watchdog(
                writer,
                write_lock,
                last_rx,
                interval=keepalive_interval,
                dead_peer_timeout=dead_peer_timeout,
            ),
            name="enlink-keepalive",
        ),
    ]
    if stop_event is not None:
        tasks.append(asyncio.create_task(_wait_stop(stop_event), name="enlink-stop"))

    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _wait_stop(stop_event: asyncio.Event) -> None:
    await stop_event.wait()


async def _write_locked(writer: asyncio.StreamWriter, lock: asyncio.Lock, data: bytes) -> None:
    async with lock:
        writer.write(data)
        await writer.drain()


async def _send_to_gateway(
    fd: int,
    writer: asyncio.StreamWriter,
    write_lock: asyncio.Lock,
    assigned_bytes: bytes,
    target_matchers: tuple[tuple[int, int], ...],
) -> None:
    while packet := await _read_packet(fd):
        if len(packet) < 20 or (packet[0] >> 4) != 4:
            continue
        if packet[12:16] != assigned_bytes:
            continue
        dst_int = int.from_bytes(packet[16:20], "big")
        if not _matches_any_target(dst_int, target_matchers):
            continue
        try:
            frame = encode_ipv4_frame(packet)
        except ProtocolError as exc:
            logger.debug("Dropping malformed outbound IPv4 packet: %s", exc)
            continue
        await _write_locked(writer, write_lock, frame)


async def _keepalive_and_watchdog(
    writer: asyncio.StreamWriter,
    write_lock: asyncio.Lock,
    last_rx: list[float],
    *,
    interval: float,
    dead_peer_timeout: float,
) -> None:
    loop = asyncio.get_running_loop()
    while True:
        await asyncio.sleep(interval)
        idle = loop.time() - last_rx[0]
        if dead_peer_timeout > 0 and idle > dead_peer_timeout:
            raise TunnelTimeoutError(
                f"No frames or keepalive replies from gateway for {idle:.1f}s (timeout={dead_peer_timeout:.1f}s)"
            )
        await _write_locked(writer, write_lock, KEEPALIVE_REQUEST)


async def _receive_from_gateway(
    fd: int,
    reader: asyncio.StreamReader,
    assigned_bytes: bytes,
    target_matchers: tuple[tuple[int, int], ...],
    last_rx: list[float],
) -> None:
    loop = asyncio.get_running_loop()
    while True:
        frame = await read_frame_async(reader)
        if frame is None:
            return
        last_rx[0] = loop.time()

        if frame.frame_type == FRAME_TYPE_KEEPALIVE_REPLY:
            continue
        if frame.frame_type == FRAME_TYPE_IPV6:
            logger.debug("Ignoring IPv6 frame (%d bytes) in IPv4-only TUN mode", len(frame.payload))
            continue
        if frame.frame_type != FRAME_TYPE_IPV4:
            logger.debug("Ignoring unknown Enlink frame type 0x%02x (%d bytes)", frame.frame_type, len(frame.payload))
            continue

        packet = frame.payload
        if packet[16:20] != assigned_bytes:
            continue
        src_int = int.from_bytes(packet[12:16], "big")
        if _matches_any_target(src_int, target_matchers):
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
                raise OSError("TUN interface accepted an incomplete IPv4 packet")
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
