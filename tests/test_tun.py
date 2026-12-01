import asyncio
import ssl
import struct
import unittest
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
from unittest.mock import AsyncMock, Mock, patch

from nuist_vpn.protocol import (
    KEEPALIVE_REQUEST,
    SessionConfig,
    TunnelAuthError,
    encode_auth_request,
    encode_ipv4_frame,
)
from nuist_vpn.tun import (
    TunnelTimeoutError,
    _relay,
    authorize_tls_session,
    normalize_targets,
    probe_tls_handshake,
    run_linux_tunnel,
)

_CLIENT = IPv4Address("192.0.2.1")
_TARGET = IPv4Address("198.51.100.2")
_TARGET_NET_HOST = IPv4Address("198.51.100.9")
_OTHER = IPv4Address("203.0.113.99")
_PACKET_HEADER = bytes.fromhex("450000140000000040060000")
_KEEPALIVE_REPLY = bytes.fromhex("0102000800000000")


def _ipv4(src: IPv4Address, dst: IPv4Address) -> bytes:
    return _PACKET_HEADER + src.packed + dst.packed


def _gw_ipv4_frame(packet: bytes) -> bytes:
    return bytes.fromhex("0104001c00000000") + packet


def _session_reply(ip: IPv4Address, *, accepted: bool = True, code: bytes = b"\x00\x00") -> bytes:
    payload = b"\x0b\x00\x04" + ip.packed + b"\xff"
    return struct.pack("!BBH4sBB2s", 1, 2, 12 + len(payload), b"\x00" * 4, int(accepted), 0, code) + payload


class TunTests(unittest.IsolatedAsyncioTestCase):
    def test_normalize_targets_handles_hosts_and_cidrs(self) -> None:
        nets = normalize_targets(["10.255.252.52", "10.255.252.52/32", "10.255.0.5/24"])
        self.assertEqual(nets, (IPv4Network("10.255.252.52/32"), IPv4Network("10.255.0.0/24")))

    async def test_authorize_tls_session_retries_then_succeeds(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock())
        reader.feed_data(_session_reply(_CLIENT, accepted=False, code=b"\x80\x0b"))
        reader.feed_data(_session_reply(_CLIENT, accepted=True))
        reader.feed_eof()

        cfg = await authorize_tls_session(reader, writer, "alice", "tok", attempts=2, retry_delay=0.0)
        self.assertEqual(cfg.ipv4, _CLIENT)
        self.assertEqual(writer.write.call_count, 2)
        writer.write.assert_called_with(encode_auth_request("alice", "tok"))

    async def test_authorize_tls_session_raises_after_exhausting_attempts(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock())
        reader.feed_data(_session_reply(_CLIENT, accepted=False, code=b"\x80\x00"))
        reader.feed_eof()

        with self.assertRaises(TunnelAuthError) as ctx:
            await authorize_tls_session(reader, writer, "alice", "tok", attempts=1)
        self.assertEqual(ctx.exception.code, "8000")

    async def test_probe_tls_handshake_returns_config_and_keepalive_ack(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
        reader.feed_data(_session_reply(_CLIENT, accepted=True) + _KEEPALIVE_REPLY)
        reader.feed_eof()

        with patch(
            "nuist_vpn.tun.open_verified_tls",
            new=AsyncMock(return_value=(reader, writer)),
        ) as dial:
            cfg, acked = await probe_tls_handshake(
                "client.vpn.nuist.edu.cn",
                443,
                "alice",
                "tok-1",
                connect_ip="202.195.225.220",
            )

        dial.assert_awaited_once()
        self.assertEqual(cfg.ipv4, _CLIENT)
        self.assertTrue(acked)
        self.assertEqual(writer.write.call_args_list[0].args[0], encode_auth_request("alice", "tok-1"))
        self.assertEqual(writer.write.call_args_list[1].args[0], KEEPALIVE_REQUEST)
        writer.close.assert_called_once_with()
        writer.wait_closed.assert_awaited_once_with()

    async def test_relays_cidr_targets_and_ignores_ipv6_and_other_hosts(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock())
        sent = asyncio.Event()
        targets = normalize_targets(["198.51.100.0/24"])
        outbound = iter(
            (
                _ipv4(_CLIENT, _OTHER),
                _ipv4(_CLIENT, _TARGET),
                _ipv4(_CLIENT, _TARGET_NET_HOST),
            )
        )

        async def fake_read(_fd: int) -> bytes:
            pkt = next(outbound, None)
            if pkt is not None:
                return pkt
            sent.set()
            await asyncio.Future()

        async def mock_gateway() -> None:
            await sent.wait()
            reader.feed_data(_KEEPALIVE_REPLY)
            # IPv6 frame must be ignored without crashing the tunnel
            reader.feed_data(bytes.fromhex("0108000c00000000") + b"\x60\x00\x00\x00")
            # Unrelated IPv4 host must be dropped
            reader.feed_data(_gw_ipv4_frame(_ipv4(_OTHER, _CLIENT)))
            # Valid reply split across reads
            reply = _gw_ipv4_frame(_ipv4(_TARGET_NET_HOST, _CLIENT))
            reader.feed_data(reply[:5])
            await asyncio.sleep(0)
            reader.feed_data(reply[5:])
            reader.feed_eof()

        with patch("nuist_vpn.tun._read_packet", fake_read), patch(
            "nuist_vpn.tun._write_packet", new_callable=AsyncMock
        ) as write_packet:
            await asyncio.wait_for(
                asyncio.gather(
                    _relay(
                        42,
                        reader,
                        writer,
                        _CLIENT,
                        targets,
                        keepalive_interval=60.0,
                        dead_peer_timeout=60.0,
                    ),
                    mock_gateway(),
                ),
                timeout=2.0,
            )

        self.assertEqual(writer.write.call_count, 2)
        self.assertEqual(writer.write.call_args_list[0].args[0], encode_ipv4_frame(_ipv4(_CLIENT, _TARGET)))
        self.assertEqual(
            writer.write.call_args_list[1].args[0], encode_ipv4_frame(_ipv4(_CLIENT, _TARGET_NET_HOST))
        )
        write_packet.assert_awaited_once_with(42, _ipv4(_TARGET_NET_HOST, _CLIENT))

    async def test_dead_peer_watchdog_triggers_timeout(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock())

        async def block_read(_fd: int) -> bytes:
            await asyncio.Future()

        with patch("nuist_vpn.tun._read_packet", block_read):
            with self.assertRaises(TunnelTimeoutError):
                await asyncio.wait_for(
                    _relay(
                        42,
                        reader,
                        writer,
                        _CLIENT,
                        normalize_targets([_TARGET]),
                        keepalive_interval=0.02,
                        dead_peer_timeout=0.15,
                    ),
                    timeout=2.0,
                )
        # At least one keepalive was sent before timeout
        writer.write.assert_any_call(KEEPALIVE_REQUEST)

    async def test_stop_event_exits_relay_cleanly(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock())
        stop = asyncio.Event()

        async def block_read(_fd: int) -> bytes:
            await asyncio.Future()

        async def trigger_stop() -> None:
            await asyncio.sleep(0.02)
            stop.set()

        with patch("nuist_vpn.tun._read_packet", block_read):
            await asyncio.wait_for(
                asyncio.gather(
                    _relay(
                        42,
                        reader,
                        writer,
                        _CLIENT,
                        normalize_targets([_TARGET]),
                        keepalive_interval=60.0,
                        dead_peer_timeout=60.0,
                        stop_event=stop,
                    ),
                    trigger_stop(),
                ),
                timeout=1.0,
            )

    async def test_run_linux_tunnel_rejects_gateway_routing_loop(self) -> None:
        writer = Mock()
        writer.get_extra_info.side_effect = {
            "ssl_object": Mock(context=ssl.create_default_context()),
            "peername": ("198.51.100.2", 443),
        }.get

        with patch("nuist_vpn.tun.sys.platform", "linux"), patch("nuist_vpn.tun._open_tun") as dev:
            with self.assertRaisesRegex(ValueError, "routing loop"):
                await run_linux_tunnel(
                    asyncio.StreamReader(),
                    writer,
                    SessionConfig(ipv4=_CLIENT),
                    normalize_targets(["198.51.100.0/24"]),
                )
        dev.assert_not_called()

    async def test_run_linux_tunnel_installs_multiple_routes_and_releases_device(self) -> None:
        writer = Mock()
        writer.get_extra_info.side_effect = {
            "ssl_object": Mock(context=ssl.create_default_context()),
            "peername": ("203.0.113.4", 443),
        }.get
        released = False

        @contextmanager
        def fake_tun(_template: str = "nuist%d"):
            nonlocal released
            try:
                yield 42, "nuist0"
            finally:
                released = True

        run_cmds: list[tuple[str, ...]] = []

        async def fake_ip(cmd: tuple[str, ...]) -> None:
            run_cmds.append(cmd)

        ready_cb = AsyncMock()
        targets = normalize_targets(["198.51.100.2", "10.255.0.0/16"])

        with patch("nuist_vpn.tun.sys.platform", "linux"), patch(
            "nuist_vpn.tun._open_tun", fake_tun
        ), patch("nuist_vpn.tun._run_ip_command", side_effect=fake_ip), patch(
            "nuist_vpn.tun._relay", new=AsyncMock(side_effect=EOFError("closed"))
        ):
            with self.assertRaisesRegex(EOFError, "closed"):
                await run_linux_tunnel(
                    asyncio.StreamReader(),
                    writer,
                    SessionConfig(ipv4=_CLIENT),
                    targets,
                    on_session_ready=ready_cb,
                )

        self.assertTrue(released)
        ready_cb.assert_awaited_once_with(SessionConfig(ipv4=_CLIENT), "nuist0")
        self.assertEqual(
            run_cmds,
            [
                ("ip", "-4", "address", "add", "192.0.2.1/32", "dev", "nuist0"),
                ("ip", "link", "set", "dev", "nuist0", "mtu", "1400", "up"),
                ("ip", "-4", "route", "replace", "198.51.100.2/32", "dev", "nuist0", "src", "192.0.2.1"),
                ("ip", "-4", "route", "replace", "10.255.0.0/16", "dev", "nuist0", "src", "192.0.2.1"),
                (
                    "ip",
                    "-4",
                    "route",
                    "replace",
                    "198.51.100.2/32",
                    "dev",
                    "nuist0",
                    "src",
                    "192.0.2.1",
                    "table",
                    "51822",
                ),
                ("ip", "-4", "rule", "add", "to", "198.51.100.2/32", "lookup", "51822", "pref", "100"),
                (
                    "ip",
                    "-4",
                    "route",
                    "replace",
                    "10.255.0.0/16",
                    "dev",
                    "nuist0",
                    "src",
                    "192.0.2.1",
                    "table",
                    "51822",
                ),
                ("ip", "-4", "rule", "add", "to", "10.255.0.0/16", "lookup", "51822", "pref", "100"),
                ("ip", "-4", "rule", "del", "to", "10.255.0.0/16", "lookup", "51822", "pref", "100"),
                ("ip", "-4", "rule", "del", "to", "198.51.100.2/32", "lookup", "51822", "pref", "100"),
            ],
        )

    async def test_run_linux_tunnel_can_disable_policy_routing(self) -> None:
        writer = Mock()
        writer.get_extra_info.side_effect = {
            "ssl_object": Mock(context=ssl.create_default_context()),
            "peername": ("203.0.113.4", 443),
        }.get

        @contextmanager
        def fake_tun(_template: str = "nuist%d"):
            yield 42, "nuist0"

        run_cmds: list[tuple[str, ...]] = []

        async def fake_ip(cmd: tuple[str, ...]) -> None:
            run_cmds.append(cmd)

        with patch("nuist_vpn.tun.sys.platform", "linux"), patch(
            "nuist_vpn.tun._open_tun", fake_tun
        ), patch("nuist_vpn.tun._run_ip_command", side_effect=fake_ip), patch(
            "nuist_vpn.tun._relay", new=AsyncMock(return_value=None)
        ):
            await run_linux_tunnel(
                asyncio.StreamReader(),
                writer,
                SessionConfig(ipv4=_CLIENT),
                normalize_targets(["198.51.100.2"]),
                policy_route=False,
            )

        self.assertEqual(
            run_cmds,
            [
                ("ip", "-4", "address", "add", "192.0.2.1/32", "dev", "nuist0"),
                ("ip", "link", "set", "dev", "nuist0", "mtu", "1400", "up"),
                ("ip", "-4", "route", "replace", "198.51.100.2/32", "dev", "nuist0", "src", "192.0.2.1"),
            ],
        )
