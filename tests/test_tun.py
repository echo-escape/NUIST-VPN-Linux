import asyncio
import ssl
import unittest
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
from unittest.mock import AsyncMock, Mock, patch

from nuist_vpn.tun import normalize_targets, run_tun_on_tunnel
from nuist_vpn.tunnel import EnlinkTunnel, SessionConfig, encode_ipv4_frame

_CLIENT = IPv4Address("192.0.2.1")
_TARGET = IPv4Address("198.51.100.2")
_TARGET_2 = IPv4Address("198.51.100.9")
_OTHER = IPv4Address("203.0.113.99")
_HDR = bytes.fromhex("450000140000000040060000")


def _ipv4(src: IPv4Address, dst: IPv4Address) -> bytes:
    return _HDR + src.packed + dst.packed


def _gw_frame(pkt: bytes) -> bytes:
    return bytes.fromhex("0104001c00000000") + pkt


def _verified_writer(peer_ip: str = "203.0.113.4") -> Mock:
    w = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
    w.get_extra_info.side_effect = {
        "ssl_object": Mock(context=ssl.create_default_context()),
        "peername": (peer_ip, 443),
    }.get
    return w


class TunTests(unittest.IsolatedAsyncioTestCase):
    def test_normalize_targets(self) -> None:
        self.assertEqual(
            normalize_targets(["10.255.252.52", "10.255.252.52/32", "10.255.0.5/24"]),
            (IPv4Network("10.255.252.52/32"), IPv4Network("10.255.0.0/24")),
        )

    async def test_rejects_gateway_routing_loop(self) -> None:
        tun = EnlinkTunnel(asyncio.StreamReader(), _verified_writer("198.51.100.2"), SessionConfig(ipv4=_CLIENT))
        with patch("nuist_vpn.tun.sys.platform", "linux"), patch("nuist_vpn.tun._open_tun") as dev:
            with self.assertRaisesRegex(ValueError, "routing loop"):
                await run_tun_on_tunnel(tun, normalize_targets(["198.51.100.0/24"]))
        dev.assert_not_called()

    async def test_policy_routing_and_cleanup_plus_relay(self) -> None:
        reader = asyncio.StreamReader()
        writer = _verified_writer()
        tun = EnlinkTunnel(reader, writer, SessionConfig(ipv4=_CLIENT), keepalive_interval=60.0)
        targets = normalize_targets(["198.51.100.0/24"])

        sent = asyncio.Event()
        outbound = iter((_ipv4(_CLIENT, _OTHER), _ipv4(_CLIENT, _TARGET), _ipv4(_CLIENT, _TARGET_2)))

        async def fake_read(_fd: int) -> bytes:
            pkt = next(outbound, None)
            if pkt is not None:
                return pkt
            sent.set()
            await asyncio.Future()

        async def feed_gateway() -> None:
            await sent.wait()
            await asyncio.sleep(0.01)
            reader.feed_data(bytes.fromhex("0102000800000000"))  # keepalive
            reader.feed_data(bytes.fromhex("0108000c00000000") + b"\x60\x00\x00\x00")  # IPv6 ignored
            reader.feed_data(_gw_frame(_ipv4(_OTHER, _CLIENT)))  # filtered out
            reader.feed_data(_gw_frame(_ipv4(_TARGET_2, _CLIENT)))
            reader.feed_eof()

        released = False
        cmds: list[tuple[str, ...]] = []

        @contextmanager
        def fake_tun(_template: str = "nuist%d"):
            nonlocal released
            try:
                yield 42, "nuist0"
            finally:
                released = True

        async def fake_ip(cmd: tuple[str, ...]) -> None:
            cmds.append(cmd)

        ready_cb = AsyncMock()
        with patch("nuist_vpn.tun.sys.platform", "linux"), patch("nuist_vpn.tun._open_tun", fake_tun), patch(
            "nuist_vpn.tun._run_ip", side_effect=fake_ip
        ), patch("nuist_vpn.tun._read_fd", fake_read), patch(
            "nuist_vpn.tun._write_fd", new_callable=AsyncMock
        ) as write_fd:
            await asyncio.wait_for(
                asyncio.gather(run_tun_on_tunnel(tun, targets, on_ready=ready_cb), feed_gateway()),
                timeout=2.0,
            )

        self.assertTrue(released)
        ready_cb.assert_awaited_once_with(SessionConfig(ipv4=_CLIENT), "nuist0")
        self.assertEqual(writer.write.call_count, 2)
        self.assertEqual(writer.write.call_args_list[0].args[0], encode_ipv4_frame(_ipv4(_CLIENT, _TARGET)))
        self.assertEqual(writer.write.call_args_list[1].args[0], encode_ipv4_frame(_ipv4(_CLIENT, _TARGET_2)))
        write_fd.assert_awaited_once_with(42, _ipv4(_TARGET_2, _CLIENT))
        self.assertIn(("ip", "-4", "rule", "add", "to", "198.51.100.0/24", "lookup", "51822", "pref", "100"), cmds)
        self.assertEqual(cmds[-1], ("ip", "-4", "rule", "del", "to", "198.51.100.0/24", "lookup", "51822", "pref", "100"))
