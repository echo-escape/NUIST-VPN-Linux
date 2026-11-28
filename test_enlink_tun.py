import asyncio
import ssl
import unittest
from contextlib import contextmanager
from ipaddress import IPv4Address
from unittest.mock import AsyncMock, Mock, patch

from enlink_frames import encode_ipv4
from enlink_tun import _receive_from_gateway, _relay, _send_keepalives, run_linux_tunnel


_CLIENT = IPv4Address("192.0.2.1")
_TARGET = IPv4Address("198.51.100.2")
_OTHER = IPv4Address("198.51.100.3")
_PACKET_HEADER = bytes.fromhex("450000140000000040060000")
_KEEPALIVE_FRAME = bytes.fromhex("0102000800000000")


def _ipv4(source: IPv4Address, destination: IPv4Address) -> bytes:
    return _PACKET_HEADER + source.packed + destination.packed


def _gateway_frame(packet: bytes) -> bytes:
    return bytes.fromhex("0104001c00000000") + packet


class EnlinkTunTests(unittest.IsolatedAsyncioTestCase):
    async def test_relays_only_the_selected_host_in_both_directions(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock())
        sent = asyncio.Event()
        outbound = iter((_ipv4(_CLIENT, _OTHER), _ipv4(_CLIENT, _TARGET)))

        async def read_packet(_fd: int) -> bytes:
            packet = next(outbound, None)
            if packet is not None:
                return packet
            sent.set()
            await asyncio.Future()

        async def mock_gateway() -> None:
            await sent.wait()
            reader.feed_data(_KEEPALIVE_FRAME)
            reader.feed_data(_gateway_frame(_ipv4(_OTHER, _CLIENT)))
            reply = _gateway_frame(_ipv4(_TARGET, _CLIENT))
            reader.feed_data(reply[:5])
            await asyncio.sleep(0)
            reader.feed_data(reply[5:])
            reader.feed_eof()

        with patch("enlink_tun._read_packet", read_packet), patch(
            "enlink_tun._write_packet", new_callable=AsyncMock
        ) as write_packet:
            await asyncio.wait_for(
                asyncio.gather(
                    _relay(42, reader, writer, _CLIENT.packed, _TARGET.packed),
                    mock_gateway(),
                ),
                timeout=2,
            )

        writer.write.assert_called_once_with(encode_ipv4(_ipv4(_CLIENT, _TARGET)))
        writer.drain.assert_awaited_once()
        write_packet.assert_awaited_once_with(42, _ipv4(_TARGET, _CLIENT))

    async def test_empty_eight_byte_payload_is_reported_as_truncated(self) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(bytes.fromhex("0104001000000000"))
        reader.feed_eof()
        with self.assertRaisesRegex(EOFError, "frame payload"):
            await _receive_from_gateway(42, reader, _TARGET.packed, _CLIENT.packed)

    async def test_keepalive_uses_client_frame_and_interval(self) -> None:
        writer = Mock(drain=AsyncMock(side_effect=ConnectionError("closed")))
        with patch("enlink_tun.asyncio.sleep", new_callable=AsyncMock) as sleep:
            with self.assertRaises(ConnectionError):
                await _send_keepalives(writer)
        sleep.assert_awaited_once_with(3)
        writer.write.assert_called_once_with(bytes.fromhex("0101000c0000000003000000"))

    async def test_configures_one_host_route_and_releases_device_on_failure(self) -> None:
        writer = Mock()
        writer.get_extra_info.side_effect = {
            "ssl_object": Mock(context=ssl.create_default_context()),
            "peername": ("203.0.113.4", 443),
        }.get
        released = False

        @contextmanager
        def fake_device():
            nonlocal released
            try:
                yield 42, "nuist0"
            finally:
                released = True

        with patch("enlink_tun.sys.platform", "linux"), patch(
            "enlink_tun._open_tun", fake_device
        ), patch("enlink_tun.subprocess.run") as run, patch(
            "enlink_tun._relay", new=AsyncMock(side_effect=EOFError("tunnel closed"))
        ):
            with self.assertRaisesRegex(EOFError, "tunnel closed"):
                await run_linux_tunnel(asyncio.StreamReader(), writer, _CLIENT, _TARGET)

        route = run.call_args_list[-1].args[0]
        self.assertEqual(
            route, ("ip", "-4", "route", "add", "198.51.100.2/32", "dev", "nuist0", "src", "192.0.2.1")
        )
        self.assertEqual(run.call_count, 3)
        self.assertTrue(released)
