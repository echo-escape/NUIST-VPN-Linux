import asyncio
import io
import struct
import unittest
from ipaddress import IPv4Address, IPv6Address
from unittest.mock import AsyncMock, Mock, patch

from nuist_vpn.tunnel import (
    EnlinkTunnel,
    FRAME_TYPE_IPV4,
    FRAME_TYPE_IPV6,
    FRAME_TYPE_KEEPALIVE_REPLY,
    KEEPALIVE_REQUEST,
    ProtocolError,
    SessionConfig,
    TunnelAuthError,
    TunnelTimeoutError,
    authorize_tls_session,
    encode_auth_request,
    encode_ipv4_frame,
    parse_session_reply,
    read_frame_sync,
)

_CLIENT = IPv4Address("192.0.2.1")
_IPV4_PACKET = bytes.fromhex("450000140000000040067ecbc0000201c6336402")
_KEEPALIVE_REPLY = bytes.fromhex("0102000800000000")


def _session_reply(ip: IPv4Address, *, accepted: bool = True, code: bytes = b"\x00\x00") -> bytes:
    payload = b"\x0b\x00\x04" + ip.packed + b"\xff"
    return struct.pack("!BBH4sBB2s", 1, 2, 12 + len(payload), b"\x00" * 4, int(accepted), 0, code) + payload


class _FragmentedStream(io.BytesIO):
    def read(self, size: int = -1) -> bytes:
        return super().read(min(size, 3))


class TunnelProtocolTests(unittest.IsolatedAsyncioTestCase):
    def test_auth_request_and_keepalive_wire_layout(self) -> None:
        self.assertEqual(
            encode_auth_request("alice", "tok-123"),
            bytes.fromhex("0101001f0000000001000000") + b"\x01\x00\x05alice\x02\x00\x07tok-123\xff",
        )
        self.assertEqual(KEEPALIVE_REQUEST, bytes.fromhex("0101000c0000000003000000"))

    def test_parse_full_dual_stack_session_reply(self) -> None:
        payload = bytes(
            [
                11, 0, 4, 192, 0, 2, 51,
                12, 0, 4, 255, 255, 0, 0,
                35, 0, 4, 192, 0, 2, 1,
                36, 0, 9, *b"127.0.0.1",
                43, 0, 1, 0,
                53, 0, 16, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 51,
                54, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                255,
            ]
        )
        header = struct.pack("!BBH4sBB2s", 1, 2, 12 + len(payload), b"\x00" * 4, 1, 0, b"\x00\x00")
        cfg = parse_session_reply(header, payload)
        self.assertEqual(cfg.ipv4, IPv4Address("192.0.2.51"))
        self.assertEqual(cfg.netmask, IPv4Address("255.255.0.0"))
        self.assertEqual(cfg.gateway_ipv4, IPv4Address("192.0.2.1"))
        self.assertEqual(cfg.dns_ipv4, "127.0.0.1")
        self.assertEqual(cfg.ipv6, IPv6Address("2001:db8::33"))
        self.assertEqual(cfg.dns_ipv6, IPv6Address("::1"))

    def test_session_reply_rejection_and_truncation(self) -> None:
        with self.assertRaises(TunnelAuthError) as ctx:
            parse_session_reply(bytes.fromhex("0102000d000000000000800b"), b"\xff")
        self.assertEqual(ctx.exception.code, "800B")

        hdr = struct.pack("!BBH4sBB2s", 1, 2, 18, b"\x00" * 4, 1, 0, b"\x00\x00")
        with self.assertRaisesRegex(ProtocolError, "exceeds"):
            parse_session_reply(hdr, bytes.fromhex("0b00040102ff"))

    def test_frame_encode_and_short_read_decode(self) -> None:
        self.assertEqual(encode_ipv4_frame(_IPV4_PACKET), bytes.fromhex("010400200000000000000029") + _IPV4_PACKET)
        stream = _FragmentedStream(
            _KEEPALIVE_REPLY
            + bytes.fromhex("0108000c00000000") + b"\x60\x00\x00\x00"
            + bytes.fromhex("0104001c00000000") + _IPV4_PACKET
        )
        self.assertEqual(read_frame_sync(stream).frame_type, FRAME_TYPE_KEEPALIVE_REPLY)
        self.assertEqual(read_frame_sync(stream).frame_type, FRAME_TYPE_IPV6)
        f3 = read_frame_sync(stream)
        self.assertEqual((f3.frame_type, f3.payload), (FRAME_TYPE_IPV4, _IPV4_PACKET))

        with self.assertRaisesRegex(ProtocolError, "smaller than 8-byte header"):
            read_frame_sync(io.BytesIO(bytes.fromhex("0104000700000000")))
        with self.assertRaises(EOFError):
            read_frame_sync(io.BytesIO(bytes.fromhex("0104001c00000000") + _IPV4_PACKET[:-1]))
        with self.assertRaises(ProtocolError):
            encode_ipv4_frame(_IPV4_PACKET + b"\x00")

    async def test_authorize_retry_and_probe(self) -> None:
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
        reader.feed_data(_session_reply(_CLIENT, accepted=False, code=b"\x80\x0b"))
        reader.feed_data(_session_reply(_CLIENT, accepted=True))
        reader.feed_eof()
        cfg = await authorize_tls_session(reader, writer, "alice", "tok", attempts=2, retry_delay=0.0)
        self.assertEqual(cfg.ipv4, _CLIENT)

        r2 = asyncio.StreamReader()
        w2 = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
        r2.feed_data(_session_reply(_CLIENT, accepted=True) + _KEEPALIVE_REPLY)
        r2.feed_eof()
        with patch("nuist_vpn.tunnel.open_verified_tls", new=AsyncMock(return_value=(r2, w2))):
            pcfg, acked = await EnlinkTunnel.probe("client.vpn.nuist.edu.cn", 443, "alice", "tok", connect_ip="202.195.225.220")
        self.assertEqual((pcfg.ipv4, acked), (_CLIENT, True))
        w2.close.assert_called_once_with()

    async def test_dead_peer_watchdog_and_stop_event(self) -> None:
        writer = Mock(drain=AsyncMock())
        tun = EnlinkTunnel(asyncio.StreamReader(), writer, SessionConfig(ipv4=_CLIENT), keepalive_interval=0.02, dead_peer_timeout=0.15)
        with self.assertRaises(TunnelTimeoutError):
            await asyncio.wait_for(tun.run(lambda _p: None), timeout=2.0)
        writer.write.assert_any_call(KEEPALIVE_REQUEST)

        stop = asyncio.Event()
        tun2 = EnlinkTunnel(asyncio.StreamReader(), Mock(drain=AsyncMock()), SessionConfig(ipv4=_CLIENT), keepalive_interval=60.0)

        async def trigger() -> None:
            await asyncio.sleep(0.02)
            stop.set()

        await asyncio.wait_for(asyncio.gather(tun2.run(lambda _p: None, stop_event=stop), trigger()), timeout=1.0)
