import io
import struct
import unittest
from ipaddress import IPv4Address, IPv6Address

from nuist_vpn.protocol import (
    FRAME_TYPE_IPV4,
    FRAME_TYPE_IPV6,
    FRAME_TYPE_KEEPALIVE_REPLY,
    KEEPALIVE_REQUEST,
    ProtocolError,
    TunnelAuthError,
    encode_auth_request,
    encode_ipv4_frame,
    parse_session_reply,
    read_frame_sync,
)

_IPV4_PACKET = bytes.fromhex("450000140000000040067ecbc0000201c6336402")


class _FragmentedStream(io.BytesIO):
    def read(self, size: int = -1) -> bytes:
        return super().read(min(size, 3))


class ProtocolTests(unittest.TestCase):
    def test_auth_request_matches_enuep_wire_layout(self) -> None:
        frame = encode_auth_request("alice", "tok-123")
        # 12-byte header + (3 + 5) + (3 + 7) + 1 = 31 bytes (0x001f)
        expected = (
            bytes.fromhex("0101001f0000000001000000")
            + b"\x01\x00\x05alice"
            + b"\x02\x00\x07tok-123"
            + b"\xff"
        )
        self.assertEqual(frame, expected)

    def test_keepalive_request_bytes(self) -> None:
        self.assertEqual(KEEPALIVE_REQUEST, bytes.fromhex("0101000c0000000003000000"))

    def test_parse_full_dual_stack_session_reply(self) -> None:
        # Matches real NUIST Enlink TLV structure (0x0b, 0x0c, 0x23, 0x24, 0x2b, 0x35, 0x36, 0xff)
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

    def test_parse_session_reply_reports_error_code_on_rejection(self) -> None:
        header = bytes.fromhex("0102000d000000000000800b")
        with self.assertRaises(TunnelAuthError) as ctx:
            parse_session_reply(header, b"\xff")
        self.assertEqual(ctx.exception.code, "800B")

    def test_parse_session_reply_rejects_truncated_tlv(self) -> None:
        header = struct.pack("!BBH4sBB2s", 1, 2, 18, b"\x00" * 4, 1, 0, b"\x00\x00")
        with self.assertRaisesRegex(ProtocolError, "exceeds"):
            parse_session_reply(header, bytes.fromhex("0b00040102ff"))

    def test_encode_and_read_frames_across_short_reads(self) -> None:
        expected_client_hdr = bytes.fromhex("010400200000000000000029")
        self.assertEqual(encode_ipv4_frame(_IPV4_PACKET), expected_client_hdr + _IPV4_PACKET)

        keepalive = bytes.fromhex("0102000800000000")
        ipv6_frame = bytes.fromhex("0108000c00000000") + b"\x60\x00\x00\x00"
        ipv4_frame = bytes.fromhex("0104001c00000000") + _IPV4_PACKET
        stream = _FragmentedStream(keepalive + ipv6_frame + ipv4_frame)

        f1 = read_frame_sync(stream)
        self.assertEqual(f1.frame_type, FRAME_TYPE_KEEPALIVE_REPLY)
        self.assertEqual(f1.payload, b"")

        f2 = read_frame_sync(stream)
        self.assertEqual(f2.frame_type, FRAME_TYPE_IPV6)
        self.assertEqual(f2.payload, b"\x60\x00\x00\x00")

        f3 = read_frame_sync(stream)
        self.assertEqual(f3.frame_type, FRAME_TYPE_IPV4)
        self.assertEqual(f3.payload, _IPV4_PACKET)

    def test_rejects_invalid_frame_length_and_truncated_payload(self) -> None:
        with self.assertRaisesRegex(ProtocolError, "smaller than 8-byte header"):
            read_frame_sync(io.BytesIO(bytes.fromhex("0104000700000000")))

        with self.assertRaises(EOFError):
            read_frame_sync(io.BytesIO(bytes.fromhex("0104001c00000000") + _IPV4_PACKET[:-1]))

        with self.assertRaisesRegex(ProtocolError, "total length"):
            encode_ipv4_frame(_IPV4_PACKET + b"\x00")
