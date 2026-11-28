import io
import unittest

from enlink_frames import encode_ipv4, read_ipv4


_IPV4_PACKET = bytes.fromhex("450000140000000040067ecbc0000201c6336402")


class _FragmentedStream(io.BytesIO):
    def read(self, size: int = -1) -> bytes:
        return super().read(min(size, 3))


class EnlinkFrameTests(unittest.TestCase):
    def test_client_frame_layout(self) -> None:
        expected_header = bytes.fromhex("010400200000000000000029")
        self.assertEqual(encode_ipv4(_IPV4_PACKET), expected_header + _IPV4_PACKET)

    def test_gateway_keepalive_and_ipv4_across_short_reads(self) -> None:
        keepalive = bytes.fromhex("0102000800000000")
        gateway_frame = bytes.fromhex("0104001c00000000") + _IPV4_PACKET
        stream = _FragmentedStream(keepalive + gateway_frame)

        self.assertIsNone(read_ipv4(stream))
        self.assertEqual(read_ipv4(stream), _IPV4_PACKET)

    def test_gateway_frame_with_invalid_length(self) -> None:
        with self.assertRaisesRegex(ValueError, "smaller than its header"):
            read_ipv4(io.BytesIO(bytes.fromhex("0104000700000000")))

    def test_gateway_frame_with_truncated_payload(self) -> None:
        frame = bytes.fromhex("0104001c00000000") + _IPV4_PACKET[:-1]
        with self.assertRaises(EOFError):
            read_ipv4(io.BytesIO(frame))

    def test_client_packet_with_invalid_ipv4_length(self) -> None:
        with self.assertRaisesRegex(ValueError, "IPv4 length"):
            encode_ipv4(_IPV4_PACKET + b"\x00")
