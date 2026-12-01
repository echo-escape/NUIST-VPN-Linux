"""Minimal pure-Python userspace IPv4/TCP/UDP stack over an Enlink TLS tunnel.

Enables rootless, TUN-free TCP port forwarding and SOCKS5 proxying with zero
routing table changes and zero conflict with FlClash/mihomo TUN on Linux,
macOS, and Windows.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import ssl
import struct
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address

from nuist_vpn.protocol import (
    FRAME_TYPE_IPV4,
    FRAME_TYPE_IPV6,
    FRAME_TYPE_KEEPALIVE_REPLY,
    KEEPALIVE_REQUEST,
    SessionConfig,
    encode_ipv4_frame,
    read_frame_async,
)
from nuist_vpn.tun import (
    DEFAULT_AUTH_ATTEMPTS,
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_DEAD_PEER_TIMEOUT,
    DEFAULT_KEEPALIVE_INTERVAL,
    TunnelTimeoutError,
    authorize_tls_session,
    open_verified_tls,
)

logger = logging.getLogger(__name__)

PROTO_TCP = 6
PROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

_DEFAULT_MSS = 1360  # 1400 MTU - 20 IPv4 - 20 TCP
_MAX_RCV_WND = 65_535
_MAX_OOO_SEGMENTS = 64
_RETX_TICK = 0.2
_BASE_RTO = 0.5
_MAX_RTO = 4.0
_MAX_RETRIES = 8
_MASK32 = 0xFFFFFFFF


def _seq_lt(a: int, b: int) -> bool:
    return ((a - b) & _MASK32) >= 0x80000000


def _seq_le(a: int, b: int) -> bool:
    return a == b or _seq_lt(a, b)


def _seq_gt(a: int, b: int) -> bool:
    return _seq_lt(b, a)


def _seq_diff(a: int, b: int) -> int:
    """Signed 32-bit difference a - b."""
    d = (a - b) & _MASK32
    return d - 0x100000000 if d >= 0x80000000 else d


def internet_checksum(data: bytes) -> int:
    """Compute RFC 1071 16-bit one's complement checksum."""
    if len(data) & 1:
        data = data + b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_packet(
    src: IPv4Address,
    dst: IPv4Address,
    proto: int,
    payload: bytes,
    *,
    ident: int = 0,
    ttl: int = 64,
) -> bytes:
    """Build a valid 20-byte-header IPv4 packet."""
    total_len = 20 + len(payload)
    if total_len > 65_535:
        raise ValueError("IPv4 packet exceeds 65535 bytes")
    header_wo_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        0x4000,  # Don't Fragment
        ttl,
        proto,
        0,
        src.packed,
        dst.packed,
    )
    cksum = internet_checksum(header_wo_cksum)
    header = header_wo_cksum[:10] + struct.pack("!H", cksum) + header_wo_cksum[12:]
    return header + payload


def parse_ipv4_packet(packet: bytes) -> tuple[IPv4Address, IPv4Address, int, bytes] | None:
    """Parse an IPv4 packet into (src, dst, proto, payload) or None if invalid/fragmented."""
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    total_len = int.from_bytes(packet[2:4], "big")
    if ihl < 20 or total_len < ihl or total_len > len(packet):
        return None
    # Ignore fragmented packets (MF bit or non-zero fragment offset)
    flags_frag = int.from_bytes(packet[6:8], "big")
    if flags_frag & 0x3FFF:
        return None
    proto = packet[9]
    src = IPv4Address(packet[12:16])
    dst = IPv4Address(packet[16:20])
    return src, dst, proto, packet[ihl:total_len]


def build_tcp_segment(
    src: IPv4Address,
    dst: IPv4Address,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    options: bytes = b"",
) -> bytes:
    """Build a TCP segment with RFC 793 pseudo-header checksum."""
    if len(options) % 4 != 0:
        options = options + b"\x00" * (4 - (len(options) % 4))
    data_offset = (20 + len(options)) // 4
    hdr_wo_cksum = struct.pack(
        "!HHIIBBHHH",
        sport & 0xFFFF,
        dport & 0xFFFF,
        seq & _MASK32,
        ack & _MASK32,
        data_offset << 4,
        flags & 0x3F,
        min(max(window, 0), _MAX_RCV_WND),
        0,
        0,
    ) + options
    seg_len = len(hdr_wo_cksum) + len(payload)
    pseudo = struct.pack("!4s4sBBH", src.packed, dst.packed, 0, PROTO_TCP, seg_len)
    cksum = internet_checksum(pseudo + hdr_wo_cksum + payload)
    return hdr_wo_cksum[:16] + struct.pack("!H", cksum) + hdr_wo_cksum[18:] + payload


@dataclass(frozen=True, slots=True)
class ParsedTcp:
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    window: int
    mss: int | None
    payload: bytes


def parse_tcp_segment(segment: bytes) -> ParsedTcp | None:
    """Parse a raw TCP segment (header + options + payload)."""
    if len(segment) < 20:
        return None
    sport, dport, seq, ack, off_res, flags, window = struct.unpack("!HHIIBBH", segment[:16])
    data_offset = (off_res >> 4) * 4
    if data_offset < 20 or data_offset > len(segment):
        return None

    mss: int | None = None
    opts = segment[20:data_offset]
    idx = 0
    while idx < len(opts):
        kind = opts[idx]
        if kind == 0:  # End of option list
            break
        if kind == 1:  # NOP
            idx += 1
            continue
        if idx + 1 >= len(opts):
            break
        opt_len = opts[idx + 1]
        if opt_len < 2 or idx + opt_len > len(opts):
            break
        if kind == 2 and opt_len == 4:
            mss = int.from_bytes(opts[idx + 2 : idx + 4], "big")
        idx += opt_len

    return ParsedTcp(
        sport=sport,
        dport=dport,
        seq=seq,
        ack=ack,
        flags=flags & 0x3F,
        window=window,
        mss=mss,
        payload=segment[data_offset:],
    )


def build_udp_datagram(
    src: IPv4Address, dst: IPv4Address, sport: int, dport: int, payload: bytes
) -> bytes:
    """Build a UDP datagram with IPv4 pseudo-header checksum."""
    length = 8 + len(payload)
    hdr_wo_cksum = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, length, 0)
    pseudo = struct.pack("!4s4sBBH", src.packed, dst.packed, 0, PROTO_UDP, length)
    cksum = internet_checksum(pseudo + hdr_wo_cksum + payload)
    if cksum == 0:
        cksum = 0xFFFF
    return struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, length, cksum) + payload


def parse_udp_datagram(data: bytes) -> tuple[int, int, bytes] | None:
    """Parse a raw UDP datagram into (sport, dport, payload)."""
    if len(data) < 8:
        return None
    sport, dport, length, _cksum = struct.unpack("!HHHH", data[:8])
    if length < 8 or length > len(data):
        return None
    return sport, dport, data[8:length]


def build_dns_a_query(hostname: str, txid: int) -> bytes:
    """Build a standard RFC 1035 DNS A-record query packet."""
    labels = [part.encode("ascii") for part in hostname.strip(".").split(".") if part]
    if not labels or any(len(lbl) > 63 for lbl in labels):
        raise ValueError(f"Invalid DNS hostname: {hostname!r}")
    qname = b"".join(bytes((len(lbl),)) + lbl for lbl in labels) + b"\x00"
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return header + qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN


def _skip_dns_name(packet: bytes, offset: int) -> int:
    seen = 0
    while offset < len(packet) and seen < 128:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
        seen += 1
    raise ValueError("Malformed DNS name")


def parse_dns_a_response(packet: bytes, expected_txid: int) -> IPv4Address | None:
    """Extract the first IPv4 A record from a DNS response packet."""
    if len(packet) < 12:
        return None
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != (expected_txid & 0xFFFF) or (flags & 0x8000) == 0:
        return None
    if (flags & 0x000F) != 0:  # RCODE != NOERROR
        return None

    offset = 12
    try:
        for _ in range(qdcount):
            offset = _skip_dns_name(packet, offset) + 4
        for _ in range(ancount):
            offset = _skip_dns_name(packet, offset)
            if offset + 10 > len(packet):
                return None
            rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
            offset += 10
            if offset + rdlength > len(packet):
                return None
            if rtype == 1 and rclass == 1 and rdlength == 4:
                return IPv4Address(packet[offset : offset + 4])
            offset += rdlength
    except ValueError:
        return None
    return None


@dataclass(slots=True)
class _InflightSeg:
    seq: int
    flags: int
    payload: bytes
    sent_at: float
    rto: float = _BASE_RTO
    retries: int = 0

    @property
    def seq_len(self) -> int:
        extra = int(bool(self.flags & TCP_SYN)) + int(bool(self.flags & TCP_FIN))
        return len(self.payload) + extra


class TcpStream:
    """Userspace client TCP connection over `UserspaceNetStack`."""

    def __init__(
        self,
        stack: UserspaceNetStack,
        sport: int,
        dst_ip: IPv4Address,
        dport: int,
    ) -> None:
        self._stack = stack
        self.sport = sport
        self.dst_ip = dst_ip
        self.dport = dport
        self.state = "SYN_SENT"

        self._iss = int.from_bytes(os.urandom(4), "big")
        self._snd_una = self._iss
        self._snd_nxt = self._iss
        self._snd_wnd = _DEFAULT_MSS * 4
        self._peer_mss = _DEFAULT_MSS
        self._rcv_nxt = 0
        self._dup_ack_count = 0

        self._send_buf = bytearray()
        self._unacked: list[_InflightSeg] = []
        self._ooo: dict[int, bytes] = {}
        self._local_eof = False
        self._fin_queued = False
        self._remote_eof = False
        self._error: Exception | None = None

        self._rx_buf = bytearray()
        self._rx_event = asyncio.Event()
        self._connected_fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._tx_space_event = asyncio.Event()
        self._tx_space_event.set()
        self._closed_event = asyncio.Event()

    def _start_handshake(self) -> None:
        now = asyncio.get_running_loop().time()
        mss_opt = struct.pack("!BBH", 2, 4, _DEFAULT_MSS)
        seg = _InflightSeg(seq=self._iss, flags=TCP_SYN, payload=b"", sent_at=now)
        self._unacked.append(seg)
        self._snd_nxt = (self._iss + 1) & _MASK32
        self._stack._send_tcp_raw(
            self.dst_ip, self.sport, self.dport, self._iss, 0, TCP_SYN, _MAX_RCV_WND, b"", mss_opt
        )

    async def wait_connected(self, timeout: float = 10.0) -> None:
        try:
            async with asyncio.timeout(timeout):
                await self._connected_fut
        except TimeoutError:
            self.abort(TimeoutError(f"TCP connect to {self.dst_ip}:{self.dport} timed out"))
            raise

    def _available_rcv_wnd(self) -> int:
        used = len(self._rx_buf)
        if used >= _MAX_RCV_WND:
            return 0
        return _MAX_RCV_WND - used

    async def read(self, n: int = 32_768) -> bytes:
        while not self._rx_buf:
            if self._error is not None:
                raise self._error
            if self._remote_eof or self.state == "CLOSED":
                return b""
            self._rx_event.clear()
            await self._rx_event.wait()

        was_zero = self._available_rcv_wnd() == 0
        chunk = bytes(self._rx_buf[:n])
        del self._rx_buf[: len(chunk)]
        if was_zero and self._available_rcv_wnd() > 0 and self.state in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2"):
            # Send a TCP window update so peer resumes sending
            self._send_ack()
        return chunk

    def write(self, data: bytes) -> None:
        if not data:
            return
        if self._error is not None:
            raise self._error
        if self._local_eof or self.state in ("CLOSED", "FIN_WAIT_1", "FIN_WAIT_2", "LAST_ACK"):
            raise ConnectionResetError("Cannot write to a closing or closed TCP stream")
        self._send_buf.extend(data)
        self._flush_send_buf()
        if len(self._send_buf) > 131_072:
            self._tx_space_event.clear()

    async def drain(self) -> None:
        while len(self._send_buf) > 131_072:
            if self._error is not None:
                raise self._error
            if self.state == "CLOSED":
                raise ConnectionResetError("TCP stream closed while draining")
            await self._tx_space_event.wait()

    def write_eof(self) -> None:
        if self._local_eof or self.state == "CLOSED":
            return
        self._local_eof = True
        self._flush_send_buf()

    def close(self) -> None:
        if self.state == "CLOSED":
            return
        if self.state == "SYN_SENT":
            self.abort()
            return
        self.write_eof()

    def abort(self, error: Exception | None = None) -> None:
        if self.state == "CLOSED":
            return
        prev_state = self.state
        self.state = "CLOSED"
        if error is not None and self._error is None:
            self._error = error
        if prev_state in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT"):
            self._stack._send_tcp_raw(
                self.dst_ip,
                self.sport,
                self.dport,
                self._snd_nxt,
                self._rcv_nxt,
                TCP_RST | TCP_ACK,
                0,
            )
        self._finish(error)

    def _finish(self, error: Exception | None = None) -> None:
        self.state = "CLOSED"
        self._unacked.clear()
        self._send_buf.clear()
        self._ooo.clear()
        if error is not None and self._error is None:
            self._error = error
        if not self._connected_fut.done():
            self._connected_fut.set_exception(error or ConnectionResetError("Connection closed"))
        self._rx_event.set()
        self._tx_space_event.set()
        self._closed_event.set()
        self._stack._remove_tcp(self)

    def _send_ack(self) -> None:
        self._stack._send_tcp_raw(
            self.dst_ip,
            self.sport,
            self.dport,
            self._snd_nxt,
            self._rcv_nxt,
            TCP_ACK,
            self._available_rcv_wnd(),
        )

    def _flush_send_buf(self) -> None:
        if self.state not in ("ESTABLISHED", "CLOSE_WAIT"):
            return
        now = asyncio.get_running_loop().time()
        in_flight = _seq_diff(self._snd_nxt, self._snd_una)
        effective_wnd = max(0, self._snd_wnd - in_flight)

        while self._send_buf and effective_wnd > 0:
            chunk_len = min(len(self._send_buf), self._peer_mss, effective_wnd)
            payload = bytes(self._send_buf[:chunk_len])
            del self._send_buf[:chunk_len]
            seq = self._snd_nxt
            flags = TCP_ACK | TCP_PSH
            self._snd_nxt = (self._snd_nxt + chunk_len) & _MASK32
            effective_wnd -= chunk_len
            self._unacked.append(_InflightSeg(seq=seq, flags=flags, payload=payload, sent_at=now))
            self._stack._send_tcp_raw(
                self.dst_ip,
                self.sport,
                self.dport,
                seq,
                self._rcv_nxt,
                flags,
                self._available_rcv_wnd(),
                payload,
            )

        if len(self._send_buf) <= 65_536:
            self._tx_space_event.set()

        if self._local_eof and not self._send_buf and not self._fin_queued:
            self._fin_queued = True
            seq = self._snd_nxt
            flags = TCP_FIN | TCP_ACK
            self._snd_nxt = (self._snd_nxt + 1) & _MASK32
            self._unacked.append(_InflightSeg(seq=seq, flags=flags, payload=b"", sent_at=now))
            self._stack._send_tcp_raw(
                self.dst_ip,
                self.sport,
                self.dport,
                seq,
                self._rcv_nxt,
                flags,
                self._available_rcv_wnd(),
            )
            self.state = "LAST_ACK" if self.state == "CLOSE_WAIT" else "FIN_WAIT_1"

    def _on_segment(self, seg: ParsedTcp) -> None:
        if self.state == "CLOSED":
            return

        if seg.flags & TCP_RST:
            self._finish(ConnectionResetError(f"TCP reset by {self.dst_ip}:{self.dport}"))
            return

        if self.state == "SYN_SENT":
            if (seg.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) and seg.ack == self._snd_nxt:
                self._snd_una = seg.ack
                self._rcv_nxt = (seg.seq + 1) & _MASK32
                self._snd_wnd = seg.window
                if seg.mss:
                    self._peer_mss = max(256, min(seg.mss, _DEFAULT_MSS))
                self._unacked.clear()
                self.state = "ESTABLISHED"
                self._send_ack()
                if not self._connected_fut.done():
                    self._connected_fut.set_result(None)
                if seg.payload:
                    self._accept_payload((seg.seq + 1) & _MASK32, seg.payload)
            return

        # Process ACK
        if seg.flags & TCP_ACK:
            self._snd_wnd = seg.window
            if _seq_gt(seg.ack, self._snd_una) and _seq_le(seg.ack, self._snd_nxt):
                self._snd_una = seg.ack
                self._dup_ack_count = 0
                self._drop_acked(seg.ack)
                if self.state == "FIN_WAIT_1" and not self._unacked:
                    self.state = "FIN_WAIT_2"
                elif self.state == "LAST_ACK" and not self._unacked:
                    self._finish()
                    return
            elif seg.ack == self._snd_una and not seg.payload and not (seg.flags & TCP_FIN) and self._unacked:
                self._dup_ack_count += 1
                if self._dup_ack_count == 3:
                    self._retransmit_head(asyncio.get_running_loop().time())

        # Process incoming payload
        need_ack = False
        if seg.payload:
            self._accept_payload(seg.seq, seg.payload)
            need_ack = True

        # Process FIN
        if seg.flags & TCP_FIN:
            fin_seq = (seg.seq + len(seg.payload)) & _MASK32
            if fin_seq == self._rcv_nxt:
                self._rcv_nxt = (self._rcv_nxt + 1) & _MASK32
                self._remote_eof = True
                self._rx_event.set()
                need_ack = True
                if self.state == "ESTABLISHED":
                    self.state = "CLOSE_WAIT"
                elif self.state in ("FIN_WAIT_1", "FIN_WAIT_2"):
                    self._send_ack()
                    self._finish()
                    return

        if need_ack:
            self._send_ack()

        # Peer window may have opened up; try flushing queued outbound bytes
        self._flush_send_buf()

    def _accept_payload(self, seq: int, data: bytes) -> None:
        # Trim any bytes already received
        diff = _seq_diff(seq, self._rcv_nxt)
        if diff < 0:
            skip = -diff
            if skip >= len(data):
                return
            data = data[skip:]
            seq = self._rcv_nxt
            diff = 0

        if diff == 0:
            self._rx_buf.extend(data)
            self._rcv_nxt = (self._rcv_nxt + len(data)) & _MASK32
            # Drain contiguous buffered out-of-order segments
            while self._ooo:
                progressed = False
                for ooo_seq in list(self._ooo.keys()):
                    o_diff = _seq_diff(ooo_seq, self._rcv_nxt)
                    if o_diff <= 0:
                        chunk = self._ooo.pop(ooo_seq)
                        if -o_diff < len(chunk):
                            fresh = chunk[-o_diff:]
                            self._rx_buf.extend(fresh)
                            self._rcv_nxt = (self._rcv_nxt + len(fresh)) & _MASK32
                        progressed = True
                if not progressed:
                    break
            self._rx_event.set()
        elif len(self._ooo) < _MAX_OOO_SEGMENTS:
            existing = self._ooo.get(seq)
            if existing is None or len(data) > len(existing):
                self._ooo[seq] = data

    def _drop_acked(self, ack: int) -> None:
        remaining: list[_InflightSeg] = []
        for item in self._unacked:
            end_seq = (item.seq + item.seq_len) & _MASK32
            if _seq_gt(end_seq, ack):
                # Handle partial ACK of data segment
                if item.payload and _seq_lt(item.seq, ack):
                    trimmed = _seq_diff(ack, item.seq)
                    item.seq = ack
                    item.payload = item.payload[trimmed:]
                remaining.append(item)
        self._unacked = remaining

    def _retransmit_head(self, now: float) -> None:
        if not self._unacked:
            return
        head = self._unacked[0]
        head.sent_at = now
        head.retries += 1
        head.rto = min(head.rto * 2.0, _MAX_RTO)
        options = struct.pack("!BBH", 2, 4, _DEFAULT_MSS) if (head.flags & TCP_SYN) else b""
        self._stack._send_tcp_raw(
            self.dst_ip,
            self.sport,
            self.dport,
            head.seq,
            0 if (head.flags & TCP_SYN) else self._rcv_nxt,
            head.flags,
            _MAX_RCV_WND if (head.flags & TCP_SYN) else self._available_rcv_wnd(),
            head.payload,
            options,
        )

    def _on_timer(self, now: float) -> None:
        if self.state == "CLOSED":
            return
        if self._unacked:
            head = self._unacked[0]
            if now - head.sent_at >= head.rto:
                if head.retries >= _MAX_RETRIES:
                    self.abort(TimeoutError(f"TCP retransmission timeout to {self.dst_ip}:{self.dport}"))
                    return
                self._retransmit_head(now)
        elif self._send_buf and self._snd_wnd == 0:
            # Zero-window probe: send ACK to elicit updated peer window
            self._send_ack()


class UserspaceNetStack:
    """Multiplexes userspace TCP streams and UDP DNS queries over raw IPv4 send/receive callbacks."""

    def __init__(self, local_ip: IPv4Address, send_ipv4: Callable[[bytes], None]) -> None:
        self.local_ip = local_ip
        self._send_ipv4 = send_ipv4
        self._ip_ident = secrets.randbelow(65_535)
        self._tcp_conns: dict[tuple[int, IPv4Address, int], TcpStream] = {}
        self._udp_waiters: dict[int, asyncio.Future[bytes]] = {}
        self._next_port = 40_000 + secrets.randbelow(10_000)

    def _alloc_port(self) -> int:
        used_tcp = {k[0] for k in self._tcp_conns}
        for _ in range(20_000):
            port = self._next_port
            self._next_port = 40_000 + ((self._next_port - 40_000 + 1) % 20_000)
            if port not in used_tcp and port not in self._udp_waiters:
                return port
        raise OSError("Exhausted ephemeral userspace ports")

    def _next_ident(self) -> int:
        self._ip_ident = (self._ip_ident + 1) & 0xFFFF
        return self._ip_ident

    def _send_tcp_raw(
        self,
        dst_ip: IPv4Address,
        sport: int,
        dport: int,
        seq: int,
        ack: int,
        flags: int,
        window: int,
        payload: bytes = b"",
        options: bytes = b"",
    ) -> None:
        tcp = build_tcp_segment(
            self.local_ip, dst_ip, sport, dport, seq, ack, flags, window, payload, options
        )
        pkt = build_ipv4_packet(self.local_ip, dst_ip, PROTO_TCP, tcp, ident=self._next_ident())
        self._send_ipv4(pkt)

    def _remove_tcp(self, stream: TcpStream) -> None:
        self._tcp_conns.pop((stream.sport, stream.dst_ip, stream.dport), None)

    async def open_tcp(self, dst_ip: IPv4Address, dport: int, *, timeout: float = 10.0) -> TcpStream:
        """Open a userspace TCP connection to `dst_ip:dport`."""
        sport = self._alloc_port()
        stream = TcpStream(self, sport, dst_ip, dport)
        self._tcp_conns[(sport, dst_ip, dport)] = stream
        stream._start_handshake()
        await stream.wait_connected(timeout=timeout)
        return stream

    async def resolve_a(
        self, hostname: str, dns_server: IPv4Address, *, timeout: float = 3.0
    ) -> IPv4Address:
        """Resolve an IPv4 A record via UDP port 53 inside the tunnel."""
        sport = self._alloc_port()
        txid = secrets.randbelow(65_536)
        query = build_dns_a_query(hostname, txid)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        self._udp_waiters[sport] = fut
        try:
            udp = build_udp_datagram(self.local_ip, dns_server, sport, 53, query)
            pkt = build_ipv4_packet(self.local_ip, dns_server, PROTO_UDP, udp, ident=self._next_ident())
            self._send_ipv4(pkt)
            async with asyncio.timeout(timeout):
                resp = await fut
        finally:
            self._udp_waiters.pop(sport, None)

        resolved = parse_dns_a_response(resp, txid)
        if resolved is None:
            raise OSError(f"Campus DNS {dns_server} returned no A record for {hostname}")
        return resolved

    def handle_ipv4(self, packet: bytes) -> None:
        """Feed one inbound IPv4 packet from the tunnel into the stack."""
        parsed = parse_ipv4_packet(packet)
        if parsed is None:
            return
        src, dst, proto, payload = parsed
        if dst != self.local_ip:
            return

        if proto == PROTO_TCP:
            tcp = parse_tcp_segment(payload)
            if tcp is None:
                return
            conn = self._tcp_conns.get((tcp.dport, src, tcp.sport))
            if conn is None:
                if not (tcp.flags & TCP_RST):
                    # Inform peer that this port is closed
                    rst_seq = tcp.ack if (tcp.flags & TCP_ACK) else 0
                    self._send_tcp_raw(src, tcp.dport, tcp.sport, rst_seq, 0, TCP_RST, 0)
                return
            conn._on_segment(tcp)
        elif proto == PROTO_UDP:
            udp = parse_udp_datagram(payload)
            if udp is None:
                return
            _sport, dport, udp_payload = udp
            fut = self._udp_waiters.get(dport)
            if fut is not None and not fut.done():
                fut.set_result(udp_payload)

    def tick_timers(self, now: float) -> None:
        for conn in list(self._tcp_conns.values()):
            conn._on_timer(now)

    def close_all(self, error: Exception | None = None) -> None:
        err = error or ConnectionResetError("VPN tunnel closed")
        for conn in list(self._tcp_conns.values()):
            conn._finish(err)
        for fut in list(self._udp_waiters.values()):
            if not fut.done():
                fut.set_exception(err)
        self._udp_waiters.clear()


class UserspaceTunnel:
    """Manages an authenticated Enlink TLS connection paired with `UserspaceNetStack`."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_cfg: SessionConfig,
        *,
        keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL,
        dead_peer_timeout: float = DEFAULT_DEAD_PEER_TIMEOUT,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self.session_cfg = session_cfg
        self._keepalive_interval = keepalive_interval
        self._dead_peer_timeout = dead_peer_timeout
        self._tx_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=2048)
        self.stack = UserspaceNetStack(session_cfg.ipv4, self._enqueue_ipv4)
        self._closed = asyncio.Event()
        self._error: Exception | None = None
        self._tasks: list[asyncio.Task[None]] = []
        self._last_rx = asyncio.get_running_loop().time()

    @classmethod
    async def connect(
        cls,
        gateway_hostname: str,
        gateway_port: int,
        username: str,
        token: str,
        *,
        connect_ip: str | None = None,
        timeout: float = DEFAULT_CONNECT_TIMEOUT,
        auth_attempts: int = DEFAULT_AUTH_ATTEMPTS,
        keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL,
        dead_peer_timeout: float = DEFAULT_DEAD_PEER_TIMEOUT,
        on_session_ready: Callable[[SessionConfig], Awaitable[None]] | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> UserspaceTunnel:
        reader, writer = await open_verified_tls(
            gateway_hostname,
            gateway_port,
            connect_ip=connect_ip,
            timeout=timeout,
            ssl_context=ssl_context,
        )
        try:
            session_cfg = await authorize_tls_session(
                reader, writer, username, token, attempts=auth_attempts
            )
            tunnel = cls(
                reader,
                writer,
                session_cfg,
                keepalive_interval=keepalive_interval,
                dead_peer_timeout=dead_peer_timeout,
            )
            tunnel.start()
            if on_session_ready is not None:
                await on_session_ready(session_cfg)
            return tunnel
        except BaseException:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=5.0)
            raise

    def start(self) -> None:
        self._last_rx = asyncio.get_running_loop().time()
        self._tasks = [
            asyncio.create_task(self._tx_loop(), name="enlink-us-tx"),
            asyncio.create_task(self._rx_loop(), name="enlink-us-rx"),
            asyncio.create_task(self._keepalive_loop(), name="enlink-us-ka"),
            asyncio.create_task(self._timer_loop(), name="enlink-us-retx"),
        ]
        for task in self._tasks:
            task.add_done_callback(self._on_task_done)

    def _enqueue_ipv4(self, packet: bytes) -> None:
        if self._closed.is_set():
            return
        try:
            frame = encode_ipv4_frame(packet)
            self._tx_queue.put_nowait(frame)
        except asyncio.QueueFull:
            logger.debug("Userspace TX queue full; dropping outbound IPv4 packet")

    def _on_task_done(self, task: asyncio.Task[None]) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None and self._error is None:
            self._error = exc if isinstance(exc, Exception) else RuntimeError(str(exc))
        if not self._closed.is_set():
            asyncio.get_running_loop().create_task(self.close())

    async def _tx_loop(self) -> None:
        while True:
            frame = await self._tx_queue.get()
            self._writer.write(frame)
            await self._writer.drain()

    async def _rx_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            frame = await read_frame_async(self._reader)
            if frame is None:
                return
            self._last_rx = loop.time()
            if frame.frame_type == FRAME_TYPE_KEEPALIVE_REPLY:
                continue
            if frame.frame_type == FRAME_TYPE_IPV6:
                continue
            if frame.frame_type == FRAME_TYPE_IPV4:
                self.stack.handle_ipv4(frame.payload)

    async def _keepalive_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(self._keepalive_interval)
            idle = loop.time() - self._last_rx
            if self._dead_peer_timeout > 0 and idle > self._dead_peer_timeout:
                raise TunnelTimeoutError(
                    f"No frames or keepalive replies from gateway for {idle:.1f}s"
                )
            with suppress(asyncio.QueueFull):
                self._tx_queue.put_nowait(KEEPALIVE_REQUEST)

    async def _timer_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(_RETX_TICK)
            self.stack.tick_timers(loop.time())

    async def open_tcp(self, dst_ip: IPv4Address, dport: int, *, timeout: float = 10.0) -> TcpStream:
        if self._closed.is_set():
            raise ConnectionResetError("Userspace tunnel is closed")
        return await self.stack.open_tcp(dst_ip, dport, timeout=timeout)

    async def resolve_a(
        self, hostname: str, dns_server: IPv4Address, *, timeout: float = 3.0
    ) -> IPv4Address:
        if self._closed.is_set():
            raise ConnectionResetError("Userspace tunnel is closed")
        return await self.stack.resolve_a(hostname, dns_server, timeout=timeout)

    @property
    def error(self) -> Exception | None:
        return self._error

    async def wait_closed(self) -> None:
        await self._closed.wait()

    async def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        for task in self._tasks:
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self.stack.close_all(self._error)
        self._writer.close()
        with suppress(OSError, TimeoutError):
            await asyncio.wait_for(self._writer.wait_closed(), timeout=3.0)
