"""Compact pure-Python userspace IPv4/TCP/UDP(DNS) stack for rootless tunneling."""

from __future__ import annotations

import asyncio
import os
import secrets
import struct
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address

PROTO_TCP, PROTO_UDP = 6, 17
TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

_MSS, _MAX_WND, _MAX_OOO = 1360, 65_535, 64
_RETX_TICK, _BASE_RTO, _MAX_RTO, _MAX_RETRIES = 0.2, 0.5, 4.0, 8
_M32 = 0xFFFFFFFF


def _sdiff(a: int, b: int) -> int:
    d = (a - b) & _M32
    return d - 0x100000000 if d >= 0x80000000 else d


def internet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_ipv4_packet(src: IPv4Address, dst: IPv4Address, proto: int, payload: bytes, *, ident: int = 0) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, 64, proto, 0, src.packed, dst.packed)
    ck = internet_checksum(hdr)
    return hdr[:10] + struct.pack("!H", ck) + hdr[12:] + payload


def parse_ipv4_packet(pkt: bytes) -> tuple[IPv4Address, IPv4Address, int, bytes] | None:
    if len(pkt) < 20 or (pkt[0] >> 4) != 4:
        return None
    ihl, total = (pkt[0] & 0x0F) * 4, int.from_bytes(pkt[2:4], "big")
    if ihl < 20 or total < ihl or total > len(pkt) or (int.from_bytes(pkt[6:8], "big") & 0x3FFF):
        return None
    return IPv4Address(pkt[12:16]), IPv4Address(pkt[16:20]), pkt[9], pkt[ihl:total]


def build_tcp_segment(
    src: IPv4Address, dst: IPv4Address, sport: int, dport: int,
    seq: int, ack: int, flags: int, window: int, payload: bytes = b"", options: bytes = b"",
) -> bytes:
    if len(options) % 4:
        options += b"\x00" * (4 - len(options) % 4)
    hdr = struct.pack(
        "!HHIIBBHHH", sport & 0xFFFF, dport & 0xFFFF, seq & _M32, ack & _M32,
        ((20 + len(options)) // 4) << 4, flags & 0x3F, max(0, min(window, _MAX_WND)), 0, 0,
    ) + options
    pseudo = struct.pack("!4s4sBBH", src.packed, dst.packed, 0, PROTO_TCP, len(hdr) + len(payload))
    ck = internet_checksum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", ck) + hdr[18:] + payload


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


def parse_tcp_segment(seg: bytes) -> ParsedTcp | None:
    if len(seg) < 20:
        return None
    sport, dport, seq, ack, off_res, flags, window = struct.unpack("!HHIIBBH", seg[:16])
    doff = (off_res >> 4) * 4
    if doff < 20 or doff > len(seg):
        return None
    mss, opts, i = None, seg[20:doff], 0
    while i < len(opts):
        k = opts[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        if i + 1 >= len(opts) or opts[i + 1] < 2 or i + opts[i + 1] > len(opts):
            break
        if k == 2 and opts[i + 1] == 4:
            mss = int.from_bytes(opts[i + 2 : i + 4], "big")
        i += opts[i + 1]
    return ParsedTcp(sport, dport, seq, ack, flags & 0x3F, window, mss, seg[doff:])


def build_udp_datagram(src: IPv4Address, dst: IPv4Address, sport: int, dport: int, payload: bytes) -> bytes:
    ln = 8 + len(payload)
    hdr = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, ln, 0)
    ck = internet_checksum(struct.pack("!4s4sBBH", src.packed, dst.packed, 0, PROTO_UDP, ln) + hdr + payload) or 0xFFFF
    return struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, ln, ck) + payload


def parse_udp_datagram(data: bytes) -> tuple[int, int, bytes] | None:
    if len(data) < 8:
        return None
    sport, dport, ln, _ = struct.unpack("!HHHH", data[:8])
    return (sport, dport, data[8:ln]) if 8 <= ln <= len(data) else None


def build_dns_a_query(hostname: str, txid: int) -> bytes:
    labels = [p.encode("ascii") for p in hostname.strip(".").split(".") if p]
    if not labels or any(len(lbl) > 63 for lbl in labels):
        raise ValueError(f"Invalid DNS hostname: {hostname!r}")
    qname = b"".join(bytes((len(lbl),)) + lbl for lbl in labels) + b"\x00"
    return struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def parse_dns_a_response(pkt: bytes, expected_txid: int) -> IPv4Address | None:
    if len(pkt) < 12:
        return None
    txid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", pkt[:12])
    if txid != (expected_txid & 0xFFFF) or not (flags & 0x8000) or (flags & 0x0F):
        return None

    def skip_name(off: int) -> int:
        for _ in range(128):
            if off >= len(pkt):
                raise ValueError
            ln = pkt[off]
            if ln == 0:
                return off + 1
            if (ln & 0xC0) == 0xC0:
                return off + 2
            off += 1 + ln
        raise ValueError

    off = 12
    try:
        for _ in range(qd):
            off = skip_name(off) + 4
        for _ in range(an):
            off = skip_name(off)
            if off + 10 > len(pkt):
                return None
            rtype, rcls, _, rlen = struct.unpack("!HHIH", pkt[off : off + 10])
            off += 10
            if off + rlen > len(pkt):
                return None
            if rtype == 1 and rcls == 1 and rlen == 4:
                return IPv4Address(pkt[off : off + 4])
            off += rlen
    except ValueError:
        return None
    return None


@dataclass(slots=True)
class _Seg:
    seq: int
    flags: int
    payload: bytes
    sent_at: float
    rto: float = _BASE_RTO
    retries: int = 0

    @property
    def span(self) -> int:
        return len(self.payload) + int(bool(self.flags & TCP_SYN)) + int(bool(self.flags & TCP_FIN))


class TcpStream:
    """Async client TCP stream running over `UserspaceNetStack`."""

    def __init__(self, stack: UserspaceNetStack, sport: int, dst_ip: IPv4Address, dport: int) -> None:
        self._stack, self.sport, self.dst_ip, self.dport = stack, sport, dst_ip, dport
        self.state = "SYN_SENT"
        self._iss = int.from_bytes(os.urandom(4), "big")
        self._snd_una = self._snd_nxt = self._iss
        self._snd_wnd, self._peer_mss, self._rcv_nxt, self._dups = _MSS * 4, _MSS, 0, 0
        self._tx, self._rx, self._unacked, self._ooo = bytearray(), bytearray(), [], {}
        self._local_eof = self._fin_sent = self._remote_eof = False
        self._err: Exception | None = None
        self._rx_ev, self._tx_ev = asyncio.Event(), asyncio.Event()
        self._tx_ev.set()
        self._conn_fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    def _raw(self, seq: int, ack: int, flags: int, payload: bytes = b"", opts: bytes = b"") -> None:
        wnd = _MAX_WND if (flags & TCP_SYN) else max(0, _MAX_WND - len(self._rx))
        self._stack._send_tcp(self.dst_ip, self.sport, self.dport, seq, ack, flags, wnd, payload, opts)

    def _start(self) -> None:
        self._unacked.append(_Seg(self._iss, TCP_SYN, b"", asyncio.get_running_loop().time()))
        self._snd_nxt = (self._iss + 1) & _M32
        self._raw(self._iss, 0, TCP_SYN, opts=struct.pack("!BBH", 2, 4, _MSS))

    async def wait_connected(self, timeout: float = 10.0) -> None:
        try:
            async with asyncio.timeout(timeout):
                await self._conn_fut
        except TimeoutError:
            self.abort(TimeoutError(f"TCP connect to {self.dst_ip}:{self.dport} timed out"))
            raise

    async def read(self, n: int = 32_768) -> bytes:
        while not self._rx:
            if self._err is not None:
                raise self._err
            if self._remote_eof or self.state == "CLOSED":
                return b""
            self._rx_ev.clear()
            await self._rx_ev.wait()
        was_full = len(self._rx) >= _MAX_WND
        chunk = bytes(self._rx[:n])
        del self._rx[: len(chunk)]
        if was_full and len(self._rx) < _MAX_WND and self.state in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2"):
            self._raw(self._snd_nxt, self._rcv_nxt, TCP_ACK)
        return chunk

    def write(self, data: bytes) -> None:
        if not data:
            return
        if self._err is not None:
            raise self._err
        if self._local_eof or self.state in ("CLOSED", "FIN_WAIT_1", "FIN_WAIT_2", "LAST_ACK"):
            raise ConnectionResetError("TCP stream is closing or closed")
        self._tx.extend(data)
        self._flush()
        if len(self._tx) > 131_072:
            self._tx_ev.clear()

    async def drain(self) -> None:
        while len(self._tx) > 131_072:
            if self._err is not None:
                raise self._err
            if self.state == "CLOSED":
                raise ConnectionResetError("TCP stream closed")
            await self._tx_ev.wait()

    def write_eof(self) -> None:
        if not self._local_eof and self.state != "CLOSED":
            self._local_eof = True
            self._flush()

    def close(self) -> None:
        if self.state == "SYN_SENT":
            self.abort()
        elif self.state != "CLOSED":
            self.write_eof()

    def abort(self, err: Exception | None = None) -> None:
        if self.state == "CLOSED":
            return
        if self.state in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT"):
            self._raw(self._snd_nxt, self._rcv_nxt, TCP_RST | TCP_ACK)
        self._finish(err)

    def _finish(self, err: Exception | None = None) -> None:
        self.state = "CLOSED"
        self._unacked.clear()
        self._tx.clear()
        self._ooo.clear()
        if err is not None and self._err is None:
            self._err = err
        if not self._conn_fut.done():
            self._conn_fut.set_exception(err or ConnectionResetError("Connection closed"))
        self._rx_ev.set()
        self._tx_ev.set()
        self._stack._tcp.pop((self.sport, self.dst_ip, self.dport), None)

    def _flush(self) -> None:
        if self.state not in ("ESTABLISHED", "CLOSE_WAIT"):
            return
        now = asyncio.get_running_loop().time()
        avail = max(0, self._snd_wnd - _sdiff(self._snd_nxt, self._snd_una))
        while self._tx and avail > 0:
            ln = min(len(self._tx), self._peer_mss, avail)
            data = bytes(self._tx[:ln])
            del self._tx[:ln]
            seq = self._snd_nxt
            self._snd_nxt = (seq + ln) & _M32
            avail -= ln
            self._unacked.append(_Seg(seq, TCP_ACK | TCP_PSH, data, now))
            self._raw(seq, self._rcv_nxt, TCP_ACK | TCP_PSH, data)
        if len(self._tx) <= 65_536:
            self._tx_ev.set()
        if self._local_eof and not self._tx and not self._fin_sent:
            self._fin_sent = True
            seq = self._snd_nxt
            self._snd_nxt = (seq + 1) & _M32
            self._unacked.append(_Seg(seq, TCP_FIN | TCP_ACK, b"", now))
            self._raw(seq, self._rcv_nxt, TCP_FIN | TCP_ACK)
            self.state = "LAST_ACK" if self.state == "CLOSE_WAIT" else "FIN_WAIT_1"

    def _on_segment(self, seg: ParsedTcp) -> None:
        if self.state == "CLOSED":
            return
        if seg.flags & TCP_RST:
            return self._finish(ConnectionResetError(f"TCP reset by {self.dst_ip}:{self.dport}"))
        if self.state == "SYN_SENT":
            if (seg.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) and seg.ack == self._snd_nxt:
                self._snd_una, self._rcv_nxt, self._snd_wnd = seg.ack, (seg.seq + 1) & _M32, seg.window
                if seg.mss:
                    self._peer_mss = max(256, min(seg.mss, _MSS))
                self._unacked.clear()
                self.state = "ESTABLISHED"
                self._raw(self._snd_nxt, self._rcv_nxt, TCP_ACK)
                if not self._conn_fut.done():
                    self._conn_fut.set_result(None)
                if seg.payload:
                    self._accept((seg.seq + 1) & _M32, seg.payload)
            return

        if seg.flags & TCP_ACK:
            self._snd_wnd = seg.window
            if _sdiff(seg.ack, self._snd_una) > 0 and _sdiff(seg.ack, self._snd_nxt) <= 0:
                self._snd_una, self._dups = seg.ack, 0
                kept: list[_Seg] = []
                for it in self._unacked:
                    if _sdiff((it.seq + it.span) & _M32, seg.ack) > 0:
                        if it.payload and _sdiff(it.seq, seg.ack) < 0:
                            cut = _sdiff(seg.ack, it.seq)
                            it.seq, it.payload = seg.ack, it.payload[cut:]
                        kept.append(it)
                self._unacked = kept
                if self.state == "FIN_WAIT_1" and not self._unacked:
                    self.state = "FIN_WAIT_2"
                elif self.state == "LAST_ACK" and not self._unacked:
                    return self._finish()
            elif seg.ack == self._snd_una and not seg.payload and not (seg.flags & TCP_FIN) and self._unacked:
                self._dups += 1
                if self._dups == 3:
                    self._retx_head(asyncio.get_running_loop().time())

        need_ack = False
        if seg.payload:
            self._accept(seg.seq, seg.payload)
            need_ack = True
        if (seg.flags & TCP_FIN) and ((seg.seq + len(seg.payload)) & _M32) == self._rcv_nxt:
            self._rcv_nxt = (self._rcv_nxt + 1) & _M32
            self._remote_eof = True
            self._rx_ev.set()
            need_ack = True
            if self.state == "ESTABLISHED":
                self.state = "CLOSE_WAIT"
            elif self.state in ("FIN_WAIT_1", "FIN_WAIT_2"):
                self._raw(self._snd_nxt, self._rcv_nxt, TCP_ACK)
                return self._finish()
        if need_ack:
            self._raw(self._snd_nxt, self._rcv_nxt, TCP_ACK)
        self._flush()

    def _accept(self, seq: int, data: bytes) -> None:
        diff = _sdiff(seq, self._rcv_nxt)
        if diff < 0:
            if -diff >= len(data):
                return
            data, seq, diff = data[-diff:], self._rcv_nxt, 0
        if diff == 0:
            self._rx.extend(data)
            self._rcv_nxt = (self._rcv_nxt + len(data)) & _M32
            while True:
                hit = [k for k in self._ooo if _sdiff(k, self._rcv_nxt) <= 0]
                if not hit:
                    break
                for k in hit:
                    chunk = self._ooo.pop(k)
                    off = -_sdiff(k, self._rcv_nxt)
                    if off < len(chunk):
                        self._rx.extend(chunk[off:])
                        self._rcv_nxt = (self._rcv_nxt + len(chunk) - off) & _M32
            self._rx_ev.set()
        elif len(self._ooo) < _MAX_OOO and len(data) > len(self._ooo.get(seq, b"")):
            self._ooo[seq] = data

    def _retx_head(self, now: float) -> None:
        h = self._unacked[0]
        h.sent_at, h.retries, h.rto = now, h.retries + 1, min(h.rto * 2.0, _MAX_RTO)
        self._raw(
            h.seq, 0 if (h.flags & TCP_SYN) else self._rcv_nxt, h.flags, h.payload,
            struct.pack("!BBH", 2, 4, _MSS) if (h.flags & TCP_SYN) else b"",
        )

    def _on_timer(self, now: float) -> None:
        if self.state == "CLOSED":
            return
        if self._unacked and now - self._unacked[0].sent_at >= self._unacked[0].rto:
            if self._unacked[0].retries >= _MAX_RETRIES:
                return self.abort(TimeoutError(f"TCP retransmission timeout to {self.dst_ip}:{self.dport}"))
            self._retx_head(now)
        elif self._tx and self._snd_wnd == 0:
            self._raw(self._snd_nxt, self._rcv_nxt, TCP_ACK)


class UserspaceNetStack:
    """Multiplexes TCP streams and UDP DNS queries over raw IPv4 callbacks."""

    def __init__(self, local_ip: IPv4Address, send_ipv4: Callable[[bytes], None]) -> None:
        self.local_ip, self._send_ipv4 = local_ip, send_ipv4
        self._ident = secrets.randbelow(65_535)
        self._next_port = 40_000 + secrets.randbelow(10_000)
        self._tcp: dict[tuple[int, IPv4Address, int], TcpStream] = {}
        self._udp: dict[int, asyncio.Future[bytes]] = {}

    def _alloc_port(self) -> int:
        used = {k[0] for k in self._tcp} | set(self._udp)
        for _ in range(20_000):
            p = self._next_port
            self._next_port = 40_000 + ((p - 40_000 + 1) % 20_000)
            if p not in used:
                return p
        raise OSError("Exhausted ephemeral userspace ports")

    def _send_ip(self, dst: IPv4Address, proto: int, payload: bytes) -> None:
        self._ident = (self._ident + 1) & 0xFFFF
        self._send_ipv4(build_ipv4_packet(self.local_ip, dst, proto, payload, ident=self._ident))

    def _send_tcp(
        self, dst: IPv4Address, sport: int, dport: int, seq: int, ack: int, flags: int, wnd: int,
        payload: bytes = b"", opts: bytes = b"",
    ) -> None:
        self._send_ip(dst, PROTO_TCP, build_tcp_segment(self.local_ip, dst, sport, dport, seq, ack, flags, wnd, payload, opts))

    async def open_tcp(self, dst_ip: IPv4Address, dport: int, *, timeout: float = 10.0) -> TcpStream:
        sport = self._alloc_port()
        stream = TcpStream(self, sport, dst_ip, dport)
        self._tcp[(sport, dst_ip, dport)] = stream
        stream._start()
        await stream.wait_connected(timeout=timeout)
        return stream

    async def resolve_a(self, hostname: str, dns_server: IPv4Address, *, timeout: float = 3.0) -> IPv4Address:
        sport, txid = self._alloc_port(), secrets.randbelow(65_536)
        fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self._udp[sport] = fut
        try:
            self._send_ip(dns_server, PROTO_UDP, build_udp_datagram(self.local_ip, dns_server, sport, 53, build_dns_a_query(hostname, txid)))
            async with asyncio.timeout(timeout):
                resp = await fut
        finally:
            self._udp.pop(sport, None)
        addr = parse_dns_a_response(resp, txid)
        if addr is None:
            raise OSError(f"Campus DNS {dns_server} returned no A record for {hostname}")
        return addr

    def handle_ipv4(self, packet: bytes) -> None:
        parsed = parse_ipv4_packet(packet)
        if not parsed or parsed[1] != self.local_ip:
            return
        src, _, proto, payload = parsed
        if proto == PROTO_TCP and (tcp := parse_tcp_segment(payload)):
            conn = self._tcp.get((tcp.dport, src, tcp.sport))
            if conn:
                conn._on_segment(tcp)
            elif not (tcp.flags & TCP_RST):
                self._send_tcp(src, tcp.dport, tcp.sport, tcp.ack if (tcp.flags & TCP_ACK) else 0, 0, TCP_RST, 0)
        elif proto == PROTO_UDP and (udp := parse_udp_datagram(payload)):
            fut = self._udp.get(udp[1])
            if fut and not fut.done():
                fut.set_result(udp[2])

    def tick_timers(self, now: float) -> None:
        for conn in list(self._tcp.values()):
            conn._on_timer(now)

    async def timer_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(_RETX_TICK)
            self.tick_timers(loop.time())

    def close_all(self, err: Exception | None = None) -> None:
        e = err or ConnectionResetError("VPN tunnel closed")
        for conn in list(self._tcp.values()):
            conn._finish(e)
        for fut in list(self._udp.values()):
            if not fut.done():
                fut.set_exception(e)
        self._udp.clear()
