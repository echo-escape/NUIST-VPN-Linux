import asyncio
import struct
import unittest
from ipaddress import IPv4Address

from nuist_vpn.netstack import (
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_SYN,
    UserspaceNetStack,
    build_dns_a_query,
    build_ipv4_packet,
    build_tcp_segment,
    build_udp_datagram,
    internet_checksum,
    parse_dns_a_response,
    parse_ipv4_packet,
    parse_tcp_segment,
    parse_udp_datagram,
)
from nuist_vpn.proxy import (
    ForwardSpec,
    parse_bind_address,
    parse_forward_spec,
    start_socks5_server,
    start_tcp_forwarder,
)

_LOCAL_IP = IPv4Address("1.1.26.51")
_SERVER_IP = IPv4Address("10.255.252.52")
_DNS_IP = IPv4Address("202.195.224.100")


class _MockEchoPeer:
    """Simulates a remote TCP echo server + DNS server speaking raw IPv4 packets."""

    def __init__(self, stack: UserspaceNetStack, *, drop_first_data: bool = False) -> None:
        self.stack = stack
        self.drop_first_data = drop_first_data
        self._dropped_once = False
        self.server_seq = 5000
        self.peer_nxt: dict[tuple[int, int], int] = {}
        self.server_seqs: dict[tuple[int, int], int] = {}

    def on_client_packet(self, packet: bytes) -> None:
        parsed = parse_ipv4_packet(packet)
        assert parsed is not None
        src, dst, proto, payload = parsed
        assert src == _LOCAL_IP

        if proto == PROTO_UDP and dst == _DNS_IP:
            udp = parse_udp_datagram(payload)
            assert udp is not None
            sport, dport, dns_q = udp
            assert dport == 53
            txid = struct.unpack("!H", dns_q[:2])[0]
            # Build minimal DNS A response pointing to _SERVER_IP using compression pointer 0xc00c
            resp = (
                struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
                + dns_q[12:]
                + b"\xc0\x0c"
                + struct.pack("!HHIH", 1, 1, 60, 4)
                + _SERVER_IP.packed
            )
            reply_udp = build_udp_datagram(_DNS_IP, _LOCAL_IP, 53, sport, resp)
            reply_ip = build_ipv4_packet(_DNS_IP, _LOCAL_IP, PROTO_UDP, reply_udp)
            asyncio.get_running_loop().call_soon(self.stack.handle_ipv4, reply_ip)
            return

        if proto != PROTO_TCP or dst != _SERVER_IP:
            return
        tcp = parse_tcp_segment(payload)
        assert tcp is not None
        key = (tcp.sport, tcp.dport)

        if tcp.flags & TCP_SYN:
            self.peer_nxt[key] = (tcp.seq + 1) & 0xFFFFFFFF
            self.server_seqs[key] = self.server_seq
            self.server_seq += 1000
            syn_ack = build_tcp_segment(
                _SERVER_IP,
                _LOCAL_IP,
                tcp.dport,
                tcp.sport,
                self.server_seqs[key],
                self.peer_nxt[key],
                TCP_SYN | TCP_ACK,
                65535,
            )
            self.server_seqs[key] = (self.server_seqs[key] + 1) & 0xFFFFFFFF
            ip_pkt = build_ipv4_packet(_SERVER_IP, _LOCAL_IP, PROTO_TCP, syn_ack)
            asyncio.get_running_loop().call_soon(self.stack.handle_ipv4, ip_pkt)
            return

        if key not in self.peer_nxt:
            return

        if tcp.payload:
            if self.drop_first_data and not self._dropped_once:
                self._dropped_once = True
                return
            if tcp.seq == self.peer_nxt[key]:
                self.peer_nxt[key] = (self.peer_nxt[key] + len(tcp.payload)) & 0xFFFFFFFF
                # Echo payload back (split into 2 out-of-order segments when >= 4 bytes!)
                sseq = self.server_seqs[key]
                self.server_seqs[key] = (sseq + len(tcp.payload)) & 0xFFFFFFFF
                if len(tcp.payload) >= 4:
                    mid = len(tcp.payload) // 2
                    p2 = build_tcp_segment(
                        _SERVER_IP,
                        _LOCAL_IP,
                        tcp.dport,
                        tcp.sport,
                        (sseq + mid) & 0xFFFFFFFF,
                        self.peer_nxt[key],
                        TCP_ACK | TCP_PSH,
                        65535,
                        tcp.payload[mid:],
                    )
                    p1 = build_tcp_segment(
                        _SERVER_IP,
                        _LOCAL_IP,
                        tcp.dport,
                        tcp.sport,
                        sseq,
                        self.peer_nxt[key],
                        TCP_ACK | TCP_PSH,
                        65535,
                        tcp.payload[:mid],
                    )
                    loop = asyncio.get_running_loop()
                    loop.call_soon(self.stack.handle_ipv4, build_ipv4_packet(_SERVER_IP, _LOCAL_IP, PROTO_TCP, p2))
                    loop.call_soon(self.stack.handle_ipv4, build_ipv4_packet(_SERVER_IP, _LOCAL_IP, PROTO_TCP, p1))
                else:
                    echo = build_tcp_segment(
                        _SERVER_IP,
                        _LOCAL_IP,
                        tcp.dport,
                        tcp.sport,
                        sseq,
                        self.peer_nxt[key],
                        TCP_ACK | TCP_PSH,
                        65535,
                        tcp.payload,
                    )
                    asyncio.get_running_loop().call_soon(
                        self.stack.handle_ipv4,
                        build_ipv4_packet(_SERVER_IP, _LOCAL_IP, PROTO_TCP, echo),
                    )

        if tcp.flags & TCP_FIN:
            self.peer_nxt[key] = (self.peer_nxt[key] + 1) & 0xFFFFFFFF
            fin_ack = build_tcp_segment(
                _SERVER_IP,
                _LOCAL_IP,
                tcp.dport,
                tcp.sport,
                self.server_seqs[key],
                self.peer_nxt[key],
                TCP_FIN | TCP_ACK,
                65535,
            )
            self.server_seqs[key] = (self.server_seqs[key] + 1) & 0xFFFFFFFF
            asyncio.get_running_loop().call_soon(
                self.stack.handle_ipv4,
                build_ipv4_packet(_SERVER_IP, _LOCAL_IP, PROTO_TCP, fin_ack),
            )


class NetStackAndProxyTests(unittest.IsolatedAsyncioTestCase):
    def test_checksum_and_packet_roundtrip(self) -> None:
        tcp = build_tcp_segment(_LOCAL_IP, _SERVER_IP, 41234, 22, 100, 200, TCP_ACK | TCP_PSH, 8192, b"SSH-2.0")
        pkt = build_ipv4_packet(_LOCAL_IP, _SERVER_IP, PROTO_TCP, tcp, ident=7)
        # Valid IPv4 header checksum verifies to 0
        self.assertEqual(internet_checksum(pkt[:20]), 0)
        parsed = parse_ipv4_packet(pkt)
        assert parsed is not None
        src, dst, proto, payload = parsed
        self.assertEqual((src, dst, proto), (_LOCAL_IP, _SERVER_IP, PROTO_TCP))
        seg = parse_tcp_segment(payload)
        assert seg is not None
        self.assertEqual((seg.sport, seg.dport, seg.seq, seg.ack, seg.payload), (41234, 22, 100, 200, b"SSH-2.0"))

    def test_forward_and_bind_spec_parsers(self) -> None:
        self.assertEqual(
            parse_forward_spec("2222:10.255.252.52:22"),
            ForwardSpec("127.0.0.1", 2222, "10.255.252.52", 22),
        )
        self.assertEqual(
            parse_forward_spec("0.0.0.0:8080:web.nuist.edu.cn:80"),
            ForwardSpec("0.0.0.0", 8080, "web.nuist.edu.cn", 80),
        )
        self.assertEqual(parse_bind_address("1080"), ("127.0.0.1", 1080))
        self.assertEqual(parse_bind_address("127.0.0.1:1081"), ("127.0.0.1", 1081))

    def test_dns_query_and_response_parser(self) -> None:
        q = build_dns_a_query("lab.nuist.edu.cn", 0x1234)
        resp = (
            struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            + q[12:]
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + _SERVER_IP.packed
        )
        self.assertEqual(parse_dns_a_response(resp, 0x1234), _SERVER_IP)
        self.assertIsNone(parse_dns_a_response(resp, 0x9999))

    async def test_userspace_tcp_echo_with_ooo_reassembly_and_dns(self) -> None:
        peer_holder: list[_MockEchoPeer] = []
        stack = UserspaceNetStack(_LOCAL_IP, lambda pkt: peer_holder[0].on_client_packet(pkt))
        peer_holder.append(_MockEchoPeer(stack))

        resolved = await stack.resolve_a("ssh.nuist.edu.cn", _DNS_IP)
        self.assertEqual(resolved, _SERVER_IP)

        stream = await stack.open_tcp(_SERVER_IP, 22)
        payload = b"hello-nuist-ssh-" * 300  # 4800 bytes > 3 MSS segments
        stream.write(payload)
        await stream.drain()
        stream.write_eof()

        received = bytearray()
        while chunk := await stream.read():
            received.extend(chunk)
        self.assertEqual(bytes(received), payload)

    async def test_userspace_tcp_retransmits_dropped_segment(self) -> None:
        peer_holder: list[_MockEchoPeer] = []
        stack = UserspaceNetStack(_LOCAL_IP, lambda pkt: peer_holder[0].on_client_packet(pkt))
        peer_holder.append(_MockEchoPeer(stack, drop_first_data=True))

        stream = await stack.open_tcp(_SERVER_IP, 22)
        stream.write(b"retry-me")
        # Advance synthetic timer past base RTO (0.5s) to trigger retransmit deterministically
        stack.tick_timers(asyncio.get_running_loop().time() + 1.0)
        reply = await asyncio.wait_for(stream.read(), timeout=1.0)
        self.assertEqual(reply, b"retry-me")
        stream.close()

    async def test_local_tcp_forwarder_and_socks5_end_to_end(self) -> None:
        peer_holder: list[_MockEchoPeer] = []
        stack = UserspaceNetStack(_LOCAL_IP, lambda pkt: peer_holder[0].on_client_packet(pkt))
        peer_holder.append(_MockEchoPeer(stack))

        # Minimal shim matching UserspaceTunnel's open_tcp / resolve_a interface
        class _TunnelShim:
            open_tcp = staticmethod(stack.open_tcp)
            resolve_a = staticmethod(stack.resolve_a)

        tunnel_shim = _TunnelShim()

        # 1. Test `-L` TCP forwarder
        fwd_srv = await start_tcp_forwarder(
            ForwardSpec("127.0.0.1", 0, "ssh.nuist.edu.cn", 22),
            lambda: tunnel_shim,  # type: ignore[arg-type,return-value]
            campus_dns=_DNS_IP,
        )
        fwd_port = fwd_srv.sockets[0].getsockname()[1]

        # 2. Test `-D` SOCKS5 server
        socks_srv = await start_socks5_server(
            "127.0.0.1",
            0,
            lambda: tunnel_shim,  # type: ignore[arg-type,return-value]
            campus_dns=_DNS_IP,
        )
        socks_port = socks_srv.sockets[0].getsockname()[1]

        try:
            r, w = await asyncio.open_connection("127.0.0.1", fwd_port)
            w.write(b"SSH-2.0-OpenSSH_Test\r\n")
            await w.drain()
            w.write_eof()
            echoed = await asyncio.wait_for(r.read(), timeout=2.0)
            w.close()
            self.assertEqual(echoed, b"SSH-2.0-OpenSSH_Test\r\n")

            # SOCKS5 domain CONNECT (ATYP=0x03) using campus DNS over tunnel UDP
            sr, sw = await asyncio.open_connection("127.0.0.1", socks_port)
            sw.write(b"\x05\x01\x00")
            await sw.drain()
            self.assertEqual(await sr.readexactly(2), b"\x05\x00")

            domain = b"ssh.nuist.edu.cn"
            sw.write(b"\x05\x01\x00\x03" + bytes((len(domain),)) + domain + struct.pack("!H", 22))
            await sw.drain()
            rep = await sr.readexactly(10)
            self.assertEqual(rep[:2], b"\x05\x00")

            sw.write(b"via-socks5-ok")
            await sw.drain()
            sw.write_eof()
            socks_echo = await asyncio.wait_for(sr.read(), timeout=2.0)
            sw.close()
            self.assertEqual(socks_echo, b"via-socks5-ok")
        finally:
            fwd_srv.close()
            socks_srv.close()
            await asyncio.gather(fwd_srv.wait_closed(), socks_srv.wait_closed())
