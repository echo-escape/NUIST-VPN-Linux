"""Command-line interface for the NUIST Enlink SSL VPN client."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import signal
import sys
from collections.abc import Awaitable, Callable, Sequence
from ipaddress import IPv4Address

from nuist_vpn import __version__
from nuist_vpn.captcha import render_png_ansi, save_captcha_png
from nuist_vpn.controller import (
    AuthFailedError,
    CaptchaRequiredError,
    ControllerError,
    DEFAULT_GATEWAY_HOST,
    DEFAULT_GATEWAY_PORT,
    EnlinkController,
    LoginSession,
    TerminalRules,
    UnsupportedPolicyError,
    detect_fake_ip,
)
from nuist_vpn.netstack import UserspaceNetStack
from nuist_vpn.proxy import parse_bind_address, parse_forward_spec, start_socks5_server, start_tcp_forwarder
from nuist_vpn.tun import DEFAULT_MTU, normalize_targets, run_tun_on_tunnel
from nuist_vpn.tunnel import (
    DEFAULT_DEAD_PEER_TIMEOUT,
    DEFAULT_KEEPALIVE_INTERVAL,
    EnlinkTunnel,
    TunnelAuthError,
    TunnelTimeoutError,
)

logger = logging.getLogger("nuist_vpn")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nuist-vpn", description="Zero-dependency NUIST Enlink SSL VPN CLI.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check DNS, Fake-IP, TLS, and controller reachability")
    _add_gateway_args(p_check)

    p_conn = sub.add_parser("connect", help="Authenticate and start Linux TUN tunnel (or --dry-run)")
    _add_gateway_args(p_conn)
    _add_session_args(p_conn)
    p_conn.add_argument("-t", "--target", action="append", default=[], help="Campus IPv4 or CIDR to route (repeatable)")
    p_conn.add_argument("--mtu", type=int, default=DEFAULT_MTU, help=f"TUN MTU (default: {DEFAULT_MTU})")
    p_conn.add_argument("--no-policy-route", action="store_true", help="Disable high-priority Linux ip-rule")
    p_conn.add_argument("--dry-run", action="store_true", help="Test login, TLS handshake, and logout without TUN")

    p_proxy = sub.add_parser("proxy", help="Rootless TCP port forwarder (-L) and SOCKS5 proxy (-D)")
    _add_gateway_args(p_proxy)
    _add_session_args(p_proxy)
    p_proxy.add_argument("-L", "--forward", action="append", default=[], metavar="[BIND:]PORT:HOST:PORT")
    p_proxy.add_argument("-D", "--socks", metavar="[BIND:]PORT", help="Local SOCKS5 bind address (e.g. 127.0.0.1:1080)")
    return parser


def _add_gateway_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--gateway", default=os.environ.get("NUIST_VPN_GATEWAY", DEFAULT_GATEWAY_HOST))
    p.add_argument("--port", type=int, default=int(os.environ.get("NUIST_VPN_PORT", str(DEFAULT_GATEWAY_PORT))))
    p.add_argument("--gateway-ip", default=os.environ.get("NUIST_VPN_GATEWAY_IP"), help="Direct IP (keeps SNI/TLS verify)")


def _add_session_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-u", "--user", default=os.environ.get("NUIST_VPN_USER"), help="NUIST username (or NUIST_VPN_USER)")
    p.add_argument("--keepalive", type=float, default=DEFAULT_KEEPALIVE_INTERVAL)
    p.add_argument("--dead-timeout", type=float, default=DEFAULT_DEAD_PEER_TIMEOUT)
    p.add_argument("--no-reconnect", action="store_true", help="Exit on disconnect instead of reconnecting")
    p.add_argument("--no-ansi-captcha", action="store_true", help="Save captcha PNG without terminal preview")


def _warn_fake_ip(gateway: str, gateway_ip: str | None) -> None:
    if not gateway_ip and (fake := detect_fake_ip(gateway)):
        logger.warning("%s resolved to Fake-IP %s (FlClash). Pass --gateway-ip 202.195.225.220 or use flclash-nuist-split.js.", gateway, fake)


def _install_stop_signals(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for name in ("SIGINT", "SIGTERM"):
        if (sig := getattr(signal, name, None)) is not None:
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass


async def _prompt_captcha(ctrl: EnlinkController, cookie: str, show_ansi: bool) -> str:
    while True:
        png = await ctrl.get_captcha(cookie)
        print(f"\nVerification code required. Image saved to: {save_captcha_png(png)}")
        if show_ansi:
            try:
                print(render_png_ansi(png))
            except ValueError:
                pass
        code = input("Enter captcha (or 'r' to refresh): ").strip()
        if code and code.lower() != "r":
            return code


async def _login(ctrl: EnlinkController, args: argparse.Namespace) -> tuple[LoginSession, TerminalRules]:
    user = args.user or input("NUIST Username: ").strip()
    pw = os.environ.get("NUIST_VPN_PASSWORD") or getpass.getpass("NUIST Password: ")
    if not user or not pw:
        raise ValueError("Username and password are required")

    challenge = await ctrl.generate_key()
    code = ""
    for attempt in range(5):
        try:
            session = await ctrl.login(user, pw, challenge, captcha_code=code)
            break
        except CaptchaRequiredError:
            code = await _prompt_captcha(ctrl, challenge.session_cookie, not args.no_ansi_captcha)
        except AuthFailedError as exc:
            if attempt >= 4 or "验证码" not in str(exc):
                raise
            logger.warning("%s — refreshing captcha...", exc)
            code = await _prompt_captcha(ctrl, challenge.session_cookie, not args.no_ansi_captcha)
    else:
        raise AuthFailedError("Too many failed login attempts")

    rules = await ctrl.get_rules(session)
    if rules.spa_required:
        await ctrl.logout(session)
        raise UnsupportedPolicyError("Controller policy requires SPA (spa_status=true)")
    return session, rules


async def _supervise(
    args: argparse.Namespace,
    ctrl: EnlinkController,
    session: LoginSession,
    rules: TerminalRules,
    stop: asyncio.Event,
    serve_tunnel: Callable[[EnlinkTunnel], Awaitable[None]],
) -> int:
    """Shared connect -> updateUserSession -> serve -> checkByIds -> backoff-reconnect loop."""
    gw = rules.gateways[0]
    dial_ip = args.gateway_ip or (gw.direct_ip if detect_fake_ip(gw.hostname) else None)
    backoff = 1.0

    while not stop.is_set():
        tunnel: EnlinkTunnel | None = None
        try:
            tunnel = await EnlinkTunnel.connect(
                gw.hostname, gw.port, session.username, rules.token,
                connect_ip=dial_ip, keepalive_interval=args.keepalive, dead_peer_timeout=args.dead_timeout,
            )
            backoff = 1.0
            await ctrl.update_user_session(
                session, virtual_ipv4=str(tunnel.config.ipv4), virtual_ipv6=str(tunnel.config.ipv6 or ""),
                gateway=f"{gw.hostname}:{gw.port}",
            )
            await serve_tunnel(tunnel)
            if stop.is_set():
                return 0
            logger.warning("Gateway closed the tunnel stream.")
        except TunnelAuthError as exc:
            logger.error("Gateway rejected session token (%s): %s", exc.code, exc)
            return 1
        except (OSError, EOFError, TunnelTimeoutError) as exc:
            if stop.is_set():
                return 0
            logger.warning("Tunnel interrupted: %s", exc)
        finally:
            if tunnel is not None:
                await tunnel.close()

        if args.no_reconnect:
            return 1
        if gw.gateway_id and not await ctrl.check_gateways(session, [gw.gateway_id]):
            logger.error("Session is no longer active on controller; please log in again.")
            return 1

        logger.info("Reconnecting in %.0fs...", backoff)
        try:
            await asyncio.wait_for(stop.wait(), timeout=backoff)
            return 0
        except TimeoutError:
            backoff = min(backoff * 2.0, 15.0)
    return 0


async def _run_command(args: argparse.Namespace) -> int:
    _warn_fake_ip(args.gateway, args.gateway_ip)
    ctrl = EnlinkController(args.gateway, args.port, connect_ip=args.gateway_ip)

    if args.command == "check":
        ch = await ctrl.generate_key()
        logger.info("Controller reachable via verified TLS (%s:%d%s); generateKey OK (key_len=%d).",
                    args.gateway, args.port, f" via {args.gateway_ip}" if args.gateway_ip else "", len(ch.aes_key))
        return 0

    if args.command == "connect":
        if not args.dry_run and not args.target:
            raise ValueError("Specify at least one --target IPv4/CIDR, or pass --dry-run")
        if not args.dry_run and sys.platform != "linux":
            raise OSError(f"TUN mode requires Linux; on {sys.platform}, use `nuist-vpn proxy` or `connect --dry-run`")
        targets = normalize_targets(args.target) if args.target else ()
    else:
        if not args.forward and not args.socks:
            raise ValueError("Specify at least one -L/--forward or -D/--socks")
        forward_specs = [parse_forward_spec(s) for s in args.forward]
        socks_bind = parse_bind_address(args.socks) if args.socks else None

    session, rules = await _login(ctrl, args)
    gw = rules.gateways[0]
    logger.info("Authenticated as %s (%s). Gateway: %s:%d (direct_ip=%s, dns=%s)",
                session.display_name, session.username, gw.hostname, gw.port, gw.direct_ip or "auto", gw.dns or "none")

    try:
        if args.command == "connect" and args.dry_run:
            dial_ip = args.gateway_ip or (gw.direct_ip if detect_fake_ip(gw.hostname) else None)
            cfg, acked = await EnlinkTunnel.probe(gw.hostname, gw.port, session.username, rules.token, connect_ip=dial_ip)
            logger.info("TLS handshake OK -> ipv4=%s mask=%s gw=%s dns=%s ipv6=%s keepalive_reply=%s",
                        cfg.ipv4, cfg.netmask or "-", cfg.gateway_ipv4 or "-", cfg.dns_ipv4 or "-", cfg.ipv6 or "-",
                        "yes" if acked else "no")
            return 0

        stop = asyncio.Event()
        _install_stop_signals(stop)

        if args.command == "connect":
            async def serve_tun(tunnel: EnlinkTunnel) -> None:
                async def on_ready(cfg, iface: str) -> None:
                    logger.info("TUN %s up -> local=%s routes=%s", iface, cfg.ipv4, ", ".join(map(str, targets)))
                await run_tun_on_tunnel(
                    tunnel, targets, mtu=args.mtu, policy_route=not args.no_policy_route, on_ready=on_ready, stop_event=stop
                )
            return await _supervise(args, ctrl, session, rules, stop, serve_tun)

        # `proxy` mode
        campus_dns = IPv4Address(gw.dns) if gw.dns else None
        active_stack: list[UserspaceNetStack | None] = [None]
        servers: list[asyncio.Server] = []
        try:
            for spec in forward_specs:
                servers.append(await start_tcp_forwarder(spec, lambda: active_stack[0], campus_dns))
                logger.info("TCP forward %s:%d -> %s:%d", spec.bind_host, spec.bind_port, spec.remote_host, spec.remote_port)
            if socks_bind:
                servers.append(await start_socks5_server(socks_bind[0], socks_bind[1], lambda: active_stack[0], campus_dns))
                logger.info("SOCKS5 proxy listening on %s:%d", socks_bind[0], socks_bind[1])

            async def serve_proxy(tunnel: EnlinkTunnel) -> None:
                stack = UserspaceNetStack(tunnel.config.ipv4, tunnel.send_ipv4)
                active_stack[0] = stack
                logger.info("Userspace tunnel active -> local=%s (zero TUN/FlClash conflict)", tunnel.config.ipv4)
                try:
                    await tunnel.run(stack.handle_ipv4, stop_event=stop, extra_coros=(stack.timer_loop(),))
                finally:
                    active_stack[0] = None
                    stack.close_all()

            return await _supervise(args, ctrl, session, rules, stop, serve_proxy)
        finally:
            for s in servers:
                s.close()
            if servers:
                await asyncio.gather(*(s.wait_closed() for s in servers), return_exceptions=True)
    finally:
        logger.info("Logging out...")
        await ctrl.logout(session)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    try:
        return asyncio.run(_run_command(args))
    except KeyboardInterrupt:
        return 130
    except (ControllerError, ValueError, OSError, PermissionError) as exc:
        logger.error("%s", exc)
        return 1
