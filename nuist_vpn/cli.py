"""Command-line interface for the NUIST Enlink SSL VPN client."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import signal
import sys
from collections.abc import Sequence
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
from nuist_vpn.netstack import UserspaceTunnel
from nuist_vpn.protocol import SessionConfig, TunnelAuthError
from nuist_vpn.proxy import (
    parse_bind_address,
    parse_forward_spec,
    start_socks5_server,
    start_tcp_forwarder,
)
from nuist_vpn.tun import (
    DEFAULT_DEAD_PEER_TIMEOUT,
    DEFAULT_KEEPALIVE_INTERVAL,
    DEFAULT_MTU,
    TunnelOptions,
    TunnelTimeoutError,
    connect_and_run_tunnel,
    normalize_targets,
    probe_tls_handshake,
)

logger = logging.getLogger("nuist_vpn")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nuist-vpn",
        description="Lightweight, zero-dependency CLI client for NUIST Enlink SSL VPN.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    sub = parser.add_subparsers(dest="command", required=True)

    # `check` subcommand
    p_check = sub.add_parser("check", help="Check DNS, Fake-IP, TLS, and controller reachability")
    _add_gateway_args(p_check)

    # `connect` subcommand (Linux TUN mode + `--dry-run`)
    p_conn = sub.add_parser("connect", help="Authenticate and start the Linux TUN VPN tunnel")
    _add_gateway_args(p_conn)
    _add_auth_and_keepalive_args(p_conn)
    p_conn.add_argument(
        "-t",
        "--target",
        action="append",
        default=[],
        help="Campus IPv4 address or CIDR to route via VPN (repeatable, e.g. 10.255.252.52)",
    )
    p_conn.add_argument(
        "--mtu",
        type=int,
        default=DEFAULT_MTU,
        help=f"TUN interface MTU (default: {DEFAULT_MTU})",
    )
    p_conn.add_argument(
        "--no-policy-route",
        action="store_true",
        help="Do not add high-priority Linux ip-rule entries (use main routing table only)",
    )
    p_conn.add_argument(
        "--dry-run",
        action="store_true",
        help="Test login, rules fetch, TLS tunnel auth handshake, and logout without creating a TUN device (works on any OS)",
    )

    # `proxy` subcommand (Rootless, TUN-free userspace TCP port-forward & SOCKS5 — zero FlClash conflict!)
    p_proxy = sub.add_parser(
        "proxy",
        help="Rootless userspace TCP port forwarder (-L) and SOCKS5 proxy (-D); zero TUN/FlClash conflict, works on Linux/Windows/macOS",
    )
    _add_gateway_args(p_proxy)
    _add_auth_and_keepalive_args(p_proxy)
    p_proxy.add_argument(
        "-L",
        "--forward",
        action="append",
        default=[],
        metavar="[BIND_HOST:]BIND_PORT:REMOTE_HOST:REMOTE_PORT",
        help="Forward a local TCP port to a campus host (repeatable, e.g. -L 2222:10.255.252.52:22)",
    )
    p_proxy.add_argument(
        "-D",
        "--socks",
        metavar="[BIND_HOST:]BIND_PORT",
        help="Start a local SOCKS5 proxy (e.g. -D 127.0.0.1:1080)",
    )

    return parser


def _add_gateway_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--gateway",
        default=os.environ.get("NUIST_VPN_GATEWAY", DEFAULT_GATEWAY_HOST),
        help=f"Controller/gateway hostname (default: {DEFAULT_GATEWAY_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("NUIST_VPN_PORT", str(DEFAULT_GATEWAY_PORT))),
        help=f"Controller/gateway TLS port (default: {DEFAULT_GATEWAY_PORT})",
    )
    parser.add_argument(
        "--gateway-ip",
        default=os.environ.get("NUIST_VPN_GATEWAY_IP"),
        help="Optional direct IPv4 to dial while keeping TLS SNI/certificate verification for --gateway",
    )


def _add_auth_and_keepalive_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-u",
        "--user",
        default=os.environ.get("NUIST_VPN_USER"),
        help="NUIST unified-auth username (or env NUIST_VPN_USER)",
    )
    parser.add_argument(
        "--keepalive",
        type=float,
        default=DEFAULT_KEEPALIVE_INTERVAL,
        help=f"Keepalive interval in seconds (default: {DEFAULT_KEEPALIVE_INTERVAL})",
    )
    parser.add_argument(
        "--dead-timeout",
        type=float,
        default=DEFAULT_DEAD_PEER_TIMEOUT,
        help=f"Reconnect if no gateway frame arrives for N seconds (default: {DEFAULT_DEAD_PEER_TIMEOUT})",
    )
    parser.add_argument(
        "--no-reconnect",
        action="store_true",
        help="Exit immediately instead of reconnecting when the tunnel drops",
    )
    parser.add_argument(
        "--no-ansi-captcha",
        action="store_true",
        help="Save captcha PNG to disk without rendering ANSI preview in terminal",
    )


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )


def _check_and_warn_fake_ip(gateway: str, gateway_ip: str | None) -> None:
    if gateway_ip:
        return
    fake = detect_fake_ip(gateway)
    if fake:
        logger.warning(
            "%s currently resolves to Fake-IP %s (likely FlClash/mihomo). "
            "Either apply flclash-nuist-split.js or pass --gateway-ip 202.195.225.220.",
            gateway,
            fake,
        )


def _install_stop_signals(stop_event: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass


def _prompt_credentials(args: argparse.Namespace) -> tuple[str, str] | None:
    username = args.user or input("NUIST Username: ").strip()
    if not username:
        logger.error("Username cannot be empty.")
        return None
    password = os.environ.get("NUIST_VPN_PASSWORD") or getpass.getpass("NUIST Password: ")
    if not password:
        logger.error("Password cannot be empty.")
        return None
    return username, password


async def _interactive_login(
    controller: EnlinkController,
    username: str,
    password: str,
    *,
    show_ansi_captcha: bool,
) -> tuple[LoginSession, TerminalRules]:
    challenge = await controller.generate_key()
    captcha_code = ""

    for attempt in range(1, 6):
        try:
            session = await controller.login(username, password, challenge, captcha_code=captcha_code)
            break
        except CaptchaRequiredError:
            while True:
                png_bytes = await controller.get_captcha(challenge.session_cookie)
                saved = save_captcha_png(png_bytes)
                print(f"\nVerification code required. Image saved to: {saved}")
                if show_ansi_captcha:
                    try:
                        print(render_png_ansi(png_bytes))
                    except ValueError:
                        pass
                entered = input("Enter captcha (or 'r' to refresh): ").strip()
                if entered.lower() == "r" or not entered:
                    continue
                captcha_code = entered
                break
        except AuthFailedError as exc:
            if attempt >= 5:
                raise
            if "验证码" in str(exc):
                logger.warning("%s — fetching a new captcha...", exc)
                png_bytes = await controller.get_captcha(challenge.session_cookie)
                saved = save_captcha_png(png_bytes)
                print(f"\nCaptcha image saved to: {saved}")
                if show_ansi_captcha:
                    try:
                        print(render_png_ansi(png_bytes))
                    except ValueError:
                        pass
                captcha_code = input("Enter new captcha: ").strip()
            else:
                raise
    else:
        raise AuthFailedError("Too many failed login attempts")

    rules = await controller.get_rules(session)
    if rules.spa_required:
        await controller.logout(session)
        raise UnsupportedPolicyError(
            "Controller policy reports spa_status=true; this client only supports direct TLS gateways."
        )
    return session, rules


async def _cmd_check(args: argparse.Namespace) -> int:
    _check_and_warn_fake_ip(args.gateway, args.gateway_ip)
    controller = EnlinkController(args.gateway, args.port, connect_ip=args.gateway_ip)
    challenge = await controller.generate_key()
    logger.info(
        "Controller reachable with verified TLS (%s:%d%s); generateKey OK (key_len=%d).",
        args.gateway,
        args.port,
        f" via {args.gateway_ip}" if args.gateway_ip else "",
        len(challenge.aes_key),
    )
    return 0


async def _cmd_connect(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.target:
        logger.error("Specify at least one --target IPv4 or CIDR (e.g. --target 10.255.252.52), or use --dry-run.")
        return 2

    targets = normalize_targets(args.target) if args.target else ()
    if not args.dry_run and sys.platform != "linux":
        logger.error(
            "TUN tunnel mode requires Linux. On %s, use `nuist-vpn proxy -L 2222:10.255.252.52:22` "
            "or `nuist-vpn connect --dry-run`.",
            sys.platform,
        )
        return 2

    _check_and_warn_fake_ip(args.gateway, args.gateway_ip)
    creds = _prompt_credentials(args)
    if creds is None:
        return 2
    username, password = creds

    controller = EnlinkController(args.gateway, args.port, connect_ip=args.gateway_ip)
    session, rules = await _interactive_login(
        controller,
        username,
        password,
        show_ansi_captcha=not args.no_ansi_captcha,
    )
    gw = rules.gateways[0]
    logger.info(
        "Authenticated as %s (%s). Gateway: %s:%d (direct_ip=%s, dns=%s, spa=%s)",
        session.display_name,
        session.username,
        gw.hostname,
        gw.port,
        gw.direct_ip or "auto",
        gw.dns or "none",
        rules.spa_required,
    )

    dial_ip = args.gateway_ip or (gw.direct_ip if detect_fake_ip(gw.hostname) else None)

    if args.dry_run:
        try:
            logger.info(
                "Probing TLS tunnel handshake (%s:%d%s)...",
                gw.hostname,
                gw.port,
                f" via {dial_ip}" if dial_ip else "",
            )
            cfg, keepalive_acked = await probe_tls_handshake(
                gw.hostname,
                gw.port,
                session.username,
                rules.token,
                connect_ip=dial_ip,
            )
            logger.info(
                "TLS handshake OK -> ipv4=%s mask=%s gw=%s dns=%s ipv6=%s keepalive_reply=%s",
                cfg.ipv4,
                cfg.netmask or "-",
                cfg.gateway_ipv4 or "-",
                cfg.dns_ipv4 or "-",
                cfg.ipv6 or "-",
                "yes" if keepalive_acked else "no",
            )
        finally:
            ok = await controller.logout(session)
            logger.info("Dry-run complete (logout=%s).", "ok" if ok else "ignored")
        return 0

    stop_event = asyncio.Event()
    _install_stop_signals(stop_event)

    options = TunnelOptions(
        gateway_hostname=gw.hostname,
        gateway_port=gw.port,
        connect_ip=dial_ip,
        targets=targets,
        mtu=args.mtu,
        keepalive_interval=args.keepalive,
        dead_peer_timeout=args.dead_timeout,
        policy_route=not args.no_policy_route,
    )

    backoff = 1.0

    async def on_ready(cfg: SessionConfig, iface: str) -> None:
        nonlocal backoff
        backoff = 1.0
        logger.info(
            "Tunnel active on %s -> local=%s mask=%s gw=%s dns=%s",
            iface,
            cfg.ipv4,
            cfg.netmask or "255.255.255.255",
            cfg.gateway_ipv4 or "-",
            cfg.dns_ipv4 or "-",
        )
        await controller.update_user_session(
            session,
            virtual_ipv4=str(cfg.ipv4),
            virtual_ipv6=str(cfg.ipv6 or ""),
            gateway=f"{gw.hostname}:{gw.port}",
        )

    try:
        while not stop_event.is_set():
            try:
                await connect_and_run_tunnel(
                    options,
                    session.username,
                    rules.token,
                    on_session_ready=on_ready,
                    stop_event=stop_event,
                )
                if stop_event.is_set():
                    break
                logger.warning("Gateway closed the tunnel stream.")
            except TunnelAuthError as exc:
                logger.error("Gateway rejected session token (%s): %s", exc.code, exc)
                return 1
            except (OSError, EOFError, TunnelTimeoutError) as exc:
                if stop_event.is_set():
                    break
                logger.warning("Tunnel interrupted: %s", exc)

            if args.no_reconnect:
                return 1

            if gw.gateway_id:
                active = await controller.check_gateways(session, [gw.gateway_id])
                if not active:
                    logger.error("Controller reports session is no longer active; please log in again.")
                    return 1

            logger.info("Reconnecting in %.0fs...", backoff)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=backoff)
                break
            except TimeoutError:
                pass
            backoff = min(backoff * 2.0, 15.0)
    finally:
        logger.info("Closing session and logging out...")
        await controller.logout(session)

    return 0


async def _cmd_proxy(args: argparse.Namespace) -> int:
    if not args.forward and not args.socks:
        logger.error(
            "Specify at least one -L/--forward (e.g. -L 2222:10.255.252.52:22) "
            "or -D/--socks (e.g. -D 127.0.0.1:1080)."
        )
        return 2

    forward_specs = [parse_forward_spec(s) for s in args.forward]
    socks_bind = parse_bind_address(args.socks) if args.socks else None

    _check_and_warn_fake_ip(args.gateway, args.gateway_ip)
    creds = _prompt_credentials(args)
    if creds is None:
        return 2
    username, password = creds

    controller = EnlinkController(args.gateway, args.port, connect_ip=args.gateway_ip)
    session, rules = await _interactive_login(
        controller,
        username,
        password,
        show_ansi_captcha=not args.no_ansi_captcha,
    )
    gw = rules.gateways[0]
    campus_dns: IPv4Address | None = None
    if gw.dns:
        try:
            campus_dns = IPv4Address(gw.dns)
        except ValueError:
            campus_dns = None

    logger.info(
        "Authenticated as %s (%s). Gateway: %s:%d (direct_ip=%s, campus_dns=%s)",
        session.display_name,
        session.username,
        gw.hostname,
        gw.port,
        gw.direct_ip or "auto",
        campus_dns or "none",
    )

    stop_event = asyncio.Event()
    _install_stop_signals(stop_event)

    dial_ip = args.gateway_ip or (gw.direct_ip if detect_fake_ip(gw.hostname) else None)
    active_tunnel: list[UserspaceTunnel | None] = [None]

    servers: list[asyncio.Server] = []
    try:
        for spec in forward_specs:
            srv = await start_tcp_forwarder(spec, lambda: active_tunnel[0], campus_dns)
            servers.append(srv)
            logger.info(
                "TCP forward listening on %s:%d -> %s:%d",
                spec.bind_host,
                spec.bind_port,
                spec.remote_host,
                spec.remote_port,
            )
        if socks_bind is not None:
            srv = await start_socks5_server(
                socks_bind[0], socks_bind[1], lambda: active_tunnel[0], campus_dns
            )
            servers.append(srv)
            logger.info("SOCKS5 proxy listening on %s:%d", socks_bind[0], socks_bind[1])

        backoff = 1.0
        while not stop_event.is_set():
            try:
                async def on_ready(cfg: SessionConfig) -> None:
                    nonlocal backoff
                    backoff = 1.0
                    logger.info(
                        "Userspace tunnel active -> local=%s mask=%s gw=%s (zero TUN/FlClash conflict)",
                        cfg.ipv4,
                        cfg.netmask or "-",
                        cfg.gateway_ipv4 or "-",
                    )
                    await controller.update_user_session(
                        session,
                        virtual_ipv4=str(cfg.ipv4),
                        virtual_ipv6=str(cfg.ipv6 or ""),
                        gateway=f"{gw.hostname}:{gw.port}",
                    )

                tunnel = await UserspaceTunnel.connect(
                    gw.hostname,
                    gw.port,
                    session.username,
                    rules.token,
                    connect_ip=dial_ip,
                    keepalive_interval=args.keepalive,
                    dead_peer_timeout=args.dead_timeout,
                    on_session_ready=on_ready,
                )
                active_tunnel[0] = tunnel
                try:
                    wait_closed = asyncio.create_task(tunnel.wait_closed())
                    wait_stop = asyncio.create_task(stop_event.wait())
                    done, pending = await asyncio.wait(
                        (wait_closed, wait_stop), return_when=asyncio.FIRST_COMPLETED
                    )
                    for p in pending:
                        p.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                    if stop_event.is_set():
                        break
                    if tunnel.error is not None:
                        logger.warning("Userspace tunnel interrupted: %s", tunnel.error)
                    else:
                        logger.warning("Gateway closed the userspace tunnel.")
                finally:
                    active_tunnel[0] = None
                    await tunnel.close()
            except TunnelAuthError as exc:
                logger.error("Gateway rejected session token (%s): %s", exc.code, exc)
                return 1
            except (OSError, EOFError, TunnelTimeoutError) as exc:
                if stop_event.is_set():
                    break
                logger.warning("Userspace tunnel connect failed: %s", exc)

            if args.no_reconnect:
                return 1

            if gw.gateway_id:
                active = await controller.check_gateways(session, [gw.gateway_id])
                if not active:
                    logger.error("Controller reports session is no longer active; please log in again.")
                    return 1

            logger.info("Reconnecting in %.0fs...", backoff)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=backoff)
                break
            except TimeoutError:
                pass
            backoff = min(backoff * 2.0, 15.0)
    finally:
        for srv in servers:
            srv.close()
        if servers:
            await asyncio.gather(*(srv.wait_closed() for srv in servers), return_exceptions=True)
        logger.info("Closing session and logging out...")
        await controller.logout(session)

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)
    try:
        if args.command == "check":
            return asyncio.run(_cmd_check(args))
        if args.command == "connect":
            return asyncio.run(_cmd_connect(args))
        if args.command == "proxy":
            return asyncio.run(_cmd_proxy(args))
        parser.error(f"Unknown command: {args.command}")
    except KeyboardInterrupt:
        return 130
    except (ControllerError, ValueError, OSError, PermissionError) as exc:
        logger.error("%s", exc)
        return 1
    return 0
