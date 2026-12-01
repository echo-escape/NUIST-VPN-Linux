"""HTTPS client for the NUIST Enlink controller API."""

from __future__ import annotations

import asyncio
import base64
import http.client
import json
import logging
import platform
import socket
import ssl
import uuid
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_address
from typing import Any

from nuist_vpn.crypto import encrypt_enlink_password

logger = logging.getLogger(__name__)

DEFAULT_GATEWAY_HOST = "client.vpn.nuist.edu.cn"
DEFAULT_GATEWAY_PORT = 443
ENUEP_VERSION = "EnUEP-Version-1.1.2"
_FAKE_IP_NET = IPv4Network("198.18.0.0/15")


class ControllerError(RuntimeError):
    """Base error for Enlink controller API failures."""


class CaptchaRequiredError(ControllerError):
    """Raised when the controller returns code 2100 requesting a captcha."""


class AuthFailedError(ControllerError):
    """Raised when login credentials or captcha are rejected."""


class UnsupportedPolicyError(ControllerError):
    """Raised when the controller requires a policy this client does not support."""


@dataclass(frozen=True, slots=True)
class KeyChallenge:
    session_cookie: str
    aes_key: str


@dataclass(frozen=True, slots=True)
class LoginSession:
    user_id: str
    username: str
    display_name: str
    token: str
    session_cookie: str


@dataclass(frozen=True, slots=True)
class GatewayEndpoint:
    gateway_id: str
    raw_ip: str
    hostname: str
    port: int
    direct_ip: str | None = None
    dns: str | None = None


@dataclass(frozen=True, slots=True)
class TerminalRules:
    token: str
    spa_required: bool
    gateways: tuple[GatewayEndpoint, ...]


def detect_fake_ip(hostname: str) -> str | None:
    """Return the IP if `hostname` resolves into Clash's 198.18.0.0/15 Fake-IP pool."""
    try:
        for info in socket.getaddrinfo(hostname, None, family=socket.AF_INET):
            if IPv4Address(info[4][0]) in _FAKE_IP_NET:
                return info[4][0]
    except (OSError, ValueError):
        pass
    return None


def parse_gateway_spec(raw_ip: str, fallback_host: str, fallback_port: int) -> tuple[str, int, str | None]:
    """Parse Enlink's `host:port||ipv4:port||port` gateway specification string."""
    host, port, direct_ip = fallback_host, fallback_port, None
    for part in (p.strip() for p in raw_ip.split("||") if ":" in p):
        h, p_str = part.rsplit(":", 1)
        if not p_str.isdigit():
            continue
        port = int(p_str)
        try:
            ip_address(h)
            direct_ip = h
        except ValueError:
            host = h
    return host, port, direct_ip


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that can dial an explicit IP while keeping TLS SNI & verification."""

    def __init__(self, host: str, port: int, *, connect_ip: str | None, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._connect_ip or self.host, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


class EnlinkController:
    """Minimal async HTTPS client for the NUIST Enlink controller."""

    def __init__(
        self,
        hostname: str = DEFAULT_GATEWAY_HOST,
        port: int = DEFAULT_GATEWAY_PORT,
        *,
        connect_ip: str | None = None,
        timeout: float = 15.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.hostname = hostname
        self.port = port
        self.connect_ip = connect_ip
        self.timeout = timeout
        self._ssl = ssl_context or ssl.create_default_context()
        self._feature_code = uuid.uuid5(uuid.NAMESPACE_DNS, f"{socket.gethostname()}-nuist-vpn-linux").hex

    def _request_json_sync(
        self,
        method: str,
        path: str,
        *,
        body: Any | None = None,
        cookie: str | None = None,
        with_device: bool = False,
        timeout: float | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        headers = {
            "Content-Type": "application/json",
            "endevid": "enlink",
            "Accept-Language": "zh-CN",
            "Host": self.hostname if self.port == 443 else f"{self.hostname}:{self.port}",
        }
        if cookie:
            headers["Cookie"] = f"ENSSESSIONID={cookie}"
        if with_device:
            headers.update(
                userDeviceName=socket.gethostname() or "linux-host",
                model=platform.machine() or "x86_64",
                featureCode=self._feature_code,
                systemInfo=f"{platform.system()} {platform.release()}",
                terminalInfo="Linux",
                enuepVersion=ENUEP_VERSION,
            )

        conn = _SNIHTTPSConnection(
            self.hostname, self.port, connect_ip=self.connect_ip, timeout=timeout or self.timeout, context=self._ssl
        )
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw, status, cookies = resp.read(), resp.status, resp.headers.get_all("Set-Cookie") or []
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise ControllerError(f"HTTPS {method} {path} failed: {exc}") from exc
        finally:
            conn.close()

        if not 200 <= status < 300:
            raise ControllerError(f"HTTPS {method} {path} returned HTTP {status}")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ControllerError(f"HTTPS {method} {path} returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise ControllerError(f"HTTPS {method} {path} returned unexpected JSON root")
        return data, cookies

    async def _call(self, method: str, path: str, **kwargs: Any) -> tuple[dict[str, Any], str | None]:
        data, raw_cookies = await asyncio.to_thread(self._request_json_sync, method, path, **kwargs)
        session_cookie = next(
            (
                v
                for hdr in raw_cookies
                for part in hdr.split(";")
                for k, sep, v in [part.strip().partition("=")]
                if sep and k == "ENSSESSIONID" and v
            ),
            None,
        )
        return data, session_cookie

    async def generate_key(self) -> KeyChallenge:
        data, cookie = await self._call("GET", "/enlink/api/client/auth/generateKey")
        if str(data.get("code")) != "200" or not isinstance(data.get("data"), str) or not cookie:
            raise ControllerError(f"generateKey failed: {data.get('messages') or 'missing cookie/key'}")
        return KeyChallenge(session_cookie=cookie, aes_key=data["data"])

    async def get_captcha(self, session_cookie: str) -> bytes:
        data, _ = await self._call("GET", "/enlink/api/client/auth/v2/getCaptcha", cookie=session_cookie)
        if str(data.get("code")) != "200" or not isinstance(data.get("data"), str):
            raise ControllerError(f"getCaptcha failed: {data.get('messages')}")
        try:
            return base64.b64decode(data["data"])
        except ValueError as exc:
            raise ControllerError("getCaptcha returned invalid Base64 PNG") from exc

    async def login(self, username: str, password: str, challenge: KeyChallenge, *, captcha_code: str = "") -> LoginSession:
        body = {
            "username": username,
            "password": encrypt_enlink_password(password, challenge.aes_key),
            "code": captcha_code,
        }
        data, cookie = await self._call(
            "POST", "/enlink/api/client/auth/login", body=body, cookie=challenge.session_cookie, with_device=True
        )
        code, msg = str(data.get("code", "")), str(data.get("messages", ""))
        if code == "2100":
            raise CaptchaRequiredError(msg or "Verification code required")
        if code != "200":
            raise AuthFailedError(f"Login rejected (code={code}): {msg}")
        info = data.get("data")
        if not isinstance(info, dict) or not info.get("id") or not info.get("sid"):
            raise ControllerError("Login response missing user id or sid")
        return LoginSession(
            user_id=str(info["id"]),
            username=str(info.get("username") or username),
            display_name=str(info.get("name") or username),
            token=str(info["sid"]),
            session_cookie=cookie or challenge.session_cookie,
        )

    async def get_rules(self, session: LoginSession) -> TerminalRules:
        data, _ = await self._call(
            "GET", f"/enlink/api/client/user/terminal/rules/{session.user_id}", cookie=session.session_cookie
        )
        info = data.get("data")
        if str(data.get("code")) != "200" or not isinstance(info, dict):
            raise ControllerError(f"Fetching terminal rules failed: {data.get('messages')}")

        gateways = []
        for item in info.get("gateway_list") or []:
            if isinstance(item, dict):
                raw_ip = str(item.get("ip") or "")
                h, p, dip = parse_gateway_spec(raw_ip, self.hostname, self.port)
                gateways.append(
                    GatewayEndpoint(
                        gateway_id=str(item.get("id") or ""),
                        raw_ip=raw_ip,
                        hostname=h,
                        port=p,
                        direct_ip=dip,
                        dns=str(item["dns"]) if item.get("dns") else None,
                    )
                )
        if not gateways:
            gateways.append(
                GatewayEndpoint("", f"{self.hostname}:{self.port}", self.hostname, self.port, self.connect_ip)
            )
        return TerminalRules(
            token=str(info.get("token") or session.token),
            spa_required=bool(info.get("spa_status", False)),
            gateways=tuple(gateways),
        )

    async def update_user_session(
        self, session: LoginSession, *, virtual_ipv4: str, virtual_ipv6: str = "", gateway: str
    ) -> None:
        data, _ = await self._call(
            "PUT",
            "/enlink/api/client/user/updateUserSession",
            body={"sessionId": session.token, "virtualIp": virtual_ipv4, "virtualIpV6": virtual_ipv6, "gateway": gateway},
            cookie=session.session_cookie,
        )
        if str(data.get("code")) != "200":
            logger.warning("updateUserSession returned code=%s: %s", data.get("code"), data.get("messages"))

    async def check_gateways(self, session: LoginSession, gateway_ids: list[str]) -> list[str]:
        data, _ = await self._call(
            "POST", "/enlink/api/client/gateway/v2/terminal/checkByIds", body=gateway_ids, cookie=session.session_cookie
        )
        return [str(x) for x in data["data"]] if str(data.get("code")) == "200" and isinstance(data.get("data"), list) else []

    async def logout(self, session: LoginSession, *, timeout: float = 3.0) -> bool:
        try:
            data, _ = await self._call(
                "POST",
                "/enlink/api/client/auth/logout",
                body={"username": session.username, "userId": session.user_id},
                cookie=session.session_cookie,
                with_device=True,
                timeout=timeout,
            )
            return str(data.get("code")) == "200"
        except ControllerError as exc:
            logger.debug("Logout skipped: %s", exc)
            return False
