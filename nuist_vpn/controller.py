"""HTTPS client for the NUIST Enlink zero-trust controller API."""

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
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address
from typing import Any

from nuist_vpn.crypto import encrypt_enlink_password

logger = logging.getLogger(__name__)

DEFAULT_GATEWAY_HOST = "client.vpn.nuist.edu.cn"
DEFAULT_GATEWAY_PORT = 443
ENUEP_CLIENT_VERSION = "EnUEP-Version-1.1.2"
_FAKE_IP_NETWORK = IPv4Network("198.18.0.0/15")


class ControllerError(RuntimeError):
    """Base error for Enlink controller API failures."""


class CaptchaRequiredError(ControllerError):
    """Raised when the controller returns code 2100 requesting a verification captcha."""


class AuthFailedError(ControllerError):
    """Raised when controller credentials or captcha are rejected."""


class UnsupportedPolicyError(ControllerError):
    """Raised when the controller enforces a gateway policy this client cannot satisfy."""


@dataclass(frozen=True, slots=True)
class KeyChallenge:
    """Initial session cookie and 16-byte AES key returned by generateKey."""

    session_cookie: str
    aes_key: str


@dataclass(frozen=True, slots=True)
class LoginSession:
    """Authenticated user session returned by `/enlink/api/client/auth/login`."""

    user_id: str
    username: str
    display_name: str
    token: str
    session_cookie: str


@dataclass(frozen=True, slots=True)
class GatewayEndpoint:
    """One gateway entry parsed from the controller's terminal rules."""

    gateway_id: str
    raw_ip: str
    hostname: str
    port: int
    direct_ip: str | None = None
    dns: str | None = None
    spa_port: int | None = None


@dataclass(frozen=True, slots=True)
class TerminalRules:
    """Relevant controller policy and gateway configuration for a logged-in user."""

    token: str
    spa_required: bool
    gateways: tuple[GatewayEndpoint, ...]
    internal_domains: tuple[str, ...] = field(default_factory=tuple)
    raw: dict[str, Any] = field(default_factory=dict)


def detect_fake_ip(hostname: str) -> str | None:
    """Return the resolved IP if `hostname` resolves into Clash's 198.18.0.0/15 Fake-IP range."""
    try:
        infos = socket.getaddrinfo(hostname, None, family=socket.AF_INET)
    except OSError:
        return None
    for info in infos:
        addr_str = info[4][0]
        try:
            if IPv4Address(addr_str) in _FAKE_IP_NETWORK:
                return addr_str
        except ValueError:
            continue
    return None


def parse_gateway_spec(raw_ip: str, fallback_host: str, fallback_port: int) -> tuple[str, int, str | None]:
    """Parse Enlink's `host:port||ipv4:port||port` gateway specification string."""
    parts = [p.strip() for p in raw_ip.split("||") if p.strip()]
    hostname = fallback_host
    port = fallback_port
    direct_ip: str | None = None

    for part in parts:
        if ":" in part:
            host_part, port_part = part.rsplit(":", 1)
            try:
                parsed_port = int(port_part)
            except ValueError:
                continue
            try:
                ip_address(host_part)
            except ValueError:
                hostname = host_part
                port = parsed_port
            else:
                direct_ip = host_part
                port = parsed_port

    return hostname, port, direct_ip


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials an optional explicit IP while preserving TLS SNI & verification."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        connect_ip: str | None,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        dial_host = self._connect_ip or self.host
        raw_sock = socket.create_connection((dial_host, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class EnlinkController:
    """Client for the NUIST Enlink HTTPS controller API."""

    def __init__(
        self,
        hostname: str = DEFAULT_GATEWAY_HOST,
        port: int = DEFAULT_GATEWAY_PORT,
        *,
        connect_ip: str | None = None,
        timeout: float = 15.0,
        ssl_context: ssl.SSLContext | None = None,
        feature_code: str | None = None,
    ) -> None:
        self.hostname = hostname
        self.port = port
        self.connect_ip = connect_ip
        self.timeout = timeout
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._feature_code = feature_code or uuid.uuid5(
            uuid.NAMESPACE_DNS, f"{socket.gethostname()}-nuist-vpn-linux"
        ).hex

    def _base_headers(self, *, session_cookie: str | None = None, include_device: bool = False) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "endevid": "enlink",
            "Accept-Language": "zh-CN",
            "Host": f"{self.hostname}:{self.port}" if self.port != 443 else self.hostname,
        }
        if session_cookie:
            headers["Cookie"] = f"ENSSESSIONID={session_cookie}"
        if include_device:
            headers.update(
                {
                    "userDeviceName": socket.gethostname() or "linux-host",
                    "model": platform.machine() or "x86_64",
                    "featureCode": self._feature_code,
                    "systemInfo": f"{platform.system()} {platform.release()}",
                    "terminalInfo": "Linux",
                    "enuepVersion": ENUEP_CLIENT_VERSION,
                }
            )
        return headers

    def _request_json_sync(
        self,
        method: str,
        path: str,
        *,
        body: Any | None = None,
        session_cookie: str | None = None,
        include_device: bool = False,
        timeout: float | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        conn = _SNIHTTPSConnection(
            self.hostname,
            self.port,
            connect_ip=self.connect_ip,
            timeout=timeout or self.timeout,
            context=self._ssl_context,
        )
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        headers = self._base_headers(session_cookie=session_cookie, include_device=include_device)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            status = resp.status
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise ControllerError(f"HTTPS {method} {path} failed: {exc}") from exc
        finally:
            conn.close()

        if status < 200 or status >= 300:
            snippet = raw.decode("utf-8", errors="replace")[:200]
            raise ControllerError(f"HTTPS {method} {path} returned HTTP {status}: {snippet}")

        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ControllerError(f"HTTPS {method} {path} returned invalid JSON") from exc

        if not isinstance(data, dict):
            raise ControllerError(f"HTTPS {method} {path} returned unexpected JSON root")
        return data, set_cookies

    @staticmethod
    def _extract_enssessionid(set_cookies: list[str]) -> str | None:
        for header in set_cookies:
            for part in header.split(";"):
                name, sep, value = part.strip().partition("=")
                if sep and name == "ENSSESSIONID" and value:
                    return value
        return None

    async def generate_key(self) -> KeyChallenge:
        """Request a fresh session cookie and 16-byte AES password encryption key."""
        payload, cookies = await asyncio.to_thread(
            self._request_json_sync, "GET", "/enlink/api/client/auth/generateKey"
        )
        if str(payload.get("code")) != "200" or not isinstance(payload.get("data"), str):
            raise ControllerError(
                f"generateKey failed (code={payload.get('code')}, message={payload.get('messages')})"
            )
        cookie = self._extract_enssessionid(cookies)
        if not cookie:
            raise ControllerError("generateKey response did not include an ENSSESSIONID cookie")
        return KeyChallenge(session_cookie=cookie, aes_key=payload["data"])

    async def get_captcha(self, session_cookie: str) -> bytes:
        """Fetch the PNG verification captcha associated with `session_cookie`."""
        payload, _ = await asyncio.to_thread(
            self._request_json_sync,
            "GET",
            "/enlink/api/client/auth/v2/getCaptcha",
            session_cookie=session_cookie,
        )
        if str(payload.get("code")) != "200" or not isinstance(payload.get("data"), str):
            raise ControllerError(
                f"getCaptcha failed (code={payload.get('code')}, message={payload.get('messages')})"
            )
        try:
            return base64.b64decode(payload["data"])
        except ValueError as exc:
            raise ControllerError("getCaptcha returned invalid Base64 PNG data") from exc

    async def login(
        self,
        username: str,
        password: str,
        challenge: KeyChallenge,
        *,
        captcha_code: str = "",
    ) -> LoginSession:
        """Authenticate against `/enlink/api/client/auth/login`."""
        encrypted_password = encrypt_enlink_password(password, challenge.aes_key)
        payload, cookies = await asyncio.to_thread(
            self._request_json_sync,
            "POST",
            "/enlink/api/client/auth/login",
            body={
                "username": username,
                "password": encrypted_password,
                "code": captcha_code,
            },
            session_cookie=challenge.session_cookie,
            include_device=True,
        )
        code = str(payload.get("code", ""))
        message = str(payload.get("messages", ""))
        if code == "2100":
            raise CaptchaRequiredError(message or "Verification code required")
        if code != "200":
            raise AuthFailedError(f"Login rejected (code={code}): {message}")

        data = payload.get("data")
        if not isinstance(data, dict) or not data.get("id") or not data.get("sid"):
            raise ControllerError("Login succeeded but response is missing user id or sid")

        cookie = self._extract_enssessionid(cookies) or challenge.session_cookie
        return LoginSession(
            user_id=str(data["id"]),
            username=str(data.get("username") or username),
            display_name=str(data.get("name") or username),
            token=str(data["sid"]),
            session_cookie=cookie,
        )

    async def get_rules(self, session: LoginSession) -> TerminalRules:
        """Fetch gateway endpoints and access policy for `session`."""
        payload, _ = await asyncio.to_thread(
            self._request_json_sync,
            "GET",
            f"/enlink/api/client/user/terminal/rules/{session.user_id}",
            session_cookie=session.session_cookie,
        )
        if str(payload.get("code")) != "200" or not isinstance(payload.get("data"), dict):
            raise ControllerError(
                f"Fetching terminal rules failed (code={payload.get('code')}, message={payload.get('messages')})"
            )

        data = payload["data"]
        spa_required = bool(data.get("spa_status", False))
        token = str(data.get("token") or session.token)

        gateways: list[GatewayEndpoint] = []
        for item in data.get("gateway_list") or []:
            if not isinstance(item, dict):
                continue
            raw_ip = str(item.get("ip") or "")
            gw_host, gw_port, direct_ip = parse_gateway_spec(raw_ip, self.hostname, self.port)
            spa_port: int | None = None
            if item.get("spaPort") is not None:
                try:
                    spa_port = int(item["spaPort"])
                except (TypeError, ValueError):
                    spa_port = None
            gateways.append(
                GatewayEndpoint(
                    gateway_id=str(item.get("id") or ""),
                    raw_ip=raw_ip,
                    hostname=gw_host,
                    port=gw_port,
                    direct_ip=direct_ip,
                    dns=str(item["dns"]) if item.get("dns") else None,
                    spa_port=spa_port,
                )
            )

        if not gateways:
            gateways.append(
                GatewayEndpoint(
                    gateway_id="",
                    raw_ip=f"{self.hostname}:{self.port}",
                    hostname=self.hostname,
                    port=self.port,
                    direct_ip=self.connect_ip,
                )
            )

        domains: list[str] = []
        filter_rules = data.get("filter_rules")
        if isinstance(filter_rules, dict):
            for entry in filter_rules.get("in_domain_filter") or []:
                if isinstance(entry, str):
                    domains.append(entry)

        return TerminalRules(
            token=token,
            spa_required=spa_required,
            gateways=tuple(gateways),
            internal_domains=tuple(domains),
            raw=data,
        )

    async def update_user_session(
        self,
        session: LoginSession,
        *,
        virtual_ipv4: str,
        virtual_ipv6: str = "",
        gateway: str,
    ) -> None:
        """Report the assigned virtual IP to the controller (`PUT updateUserSession`)."""
        payload, _ = await asyncio.to_thread(
            self._request_json_sync,
            "PUT",
            "/enlink/api/client/user/updateUserSession",
            body={
                "sessionId": session.token,
                "virtualIp": virtual_ipv4,
                "virtualIpV6": virtual_ipv6,
                "gateway": gateway,
            },
            session_cookie=session.session_cookie,
        )
        if str(payload.get("code")) != "200":
            logger.warning(
                "Controller updateUserSession returned code=%s message=%s",
                payload.get("code"),
                payload.get("messages"),
            )

    async def check_gateways(self, session: LoginSession, gateway_ids: list[str]) -> list[str]:
        """Verify active gateway IDs before reconnecting (`POST checkByIds`)."""
        payload, _ = await asyncio.to_thread(
            self._request_json_sync,
            "POST",
            "/enlink/api/client/gateway/v2/terminal/checkByIds",
            body=gateway_ids,
            session_cookie=session.session_cookie,
        )
        if str(payload.get("code")) != "200":
            return []
        data = payload.get("data")
        return [str(x) for x in data] if isinstance(data, list) else []

    async def logout(self, session: LoginSession, *, timeout: float = 3.0) -> bool:
        """Notify the controller to close the user session (`POST logout`)."""
        try:
            payload, _ = await asyncio.to_thread(
                self._request_json_sync,
                "POST",
                "/enlink/api/client/auth/logout",
                body={"username": session.username, "userId": session.user_id},
                session_cookie=session.session_cookie,
                include_device=True,
                timeout=timeout,
            )
            return str(payload.get("code")) == "200"
        except ControllerError as exc:
            logger.debug("Logout request did not complete cleanly: %s", exc)
            return False
