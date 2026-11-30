import base64
import unittest
from unittest.mock import patch

from nuist_vpn.controller import (
    AuthFailedError,
    CaptchaRequiredError,
    EnlinkController,
    KeyChallenge,
    parse_gateway_spec,
)
from nuist_vpn.crypto import encrypt_enlink_password


class ControllerTests(unittest.IsolatedAsyncioTestCase):
    def test_parse_gateway_spec(self) -> None:
        host, port, direct_ip = parse_gateway_spec(
            "client.vpn.nuist.edu.cn:443||202.195.225.220:443||443",
            "fallback.example",
            8443,
        )
        self.assertEqual(host, "client.vpn.nuist.edu.cn")
        self.assertEqual(port, 443)
        self.assertEqual(direct_ip, "202.195.225.220")

    async def test_generate_key_and_captcha_flow(self) -> None:
        ctrl = EnlinkController("vpn.example", 443)
        png_stub = b"\x89PNG\r\n\x1a\nstub"
        responses = iter(
            [
                (
                    {"code": "200", "messages": "OK", "data": "0123456789abcdef"},
                    ["ENSSESSIONID=c2Vzc2lvbi0x; Path=/; Secure"],
                ),
                (
                    {"code": "2100", "messages": "请输入校验验证码", "data": None},
                    [],
                ),
                (
                    {"code": "200", "messages": "OK", "data": base64.b64encode(png_stub).decode()},
                    [],
                ),
                (
                    {
                        "code": "200",
                        "messages": "OK",
                        "data": {
                            "id": "uid-1",
                            "sid": "tok-1",
                            "username": "20240001",
                            "name": "Test Student",
                        },
                    },
                    [],
                ),
            ]
        )

        captured_calls: list[tuple[str, str, dict | None]] = []

        def fake_request(method, path, *, body=None, **_kwargs):
            captured_calls.append((method, path, body))
            return next(responses)

        with patch.object(ctrl, "_request_json_sync", side_effect=fake_request):
            challenge = await ctrl.generate_key()
            self.assertEqual(challenge, KeyChallenge("c2Vzc2lvbi0x", "0123456789abcdef"))

            with self.assertRaises(CaptchaRequiredError):
                await ctrl.login("20240001", "my-pass", challenge)

            captcha_png = await ctrl.get_captcha(challenge.session_cookie)
            self.assertEqual(captcha_png, png_stub)

            session = await ctrl.login("20240001", "my-pass", challenge, captcha_code="AB12")
            self.assertEqual(session.user_id, "uid-1")
            self.assertEqual(session.token, "tok-1")

        # Verify password was encrypted with AES-128-CBC + reversed IV before posting
        login_body = captured_calls[3][2]
        assert login_body is not None
        self.assertEqual(login_body["username"], "20240001")
        self.assertEqual(login_body["code"], "AB12")
        self.assertEqual(login_body["password"], encrypt_enlink_password("my-pass", "0123456789abcdef"))

    async def test_login_rejection_raises_auth_failed(self) -> None:
        ctrl = EnlinkController("vpn.example", 443)
        challenge = KeyChallenge("sess", "0123456789abcdef")
        with patch.object(
            ctrl,
            "_request_json_sync",
            return_value=({"code": "401", "messages": "密码错误", "data": None}, []),
        ):
            with self.assertRaisesRegex(AuthFailedError, "密码错误"):
                await ctrl.login("20240001", "wrong", challenge)

    async def test_get_rules_parses_gateways_and_spa_flag(self) -> None:
        ctrl = EnlinkController("vpn.example", 443)
        session_stub = type("S", (), {"user_id": "uid-1", "token": "tok-1", "session_cookie": "sess"})()
        rules_json = {
            "code": "200",
            "messages": "OK",
            "data": {
                "token": "tok-1",
                "spa_status": False,
                "gateway_list": [
                    {
                        "id": "gw-1",
                        "ip": "client.vpn.nuist.edu.cn:443||202.195.225.220:443||443",
                        "dns": "202.195.224.100",
                        "spaPort": "62201",
                    }
                ],
                "filter_rules": {"in_domain_filter": ["ANY;*.nuist.edu.cn;ANY"]},
            },
        }
        with patch.object(ctrl, "_request_json_sync", return_value=(rules_json, [])):
            rules = await ctrl.get_rules(session_stub)  # type: ignore[arg-type]

        self.assertFalse(rules.spa_required)
        self.assertEqual(len(rules.gateways), 1)
        self.assertEqual(rules.gateways[0].gateway_id, "gw-1")
        self.assertEqual(rules.gateways[0].hostname, "client.vpn.nuist.edu.cn")
        self.assertEqual(rules.gateways[0].direct_ip, "202.195.225.220")
        self.assertEqual(rules.gateways[0].dns, "202.195.224.100")
