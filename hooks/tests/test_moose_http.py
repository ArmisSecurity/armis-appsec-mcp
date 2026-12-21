"""PPSC-2207: request metadata and server error text on calls to Moose."""

import asyncio
import base64
import json
import os
import sys
import time
from unittest.mock import MagicMock, patch

import httpx
import pytest

_plugin_dir = os.path.join(os.path.dirname(__file__), "..", "..")
if _plugin_dir not in sys.path:
    sys.path.insert(0, _plugin_dir)

from auth import JWTAuth
from device_auth import DeviceClient
from moose_http import error_detail, plugin_version, sanitize, user_agent

US = "https://moose.armis.com/api/v1"


def _jwt(**claims) -> str:
    body = {"exp": time.time() + 3600, "sub": "test", **claims}
    parts = [{"alg": "HS256"}, body]
    enc = [base64.urlsafe_b64encode(json.dumps(p).encode()).rstrip(b"=").decode() for p in parts]
    return f"{enc[0]}.{enc[1]}.sig"


def _token_response(token: str):
    r = MagicMock()
    r.status_code = 200
    r.headers = {}
    r.json.return_value = {"token": token}
    r.raise_for_status = MagicMock()
    return r


def _error_response(status, body=None, headers=None):
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {}
    r.json.return_value = body or {}
    r.raise_for_status.side_effect = httpx.HTTPStatusError("err", request=MagicMock(), response=r)
    return r


class TestJWTAuthExchange:
    @pytest.fixture(autouse=True)
    def _secret(self, monkeypatch):
        monkeypatch.setenv("ARMIS_CLIENT_SECRET", "secret")

    def test_user_agent_sent(self):
        with patch("auth.httpx.post", return_value=_token_response(_jwt())) as mock_post:
            JWTAuth(US, "id").exchange()
        assert mock_post.call_args.kwargs["headers"]["User-Agent"] == user_agent()

    def test_401_carries_detail_and_trace_id(self):
        response = _error_response(401, {"detail": "bad secret"}, {"x-trace-id": "tr-1"})
        with patch("auth.httpx.post", return_value=response):
            with pytest.raises(RuntimeError) as exc_info:
                JWTAuth(US, "id").exchange()
        message = str(exc_info.value)
        assert "invalid client_id/client_secret" in message
        assert "HTTP 401: bad secret (trace id tr-1)" in message
        assert "check ARMIS_CLIENT_ID / ARMIS_CLIENT_SECRET" in message

    def test_429_carries_retry_after(self):
        response = _error_response(429, {"detail": "slow down"}, {"Retry-After": "12"})
        with patch("auth.httpx.post", return_value=response):
            with pytest.raises(RuntimeError) as exc_info:
                JWTAuth(US, "id").exchange()
        message = str(exc_info.value)
        assert "rate limited" in message
        assert "slow down" in message
        assert "retry after 12s" in message


class TestUserAgent:
    def test_version_read_from_pyproject(self):
        import tomllib

        with open(os.path.join(_plugin_dir, "pyproject.toml"), "rb") as f:
            expected = tomllib.load(f)["project"]["version"]
        assert plugin_version() == expected
        assert user_agent() == f"armis-appsec-mcp/{expected}"

    def test_device_client_sends_user_agent(self):
        response = MagicMock(text="{}", status_code=200)
        with patch("device_auth.httpx.post", return_value=response) as mock_post:
            DeviceClient("https://moose.armis.com")._post_form("/oauth2/token", {})
        assert mock_post.call_args.kwargs["headers"]["User-Agent"] == user_agent()


class TestErrorDetail:
    def test_sanitize_strips_controls_and_bidi(self):
        assert sanitize("a\x00b\r\nc\u202ed", 100) == "a b c d"

    def test_missing_body_and_header(self):
        response = MagicMock(status_code=429, headers={})
        response.json.side_effect = ValueError("not json")
        assert error_detail(response) == "HTTP 429"


class TestScanAPIErrorText:
    def _fail(self, responses):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.invalidate_auth"),
            patch("scanner_core.httpx.post", side_effect=responses),
            patch("scanner_core.time.sleep"),
        ):
            with pytest.raises(scanner_core.ScanAPIError) as exc_info:
                scanner_core.call_appsec_api("code")
        return str(exc_info.value)

    def test_401_carries_detail_trace_id_and_region_hint(self):
        rejected = _error_response(
            401, {"detail": "Token region eu1\x1b[31m does not match"}, {"x-trace-id": "abc-123"}
        )
        message = self._fail([_error_response(401), rejected])
        assert "Token region eu1 [31m does not match" in message  # ESC stripped
        assert "\x1b" not in message
        assert "trace id abc-123" in message
        assert "/scan/fast" in message
        assert "another region; check APPSEC_API_URL" in message

    def test_429_carries_detail_and_retry_after(self):
        limited = _error_response(
            429, {"detail": "Too many scans"}, {"Retry-After": "30", "x-trace-id": "t-9"}
        )
        message = self._fail([limited] * 4)
        assert "rate limiting" in message
        assert "Too many scans" in message
        assert "trace id t-9" in message
        assert "retry after 30s" in message

    def test_long_detail_is_truncated(self):
        message = self._fail([_error_response(401), _error_response(401, {"detail": "x" * 5000})])
        assert "x" * 300 not in message
        assert "..." in message

    def test_non_string_detail_is_serialized(self):
        detail = [{"msg": "bad"}]
        message = self._fail([_error_response(401), _error_response(401, {"detail": detail})])
        assert '[{"msg":"bad"}]' in message


class TestScanToolErrors:
    def test_scan_api_error_reaches_the_agent_verbatim(self):
        import server
        from scanner_core import ScanAPIError

        message = "Scan API https://moose.armis.com/api/v1 rejected the token (HTTP 401: x)"
        with patch("server.call_appsec_api", side_effect=ScanAPIError(message, 401)):
            with pytest.raises(Exception) as exc_info:
                asyncio.run(server._run_scan("code", "f.py"))
        assert isinstance(exc_info.value, server.ToolError)
        assert str(exc_info.value) == message
