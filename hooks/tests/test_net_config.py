"""Tests for net_config.py — CA-source precedence, proxy selection, URL masking."""

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import net_config
from net_config import ProxyChoice, configure_ca_trust, configure_proxy, mask_url

API_URL = "https://moose.armis.com/api/v1"


def _no_system_proxy():
    return {}


def _never_bypass(host):
    return False


# ---------------------------------------------------------------------------
# mask_url
# ---------------------------------------------------------------------------
class TestMaskUrl:
    def test_masks_user_and_password(self):
        assert mask_url("http://alice:s3cret@proxy.corp:8080") == "http://***@proxy.corp:8080"

    def test_masks_user_only(self):
        assert mask_url("http://alice@proxy.corp:8080/") == "http://***@proxy.corp:8080/"

    def test_password_containing_at_sign(self):
        masked = mask_url("http://alice:p@ss@proxy.corp:3128")
        assert masked == "http://***@proxy.corp:3128"
        assert "p@ss" not in masked

    def test_no_userinfo_unchanged(self):
        assert mask_url("http://proxy.corp:8080") == "http://proxy.corp:8080"

    def test_empty(self):
        assert mask_url("") == ""

    def test_describe_masks(self):
        choice = ProxyChoice("system", "http://bob:hunter2@proxy:3128")
        assert choice.describe() == "system http://***@proxy:3128"
        assert "hunter2" not in choice.describe()


# ---------------------------------------------------------------------------
# configure_ca_trust
# ---------------------------------------------------------------------------
class TestCaTrustPrecedence:
    def test_ssl_cert_file_wins_and_skips_truststore(self, tmp_path):
        bundle = tmp_path / "ca.pem"
        bundle.write_text("x")
        env = {"SSL_CERT_FILE": str(bundle), "REQUESTS_CA_BUNDLE": "/other.pem"}
        calls = []
        assert configure_ca_trust(env, inject=lambda: calls.append(1)) == f"SSL_CERT_FILE={bundle}"
        assert calls == []
        assert env["SSL_CERT_FILE"] == str(bundle)

    def test_ssl_cert_dir(self, tmp_path):
        env = {"SSL_CERT_DIR": str(tmp_path)}
        calls = []
        assert configure_ca_trust(env, inject=lambda: calls.append(1)) == f"SSL_CERT_DIR={tmp_path}"
        assert calls == []

    def test_requests_ca_bundle_exported_as_ssl_cert_file(self, tmp_path):
        bundle = tmp_path / "corp.pem"
        bundle.write_text("x")
        env = {"REQUESTS_CA_BUNDLE": str(bundle)}
        calls = []
        result = configure_ca_trust(env, inject=lambda: calls.append(1))
        assert result == f"REQUESTS_CA_BUNDLE={bundle}"
        assert env["SSL_CERT_FILE"] == str(bundle)  # httpx reads this one
        assert calls == []

    def test_requests_ca_bundle_directory_exported_as_ssl_cert_dir(self, tmp_path):
        env = {"REQUESTS_CA_BUNDLE": str(tmp_path)}
        configure_ca_trust(env, inject=lambda: None)
        assert env["SSL_CERT_DIR"] == str(tmp_path)
        assert "SSL_CERT_FILE" not in env

    def test_missing_explicit_file_still_respected(self, tmp_path, caplog):
        missing = str(tmp_path / "nope.pem")
        env = {"SSL_CERT_FILE": missing}
        assert configure_ca_trust(env, inject=lambda: None) == f"SSL_CERT_FILE={missing}"
        assert "does not exist" in caplog.text

    def test_truststore_when_nothing_explicit(self):
        calls = []
        assert configure_ca_trust({}, inject=lambda: calls.append(1)) == "truststore"
        assert calls == [1]

    def test_certifi_fallback_when_truststore_fails(self, caplog):
        def boom():
            raise ImportError("No module named 'truststore'")

        assert configure_ca_trust({}, inject=boom) == "certifi"
        assert "certifi" in caplog.text

    def test_empty_values_ignored(self):
        env = {"SSL_CERT_FILE": "", "REQUESTS_CA_BUNDLE": ""}
        assert configure_ca_trust(env, inject=lambda: None) == "truststore"


# ---------------------------------------------------------------------------
# configure_proxy
# ---------------------------------------------------------------------------
class TestProxyFromEnv:
    @pytest.mark.parametrize("var", ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"])
    def test_env_proxy_is_authoritative(self, var):
        env = {var: "http://proxy.corp:8080"}

        def must_not_be_called():
            raise AssertionError("system proxy must not be consulted")

        choice = configure_proxy(API_URL, env, system_proxies=must_not_be_called)
        assert choice == ProxyChoice("env", "http://proxy.corp:8080")
        assert env == {var: "http://proxy.corp:8080"}  # untouched

    def test_https_proxy_preferred_over_all_proxy(self):
        env = {"ALL_PROXY": "http://all:1", "HTTPS_PROXY": "http://https:2"}
        assert configure_proxy(API_URL, env).url == "http://https:2"

    def test_http_proxy_only_noted(self):
        env = {"HTTP_PROXY": "http://proxy.corp:8080"}
        choice = configure_proxy(API_URL, env, system_proxies=_no_system_proxy)
        assert choice.source == "env"
        assert "not used for https" in choice.note
        assert "HTTPS_PROXY" not in env

    def test_env_proxy_bypassed_by_no_proxy(self):
        env = {"HTTPS_PROXY": "http://proxy:8080", "NO_PROXY": ".armis.com"}
        choice = configure_proxy(API_URL, env)
        assert choice.source == "env"
        assert "bypassed by NO_PROXY" in choice.note

    def test_env_proxy_describe_masks_credentials(self):
        env = {"HTTPS_PROXY": "http://u:topsecret@proxy:8080"}
        described = configure_proxy(API_URL, env).describe()
        assert "topsecret" not in described
        assert described == "env http://***@proxy:8080"


class TestProxyFromSystem:
    def test_no_env_no_system(self):
        env: dict[str, str] = {}
        assert configure_proxy(API_URL, env, _no_system_proxy, _never_bypass) == ProxyChoice("none")
        assert env == {}

    def test_system_https_proxy_exported(self):
        env: dict[str, str] = {}
        choice = configure_proxy(
            API_URL, env, lambda: {"https": "http://proxy.corp:8080"}, _never_bypass
        )
        assert choice == ProxyChoice("system", "http://proxy.corp:8080")
        assert env["HTTPS_PROXY"] == "http://proxy.corp:8080"

    def test_system_proxy_used_even_with_lone_no_proxy(self):
        # A lone NO_PROXY makes urllib.getproxies() skip the registry, so httpx
        # alone would silently go direct.
        env = {"NO_PROXY": "localhost"}
        choice = configure_proxy(
            API_URL, env, lambda: {"https": "http://proxy.corp:8080"}, _never_bypass
        )
        assert choice.source == "system"
        assert env["HTTPS_PROXY"] == "http://proxy.corp:8080"

    def test_all_scheme_fallback_and_bare_host(self):
        env: dict[str, str] = {}
        choice = configure_proxy(API_URL, env, lambda: {"all": "proxy.corp:3128"}, _never_bypass)
        assert choice.url == "http://proxy.corp:3128"
        assert env["HTTPS_PROXY"] == "http://proxy.corp:3128"

    def test_http_only_system_proxy_ignored(self):
        env: dict[str, str] = {}
        choice = configure_proxy(API_URL, env, lambda: {"http": "http://p:1"}, _never_bypass)
        assert choice.source == "none"
        assert "HTTPS_PROXY" not in env

    def test_no_proxy_env_bypasses_system_proxy(self):
        env = {"no_proxy": "moose.armis.com"}
        choice = configure_proxy(API_URL, env, lambda: {"https": "http://p:1"}, _never_bypass)
        assert choice.source == "none"
        assert "bypassed by NO_PROXY" in choice.note
        assert "HTTPS_PROXY" not in env

    def test_os_bypass_list_pins_direct(self):
        env: dict[str, str] = {}
        seen = []

        def bypass(host):
            seen.append(host)
            return True

        choice = configure_proxy(API_URL, env, lambda: {"https": "http://p:1"}, bypass)
        assert seen == ["moose.armis.com"]
        assert choice.source == "none"
        assert "HTTPS_PROXY" not in env
        # httpx's own registry fallback must not re-apply the proxy.
        assert env["NO_PROXY"] == "moose.armis.com"

    def test_os_bypass_appends_to_existing_no_proxy(self):
        env = {"NO_PROXY": "localhost"}
        configure_proxy(API_URL, env, lambda: {"https": "http://p:1"}, lambda h: True)
        assert env["NO_PROXY"] == "localhost,moose.armis.com"

    def test_unsupported_scheme_goes_direct(self):
        env: dict[str, str] = {}
        choice = configure_proxy(API_URL, env, lambda: {"https": "socks4://p:1080"}, _never_bypass)
        assert choice.source == "none"
        assert "socks4" in choice.note
        assert "HTTPS_PROXY" not in env
        assert env["NO_PROXY"] == "moose.armis.com"

    def test_system_reader_error_fails_open(self):
        def boom():
            raise OSError("registry unavailable")

        env: dict[str, str] = {}
        assert configure_proxy(API_URL, env, boom, _never_bypass) == ProxyChoice("none")
        assert env == {}

    def test_bypass_reader_error_still_uses_proxy(self):
        def boom(host):
            raise OSError("bad ProxyOverride")

        env: dict[str, str] = {}
        choice = configure_proxy(API_URL, env, lambda: {"https": "http://p:1"}, boom)
        assert choice.source == "system"

    def test_system_proxy_note_masks_credentials(self):
        choice = configure_proxy(
            API_URL, {}, lambda: {"https": "http://u:pw123@p:1"}, lambda h: True
        )
        assert "pw123" not in choice.describe()


class TestPlatformReaders:
    def test_windows_uses_registry(self, monkeypatch):
        monkeypatch.setattr(net_config.sys, "platform", "win32")
        monkeypatch.setattr(
            net_config.urllib.request,
            "getproxies_registry",
            lambda: {"https": "http://reg:8080"},
            raising=False,
        )
        monkeypatch.setattr(
            net_config.urllib.request, "proxy_bypass_registry", lambda h: True, raising=False
        )
        assert net_config._system_proxies() == {"https": "http://reg:8080"}
        assert net_config._system_bypass("moose.armis.com") is True

    def test_linux_has_no_system_bypass(self, monkeypatch):
        monkeypatch.setattr(net_config.sys, "platform", "linux")
        assert net_config._system_bypass("moose.armis.com") is False


def test_missing_requests_ca_bundle_is_ignored(tmp_path, caplog):
    missing = str(tmp_path / "nope.pem")
    env = {"REQUESTS_CA_BUNDLE": missing}
    assert configure_ca_trust(env, inject=lambda: None) == "truststore"
    assert "SSL_CERT_FILE" not in env
    assert "ignoring" in caplog.text


# ---------------------------------------------------------------------------
# ~/.armis/network.env
# ---------------------------------------------------------------------------
class _Dialer:
    """Fake reachability check: answers *up* and records each dial."""

    def __init__(self, up: bool):
        self.up = up
        self.calls: list[tuple[str, int]] = []

    def __call__(self, host: str, port: int) -> bool:
        self.calls.append((host, port))
        return self.up


def _network_file(tmp_path, content: str) -> str:
    path = tmp_path / "network.env"
    path.write_text(content)
    return str(path)


class TestNetworkEnv:
    def test_reachable_proxy_is_applied_with_its_no_proxy(self, tmp_path):
        path = _network_file(
            tmp_path,
            "# enterprise-setup\nHTTPS_PROXY=http://proxy.corp:8080\n"
            "export NO_PROXY='localhost,.corp'\nARMIS_CLIENT_SECRET=not-taken\n",
        )
        env: dict[str, str] = {}
        dial = _Dialer(up=True)
        choice = configure_proxy(API_URL, env, _no_system_proxy, _never_bypass, path, dial)
        assert choice == ProxyChoice("network.env", "http://proxy.corp:8080")
        assert env == {"HTTPS_PROXY": "http://proxy.corp:8080", "NO_PROXY": "localhost,.corp"}
        assert dial.calls == [("proxy.corp", 8080)]

    def test_unreachable_proxy_falls_back_to_the_system_proxy(self, tmp_path):
        path = _network_file(tmp_path, "HTTPS_PROXY=http://proxy.corp:8080\nNO_PROXY=localhost\n")
        env: dict[str, str] = {}
        choice = configure_proxy(
            API_URL,
            env,
            lambda: {"https": "http://sys:3128"},
            _never_bypass,
            path,
            _Dialer(up=False),
        )
        assert choice.source == "system" and choice.url == "http://sys:3128"
        assert "proxy.corp:8080" in choice.note and "unreachable" in choice.note
        assert env == {"HTTPS_PROXY": "http://sys:3128"}

    def test_unreachable_proxy_without_a_system_proxy_goes_direct(self, tmp_path):
        path = _network_file(tmp_path, "HTTPS_PROXY=http://proxy.corp:8080\nNO_PROXY=localhost\n")
        env = {"NO_PROXY": "user.example"}
        choice = configure_proxy(
            API_URL, env, _no_system_proxy, _never_bypass, path, _Dialer(up=False)
        )
        assert choice.source == "none"
        assert env == {"NO_PROXY": "user.example"}

    def test_system_fallback_still_pins_bypassed_regional_hosts(self, tmp_path):
        path = _network_file(tmp_path, "HTTPS_PROXY=http://proxy.corp:8080\n")
        env: dict[str, str] = {}
        choice = configure_proxy(
            API_URL,
            env,
            lambda: {"https": "http://sys:3128"},
            lambda h: h == "eu.example.com",
            path,
            _Dialer(up=False),
            also_hosts=["https://eu.example.com/api/v1"],
        )
        assert choice.source == "system"
        assert env == {"HTTPS_PROXY": "http://sys:3128", "NO_PROXY": "eu.example.com"}

    def test_env_proxy_wins_and_the_file_is_not_dialed(self, tmp_path):
        path = _network_file(tmp_path, "HTTPS_PROXY=http://proxy.corp:8080\n")
        env = {"HTTPS_PROXY": "http://mine:1"}
        dial = _Dialer(up=True)
        assert (
            configure_proxy(API_URL, env, _no_system_proxy, _never_bypass, path, dial).source
            == "env"
        )
        assert dial.calls == [] and env == {"HTTPS_PROXY": "http://mine:1"}
        assert net_config.refresh_proxy(force=True) is None

    def test_missing_or_bad_file_uses_the_system_path(self, tmp_path):
        for content in (None, "HTTPS_PROXY http://proxy.corp:8080\n", "HTTPS_PROXY=http://:8080\n"):
            path = (
                str(tmp_path / "missing.env")
                if content is None
                else _network_file(tmp_path, content)
            )
            env: dict[str, str] = {}
            dial = _Dialer(up=True)
            choice = configure_proxy(API_URL, env, _no_system_proxy, _never_bypass, path, dial)
            assert choice.source == "none", content
            assert "HTTPS_PROXY" not in env

    def test_refresh_switches_when_reachability_changes(self, tmp_path, monkeypatch):
        path = _network_file(tmp_path, "HTTPS_PROXY=http://proxy.corp:8080\nNO_PROXY=.corp\n")
        env = {"NO_PROXY": "user.example"}
        dial = _Dialer(up=True)
        configure_proxy(API_URL, env, _no_system_proxy, _never_bypass, path, dial)
        assert env["HTTPS_PROXY"] == "http://proxy.corp:8080" and env["NO_PROXY"] == ".corp"

        # Within the recheck interval nothing is dialed.
        assert net_config.refresh_proxy().source == "network.env"
        assert len(dial.calls) == 1

        # Left the office: the proxy is gone, so connect directly and restore NO_PROXY.
        dial.up = False
        assert net_config.refresh_proxy(force=True).source == "none"
        assert env == {"NO_PROXY": "user.example"}

        # Back in the office.
        dial.up = True
        later = time.monotonic() + net_config.NETWORK_ENV_RECHECK_SECONDS + 1
        monkeypatch.setattr(net_config.time, "monotonic", lambda: later)
        assert net_config.refresh_proxy().source == "network.env"
        assert env["HTTPS_PROXY"] == "http://proxy.corp:8080" and env["NO_PROXY"] == ".corp"

    def test_api_host_bypassed_by_the_files_no_proxy_is_noted(self, tmp_path):
        path = _network_file(tmp_path, "HTTPS_PROXY=http://proxy.corp:8080\nNO_PROXY=.armis.com\n")
        choice = configure_proxy(
            API_URL, {}, _no_system_proxy, _never_bypass, path, _Dialer(up=True)
        )
        assert choice.source == "network.env" and "bypassed by NO_PROXY" in choice.note

    def test_describe_masks_credentials(self, tmp_path):
        path = _network_file(tmp_path, "HTTPS_PROXY=http://u:topsecret@proxy.corp:8080\n")
        down = configure_proxy(
            API_URL, {}, _no_system_proxy, _never_bypass, path, _Dialer(up=False)
        )
        up = configure_proxy(API_URL, {}, _no_system_proxy, _never_bypass, path, _Dialer(up=True))
        assert "topsecret" not in down.describe() and "topsecret" not in up.describe()


class TestUsableNetworkEnv:
    @pytest.fixture
    def path(self, tmp_path):
        p = tmp_path / "network.env"
        p.write_text("HTTPS_PROXY=http://proxy.corp:8080\nNO_PROXY=.corp\n")
        return str(p)

    def test_reachable_proxy(self, path):
        dialed = []
        got = net_config.usable_network_env(
            {}, path, dial=lambda h, p: dialed.append((h, p)) or True
        )
        assert got == {"HTTPS_PROXY": "http://proxy.corp:8080", "NO_PROXY": ".corp"}
        assert dialed == [("proxy.corp", 8080)]

    def test_unreachable_proxy(self, path):
        assert net_config.usable_network_env({}, path, dial=lambda h, p: False) == {}

    def test_environment_proxy_wins(self, path):
        env = {"https_proxy": "http://other:1"}
        assert net_config.usable_network_env(env, path, dial=lambda h, p: True) == {}

    def test_no_file(self, tmp_path):
        missing = str(tmp_path / "none")
        assert net_config.usable_network_env({}, missing, dial=lambda h, p: True) == {}


class TestNetworkEnvParsing:
    def test_utf16_file_is_ignored(self, tmp_path, caplog):
        path = tmp_path / "network.env"
        path.write_bytes("HTTPS_PROXY=http://proxy.corp:8080\r\n".encode("utf-16"))
        assert net_config.read_network_env(str(path)) == {}
        assert "Ignoring" in caplog.text
        env: dict[str, str] = {}
        choice = configure_proxy(
            API_URL, env, _no_system_proxy, _never_bypass, str(path), _Dialer(up=True)
        )
        assert choice.source == "none" and "HTTPS_PROXY" not in env

    def test_quotes_bom_crlf_and_case(self, tmp_path):
        path = tmp_path / "network.env"
        path.write_bytes(
            b'\xef\xbb\xbf# c\r\nhttps_proxy = "http://p:1"\r\nNO_PROXY=\r\nOTHER=x\r\n'
        )
        assert net_config.read_network_env(str(path)) == {"HTTPS_PROXY": "http://p:1"}

    @pytest.mark.parametrize(
        ("url", "address"),
        [
            ("http://proxy.corp:8080", ("proxy.corp", 8080)),
            ("proxy.corp:3128", ("proxy.corp", 3128)),
            ("http://u:p@proxy.corp", ("proxy.corp", 80)),
            ("https://proxy.corp", ("proxy.corp", 443)),
            ("http://[2001:db8::1]:8080", ("2001:db8::1", 8080)),
            ("http://:8080", None),
            ("http://proxy.corp:notaport", None),
        ],
    )
    def test_proxy_address(self, url, address):
        assert net_config.proxy_address(url) == address

    def test_real_dial(self):
        import socket

        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            assert net_config._dial("127.0.0.1", port)
        finally:
            server.close()
        assert not net_config._dial("127.0.0.1", port)
