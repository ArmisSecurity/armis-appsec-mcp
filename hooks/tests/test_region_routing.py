"""PPSC-2207: which Moose host scans and token exchanges go to, and the errors around it."""

import base64
import json
import logging
import os
import subprocess
import sys
import textwrap
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

_plugin_dir = os.path.join(os.path.dirname(__file__), "..", "..")
if _plugin_dir not in sys.path:
    sys.path.insert(0, _plugin_dir)

import api_host
import auth
from auth import JWTAuth, SharedCacheAuth, init_auth
from device_auth import DeviceClient
from net_config import configure_proxy
from token_cache import StoredToken, TokenStore

US = "https://moose.armis.com/api/v1"
EU = "https://eu.moose.armis.com/api/v1"
US_ISSUER = "https://moose.armis.com"
EU_ISSUER = "https://eu.moose.armis.com"


def _jwt(**claims) -> str:
    body = {"exp": time.time() + 3600, "sub": "test", **claims}
    parts = [{"alg": "HS256"}, body]
    enc = [base64.urlsafe_b64encode(json.dumps(p).encode()).rstrip(b"=").decode() for p in parts]
    return f"{enc[0]}.{enc[1]}.sig"


def _future(seconds: int = 3600):
    return datetime.now(UTC) + timedelta(seconds=seconds)


def _token_response(token: str, region=None):
    r = MagicMock()
    r.status_code = 200
    r.headers = {}
    r.json.return_value = {"token": token, **({"region": region} if region else {})}
    r.raise_for_status = MagicMock()
    return r


# ---------------------------------------------------------------------------
# Precedence and ARMIS_REGION validation
# ---------------------------------------------------------------------------
class TestPrecedence:
    def test_default_is_primary(self):
        target = api_host.current_target()
        assert (target.url, target.source, target.pinned) == (US, "default", False)

    @pytest.mark.parametrize(
        ("raw", "url"),
        [("eu1", EU), (" EU1\n", EU), ("us1", US), ("Au1", US)],
    )
    def test_armis_region_is_normalized_and_mapped(self, monkeypatch, raw, url):
        monkeypatch.setenv("ARMIS_REGION", raw)
        target = api_host.current_target()
        assert (target.url, target.source, target.region) == (
            url,
            "ARMIS_REGION",
            raw.strip().lower(),
        )

    @pytest.mark.parametrize("raw", ["eu", "eu-west-1", "us2", "https://evil.example"])
    def test_unknown_armis_region_is_an_error_not_a_us_fallback(self, monkeypatch, raw):
        monkeypatch.setenv("ARMIS_REGION", raw)
        with pytest.raises(api_host.RegionConfigError) as exc_info:
            api_host.current_target()
        assert repr(raw) in str(exc_info.value)
        assert "us1, eu1, au1" in str(exc_info.value)

    def test_blank_armis_region_is_unset(self, monkeypatch):
        monkeypatch.setenv("ARMIS_REGION", "   ")
        assert api_host.current_target().source == "default"

    def test_override_beats_dev_region_and_token(self, monkeypatch):
        monkeypatch.setenv("APPSEC_API_URL", "http://localhost:8001/api/v1")
        monkeypatch.setenv("APPSEC_ENV", "dev")
        monkeypatch.setenv("ARMIS_REGION", "eu1")
        api_host.note_token_region("eu1")
        target = api_host.current_target()
        assert (target.url, target.source) == ("http://localhost:8001/api/v1", "APPSEC_API_URL")

    def test_override_wins_even_with_bad_region(self, monkeypatch):
        monkeypatch.setenv("APPSEC_API_URL", "https://custom.example/api/v1")
        monkeypatch.setenv("ARMIS_REGION", "bogus")
        assert api_host.current_target().source == "APPSEC_API_URL"

    def test_dev_env_beats_region(self, monkeypatch):
        monkeypatch.setenv("APPSEC_ENV", "dev")
        monkeypatch.setenv("ARMIS_REGION", "eu1")
        assert api_host.current_target().url == "https://moose-dev.armis.com/api/v1"

    def test_region_beats_token_region(self, monkeypatch, caplog):
        monkeypatch.setenv("ARMIS_REGION", "us1")
        with caplog.at_level(logging.WARNING, logger="appsec-mcp"):
            api_host.note_token_region("eu1")
        assert api_host.current_target().url == US
        assert "expect HTTP 401" in caplog.text

    def test_token_region_beats_session_and_default(self):
        api_host.note_session_url(f"{US_ISSUER}/api/v1")
        api_host.note_token_region("eu1")
        target = api_host.current_target()
        assert (target.url, target.source, target.region) == (EU, "token region", "eu1")

    def test_session_host_used_when_token_has_no_region(self):
        api_host.note_session_url(f"{EU_ISSUER}/api/v1")
        target = api_host.current_target()
        assert (target.url, target.source) == (EU, "SSO session")

    def test_unknown_token_region_warns_and_keeps_primary(self, caplog):
        with caplog.at_level(logging.WARNING, logger="appsec-mcp"):
            api_host.note_token_region("mars1")
            api_host.note_token_region("mars1")
        assert api_host.current_target().url == US
        assert caplog.text.count("unknown region 'mars1'") == 1

    def test_unknown_token_region_never_becomes_a_hostname(self):
        api_host.note_token_region("evil.example.com#")
        assert api_host.current_target().url == US

    def test_log_startup_names_url_and_source(self, monkeypatch, caplog):
        monkeypatch.setenv("ARMIS_REGION", "eu1")
        with caplog.at_level(logging.INFO, logger="appsec-mcp"):
            described = api_host.log_startup()
        assert described == f"{EU} (source: ARMIS_REGION, region eu1)"
        assert described in caplog.text

    def test_log_startup_reports_bad_region(self, monkeypatch, caplog):
        monkeypatch.setenv("ARMIS_REGION", "xx")
        with caplog.at_level(logging.ERROR, logger="appsec-mcp"):
            described = api_host.log_startup()
        assert described.startswith("ERROR: ARMIS_REGION='xx'")
        assert "ARMIS_REGION='xx'" in caplog.text


# ---------------------------------------------------------------------------
# Client credentials: region hint and region discovery
# ---------------------------------------------------------------------------
class TestJWTAuthRegion:
    @pytest.fixture(autouse=True)
    def _secret(self, monkeypatch):
        monkeypatch.setenv("ARMIS_CLIENT_SECRET", "secret")

    def _exchange(self, response):
        jwt_auth = JWTAuth(None, "id")
        with patch("auth.httpx.post", return_value=response) as mock_post:
            jwt_auth.exchange()
        return mock_post

    def test_default_exchanges_on_primary_with_no_region_hint(self):
        post = self._exchange(_token_response(_jwt()))
        assert post.call_args.args[0] == f"{US}/auth/token"
        assert post.call_args.kwargs["json"]["region"] is None

    def test_armis_region_is_sent_as_hint_and_selects_host(self, monkeypatch):
        monkeypatch.setenv("ARMIS_REGION", "EU1")
        post = self._exchange(_token_response(_jwt(region="eu1")))
        assert post.call_args.args[0] == f"{EU}/auth/token"
        assert post.call_args.kwargs["json"]["region"] == "eu1"

    def test_jwt_region_claim_routes_later_scans(self):
        self._exchange(_token_response(_jwt(region="eu1")))
        assert api_host.current_target().url == EU

    def test_response_region_used_when_claim_absent(self):
        self._exchange(_token_response(_jwt(), region="eu1"))
        assert api_host.current_target().url == EU

    def test_claim_preferred_over_response_region(self):
        self._exchange(_token_response(_jwt(region="us1"), region="eu1"))
        assert api_host.current_target().url == US

    def test_reexchange_stays_on_configured_host_after_discovery(self):
        jwt_auth = JWTAuth(None, "id")
        with patch(
            "auth.httpx.post", return_value=_token_response(_jwt(region="eu1"))
        ) as mock_post:
            jwt_auth.exchange()
            jwt_auth.exchange()
        assert [c.args[0] for c in mock_post.call_args_list] == [f"{US}/auth/token"] * 2

    def test_bad_region_fails_exchange_without_network(self, monkeypatch):
        monkeypatch.setenv("ARMIS_REGION", "nowhere")
        with patch("auth.httpx.post") as mock_post:
            with pytest.raises(api_host.RegionConfigError):
                JWTAuth(None, "id").exchange()
        mock_post.assert_not_called()


# ---------------------------------------------------------------------------
# SSO: which session (and so which issuer and host) is used
# ---------------------------------------------------------------------------
def _session(region="", iat=None, refresh="", valid=True):
    claims = {"region": region} if region else {}
    if iat is not None:
        claims["iat"] = iat
    return StoredToken(
        access_token=_jwt(**claims),
        refresh_token=refresh,
        expires_at=_future() if valid else _future(-100),
        client_id="armis-cli",
    )


class TestInitAuthIssuers:
    @pytest.fixture(autouse=True)
    def _sso(self, monkeypatch):
        monkeypatch.setenv("ARMIS_DEFAULT_AUTH_METHOD", "sso")
        auth._auth = None
        yield
        auth._auth = None

    def test_unpinned_searches_both_regional_issuers(self):
        init_auth()
        assert auth._auth._candidates == (US_ISSUER, EU_ISSUER)

    def test_armis_region_searches_its_issuer_only(self, monkeypatch):
        monkeypatch.setenv("ARMIS_REGION", "eu1")
        init_auth()
        assert auth._auth._candidates == (EU_ISSUER,)

    def test_override_searches_its_issuer_only(self, monkeypatch):
        monkeypatch.setenv("APPSEC_API_URL", "http://localhost:8001/api/v1")
        init_auth()
        assert auth._auth._candidates == ("http://localhost:8001",)


class TestSharedCacheDualIssuer:
    def _provider(self, tmp_path):
        store = TokenStore(dir=str(tmp_path))
        return SharedCacheAuth(US_ISSUER, store=store, fallback_issuers=[EU_ISSUER]), store

    def test_only_eu_session_routes_scans_to_eu(self, tmp_path):
        provider, store = self._provider(tmp_path)
        token = _session(region="eu1")
        store.save(EU_ISSUER, token)
        assert provider.get_header() == f"Bearer {token.access_token}"
        assert provider._issuer == EU_ISSUER
        assert api_host.current_target().url == EU

    def test_only_eu_session_without_claim_routes_by_issuer(self, tmp_path):
        provider, store = self._provider(tmp_path)
        store.save(EU_ISSUER, StoredToken(access_token="opaque", expires_at=_future()))
        provider.get_header()
        target = api_host.current_target()
        assert (target.url, target.source) == (EU, "SSO session")

    def test_only_us_session_routes_to_primary(self, tmp_path):
        provider, store = self._provider(tmp_path)
        store.save(US_ISSUER, _session(region="us1"))
        provider.get_header()
        assert provider._issuer == US_ISSUER
        assert api_host.current_target().url == US

    def test_refresh_goes_to_the_chosen_issuer_and_is_saved_there(self, tmp_path):
        provider, store = self._provider(tmp_path)
        store.save(EU_ISSUER, _session(region="eu1", refresh="r1", valid=False))
        fresh = _session(region="eu1", refresh="r2")
        calls = []

        def fake_refresh(self_device, refresh_token, client_id):
            calls.append(self_device._issuer)
            return fresh

        with patch.object(DeviceClient, "refresh", autospec=True, side_effect=fake_refresh):
            assert provider.get_header() == f"Bearer {fresh.access_token}"
        assert calls == [EU_ISSUER]
        assert store.load(EU_ISSUER).refresh_token == "r2"
        assert store.load(US_ISSUER) is None

    def test_both_present_prefers_claim_matching_issuer(self, tmp_path, caplog):
        provider, store = self._provider(tmp_path)
        # The US entry is newer but holds an EU token: misfiled, so not preferred.
        store.save(US_ISSUER, _session(region="eu1", iat=2000))
        eu = _session(region="eu1", iat=1000)
        store.save(EU_ISSUER, eu)
        with caplog.at_level(logging.INFO, logger="appsec-mcp"):
            assert provider.get_header() == f"Bearer {eu.access_token}"
        assert provider._issuer == EU_ISSUER
        assert api_host.current_target().url == EU
        assert "matches its issuer" in caplog.text

    def test_both_consistent_picks_most_recently_issued(self, tmp_path, caplog):
        provider, store = self._provider(tmp_path)
        store.save(US_ISSUER, _session(region="us1", iat=1000))
        eu = _session(region="eu1", iat=2000)
        store.save(EU_ISSUER, eu)
        with caplog.at_level(logging.INFO, logger="appsec-mcp"):
            assert provider.get_header() == f"Bearer {eu.access_token}"
        assert "issued most recently" in caplog.text

    def test_both_tied_picks_primary(self, tmp_path):
        provider, store = self._provider(tmp_path)
        us = _session(region="us1", iat=1000)
        store.save(US_ISSUER, us)
        store.save(EU_ISSUER, _session(region="eu1", iat=1000))
        assert provider.get_header() == f"Bearer {us.access_token}"

    def test_choice_is_sticky(self, tmp_path):
        provider, store = self._provider(tmp_path)
        store.save(EU_ISSUER, _session(region="eu1"))
        provider.get_header()
        store.save(US_ISSUER, _session(region="us1", iat=time.time() + 10))
        provider._token = None  # force a re-read of the shared cache
        provider.get_header()
        assert provider._issuer == EU_ISSUER

    def test_dead_session_is_skipped(self, tmp_path):
        provider, store = self._provider(tmp_path)
        store.save(US_ISSUER, _session(region="us1", valid=False))  # expired, no refresh
        eu = _session(region="eu1")
        store.save(EU_ISSUER, eu)
        assert provider.get_header() == f"Bearer {eu.access_token}"

    def test_no_session_logs_in_on_primary_and_rechecks_after_failure(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ARMIS_TENANT_ID", raising=False)
        provider, store = self._provider(tmp_path)
        with pytest.raises(RuntimeError, match="armis-cli auth login"):
            provider.get_header()
        # A session that appears later (e.g. `armis-cli auth login`) is still found.
        eu = _session(region="eu1")
        store.save(EU_ISSUER, eu)
        assert provider.get_header() == f"Bearer {eu.access_token}"
        assert provider._issuer == EU_ISSUER

    def test_pinned_provider_ignores_other_region_session(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ARMIS_TENANT_ID", raising=False)
        store = TokenStore(dir=str(tmp_path))
        store.save(EU_ISSUER, _session(region="eu1"))
        provider = SharedCacheAuth(US_ISSUER, store=store)
        with pytest.raises(RuntimeError, match="No Armis credentials"):
            provider.get_header()


# ---------------------------------------------------------------------------
# Proxy bypass covers the host the API may move to
# ---------------------------------------------------------------------------
class TestProxyAlsoHosts:
    def test_bypassed_regional_host_added_to_no_proxy(self):
        env: dict[str, str] = {}
        choice = configure_proxy(
            US,
            env,
            system_proxies=lambda: {"https": "http://proxy:8080"},
            system_bypass=lambda host: host == "eu.moose.armis.com",
            also_hosts=api_host.REGIONAL_API_URLS,
        )
        assert choice.source == "system"
        assert env["NO_PROXY"] == "eu.moose.armis.com"

    def test_unsupported_scheme_pins_all_hosts_direct(self):
        env: dict[str, str] = {}
        configure_proxy(
            US,
            env,
            system_proxies=lambda: {"https": "socks4://proxy:1080"},
            system_bypass=lambda host: False,
            also_hosts=api_host.REGIONAL_API_URLS,
        )
        assert set(env["NO_PROXY"].split(",")) == {"moose.armis.com", "eu.moose.armis.com"}


# ---------------------------------------------------------------------------
# debug_config
# ---------------------------------------------------------------------------
class TestDebugConfig:
    def test_shows_effective_url_and_source(self, monkeypatch):
        import server

        monkeypatch.setenv("ARMIS_REGION", "eu1")
        report = server.get_debug_config()
        assert f"API URL: {EU} (source: ARMIS_REGION, region eu1)" in report
        assert "ARMIS_REGION: eu1" in report

    def test_shows_discovered_region(self):
        import server

        api_host.note_token_region("eu1")
        assert f"API URL: {EU} (source: token region, region eu1)" in server.get_debug_config()

    def test_shows_bad_region_error(self, monkeypatch):
        import server

        monkeypatch.setenv("ARMIS_REGION", "zz")
        assert "API URL: ERROR: ARMIS_REGION='zz'" in server.get_debug_config()


# ---------------------------------------------------------------------------
# git-hooks/scan-staged.py goes through the same resolver
# ---------------------------------------------------------------------------
_SCAN_STAGED = os.path.join(os.path.abspath(_plugin_dir), "git-hooks", "scan-staged.py")


def _staged_repo(path):
    def git(*args):
        subprocess.run(["git", *args], cwd=str(path), capture_output=True, check=True)

    git("init")
    git("config", "user.email", "t@t.com")
    git("config", "user.name", "T")
    (path / "a.py").write_text("print(1)\n")
    git("add", "a.py")


def _run_hook(tmp_path, env_extra):
    """Run scan-staged.py with auth stubbed and httpx.post recording the URL it hits."""
    _staged_repo(tmp_path)
    record = tmp_path / "posted.json"
    wrapper = textwrap.dedent(f"""\
        import json, os, sys
        sys.path.insert(0, {os.path.abspath(_plugin_dir)!r})
        from unittest.mock import MagicMock
        import auth, scanner_core

        auth.init_auth = lambda api_url=None: None
        scanner_core.get_auth_header = lambda: "Bearer t"

        def fake_post(url, **kwargs):
            with open({str(record)!r}, "w") as f:
                json.dump({{"url": url}}, f)
            r = MagicMock(status_code=200)
            r.json.return_value = {{"raw_response": "```json\\n[]\\n```"}}
            return r

        scanner_core.httpx.post = fake_post
        import importlib.util
        spec = importlib.util.spec_from_file_location("scan_staged", {_SCAN_STAGED!r})
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        try:
            mod.main()
        except SystemExit as e:
            sys.exit(e.code)
    """)
    script = tmp_path / "_wrapper.py"
    script.write_text(wrapper, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("APPSEC_API_URL", "APPSEC_ENV")}
    env.pop("ARMIS_REGION", None)
    env.update(env_extra)
    result = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        cwd=str(tmp_path),
    )
    posted = json.loads(record.read_text()) if record.exists() else None
    return result, posted


class TestGitHookRouting:
    def test_armis_region_routes_hook_scan(self, tmp_path):
        result, posted = _run_hook(tmp_path, {"ARMIS_REGION": "eu1"})
        assert result.returncode == 0, result.stderr
        assert posted["url"] == f"{EU}/scan/fast"

    def test_bad_region_fails_open_with_message(self, tmp_path):
        result, posted = _run_hook(tmp_path, {"ARMIS_REGION": "mars"})
        assert result.returncode == 0
        assert "ARMIS_REGION='mars'" in result.stderr
        assert posted is None


class TestScanToolErrors:
    def test_bad_region_reaches_the_agent(self, monkeypatch):
        import asyncio

        import server

        monkeypatch.setenv("ARMIS_REGION", "europe")
        with pytest.raises(Exception) as exc_info:
            asyncio.run(server._run_scan("code", "f.py"))
        assert "ARMIS_REGION='europe'" in str(exc_info.value)
        assert "us1, eu1, au1" in str(exc_info.value)


class TestSharedCacheStatus:
    def test_status_sees_eu_session_before_first_scan(self, tmp_path):
        store = TokenStore(dir=str(tmp_path))
        store.save(EU_ISSUER, _session(region="eu1"))
        provider = SharedCacheAuth(US_ISSUER, store=store, fallback_issuers=[EU_ISSUER])
        assert provider.status().startswith("shared cache: valid")
        assert provider._issuer == US_ISSUER  # status() does not choose
