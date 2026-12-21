"""
Authentication provider for the AppSec MCP plugin.

Supports two credential paths, resolved in ``init_auth``:

1. **Client credentials** (``JWTAuth``): exchange ARMIS_CLIENT_ID /
   ARMIS_CLIENT_SECRET for a short-lived Bearer token via
   POST /api/v1/auth/token (same flow as armis-cli). Token cached in memory,
   refreshed within 5 minutes of expiry. This path is unchanged and takes
   priority when both env vars are set (backward compatible).

2. **Shared token cache + Device Auth** (``SharedCacheAuth``, defined in
   ``shared_cache_auth.py``): when no client credentials are configured (or when
   ARMIS_DEFAULT_AUTH_METHOD=sso is set, which forces this path regardless of
   any client credentials), reuse the OAuth2 tokens armis-cli caches in
   ``~/.armis/.sessions`` (populated by ``armis-cli auth login`` or by this
   plugin's own RFC 8628 device flow). Access tokens are refreshed via the
   refresh-token grant; a fully-empty cache triggers an interactive browser
   login (needs ARMIS_TENANT_ID). See
   ``shared_cache_auth`` / ``token_cache`` / ``device_auth``.
"""

import base64
import datetime
import json
import logging
import os
import time
from email.utils import parsedate_to_datetime

import httpx

import api_host
from device_auth import jwt_claim
from moose_http import error_detail, retry_after, user_agent
from shared_cache_auth import SharedCacheAuth
from single_flight import SingleFlight
from token_cache import issuer_from_api_url

__all__ = [
    "JWTAuth",
    "SharedCacheAuth",
    "init_auth",
    "get_auth_header",
    "get_auth_status",
    "get_auth_method",
    "invalidate_auth",
]

logger = logging.getLogger("appsec-mcp")

# Refresh when less than 5 minutes remain (matches armis-cli)
_REFRESH_BUFFER_SECONDS = 300
_CLOCK_SKEW_WARN_SECONDS = 60


def _warn_clock_skew(response: httpx.Response) -> None:
    """Warn when the local clock is far from the server's ``Date`` header.

    A skewed clock makes valid tokens look expired (or not yet due for refresh)
    and server-side 401s look like an auth bug. Diagnostic only; never raises.
    """
    try:
        date_header = response.headers.get("Date")
        if not date_header:
            return
        server_time = parsedate_to_datetime(date_header)
        if server_time.tzinfo is None:  # "-0000" zone: RFC 5322 says UTC
            server_time = server_time.replace(tzinfo=datetime.UTC)
        skew = time.time() - server_time.timestamp()
        if abs(skew) > _CLOCK_SKEW_WARN_SECONDS:
            logger.warning(
                "Local clock differs from the auth server's by %+.0fs. "
                "Sync the system clock (Windows: w32tm /resync).",
                skew,
            )
    except Exception as e:  # diagnostics must never break authentication
        logger.debug("clock skew check failed: %s", e)


class JWTAuth:
    """In-memory JWT token manager.

    Thread-safe: concurrent ``get_header`` calls are coalesced into a single
    ``exchange()`` by ``single_flight.SingleFlight``, which also documents why
    (N threads reach this object per scan batch, and N POSTs to
    ``/auth/token`` trip its rate limiter). A timed-out scan leaves its worker
    thread running, so a retry can overlap with it the same way.
    """

    def __init__(self, api_url: str | None, client_id: str):
        # None: resolve the host from the environment on every exchange.
        self._api_url = api_url
        self._client_id = client_id
        self._token: str | None = None
        self._expires_at: float = 0.0  # epoch seconds
        # Coalesces concurrent exchanges and guards _token/_expires_at.
        self._flight = SingleFlight()

    # ------------------------------------------------------------------
    # Token lifecycle
    # ------------------------------------------------------------------

    def exchange(self) -> None:
        """Exchange client credentials for a new JWT token.

        Always against the configured host, never the one a previous token
        revealed: any region's ``/auth/token`` discovers the tenant's region and
        issues a token for it (same as armis-cli).
        """
        if self._api_url:
            target = api_host.ApiTarget(self._api_url, api_host.SOURCE_OVERRIDE)
        else:
            target = api_host.configured_target()
        url = f"{target.url.rstrip('/')}/auth/token"
        api_host.require_https(url)

        # CWE-522: Secret is read from env on each call (not cached in memory).
        # This is the standard OAuth2 client_credentials flow:
        # - HTTPS enforced above (except localhost for dev)
        # - Sent via POST body, not URL params or headers
        # - Env var trust: an attacker with env access already has code execution
        client_secret = os.environ.get("ARMIS_CLIENT_SECRET", "")
        if not client_secret:
            raise RuntimeError("ARMIS_CLIENT_SECRET is not set in environment.")

        try:
            response = httpx.post(
                url,
                json={
                    "client_id": self._client_id,
                    "client_secret": client_secret,
                    "region": target.region or None,
                },
                headers={"User-Agent": user_agent()},
                timeout=30.0,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            raise RuntimeError(_exchange_error(e.response, url)) from e
        except httpx.TimeoutException as e:
            raise RuntimeError("Authentication failed: connection timeout") from e
        except Exception as e:
            raise RuntimeError(f"Authentication failed: {e}") from e

        try:
            data = response.json()
        except (json.JSONDecodeError, ValueError) as e:
            raise RuntimeError("Authentication failed: invalid response (expected JSON)") from e

        if "token" not in data:
            raise RuntimeError("Authentication failed: unexpected response (missing token)")

        # Before parsing: a clock far ahead makes the token look expired, and that
        # is exactly when the skew warning is needed.
        _warn_clock_skew(response)
        self._token = data["token"]
        try:
            self._expires_at = self._parse_jwt_exp(self._token)
        except (ValueError, KeyError) as e:
            self._token = None
            raise RuntimeError(f"Authentication failed: invalid JWT payload ({e})") from e
        logger.info("JWT token obtained, expires at %.0f", self._expires_at)
        self._log_token_lifetime()
        claim = jwt_claim(self._token, "region")
        region = claim if isinstance(claim, str) and claim else data.get("region")
        api_host.note_token_region(region if isinstance(region, str) else "")

    def _log_token_lifetime(self) -> None:
        """Warn when the token's remaining life is under the refresh buffer.

        Such a token is re-exchanged on every call. Diagnostic only; never raises.
        """
        ttl = self._expires_at - time.time()
        logger.info("JWT lifetime: %.0fs remaining", ttl)
        if ttl < _REFRESH_BUFFER_SECONDS:
            logger.warning(
                "JWT has only %.0fs left (< %ds refresh buffer): it will be re-exchanged "
                "on every call. Check the system clock and timezone.",
                ttl,
                _REFRESH_BUFFER_SECONDS,
            )

    def _is_valid(self) -> bool:
        return self._token is not None and time.time() < self._expires_at - _REFRESH_BUFFER_SECONDS

    def get_header(self) -> str:
        """Return 'Bearer <token>', exchanging/refreshing if needed.

        Concurrent callers share one exchange, and one failure -- see
        ``single_flight.SingleFlight``.
        """

        def cached() -> str | None:
            return f"Bearer {self._token}" if self._is_valid() else None

        def exchange_once() -> str:
            self.exchange()
            return f"Bearer {self._token}"

        return self._flight.run(cached, exchange_once)

    def invalidate(self, header: str = "") -> None:
        """Drop the cached token so the next call re-exchanges credentials.

        Called after the scan API rejects the token with 401 (e.g. the token was
        revoked server-side before its local expiry). When ``header`` (the one
        that was rejected) is given and the cached token has since changed, a
        late 401 from an abandoned scan must not wipe the newer token.
        """
        with self._flight.lock:
            if header and header != f"Bearer {self._token}":
                return
            self._token = None
            self._expires_at = 0.0
        # A 401 is new information: let the next caller attempt again rather
        # than inherit the previous attempt's error.
        self._flight.clear_error()

    # ------------------------------------------------------------------
    # JWT payload parsing
    #
    # No signature verification — the token is used as an opaque bearer
    # token. The server validates the signature on each API call. We only
    # read 'exp' to schedule local refresh. The token source is our own
    # HTTPS-verified auth endpoint (enforced in exchange()).
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_jwt_exp(token: str) -> float:
        """Extract the exp claim from a JWT payload."""
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid JWT format: expected 3 dot-separated parts")

        payload_b64 = parts[1]
        # Add padding for base64url decode
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        exp = float(payload["exp"])

        # Bounds check: reject clearly invalid expiry values
        now = time.time()
        if exp <= now:
            raise ValueError("JWT exp is in the past")
        if exp > now + 86400:
            raise ValueError("JWT exp is more than 24h in the future")

        return exp

    # ------------------------------------------------------------------
    # Status for debug_config
    # ------------------------------------------------------------------

    def status(self) -> str:
        """Human-readable token status."""
        with self._flight.lock:
            if self._token is None:
                return "not yet exchanged"
            remaining = self._expires_at - time.time()
        if remaining <= 0:
            return "expired"
        minutes = int(remaining / 60)
        return f"valid, expires in {minutes}m"


def _exchange_error(response: httpx.Response, url: str) -> str:
    status = response.status_code
    detail = error_detail(response)
    if status == 401:
        hint = "check ARMIS_CLIENT_ID / ARMIS_CLIENT_SECRET"
        return f"Authentication failed: invalid client_id/client_secret ({detail}); {hint}."
    if status == 429:
        wait = retry_after(response)
        when = f"retry after {wait}s" if wait else "retry in a minute"
        return f"Authentication failed: rate limited by {url} ({detail}); {when}."
    return f"Authentication failed: {detail}"


# ======================================================================
# Module-level singleton
# ======================================================================

_auth: JWTAuth | SharedCacheAuth | None = None


def _sso_requested() -> bool:
    """True when the user opted into SSO via ARMIS_DEFAULT_AUTH_METHOD=sso.

    Case-insensitive, whitespace-tolerant, matching armis-cli's
    ``shouldAutoLoginSSO``.
    """
    return os.environ.get("ARMIS_DEFAULT_AUTH_METHOD", "").strip().lower() == "sso"


def _shared_cache_auth(api_url: str | None) -> SharedCacheAuth:
    """SSO provider for the configured host; both regional issuers when unpinned."""
    if api_url:
        return SharedCacheAuth(issuer_from_api_url(api_url))
    target = api_host.configured_target()
    if target.pinned:
        return SharedCacheAuth(issuer_from_api_url(target.url))
    primary, *others = (issuer_from_api_url(url) for url in api_host.REGIONAL_API_URLS)
    return SharedCacheAuth(primary, fallback_issuers=others)


def init_auth(api_url: str | None = None) -> None:
    """Resolve the auth provider from the environment.  Call once at startup.

    Priority (see module docstring):
      * ARMIS_DEFAULT_AUTH_METHOD=sso -> force the shared token cache + Device
        Auth path (``SharedCacheAuth``), even if client credentials are set.
        This is an explicit SSO opt-in, so client credentials are ignored;
      * both ARMIS_CLIENT_ID + ARMIS_CLIENT_SECRET set -> client-credentials
        (``JWTAuth``), unchanged and fully backward compatible;
      * exactly one set -> a clear partial-configuration error;
      * neither set -> shared token cache + Device Auth (``SharedCacheAuth``).

    ``SharedCacheAuth`` is constructed lazily (no disk/network here -- it reuses
    a cached token silently, refreshes it, or runs the browser device flow only
    on the first scan that actually needs auth).

    ``api_url`` pins the host; ``None`` resolves it through ``api_host``.
    """
    global _auth

    # Explicit SSO opt-in wins over everything: the only credential path is the
    # shared cache / Device Auth (matches armis-cli ARMIS_DEFAULT_AUTH_METHOD=SSO).
    if _sso_requested():
        _auth = _shared_cache_auth(api_url)
        return

    client_id = os.environ.get("ARMIS_CLIENT_ID", "")
    client_secret = os.environ.get("ARMIS_CLIENT_SECRET", "")

    if client_id and client_secret:
        _auth = JWTAuth(api_url, client_id)
        return
    if client_id and not client_secret:
        raise RuntimeError("ARMIS_CLIENT_SECRET is not set (ARMIS_CLIENT_ID is set).")
    if client_secret and not client_id:
        raise RuntimeError("ARMIS_CLIENT_ID is not set (ARMIS_CLIENT_SECRET is set).")

    # No client credentials -> shared cache / Device Auth fallback.
    _auth = _shared_cache_auth(api_url)


def get_auth_header() -> str:
    """Return the Authorization header value."""
    if _auth is None:
        raise RuntimeError("Auth not initialized. Call init_auth() first.")
    return _auth.get_header()


def invalidate_auth(header: str = "") -> None:
    """Invalidate the current token so the next ``get_auth_header`` re-authenticates.

    Called by the scan path on an HTTP 401: the token the server rejected was
    accepted locally (unexpired) but the session was expired or revoked
    server-side, so it must be discarded and re-acquired (re-exchange for
    ``JWTAuth``; refresh or device login for ``SharedCacheAuth``).
    """
    if _auth is not None:
        _auth.invalidate(header)


def get_pending_signin() -> str:
    """Return the browser sign-in instructions if a device login is waiting, else ''."""
    return getattr(_auth, "pending_signin", "") or ""


def get_auth_status() -> str:
    """Return human-readable auth status for debug_config."""
    if _auth is None:
        return "not initialized"
    return _auth.status()


def get_auth_method() -> str:
    """Return the credential path in use, for debug_config."""
    if _auth is None:
        return "not initialized"
    if isinstance(_auth, JWTAuth):
        return "client-credentials"
    return "shared-cache/SSO"
