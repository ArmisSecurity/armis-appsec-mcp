"""
Which Moose host the plugin talks to, resolved at call time.

The data plane (``/scan/fast``) is region-pinned: a token issued for one region
is rejected with a 401 by another region's host. ``/auth/token`` on any host
auto-discovers the tenant's region, so a token can reveal where its scans must
go. Precedence, highest first:

1. ``APPSEC_API_URL`` (full override) or ``APPSEC_ENV=dev``.
2. ``ARMIS_REGION`` (``us1`` / ``eu1`` / ``au1``). Any other value is an error,
   never a silent fallback to the US host.
3. The region a token revealed (JWT ``region`` claim, else the ``/auth/token``
   response), or the host of the SSO session in use.
4. ``https://moose.armis.com/api/v1``.

Region codes are mapped through a hardcoded allowlist, never interpolated into a
hostname (CWE-918). Mirrors armis-cli's ``getAPIBaseURL`` / ``resolveDataPlaneURL``.
"""

from __future__ import annotations

import logging
import os
import threading
import urllib.parse
from dataclasses import dataclass

logger = logging.getLogger("appsec-mcp")

PRIMARY_API_URL = "https://moose.armis.com/api/v1"
EU_API_URL = "https://eu.moose.armis.com/api/v1"
DEV_API_URL = "https://moose-dev.armis.com/api/v1"

# au1 is a valid auth region with no data plane of its own yet.
_REGION_API_URLS = {"us1": PRIMARY_API_URL, "eu1": EU_API_URL, "au1": PRIMARY_API_URL}
VALID_REGIONS = tuple(_REGION_API_URLS)

# Hosts an unpinned SSO lookup searches for a session, primary first.
REGIONAL_API_URLS = (PRIMARY_API_URL, EU_API_URL)

SOURCE_OVERRIDE = "APPSEC_API_URL"
SOURCE_DEV = "APPSEC_ENV=dev"
SOURCE_REGION = "ARMIS_REGION"
SOURCE_DISCOVERED = "token region"
SOURCE_SESSION = "SSO session"
SOURCE_DEFAULT = "default"

_PINNED_SOURCES = frozenset({SOURCE_OVERRIDE, SOURCE_DEV, SOURCE_REGION})
_LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1"}


class RegionConfigError(RuntimeError):
    """``ARMIS_REGION`` holds a value that names no known region."""


@dataclass(frozen=True)
class ApiTarget:
    url: str
    source: str
    region: str = ""

    @property
    def pinned(self) -> bool:
        """True when explicit configuration chose the host; tokens never move it."""
        return self.source in _PINNED_SOURCES

    def describe(self) -> str:
        region = f", region {self.region}" if self.region else ""
        return f"{self.url} (source: {self.source}{region})"


def normalize_region(raw: str) -> str:
    return raw.strip().lower()


def regional_api_url(region: str) -> str | None:
    """API URL for a region code, or None when the code is not on the allowlist."""
    return _REGION_API_URLS.get(normalize_region(region))


def require_https(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" and parsed.hostname not in _LOCALHOST_HOSTS:
        raise RuntimeError("APPSEC_API_URL must use HTTPS (except localhost).")


def configured_target() -> ApiTarget:
    """The host explicit configuration selects, or the default.

    Read from the environment on every call so a ``.env`` loaded after import
    still applies. Raises ``RegionConfigError`` for an unknown ``ARMIS_REGION``.
    """
    override = os.environ.get("APPSEC_API_URL", "").strip()
    if override:
        return ApiTarget(override, SOURCE_OVERRIDE)
    if os.environ.get("APPSEC_ENV", "prod").strip().lower() == "dev":
        return ApiTarget(DEV_API_URL, SOURCE_DEV)
    raw_region = os.environ.get("ARMIS_REGION", "")
    region = normalize_region(raw_region)
    if region:
        url = regional_api_url(region)
        if url is None:
            raise RegionConfigError(
                f"ARMIS_REGION={raw_region.strip()!r} is not a known Armis region. "
                f"Set it to one of {', '.join(VALID_REGIONS)}, or unset it to detect "
                "the region from your credentials."
            )
        return ApiTarget(url, SOURCE_REGION, region)
    return ApiTarget(PRIMARY_API_URL, SOURCE_DEFAULT)


class _Discovered:
    """What tokens and sessions have revealed so far in this process."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.session_url = ""
        self.token_region = ""
        self.warned_regions: set[str] = set()
        self.last_logged = ""


_discovered = _Discovered()


def reset() -> None:
    """Forget discovered state (tests)."""
    global _discovered
    _discovered = _Discovered()


def current_target() -> ApiTarget:
    """The host scans go to right now. Raises ``RegionConfigError`` (see above)."""
    configured = configured_target()
    if configured.pinned:
        return configured
    state = _discovered
    with state.lock:
        region, session_url = state.token_region, state.session_url
    if region:
        url = regional_api_url(region)
        if url is not None:
            return ApiTarget(url, SOURCE_DISCOVERED, region)
    if session_url:
        return ApiTarget(session_url, SOURCE_SESSION)
    return configured


def note_session_url(api_url: str) -> None:
    """Record the API URL of the SSO session whose tokens are in use."""
    state = _discovered
    with state.lock:
        state.session_url = api_url
    _log_if_changed()


def note_token_region(region: str) -> None:
    """Record the region a freshly obtained token belongs to."""
    region = normalize_region(region)
    if not region:
        return
    try:
        configured = configured_target()
    except RegionConfigError:
        return
    state = _discovered
    known = regional_api_url(region) is not None
    with state.lock:
        state.token_region = region if known else ""
        first_warning = not known and region not in state.warned_regions
        if first_warning:
            state.warned_regions.add(region)
    if first_warning:
        logger.warning(
            "Token carries unknown region %r (expected one of %s); keeping %s.",
            region,
            ", ".join(VALID_REGIONS),
            configured.url if configured.pinned else current_target().url,
        )
    if known and configured.source == SOURCE_REGION and regional_api_url(region) != configured.url:
        logger.warning(
            "Token is for region %s but %s pins scans to %s; expect HTTP 401 if the "
            "tenant does not live there.",
            region,
            configured.source,
            configured.url,
        )
    _log_if_changed()


def log_startup() -> str:
    """Log the effective host and why it was chosen; return the same text."""
    try:
        target = current_target()
    except RegionConfigError as e:
        logger.error("%s Scans will fail until it is fixed.", e)
        return f"ERROR: {e}"
    described = target.describe()
    state = _discovered
    with state.lock:
        state.last_logged = described
    follows = "" if target.pinned else "; follows the token's region once one is issued"
    logger.info("API URL: %s%s", described, follows)
    return described


def _log_if_changed() -> None:
    try:
        target = current_target()
    except RegionConfigError:
        return
    described = target.describe()
    state = _discovered
    with state.lock:
        changed = described != state.last_logged
        state.last_logged = described
    if changed:
        logger.info("Scan API: %s", described)
