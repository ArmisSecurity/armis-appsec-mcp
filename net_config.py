"""
Network setup for corporate environments: CA trust and proxy selection.

httpx ships with the certifi CA bundle and reads proxies only from env vars (plus
urllib's system fallback, which drops the system bypass list). Behind TLS
inspection (Zscaler, Netskope) or a system-configured proxy that breaks the
server even when the OS itself (and armis-cli) connect fine. Both functions here
run once at process startup, before any httpx client exists, and work by
adjusting the ``ssl`` module and the process environment — every
``httpx.post(...)`` call site then picks the result up via ``trust_env``.

CA trust precedence (first match wins):

1. ``SSL_CERT_FILE``  — explicit user choice; httpx honors it natively.
2. ``SSL_CERT_DIR``   — same.
3. ``REQUESTS_CA_BUNDLE`` — explicit user choice httpx does *not* read; exported
   as ``SSL_CERT_FILE`` (or ``SSL_CERT_DIR`` for a directory) so it takes effect.
   A path that does not exist is ignored (httpx never read it before).
4. OS certificate store via ``truststore.inject_into_ssl()`` (Windows cert store,
   macOS Keychain, system OpenSSL paths on Linux).
5. certifi — the httpx default, used if truststore is missing or fails.

An explicit bundle wins over the OS store because a user who set one has made a
deliberate choice (e.g. a corporate bundle that isn't in the OS store).

Proxy selection:

- If any of ``HTTPS_PROXY``/``HTTP_PROXY``/``ALL_PROXY`` (either case) is set, the
  environment is authoritative and nothing is changed (source ``env``).
- Otherwise, if ``~/.armis/network.env`` names a proxy (``HTTPS_PROXY``, else
  ``HTTP_PROXY``), it is used together with that file's ``NO_PROXY``, but only if
  a TCP connection to it succeeds (source ``network.env``). An unreachable proxy
  is skipped, so a laptop away from the network the proxy belongs to connects
  directly. ``refresh_proxy()`` repeats that check before API calls, at most
  every ``NETWORK_ENV_RECHECK_SECONDS``, and switches when the answer changes.
- Otherwise the OS proxy (Windows registry / macOS System Settings) is read and,
  unless the API host is bypassed by ``NO_PROXY`` or the OS bypass list, exported
  as ``HTTPS_PROXY`` (source ``system``). When the host is bypassed, the host is
  appended to ``NO_PROXY`` so httpx's own system fallback can't re-apply it.
  ``also_hosts`` (other hosts the API may move to at runtime) get the same
  bypass treatment.
- PAC / WPAD auto-config is not supported; only a static proxy is read.

Fail-open: any error here leaves the httpx defaults in place.
"""

import logging
import os
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, MutableMapping
from dataclasses import dataclass, field

logger = logging.getLogger("appsec-mcp")

# Env vars that make the environment authoritative for proxy selection. Both cases
# because POSIX env is case-sensitive (Windows' os.environ is not).
PROXY_ENV_VARS = (
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
)
_SUPPORTED_PROXY_SCHEMES = {"http", "https"}


def mask_url(url: str) -> str:
    """Replace any ``user:password@`` in *url* with ``***@``.

    Proxy URLs commonly embed credentials; this is the only form in which a
    proxy URL may be logged or shown in debug_config output.
    """
    if not url:
        return url
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable>"
    if "@" not in parts.netloc:
        return url
    host = parts.netloc.rsplit("@", 1)[1]
    return urllib.parse.urlunsplit(parts._replace(netloc=f"***@{host}"))


# ---------------------------------------------------------------------------
# CA trust
# ---------------------------------------------------------------------------
def _inject_truststore() -> None:
    import truststore

    truststore.inject_into_ssl()


def configure_ca_trust(
    environ: MutableMapping[str, str] | None = None,
    inject: Callable[[], None] = _inject_truststore,
) -> str:
    """Select the CA source (see module docstring) and return a label for it.

    Labels: ``SSL_CERT_FILE=<path>``, ``SSL_CERT_DIR=<path>``,
    ``REQUESTS_CA_BUNDLE=<path>``, ``truststore``, or ``certifi``.
    """
    env = os.environ if environ is None else environ

    for var in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        path = env.get(var)
        if path:
            if not os.path.exists(path):
                logger.warning("%s=%s does not exist; TLS verification will fail.", var, path)
            return f"{var}={path}"

    bundle = env.get("REQUESTS_CA_BUNDLE")
    if bundle:
        if os.path.exists(bundle):
            env["SSL_CERT_DIR" if os.path.isdir(bundle) else "SSL_CERT_FILE"] = bundle
            return f"REQUESTS_CA_BUNDLE={bundle}"
        # httpx never read REQUESTS_CA_BUNDLE, so a stale value used to be harmless.
        # Exporting a missing path as SSL_CERT_FILE would fail every request.
        logger.warning("REQUESTS_CA_BUNDLE=%s does not exist; ignoring it.", bundle)

    try:
        inject()
    except Exception as e:
        logger.warning("OS certificate store unavailable (%s); using certifi CA bundle.", e)
        return "certifi"
    return "truststore"


# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ProxyChoice:
    source: str  # "none" | "env" | "system"
    url: str = ""  # effective proxy for HTTPS traffic, unmasked; "" when none
    note: str = ""

    def describe(self) -> str:
        """Masked one-line summary, e.g. ``system http://***@proxy:8080``."""
        parts = [self.source]
        if self.url:
            parts.append(mask_url(self.url))
        if self.note:
            parts.append(f"({self.note})")
        return " ".join(parts)


def _system_proxies() -> dict[str, str]:
    """OS-configured proxies, ignoring env vars.

    ``urllib.request.getproxies()`` returns the env config whenever *any* proxy
    env var is set (including a lone ``NO_PROXY``), so call the platform reader
    directly where there is one.
    """
    if sys.platform == "win32":
        return urllib.request.getproxies_registry()  # type: ignore[attr-defined]
    if sys.platform == "darwin":
        return urllib.request.getproxies_macosx_sysconf()  # type: ignore[attr-defined]
    return urllib.request.getproxies()


def _system_bypass(host: str) -> bool:
    """True if the OS proxy bypass list (Windows ProxyOverride / macOS exceptions)
    covers *host*."""
    if sys.platform == "win32":
        return bool(urllib.request.proxy_bypass_registry(host))  # type: ignore[attr-defined]
    if sys.platform == "darwin":
        return bool(urllib.request.proxy_bypass_macosx_sysconf(host))  # type: ignore[attr-defined]
    return False


def _env_no_proxy(env: MutableMapping[str, str]) -> str:
    return env.get("NO_PROXY") or env.get("no_proxy") or ""


def _append_no_proxy(env: MutableMapping[str, str], host: str) -> None:
    current = _env_no_proxy(env)
    env["NO_PROXY"] = f"{current},{host}" if current else host


def _no_proxy_bypasses(host: str, no_proxy: str) -> bool:
    return bool(
        host and no_proxy and urllib.request.proxy_bypass_environment(host, {"no": no_proxy})  # type: ignore[attr-defined]
    )


def configure_proxy(
    api_url: str,
    environ: MutableMapping[str, str] | None = None,
    system_proxies: Callable[[], dict[str, str]] = _system_proxies,
    system_bypass: Callable[[str], bool] = _system_bypass,
    network_env_path: str | None = None,
    dial: Callable[[str, int], bool] | None = None,
    also_hosts: Iterable[str] = (),
) -> ProxyChoice:
    """Select the proxy for *api_url* (see module docstring) and apply it to env."""
    global _network_env
    env = os.environ if environ is None else environ
    host = urllib.parse.urlsplit(api_url).hostname or ""
    extra_hosts = tuple(
        h for h in (urllib.parse.urlsplit(u).hostname or "" for u in also_hosts) if h and h != host
    )
    env_bypassed = _no_proxy_bypasses(host, _env_no_proxy(env))

    set_vars = [v for v in PROXY_ENV_VARS if env.get(v)]
    if set_vars:
        # httpx uses HTTPS_PROXY, then ALL_PROXY for https:// URLs; HTTP_PROXY
        # alone does not apply to the (HTTPS) API.
        https_url = next(
            (
                env[v]
                for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
                if env.get(v)
            ),
            "",
        )
        if not https_url:
            return ProxyChoice("env", env[set_vars[0]], "HTTP_PROXY only; not used for https")
        if env_bypassed:
            return ProxyChoice("env", https_url, f"{host} bypassed by NO_PROXY")
        return ProxyChoice("env", https_url)

    path = network_env_path if network_env_path is not None else default_network_env_path()
    file_vars = read_network_env(path)
    proxy = file_vars.get("HTTPS_PROXY") or file_vars.get("HTTP_PROXY") or ""
    with _network_env_lock:
        _network_env = None
        if not proxy:
            return _system_choice(env, host, system_proxies, system_bypass, extra_hosts)
        state = _NetworkEnv(
            path=path,
            vars=file_vars,
            proxy=proxy,
            api_host=host,
            env=env,
            base_no_proxy=env.get("NO_PROXY"),
            system_proxies=system_proxies,
            system_bypass=system_bypass,
            dial=dial or _dial,
            extra_hosts=extra_hosts,
        )
        _network_env = state
        return state.select(state.reachable())


def _system_choice(
    env: MutableMapping[str, str],
    host: str,
    system_proxies: Callable[[], dict[str, str]],
    system_bypass: Callable[[str], bool],
    extra_hosts: tuple[str, ...] = (),
    note: str = "",
) -> ProxyChoice:
    """Apply the OS proxy for *host*; *note* is added to the result."""
    choice = _system_choice_unnoted(env, host, system_proxies, system_bypass, extra_hosts)
    if note:
        return ProxyChoice(
            choice.source, choice.url, "; ".join(n for n in (note, choice.note) if n)
        )
    return choice


def _system_choice_unnoted(
    env: MutableMapping[str, str],
    host: str,
    system_proxies: Callable[[], dict[str, str]],
    system_bypass: Callable[[str], bool],
    extra_hosts: tuple[str, ...],
) -> ProxyChoice:
    env_bypassed = _no_proxy_bypasses(host, _env_no_proxy(env))
    try:
        proxies = system_proxies()
    except Exception as e:
        logger.warning("Could not read system proxy settings: %s", e)
        return ProxyChoice("none")
    url = proxies.get("https") or proxies.get("all") or ""
    if not url:
        return ProxyChoice("none")
    if "://" not in url:
        url = f"http://{url}"
    scheme = urllib.parse.urlsplit(url).scheme.lower()

    for extra in extra_hosts:
        if _no_proxy_bypasses(extra, _env_no_proxy(env)):
            continue
        try:
            extra_bypassed = system_bypass(extra)
        except Exception as e:
            logger.warning("Could not read system proxy bypass list: %s", e)
            extra_bypassed = False
        if extra_bypassed or scheme not in _SUPPORTED_PROXY_SCHEMES:
            _append_no_proxy(env, extra)

    if env_bypassed:
        return ProxyChoice("none", note=f"system proxy {mask_url(url)} bypassed by NO_PROXY")
    try:
        bypassed = bool(host) and system_bypass(host)
    except Exception as e:
        logger.warning("Could not read system proxy bypass list: %s", e)
        bypassed = False
    if bypassed:
        _append_no_proxy(env, host)
        return ProxyChoice("none", note=f"system proxy {mask_url(url)} bypassed for {host}")

    if scheme not in _SUPPORTED_PROXY_SCHEMES:
        # httpx can't use it (e.g. socks4 from the registry) and would raise on
        # every request; pin the API host to a direct connection instead.
        if host:
            _append_no_proxy(env, host)
        return ProxyChoice("none", note=f"unsupported system proxy scheme {scheme!r} ignored")

    env["HTTPS_PROXY"] = url
    return ProxyChoice("system", url)


# ---------------------------------------------------------------------------
# ~/.armis/network.env
# ---------------------------------------------------------------------------
NETWORK_ENV_KEYS = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")
# Short, because the check runs before scans on a laptop that may have left
# the network the proxy is on.
PROXY_DIAL_TIMEOUT = 1.5
NETWORK_ENV_RECHECK_SECONDS = 30.0
_DEFAULT_PROXY_PORTS = {"http": 80, "https": 443}


def default_network_env_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".armis", "network.env")


def read_network_env(path: str) -> dict[str, str]:
    """Return the proxy variables in a ``KEY=VALUE`` network file.

    Blank lines, ``#`` comments, an ``export`` prefix and quotes are accepted;
    keys other than ``NETWORK_ENV_KEYS`` are ignored. A missing file gives
    ``{}``; an unreadable, non-UTF-8 or malformed one is logged and also gives
    ``{}``.
    """
    try:
        with open(path, encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError) as e:
        logger.warning("Ignoring %s: %s", path, e)
        return {}
    out: dict[str, str] = {}
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        key, sep, value = line.partition("=")
        if not sep:
            logger.warning("Ignoring %s: line %d is not KEY=VALUE", path, number)
            return {}
        key, value = key.strip().upper(), value.strip()
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        if key in NETWORK_ENV_KEYS and value:
            out[key] = value
    return out


def proxy_address(url: str) -> tuple[str, int] | None:
    """Return the (host, port) to dial for a proxy URL, or None if it has no host."""
    if "://" not in url:
        url = f"http://{url}"
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if not parts.hostname:
        return None
    return parts.hostname, port or _DEFAULT_PROXY_PORTS.get(parts.scheme.lower(), 80)


def _dial(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=PROXY_DIAL_TIMEOUT):
            return True
    except OSError:
        return False


def usable_network_env(
    environ: MutableMapping[str, str] | None = None,
    network_env_path: str | None = None,
    dial: Callable[[str, int], bool] = _dial,
) -> dict[str, str]:
    """Return the network file's variables if its proxy is the one to use now.

    That is when the environment sets no proxy and the file's proxy can be
    reached; otherwise ``{}``.
    """
    env = os.environ if environ is None else environ
    if any(env.get(v) for v in PROXY_ENV_VARS):
        return {}
    file_vars = read_network_env(network_env_path or default_network_env_path())
    address = proxy_address(file_vars.get("HTTPS_PROXY") or file_vars.get("HTTP_PROXY") or "")
    if address is None or not dial(*address):
        return {}
    return file_vars


@dataclass
class _NetworkEnv:
    """The network file's proxy and what was last chosen from it."""

    path: str
    vars: dict[str, str]
    proxy: str
    api_host: str
    env: MutableMapping[str, str]
    base_no_proxy: str | None
    system_proxies: Callable[[], dict[str, str]]
    system_bypass: Callable[[str], bool]
    dial: Callable[[str, int], bool]
    extra_hosts: tuple[str, ...] = ()
    applied: bool = False
    checked_at: float = 0.0
    choice: ProxyChoice = field(default_factory=lambda: ProxyChoice("none"))

    def reachable(self) -> bool:
        self.checked_at = time.monotonic()
        address = proxy_address(self.proxy)
        if address is None:
            logger.warning(
                "Ignoring the proxy in %s: %s has no host", self.path, mask_url(self.proxy)
            )
            return False
        return self.dial(*address)

    def select(self, reachable: bool) -> ProxyChoice:
        """Apply the file's proxy if *reachable*, else fall back to the OS proxy.

        The proxy variables were unset when the file was read, so the ones
        present now were set here and are replaced; NO_PROXY goes back to its
        value from before.
        """
        for key in ("HTTPS_PROXY", "HTTP_PROXY"):
            self.env.pop(key, None)
        if self.base_no_proxy is None:
            self.env.pop("NO_PROXY", None)
        else:
            self.env["NO_PROXY"] = self.base_no_proxy

        self.applied = reachable
        if reachable:
            for key in NETWORK_ENV_KEYS:
                if key in self.vars:
                    self.env[key] = self.vars[key]
            note = (
                f"{self.api_host} bypassed by NO_PROXY"
                if _no_proxy_bypasses(self.api_host, _env_no_proxy(self.env))
                else ""
            )
            self.choice = ProxyChoice("network.env", self.proxy, note)
        else:
            self.choice = _system_choice(
                self.env,
                self.api_host,
                self.system_proxies,
                self.system_bypass,
                self.extra_hosts,
                note=f"proxy {mask_url(self.proxy)} in {self.path} unreachable",
            )
        return self.choice


_network_env: _NetworkEnv | None = None
_network_env_lock = threading.Lock()


def refresh_proxy(force: bool = False) -> ProxyChoice | None:
    """Re-check the network file's proxy and switch if its reachability changed.

    Does nothing (returns None) when ``configure_proxy`` did not take the proxy
    from the network file. Otherwise checks at most every
    ``NETWORK_ENV_RECHECK_SECONDS`` unless *force*, and returns the current choice.
    """
    with _network_env_lock:
        state = _network_env
        if state is None:
            return None
        if not force and time.monotonic() - state.checked_at < NETWORK_ENV_RECHECK_SECONDS:
            return state.choice
        reachable = state.reachable()
        if reachable == state.applied:
            return state.choice
        before = state.choice.describe()
        state.select(reachable)
        logger.info("Network changed: proxy %s -> %s", before, state.choice.describe())
        return state.choice


if __name__ == "__main__":
    # run.sh exports these before a venv rebuild, whose pip install needs the proxy.
    for key, value in usable_network_env().items():
        print(f"{key}={value}")
