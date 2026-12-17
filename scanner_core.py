"""
Armis AppSec Scanner Core

Shared scanning logic used by the MCP server, hooks, and any other surface.

Calls the Moose scanning API (POST /api/v1/scan/fast) which proxies the LLM
call server-side.  Authenticates via JWT (ARMIS_CLIENT_ID / ARMIS_CLIENT_SECRET).
"""

import json
import logging
import math
import os
import re
import threading
import time
import urllib.parse
from contextvars import ContextVar

import httpx

from auth import get_auth_header, invalidate_auth
from moose_http import error_detail, retry_after, user_agent

logger = logging.getLogger("appsec-mcp")

# ---------------------------------------------------------------------------
# Output formatting constants
# ---------------------------------------------------------------------------
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1"}

# ---------------------------------------------------------------------------
# API configuration
# ---------------------------------------------------------------------------
_API_URLS = {
    "dev": "https://moose-dev.armis.com/api/v1",
    "prod": "https://moose.armis.com/api/v1",
}
_APPSEC_ENV = os.environ.get("APPSEC_ENV", "prod")
APPSEC_API_URL = os.environ.get("APPSEC_API_URL", _API_URLS.get(_APPSEC_ENV, _API_URLS["prod"]))

SCAN_MODE = "fast"


# ---------------------------------------------------------------------------
# API call
# ---------------------------------------------------------------------------
class ScanStage:
    """Names the step a scan call is currently in, so a timeout can say where it hung."""

    def __init__(self) -> None:
        self.name = "starting"
        self.since = time.monotonic()
        # Set by the async caller once it stops waiting (deadline hit or cancelled),
        # so the orphaned worker thread stops retrying and frees its scan slot.
        self.abandoned = False

    def set(self, name: str) -> None:
        self.name = name
        self.since = time.monotonic()


# ContextVar (not a parameter) so ``call_appsec_api(code)`` keeps its signature;
# ``asyncio.to_thread`` copies the context, so the worker thread sees the same
# ScanStage object the async caller is watching.
current_stage: ContextVar[ScanStage | None] = ContextVar("scan_stage", default=None)

# Fail fast when the API host is unreachable; the 120s read budget is for the scan itself.
_CONNECT_TIMEOUT = 60.0
_SCAN_READ_TIMEOUT = 120.0


_MAX_CONCURRENT_SCANS_CEILING = 16


def _max_concurrent_scans() -> int:
    try:
        value = int(os.environ.get("APPSEC_MAX_CONCURRENT_SCANS", "3"))
    except ValueError:
        return 3
    return min(max(1, value), _MAX_CONCURRENT_SCANS_CEILING)


# Caps in-flight scan requests: an agent that fires a dozen scan_file calls at once
# otherwise trips the API's rate limit (HTTP 429) and every scan in the burst fails.
MAX_CONCURRENT_SCANS = _max_concurrent_scans()
_SCAN_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)

# Transient statuses worth retrying with backoff. 401 has its own re-auth retry.
_RETRY_STATUSES = frozenset({429, 502, 503, 504})
_MAX_TRANSIENT_RETRIES = 3
_BACKOFF_BASE_SECONDS = 2.0
_MAX_BACKOFF_SECONDS = 20.0


def _retry_delay(response: httpx.Response, retries_so_far: int) -> float:
    """Seconds to wait before retrying: ``Retry-After`` if given, else 2s, 4s, 8s."""
    header = response.headers.get("Retry-After", "")
    try:
        delay = float(header)
    except (TypeError, ValueError):
        delay = math.nan
    if math.isnan(delay):
        delay = _BACKOFF_BASE_SECONDS * (2**retries_so_far)
    return min(max(delay, 0.0), _MAX_BACKOFF_SECONDS)


def _enter_stage(name: str) -> None:
    stage = current_stage.get()
    if stage is not None:
        if stage.abandoned:
            raise TimeoutError("Scan abandoned by the caller; not retrying.")
        stage.set(name)


class ScanAPIError(RuntimeError):
    """The scan API refused the request; the message is written for the agent."""

    def __init__(self, message: str, status_code: int):
        super().__init__(message)
        self.status_code = status_code


def _scan_error(response: httpx.Response, url: str) -> ScanAPIError:
    status = response.status_code
    detail = error_detail(response)
    if status == 401:
        message = (
            f"Scan API {url} rejected the token after re-authenticating ({detail}). "
            "The tenant may live in another region; check APPSEC_API_URL."
        )
    else:
        wait = retry_after(response)
        when = f"retry after {wait}s" if wait else "wait a minute before retrying"
        message = (
            f"Scan API {url} is rate limiting this client ({detail}) after "
            f"{_MAX_TRANSIENT_RETRIES} retries; {when}."
        )
    return ScanAPIError(message, status)


def call_appsec_api(code: str) -> str:
    """Send code to the AppSec scanning API and return raw LLM response.

    On an HTTP 401 the token is invalidated and the request retried once: a
    cached token can pass local expiry checks yet be rejected server-side
    (session revoked/logged out), so we re-authenticate (re-exchange, refresh,
    or device login) rather than fail the scan. A second 401 propagates.

    HTTP 429/502/503/504 are retried up to ``_MAX_TRANSIENT_RETRIES`` times with
    backoff, and concurrent calls are capped by ``_SCAN_SLOTS``. A final 401 or
    429 raises ``ScanAPIError`` carrying the server's detail and trace id.
    """
    url = f"{APPSEC_API_URL.rstrip('/')}/scan/fast"

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" and parsed.hostname not in _LOCALHOST_HOSTS:
        raise RuntimeError("APPSEC_API_URL must use HTTPS (except localhost).")

    reauthed = False
    transient_retries = 0
    attempt = 0
    while True:
        attempt += 1
        _enter_stage("obtaining an auth token")
        t_auth = time.monotonic()
        auth_header = get_auth_header()
        logger.info("Auth token ready in %.2fs", time.monotonic() - t_auth)

        _enter_stage("waiting for a free scan slot")
        with _SCAN_SLOTS:
            _enter_stage(f"waiting for the scan API to respond ({len(code)} chars)")
            logger.info("POST %s (%d chars, attempt %d)", url, len(code), attempt)
            t_post = time.monotonic()
            response = httpx.post(
                url,
                json={"code": code, "mode": SCAN_MODE},
                headers={"Authorization": auth_header, "User-Agent": user_agent()},
                timeout=httpx.Timeout(_SCAN_READ_TIMEOUT, connect=_CONNECT_TIMEOUT),
            )
        logger.info(
            "Scan API responded HTTP %d in %.2fs", response.status_code, time.monotonic() - t_post
        )
        if response.status_code == 401 and not reauthed:
            # Token rejected server-side (expired/revoked session) despite
            # passing local checks. Drop it and re-authenticate, then retry once.
            reauthed = True
            logger.info("Scan API returned 401; re-authenticating and retrying once.")
            invalidate_auth(auth_header)
            continue
        if response.status_code in _RETRY_STATUSES and transient_retries < _MAX_TRANSIENT_RETRIES:
            delay = _retry_delay(response, transient_retries)
            transient_retries += 1
            logger.warning(
                "Scan API returned HTTP %d; retrying in %.0fs (%d/%d)",
                response.status_code,
                delay,
                transient_retries,
                _MAX_TRANSIENT_RETRIES,
            )
            _enter_stage(f"backing off {delay:.0f}s after HTTP {response.status_code}")
            time.sleep(delay)
            continue
        if response.status_code in (401, 429):
            raise _scan_error(response, url)
        response.raise_for_status()
        return response.json()["raw_response"]


def parse_findings(raw: str) -> list[dict]:
    """Extract the JSON findings array from the LLM response."""
    match = re.search(r"```json([\s\S]*?)```", raw, re.MULTILINE)
    if not match:
        logger.warning("No JSON block found in LLM response")
        return []

    try:
        findings = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        snippet = match.group(1)[:200]
        logger.warning("Failed to parse JSON: %s\nContent: %s", exc, snippet)
        return []

    # Filter out findings with invalid CWEs (same as production pipeline)
    return [f for f in findings if f.get("cwe") and f.get("cwe") != 0]


def format_findings(
    findings: list[dict],
    filename: str,
    file_path: str = "",
    line_map: dict[int, tuple[str, int]] | None = None,
    changed_files: list[str] | None = None,
    suppression_summary: dict | None = None,
    out_of_scope_count: int = 0,
) -> str:
    """Format findings as compact plain text optimized for LLM consumption.

    No markdown decoration, emojis, or formatting — just the data Claude
    needs to understand and act on the results. Minimizes token usage.
    """
    suppressed_count = (suppression_summary or {}).get("suppressed", 0)

    header_suffix = ""
    if changed_files is not None:
        header_suffix = f" ({len(changed_files)} file(s))"

    out_of_scope_suffix = (
        f" ({out_of_scope_count} outside diff scope)" if out_of_scope_count else ""
    )

    if not findings and not suppressed_count:
        if out_of_scope_count:
            return f"SCAN {filename}{header_suffix}: 0 finding(s){out_of_scope_suffix}"
        return f"SCAN {filename}{header_suffix}: clean, no findings."
    if not findings and suppressed_count:
        by_inline = (suppression_summary or {}).get("by_inline", 0)
        by_armisignore = suppressed_count - by_inline
        if by_inline and by_armisignore:
            return (
                f"SCAN {filename}{header_suffix}: 0 finding(s) "
                f"({by_armisignore} suppressed by .armisignore, "
                f"{by_inline} by armis:ignore inline)"
                f"{out_of_scope_suffix}"
            )
        elif by_inline:
            return (
                f"SCAN {filename}{header_suffix}: "
                f"0 finding(s) ({by_inline} suppressed by armis:ignore inline)"
                f"{out_of_scope_suffix}"
            )
        return (
            f"SCAN {filename}{header_suffix}: "
            f"0 finding(s) ({suppressed_count} suppressed by .armisignore)"
            f"{out_of_scope_suffix}"
        )

    severity_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    findings = sorted(findings, key=lambda f: severity_rank.get(f.get("severity", "").upper(), 99))

    # Header with suppression info when applicable
    if suppressed_count:
        header = (
            f"SCAN {filename}{header_suffix}: {len(findings)} finding(s) "
            f"({len(findings)} active, {suppressed_count} suppressed)"
            f"{out_of_scope_suffix}"
        )
    else:
        header = f"SCAN {filename}{header_suffix}: {len(findings)} finding(s){out_of_scope_suffix}"
    lines = [header]

    source_line_to_files: dict[int, list[str]] = {}
    if line_map:
        for _blob, (mfile, src_line) in line_map.items():
            source_line_to_files.setdefault(src_line, [])
            if mfile not in source_line_to_files[src_line]:
                source_line_to_files[src_line].append(mfile)

    for i, f in enumerate(findings):
        severity = f.get("severity", "unknown").upper()
        cwe = f.get("cwe", "?")
        cwe_name = f.get("cwe_name", "")
        raw_line = f.get("line", "?")
        try:
            line_num = int(raw_line)
        except (TypeError, ValueError):
            line_num = None
        explanation = f.get("explanation", "")
        has_secret = f.get("has_secret", False)
        tainted = f.get("tainted_function_references", [])

        cwe_label = f" ({cwe_name})" if cwe_name else ""

        if line_map and line_num is not None and line_num in line_map:
            mapped_file, mapped_line = line_map[line_num]
            location = f"{mapped_file}:{mapped_line}"
        elif line_map and line_num is not None and line_num in source_line_to_files:
            files = source_line_to_files[line_num]
            if len(files) == 1:
                location = f"{files[0]}:{line_num}"
            else:
                location = f"L{raw_line}"
        elif file_path and line_num is not None:
            location = f"{file_path}:{line_num}"
        else:
            location = f"L{raw_line}"

        parts = [f"[{i + 1}] {severity} CWE-{cwe}{cwe_label} {location}: {explanation}"]
        if has_secret:
            parts[0] += " [SECRET]"
        if tainted:
            parts.append(f"    tainted: {', '.join(tainted)}")

        lines.extend(parts)

    # Append suppression summary line
    if suppressed_count:
        by_directive = (suppression_summary or {}).get("by_directive", {})
        by_inline = (suppression_summary or {}).get("by_inline", 0)
        parts = [f"{count} by {d}" for d, count in by_directive.items()]
        if by_inline:
            parts.append(f"{by_inline} by armis:ignore inline")
        lines.append(f"[{suppressed_count} finding(s) suppressed: {', '.join(parts)}]")

    return "\n".join(lines)


_MAX_DIFF_LINES = 50_000


def build_diff_line_map(
    diff_text: str,
) -> tuple[dict[int, tuple[str, int]], list[str]]:
    """Parse unified diff and map blob line numbers to (file_path, source_line).

    Returns (line_map, changed_files) where line_map maps 1-based blob line
    numbers to (file_path, source_line_number) tuples.
    """
    line_map: dict[int, tuple[str, int]] = {}
    changed_files: list[str] = []
    current_file = ""
    current_source_line = 0

    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    lines = diff_text.splitlines()
    if len(lines) > _MAX_DIFF_LINES:
        lines = lines[:_MAX_DIFF_LINES]

    for blob_line_num, line in enumerate(lines, start=1):
        if line.startswith("+++ b/"):
            current_file = line[6:]
            if current_file not in changed_files:
                changed_files.append(current_file)
        elif line.startswith("--- ") or line.startswith("diff --git"):
            continue
        elif m := hunk_re.match(line):
            current_source_line = int(m.group(1))
        elif line.startswith("+"):
            if current_file:
                line_map[blob_line_num] = (current_file, current_source_line)
            current_source_line += 1
        elif line.startswith(" "):
            if current_file:
                line_map[blob_line_num] = (current_file, current_source_line)
            current_source_line += 1
        elif line.startswith("-"):
            pass  # removed lines: no mapping, no source line increment

    return line_map, changed_files


def changed_lines_for_file(diff_text: str, file_path: str) -> set[int] | None:
    """Return the set of source line numbers in ``file_path`` that were added
    or are context inside the diff.

    Returns ``None`` when ``file_path`` is not present in the diff at all —
    callers (``scan_file``) treat that as "no change → don't filter, fail open".
    Returns an empty set when the file appears in the diff but contains no
    added or context lines (e.g. pure-deletion hunks under ``-U0``).
    """
    line_map, changed_files = build_diff_line_map(diff_text)
    if file_path not in changed_files:
        return None
    return {src_line for (mfile, src_line) in line_map.values() if mfile == file_path}
