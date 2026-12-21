"""
Request metadata and error text shared by every call to Moose.

``user_agent()`` identifies the plugin and its version on each request.
``error_detail()`` turns a failed response into text safe to hand to the agent:
the server's ``detail`` and the ``x-trace-id`` header, with control characters
stripped and lengths capped, since both are server-controlled strings that end
up in an LLM prompt and in log lines.
"""

from __future__ import annotations

import functools
import json
import os
import re
import tomllib

import httpx

_PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
_MAX_DETAIL_CHARS = 300
_MAX_TRACE_ID_CHARS = 128
_MAX_RETRY_AFTER_CHARS = 32
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+")


@functools.cache
def plugin_version() -> str:
    """The version in ``pyproject.toml`` (shipped with the plugin), else ``unknown``."""
    try:
        with open(os.path.join(_PLUGIN_DIR, "pyproject.toml"), "rb") as f:
            version = tomllib.load(f).get("project", {}).get("version", "")
    except (OSError, tomllib.TOMLDecodeError):
        version = ""
    return str(version).strip() or "unknown"


def user_agent() -> str:
    return f"armis-appsec-mcp/{plugin_version()}"


def sanitize(text: str, limit: int) -> str:
    cleaned = _CONTROL_CHARS.sub(" ", text).strip()
    if len(cleaned) > limit:
        return cleaned[: limit - 3].rstrip() + "..."
    return cleaned


def _detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except (json.JSONDecodeError, ValueError, TypeError):
        return ""
    if not isinstance(body, dict):
        return ""
    detail = body.get("detail")
    if detail is None or detail == "":
        return ""
    if not isinstance(detail, str):
        detail = json.dumps(detail, separators=(",", ":"), default=str)
    return sanitize(detail, _MAX_DETAIL_CHARS)


def _header(response: httpx.Response, name: str, limit: int) -> str:
    try:
        value = response.headers.get(name) or ""
    except Exception:  # noqa: BLE001 -- a malformed header must not hide the status
        return ""
    return sanitize(str(value), limit)


def retry_after(response: httpx.Response) -> str:
    return _header(response, "Retry-After", _MAX_RETRY_AFTER_CHARS)


def error_detail(response: httpx.Response) -> str:
    """``HTTP <status>: <detail> (trace id <id>)``, omitting the parts not present."""
    text = f"HTTP {response.status_code}"
    detail = _detail(response)
    if detail:
        text += f": {detail}"
    trace_id = _header(response, "x-trace-id", _MAX_TRACE_ID_CHARS)
    if trace_id:
        text += f" (trace id {trace_id})"
    return text
