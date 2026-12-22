"""
Armis AppSec Scanner -- MCP Server

A lightweight MCP server that exposes AI-powered vulnerability discovery
as tools any coding agent can call. Calls the Moose scanning API which
handles model selection and prompt versioning server-side.

Usage:
    ARMIS_CLIENT_ID=<id> ARMIS_CLIENT_SECRET=<secret> python server.py
    # or via MCP stdio transport (credentials loaded from .env):
    python server.py
"""

import asyncio
import contextvars
import functools
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

# Ensure scanner_core is importable regardless of cwd
_plugin_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _plugin_dir)

# Load .env from plugin directory if it exists (for ARMIS_CLIENT_ID etc.)
from dotenv import dotenv_values, load_dotenv

_env_file = os.path.join(_plugin_dir, ".env")
if os.path.isfile(_env_file):
    load_dotenv(_env_file, override=False)

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError

import api_host
from auth import get_auth_method, get_auth_status, get_pending_signin, init_auth
from hash_utils import (
    cleanup_legacy_scan_pass,
    compute_staged_hash,
    resolve_scan_pass_path,
)
from net_config import configure_ca_trust, configure_proxy, refresh_proxy
from scan_gate import (
    DIFF_CONTEXT_LINES,
    DIFF_FILTER_ARGS,
    MAX_CODE_CHARS,
    clip_diff,
    shipping_decision,
    write_or_clear_scan_pass,
)
from scanner_core import (
    CLI_FALLBACK,
    MAX_CONCURRENT_SCANS,
    ScanAPIBusyError,
    ScanStage,
    build_diff_line_map,
    call_appsec_api,
    changed_lines_for_file,
    current_stage,
    format_findings,
    parse_findings,
)
from server_log import install_exception_hooks, setup_logging
from suppression import (
    ArmisIgnoreConfig,
    apply_inline_suppressions,
    apply_inline_suppressions_to_diff,
    apply_suppressions,
    filter_diff_excluded_paths,
    find_git_root,
    is_path_excluded,
    load_armisignore,
)

logger = logging.getLogger("appsec-mcp")

# Network/logging setup results, filled in by main() and reported by debug_config.
_runtime: dict[str, str] = {
    "ca_source": "not configured",
    "proxy": "not configured",
    "log_file": "none",
}


def _hook_python_report() -> str:
    """Which interpreter the commit-gate hooks will use, and whether it runs.

    Mirrors hooks/find-python.sh: the plugin's .venv when it has one, else the first
    python3, then python, in an absolute PATH entry, passing over WindowsApps
    candidates that don't run (the Microsoft Store stubs), then ``py -3`` (the
    Windows launcher). Outside WindowsApps the
    hooks take the first match without probing it, so a broken one there (a stale
    pyenv shim) is reported, not skipped. A hook that can't start is a non-blocking
    error in Claude Code, which silently disables the commit gate and the forgery
    guard, so report it.
    """
    plugin_root = os.environ.get("CLAUDE_PLUGIN_ROOT", _plugin_dir)
    for venv_python in (
        os.path.join(plugin_root, ".venv", "bin", "python"),
        os.path.join(plugin_root, ".venv", "Scripts", "python.exe"),
    ):
        if os.path.isfile(venv_python) and os.access(venv_python, os.X_OK):
            return f"Hook interpreter: the plugin's environment ({venv_python})"
    dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(d)]
    candidates = [
        (n, shutil.which(n, path=d), ["-c", "0"]) for n in ("python3", "python") for d in dirs
    ]
    candidates.append(("py", shutil.which("py"), ["-3", "-c", "0"]))
    for name, found, probe_args in candidates:
        if not found:
            continue
        try:
            # DEVNULL: on Windows a child inheriting the stdio transport's stdin pipe hangs
            # while the server is reading it, so the probe timed out and reported a false failure.
            ok = (
                subprocess.run(
                    [found, *probe_args],
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                    timeout=5,
                ).returncode
                == 0
            )
        except (OSError, subprocess.SubprocessError):
            ok = False
        if ok:
            return f"Hook interpreter: {name} ({found})"
        in_windows_apps = any(
            part.lower() == "windowsapps" for part in re.split(r"[\\/]", os.path.dirname(found))
        )
        if not in_windows_apps:
            return (
                f"Hook interpreter: {name} ({found}) does NOT run -- the commit gate and "
                "scan-pass guard hooks fail, so commits are NOT gated"
            )
    return (
        "Hook interpreter: NONE FOUND on PATH (python3, python, py) -- the commit "
        "gate and scan-pass guard hooks cannot run, so commits are NOT gated"
    )


def _log_hook_python() -> None:
    report = _hook_python_report()
    (logger.warning if "NOT gated" in report else logger.info)("%s", report)


def _credential_report() -> list[str]:
    """Where each credential came from (presence only, never values), plus a fix hint."""
    file_values = dotenv_values(_env_file) if os.path.isfile(_env_file) else {}

    def source(name: str) -> str:
        value = os.environ.get(name, "")
        if not value:
            return "not set"
        return "set (.env)" if file_values.get(name) == value else "set (process env)"

    client_id = source("ARMIS_CLIENT_ID")
    client_key = source("ARMIS_CLIENT_SECRET")
    tenant = source("ARMIS_TENANT_ID")
    env_state = "found" if os.path.isfile(_env_file) else "missing"
    lines = [
        f"Credential sources: client id {client_id}, client secret {client_key}, "
        f"tenant id {tenant}",
        f".env file: {_env_file} ({env_state})",
    ]
    if os.environ.get("ARMIS_DEFAULT_AUTH_METHOD", "").strip().lower() == "sso":
        lines.append(
            "ARMIS_DEFAULT_AUTH_METHOD=sso: client credentials are ignored; scans use "
            "the shared sign-in cache or browser sign-in."
        )
    elif client_id == "not set" and client_key == "not set":
        lines.append(
            "No API credentials: scans use the shared sign-in cache or browser sign-in. "
            f"To use an API key, add ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET to {_env_file}; "
            "variables exported in a shell are not inherited by editor-launched servers."
        )
    return lines


def _logged_tool(fn):
    """Log each tool call's name, duration and outcome (never its arguments)."""

    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        t0 = time.monotonic()
        try:
            result = await fn(*args, **kwargs)
        except ToolError as e:
            logger.warning("tool %s failed in %.2fs: %s", fn.__name__, time.monotonic() - t0, e)
            raise
        except Exception:
            logger.exception("tool %s crashed in %.2fs", fn.__name__, time.monotonic() - t0)
            raise
        logger.info("tool %s ok in %.2fs", fn.__name__, time.monotonic() - t0)
        return result

    return wrapper


class ScanTimeoutError(ToolError, RuntimeError):
    """A scan exceeded its overall deadline (``scan_files`` stops the batch on it)."""


# Set by scan_files so per-file heartbeats don't emit progress that restarts at
# zero for every file (progress must increase within one request).
_in_batch: contextvars.ContextVar[bool] = contextvars.ContextVar("_in_batch", default=False)

_DEFAULT_SCAN_DEADLINE_SECONDS = 180.0
_HEARTBEAT_SECONDS = 10.0


def _scan_deadline() -> float:
    """Total seconds one scan may take (auth + API); override with APPSEC_SCAN_TIMEOUT."""
    try:
        value = float(os.environ.get("APPSEC_SCAN_TIMEOUT", ""))
    except ValueError:
        return _DEFAULT_SCAN_DEADLINE_SECONDS
    return value if value > 0 else _DEFAULT_SCAN_DEADLINE_SECONDS


async def _heartbeat(ctx: Context, stage: ScanStage, deadline: float) -> None:
    """Tell the client the scan is alive, and surface a pending browser sign-in.

    Best effort: clients that don't render progress ignore it, and any failure
    here must never fail the scan.
    """
    t0 = time.monotonic()
    announced = ""
    while True:
        await asyncio.sleep(_HEARTBEAT_SECONDS)
        elapsed = time.monotonic() - t0
        try:
            pending = get_pending_signin()
            if pending and pending != announced:
                announced = pending
                await ctx.info(pending)
            if not _in_batch.get():
                await ctx.report_progress(elapsed, deadline, f"{stage.name} ({int(elapsed)}s)")
        except Exception as e:
            logger.debug("heartbeat failed: %s", e)


async def _call_api(code: str, ctx: Context | None) -> str:
    """Run ``call_appsec_api`` in a worker thread under one overall deadline.

    The per-request httpx timeouts are per phase, so auth + scan + a 401 retry
    could otherwise stay silent for 5+ minutes. On timeout the error names the
    step that was running. The worker thread runs on until its current httpx
    call returns, then sees ``stage.abandoned`` and stops instead of retrying.
    """
    stage = ScanStage()
    token = current_stage.set(stage)
    deadline = _scan_deadline()
    started = time.monotonic()
    beat = asyncio.create_task(_heartbeat(ctx, stage, deadline)) if ctx else None
    try:
        return await asyncio.wait_for(asyncio.to_thread(call_appsec_api, code), deadline)
    except TimeoutError:
        if time.monotonic() - started < deadline - 1:
            # A TimeoutError raised inside the worker, not our deadline expiring.
            raise
        waited = time.monotonic() - stage.since
        logger.error(
            "Scan timed out after %.0fs while %s (%.0fs in that step)",
            deadline,
            stage.name,
            waited,
        )
        msg = (
            f"Scan timed out after {deadline:.0f}s while {stage.name}. "
            f"See the log ({_runtime['log_file']}) and run debug_config. "
            "Set APPSEC_SCAN_TIMEOUT (seconds) if scans are legitimately slower."
        )
        pending = get_pending_signin()
        if pending:
            msg += f" {pending} Then retry the scan."
        else:
            msg += f" {CLI_FALLBACK}"
        raise ScanTimeoutError(msg) from None
    finally:
        stage.abandoned = True  # an orphaned worker must not keep retrying
        if beat:
            beat.cancel()
        current_stage.reset(token)


async def _run_scan(
    code: str,
    filename: str,
    ctx: Context | None = None,
    is_staged_scan: bool = False,
    scan_hash: str = "",
    config: ArmisIgnoreConfig | None = None,
    file_path: str | None = None,
    source_lines: list[str] | None = None,
    diff_lines: set[int] | None = None,
) -> str:
    """Shared scan pipeline: call API, parse, suppress, format, cache, report progress.

    ``diff_lines`` (optional) scopes findings to source lines the user has
    changed. When set, findings whose ``line`` is not in the set are dropped
    (they are *out of scope*, not suppressed — different concept from
    ``.armisignore``/inline). Findings with non-integer line numbers fall open
    (kept) — same conservative posture as armis-cli's PR diff filter.
    """
    t0 = time.monotonic()
    try:
        findings = parse_findings(await _call_api(code, ctx))
    except ScanTimeoutError:
        raise
    except RuntimeError as e:
        raise ToolError(str(e)) from e
    except Exception as e:
        raise ToolError(f"Scan failed: {e}") from e

    # Apply .armisignore suppression
    if config is None:
        git_root = await asyncio.to_thread(find_git_root)
        config = load_armisignore(git_root)
    active, suppressed, suppression_summary = apply_suppressions(findings, config)

    # Apply inline armis:ignore suppression (scan_file only -- it has on-disk source).
    # Order matters: inline runs *before* the diff-scope filter so an inline
    # directive on an out-of-scope line still books the finding into
    # ``suppressed`` (and warns on suppressed CRITICAL) — keeps suppression
    # bookkeeping consistent regardless of whether the line is in the diff.
    if file_path:
        active, inline_suppressed = apply_inline_suppressions(active, file_path, source_lines)
        suppressed = _merge_inline_suppressions(suppression_summary, suppressed, inline_suppressed)

    # Warn on suppressed CRITICAL findings (from any source). scan_file is not
    # shipping-eligible (it never writes .scan-pass), so this is purely advisory
    # — the gate behavior is unaffected by the diff-scope filter below.
    if suppressed:
        suppressed_critical = [f for f in suppressed if f.get("severity", "").upper() == "CRITICAL"]
        if suppressed_critical:
            msg = _format_critical_warning(suppressed_critical)
            logger.warning(msg)
            if ctx:
                await ctx.info(msg)

    out_of_scope_count = 0
    if diff_lines is not None:
        in_scope: list[dict] = []
        for f in active:
            try:
                line_num = int(f.get("line", ""))
            except (TypeError, ValueError):
                in_scope.append(f)  # fail open on missing/non-integer lines
                continue
            if line_num in diff_lines:
                in_scope.append(f)
            else:
                out_of_scope_count += 1
        active = in_scope

    report = format_findings(
        active,
        filename,
        file_path=file_path or "",
        suppression_summary=suppression_summary,
        out_of_scope_count=out_of_scope_count,
    )
    _cache_scan(
        report,
        active,
        filename,
        is_staged_scan=is_staged_scan,
        scan_hash=scan_hash,
        suppressed=suppressed,
        suppression_summary=suppression_summary,
    )

    if ctx:
        elapsed = time.monotonic() - t0
        await ctx.info(f"Scan complete: {len(active)} finding(s) in {elapsed:.1f}s")

    return report


def _merge_inline_suppressions(
    suppression_summary: dict,
    suppressed: list[dict],
    inline_suppressed: list[dict],
) -> list[dict]:
    """Fold inline-suppressed findings into the summary + suppressed list.

    Shared by _run_scan (file-based) and scan_diff (diff-based) so the
    bookkeeping stays identical across both scan paths. Returns the updated
    suppressed list (the summary dict is mutated in place).
    """
    if inline_suppressed:
        suppression_summary["suppressed"] += len(inline_suppressed)
        suppression_summary["active"] -= len(inline_suppressed)
        suppression_summary["by_inline"] = len(inline_suppressed)
        suppressed = suppressed + inline_suppressed
    return suppressed


_SUPPRESSION_SOURCE_LABELS = {
    "armisignore": ".armisignore",
    "inline": "armis:ignore inline",
}


def _format_critical_warning(suppressed_critical: list[dict]) -> str:
    """Format a warning message for suppressed CRITICAL findings.

    The findings may have been suppressed by ``.armisignore``, an inline
    ``armis:ignore`` directive, or a mix of both, so the source is derived
    per-finding from ``_suppression_source`` rather than hard-coded.
    """
    cwes = [f"CWE-{f.get('cwe', '?')}" for f in suppressed_critical]
    # Preserve first-seen order of sources for a stable message.
    sources: list[str] = []
    for f in suppressed_critical:
        label = _SUPPRESSION_SOURCE_LABELS.get(f.get("_suppression_source", ""), ".armisignore")
        if label not in sources:
            sources.append(label)
    return (
        f"WARNING: {len(suppressed_critical)} CRITICAL finding(s) suppressed by "
        f"{' / '.join(sources)} ({', '.join(cwes)}). approve_findings is still required."
    )


# ---------------------------------------------------------------------------
# MCP Server
# ---------------------------------------------------------------------------
mcp = FastMCP(
    "Armis AppSec Scanner",
    instructions=(
        "Use this server to scan code for security vulnerabilities using "
        "AI-powered SAST -- the same engine that powers the production "
        "scanning pipeline.\n\n"
        "WHEN TO USE:\n"
        "- When the user asks to scan, review, or check code for vulnerabilities "
        "or security issues\n"
        "- When the user pastes a code snippet and asks about its security\n"
        "- When the user asks to review a file or diff for security concerns\n\n"
        "ALWAYS use these tools instead of analyzing code for vulnerabilities "
        "yourself. The scanner uses taint tracking and CWE-aware analysis that "
        "goes beyond what manual review can catch."
    ),
)

# ---------------------------------------------------------------------------
# Security: path validation for scan_file
# ---------------------------------------------------------------------------
_BLOCKED_PREFIXES = ("/etc/", "/proc/", "/sys/", "/private/etc/")
_BLOCKED_DOTDIRS = {".ssh", ".gnupg", ".aws", os.path.join(".config", "gcloud")}
_MAX_CODE_CHARS = MAX_CODE_CHARS

# Git ref validation: alphanumeric + common ref chars (branch, tag, SHA, HEAD~3)
_VALID_GIT_REF = re.compile(r"^[a-zA-Z0-9_./\-~^@{}]+$")


_ALLOWED_ROOTS: list[str] = []


def _home_dir() -> str:
    """Resolve the user's home directory (single source of truth for both callers below)."""
    return os.path.realpath(os.path.expanduser("~"))


def _get_allowed_roots() -> list[str]:
    """Lazily compute allowed root directories for path validation."""
    if not _ALLOWED_ROOTS:
        home = _home_dir()
        # Include /tmp, macOS /private/tmp, and the system temp directory
        # (on macOS, tempfile.gettempdir() returns /var/folders/... -> /private/var/folders/...)
        sys_tmp = os.path.realpath(tempfile.gettempdir())
        roots = {home, "/tmp", "/private/tmp", sys_tmp}  # noqa: S108
        _ALLOWED_ROOTS.extend(sorted(roots))
    return _ALLOWED_ROOTS


def _is_under(resolved: str, base: str) -> bool:
    """True if `resolved` equals `base` or is nested under it.

    Compares via os.path.normcase so this is correct on case-insensitive
    filesystems (Windows, default macOS) without weakening case-sensitive
    POSIX filesystems, where normcase is a no-op.
    """
    resolved_cf = os.path.normcase(resolved)
    base_cf = os.path.normcase(base)
    return resolved_cf == base_cf or resolved_cf.startswith(base_cf + os.path.normcase(os.sep))


def _validate_file_path(file_path: str) -> str:
    """Resolve and validate a file path. Returns the resolved path or raises ToolError."""
    resolved = os.path.realpath(file_path)

    # Allowlist: path must be under HOME, /tmp, or /private/tmp
    allowed = _get_allowed_roots()
    if not any(_is_under(resolved, root) for root in allowed):
        raise ToolError(f"Path '{file_path}' is outside allowed directories (home, /tmp).")

    # Blocklist (defense-in-depth): system paths
    for prefix in _BLOCKED_PREFIXES:
        normalized = prefix.rstrip("/")
        if _is_under(resolved, normalized):
            raise ToolError(f"Scanning system path '{resolved}' is not allowed.")

    # Blocklist (defense-in-depth): sensitive dotdirs under HOME
    home = _home_dir()
    for dotdir in _BLOCKED_DOTDIRS:
        blocked_dir = os.path.join(home, dotdir)
        if _is_under(resolved, blocked_dir):
            raise ToolError(f"Scanning '{resolved}' is blocked (sensitive directory).")

    return resolved


# ---------------------------------------------------------------------------
# Testable sync helpers (extracted from MCP tools for unit testing)
# ---------------------------------------------------------------------------
def _reject_oversized(code: str, name: str) -> None:
    if len(code) > _MAX_CODE_CHARS:
        raise ToolError(
            f"{name} is too large to scan ({len(code):,} characters; the limit is "
            f"{_MAX_CODE_CHARS:,}). Nothing was scanned. {CLI_FALLBACK}"
        )


def read_and_validate_file(file_path: str) -> tuple[str, str, str]:
    """Read and validate a file for scanning. Returns (code, filename, resolved_path).

    Performs: path validation, existence check, size check, binary detection,
    empty check, and the scan size limit. Raises ToolError on failure.
    """
    resolved = _validate_file_path(file_path)

    if not os.path.isfile(resolved):
        raise ToolError(f"File not found: {file_path}")

    _MAX_FILE_BYTES = 10 * 1024 * 1024  # 10MB
    try:
        file_size = os.path.getsize(resolved)
    except OSError as e:
        raise ToolError(f"Cannot stat {file_path}: {e}") from e
    if file_size > _MAX_FILE_BYTES:
        raise ToolError(f"File too large ({file_size // 1024 // 1024}MB). Max: 10MB.")

    try:
        with open(resolved, "rb") as f:
            if b"\x00" in f.read(8192):
                raise ToolError(f"File '{file_path}' appears to be binary -- skipping scan.")
        with open(resolved, encoding="utf-8", errors="replace") as f:
            code = f.read()
    except PermissionError as e:
        raise ToolError(f"Permission denied reading {file_path}") from e
    except ToolError:
        raise
    except OSError as e:
        raise ToolError(f"Cannot read {file_path}: {e}") from e

    if not code.strip():
        raise ToolError(f"File '{file_path}' is empty -- nothing to scan.")

    _reject_oversized(code, f"File '{file_path}'")

    return code, os.path.basename(file_path), resolved


def run_git_diff(
    repo_path: str = "",
    ref: str = "",
    staged: bool = False,
    paths: list[str] | None = None,
    context_lines: int = DIFF_CONTEXT_LINES,
) -> tuple[str, bool]:
    """Run git diff and return ``(diff_text, truncated)``. Raises ToolError on failure.

    ``truncated`` is True when the diff exceeded ``_MAX_CODE_CHARS`` and was
    clipped. Callers that gate shipping (scan_diff) MUST NOT write a scan-pass
    when truncated — the scanner only saw the first ``_MAX_CODE_CHARS`` but the
    staged hash covers the full diff, so a vuln past the cut would ship under a
    "clean" pass.

    ``paths`` (optional) restricts the diff to the given files (passed after
    the ``--`` separator). Used by ``scan_file`` to fetch a single-file diff
    for changed-line filtering.

    ``context_lines`` controls ``-U`` (lines of context). Default 10 matches
    the scan_diff path so the model sees surrounding code. ``scan_file`` uses
    0 when computing the changed-line set so only user-touched (``+``) lines
    are counted as in-scope — context lines aren't user changes.
    """
    if ref and not _VALID_GIT_REF.match(ref):
        raise ToolError(
            f"Invalid git ref: '{ref}'. Use branch names, tags, SHAs, or relative refs like HEAD~3."
        )
    if ref and ref.startswith("-"):
        raise ToolError("Git ref cannot start with '-'.")
    if context_lines < 0:
        raise ToolError("context_lines must be >= 0.")

    if repo_path:
        cwd = _validate_file_path(repo_path)
        if not os.path.isdir(cwd):
            raise ToolError(f"Not a directory: {repo_path}")
    else:
        cwd = os.getcwd()

    cmd = ["git", "diff"]
    if ref:
        cmd.append(ref)
    elif staged:
        cmd.append("--cached")
    cmd.extend([*DIFF_FILTER_ARGS, f"-U{context_lines}", "--"])
    if paths:
        cmd.extend(paths)

    logger.info("Running: %s in %s", " ".join(cmd), cwd)

    try:
        # stdin=DEVNULL: see hash_utils._git_output.
        result = subprocess.run(
            cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30
        )
    except subprocess.TimeoutExpired as e:
        raise ToolError(
            "git diff timed out after 30 seconds. Try a narrower ref or smaller repo."
        ) from e

    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace")
        raise ToolError(f"git diff failed: {stderr.strip()}")

    # Decode the captured bytes with errors="replace" so a non-UTF-8 staged/ref
    # diff (Shift-JIS/Latin-1 source, force-added binary) can't raise
    # UnicodeDecodeError out of the scan path. Capturing bytes (no text=True)
    # also avoids universal-newline translation.
    diff_text = result.stdout.decode("utf-8", errors="replace").strip()
    diff_text, truncated = clip_diff(diff_text, _MAX_CODE_CHARS)
    if truncated:
        logger.warning("Truncated diff to %d chars", _MAX_CODE_CHARS)

    return diff_text, truncated


def _plugin_version(plugin_root: str) -> str:
    version_file = os.path.join(plugin_root, ".installed-version")
    if os.path.isfile(version_file):
        try:
            with open(version_file) as vf:
                return vf.read().strip() or "unknown"
        except OSError:
            pass
    return "unknown"


def get_debug_config() -> str:
    """Return masked configuration string for debugging."""
    try:
        api_url = api_host.current_target().describe()
    except api_host.RegionConfigError as e:
        api_url = f"ERROR: {e}"
    env = os.environ.get("APPSEC_ENV", "prod")
    region = os.environ.get("ARMIS_REGION", "").strip() or "not set (detected from token)"
    # CWE-522: report only presence of the client ID, never any of its bytes.
    # The old `raw_id[:4]***` mask still leaked the first 4 chars of a
    # credential into debug output/logs; mirror the secret's presence-only
    # reporting instead (which the scanner correctly does not flag).
    # armis:ignore cwe:522 reason:reports whether the credential is set, never its bytes
    has_client_id = "set" if os.environ.get("ARMIS_CLIENT_ID") else "not set"
    # armis:ignore cwe:522 reason:reports whether the credential is set, never its bytes
    has_secret = "set" if os.environ.get("ARMIS_CLIENT_SECRET") else "not set"

    # CWE-522: get_auth_status() returns only human-readable status labels
    # ("not initialized", "expired", "valid, expires in Xm"), never tokens.
    auth_status = get_auth_status()
    auth_method = get_auth_method()
    # CWE-522: presence only, never the value (mirrors the client-ID/secret
    # reporting above). armis:ignore cwe:522 reason:reports whether the tenant is
    # configured ("set"/"not set"), never any credential bytes
    has_tenant = "set" if os.environ.get("ARMIS_TENANT_ID") else "not set"

    plugin_root = os.environ.get("CLAUDE_PLUGIN_ROOT", _plugin_dir)
    version = _plugin_version(plugin_root)

    env_exists = os.path.isfile(os.path.join(plugin_root, ".env"))
    # Timed because every tool runs git: a slow git here means slow scans.
    t0 = time.monotonic()
    scan_pass_exists = os.path.isfile(resolve_scan_pass_path())
    git_seconds = time.monotonic() - t0

    lines = [
        f"Auth: {auth_status}",
        f"Auth method: {auth_method}",
        f"API URL: {api_url}",
        f"Env: {env}",
        f"ARMIS_REGION: {region}",
        f"Client ID: {has_client_id}",
        f"Client Secret: {has_secret}",
        f"Tenant ID: {has_tenant}",
        f"Plugin version: {version}",
        f"Plugin root: {plugin_root}",
    ]
    if plugin_root != _plugin_dir:
        lines.append(f"Source dir: {_plugin_dir}")
    lines.append(f"Credentials file: {'present' if env_exists else 'missing'}")
    lines.extend(_credential_report())
    lines.append(f"Scan timeout: {_scan_deadline():.0f}s")
    lines.append(f"Max concurrent scans: {MAX_CONCURRENT_SCANS}")
    lines.append(f"Scan pass: {'present' if scan_pass_exists else 'none'}")
    lines.append(
        f"Git: {shutil.which('git') or 'not found on PATH'} (rev-parse {git_seconds:.2f}s)"
    )
    lines.append(_hook_python_report())
    lines.append(f"CA source: {_runtime['ca_source']}")
    refreshed = refresh_proxy()
    if refreshed is not None:
        _runtime["proxy"] = refreshed.describe()
    lines.append(f"Proxy: {_runtime['proxy']}")
    lines.append(f"Log file: {_runtime['log_file']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# MCP Tools (thin async wrappers over sync helpers)
# ---------------------------------------------------------------------------
@mcp.tool()
@_logged_tool
async def scan_code(
    code: str,
    filename: str = "snippet",
    ctx: Context | None = None,
) -> str:
    """Scan a code snippet for security vulnerabilities.

    Use this tool when you want to check code for security issues before
    committing, during code review, or when writing security-sensitive code.

    Args:
        code: The source code to scan.
        filename: Optional filename for context (e.g. "auth.py").

    Returns:
        A formatted report of any vulnerabilities found, including CWE IDs,
        severity, affected lines, and explanations.
    """
    _reject_oversized(code, f"Code '{filename}'")

    if ctx:
        await ctx.info(f"Scanning {filename} ({len(code)} chars)")
    logger.info("Scanning code snippet: %s (%d chars)", filename, len(code))

    return await _run_scan(code, filename, ctx)


def _compute_scan_file_diff_lines(git_root: str | None, resolved_path: str) -> set[int] | None:
    """Compute the set of source lines in ``resolved_path`` that are part of the
    user's working diff (staged + unstaged) vs HEAD.

    Returns None on any failure path so the caller falls open (no filtering):
    file isn't in a git repo, file has no diff vs HEAD, or git itself errored.
    The fail-open posture mirrors armis-cli's PR-diff filter, which keeps
    findings for files with no patch data — better to over-report than to
    silently drop a real vulnerability because we couldn't compute scope.
    """
    if not git_root:
        return None
    try:
        rel_path = os.path.relpath(resolved_path, git_root)
    except ValueError:
        return None  # different drives on Windows etc.
    # git diff emits paths with forward slashes regardless of platform, so
    # normalize here for Windows where os.sep is '\\'. Same approach as
    # suppression.is_path_excluded.
    rel_path = rel_path.replace(os.sep, "/")
    try:
        # context_lines=0 so only user-touched (+) lines count as in-scope.
        # The default U=10 would mark every neighbor line as "changed" and
        # defeat the filter for small files.
        diff_text, truncated = run_git_diff(
            repo_path=git_root, ref="HEAD", paths=[rel_path], context_lines=0
        )
    except ToolError as e:
        logger.warning("scan_file: git diff failed for %s: %s", resolved_path, e)
        return None
    if not diff_text:
        return None
    if truncated:
        # An incomplete diff would yield an incomplete in-scope line set and
        # silently drop real findings. Fail open instead.
        logger.warning(
            "scan_file: diff for %s exceeded size limit; falling open (no scoping)",
            resolved_path,
        )
        return None
    return changed_lines_for_file(diff_text, rel_path)


async def _scan_one_file(file_path: str, ctx: Context | None) -> str:
    resolved = _validate_file_path(file_path)

    # Load .armisignore and check path exclusion before reading file or calling API
    git_root = await asyncio.to_thread(find_git_root, from_path=resolved)
    config = load_armisignore(git_root)
    if git_root and is_path_excluded(resolved, config, git_root):
        logger.info("scan_file: %s excluded by .armisignore", file_path)
        return f"SCAN {os.path.basename(file_path)}: skipped (excluded by .armisignore)"

    # armis:ignore cwe:22 cwe:23 cwe:73 cwe:770 reason:path-validated and size-capped in the reader
    code, filename, resolved_path = read_and_validate_file(file_path)

    if ctx:
        await ctx.info(f"Scanning {filename} ({len(code)} chars)")
    logger.info(f"Scanning file: {file_path} ({len(code)} chars)")

    diff_lines = await asyncio.to_thread(_compute_scan_file_diff_lines, git_root, resolved_path)

    source_lines = code.splitlines()
    return await _run_scan(
        code,
        filename,
        ctx,
        config=config,
        file_path=resolved_path,
        source_lines=source_lines,
        diff_lines=diff_lines,
    )


@mcp.tool()
@_logged_tool
async def scan_file(
    file_path: str,
    ctx: Context | None = None,
) -> str:
    """Scan a file on disk for security vulnerabilities.

    Use this tool to scan an existing source file. The file is read and
    analyzed for vulnerabilities using AI-powered SAST. When the file is
    inside a git repository, findings are auto-scoped to the lines the user
    has changed vs HEAD (staged + unstaged) so pre-existing vulnerabilities
    on untouched lines aren't reported. Falls open (returns all findings) if
    there is no diff or no git repo.

    Args:
        file_path: Absolute path to the file to scan.

    Returns:
        A formatted report of any vulnerabilities found.
    """
    return await _scan_one_file(file_path, ctx)


_MAX_SCAN_FILES = 20


@mcp.tool()
@_logged_tool
async def scan_files(
    file_paths: list[str],
    ctx: Context | None = None,
) -> str:
    """Scan several files on disk in one call (one approval prompt instead of one per file).

    Each file is scanned exactly like ``scan_file``, one after another. A file
    that fails (missing, binary, blocked path, API error) is reported inline and
    does not stop the rest, unless the scan API is rate limiting or timing out:
    then the remaining files are reported as skipped.

    Args:
        file_paths: Absolute paths to scan (at most 20 per call).

    Returns:
        One report per file, separated by blank lines.
    """
    if not file_paths:
        raise ToolError("file_paths must contain at least one path.")
    if len(file_paths) > _MAX_SCAN_FILES:
        raise ToolError(
            f"Too many files ({len(file_paths)}); scan at most {_MAX_SCAN_FILES} per call. "
            f"Nothing was scanned. {CLI_FALLBACK}"
        )

    reports: list[str] = []
    batch_token = _in_batch.set(True)
    try:
        for index, file_path in enumerate(file_paths, start=1):
            if ctx:
                try:
                    await ctx.report_progress(index - 1, len(file_paths), f"Scanning {file_path}")
                except Exception as e:
                    logger.debug("progress report failed: %s", e)
            try:
                reports.append(await _scan_one_file(file_path, ctx))
            except ScanTimeoutError as e:
                # The API or sign-in is stuck; trying the remaining files would
                # wait out a full deadline each. Report what finished and stop.
                logger.warning("scan_files: %s timed out; skipping the rest: %s", file_path, e)
                reports.append(f"SCAN {os.path.basename(file_path)}: ERROR {e}")
                skipped = file_paths[index:]
                reports.extend(
                    f"SCAN {os.path.basename(p)}: SKIPPED (an earlier scan timed out)"
                    for p in skipped
                )
                break
            except Exception as e:
                logger.warning("scan_files: %s failed: %s", file_path, e)
                reports.append(f"SCAN {os.path.basename(file_path)}: ERROR {e}")
                if isinstance(e.__cause__, ScanAPIBusyError):
                    reports.extend(
                        f"SCAN {os.path.basename(p)}: SKIPPED (the scan API is rate limiting "
                        "or timing out)"
                        for p in file_paths[index:]
                    )
                    break
    finally:
        _in_batch.reset(batch_token)
    return "\n\n".join(reports)


def _shipping_decision(
    ref: str, staged: bool, truncated: bool, scan_repo: str | None
) -> tuple[bool, bool]:
    """Decide (is_shipping_scan, require_approval) for a scan_diff run.

    Thin wrapper over ``scan_gate.shipping_decision`` (shared with
    git-hooks/scan-staged.py); kept as a sync helper so it is unit-testable
    without the async MCP wrapper.
    """
    return shipping_decision(ref, staged, truncated, scan_repo)


@mcp.tool()
@_logged_tool
async def scan_diff(
    repo_path: str = "",
    ref: str = "",
    staged: bool = False,
    ctx: Context | None = None,
) -> str:
    """Scan git changes for security vulnerabilities.

    Use this tool to scan only the code that changed -- perfect for
    pre-commit checks, PR reviews, or scanning your work-in-progress.

    Args:
        repo_path: Path to the git repository. Defaults to current directory.
        ref: Git ref to diff against (e.g. "main", "HEAD~3", a commit SHA).
             If empty, diffs unstaged changes (or staged if staged=True).
        staged: If True, scan staged changes only (git diff --cached).
                Ignored if ref is provided.

    Returns:
        A formatted report of vulnerabilities found in the changed code.
    """
    # Every git call below runs off the event loop: a slow git (large repo,
    # Windows AV, network FS) must not stall heartbeats or other tool calls.
    diff_text, truncated = await asyncio.to_thread(run_git_diff, repo_path, ref, staged)
    if not diff_text:
        return "No changes to scan."

    # Normalize the scanned repo for path/hash resolution: empty repo_path means
    # "the server's CWD", expressed as None so the hash + scan-pass resolve from
    # the same place run_git_diff used. When repo_path is given, the scan-pass
    # must land in *that* repo's git dir, not the server's launch CWD — this is
    # what makes the gate work when the server is pinned to a sibling worktree.
    scan_repo = repo_path or None

    label = f"diff against {ref}" if ref else ("staged changes" if staged else "unstaged changes")
    if ctx:
        await ctx.info(f"Scanning {label} ({len(diff_text)} chars)")
    logger.info("Scanning %s (%d chars)", label, len(diff_text))

    is_shipping_scan, require_approval = await asyncio.to_thread(
        _shipping_decision, ref, staged, truncated, scan_repo
    )
    scan_hash = ""
    if is_shipping_scan:
        if staged:
            scan_hash = await asyncio.to_thread(compute_staged_hash, scan_repo)
        elif diff_text:
            scan_hash = hashlib.sha256(diff_text.encode()).hexdigest()

    # Load .armisignore and filter excluded paths before API call
    git_root = await asyncio.to_thread(find_git_root, from_path=repo_path or None)
    config = load_armisignore(git_root)
    if git_root and config.file_patterns:
        diff_text = filter_diff_excluded_paths(diff_text, config, git_root)
        if not diff_text.strip():
            report = f"SCAN {label}: all changed files excluded by .armisignore"
            if truncated:
                report = (
                    f"SCAN {label} [PARTIAL SCAN]: the diff exceeded {_MAX_CODE_CHARS} chars; "
                    "the files in the first part are excluded by .armisignore and the rest "
                    f"was NOT scanned. {CLI_FALLBACK}"
                )
            await asyncio.to_thread(
                _cache_scan,
                report,
                [],
                label,
                is_staged_scan=is_shipping_scan,
                scan_hash=scan_hash,
                repo_path=scan_repo,
                staged=staged,
                require_approval=require_approval,
            )
            return report

    line_map, changed_files = build_diff_line_map(diff_text)

    t0 = time.monotonic()
    try:
        findings = parse_findings(await _call_api(diff_text, ctx))
    except RuntimeError as e:
        raise ToolError(str(e)) from e
    except Exception as e:
        raise ToolError(f"Scan failed: {e}") from e

    # Apply .armisignore suppression
    active, suppressed, suppression_summary = apply_suppressions(findings, config)

    # Apply inline armis:ignore suppression against the diff blob (matches the
    # finding's own line or the same file's preceding source line). line_map was
    # built above from the same diff_text the API scanned.
    active, inline_suppressed = apply_inline_suppressions_to_diff(active, diff_text, line_map)
    suppressed = _merge_inline_suppressions(suppression_summary, suppressed, inline_suppressed)

    # Warn on suppressed CRITICAL findings
    if suppressed:
        suppressed_critical = [f for f in suppressed if f.get("severity", "").upper() == "CRITICAL"]
        if suppressed_critical:
            msg = _format_critical_warning(suppressed_critical)
            logger.warning(msg)
            if ctx:
                await ctx.info(msg)

    report = format_findings(
        active,
        label,
        line_map=line_map,
        changed_files=changed_files,
        suppression_summary=suppression_summary,
        partial=truncated,
    )
    await asyncio.to_thread(
        _cache_scan,
        report,
        active,
        label,
        is_staged_scan=is_shipping_scan,
        scan_hash=scan_hash,
        suppressed=suppressed,
        suppression_summary=suppression_summary,
        repo_path=scan_repo,
        staged=staged,
        require_approval=require_approval,
    )

    if ctx:
        elapsed = time.monotonic() - t0
        await ctx.info(f"Scan complete: {len(active)} finding(s) in {elapsed:.1f}s")

    # A truncated diff was scanned only up to _MAX_CODE_CHARS, so it cannot
    # gate a commit — tell the user to split it. No scan-pass was
    # written above because is_shipping_scan was forced False on truncation.
    #
    # For a mid-merge truncated diff (require_approval) the message differs: the
    # diff is un-scannable but is mostly already-landed upstream code, so
    # splitting isn't the right move — the developer can't split a merge. The
    # in-band escape is an explicit human approve_findings.
    if truncated:
        if require_approval:
            warning = (
                f"WARNING: this is a MERGE/REBASE in progress and its diff exceeded "
                f"{_MAX_CODE_CHARS} chars, so only the first part was scanned. A merge "
                "diff is mostly already-landed upstream code, not newly authored work, "
                "so it cannot be split. No scan-pass was auto-written. If you (the human) "
                "have reviewed the conflict resolution and accept shipping the "
                "un-scannable upstream content, approve explicitly: call "
                "approve_findings(reason='<why>'). Do NOT approve on the agent's own "
                "initiative — wait for the user to say so."
            )
        elif not (ref or staged):
            warning = (
                f"WARNING: diff exceeded {_MAX_CODE_CHARS} chars and was truncated; "
                f"only the first part was scanned. {CLI_FALLBACK}"
            )
        else:
            warning = (
                f"WARNING: diff exceeded {_MAX_CODE_CHARS} chars and was truncated; "
                "only the first part was scanned. This scan CANNOT authorize a commit "
                "(no scan-pass written). Split your changes into smaller commits and "
                f"re-scan each. {CLI_FALLBACK}"
            )
        logger.warning(warning)
        if ctx:
            await ctx.info(warning)
        report = f"{warning}\n\n{report}"

    return report


@mcp.tool()
@_logged_tool
async def debug_config() -> str:
    """Show current configuration for debugging.

    Returns the current API URL, token status, and environment configuration.
    Use this to troubleshoot connection issues or verify configuration.
    """
    # Off the event loop: a stalled git call must not block the whole server.
    return await asyncio.to_thread(get_debug_config)


# ---------------------------------------------------------------------------
# Resource: last scan results (re-read without re-scanning)
# ---------------------------------------------------------------------------
# Single-session, non-persistent cache — intentional for single-user MCP process
_last_scan: dict = {
    "report": "",
    "findings": [],
    "suppressed": [],
    "suppression_summary": {},
    "filename": "",
    "timestamp": None,
    "is_staged_scan": False,
    # True only for a real staged-index scan (staged=True), as opposed to a
    # ref-based shipping scan. do_approve_findings uses this to decide whether
    # to guard against the staged index drifting since the scan.
    "staged": False,
    "scan_hash": "",
    "repo_path": "",
    # True when the scan is shipping-eligible but must NOT auto-write a
    # scan-pass — the only way through is an explicit human approve_findings.
    # Set for a mid-merge/rebase truncated diff (ticket.md): un-scannable but
    # mostly already-landed upstream code, so blunt refusal would paralyze the
    # developer. do_approve_findings honors this to allow zero-finding approval.
    "require_approval": False,
}


def _scan_pass_path(repo_path: str | None = None) -> str:
    """Return the path to the .scan-pass file for the given repo.

    ``repo_path`` is threaded down to ``resolve_scan_pass_path`` so the
    scan-pass lands in the scanned repo's git dir — not the server's launch
    CWD. See ``resolve_scan_pass_path`` for why this matters in worktrees.
    """
    return resolve_scan_pass_path(repo_path)


def do_approve_findings(reason: str) -> str:
    """Approve HIGH/CRITICAL scan findings and write .scan-pass.

    Returns a result message (success or ERROR).
    """
    if not _last_scan.get("is_staged_scan"):
        return (
            "ERROR: Last scan was not a shipping scan. "
            "Run scan_diff with staged=True or ref='...' first."
        )

    high_critical = [
        f
        for f in _last_scan.get("findings", [])
        if f.get("severity", "").upper() in ("CRITICAL", "HIGH")
    ]
    # Suppressed CRITICAL findings also require approval
    suppressed_critical = [
        f for f in _last_scan.get("suppressed", []) if f.get("severity", "").upper() == "CRITICAL"
    ]
    all_requiring_approval = high_critical + suppressed_critical
    # A mid-merge/rebase truncated scan (require_approval) is approvable even
    # with zero active findings: the un-scannable content is the reason for the
    # approval, not any specific finding. Only this flagged case bypasses the
    # "must have HIGH/CRITICAL" guard — normal scans still require findings to
    # approve, so approve_findings can't be used as a blanket bypass. (ticket.md)
    require_approval = _last_scan.get("require_approval", False)
    if not all_requiring_approval and not require_approval:
        return "ERROR: No HIGH/CRITICAL findings to approve. Run scan_diff first."

    if not reason.strip():
        return "ERROR: A reason is required for the audit trail."

    # Resolve against the same repo the last scan ran in, so the approval
    # scan-pass lands where the commit-gate hook will look for it (matters when
    # the server's CWD is a sibling of the worktree being committed).
    repo_path = _last_scan.get("repo_path") or None

    # Approve ONLY what was actually scanned (PPSC-913). Preferring
    # a fresh compute_staged_hash() would let a post-scan change to the staged
    # index slip through: approve_findings would write a pass for unscanned
    # content and the commit gate (comparing that same new hash) would allow it.
    # So bind to the recorded scan_hash, and for staged scans refuse if the
    # index drifted since the scan.
    scanned_hash = _last_scan.get("scan_hash", "")
    if _last_scan.get("staged"):
        # Staged scan: the commit gate matches a staged-diff hash, so the
        # currently-staged content MUST still equal what was scanned. If the
        # index changed since the scan, the approval is stale — re-scan.
        current_hash = compute_staged_hash(repo_path)
        if scanned_hash and current_hash and current_hash != scanned_hash:
            return (
                "ERROR: Staged changes differ from the last scan, so this "
                "approval would cover unscanned code. Re-run "
                "scan_diff(staged=True, repo_path=...) and approve again."
            )
        # Fall back to the live hash only when the scan recorded none (older
        # cache); never when it would mask a drift detected above.
        approval_hash = scanned_hash or current_hash
    else:
        # Ref-based scan: scan_hash is sha256(diff_text), NOT a staged-diff hash.
        # Writing it would NOT satisfy the staged commit gate (the hashes differ
        # by construction), so it only authorizes the push/PR file-presence path
        # — exactly the intended scope. Never substitute the live staged hash.
        approval_hash = scanned_hash
    if not approval_hash:
        return "ERROR: No changes found to approve. Run scan_diff first."

    scan_pass_path = _scan_pass_path(repo_path)
    cleanup_legacy_scan_pass(repo_path)  # remove any stale working-tree .scan-pass
    try:
        with open(scan_pass_path, "w") as f:
            f.write(approval_hash)
    except OSError as e:
        return f"ERROR: Could not write scan-pass: {e}"

    severities = [f.get("severity", "UNKNOWN") for f in all_requiring_approval]
    logger.warning(
        "approve_findings: reason=%r, findings=%d, severities=%s, staged_hash=%s",
        reason,
        len(all_requiring_approval),
        severities,
        approval_hash[:12],
    )

    if not all_requiring_approval and require_approval:
        # Mid-merge/rebase truncated diff with no active findings: the approval
        # is for the un-scannable upstream content itself, not any finding.
        return (
            f"Approved shipping the truncated merge/rebase diff (no HIGH/CRITICAL "
            f"findings in the scanned portion). Reason: {reason}. "
            f".scan-pass written. You may now retry the commit."
        )
    return (
        f"Approved {len(all_requiring_approval)} HIGH/CRITICAL findings. "
        f"Reason: {reason}. "
        f".scan-pass written. You may now retry the commit."
    )


@mcp.tool()
@_logged_tool
async def approve_findings(reason: str) -> str:
    """Approve HIGH/CRITICAL scan findings and allow commit to proceed.

    Call ONLY after: (1) scan_diff found HIGH/CRITICAL findings,
    (2) you presented them to the user, and (3) the user explicitly
    approved proceeding despite the findings.

    Args:
        reason: Why the findings are being approved (e.g., "false positives
                on deleted code", "user accepted risk for test file").
    """
    return await asyncio.to_thread(do_approve_findings, reason)


def _cache_scan(
    report: str,
    findings: list[dict],
    filename: str,
    is_staged_scan: bool = False,
    scan_hash: str = "",
    suppressed: list[dict] | None = None,
    suppression_summary: dict | None = None,
    repo_path: str | None = None,
    staged: bool = False,
    require_approval: bool = False,
):
    """Update the last scan cache and write .scan-pass if clean.

    Only writes .scan-pass for shipping scans (staged or ref-based).
    This prevents scan_code/scan_file from creating a pass for unscanned code.

    Args:
        scan_hash: Pre-computed hash for the .scan-pass file. For staged scans
            this is the staged diff hash; for ref scans it's a hash of the diff text.
            Falls back to compute_staged_hash() if empty.
        suppressed: Findings suppressed by .armisignore directives.
        suppression_summary: Stats about suppressions applied.
        repo_path: Repository the scan ran against. Threaded to the scan-pass
            resolver and hash fallback so both land in the scanned repo's git
            dir — critical when the server's CWD is a sibling of the worktree
            being committed (see resolve_scan_pass_path).
        staged: True only for a real staged-index scan (vs a ref scan). Cached
            so do_approve_findings can detect the index drifting after the scan.
        require_approval: True for a mid-merge/rebase truncated diff. The scan
            stays shipping-eligible (approve_findings live) but this function
            never auto-writes the scan-pass — an explicit human approval is the
            only way through. See ticket.md.
    """
    _last_scan.update(
        {
            "report": report,
            "findings": findings,
            "suppressed": suppressed or [],
            "suppression_summary": suppression_summary or {},
            "filename": filename,
            "timestamp": time.time(),
            "is_staged_scan": is_staged_scan,
            "staged": staged,
            "scan_hash": scan_hash,
            "repo_path": repo_path or "",
            "require_approval": require_approval,
        }
    )

    if not is_staged_scan:
        return

    # Write/remove the scan-pass for the PreToolUse hook. Rules live in
    # scan_gate (shared with git-hooks/scan-staged.py): a require_approval scan
    # never auto-passes; suppressed CRITICAL blocks, suppressed HIGH does not.
    # The resolvers are passed by name so they are looked up (and patchable) here.
    write_or_clear_scan_pass(
        findings,
        suppressed,
        scan_hash=scan_hash,
        repo_path=repo_path,
        require_approval=require_approval,
        pass_path=_scan_pass_path,
        cleanup_legacy=cleanup_legacy_scan_pass,
        hash_fn=compute_staged_hash,
    )


@mcp.resource("appsec://last-scan")
def last_scan_results() -> str:
    """Last scan results. Re-read without re-scanning."""
    if not _last_scan["timestamp"]:
        return "No scan has been performed yet."
    return json.dumps(_last_scan, indent=2, default=str)


# ---------------------------------------------------------------------------
# Prompt: security review template
# ---------------------------------------------------------------------------
@mcp.prompt()
def security_review(code: str, language: str = "auto") -> str:
    """Structured security review prompt."""
    return (
        f"Perform a thorough security review of this {language} code. "
        f"Use scan_code to identify vulnerabilities, then provide: "
        f"summary, risk assessment, fixes with code, and architectural concerns.\n\n"
        f"```\n{code}\n```"
    )


def _setup_proxy() -> str:
    """Apply the proxy settings and describe them for debug_config.

    A failure is logged and the server starts anyway, with the environment's
    proxy settings as they are.
    """
    try:
        try:
            target = api_host.current_target()
        except api_host.RegionConfigError:
            target = api_host.ApiTarget(api_host.PRIMARY_API_URL, api_host.SOURCE_DEFAULT)
        return configure_proxy(
            target.url,
            also_hosts=() if target.pinned else api_host.REGIONAL_API_URLS,
        ).describe()
    except Exception:
        logger.exception("Proxy setup failed; using the environment's proxy settings as they are")
        return "setup failed (see the log)"


def main() -> None:
    level = logging.DEBUG if os.environ.get("APPSEC_DEBUG") else logging.INFO
    log_file = setup_logging(_plugin_dir, level)
    install_exception_hooks()
    _runtime["log_file"] = log_file or "none"
    # The probes can take seconds on Windows; off the startup path so they never
    # delay the MCP initialize handshake.
    hook_probe = threading.Thread(target=_log_hook_python, name="hook-python-probe", daemon=True)
    hook_probe.start()

    # Before any httpx client exists: every call site builds its client per
    # request and reads the ssl module + env (trust_env) at that point.
    _runtime["ca_source"] = configure_ca_trust()
    _runtime["proxy"] = _setup_proxy()

    version = _plugin_version(os.environ.get("CLAUDE_PLUGIN_ROOT", _plugin_dir))
    lowlevel = getattr(mcp, "_mcp_server", None)
    if version != "unknown" and lowlevel is not None:
        # FastMCP has no version argument; without this, initialize reports
        # the MCP SDK's version as the server's. _mcp_server is private, so a
        # future SDK that renames it must not stop the server from starting.
        lowlevel.version = version
    logger.info(
        "Starting Armis AppSec MCP server %s (python %s at %s, %s)",
        version,
        platform.python_version(),
        sys.executable,
        platform.platform(),
    )
    api_host.log_startup()
    logger.info("CA source: %s", _runtime["ca_source"])
    logger.info("Proxy: %s (PAC/WPAD auto-config not supported)", _runtime["proxy"])
    logger.info("Log file: %s", _runtime["log_file"])
    for line in _credential_report():
        logger.info("%s", line)

    try:
        init_auth()
    except RuntimeError as e:
        logger.warning("Auth not configured: %s — scans will fail until credentials are set.", e)
    logger.info("Auth method: %s", get_auth_method())
    transport = os.environ.get("APPSEC_TRANSPORT", "stdio")
    # An exception escaping mcp.run() reaches the excepthook installed above.
    mcp.run(transport=transport)  # type: ignore[arg-type]
    # A short-lived session (a client health check) ends before the probe does;
    # wait briefly so its line still reaches the log.
    hook_probe.join(timeout=3)
    logger.info("MCP server stopped")


if __name__ == "__main__":
    main()
