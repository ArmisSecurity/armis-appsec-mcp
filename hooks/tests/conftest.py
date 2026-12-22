"""Shared fixtures for pre_commit_scan.py hook tests."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# Path to the hook script (system under test)
HOOK_PATH = os.path.join(os.path.dirname(__file__), "..", "pre_commit_scan.py")

# Add hooks dir to sys.path so unit tests can import pre_commit_scan directly
_hooks_dir = os.path.join(os.path.dirname(__file__), "..")
if _hooks_dir not in sys.path:
    sys.path.insert(0, _hooks_dir)

# Add tests dir to sys.path so test modules can import transcript_builder
_tests_dir = os.path.dirname(__file__)
if _tests_dir not in sys.path:
    sys.path.insert(0, _tests_dir)


def git_bash():
    """Git for Windows' bash; a bare `bash` on Windows may be WSL's or absent from PATH."""
    found = shutil.which("bash")
    if sys.platform == "win32":
        git = shutil.which("git")
        candidate = Path(git).parent.parent / "bin" / "bash.exe" if git else None
        if candidate and candidate.is_file():
            return str(candidate)
    return found


# A directory guaranteed to exist for the whole session — the repo root that
# holds this conftest. Used to restore CWD after tests that chdir into a
# temp/worktree dir which is then deleted while still current.
_STABLE_CWD = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _repair_dangling_cwd():
    """If the process CWD no longer exists, restore one that does."""
    try:
        os.getcwd()
    except (FileNotFoundError, OSError):
        os.chdir(_STABLE_CWD)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_report_teststatus(report, config):
    """Repair a dangling CWD around status reporting.

    Many tests chdir into a tmp_path/worktree and let it be torn down while it
    is still the process CWD (e.g. a `finally` that runs `git worktree remove`,
    or a `TemporaryDirectory` that exits — monkeypatch.chdir only restores CWD at
    fixture teardown, which is too late). The subsequent os.getcwd() then raises
    FileNotFoundError.

    Plain CLI pytest never calls getcwd() at this point, so the suite passes from
    the terminal. But the VSCode pytest plugin implements pytest_report_teststatus
    as a *hookwrapper* whose teardown (post-yield) calls pathlib.Path.cwd(); with a
    dangling CWD that raises inside pluggy and crashes the whole run with an
    INTERNALERROR, so every later test shows up skipped/grey.

    A plain tryfirst hook is not enough — a hookwrapper's teardown runs *after* all
    plain hooks, so the crash happens before we could react. We must be a wrapper
    too, and (tryfirst) the OUTERMOST one, so we repair the CWD before yielding to
    the inner wrappers and again after they return — bracketing the plugin's
    Path.cwd() call on both sides.
    """
    _repair_dangling_cwd()
    try:
        return (yield)
    finally:
        _repair_dangling_cwd()


@pytest.fixture(autouse=True)
def _fresh_request_pacer():
    """Scans in one test must not count towards the next test's rate limit."""
    import scanner_core

    scanner_core._PACER.reset()


@pytest.fixture
def isolated_server_scan_pass(tmp_path, monkeypatch):
    """Redirect server.py's scan-pass writes into tmp_path for in-process tests.

    In-process tests call server._cache_scan()/do_approve_findings() directly.
    The scan-pass path is now resolved by git from CWD (CLAUDE_PLUGIN_ROOT is no
    longer consulted), so without this fixture those writes would land in the
    real repo running the test suite. Patch the path helper to a temp file and
    neutralize the legacy-cleanup (it would `git rev-parse` the real CWD).

    Yields the redirected scan-pass Path so tests can assert on it.
    """
    import server

    sp = tmp_path / "armis-scan-pass"
    # Absorb the optional repo_path arg the production code now threads through.
    monkeypatch.setattr(server, "_scan_pass_path", lambda *a, **k: str(sp))
    monkeypatch.setattr(server, "cleanup_legacy_scan_pass", lambda *a, **k: None)
    return sp


def scan_pass_path(repo_dir):
    """Return the Path where the scan-pass lives for a repo at ``repo_dir``.

    Asks git for the absolute git dir (worktree-correct, symlink-resolved) and
    joins ``armis-scan-pass`` — i.e. exactly what hash_utils.resolve_scan_pass_path
    computes when run with cwd inside ``repo_dir``. Use this in tests instead of
    hardcoding ``repo_dir / ".scan-pass"``.
    """
    git_dir = subprocess.run(
        ["git", "rev-parse", "--absolute-git-dir"],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return Path(git_dir) / "armis-scan-pass"


@pytest.fixture(autouse=True)
def _ensure_tmp_is_git_repo(tmp_path, request):
    """Ensure tmp_path is a real git repo so resolve_scan_pass_path() works.

    resolve_scan_pass_path() now locates the scan-pass via
    `git rev-parse --absolute-git-dir`, which requires a *real* repo — a bare
    `mkdir .git` no longer suffices (git returns "not a git repository").

    Skipped for tests that manage their own .git setup (marked with no_auto_git).
    """
    if "no_auto_git" in request.keywords:
        return
    git_dir = tmp_path / ".git"
    if not git_dir.exists():
        subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True, check=True)


@pytest.fixture
def hook_module():
    """Import pre_commit_scan module for direct function calls in unit tests.

    Never call main() directly — it calls sys.exit(). Use run_hook() for that.
    """
    import pre_commit_scan

    return pre_commit_scan


@pytest.fixture
def run_hook(tmp_path):
    """Run pre_commit_scan.py as a subprocess with PreToolUse input format.

    The hook subprocess runs with cwd=tmp_path so that _compute_staged_hash()
    can find the git repo created by test helpers like _init_git_repo().

    Initializes a bare git repo in tmp_path so that CLAUDE_PLUGIN_ROOT passes
    CWE-73 validation (must be within a git repo) and doesn't fall back to the
    real plugin root which may have a .scan-pass from development usage.

    Returns:
        Tuple of (stdout_str, stderr_str, returncode).
    """
    # Ensure tmp_path is a git repo so _plugin_root() CWE-73 validation passes
    subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True, check=True)

    def _run(command="", tool_name="Bash", env_override=None):
        hook_input = {"tool_name": tool_name, "tool_input": {"command": command}}

        env = os.environ.copy()
        # Use tmp_path for .scan-pass so tests don't interfere
        env["CLAUDE_PLUGIN_ROOT"] = str(tmp_path)
        if env_override:
            env.update(env_override)

        result = subprocess.run(
            [sys.executable, HOOK_PATH],
            input=json.dumps(hook_input),
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
            cwd=str(tmp_path),
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode

    return _run


@pytest.fixture
def run_hook_raw(tmp_path):
    """Run pre_commit_scan.py as a subprocess with raw string stdin.

    Use this for error-handling tests where the input is not valid JSON.
    Returns the CompletedProcess for full inspection.
    """
    subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True, check=True)

    def _run(raw_stdin=""):
        env = os.environ.copy()
        env["CLAUDE_PLUGIN_ROOT"] = str(tmp_path)

        result = subprocess.run(
            [sys.executable, HOOK_PATH],
            input=raw_stdin,
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
            cwd=str(tmp_path),
        )
        return result

    return _run


_PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


@pytest.fixture(autouse=True)
def _isolated_api_host(monkeypatch):
    """Start every test with no host configuration and nothing discovered.

    The developer's shell may set these, and a token region recorded by one test
    would otherwise route the next test's scans.
    """
    for var in ("APPSEC_API_URL", "APPSEC_ENV", "ARMIS_REGION"):
        monkeypatch.delenv(var, raising=False)
    if _PLUGIN_DIR not in sys.path:
        sys.path.insert(0, _PLUGIN_DIR)
    import api_host

    api_host.reset()
    yield
    api_host.reset()


@pytest.fixture(autouse=True)
def _no_network_env(monkeypatch, tmp_path_factory):
    """Keep the developer's ~/.armis/network.env out of every test."""
    if _PLUGIN_DIR not in sys.path:
        sys.path.insert(0, _PLUGIN_DIR)
    import net_config

    missing = str(tmp_path_factory.getbasetemp() / "no-network.env")
    monkeypatch.setattr(net_config, "default_network_env_path", lambda: missing)
    monkeypatch.setattr(net_config, "_network_env", None)


@pytest.fixture(autouse=True)
def _no_self_scan(monkeypatch):
    """Gate tests check the deny path; scanning in the hook is tested on its own."""
    monkeypatch.setenv("APPSEC_HOOK_SELF_SCAN", "0")
