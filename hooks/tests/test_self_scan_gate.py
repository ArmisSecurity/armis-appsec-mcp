"""The gate scans the staged changes itself when there is no scan pass."""

import json
import os
import subprocess
import sys

import hook_core
import pytest
from conftest import scan_pass_path
from test_scan_staged import _init_git_repo, _run_scan_staged

_COMMIT = "git commit -m 'add file'"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    staged_hash = _init_git_repo(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("APPSEC_HOOK_SELF_SCAN", raising=False)
    monkeypatch.delenv("APPSEC_HOOK_STRICT", raising=False)
    return tmp_path, staged_hash


def _fake_scan(monkeypatch, result, detail="", write_pass=None):
    calls = []

    def fake(work_dir):
        calls.append(work_dir)
        if write_pass:
            scan_pass_path(work_dir).write_text(write_pass)
        return result, detail

    monkeypatch.setattr(hook_core, "_scan_staged", fake)
    return calls


def test_findings_deny_with_the_findings(repo, monkeypatch):
    _fake_scan(monkeypatch, "findings", "[1] HIGH CWE-89 (SQL Injection) L6")
    result = hook_core.check_gate(_COMMIT)
    assert result.decision == "deny"
    assert "HIGH CWE-89" in result.system_message
    assert "scan_diff(staged=True" in result.system_message


def test_clean_scan_that_writes_the_pass_allows(repo, monkeypatch):
    path, staged_hash = repo
    _fake_scan(monkeypatch, "clean", write_pass=staged_hash)
    assert hook_core.check_gate(_COMMIT) == hook_core.GateResult("allow", "")


def test_clean_scan_without_a_matching_pass_denies(repo, monkeypatch):
    _fake_scan(monkeypatch, "clean", write_pass="not-the-staged-hash")
    assert hook_core.check_gate(_COMMIT).decision == "deny"


def test_scan_that_cannot_run_allows_with_a_warning(repo, monkeypatch):
    _fake_scan(monkeypatch, "unavailable", "sign-in to Armis failed: timeout")
    result = hook_core.check_gate(_COMMIT)
    assert result.decision == "warn"
    assert "sign-in to Armis failed: timeout" in result.system_message
    assert "APPSEC_HOOK_STRICT=1" in result.system_message


def test_scan_that_cannot_run_denies_when_strict(repo, monkeypatch):
    monkeypatch.setenv("APPSEC_HOOK_STRICT", "1")
    _fake_scan(monkeypatch, "unavailable", "the scan failed: connection refused")
    result = hook_core.check_gate(_COMMIT)
    assert result.decision == "deny"
    assert "connection refused" in result.system_message


@pytest.mark.parametrize("result", ["truncated", "nothing", "something-new"])
def test_other_results_leave_it_to_scan_diff(repo, monkeypatch, result):
    _fake_scan(monkeypatch, result)
    gate = hook_core.check_gate(_COMMIT)
    assert gate.decision == "deny"
    assert gate.system_message.startswith("Security scan required")


def test_a_matching_pass_skips_the_scan(repo, monkeypatch):
    path, staged_hash = repo
    scan_pass_path(path).write_text(staged_hash)
    calls = _fake_scan(monkeypatch, "findings", "x")
    assert hook_core.check_gate(_COMMIT).decision == "allow"
    assert calls == []


def test_self_scan_off_denies_without_scanning(repo, monkeypatch):
    monkeypatch.setenv("APPSEC_HOOK_SELF_SCAN", "0")
    calls = _fake_scan(monkeypatch, "clean")
    assert hook_core.check_gate(_COMMIT).decision == "deny"
    assert calls == []


def test_index_changing_commit_is_denied_before_any_scan(repo, monkeypatch):
    calls = _fake_scan(monkeypatch, "unavailable", "offline")
    assert hook_core.check_gate("git add -A && git commit -m x").decision == "deny"
    assert calls == []


def test_push_is_not_scanned(repo, monkeypatch):
    calls = _fake_scan(monkeypatch, "unavailable", "offline")
    assert hook_core.check_gate("git push").decision == "deny"
    assert calls == []


def test_missing_plugin_python_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(hook_core, "_plugin_root_dir", str(tmp_path))
    result, detail = hook_core._scan_staged(str(tmp_path))
    assert result == "unavailable"
    assert "Python environment is missing" in detail


def _fake_plugin(tmp_path, monkeypatch, script_body):
    root = tmp_path / "plugin"
    (root / "git-hooks").mkdir(parents=True)
    (root / "git-hooks" / "scan-staged.py").write_text(script_body)
    py = root / ".venv" / "bin" / "python"
    py.parent.mkdir(parents=True)
    os.symlink(sys.executable, py)
    monkeypatch.setattr(hook_core, "_plugin_root_dir", str(root))


@pytest.mark.skipif(sys.platform == "win32", reason="symlinked POSIX venv layout")
def test_scanner_crash_is_unavailable(tmp_path, monkeypatch):
    _fake_plugin(tmp_path, monkeypatch, "import no_such_module\n")
    result, detail = hook_core._scan_staged(str(tmp_path))
    assert (result, detail) == ("unavailable", "the scanner gave no result (exit 1)")


@pytest.mark.skipif(sys.platform == "win32", reason="symlinked POSIX venv layout")
def test_scanner_report_is_read_from_the_last_line(tmp_path, monkeypatch):
    body = (
        "import json, os\n"
        "print('noise')\n"
        "print(json.dumps({'result': 'findings', 'detail': os.getcwd()}))\n"
    )
    _fake_plugin(tmp_path, monkeypatch, body)
    work = tmp_path / "work"
    work.mkdir()
    result, detail = hook_core._scan_staged(str(work))
    assert result == "findings"
    assert os.path.realpath(detail) == os.path.realpath(work)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinked POSIX venv layout")
def test_slow_scanner_is_unavailable(tmp_path, monkeypatch):
    _fake_plugin(tmp_path, monkeypatch, "import time\ntime.sleep(5)\n")
    monkeypatch.setattr(hook_core, "_SELF_SCAN_TIMEOUT_SECONDS", 1)
    result, detail = hook_core._scan_staged(str(tmp_path))
    assert result == "unavailable"
    assert "longer than 1s" in detail


def _report(stdout):
    return json.loads(stdout.strip().splitlines()[-1])


class TestScanStagedJson:
    """scan-staged.py --json reports one result line for the gate."""

    def _run(self, tmp_path, **kwargs):
        stdout, _stderr, code = _run_scan_staged(tmp_path, argv=["--json"], **kwargs)
        return _report(stdout), code

    def test_clean(self, tmp_path):
        _init_git_repo(tmp_path)
        report, code = self._run(tmp_path)
        assert (report["result"], code) == ("clean", 0)

    def test_findings(self, tmp_path):
        _init_git_repo(tmp_path)
        finding = {
            "severity": "HIGH",
            "cwe": "CWE-89",
            "title": "SQL Injection",
            "line": 1,
            "description": "query built from input",
        }
        report, code = self._run(tmp_path, mock_response=f"```json\n[{json.dumps(finding)}]\n```")
        assert (report["result"], code) == ("findings", 1)
        assert "CWE-89" in report["detail"]

    def test_sign_in_failure(self, tmp_path):
        _init_git_repo(tmp_path)
        report, code = self._run(tmp_path, mock_auth_error="Authentication failed: timeout")
        assert (report["result"], code) == ("unavailable", 0)
        assert "Authentication failed: timeout" in report["detail"]

    def test_nothing_staged(self, tmp_path):
        subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True, check=True)
        report, code = self._run(tmp_path)
        assert (report["result"], code) == ("nothing", 0)


def test_claude_hook_shows_the_warning(monkeypatch, capsys):
    import pre_commit_scan

    monkeypatch.setattr(
        pre_commit_scan, "check_gate", lambda cmd: hook_core.GateResult("warn", "Armis: offline")
    )
    stdin = _Stdin(json.dumps({"tool_input": {"command": _COMMIT}}))
    monkeypatch.setattr(sys, "stdin", stdin)
    with pytest.raises(SystemExit) as exit_info:
        pre_commit_scan.main()
    assert exit_info.value.code == 0
    assert json.loads(capsys.readouterr().out) == {"systemMessage": "Armis: offline"}


class _Stdin:
    def __init__(self, text):
        self.buffer = self
        self._data = text.encode()

    def read(self, _limit):
        return self._data
