"""Input over the size limit and cut replies never read as clean or earn a scan-pass."""

import asyncio
import importlib
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import server
from suppression import ArmisIgnoreConfig

# Other test files put a mock in place of FastMCP, whose tool() swallows the functions.
_fastmcp = sys.modules["mcp.server.fastmcp"]
if isinstance(_fastmcp, MagicMock):
    _fastmcp.FastMCP.return_value.tool.return_value = lambda f: f
    importlib.reload(server)

_EMPTY = "```json\n[]\n```"
_CUT = '```json\n[{"cwe": 89, "severity": "CRITICAL", "line": 1},\n{"severity": "HI'
_DIFF = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -0,0 +1,1 @@\n+x = 1\n"


def _scan_diff(raw, *, truncated=False, config=None, git_root=None, **kwargs):
    with (
        patch("server.run_git_diff", return_value=(_DIFF, truncated)),
        patch("server.find_git_root", return_value=git_root),
        patch("server.load_armisignore", return_value=config or ArmisIgnoreConfig()),
        patch("server.compute_staged_hash", return_value="hash123"),
        patch("server.call_appsec_api", return_value=raw),
    ):
        return asyncio.run(server.scan_diff(repo_path="/x", **kwargs))


class TestCutReply:
    @pytest.mark.parametrize("kwargs", [{"staged": True}, {"ref": "main"}, {}])
    def test_scan_diff(self, kwargs, isolated_server_scan_pass):
        with pytest.raises(server.ToolError, match="Scan incomplete"):
            _scan_diff(_CUT, **kwargs)
        assert not isolated_server_scan_pass.exists()

    def test_the_same_scan_with_a_complete_reply_writes_a_pass(self, isolated_server_scan_pass):
        assert "clean" in _scan_diff(_EMPTY, staged=True)
        assert isolated_server_scan_pass.exists()

    def test_scan_code(self):
        with patch("server.call_appsec_api", return_value=_CUT):
            with pytest.raises(server.ToolError, match="Scan incomplete"):
                asyncio.run(server.scan_code("x = 1"))

    def test_scan_files_reports_it_per_file(self, tmp_path):
        f = tmp_path / "a.py"
        f.write_text("x = 1\n")
        with patch("server.call_appsec_api", return_value=_CUT):
            report = asyncio.run(server.scan_files([str(f)]))
        assert "a.py: ERROR Scan incomplete" in report


class TestOversizedInput:
    def test_scan_code_is_refused_without_calling_the_api(self):
        with patch("server.call_appsec_api", side_effect=AssertionError("API called")):
            with pytest.raises(server.ToolError, match="too large to scan.*armis-cli scan repo"):
                asyncio.run(server.scan_code("x" * (server._MAX_CODE_CHARS + 1)))

    @pytest.mark.parametrize("kwargs", [{"staged": True}, {"ref": "main"}, {}])
    def test_scan_diff_is_partial(self, kwargs, isolated_server_scan_pass):
        with patch("scan_gate.merge_or_rebase_in_progress", return_value=False):
            report = _scan_diff(_EMPTY, truncated=True, **kwargs)
        assert "WARNING" in report and "PARTIAL SCAN" in report
        assert "armis-cli scan repo" in report
        assert "clean" not in report
        assert not isolated_server_scan_pass.exists()

    def test_scan_diff_with_the_scanned_part_excluded(self, isolated_server_scan_pass):
        config = ArmisIgnoreConfig(file_patterns=["app.py"])
        with (
            patch("scan_gate.merge_or_rebase_in_progress", return_value=False),
            patch("server.filter_diff_excluded_paths", return_value=""),
        ):
            report = _scan_diff(_EMPTY, truncated=True, config=config, git_root="/x", staged=True)
        assert "PARTIAL SCAN" in report and "NOT scanned" in report
        assert not isolated_server_scan_pass.exists()
