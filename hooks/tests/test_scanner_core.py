"""Tests for scanner_core.py — parse_findings, format_findings, URL validation, API call."""

import os
import sys
import time
from unittest.mock import MagicMock, patch

import httpx
import pytest

# Add plugin dir to path so we can import scanner_core
_plugin_dir = os.path.join(os.path.dirname(__file__), "..", "..")
if _plugin_dir not in sys.path:
    sys.path.insert(0, _plugin_dir)

from scanner_core import (
    IncompleteReplyError,
    build_diff_line_map,
    changed_lines_for_file,
    format_findings,
    parse_findings,
)


# ---------------------------------------------------------------------------
# parse_findings
# ---------------------------------------------------------------------------
class TestParseFindings:
    def test_valid_json_block(self):
        raw = (
            '```json\n[{"cwe": 89, "severity": "HIGH",'
            ' "line": 10, "explanation": "SQL injection"}]\n```'
        )
        result = parse_findings(raw)
        assert len(result) == 1
        assert result[0]["cwe"] == 89
        assert result[0]["severity"] == "HIGH"

    def test_multiple_findings(self):
        raw = (
            '```json\n[{"cwe": 89, "severity": "HIGH", "line": 10, "explanation": "SQLi"},'
            ' {"cwe": 79, "severity": "MEDIUM", "line": 20, "explanation": "XSS"}]\n```'
        )
        result = parse_findings(raw)
        assert len(result) == 2

    def test_no_json_block(self):
        with pytest.raises(IncompleteReplyError, match="NOT fully scanned"):
            parse_findings("No vulnerabilities found in this code.")

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "```json\n",
            "```json\n[",
            '```json\n[{"cwe": 89, "severity": "CRITICAL", "line": 3},\n{"severity": "HI',
            '```json\n[{"cwe": 89, "severity": "CRITICAL", "line": 3}',
            "```json\n{broken json\n```",
            '```json\n{"cwe": 89}\n```',
        ],
    )
    def test_cut_or_malformed_reply_is_not_clean(self, raw):
        with pytest.raises(IncompleteReplyError):
            parse_findings(raw)

    def test_backticks_inside_an_explanation(self):
        raw = '```json\n[{"cwe": 89, "line": 1, "explanation": "use ```sh``` here"}]\n```'
        assert [f["cwe"] for f in parse_findings(raw)] == [89]

    def test_complete_array_without_a_fence(self):
        assert parse_findings("[]") == []

    def test_empty_findings_list(self):
        raw = "```json\n[]\n```"
        result = parse_findings(raw)
        assert result == []

    def test_filters_cwe_zero(self):
        raw = (
            '```json\n[{"cwe": 0, "severity": "INFO", "line": 1, "explanation": "no issue"},'
            ' {"cwe": 89, "severity": "HIGH", "line": 5, "explanation": "real"}]\n```'
        )
        result = parse_findings(raw)
        assert len(result) == 1
        assert result[0]["cwe"] == 89

    def test_filters_cwe_none(self):
        raw = (
            '```json\n[{"cwe": null, "severity": "INFO", "line": 1, "explanation": "no cwe"}]\n```'
        )
        result = parse_findings(raw)
        assert result == []

    def test_surrounding_text(self):
        raw = (
            'Here is the analysis:\n\n```json\n[{"cwe": 79, "severity": "HIGH",'
            ' "line": 3, "explanation": "XSS"}]\n```\n\nPlease fix these issues.'
        )
        result = parse_findings(raw)
        assert len(result) == 1
        assert result[0]["cwe"] == 79


# ---------------------------------------------------------------------------
# format_findings
# ---------------------------------------------------------------------------
class TestFormatFindings:
    def test_no_findings(self):
        result = format_findings([], "app.py")
        assert result == "SCAN app.py: clean, no findings."

    def test_partial_scan_never_reads_as_clean(self):
        result = format_findings([], "app.py", partial=True)
        assert "PARTIAL SCAN" in result
        assert "clean" not in result

    def test_single_finding(self):
        findings = [{"cwe": 89, "severity": "HIGH", "line": 10, "explanation": "SQL injection"}]
        result = format_findings(findings, "app.py")
        assert "SCAN app.py: 1 finding(s)" in result
        assert "HIGH CWE-89 L10: SQL injection" in result

    def test_severity_sorting(self):
        findings = [
            {"cwe": 79, "severity": "LOW", "line": 20, "explanation": "minor"},
            {"cwe": 89, "severity": "CRITICAL", "line": 10, "explanation": "critical"},
            {"cwe": 22, "severity": "HIGH", "line": 15, "explanation": "important"},
        ]
        result = format_findings(findings, "app.py")
        lines = result.split("\n")
        # CRITICAL should come before HIGH, which comes before LOW
        assert "CRITICAL" in lines[1]
        assert "HIGH" in lines[2]
        assert "LOW" in lines[3]

    def test_has_secret_flag(self):
        findings = [
            {
                "cwe": 798,
                "severity": "CRITICAL",
                "line": 5,
                "explanation": "hardcoded secret",
                "has_secret": True,
            }
        ]
        result = format_findings(findings, "secrets.py")
        assert "[SECRET]" in result

    def test_tainted_references(self):
        findings = [
            {
                "cwe": 89,
                "severity": "HIGH",
                "line": 10,
                "explanation": "SQLi",
                "tainted_function_references": ["get_user_input", "build_query"],
            }
        ]
        result = format_findings(findings, "db.py")
        assert "tainted: get_user_input, build_query" in result

    def test_no_tainted_references(self):
        findings = [
            {
                "cwe": 89,
                "severity": "HIGH",
                "line": 10,
                "explanation": "SQLi",
                "tainted_function_references": [],
            }
        ]
        result = format_findings(findings, "db.py")
        assert "tainted" not in result

    def test_missing_fields_use_defaults(self):
        findings = [{"cwe": 89}]
        result = format_findings(findings, "app.py")
        assert "UNKNOWN CWE-89 L?" in result

    def test_finding_with_file_path(self):
        findings = [{"cwe": 89, "severity": "HIGH", "line": 10, "explanation": "SQL injection"}]
        result = format_findings(findings, "app.py", file_path="/src/app.py")
        assert "/src/app.py:10" in result
        assert "L10" not in result

    def test_finding_with_line_map(self):
        findings = [{"cwe": 89, "severity": "HIGH", "line": 5, "explanation": "SQL injection"}]
        line_map = {5: ("src/db.py", 42)}
        result = format_findings(findings, "staged changes", line_map=line_map)
        assert "src/db.py:42" in result
        assert "L5" not in result

    def test_finding_line_map_miss(self):
        findings = [{"cwe": 89, "severity": "HIGH", "line": 99, "explanation": "SQL injection"}]
        line_map = {5: ("src/db.py", 42)}
        result = format_findings(findings, "staged changes", line_map=line_map)
        assert "L99" in result

    def test_line_map_takes_precedence_over_file_path(self):
        findings = [{"cwe": 89, "severity": "HIGH", "line": 5, "explanation": "SQL injection"}]
        line_map = {5: ("src/db.py", 42)}
        result = format_findings(
            findings, "staged changes", file_path="/other.py", line_map=line_map
        )
        assert "src/db.py:42" in result
        assert "/other.py" not in result

    def test_source_line_fallback_when_blob_miss(self):
        """LLM returns source-relative line numbers, not blob positions."""
        findings = [{"cwe": 770, "severity": "HIGH", "line": 42, "explanation": "unbounded"}]
        # blob key 99 maps to src/db.py:42 — finding line 42 is NOT a blob key,
        # but 42 IS a known source line, so fallback should resolve it.
        line_map = {99: ("src/db.py", 42)}
        result = format_findings(findings, "unstaged changes", line_map=line_map)
        assert "src/db.py:42" in result
        assert "L42" not in result

    def test_source_line_fallback_ambiguous(self):
        """If the same source line appears in multiple files, fall back to L{num}."""
        findings = [{"cwe": 770, "severity": "HIGH", "line": 10, "explanation": "unbounded"}]
        line_map = {50: ("a.py", 10), 80: ("b.py", 10)}
        result = format_findings(findings, "unstaged changes", line_map=line_map)
        assert "L10" in result

    def test_string_line_number_coercion(self):
        """Line numbers that come back as strings should still match line_map."""
        findings = [{"cwe": 89, "severity": "HIGH", "line": "5", "explanation": "SQLi"}]
        line_map = {5: ("src/db.py", 42)}
        result = format_findings(findings, "staged changes", line_map=line_map)
        assert "src/db.py:42" in result

    def test_cwe_name_included(self):
        findings = [
            {
                "cwe": 89,
                "cwe_name": "SQL Injection",
                "severity": "HIGH",
                "line": 10,
                "explanation": "SQLi",
            }
        ]
        result = format_findings(findings, "app.py")
        assert "(SQL Injection)" in result

    def test_cwe_name_empty_omitted(self):
        findings = [
            {
                "cwe": 89,
                "cwe_name": "",
                "severity": "HIGH",
                "line": 10,
                "explanation": "SQLi",
            }
        ]
        result = format_findings(findings, "app.py")
        assert "()" not in result
        assert "CWE-89 L10" in result

    def test_header_with_changed_files(self):
        result = format_findings([], "staged changes", changed_files=["a.py", "b.py"])
        assert "(2 file(s))" in result

    def test_header_with_findings_and_changed_files(self):
        findings = [{"cwe": 89, "severity": "HIGH", "line": 10, "explanation": "SQLi"}]
        result = format_findings(findings, "staged changes", changed_files=["a.py", "b.py"])
        assert "SCAN staged changes (2 file(s)): 1 finding(s)" in result


# ---------------------------------------------------------------------------
# build_diff_line_map
# ---------------------------------------------------------------------------
class TestBuildDiffLineMap:
    def test_simple_single_file(self):
        diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,3 +1,4 @@\n"
            " line1\n"
            "+added\n"
            " line3\n"
            " line4\n"
        )
        line_map, changed_files = build_diff_line_map(diff)
        assert changed_files == ["app.py"]
        # Line 5 in blob = " line1" → app.py:1
        assert line_map[5] == ("app.py", 1)
        # Line 6 in blob = "+added" → app.py:2
        assert line_map[6] == ("app.py", 2)
        # Line 7 in blob = " line3" → app.py:3
        assert line_map[7] == ("app.py", 3)

    def test_multi_file(self):
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -1,2 +1,3 @@\n"
            " existing\n"
            "+new_in_a\n"
            " end\n"
            "diff --git a/b.py b/b.py\n"
            "--- a/b.py\n"
            "+++ b/b.py\n"
            "@@ -10,2 +10,3 @@\n"
            " ctx\n"
            "+new_in_b\n"
            " end\n"
        )
        line_map, changed_files = build_diff_line_map(diff)
        assert changed_files == ["a.py", "b.py"]
        # "+new_in_a" is blob line 6 → a.py:2
        assert line_map[6] == ("a.py", 2)
        # " ctx" is blob line 12 → b.py:10, "+new_in_b" is blob line 13 → b.py:11
        assert line_map[12] == ("b.py", 10)
        assert line_map[13] == ("b.py", 11)

    def test_removed_lines_not_mapped(self):
        diff = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n"
            "+++ b/x.py\n"
            "@@ -1,3 +1,2 @@\n"
            " keep\n"
            "-removed\n"
            " also_keep\n"
        )
        line_map, _ = build_diff_line_map(diff)
        # "-removed" is blob line 6 — should NOT be in map
        assert 6 not in line_map
        # " keep" is blob line 5 → x.py:1
        assert line_map[5] == ("x.py", 1)
        # " also_keep" is blob line 7 → x.py:2 (not 3, because removed line doesn't count)
        assert line_map[7] == ("x.py", 2)

    def test_multiple_hunks(self):
        diff = (
            "diff --git a/f.py b/f.py\n"
            "--- a/f.py\n"
            "+++ b/f.py\n"
            "@@ -1,2 +1,3 @@\n"
            " first\n"
            "+added1\n"
            " second\n"
            "@@ -50,2 +51,3 @@\n"
            " fifty\n"
            "+added2\n"
            " fiftyone\n"
        )
        line_map, changed_files = build_diff_line_map(diff)
        assert changed_files == ["f.py"]
        # "+added1" blob line 6 → f.py:2
        assert line_map[6] == ("f.py", 2)
        # After second hunk header, " fifty" blob line 9 → f.py:51
        assert line_map[9] == ("f.py", 51)
        # "+added2" blob line 10 → f.py:52
        assert line_map[10] == ("f.py", 52)

    def test_empty_diff(self):
        line_map, changed_files = build_diff_line_map("")
        assert line_map == {}
        assert changed_files == []

    def test_changed_files_ordering(self):
        diff = (
            "diff --git a/z.py b/z.py\n"
            "+++ b/z.py\n"
            "@@ -1 +1,2 @@\n"
            "+a\n"
            "diff --git a/a.py b/a.py\n"
            "+++ b/a.py\n"
            "@@ -1 +1,2 @@\n"
            "+b\n"
        )
        _, changed_files = build_diff_line_map(diff)
        assert changed_files == ["z.py", "a.py"]  # order of appearance, not sorted


# ---------------------------------------------------------------------------
# changed_lines_for_file
# ---------------------------------------------------------------------------
class TestChangedLinesForFile:
    def test_added_and_context_lines(self):
        diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,3 +1,4 @@\n"
            " line1\n"
            "+added\n"
            " line3\n"
            " line4\n"
        )
        # All four lines (context + added) are in scope: 1, 2, 3, 4
        assert changed_lines_for_file(diff, "app.py") == {1, 2, 3, 4}

    def test_only_deletions(self):
        diff = (
            "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,1 @@\n kept\n-removed\n"
        )
        # File is in the diff; the deleted line doesn't count, but the context
        # line ("kept") at source line 1 is still in scope.
        assert changed_lines_for_file(diff, "x.py") == {1}

    def test_file_not_in_diff_returns_none(self):
        diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1,2 @@\n+x\n"
        assert changed_lines_for_file(diff, "b.py") is None

    def test_multi_file_only_requested_returned(self):
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -1,2 +1,3 @@\n"
            " ctxA\n"
            "+addedA\n"
            " endA\n"
            "diff --git a/b.py b/b.py\n"
            "--- a/b.py\n"
            "+++ b/b.py\n"
            "@@ -10,2 +10,3 @@\n"
            " ctxB\n"
            "+addedB\n"
            " endB\n"
        )
        assert changed_lines_for_file(diff, "a.py") == {1, 2, 3}
        assert changed_lines_for_file(diff, "b.py") == {10, 11, 12}

    def test_empty_diff_returns_none(self):
        assert changed_lines_for_file("", "anything.py") is None


# ---------------------------------------------------------------------------
# format_findings: out_of_scope_count
# ---------------------------------------------------------------------------
class TestFormatFindingsOutOfScope:
    def test_zero_out_of_scope_no_suffix(self):
        result = format_findings([], "app.py", out_of_scope_count=0)
        assert result == "SCAN app.py: clean, no findings."

    def test_no_findings_with_out_of_scope(self):
        result = format_findings([], "app.py", out_of_scope_count=3)
        assert "SCAN app.py: 0 finding(s)" in result
        assert "(3 outside diff scope)" in result

    def test_findings_with_out_of_scope_in_header(self):
        findings = [{"severity": "HIGH", "cwe": 89, "line": 5, "explanation": "x"}]
        result = format_findings(findings, "app.py", out_of_scope_count=2)
        # Header should show count of in-scope findings AND the out-of-scope tail
        assert "1 finding(s)" in result.splitlines()[0]
        assert "(2 outside diff scope)" in result.splitlines()[0]

    def test_out_of_scope_with_suppression(self):
        findings = [{"severity": "HIGH", "cwe": 89, "line": 5, "explanation": "x"}]
        result = format_findings(
            findings,
            "app.py",
            suppression_summary={"suppressed": 1, "by_directive": {"cwe:89": 1}, "by_inline": 0},
            out_of_scope_count=4,
        )
        # Both the (active, suppressed) clause and the out-of-scope clause should appear
        assert "1 active, 1 suppressed" in result
        assert "(4 outside diff scope)" in result.splitlines()[0]


# ---------------------------------------------------------------------------
# URL validation (call_appsec_api checks)
# ---------------------------------------------------------------------------
class TestURLValidation:
    def test_http_non_localhost_raises(self, monkeypatch):
        """Non-HTTPS, non-localhost URL raises RuntimeError."""
        import scanner_core

        monkeypatch.setenv("APPSEC_API_URL", "http://evil.com/api/v1")
        with patch("scanner_core.get_auth_header", return_value="Bearer fake"):
            with pytest.raises(RuntimeError, match="HTTPS"):
                scanner_core.call_appsec_api("code")

    def test_http_localhost_allowed(self, monkeypatch):
        """HTTP with localhost hostname does not raise the HTTPS validation error."""
        import scanner_core

        monkeypatch.setenv("APPSEC_API_URL", "http://localhost:8001/api/v1")
        with (
            patch("scanner_core.get_auth_header", return_value="Bearer fake"),
            patch("scanner_core.httpx.post", side_effect=httpx.ConnectError("refused")),
        ):
            with pytest.raises(Exception) as exc_info:
                scanner_core.call_appsec_api("code")
            assert "HTTPS" not in str(exc_info.value)

    def test_http_evil_localhost_rejected(self, monkeypatch):
        """S-4: http://evil-localhost.com is NOT treated as localhost."""
        import scanner_core

        monkeypatch.setenv("APPSEC_API_URL", "http://evil-localhost.com/api/v1")
        with patch("scanner_core.get_auth_header", return_value="Bearer fake"):
            with pytest.raises(RuntimeError, match="HTTPS"):
                scanner_core.call_appsec_api("code")


def _ok(raw="```json\n[]\n```"):
    r = MagicMock()
    r.status_code = 200
    r.headers = {}
    r.json.return_value = {"raw_response": raw}
    r.raise_for_status = MagicMock()
    return r


def _error(status, body=None, headers=None):
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {}
    if body is None:
        r.json.side_effect = ValueError("no json")
    else:
        r.json.return_value = body
    r.raise_for_status.side_effect = httpx.HTTPStatusError("err", request=MagicMock(), response=r)
    return r


# ---------------------------------------------------------------------------
# call_appsec_api happy path
# ---------------------------------------------------------------------------
class TestCallAppsecApiHappyPath:
    def test_sends_correct_payload_and_returns_raw_response(self):
        """Verify: URL, auth header, user agent, timeout, payload, and return value."""
        import scanner_core
        from moose_http import plugin_version

        with patch("scanner_core.get_auth_header", return_value="Bearer test-token"):
            with patch("scanner_core.httpx.post", return_value=_ok()) as mock_post:
                result = scanner_core.call_appsec_api("print('hello')")

        mock_post.assert_called_once()
        call_args = mock_post.call_args
        assert call_args.kwargs["json"] == {"code": "print('hello')", "mode": "fast"}
        assert call_args.kwargs["headers"] == {
            "Authorization": "Bearer test-token",
            "User-Agent": f"armis-appsec-mcp/{plugin_version()}",
        }
        timeout = call_args.kwargs["timeout"]
        assert (timeout.connect, timeout.read) == (60.0, 120.0)
        assert call_args.args[0] == "https://moose.armis.com/api/v1/scan/fast"
        assert result == "```json\n[]\n```"


# ---------------------------------------------------------------------------
# call_appsec_api host resolution
# ---------------------------------------------------------------------------
class TestCallAppsecApiHost:
    def _posted_url(self, header_side_effect=None):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", side_effect=header_side_effect or ["Bearer t"]),
            patch("scanner_core.httpx.post", return_value=_ok()) as mock_post,
        ):
            scanner_core.call_appsec_api("code")
        return mock_post.call_args.args[0]

    def test_armis_region_eu1_routes_to_eu(self, monkeypatch):
        monkeypatch.setenv("ARMIS_REGION", " EU1 ")
        assert self._posted_url() == "https://eu.moose.armis.com/api/v1/scan/fast"

    def test_token_region_learned_during_auth_routes_the_same_scan(self):
        import api_host

        def header():
            api_host.note_token_region("eu1")
            return "Bearer t"

        assert self._posted_url(header) == "https://eu.moose.armis.com/api/v1/scan/fast"
        # Later scans stay on the discovered host.
        assert self._posted_url() == "https://eu.moose.armis.com/api/v1/scan/fast"

    def test_override_beats_token_region(self, monkeypatch):
        import api_host

        monkeypatch.setenv("APPSEC_API_URL", "https://custom.example.com/api/v1")
        api_host.note_token_region("eu1")
        assert self._posted_url() == "https://custom.example.com/api/v1/scan/fast"

    def test_unknown_armis_region_fails_before_any_request(self, monkeypatch):
        import scanner_core

        monkeypatch.setenv("ARMIS_REGION", "eu-west-1")
        with (
            patch("scanner_core.get_auth_header") as mock_header,
            patch("scanner_core.httpx.post") as mock_post,
        ):
            with pytest.raises(RuntimeError, match=r"'eu-west-1'.*us1, eu1, au1"):
                scanner_core.call_appsec_api("code")
        mock_header.assert_not_called()
        mock_post.assert_not_called()


# ---------------------------------------------------------------------------
# call_appsec_api 401 re-auth + retry
# ---------------------------------------------------------------------------
class TestCallAppsecApi401Retry:
    def test_401_invalidates_and_retries_once_then_succeeds(self):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.invalidate_auth") as mock_invalidate,
            patch("scanner_core.httpx.post", side_effect=[_error(401), _ok()]) as mock_post,
        ):
            result = scanner_core.call_appsec_api("code")

        assert result == "```json\n[]\n```"
        mock_invalidate.assert_called_once()  # session dropped before retry
        assert mock_post.call_count == 2  # retried exactly once

    def test_persistent_401_raises_after_single_retry(self):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.invalidate_auth") as mock_invalidate,
            patch("scanner_core.httpx.post", side_effect=[_error(401), _error(401)]) as mock_post,
        ):
            with pytest.raises(scanner_core.ScanAPIError) as exc_info:
                scanner_core.call_appsec_api("code")

        assert exc_info.value.status_code == 401
        assert mock_post.call_count == 2  # one retry, no infinite loop
        mock_invalidate.assert_called_once()

    def test_no_invalidate_on_success(self):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.invalidate_auth") as mock_invalidate,
            patch("scanner_core.httpx.post", return_value=_ok()),
        ):
            scanner_core.call_appsec_api("code")
        mock_invalidate.assert_not_called()


# ---------------------------------------------------------------------------
# call_appsec_api transient retry (429/5xx) + concurrency cap
# ---------------------------------------------------------------------------
class TestCallAppsecApiTransientRetry:
    def _resp(self, status, retry_after=None):
        r = MagicMock()
        r.status_code = status
        r.headers = {"Retry-After": retry_after} if retry_after else {}
        r.json.return_value = {"raw_response": "ok"}
        if status >= 400:
            r.raise_for_status.side_effect = httpx.HTTPStatusError(
                "err", request=MagicMock(), response=r
            )
        return r

    def _call(self, responses):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", side_effect=responses) as mock_post,
            patch("scanner_core.time.sleep") as mock_sleep,
        ):
            try:
                result = scanner_core.call_appsec_api("code")
            except scanner_core.ScanAPIError:
                result = None
        return result, mock_post, mock_sleep

    def test_429_retries_with_backoff_then_succeeds(self):
        result, post, sleep = self._call([self._resp(429), self._resp(429), self._resp(200)])
        assert result == "ok"
        assert post.call_count == 3
        assert [c.args[0] for c in sleep.call_args_list] == [2.0, 4.0]

    def test_retry_after_header_is_honored(self):
        _, _, sleep = self._call([self._resp(429, "5"), self._resp(429, "60"), self._resp(200)])
        assert [c.args[0] for c in sleep.call_args_list] == [5.0, 60.0]

    def test_retry_after_past_the_rate_window_fails_at_once(self):
        result, post, sleep = self._call([self._resp(429, "300")])
        assert result is None
        assert post.call_count == 1
        sleep.assert_not_called()

    @pytest.mark.parametrize("error", [httpx.ReadTimeout("slow"), httpx.ConnectTimeout("slow")])
    def test_timeout_is_retried_once_then_suggests_the_cli(self, error):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", side_effect=error) as post,
            pytest.raises(scanner_core.ScanAPIBusyError, match="timed out.*armis-cli scan repo"),
        ):
            scanner_core.call_appsec_api("code")
        assert post.call_count == 2

    def test_timeout_then_success(self):
        result, post, _ = self._call([httpx.ReadTimeout("slow"), self._resp(200)])
        assert result == "ok"
        assert post.call_count == 2

    def test_gives_up_after_max_retries(self):
        result, post, _ = self._call([self._resp(429)] * 4)
        assert result is None  # ScanAPIError propagated
        assert post.call_count == 4  # first try + 3 retries

    def test_429_error_suggests_the_cli(self):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", return_value=self._resp(429)),
            patch("scanner_core.time.sleep"),
            pytest.raises(scanner_core.ScanAPIBusyError, match="3 retries.*armis-cli scan repo"),
        ):
            scanner_core.call_appsec_api("code")

    def test_nan_retry_after_falls_back_to_backoff(self):
        _, _, sleep = self._call([self._resp(429, "nan"), self._resp(200)])
        assert [c.args[0] for c in sleep.call_args_list] == [2.0]

    def test_abandoned_scan_stops_retrying(self):
        import scanner_core

        stage = scanner_core.ScanStage()
        token = scanner_core.current_stage.set(stage)

        def abandon(_delay):
            stage.abandoned = True  # caller's deadline fires during the backoff

        try:
            with (
                patch("scanner_core.get_auth_header", return_value="Bearer t"),
                patch("scanner_core.httpx.post", return_value=self._resp(429)) as post,
                patch("scanner_core.time.sleep", side_effect=abandon),
            ):
                with pytest.raises(TimeoutError):
                    scanner_core.call_appsec_api("code")
        finally:
            scanner_core.current_stage.reset(token)
        assert post.call_count == 1

    def test_non_retryable_status_is_not_retried(self):
        result, post, sleep = self._call([self._resp(400)])
        assert result is None
        assert post.call_count == 1
        sleep.assert_not_called()

    def test_server_error_raises_scan_api_error(self):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", return_value=self._resp(500)),
        ):
            with pytest.raises(scanner_core.ScanAPIError, match="HTTP 500"):
                scanner_core.call_appsec_api("code")

    def test_server_error_shows_the_api_explanation(self):
        import scanner_core

        reply = httpx.Response(500, json={"detail": "Scan incomplete: the reply was cut off."})
        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", return_value=reply),
            pytest.raises(scanner_core.ScanAPIError, match="Scan incomplete.*Do not treat"),
        ):
            scanner_core.call_appsec_api("x")

    def test_scan_slots_cap_concurrency(self):
        import threading

        import scanner_core

        active = 0
        peak = 0
        lock = threading.Lock()

        def fake_post(*_a, **_k):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return self._resp(200)

        with (
            patch.object(scanner_core, "_SCAN_SLOTS", threading.BoundedSemaphore(2)),
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", side_effect=fake_post),
        ):
            threads = [
                threading.Thread(target=scanner_core.call_appsec_api, args=("c",)) for _ in range(6)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        assert peak == 2


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("5", 5), ("0", 1), ("-4", 1), ("abc", 3), ("100000", 16)],
)
def test_max_concurrent_scans_is_clamped(monkeypatch, raw, expected):
    monkeypatch.setenv("APPSEC_MAX_CONCURRENT_SCANS", raw)
    from scanner_core import _max_concurrent_scans

    assert _max_concurrent_scans() == expected


class TestRequestPacing:
    @pytest.fixture
    def clock(self, monkeypatch):
        """A fake clock that only ``sleep`` moves."""
        import scanner_core

        now = [1000.0]
        monkeypatch.setattr(scanner_core.time, "monotonic", lambda: now[0])
        monkeypatch.setattr(scanner_core.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
        return now

    def _scan(self, clock, count, responses=None, latency=lambda n: 0.0):
        """Run ``count`` scans; returns when each request reached the API."""
        import scanner_core

        sent = []
        replies = iter(responses or [])

        def post(*_a, **_k):
            clock[0] += latency(len(sent))
            sent.append(clock[0])
            status, headers = next(replies, (200, {}))
            r = MagicMock(status_code=status, headers=headers)
            r.json.return_value = {"raw_response": "ok"}
            return r

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", side_effect=post),
        ):
            for _ in range(count):
                scanner_core.call_appsec_api("code")
        return sent

    @staticmethod
    def _busiest_minute(sent):
        return max(sum(1 for t in sent if start <= t < start + 60) for start in sent)

    def test_a_burst_stays_under_30_per_minute(self, clock):
        sent = self._scan(clock, 90)
        assert len(sent) == 90
        assert self._busiest_minute(sent) == 29

    def test_a_slow_first_request_does_not_let_a_later_one_into_its_minute(self, clock):
        sent = self._scan(clock, 60, latency=lambda n: 5.0 if n == 0 else 0.0)
        assert self._busiest_minute(sent) == 29

    def test_a_failed_request_gives_its_place_back(self, clock):
        import scanner_core

        with (
            patch("scanner_core.get_auth_header", return_value="Bearer t"),
            patch("scanner_core.httpx.post", side_effect=httpx.ConnectError("down")),
        ):
            for _ in range(40):
                with pytest.raises(httpx.ConnectError):
                    scanner_core.call_appsec_api("code")
        assert scanner_core._PACER._in_flight == 0

    def test_requests_under_the_limit_are_not_delayed(self, clock):
        sent = self._scan(clock, 29)
        assert sent[-1] == sent[0]

    def test_retries_count_towards_the_limit(self, clock):
        flaky = [(429, {"Retry-After": "1"}), (503, {}), (200, {})] * 5
        sent = self._scan(clock, 40, responses=flaky)
        assert self._busiest_minute(sent) == 29

    def test_waiting_scan_stops_when_abandoned(self, clock):
        import scanner_core

        self._scan(clock, 29)
        stage = scanner_core.ScanStage()
        stage.abandoned = False
        token = scanner_core.current_stage.set(stage)

        def abandon(_seconds):
            stage.abandoned = True

        try:
            with (
                patch("scanner_core.time.sleep", side_effect=abandon),
                patch("scanner_core.get_auth_header", return_value="Bearer t"),
                patch("scanner_core.httpx.post") as post,
                pytest.raises(TimeoutError),
            ):
                scanner_core.call_appsec_api("code")
        finally:
            scanner_core.current_stage.reset(token)
        post.assert_not_called()
