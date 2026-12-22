# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

A Claude Code **plugin** (not a library) that exposes Armis's AI-powered SAST scanner through three surfaces:

1. **MCP server** (`server.py`) — tools `scan_code`, `scan_file`, `scan_files`, `scan_diff`, `approve_findings`, `debug_config` and the `appsec://last-scan` resource.
2. **PreToolUse hooks** (`hooks/`) — a commit gate that blocks `git commit` / `git push` / `gh pr create` until a scan has passed, plus a guard that prevents Write/Edit from forging `.scan-pass`.
3. **Slash command** (`skills/security-scan/SKILL.md`) — on-demand `/security-scan` invocation.

Distribution is via `.claude-plugin/marketplace.json`; the plugin installs under `~/.claude/plugins/cache/armis-appsec-mcp/armis-appsec/<version>/` and is launched by `.mcp.json`'s extensionless `run` (POSIX: an sh shim that execs `run.sh`; Windows: resolves to `run.cmd`, which finds Git for Windows' `bash.exe` and hands it `run.sh` as a forward-slash path). On Windows programs must resolve from PATH only, never from the current folder (often the scanned repo): `run.cmd` and `hash_utils` set `NoDefaultCurrentDirectoryInExePath` for this, so any new module that runs `git` must import `hash_utils`. `run.sh` bootstraps a per-install `.venv` keyed off `requirements.txt`'s SHA-256; it only looks for a system Python (`hooks/find-python.sh`) when that venv must be rebuilt.

Requires **Python 3.12+**. Credentials (`ARMIS_CLIENT_ID`, `ARMIS_CLIENT_SECRET`) live in a `.env` in the plugin directory.

## Common commands

```bash
make lint          # ruff check . --fix
make format        # ruff format .
make format-check  # ruff format --check .  (what CI runs)
make typecheck     # mypy . --exclude '.venv|__pycache__|hooks/tests'
make test          # pytest --cov --cov-report=term-missing
make check         # format-check + lint + typecheck + test  (full CI gate locally)

# Run a single test file / test
pytest hooks/tests/test_suppression.py -v
pytest hooks/tests/test_server_helpers.py::test_validate_file_path_blocks_etc -v

# Other useful targets
make install-hooks   # symlink git-hooks/pre-commit into .git/hooks/
make uninstall-hooks # remove the symlink
make setup CLIENT=cursor  # generate MCP config (cursor|vscode|gemini|copilot)

# Run the MCP server directly (stdio transport, reads .env)
./run.sh
# or, if deps already installed:
python server.py
```

`pytest.ini_options` in `pyproject.toml` pins `testpaths = ["hooks/tests"]` — **all tests live under `hooks/tests/`**, even though most of them exercise `server.py`, `scanner_core.py`, `auth.py`, and `suppression.py` (not hooks). That path is historical; don't move tests trying to "fix" it.

## Architecture: the shared core

`scanner_core.py`, `auth.py`, `suppression.py`, and `hash_utils.py` are the load-bearing shared modules. The MCP server and the hooks both import from them — a change in any of these affects **both** the tool-call flow and the commit-gate flow.

- `api_host` → the Moose host, resolved at **call time** (never an import-time constant): `APPSEC_API_URL` / `APPSEC_ENV=dev` > `ARMIS_REGION` (`us1`/`eu1`/`au1`, trimmed + lowercased; anything else raises `RegionConfigError` — never a silent US fallback) > the region a token revealed (JWT `region` claim, else the `/auth/token` response body) or the chosen SSO session's host > `https://moose.armis.com/api/v1`. Region codes map through a hardcoded allowlist (`eu1` → `eu.moose.armis.com`, `us1`/`au1` → primary), never interpolated into a hostname (CWE-918). Mirrors armis-cli's `getAPIBaseURL`/`resolveDataPlaneURL`: the token exchange stays on the *configured* host (any region's `/auth/token` discovers the tenant and issues a region-scoped token), only `/scan/fast` moves. Tests get a clean slate from the autouse `_isolated_api_host` fixture in `conftest.py`.
- `moose_http` → `User-Agent: armis-appsec-mcp/<pyproject version>` on every Moose request (scan, `/auth/token`, OAuth2 device/token), and `error_detail()`: the server's `detail` + `x-trace-id`, control/bidi characters stripped and length-capped, because both end up in the agent's context.
- `scanner_core.call_appsec_api()` → POSTs to `{api_host.current_target().url}/scan/fast` with `{code, mode: "fast"}` and a JWT Bearer, re-resolving the host after `get_auth_header()` so the token's region applies to the same scan. HTTPS is enforced (localhost exempt). A final 401 or 429 raises `ScanAPIError` with the server detail, trace id and a hint (wrong region / `Retry-After`).
- `scanner_core.parse_findings()` → extracts the JSON array from the LLM response and raises `IncompleteReplyError` when there is no complete one (e.g. cut at `max_tokens`), so it can never read as clean or earn a scan-pass; findings with `cwe in (None, 0)` are filtered out to match the production pipeline.
- `scanner_core.format_findings()` → compact, no-markdown plain text (optimized for LLM token cost, not human readability).
- `auth.init_auth()` → picks the credential path once at startup. **`ARMIS_DEFAULT_AUTH_METHOD=sso`** → forces `auth.SharedCacheAuth`, *ignoring* any client credentials (explicit SSO opt-in, matches armis-cli). Otherwise: **both** `ARMIS_CLIENT_ID`+`ARMIS_CLIENT_SECRET` set → `auth.JWTAuth` (client-credentials, takes priority, unchanged — backward compatible); exactly one set → a partial-config error; **neither** set → `auth.SharedCacheAuth` (shared token cache + Device Auth, PPSC-1038).
- `auth.JWTAuth` → OAuth2 client-credentials against `/auth/token`. Token cached in memory, re-exchanged when within 5 minutes of `exp`. `_parse_jwt_exp` bounds-checks `exp` (must be future, ≤24h out).
- `auth.SharedCacheAuth` → reuses the OAuth2 tokens armis-cli caches in `~/.armis/.sessions` (the cross-process contract in `token_cache.py`, a port of armis-cli's `tokenstore.go`). Lazy: no disk/network in `init_auth`. On the first scan that needs auth it (1) uses a valid cached access token, else (2) refreshes via the rotated-refresh grant (persisting the new pair — never keep a divergent second store, or reuse-detection revokes the token family), else (3) runs the RFC 8628 browser **Device Auth** flow (`device_auth.DeviceClient`, needs `ARMIS_TENANT_ID`) and writes the result back to the shared cache so armis-cli / knowledge-mcp reuse it. The OAuth2 device/token endpoints are root-mounted on the **issuer** (`{issuer}/oauth2/device|token`), where issuer = the API URL minus a trailing `/api/vN` (`token_cache.issuer_from_api_url`) — that stripped issuer is also the `.sessions` env key, matching how the CLI keys the cache. With `APPSEC_API_URL`/`APPSEC_ENV=dev`/`ARMIS_REGION` set, only that host's issuer is consulted; with none set, both regional issuers are (`fallback_issuers`) and the first scan picks one session — the only one usable, else the one whose token region matches its own issuer, else the most recently issued (`iat`), else primary — and sticks to it for refresh, persistence and the scan host. Fail-**closed** (can't scan without auth), same as `JWTAuth`.
- `single_flight.SingleFlight` → both providers are entered by **several threads at once** (the MCP SDK starts each request as its own task and `server._run_scan` uses `asyncio.to_thread`), so `get_header()` is coalesced: one credential attempt per batch of callers, and its outcome — success *or* failure — is shared with the threads that waited on it. Unsynchronized this is N POSTs to `/auth/token` (measured: 24 concurrent scans → 24 exchanges, 15 of them HTTP 429, 15 files never scanned), N replays of a **rotated** refresh token (reuse detection revokes the token family), or N concurrent device flows (N browser prompts for one scan). Sharing the failure is deliberate — replaying a rate-limited request is what extends the lockout. A caller arriving *after* an attempt finished gets a fresh one, so nothing goes sticky. `resolve` runs with the lock released, so `invalidate()` never blocks on the network.
- `suppression` → two mechanisms, both deterministic local matching (no LLM involvement): (1) **`.armisignore`** at git root — `cwe:`, `severity:`, `category:`, `rule:` directives and path patterns with gitignore rules (a leading/middle `/` anchors at the repo root, otherwise any depth; a pattern matching a directory excludes everything under it); (2) **inline `armis:ignore`** source comments — `apply_inline_suppressions` (file scans, by source line) and `apply_inline_suppressions_to_diff` (diff scans, by blob line via `build_diff_line_map`). Fail-open on any parse/IO error.
- `net_config` → runs once at startup (`server.main()`, `git-hooks/scan-staged.py`), before any httpx call. `configure_ca_trust()`: `SSL_CERT_FILE` > `SSL_CERT_DIR` > `REQUESTS_CA_BUNDLE` (re-exported as `SSL_CERT_FILE`/`SSL_CERT_DIR`, which httpx reads) > `truststore.inject_into_ssl()` (OS store) > certifi. `configure_proxy(api_url)`: any `HTTPS_PROXY`/`ALL_PROXY`/`HTTP_PROXY` env var → env is authoritative, untouched; else the OS proxy (registry / macOS sysconf, *not* `getproxies()`, which a lone `NO_PROXY` short-circuits) is exported as `HTTPS_PROXY` unless `NO_PROXY` or the OS bypass list covers the API host — then the host is appended to `NO_PROXY` so httpx's own registry fallback can't re-apply it. Between those two, `~/.armis/network.env` (shared with armis-cli) supplies a proxy only while a TCP dial to it succeeds; `refresh_proxy()` (called by `call_appsec_api` and `debug_config`) re-dials at most every 30s and swaps the proxy variables it set when the answer changes, so it must stay the only writer of them in that case. `python net_config.py` prints the file's variables when they apply now (`usable_network_env`); `run.sh` exports them before a venv rebuild so `pip` gets the proxy. No PAC. All call sites use `httpx.post(...)` with default `trust_env=True`, which is why mutating `os.environ`/`ssl` works; keep it that way.
- `server_log` → stderr + `<plugin dir>/logs/server.log` (RotatingFileHandler, 1 MB × 3). `RedactingFormatter` masks URL userinfo, bearer tokens, and token/secret fields in every formatted line (tracebacks included). Never add a stdout handler — stdout is the MCP stdio channel. Tool calls are logged via the `@_logged_tool` decorator in `server.py` (name, duration, outcome; never arguments).
- `hash_utils.compute_staged_hash()` → SHA-256 of `git diff --cached --no-color --no-ext-diff`; used by both server and hook to agree on "same staged diff."
- `scan_gate` → the **shipping rules** shared by `server.scan_diff` and `git-hooks/scan-staged.py`: the diff handed to the scanner (`--diff-filter=d`, `-U10`; a deletion-only diff is empty and earns no pass), the 90K-char cap (`clip_diff`), `shipping_decision` (truncated ⇒ not shipping-eligible, except mid-merge ⇒ approval-only), `blocks_scan_pass` (active HIGH/CRITICAL or *suppressed CRITICAL* block; suppressed HIGH does not), and `write_or_clear_scan_pass` (writes on clean, **removes** a stale pass on a block). Both writers must go through it — scan-staged previously re-implemented a subset and diverged. `scan-staged.py` also applies `.armisignore` path patterns before the API call.

## The `.scan-pass` commit gate (critical invariant)

This is the trickiest cross-file interaction. The commit gate works like a handshake:

1. Agent calls `scan_diff(staged=True, repo_path=...)` (or `ref=...`). On success with **no HIGH/CRITICAL findings**, `server._cache_scan()` writes `SHA-256(staged diff)` to the scan-pass file. The file lives **inside the repo's git dir** as `<git-dir>/armis-scan-pass` — resolved by `hash_utils.resolve_scan_pass_path(repo_path)` via `git rev-parse --absolute-git-dir`. Keeping it in `.git/` means it never appears in the working tree (no `git status` noise, nothing to gitignore) and it resolves correctly inside **git worktrees** (every Conductor workspace), where `.git` is a *file*, not a directory.
2. Agent calls `git commit`. `hooks/pre_commit_scan.py` fires (PreToolUse on Bash), computes the **current** staged hash, and allows the command only if it equals the stored hash. Stale passes (someone staged more code since scanning) are rejected. Because the hook runs *before* the command, `check_gate` also denies any commit that would record more than the hashed index (`hook_core._index_changing_commit`): an index-mutating git subcommand in the same command line (`git add -A && git commit`), `-a`/`-i`/`-o`/`-p`, pathspecs, or any commit option outside the allowlist. A commit in the same command as a push/PR still gets the hash check. The hash and pass are read in the repo the command **acts on**, not the hook's CWD (`hook_core._git_work_dirs`): `git -C <dir>` (composed) and a leading `cd <dir> && …` chain are followed; any other directory change before it (`cd X;`, `cd X ||`, a subshell, `pushd`, `Set-Location`, `$VAR`) and `--git-dir`/`--work-tree` deny with "can't tell which repository". Before this, a pass for the CWD repo let `git -C /other commit` record /other's unscanned index. Shipping detection is the regexes **or** a tokenized `git … commit|push` / `gh … pr create` at command position (`_invokes`), because the regexes missed quoted global options (`git -C "a b" commit`, `git "--git-dir=…" commit`) and the gate never ran.
   Without a matching pass, `check_gate` scans the staged changes itself before denying (`hook_core._unscanned_commit_result`, which runs `git-hooks/scan-staged.py --json` with the plugin venv): findings deny with the findings listed, a clean scan writes the pass and allows, and a scan that cannot run (no venv, no credentials, unreachable API, timeout, a crash) returns `"warn"` (allowed, with a message) unless `APPSEC_HOOK_STRICT=1`. So the gate no longer depends on the MCP server. Truncated or empty diffs still deny with the `scan_diff` instruction. The hook time limits (120s) leave room for the scan's own 100s limit; `APPSEC_HOOK_SELF_SCAN=0` restores deny-only (the test suite sets it in `conftest.py`).
3. For `git push` / `gh pr create`, file presence alone is sufficient — the commit already enforced the hash match.
4. If the agent needs to ship despite HIGH/CRITICAL findings, the user must explicitly approve; the agent then calls `approve_findings(reason=...)` which writes `.scan-pass` with the approval hash. **The agent must never call `approve_findings` on its own** — the system message in `_build_system_message` spells this out.

**Forgery protection:**
- `hooks/protect_scan_pass.py` denies any `Write`/`Edit` whose basename is `armis-scan-pass` (or the legacy `.scan-pass`) — see `hook_core.is_scan_pass_file`.
- `hooks/pre_commit_scan.py` denies any Bash command matching `_SCAN_PASS_WRITE_PATTERN` — a *write context* targeting `armis-scan-pass` / `.scan-pass`: a redirect (`>`, `>>`, `>|`, fd-prefixed), a write-capable command naming the file (`tee`/`cp`/`mv`/`dd`/`sed -i`/`install`/`ln`/`truncate`/`sponge`/editors/interpreters like `python`/`perl`/`awk`/`gawk`/`php`), or assigning the path to a shell variable. It deliberately does **not** match mere mentions (commit messages, `grep`/`cat`/`rm`/`pytest`). The verb list is a blocklist (inherently leaky) — the hash match and `protect_scan_pass.py`'s Write/Edit guard are the backstops, and an unforgeable HMAC token is the durable follow-up.
- The scan-pass path is computed by `git` itself (`git rev-parse --absolute-git-dir`), not from an env var, so there is no externally-controlled path to traverse (the old `CLAUDE_PLUGIN_ROOT`-based resolution and its CWE-73 mitigation are gone).
- **Case-insensitive filesystems and Windows.** The default macOS APFS and Windows NTFS fold case, so `.git/ARMIS-SCAN-PASS` *is* the pass file. Both guards match the name case-insensitively (`_SCAN_PASS_NAMES` uses a scoped `(?i:…)`; `is_scan_pass_file` casefolds). On top of that, `is_scan_pass_file` normalizes the NTFS aliases: either path separator, trailing dots/spaces (`armis-scan-pass.`), stream suffixes (`::$DATA`, `:stream`), and the 8.3 short names `ARMIS-~N` / `SCAN-P~N` (matched by shape — other aliases can't be derived textually; the hash match backstops them). The Bash pattern also covers backslash/quoted/spaced paths, `cmd`/`powershell`/`pwsh` launchers, PowerShell cmdlets (`Set-Content`, `Out-File`, `Add-Content`, `New-Item`, `Copy-Item`, `Move-Item`, …, `[IO.File]::WriteAllText`), `py`, `$var = '<pass>'`, and `copy`/`move`/`ren`/`sc`/`ni` **only at command position** (they are ordinary English words, so `git commit -m "copy armis-scan-pass"` stays a mere mention). Every per-client adapter must use `hook_core.is_scan_pass_file`; `gemini_pre_tool.py` once had a private exact-case copy.
- **Shipping binaries.** `git`/`gh` are matched with an optional `.exe`, any case, and a path prefix with either separator, including a quoted path containing spaces (`"C:/Program Files/Git/cmd/git.exe" commit`). `_commit_invocations` uses `_is_git_binary` for the same normalization.

**Reader/writer must agree (the worktree bug, part 1 — *same resolver*):** the gate reader (`hook_core`) and the scanner writer (`server`, `git-hooks`) **both** call `hash_utils.resolve_scan_pass_path()`. They previously used two private `_find_git_root` walkers that disagreed on a worktree's `.git` *file* (`os.path.isdir` vs `os.path.exists`), so the gate denied forever in every Conductor workspace. Never reintroduce a second resolver.

**Reader/writer must agree (the worktree bug, part 2 — *same CWD*):** sharing the resolver is necessary but **not sufficient**. `git rev-parse --absolute-git-dir` returns the *per-worktree* git dir, so its answer depends on the **directory it runs in**. The MCP server is a long-lived process pinned to its launch CWD — in a Conductor setup, usually the **main checkout**, not the worktree being committed. The pre-commit hook is spawned fresh per Bash call and runs in the user's CWD (the worktree). Same resolver, two CWDs → two different git dirs → the server writes the scan-pass into the main repo's `.git/` while the hook looks in the worktree's per-worktree git dir, and they never meet. **The fix has two halves:** (a) `resolve_scan_pass_path()`, `compute_staged_hash()`, and `cleanup_legacy_scan_pass()` all take an optional `repo_path` (`None` → CWD), and `scan_diff` threads its `repo_path` through `_cache_scan`/`do_approve_findings` so the write lands in the *scanned* repo's git dir; (b) the hook — the only actor that reliably knows the commit's CWD — injects `repo_path='<work-tree-root>'` (via `hash_utils.resolve_repo_toplevel()`) into the `scan_diff(...)` call it tells the agent to run (`hook_core._scan_call`). The agent reproduces that call verbatim, pinning the server's scan and scan-pass write to the same git dir the hook reads from. **Always pass `repo_path` from the hook; never let the server fall back to its own CWD for a worktree commit.**

Don't "simplify" any of this without reading `.context/0008-*.md` — the guard rails are deliberate.

## Suppression semantics (`.armisignore`)

`apply_suppressions()` partitions findings into `active` and `suppressed`. Non-obvious rules:

- **Suppressed CRITICAL** findings still block `.scan-pass` — they require `approve_findings`.
- **Suppressed HIGH** does **not** block. A team's presence of `severity:HIGH` in `.armisignore` is treated as an already-made risk decision, so no per-commit approval is needed. See the comment in `server._cache_scan()`.
- `scan_file` also short-circuits *before* the API call if the file path is excluded by `.armisignore` — avoids paying API cost on ignored files.
- Category is derived, not declared: `has_secret: true` → `"secrets"`, else `"sast"`.

- `suppression.find_git_root(from_path)` takes a **file or a directory**: a directory resolves to itself, a file to its parent. (It once always took `dirname`, so `scan_diff(repo_path="/repo")` looked up `/` — or an enclosing repo — and silently dropped the real `.armisignore`.) Tests for this must not mock `find_git_root`.
### Inline `armis:ignore` comments

A finding can also be suppressed by a comment **in the source itself**, on the finding's own
line or the line directly above it. This works for `scan_file`, `scan_diff`, and the portable
`git-hooks/scan-staged.py` (all three apply it; `scan_code` does not — it has no file/diff to
anchor on). Syntax:

- Marker `armis:ignore` (case-insensitive), inside a comment in any supported language
  (`#`, `//`, `--`, `<!-- -->`, `/* */`, …). Comment detection (`_extract_comment_text`) is
  **string-literal aware**: a marker inside a quoted string (e.g. `q = "... #armis:ignore"`)
  does **not** start a directive, so it can't suppress the finding on that line. This is the
  fail-safe direction — when in doubt the finding stays active.
- Bare `armis:ignore` suppresses **any** finding on that line.
- Optional params narrow the match: `cwe:798`, `severity:HIGH`, `category:secrets`, and a
  free-text `reason: ...`. Logic is **AND across param *types*** (a `cwe:` and a `severity:`
  in the same directive must both hold) but **OR *within* repeated `cwe:` tokens** —
  `cwe:78 cwe:77` suppresses a finding reported as *either* CWE. The OR-over-CWEs accumulates
  into `InlineDirective.cwes` (a tuple), matching `.armisignore`'s `cwes` list and production
  `inline.go`. This matters because the fast-scan model is non-deterministic about which CWE
  it assigns to a sink (command injection rotates 78/77, the path-read family rotates
  22/23/73/770), so a directive must be able to name every CWE the finding may surface as.
  **List CWEs generously.** (Before the PPSC-920 fix, multiple `cwe:` tokens collapsed
  last-wins — `cwe:78 cwe:77` silently became `cwe:77` only — so a CWE-78 finding stayed
  active with no error. Don't reintroduce single-value `cwe` parsing.)
- `rule:` is recognized but a `rule:`-only directive matches **nothing** (the fast-scan model
  has no rule IDs) — it is *not* treated as bare. Combine it with `cwe:`/etc. to take effect.
- **Diff scans match the diff blob, not files on disk** (`apply_inline_suppressions_to_diff`):
  correct for `staged`/`ref` scans where the working tree may differ. The "line above" is the
  same file's previous *source* line, so a directive can never cross a hunk gap or file
  boundary, and a directive on a removed (`-`) line never suppresses.
- Inline-suppressed **CRITICAL** still blocks `.scan-pass` (requires `approve_findings`); inline
  HIGH/other does not — same gate semantics as `.armisignore`.

## Fail-open vs fail-closed

| Component | Policy | Rationale |
|---|---|---|
| `hooks/pre_commit_scan.py` | **Fail open** (catch-all wraps `main()`) | Plugin bugs must never block the developer |
| `hooks/protect_scan_pass.py` | **Fail open** | Same |
| `suppression.load_armisignore` | **Fail open** on IO/parse errors | Never lose findings due to a malformed ignore file |
| `auth.JWTAuth` / `auth.SharedCacheAuth` | **Fail closed** | Can't scan without auth; errors propagate as `RuntimeError` → `ToolError` |
| `token_cache.TokenStore.load` | **Fail open** (missing/corrupt/oversized → `None`) | A bad `.sessions` file must never break credential resolution — fall through to the next source |
| `net_config` (CA / proxy setup) | **Fail open** (errors → httpx defaults: certifi, env-only proxies) | A broken OS store / registry read must not stop the server |
| `server_log.setup_logging` | **Fail open** (can't create `logs/` → stderr only) | Logging must never block startup |
| CI scanner (separate pipeline) | **Fail closed** | Second line of defense |

When you edit either hook, preserve the outer `try: ... except Exception: print({}); sys.exit(0)` — it is load-bearing.

## Path validation and size limits (in `server.py`)

- `_validate_file_path` enforces an **allowlist** ($HOME, `/tmp`, `/private/tmp`, system temp) and a **blocklist** (`/etc/`, `/proc/`, `/sys/`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`). Both apply — allowlist first, then defense-in-depth blocklist.
- `_VALID_GIT_REF` rejects refs with shell-unsafe characters or leading `-`.
- `_MAX_CODE_CHARS = 90_000` — `scan_code`/`scan_file` inputs past this raise a `ToolError` that suggests the `armis-cli scan repo` fallback (after asking the user). For `scan_diff` (the shipping path), `run_git_diff` returns `(diff_text, truncated)`; a **truncated** staged/ref diff is **not** shipping-eligible — `scan_diff` writes no scan-pass and surfaces a "too large to gate — split your commit" warning (the scanner only saw the first 90K but the staged hash covers the full diff, so a vuln past the cut would otherwise ship under a clean pass). Keep this in mind when writing tests that assemble large inputs.
- `_MAX_FILE_BYTES = 10 MB`, binary-detection sniffs the first 8 KiB for null bytes.

## Ruff and mypy quirks

`pyproject.toml` has intentional per-file overrides — don't "clean them up":

- `server.py` and `hooks/pre_commit_scan.py` ignore `E402` because they manipulate `sys.path` before importing local modules (needed so the module works regardless of CWD).
- `hooks/tests/*` ignore the `S` (bandit) rules, `E402`, and `B017` — tests legitimately do subprocess calls, `pytest.raises(Exception)`, and path gymnastics.
- `mypy` is set with `check_untyped_defs = false` and excludes `hooks/tests`. Don't try to type the tests.

## When adding a new MCP tool

1. Add a sync helper function (e.g. `do_x(...)`) at module level — this is what tests call.
2. Add a thin `@mcp.tool()` async wrapper that awaits into the helper.
3. If the tool produces shipping-eligible scans, route through `_run_scan(...)` so `.scan-pass` caching, `.armisignore` suppression, and progress reporting are consistent.
4. Update `skills/security-scan/SKILL.md` if it's user-facing via `/security-scan`.

## Environment variables

| Var | Default | Notes |
|---|---|---|
| `ARMIS_CLIENT_ID` | optional | Read from `.env` in plugin dir. With `ARMIS_CLIENT_SECRET`, selects client-credentials auth (takes priority). Omit **both** to use the shared token cache / Device Auth. |
| `ARMIS_CLIENT_SECRET` | optional | Read fresh from env on each `exchange()` — not cached in memory |
| `ARMIS_DEFAULT_AUTH_METHOD` | unset | Set to `sso` (case-insensitive) to force the shared-cache / Device Auth path even when client credentials are present. Mirrors armis-cli's SSO opt-in. |
| `ARMIS_TENANT_ID` | optional | Tenant to authenticate against. Required **only** when the plugin itself starts the browser Device Auth flow (SSO path with an empty `~/.armis/.sessions`). Ignored by the client-credentials path. |
| `ARMIS_REGION` | unset | `us1` / `eu1` / `au1` (case-insensitive). Pins the host and is sent as the `region` hint to `/auth/token`. Unset → follow the token's region. Unknown value → every scan fails with an error naming it (logged at startup) |
| `APPSEC_ENV` | `prod` | Selects `moose.armis.com` (prod) or `moose-dev.armis.com` (dev); `dev` wins over `ARMIS_REGION` |
| `APPSEC_API_URL` | auto | Full override (wins over everything); must be HTTPS unless hostname is localhost |
| *(run.sh preflight)* | — | `run.sh` only rejects a *half*-configured client-credential pair (just ID or just SECRET, in env or `.env`). No credentials at all is valid (SSO / Device Auth); `ARMIS_DEFAULT_AUTH_METHOD=sso` skips the check. |
| `APPSEC_SCAN_TIMEOUT` | `180` | Overall seconds per scan (`server._call_api`): auth + API. On expiry the error names the stage (`scanner_core.ScanStage`, carried to the worker thread via a ContextVar) and any pending device sign-in URL. |
| `APPSEC_MAX_CONCURRENT_SCANS` | `3` | Caps (clamped to 1–16) in-flight `/scan/fast` requests (`scanner_core._SCAN_SLOTS`). 429/502/503/504 are retried ≤3× with 2/4/8s backoff (`Retry-After` honored; over 60s fails at once), timeouts once. Requests are also paced to 29 per minute per process (`scanner_core._PACER`), retries included. |
| `APPSEC_DEBUG` | unset | Any truthy value sets the server log level to DEBUG |
| `SSL_CERT_FILE` / `SSL_CERT_DIR` / `REQUESTS_CA_BUNDLE` | unset | Explicit CA bundle; beats the OS store (see `net_config`) |
| `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` / `NO_PROXY` | unset | If any proxy var is set the env is authoritative; otherwise the OS proxy is used |
| `APPSEC_TRANSPORT` | `stdio` | MCP transport passed to `mcp.run()` |
| `CLAUDE_PLUGIN_ROOT` | auto | Set by Claude Code; must resolve inside a git repo or it's ignored |

## Two hook systems

The repo has two distinct hook systems serving different audiences:

- **`hooks/`** — Claude Code **PreToolUse** hooks (manifest: `hooks/hooks.json`). These fire inside Claude Code's tool execution pipeline and are installed automatically via the plugin. They enforce the scan-pass gate on `Bash` **and `PowerShell`** (commit/push/PR commands; Claude Code on Windows has a separate PowerShell tool that a `Bash`-only matcher never sees) and block `Write`/`Edit` to the scan-pass file (anti-forgery). The `Bash`/`Write`/`Edit` commands (and every `config-templates/*.hooks.json`) are `. "<root>/hooks/find-python.sh" && run_hook "<root>/hooks/<script>.py"`. Sourcing keeps the hook in the shell Claude Code started, which may have no `sh`/`dirname` on PATH (Git for Windows' `usr/bin/bash.exe` without a login profile). `run_hook` first execs the plugin's own `.venv` Python (`.venv/bin/python` or `.venv/Scripts/python.exe`, found from the hook script's path) and searches PATH only when there is none; the `PowerShell` entry tries `.venv/Scripts/python.exe` first too. `find_python` runs `<candidate> -c 0` on `python3` then `python` in **every absolute PATH entry**, then `py -3`, and execs the first that runs. The Windows Store `python3`/`python` App-execution-alias stubs sit in `WindowsApps`, the first user PATH entry, and exit 49. Claude Code treats that as a non-blocking error, so a name check (`command -v`), or a probe of only the first PATH hit, silently disabled the gate whenever a real install came later on PATH. Relative/empty PATH entries are skipped so a `python3` in the user's repo never runs. `run.sh` and `debug_config` use the same search. The `PowerShell` entry sets `"shell": "powershell"`, probes `py.exe` (with `-3`), `python.exe`, `python3.exe` in every absolute `$env:Path` entry in PowerShell syntax, single-quotes the script path (Windows PowerShell 5.1 strips embedded double quotes from a native command's argument), and passes `--stdout-json` so a deny is reported as exit 0 + a stdout decision (PowerShell hosts mangle a native command's stderr, which the default exit-2 protocol relies on). The PowerShell entry could only be checked as a manifest + protocol test off-Windows; confirm on a real Windows box. A hook that can't start (no interpreter) is a non-blocking error in Claude Code and silently disables the gate; `debug_config` and the startup log report the interpreter, and `"onFailure": "block"` (Claude Code ≥ 2.1.295) is deliberately **not** set — it would contradict the fail-open policy below, so it is the user's call.
- **`git-hooks/`** — Portable **git** hooks (`pre-commit` shell script + `scan-staged.py`). These work with any client (Cursor, VS Code, Gemini, Copilot CLI) and are installed via `make install-hooks`. They call the scanner directly (no MCP client needed) and write the scan-pass using the same path and hash format, so they're interchangeable with the MCP `scan_diff` flow.

Both systems share the same core modules and resolve the scan-pass to the same place — `<git-dir>/armis-scan-pass`, holding a SHA-256 of the staged diff (the shell hook uses `git rev-parse --absolute-git-dir`; Python uses `hash_utils.resolve_scan_pass_path()`). Code scanned via `git-hooks/scan-staged.py` will satisfy the Claude Code hook and vice versa.

## Multi-client support

The MCP server works with 5 clients: Claude Code, Cursor, VS Code (GitHub Copilot), Gemini CLI, and GitHub Copilot CLI.

- `config-templates/` — JSON templates for each client's MCP config format, used by `make setup CLIENT=...`.
- `AGENTS.md`, `.github/copilot-instructions.md`, `.cursor/rules/security-scanning.mdc` — instruction files for non-Claude clients. All contain the same "scan before commit" guidance. **Keep these in sync** — if you update one, update the others.
