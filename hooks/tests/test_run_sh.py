"""run.sh credential preflight: a pure-SSO user (no client creds, no .env) must start.

The venv is stubbed (a shell script standing in for python) and the deps sentinel
pre-seeded, so run.sh skips the pip install and `exec`s the stub instead of the
real server.
"""

import hashlib
import os
import shutil
import socket
import stat
import subprocess
import sys

import pytest

_PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


@pytest.fixture
def plugin_dir(tmp_path):
    d = tmp_path / "plugin"
    (d / ".venv" / "bin").mkdir(parents=True)
    shutil.copy(os.path.join(_PLUGIN_ROOT, "run.sh"), d / "run.sh")
    (d / "hooks").mkdir()
    shutil.copy(os.path.join(_PLUGIN_ROOT, "hooks", "find-python.sh"), d / "hooks")
    reqs = d / "requirements.txt"
    reqs.write_text("httpx==0.28.1\n")
    (d / ".venv" / ".deps-installed").write_text(
        hashlib.sha256(reqs.read_bytes()).hexdigest() + "\n"
    )
    stub = d / ".venv" / "bin" / "python"
    stub.write_text('#!/bin/sh\n[ "$1" = -c ] && exit 0\necho SERVER-STARTED\n')
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    return d


def _run(plugin_dir, env_extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ARMIS_", "APPSEC_"))}
    env.update(env_extra or {})
    return subprocess.run(
        ["bash", str(plugin_dir / "run.sh")],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )


def test_no_credentials_no_env_file_starts(plugin_dir):
    """Pure SSO: neither client credential nor .env."""
    r = _run(plugin_dir)
    assert r.returncode == 0, r.stderr
    assert "SERVER-STARTED" in r.stdout


def test_both_in_env_starts(plugin_dir):
    r = _run(plugin_dir, {"ARMIS_CLIENT_ID": "i", "ARMIS_CLIENT_SECRET": "s"})
    assert r.returncode == 0, r.stderr
    assert "SERVER-STARTED" in r.stdout


def test_both_in_dotenv_starts(plugin_dir):
    (plugin_dir / ".env").write_text("ARMIS_CLIENT_ID=i\nARMIS_CLIENT_SECRET=s\n")
    r = _run(plugin_dir)
    assert r.returncode == 0, r.stderr


def test_dotenv_without_credentials_starts(plugin_dir):
    (plugin_dir / ".env").write_text("ARMIS_TENANT_ID=t\n")
    r = _run(plugin_dir)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize(
    ("env", "dotenv", "missing"),
    [
        ({"ARMIS_CLIENT_ID": "i"}, "", "ARMIS_CLIENT_SECRET"),
        ({"ARMIS_CLIENT_SECRET": "s"}, "", "ARMIS_CLIENT_ID"),
        ({}, "ARMIS_CLIENT_ID=i\n", "ARMIS_CLIENT_SECRET"),
        ({"ARMIS_CLIENT_SECRET": "s"}, "ARMIS_TENANT_ID=t\n", "ARMIS_CLIENT_ID"),
    ],
)
def test_half_configured_credentials_fail(plugin_dir, env, dotenv, missing):
    if dotenv:
        (plugin_dir / ".env").write_text(dotenv)
    r = _run(plugin_dir, env)
    assert r.returncode == 1
    assert missing in r.stderr
    assert "SERVER-STARTED" not in r.stdout


def test_sso_opt_in_skips_preflight_even_when_half_configured(plugin_dir):
    r = _run(plugin_dir, {"ARMIS_CLIENT_ID": "i", "ARMIS_DEFAULT_AUTH_METHOD": "SSO"})
    assert r.returncode == 0, r.stderr


def test_sso_opt_in_from_dotenv(plugin_dir):
    (plugin_dir / ".env").write_text('ARMIS_CLIENT_ID=i\nARMIS_DEFAULT_AUTH_METHOD="sso"\n')
    r = _run(plugin_dir)
    assert r.returncode == 0, r.stderr


# A system python that creates a venv whose python is the server stub.
_VENV_MAKER = """#!/bin/sh
[ "$1" = -c ] && exit 0
[ "$1" = -I ] && exit 0
mkdir -p "$3/bin"
printf '#!/bin/sh\\nexit 0\\n' > "$3/bin/pip"
printf '#!/bin/sh\\n[ "$1" = -c ] \\&\\& exit 0\\necho SERVER-STARTED\\n' > "$3/bin/python"
chmod +x "$3/bin/pip" "$3/bin/python"
"""


def _isolated_path(tmp_path, *dirs):
    """A PATH of the tools run.sh needs, then one directory per {name: exit code or script}."""
    tools = tmp_path / "tools"
    tools.mkdir()
    for tool in (
        "dirname",
        "cat",
        "grep",
        "cut",
        "tr",
        "sha256sum",
        "shasum",
        "rm",
        "mkdir",
        "chmod",
    ):
        found = shutil.which(tool)
        if found:
            (tools / tool).symlink_to(found)
    entries = [str(tools)]
    for i, pythons in enumerate(dirs):
        d = tmp_path / f"path{i}"
        d.mkdir()
        for name, body in pythons.items():
            stub = d / name
            stub.write_text(body if isinstance(body, str) else f"#!/bin/sh\nexit {body}\n")
            stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        entries.append(str(d))
    return os.pathsep.join(entries)


def _run_isolated(plugin_dir, path):
    return subprocess.run(
        [shutil.which("bash"), str(plugin_dir / "run.sh")],
        capture_output=True,
        text=True,
        timeout=30,
        env={"PATH": path},
    )


def _force_rebuild(plugin_dir):
    (plugin_dir / ".venv" / ".deps-installed").unlink()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only stubs")
def test_healthy_venv_starts_without_a_working_system_python(plugin_dir, tmp_path):
    r = _run_isolated(plugin_dir, _isolated_path(tmp_path, {"python3": 49}))
    assert r.returncode == 0, r.stderr
    assert "SERVER-STARTED" in r.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only stubs")
def test_non_running_interpreter_is_not_chosen(plugin_dir, tmp_path):
    """The Microsoft Store python3 stub is on PATH but exits non-zero."""
    _force_rebuild(plugin_dir)
    r = _run_isolated(plugin_dir, _isolated_path(tmp_path, {"python3": 49}))
    assert r.returncode == 1
    assert "no working python3/python/py" in r.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only stubs")
def test_working_interpreter_after_broken_one_is_chosen(plugin_dir, tmp_path):
    _force_rebuild(plugin_dir)
    path = _isolated_path(tmp_path, {"python3": 49, "python": _VENV_MAKER})
    r = _run_isolated(plugin_dir, path)
    assert r.returncode == 0, r.stderr
    assert "SERVER-STARTED" in r.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only stubs")
def test_working_python3_later_on_path_beats_an_earlier_stub(plugin_dir, tmp_path):
    """WindowsApps is the first user PATH entry; a real install is appended after it."""
    _force_rebuild(plugin_dir)
    path = _isolated_path(tmp_path, {"python3": 49}, {"python3": _VENV_MAKER})
    r = _run_isolated(plugin_dir, path)
    assert r.returncode == 0, r.stderr
    assert "SERVER-STARTED" in r.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only stubs")
def test_extensionless_run_entry_point_starts_server(plugin_dir):
    """.mcp.json launches `run`; it must hand over to run.sh from any CWD."""
    shutil.copy(os.path.join(_PLUGIN_ROOT, "run"), plugin_dir / "run")
    (plugin_dir / "run").chmod(0o755)
    r = subprocess.run(
        [str(plugin_dir / "run")],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=str(plugin_dir.parent),
        env={k: v for k, v in os.environ.items() if not k.startswith(("ARMIS_", "APPSEC_"))},
    )
    assert r.returncode == 0, r.stderr
    assert "SERVER-STARTED" in r.stdout


def _rebuild_with_network_env(plugin_dir, tmp_path, proxy_port):
    """Rebuild the venv with ~/.armis/network.env naming 127.0.0.1:proxy_port.

    Returns the environment pip ran with.
    """
    _force_rebuild(plugin_dir)
    shutil.copy(os.path.join(_PLUGIN_ROOT, "net_config.py"), plugin_dir / "net_config.py")
    home = tmp_path / "home"
    (home / ".armis").mkdir(parents=True)
    (home / ".armis" / "network.env").write_text(
        f"HTTPS_PROXY=http://127.0.0.1:{proxy_port}\nNO_PROXY=.corp\n"
    )
    pip_env = tmp_path / "pip-env"
    system_python = f"""#!/bin/sh
[ "$1" = -c ] && exit 0
[ "$1" = -I ] && exec "{sys.executable}" "$@"
mkdir -p "$3/bin"
printf '#!/bin/sh\\n/usr/bin/env > "{pip_env}"\\n' > "$3/bin/pip"
printf '#!/bin/sh\\n[ "$1" = -c ] \\&\\& exit 0\\necho SERVER-STARTED\\n' > "$3/bin/python"
chmod +x "$3/bin/pip" "$3/bin/python"
"""
    r = subprocess.run(
        [shutil.which("bash"), str(plugin_dir / "run.sh")],
        capture_output=True,
        text=True,
        timeout=30,
        env={"PATH": _isolated_path(tmp_path, {"python3": system_python}), "HOME": str(home)},
    )
    assert r.returncode == 0, r.stderr
    assert "SERVER-STARTED" in r.stdout
    lines = pip_env.read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only stubs")
def test_rebuild_installs_through_the_network_env_proxy(plugin_dir, tmp_path):
    with socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen()
        port = proxy.getsockname()[1]
        env = _rebuild_with_network_env(plugin_dir, tmp_path, port)
    assert env.get("HTTPS_PROXY") == f"http://127.0.0.1:{port}"
    assert env.get("NO_PROXY") == ".corp"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only stubs")
def test_rebuild_goes_direct_when_the_network_env_proxy_is_down(plugin_dir, tmp_path):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
    env = _rebuild_with_network_env(plugin_dir, tmp_path, port)
    assert "HTTPS_PROXY" not in env
