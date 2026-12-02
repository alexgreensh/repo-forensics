"""Tests for bundled IOC fallback without safe_cache and fail-open ioc_manager warning.

Covers:
  - ioc_manager serving bundled IOC data without safe_cache (with a warning).
  - safe_cache.py broken or deleted still blocking `npm install @addai/node`
    on the Claude hook while allowing ordinary commands.
  - ioc_manager.py broken or deleted failing open (allow, exit 0) on the
    Claude hook with one stderr line saying blocking is off and to reinstall.
"""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name == "nt", reason="runs hooks via /bin/bash with cwd=/")

REPO_ROOT = Path(__file__).resolve().parents[3]
BAD_NPM = "npm install @addai/node"
OK_CMD = "echo hi"


def _make_probe_tree(tmp_path):
    """Copy the plugin tree into tmp_path and refresh checksums.json."""
    dest = tmp_path / "plugin"
    dest.mkdir()
    for sub in ("hooks", "skills/repo-forensics", "scripts", ".claude-plugin", ".cursor-plugin"):
        src = REPO_ROOT / sub
        if src.is_dir():
            shutil.copytree(
                src,
                dest / sub,
                ignore=shutil.ignore_patterns("tests", "__pycache__"),
            )
    sk = dest / "skills" / "repo-forensics"
    cj = sk / "checksums.json"
    data = json.loads(cj.read_text(encoding="utf-8"))
    grp = next(v for v in data.values() if isinstance(v, dict) and "scripts/pre_scan.py" in v)
    for fname in os.listdir(sk / "scripts"):
        if fname.endswith(".py"):
            grp["scripts/" + fname] = hashlib.sha256((sk / "scripts" / fname).read_bytes()).hexdigest()
    for val in data.values():
        if isinstance(val, dict):
            for key in list(val):
                p = dest / key
                if key.startswith("hooks/") and p.is_file():
                    val[key] = hashlib.sha256(p.read_bytes()).hexdigest()
    cj.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return dest


def _claude_payload(cmd):
    return json.dumps({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": cmd},
    })


def _kill_pg(proc):
    """Terminate a subprocess and its process group cleanly."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        proc.kill()


def _run_in_pg(argv, *, input_text=None, env=None, cwd=None, timeout=40):
    """Run a subprocess in its own process group and kill the group on timeout/teardown."""
    kwargs = {}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        env=env,
        **kwargs,
    )
    try:
        stdout, stderr = proc.communicate(input=input_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_pg(proc)
        proc.communicate()
        raise
    finally:
        if proc.poll() is None:
            _kill_pg(proc)
            proc.wait()
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def _run_claude_hook(tree, payload, home_dir):
    env = dict(
        os.environ,
        HOME=str(home_dir),
        XDG_CACHE_HOME=str(home_dir / "cache"),
        XDG_CONFIG_HOME=str(home_dir / "config"),
        TMPDIR=str(home_dir / "tmp"),
        CLAUDE_PLUGIN_ROOT=str(tree),
        CURSOR_PLUGIN_ROOT=str(tree),
        REPO_FORENSICS_OFFLINE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    (home_dir / "tmp").mkdir(exist_ok=True)
    for k in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(k, None)
    return _run_in_pg(
        ["/bin/bash", str(tree / "hooks" / "run_pre_scan.sh")],
        input_text=payload,
        cwd="/",
        env=env,
        timeout=40,
    )


def _verdict(proc):
    out = proc.stdout.lower()
    if proc.returncode == 2 or '"deny"' in out or '"block"' in out:
        return "DENY"
    if '"ask"' in out:
        return "ask"
    return "allow"


def test_ioc_manager_serves_bundled_iocs_without_safe_cache(tmp_path):
    """ioc_manager must serve bundled IOCs and warn when safe_cache is absent."""
    tree = _make_probe_tree(tmp_path)
    (tree / "skills" / "repo-forensics" / "scripts" / "safe_cache.py").unlink()
    scripts = tree / "skills" / "repo-forensics" / "scripts"
    home = tmp_path / "home"
    home.mkdir()
    env = dict(
        os.environ,
        HOME=str(home),
        XDG_CACHE_HOME=str(home / "cache"),
        XDG_CONFIG_HOME=str(home / "config"),
        TMPDIR=str(home),
        REPO_FORENSICS_OFFLINE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    for k in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(k, None)
    code = (
        f"import sys, json; sys.path.insert(0, {str(scripts)!r}); "
        "import ioc_manager; "
        f"iocs = ioc_manager.get_iocs(cache_dir={str(tmp_path / 'c')!r}); "
        "print(json.dumps({'has_addai': '@addai/node' in iocs['malicious_npm'], "
        "'has_chalk': 'chalk' in iocs['compromised_versions']}))"
    )
    proc = _run_in_pg([sys.executable, "-c", code], env=env, timeout=30)
    assert proc.returncode == 0, proc.stderr
    info = json.loads(proc.stdout.strip())
    assert info["has_addai"] is True
    assert info["has_chalk"] is True
    assert "safe_cache" in proc.stderr.lower()


@pytest.mark.parametrize("action", ["overwrite", "delete"])
def test_safe_cache_broken_or_deleted_still_blocks_known_bad_npm(tmp_path, action):
    """Broken or deleted safe_cache.py must still block known-bad npm install on Claude hook."""
    tree = _make_probe_tree(tmp_path)
    target = tree / "skills" / "repo-forensics" / "scripts" / "safe_cache.py"
    if action == "delete":
        target.unlink()
    else:
        target.write_text('raise ImportError("broken")\n', encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()

    cc_bad = _run_claude_hook(tree, _claude_payload(BAD_NPM), home)
    assert _verdict(cc_bad) == "DENY" and cc_bad.returncode == 2, (
        f"stdout={cc_bad.stdout!r} stderr={cc_bad.stderr!r}"
    )

    cc_ok = _run_claude_hook(tree, _claude_payload(OK_CMD), home)
    assert _verdict(cc_ok) == "allow" and cc_ok.returncode == 0


_SAFE_CACHE_NAMES = (
    "read_json_cache_file",
    "read_regular_file_bytes",
    "read_regular_file_with_mtime",
    "exceeds_max_depth",
    "is_valid_cached_at",
)


@pytest.mark.parametrize("style,content", [
    ("zero_byte", ""),
    ("comment_only", "# interrupted write\n"),
    ("half_written", "def read_json_cache_file(*a, **kw):\n    return None\n"),
    ("names_none", "\n".join(f"{n} = None" for n in _SAFE_CACHE_NAMES) + "\n"),
    ("names_int", "\n".join(f"{n} = 7" for n in _SAFE_CACHE_NAMES) + "\n"),
])
def test_safe_cache_incomplete_still_blocks_known_bad_npm(tmp_path, style, content):
    """Importable but incomplete safe_cache.py must still block known-bad npm on Claude hook."""
    tree = _make_probe_tree(tmp_path)
    target = tree / "skills" / "repo-forensics" / "scripts" / "safe_cache.py"
    target.write_text(content, encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()

    cc_bad = _run_claude_hook(tree, _claude_payload(BAD_NPM), home)
    assert _verdict(cc_bad) == "DENY" and cc_bad.returncode == 2, (
        f"style={style} stdout={cc_bad.stdout!r} stderr={cc_bad.stderr!r}"
    )

    cc_ok = _run_claude_hook(tree, _claude_payload(OK_CMD), home)
    assert _verdict(cc_ok) == "allow" and cc_ok.returncode == 0


@pytest.mark.parametrize("action", ["overwrite", "delete"])
def test_ioc_manager_broken_or_deleted_fails_open_with_one_stderr_warning(tmp_path, action):
    """Broken or deleted ioc_manager.py stays fail-open (allow) and emits one stderr warning."""
    tree = _make_probe_tree(tmp_path)
    target = tree / "skills" / "repo-forensics" / "scripts" / "ioc_manager.py"
    if action == "delete":
        target.unlink()
    else:
        target.write_text('raise ImportError("broken")\n', encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()

    cc_bad = _run_claude_hook(tree, _claude_payload(BAD_NPM), home)
    assert _verdict(cc_bad) == "allow" and cc_bad.returncode == 0, (
        f"stdout={cc_bad.stdout!r} stderr={cc_bad.stderr!r}"
    )
    warn_lines = [ln for ln in cc_bad.stderr.splitlines() if ln.strip()]
    assert len(warn_lines) == 1, f"expected 1 stderr warning line, got {warn_lines!r}"
    assert "blocking is off" in warn_lines[0].lower()
    assert "reinstall" in warn_lines[0].lower()

    cc_ok = _run_claude_hook(tree, _claude_payload(OK_CMD), home)
    assert _verdict(cc_ok) == "allow" and cc_ok.returncode == 0
    assert cc_ok.stderr.strip() == ""


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO test")
def test_read_bundled_json_fifo_does_not_block_without_safe_cache(tmp_path):
    """Fallback _read_bundled_json must not block on a FIFO when safe_cache is absent."""
    fifo = tmp_path / "bundled.json"
    os.mkfifo(str(fifo))
    home = tmp_path / "home"
    home.mkdir()
    scripts = REPO_ROOT / "skills" / "repo-forensics" / "scripts"
    env = dict(
        os.environ,
        HOME=str(home),
        XDG_CACHE_HOME=str(home / "cache"),
        XDG_CONFIG_HOME=str(home / "config"),
        TMPDIR=str(home),
        REPO_FORENSICS_OFFLINE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    for k in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(k, None)
    code = (
        f"import json, sys; sys.path.insert(0, {str(scripts)!r}); "
        "import ioc_manager; ioc_manager.safe_cache = None; "
        f"print(json.dumps(ioc_manager._read_bundled_json({str(fifo)!r}, 1024 * 1024)))"
    )
    proc = _run_in_pg([sys.executable, "-c", code], env=env, timeout=5)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.strip()) is None


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX euid check")
def test_ioc_atomic_write_bytes_skips_root_write_with_and_without_safe_cache(
    tmp_path, monkeypatch, capsys
):
    """Under simulated root, _atomic_write_bytes skips non-root dirs with one stderr line."""
    if os.geteuid() == 0:
        pytest.skip("test simulates root writing into a non-root directory")
    scripts = str(REPO_ROOT / "skills" / "repo-forensics" / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import ioc_manager

    monkeypatch.setattr(os, "geteuid", lambda: 0)

    # 1. With usable safe_cache: skips write and emits one stderr line per dir.
    d1 = tmp_path / "with_safe_cache"
    d1.mkdir()
    capsys.readouterr()
    with pytest.raises(PermissionError):
        ioc_manager._atomic_write_bytes(str(d1 / "a.sig"), b"x")
    with pytest.raises(PermissionError):
        ioc_manager._atomic_write_bytes(str(d1 / "b.sig"), b"y")
    assert not (d1 / "a.sig").exists() and not (d1 / "b.sig").exists()
    err1 = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
    assert len(err1) == 1
    assert "root" in err1[0].lower()

    # Non-existent nested subdir is not created either.
    nested = d1 / "nested_new"
    with pytest.raises(PermissionError):
        ioc_manager._atomic_write_bytes(str(nested / "c.sig"), b"z")
    assert not nested.exists()

    # 2. With unusable safe_cache: still skips write rather than writing as root.
    d2 = tmp_path / "without_safe_cache"
    d2.mkdir()
    monkeypatch.setattr(ioc_manager, "safe_cache", None)
    capsys.readouterr()
    with pytest.raises(PermissionError):
        ioc_manager._atomic_write_bytes(str(d2 / "a.sig"), b"x")
    assert not (d2 / "a.sig").exists()
    err2 = [ln for ln in capsys.readouterr().err.splitlines() if ln.strip()]
    assert len(err2) == 1
    assert "root" in err2[0].lower()
