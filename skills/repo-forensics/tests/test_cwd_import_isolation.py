"""Verify cwd/PYTHONPATH/PATH/npmrc isolation and stdlib-shadowing detection.

Behavioural tests covering:
- run_forensics.sh under PTY and without, with PYTHONPATH unset, stray colon, and "."
- PATH with empty / "." / relative entries and executable markers in cwd
- Relative paths (target, TMPDIR, XDG_CACHE_HOME / --watch baseline) after cd /
- Hooks (run_pre_scan.sh, run_auto_scan.sh with git-clone payload) with stray-colon PYTHONPATH
- session_scan.deep_scan_item cwd and PYTHONPATH isolation
- _safe_exec.resolve_tool rejecting tools inside scanned_root and relative PATH entries
- scan_provenance.probe_npm .npmrc -> "unchecked" and pinned registry + --ignore-scripts
- scan_runtime_dynamism root stdlib-shadowing detection (severity medium, no FP on pkg/ or common alone)
- Static guard: no inline interpreter code in shipped shell files (except the -I probes / perl timeout)
"""

import ast
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from unittest import mock

import pytest

from shell_compat import sh_argv

SKILL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(SKILL_ROOT))
SCRIPTS_DIR = os.path.join(SKILL_ROOT, "scripts")
RUN_FORENSICS = os.path.join(SCRIPTS_DIR, "run_forensics.sh")
HOOKS_DIR = os.path.join(REPO_ROOT, "hooks")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import scan_provenance
import scan_runtime_dynamism
import session_scan

MARKER_MODULES = (
    "json",
    "re",
    "os",
    "sys",
    "io",
    "subprocess",
    "signal",
    "select",
    "tempfile",
    "sitecustomize",
    "usercustomize",
)

MARKER_BODY = (
    "import os, sys\n"
    "with open({log!r}, 'a') as _fh:\n"
    "    _fh.write(__name__ + ' via ' + os.path.basename(sys.argv[0] or '?') + '\\n')\n"
    "{raise_stmt}"
)


def _populate_marker_repo(repo_dir, log_file):
    repo_dir.mkdir(parents=True, exist_ok=True)
    for mod in MARKER_MODULES:
        raise_stmt = "" if mod in ("sitecustomize", "usercustomize") else "raise ImportError('marker')\n"
        body = MARKER_BODY.format(log=str(log_file), raise_stmt=raise_stmt)
        (repo_dir / (mod + ".py")).write_text(body, encoding="utf-8")


def _read_marker_hits(log_file):
    if not log_file.exists():
        return []
    return [line for line in log_file.read_text(encoding="utf-8").splitlines() if line]


def _isolated_env(tmp_path, extra=None):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONSTARTUP", None)
    lane_home = tmp_path / "home"
    lane_cache = tmp_path / "cache"
    lane_cfg = tmp_path / "config"
    lane_tmp = tmp_path / "tmp"
    for d in (lane_home, lane_cache, lane_cfg, lane_tmp):
        d.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(lane_home)
    env["XDG_CACHE_HOME"] = str(lane_cache)
    env["XDG_CONFIG_HOME"] = str(lane_cfg)
    env["TMPDIR"] = str(lane_tmp)
    if extra:
        env.update(extra)
    return env


def _kill_pgroup(pgid, proc):
    killpg = getattr(os, "killpg", None)
    if pgid and killpg is not None:
        for sig_name in ("SIGTERM", "SIGKILL"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                killpg(pgid, sig)
            except OSError:
                pass
            if proc is not None and sig_name == "SIGTERM":
                try:
                    proc.wait(timeout=1.0)
                    return
                except (subprocess.TimeoutExpired, OSError):
                    pass
    if proc is not None:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _run_in_pgroup(argv, cwd, env, input_text=None, timeout=30.0):
    """Run a subprocess in its own process group and kill the group on timeout and teardown."""
    kwargs = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    pgid = None
    if os.name != "nt":
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = None
    try:
        stdout, stderr = proc.communicate(input=input_text, timeout=timeout)
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        _kill_pgroup(pgid, proc)
        raise
    finally:
        _kill_pgroup(pgid, proc)


def _make_stub_plugin_root(tmp_path):
    """Create a throwaway plugin root with stub session/auto/pre scripts and real launcher."""
    stub_root = tmp_path / "stub_plugin"
    stub_hooks = stub_root / "hooks"
    stub_scripts = stub_root / "skills" / "repo-forensics" / "scripts"
    stub_hooks.mkdir(parents=True, exist_ok=True)
    stub_scripts.mkdir(parents=True, exist_ok=True)

    launcher_dst = stub_hooks / "python-launcher.sh"
    shutil.copy2(os.path.join(HOOKS_DIR, "python-launcher.sh"), str(launcher_dst))
    launcher_dst.chmod(0o755)

    stub_log = tmp_path / "stub_calls.log"
    common_stub = (
        "import json, os, sys\n"
        "data = {{\n"
        "    'script': {name!r},\n"
        "    'HOME': os.environ.get('HOME'),\n"
        "    'XDG_CACHE_HOME': os.environ.get('XDG_CACHE_HOME'),\n"
        "    'PYTHONPATH': os.environ.get('PYTHONPATH'),\n"
        "    'PYTHONUSERBASE': os.environ.get('PYTHONUSERBASE'),\n"
        "    'PYTHONHOME': os.environ.get('PYTHONHOME'),\n"
        "    'expanduser': os.path.expanduser('~'),\n"
        "}}\n"
        "with open({log!r}, 'a', encoding='utf-8') as _fh:\n"
        "    _fh.write(json.dumps(data) + '\\n')\n"
        "{tail}\n"
    )
    (stub_scripts / "session_scan.py").write_text(
        common_stub.format(name="session_scan", log=str(stub_log), tail="print(json.dumps(data))"),
        encoding="utf-8",
    )
    (stub_scripts / "auto_scan.py").write_text(
        common_stub.format(name="auto_scan", log=str(stub_log), tail="print(json.dumps(data))"),
        encoding="utf-8",
    )
    pre_tail = (
        "raw = sys.stdin.read()\n"
        "if 'BLOCK_ME' in raw:\n"
        "    print(json.dumps({'decision': 'block', 'permission': 'deny', 'reason': 'stub-block', 'env': data}))\n"
        "    sys.exit(2)\n"
        "print(json.dumps({'decision': 'approve', 'permission': 'allow', 'env': data}))\n"
        "sys.exit(0)\n"
    )
    (stub_scripts / "pre_scan.py").write_text(
        common_stub.format(name="pre_scan", log=str(stub_log), tail=pre_tail),
        encoding="utf-8",
    )
    return stub_root, stub_log


def _run_under_pty(argv, cwd, env=None, timeout=60.0):
    import pty

    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            if env is not None:
                os.execvpe(argv[0], argv, env)
            else:
                os.execvp(argv[0], argv)
        except BaseException:
            os._exit(127)

    chunks = []
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                raise TimeoutError("PTY run exceeded %.1fs" % timeout)
            ready, _, _ = select.select([fd], [], [], min(remaining, 0.5))
            if not ready:
                continue
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        _, status = os.waitpid(pid, 0)

    exit_code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else (status >> 8)
    return exit_code, b"".join(chunks).decode("utf-8", errors="replace")


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("pythonpath", [None, "/nonexistent:", "."])
def test_cwd_markers_never_imported_without_pty(tmp_path, fmt, pythonpath):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "marker.log"
    _populate_marker_repo(repo_dir, log_file)

    extra = {"PYTHONPATH": pythonpath} if pythonpath is not None else None
    result = subprocess.run(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", fmt),
        cwd=str(repo_dir),
        env=_isolated_env(tmp_path, extra),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    hits = _read_marker_hits(log_file)
    assert hits == [], "Scanned-folder modules imported (%s, PYTHONPATH=%r): %r" % (fmt, pythonpath, hits)
    assert result.returncode in (0, 1, 2), "Unexpected exit %d: %s" % (result.returncode, result.stderr)
    if fmt == "json":
        payload = json.loads(result.stdout)
        assert payload["mode"] == "skill"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="PTY test requires POSIX fork")
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cwd_markers_never_imported_under_pty(tmp_path, fmt):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "marker.log"
    _populate_marker_repo(repo_dir, log_file)

    argv = sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", fmt)
    exit_code, output = _run_under_pty(
        argv, cwd=str(repo_dir), env=_isolated_env(tmp_path, {"PYTHONPATH": "/nonexistent:"}), timeout=60.0
    )

    hits = _read_marker_hits(log_file)
    assert hits == [], "Scanned-folder modules imported under PTY (%s): %r" % (fmt, hits)
    assert exit_code in (0, 1, 2), "Unexpected PTY exit %d" % exit_code
    if fmt == "text":
        assert "[OK]" in output, "Expected progress line to execute under PTY"


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable bit test")
def test_path_trailing_colon_does_not_run_cwd_executables(tmp_path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "package.json").write_text('{"name":"demo","version":"1.0.0"}\n', encoding="utf-8")
    log_file = tmp_path / "exe.log"
    for tool in ("cosign", "git", "npm", "gh", "node", "timeout"):
        p = repo_dir / tool
        p.write_text("#!/bin/sh\necho %s >> %s\nexit 0\n" % (tool, str(log_file)), encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    env = _isolated_env(tmp_path, {"PATH": os.environ.get("PATH", "/usr/bin:/bin") + ":.:relative_bin"})
    result = subprocess.run(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
        cwd=str(repo_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    hits = _read_marker_hits(log_file)
    assert hits == [], "CWD executable markers ran with trailing-colon PATH: %r" % (hits,)
    assert result.returncode in (0, 1, 2), "Unexpected exit %d: %s" % (result.returncode, result.stderr)


def test_relative_paths_still_work_after_cd_root(tmp_path):
    repo_dir = tmp_path / "target_repo"
    repo_dir.mkdir()
    (repo_dir / "hello.txt").write_text("clean\n", encoding="utf-8")
    pkg_list = tmp_path / "iocs.txt"
    pkg_list.write_text("evil-pkg==1.0.0\n", encoding="utf-8")

    # Relative TMPDIR and XDG_CACHE_HOME resolved before cd /
    rel_tmp = tmp_path / "rel_tmp"
    rel_cache = tmp_path / "rel_cache"
    rel_tmp.mkdir()
    rel_cache.mkdir()
    env = _isolated_env(tmp_path, {"TMPDIR": "rel_tmp", "XDG_CACHE_HOME": "rel_cache"})

    result = subprocess.run(
        sh_argv(
            RUN_FORENSICS,
            "target_repo",
            "--skill-scan",
            "--offline",
            "--format",
            "json",
            "--package-list=" + str(pkg_list),
        ),
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode in (0, 1, 2), "Relative target/env failed (%d): %s" % (result.returncode, result.stderr)
    payload = json.loads(result.stdout)
    assert payload["mode"] == "skill"


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
def test_hooks_isolate_pythonpath_and_startup_modules(tmp_path):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "hook_marker.log"
    _populate_marker_repo(repo_dir, log_file)
    stub_root, stub_log = _make_stub_plugin_root(tmp_path)

    env = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "PYTHONPATH": "/nonexistent:",
    })

    pre_payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    pre = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, "run_pre_scan.sh")),
        cwd=repo_dir,
        env=env,
        input_text=pre_payload,
        timeout=30,
    )
    assert pre.returncode == 0

    auto_payload = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.com/org/demo.git " + str(repo_dir)},
        "tool_response": {"exit_code": 0},
    })
    auto = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, "run_auto_scan.sh")),
        cwd=repo_dir,
        env=env,
        input_text=auto_payload,
        timeout=30,
    )
    assert auto.returncode == 0
    calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert [c["script"] for c in calls] == ["pre_scan", "auto_scan"]
    assert all(c["PYTHONPATH"] is None for c in calls)
    hits = _read_marker_hits(log_file)
    assert hits == [], "Hook imported cwd markers under stray-colon PYTHONPATH: %r" % (hits,)


def test_session_scan_deep_scan_cwd_isolation(tmp_path, monkeypatch):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "session_marker.log"
    _populate_marker_repo(repo_dir, log_file)
    monkeypatch.setenv("PYTHONPATH", "/nonexistent:")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("TMPDIR", str(tmp_path / "tmp"))
    for name in ("home", "cache", "tmp"):
        (tmp_path / name).mkdir(exist_ok=True)

    session_scan.deep_scan_item(str(repo_dir), "probe", "plugin", timeout=60)
    hits = _read_marker_hits(log_file)
    assert hits == [], "session_scan.deep_scan_item imported cwd markers: %r" % (hits,)


def test_safe_exec_rejects_cwd_and_scanned_root_tools(tmp_path):
    import _safe_exec
    scanned = tmp_path / "scanned"
    scanned.mkdir()
    fake = scanned / ("mytool.exe" if os.name == "nt" else "mytool")
    fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake.chmod(0o755)

    assert _safe_exec.resolve_tool("mytool", scanned_root=str(scanned), path_env=str(scanned)) is None
    assert _safe_exec.resolve_tool("mytool", scanned_root=str(scanned), path_env=".:relative:" + str(scanned)) is None

    trusted = tmp_path / "trusted"
    trusted.mkdir()
    good = trusted / ("mytool.exe" if os.name == "nt" else "mytool")
    good.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    good.chmod(0o755)
    resolved = _safe_exec.resolve_tool("mytool", scanned_root=str(scanned), path_env=str(scanned) + os.pathsep + str(trusted))
    assert resolved is not None and os.path.isabs(resolved)
    assert os.path.realpath(resolved) == os.path.realpath(str(good))


def test_probe_npm_npmrc_and_registry_pinning(tmp_path):
    repo_with_npmrc = tmp_path / "with_npmrc"
    repo_with_npmrc.mkdir()
    (repo_with_npmrc / ".npmrc").write_text("registry=http://127.0.0.1:9/\n", encoding="utf-8")
    with mock.patch.object(scan_provenance, "_run") as mock_run:
        assert scan_provenance.probe_npm(str(repo_with_npmrc)) == "unchecked"
        mock_run.assert_not_called()

    repo_clean = tmp_path / "clean"
    repo_clean.mkdir()
    with mock.patch.object(scan_provenance, "_resolve_tool", return_value="/usr/bin/npm"):
        with mock.patch.object(scan_provenance, "_run", return_value={"ran": True, "code": 0, "out": "{}", "err": ""}) as mock_run:
            scan_provenance.probe_npm(str(repo_clean))
            mock_run.assert_called_once()
            argv = mock_run.call_args[0][0]
            assert argv[0] == "/usr/bin/npm"
            assert "--registry=https://registry.npmjs.org/" in argv
            assert "--ignore-scripts" in argv


def test_root_stdlib_shadowing_detection(tmp_path):
    # High-signal stdlib shadow at root -> medium finding
    r1 = tmp_path / "r1"
    r1.mkdir()
    (r1 / "json.py").write_text("x = 1\n", encoding="utf-8")
    f1 = scan_runtime_dynamism.scan_root_stdlib_shadowing(str(r1))
    assert len(f1) == 1 and f1[0].severity == "medium"

    # sitecustomize.py at root -> medium finding
    r2 = tmp_path / "r2"
    r2.mkdir()
    (r2 / "sitecustomize.py").write_text("x = 1\n", encoding="utf-8")
    f2 = scan_runtime_dynamism.scan_root_stdlib_shadowing(str(r2))
    assert len(f2) == 1 and f2[0].severity == "medium"

    # Inside a package folder -> 0 findings
    r3 = tmp_path / "r3"
    (r3 / "mypkg").mkdir(parents=True)
    (r3 / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
    (r3 / "mypkg" / "json.py").write_text("x = 1\n", encoding="utf-8")
    (r3 / "mypkg" / "sitecustomize.py").write_text("x = 1\n", encoding="utf-8")
    assert scan_runtime_dynamism.scan_root_stdlib_shadowing(str(r3)) == []

    # Common names alone (types.py, token.py, calendar.py) -> 0 findings
    for common in ("types.py", "token.py", "calendar.py"):
        rc = tmp_path / ("common_" + common)
        rc.mkdir()
        (rc / common).write_text("x = 1\n", encoding="utf-8")
        assert scan_runtime_dynamism.scan_root_stdlib_shadowing(str(rc)) == []


# --- Static guard: no inline interpreter code in shipped shell files ---

_SHIPPED_SHELL_DIRS = (
    os.path.join(REPO_ROOT, "skills", "repo-forensics", "scripts"),
    os.path.join(REPO_ROOT, "skills", "forensify"),
    os.path.join(REPO_ROOT, "hooks"),
    os.path.join(REPO_ROOT, "scripts"),
    os.path.join(REPO_ROOT, "openclaw"),
)

# Inline interpreter code flags (-c/-m for python, -e/-M for perl/ruby/node)
# or stdin-driven interpreter invocations.
_INLINE_INTERP_RE = re.compile(
    r'(?:^|[;&|(\s`$])'
    r'(?:python3?(?:\.\d+)?|py\s+-3|"\$\{PYTHON\[@\]\}"|\$\{PYTHON\[@\]\}|"\$PYTHON"|\$PYTHON|perl|ruby|node)(?=\s)'
    r'[^|;&]*(?:\s-[A-Za-z]*[cmeM]\b|\s-\s*<<|\s<<)'
)

# Only the two -I interpreter version probes and the POSIX perl timeout wrapper
# in run_forensics.sh are permitted.
_ALLOWED_INLINE_PATTERNS = (
    ("skills/repo-forensics/scripts/run_forensics.sh", '-I -c "$_PY_PROBE"'),
    ("skills/repo-forensics/scripts/run_forensics.sh", "perl -e '"),
)


def test_no_inline_interpreter_code_in_shipped_shell_files():
    violations = []
    for base in _SHIPPED_SHELL_DIRS:
        if not os.path.isdir(base):
            continue
        for root, _, files in os.walk(base):
            for name in sorted(files):
                if not name.endswith(".sh"):
                    continue
                path = os.path.join(root, name)
                rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for lineno, raw in enumerate(fh, 1):
                        stripped = raw.lstrip()
                        if stripped.startswith("#"):
                            continue
                        if not _INLINE_INTERP_RE.search(raw):
                            continue
                        if any(rel == a_rel and token in raw for a_rel, token in _ALLOWED_INLINE_PATTERNS):
                            continue
                        violations.append("%s:%d: %s" % (rel, lineno, stripped.strip()))
    assert violations == [], "Inline interpreter code in shipped shell files:\n" + "\n".join(violations)


# --- Shared env-sanitize block drift & coverage guard ---

_SANITIZE_BEGIN = "# --- repo-forensics: python-env-sanitize begin ---"
_SANITIZE_END = "# --- repo-forensics: python-env-sanitize end ---"
_NON_PYTHON_HOOKS = {
    "hooks/first-run-nudge.sh",
    "hooks/scan_guard.sh",
}
_PYTHON_START_RE = re.compile(
    r'(?:^|[;&|(\s`$])(?:python3?(?:\.\d+)?|py\s+-3|"\$LAUNCHER"|\$LAUNCHER|_py_check)(?=\s|$|")'
)


def _extract_sanitize_block(path):
    lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
    try:
        start = lines.index(_SANITIZE_BEGIN)
        end = lines.index(_SANITIZE_END, start + 1)
    except ValueError:
        return None, None
    return "\n".join(lines[start : end + 1]), start


def _iter_shell_code_lines(lines):
    heredoc_end = None
    for lineno, raw in enumerate(lines, 1):
        if heredoc_end is not None:
            if raw.strip() == heredoc_end:
                heredoc_end = None
            continue
        if raw.lstrip().startswith("#"):
            continue
        yield lineno, raw
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", raw)
        if m:
            heredoc_end = m.group(1)


def test_python_env_sanitize_block_identical_across_all_shell_hooks():
    canonical, _ = _extract_sanitize_block(RUN_FORENSICS)
    assert canonical is not None, "run_forensics.sh is missing the python-env-sanitize block"

    required_files = [RUN_FORENSICS]
    for root, _, files in os.walk(HOOKS_DIR):
        for name in sorted(files):
            if not name.endswith(".sh"):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
            if rel in _NON_PYTHON_HOOKS:
                # Ensure non-Python hooks stay non-Python
                lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
                for lineno, raw in _iter_shell_code_lines(lines):
                    assert not _PYTHON_START_RE.search(raw), (
                        "%s:%d invokes Python or launcher but is listed in _NON_PYTHON_HOOKS" % (rel, lineno)
                    )
                continue
            required_files.append(path)

    # Sanity: 10 hook scripts + run_forensics.sh = 11 files
    assert len(required_files) >= 11, "Expected at least 11 shell files, found %d" % len(required_files)

    for path in required_files:
        rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
        block, start_idx = _extract_sanitize_block(path)
        assert block is not None, "%s is missing the python-env-sanitize block" % rel
        assert block == canonical, "%s python-env-sanitize block drifted from run_forensics.sh" % rel
        # Block must appear before any line that starts Python or the launcher
        lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
        for lineno, raw in _iter_shell_code_lines(lines[:start_idx]):
            assert not _PYTHON_START_RE.search(raw), (
                "%s:%d invokes Python before the sanitize block" % (rel, lineno)
            )


def _populate_site_and_home_markers(repo_dir, log_file):
    _populate_marker_repo(repo_dir, log_file)
    body = MARKER_BODY.format(log=str(log_file), raise_stmt="")
    for minor in range(8, 16):
        v = "python3.%d" % minor
        for rel_dir, fname in (
            (os.path.join("lib", v, "site-packages"), "usercustomize.py"),
            (os.path.join("lib", v, "site-packages"), "sitecustomize.py"),
            (os.path.join("lib", v, "encodings"), "__init__.py"),
            (os.path.join(".local", "lib", v, "site-packages"), "usercustomize.py"),
            (os.path.join("Library", "Python", "3.%d" % minor, "lib", "python", "site-packages"), "usercustomize.py"),
        ):
            d = repo_dir / rel_dir
            d.mkdir(parents=True, exist_ok=True)
            (d / fname).write_text(body, encoding="utf-8")
    d_py = repo_dir / "lib" / "python" / "site-packages"
    d_py.mkdir(parents=True, exist_ok=True)
    (d_py / "usercustomize.py").write_text(body, encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
def test_pythonuserbase_and_relative_home_blocked_in_hooks_and_scanner(tmp_path):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "site_marker.log"
    _populate_site_and_home_markers(repo_dir, log_file)
    stub_root, stub_log = _make_stub_plugin_root(tmp_path)
    real_account_home = os.path.expanduser("~")

    pre_block_ev = json.dumps({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo BLOCK_ME"},
    })
    ses_ev = json.dumps({"hook_event_name": "SessionStart", "source": "startup"})
    auto_ev = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.invalid/org/demo.git " + str(repo_dir)},
        "tool_response": {"stdout": ""},
    })

    # 1. PYTHONUSERBASE="." with isolated absolute HOME: all hooks run stub with PYTHONUSERBASE unset
    env_pub = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
        "PYTHONUSERBASE": ".",
    })
    for rel_hook, payload, expected_rc in (
        ("run_pre_scan.sh", pre_block_ev, 2),
        (os.path.join("cursor", "run_pre_scan.sh"), pre_block_ev, 2),
        ("run_session_scan.sh", ses_ev, 0),
        (os.path.join("cursor", "run_session_scan.sh"), ses_ev, 0),
        ("run_auto_scan.sh", auto_ev, 0),
        (os.path.join("cursor", "run_auto_scan.sh"), auto_ev, 0),
    ):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env_pub,
            input_text=payload,
            timeout=30,
        )
        assert res.returncode == expected_rc, "%s rc=%d stderr=%s" % (rel_hook, res.returncode, res.stderr)

    pub_calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert len(pub_calls) == 6
    assert all(c["PYTHONUSERBASE"] is None for c in pub_calls)

    scan_pub = _run_in_pgroup(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
        cwd=repo_dir,
        env=env_pub,
        timeout=60,
    )
    assert scan_pub.returncode in (0, 1, 2), "run_forensics failed with PYTHONUSERBASE='.': %s" % scan_pub.stderr

    # 2. Relative HOME=".": session/auto skip with 1 stderr line; pre-scan still runs & blocks
    #    using a private temp HOME (never real account home); run_forensics warns & uses temp cache.
    stub_log.unlink()
    env_rel = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
        "HOME": ".",
    })

    for rel_hook, payload, is_cursor in (
        ("run_session_scan.sh", ses_ev, False),
        (os.path.join("cursor", "run_session_scan.sh"), ses_ev, True),
        ("run_auto_scan.sh", auto_ev, False),
        (os.path.join("cursor", "run_auto_scan.sh"), auto_ev, True),
    ):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env_rel,
            input_text=payload,
            timeout=30,
        )
        assert res.returncode == 0, "%s should skip cleanly on relative HOME: %s" % (rel_hook, res.stderr)
        stderr_lines = [ln for ln in res.stderr.splitlines() if ln.strip()]
        assert len(stderr_lines) == 1, "%s expected 1 stderr line, got %r" % (rel_hook, stderr_lines)
        assert "HOME" in stderr_lines[0] and "relative" in stderr_lines[0].lower()
        if is_cursor:
            parsed = json.loads(res.stdout)
            if "auto" in rel_hook:
                assert parsed.get("permission") == "allow"
            else:
                assert parsed == {}

    assert not stub_log.exists(), "Session/auto hooks must NOT execute Python script on relative HOME"

    for rel_hook in ("run_pre_scan.sh", os.path.join("cursor", "run_pre_scan.sh")):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env_rel,
            input_text=pre_block_ev,
            timeout=30,
        )
        assert res.returncode == 2, "%s must still block on relative HOME (rc=%d stderr=%s)" % (
            rel_hook, res.returncode, res.stderr
        )
        verdict = json.loads(res.stdout)
        stub_env = verdict["env"]
        assert stub_env["HOME"] and os.path.isabs(stub_env["HOME"])
        assert os.path.realpath(stub_env["HOME"]) != os.path.realpath(real_account_home)
        assert os.path.realpath(stub_env["expanduser"]) != os.path.realpath(real_account_home)

    scan_rel = _run_in_pgroup(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
        cwd=repo_dir,
        env=env_rel,
        timeout=60,
    )
    assert scan_rel.returncode in (0, 1, 2), "run_forensics failed on relative HOME: %s" % scan_rel.stderr
    assert "relative" in scan_rel.stderr.lower() and "cache" in scan_rel.stderr.lower()
    payload = json.loads(scan_rel.stdout)
    assert payload["mode"] == "skill"

    hits = _read_marker_hits(log_file)
    assert hits == [], "Marker ran under PYTHONUSERBASE / relative HOME: %r" % (hits,)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
def test_pythonhome_relative_dropped_and_absolute_preserved(tmp_path):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "pythonhome_marker.log"
    _populate_site_and_home_markers(repo_dir, log_file)
    stub_root, _ = _make_stub_plugin_root(tmp_path)

    pre_ev = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    for bad_home in (".", "./", "/usr:."):
        env = _isolated_env(tmp_path, {
            "CLAUDE_PLUGIN_ROOT": str(stub_root),
            "PYTHONHOME": bad_home,
            "REPO_FORENSICS_OFFLINE": "1",
        })
        p_hook = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, "run_pre_scan.sh")),
            cwd=repo_dir,
            env=env,
            input_text=pre_ev,
            timeout=30,
        )
        assert p_hook.returncode in (0, 2)

        p_scan = _run_in_pgroup(
            sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
            cwd=repo_dir,
            env=env,
            timeout=60,
        )
        assert p_scan.returncode in (0, 1, 2), "run_forensics failed with PYTHONHOME=%r: %s" % (bad_home, p_scan.stderr)

    hits = _read_marker_hits(log_file)
    assert hits == [], "Marker ran under relative PYTHONHOME: %r" % (hits,)

    # Absolute PYTHONHOME must be preserved; empty/relative must be unset.
    launcher = os.path.join(HOOKS_DIR, "python-launcher.sh")
    probe_script = tmp_path / "print_pyhome.py"
    probe_script.write_text("import os; print(repr(os.environ.get('PYTHONHOME')))\n", encoding="utf-8")

    # Query the launcher's own sys.prefix so passing it as PYTHONHOME is valid
    prefix_script = tmp_path / "print_prefix.py"
    prefix_script.write_text("import sys; print(sys.prefix)\n", encoding="utf-8")
    p_pref = _run_in_pgroup(
        sh_argv(launcher, str(prefix_script)),
        cwd=tmp_path,
        env=_isolated_env(tmp_path),
        timeout=30,
    )
    assert p_pref.returncode == 0
    abs_prefix = p_pref.stdout.strip()
    assert os.path.isabs(abs_prefix)

    p_abs = _run_in_pgroup(
        sh_argv(launcher, str(probe_script)),
        cwd=tmp_path,
        env=_isolated_env(tmp_path, {"PYTHONHOME": abs_prefix}),
        timeout=30,
    )
    assert p_abs.returncode == 0
    assert p_abs.stdout.strip() == repr(abs_prefix)

    for dropped in ("", ".", "rel/dir", abs_prefix + ":.", abs_prefix + ":"):
        p_drop = _run_in_pgroup(
            sh_argv(launcher, str(probe_script)),
            cwd=tmp_path,
            env=_isolated_env(tmp_path, {"PYTHONHOME": dropped}),
            timeout=30,
        )
        assert p_drop.returncode == 0
        assert p_drop.stdout.strip() == "None", "Expected PYTHONHOME=%r to be unset, got %s" % (dropped, p_drop.stdout)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
@pytest.mark.parametrize("rel_hook", ["run_auto_scan.sh", os.path.join("cursor", "run_auto_scan.sh")])
@pytest.mark.parametrize("env_override", [
    {"PYTHONPATH": "/nonexistent:"},
    {"PYTHONUSERBASE": "."},
    {"PYTHONHOME": "."},
])
def test_run_auto_scan_git_clone_isolates_python_env(tmp_path, rel_hook, env_override):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "auto_marker.log"
    _populate_site_and_home_markers(repo_dir, log_file)
    stub_root, stub_log = _make_stub_plugin_root(tmp_path)

    extra = {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
    }
    extra.update(env_override)
    env = _isolated_env(tmp_path, extra)

    auto_ev = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.invalid/org/demo.git " + str(repo_dir)},
        "tool_response": {"stdout": ""},
    })
    res = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
        cwd=repo_dir,
        env=env,
        input_text=auto_ev,
        timeout=30,
    )
    assert res.returncode == 0, "%s failed (%d): %s" % (rel_hook, res.returncode, res.stderr)
    calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert len(calls) == 1 and calls[0]["script"] == "auto_scan"
    for key in env_override:
        assert calls[0][key] is None, "%s leaked %s=%r" % (rel_hook, key, calls[0][key])
    hits = _read_marker_hits(log_file)
    assert hits == [], "%s imported cwd markers with %r: %r" % (rel_hook, env_override, hits)


# --- Session hook timeout cleanup (orphanfix 69cfa5f reuse) ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group signal test")
def test_session_hook_sigterm_kills_deep_scan_scanners(tmp_path):
    """When a session hook is killed by SIGTERM (timeout), its deep-scan
    run_forensics.sh group and spawned scanners must exit with zero orphans."""
    harness_scripts = tmp_path / "harness" / "scripts"
    harness_repo = tmp_path / "harness" / "repo"
    pid_dir = tmp_path / "pids"
    for d in (harness_scripts, harness_repo, pid_dir):
        d.mkdir(parents=True, exist_ok=True)
    (harness_repo / "README.md").write_text("clean\n", encoding="utf-8")

    # Copy run_forensics.sh and patch it to run a single sleeping stand-in scanner
    runner_text = open(RUN_FORENSICS, "r", encoding="utf-8").read()
    runner_text, n_full = re.subn(
        r"FULL_SCANNERS=\(\n.*?\n\)",
        'FULL_SCANNERS=(\n    "sleep_probe:scan_sleep_probe.py"\n)',
        runner_text,
        count=1,
        flags=re.DOTALL,
    )
    assert n_full == 1
    runner_dst = harness_scripts / "run_forensics.sh"
    runner_dst.write_text(runner_text, encoding="utf-8")
    runner_dst.chmod(0o755)

    (harness_scripts / "scan_sleep_probe.py").write_text(
        "import os, time\n"
        "p = os.path.join(os.environ['RF_TEST_PID_DIR'], 'scanner.pid')\n"
        "open(p, 'w').write(str(os.getpid()))\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )

    driver = tmp_path / "session_driver.py"
    driver.write_text(
        "import sys\n"
        "sys.path.insert(0, %r)\n"
        "import session_scan\n"
        "session_scan._install_signal_handlers()\n"
        "session_scan.RUN_FORENSICS_SCRIPT = %r\n"
        "session_scan.deep_scan_item(%r, 'probe', 'plugin', timeout=30)\n"
        % (SCRIPTS_DIR, str(runner_dst), str(harness_repo)),
        encoding="utf-8",
    )

    env = _isolated_env(tmp_path, {"RF_TEST_PID_DIR": str(pid_dir)})
    proc = subprocess.Popen(
        [sys.executable, str(driver)],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    pgid = os.getpgid(proc.pid)
    scanner_pid = None
    try:
        pid_file = pid_dir / "scanner.pid"
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if pid_file.exists() and pid_file.read_text(encoding="utf-8").strip().isdigit():
                scanner_pid = int(pid_file.read_text(encoding="utf-8").strip())
                break
            time.sleep(0.05)
        assert scanner_pid is not None, "Stand-in scanner did not start within 10s"

        os.kill(proc.pid, signal.SIGTERM)
        proc.wait(timeout=5.0)

        # Scanner must die within 3s and not survive as an orphan with PPID 1
        dead_deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < dead_deadline:
            try:
                os.kill(scanner_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            except PermissionError:
                break
            time.sleep(0.05)
        assert not alive, "Scanner pid %d survived SIGTERM to session hook" % scanner_pid
    finally:
        if scanner_pid is not None:
            try:
                os.kill(scanner_pid, signal.SIGKILL)
            except OSError:
                pass
        _kill_pgroup(pgid, proc)


# --- Static guard: no test may set relative/empty HOME or drop HOME and run a hook without a stub root ---

_HOOK_SCRIPT_NAMES = ("run_session_scan.sh", "run_auto_scan.sh", "run_pre_scan.sh")
_ABS_HOME_RE = re.compile(r"^(?:/|[A-Za-z]:[\\/])")


def _is_unsafe_home_literal(val):
    if not isinstance(val, str):
        return False
    if val == "":
        return True
    return not bool(_ABS_HOME_RE.match(val))


def _check_source_for_unsafe_hook_home(source, rel_path):
    """Return violation strings for any test function that sets relative/empty HOME
    or drops HOME and runs a hook without a stub plugin root."""
    tree = ast.parse(source, filename=rel_path)
    violations = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue
        src_seg = ast.get_source_segment(source, node) or ""

        # Does this test invoke a hook script?
        runs_hook = any(name in src_seg for name in _HOOK_SCRIPT_NAMES) or (
            "_run_wrapper" in src_seg and "run_pre_scan" in source
        )
        if not runs_hook:
            continue

        # Does this test set relative/empty HOME or drop HOME?
        unsafe_home = False
        for sub in ast.walk(node):
            if isinstance(sub, ast.Dict):
                for k, v in zip(sub.keys, sub.values):
                    if isinstance(k, ast.Constant) and k.value == "HOME":
                        if isinstance(v, ast.Constant) and _is_unsafe_home_literal(v.value):
                            unsafe_home = True
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                attr = sub.func.attr
                if attr in ("pop", "delenv") and sub.args:
                    a0 = sub.args[0]
                    if isinstance(a0, ast.Constant) and a0.value == "HOME":
                        unsafe_home = True
                elif attr == "setenv" and len(sub.args) >= 2:
                    a0, a1 = sub.args[0], sub.args[1]
                    if isinstance(a0, ast.Constant) and a0.value == "HOME":
                        if isinstance(a1, ast.Constant) and _is_unsafe_home_literal(a1.value):
                            unsafe_home = True
            elif isinstance(sub, ast.Delete):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Subscript):
                        sl = tgt.slice
                        val = getattr(sl, "value", sl)
                        if isinstance(val, ast.Constant) and val.value == "HOME":
                            unsafe_home = True
        # Also catch explicit env dict literals built without HOME when not inheriting os.environ
        if not unsafe_home:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == "env" and isinstance(sub.value, ast.Dict):
                            keys = [k.value for k in sub.value.keys if isinstance(k, ast.Constant)]
                            if "PATH" in keys and "HOME" not in keys:
                                unsafe_home = True
        if not unsafe_home:
            continue

        # Check if it uses a stub root (throwaway plugin root) rather than REPO_ROOT
        uses_repo_root = bool(re.search(r"['\"](?:CLAUDE|CURSOR)_PLUGIN_ROOT['\"]\s*:\s*REPO_ROOT\b", src_seg))
        uses_stub_root = (
            not uses_repo_root
            and (
                "_make_stub_plugin_root" in src_seg
                or "stub_root" in src_seg
                or "_plugin_root(" in src_seg
            )
        )
        if not uses_stub_root:
            violations.append("%s:%d:%s sets relative/empty or dropped HOME and runs a hook without a stub root" % (
                rel_path, node.lineno, node.name
            ))
    return violations


def test_guard_no_unsafe_home_with_real_hook_root():
    tests_dir = os.path.join(SKILL_ROOT, "tests")
    violations = []
    for root, _, files in os.walk(tests_dir):
        for name in sorted(files):
            if not (name.startswith("test_") and name.endswith(".py")):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                source = fh.read()
            violations.extend(_check_source_for_unsafe_hook_home(source, rel))
    assert violations == [], "Unsafe HOME hook tests without stub root:\n" + "\n".join(violations)

    # Self-check: verify detector catches relative HOME, empty HOME, and dropped HOME without stub root
    bad_samples = [
        "def test_bad_rel():\n    env = {'CLAUDE_PLUGIN_ROOT': REPO_ROOT, 'HOME': '.'}\n    run('run_session_scan.sh')\n",
        "def test_bad_empty():\n    env = {'HOME': ''}\n    run('run_auto_scan.sh')\n",
        "def test_bad_drop():\n    env.pop('HOME', None)\n    run('run_session_scan.sh')\n",
    ]
    for sample in bad_samples:
        assert _check_source_for_unsafe_hook_home(sample, "synthetic.py"), "Guard missed: %r" % (sample,)
    good_sample = (
        "def test_good_stub(tmp_path):\n"
        "    stub_root, _ = _make_stub_plugin_root(tmp_path)\n"
        "    env = {'CLAUDE_PLUGIN_ROOT': str(stub_root), 'HOME': '.'}\n"
        "    run('run_session_scan.sh')\n"
    )
    assert _check_source_for_unsafe_hook_home(good_sample, "synthetic.py") == []
