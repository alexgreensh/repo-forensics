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

import json
import os
import re
import select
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

    env = _isolated_env(tmp_path, {"CLAUDE_PLUGIN_ROOT": REPO_ROOT, "PYTHONPATH": "/nonexistent:"})

    pre_payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    pre = subprocess.run(
        sh_argv(os.path.join(HOOKS_DIR, "run_pre_scan.sh")),
        cwd=str(repo_dir),
        env=env,
        input=pre_payload,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert pre.returncode in (0, 2)

    # Payload that genuinely starts Python in run_auto_scan.sh (a git clone event)
    auto_payload = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.com/org/demo.git " + str(repo_dir)},
        "tool_response": {"exit_code": 0},
    })
    auto = subprocess.run(
        sh_argv(os.path.join(HOOKS_DIR, "run_auto_scan.sh")),
        cwd=str(repo_dir),
        env=env,
        input=auto_payload,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert auto.returncode == 0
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
