"""Fail-first regression tests for torture2 hotfix findings (CR2/EH4, CR3, CR5, EH2, PR2, PR4, PR5, LR4, LR5)."""

import ast
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from unittest import mock

import pytest

from _isolation_helpers import (
    HOOKS_DIR,
    REPO_ROOT,
    RUN_FORENSICS,
    SCRIPTS_DIR,
    _isolated_env,
    _run_in_pgroup,
)
from shell_compat import sh_argv

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

_SANITIZE_BEGIN = "# --- repo-forensics: python-env-sanitize begin ---"
_SANITIZE_END = "# --- repo-forensics: python-env-sanitize end ---"
_NON_PYTHON_HOOKS = {"hooks/scan_guard.sh"}


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _reap_pid(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _extract_sanitize_block(path):
    lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
    try:
        start = lines.index(_SANITIZE_BEGIN)
        end = lines.index(_SANITIZE_END, start + 1)
    except ValueError:
        return None, None, None
    return "\n".join(lines[start : end + 1]), start, end


def _all_sanitize_scripts():
    files = [RUN_FORENSICS]
    for root, _, names in os.walk(HOOKS_DIR):
        for name in sorted(names):
            if not name.endswith(".sh"):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
            if rel in _NON_PYTHON_HOOKS:
                continue
            files.append(path)
    return sorted(files)


# --- PR5: canonical byte-identical sanitize block + _RF_RELATIVE_HOME guard ---

def test_pr5_all_sanitize_blocks_identical_and_guard_relative_home_before_use():
    canonical_path = os.path.join(HOOKS_DIR, "python-launcher.sh")
    canonical, _, _ = _extract_sanitize_block(canonical_path)
    assert canonical is not None

    scripts = _all_sanitize_scripts()
    assert len(scripts) == 12, "Expected 12 scripts carrying sanitize block, got %d" % len(scripts)

    home_or_exec_re = re.compile(
        r'(?:\$HOME\b|\$\{HOME\b|\bexec\s|"\$LAUNCHER"|\$LAUNCHER|\$\{PYTHON\[@\]\})'
    )

    for path in scripts:
        rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
        block, _, end_idx = _extract_sanitize_block(path)
        assert block is not None, "%s missing sanitize block" % rel
        assert block == canonical, "%s sanitize block diverged from hooks/python-launcher.sh" % rel

        lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
        after = lines[end_idx + 1 :]
        guard_offset = None
        first_home_or_exec = None
        for idx, raw in enumerate(after):
            stripped = raw.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            if guard_offset is None and "_RF_RELATIVE_HOME" in stripped:
                guard_offset = idx
                break
            if first_home_or_exec is None and home_or_exec_re.search(stripped):
                first_home_or_exec = (end_idx + 2 + idx, stripped)

        assert guard_offset is not None, (
            "%s never checks _RF_RELATIVE_HOME after the sanitize block" % rel
        )
        assert first_home_or_exec is None, (
            "%s uses HOME or execs Python at line %d (%s) before checking _RF_RELATIVE_HOME"
            % (rel, first_home_or_exec[0], first_home_or_exec[1])
        )


# --- CR2 / EH4: install_refresh_daemon.sh and uninstall_refresh_daemon.sh exit 0 on relative HOME ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell hook test")
@pytest.mark.parametrize("hook_name", ["install_refresh_daemon.sh", "uninstall_refresh_daemon.sh"])
def test_cr2_eh4_refresh_daemon_hooks_exit_0_on_relative_home(tmp_path, hook_name):
    stub_root = tmp_path / "stub_plugin"
    (stub_root / "hooks").mkdir(parents=True)
    (stub_root / "skills" / "repo-forensics" / "scripts").mkdir(parents=True)
    launcher_log = tmp_path / "launcher_called.log"

    stub_launcher = stub_root / "hooks" / "python-launcher.sh"
    stub_launcher.write_text(
        "#!/usr/bin/env bash\n"
        "printf 'CALLED:%%s\\n' \"$*\" >> %r\n"
        "exit 0\n" % str(launcher_log),
        encoding="utf-8",
    )
    stub_launcher.chmod(0o755)
    (stub_root / "skills" / "repo-forensics" / "scripts" / "refresh_controller.py").write_text(
        "raise SystemExit(0)\n", encoding="utf-8"
    )

    env = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "HOME": "relative_home_dir",
    })
    res = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, hook_name)),
        cwd=tmp_path,
        env=env,
        timeout=15,
    )
    assert res.returncode == 0, (hook_name, res.returncode, res.stdout, res.stderr)
    assert not launcher_log.exists(), (
        "%s invoked python-launcher.sh despite relative HOME" % hook_name
    )


# --- CR3: Windows PYTHONHOME rejects relative second segment ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX bash sanitize-block test")
@pytest.mark.parametrize("raw_val,expected", [
    (r"C:\Python311;evil", ""),
    (r"C:\Python311;D:rel", ""),
    (r"C:\Python311;D:", ""),
    (r"C:\Python311;a", ""),
    (r"C:\Python311;D:\Lib;evil", ""),
    (r"C:\Python311;;D:\Lib", ""),
    (r"C:\Python311;D:\Lib", r"C:\Python311;D:\Lib"),
    ("C:/Python311;D:/Lib", "C:/Python311;D:/Lib"),
    (r"C:\Python311", r"C:\Python311"),
])
def test_cr3_windows_pythonhome_rejects_relative_second_segment(tmp_path, raw_val, expected):
    block, _, _ = _extract_sanitize_block(os.path.join(HOOKS_DIR, "python-launcher.sh"))
    assert block is not None
    probe = tmp_path / "probe_pyhome.sh"
    probe.write_text(
        "#!/usr/bin/env bash\nset -u\n" + block + "\nprintf '%s' \"${PYTHONHOME:-}\"\n",
        encoding="utf-8",
    )
    probe.chmod(0o755)
    env = _isolated_env(tmp_path, {"PYTHONHOME": raw_val})
    res = _run_in_pgroup(sh_argv(str(probe)), cwd=tmp_path, env=env, timeout=15)
    assert res.returncode == 0, res.stderr
    assert res.stdout == expected, (raw_val, res.stdout, expected)


# --- CR5: ps resolved via _safe_exec.resolve_tool + no bare subprocess tool strings ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX ps tool test")
def test_cr5_session_scan_and_cursor_pre_scan_resolve_ps_via_safe_exec(tmp_path, monkeypatch):
    import session_scan
    import cursor_pre_scan
    import _safe_exec

    marker = tmp_path / "planted_ps.hit"
    planted_dir = tmp_path / "relbin"
    planted_dir.mkdir()
    planted_ps = planted_dir / "ps"
    planted_ps.write_text(
        "#!/bin/sh\nprintf 'HIT\\n' >> %r\n" % str(marker),
        encoding="utf-8",
    )
    planted_ps.chmod(0o755)

    calls = []
    real_resolve = _safe_exec.resolve_tool

    def _spy_resolve(name, *args, **kwargs):
        calls.append(name)
        if name == "ps":
            return None
        return real_resolve(name, *args, **kwargs)

    monkeypatch.setattr(_safe_exec, "resolve_tool", _spy_resolve)
    monkeypatch.setenv("PATH", "relbin")
    monkeypatch.chdir(tmp_path)

    killed = session_scan._kill_stale_scanners()
    assert killed == []
    assert "ps" in calls, "session_scan._kill_stale_scanners did not call _safe_exec.resolve_tool('ps')"
    assert not marker.exists(), "Planted relative-PATH ps executed in session_scan"

    calls.clear()
    with mock.patch("builtins.open", side_effect=OSError("no /proc")):
        chain = cursor_pre_scan._process_chain()
    assert chain == "<unknown>"
    assert "ps" in calls, "cursor_pre_scan._process_chain did not call _safe_exec.resolve_tool('ps')"
    assert not marker.exists(), "Planted relative-PATH ps executed in cursor_pre_scan"


def test_cr5_no_bare_tool_name_in_subprocess_calls():
    offenders = []
    for base in (SCRIPTS_DIR, HOOKS_DIR):
        for root, _, names in os.walk(base):
            for name in sorted(names):
                if not name.endswith(".py"):
                    continue
                path = os.path.join(root, name)
                tree = ast.parse(open(path, encoding="utf-8").read(), path)
                for node in ast.walk(tree):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "subprocess"
                        and node.func.attr in ("run", "Popen", "call", "check_output", "check_call")
                        and node.args
                    ):
                        a0 = node.args[0]
                        if isinstance(a0, (ast.List, ast.Tuple)) and a0.elts:
                            e0 = a0.elts[0]
                            if isinstance(e0, ast.Constant) and isinstance(e0.value, str):
                                if not os.path.isabs(e0.value):
                                    rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
                                    offenders.append("%s:%d: %r" % (rel, node.lineno, e0.value))
    assert offenders == [], "Bare tool names in subprocess calls:\n" + "\n".join(offenders)


# --- EH2(2) / LR4: no import in _proc_group signal path; BaseException kills & reaps group ---

def test_lr4_proc_group_no_import_in_signal_path():
    path = os.path.join(SCRIPTS_DIR, "_proc_group.py")
    tree = ast.parse(open(path, encoding="utf-8").read(), path)
    top_imports = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_imports.add(alias.name)
    assert "subprocess" in top_imports, "subprocess must be imported at top of _proc_group.py"

    signal_funcs = {"_handle_termination_signal", "kill_registered_children", "kill_process_group"}
    inner_imports = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in signal_funcs:
            for sub in ast.walk(node):
                if isinstance(sub, (ast.Import, ast.ImportFrom)):
                    inner_imports.append("%s:%d" % (node.name, sub.lineno))
    assert inner_imports == [], "Imports inside _proc_group signal path: %r" % (inner_imports,)


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group test")
def test_eh2_lr4_run_tracked_subprocess_kills_group_on_non_timeout_exception(tmp_path):
    import _proc_group

    gpid_file = tmp_path / "gpid_exc.txt"
    child_code = (
        "import subprocess, time, pathlib\n"
        "p = subprocess.Popen(['/bin/sleep', '30'])\n"
        "pathlib.Path(%r).write_text(str(p.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    ) % str(gpid_file)

    real_popen = subprocess.Popen
    spawned = []

    class _InterruptingPopen(real_popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            spawned.append(self)

        def communicate(self, *args, **kwargs):
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if gpid_file.exists() and gpid_file.read_text(encoding="utf-8").strip().isdigit():
                    break
                time.sleep(0.05)
            raise KeyboardInterrupt("simulated interrupt during communicate")

    gpid = None
    try:
        with mock.patch.object(subprocess, "Popen", _InterruptingPopen):
            with pytest.raises(KeyboardInterrupt):
                _proc_group.run_tracked_subprocess(
                    [sys.executable, "-c", child_code],
                    timeout=10,
                    cwd=str(tmp_path),
                )
        assert spawned, "Expected subprocess to have been spawned"
        proc = spawned[0]
        assert proc.poll() is not None, "Direct child was not reaped after KeyboardInterrupt"
        raw = gpid_file.read_text(encoding="utf-8").strip() if gpid_file.exists() else ""
        assert raw.isdigit(), "Expected grandchild PID to be recorded"
        gpid = int(raw)
        time.sleep(0.1)
        assert not _pid_alive(gpid), "Grandchild %d survived KeyboardInterrupt in run_tracked_subprocess" % gpid
    finally:
        for p in spawned:
            if p.poll() is None:
                _reap_pid(p.pid)
        if gpid is not None:
            _reap_pid(gpid)


# --- PR2 (critical): cursor_pre_scan.py sanitizes env, isolates relative HOME, uses -I ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX cursor_pre_scan isolation test")
def test_pr2_cursor_pre_scan_sanitizes_env_and_isolates_relative_home(tmp_path):
    stub_root = tmp_path / "plugin"
    scripts_dir = stub_root / "skills" / "repo-forensics" / "scripts"
    scripts_dir.mkdir(parents=True)
    hooks_dir = stub_root / "hooks"
    hooks_dir.mkdir(parents=True)

    capture_file = tmp_path / "captured.json"
    marker_file = tmp_path / "marker.hit"
    ensure_hit = tmp_path / "ensure.hit"

    # Stub pre_scan.py records received env and emits an allow verdict.
    (scripts_dir / "pre_scan.py").write_text(
        "import json, os, sys, pathlib\n"
        "data = {\n"
        "  'PYTHONPATH': os.environ.get('PYTHONPATH'),\n"
        "  'PYTHONSTARTUP': os.environ.get('PYTHONSTARTUP'),\n"
        "  'PYTHONUSERBASE': os.environ.get('PYTHONUSERBASE'),\n"
        "  'PYTHONSAFEPATH': os.environ.get('PYTHONSAFEPATH'),\n"
        "  'PYTHONNOUSERSITE': os.environ.get('PYTHONNOUSERSITE'),\n"
        "  'HOME': os.environ.get('HOME'),\n"
        "  'XDG_CACHE_HOME': os.environ.get('XDG_CACHE_HOME'),\n"
        "  'isolated': sys.flags.isolated,\n"
        "}\n"
        "pathlib.Path(%r).write_text(json.dumps(data), encoding='utf-8')\n"
        "sys.stdout.write(json.dumps({'permission': 'allow', 'user_message': '', 'agent_message': ''}) + '\\n')\n"
        % str(capture_file),
        encoding="utf-8",
    )
    ensure_sh = hooks_dir / "ensure_refresh_daemon.sh"
    ensure_sh.write_text("#!/bin/sh\nprintf 'RAN\\n' >> %r\n" % str(ensure_hit), encoding="utf-8")
    ensure_sh.chmod(0o755)

    # Hostile PYTHONPATH & PYTHONSTARTUP markers.
    bad_pp = tmp_path / "bad_pp"
    bad_pp.mkdir()
    (bad_pp / "sitecustomize.py").write_text(
        "import pathlib; pathlib.Path(%r).write_text('SITE\\n', encoding='utf-8')\n" % str(marker_file),
        encoding="utf-8",
    )
    bad_startup = tmp_path / "startup.py"
    bad_startup.write_text(
        "import pathlib; pathlib.Path(%r).write_text('STARTUP\\n', encoding='utf-8')\n" % str(marker_file),
        encoding="utf-8",
    )

    real_home = os.path.expanduser("~")
    env = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "PYTHONPATH": str(bad_pp),
        "PYTHONSTARTUP": str(bad_startup),
        "PYTHONUSERBASE": str(tmp_path / "bad_userbase"),
        "HOME": "relative_evil_home",
    })
    # Remove XDG_CACHE_HOME so we verify cursor_pre_scan sets an isolated cache under temp HOME.
    env.pop("XDG_CACHE_HOME", None)

    res = _run_in_pgroup(
        [sys.executable, "-I", os.path.join(SCRIPTS_DIR, "cursor_pre_scan.py")],
        cwd=tmp_path,
        env=env,
        input_text=json.dumps({"command": "echo hi"}),
        timeout=20,
    )
    assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)
    assert not marker_file.exists(), "Hostile PYTHONPATH or PYTHONSTARTUP marker executed!"
    assert not ensure_hit.exists(), "_bootstrap_refresh ran despite relative HOME!"
    assert capture_file.exists(), "Stub pre_scan.py did not run"

    got = json.loads(capture_file.read_text(encoding="utf-8"))
    assert got["PYTHONPATH"] is None
    assert got["PYTHONSTARTUP"] is None
    assert got["PYTHONUSERBASE"] is None
    assert got["PYTHONSAFEPATH"] == "1"
    assert got["PYTHONNOUSERSITE"] == "1"
    assert got["isolated"] == 1
    assert got["HOME"] and os.path.isabs(got["HOME"]), got["HOME"]
    assert got["HOME"] != real_home, "Child received real account HOME!"
    assert got["XDG_CACHE_HOME"] and os.path.isabs(got["XDG_CACHE_HOME"]), got["XDG_CACHE_HOME"]
    assert not got["XDG_CACHE_HOME"].startswith(real_home + os.sep)


# --- PR4: scan_infra uses _safe_exec.resolve_tool; shared denylist in _safe_exec ---

def test_pr4_scan_infra_uses_safe_exec_not_shutil_which(tmp_path, monkeypatch):
    import scan_infra

    # Static check: scan_infra.py must not call shutil.which
    src = open(os.path.join(SCRIPTS_DIR, "scan_infra.py"), encoding="utf-8").read()
    assert "shutil.which" not in src, "scan_infra.py still calls shutil.which"

    # Behavioral check: a git binary planted inside the scanned repo must NOT be
    # treated as a system git path even if the repo dir is on PATH.
    repo = tmp_path / "repo"
    repo.mkdir()
    planted_git = repo / "git"
    planted_git.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    planted_git.chmod(0o755)
    npmrc = repo / ".npmrc"
    npmrc.write_text("git=%s\n" % str(planted_git), encoding="utf-8")

    monkeypatch.setenv("PATH", str(repo) + os.pathsep + os.environ.get("PATH", ""))
    findings = scan_infra.scan_npmrc(str(npmrc), ".npmrc")
    titles = [f.title for f in findings]
    assert ".npmrc: Custom git Binary Override" in titles, (
        "Planted repo git was allowed as system git: %r" % (titles,)
    )


def test_pr4_shared_env_denylist_matches_shell_sanitize(monkeypatch):
    import _safe_exec
    import refresh_controller

    block, _, _ = _extract_sanitize_block(os.path.join(HOOKS_DIR, "python-launcher.sh"))
    m = re.search(r"^unset\s+(.+)$", block, re.MULTILINE)
    assert m is not None
    shell_vars = set(m.group(1).split())

    shared = set(getattr(_safe_exec, "UNSAFE_CHILD_ENV_VARS", ()))
    assert shell_vars.issubset(shared), (
        "Shared denylist missing shell vars: %r" % (shell_vars - shared)
    )

    for v in shell_vars:
        monkeypatch.setenv(v, "/hostile/" + v)
    sanitized = refresh_controller._sanitized_env()
    for v in shell_vars:
        assert v not in sanitized, "refresh_controller._sanitized_env leaked %s" % v
    assert sanitized.get("PYTHONSAFEPATH") == "1"
    assert sanitized.get("PYTHONNOUSERSITE") == "1"


# --- LR5: find_interpreter splits PATH with globbing off ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX python-launcher.sh globbing test")
def test_lr5_find_interpreter_disables_globbing_around_path_split(tmp_path):
    launcher_src = open(os.path.join(HOOKS_DIR, "python-launcher.sh"), encoding="utf-8").read()
    m = re.search(r"find_interpreter\(\)\s*\{.*?\n\}", launcher_src, re.DOTALL)
    assert m is not None, "find_interpreter not found in hooks/python-launcher.sh"
    body = m.group(0)
    assert "set -f" in body, "find_interpreter must disable globbing with set -f before splitting PATH"

    # Runtime verification: a PATH entry with a glob wildcard must NOT expand against cwd.
    probe = tmp_path / "probe_glob.sh"
    probe.write_text(
        "#!/usr/bin/env bash\n"
        "set -u\n"
        "_is_safe_prefix() { return 0; }\n"
        + body + "\n"
        "PATH='/*glob_test_dir*:/usr/bin'\n"
        "find_interpreter 'definitely_missing_bin_xyz' || true\n"
        "# Verify globbing is restored after find_interpreter\n"
        "case $- in *f*) echo 'GLOB_STILL_OFF'; exit 1 ;; esac\n"
        "echo 'OK'\n",
        encoding="utf-8",
    )
    probe.chmod(0o755)
    res = _run_in_pgroup(sh_argv(str(probe)), cwd=tmp_path, env=_isolated_env(tmp_path), timeout=15)
    assert res.returncode == 0 and "OK" in res.stdout, (res.returncode, res.stdout, res.stderr)
