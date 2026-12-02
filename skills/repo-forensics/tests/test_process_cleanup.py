"""Fail-first regression tests for concurrency (C1-C5) and integration (I1-I6) fixes."""

import ast
import glob
import json
import os
import re
import shutil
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
    _kill_pgroup,
    _make_stub_plugin_root,
    _run_in_pgroup,
)
from shell_compat import sh_argv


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


def _wait_for_file(path, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.read_text(encoding="utf-8").strip():
            return path.read_text(encoding="utf-8").strip()
        time.sleep(0.05)
    return ""


# --- C1: default new session in _proc_group.run_tracked_subprocess & scan_provenance._run ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group test")
def test_c1_run_tracked_subprocess_default_kills_grandchild(tmp_path):
    import _proc_group

    gpid_file = tmp_path / "gpid.txt"
    child_code = (
        "import subprocess, time, pathlib\n"
        "p = subprocess.Popen(['/bin/sleep', '30'])\n"
        "pathlib.Path(%r).write_text(str(p.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    ) % str(gpid_file)

    gpid = None
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            _proc_group.run_tracked_subprocess(
                [sys.executable, "-c", child_code],
                timeout=0.8,
                cwd=str(tmp_path),
            )
        raw = gpid_file.read_text(encoding="utf-8").strip() if gpid_file.exists() else ""
        assert raw.isdigit(), "Expected grandchild PID to be recorded"
        gpid = int(raw)
        time.sleep(0.1)
        assert not _pid_alive(gpid), "Grandchild %d survived default run_tracked_subprocess timeout" % gpid
    finally:
        if gpid is not None:
            _reap_pid(gpid)


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group test")
def test_c1_scan_provenance_run_kills_grandchild(tmp_path):
    import scan_provenance

    gpid_file = tmp_path / "prov_gpid.txt"
    child_code = (
        "import subprocess, time, pathlib\n"
        "p = subprocess.Popen(['/bin/sleep', '30'])\n"
        "pathlib.Path(%r).write_text(str(p.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    ) % str(gpid_file)

    class _ShortDeadline:
        def remaining(self):
            return 0.8

    gpid = None
    try:
        res = scan_provenance._run(
            [sys.executable, "-c", child_code],
            cwd=str(tmp_path),
            deadline=_ShortDeadline(),
            env=_isolated_env(tmp_path),
        )
        assert res["ran"] is False
        raw = gpid_file.read_text(encoding="utf-8").strip() if gpid_file.exists() else ""
        assert raw.isdigit(), "Expected provenance grandchild PID to be recorded"
        gpid = int(raw)
        time.sleep(0.1)
        assert not _pid_alive(gpid), "Grandchild %d survived scan_provenance._run timeout" % gpid
    finally:
        if gpid is not None:
            _reap_pid(gpid)


# --- C2: _proc_group shutdown flag, refuse spawns, drain, ignore re-entrant signals ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX signal test")
def test_c2_proc_group_shutdown_blocks_threadpool_spawns_and_reentrant_signal(tmp_path):
    pids_file = tmp_path / "spawned.txt"
    ready_file = tmp_path / "ready.txt"
    driver = (
        "import concurrent.futures, os, pathlib, sys, time\n"
        "sys.path.insert(0, %r)\n"
        "import _proc_group\n"
        "_proc_group.install_signal_handlers()\n"
        "pids_file = pathlib.Path(%r)\n"
        "ready_file = pathlib.Path(%r)\n"
        "orig_reg = _proc_group.register_child\n"
        "def _logged_reg(pgid, proc):\n"
        "    if proc is not None:\n"
        "        with open(pids_file, 'a', encoding='utf-8') as f:\n"
        "            f.write(str(proc.pid) + '\\n')\n"
        "            f.flush()\n"
        "    return orig_reg(pgid, proc)\n"
        "_proc_group.register_child = _logged_reg\n"
        "def task(i):\n"
        "    if i == 0:\n"
        "        ready_file.write_text('ready', encoding='utf-8')\n"
        "    try:\n"
        "        _proc_group.run_tracked_subprocess(['/bin/sleep', '30'], timeout=20, cwd=%r)\n"
        "    except Exception:\n"
        "        pass\n"
        "with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:\n"
        "    list(ex.map(task, range(4)))\n"
    ) % (SCRIPTS_DIR, str(pids_file), str(ready_file), str(tmp_path))

    proc = subprocess.Popen(
        [sys.executable, "-c", driver],
        cwd=str(tmp_path),
        env=_isolated_env(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    recorded = []
    try:
        assert _wait_for_file(ready_file, timeout=5.0) == "ready"
        # Wait until at least 2 children are registered.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if pids_file.exists():
                lines = [x for x in pids_file.read_text(encoding="utf-8").splitlines() if x.isdigit()]
                if len(lines) >= 2:
                    break
            time.sleep(0.05)

        os.kill(proc.pid, signal.SIGTERM)
        time.sleep(0.05)
        # Re-entrant signal during grace window must not skip cleanup.
        try:
            os.kill(proc.pid, signal.SIGTERM)
        except OSError:
            pass

        rc = proc.wait(timeout=10)
        assert rc == 143, "Expected exit 143 on SIGTERM, got %d" % rc
        if pids_file.exists():
            recorded = [int(x) for x in pids_file.read_text(encoding="utf-8").splitlines() if x.isdigit()]
        assert len(recorded) >= 2
        time.sleep(0.15)
        survivors = [p for p in recorded if _pid_alive(p)]
        assert survivors == [], "Orphaned children survived SIGTERM shutdown: %r" % (survivors,)
    finally:
        _kill_pgroup(proc.pid, proc)
        for p in recorded:
            _reap_pid(p)


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group test")
def test_c2_shutdown_flag_refuses_new_spawn_and_kills_late_register(tmp_path):
    import _proc_group

    assert hasattr(_proc_group, "_SHUTTING_DOWN"), "_proc_group must expose _SHUTTING_DOWN flag"
    proc = None
    prev = _proc_group._SHUTTING_DOWN
    try:
        _proc_group._SHUTTING_DOWN = True
        with pytest.raises((OSError, RuntimeError)):
            _proc_group.run_tracked_subprocess([sys.executable, "-c", "pass"], timeout=5, cwd=str(tmp_path))

        proc = subprocess.Popen(["/bin/sleep", "30"], start_new_session=True)
        pgid = _proc_group.get_process_group_id(proc)
        _proc_group.register_child(pgid, proc)
        time.sleep(0.1)
        assert not _pid_alive(proc.pid), "Child registered after shutdown must be killed immediately"
        assert proc.pid not in _proc_group._ACTIVE
    finally:
        _proc_group._SHUTTING_DOWN = prev
        if proc is not None:
            _kill_pgroup(proc.pid, proc)


# --- C3: run_forensics.sh traps HUP, escalates to SIGKILL, Perl timeout fallback ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell test")
def test_c3_run_forensics_sighup_and_sigkill_escalation(tmp_path):
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    runner = script_dir / "run_forensics.sh"
    shutil.copy2(RUN_FORENSICS, runner)
    runner.chmod(0o755)

    target = tmp_path / "target"
    target.mkdir()
    (target / "README.md").write_text("ok\n", encoding="utf-8")

    pid_file = tmp_path / "stub_pids.txt"
    stub_code = (
        "import os, pathlib, signal, subprocess, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "gp = subprocess.Popen(['/bin/sleep', '30'])\n"
        "with open(%r, 'a', encoding='utf-8') as f:\n"
        "    f.write(f'{os.getpid()} {gp.pid}\\n')\n"
        "    f.flush()\n"
        "time.sleep(30)\n"
    ) % str(pid_file)

    # Create stub scanners for all focused scanners so one ignores SIGTERM.
    for name in (
        "scan_skill_threats.py", "scan_agent_skills.py", "scan_mcp_security.py",
        "scan_secrets.py", "scan_sast.py", "scan_lifecycle.py",
        "scan_dependencies.py", "scan_runtime_floors.py", "scan_runtime_dynamism.py",
        "scan_manifest_drift.py", "scan_integrity.py", "scan_infra.py",
        "scan_entrypoint.py", "scan_oversize.py", "scan_splitstream.py",
        "scan_provenance.py", "scan_archive.py", "scan_bytecode.py",
        "scan_dead_anchors.py", "scan_yara.py", "scan_git_config.py",
        "scan_decode.py", "scan_ast.py", "scan_dataflow.py",
        "scan_entropy.py", "scan_binary.py", "scan_devcontainer.py",
        "scan_git_forensics.py", "scan_history.py", "scan_post_incident.py",
    ):
        if name == "scan_skill_threats.py":
            (script_dir / name).write_text(stub_code, encoding="utf-8")
        else:
            (script_dir / name).write_text("print('[]')\n", encoding="utf-8")
    (script_dir / "aggregate_json.py").write_text("print('{}')\n", encoding="utf-8")
    (script_dir / "_count_findings.py").write_text("print('0')\n", encoding="utf-8")

    # Strip timeout/gtimeout from PATH so the Perl fallback is exercised too.
    clean_bin = tmp_path / "bin"
    clean_bin.mkdir()
    for tool in ("bash", "sh", "perl", "python3", "awk", "sed", "grep", "mktemp", "mkdir", "rm", "date", "sleep", "kill", "realpath", "dirname", "cat", "tr", "cut", "ps", "xargs", "sysctl", "nproc", "mkfifo"):
        found = shutil.which(tool)
        if found and not (clean_bin / tool).exists():
            os.symlink(found, clean_bin / tool)

    env = _isolated_env(tmp_path, {"PATH": str(clean_bin)})
    # Ensure SIGHUP is SIG_DFL on entry even if the test runner inherited SIG_IGN.
    argv = [
        sys.executable, "-c",
        "import os, signal, sys; signal.signal(signal.SIGHUP, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])",
    ] + sh_argv(str(runner), str(target), "--skill-scan", "--offline", "--format", "json", "--max-jobs=2")
    proc = subprocess.Popen(
        argv,
        cwd=str(tmp_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    pids = []
    try:
        raw = _wait_for_file(pid_file, timeout=10.0)
        assert raw, "Stub scanner never started"
        for line in raw.splitlines():
            for tok in line.split():
                if tok.isdigit():
                    pids.append(int(tok))
        assert len(pids) >= 2

        os.kill(proc.pid, signal.SIGHUP)
        proc.wait(timeout=10)
        time.sleep(0.2)
        survivors = [p for p in pids if _pid_alive(p)]
        assert survivors == [], "SIGTERM-ignoring scanner/grandchild survived SIGHUP: %r" % (survivors,)
    finally:
        _kill_pgroup(proc.pid, proc)
        for p in pids:
            _reap_pid(p)


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell test")
def test_c3_run_scanner_uses_perl_timeout_fallback_without_timeout_cmd():
    src = open(RUN_FORENSICS, "r", encoding="utf-8").read()
    m = re.search(r"run_scanner\(\)\s*\{.*?\n\}", src, re.DOTALL)
    assert m, "run_scanner() not found in run_forensics.sh"
    body = m.group(0)
    assert "_RF_USE_PERL" in body or "_rf_perl_timeout" in body, (
        "run_scanner() must use Perl timeout fallback when TIMEOUT_CMD is empty"
    )
    sig_fn = re.search(r"_rf_on_signal\(\)\s*\{.*?\n\}", src, re.DOTALL)
    assert sig_fn and re.search(r"\bcleanup\b", sig_fn.group(0)), (
        "_rf_on_signal() must invoke cleanup"
    )
    assert re.search(r"trap\s+['\"]_rf_on_signal\s+HUP['\"]\s+HUP\b", src), (
        "HUP trap must route through _rf_on_signal to cleanup"
    )


# --- C4: refresh_controller._terminate_worker_tree & run_active signal handling ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group test")
def test_c4_terminate_worker_tree_kills_sigterm_ignoring_grandchild(tmp_path):
    import refresh_controller

    gpid_file = tmp_path / "rc_gpid.txt"
    leader_code = (
        "import pathlib, signal, subprocess, time\n"
        "gp = subprocess.Popen([%r, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'])\n"
        "pathlib.Path(%r).write_text(str(gp.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    ) % (sys.executable, str(gpid_file))

    proc = subprocess.Popen(
        [sys.executable, "-c", leader_code],
        cwd=str(tmp_path),
        env=_isolated_env(tmp_path),
        start_new_session=True,
    )
    gpid = None
    try:
        raw = _wait_for_file(gpid_file, timeout=5.0)
        assert raw.isdigit()
        gpid = int(raw)
        refresh_controller._terminate_worker_tree(proc)
        time.sleep(0.15)
        assert not _pid_alive(gpid), "Grandchild %d survived _terminate_worker_tree" % gpid
    finally:
        _kill_pgroup(proc.pid, proc)
        if gpid is not None:
            _reap_pid(gpid)


@pytest.mark.skipif(os.name == "nt", reason="POSIX signal test")
def test_c4_run_active_registers_worker_and_handles_sigterm(tmp_path):
    import refresh_controller

    worker_pid_file = tmp_path / "worker_pid.txt"
    worker_script = tmp_path / "fake_worker.py"
    worker_script.write_text(
        "import os, pathlib, time\n"
        "pathlib.Path(%r).write_text(str(os.getpid()), encoding='utf-8')\n"
        "time.sleep(30)\n" % str(worker_pid_file),
        encoding="utf-8",
    )

    driver = (
        "import pathlib, sys\n"
        "sys.path.insert(0, %r)\n"
        "import refresh_controller as rc\n"
        "rc.CACHE_DIR = pathlib.Path(%r)\n"
        "rc.DISABLED_MARKER = rc.CACHE_DIR / 'disabled'\n"
        "rc.CONTROLLER_LOCK = rc.CACHE_DIR / 'controller.lock'\n"
        "rc.ACTIVE_STATE = rc.CACHE_DIR / 'active.json'\n"
        "rc.REFRESH_STATE = rc.CACHE_DIR / 'refresh.json'\n"
        "rc.CONTROLLER_LOG = rc.CACHE_DIR / 'controller.log'\n"
        "rc._active_is_usable = lambda a: True\n"
        "rc._load_json = lambda p: {'refresh_script': %r}\n"
        "rc.run_active()\n"
    ) % (SCRIPTS_DIR, str(tmp_path / "cache"), str(worker_script))

    (tmp_path / "cache").mkdir()
    proc = subprocess.Popen(
        [sys.executable, "-c", driver],
        cwd=str(tmp_path),
        env=_isolated_env(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    wpid = None
    try:
        raw = _wait_for_file(worker_pid_file, timeout=5.0)
        assert raw.isdigit(), "Worker never started"
        wpid = int(raw)
        os.kill(proc.pid, signal.SIGTERM)
        proc.wait(timeout=10)
        time.sleep(0.15)
        assert not _pid_alive(wpid), "Active worker %d survived SIGTERM to refresh_controller" % wpid
    finally:
        _kill_pgroup(proc.pid, proc)
        if wpid is not None:
            _reap_pid(wpid)


# --- C5: scan_dast only killpg while unreaped ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX DAST test")
def test_c5_scan_dast_does_not_killpg_after_reap(tmp_path):
    import scan_dast

    events = []
    real_killpg = os.killpg
    real_wait = subprocess.Popen.wait

    def _spy_killpg(pgid, sig):
        events.append(("killpg", pgid, sig))
        return real_killpg(pgid, sig)

    def _spy_wait(self, *args, **kwargs):
        rc = real_wait(self, *args, **kwargs)
        events.append(("reap", self.pid, rc))
        return rc

    with mock.patch.object(os, "killpg", side_effect=_spy_killpg), \
         mock.patch.object(subprocess.Popen, "wait", _spy_wait):
        completed, timed_out, cleanup_errors = scan_dast._run_hook_process(
            [sys.executable, "-c", "print('ok')"],
            "",
            scan_dast.build_safe_env({"HOME": str(tmp_path)}),
        )
    assert timed_out is False
    assert cleanup_errors == ""
    assert "ok" in completed.stdout
    reap_indices = [i for i, ev in enumerate(events) if ev[0] == "reap"]
    assert reap_indices, f"Expected leader to be reaped: {events}"
    first_reap = reap_indices[0]
    post_reap_kills = [ev for i, ev in enumerate(events) if ev[0] == "killpg" and i > first_reap]
    assert post_reap_kills == [], "scan_dast called os.killpg after proc was reaped: %r" % (events,)


# --- I1 & I3: PYTHONSAFEPATH=1 for refresh_controller, adjudication_bridge, aggregate_json, and all entry scripts ---

def test_i1_refresh_controller_works_under_pythonsafepath(tmp_path):
    env = _isolated_env(tmp_path, {"PYTHONSAFEPATH": "1"})
    res = _run_in_pgroup(
        [sys.executable, os.path.join(SCRIPTS_DIR, "refresh_controller.py"), "--json"],
        cwd=tmp_path,
        env=env,
        timeout=30,
    )
    assert "ModuleNotFoundError" not in res.stderr
    assert "ModuleNotFoundError" not in res.stdout
    data = json.loads(res.stdout)
    assert "platform" in data
    assert "No module named" not in str(data.get("error", ""))


def test_i3_adjudication_bridge_works_under_pythonsafepath_and_aggregate_preserves_it(tmp_path):
    env = _isolated_env(tmp_path, {"PYTHONSAFEPATH": "1"})
    res = _run_in_pgroup(
        [sys.executable, os.path.join(SCRIPTS_DIR, "adjudication_bridge.py")],
        cwd=tmp_path,
        env=env,
        input_text="{}",
        timeout=30,
    )
    assert res.returncode == 0, "adjudication_bridge failed under PYTHONSAFEPATH=1: %s" % res.stderr
    assert json.loads(res.stdout)["annotations"] == []

    # Verify aggregate_json keeps PYTHONSAFEPATH=1 when invoking adjudication_bridge.
    import aggregate_json

    captured = {}

    def _fake_run(cmd, **kwargs):
        captured["env"] = kwargs.get("env", {})
        return subprocess.CompletedProcess(cmd, 0, '{"status":"ok","annotations":[]}', "")

    with mock.patch.dict(os.environ, {"REPO_FORENSICS_CONFIRM_COMMAND": "/bin/true"}, clear=False):
        with mock.patch.object(aggregate_json.subprocess, "run", side_effect=_fake_run):
            aggregate_json._invoke_adjudication_bridge([], scanned_root=str(tmp_path))
    assert captured.get("env", {}).get("PYTHONSAFEPATH") == "1"


def test_i1_i3_all_sibling_import_entry_scripts_work_under_pythonsafepath(tmp_path):
    py_files = sorted(glob.glob(os.path.join(SCRIPTS_DIR, "*.py")))
    mod_names = {os.path.splitext(os.path.basename(p))[0] for p in py_files}
    env = _isolated_env(tmp_path, {"PYTHONSAFEPATH": "1"})
    failures = []

    for path in py_files:
        src = open(path, "r", encoding="utf-8", errors="replace").read()
        if "__main__" not in src:
            continue
        tree = ast.parse(src, filename=path)
        has_sibling = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(a.name.split(".")[0] in mod_names for a in node.names):
                    has_sibling = True
                    break
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.split(".")[0] in mod_names:
                    has_sibling = True
                    break
        if not has_sibling:
            continue

        # Launch with --help (or empty stdin for stdin-only scripts) under PYTHONSAFEPATH=1.
        name = os.path.basename(path)
        args = [sys.executable, path, "--help"]
        stdin_text = "{}"
        if name in ("adjudication_bridge.py", "auto_scan.py", "pre_scan.py", "cursor_pre_scan.py", "session_scan.py"):
            args = [sys.executable, "-c", "import runpy, sys; sys.argv=[%r, '--help']; runpy.run_path(%r)" % (path, path)]
            if name == "adjudication_bridge.py":
                args = [sys.executable, path]
        res = _run_in_pgroup(args, cwd=tmp_path, env=env, input_text=stdin_text, timeout=15)
        if "ModuleNotFoundError" in res.stderr or "ModuleNotFoundError" in res.stdout:
            failures.append("%s: %s" % (name, res.stderr.strip()))

    assert failures == [], "Entry scripts failed sibling import under PYTHONSAFEPATH=1:\n" + "\n".join(failures)


# --- I2: KIMI_PLUGIN_ROOT without CLAUDE_PLUGIN_ROOT in run_session_scan.sh & run_auto_scan.sh ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
@pytest.mark.parametrize("hook_name,payload", [
    ("run_session_scan.sh", "{}"),
    ("run_auto_scan.sh", '{"tool_name":"Bash","tool_input":{"command":"echo hi"}}'),
])
def test_i2_hooks_work_with_kimi_plugin_root_only(tmp_path, hook_name, payload):
    stub_root, _stub_log = _make_stub_plugin_root(tmp_path)
    env = _isolated_env(tmp_path, {"KIMI_PLUGIN_ROOT": str(stub_root)})
    env.pop("CLAUDE_PLUGIN_ROOT", None)

    res = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, hook_name)),
        cwd=tmp_path,
        env=env,
        input_text=payload,
        timeout=30,
    )
    assert res.returncode == 0, "%s crashed under KIMI_PLUGIN_ROOT: %s" % (hook_name, res.stderr)
    assert "unbound variable" not in res.stderr


# --- I4: HOME with spaces in hooks/python-launcher.sh _SAFE_PREFIXES ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell test")
def test_i4_python_launcher_handles_home_with_spaces(tmp_path):
    spaced_home = tmp_path / "home with space"
    local_bin = spaced_home / ".local" / "bin"
    local_bin.mkdir(parents=True)
    py_wrap = local_bin / "python3"
    py_wrap.write_text("#!/bin/sh\nexport RF_SPACED_HOME_OK=1\nexec %s \"$@\"\n" % sys.executable, encoding="utf-8")
    py_wrap.chmod(0o755)

    env = _isolated_env(tmp_path, {
        "HOME": str(spaced_home),
        "PATH": str(local_bin) + ":/usr/bin:/bin",
    })
    res = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, "python-launcher.sh"), "-c", "import os; print(os.environ.get('RF_SPACED_HOME_OK', ''))"),
        cwd=tmp_path,
        env=env,
        timeout=30,
    )
    assert res.returncode == 0, "python-launcher.sh failed: %s" % res.stderr
    assert res.stdout.strip() == "1", (
        "Expected python-launcher.sh to select %s, got stdout=%r stderr=%r" % (py_wrap, res.stdout, res.stderr)
    )


# --- I5: extract_clone_target rejects NUL and catches ValueError/OSError ---

def test_i5_extract_clone_target_rejects_nul_byte():
    import auto_scan

    cmd = "git clone https://example.com/a\x00b"
    m = re.search(r"git\s+clone\s+(?:-[^\s]+\s+)*(\S+)(?:\s+(\S+))?", cmd)
    assert m is not None
    assert auto_scan.extract_clone_target(m) is None

    cmd_explicit = "git clone https://example.com/repo a\x00b"
    m2 = re.search(r"git\s+clone\s+(?:-[^\s]+\s+)*(\S+)(?:\s+(\S+))?", cmd_explicit)
    assert m2 is not None
    assert auto_scan.extract_clone_target(m2) is None


# --- I6: run_forensics.sh --inventory --target missing value ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell test")
def test_i6_run_forensics_inventory_target_missing_value(tmp_path):
    res = _run_in_pgroup(
        sh_argv(RUN_FORENSICS, "--inventory", "--target"),
        cwd=tmp_path,
        env=_isolated_env(tmp_path),
        timeout=30,
    )
    assert res.returncode != 0
    assert "unbound variable" not in res.stderr
    assert "--target" in res.stderr
