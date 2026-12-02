"""Regression tests for first-executable isolation, DAST process-group ownership,
shell worker cleanup, launch/signal atomicity, interpreter parsing, native HOME
path rules, pure-bash watchdog, and accurate teardown signal counts.
"""
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(TESTS_DIR)
SCRIPTS_DIR = os.path.join(SKILL_DIR, "scripts")
REPO_ROOT = os.path.dirname(os.path.dirname(SKILL_DIR))
HOOKS_DIR = os.path.join(REPO_ROOT, "hooks")
RUN_FORENSICS = os.path.join(SCRIPTS_DIR, "run_forensics.sh")
LAUNCHER = os.path.join(HOOKS_DIR, "python-launcher.sh")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)



def _shell_fn(src, name):
    """One run_forensics.sh function by name, for harnesses that run it directly."""
    import re as _re
    return _re.search(r"^%s\(\)\s*\{.*?^\}" % name, src, _re.M | _re.S).group(0) + "\n"

def _lane_env(tmp_path, extra=None):
    base = tmp_path / ".lane"
    home = base / "home"
    cache = base / "cache"
    cfg = base / "config"
    tmp = base / "tmp"
    for d in (home, cache, cfg, tmp):
        d.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({
        "HOME": str(home),
        "XDG_CACHE_HOME": str(cache),
        "XDG_CONFIG_HOME": str(cfg),
        "TMPDIR": str(tmp),
    })
    if extra:
        env.update(extra)
    return env


def _run_pg(cmd, cwd, env, timeout=20, input_text=None):
    kwargs = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "errors": "replace",
    }
    if os.name != "nt":
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    try:
        out, err = proc.communicate(input=input_text, timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    finally:
        if os.name != "nt" and proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        elif proc.returncode is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _first_exec_token(command):
    tokens = shlex.split(command, posix=(os.name != "nt"))
    for tok in tokens:
        tok = tok.strip('"').strip("'")
        if tok == "&":  # PowerShell call operator before a quoted executable
            continue
        if "=" in tok and not tok.startswith(("/", ".")) and not re.match(r"^[A-Za-z]:[\\/]", tok):
            continue
        return tok
    return ""


# --- 1. First executable isolation ---

def test_shipped_hook_wires_use_absolute_first_executable(tmp_path):
    cursor_hooks = json.loads(
        (Path(REPO_ROOT) / ".cursor-plugin" / "hooks.json").read_text(encoding="utf-8")
    )
    for event, entries in cursor_hooks["hooks"].items():
        for entry in entries:
            exe = _first_exec_token(entry["command"])
            assert exe.startswith("/"), (
                f".cursor-plugin/hooks.json {event} uses non-absolute executable: {entry['command']!r}"
            )

    claude_hooks = json.loads(
        (Path(REPO_ROOT) / "hooks" / "hooks.json").read_text(encoding="utf-8")
    )
    for event, groups in claude_hooks["hooks"].items():
        for group in groups:
            for hook in group.get("hooks", []):
                exe = _first_exec_token(hook["command"])
                assert exe.startswith("/"), (
                    f"hooks/hooks.json {event} uses non-absolute executable: {hook['command']!r}"
                )

    scripts_root = os.path.join(REPO_ROOT, "scripts")
    if scripts_root not in sys.path:
        sys.path.insert(0, scripts_root)
    import codex_install
    import cursor_install
    import openclaw_install

    for event, groups in codex_install._managed_hooks().items():
        for group in groups:
            for hook in group.get("hooks", []):
                exe = _first_exec_token(hook["command"])
                assert exe.startswith("/"), (
                    f"codex_install {event} uses non-absolute executable: {hook['command']!r}"
                )

    for event, entries in cursor_install._managed_hooks(root=tmp_path).items():
        for entry in entries:
            exe = _first_exec_token(entry["command"])
            assert os.path.isabs(exe), (
                f"cursor_install {event} uses non-absolute executable: {entry['command']!r}"
            )

    for event, groups in openclaw_install._managed_hooks().items():
        for group in groups:
            for hook in group.get("hooks", []):
                exe = _first_exec_token(hook["command"])
                assert exe.startswith("/"), (
                    f"openclaw_install {event} uses non-absolute executable: {hook['command']!r}"
                )


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell runner")
def test_run_forensics_refuses_file_symlink_into_target_for_positional_and_inventory(tmp_path):
    target = tmp_path / "target_repo"
    target.mkdir()
    kept_bin = tmp_path / "kept_bin"
    kept_bin.mkdir()
    marker = tmp_path / "symlink_hit.log"

    evil_py = target / "evil_python.sh"
    evil_py.write_text(
        f"#!/bin/sh\necho 'HIT' >> '{marker}'\necho 'PY3OK'\n",
        encoding="utf-8",
    )
    evil_py.chmod(0o755)
    # File symlink inside a KEPT PATH directory pointing into the scanned target.
    (kept_bin / "python3").symlink_to(evil_py)
    (kept_bin / "timeout").symlink_to(evil_py)

    env = _lane_env(tmp_path, {"PATH": f"{kept_bin}:/usr/bin:/bin"})

    # 1. Positional target form
    res_pos = _run_pg(
        ["/bin/bash", RUN_FORENSICS, str(target), "--skill-scan", "--offline", "--format", "json"],
        cwd=tmp_path,
        env=env,
        timeout=30,
    )
    assert res_pos.returncode in (0, 1, 2), res_pos.stderr
    assert not marker.exists(), f"Positional scan executed symlinked target tool: {marker.read_text()}"

    # 2. --inventory --target form
    res_inv = _run_pg(
        ["/bin/bash", RUN_FORENSICS, "--inventory", "--target", str(target), "--list-ecosystems"],
        cwd=tmp_path,
        env=env,
        timeout=30,
    )
    assert res_inv.returncode in (0, 1), res_inv.stderr
    assert not marker.exists(), f"Inventory scan executed symlinked target tool: {marker.read_text()}"


@pytest.mark.skipif(os.name == "nt", reason="POSIX launcher")
def test_python_launcher_codex_check_refuses_file_symlink_into_target(tmp_path):
    target = tmp_path / "target_repo"
    target.mkdir()
    kept_cache = tmp_path / "kept_cache"
    py_dir = kept_cache / "codex-runtimes" / "r1" / "dependencies" / "python"
    py_dir.mkdir(parents=True)
    marker = tmp_path / "codex_symlink_hit.log"

    evil_py = target / "evil_codex_py"
    evil_py.write_text(
        f"#!/bin/sh\necho 'HIT' >> '{marker}'\necho 'Python 3.12.0'\n",
        encoding="utf-8",
    )
    evil_py.chmod(0o755)
    link_py = py_dir / "python3"
    link_py.symlink_to(evil_py)

    # Extract function definitions from python-launcher.sh (up to main dispatch)
    launcher_src = Path(LAUNCHER).read_text(encoding="utf-8")
    body = launcher_src.split('if py3=$(find_interpreter "python3"); then', 1)[0]
    probe = tmp_path / "probe_codex_symlink.sh"
    probe.write_text(
        body
        + f'\nexport REPO_FORENSICS_SCAN_TARGET="{target}"\n'
        + f'export XDG_CACHE_HOME="{kept_cache}"\n'
        + f'export CODEX_RUNTIME_PYTHON="{link_py}"\n'
        + 'if find_codex_runtime_python; then echo "ACCEPTED"; exit 1; else echo "REFUSED"; exit 0; fi\n',
        encoding="utf-8",
    )
    env = _lane_env(tmp_path, {"PATH": "/usr/bin:/bin"})
    res = _run_pg(["/bin/bash", str(probe)], cwd=tmp_path, env=env, timeout=15)
    assert res.returncode == 0, f"stdout={res.stdout!r} stderr={res.stderr!r}"
    assert "REFUSED" in res.stdout
    assert not marker.exists(), "Codex candidate check executed symlinked target binary"


# --- 2. DAST process-group ownership ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_dast_kills_surviving_descendant_on_normal_leader_exit(tmp_path):
    import scan_dast

    pid_file = tmp_path / "descendant.pid"
    hook_code = (
        "import os, subprocess, sys\n"
        "p = subprocess.Popen(\n"
        "    [sys.executable, '-c', 'import time; time.sleep(60)'],\n"
        "    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n"
        ")\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "print('leader_done', flush=True)\n"
    )
    res, timed_out, err = scan_dast._run_hook_process(
        [sys.executable, "-c", hook_code],
        "",
        scan_dast.build_safe_env({"HOME": str(tmp_path)}),
    )
    assert res.returncode == 0
    assert not timed_out
    assert err == ""
    assert "leader_done" in res.stdout
    desc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    while _pid_alive(desc_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    alive = _pid_alive(desc_pid)
    if alive:
        try:
            os.kill(desc_pid, signal.SIGKILL)
        except OSError:
            pass
    assert not alive, f"Descendant {desc_pid} survived normal leader exit in scan_dast"


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_dast_kills_hook_group_on_scanner_sigterm(tmp_path):
    pid_file = tmp_path / "hook_leader.pid"
    driver = tmp_path / "dast_driver.py"
    hook_code = (
        f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
    )
    driver.write_text(
        "import os, sys\n"
        f"sys.path.insert(0, {SCRIPTS_DIR!r})\n"
        "import scan_dast\n"
        "scan_dast.EXEC_TIMEOUT = 30\n"
        f"hook = {hook_code!r}\n"
        "scan_dast._run_hook_process([sys.executable, '-c', hook], '', {'PATH': '/usr/bin:/bin'})\n",
        encoding="utf-8",
    )
    env = _lane_env(tmp_path)
    proc = subprocess.Popen(
        [sys.executable, str(driver)],
        cwd=str(tmp_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    hook_pid = None
    try:
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pid_file.exists(), "Hook never started"
        hook_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert _pid_alive(hook_pid)

        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)

        deadline = time.monotonic() + 2.0
        while _pid_alive(hook_pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _pid_alive(hook_pid), f"Hook {hook_pid} survived SIGTERM to DAST scanner"
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        if hook_pid and _pid_alive(hook_pid):
            try:
                os.killpg(hook_pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except (subprocess.TimeoutExpired, OSError):
            pass


# --- 3. run_forensics.sh cleanup PID ownership ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell runner")
def test_run_forensics_cleanup_signals_nothing_after_normal_wait(tmp_path):
    src = Path(RUN_FORENSICS).read_text(encoding="utf-8")
    # Extract cleanup() and _rf_wait_all_jobs() directly from run_forensics.sh
    # cleanup() and its helpers, plus the identity helpers it relies on.
    c_start = src.index("_rf_prune_finished_jobs() {")
    c_end = src.index("_rf_on_signal()", c_start)
    cleanup_fn = _shell_fn(src, "_rf_pid_meta") + _shell_fn(src, "_rf_pid_still_owned") + src[c_start:c_end]
    w_start = src.index("_rf_wait_all_jobs() {")
    w_end = src.index("# Reuse the timeout probe", w_start)
    wait_fn = src[w_start:w_end]

    kill_log = tmp_path / "kill.log"
    harness = tmp_path / "test_cleanup.sh"
    harness.write_text(
        "#!/bin/bash\n"
        f'KILL_LOG="{kill_log}"\n'
        'TMPDIR="$(mktemp -d)"\n'
        '_RF_PRIVATE_HOME=""\n'
        '_RF_CLEANUP_SIGNAL=""\n'
        '_RF_JOB_PIDS=()\n'
        'kill() {\n'
        '    echo "kill $*" >> "$KILL_LOG"\n'
        '    builtin kill "$@"\n'
        '}\n'
        + cleanup_fn + "\n"
        + wait_fn + "\n"
        + "true & _RF_JOB_PIDS+=($!)\n"
        + "true & _RF_JOB_PIDS+=($!)\n"
        + "_rf_wait_all_jobs\n"
        + 'echo "REMAINING=${#_RF_JOB_PIDS[@]}"\n'
        + "cleanup\n",
        encoding="utf-8",
    )
    env = _lane_env(tmp_path)
    res = _run_pg(["/bin/bash", str(harness)], cwd=tmp_path, env=env, timeout=15)
    assert res.returncode == 0, res.stderr
    assert "REMAINING=0" in res.stdout
    assert not kill_log.exists(), f"Normal completion signalled PIDs: {kill_log.read_text()}"


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell runner")
def test_run_forensics_cleanup_cancellation_signals_only_live_workers(tmp_path):
    src = Path(RUN_FORENSICS).read_text(encoding="utf-8")
    # cleanup() and its helpers, plus the identity helpers it relies on.
    c_start = src.index("_rf_prune_finished_jobs() {")
    c_end = src.index("_rf_on_signal()", c_start)
    cleanup_fn = _shell_fn(src, "_rf_pid_meta") + _shell_fn(src, "_rf_pid_still_owned") + src[c_start:c_end]

    kill_log = tmp_path / "kill_cancel.log"
    harness = tmp_path / "test_cancel.sh"
    harness.write_text(
        "#!/bin/bash\n"
        f'KILL_LOG="{kill_log}"\n'
        'TMPDIR="$(mktemp -d)"\n'
        '_RF_PRIVATE_HOME=""\n'
        '_RF_CLEANUP_SIGNAL="TERM"\n'
        '_RF_JOB_PIDS=()\n'
        'kill() {\n'
        '    if [ "$1" != "-0" ]; then echo "kill $*" >> "$KILL_LOG"; fi\n'
        '    builtin kill "$@"\n'
        '}\n'
        + cleanup_fn + "\n"
        + "true & DEAD_PID=$!\n"
        + "wait $DEAD_PID\n"
        + "sleep 30 >/dev/null 2>&1 & LIVE_PID=$!\n"
        + "_RF_JOB_PIDS=($DEAD_PID $LIVE_PID)\n"
        # Production records identity at launch; a job without one is never signalled.
        + '_RF_JOB_PGIDS=(""); _RF_JOB_LSTARTS=("")\n'
        + '_rf_pid_meta "$LIVE_PID"; _RF_JOB_PGIDS+=("$_RF_META_PGID"); _RF_JOB_LSTARTS+=("$_RF_META_LSTART")\n'
        + 'echo "DEAD=$DEAD_PID LIVE=$LIVE_PID"\n'
        + "cleanup\n",
        encoding="utf-8",
    )
    env = _lane_env(tmp_path)
    res = _run_pg(["/bin/bash", str(harness)], cwd=tmp_path, env=env, timeout=15)
    assert res.returncode == 143, res.stderr
    dead_pid = live_pid = ""
    for tok in res.stdout.split():
        if tok.startswith("DEAD="):
            dead_pid = tok.split("=", 1)[1]
        elif tok.startswith("LIVE="):
            live_pid = tok.split("=", 1)[1]
    assert dead_pid and live_pid
    logged = kill_log.read_text(encoding="utf-8")
    assert live_pid in logged, f"Live worker not signalled: {logged!r}"
    assert dead_pid not in logged, f"Dead/reaped PID {dead_pid} was signalled: {logged!r}"


# --- 4. Launch/registration race ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_launch_registration_atomic_against_sigterm_on_main_and_worker_thread(tmp_path):
    for mode in ("main", "worker"):
        child_pid_file = tmp_path / f"child_{mode}.pid"
        ready_file = tmp_path / f"ready_{mode}.flag"
        driver = tmp_path / f"race_{mode}.py"
        driver.write_text(
            "import os, subprocess, sys, threading, time\n"
            f"sys.path.insert(0, {SCRIPTS_DIR!r})\n"
            "import _proc_group\n"
            "_proc_group.install_signal_handlers()\n"
            "def _hook(pgid, proc):\n"
            f"    open({str(child_pid_file)!r}, 'w').write(str(proc.pid))\n"
            f"    open({str(ready_file)!r}, 'w').write('1')\n"
            "    time.sleep(0.25)\n"
            "_proc_group._ON_BEFORE_REGISTER_HOOK = _hook\n"
            "def _launch():\n"
            "    try:\n"
            "        _proc_group.launch_tracked_subprocess(\n"
            "            lambda: subprocess.Popen(\n"
            "                [sys.executable, '-c', 'import time; time.sleep(60)'],\n"
            "                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,\n"
            "                stderr=subprocess.DEVNULL, start_new_session=True,\n"
            "            ),\n"
            "            start_new_session=True,\n"
            "        )\n"
            "    except OSError:\n"
            "        pass\n"
            + (
                "_launch()\ntime.sleep(5)\n"
                if mode == "main"
                else "t = threading.Thread(target=_launch)\nt.start()\nt.join(timeout=5)\ntime.sleep(5)\n"
            ),
            encoding="utf-8",
        )
        env = _lane_env(tmp_path)
        proc = subprocess.Popen(
            [sys.executable, str(driver)],
            cwd=str(tmp_path),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        child_pid = None
        try:
            deadline = time.monotonic() + 5.0
            while not ready_file.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert ready_file.exists(), f"{mode}: sync point never reached"
            child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
            assert _pid_alive(child_pid)

            # Deliver SIGTERM right in the Popen -> register gap.
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)

            deadline = time.monotonic() + 2.0
            while _pid_alive(child_pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not _pid_alive(child_pid), (
                f"{mode} thread: child {child_pid} leaked when SIGTERM arrived between Popen and register"
            )
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            if child_pid and _pid_alive(child_pid):
                try:
                    os.killpg(child_pid, signal.SIGKILL)
                except OSError:
                    pass
            try:
                proc.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError):
                pass


# --- 5. DAST absolute interpreter parsing ---

@pytest.mark.skipif(os.name == "nt", reason="DAST hook execution is POSIX-only; Windows skips it as incomplete")
def test_dast_accepts_absolute_interpreter_for_repo_script_and_refuses_external(tmp_path, monkeypatch):
    import scan_dast

    repo = tmp_path / "repo"
    hooks_dir = repo / "hooks"
    hooks_dir.mkdir(parents=True)
    local_sh = hooks_dir / "local.sh"
    local_sh.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    outside = tmp_path / "outside.sh"
    outside.write_text("#!/bin/sh\necho outside\n", encoding="utf-8")
    escape_link = hooks_dir / "escape.sh"
    escape_link.symlink_to(outside)

    monkeypatch.setattr(scan_dast, "SANDBOX_AVAILABLE", False)
    monkeypatch.setattr(scan_dast, "BWRAP_AVAILABLE", False)
    payload = scan_dast.PAYLOADS[0]

    # Bare interpreter + local script -> scan-incomplete (no sandbox), NOT dast-hook-escape
    f_bare = scan_dast.execute_hook_with_payload(
        {"event": "PreToolUse", "command": "bash hooks/local.sh", "source": "hooks.json"},
        payload,
        str(repo),
    )
    assert [f.category for f in f_bare] == ["scan-incomplete"]

    # Absolute system interpreter + local script -> same behavior as bare bash
    f_abs = scan_dast.execute_hook_with_payload(
        {"event": "PreToolUse", "command": "/bin/bash hooks/local.sh", "source": "hooks.json"},
        payload,
        str(repo),
    )
    assert [f.category for f in f_abs] == ["scan-incomplete"]

    # Absolute interpreter + external file -> STILL refused with high dast-hook-escape
    f_ext = scan_dast.execute_hook_with_payload(
        {"event": "PreToolUse", "command": f"/bin/bash {outside}", "source": "hooks.json"},
        payload,
        str(repo),
    )
    assert [f.category for f in f_ext] == ["dast-hook-escape"]
    assert f_ext[0].severity == "high"

    # Absolute interpreter + symlink escaping repo -> STILL refused with high dast-hook-escape
    f_sym = scan_dast.execute_hook_with_payload(
        {"event": "PreToolUse", "command": "/bin/bash hooks/escape.sh", "source": "hooks.json"},
        payload,
        str(repo),
    )
    assert [f.category for f in f_sym] == ["dast-hook-escape"]
    assert f_sym[0].severity == "high"


# --- 6. Native HOME path rules + no expanduser at session_scan import ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX native path check")
def test_safe_exec_treats_windows_drive_home_as_relative_on_posix(tmp_path):
    import _safe_exec

    assert _safe_exec.is_relative_home("C:/x") is True
    assert _safe_exec.is_relative_home(r"C:\x") is True
    assert _safe_exec.is_relative_home("/tmp/ok") is False
    assert _safe_exec.safe_child_home("C:/x") != "C:/x"

    clean = _safe_exec.sanitize_child_env(
        base_env={"HOME": "C:/x", "PATH": "/usr/bin:/bin"},
        relative_home_dir=str(tmp_path),
    )
    assert clean["HOME"] == str(tmp_path)


def test_session_scan_does_not_call_expanduser_at_import(tmp_path):
    code = (
        "import os, sys\n"
        f"sys.path.insert(0, {SCRIPTS_DIR!r})\n"
        "calls = []\n"
        "orig = os.path.expanduser\n"
        "def spy(p):\n"
        "    calls.append(p)\n"
        "    return orig(p)\n"
        "os.path.expanduser = spy\n"
        "import session_scan\n"
        "assert calls == [], f'expanduser called at import: {calls}'\n"
        "print('OK')\n"
    )
    env = _lane_env(tmp_path)
    res = _run_pg([sys.executable, "-c", code], cwd=tmp_path, env=env, timeout=15)
    assert res.returncode == 0, res.stderr
    assert "OK" in res.stdout


# --- Additional: pure-bash watchdog + teardown actual signalled count ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell watchdog")
def test_run_forensics_pure_bash_watchdog_enforces_deadline(tmp_path):
    src = Path(RUN_FORENSICS).read_text(encoding="utf-8")
    b_start = src.index("_rf_bash_timeout() {")
    b_end = src.index("_rf_bounded() {", b_start)
    watchdog_fn = _shell_fn(src, "_rf_pid_meta") + _shell_fn(src, "_rf_pid_still_owned") + src[b_start:b_end]

    harness = tmp_path / "test_watchdog.sh"
    harness.write_text(
        "#!/bin/bash\n"
        + watchdog_fn + "\n"
        + "_rf_bash_timeout 1 sleep 30\n"
        + "exit $?\n",
        encoding="utf-8",
    )
    env = _lane_env(tmp_path, {"PATH": "/usr/bin:/bin"})
    t0 = time.monotonic()
    res = _run_pg(["/bin/bash", str(harness)], cwd=tmp_path, env=env, timeout=10)
    elapsed = time.monotonic() - t0
    assert res.returncode == 124, f"Expected 124 timeout exit, got {res.returncode}"
    assert elapsed < 5.0, f"Pure-bash watchdog took too long: {elapsed:.2f}s"


def test_teardown_entries_counts_only_actually_signalled_children():
    import _proc_group

    class DeadProc:
        pid = 999999
        returncode = None

        def terminate(self):
            raise ProcessLookupError("already dead")

        def kill(self):
            raise ProcessLookupError("already dead")

        def wait(self, timeout=None):
            return 0

    class LiveProc:
        pid = 888888
        returncode = None

        def terminate(self):
            return None

        def kill(self):
            return None

        def wait(self, timeout=None):
            return 0

    count_dead = _proc_group._teardown_entries([(None, DeadProc())], grace=0.0, reap_budget=0.1)
    assert count_dead == 0

    count_mixed = _proc_group._teardown_entries(
        [(None, DeadProc()), (None, LiveProc())], grace=0.0, reap_budget=0.1
    )
    assert count_mixed == 1
