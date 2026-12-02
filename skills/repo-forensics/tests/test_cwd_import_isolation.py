"""Verify runner and scanner cwd/PYTHONPATH/PATH/npmrc isolation and cleanup.

Behavioural tests covering:
- run_forensics.sh under PTY and without, with PYTHONPATH unset, stray colon, and "."
- PATH with empty / "." / relative entries and executable markers in cwd
- Relative paths (target, TMPDIR, XDG_CACHE_HOME / --watch baseline) after cd /
- session_scan.deep_scan_item cwd and PYTHONPATH isolation
- _safe_exec.resolve_tool rejecting tools inside scanned_root and relative PATH entries
- scan_provenance.probe_npm .npmrc -> "unchecked" and pinned registry + --ignore-scripts
- Session hook SIGTERM cleanup killing deep-scan scanners
"""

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
    RUN_FORENSICS,
    SCRIPTS_DIR,
    _isolated_env,
    _kill_pgroup,
    _populate_marker_repo,
    _read_marker_hits,
    _run_under_pty,
)
from shell_compat import sh_argv

import scan_provenance
import session_scan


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

    # Reject a shutil.which result outside the cleaned PATH entries (Windows Python < 3.12 cwd fallback)
    other_cwd = tmp_path / "other_cwd"
    other_cwd.mkdir()
    cwd_fake = other_cwd / ("mytool.exe" if os.name == "nt" else "mytool")
    cwd_fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    cwd_fake.chmod(0o755)
    with mock.patch.object(_safe_exec.shutil, "which", return_value=str(cwd_fake)):
        assert _safe_exec.resolve_tool("mytool", scanned_root=str(scanned), path_env=str(trusted)) is None

    # scan_provenance imports _safe_exec.resolve_tool instead of duplicating it
    assert scan_provenance._resolve_tool is _safe_exec.resolve_tool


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


@pytest.mark.skipif(os.name == "nt", reason="POSIX mktemp shim test")
def test_run_forensics_mktemp_failure_exits_99(tmp_path):
    """Both mktemp calls in run_forensics.sh emit one stderr line and exit 99 on failure."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "README.md").write_text("clean\n", encoding="utf-8")

    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    fake_mktemp = fake_bin / "mktemp"
    fake_mktemp.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_mktemp.chmod(0o755)

    bad_path = str(fake_bin) + ":" + os.environ.get("PATH", "/usr/bin:/bin")

    # 1. Main TMPDIR mktemp failure (normal absolute HOME)
    env_abs = _isolated_env(tmp_path, {"PATH": bad_path})
    res_main = subprocess.run(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
        cwd=str(tmp_path),
        env=env_abs,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_main.returncode == 99, "Expected exit 99, got %d stderr=%r" % (res_main.returncode, res_main.stderr)
    err_lines = [ln for ln in res_main.stderr.splitlines() if ln.strip()]
    assert len(err_lines) == 1, "Expected 1 stderr line, got %r" % (err_lines,)
    assert "temp" in err_lines[0].lower()

    # 2. Relative-HOME private folder mktemp failure
    env_rel = _isolated_env(tmp_path, {"PATH": bad_path, "HOME": "."})
    res_rel = subprocess.run(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
        cwd=str(tmp_path),
        env=env_rel,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_rel.returncode == 99, "Expected exit 99 on relative HOME, got %d stderr=%r" % (
        res_rel.returncode, res_rel.stderr
    )
    rel_err_lines = [ln for ln in res_rel.stderr.splitlines() if ln.strip()]
    assert any("temp" in ln.lower() for ln in rel_err_lines)
    assert rel_err_lines[-1].lower().find("cannot create temp") != -1


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group signal test")
def test_proc_group_sigkills_term_ignoring_stub_without_timeout_tool(tmp_path):
    """On a PATH without timeout/gtimeout, a TERM-ignoring stub (sleeping <=10s)
    must be SIGKILLed immediately after the leader exits, on both timeout and signal paths."""
    import _proc_group

    harness_scripts = tmp_path / "harness" / "scripts"
    harness_repo = tmp_path / "harness" / "repo"
    pid_dir = tmp_path / "pids"
    for d in (harness_scripts, harness_repo, pid_dir):
        d.mkdir(parents=True, exist_ok=True)
    (harness_repo / "README.md").write_text("clean\n", encoding="utf-8")

    # Patch harness runner copy: single TERM-ignoring scanner and no timeout tool
    runner_text = open(RUN_FORENSICS, "r", encoding="utf-8").read()
    runner_text, n_full = re.subn(
        r"FULL_SCANNERS=\(\n.*?\n\)",
        'FULL_SCANNERS=(\n    "term_ign:scan_term_ign.py"\n)',
        runner_text,
        count=1,
        flags=re.DOTALL,
    )
    assert n_full == 1
    runner_text = runner_text.replace('TIMEOUT_CMD="$_RF_TIMEOUT_CMD"', 'TIMEOUT_CMD=""')
    runner_dst = harness_scripts / "run_forensics.sh"
    runner_dst.write_text(runner_text, encoding="utf-8")
    runner_dst.chmod(0o755)

    (harness_scripts / "scan_term_ign.py").write_text(
        "import os, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "p = os.path.join(os.environ['RF_TEST_PID_DIR'], 'stub.pid')\n"
        "open(p, 'w').write(str(os.getpid()))\n"
        "time.sleep(10)\n",
        encoding="utf-8",
    )

    # Build a PATH without timeout or gtimeout while preserving bash and POSIX
    # utilities even on merged-usr Linux where /bin -> /usr/bin contains timeout.
    safe_bin = tmp_path / "no_timeout_bin"
    safe_bin.mkdir(parents=True, exist_ok=True)
    seen_dirs = set()
    no_timeout_parts = []
    for d in os.environ.get("PATH", "/usr/bin:/bin").split(os.pathsep):
        if not d:
            continue
        has_to = (os.path.exists(os.path.join(d, "timeout"))
                  or os.path.exists(os.path.join(d, "gtimeout")))
        if not has_to:
            no_timeout_parts.append(d)
            continue
        real_d = os.path.realpath(d)
        if real_d in seen_dirs or not os.path.isdir(real_d):
            continue
        seen_dirs.add(real_d)
        try:
            for entry in os.scandir(real_d):
                if entry.name in ("timeout", "gtimeout"):
                    continue
                dst = safe_bin / entry.name
                if not dst.exists() and not dst.is_symlink():
                    try:
                        os.symlink(entry.path, dst)
                    except OSError:
                        pass
        except OSError:
            pass
    no_timeout_parts.append(str(safe_bin))
    no_timeout_path = os.pathsep.join(no_timeout_parts)

    def _wait_pid_file(pf, limit=8.0):
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            if pf.exists():
                raw = pf.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    return int(raw)
            time.sleep(0.05)
        return None

    def _is_alive(pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def _assert_dead_quickly(pid, limit=3.0):
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            if not _is_alive(pid):
                return
            time.sleep(0.05)
        assert not _is_alive(pid), "TERM-ignoring stub pid %d survived cleanup" % pid

    # 1. Timeout path (kill_process_group via run_tracked_subprocess)
    pid_file = pid_dir / "stub.pid"
    env = _isolated_env(tmp_path, {"RF_TEST_PID_DIR": str(pid_dir), "PATH": no_timeout_path})
    driver_to = tmp_path / "driver_timeout.py"
    driver_to.write_text(
        "import subprocess, sys\n"
        "sys.path.insert(0, %r)\n"
        "import _proc_group\n"
        "try:\n"
        "    _proc_group.run_tracked_subprocess(['bash', %r, %r, '--offline', '--format', 'json'], timeout=2, cwd=%r, start_new_session=True)\n"
        "except subprocess.TimeoutExpired:\n"
        "    pass\n"
        % (SCRIPTS_DIR, str(runner_dst), str(harness_repo), str(tmp_path)),
        encoding="utf-8",
    )
    stub_pid = None
    p1 = subprocess.Popen(
        [sys.executable, str(driver_to)],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        stub_pid = _wait_pid_file(pid_file)
        assert stub_pid is not None, "TERM-ignoring stub did not start (timeout path)"
        p1.wait(timeout=8.0)
        _assert_dead_quickly(stub_pid)
    finally:
        if stub_pid is not None:
            try:
                os.kill(stub_pid, signal.SIGKILL)
            except OSError:
                pass
        _kill_pgroup(os.getpgid(p1.pid) if p1.poll() is None else None, p1)

    # 2. Signal path (kill_registered_children via SIGTERM to driver)
    if pid_file.exists():
        pid_file.unlink()
    driver_sig = tmp_path / "driver_sigterm.py"
    driver_sig.write_text(
        "import sys\n"
        "sys.path.insert(0, %r)\n"
        "import _proc_group\n"
        "_proc_group.install_signal_handlers()\n"
        "_proc_group.run_tracked_subprocess(['bash', %r, %r, '--offline', '--format', 'json'], timeout=10, cwd=%r, start_new_session=True)\n"
        % (SCRIPTS_DIR, str(runner_dst), str(harness_repo), str(tmp_path)),
        encoding="utf-8",
    )
    stub_pid2 = None
    p2 = subprocess.Popen(
        [sys.executable, str(driver_sig)],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        stub_pid2 = _wait_pid_file(pid_file)
        assert stub_pid2 is not None, "TERM-ignoring stub did not start (signal path)"
        os.kill(p2.pid, signal.SIGTERM)
        p2.wait(timeout=5.0)
        _assert_dead_quickly(stub_pid2)
    finally:
        if stub_pid2 is not None:
            try:
                os.kill(stub_pid2, signal.SIGKILL)
            except OSError:
                pass
        _kill_pgroup(os.getpgid(p2.pid) if p2.poll() is None else None, p2)

    # 3. Guard: kill_process_group must NOT call killpg when pgid != proc.pid
    fake_proc = mock.MagicMock()
    fake_proc.pid = 999999
    fake_proc.returncode = None
    with mock.patch.object(os, "killpg") as mock_killpg:
        _proc_group.kill_process_group(123456, fake_proc, grace=0.0)
        mock_killpg.assert_not_called()
        fake_proc.kill.assert_called_once()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group signal test")
def test_proc_group_sigkill_before_reap_and_never_after_reap():
    """killpg(SIGKILL) must execute before proc.wait() reaps the leader so
    the OS cannot recycle pgid to an unrelated process, and killpg must never
    be called when the leader is already reaped or missing."""
    import _proc_group

    events = []
    fake_proc = mock.MagicMock()
    fake_proc.pid = 424242
    fake_proc.returncode = None

    def _fake_killpg(pgid, sig):
        events.append(("killpg", pgid, sig))

    def _fake_wait(timeout=None):
        events.append(("wait", fake_proc.pid))
        fake_proc.returncode = -signal.SIGKILL
        return fake_proc.returncode

    fake_proc.wait.side_effect = _fake_wait
    with mock.patch.object(os, "killpg", side_effect=_fake_killpg):
        _proc_group.kill_process_group(424242, fake_proc, grace=0.0)

    killpg_sigkill_idx = [i for i, e in enumerate(events) if e == ("killpg", 424242, signal.SIGKILL)]
    wait_idx = [i for i, e in enumerate(events) if e[0] == "wait"]
    assert killpg_sigkill_idx, "Expected killpg(SIGKILL), got %r" % (events,)
    assert wait_idx, "Expected proc.wait() after killpg, got %r" % (events,)
    assert killpg_sigkill_idx[0] < wait_idx[0], "killpg(SIGKILL) ran after wait() reaped leader: %r" % (events,)

    # Same ordering check for kill_registered_children
    events.clear()
    fake_proc2 = mock.MagicMock()
    fake_proc2.pid = 434343
    fake_proc2.returncode = None
    fake_proc2.wait.side_effect = lambda timeout=None: events.append(("wait", 434343))
    _proc_group._ACTIVE.clear()
    # A registered child is only signalled with a recorded, still-matching identity.
    with mock.patch.object(_proc_group, "get_process_identity", return_value=("t0", 434343)):
        _proc_group.register_child(434343, fake_proc2)
        with mock.patch.object(os, "killpg", side_effect=_fake_killpg):
            _proc_group.kill_registered_children(grace=0.0)
    k_idx = [i for i, e in enumerate(events) if e == ("killpg", 434343, signal.SIGKILL)]
    w_idx = [i for i, e in enumerate(events) if e[0] == "wait"]
    assert k_idx and w_idx and k_idx[0] < w_idx[0], "kill_registered_children reaped before SIGKILL: %r" % (events,)

    # Already-reaped leader or proc=None: never call killpg
    reaped = mock.MagicMock()
    reaped.pid = 444444
    reaped.returncode = 0
    with mock.patch.object(os, "killpg") as mock_killpg:
        _proc_group.kill_process_group(444444, reaped, grace=0.0)
        _proc_group.kill_process_group(444444, None, grace=0.0)
        mock_killpg.assert_not_called()


def test_python_child_paths_never_empty_or_relative(monkeypatch):
    """_safe_exec and every Python helper building a child PATH must never
    emit an empty or relative PATH entry when os.environ['PATH'] is '' or '.'."""
    import _safe_exec
    import forensics_core
    import refresh_controller
    import scan_dast

    for bad in ("", ".", ".:relative"):
        monkeypatch.setenv("PATH", bad)
        assert _safe_exec.resolve_tool("sh", path_env=bad) is None
        safe_p = _safe_exec.safe_child_path(path_env=bad)
        assert safe_p and all(os.path.isabs(e) for e in safe_p.split(os.pathsep))

        git_env = forensics_core._hardened_git_env()
        assert git_env["PATH"] and all(os.path.isabs(e) for e in git_env["PATH"].split(os.pathsep))

        rc_env = refresh_controller._sanitized_env()
        assert rc_env["PATH"] and all(os.path.isabs(e) for e in rc_env["PATH"].split(os.pathsep))

        dast_env = scan_dast.build_safe_env()
        assert dast_env["PATH"] and all(os.path.isabs(e) for e in dast_env["PATH"].split(os.pathsep))


def test_resolve_tool_routing_and_scanned_root_child_paths(tmp_path, monkeypatch):
    """Finding 2 & 3 regressions: lookups go through resolve_tool and child
    PATH builders strip scanned_root when it is known."""
    import adjudication_bridge
    import aggregate_json
    import cursor_pre_scan
    import refresh_controller
    import scan_dast

    scanned = tmp_path / "scanned_repo"
    venv_bin = scanned / "venv" / "bin"
    venv_bin.mkdir(parents=True)
    scanned_str = str(scanned)
    venv_str = str(venv_bin)

    # Finding 2: cursor_pre_scan._resolve_python routes through _safe_exec.resolve_tool
    monkeypatch.setattr(sys, "executable", "")
    monkeypatch.setenv("PATH", ".")
    assert cursor_pre_scan._resolve_python() is None

    # Finding 2: refresh_controller._terminate_worker_tree resolves taskkill via resolve_tool
    fake_proc = mock.MagicMock()
    fake_proc.pid = 99999
    fake_proc.poll.return_value = None
    with mock.patch.object(refresh_controller.os, "name", "nt"):
        with mock.patch("_safe_exec.resolve_tool", return_value=None) as mock_rt:
            refresh_controller._terminate_worker_tree(fake_proc)
            mock_rt.assert_called_once_with("taskkill")
            fake_proc.kill.assert_called_once()

    # Finding 3: scan_dast.build_safe_env drops scanned_root from PATH
    dast_env = scan_dast.build_safe_env(
        extra_vars={"PATH": venv_str + os.pathsep + "/usr/bin"},
        scanned_root=scanned_str,
    )
    assert venv_str not in dast_env["PATH"].split(os.pathsep)

    # Finding 3: scan_provenance._run drops scanned_root from child PATH
    captured = {}

    def _fake_subproc_run(cmd, **kwargs):
        captured["env"] = kwargs.get("env", {})
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with mock.patch.object(scan_provenance.subprocess, "run", side_effect=_fake_subproc_run):
        scan_provenance._run(
            ["true"],
            env={"PATH": venv_str + os.pathsep + "/usr/bin"},
            scanned_root=scanned_str,
        )
    assert venv_str not in captured["env"]["PATH"].split(os.pathsep)

    # Finding 3: adjudication_bridge.command_runner drops scanned_root from child PATH
    captured.clear()
    monkeypatch.setenv("PATH", venv_str + os.pathsep + "/usr/bin")
    monkeypatch.setenv("REPO_FORENSICS_CONFIRM_COMMAND", "echo ok")

    def _fake_bridge_run(cmd, **kwargs):
        captured["env"] = kwargs.get("env", {})
        return subprocess.CompletedProcess(cmd, 0, '{"ok": true}', "")

    with mock.patch.object(adjudication_bridge.subprocess, "run", side_effect=_fake_bridge_run):
        adjudication_bridge.command_runner("confirm", "prompt", scanned_root=scanned_str)
    assert venv_str not in captured["env"]["PATH"].split(os.pathsep)

    # Finding 3: aggregate_json._invoke_adjudication_bridge drops scanned_root and forwards target
    captured.clear()

    def _fake_agg_run(cmd, **kwargs):
        captured["env"] = kwargs.get("env", {})
        captured["input"] = kwargs.get("input", "")
        return subprocess.CompletedProcess(cmd, 0, '{"status":"available","annotations":[]}', "")

    with mock.patch.object(aggregate_json.subprocess, "run", side_effect=_fake_agg_run):
        aggregate_json._invoke_adjudication_bridge([], scanned_root=scanned_str)
    assert venv_str not in captured["env"]["PATH"].split(os.pathsep)
    assert json.loads(captured["input"]).get("target") == scanned_str


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable bit test")
def test_dast_and_bytecode_ignore_scanned_repo_on_path(tmp_path, monkeypatch):
    """Low 1: a PATH whose first entry is an absolute folder inside the scanned
    repo must never resolve DAST sandbox tools or bytecode alt interpreters to
    the repo's copy."""
    import scan_bytecode
    import scan_dast

    scanned = tmp_path / "scanned_repo"
    repo_bin = scanned / "bin"
    repo_bin.mkdir(parents=True)
    scanned_real = os.path.realpath(str(scanned))

    for name in ("sandbox-exec", "bwrap", "python3.14", "python3.13", "python3.12", "python3.11", "python3.10", "python3.9", "python3.8"):
        fake = repo_bin / name
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(0o755)

    tainted_path = str(repo_bin) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("PATH", tainted_path)

    # 1. scan_dast.main() resolves sandbox-exec and bwrap with scanned_root=repo_path
    orig_sandbox = scan_dast._SANDBOX_EXEC
    orig_sandbox_avail = scan_dast.SANDBOX_AVAILABLE
    orig_bwrap = scan_dast._BWRAP_EXEC
    orig_bwrap_avail = scan_dast.BWRAP_AVAILABLE
    try:
        monkeypatch.setattr(scan_dast.sys, "argv", ["scan_dast.py", str(scanned), "--format", "json"])
        monkeypatch.setattr(scan_dast.core, "output_findings", lambda *a, **kw: None)
        scan_dast.main()
        assert not os.path.realpath(scan_dast._SANDBOX_EXEC).startswith(scanned_real + os.sep)
        assert scan_dast._BWRAP_EXEC is None or not os.path.realpath(scan_dast._BWRAP_EXEC).startswith(scanned_real + os.sep)
    finally:
        scan_dast._SANDBOX_EXEC = orig_sandbox
        scan_dast.SANDBOX_AVAILABLE = orig_sandbox_avail
        scan_dast._BWRAP_EXEC = orig_bwrap
        scan_dast.BWRAP_AVAILABLE = orig_bwrap_avail

    # 2. scan_bytecode._alt_interpreters(scanned_root) skips interpreters inside scanned_root
    scan_bytecode._alt_interpreters.cache_clear()
    try:
        alts = scan_bytecode._alt_interpreters(str(scanned))
        for interp in alts:
            assert not os.path.realpath(interp).startswith(scanned_real + os.sep), (
                "Resolved alt interpreter inside scanned repo: %r" % (interp,)
            )
    finally:
        scan_bytecode._alt_interpreters.cache_clear()


@pytest.mark.skipif(
    os.name == "nt" or not hasattr(signal, "SIGHUP"),
    reason="POSIX SIGHUP process-group cleanup test",
)
def test_proc_group_cleans_up_stub_group_on_sighup(tmp_path):
    """_proc_group.install_signal_handlers() must clean up tracked child groups on SIGHUP."""
    pid_file = tmp_path / "stub_hup.pid"
    stub_sh = tmp_path / "stub_hup.sh"
    stub_sh.write_text(
        "#!/bin/sh\n"
        "trap '' TERM HUP\n"
        "echo $$ > %r\n"
        "sleep 30 &\n"
        "wait\n" % (str(pid_file),),
        encoding="utf-8",
    )
    stub_sh.chmod(0o755)

    driver = tmp_path / "driver_sighup.py"
    driver.write_text(
        "import sys\n"
        "sys.path.insert(0, %r)\n"
        "import _proc_group\n"
        "_proc_group.install_signal_handlers()\n"
        "_proc_group.run_tracked_subprocess(['sh', %r], timeout=15, cwd=%r, start_new_session=True)\n"
        % (SCRIPTS_DIR, str(stub_sh), str(tmp_path)),
        encoding="utf-8",
    )

    stub_pid = None
    proc = subprocess.Popen(
        [sys.executable, str(driver)],
        cwd=str(tmp_path),
        env=_isolated_env(tmp_path),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if pid_file.exists():
                raw = pid_file.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    stub_pid = int(raw)
                    break
            time.sleep(0.05)
        assert stub_pid is not None, "Stub process did not write pid file"

        os.kill(proc.pid, signal.SIGHUP)
        proc.wait(timeout=5.0)

        dead_deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < dead_deadline:
            try:
                os.kill(stub_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            except PermissionError:
                break
            time.sleep(0.05)
        assert not alive, "Stub process %d survived parent SIGHUP" % stub_pid
    finally:
        if stub_pid is not None:
            try:
                os.kill(stub_pid, signal.SIGKILL)
            except OSError:
                pass
        _kill_pgroup(os.getpgid(proc.pid) if proc.poll() is None else None, proc)


@pytest.mark.skipif(os.name == "nt", reason="checks that POSIX ignores a caller-set OSTYPE")
@pytest.mark.parametrize("value", ["C:/iocs.txt", "C:\\iocs.txt"])
def test_drive_style_package_list_rejected_on_posix_even_with_spoofed_ostype(tmp_path, value):
    # A drive-style name is relative on POSIX; OSTYPE comes from the caller, so it must not unlock it.
    (tmp_path / "C:").mkdir()
    (tmp_path / "C:" / "iocs.txt").write_text("evil-pkg==1.0.0\n", encoding="utf-8")
    env = _isolated_env(tmp_path, {"OSTYPE": "msys"})
    result = subprocess.run(
        sh_argv(RUN_FORENSICS, ".", "--offline", "--package-list=" + value),
        cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 1
    assert "--package-list must be an absolute path" in result.stdout + result.stderr
