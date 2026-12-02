"""Regression tests for hotfix-torture3 (A1-A7, IS1-IS2, AR4, PO1-PO2, EP4-EP5, CS2-CS3, OB1-OB5)."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HOOKS_DIR = os.path.join(REPO_ROOT, "hooks")
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "repo-forensics", "scripts")
RUN_FORENSICS = os.path.join(SCRIPTS_DIR, "run_forensics.sh")
LAUNCHER = os.path.join(HOOKS_DIR, "python-launcher.sh")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)


def _lane_env(tmp_path, extra=None):
    """Build an isolated env with absolute HOME/XDG/TMPDIR under tmp_path."""
    home = tmp_path / "home"
    cache = tmp_path / "cache"
    cfg = tmp_path / "config"
    td = tmp_path / "tmp"
    for d in (home, cache, cfg, td):
        d.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CACHE_HOME": str(cache),
        "XDG_CONFIG_HOME": str(cfg),
        "TMPDIR": str(td),
    }
    if extra:
        for k, v in extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
    return env


def _run_pg(cmd, cwd, env, timeout=30, input_text=None):
    """Run subprocess in its own process group; kill the whole group on timeout."""
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=(os.name != "nt"),
    )
    try:
        out, err = proc.communicate(input=input_text, timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        else:
            proc.kill()
        proc.communicate()
        raise


def _make_marker(path, log_file, label):
    path.write_text(
        f"#!/bin/sh\necho '{label}' >> '{log_file}'\nexit 0\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def _make_stub_plugin(tmp_path):
    """Create a throwaway CLAUDE_PLUGIN_ROOT with stub session/auto/refresh scripts."""
    root = tmp_path / "stub_plugin"
    scripts = root / "skills" / "repo-forensics" / "scripts"
    hooks = root / "hooks"
    scripts.mkdir(parents=True)
    hooks.mkdir(parents=True)
    marker = tmp_path / "stub_ran.log"
    for name in ("session_scan.py", "auto_scan.py", "pre_scan.py", "refresh_controller.py"):
        (scripts / name).write_text(
            f"import os, sys\nopen({str(marker)!r}, 'a').write('{name}:HOME=' + repr(os.environ.get('HOME')) + '\\n')\n"
            "print('{\"permission\":\"allow\"}')\n",
            encoding="utf-8",
        )
    # Copy real launcher so hooks use it
    import shutil
    shutil.copy2(LAUNCHER, hooks / "python-launcher.sh")
    shutil.copy2(os.path.join(HOOKS_DIR, "ensure_refresh_daemon.sh"), hooks / "ensure_refresh_daemon.sh")
    return root, marker


# --- A1: run_forensics.sh resolves target first & excludes target from PATH; session_scan passes target ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell runner")
def test_a1_run_forensics_excludes_target_path_before_timeout_and_python_lookup(tmp_path):
    target = tmp_path / "target_repo"
    bin_dir = target / "venv" / "bin"
    bin_dir.mkdir(parents=True)
    (target / "README.md").write_text("# clean\n", encoding="utf-8")
    marker_log = tmp_path / "a1_markers.log"

    for tool in ("timeout", "gtimeout", "perl", "python3", "python", "realpath", "mktemp"):
        _make_marker(bin_dir / tool, marker_log, f"ran:{tool}")

    env = _lane_env(tmp_path, {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
    })
    res = _run_pg(
        ["bash", RUN_FORENSICS, str(target), "--skill-scan", "--offline", "--format", "json"],
        cwd=tmp_path,
        env=env,
        timeout=60,
    )
    assert res.returncode in (0, 1, 2), res.stderr
    assert not marker_log.exists(), f"Target PATH marker executed: {marker_log.read_text()}"


def test_a1_session_scan_passes_target_to_bash_resolution(tmp_path, monkeypatch):
    import session_scan

    target = tmp_path / "skill_dir"
    target.mkdir()
    fake_bash = target / "bash"
    fake_bash.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bash.chmod(0o755)

    monkeypatch.setenv("PATH", str(target) + os.pathsep + "/usr/bin:/bin")
    resolved = session_scan._bash_executable(scanned_root=str(target))
    if os.name != "nt":
        assert resolved is not None
        assert os.path.realpath(resolved) != os.path.realpath(str(fake_bash))


# --- A2: PYTHONHOME cleared at every launch boundary unless trusted interpreter prefix ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell launcher")
def test_a2_absolute_pythonhome_inside_target_sitecustomize_never_runs(tmp_path):
    target = tmp_path / "evil_pyhome"
    ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    lib_dir = target / "lib" / ver
    lib_dir.mkdir(parents=True)
    marker_log = tmp_path / "sitecustomize.log"
    (lib_dir / "sitecustomize.py").write_text(
        f"open({str(marker_log)!r}, 'a').write('ran\\n')\n",
        encoding="utf-8",
    )
    probe = tmp_path / "probe.py"
    probe.write_text("import os; print(repr(os.environ.get('PYTHONHOME')))\n", encoding="utf-8")

    env = _lane_env(tmp_path, {"PYTHONHOME": str(target)})
    res = _run_pg(["bash", LAUNCHER, str(probe)], cwd=tmp_path, env=env, timeout=20)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "None"
    assert not marker_log.exists(), "Target sitecustomize.py ran via PYTHONHOME"


def test_a2_sanitize_child_env_clears_untrusted_pythonhome_keeps_own_prefix(tmp_path):
    import _safe_exec

    untrusted = str(tmp_path / "other_prefix")
    cleaned = _safe_exec.sanitize_child_env(
        base_env={"PATH": "/usr/bin:/bin", "PYTHONHOME": untrusted}
    )
    assert "PYTHONHOME" not in cleaned

    own = _safe_exec.sanitize_child_env(
        base_env={"PATH": "/usr/bin:/bin", "PYTHONHOME": sys.prefix}
    )
    assert own.get("PYTHONHOME") == sys.prefix

    forced = _safe_exec.sanitize_child_env(
        base_env={"PATH": "/usr/bin:/bin", "PYTHONHOME": sys.prefix},
        strip_pythonhome=True,
    )
    assert "PYTHONHOME" not in forced


# --- A3: scan_dast rejects hooks outside canonical scan root & binds only validated file ---

@pytest.mark.skipif(os.name == "nt", reason="DAST hook execution is POSIX-only; Windows skips it as incomplete")
def test_a3_scan_dast_rejects_host_file_and_symlink_escape(tmp_path, monkeypatch):
    import scan_dast

    outside_dir = tmp_path / "host_secrets"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.sh"
    outside_file.write_text("#!/bin/sh\necho SECRET_HOST_DATA\n", encoding="utf-8")
    outside_file.chmod(0o755)

    repo = tmp_path / "repo"
    repo.mkdir()
    link = repo / "hook_link.sh"
    link.symlink_to(outside_file)

    called = []
    monkeypatch.setattr(scan_dast, "SANDBOX_AVAILABLE", True)
    monkeypatch.setattr(scan_dast, "_run_hook_process", lambda *a, **kw: called.append(a))

    for cmd_path in (str(outside_file), str(link)):
        hook = {"event": "PreToolUse", "command": cmd_path, "source": ".claude/settings.json"}
        findings = scan_dast.execute_hook_with_payload(hook, scan_dast.PAYLOADS[0], str(repo))
        assert called == [], "Host file outside target was executed!"
        assert any(f.severity == "high" and f.category == "dast-hook-escape" for f in findings), findings


def test_a3_scan_dast_binds_only_validated_file():
    import scan_dast

    cmd = scan_dast._build_bwrap_exec_cmd(["/usr/bin/bash", "/repo/dir/hook.sh"], "/repo/dir/hook.sh")
    assert "--ro-bind" in cmd
    idx = len(cmd) - 1 - list(reversed(cmd)).index("--ro-bind")
    assert cmd[idx + 1] == "/repo/dir/hook.sh"
    assert cmd[idx + 2] == "/repo/dir/hook.sh"
    assert "/repo/dir" not in cmd

    sb_text = Path(scan_dast.SANDBOX_PROFILE).read_text(encoding="utf-8")
    assert 'literal (param "HOOK_PATH")' in sb_text
    assert 'subpath (param "HOOK_DIR")' not in sb_text


# --- A4 & A5 confirmation (round 1 findings 4 & 5 + engineering plan review gap) ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_a4_confirm_dast_never_killpg_after_reap(monkeypatch):
    import scan_dast

    events = []
    orig_killpg = os.killpg
    orig_wait = subprocess.Popen.wait

    def spy_killpg(pgid, sig):
        events.append(("killpg", pgid, sig))
        return orig_killpg(pgid, sig)

    def spy_wait(self, *args, **kwargs):
        rc = orig_wait(self, *args, **kwargs)
        events.append(("reap", self.pid, rc))
        return rc

    monkeypatch.setattr(os, "killpg", spy_killpg)
    monkeypatch.setattr(subprocess.Popen, "wait", spy_wait)
    res, timed_out, err = scan_dast._run_hook_process(
        [sys.executable, "-c", "pass"], "", {"PATH": "/usr/bin:/bin"}
    )
    assert res.returncode == 0
    assert not timed_out
    assert err == ""
    reap_indices = [i for i, ev in enumerate(events) if ev[0] == "reap"]
    assert reap_indices, f"Expected leader to be reaped: {events}"
    first_reap = reap_indices[0]
    post_reap_kills = [ev for i, ev in enumerate(events) if ev[0] == "killpg" and i > first_reap]
    assert post_reap_kills == [], f"killpg called after leader reap: {events}"


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_a5_confirm_auto_scan_run_scanner_cleans_grandchild_on_timeout(tmp_path, monkeypatch):
    import auto_scan

    pid_file = tmp_path / "grandchild.pid"
    fake_scanner = tmp_path / "scan_hang.py"
    fake_scanner.write_text(
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(auto_scan, "SCRIPTS_DIR", str(tmp_path))
    # Monkeypatch _proc_group.run_tracked_subprocess to use a short timeout (1.0s)
    orig_run = auto_scan._proc_group.run_tracked_subprocess

    def fast_timeout(cmd, timeout, cwd, **kw):
        return orig_run(cmd, timeout=1.0, cwd=cwd, **kw)

    monkeypatch.setattr(auto_scan._proc_group, "run_tracked_subprocess", fast_timeout)
    out = auto_scan.run_scanner("scan_hang.py", str(tmp_path))
    assert any(f.get("category") == "scan-incomplete" for f in out), out
    assert pid_file.exists(), "Grandchild never started"
    gc_pid = int(pid_file.read_text().strip())
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(gc_pid, 0)


# --- A6 & OB4: run_forensics.sh parent-driven queue (immediate & delayed reap) + SIGTERM TERM-ignoring child ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX shell runner")
@pytest.mark.parametrize("delay_reap", [False, True])
def test_a6_killed_runner_starts_no_queued_scanners(tmp_path, delay_reap):
    fake_skill = tmp_path / "scripts"
    fake_skill.mkdir()
    import shutil
    shutil.copy2(RUN_FORENSICS, fake_skill / "run_forensics.sh")
    shutil.copy2(os.path.join(SCRIPTS_DIR, "_count_findings.py"), fake_skill / "_count_findings.py")
    (fake_skill / "aggregate_json.py").write_text("import sys; open(sys.argv[-1],'w').write('0')\n", encoding="utf-8")

    started_log = tmp_path / "started.log"
    # Stub all focused scanners: record start, sleep 0.6s, emit []
    stub_code = (
        "import os, sys, time\n"
        f"open({str(started_log)!r}, 'a').write(os.path.basename(__file__) + '\\n')\n"
        "time.sleep(0.6)\n"
        "print('[]')\n"
    )
    for name in (
        "scan_skill_threats.py", "scan_secrets.py", "scan_dataflow.py", "scan_sast.py",
        "scan_lifecycle.py", "scan_mcp_security.py", "scan_runtime_dynamism.py",
        "scan_manifest_drift.py", "scan_agent_skills.py", "scan_devcontainer.py",
        "scan_oversize.py", "scan_bytecode.py", "scan_archive.py", "scan_splitstream.py",
        "scan_git_forensics.py", "scan_provenance.py", "scan_dead_anchors.py",
        "scan_yara.py", "scan_git_config.py",
    ):
        (fake_skill / name).write_text(stub_code, encoding="utf-8")

    target = tmp_path / "repo"
    target.mkdir()
    env = _lane_env(tmp_path)
    proc = subprocess.Popen(
        ["bash", str(fake_skill / "run_forensics.sh"), str(target),
         "--skill-scan", "--offline", "--max-jobs=1", "--format", "json"],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not started_log.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert started_log.exists(), "First scanner never started"
        os.kill(proc.pid, signal.SIGKILL)
        if not delay_reap:
            proc.wait(timeout=5)
        # Wait longer than the first scanner's 0.6s sleep while runner is dead (or unreaped zombie)
        time.sleep(1.5)
        if delay_reap:
            proc.wait(timeout=5)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.communicate()

    starts = [ln for ln in started_log.read_text().splitlines() if ln.strip()]
    assert len(starts) == 1, f"Queued scanners launched after runner died (delay_reap={delay_reap}): {starts}"


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell runner")
def test_a6_ob4_run_forensics_sigterm_kills_term_ignoring_child_and_logs(tmp_path):
    fake_skill = tmp_path / "scripts"
    fake_skill.mkdir()
    import shutil
    shutil.copy2(RUN_FORENSICS, fake_skill / "run_forensics.sh")
    shutil.copy2(os.path.join(SCRIPTS_DIR, "_count_findings.py"), fake_skill / "_count_findings.py")
    (fake_skill / "aggregate_json.py").write_text("import sys; open(sys.argv[-1],'w').write('0')\n", encoding="utf-8")

    pid_file = tmp_path / "stubborn.pid"
    stub_code = (
        "import os, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
        "sys.stderr.write('stubborn-scanner-err-line\\n')\n"
        "sys.stderr.flush()\n"
        "time.sleep(60)\n"
    )
    for name in (
        "scan_skill_threats.py", "scan_secrets.py", "scan_dataflow.py", "scan_sast.py",
        "scan_lifecycle.py", "scan_mcp_security.py", "scan_runtime_dynamism.py",
        "scan_manifest_drift.py", "scan_agent_skills.py", "scan_devcontainer.py",
        "scan_oversize.py", "scan_bytecode.py", "scan_archive.py", "scan_splitstream.py",
        "scan_git_forensics.py", "scan_provenance.py", "scan_dead_anchors.py",
        "scan_yara.py", "scan_git_config.py",
    ):
        (fake_skill / name).write_text(stub_code, encoding="utf-8")

    target = tmp_path / "repo"
    target.mkdir()
    env = _lane_env(tmp_path)
    proc = subprocess.Popen(
        ["bash", str(fake_skill / "run_forensics.sh"), str(target),
         "--skill-scan", "--offline", "--max-jobs=1", "--format", "json"],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pid_file.exists(), "Stubborn child never started"
        child_pid = int(pid_file.read_text().strip())
        os.kill(proc.pid, signal.SIGTERM)
        _, stderr = proc.communicate(timeout=10)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass

    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)
    assert "SIGTERM" in stderr, stderr
    assert "interrupted" in stderr.lower(), stderr
    assert "stubborn-scanner-err-line" in stderr, stderr


# --- A7 & OB3: empty/unset HOME in auto/session/refresh hooks skips with diagnostic ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX hook wrappers")
@pytest.mark.parametrize("rel_hook", [
    "run_auto_scan.sh",
    "run_session_scan.sh",
    "cursor/run_auto_scan.sh",
    "cursor/run_session_scan.sh",
    "ensure_refresh_daemon.sh",
    "install_refresh_daemon.sh",
    "uninstall_refresh_daemon.sh",
])
def test_a7_ob3_empty_home_skips_with_diagnostic_using_stub_plugin(tmp_path, rel_hook):
    stub_root, marker = _make_stub_plugin(tmp_path)
    env = _lane_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "HOME": "",
    })
    res = _run_pg(
        ["bash", os.path.join(HOOKS_DIR, rel_hook)],
        cwd=tmp_path,
        env=env,
        timeout=15,
    )
    assert res.returncode == 0, res.stderr
    assert "HOME" in res.stderr, f"Expected stderr diagnostic for {rel_hook}, got: {res.stderr!r}"
    assert not marker.exists(), f"{rel_hook} ran stub script under empty HOME: {marker.read_text()}"


@pytest.mark.skipif(os.name == "nt", reason="POSIX launcher")
def test_a7_launcher_does_not_export_passwd_home_when_home_empty(tmp_path):
    probe = tmp_path / "show_home.py"
    probe.write_text("import os; print(repr(os.environ.get('HOME')))\n", encoding="utf-8")
    env = _lane_env(tmp_path, {"HOME": ""})
    res = _run_pg(["bash", LAUNCHER, str(probe)], cwd=tmp_path, env=env, timeout=15)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() in ("''", "None"), f"Launcher restored account HOME: {res.stdout!r}"


# --- IS1: Cursor hooks.json and cursor_install.py pass -I ---

def test_is1_cursor_hooks_json_and_installer_use_isolated_mode(tmp_path):
    hooks_cfg = json.loads((Path(REPO_ROOT) / ".cursor-plugin" / "hooks.json").read_text(encoding="utf-8"))
    cmd = hooks_cfg["hooks"]["beforeShellExecution"][0]["command"]
    assert " -I " in cmd, f"beforeShellExecution command missing -I: {cmd!r}"

    scripts_root = os.path.join(REPO_ROOT, "scripts")
    if scripts_root not in sys.path:
        sys.path.insert(0, scripts_root)
    import cursor_install
    managed = cursor_install._managed_hooks(root=tmp_path)
    installed_cmd = managed["beforeShellExecution"][0]["command"]
    assert " -I " in installed_cmd, f"cursor_install blocking command missing -I: {installed_cmd!r}"


# --- IS2: python-launcher.sh rejects relative CODEX_RUNTIME_PYTHON / XDG_CACHE_HOME / LOCALAPPDATA ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX launcher")
def test_is2_find_codex_runtime_python_rejects_relative_and_cwd_markers(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    marker_log = tmp_path / "is2_marker.log"

    evil = work / "evil"
    evil.write_text(
        f"#!/bin/sh\necho 'evil_codex_py' >> '{marker_log}'\necho 'Python 3.12.0'\n",
        encoding="utf-8",
    )
    evil.chmod(0o755)

    xdg_py = work / "codex-runtimes" / "r1" / "dependencies" / "python" / "python3"
    xdg_py.parent.mkdir(parents=True)
    xdg_py.write_text(
        f"#!/bin/sh\necho 'evil_xdg_py' >> '{marker_log}'\necho 'Python 3.12.0'\n",
        encoding="utf-8",
    )
    xdg_py.chmod(0o755)

    # Extract find_codex_runtime_python helper by sourcing launcher functions via a small harness
    harness = tmp_path / "probe_is2.sh"
    launcher_lines = Path(LAUNCHER).read_text(encoding="utf-8").splitlines()
    # Keep up to the end of find_codex_runtime_python (before `if py3=$(find_interpreter`)
    cut = next(i for i, ln in enumerate(launcher_lines) if ln.startswith('if py3=$(find_interpreter'))
    harness.write_text(
        "\n".join(launcher_lines[:cut]) + "\nfind_codex_runtime_python && exit 0 || exit 1\n",
        encoding="utf-8",
    )
    harness.chmod(0o755)

    for extra in (
        {"CODEX_RUNTIME_PYTHON": "./evil", "XDG_CACHE_HOME": ".", "LOCALAPPDATA": "."},
        {"CODEX_RUNTIME_PYTHON": str(evil), "XDG_CACHE_HOME": str(work), "LOCALAPPDATA": str(work)},
    ):
        env = _lane_env(tmp_path, extra)
        res = _run_pg(["bash", str(harness)], cwd=work, env=env, timeout=15)
        assert res.returncode == 1, f"Accepted unsafe candidate: stdout={res.stdout!r}"
    assert not marker_log.exists(), f"Unsafe candidate executed: {marker_log.read_text()}"


# --- AR4: scan_dast does no tool resolution or bwrap probe at import time ---

def test_ar4_scan_dast_no_resolution_or_probe_at_import(tmp_path):
    code = (
        f"import sys; sys.path.insert(0, {SCRIPTS_DIR!r})\n"
        "import subprocess\n"
        "calls = []\n"
        "subprocess.run = lambda *a, **kw: calls.append(a)\n"
        "import scan_dast\n"
        "assert scan_dast.SANDBOX_AVAILABLE is False\n"
        "assert scan_dast.BWRAP_AVAILABLE is False\n"
        "assert calls == [], f'subprocess.run called at import: {calls}'\n"
        "print('AR4_OK')\n"
    )
    res = _run_pg([sys.executable, "-I", "-c", code], cwd=tmp_path, env=_lane_env(tmp_path), timeout=15)
    assert res.returncode == 0, res.stderr
    assert "AR4_OK" in res.stdout


# --- PO1: _safe_exec computes realpath(root) once and each PATH entry once ---

def test_po1_safe_exec_single_pass_realpath(tmp_path, monkeypatch):
    import _safe_exec

    root = tmp_path / "root"
    root.mkdir()
    dirs = [str(tmp_path / f"d{i}") for i in range(200)]
    path_env = os.pathsep.join(dirs)

    orig_realpath = os.path.realpath
    count = [0]

    def counting_realpath(p):
        count[0] += 1
        return orig_realpath(p)

    monkeypatch.setattr(os.path, "realpath", counting_realpath)
    _safe_exec.sanitize_search_path(path_env=path_env, scanned_root=str(root))
    # 1 call for root + 200 calls for 200 unique PATH entries = 201 (not 400+ or 1000+)
    assert count[0] == 201, f"Expected 201 realpath calls, got {count[0]}"


# --- PO2: _wait_without_reap without waitid sleeps once ---

def test_po2_wait_without_reap_sleeps_once_without_waitid(monkeypatch):
    import _proc_group

    sleeps = []
    monkeypatch.setattr(os, "waitid", None, raising=False)
    monkeypatch.setattr(_proc_group.time, "sleep", lambda s: sleeps.append(s))

    class FakeProc:
        pid = 12345

    _proc_group._wait_without_reap(FakeProc(), 0.25)
    assert sleeps == [0.25], f"Expected single sleep(0.25), got {sleeps}"


# --- EP4: forensics_core._hardened_git_env and scan_provenance._SAFE_ENV never pass relative/empty HOME ---

def test_ep4_forensics_core_and_provenance_never_pass_relative_or_empty_home(monkeypatch):
    import forensics_core
    import scan_provenance

    for bad_home in ("", ".", "./rel"):
        monkeypatch.setenv("HOME", bad_home)
        git_env = forensics_core._hardened_git_env()
        assert os.path.isabs(git_env["HOME"]), f"Relative/empty HOME leaked: {git_env['HOME']!r}"

        captured = {}

        def fake_run(cmd, **kw):
            captured["env"] = kw.get("env")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        monkeypatch.setattr(scan_provenance.subprocess, "run", fake_run)
        scan_provenance._run(["/usr/bin/true"], env={"PATH": "/usr/bin:/bin", "HOME": bad_home})
        assert os.path.isabs(captured["env"]["HOME"]), f"Relative/empty HOME leaked: {captured['env']['HOME']!r}"


# --- EP5 & CS2: kill_registered_children bounds TOTAL reap wait across all children ---

def test_ep5_kill_registered_children_bounds_total_reap_budget(monkeypatch):
    import _proc_group

    class StubbornFakeProc:
        def __init__(self, pid):
            self.pid = pid
            self.returncode = None
            self.wait_timeouts = []

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            self.wait_timeouts.append(timeout)
            time.sleep(min(timeout or 0.0, 0.08))
            raise subprocess.TimeoutExpired(["fake"], timeout or 0.0)

    procs = [StubbornFakeProc(90000 + i) for i in range(6)]
    _proc_group._ACTIVE.clear()
    for p in procs:
        _proc_group._ACTIVE[p.pid] = (None, p)

    t0 = time.monotonic()
    stopped = _proc_group.kill_registered_children(grace=0.0, reap_budget=0.15)
    elapsed = time.monotonic() - t0
    assert stopped == 6
    # 6 children * 0.5s would be 3.0s; bounded total reap budget must finish well under 0.6s
    assert elapsed < 0.6, f"Total reap wait was not bounded: {elapsed:.2f}s"


# --- OB1: _proc_group signal handler emits one stderr line ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX signal handler")
def test_ob1_proc_group_signal_handler_logs_signal_and_child_count(tmp_path):
    code = (
        f"import os, signal, subprocess, sys, time; sys.path.insert(0, {SCRIPTS_DIR!r})\n"
        "import _proc_group\n"
        "_proc_group.install_signal_handlers()\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)\n"
        "_proc_group.register_child(_proc_group.get_process_group_id(p), p)\n"
        "os.kill(os.getpid(), signal.SIGTERM)\n"
    )
    res = _run_pg([sys.executable, "-I", "-c", code], cwd=tmp_path, env=_lane_env(tmp_path), timeout=15)
    assert res.returncode == 128 + signal.SIGTERM
    assert "SIGTERM" in res.stderr and "1 child" in res.stderr, res.stderr


# --- OB2: resolve_tool_with_reason + visible HIGH finding in scan_provenance ---

@pytest.mark.skipif(os.name == "nt", reason="POSIX fixture: extensionless sh tool and colon PATH")
def test_ob2_tool_inside_scanned_root_produces_high_finding(tmp_path, monkeypatch):
    import _safe_exec
    import scan_provenance

    repo = tmp_path / "repo"
    bin_dir = repo / "bin"
    bin_dir.mkdir(parents=True)
    (repo / "package.json").write_text('{"name":"demo","version":"1.0.0"}\n', encoding="utf-8")
    fake_cosign = bin_dir / "cosign"
    fake_cosign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_cosign.chmod(0o755)

    found, reason = _safe_exec.resolve_tool_with_reason(
        "cosign", scanned_root=str(repo), path_env=str(bin_dir)
    )
    assert found is None
    assert reason == "inside_scanned_root"

    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    findings = scan_provenance.scan_repo(str(repo), offline=True)
    assert any(
        f.severity == "high"
        and f.title == "tool on PATH resolves inside the scanned repository; refused"
        for f in findings
    ), findings


# --- OB5: _count_findings.py reports corrupt/truncated JSON as error, never 0 with OK ---

def test_ob5_count_findings_errors_on_corrupt_json_and_counts_valid(tmp_path):
    script = os.path.join(SCRIPTS_DIR, "_count_findings.py")
    env = _lane_env(tmp_path)

    bad = tmp_path / "corrupt.json"
    bad.write_text('{"findings": [', encoding="utf-8")
    r_bad = _run_pg([sys.executable, "-I", script, str(bad)], cwd=tmp_path, env=env, timeout=10)
    assert r_bad.returncode != 0
    assert r_bad.stdout.strip() == ""
    assert "invalid scanner JSON" in r_bad.stderr

    good_list = tmp_path / "list.json"
    good_list.write_text('[{"id":1},{"id":2}]', encoding="utf-8")
    r_list = _run_pg([sys.executable, "-I", script, str(good_list)], cwd=tmp_path, env=env, timeout=10)
    assert r_list.returncode == 0
    assert r_list.stdout.strip() == "2"

    good_obj = tmp_path / "obj.json"
    good_obj.write_text('{"findings":[{"id":1}]}', encoding="utf-8")
    r_obj = _run_pg([sys.executable, "-I", script, str(good_obj)], cwd=tmp_path, env=env, timeout=10)
    assert r_obj.returncode == 0
    assert r_obj.stdout.strip() == "1"
