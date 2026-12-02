"""Replay the round-ten review's overlapping uninstall and moved project."""
import json
import subprocess
import sys

import pytest

from test_hotfix_round10 import INSTALLER, _install, _installed_root, _lane_env, _project_gate
from test_hotfix_round7 import POSIX_ONLY, _verdict
from test_hotfix_round8 import _run_gate


PAUSED_INSTALL = """
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
import cursor_install
write = cursor_install._atomic_write_config
def pause(path, config):
    print('before config write', flush=True)
    assert sys.stdin.readline().strip() == 'resume'
    return write(path, config)
cursor_install._atomic_write_config = pause
sys.exit(cursor_install.main(sys.argv[2:]))
"""


def _project(tmp_path):
    root = _installed_root(tmp_path, manifest=False)
    wrappers = root / "hooks" / "cursor"
    wrappers.mkdir(parents=True)
    for name in ("run_pre_scan.sh", "run_auto_scan.sh", "run_session_scan.sh"):
        (wrappers / name).touch()
    project = tmp_path / "project"
    project.mkdir()
    _install(tmp_path, root, "project", project)
    return root, project


def _assert_removed(root, project):
    config = project / ".cursor"
    assert json.loads((config / "hooks.json").read_text())["hooks"] == {}
    assert not (config / "repo-forensics-manifest.json").exists()
    assert not list(root.glob("install-manifest*.json"))


def test_uninstall_waits_for_paused_reinstall(tmp_path):
    root, project = _project(tmp_path)
    args = [INSTALLER, "--scope", "project", "--root", str(root)]
    env = _lane_env(tmp_path)
    with subprocess.Popen([sys.executable, "-I", "-c", PAUSED_INSTALL] + args, cwd=project,
                          env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as installer:
        try:
            assert installer.stdout.readline().strip() == "before config write"
            with subprocess.Popen([sys.executable] + args + ["--uninstall"], cwd=project, env=env) as remover:
                try:
                    # On the old installer uninstall finishes inside the gap. With a lock it waits.
                    remover.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
                finally:
                    installer.communicate("resume\n", timeout=10)
                assert installer.returncode == 0
                assert remover.wait(timeout=10) == 0
        finally:
            if installer.poll() is None:
                installer.kill()
    _assert_removed(root, project)


@POSIX_ONLY
def test_moved_project_gate_verify_and_uninstall(tmp_path):
    root, project = _project(tmp_path)
    _install(tmp_path, root, "project", project, "--verify")
    moved = project.rename(tmp_path / "moved")
    result = _run_gate(moved, _project_gate(moved))
    assert (_verdict(result), result.returncode) == ("allow", 0), result.stderr
    _install(tmp_path, root, "project", moved, "--verify")
    _install(tmp_path, root, "project", moved, "--uninstall")
    _assert_removed(root, moved)


@POSIX_ONLY
def test_round_ten_commands_verify_and_read_their_original_manifest(tmp_path, monkeypatch):
    import cursor_install
    import _cursor_scope

    root, project = _project(tmp_path)
    monkeypatch.chdir(project)
    scope_id = _cursor_scope.old_scope_id("project")
    config = project / ".cursor"
    local = config / _cursor_scope.MANIFEST
    old = _cursor_scope.old_manifest(root, scope_id)
    local.rename(old)
    legacy = root / _cursor_scope.LEGACY
    legacy.write_text('{"files": []}')
    # The newly installed command can also read the former plugin-root format.
    result = _run_gate(project, _project_gate(project))
    assert (_verdict(result), result.returncode) == ("allow", 0)
    hooks = cursor_install._managed_hooks(root, scope_id)
    (config / "hooks.json").write_text(json.dumps({"version": 1, "hooks": hooks}))
    _install(tmp_path, root, "project", project, "--verify")
    result = _run_gate(project, _project_gate(project))
    assert (_verdict(result), result.returncode) == ("allow", 0)
    old.write_text("{}")
    result = _run_gate(project, _project_gate(project))
    assert (_verdict(result), result.returncode) == ("deny", 2)
    _install(tmp_path, root, "project", project, "--uninstall")
    assert not old.exists()
    assert legacy.is_file()


@POSIX_ONLY
def test_scanner_uses_local_claims_even_with_valid_shared_manifest(tmp_path):
    root, project = _project(tmp_path)
    scripts = root / "skills" / "repo-forensics" / "scripts"
    (scripts / "pre_scan.py").write_text(
        "import json, os, sys\n"
        "sys.path.insert(0, os.path.dirname(__file__))\n"
        "import hook_adapter as adapter\n"
        "state, _ = adapter.check_install_integrity(os.environ['CLAUDE_PLUGIN_ROOT'])\n"
        "deny = state == adapter.INTEGRITY_TAMPER\n"
        "print(json.dumps({'permission': 'deny' if deny else 'allow'}))\n"
        "sys.exit(2 if deny else 0)\n")
    (root / "install-manifest.json").write_text('{"files": []}')
    (scripts / "cursor_hook.py").unlink()
    result = _run_gate(project, _project_gate(project))
    assert (_verdict(result), result.returncode) == ("deny", 2), result.stderr


def test_busy_lock_times_out_and_releases_after_close(tmp_path):
    from _cursor_lock import scope_lock

    with scope_lock(tmp_path):
        with pytest.raises(TimeoutError, match="Timed out waiting for Cursor config lock"):
            with scope_lock(tmp_path, timeout=0.05):
                pytest.fail("another writer acquired the lock")
    with scope_lock(tmp_path, timeout=0):
        pass


def test_upgrade_then_move_retires_the_old_location(tmp_path, monkeypatch):
    import cursor_install
    import _cursor_scope

    root, project = _project(tmp_path)
    monkeypatch.chdir(project)
    config = project / ".cursor"
    scope_id = _cursor_scope.old_scope_id("project")
    old = _cursor_scope.old_manifest(root, scope_id)
    (config / _cursor_scope.MANIFEST).rename(old)
    hooks = cursor_install._managed_hooks(root, scope_id)
    (config / "hooks.json").write_text(json.dumps({"version": 1, "hooks": hooks}))
    _install(tmp_path, root, "project", project)
    monkeypatch.chdir(tmp_path)
    moved = project.rename(tmp_path / "moved")
    _install(tmp_path, root, "project", moved, "--verify")
    _install(tmp_path, root, "project", moved, "--uninstall")
    _assert_removed(root, moved)
