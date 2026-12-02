"""Replay the round-ten review's overlapping uninstall and moved project."""
import json
import subprocess
import sys
import time
from pathlib import Path

from test_hotfix_round10 import INSTALLER, _install, _installed_root, _lane_env, _project_gate
from test_hotfix_round7 import POSIX_ONLY, _verdict
from test_hotfix_round8 import _run_gate


PAUSED_INSTALL = """
import sys, time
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
