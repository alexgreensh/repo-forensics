"""Round-9: the refresh controller must never touch the REAL user's OS scheduler
when HOME (USERPROFILE on Windows) is not the account's own home.

launchctl bootout/bootstrap act on gui/<uid>, schtasks and systemctl --user act
on the logged-in account, regardless of HOME. A test, sandbox or any run under
a throwaway HOME could otherwise unload or replace the user's real refresh job.

Every row stubs the scheduler binaries with a recorder (``_trusted_command``
resolves to a fake path, ``_run`` records argv), so nothing here can reach the
real launchd/systemd/Task Scheduler either way.
"""
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

pwd = pytest.importorskip("pwd", reason="POSIX passwd account-home check")

import refresh_controller as controller

PLATFORMS = ("macos", "linux", "windows")
SCHEDULER_BINARIES = {"launchctl", "systemctl", "schtasks"}


def _redirect_state(monkeypatch, tmp_path):
    home = tmp_path / "home"
    cache = home / ".cache" / "repo-forensics"
    data = home / ".local" / "share" / "repo-forensics"
    values = {
        "HOME": home,
        "CACHE_DIR": cache,
        "DATA_DIR": data,
        "VERSIONS_DIR": data / "versions",
        "ACTIVE_STATE": data / "active.json",
        "REFRESH_STATE": cache / "refresh-state.json",
        "SUCCESS_MARKER": cache / ".last-refresh-v2",
        "ATTEMPT_MARKER": cache / ".last-refresh-attempt",
        "DISABLED_MARKER": cache / "refresh.disabled",
        "CONTROLLER_LOCK": cache / "controller.lock",
        "BOOTSTRAP_LOG": cache / "scheduler.log",
        "REFRESH_STDIO_LOG": cache / "refresh-stdio.log",
    }
    for name, value in values.items():
        monkeypatch.setattr(controller, name, value)
    home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("REPO_FORENSICS_DISABLE_REFRESH", raising=False)
    return home


@pytest.fixture
def rig(monkeypatch, tmp_path):
    """Fake HOME, recording scheduler stubs, and a pinned account home."""
    home = _redirect_state(monkeypatch, tmp_path)
    calls = []
    spawned = []

    def trusted(name):
        return f"/stub/{name}" if name in SCHEDULER_BINARIES else None

    def run(args, timeout=10):
        calls.append(list(args))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def forbidden_subprocess(*args, **_kwargs):
        raise AssertionError(f"unexpected real subprocess: {args!r}")

    monkeypatch.setattr(controller, "_trusted_command", trusted)
    monkeypatch.setattr(controller, "_run", run)
    monkeypatch.setattr(controller.subprocess, "run", forbidden_subprocess)
    monkeypatch.setattr(controller.subprocess, "Popen", forbidden_subprocess)
    controller_path = tmp_path / "stable" / "scripts" / "refresh_controller.py"
    active = {"version": "9.9.9", "controller": str(controller_path),
              "refresh_script": str(controller_path.with_name("refresh_threat_dbs.py"))}
    monkeypatch.setattr(controller, "promote_payload", lambda _root=None: dict(active))
    monkeypatch.setattr(controller, "_active_is_usable", lambda _active: True)
    monkeypatch.setattr(controller, "_detached_fallback",
                        lambda _active: spawned.append(_active) or True)

    real_getpwuid = pwd.getpwuid
    account = {"home": str(tmp_path / "real-account-home")}

    def getpwuid(uid):
        entry = real_getpwuid(uid)
        return SimpleNamespace(pw_name=entry.pw_name, pw_uid=entry.pw_uid,
                               pw_gid=entry.pw_gid, pw_dir=account["home"],
                               pw_shell=entry.pw_shell)

    monkeypatch.setattr(pwd, "getpwuid", getpwuid)

    def use_account_home(path):
        account["home"] = str(path)

    return SimpleNamespace(home=home, calls=calls, spawned=spawned,
                           use_account_home=use_account_home, monkeypatch=monkeypatch)


def _scheduler_calls(rig):
    return [argv for argv in rig.calls
            if argv and os.path.basename(argv[0]) in SCHEDULER_BINARIES]


def _on(rig, platform_name):
    rig.monkeypatch.setattr(controller, "_platform_name", lambda: platform_name)


# --- HOME is NOT the account home: the OS scheduler is never invoked ---------

@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_ensure_under_foreign_home_never_invokes_scheduler(rig, platform_name):
    _on(rig, platform_name)
    result = controller.ensure(rig.home / "candidate")
    assert _scheduler_calls(rig) == []
    assert result["scheduler_healthy"] is False
    assert "skipped" in result["scheduler"] and "account home" in result["scheduler"]
    assert result["status"] != "repair-needed", result
    assert "error" not in result, result


@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_env_kill_switch_under_foreign_home_never_invokes_scheduler(rig, platform_name):
    _on(rig, platform_name)
    rig.monkeypatch.setenv("REPO_FORENSICS_DISABLE_REFRESH", "1")
    result = controller.ensure(rig.home / "candidate")
    assert _scheduler_calls(rig) == []
    assert result["status"] == "disabled"
    assert result["ok"] is True
    assert "skipped" in result["scheduler"]
    assert controller.DISABLED_MARKER.exists()


@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_sticky_disable_marker_under_foreign_home_never_invokes_scheduler(rig, platform_name):
    _on(rig, platform_name)
    controller.CACHE_DIR.mkdir(parents=True)
    controller.DISABLED_MARKER.write_bytes(b"disabled by user\n")
    result = controller.ensure(rig.home / "candidate")
    assert _scheduler_calls(rig) == []
    assert result["status"] == "disabled"
    assert "skipped" in result["scheduler"]


@pytest.mark.parametrize("command", ("disable", "uninstall"))
@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_cli_disable_and_uninstall_under_foreign_home_never_invoke_scheduler(
        rig, platform_name, command, capsys):
    _on(rig, platform_name)
    code = controller.main([command, "--json"])
    assert _scheduler_calls(rig) == []
    assert code == 0
    assert "skipped" in capsys.readouterr().out
    assert controller.DISABLED_MARKER.exists()


@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_remove_all_under_foreign_home_never_invokes_scheduler(rig, platform_name):
    _on(rig, platform_name)
    # Files under the throwaway HOME may still be cleaned up; that is not the OS.
    plist = rig.home / "Library" / "LaunchAgents" / f"{controller.LABEL}.plist"
    plist.parent.mkdir(parents=True)
    plist.write_text("<plist/>")
    ok, detail = controller._remove_all_schedulers()
    assert _scheduler_calls(rig) == []
    assert ok is True
    assert "skipped" in detail and "account home" in detail


@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_legacy_cleanup_trigger_and_status_under_foreign_home_never_invoke_scheduler(
        rig, platform_name):
    _on(rig, platform_name)
    controller._retire_legacy_scheduler()
    assert controller._trigger_scheduler(platform_name) is False
    healthy, detail = controller._scheduler_status({"controller": "/x"})
    assert _scheduler_calls(rig) == []
    assert healthy is False and "skipped" in detail


@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_foreign_home_detected_through_symlinked_alias(rig, platform_name, tmp_path):
    """A symlink to the real home IS the real home (realpath on both sides)."""
    _on(rig, platform_name)
    alias = tmp_path / "alias-to-home"
    alias.symlink_to(rig.home)
    rig.use_account_home(alias)
    controller._remove_all_schedulers()
    assert _scheduler_calls(rig) != []


def test_unknown_account_home_fails_closed(rig):
    """If the account home cannot be resolved, do not touch the OS scheduler."""
    _on(rig, "macos")

    def broken(_uid):
        raise KeyError("no passwd entry")

    rig.monkeypatch.setattr(pwd, "getpwuid", broken)
    ok, detail = controller._remove_all_schedulers()
    assert _scheduler_calls(rig) == []
    assert "skipped" in detail


# --- HOME IS the account home: the scheduler is managed as before -----------

@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_ensure_under_account_home_invokes_scheduler(rig, platform_name):
    _on(rig, platform_name)
    rig.use_account_home(rig.home)
    result = controller.ensure(rig.home / "candidate")
    tools = {os.path.basename(argv[0]) for argv in _scheduler_calls(rig)}
    expected = {"macos": "launchctl", "linux": "systemctl", "windows": "schtasks"}[platform_name]
    assert expected in tools, rig.calls
    assert "skipped" not in str(result.get("scheduler"))


@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_env_kill_switch_under_account_home_invokes_scheduler(rig, platform_name):
    _on(rig, platform_name)
    rig.use_account_home(rig.home)
    rig.monkeypatch.setenv("REPO_FORENSICS_DISABLE_REFRESH", "1")
    result = controller.ensure(rig.home / "candidate")
    assert _scheduler_calls(rig) != []
    assert result["status"] == "disabled"


@pytest.mark.parametrize("command", ("disable", "uninstall"))
@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_cli_disable_and_uninstall_under_account_home_invoke_scheduler(
        rig, platform_name, command, capsys):
    _on(rig, platform_name)
    rig.use_account_home(rig.home)
    controller.main([command, "--json"])
    capsys.readouterr()
    assert _scheduler_calls(rig) != []


@pytest.mark.parametrize("platform_name", PLATFORMS)
def test_remove_all_and_legacy_cleanup_under_account_home_invoke_scheduler(rig, platform_name):
    _on(rig, platform_name)
    rig.use_account_home(rig.home)
    ok, detail = controller._remove_all_schedulers()
    assert ok is True and "skipped" not in detail
    assert _scheduler_calls(rig) != []
    rig.calls.clear()
    controller._retire_legacy_scheduler()
    if platform_name != "linux":  # linux has no legacy job to retire
        assert _scheduler_calls(rig) != []


# --- the guard itself --------------------------------------------------------

def test_guard_compares_realpaths_and_reports_skip(rig, tmp_path):
    import _scheduler_home

    rig.use_account_home(rig.home)
    assert _scheduler_home.is_account_home(rig.home) is True
    assert _scheduler_home.is_account_home(Path(str(rig.home) + "/")) is True
    assert _scheduler_home.is_account_home(tmp_path / "elsewhere") is False
    assert "HOME is not the account home" in _scheduler_home.SKIP_DETAIL
