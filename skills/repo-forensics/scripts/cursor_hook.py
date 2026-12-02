"""Cursor non-blocking hook entrypoint (afterShellExecution, sessionStart).

Python port of hooks/cursor/run_auto_scan.sh and run_session_scan.sh so the
installed Cursor hooks use one platform-neutral form:

    <python> -I ".../cursor_hook.py" auto|session REPO_FORENSICS_MANAGED=1 CLAUDE_PLUGIN_ROOT="<root>"

No POSIX environment assignment and no bash, so the same command works under
POSIX shells and Windows. The CLAUDE_PLUGIN_ROOT=<root> argument written by the
installer is authoritative; an inherited root never overrides it. These hooks
never block: every failure path prints the neutral verdict and exits 0.
"""
import os
import subprocess
import sys
import time

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import _safe_exec  # noqa: E402

# event -> (scanner script, neutral verdict, scan-guard name, debounce seconds)
EVENTS = {
    "auto": ("auto_scan.py", '{"permission": "allow", "user_message": "", "agent_message": ""}',
             "auto", 90),
    "session": ("session_scan.py", "{}", "session", 60),
}


def _arg_root(argv):
    for arg in argv:
        if arg.startswith("CLAUDE_PLUGIN_ROOT=") and len(arg) > len("CLAUDE_PLUGIN_ROOT="):
            return arg.split("=", 1)[1]
    return None


def _plugin_root(argv):
    return (_arg_root(argv) or os.environ.get("CLAUDE_PLUGIN_ROOT", "")
            or os.path.abspath(os.path.join(_SCRIPT_DIR, "..", "..", "..")))


def _int_env(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _on_windows():
    return os.name == "nt"


def _windows_pid_alive(pid):
    """True/False from OpenProcess + GetExitCodeProcess; None when unknown.

    Read-only: os.kill(pid, 0) would terminate the process on Windows.
    """
    try:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = k32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
        if not handle:
            err = ctypes.get_last_error()
            return False if err == 87 else (True if err == 5 else None)  # INVALID_PARAMETER / DENIED
        try:
            code = ctypes.c_ulong(0)
            if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return None
            return code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(handle)
    except (AttributeError, ImportError, OSError, ValueError):
        return None


def _holder_alive(pid):
    if pid <= 0:
        return True
    if _on_windows():
        alive = _windows_pid_alive(pid)
        return True if alive is None else alive  # unknown keeps the age rule
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def scan_guard(name, debounce):
    """Port of hooks/scan_guard.sh: one scan per kind at a time, debounced."""
    if os.environ.get("REPO_FORENSICS_DISABLE_SCAN_GUARD", "0") == "1":
        return True
    debounce = _int_env("REPO_FORENSICS_SCAN_DEBOUNCE", debounce)
    stale = _int_env("REPO_FORENSICS_SCAN_STALE", 600)
    uid = os.getuid() if hasattr(os, "getuid") else "user"
    base = os.environ.get("TMPDIR") or ("/tmp" if os.name != "nt" else os.environ.get("TEMP", ""))
    if not base:
        return True
    lock = os.path.join(base, f"repo-forensics-{uid}", f"{name}.lock")
    try:
        os.makedirs(os.path.dirname(lock), exist_ok=True)
    except OSError:
        return True  # cannot guard: scan anyway
    now = int(time.time())

    def take():
        try:
            os.mkdir(lock)
        except OSError:
            return False
        for fname, value in (("pid", os.getpid()), ("started", now)):
            try:
                with open(os.path.join(lock, fname), "w", encoding="ascii") as fh:
                    fh.write(f"{value}\n")
            except OSError:
                pass
        return True

    if take():
        return True

    def read_int(fname):
        try:
            with open(os.path.join(lock, fname), "r", encoding="ascii") as fh:
                return int(fh.read().strip() or 0)
        except (OSError, ValueError):
            return 0

    holder, age = read_int("pid"), now - read_int("started")
    if holder and _holder_alive(holder) and age < stale:
        return False
    if debounce > 0 and age < debounce:
        return False
    for fname in ("pid", "started"):
        try:
            os.unlink(os.path.join(lock, fname))
        except OSError:
            pass
    try:
        os.rmdir(lock)
    except OSError:
        pass
    return take()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    event = argv[0] if argv and argv[0] in EVENTS else None
    if event is None:
        print("[repo-forensics] cursor_hook.py: expected 'auto' or 'session'", file=sys.stderr)
        return 0
    script_name, neutral, guard_name, debounce = EVENTS[event]
    home = os.environ.get("HOME", "")
    if not home or _safe_exec.is_relative_home(home):
        print("[repo-forensics] Skipping Cursor %s scan: HOME is unset, empty, or relative; "
              "refusing to fall back to account home." % event, file=sys.stderr)
        print(neutral)
        return 0
    root = _plugin_root(argv[1:])
    script = os.path.join(root, "skills", "repo-forensics", "scripts", script_name)
    if event == "session":
        try:
            import cursor_pre_scan
            cursor_pre_scan._bootstrap_refresh(root)
        except Exception:  # never let the refresh kick break the hook
            pass
    if not os.path.isfile(script):
        print("[repo-forensics] WARNING: %s not found at: %s. Update or reinstall "
              "repo-forensics." % (script_name, script), file=sys.stderr)
        print(neutral)
        return 0
    if not scan_guard(guard_name, debounce):
        print(neutral)
        return 0
    env = _safe_exec.sanitize_child_env()
    env["CLAUDE_PLUGIN_ROOT"] = root
    env["PYTHONSAFEPATH"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    cmd = [sys.executable, "-I", script, "--adapter", "cursor"]
    try:
        sys.stdout.flush()
        if os.name == "posix":
            # Same as the wrapper's exec: Cursor's timeout kill reaches the scanner itself.
            os.execve(sys.executable, cmd, env)
        proc = subprocess.run(cmd, env=env, check=False)  # stdin is inherited
    except (OSError, subprocess.SubprocessError) as exc:
        print("[repo-forensics] Cursor %s scan could not start: %s" % (event, exc), file=sys.stderr)
        print(neutral)
        return 0
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
