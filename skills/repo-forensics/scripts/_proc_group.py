"""Shared process-group lifecycle and signal cleanup helpers.

Used by session_scan.py and auto_scan.py so child scanners and process groups
do not survive parent timeouts, SIGTERM, or SIGINT. Python 3.8+, stdlib only,
and safe on Windows (where os.getpgid/os.killpg do not exist).
"""
import os
import signal
import time

# Maps proc.pid -> (pgid_or_None, proc). Accessed without a lock so a signal
# arriving while the main thread updates _ACTIVE can never deadlock.
_ACTIVE = {}
_HANDLERS_INSTALLED = False


def get_process_group_id(proc):
    """Return POSIX process group id for a subprocess, or None on Windows."""
    getpgid = getattr(os, "getpgid", None)
    if proc is None or getpgid is None:
        return None
    try:
        return getpgid(proc.pid)
    except OSError:
        return None


def kill_process_group(pgid, proc, grace=1.0):
    """Terminate a POSIX process group (escalating to SIGKILL), or fall back to proc."""
    import subprocess
    killpg = getattr(os, "killpg", None)
    getpgrp = getattr(os, "getpgrp", None)
    sigterm = getattr(signal, "SIGTERM", None)
    sigkill = getattr(signal, "SIGKILL", None)
    my_pgrp = getpgrp() if getpgrp is not None else None
    own_group = bool(
        pgid
        and killpg is not None
        and pgid != my_pgrp
        and (proc is None or pgid == proc.pid)
    )

    if own_group:
        try:
            if sigterm is not None:
                killpg(pgid, sigterm)
        except OSError:
            pass
        exited = False
        if proc is not None:
            try:
                proc.wait(timeout=max(0.0, grace))
                exited = True
            except (subprocess.TimeoutExpired, OSError):
                pass
        # Always SIGKILL the child's own group once after the leader exits or
        # times out so TERM-ignoring descendants cannot survive as orphans.
        if sigkill is not None:
            try:
                killpg(pgid, sigkill)
            except OSError:
                pass
        if proc is not None and not exited:
            try:
                proc.wait(timeout=1.0)
            except (subprocess.TimeoutExpired, OSError):
                pass
        return

    if proc is not None:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            pass


def register_child(pgid, proc):
    """Track an active child process (and optional distinct pgid) for signal cleanup."""
    if proc is not None:
        _ACTIVE[proc.pid] = (pgid, proc)


def unregister_child(proc):
    """Stop tracking a finished child process."""
    if proc is not None:
        _ACTIVE.pop(proc.pid, None)


def kill_registered_children(grace=0.5):
    """Terminate all active tracked children/groups before parent exit.

    Never signals our own process group so siblings and pipe consumers survive.
    Copies _ACTIVE without a lock so signals during registration cannot deadlock.
    """
    import subprocess
    items = list(_ACTIVE.copy().values())
    _ACTIVE.clear()
    if not items:
        return

    killpg = getattr(os, "killpg", None)
    getpgrp = getattr(os, "getpgrp", None)
    sigterm = getattr(signal, "SIGTERM", None)
    sigkill = getattr(signal, "SIGKILL", None)
    my_pgrp = getpgrp() if getpgrp is not None else None

    distinct_pgids = set()
    for pgid, proc in items:
        if pgid and killpg is not None and pgid == proc.pid and pgid != my_pgrp:
            distinct_pgids.add(pgid)
            try:
                if sigterm is not None:
                    killpg(pgid, sigterm)
            except OSError:
                pass
        else:
            try:
                proc.terminate()
            except OSError:
                pass

    deadline = time.monotonic() + max(0.0, grace)
    for pgid, proc in items:
        exited = False
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            exited = True
        except (subprocess.TimeoutExpired, OSError):
            pass
        # Always SIGKILL the child's own group once after the leader exits or
        # times out so TERM-ignoring descendants cannot survive as orphans.
        if pgid in distinct_pgids and sigkill is not None:
            try:
                killpg(pgid, sigkill)
            except OSError:
                pass
        if not exited:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=0.5)
            except (subprocess.TimeoutExpired, OSError):
                pass


def _handle_termination_signal(signum, _frame):
    kill_registered_children(grace=0.5)
    os._exit(128 + signum)


def install_signal_handlers():
    """Install SIGTERM/SIGINT handlers that clean up tracked children before exit."""
    global _HANDLERS_INSTALLED
    if _HANDLERS_INSTALLED:
        return
    import threading
    if threading.current_thread() is not threading.main_thread():
        return
    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_termination_signal)
            except (OSError, ValueError):
                pass
    _HANDLERS_INSTALLED = True


def run_tracked_subprocess(cmd, timeout, cwd, start_new_session=False):
    """Run a subprocess while registering it for parent-signal cleanup."""
    import subprocess
    kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "cwd": cwd,
    }
    if start_new_session and os.name != "nt":
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)
    pgid = get_process_group_id(proc) if start_new_session else None
    register_child(pgid, proc)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        kill_process_group(pgid, proc)
        raise
    finally:
        unregister_child(proc)
        for stream in (proc.stdout, proc.stderr):
            if stream and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
