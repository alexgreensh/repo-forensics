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
_SHUTTING_DOWN = False
_IN_SIGNAL_HANDLER = False


def get_process_group_id(proc):
    """Return POSIX process group id for a subprocess, or None on Windows."""
    getpgid = getattr(os, "getpgid", None)
    if proc is None or getpgid is None:
        return None
    try:
        return getpgid(proc.pid)
    except OSError:
        return None


def _wait_without_reap(proc, timeout):
    """Wait up to *timeout* seconds for *proc* to exit without reaping it.

    Keeping the leader unreaped guarantees the OS cannot recycle proc.pid
    (and therefore pgid == proc.pid) to an unrelated process before we send
    SIGKILL to the process group.
    """
    if timeout <= 0.0:
        return
    deadline = time.monotonic() + timeout
    waitid = getattr(os, "waitid", None)
    p_pid = getattr(os, "P_PID", None)
    wexited = getattr(os, "WEXITED", None)
    wnohang = getattr(os, "WNOHANG", None)
    wnowait = getattr(os, "WNOWAIT", None)
    can_peek = (
        waitid is not None
        and p_pid is not None
        and wexited is not None
        and wnohang is not None
        and wnowait is not None
        and isinstance(getattr(proc, "pid", None), int)
    )
    # When os.waitid/WNOWAIT is unavailable (e.g. macOS Python < 3.13), sleep
    # through the grace window rather than calling proc.poll(): poll() calls
    # waitpid(WNOHANG) and reaps the leader as soon as it exits, which would
    # let the OS recycle pgid == proc.pid before we send SIGKILL to the group.
    while True:
        if can_peek:
            try:
                if waitid(p_pid, proc.pid, wexited | wnohang | wnowait) is not None:
                    return
            except OSError:
                return
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return
        time.sleep(min(0.02, remaining))


def kill_process_group(pgid, proc, grace=1.0):
    """Terminate a POSIX process group (escalating to SIGKILL), or fall back to proc."""
    import subprocess
    killpg = getattr(os, "killpg", None)
    getpgrp = getattr(os, "getpgrp", None)
    sigterm = getattr(signal, "SIGTERM", None)
    sigkill = getattr(signal, "SIGKILL", None)
    my_pgrp = getpgrp() if getpgrp is not None else None
    # Only signal pgid when proc is our unreaped group leader (pgid == proc.pid).
    # Once proc is reaped, the OS can recycle its pid/pgid to another process.
    own_group = bool(
        pgid
        and proc is not None
        and getattr(proc, "returncode", None) is None
        and killpg is not None
        and pgid != my_pgrp
        and pgid == proc.pid
    )

    if own_group:
        try:
            if sigterm is not None:
                killpg(pgid, sigterm)
        except OSError:
            pass
        _wait_without_reap(proc, max(0.0, grace))
        # Send SIGKILL before reaping proc so pgid == proc.pid is still pinned
        # by the unreaped leader and cannot belong to an unrelated process.
        if sigkill is not None:
            try:
                killpg(pgid, sigkill)
            except OSError:
                pass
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
    if proc is None:
        return
    if _SHUTTING_DOWN:
        kill_process_group(pgid, proc, grace=0.0)
        return
    _ACTIVE[proc.pid] = (pgid, proc)
    if _SHUTTING_DOWN:
        _ACTIVE.pop(proc.pid, None)
        kill_process_group(pgid, proc, grace=0.0)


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
        if (
            pgid
            and proc is not None
            and getattr(proc, "returncode", None) is None
            and killpg is not None
            and pgid == proc.pid
            and pgid != my_pgrp
        ):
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
        if pgid in distinct_pgids:
            _wait_without_reap(proc, max(0.0, deadline - time.monotonic()))
            # SIGKILL the group before reaping the leader so pgid cannot be recycled.
            if sigkill is not None:
                try:
                    killpg(pgid, sigkill)
                except OSError:
                    pass
            try:
                proc.wait(timeout=0.5)
            except (subprocess.TimeoutExpired, OSError):
                pass
            continue

        exited = False
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            exited = True
        except (subprocess.TimeoutExpired, OSError):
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
    global _SHUTTING_DOWN, _IN_SIGNAL_HANDLER
    if _IN_SIGNAL_HANDLER:
        return
    _IN_SIGNAL_HANDLER = True
    _SHUTTING_DOWN = True
    for sig_name in ("SIGTERM", "SIGINT", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
    kill_registered_children(grace=0.5)
    for _ in range(5):
        if not _ACTIVE:
            break
        kill_registered_children(grace=0.0)
    os._exit(128 + signum)


def install_signal_handlers():
    """Install SIGTERM/SIGINT/SIGHUP handlers that clean up tracked children before exit."""
    global _HANDLERS_INSTALLED
    if _HANDLERS_INSTALLED:
        return
    import threading
    if threading.current_thread() is not threading.main_thread():
        return
    for sig_name in ("SIGTERM", "SIGINT", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_termination_signal)
            except (OSError, ValueError):
                pass
    _HANDLERS_INSTALLED = True


def run_tracked_subprocess(cmd, timeout, cwd, start_new_session=True, env=None):
    """Run a subprocess while registering it for parent-signal cleanup."""
    import subprocess
    if _SHUTTING_DOWN:
        raise OSError("process group shutting down")
    kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "cwd": cwd,
    }
    if env is not None:
        kwargs["env"] = env
    if start_new_session and os.name != "nt":
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)
    pgid = get_process_group_id(proc) if start_new_session else None
    register_child(pgid, proc)
    if _SHUTTING_DOWN:
        raise OSError("process group shutting down")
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
