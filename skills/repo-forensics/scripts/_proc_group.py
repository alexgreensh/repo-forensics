"""Shared process-group lifecycle and signal cleanup helpers.

Used by session_scan.py and auto_scan.py so child scanners and process groups
do not survive parent timeouts, SIGTERM, or SIGINT. Python 3.8+, stdlib only,
and safe on Windows (where os.getpgid/os.killpg do not exist).
"""
import os
import signal
import subprocess
import threading
import time

# Maps proc.pid -> (pgid_or_None, proc). Accessed without a lock so a signal
# arriving while the main thread updates _ACTIVE can never deadlock.
_ACTIVE = {}
# Maps opaque token -> thread_ident while a thread is between Popen and register.
_LAUNCH_TOKENS = {}
# Optional test hook invoked between Popen and register_child.
_ON_BEFORE_REGISTER_HOOK = None
_HANDLERS_INSTALLED = False
_SHUTTING_DOWN = False
_IN_SIGNAL_HANDLER = False

_TERM_SIGNAL_NAMES = ("SIGTERM", "SIGINT", "SIGHUP")


def get_process_group_id(proc):
    """Return POSIX process group id for a subprocess, or None on Windows."""
    getpgid = getattr(os, "getpgid", None)
    if proc is None or getpgid is None:
        return None
    try:
        return getpgid(proc.pid)
    except OSError:
        return None


def _is_own_group(pgid, proc, my_pgrp, killpg):
    """Return True only when *proc* is our unreaped group leader (pgid == proc.pid)."""
    return bool(
        pgid
        and proc is not None
        and getattr(proc, "returncode", None) is None
        and killpg is not None
        and pgid != my_pgrp
        and pgid == proc.pid
    )


def _wait_without_reap(proc, timeout):
    """Wait up to *timeout* seconds for *proc* to exit without reaping it.

    Keeping the leader unreaped guarantees the OS cannot recycle proc.pid
    (and therefore pgid == proc.pid) to an unrelated process before we send
    SIGKILL to the process group.
    """
    if timeout <= 0.0:
        return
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
    if not can_peek:
        # Without waitid/WNOWAIT we cannot peek without reaping; sleep the
        # grace window in one call instead of busy-polling every 20 ms.
        time.sleep(timeout)
        return
    deadline = time.monotonic() + timeout
    while True:
        try:
            if waitid(p_pid, proc.pid, wexited | wnohang | wnowait) is not None:
                return
        except OSError:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return
        time.sleep(min(0.02, remaining))


def _reap_with_deadline(proc, deadline):
    """Reap *proc* within *deadline* (monotonic seconds)."""
    if proc is None:
        return
    try:
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    except (subprocess.TimeoutExpired, OSError):
        pass


def _teardown_entries(entries, grace, reap_budget):
    """Shared two-phase teardown (SIGTERM -> grace -> SIGKILL -> bounded reap).

    Returns the number of children actually signalled (not merely attempted).
    """
    if not entries:
        return 0
    killpg = getattr(os, "killpg", None)
    getpgrp = getattr(os, "getpgrp", None)
    sigterm = getattr(signal, "SIGTERM", None)
    sigkill = getattr(signal, "SIGKILL", None)
    my_pgrp = getpgrp() if getpgrp is not None else None

    own_groups = []
    direct_procs = []
    signalled = set()
    for pgid, proc in entries:
        if proc is None:
            continue
        if _is_own_group(pgid, proc, my_pgrp, killpg):
            own_groups.append((pgid, proc))
            if sigterm is not None:
                try:
                    killpg(pgid, sigterm)
                    signalled.add(id(proc))
                except OSError:
                    pass
        else:
            direct_procs.append(proc)
            try:
                proc.terminate()
                signalled.add(id(proc))
            except OSError:
                pass

    grace_deadline = time.monotonic() + max(0.0, grace)
    for pgid, proc in own_groups:
        _wait_without_reap(proc, max(0.0, grace_deadline - time.monotonic()))
        # Send SIGKILL before reaping proc so pgid == proc.pid is still pinned
        # by the unreaped leader and cannot belong to an unrelated process.
        if sigkill is not None:
            try:
                killpg(pgid, sigkill)
                signalled.add(id(proc))
            except OSError:
                pass

    unexited_direct = []
    for proc in direct_procs:
        try:
            proc.wait(timeout=max(0.0, grace_deadline - time.monotonic()))
        except (subprocess.TimeoutExpired, OSError):
            unexited_direct.append(proc)
    for proc in unexited_direct:
        try:
            proc.kill()
            signalled.add(id(proc))
        except OSError:
            pass

    reap_deadline = time.monotonic() + max(0.0, reap_budget)
    for _, proc in own_groups:
        _reap_with_deadline(proc, reap_deadline)
    for proc in unexited_direct:
        _reap_with_deadline(proc, reap_deadline)

    return len(signalled)


def kill_process_group(pgid, proc, grace=1.0):
    """Terminate a POSIX process group (escalating to SIGKILL), or fall back to proc."""
    if proc is None:
        return
    killpg = getattr(os, "killpg", None)
    getpgrp = getattr(os, "getpgrp", None)
    my_pgrp = getpgrp() if getpgrp is not None else None
    if _is_own_group(pgid, proc, my_pgrp, killpg):
        _teardown_entries([(pgid, proc)], grace=grace, reap_budget=1.0)
        return
    try:
        proc.kill()
    except OSError:
        pass
    _reap_with_deadline(proc, time.monotonic() + 2.0)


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


def kill_registered_children(grace=0.5, reap_budget=0.5):
    """Terminate all active tracked children/groups before parent exit.

    Never signals our own process group so siblings and pipe consumers survive.
    Copies _ACTIVE without a lock so signals during registration cannot deadlock.
    Returns the number of child entries stopped.
    """
    items = list(_ACTIVE.copy().values())
    _ACTIVE.clear()
    return _teardown_entries(items, grace=grace, reap_budget=reap_budget)


def _signal_name(signum):
    try:
        return signal.Signals(signum).name
    except (ValueError, AttributeError):
        return str(signum)


def _term_signals():
    sigs = set()
    for sig_name in _TERM_SIGNAL_NAMES:
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            sigs.add(sig)
    return sigs


def _other_threads_launching():
    my_tid = threading.get_ident()
    return any(tid != my_tid for tid in list(_LAUNCH_TOKENS.values()))


def _handle_termination_signal(signum, _frame):
    global _SHUTTING_DOWN, _IN_SIGNAL_HANDLER
    if _IN_SIGNAL_HANDLER:
        return
    _IN_SIGNAL_HANDLER = True
    _SHUTTING_DOWN = True
    for sig in _term_signals():
        try:
            signal.signal(sig, signal.SIG_IGN)
        except (OSError, ValueError):
            pass
    stopped = kill_registered_children(grace=0.5)
    # Wait briefly for any worker thread mid-launch (between Popen and register)
    # so it registers or kills its child before we call os._exit().
    wait_deadline = time.monotonic() + 1.0
    while _ACTIVE or (_other_threads_launching() and time.monotonic() < wait_deadline):
        if _ACTIVE:
            stopped += kill_registered_children(grace=0.0)
        else:
            time.sleep(0.005)
    if _ACTIVE:
        stopped += kill_registered_children(grace=0.0)
    try:
        msg = (
            f"[repo-forensics] Terminated by {_signal_name(signum)} ({signum}); "
            f"stopped {stopped} child process(es).\n"
        ).encode("utf-8", "replace")
        os.write(2, msg)
    except OSError:
        pass
    os._exit(128 + signum)


def install_signal_handlers():
    """Install SIGTERM/SIGINT/SIGHUP handlers that clean up tracked children before exit."""
    global _HANDLERS_INSTALLED
    if _HANDLERS_INSTALLED:
        return
    if threading.current_thread() is not threading.main_thread():
        return
    for sig in _term_signals():
        try:
            signal.signal(sig, _handle_termination_signal)
        except (OSError, ValueError):
            pass
    _HANDLERS_INSTALLED = True


def launch_tracked_subprocess(popen_fn, start_new_session=True):
    """Atomically launch via *popen_fn* and register the child against signals.

    Blocks termination signals on the main thread (via pthread_sigmask) and
    tracks an in-flight launch token for worker threads so the signal handler
    cannot snapshot _ACTIVE and os._exit() between Popen and register_child.
    Returns (proc, pgid).
    """
    token = object()
    _LAUNCH_TOKENS[token] = threading.get_ident()
    sigmask = getattr(signal, "pthread_sigmask", None)
    on_main = threading.current_thread() is threading.main_thread()
    blocked_sigs = set()
    try:
        if _SHUTTING_DOWN:
            raise OSError("process group shutting down")
        if on_main and sigmask is not None:
            sigs = _term_signals()
            if sigs:
                try:
                    prev = sigmask(signal.SIG_BLOCK, sigs)
                    blocked_sigs = sigs - set(prev)
                except OSError:
                    blocked_sigs = set()
        if _SHUTTING_DOWN:
            raise OSError("process group shutting down")
        proc = popen_fn()
        pgid = get_process_group_id(proc) if start_new_session else None
        hook = _ON_BEFORE_REGISTER_HOOK
        if hook is not None:
            hook(pgid, proc)
        register_child(pgid, proc)
        if _SHUTTING_DOWN:
            unregister_child(proc)
            kill_process_group(pgid, proc, grace=0.0)
            raise OSError("process group shutting down")
        return proc, pgid
    finally:
        _LAUNCH_TOKENS.pop(token, None)
        if blocked_sigs and sigmask is not None:
            try:
                sigmask(signal.SIG_UNBLOCK, blocked_sigs)
            except OSError:
                pass


def run_tracked_subprocess(cmd, timeout, cwd, start_new_session=True, env=None):
    """Run a subprocess while registering it for parent-signal cleanup."""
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

    proc, pgid = launch_tracked_subprocess(
        lambda: subprocess.Popen(cmd, **kwargs),
        start_new_session=start_new_session,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
    except BaseException:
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
