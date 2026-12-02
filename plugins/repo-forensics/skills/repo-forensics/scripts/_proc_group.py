"""Shared process-group lifecycle and signal cleanup helpers.

Used by session_scan.py, auto_scan.py, and scan_dast.py so child scanners and
process groups do not survive parent timeouts, SIGTERM, or SIGINT. Python 3.8+,
stdlib only, and safe on Windows (where os.getpgid/os.killpg do not exist).
"""
import contextlib
import errno
import os
import signal
import struct
import subprocess
import sys
import threading
import time

# Maps proc.pid -> (pgid_or_None, proc, identity). Guarded by _LOCK.
_ACTIVE = {}
# Maps proc.pid -> (start_time_or_None, pgid_or_None) recorded at registration.
_IDENTITIES = {}
# Optional test hook invoked between Popen and register_child.
_ON_BEFORE_REGISTER_HOOK = None
_HANDLERS_INSTALLED = False
_SHUTTING_DOWN = False
_IN_SIGNAL_HANDLER = False
_DEFERRED_EXIT_SIGNUM = None
_LATE_STOPPED = 0
# Identity marker for a Popen the caller holds but never registered.
_CALLER_OWNED = object()

# Lock and condition coordinating worker spawns/registration and shutdown.
# _LOCK_OWNER tracks the holder so a signal interrupting the main thread while
# it holds _LOCK defers termination instead of self-deadlocking.
_LOCK = threading.Lock()
_LAUNCH_COND = threading.Condition(_LOCK)
_SIGNAL_LOCK = threading.Lock()
_LOCK_OWNER = None
_IN_FLIGHT_WORKERS = 0
_MAIN_LAUNCHING = 0
# Main-thread depth inside (or entering) a _LOCK / _SIGNAL_LOCK section. Raised
# before acquire and lowered after release, so the handler (which runs on the
# main thread) never sees a held lock as free and never re-acquires it (S1').
_MAIN_LOCK_DEPTH = 0
_MAIN_SIG_DEPTH = 0
_PROC_ROOT = "/proc"

_TERM_SIGNAL_NAMES = ("SIGTERM", "SIGINT", "SIGHUP")
_PS_BIN = "/bin/ps" if os.path.isfile("/bin/ps") else (
    "/usr/bin/ps" if os.path.isfile("/usr/bin/ps") else "ps"
)
_LIBSYSTEM = None
_LIBSYSTEM_INIT = False
_LIBSYSTEM_LOCK = threading.Lock()
_LIBSYSTEM_LOCK_OWNER = None
_PROC_PIDTBSDINFO = 3
_PROC_BSDINFO_SIZE = 136
_SZOMB = 5


def _get_libsystem():
    """Lazy-load macOS libSystem.B.dylib so module import stays zero-I/O."""
    global _LIBSYSTEM, _LIBSYSTEM_INIT, _LIBSYSTEM_LOCK_OWNER
    if _LIBSYSTEM_INIT:
        return _LIBSYSTEM
    tid = threading.get_ident()
    if _LIBSYSTEM_LOCK_OWNER == tid:
        return _LIBSYSTEM
    with _LIBSYSTEM_LOCK:
        if not _LIBSYSTEM_INIT:
            _LIBSYSTEM_LOCK_OWNER = tid
            try:
                lib = None
                if sys.platform == "darwin":
                    try:
                        import ctypes
                        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
                    except (ImportError, OSError):
                        lib = None
                _LIBSYSTEM = lib
                _LIBSYSTEM_INIT = True
            finally:
                _LIBSYSTEM_LOCK_OWNER = None
    return _LIBSYSTEM


def _darwin_bsdinfo(pid):
    """Return (status, pgid, start_key) via libproc, or None if zombie/gone/unavailable."""
    lib = _get_libsystem()
    if lib is None or not isinstance(pid, int) or pid <= 0:
        return None
    import ctypes
    buf = (ctypes.c_ubyte * _PROC_BSDINFO_SIZE)()
    try:
        n = lib.proc_pidinfo(
            ctypes.c_int(pid), _PROC_PIDTBSDINFO, ctypes.c_uint64(0),
            buf, _PROC_BSDINFO_SIZE,
        )
    except (AttributeError, OSError):
        return None
    if n < _PROC_BSDINFO_SIZE:
        return None
    status = struct.unpack_from("<I", buf, 4)[0]
    pgid = struct.unpack_from("<I", buf, 100)[0]
    tvsec, tvusec = struct.unpack_from("<QQ", buf, 120)
    return status, pgid, f"{tvsec}.{tvusec:06d}"


def _darwin_group_has_live(pgid):
    """True/False from macOS libproc for live members of *pgid*; None when unknown."""
    lib = _get_libsystem()
    if lib is None or not isinstance(pgid, int) or pgid <= 0:
        return None
    import ctypes
    slots = 1024
    pids_buf = (ctypes.c_int32 * slots)()
    try:
        count = lib.proc_listpgrppids(
            ctypes.c_uint32(pgid), pids_buf, ctypes.sizeof(pids_buf)
        )
    except (AttributeError, OSError):
        return None
    if count < 0 or count >= slots:
        return None  # error or a possibly truncated list: not a proof of emptiness
    # proc_listpgrppids returns a PID count here, not bytes. Scanning every slot
    # (zero-filled past the end) stays correct if a release ever returns bytes.
    for pid in pids_buf[:slots]:
        if pid <= 0:
            continue
        info = _darwin_bsdinfo(int(pid))
        if info is not None:
            if info[0] != _SZOMB:
                return True
            continue
        # libproc returns nothing for zombies. Anything else still present is
        # unknown, which is never reported as "no live member".
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            continue
        except OSError:
            return True
        if int(pid) != pgid:
            return True
    return False


def _on_main():
    return threading.current_thread() is threading.main_thread()


def _acquire_lock():
    global _LOCK_OWNER, _MAIN_LOCK_DEPTH
    main = _on_main()
    if main:
        _MAIN_LOCK_DEPTH += 1  # marked before acquire: no held-but-unmarked gap
    try:
        _LOCK.acquire()
    except BaseException:
        if main:
            _MAIN_LOCK_DEPTH -= 1
        raise
    _LOCK_OWNER = threading.get_ident()


def _release_lock():
    """Leave a registry critical section and service any shutdown it deferred."""
    global _LOCK_OWNER, _MAIN_LOCK_DEPTH
    _LOCK_OWNER = None
    _LOCK.release()
    if _on_main():
        _MAIN_LOCK_DEPTH -= 1
    _service_deferred_shutdown()


def _service_deferred_shutdown():
    # The handler only defers on the main thread, so only the main thread
    # services it: never inside either lock section, never mid-launch.
    signum = _DEFERRED_EXIT_SIGNUM
    if (signum is None or _IN_SIGNAL_HANDLER or _MAIN_LAUNCHING > 0
            or _MAIN_LOCK_DEPTH > 0 or _MAIN_SIG_DEPTH > 0 or not _on_main()):
        return
    _finalize_termination(signum)


class _OwnedLock(object):
    """Drop-in for Popen._waitpid_lock that records its holder thread.

    Popen only calls acquire(False), release() and the context manager on it.
    Knowing the holder lets a handler that interrupted that same thread inside
    waitpid() treat the child as pinned: the holder cannot reap while suspended.
    """

    __slots__ = ("_lock", "owner")

    def __init__(self):
        self._lock = threading.Lock()
        self.owner = None

    def acquire(self, blocking=True, timeout=-1):
        got = self._lock.acquire(blocking, timeout)
        if got:
            self.owner = threading.get_ident()
        return got

    def release(self):
        self.owner = None
        self._lock.release()

    def locked(self):
        return self._lock.locked()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *_exc):
        self.release()


def _install_owned_waitpid_lock(proc):
    """Swap a fresh Popen's waitpid lock for _OwnedLock (nobody else holds it yet)."""
    lock = getattr(proc, "_waitpid_lock", None)
    if lock is None or isinstance(lock, _OwnedLock):
        return
    try:
        if not lock.locked():
            proc._waitpid_lock = _OwnedLock()
    except (AttributeError, TypeError):
        pass


class _Pin(object):
    """How a child is pinned for one signal (O3''). busy: another thread holds its
    waitpid lock, so the pin must be re-proved by waitid right before signalling."""

    __slots__ = ("busy",)

    def __init__(self, busy=False):
        self.busy = busy


def _pin_child(waitpid_lock):
    """Return (pin or None, held). None only when the lock cannot be used at all."""
    if waitpid_lock is None:
        return _Pin(), False  # not a Popen: no Popen reaper to race with
    try:
        if waitpid_lock.acquire(False):
            return _Pin(), True
    except (AttributeError, TypeError, RuntimeError):
        return None, False
    if getattr(waitpid_lock, "owner", None) == threading.get_ident():
        return _Pin(), False  # this thread holds it and is suspended in waitpid
    # Held by another thread: that thread is in (or entering) waitpid, so the child
    # is unreaped and its PID/PGID cannot be reused. Signalling is safe and required.
    return _Pin(busy=os.name == "posix"), False


def _child_unreaped(proc):
    """True when *proc* is still our unreaped child (exited or not). ECHILD: reaped."""
    if getattr(proc, "returncode", None) is not None:
        return False
    if not _has_waitid_nowait() or not isinstance(getattr(proc, "pid", None), int):
        return True  # no waitid: the lock holder's waitpid is the only reaper
    try:
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except OSError:
        return False  # ECHILD: already reaped, the PID may be someone else's
    return True


def _pin_signal(pin, proc, fn, *args):
    """Send fn(*args) under *pin*. A busy pin re-proves "unreaped" immediately before."""
    if pin.busy and not _child_unreaped(proc):
        return False
    try:
        fn(*args)
    except OSError:
        return False
    return True


@contextlib.contextmanager
def _signal_guard(proc):
    """Single owner for signalling and reaping *proc*. Yields a _Pin, or None.

    Popen's wait/poll take proc._waitpid_lock before waitpid(), so holding it
    while we verify ownership and signal keeps the PID pinned. If another thread
    holds it, that thread is the only reaper and is blocked in waitpid: the pin is
    busy and every signal goes through _pin_signal, which checks waitid(WNOWAIT)
    first. A Windows handle pins the PID by itself.
    """
    global _MAIN_SIG_DEPTH
    main = _on_main()
    if main:
        _MAIN_SIG_DEPTH += 1
    try:
        waitpid_lock = getattr(proc, "_waitpid_lock", None)
        with _SIGNAL_LOCK:
            pin, held = _pin_child(waitpid_lock)
            try:
                yield pin if (pin is not None or os.name == "posix") else _Pin()
            finally:
                if held:
                    waitpid_lock.release()
    finally:
        if main:
            _MAIN_SIG_DEPTH -= 1
            _service_deferred_shutdown()


def get_process_group_id(proc):
    """Return POSIX process group id for a subprocess, or None on Windows."""
    getpgid = getattr(os, "getpgid", None)
    if proc is None or getpgid is None:
        return None
    try:
        return getpgid(proc.pid)
    except OSError:
        return None


def _read_proc_stat_ex(pid):
    """Return ((state, pgrp, starttime) or None, gone) from Linux /proc/<pid>/stat.

    gone is True only when the entry is confirmed absent (ENOENT/ESRCH). Any
    other read or parse failure is unknown: (None, False).
    """
    try:
        with open(os.path.join(_PROC_ROOT, str(pid), "stat"), "r",
                  encoding="ascii", errors="replace") as fh:
            raw = fh.read()
    except (FileNotFoundError, ProcessLookupError):
        return None, True
    except OSError as exc:
        return None, exc.errno in (errno.ENOENT, errno.ESRCH)
    rparen = raw.rfind(")")
    fields = raw[rparen + 2:].split() if rparen >= 0 else []
    if len(fields) < 20:
        return None, False
    try:
        return (fields[0], int(fields[2]), fields[19]), False
    except ValueError:
        return None, False


def _read_proc_stat(pid):
    """Return (state, pgrp, starttime) from Linux /proc/<pid>/stat, or None."""
    return _read_proc_stat_ex(pid)[0]


def _run_ps(args):
    """Run ps with a short timeout and minimal env; return stdout or None."""
    if os.name != "posix":
        return None
    try:
        res = subprocess.run(
            [_PS_BIN] + list(args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    return res.stdout


def get_process_identity(pid):
    """Return (start_time_or_None, pgid_or_None) for *pid* on POSIX."""
    if os.name != "posix" or not isinstance(pid, int) or pid <= 0:
        return (None, None)
    getpgid = getattr(os, "getpgid", None)
    pgid = None
    if getpgid is not None:
        try:
            pgid = getpgid(pid)
        except OSError:
            pgid = None
    stat_info = _read_proc_stat(pid)
    if stat_info is not None:
        _state, proc_pgid, starttime = stat_info
        return (starttime, pgid if pgid is not None else proc_pgid)
    if _get_libsystem() is not None:
        d_info = _darwin_bsdinfo(pid)
        if d_info is not None:
            _status, d_pgid, start_key = d_info
            return (start_key, pgid if pgid is not None else d_pgid)
        return (None, pgid)
    out = _run_ps(["-o", "lstart=", "-p", str(pid)])
    lstart = out.strip() if out else ""
    return (lstart or None, pgid)


def pid_is_zombie(pid):
    """Return True if *pid* is an exited unreaped zombie on POSIX."""
    if os.name != "posix" or not isinstance(pid, int) or pid <= 0:
        return False
    stat_info = _read_proc_stat(pid)
    if stat_info is not None:
        return stat_info[0] == "Z"
    if _get_libsystem() is not None:
        d_info = _darwin_bsdinfo(pid)
        if d_info is not None:
            return d_info[0] == _SZOMB
        # proc_pidinfo returns 0 for zombies while kill(pid, 0) still succeeds.
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
    out = _run_ps(["-o", "state=", "-p", str(pid)])
    return bool(out and out.strip().startswith("Z"))


def group_has_live_members(pgid):
    """True if *pgid* has a non-zombie member on POSIX, False if provably none.

    None (Linux /proc) means unknown: an entry that could not be read is never
    counted as gone, so it never proves a group empty (O5').
    """
    if os.name != "posix" or not isinstance(pgid, int) or pgid <= 0:
        return False
    if os.path.isdir(_PROC_ROOT):
        try:
            unknown = False
            for name in os.listdir(_PROC_ROOT):
                if not name.isdigit():
                    continue
                info, gone = _read_proc_stat_ex(int(name))
                if info is None:
                    unknown = unknown or not gone
                elif info[1] == pgid and info[0] != "Z":
                    return True
            return None if unknown else False
        except OSError:
            pass
    d_live = _darwin_group_has_live(pgid)
    if d_live is not None:
        return d_live
    out = _run_ps(["-o", "pgid=,state=", "-ax"])
    if out is None:
        return True
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            row_pgid = int(parts[0])
        except ValueError:
            continue
        if row_pgid == pgid and not parts[1].startswith("Z"):
            return True
    return False


def _has_waitid_nowait():
    return all(
        getattr(os, attr, None) is not None
        for attr in ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT")
    )


def leader_exited_no_reap(proc):
    """Return True if *proc* has exited without reaping it."""
    if proc is None:
        return False
    if getattr(proc, "returncode", None) is not None:
        return True
    pid = getattr(proc, "pid", None)
    if not isinstance(pid, int):
        return False
    if _has_waitid_nowait():
        try:
            return os.waitid(
                os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
            ) is not None
        except OSError:
            return False
    return pid_is_zombie(pid)


def wait_leader_exited_no_reap(proc, timeout):
    """Wait up to *timeout* seconds for *proc* to exit without reaping it.

    Returns True if the leader exited before the deadline, False otherwise.
    """
    if leader_exited_no_reap(proc):
        return True
    if timeout <= 0.0:
        return False
    deadline = time.monotonic() + timeout
    while True:
        if leader_exited_no_reap(proc):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return leader_exited_no_reap(proc)
        time.sleep(min(0.02, remaining))


def group_signal_failure_is_benign(proc, exc):
    """True only when a failed group signal (EPERM/ESRCH) provably left nothing alive.

    macOS answers EPERM for a group whose only member is the zombie leader. That
    is harmless only after a positive check that no live member remains; an
    unknown answer keeps the cleanup error.
    """
    code = getattr(exc, "errno", None)
    if code not in (errno.EPERM, errno.ESRCH):
        return False
    if code == errno.EPERM and not leader_exited_no_reap(proc):
        return False
    return group_has_live_members(getattr(proc, "pid", None)) is False


is_benign_zombie_eperm = group_signal_failure_is_benign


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


def _verify_pid_ownership(proc, expected_identity):
    """Re-verify *proc* is unreaped and its recorded start time and pgid still match."""
    if proc is None or getattr(proc, "returncode", None) is not None:
        return False
    if os.name != "posix" or expected_identity is _CALLER_OWNED:
        # The caller's unreaped Popen pins the PID (a Windows handle does too);
        # _signal_guard keeps Popen from reaping it while we signal.
        return True
    exp_start, exp_pgid = expected_identity or (None, None)
    if exp_start is None:
        return False  # identity unknown at record time: never ours to signal
    cur_start, cur_pgid = get_process_identity(proc.pid)
    # On macOS proc_pidinfo returns 0 for an unreaped zombie leader; POSIX
    # guarantees the PID cannot be reused while still unreaped, so allow
    # phase-2 group SIGKILL to reach any surviving grandchildren.
    if cur_start is None and leader_exited_no_reap(proc):
        if exp_pgid is not None and cur_pgid is not None and cur_pgid != exp_pgid:
            return False
        return True
    if exp_start is not None and cur_start != exp_start:
        return False
    if exp_pgid is not None and cur_pgid != exp_pgid:
        return False
    return True


def _wait_without_reap(proc, timeout):
    """Wait up to *timeout* seconds for *proc* to exit without reaping it."""
    if timeout <= 0.0:
        return
    if _has_waitid_nowait() and isinstance(getattr(proc, "pid", None), int):
        wait_leader_exited_no_reap(proc, timeout)
        return
    time.sleep(timeout)


def _reap_with_deadline(proc, deadline):
    """Reap *proc* within *deadline* (monotonic seconds)."""
    if proc is None:
        return
    try:
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    except (subprocess.TimeoutExpired, OSError):
        pass


def _normalize_entry(item):
    if len(item) == 3:
        return item
    pgid, proc = item
    return (pgid, proc, _recorded_identity(proc))


def _recorded_identity(proc):
    """Identity recorded at registration, or _CALLER_OWNED for a never-registered Popen."""
    return _IDENTITIES.get(getattr(proc, "pid", None), _CALLER_OWNED)


def _teardown_entries(entries, grace, reap_budget):
    """Shared two-phase teardown (SIGTERM -> grace -> SIGKILL -> bounded reap).

    One owner (_SIGNAL_LOCK) verifies PID ownership (start time + pgid + unreaped)
    and sends each signal. Returns the number of children actually signalled.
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
    for raw_item in entries:
        pgid, proc, identity = _normalize_entry(raw_item)
        if proc is None:
            continue
        with _signal_guard(proc) as pin:
            if not pin or not _verify_pid_ownership(proc, identity):
                continue
            if _is_own_group(pgid, proc, my_pgrp, killpg):
                own_groups.append((pgid, proc, identity))
                if sigterm is not None and _pin_signal(pin, proc, killpg, pgid, sigterm):
                    signalled.add(id(proc))
            else:
                direct_procs.append((proc, identity))
                if _pin_signal(pin, proc, proc.terminate):
                    signalled.add(id(proc))

    grace_deadline = time.monotonic() + max(0.0, grace)
    for pgid, proc, identity in own_groups:
        _wait_without_reap(proc, max(0.0, grace_deadline - time.monotonic()))
        with _signal_guard(proc) as pin:
            if (
                pin
                and sigkill is not None
                and _is_own_group(pgid, proc, my_pgrp, killpg)
                and _verify_pid_ownership(proc, identity)
                and _pin_signal(pin, proc, killpg, pgid, sigkill)
            ):
                signalled.add(id(proc))

    unexited_direct = []
    for proc, identity in direct_procs:
        if getattr(proc, "returncode", None) is not None:
            continue
        try:
            proc.wait(timeout=max(0.0, grace_deadline - time.monotonic()))
        except (subprocess.TimeoutExpired, OSError):
            if getattr(proc, "returncode", None) is None:
                unexited_direct.append((proc, identity))
    for proc, identity in unexited_direct:
        with _signal_guard(proc) as pin:
            if pin and _verify_pid_ownership(proc, identity) and _pin_signal(pin, proc, proc.kill):
                signalled.add(id(proc))

    reap_deadline = time.monotonic() + max(0.0, reap_budget)
    for _, proc, _ in own_groups:
        _reap_with_deadline(proc, reap_deadline)
    for proc, _ in unexited_direct:
        _reap_with_deadline(proc, reap_deadline)

    return len(signalled)


def kill_process_group(pgid, proc, grace=1.0):
    """Terminate a POSIX process group (escalating to SIGKILL), or fall back to proc."""
    if proc is None:
        return
    identity = _recorded_identity(proc)
    killpg = getattr(os, "killpg", None)
    getpgrp = getattr(os, "getpgrp", None)
    my_pgrp = getpgrp() if getpgrp is not None else None
    if _is_own_group(pgid, proc, my_pgrp, killpg):
        _teardown_entries([(pgid, proc, identity)], grace=grace, reap_budget=1.0)
        return
    with _signal_guard(proc) as pin:
        if pin and _verify_pid_ownership(proc, identity):
            _pin_signal(pin, proc, proc.kill)
    _reap_with_deadline(proc, time.monotonic() + 2.0)


def register_child(pgid, proc):
    """Track an active child process with its start-time/pgid identity under _LOCK."""
    global _LATE_STOPPED
    if proc is None:
        return
    identity = get_process_identity(getattr(proc, "pid", None))
    _acquire_lock()
    try:
        _IDENTITIES[proc.pid] = identity
        if _SHUTTING_DOWN:
            if _DEFERRED_EXIT_SIGNUM is not None or _IN_SIGNAL_HANDLER:
                _ACTIVE[proc.pid] = (pgid, proc, identity)
                _LAUNCH_COND.notify_all()
                return
            late_entry = (pgid, proc, identity)
        else:
            _ACTIVE[proc.pid] = (pgid, proc, identity)
            _LAUNCH_COND.notify_all()
            return
    finally:
        _release_lock()
    _LATE_STOPPED += _teardown_entries([late_entry], grace=0.0, reap_budget=1.0)


def unregister_child(proc):
    """Stop tracking a finished child process."""
    if proc is None:
        return
    _acquire_lock()
    try:
        _ACTIVE.pop(proc.pid, None)
        _IDENTITIES.pop(proc.pid, None)
    finally:
        _release_lock()


def kill_registered_children(grace=0.5, reap_budget=0.5):
    """Terminate all active tracked children/groups before parent exit."""
    _acquire_lock()
    try:
        items = list(_ACTIVE.values())
        _ACTIVE.clear()
    finally:
        _release_lock()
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


def _finalize_termination(signum):
    global _IN_SIGNAL_HANDLER, _DEFERRED_EXIT_SIGNUM, _LATE_STOPPED, _LOCK_OWNER
    _IN_SIGNAL_HANDLER = True
    _DEFERRED_EXIT_SIGNUM = None
    stopped = kill_registered_children(grace=0.5)
    # Wait for any in-flight worker spawns to finish registering (bounded by
    # their own spawn/registration, not an arbitrary timer).
    _acquire_lock()
    try:
        while _ACTIVE or _IN_FLIGHT_WORKERS > 0:
            if _ACTIVE:
                batch = list(_ACTIVE.values())
                _ACTIVE.clear()
                _release_lock()
                try:
                    stopped += _teardown_entries(batch, grace=0.0, reap_budget=0.5)
                finally:
                    _acquire_lock()
            else:
                _LOCK_OWNER = None
                _LAUNCH_COND.wait()
                _LOCK_OWNER = threading.get_ident()
    finally:
        _release_lock()
    stopped += _LATE_STOPPED
    _LATE_STOPPED = 0
    try:
        msg = (
            f"[repo-forensics] Terminated by {_signal_name(signum)} ({signum}); "
            f"stopped {stopped} child process(es).\n"
        ).encode("utf-8", "replace")
        os.write(2, msg)
    except OSError:
        pass
    os._exit(128 + signum)


def _handle_termination_signal(signum, _frame):
    global _SHUTTING_DOWN, _DEFERRED_EXIT_SIGNUM
    if _IN_SIGNAL_HANDLER:
        return
    _SHUTTING_DOWN = True
    for sig in _term_signals():
        try:
            signal.signal(sig, signal.SIG_IGN)
        except (OSError, ValueError):
            pass
    my_tid = threading.get_ident()
    if (_MAIN_LAUNCHING > 0 or _MAIN_LOCK_DEPTH > 0 or _MAIN_SIG_DEPTH > 0
            or _LOCK_OWNER == my_tid):
        _DEFERRED_EXIT_SIGNUM = signum
        return
    _finalize_termination(signum)


def install_signal_handlers():
    """Install SIGTERM/SIGINT/SIGHUP handlers that clean up tracked children before exit."""
    global _HANDLERS_INSTALLED
    if _HANDLERS_INSTALLED:
        return
    if threading.current_thread() is not threading.main_thread():
        return
    # Warm libSystem before any signal handler or worker thread runs.
    _get_libsystem()
    for sig in _term_signals():
        try:
            signal.signal(sig, _handle_termination_signal)
        except (OSError, ValueError):
            pass
    _HANDLERS_INSTALLED = True


def launch_tracked_subprocess(popen_fn, start_new_session=True):
    """Launch via *popen_fn* and register the child under _LOCK against signals.

    Tracks in-flight launches for both main and worker threads so a termination
    signal arriving between Popen and register_child waits for registration to
    complete before exiting. Signals stay unmasked across Popen.
    """
    global _IN_FLIGHT_WORKERS, _MAIN_LAUNCHING
    on_main = threading.current_thread() is threading.main_thread()
    _acquire_lock()
    try:
        if _SHUTTING_DOWN:
            raise OSError("process group shutting down")
        if on_main:
            _MAIN_LAUNCHING += 1
        else:
            _IN_FLIGHT_WORKERS += 1
    finally:
        _release_lock()

    proc = None
    pgid = None
    registered = False
    try:
        proc = popen_fn()
        _install_owned_waitpid_lock(proc)
        pgid = get_process_group_id(proc) if start_new_session else None
        hook = _ON_BEFORE_REGISTER_HOOK
        if hook is not None:
            hook(pgid, proc)
        register_child(pgid, proc)
        registered = True
        if _SHUTTING_DOWN:
            if _DEFERRED_EXIT_SIGNUM is None and not _IN_SIGNAL_HANDLER:
                unregister_child(proc)
                kill_process_group(pgid, proc, grace=0.0)
            raise OSError("process group shutting down")
        return proc, pgid
    finally:
        if proc is not None and not registered:
            register_child(pgid, proc)
        _acquire_lock()
        try:
            if on_main:
                _MAIN_LAUNCHING = max(0, _MAIN_LAUNCHING - 1)
            else:
                _IN_FLIGHT_WORKERS = max(0, _IN_FLIGHT_WORKERS - 1)
            _LAUNCH_COND.notify_all()
        finally:
            _release_lock()  # services a shutdown deferred during this launch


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
