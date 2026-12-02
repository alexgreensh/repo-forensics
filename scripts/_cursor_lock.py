"""Serialize writers to one Cursor configuration across processes."""
import errno
import os
import time
from contextlib import contextmanager


@contextmanager
def scope_lock(directory, timeout=30):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ".repo-forensics-install.lock"
    # Keep the inode after close so queued and newly arriving writers lock the same file.
    with path.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            def acquire():
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            def acquire():
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)

        deadline = time.monotonic() + timeout
        while True:
            try:
                acquire()
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out waiting for Cursor config lock: %s" % path) from exc
                time.sleep(min(0.05, remaining))
        yield  # Closing the handle releases the OS lock, including on exceptions.
