#!/usr/bin/env python3
"""Shared hardened readers for local cache files."""

import json
import math
import os
import stat
import sys

DEFAULT_MAX_JSON_DEPTH = 32
_WARNED_REFUSALS = set()


def _warn_once(path, reason, msg):
    key = (os.path.abspath(path), reason)
    if key not in _WARNED_REFUSALS:
        _WARNED_REFUSALS.add(key)
        print(msg, file=sys.stderr)


def _owner_allowed(path, st_uid, euid):
    if st_uid == euid:
        return True
    if euid != 0:
        return False
    try:
        dir_st = os.stat(os.path.dirname(os.path.abspath(path)))
    except OSError:
        return False
    return (
        stat.S_ISDIR(dir_st.st_mode)
        and not (dir_st.st_mode & 0o022)
        and st_uid == dir_st.st_uid
    )


def should_skip_root_write(path):
    """Under euid 0, skip writing into a directory owned by another user."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    cur = os.path.dirname(os.path.abspath(path))
    while cur:
        try:
            return os.stat(cur).st_uid != 0
        except OSError:
            parent = os.path.dirname(cur)
            if parent == cur:
                return False
            cur = parent
    return False


def read_regular_file_with_mtime(path, max_bytes, follow_symlinks=False):
    """Read a regular file without hanging on FIFOs or exceeding max_bytes.

    Rejects symlinks unless follow_symlinks=True. Returns (bytes, mtime) or
    (None, None).
    """
    try:
        st_pre = os.stat(path) if follow_symlinks else os.lstat(path)
        if not stat.S_ISREG(st_pre.st_mode) or st_pre.st_size > max_bytes:
            if not follow_symlinks and stat.S_ISLNK(st_pre.st_mode):
                _warn_once(path, "symlink", f"[!] Refusing cache file {path}: symlink")
            return None, None
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        if not follow_symlinks:
            flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
    except OSError:
        return None, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            os.close(fd)
            return None, None
        # Confirm the opened fd is the same file as pre-open lstat (Windows has no O_NOFOLLOW).
        if not follow_symlinks and not os.path.samestat(st_pre, st):
            os.close(fd)
            return None, None
        if not follow_symlinks and hasattr(os, "geteuid"):
            euid = os.geteuid()
            if not _owner_allowed(path, st.st_uid, euid):
                os.close(fd)
                _warn_once(path, "owner",
                    f"[!] Refusing cache file {path}: owner uid {st.st_uid} != euid {euid}")
                return None, None
            if st.st_mode & 0o022:
                os.close(fd)
                _warn_once(path, "mode",
                    f"[!] Refusing cache file {path}: group/other writable mode {oct(stat.S_IMODE(st.st_mode))}")
                return None, None
        mtime = st.st_mtime
        f = os.fdopen(fd, "rb")
    except BaseException as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        if not isinstance(exc, OSError):
            raise
        return None, None
    try:
        with f:
            raw = f.read(max_bytes + 1)
    except OSError:
        return None, None
    if len(raw) > max_bytes:
        return None, None
    return raw, mtime


def read_regular_file_bytes(path, max_bytes, follow_symlinks=False):
    return read_regular_file_with_mtime(path, max_bytes, follow_symlinks=follow_symlinks)[0]


def exceeds_max_depth(obj, max_depth=DEFAULT_MAX_JSON_DEPTH):
    """Iterative nesting-depth check; avoids Python recursion on deep JSON."""
    stack = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            return True
        if isinstance(cur, dict):
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
    return False


def read_json_cache_file(path, max_bytes, max_depth=DEFAULT_MAX_JSON_DEPTH, follow_symlinks=False):
    """Safely read and parse a JSON cache file. Returns None on any error."""
    raw = read_regular_file_bytes(path, max_bytes, follow_symlinks=follow_symlinks)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None
    if exceeds_max_depth(data, max_depth=max_depth):
        return None
    return data


def is_valid_cached_at(val, now, max_future=300):
    """True iff val is a finite, non-bool, non-negative, non-future timestamp."""
    # bool is an int subclass; non-finite floats (NaN/inf) defeat every
    # comparison below; every int is finite. Compare without float
    # arithmetic so bignum ints cannot overflow into an exception.
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return False
    if isinstance(val, float) and not math.isfinite(val):
        return False
    # Reject negative (pre-epoch) and future-dated timestamps (clock skew
    # attack -> eternal cache).
    if val < 0 or val > now + max_future:
        return False
    return True
