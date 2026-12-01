#!/usr/bin/env python3
"""Shared hardened readers for local cache files."""

import json
import math
import os
import stat
import sys

DEFAULT_MAX_JSON_DEPTH = 32


def _has_symlink_parent(path):
    """True if any non-system parent directory of path is a symlink."""
    parent = os.path.dirname(os.path.abspath(path))
    seen = set()
    while parent and parent not in seen:
        seen.add(parent)
        head, tail = os.path.split(parent)
        if not tail:
            break
        # Skip root-level OS symlinks (e.g. /var -> /private/var on macOS).
        if head == os.path.sep and tail in ("var", "tmp", "etc"):
            break
        try:
            if stat.S_ISLNK(os.lstat(parent).st_mode):
                return True
        except OSError:
            return True
        parent = head
    return False


def read_regular_file_with_mtime(path, max_bytes, follow_symlinks=False):
    """Read a regular file without hanging on FIFOs or exceeding max_bytes.

    Rejects symlinks unless follow_symlinks=True. Returns (bytes, mtime) or
    (None, None).
    """
    if not follow_symlinks and _has_symlink_parent(path):
        return None, None
    try:
        st_pre = os.stat(path) if follow_symlinks else os.lstat(path)
        if not stat.S_ISREG(st_pre.st_mode) or st_pre.st_size > max_bytes:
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
            if st.st_uid != os.geteuid():
                os.close(fd)
                print(
                    f"[!] Refusing cache file {path}: owner uid {st.st_uid} != euid {os.geteuid()}",
                    file=sys.stderr,
                )
                return None, None
            if st.st_mode & 0o022:
                os.close(fd)
                print(
                    f"[!] Refusing cache file {path}: group/other writable mode {oct(stat.S_IMODE(st.st_mode))}",
                    file=sys.stderr,
                )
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
    raw, _mtime = read_regular_file_with_mtime(
        path, max_bytes, follow_symlinks=follow_symlinks
    )
    return raw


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


def read_json_cache_file_with_mtime(
    path, max_bytes, max_depth=DEFAULT_MAX_JSON_DEPTH, follow_symlinks=False
):
    """Safely read and parse a JSON cache file. Returns (data, mtime) or (None, None)."""
    raw, mtime = read_regular_file_with_mtime(
        path, max_bytes, follow_symlinks=follow_symlinks
    )
    if raw is None:
        return None, None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None, None
    if exceeds_max_depth(data, max_depth=max_depth):
        return None, None
    return data, mtime


def read_json_cache_file(
    path, max_bytes, max_depth=DEFAULT_MAX_JSON_DEPTH, follow_symlinks=False
):
    """Safely read and parse a JSON cache file. Returns None on any error."""
    data, _mtime = read_json_cache_file_with_mtime(
        path, max_bytes, max_depth=max_depth, follow_symlinks=follow_symlinks
    )
    return data


def is_valid_cached_at(val, now):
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
    if val < 0 or val > now + 300:
        return False
    return True
