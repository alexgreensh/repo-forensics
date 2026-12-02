"""Safe external tool resolution for subprocess calls.

Resolves executables via shutil.which() using only absolute PATH entries
outside the scanned directory, and verifies the returned path is absolute
and not inside the scanned directory. This prevents cwd-hijack on Windows
(where CreateProcess and Python < 3.12 shutil.which search cwd before PATH)
and on POSIX when PATH contains empty or relative entries.
"""

import os
import shutil


def _inside_dir(candidate, root):
    """Return True if candidate resolves inside root."""
    try:
        real_root = os.path.realpath(root)
        real_cand = os.path.realpath(candidate)
        if os.path.commonpath((real_root, real_cand)) == real_root:
            return True
        abs_root = os.path.abspath(root)
        abs_cand = os.path.abspath(candidate)
        return os.path.commonpath((abs_root, abs_cand)) == abs_root
    except ValueError:
        # Different drives on Windows cannot contain each other.
        return False


def sanitize_search_path(path_env=None, scanned_root=None):
    """Return a pathsep-joined PATH with only absolute entries outside scanned_root."""
    raw = os.environ.get("PATH", "") if path_env is None else path_env
    kept = []
    for entry in raw.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        if scanned_root and _inside_dir(entry, scanned_root):
            continue
        kept.append(entry)
    return os.pathsep.join(kept)


def _default_safe_path():
    """Return a non-empty, absolute fallback PATH for child processes."""
    if os.name == "nt":
        sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
        return os.path.join(sys_root, "System32")
    return "/usr/bin:/bin"


def safe_child_path(path_env=None, scanned_root=None):
    """Return a non-empty PATH containing only absolute entries outside scanned_root.

    Falls back to /usr/bin:/bin (or System32 on Windows) when all entries are
    dropped so child shells never see PATH='' and resolve tools from cwd.
    """
    return sanitize_search_path(path_env=path_env, scanned_root=scanned_root) or _default_safe_path()


def resolve_tool(name, scanned_root=None, path_env=None):
    """Resolve *name* to an absolute executable path inside a cleaned PATH entry.

    Returns None when the tool is not found, resolves outside the cleaned
    absolute PATH entries (e.g. Windows Python < 3.12 cwd fallback), or lies
    inside *scanned_root*.
    """
    if not name:
        return None
    clean_path = sanitize_search_path(path_env=path_env, scanned_root=scanned_root)
    if not clean_path:
        return None
    allowed_dirs = set()
    for entry in clean_path.split(os.pathsep):
        if not entry:
            continue
        allowed_dirs.add(os.path.normcase(os.path.abspath(entry)))
        allowed_dirs.add(os.path.normcase(os.path.realpath(entry)))
    found = shutil.which(name, path=clean_path)
    if not found:
        return None
    if not os.path.isabs(found):
        found = os.path.abspath(found)
    if not os.path.isabs(found):
        return None
    if scanned_root and _inside_dir(found, scanned_root):
        return None
    found_dir = os.path.dirname(found)
    if (
        os.path.normcase(os.path.abspath(found_dir)) not in allowed_dirs
        and os.path.normcase(os.path.realpath(found_dir)) not in allowed_dirs
    ):
        return None
    return found
