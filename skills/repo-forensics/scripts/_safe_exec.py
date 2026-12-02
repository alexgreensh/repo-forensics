"""Safe external tool resolution for subprocess calls.

Resolves executables via shutil.which() using only absolute PATH entries
outside the scanned directory, and verifies the returned path is absolute
and not inside the scanned directory. This prevents cwd-hijack on Windows
(where CreateProcess and Python < 3.12 shutil.which search cwd before PATH)
and on POSIX when PATH contains empty or relative entries.
"""

import os
import re
import shutil


# Shared denylist matching the shell python-env-sanitize block plus native
# loader and shell startup variables. Used by every Python launcher.
UNSAFE_CHILD_ENV_VARS = (
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONPLATLIBDIR",
    "PYTHONPYCACHEPREFIX",
    "PYTHONEXECUTABLE",
    "PYTHON_HISTORY",
    "PYTHONBREAKPOINT",
    "PYTHONINSPECT",
    "PYTHONOPTIMIZE",
    "PYTHONDONTWRITEBYTECODE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_ROOT_PATH",
    "BASH_ENV",
    "ENV",
)

_WIN_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _is_abs_any_os(path):
    """Return True if *path* is absolute on POSIX (/*) or Windows (X:\\ or X:/)."""
    if not path:
        return False
    return path.startswith("/") or bool(_WIN_DRIVE_ABS_RE.match(path))


def is_relative_home(home_val):
    """Return True if *home_val* is non-empty and not absolute on POSIX/Windows."""
    return bool(home_val) and not _is_abs_any_os(home_val)


def _is_safe_pythonhome(val):
    """Validate PYTHONHOME with the same rules as the shell sanitize block."""
    if not val:
        return False
    if val.startswith("/"):
        return all(seg.startswith("/") for seg in val.split(":"))
    if _WIN_DRIVE_ABS_RE.match(val):
        return all(bool(_WIN_DRIVE_ABS_RE.match(seg)) for seg in val.split(";"))
    return False


def sanitize_child_env(
    base_env=None,
    extra=None,
    scanned_root=None,
    strip_pythonhome=False,
    relative_home_dir=None,
):
    """Return a sanitized child environment matching the shell sanitize block."""
    source = os.environ if base_env is None else base_env
    env = {k: v for k, v in source.items() if k not in UNSAFE_CHILD_ENV_VARS}
    if strip_pythonhome or not _is_safe_pythonhome(env.get("PYTHONHOME", "")):
        env.pop("PYTHONHOME", None)
    if is_relative_home(env.get("HOME", "")):
        if relative_home_dir:
            env["HOME"] = relative_home_dir
            if not _is_abs_any_os(env.get("XDG_CACHE_HOME", "")):
                env["XDG_CACHE_HOME"] = os.path.join(relative_home_dir, ".cache")
        else:
            env.pop("HOME", None)
    if extra:
        env.update(extra)
    env["PATH"] = safe_child_path(env.get("PATH"), scanned_root=scanned_root)
    env["PYTHONSAFEPATH"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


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
