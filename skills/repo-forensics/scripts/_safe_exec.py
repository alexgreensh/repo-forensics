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
import sys
import tempfile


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
    "PYTHONHOME",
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

REFUSED_INSIDE_SCANNED_ROOT_MSG = (
    "tool on PATH resolves inside the scanned repository; refused"
)


def ensure_scripts_dir_on_path(script_file):
    """Add the directory containing *script_file* to sys.path once."""
    script_dir = os.path.dirname(os.path.abspath(script_file))
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    return script_dir


def _is_native_abs(path):
    """Return True if *path* is absolute under native OS path rules."""
    if not path:
        return False
    if os.name == "nt":
        return bool(_WIN_DRIVE_ABS_RE.match(path)) or path.startswith(("\\\\", "//"))
    return path.startswith("/")


def is_relative_home(home_val):
    """Return True if *home_val* is non-empty and not absolute on this OS."""
    return bool(home_val) and not _is_native_abs(home_val)


def safe_child_home(home_val=None, fallback=None):
    """Return an absolute HOME for child tools, never empty or relative."""
    val = os.environ.get("HOME", "") if home_val is None else home_val
    if _is_native_abs(val):
        return val
    if fallback and _is_native_abs(fallback):
        return fallback
    if os.name != "nt" and os.path.isdir("/var/empty"):
        return "/var/empty"
    tmp = tempfile.gettempdir()
    if _is_native_abs(tmp):
        return tmp
    return "/tmp" if os.name != "nt" else os.environ.get("SystemRoot", r"C:\Windows")


def _is_safe_pythonhome(val):
    """Validate PYTHONHOME syntax (absolute segments only)."""
    if not val:
        return False
    if val.startswith("/"):
        return all(seg.startswith("/") for seg in val.split(":"))
    if _WIN_DRIVE_ABS_RE.match(val):
        return all(bool(_WIN_DRIVE_ABS_RE.match(seg)) for seg in val.split(";"))
    return False


def _is_trusted_pythonhome(val):
    """Return True only when PYTHONHOME equals this interpreter's own prefix."""
    if not _is_safe_pythonhome(val):
        return False
    sep = ";" if (os.name == "nt" or _WIN_DRIVE_ABS_RE.match(val)) else ":"
    parts = val.split(sep)
    if len(parts) != 1:
        return False
    try:
        real_val = os.path.normcase(os.path.realpath(parts[0]))
        trusted = {os.path.normcase(os.path.realpath(sys.prefix))}
        base_prefix = getattr(sys, "base_prefix", None)
        if base_prefix:
            trusted.add(os.path.normcase(os.path.realpath(base_prefix)))
        return real_val in trusted
    except OSError:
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
    raw_pyhome = source.get("PYTHONHOME", "")
    if not strip_pythonhome and _is_trusted_pythonhome(raw_pyhome):
        env["PYTHONHOME"] = raw_pyhome
    if is_relative_home(env.get("HOME", "")):
        if relative_home_dir:
            env["HOME"] = relative_home_dir
            if not _is_native_abs(env.get("XDG_CACHE_HOME", "")):
                env["XDG_CACHE_HOME"] = os.path.join(relative_home_dir, ".cache")
        else:
            env.pop("HOME", None)
    if extra:
        env.update(extra)
    env["PATH"] = safe_child_path(env.get("PATH"), scanned_root=scanned_root)
    env["PYTHONSAFEPATH"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _root_bounds(root):
    """Precompute (realpath, abspath) for *root* once per call."""
    if not root:
        return None, None
    return os.path.realpath(root), os.path.abspath(root)


def _inside_bounds(real_cand, abs_cand, real_root, abs_root):
    """Return True if candidate's precomputed real/abs paths lie inside root."""
    try:
        if real_root and os.path.commonpath((real_root, real_cand)) == real_root:
            return True
        if abs_root and os.path.commonpath((abs_root, abs_cand)) == abs_root:
            return True
    except ValueError:
        # Different drives on Windows cannot contain each other.
        return False
    return False


def _inside_dir(candidate, root):
    """Return True if candidate resolves inside root."""
    real_root, abs_root = _root_bounds(root)
    return _inside_bounds(
        os.path.realpath(candidate),
        os.path.abspath(candidate),
        real_root,
        abs_root,
    )


def _scan_path_entries(path_env=None, scanned_root=None):
    """Single-pass PATH filter.

    Computes realpath/abspath of *scanned_root* once and of each PATH entry
    once. Returns (clean_path, allowed_dirs, refused_dirs, real_root, abs_root).
    """
    raw = os.environ.get("PATH", "") if path_env is None else path_env
    real_root, abs_root = _root_bounds(scanned_root)
    kept = []
    allowed_dirs = set()
    refused_dirs = []
    seen = set()
    for entry in raw.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        if entry in seen:
            continue
        seen.add(entry)
        abs_entry = os.path.abspath(entry)
        real_entry = os.path.realpath(entry)
        if real_root and _inside_bounds(real_entry, abs_entry, real_root, abs_root):
            refused_dirs.append(entry)
            continue
        kept.append(entry)
        allowed_dirs.add(os.path.normcase(abs_entry))
        allowed_dirs.add(os.path.normcase(real_entry))
    return os.pathsep.join(kept), allowed_dirs, refused_dirs, real_root, abs_root


def sanitize_search_path(path_env=None, scanned_root=None):
    """Return a pathsep-joined PATH with only absolute entries outside scanned_root."""
    clean_path, _, _, _, _ = _scan_path_entries(
        path_env=path_env, scanned_root=scanned_root
    )
    return clean_path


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


def _dir_has_executable(directory, name):
    """Return True if *directory* contains an executable matching *name*."""
    if not directory or not name:
        return False
    names = [name]
    if os.name == "nt":
        pathext = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")
        _, ext = os.path.splitext(name)
        if not ext:
            names = [name + e for e in pathext.split(";") if e]
    for candidate_name in names:
        candidate = os.path.join(directory, candidate_name)
        try:
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return True
        except OSError:
            continue
    return False


def _find_in_cleaned_path(name, path_env, scanned_root):
    """Shared single-pass lookup returning (found_or_None, reason, safe_path)."""
    clean_path, allowed_dirs, refused_dirs, real_root, abs_root = _scan_path_entries(
        path_env=path_env, scanned_root=scanned_root
    )
    safe_path = clean_path or _default_safe_path()
    if not name:
        return None, "not_found", safe_path

    refused_with_tool = [d for d in refused_dirs if _dir_has_executable(d, name)]
    shadowed_inside = bool(refused_with_tool)

    if not clean_path:
        return None, ("inside_scanned_root" if shadowed_inside else "empty_path"), safe_path

    found = shutil.which(name, path=clean_path)
    if not found:
        return None, ("inside_scanned_root" if shadowed_inside else "not_found"), safe_path

    if not os.path.isabs(found):
        found = os.path.abspath(found)
    if real_root and _inside_bounds(
        os.path.realpath(found), os.path.abspath(found), real_root, abs_root
    ):
        return None, "inside_scanned_root", safe_path
    found_dir = os.path.dirname(found)
    if (
        os.path.normcase(os.path.abspath(found_dir)) not in allowed_dirs
        and os.path.normcase(os.path.realpath(found_dir)) not in allowed_dirs
    ):
        return None, "outside_allowed_dirs", safe_path

    if shadowed_inside:
        # Check if the refused in-repo entry preceded the safe entry on raw PATH.
        raw = os.environ.get("PATH", "") if path_env is None else path_env
        refused_set = set(refused_with_tool)
        for entry in raw.split(os.pathsep):
            if entry in refused_set:
                return found, "inside_scanned_root", safe_path
            if entry == found_dir:
                break
    return found, "ok", safe_path


def resolve_tool_with_reason(name, scanned_root=None, path_env=None):
    """Resolve *name* and return (executable_path_or_None, reason).

    Reasons:
      - "ok": executable found and verified outside scanned_root
      - "not_found": no matching executable on PATH
      - "inside_scanned_root": a PATH entry or symlink resolved inside scanned_root
        (found may still be a later safe fallback on PATH, or None if none exists)
      - "outside_allowed_dirs": resolved outside the cleaned absolute PATH entries
      - "empty_path": PATH contained no usable absolute entries
    """
    found, reason, _ = _find_in_cleaned_path(name, path_env, scanned_root)
    return found, reason


def resolve_tool_and_path(name, scanned_root=None, path_env=None):
    """Single-pass helper returning (executable_path_or_None, reason, safe_path)."""
    return _find_in_cleaned_path(name, path_env, scanned_root)


def resolve_tool(name, scanned_root=None, path_env=None):
    """Resolve *name* to an absolute executable path inside a cleaned PATH entry.

    Returns None when the tool is not found, resolves outside the cleaned
    absolute PATH entries (e.g. Windows Python < 3.12 cwd fallback), or lies
    inside *scanned_root*.
    """
    found, _ = resolve_tool_with_reason(
        name, scanned_root=scanned_root, path_env=path_env
    )
    return found
