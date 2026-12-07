#!/usr/bin/env python3
"""Install repo-forensics hooks into Cursor.

Wires the same three hooks the other adapters use, mapped onto Cursor's event
names (PRD v3 §4, M3):

    beforeShellExecution  -> hooks/cursor/run_pre_scan.sh     (blocking IOC gate)
    afterShellExecution   -> hooks/cursor/run_auto_scan.sh    (deep audit, observe-only)
    sessionStart          -> hooks/cursor/run_session_scan.sh (baseline + feed refresh)

Scope is USER (`~/.cursor/hooks.json`), matching openclaw_install.py. That is
also what makes forensify's `~/.cursor/` audit meaningful: a project-scope
install would be invisible to a machine-wide inventory.

Root resolution (§4.2): the absolute plugin root is BAKED into each installed
command, exactly as openclaw_install.py:77-100 does it. Cursor does not set
CLAUDE_PLUGIN_ROOT, and self-resolving wrappers are strictly more code for a
strictly worse failure mode (a wrapper that guesses wrong resolves to somebody
else's tree). The wrappers keep a dirname-based fallback for hand-wired
configs, but the installed path never depends on it.

Merge safety (R6a): Cursor's hooks.json is a shared file. This installer
refuses to write a config that would drop the required `version` field or
clobber hooks it does not own; it writes to a temp file, re-reads and validates
it, keeps a `.bak`, and restores from that backup if validation fails.
`--uninstall` removes only entries carrying the ownership marker.

Usage:
    python3 cursor_install.py [--uninstall] [--verify] [--scope user|project]
"""

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path[:0] = [str(_SCRIPTS), str(_SCRIPTS.parent / "skills" / "repo-forensics" / "scripts")]
from _cursor_lock import scope_lock
from _cursor_scope import (
    HOME_ARG, LEGACY, MANIFEST, SCOPE_ARG, config_dir, find_manifest,
    installed_old_ids, old_manifest, old_scope_id, release_manifest, remove_old_manifests,
)

MARKER = "repo-forensics"
OWNERSHIP_MARKER = "REPO_FORENSICS_MANAGED=1"
MANAGED_SCRIPTS = ("run_pre_scan.sh", "run_auto_scan.sh", "run_session_scan.sh")

# Cursor requires a schema version in hooks.json. Dropping it silently disables
# every hook in the file, including the ones we did not write, so it is treated
# as a hard invariant rather than a default we fill in on the way out.
HOOKS_SCHEMA_VERSION = 1

# Cursor event -> (wrapper script, timeout seconds, blocking?)
# Timeouts mirror hooks/hooks.json (10 / 30 / 25) so the four adapters agree on
# the latency budget per event (O7).
HOOK_EVENTS = (
    ("beforeShellExecution", "run_pre_scan.sh", 10, True),
    ("afterShellExecution", "run_auto_scan.sh", 30, False),
    ("sessionStart", "run_session_scan.sh", 25, False),
)

# Files the installed hooks depend on at runtime, relative to the plugin root.
# This is the R8 tamper oracle: if one of these is gone while the manifest still
# claims it, the blocking wrapper denies instead of degrading to approve.
INSTALL_MANIFEST_NAME = LEGACY
MANIFEST_FILES = (
    "hooks/cursor/run_pre_scan.sh",
    "hooks/cursor/run_auto_scan.sh",
    "hooks/cursor/run_session_scan.sh",
    "hooks/python-launcher.sh",
    "hooks/ensure_refresh_daemon.sh",
    # The blocking beforeShellExecution gate is now this cross-platform Python
    # entrypoint (the port of run_pre_scan.sh). It is the file the failClosed
    # hook actually launches, so it belongs in the R8 tamper oracle: deleting it
    # while the manifest claims it must DENY, not silently degrade to approve.
    "skills/repo-forensics/scripts/cursor_pre_scan.py",
    "skills/repo-forensics/scripts/_cursor_scope.py",
    "skills/repo-forensics/scripts/cursor_hook.py",
    "skills/repo-forensics/scripts/pre_scan.py",
    "skills/repo-forensics/scripts/auto_scan.py",
    "skills/repo-forensics/scripts/session_scan.py",
    "skills/repo-forensics/scripts/hook_adapter.py",
    "skills/repo-forensics/scripts/ioc_manager.py",
    "skills/repo-forensics/scripts/safe_cache.py",
    "skills/repo-forensics/scripts/_redact.py",
    "skills/repo-forensics/scripts/_ed25519.py",
    "skills/repo-forensics/scripts/pypi_pins.py",
    "skills/repo-forensics/scripts/_safe_exec.py",
    "skills/repo-forensics/scripts/pre_scan_extras.py",
    "skills/repo-forensics/scripts/_fallback_pkg_tables.py",
)


def _repo_root():
    return Path(__file__).resolve().parents[1]


def _dq(value):
    """Escape a value for safe interpolation inside a double-quoted shell string.

    The install path is embedded into a command Cursor stores and evaluates on
    every hook event; an unescaped `"`, `$`, or backtick would break the quoting
    and allow command injection if the repo lives at a hostile path. Identical
    treatment to openclaw_install._dq — same threat, same answer.
    """
    return (str(value).replace("\\", "\\\\").replace('"', '\\"')
            .replace("$", "\\$").replace("`", "\\`")
            .replace("\n", "\\n").replace("\r", "\\r"))


def _cursor_config_path(scope="user"):
    return config_dir(scope) / "hooks.json"


# The cross-platform Python gate that replaces the bash-only
# hooks/cursor/run_pre_scan.sh for the blocking event. Plugin-root-relative.
CURSOR_GATE_REL = "skills/repo-forensics/scripts/cursor_pre_scan.py"
# The non-blocking events run this Python entrypoint (port of the bash wrappers).
CURSOR_HOOK_REL = "skills/repo-forensics/scripts/cursor_hook.py"
CURSOR_HOOK_EVENTS = {"run_auto_scan.sh": "auto", "run_session_scan.sh": "session"}


def _gate_interpreter():
    """Absolute path to the interpreter that ran this installer, baked into the
    installed blocking-gate command so both POSIX and Windows use a working Python.
    """
    return sys.executable


def _windows_target():
    """True when Cursor runs hook commands through PowerShell (native Windows)."""
    return os.name == "nt"


_SAFE_UNQUOTED = re.compile(r"\A[A-Za-z0-9_./:+-]+\Z")


def _is_safe_unquoted(value):
    """True when *value* can go unquoted: POSIX targets only, plain path characters.

    POSIX sh treats a backslash as an escape, so it always needs quotes. Windows
    always gets PowerShell single-quoted literals with the '& ' call operator.
    """
    return not _windows_target() and bool(_SAFE_UNQUOTED.match(str(value)))


def _quote_arg(value, always_quote=False):
    """Quote one argument for the shell Cursor runs the command in when needed.

    Paths containing only [A-Za-z0-9_./:\\+-] are emitted unquoted so the same
    command parses in both POSIX sh and PowerShell. Otherwise:
    POSIX sh: double quotes with \\ " $ ` escaped, so (, ), ;, &, | and spaces are
    inert. Windows PowerShell: a single-quoted literal, where only ' needs
    doubling and $ or ` are never expanded.
    """
    text = str(value)
    if not always_quote and _is_safe_unquoted(text):
        return text
    if _windows_target():
        return "'" + text.replace("'", "''") + "'"
    return '"' + _dq(text) + '"'


def _quote_interpreter(path, always_quote=False):
    """The interpreter; unquoted when safe, else quoted (with '& ' on Windows)."""
    text = str(path)
    if not always_quote and _is_safe_unquoted(text):
        return text
    return ("& " if _windows_target() else "") + _quote_arg(text, always_quote=True)


def _root_arg(root, always_quote=False):
    """The authoritative CLAUDE_PLUGIN_ROOT=<root> argument, quoted when needed.

    POSIX keeps the historical NAME="value" spelling when quoting is required
    (same argv after the shell joins it), which older installs and tests use.
    """
    text = str(root)
    if not always_quote and _is_safe_unquoted(text):
        return f"CLAUDE_PLUGIN_ROOT={text}"
    if _windows_target():
        return _quote_arg(f"CLAUDE_PLUGIN_ROOT={text}", always_quote=True)
    return f'CLAUDE_PLUGIN_ROOT={_quote_arg(text, always_quote=True)}'


def _managed_hooks(root=None, scope_id=None, always_quote=False):
    """The hook entries this installer owns, with the plugin root baked in.

    Each entry carries the interpreter, isolated-mode flag, Python entrypoint,
    ownership marker, scope and plugin root. An absent scope selects the legacy format.
    """
    raw_root = _repo_root() if root is None else Path(root)
    exe = _quote_interpreter(_gate_interpreter(), always_quote=always_quote)
    hooks = {}
    for event, script, timeout, blocking in HOOK_EVENTS:
        if blocking:
            target = _quote_arg(f"{raw_root}/{CURSOR_GATE_REL}", always_quote=always_quote)
        else:
            target = (_quote_arg(f"{raw_root}/{CURSOR_HOOK_REL}", always_quote=always_quote) + " "
                      + CURSOR_HOOK_EVENTS[script])
        scope = f" {SCOPE_ARG}{scope_id}" if scope_id else ""
        if scope_id == "user":
            home_path = os.path.abspath(config_dir("user"))
            if not always_quote and _is_safe_unquoted(home_path):
                scope += f" {HOME_ARG}{home_path}"
            else:
                scope += " " + _quote_arg(f"{HOME_ARG}{home_path}", always_quote=True)
        command = (f'{exe} -I {target} {OWNERSHIP_MARKER}{scope} '
                   f'{_root_arg(raw_root, always_quote=always_quote)}')
        entry = {"command": command, "timeout": timeout}
        if blocking:
            entry["failClosed"] = True
        hooks[event] = [entry]
    return hooks


# --- ownership --------------------------------------------------------------

def _command_is_ours(command):
    """True when *command* is an entry this installer wrote.

    The ownership marker is authoritative. The structural fallback recognises
    pre-marker installs so an upgrade replaces them instead of stacking a second
    copy of every hook.
    """
    if not isinstance(command, str):
        return False
    if OWNERSHIP_MARKER in command:
        return True
    normalized = command.replace("\\", "/")
    managed_path = ("/hooks/" in normalized
                    and any(f"/{name}" in normalized for name in MANAGED_SCRIPTS))
    return managed_path and (
        "CLAUDE_PLUGIN_ROOT=" in normalized or MARKER in normalized.lower()
    )


def _entry_is_ours(entry):
    if isinstance(entry, dict):
        return _command_is_ours(entry.get("command", ""))
    return False


def _strip_ours(hooks):
    """Drop only our entries, preserving every foreign hook and event key.

    An event whose list becomes empty is removed entirely so uninstall leaves no
    empty scaffolding behind, but an event that still holds someone else's hook
    keeps both the key and that hook.
    """
    if not isinstance(hooks, dict):
        raise ValueError("refusing to replace a non-object 'hooks' value in Cursor hooks.json")
    cleaned = {}
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            # Not ours to interpret — carry it through untouched rather than
            # normalising someone else's shape.
            cleaned[event] = entries
            continue
        kept = [e for e in entries if not _entry_is_ours(e)]
        if kept:
            cleaned[event] = kept
    return cleaned


# --- config IO --------------------------------------------------------------

def _load_config(path):
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"refusing to overwrite unreadable Cursor config {path}: {exc}")
    if not isinstance(data, dict):
        raise ValueError(f"refusing to overwrite non-object Cursor config {path}")
    return data


def _validate_config(config):
    """Return a list of reasons *config* must not be written."""
    errors = []
    if not isinstance(config, dict):
        return ["hooks.json must be a JSON object"]

    # The invariant is that `version` is PRESENT and plausible — not that it
    # equals the version we know about. Dropping it disables every hook in the
    # file, so that is the failure worth refusing over. A version we do not
    # recognise (a newer Cursor, or a deliberate choice by the user) is theirs
    # to keep: rewriting it would be us asserting knowledge of a schema we have
    # never seen.
    version = config.get("version")
    if version is None:
        errors.append(
            f"hooks.json must carry a \"version\" field; refusing to write a "
            f"config that Cursor would ignore entirely (expected "
            f"{HOOKS_SCHEMA_VERSION})")
    elif not isinstance(version, int) or isinstance(version, bool) or version < 1:
        errors.append(
            f"hooks.json \"version\" must be a positive integer, got {version!r}")
    hooks = config.get("hooks")
    if not isinstance(hooks, dict):
        errors.append("hooks.json 'hooks' must be an object")
        return errors
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            errors.append(f"hooks.{event} must be a list")
            continue
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
                errors.append(f"hooks.{event}[{index}] must be an object with a string 'command'")
    return errors


def _atomic_write_config(path, config):
    """Write *config* to *path* atomically, with a validated read-back.

    Order matters: back up the existing file, write a temp file in the same
    directory, re-read the temp file and validate what actually landed on disk,
    and only then rename. If validation fails the temp file is discarded and the
    original is restored from the backup, so a botched merge can never leave the
    user with a hooks.json that Cursor silently ignores.
    """
    target = os.fspath(path)
    directory = os.path.dirname(target) or "."
    os.makedirs(directory, exist_ok=True)

    backup = target + ".bak"
    had_original = os.path.exists(target)
    if had_original:
        shutil.copy2(target, backup)

    fd, tmp = tempfile.mkstemp(prefix=".repo-forensics.", dir=directory)
    fd_owned = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd_owned = True
            json.dump(config, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        # Validate what is ON DISK, not what we think we serialised.
        with open(tmp, "r", encoding="utf-8") as handle:
            written = json.load(handle)
        errors = _validate_config(written)
        if errors:
            raise ValueError("refusing to install; the merged config is invalid:\n  - "
                             + "\n  - ".join(errors))

        os.replace(tmp, target)
    except BaseException:
        if not fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if had_original and os.path.exists(backup):
            try:
                shutil.copy2(backup, target)
            except OSError:
                pass
        raise
    return backup if had_original else None


# --- install manifest (R8, O7) ---------------------------------------------

def scope_manifest_path(root, scope):
    return config_dir(scope) / MANIFEST


def write_install_manifest(root=None, scope_id=None):
    """Record files present at install, beside hooks.json for current scope selectors."""
    plugin_root = Path(root) if root else _repo_root()
    present = [rel for rel in MANIFEST_FILES if (plugin_root / rel).is_file()]
    payload = {"schema_version": "1.0", "plugin": "repo-forensics", "adapter": "cursor",
               "files": present}
    if scope_id in ("project", "user"):
        manifest_path = scope_manifest_path(root, scope_id)
    elif scope_id:
        manifest_path = old_manifest(plugin_root, scope_id)
    else:
        manifest_path = plugin_root / INSTALL_MANIFEST_NAME
    fd, tmp = tempfile.mkstemp(prefix=".repo-forensics.", dir=os.fspath(manifest_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, os.fspath(manifest_path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    missing = [rel for rel in MANIFEST_FILES if rel not in present]
    return manifest_path, missing


# --- commands ---------------------------------------------------------------

def install(scope="user", root=None):
    path = _cursor_config_path(scope)
    with scope_lock(path.parent):
        return _install_locked(path, scope, root)


def _old_ids(hooks, scope):
    if not isinstance(hooks, dict):
        return []
    return installed_old_ids([e.get("command", "") for v in hooks.values() if isinstance(v, list)
                              for e in v if _entry_is_ours(e)], scope)


def _install_locked(path, scope, root):
    config = _load_config(path)
    old_ids = _old_ids(config.get("hooks", {}), scope)
    hooks = _strip_ours(config.get("hooks", {}))
    for event, entries in _managed_hooks(root, scope).items():
        hooks.setdefault(event, [])
        if not isinstance(hooks[event], list):
            raise ValueError(f"refusing to install: existing hooks.{event} is not a list")
        hooks[event].extend(entries)

    config["hooks"] = hooks
    config.setdefault("version", HOOKS_SCHEMA_VERSION)
    errors = _validate_config(config)
    if errors:
        raise ValueError("refusing to install; the merged config is invalid:\n  - "
                         + "\n  - ".join(errors))
    manifest_path, missing = write_install_manifest(root, scope)
    backup = _atomic_write_config(path, config)
    remove_old_manifests(root or _repo_root(), scope, old_ids)

    print(f"[repo-forensics] Hooks installed to {path}")
    print("[repo-forensics] 3 hooks active: beforeShellExecution (IOC gate, blocking), "
          "afterShellExecution (deep audit), sessionStart (security scan)")
    print(f"[repo-forensics] Install manifest written to {manifest_path} "
          f"({len(MANIFEST_FILES) - len(missing)}/{len(MANIFEST_FILES)} files present)")
    if missing:
        print("[repo-forensics] NOTE: not recorded (absent at install time): "
              + ", ".join(missing))
    if backup:
        print(f"[repo-forensics] Previous config backed up to {backup}")
    print("[repo-forensics] Kill switches: REPO_FORENSICS_PRE_SCAN=0 disables detection "
          "on the blocking path; =unsafe-off additionally disables tamper and "
          "schema-drift denials. Tamper and drift outrank the plain switch by design.")
    return 0


def _uninstall_missing(path, scope, root):
    release_manifest(root or _repo_root(), scope)
    print(f"[repo-forensics] No Cursor hooks.json found at {path}")
    return 0


def uninstall(scope="user", root=None):
    path = _cursor_config_path(scope)
    if not path.exists():
        return _uninstall_missing(path, scope, root)
    with scope_lock(path.parent):
        return _uninstall_locked(path, scope, root)


def _uninstall_locked(path, scope, root):
    if not path.exists():
        return _uninstall_missing(path, scope, root)
    config = _load_config(path)
    old_ids = _old_ids(config.get("hooks", {}), scope)
    config["hooks"] = _strip_ours(config.get("hooks", {}))
    config.setdefault("version", HOOKS_SCHEMA_VERSION)
    _atomic_write_config(path, config)
    release_manifest(root or _repo_root(), scope, old_ids)
    remaining = sum(len(v) for v in config["hooks"].values() if isinstance(v, list))
    print(f"[repo-forensics] repo-forensics hooks removed from {path}")
    print(f"[repo-forensics] {remaining} non-repo-forensics hook(s) preserved")
    return 0


def _verify_config(config, root=None, scope="user"):
    errors = _validate_config(config)
    hooks = config.get("hooks", {})
    if not isinstance(hooks, dict):
        return errors

    selector = scope
    always_quote = False
    actual_before = hooks.get("beforeShellExecution")
    candidates = [scope] + list(_old_ids(hooks, scope)) + [old_scope_id(scope), None]
    if isinstance(actual_before, list):
        actual_cmds = {e.get("command") for e in actual_before if isinstance(e, dict)}
        matched = False
        for cand in candidates:
            for prev_quote in (False, True):
                entry = _managed_hooks(root, cand, always_quote=prev_quote)["beforeShellExecution"][0]
                if entry["command"] in actual_cmds:
                    selector = cand
                    always_quote = prev_quote
                    matched = True
                    break
            if matched:
                break
    managed = _managed_hooks(root, selector, always_quote=always_quote)
    for event, entries in managed.items():
        actual_entries = hooks.get(event)
        if not isinstance(actual_entries, list):
            errors.append(f"missing Cursor hook list: hooks.{event}")
            continue
        expected = {entry["command"] for entry in entries}
        actual = {e.get("command") for e in actual_entries if isinstance(e, dict)}
        if expected - actual:
            errors.append(f"current repo-forensics hook not present in hooks.{event}")
        stale = {c for c in actual if _command_is_ours(c)} - expected
        if stale:
            errors.append(f"stale repo-forensics hook present in hooks.{event}")

    plugin_root = Path(root) if root else _repo_root()
    for _event, script, _timeout, _blocking in HOOK_EVENTS:
        wrapper = plugin_root / "hooks" / "cursor" / script
        if not wrapper.is_file():
            errors.append(f"managed hook script missing: {wrapper}")

    manifest_path = find_manifest(plugin_root, selector)
    if not manifest_path.is_file():
        errors.append(f"install manifest missing: {manifest_path} "
                      f"(the blocking hook cannot tell tampering from absence without it)")
    return errors


def verify(scope="user", root=None):
    path = _cursor_config_path(scope)
    if not path.exists():
        print(f"[repo-forensics] Cursor config not found: {path}", file=sys.stderr)
        return 1
    try:
        config = _load_config(path)
    except ValueError as exc:
        print(f"[repo-forensics] {exc}", file=sys.stderr)
        return 1
    errors = _verify_config(config, root, scope)
    if errors:
        print("[repo-forensics] Cursor hook verification failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"[repo-forensics] Cursor hooks verified: {path}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install repo-forensics hooks for Cursor")
    parser.add_argument("--uninstall", action="store_true",
                        help="Remove only repo-forensics-owned hooks")
    parser.add_argument("--verify", action="store_true",
                        help="Verify repo-forensics hooks are wired and current")
    parser.add_argument("--scope", choices=("user", "project"), default="user",
                        help="user: ~/.cursor/hooks.json (default). project: ./.cursor/hooks.json")
    parser.add_argument("--root", default=None,
                        help="Plugin root to bake into the hook commands "
                             "(defaults to this checkout)")
    args = parser.parse_args(argv)

    try:
        if args.verify:
            return verify(args.scope, args.root)
        if args.uninstall:
            return uninstall(args.scope, args.root)
        return install(args.scope, args.root)
    except (ValueError, OSError) as exc:
        print(f"[repo-forensics] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
