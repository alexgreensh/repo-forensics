"""Locate a Cursor hook configuration and its install manifest."""
import hashlib
import json
import os
import re
from pathlib import Path


MANIFEST = "repo-forensics-manifest.json"
LEGACY = "install-manifest.json"
SCOPE_ARG = "REPO_FORENSICS_SCOPE="
HOME_ARG = "REPO_FORENSICS_CURSOR_HOME="
OLD_ID = re.compile(r"(?:user|project)-[0-9a-f]{16}")
_SCOPE_PAT = re.compile(r"(?:^|\s)" + re.escape(SCOPE_ARG) + r"([^\s\"']+)")


def config_dir(scope):
    if scope == "project":
        return Path.cwd() / ".cursor"
    return Path(os.environ.get("CURSOR_HOME", Path.home() / ".cursor"))


def scope_id_for(scope, base):
    raw = os.path.realpath(base).encode("utf-8", "surrogateescape")
    return "{}-{}".format(scope, hashlib.sha256(raw).hexdigest()[:16])


def old_scope_id(scope):
    base = Path.cwd() if scope == "project" else config_dir(scope)
    return scope_id_for(scope, base)


def old_manifest(root, scope_id):
    return Path(root) / ("install-manifest.%s.json" % scope_id)


def manifest_valid(path):
    """True when *path* is a JSON object whose 'files' is a list of strings."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return False
    files = data.get("files") if isinstance(data, dict) else None
    return isinstance(files, list) and all(isinstance(f, str) for f in files)


def workspace_roots(stdin_bytes):
    try:
        data = json.loads((stdin_bytes or b"").decode("utf-8", errors="replace"))
    except ValueError:
        return []
    roots = data.get("workspace_roots") if isinstance(data, dict) else None
    if not isinstance(roots, list):
        return []
    return [r for r in roots if isinstance(r, str) and r]


def installed_old_ids(commands, scope=None):
    """Extract validated round-10 scope ids from installed hook commands."""
    ids = []
    prefix = "{}-".format(scope) if scope in ("user", "project") else None
    for cmd in commands:
        if not isinstance(cmd, str):
            continue
        for match in _SCOPE_PAT.finditer(cmd):
            cand = match.group(1)
            if OLD_ID.fullmatch(cand) and (prefix is None or cand.startswith(prefix)):
                if cand not in ids:
                    ids.append(cand)
    return ids


def remove_old_manifests(root, scope, extra_ids=()):
    for scope_id in set(extra_ids) | {old_scope_id(scope)}:
        path = old_manifest(root, scope_id)
        if os.path.lexists(path):
            path.unlink(missing_ok=True)


def release_manifest(root, scope, extra_ids=()):
    """Remove this scope's manifest and any round-10 manifests for it."""
    local = config_dir(scope) / MANIFEST
    if os.path.lexists(local):
        local.unlink(missing_ok=True)
    remove_old_manifests(root, scope, extra_ids)


def find_manifest(root, selector):
    if selector in ("user", "project"):
        local = config_dir(selector) / MANIFEST
        if os.path.lexists(local):
            return local
        selector = old_scope_id(selector)
    if selector and OLD_ID.fullmatch(selector):
        old = old_manifest(root, selector)
        if os.path.lexists(old):
            return old
    return Path(root) / LEGACY


def find_gate_manifest(root, selector, cursor_home=None, roots=()):
    """Resolve the manifest at gate runtime without reading cwd or CURSOR_HOME."""
    if selector == "project":
        first_seen = None
        for entry in roots:
            cand = Path(entry) / ".cursor" / MANIFEST
            if os.path.isfile(cand) and manifest_valid(cand):
                return cand
            if first_seen is None and os.path.lexists(cand):
                first_seen = cand
        for entry in roots:
            old = old_manifest(root, scope_id_for("project", entry))
            if os.path.isfile(old) and manifest_valid(old):
                return old
            if first_seen is None and os.path.lexists(old):
                first_seen = old
        if first_seen is not None:
            return first_seen
        return (Path(roots[0]) / ".cursor" / MANIFEST) if roots else (Path(root) / MANIFEST)
    if selector == "user":
        if cursor_home:
            local = Path(cursor_home) / MANIFEST
            if os.path.lexists(local):
                return local
            old = old_manifest(root, scope_id_for("user", cursor_home))
            if os.path.lexists(old):
                return old
            return Path(root) / LEGACY
        return Path(root) / MANIFEST
    if selector and OLD_ID.fullmatch(selector):
        old = old_manifest(root, selector)
        if os.path.lexists(old):
            return old
    return Path(root) / LEGACY
