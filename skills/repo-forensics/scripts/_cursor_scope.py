"""Locate a Cursor hook configuration and its install manifest."""
import hashlib
import os
import re
from pathlib import Path


MANIFEST = "repo-forensics-manifest.json"
LEGACY = "install-manifest.json"
SCOPE_ARG = "REPO_FORENSICS_SCOPE="
OLD_ID = re.compile(r"(?:user|project)-[0-9a-f]{16}")


def config_dir(scope):
    if scope == "project":
        return Path.cwd() / ".cursor"
    return Path(os.environ.get("CURSOR_HOME", Path.home() / ".cursor"))


def old_scope_id(scope):
    base = Path.cwd() if scope == "project" else config_dir(scope)
    raw = os.path.realpath(base).encode("utf-8", "surrogateescape")
    return "{}-{}".format(scope, hashlib.sha256(raw).hexdigest()[:16])


def old_manifest(root, scope_id):
    return Path(root) / ("install-manifest.%s.json" % scope_id)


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
