#!/usr/bin/env python3
"""
verify_install.py - Skill Installation Integrity Verifier (v2)
Verifies that repo-forensics itself hasn't been tampered with.

Modes:
  --generate    Create checksums.json for all skill files (run at release time)
  --verify      Check current files against checksums.json (run at install/audit time)

Uses SHA256 checksums. Ed25519 signatures can be added when a signing key
is established for marketplace distribution.

Created by Alex Greenshpun
"""

import hashlib
import os
import posixpath
import stat
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import forensics_core as core

sha256_file = core.sha256_file
SOURCE_ONLY_MANIFEST_FILES = {
    ".agents/plugins/marketplace.json",
    ".claude-plugin/marketplace.json",
}
PACKAGE_REWRITTEN_MANIFEST_FILES = {
    ".claude-plugin/marketplace.json",
}
RESERVED_SYMLINK_NAMES = ("skill",)


def get_skill_root():
    """Get the root directory of the repo-forensics skill."""
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(scripts_dir)  # skills/repo-forensics/


def get_repo_root(skill_root):
    """Get the repository root (two levels up from skill_root).

    skill_root is skills/repo-forensics/, so repo root is the parent of skills/.
    Used by symlink integrity tracking — top-level repo symlinks (like the
    backward-compat skill -> skills/repo-forensics symlink added in v2.4.1)
    live outside skill_root and are invisible to get_tracked_files, so they
    need a separate check to prevent tarball-poisoning attacks that replace
    the symlink target.
    """
    return os.path.dirname(os.path.dirname(skill_root))


def is_plugin_cache_layout(repo_root):
    """Return True when repo_root is an installed agent plugin cache payload."""
    parts = os.path.realpath(repo_root).split(os.sep)
    return any(
        parts[i] == "plugins" and i + 1 < len(parts) and parts[i + 1] in ("cache", "managed")
        for i in range(len(parts))
    )


def is_marketplace_mirror_layout(repo_root):
    """Return True if repo_root sits at plugins/repo-forensics (not a symlink)."""
    path = os.path.normpath(repo_root)
    if os.path.islink(path):
        return False
    return (os.path.basename(path) == "repo-forensics"
            and os.path.basename(os.path.dirname(path)) == "plugins"
            and os.path.isfile(os.path.join(path, ".codex-plugin", "plugin.json")))


def _path_has_symlink_component(base_dir, rel_parts):
    """Return True if any component from base_dir through rel_parts is a symlink."""
    cur = base_dir
    for part in rel_parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return True
    return False


def rewrite_package_catalog_bytes(raw_bytes, package_root=None):
    """Rewrite parsed JSON plugin source paths for the nested package layout.

    Returns canonical UTF-8 JSON bytes matching sync_codex_marketplace_plugin.sh.
    When package_root is provided, asserts every rewritten source resolves to an
    existing directory inside package_root with no symlink components.
    """
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("plugins"), list) or not data["plugins"]:
        raise ValueError("marketplace.json must contain a non-empty 'plugins' list")
    pkg_real = os.path.realpath(package_root) if package_root is not None else None
    for plugin in data["plugins"]:
        if not isinstance(plugin, dict) or not isinstance(plugin.get("source"), str):
            raise ValueError("each plugin entry must have a string 'source' field")
        raw_src = plugin["source"]
        norm = posixpath.normpath(raw_src)
        if norm == "plugins/repo-forensics" or norm == ".":
            new_src = "./"
        elif norm.startswith("plugins/repo-forensics/"):
            new_src = "./" + norm[len("plugins/repo-forensics/"):]
        else:
            new_src = raw_src
        plugin["source"] = new_src
        if pkg_real is not None:
            if posixpath.isabs(new_src):
                raise ValueError(f"package catalog source must be relative: {new_src!r}")
            rel_norm = posixpath.normpath(new_src)
            if rel_norm == ".." or rel_norm.startswith("../"):
                raise ValueError(f"package catalog source escapes package root: {new_src!r}")
            parts = [] if rel_norm == "." else rel_norm.split("/")
            if parts and _path_has_symlink_component(package_root, parts):
                raise ValueError(f"package catalog source traverses symlink: {new_src!r}")
            dest = os.path.join(package_root, *parts) if parts else package_root
            dest_real = os.path.realpath(dest)
            if (dest_real != pkg_real and not dest_real.startswith(pkg_real + os.sep)) or not os.path.isdir(dest):
                raise ValueError(f"package catalog source destination missing inside package: {new_src!r}")
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def get_tracked_package_manifest_checksums(repo_root):
    """Derive package catalog SHA-256 hashes from source catalogs via the same
    JSON transformation that sync_codex_marketplace_plugin.sh applies."""
    repo_root_real = os.path.realpath(repo_root)
    checksums = {}
    for rel in sorted(PACKAGE_REWRITTEN_MANIFEST_FILES):
        rel_parts = rel.split("/")
        src_path = os.path.join(repo_root, *rel_parts)
        if (
            os.path.isfile(src_path)
            and not _path_has_symlink_component(repo_root, rel_parts)
            and os.path.realpath(src_path).startswith(repo_root_real + os.sep)
        ):
            with open(src_path, "rb") as fh:
                raw = fh.read()
            rewritten = rewrite_package_catalog_bytes(raw)
            checksums[rel] = hashlib.sha256(rewritten).hexdigest()
    return checksums


def get_tracked_sibling_skill_files(repo_root, skill_root):
    """Enumerate shipped files in sibling skills (e.g. skills/forensify)."""
    skills_dir = os.path.join(repo_root, "skills")
    if not os.path.isdir(skills_dir) or os.path.islink(skills_dir):
        return []

    own_name = os.path.basename(os.path.normpath(skill_root))
    skip_dirs = {'.git', '__pycache__', '.pytest_cache', 'tests', '.cache', '.ruff_cache'}
    skip_files = {'.DS_Store'}
    tracked = []

    try:
        entries = sorted(os.listdir(skills_dir))
    except OSError:
        return []

    for skill_name in entries:
        if skill_name == own_name or skill_name in skip_dirs:
            continue
        sibling_dir = os.path.join(skills_dir, skill_name)
        if os.path.islink(sibling_dir) or not os.path.isdir(sibling_dir):
            continue

        used_git = False
        try:
            result = core.run_git_hardened(sibling_dir, 'ls-files', '--cached', '-z', timeout=5)
            if result is not None and result.returncode == 0 and result.stdout:
                used_git = True
                for rel in result.stdout.split('\0'):
                    if not rel:
                        continue
                    parts = rel.replace(os.sep, "/").split("/")
                    if any(p in skip_dirs for p in parts[:-1]):
                        continue
                    if parts[-1] in skip_files or parts[-1].endswith(('.pyc', '.pyo')):
                        continue
                    fp = os.path.join(sibling_dir, *parts)
                    if _path_has_symlink_component(sibling_dir, parts) or not os.path.isfile(fp):
                        continue
                    tracked.append(f"skills/{skill_name}/{'/'.join(parts)}")
        except Exception:
            used_git = False

        if not used_git:
            for root, dirs, files in os.walk(sibling_dir, followlinks=False):
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in skip_dirs and not os.path.islink(os.path.join(root, d))
                )
                for f in sorted(files):
                    if f in skip_files or f.endswith(('.pyc', '.pyo')):
                        continue
                    fp = os.path.join(root, f)
                    if os.path.islink(fp) or not os.path.isfile(fp):
                        continue
                    rel = os.path.relpath(fp, repo_root).replace(os.sep, '/')
                    tracked.append(rel)

    return sorted(set(tracked))


def get_tracked_hook_files(repo_root):
    """Get load-bearing hook scripts at the repo-root hooks/ directory.

    These files live outside skill_root and are invisible to
    get_tracked_files, but they are invoked by the plugin's hooks.json at
    runtime. If an attacker tampers with hooks/first-run-nudge.sh or
    hooks/run_auto_scan.sh, the checksum registry (scoped to skill_root)
    would not detect the tamper.

    This function enumerates files in the repo-root hooks/ directory so
    their content hashes can be included in checksums.json under a
    separate repo_hooks field. Same rationale as get_tracked_symlinks:
    every load-bearing file invoked by the plugin manifest must be in
    the integrity registry, even if it lives outside skill_root.

    Walks SUBDIRECTORIES too (added with the Cursor adapter). The original
    implementation listed hooks/ one level deep and skipped anything that was
    not a regular file, so per-agent wrapper directories such as hooks/cursor/
    would have been silently exempt from the integrity registry — the exact gap
    class this function was written to close, reopened by a directory. Depth is
    bounded by the hooks tree itself, which holds only wrapper scripts.
    """
    hooks_dir = os.path.join(repo_root, "hooks")
    if not os.path.isdir(hooks_dir):
        return []

    tracked = []
    skip_files = {'.DS_Store'}
    skip_dirs = {'__pycache__', '.pytest_cache', 'node_modules', '.git'}

    for dirpath, dirnames, filenames in os.walk(hooks_dir):
        # Never follow a symlinked directory out of the hooks tree.
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in skip_dirs and not os.path.islink(os.path.join(dirpath, d))
        )
        for entry in sorted(filenames):
            full_path = os.path.join(dirpath, entry)
            if not os.path.isfile(full_path):
                continue
            if os.path.islink(full_path):
                continue
            if entry in skip_files:
                continue
            rel = os.path.relpath(full_path, repo_root).replace(os.sep, "/")
            tracked.append(rel)
    return tracked


def get_tracked_runtime_manifest_files(repo_root):
    """Get load-bearing plugin manifest files under agent plugin dirs.

    Claude, Codex, Cursor, Kimi, and cross-agent marketplace manifests live
    outside skill_root but determine what hooks and skills the agent loads.
    Extending the integrity registry to cover them closes the same gap class
    as hook files (commit 64fbe57).

    `.cursor-plugin` was added with the Cursor adapter (PRD v3 O8) and
    `.kimi-plugin` with the Kimi Code adapter. A manifest that is not in this
    tuple is checksummed by nobody: it escapes both `--verify` and the
    pinned-key signature check, so a tampered manifest could re-point the
    hook commands with nothing to notice.
    """
    tracked = []
    for dirname in (".claude-plugin", ".codex-plugin", ".cursor-plugin",
                    ".kimi-plugin"):
        manifest_dir = os.path.join(repo_root, dirname)
        try:
            if not os.path.isdir(manifest_dir):
                continue
            entries = sorted(os.listdir(manifest_dir))
        except OSError:
            continue

        for entry in entries:
            full_path = os.path.join(manifest_dir, entry)
            if not os.path.isfile(full_path):
                continue
            if entry.endswith('.json'):
                rel = f"{dirname}/{entry}"
                if rel in SOURCE_ONLY_MANIFEST_FILES:
                    continue
                tracked.append(rel)

    return tracked


def get_tracked_source_manifest_files(repo_root):
    """Get source-checkout-only marketplace catalogs.

    Source checkouts carry marketplace catalogs that either do not ship in
    installed plugin caches (.agents/plugins/marketplace.json) or are rewritten
    for the nested mirror (.claude-plugin/marketplace.json). Track them under
    repo_source_manifests so source checkouts verify them while packaged
    layouts skip them instead of failing on legitimate layout differences.
    """
    tracked = []
    for rel in sorted(SOURCE_ONLY_MANIFEST_FILES):
        full_path = os.path.join(repo_root, *rel.split("/"))
        if os.path.isfile(full_path):
            tracked.append(rel)
    return tracked


def get_tracked_manifest_files(repo_root):
    """Get all plugin and marketplace manifest files for compatibility."""
    return get_tracked_runtime_manifest_files(repo_root) + get_tracked_source_manifest_files(repo_root)


def get_tracked_symlinks(repo_root, skill_root):
    """Get top-level repo symlinks whose targets point into skill_root.

    Caught by torture-room security-sentinel Finding 3: the backward-compat
    'skill' symlink at the repo root points into skills/repo-forensics/ but
    is outside what get_tracked_files walks, so verify_install cannot detect
    if an attacker (via tarball swap or compromised fork) replaces the
    symlink target with '/tmp/evil/' or any other attacker-controlled path.

    This function enumerates repo-root symlinks whose targets resolve into
    skill_root, so their target strings can be hashed and verified alongside
    regular files.

    Only top-level repo entries are considered (no recursion) because
    forensify's symlink contract is specifically for root-level backward-
    compat glue. Deep symlink farms would require a more sophisticated
    policy and are out of scope for this hardening.
    """
    if not os.path.isdir(repo_root):
        return {}

    skill_root_real = os.path.realpath(skill_root)
    symlinks = {}

    for entry in os.listdir(repo_root):
        full_path = os.path.join(repo_root, entry)
        if not os.path.islink(full_path):
            continue
        target = os.readlink(full_path)
        # Only track symlinks whose resolved target is inside skill_root.
        # Other symlinks are outside our security domain.
        resolved = os.path.realpath(full_path)
        if resolved != skill_root_real and not resolved.startswith(skill_root_real + os.sep):
            continue
        symlinks[entry] = _portable_link(target)

    return symlinks


def get_git_tracked_symlinks(repo_root, skill_root):
    """Read root-level mode-120000 symlinks pointing into skill_root from Git's index.

    Ensures --generate retains canonical link requirements even on checkouts
    that materialized symlinks as plain files (e.g. core.symlinks=false).
    """
    if not os.path.isdir(repo_root):
        return {}
    top = core.run_git_hardened(repo_root, 'rev-parse', '--show-toplevel', timeout=5)
    if top is None or top.returncode != 0 or os.path.realpath(top.stdout.strip()) != os.path.realpath(repo_root):
        return {}
    res = core.run_git_hardened(repo_root, 'ls-files', '-s', '-z', timeout=5)
    if res is None or res.returncode != 0 or not res.stdout:
        return {}
    skill_root_real = os.path.realpath(skill_root)
    symlinks = {}
    for entry in res.stdout.split('\0'):
        if not entry or '\t' not in entry:
            continue
        meta, rel = entry.split('\t', 1)
        if '/' in rel:
            continue
        parts = meta.split()
        if len(parts) < 3 or parts[0] != '120000' or parts[2] != '0':
            continue
        blob = core.run_git_hardened(repo_root, 'cat-file', 'blob', parts[1], timeout=5)
        if blob is None or blob.returncode != 0:
            continue
        target = _portable_link(blob.stdout)
        resolved = os.path.realpath(os.path.join(repo_root, *target.split('/')))
        if resolved != skill_root_real and not resolved.startswith(skill_root_real + os.sep):
            continue
        symlinks[rel] = target
    return symlinks


def _portable_link(target, sep=None):
    """Symlink targets are recorded with '/'. Windows reads them back with
    backslashes, which would look like a retargeted link on every Windows
    install. A backslash is a legal filename character on POSIX, so only
    translate where it is the path separator."""
    sep = os.sep if sep is None else sep
    return target.replace(sep, "/") if sep == "\\" else target


def get_tracked_files(skill_root):
    """Get all files that should be integrity-checked."""
    skip_dirs = {'.git', '__pycache__', '.pytest_cache', 'tests', '.cache', '.ruff_cache'}
    skip_files = {'.DS_Store', '.forensics-baseline.json', '.forensics-iocs.json',
                  'checksums.json', 'checksums.json.sig'}

    # In a git repo, use git ls-files to avoid local-only artifacts. Routed
    # through the hardened runner: ls-files refreshes the index and so honors
    # core.fsmonitor, an exec-capable config key that a hostile tree could set
    # to run code during verification.
    try:
        result = core.run_git_hardened(skill_root, 'ls-files', '--cached', '-z', timeout=5)
        if result is not None and result.returncode == 0 and result.stdout:
            git_files = []
            for rel in result.stdout.split('\0'):
                if not rel:
                    continue
                if any(rel.startswith(d + '/') or rel.startswith(d + os.sep) for d in skip_dirs):
                    continue
                if os.path.basename(rel) in skip_files:
                    continue
                if rel.endswith(('.pyc', '.pyo')):
                    continue
                fp = os.path.join(skill_root, *rel.split('/'))
                if os.path.islink(fp) or not os.path.isfile(fp):
                    continue
                git_files.append(rel)
            return sorted(git_files)
    except Exception:
        pass

    # Fallback for non-git installs (marketplace/plugin path)
    tracked = []
    for root, dirs, files in os.walk(skill_root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for f in files:
            if f in skip_files:
                continue
            if f.endswith(('.pyc', '.pyo')):
                continue
            fp = os.path.join(root, f)
            if os.path.islink(fp):
                continue
            # Normalize to forward slashes so checksum keys match the shipped
            # manifest on Windows (os.path.relpath yields backslashes there,
            # which would fail integrity verification during marketplace/plugin
            # installs — the non-git code path). No-op on POSIX.
            rel = os.path.relpath(fp, skill_root).replace(os.sep, '/')
            tracked.append(rel)

    return sorted(tracked)


def generate_checksums(skill_root):
    """Generate checksums.json for skill files + root symlinks + repo hooks."""
    files = get_tracked_files(skill_root)
    checksums = {}
    for rel in files:
        fp = os.path.join(skill_root, rel)
        checksums[rel] = sha256_file(fp)

    repo_root = get_repo_root(skill_root)
    symlinks = get_tracked_symlinks(repo_root, skill_root)
    symlinks.update(get_git_tracked_symlinks(repo_root, skill_root))

    # Hash repo-root hook scripts that the plugin manifest invokes. These
    # files live outside skill_root but are load-bearing — tampering would
    # compromise the plugin without being detected by the skill-local
    # integrity check.
    hook_files = get_tracked_hook_files(repo_root)
    hook_checksums = {}
    for rel in hook_files:
        fp = os.path.join(repo_root, rel)
        hook_checksums[rel] = sha256_file(fp)

    manifest_files = get_tracked_runtime_manifest_files(repo_root)
    manifest_checksums = {}
    for rel in manifest_files:
        fp = os.path.join(repo_root, rel)
        manifest_checksums[rel] = sha256_file(fp)

    source_manifest_files = get_tracked_source_manifest_files(repo_root)
    source_manifest_checksums = {}
    for rel in source_manifest_files:
        fp = os.path.join(repo_root, rel)
        source_manifest_checksums[rel] = sha256_file(fp)

    package_manifest_checksums = get_tracked_package_manifest_checksums(repo_root)

    sibling_skill_files = get_tracked_sibling_skill_files(repo_root, skill_root)
    sibling_skill_checksums = {}
    for rel in sibling_skill_files:
        fp = os.path.join(repo_root, *rel.split("/"))
        sibling_skill_checksums[rel] = sha256_file(fp)

    output = {
        'version': '2',
        'generator': 'repo-forensics/verify_install',
        'file_count': len(checksums),
        'files': checksums,
    }
    if symlinks:
        output['repo_symlinks'] = symlinks
        output['symlink_count'] = len(symlinks)
    if hook_checksums:
        output['repo_hooks'] = hook_checksums
        output['hook_count'] = len(hook_checksums)
    if manifest_checksums:
        output['repo_manifests'] = manifest_checksums
        output['manifest_count'] = len(manifest_checksums)
    if source_manifest_checksums:
        output['repo_source_manifests'] = source_manifest_checksums
        output['source_manifest_count'] = len(source_manifest_checksums)
    if package_manifest_checksums:
        output['repo_package_manifests'] = package_manifest_checksums
        output['package_manifest_count'] = len(package_manifest_checksums)
    if sibling_skill_checksums:
        output['repo_sibling_skills'] = sibling_skill_checksums
        output['sibling_skill_count'] = len(sibling_skill_checksums)

    out_path = os.path.join(skill_root, 'checksums.json')
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(output, f, indent=2)
        f.write('\n')

    extras = []
    if symlinks:
        extras.append(f"{len(symlinks)} symlinks")
    if hook_checksums:
        extras.append(f"{len(hook_checksums)} hook files")
    if manifest_checksums:
        extras.append(f"{len(manifest_checksums)} manifest files")
    if source_manifest_checksums:
        extras.append(f"{len(source_manifest_checksums)} source manifest files")
    if package_manifest_checksums:
        extras.append(f"{len(package_manifest_checksums)} package manifest files")
    if sibling_skill_checksums:
        extras.append(f"{len(sibling_skill_checksums)} sibling skill files")
    extras_msg = f" + {' + '.join(extras)}" if extras else ""
    print(f"[+] Generated checksums.json: {len(checksums)} files tracked{extras_msg}")
    return out_path


def verify_checksums(skill_root):
    """Verify current files against checksums.json.
    Returns (passed: bool, report: list[str])."""
    checksum_path = os.path.join(skill_root, 'checksums.json')
    if not os.path.exists(checksum_path):
        return False, ["checksums.json not found. Run --generate first or download from release."]

    try:
        with open(checksum_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        return False, [f"Failed to read checksums.json: {e}"]

    expected = data.get('files', {})
    report = []
    tampered = []
    missing = []
    extra = []

    skill_root_real = os.path.realpath(skill_root)

    # Validate file_count matches actual entries
    declared_count = data.get('file_count', -1)
    if declared_count != len(expected):
        report.append(f"  WARNING: file_count mismatch (manifest says {declared_count}, dict has {len(expected)} entries)")

    # Check all expected files
    for rel, expected_hash in expected.items():
        fp = os.path.realpath(os.path.join(skill_root, rel))
        if not fp.startswith(skill_root_real + os.sep):
            tampered.append(rel)
            report.append(f"  REJECTED: {rel} (path traversal attempt)")
            continue
        if not isinstance(expected_hash, str):
            tampered.append(rel)
            report.append(f"  REJECTED: {rel} (invalid hash type in manifest)")
            continue
        actual_hash = sha256_file(fp)
        if actual_hash is None:
            missing.append(rel)
            report.append(f"  UNREADABLE: {rel} (missing or permission denied)")
            continue
        if actual_hash != expected_hash:
            tampered.append(rel)
            report.append(f"  TAMPERED: {rel} (expected {expected_hash[:12]}..., got {actual_hash[:12]}...)")

    # Check for unexpected new files
    current_files = set(get_tracked_files(skill_root))
    expected_files = set(expected.keys())
    new_files = current_files - expected_files
    for rel in sorted(new_files):
        extra.append(rel)
        report.append(f"  NEW FILE: {rel} (not in checksums.json)")

    # Check repo-level hook files against manifest. Load-bearing hook
    # scripts at the repo-root hooks/ directory live outside skill_root but
    # are invoked by plugin manifest at runtime. Tampering would compromise
    # the plugin without being detected by the skill-local check.
    expected_hooks = data.get('repo_hooks', {})
    repo_root = get_repo_root(skill_root)
    repo_root_real = os.path.realpath(repo_root)

    # Parse manifest expectations up front so layout detection uses real on-disk
    # lstat checks instead of trusting directory names alone.
    expected_manifests_raw = data.get('repo_manifests', {})
    expected_manifests = {}
    compat_source_manifests = {}
    for rel, expected_hash in expected_manifests_raw.items():
        if rel in SOURCE_ONLY_MANIFEST_FILES:
            compat_source_manifests[rel] = expected_hash
        else:
            expected_manifests[rel] = expected_hash
    expected_source_manifests = {
        **compat_source_manifests,
        **data.get('repo_source_manifests', {}),
    }
    expected_package_manifests = data.get('repo_package_manifests', {})
    expected_symlinks = data.get('repo_symlinks', {})

    # A checkout with .git, a nested plugins/repo-forensics mirror, or any
    # source-only catalog on disk (checked via lstat) is NEVER treated as a
    # packaged layout, regardless of directory name or path alias.
    source_only_absent_in_pkg = [
        rel for rel in expected_source_manifests
        if rel not in PACKAGE_REWRITTEN_MANIFEST_FILES
        and rel not in expected_package_manifests
    ]
    has_source_markers = (
        os.path.lexists(os.path.join(repo_root, ".git"))
        or os.path.lexists(os.path.join(repo_root, "plugins", "repo-forensics"))
        or any(
            os.path.lexists(os.path.join(repo_root, *rel.split("/")))
            for rel in source_only_absent_in_pkg
        )
    )
    location_looks_packaged = (
        not os.path.islink(os.path.normpath(repo_root))
        and (is_plugin_cache_layout(repo_root) or is_marketplace_mirror_layout(repo_root))
    )
    matches_package_catalogs = (
        bool(expected_package_manifests)
        and all(
            not _path_has_symlink_component(repo_root, rel.split("/"))
            and sha256_file(os.path.join(repo_root, *rel.split("/"))) == expected_hash
            for rel, expected_hash in expected_package_manifests.items()
        )
    )
    package_layout = (not has_source_markers) and (
        location_looks_packaged or matches_package_catalogs
    )

    tampered_hooks = []
    missing_hooks = []
    for rel, expected_hash in expected_hooks.items():
        fp = os.path.realpath(os.path.join(repo_root, rel))
        if not fp.startswith(repo_root_real + os.sep):
            tampered_hooks.append(rel)
            report.append(f"  HOOK REJECTED: {rel} (path traversal attempt)")
            continue
        actual_hash = sha256_file(fp)
        if actual_hash is None:
            missing_hooks.append(rel)
            report.append(f"  HOOK MISSING: {rel} (not found on disk)")
            continue
        if actual_hash != expected_hash:
            tampered_hooks.append(rel)
            report.append(f"  HOOK TAMPERED: {rel} (expected {expected_hash[:12]}..., got {actual_hash[:12]}...)")

    # Detect NEW untracked hook files.
    extra_hooks = []
    current_hook_files = set(get_tracked_hook_files(repo_root))
    for rel in sorted(current_hook_files - set(expected_hooks)):
        extra_hooks.append(rel)
        report.append(f"  NEW HOOK FILE: {rel} (not in checksums.json)")

    # Check sibling skill files (e.g. skills/forensify/*) in both layouts.
    expected_sibling_skills = data.get('repo_sibling_skills', {})
    tampered_siblings = []
    missing_siblings = []
    for rel, expected_hash in expected_sibling_skills.items():
        parts = rel.split("/")
        raw_path = os.path.join(repo_root, *parts)
        fp = os.path.realpath(raw_path)
        if not fp.startswith(repo_root_real + os.sep):
            tampered_siblings.append(rel)
            report.append(f"  SIBLING SKILL REJECTED: {rel} (path traversal attempt)")
            continue
        if _path_has_symlink_component(repo_root, parts):
            tampered_siblings.append(rel)
            report.append(f"  SIBLING SKILL REJECTED: {rel} (unexpected symlink)")
            continue
        actual_hash = sha256_file(fp)
        if actual_hash is None:
            missing_siblings.append(rel)
            report.append(f"  SIBLING SKILL MISSING: {rel} (not found on disk)")
            continue
        if actual_hash != expected_hash:
            tampered_siblings.append(rel)
            report.append(
                f"  SIBLING SKILL TAMPERED: {rel} "
                f"(expected {expected_hash[:12]}..., got {actual_hash[:12]}...)"
            )

    extra_siblings = []
    current_sibling_files = set(get_tracked_sibling_skill_files(repo_root, skill_root))
    for rel in sorted(current_sibling_files - set(expected_sibling_skills)):
        extra_siblings.append(rel)
        report.append(f"  NEW SIBLING SKILL FILE: {rel} (not in checksums.json)")

    # Check repo-level symlinks using lstat so an occupied reserved path
    # (directory, file, or outward symlink) can never be mistaken for absent.
    current_symlinks = get_tracked_symlinks(repo_root, skill_root)

    tampered_symlinks = []
    missing_symlinks = []
    extra_symlinks = []
    skipped_symlinks = []

    for name, expected_target in expected_symlinks.items():
        if not name or "/" in name or "\\" in name or name in (".", ".."):
            tampered_symlinks.append(name)
            report.append(f"  SYMLINK REJECTED: {name} (invalid symlink name)")
            continue
        raw_path = os.path.join(repo_root, name)
        try:
            st = os.lstat(raw_path)
        except FileNotFoundError:
            if package_layout:
                skipped_symlinks.append(name)
                report.append(
                    f"  SYMLINK SKIPPED: {name} "
                    "(plugin package layout does not preserve root compatibility symlinks)"
                )
                continue
            missing_symlinks.append(name)
            report.append(f"  SYMLINK MISSING: {name} (declared in manifest, not found on disk)")
            continue
        except OSError as exc:
            tampered_symlinks.append(name)
            report.append(f"  SYMLINK TAMPERED: {name} (lstat failed: {exc})")
            continue

        if package_layout:
            tampered_symlinks.append(name)
            report.append(
                f"  SYMLINK TAMPERED: {name} "
                "(reserved path must be absent in package layout, found on disk)"
            )
            continue

        if not stat.S_ISLNK(st.st_mode):
            tampered_symlinks.append(name)
            report.append(
                f"  SYMLINK TAMPERED: {name} "
                f"(expected symlink to '{expected_target}', found non-symlink)"
            )
            continue

        actual_target = _portable_link(os.readlink(raw_path))
        resolved = os.path.realpath(raw_path)
        if actual_target != expected_target or (
            resolved != skill_root_real and not resolved.startswith(skill_root_real + os.sep)
        ):
            tampered_symlinks.append(name)
            report.append(
                f"  SYMLINK TAMPERED: {name} "
                f"(expected target '{expected_target}', got '{actual_target}')"
            )

    if package_layout:
        for reserved in RESERVED_SYMLINK_NAMES:
            if reserved in expected_symlinks:
                continue
            if os.path.lexists(os.path.join(repo_root, reserved)):
                tampered_symlinks.append(reserved)
                report.append(
                    f"  SYMLINK TAMPERED: {reserved} "
                    "(reserved path must be absent in package layout, found on disk)"
                )

    for name in sorted(set(current_symlinks) - set(expected_symlinks)):
        extra_symlinks.append(name)
        report.append(f"  NEW SYMLINK: {name} -> {current_symlinks[name]} (not in checksums.json)")

    # Check agent plugin manifest files (always required in both layouts)
    tampered_manifests = []
    missing_manifests = []
    for rel, expected_hash in expected_manifests.items():
        fp = os.path.realpath(os.path.join(repo_root, rel))
        if not fp.startswith(repo_root_real + os.sep):
            tampered_manifests.append(rel)
            report.append(f"  MANIFEST REJECTED: {rel} (path traversal attempt)")
            continue
        actual_hash = sha256_file(fp)
        if actual_hash is None:
            missing_manifests.append(rel)
            report.append(f"  MANIFEST MISSING: {rel} (not found on disk)")
            continue
        if actual_hash != expected_hash:
            tampered_manifests.append(rel)
            report.append(f"  MANIFEST TAMPERED: {rel} (expected {expected_hash[:12]}..., got {actual_hash[:12]}...)")

    # Check marketplace catalogs:
    # - In source layout: verify every entry in expected_source_manifests.
    # - In package layout: verify every entry in expected_package_manifests on disk,
    #   and confirm every source-only catalog is truly absent via lstat.
    tampered_source_manifests = []
    missing_source_manifests = []
    skipped_source_manifests = []
    checked_package_manifests = 0
    if package_layout:
        pkg_manifests_to_check = dict(expected_package_manifests)
        for rel in PACKAGE_REWRITTEN_MANIFEST_FILES:
            if rel in expected_source_manifests and rel not in pkg_manifests_to_check:
                pkg_manifests_to_check[rel] = expected_source_manifests[rel]
        for rel, expected_hash in pkg_manifests_to_check.items():
            parts = rel.split("/")
            raw_path = os.path.join(repo_root, *parts)
            fp = os.path.realpath(raw_path)
            if not fp.startswith(repo_root_real + os.sep):
                tampered_source_manifests.append(rel)
                report.append(f"  PACKAGE MANIFEST REJECTED: {rel} (path traversal attempt)")
                continue
            if _path_has_symlink_component(repo_root, parts):
                tampered_source_manifests.append(rel)
                report.append(f"  PACKAGE MANIFEST REJECTED: {rel} (unexpected symlink)")
                continue
            actual_hash = sha256_file(fp)
            if actual_hash is None:
                missing_source_manifests.append(rel)
                report.append(f"  PACKAGE MANIFEST MISSING: {rel} (not found on disk)")
                continue
            if actual_hash != expected_hash:
                tampered_source_manifests.append(rel)
                report.append(
                    f"  PACKAGE MANIFEST TAMPERED: {rel} "
                    f"(expected {expected_hash[:12]}..., got {actual_hash[:12]}...)"
                )
                continue
            checked_package_manifests += 1

        for rel in source_only_absent_in_pkg:
            raw_path = os.path.join(repo_root, *rel.split("/"))
            try:
                os.lstat(raw_path)
            except FileNotFoundError:
                skipped_source_manifests.append(rel)
                report.append(
                    f"  SOURCE MANIFEST SKIPPED: {rel} "
                    "(source-only catalog verified absent in package layout)"
                )
            else:
                tampered_source_manifests.append(rel)
                report.append(
                    f"  SOURCE MANIFEST TAMPERED: {rel} "
                    "(source-only catalog unexpectedly present in package layout)"
                )
    else:
        for rel, expected_hash in expected_source_manifests.items():
            parts = rel.split("/")
            raw_path = os.path.join(repo_root, *parts)
            fp = os.path.realpath(raw_path)
            if not fp.startswith(repo_root_real + os.sep):
                tampered_source_manifests.append(rel)
                report.append(f"  SOURCE MANIFEST REJECTED: {rel} (path traversal attempt)")
                continue
            if _path_has_symlink_component(repo_root, parts):
                tampered_source_manifests.append(rel)
                report.append(f"  SOURCE MANIFEST REJECTED: {rel} (unexpected symlink)")
                continue
            actual_hash = sha256_file(fp)
            if actual_hash is None:
                missing_source_manifests.append(rel)
                report.append(f"  SOURCE MANIFEST MISSING: {rel} (not found on disk)")
                continue
            if actual_hash != expected_hash:
                tampered_source_manifests.append(rel)
                report.append(
                    f"  SOURCE MANIFEST TAMPERED: {rel} "
                    f"(expected {expected_hash[:12]}..., got {actual_hash[:12]}...)"
                )

    # Summary
    all_tampered = (
        len(tampered) + len(tampered_symlinks) + len(tampered_hooks) +
        len(tampered_siblings) + len(tampered_manifests) + len(tampered_source_manifests)
    )
    all_missing = (
        len(missing) + len(missing_symlinks) + len(missing_hooks) +
        len(missing_siblings) + len(missing_manifests) + len(missing_source_manifests)
    )
    all_extra = len(extra) + len(extra_symlinks) + len(extra_hooks) + len(extra_siblings)
    passed = all_tampered == 0 and all_missing == 0
    total_tracked = (
        len(expected) + len(expected_symlinks) + len(expected_hooks) +
        len(expected_sibling_skills) + len(expected_manifests) + len(expected_source_manifests)
    )
    if passed and all_extra == 0:
        extras_note = []
        if expected_symlinks:
            checked_symlinks = len(expected_symlinks) - len(skipped_symlinks)
            if checked_symlinks:
                extras_note.append(f"{checked_symlinks} symlinks")
            if skipped_symlinks:
                extras_note.append(f"{len(skipped_symlinks)} cache-optional symlinks skipped")
        if expected_hooks:
            extras_note.append(f"{len(expected_hooks)} hooks")
        if expected_sibling_skills:
            extras_note.append(f"{len(expected_sibling_skills)} sibling skill files")
        if expected_manifests:
            extras_note.append(f"{len(expected_manifests)} manifests")
        if package_layout:
            if checked_package_manifests:
                extras_note.append(f"{checked_package_manifests} package manifests")
            if skipped_source_manifests:
                extras_note.append(f"{len(skipped_source_manifests)} source manifests skipped")
        elif expected_source_manifests:
            extras_note.append(f"{len(expected_source_manifests)} source manifests")
        extras_str = f" (+{', '.join(extras_note)})" if extras_note else ""
        report.insert(0, f"[+] VERIFIED: All {len(expected)} files{extras_str} match checksums.json (v{data.get('version', '?')})")
    elif passed:
        report.insert(0, f"[~] PARTIAL: All {total_tracked} tracked entries OK, but {all_extra} untracked entry/entries found")
    else:
        report.insert(0, f"[!] FAILED: {all_tampered} tampered, {all_missing} missing out of {total_tracked} tracked entries")

    return passed, report


def verify_manifest_signature(skill_root):
    """Check that checksums.json matches its Ed25519 signature.

    ``--verify`` compares files *against* checksums.json; this checks that
    checksums.json is itself signed by the pinned release key, so a regenerated
    manifest that was never re-signed is caught. Returns (passed, message).
    """
    import importlib.util
    controller = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "refresh_controller.py")
    if not os.path.isfile(controller):
        return False, "refresh_controller.py not found; cannot verify signature"
    spec = importlib.util.spec_from_file_location("_rf_refresh_controller", controller)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    manifest = os.path.join(skill_root, "checksums.json")
    signature = os.path.join(skill_root, "checksums.json.sig")
    for path in (manifest, signature):
        if not os.path.isfile(path):
            return False, "missing {}".format(os.path.basename(path))
    with open(manifest, "rb") as handle:
        manifest_raw = handle.read()
    with open(signature, "rb") as handle:
        signature_raw = handle.read()
    verifier = module._trusted_ed25519()
    if not verifier.verify(signature_raw, manifest_raw,
                           bytes.fromhex(module.CHECKSUMS_PUBKEY_HEX)):
        return False, "checksums.json signature does not verify against the pinned release key"
    return True, "checksums.json signature verified"


def main():
    import argparse
    parser = argparse.ArgumentParser(description="repo-forensics Installation Verifier")
    parser.add_argument('--generate', action='store_true', help="Generate checksums.json (release-time)")
    parser.add_argument('--verify', action='store_true', help="Verify installation integrity")
    parser.add_argument('--verify-signature', action='store_true',
                        dest='verify_signature',
                        help="Verify checksums.json is signed by the pinned release key")
    args = parser.parse_args()

    skill_root = get_skill_root()

    if args.generate:
        generate_checksums(skill_root)
        sys.exit(0)

    if args.verify_signature:
        passed, message = verify_manifest_signature(skill_root)
        print("{} {}".format("[+]" if passed else "[!]", message))
        sys.exit(0 if passed else 1)

    if args.verify:
        passed, report = verify_checksums(skill_root)
        for line in report:
            print(line)
        sys.exit(0 if passed else 1)

    parser.print_help()


if __name__ == "__main__":
    main()
