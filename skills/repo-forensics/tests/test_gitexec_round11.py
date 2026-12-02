"""Regression tests for gitexec10-astra.md findings (round 11).

Covers:
1. gitexec10-astra.md examples and near variants across BOTH Claude and Cursor
   adapters, with helper present AND helper absent.
2. Runtime import-hook verification that every repo module imported by the gate
   (including _fallback_pkg_tables.py) is digest-checked by both Cursor blocking
   wrappers (cursor_pre_scan.py and hooks/cursor/run_pre_scan.sh) and listed in
   scripts/cursor_install.py's MANIFEST_FILES.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "repo-forensics", "scripts")
sys.path.insert(0, SCRIPTS_DIR)
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))

import cursor_install  # noqa: E402
import cursor_pre_scan  # noqa: E402
import hook_adapter  # noqa: E402
import pre_scan  # noqa: E402

ALLOW = hook_adapter.ALLOW
DENY = hook_adapter.DENY

# (case_id, command, expected_helper_present, expected_helper_absent)
ASTRA10_ADAPTER_CASES = [
    ("offline_false_ls", "npm --offline false ls", ALLOW, ALLOW),
    ("offline_false_install", "npm --offline false install lodash", ALLOW, DENY),
    ("pkg_lock_only_true_ls", "npm --package-lock-only true ls", ALLOW, ALLOW),
    ("pkg_lock_only_true_install", "npm --package-lock-only true install lodash", ALLOW, DENY),
    ("save_dev_false_ls", "npm --save-dev false ls", ALLOW, ALLOW),
    ("save_dev_false_install", "npm --save-dev false install lodash", ALLOW, DENY),
    ("no_browser_eq_false_ls", "npm --no-browser=false ls", ALLOW, ALLOW),
    ("no_browser_eq_false_install", "npm --no-browser=false install lodash", ALLOW, DENY),
    ("loglevel_silent_install", "npm --loglevel silent install x", ALLOW, DENY),
    ("save_false_add", "npm --save false add x", ALLOW, DENY),
    ("true_install", "npm true install x", ALLOW, DENY),
]


def _eval_adapter(adapter, command):
    if adapter == hook_adapter.ADAPTER_CLAUDE:
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
    else:
        raw = json.dumps({
            "hook_event_name": "beforeShellExecution",
            "command": command,
            "cwd": "",
            "workspace_roots": [],
        })
    req = hook_adapter.parse_request(adapter, raw)
    assert req.ok and req.command == command
    perm, msg = pre_scan.decide(req.command)
    payload, rc = hook_adapter.render_verdict(adapter, perm, msg)
    return perm, rc, payload


@pytest.mark.parametrize("adapter", [hook_adapter.ADAPTER_CLAUDE, hook_adapter.ADAPTER_CURSOR])
@pytest.mark.parametrize("helper_present", [True, False], ids=["helper_present", "helper_absent"])
@pytest.mark.parametrize(
    "case_id,command,exp_present,exp_absent",
    ASTRA10_ADAPTER_CASES,
    ids=[c[0] for c in ASTRA10_ADAPTER_CASES],
)
def test_astra10_both_adapters_and_modes(
    monkeypatch, adapter, helper_present, case_id, command, exp_present, exp_absent
):
    if not helper_present:
        monkeypatch.setattr(pre_scan, "pre_scan_extras", None)
    expected = exp_present if helper_present else exp_absent
    perm, rc, payload = _eval_adapter(adapter, command)
    assert perm == expected, (
        f"[{case_id}][{adapter}][helper={helper_present}] "
        f"expected {expected} for {command!r}, got {perm} (rc={rc}, payload={payload!r})"
    )
    assert rc == hook_adapter.EXIT_FOR[expected]


def _discover_gate_repo_modules():
    """Import pre_scan in a fresh subprocess with a meta_path hook recording
    every repo module loaded at runtime."""
    probe = (
        "import importlib.abc, json, os, sys\n"
        f"scripts_dir = {SCRIPTS_DIR!r}\n"
        f"repo_root = {REPO_ROOT!r}\n"
        "loaded = []\n"
        "class Recorder(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        for finder in sys.meta_path:\n"
        "            if finder is self:\n"
        "                continue\n"
        "            if hasattr(finder, 'find_spec'):\n"
        "                spec = finder.find_spec(fullname, path, target)\n"
        "                if spec:\n"
        "                    if spec.origin and os.path.isabs(spec.origin) and os.path.isfile(spec.origin):\n"
        "                        origin = os.path.abspath(spec.origin)\n"
        "                        if origin.startswith(repo_root + os.sep):\n"
        "                            rel = os.path.relpath(origin, repo_root).replace(os.sep, '/')\n"
        "                            if rel not in loaded:\n"
        "                                loaded.append(rel)\n"
        "                    break\n"
        "        return None\n"
        "sys.meta_path.insert(0, Recorder())\n"
        "sys.path.insert(0, scripts_dir)\n"
        "import pre_scan\n"
        "pre_scan.decide('npm install lodash')\n"
        "pre_scan.decide('git status')\n"
        "print(json.dumps(loaded))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()


def _fresh_plugin_root(tmp_path):
    """Build a throwaway plugin root with matching checksums.json for all files."""
    root = tmp_path / "plugin-root"
    skill_dst = root / "skills" / "repo-forensics"
    skill_src = os.path.join(REPO_ROOT, "skills", "repo-forensics")
    os.makedirs(skill_dst, exist_ok=True)
    shutil.copytree(os.path.join(skill_src, "scripts"), skill_dst / "scripts")
    shutil.copytree(os.path.join(skill_src, "data"), skill_dst / "data")
    shutil.copytree(os.path.join(REPO_ROOT, "hooks"), root / "hooks")

    files_map = {}
    for dirpath, _, filenames in os.walk(skill_dst):
        for fn in filenames:
            if fn.endswith(".pyc"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, skill_dst).replace(os.sep, "/")
            files_map[rel] = _sha256(full)
    hooks_map = {}
    for dirpath, _, filenames in os.walk(root / "hooks"):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            hooks_map[rel] = _sha256(full)

    checksums = {"version": "2", "files": files_map, "repo_hooks": hooks_map}
    (skill_dst / "checksums.json").write_text(json.dumps(checksums, indent=2), encoding="utf-8")
    return root


def test_all_gate_runtime_imports_are_digest_checked_and_manifested(tmp_path):
    loaded = _discover_gate_repo_modules()
    assert "skills/repo-forensics/scripts/_fallback_pkg_tables.py" in loaded
    assert "skills/repo-forensics/scripts/hook_adapter.py" in loaded
    assert "skills/repo-forensics/scripts/pre_scan.py" in loaded

    # Every runtime-imported module must be recorded with a digest in install-manifest.json.
    root = _fresh_plugin_root(tmp_path)
    manifest_path, _ = cursor_install.write_install_manifest(str(root))
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_set = set(manifest_data["files"])
    digest_map = manifest_data["digests"]
    for rel in loaded:
        assert rel in manifest_set, f"{rel} missing from install-manifest.json files"
        assert rel in digest_map and len(digest_map[rel]) == 64, f"{rel} missing digest"

    # Every runtime-imported module must be digest-checked by cursor_pre_scan.py.
    skill_dir = str(root / "skills" / "repo-forensics")
    checksums_path = os.path.join(skill_dir, "checksums.json")
    assert cursor_pre_scan._critical_file_tampered(str(root), skill_dir, checksums_path) == ""

    for rel in loaded:
        target = root / rel
        orig = target.read_bytes()
        try:
            target.write_bytes(orig + b"\n# tampered\n")
            tampered = cursor_pre_scan._critical_file_tampered(str(root), skill_dir, checksums_path)
            assert tampered, f"cursor_pre_scan.py failed to catch tamper of {rel}"
        finally:
            target.write_bytes(orig)

    # Bash blocking wrapper must also catch tamper of _fallback_pkg_tables.py.
    if shutil.which("bash"):
        target = root / "skills" / "repo-forensics" / "scripts" / "_fallback_pkg_tables.py"
        orig = target.read_bytes()
        try:
            target.write_bytes(orig + b"\n# tampered\n")
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": os.environ.get("HOME", str(tmp_path)),
                "CLAUDE_PLUGIN_ROOT": str(root),
            }
            payload = json.dumps({
                "hook_event_name": "beforeShellExecution",
                "command": "git status",
                "cwd": "",
                "workspace_roots": [],
            })
            proc = subprocess.run(
                ["bash", str(root / "hooks" / "cursor" / "run_pre_scan.sh")],
                input=payload,
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            assert proc.returncode == 2, (
                f"bash wrapper did not deny tampered _fallback_pkg_tables.py: "
                f"{proc.stdout!r} {proc.stderr!r}"
            )
            assert "TAMPER" in proc.stderr
        finally:
            target.write_bytes(orig)
