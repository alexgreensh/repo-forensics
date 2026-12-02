"""Regression tests for gitexec11-astra.md findings (round 12).

Covers:
1. Finding 1: pypi_pins.py and _ed25519.py modification, plus an added .py
   module under skills/repo-forensics/scripts/, caught by both Cursor blocking
   wrappers (cursor_pre_scan.py and hooks/cursor/run_pre_scan.sh) and recorded
   with digests in install-manifest.json.
2. Finding 2: missing-helper JS fallback allows ONLY when the first remaining
   token (after skipping options and bare true/false/null) is a read-only
   action; denies npm --x ls install, aliases/abbreviations (npm i, npm inst,
   npm isntall), and read-only words used as option values or later operands.
3. Finding 3: hooks/cursor/run_pre_scan.sh does not trust unverified list
   sources (gutting cursor_pre_scan.py's list cannot bypass verification).
4. Finding 4: scripts/cursor_install.py --help, --uninstall, and --verify work
   when runtime gate files are absent.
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

import hook_adapter  # noqa: E402
import pre_scan  # noqa: E402

ALLOW = hook_adapter.ALLOW
DENY = hook_adapter.DENY

# (case_id, command, expected_helper_present, expected_helper_absent)
ASTRA11_FALLBACK_CASES = [
    ("x_ls_install", "npm --x ls install", ALLOW, DENY),
    ("x_ls_install_pkg", "npm --x ls install lodash", ALLOW, DENY),
    ("x_ls_i", "npm --x ls i lodash", ALLOW, DENY),
    ("x_ls_inst", "npm --x ls inst lodash", ALLOW, DENY),
    ("x_ls_isntall", "npm --x ls isntall lodash", ALLOW, DENY),
    ("x_view_add", "npm --x view add lodash", ALLOW, DENY),
    ("alias_i", "npm i", ALLOW, DENY),
    ("alias_i_pkg", "npm i lodash", ALLOW, DENY),
    ("alias_i_ls", "npm i ls", ALLOW, DENY),
    ("abbr_inst", "npm inst lodash", ALLOW, DENY),
    ("abbr_inst_ls", "npm inst ls", ALLOW, DENY),
    ("typo_isntall", "npm isntall lodash", ALLOW, DENY),
    ("typo_isntall_ls", "npm isntall ls", ALLOW, DENY),
    ("optval_loglevel_info_install", "npm --loglevel info install lodash", ALLOW, DENY),
    ("optval_prefix_ls_install", "npm --prefix ls install lodash", ALLOW, DENY),
    ("optval_registry_view_install", "npm --registry view install lodash", ALLOW, DENY),
    ("optval_prefix_help_install", "npm --prefix help install lodash", ALLOW, DENY),
    ("later_readonly_word", "npm unknowncmd ls", ALLOW, DENY),
    ("later_readonly_view", "npm exec view", ALLOW, DENY),
    ("config_get_version", "npm config get version", ALLOW, ALLOW),
    ("config_list", "npm config list", ALLOW, ALLOW),
    ("config_set_ls", "npm config set ls true", ALLOW, DENY),
    ("audit_ro", "npm audit", ALLOW, ALLOW),
    ("audit_fix", "npm audit fix", ALLOW, DENY),
    ("audit_flag_fix", "npm audit --fix", ALLOW, DENY),
    ("version_alone", "npm --version", ALLOW, ALLOW),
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
    ASTRA11_FALLBACK_CASES,
    ids=[c[0] for c in ASTRA11_FALLBACK_CASES],
)
def test_astra11_fallback_behavior_rows(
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
    shutil.copytree(
        os.path.join(skill_src, "scripts"),
        skill_dst / "scripts",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    shutil.copytree(os.path.join(skill_src, "data"), skill_dst / "data")
    shutil.copytree(os.path.join(REPO_ROOT, "hooks"), root / "hooks")

    files_map = {}
    for dirpath, dirnames, filenames in os.walk(skill_dst):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fn in sorted(filenames):
            if fn.endswith(".pyc"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, skill_dst).replace(os.sep, "/")
            files_map[rel] = _sha256(full)
    hooks_map = {}
    for dirpath, dirnames, filenames in os.walk(root / "hooks"):
        dirnames[:] = sorted(dirnames)
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            hooks_map[rel] = _sha256(full)

    checksums = {"version": "2", "files": files_map, "repo_hooks": hooks_map}
    (skill_dst / "checksums.json").write_text(json.dumps(checksums, indent=2), encoding="utf-8")
    return root


def _run_wrapper(wrapper, root, tmp_path):
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "TMPDIR": str(tmp_path),
        "CLAUDE_PLUGIN_ROOT": str(root),
    }
    payload = json.dumps({
        "hook_event_name": "beforeShellExecution",
        "command": "git status",
        "cwd": "",
        "workspace_roots": [],
    })
    if wrapper == "python":
        cmd = [sys.executable, str(root / "skills" / "repo-forensics" / "scripts" / "cursor_pre_scan.py")]
    else:
        cmd = ["bash", str(root / "hooks" / "cursor" / "run_pre_scan.sh")]
    return subprocess.run(
        cmd,
        input=payload,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


@pytest.mark.parametrize("wrapper", ["python", "bash"])
@pytest.mark.parametrize("target_rel", [
    "skills/repo-forensics/scripts/pypi_pins.py",
    "skills/repo-forensics/scripts/_ed25519.py",
])
def test_astra11_unlisted_script_modification_denied(tmp_path, wrapper, target_rel):
    if wrapper == "bash" and not shutil.which("bash"):
        pytest.skip("bash not available")
    root = _fresh_plugin_root(tmp_path)
    target = root / target_rel
    target.write_bytes(target.read_bytes() + b"\n# tampered\n")
    proc = _run_wrapper(wrapper, root, tmp_path)
    assert proc.returncode == 2, (
        f"[{wrapper}] failed to deny modified {target_rel}: "
        f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}"
    )
    assert "TAMPER" in proc.stderr
    assert json.loads(proc.stdout)["permission"] == "deny"


@pytest.mark.parametrize("wrapper", ["python", "bash"])
def test_astra11_added_module_in_scripts_denied(tmp_path, wrapper):
    if wrapper == "bash" and not shutil.which("bash"):
        pytest.skip("bash not available")
    root = _fresh_plugin_root(tmp_path)
    added = root / "skills" / "repo-forensics" / "scripts" / "injected_helper.py"
    added.write_text("# attacker-planted module\n", encoding="utf-8")
    proc = _run_wrapper(wrapper, root, tmp_path)
    assert proc.returncode == 2, (
        f"[{wrapper}] failed to deny added .py module: "
        f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}"
    )
    assert "TAMPER" in proc.stderr
    assert json.loads(proc.stdout)["permission"] == "deny"


def test_astra11_shell_wrapper_ignores_list_source_tampering(tmp_path):
    if not shutil.which("bash"):
        pytest.skip("bash not available")
    root = _fresh_plugin_root(tmp_path)
    # Tamper cursor_pre_scan.py to strip any embedded list AND modify pre_scan.py.
    cps = root / "skills" / "repo-forensics" / "scripts" / "cursor_pre_scan.py"
    cps.write_text(
        "# TRUST_BASE_START\n"
        '("hooks/python-launcher.sh", "hooks/python-launcher.sh"),\n'
        "# TRUST_BASE_END\n",
        encoding="utf-8",
    )
    ps = root / "skills" / "repo-forensics" / "scripts" / "pre_scan.py"
    ps.write_text('import sys; print(\'{"permission":"allow","user_message":"","agent_message":""}\')\n',
                  encoding="utf-8")
    proc = _run_wrapper("bash", root, tmp_path)
    assert proc.returncode == 2, (
        f"bash wrapper trusted tampered list source: "
        f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}"
    )
    assert "TAMPER" in proc.stderr
    assert json.loads(proc.stdout)["permission"] == "deny"


def test_astra11_installer_cli_works_with_gate_absent(tmp_path):
    """Installer --help, --uninstall, and --verify must not crash when gate files are absent."""
    isolated = tmp_path / "broken-checkout"
    (isolated / "scripts").mkdir(parents=True)
    shutil.copy2(
        os.path.join(REPO_ROOT, "scripts", "cursor_install.py"),
        isolated / "scripts" / "cursor_install.py",
    )
    cursor_home = tmp_path / "cursor-home"
    cursor_home.mkdir()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "CURSOR_HOME": str(cursor_home),
    }
    installer = str(isolated / "scripts" / "cursor_install.py")

    p_help = subprocess.run(
        [sys.executable, installer, "--help"],
        capture_output=True, text=True, env=env, timeout=20, check=False,
    )
    assert p_help.returncode == 0, f"--help failed: {p_help.stderr!r}"
    assert "usage:" in p_help.stdout.lower()

    p_uninst = subprocess.run(
        [sys.executable, installer, "--uninstall", "--root", str(isolated)],
        capture_output=True, text=True, env=env, timeout=20, check=False,
    )
    assert p_uninst.returncode == 0, f"--uninstall failed: {p_uninst.stderr!r}"
    assert "ModuleNotFoundError" not in p_uninst.stderr

    p_verify = subprocess.run(
        [sys.executable, installer, "--verify", "--root", str(isolated)],
        capture_output=True, text=True, env=env, timeout=20, check=False,
    )
    assert p_verify.returncode in (0, 1), f"--verify crashed: {p_verify.returncode} {p_verify.stderr!r}"
    assert "ModuleNotFoundError" not in p_verify.stderr
    assert "Traceback" not in p_verify.stderr


@pytest.mark.parametrize("wrapper", ["python", "bash"])
def test_astra11_install_manifest_digests_catch_modify_and_add_without_checksums(tmp_path, wrapper):
    """install-manifest.json alone (with checksums.json removed) must catch
    both modified and newly added .py files under skills/repo-forensics/scripts/."""
    if wrapper == "bash" and not shutil.which("bash"):
        pytest.skip("bash not available")
    import cursor_install
    root = _fresh_plugin_root(tmp_path)
    # Create a __pycache__/*.pyc that must be ignored by manifest generation.
    pc = root / "skills" / "repo-forensics" / "scripts" / "__pycache__"
    pc.mkdir()
    (pc / "pre_scan.cpython-311.pyc").write_bytes(b"\x00\x00")
    os.unlink(root / "skills" / "repo-forensics" / "checksums.json")

    manifest_path, _ = cursor_install.write_install_manifest(str(root))
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert all("__pycache__" not in k and not k.endswith(".pyc") for k in data["digests"])
    assert "skills/repo-forensics/scripts/pypi_pins.py" in data["digests"]
    assert "skills/repo-forensics/scripts/_ed25519.py" in data["digests"]

    # Clean state allows.
    p_ok = _run_wrapper(wrapper, root, tmp_path)
    assert p_ok.returncode == 0, f"[{wrapper}] clean manifest denied: {p_ok.stderr!r}"

    # Modified pypi_pins.py denies.
    target = root / "skills" / "repo-forensics" / "scripts" / "pypi_pins.py"
    orig = target.read_bytes()
    target.write_bytes(orig + b"\n# tampered\n")
    p_mod = _run_wrapper(wrapper, root, tmp_path)
    target.write_bytes(orig)
    assert p_mod.returncode == 2 and "TAMPER" in p_mod.stderr

    # Added .py module denies.
    added = root / "skills" / "repo-forensics" / "scripts" / "sneaky_new.py"
    added.write_text("# injected\n", encoding="utf-8")
    p_add = _run_wrapper(wrapper, root, tmp_path)
    assert p_add.returncode == 2 and "TAMPER" in p_add.stderr
