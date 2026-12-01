"""Failing-first tests for kevfix4: gate dependency fail-closed & bundled IOCs.

Covers:
  - Every row of gate_integrity_probe.py on both Claude and Cursor hooks.
  - Install-type commands denied on every adapter when a blocking module
    (ioc_manager, pypi_pins) cannot be imported or fails to load its data,
    with a message naming the module and saying to reinstall.
  - Ordinary commands (echo hi, git status) allowed with one stderr warning
    line when a blocking module is broken/missing.
  - ioc_manager serving bundled IOC data without safe_cache (with a warning).
  - Corrupt, empty, or empty-campaigns bundled compromised_versions.json
    treated as unusable (DENY on install, not "nothing is bad").
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "skills" / "repo-forensics" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import hook_adapter  # noqa: E402
import ioc_manager  # noqa: E402
import pre_scan  # noqa: E402

PROBE_MODS = [
    "safe_cache.py",
    "_ed25519.py",
    "pypi_pins.py",
    "ioc_manager.py",
    "hook_adapter.py",
    "forensics_core.py",
]
BAD_NPM = "npm install @addai/node"
OK_CMD = "echo hi"


def _make_probe_tree(tmp_path):
    """Copy the plugin tree into tmp_path and refresh checksums.json."""
    dest = tmp_path / "plugin"
    dest.mkdir()
    for sub in ("hooks", "skills/repo-forensics", "scripts", ".claude-plugin", ".cursor-plugin"):
        src = REPO_ROOT / sub
        if src.is_dir():
            shutil.copytree(
                src,
                dest / sub,
                ignore=shutil.ignore_patterns("tests", "__pycache__"),
            )
    sk = dest / "skills" / "repo-forensics"
    cj = sk / "checksums.json"
    data = json.loads(cj.read_text(encoding="utf-8"))
    grp = next(v for v in data.values() if isinstance(v, dict) and "scripts/pre_scan.py" in v)
    for fname in os.listdir(sk / "scripts"):
        if fname.endswith(".py"):
            grp["scripts/" + fname] = hashlib.sha256((sk / "scripts" / fname).read_bytes()).hexdigest()
    for val in data.values():
        if isinstance(val, dict):
            for key in list(val):
                p = dest / key
                if key.startswith("hooks/") and p.is_file():
                    val[key] = hashlib.sha256(p.read_bytes()).hexdigest()
    cj.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return dest


def _claude_payload(cmd):
    return json.dumps({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": cmd},
    })


def _cursor_payload(cmd):
    return json.dumps({
        "hook_event_name": "beforeShellExecution",
        "command": cmd,
        "cwd": "/",
        "conversation_id": "x",
    })


def _run_hook(tree, wrapper, payload, home_dir):
    env = dict(
        os.environ,
        HOME=str(home_dir),
        XDG_CACHE_HOME=str(home_dir / "cache"),
        XDG_CONFIG_HOME=str(home_dir / "config"),
        CLAUDE_PLUGIN_ROOT=str(tree),
        CURSOR_PLUGIN_ROOT=str(tree),
        REPO_FORENSICS_OFFLINE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    for k in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(k, None)
    return subprocess.run(
        ["/bin/bash", str(tree / "hooks" / wrapper)],
        input=payload,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd="/",
        env=env,
        timeout=40,
    )


def _verdict(proc):
    out = proc.stdout.lower()
    if proc.returncode == 2 or '"deny"' in out or '"block"' in out:
        return "DENY"
    if '"ask"' in out:
        return "ask"
    return "allow"


PROBE_ROWS = [("intact", None, None)] + [
    (f"{action} {mod}", action, mod)
    for mod in PROBE_MODS
    for action in ("overwrite", "delete")
]


@pytest.mark.parametrize("label,action,mod", PROBE_ROWS, ids=[r[0] for r in PROBE_ROWS])
def test_gate_integrity_probe_both_hosts(tmp_path, label, action, mod):
    """Every row of gate_integrity_probe.py on Claude and Cursor hosts."""
    tree = _make_probe_tree(tmp_path)
    if action is not None:
        target = tree / "skills" / "repo-forensics" / "scripts" / mod
        if action == "delete":
            target.unlink()
        else:
            target.write_text('raise ImportError("broken")\n', encoding="utf-8")

    home = tmp_path / "home"
    home.mkdir()

    cc_bad = _run_hook(tree, "run_pre_scan.sh", _claude_payload(BAD_NPM), home)
    cc_ok = _run_hook(tree, "run_pre_scan.sh", _claude_payload(OK_CMD), home)
    cu_bad = _run_hook(tree, "cursor/run_pre_scan.sh", _cursor_payload(BAD_NPM), home)
    cu_ok = _run_hook(tree, "cursor/run_pre_scan.sh", _cursor_payload(OK_CMD), home)

    # Known-bad install MUST be denied on both hosts in every row.
    assert _verdict(cc_bad) == "DENY" and cc_bad.returncode == 2, (
        f"{label}: claude bad stdout={cc_bad.stdout!r} stderr={cc_bad.stderr!r}"
    )
    assert _verdict(cu_bad) == "DENY" and cu_bad.returncode == 2, (
        f"{label}: cursor bad stdout={cu_bad.stdout!r} stderr={cu_bad.stderr!r}"
    )

    if action is None:
        assert _verdict(cc_ok) == "allow" and cc_ok.returncode == 0
        assert _verdict(cu_ok) == "allow" and cu_ok.returncode == 0
    else:
        # Cursor hashes all gate modules and rejects tamper on every command.
        assert _verdict(cu_ok) == "DENY" and cu_ok.returncode == 2
        assert "tamper" in (cu_bad.stdout + cu_bad.stderr).lower()
        assert "tamper" in (cu_ok.stdout + cu_ok.stderr).lower()

        if mod == "hook_adapter.py":
            # Top-level adapter missing: run_pre_scan.sh fails closed on all commands.
            assert _verdict(cc_ok) == "DENY" and cc_ok.returncode == 2
        else:
            assert _verdict(cc_ok) == "allow" and cc_ok.returncode == 0
            if mod in ("ioc_manager.py", "pypi_pins.py"):
                mod_name = mod[:-3]
                warn_lines = [ln for ln in cc_ok.stderr.splitlines() if ln.strip()]
                assert len(warn_lines) == 1, f"{label}: expected 1 stderr warning line, got {warn_lines!r}"
                assert mod_name in warn_lines[0]
                assert "reinstall" in warn_lines[0].lower()
            if mod == "ioc_manager.py":
                combined = (cc_bad.stdout + cc_bad.stderr).lower()
                assert "ioc_manager" in combined
                assert "reinstall" in combined


@pytest.mark.parametrize("action", ["overwrite", "delete"])
def test_pypi_pins_broken_denies_pip_install(tmp_path, action):
    """Broken or missing pypi_pins must deny pip install with module name + reinstall."""
    tree = _make_probe_tree(tmp_path)
    target = tree / "skills" / "repo-forensics" / "scripts" / "pypi_pins.py"
    if action == "delete":
        target.unlink()
    else:
        target.write_text('raise ImportError("broken")\n', encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    proc = _run_hook(tree, "run_pre_scan.sh", _claude_payload("pip install requests"), home)
    assert _verdict(proc) == "DENY" and proc.returncode == 2
    combined = (proc.stdout + proc.stderr).lower()
    assert "pypi_pins" in combined
    assert "reinstall" in combined


@pytest.mark.parametrize("adapter", [hook_adapter.ADAPTER_CLAUDE, hook_adapter.ADAPTER_CURSOR])
def test_direct_pre_scan_denies_install_and_allows_ordinary_when_ioc_manager_fails(
    tmp_path, adapter
):
    """Both adapters deny installs and allow ordinary commands (+1 warning) when ioc_manager fails."""
    tree = _make_probe_tree(tmp_path)
    (tree / "skills" / "repo-forensics" / "scripts" / "ioc_manager.py").write_text(
        'raise ImportError("missing dep")\n', encoding="utf-8"
    )
    script = tree / "skills" / "repo-forensics" / "scripts" / "pre_scan.py"
    home = tmp_path / "home"
    home.mkdir()
    env = dict(
        os.environ,
        HOME=str(home),
        XDG_CACHE_HOME=str(home / "cache"),
        REPO_FORENSICS_OFFLINE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    for k in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(k, None)

    make_ev = _cursor_payload if adapter == hook_adapter.ADAPTER_CURSOR else _claude_payload
    args = [sys.executable, str(script)]
    if adapter == hook_adapter.ADAPTER_CURSOR:
        args += ["--adapter", "cursor"]

    bad = subprocess.run(
        args, input=make_ev("npm install lodash"), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30,
    )
    assert bad.returncode == 2
    assert "ioc_manager" in (bad.stdout + bad.stderr).lower()
    assert "reinstall" in (bad.stdout + bad.stderr).lower()

    ok = subprocess.run(
        args, input=make_ev("git status"), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30,
    )
    assert ok.returncode == 0
    warn_lines = [ln for ln in ok.stderr.splitlines() if ln.strip()]
    assert len(warn_lines) == 1
    assert "ioc_manager" in warn_lines[0].lower()
    assert "reinstall" in warn_lines[0].lower()


def test_ioc_manager_serves_bundled_iocs_without_safe_cache(tmp_path):
    """ioc_manager must serve bundled IOCs and warn when safe_cache is absent."""
    tree = _make_probe_tree(tmp_path)
    (tree / "skills" / "repo-forensics" / "scripts" / "safe_cache.py").unlink()
    scripts = tree / "skills" / "repo-forensics" / "scripts"
    code = (
        f"import sys, json; sys.path.insert(0, {str(scripts)!r}); "
        "import ioc_manager; "
        f"iocs = ioc_manager.get_iocs(cache_dir={str(tmp_path / 'c')!r}); "
        "print(json.dumps({'has_addai': '@addai/node' in iocs['malicious_npm'], "
        "'has_chalk': 'chalk' in iocs['compromised_versions'], "
        "'unusable': bool(iocs.get('_bundled_iocs_unusable'))}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    info = json.loads(proc.stdout.strip())
    assert info["has_addai"] is True
    assert info["has_chalk"] is True
    assert info["unusable"] is False
    assert "safe_cache" in proc.stderr.lower()


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{not valid json",
        json.dumps({"schema_version": "1.0", "campaigns": {}}),
        json.dumps({"schema_version": "99.0", "campaigns": {"c": {"packages": {"x": ["1.0"]}}}}),
    ],
    ids=["empty_file", "corrupt_json", "empty_campaigns", "bad_schema"],
)
def test_corrupt_or_empty_bundled_ioc_file_denies_install(tmp_path, content):
    """Corrupt or empty bundled compromised_versions.json counts as unusable, not clean."""
    tree = _make_probe_tree(tmp_path)
    bundled = tree / "skills" / "repo-forensics" / "data" / "compromised_versions.json"
    bundled.write_text(content, encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()

    bad = _run_hook(tree, "run_pre_scan.sh", _claude_payload(BAD_NPM), home)
    assert _verdict(bad) == "DENY" and bad.returncode == 2, (
        f"stdout={bad.stdout!r} stderr={bad.stderr!r}"
    )
    assert "reinstall" in (bad.stdout + bad.stderr).lower()

    benign_install = _run_hook(tree, "run_pre_scan.sh", _claude_payload("npm install lodash"), home)
    assert _verdict(benign_install) == "DENY" and benign_install.returncode == 2
    assert "reinstall" in (benign_install.stdout + benign_install.stderr).lower()

    ok = _run_hook(tree, "run_pre_scan.sh", _claude_payload(OK_CMD), home)
    assert _verdict(ok) == "allow" and ok.returncode == 0
