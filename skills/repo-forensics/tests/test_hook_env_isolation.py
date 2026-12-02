"""Verify hook wrapper isolation, Python env sanitization, and static guards."""

import ast
import json
import os
import re

import pytest

from _isolation_helpers import (
    HOOKS_DIR,
    REPO_ROOT,
    RUN_FORENSICS,
    SKILL_ROOT,
    _isolated_env,
    _make_stub_plugin_root,
    _populate_marker_repo,
    _populate_site_and_home_markers,
    _read_marker_hits,
    _run_in_pgroup,
)
from shell_compat import sh_argv


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
def test_hooks_isolate_pythonpath_and_startup_modules(tmp_path):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "hook_marker.log"
    _populate_marker_repo(repo_dir, log_file)
    stub_root, stub_log = _make_stub_plugin_root(tmp_path)

    env = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "PYTHONPATH": "/nonexistent:",
    })

    pre_payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    pre = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, "run_pre_scan.sh")),
        cwd=repo_dir,
        env=env,
        input_text=pre_payload,
        timeout=30,
    )
    assert pre.returncode == 0

    auto_payload = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.com/org/demo.git " + str(repo_dir)},
        "tool_response": {"exit_code": 0},
    })
    auto = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, "run_auto_scan.sh")),
        cwd=repo_dir,
        env=env,
        input_text=auto_payload,
        timeout=30,
    )
    assert auto.returncode == 0
    calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert [c["script"] for c in calls] == ["pre_scan", "auto_scan"]
    assert all(c["PYTHONPATH"] is None for c in calls)
    hits = _read_marker_hits(log_file)
    assert hits == [], "Hook imported cwd markers under stray-colon PYTHONPATH: %r" % (hits,)


# --- Static guard: no inline interpreter code in shipped shell files ---

_SHIPPED_SHELL_DIRS = (
    os.path.join(REPO_ROOT, "skills", "repo-forensics", "scripts"),
    os.path.join(REPO_ROOT, "skills", "forensify"),
    os.path.join(REPO_ROOT, "hooks"),
    os.path.join(REPO_ROOT, "scripts"),
    os.path.join(REPO_ROOT, "openclaw"),
)

# Inline interpreter code flags (-c/-m for python, -e/-M for perl/ruby/node)
# or stdin-driven interpreter invocations.
_INLINE_INTERP_RE = re.compile(
    r'(?:^|[;&|(\s`$])'
    r'(?:python3?(?:\.\d+)?|py\s+-3|"\$\{PYTHON\[@\]\}"|\$\{PYTHON\[@\]\}|"\$PYTHON"|\$PYTHON|perl|ruby|node)(?=\s)'
    r'[^|;&]*(?:\s-[A-Za-z]*[cmeM]\b|\s-\s*<<|\s<<)'
)

# Only the two -I interpreter version probes and the POSIX perl timeout wrapper
# in run_forensics.sh are permitted.
_ALLOWED_INLINE_PATTERNS = (
    ("skills/repo-forensics/scripts/run_forensics.sh", '-I -c "$_PY_PROBE"'),
    ("skills/repo-forensics/scripts/run_forensics.sh", "perl -e '"),
)


def test_no_inline_interpreter_code_in_shipped_shell_files():
    violations = []
    for base in _SHIPPED_SHELL_DIRS:
        if not os.path.isdir(base):
            continue
        for root, _, files in os.walk(base):
            for name in sorted(files):
                if not name.endswith(".sh"):
                    continue
                path = os.path.join(root, name)
                rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for lineno, raw in enumerate(fh, 1):
                        stripped = raw.lstrip()
                        if stripped.startswith("#"):
                            continue
                        if not _INLINE_INTERP_RE.search(raw):
                            continue
                        if any(rel == a_rel and token in raw for a_rel, token in _ALLOWED_INLINE_PATTERNS):
                            continue
                        violations.append("%s:%d: %s" % (rel, lineno, stripped.strip()))
    assert violations == [], "Inline interpreter code in shipped shell files:\n" + "\n".join(violations)


# --- Shared env-sanitize block drift & coverage guard ---

_SANITIZE_BEGIN = "# --- repo-forensics: python-env-sanitize begin ---"
_SANITIZE_END = "# --- repo-forensics: python-env-sanitize end ---"
_NON_PYTHON_HOOKS = {
    "hooks/scan_guard.sh",
}
_PYTHON_START_RE = re.compile(
    r'(?:^|[;&|(\s`$])(?:python3?(?:\.\d+)?|py\s+-3|"\$LAUNCHER"|\$LAUNCHER|_py_check)(?=\s|$|")'
)


def _extract_sanitize_block(path):
    lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
    try:
        start = lines.index(_SANITIZE_BEGIN)
        end = lines.index(_SANITIZE_END, start + 1)
    except ValueError:
        return None, None
    return "\n".join(lines[start : end + 1]), start


def _iter_shell_code_lines(lines):
    heredoc_end = None
    for lineno, raw in enumerate(lines, 1):
        if heredoc_end is not None:
            if raw.strip() == heredoc_end:
                heredoc_end = None
            continue
        if raw.lstrip().startswith("#"):
            continue
        yield lineno, raw
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", raw)
        if m:
            heredoc_end = m.group(1)


def test_python_env_sanitize_block_identical_across_all_shell_hooks():
    canonical, _ = _extract_sanitize_block(RUN_FORENSICS)
    assert canonical is not None, "run_forensics.sh is missing the python-env-sanitize block"

    required_files = [RUN_FORENSICS]
    for root, _, files in os.walk(HOOKS_DIR):
        for name in sorted(files):
            if not name.endswith(".sh"):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
            if rel in _NON_PYTHON_HOOKS:
                # Ensure non-Python hooks stay non-Python
                lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
                for lineno, raw in _iter_shell_code_lines(lines):
                    assert not _PYTHON_START_RE.search(raw), (
                        "%s:%d invokes Python or launcher but is listed in _NON_PYTHON_HOOKS" % (rel, lineno)
                    )
                continue
            required_files.append(path)

    # Sanity: 11 hook scripts + run_forensics.sh = 12 files
    assert len(required_files) >= 12, "Expected at least 12 shell files, found %d" % len(required_files)

    for path in required_files:
        rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
        block, start_idx = _extract_sanitize_block(path)
        assert block is not None, "%s is missing the python-env-sanitize block" % rel
        assert block == canonical, "%s python-env-sanitize block drifted from run_forensics.sh" % rel
        # Block must appear before any line that starts Python or the launcher
        lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
        for lineno, raw in _iter_shell_code_lines(lines[:start_idx]):
            assert not _PYTHON_START_RE.search(raw), (
                "%s:%d invokes Python before the sanitize block" % (rel, lineno)
            )


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
def test_pythonuserbase_and_relative_home_blocked_in_hooks_and_scanner(tmp_path):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "site_marker.log"
    _populate_site_and_home_markers(repo_dir, log_file)
    stub_root, stub_log = _make_stub_plugin_root(tmp_path)
    real_account_home = os.path.expanduser("~")

    pre_block_ev = json.dumps({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo BLOCK_ME"},
    })
    ses_ev = json.dumps({"hook_event_name": "SessionStart", "source": "startup"})
    auto_ev = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.invalid/org/demo.git " + str(repo_dir)},
        "tool_response": {"stdout": ""},
    })

    # 1. PYTHONUSERBASE="." with isolated absolute HOME: all hooks run stub with PYTHONUSERBASE unset
    env_pub = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
        "PYTHONUSERBASE": ".",
    })
    for rel_hook, payload, expected_rc in (
        ("run_pre_scan.sh", pre_block_ev, 2),
        (os.path.join("cursor", "run_pre_scan.sh"), pre_block_ev, 2),
        ("run_session_scan.sh", ses_ev, 0),
        (os.path.join("cursor", "run_session_scan.sh"), ses_ev, 0),
        ("run_auto_scan.sh", auto_ev, 0),
        (os.path.join("cursor", "run_auto_scan.sh"), auto_ev, 0),
    ):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env_pub,
            input_text=payload,
            timeout=30,
        )
        assert res.returncode == expected_rc, "%s rc=%d stderr=%s" % (rel_hook, res.returncode, res.stderr)

    pub_calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert len(pub_calls) == 6
    assert all(c["PYTHONUSERBASE"] is None for c in pub_calls)

    scan_pub = _run_in_pgroup(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
        cwd=repo_dir,
        env=env_pub,
        timeout=60,
    )
    assert scan_pub.returncode in (0, 1, 2), "run_forensics failed with PYTHONUSERBASE='.': %s" % scan_pub.stderr

    # 2. Relative HOME=".": session/auto skip with 1 stderr line; pre-scan still runs & blocks
    #    using a private temp HOME (never real account home); run_forensics warns & uses temp cache.
    stub_log.unlink()
    env_rel = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
        "HOME": ".",
    })

    for rel_hook, payload, is_cursor in (
        ("run_session_scan.sh", ses_ev, False),
        (os.path.join("cursor", "run_session_scan.sh"), ses_ev, True),
        ("run_auto_scan.sh", auto_ev, False),
        (os.path.join("cursor", "run_auto_scan.sh"), auto_ev, True),
    ):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env_rel,
            input_text=payload,
            timeout=30,
        )
        assert res.returncode == 0, "%s should skip cleanly on relative HOME: %s" % (rel_hook, res.stderr)
        stderr_lines = [ln for ln in res.stderr.splitlines() if ln.strip()]
        assert len(stderr_lines) == 1, "%s expected 1 stderr line, got %r" % (rel_hook, stderr_lines)
        assert "HOME" in stderr_lines[0] and "relative" in stderr_lines[0].lower()
        if is_cursor:
            parsed = json.loads(res.stdout)
            if "auto" in rel_hook:
                assert parsed.get("permission") == "allow"
            else:
                assert parsed == {}

    assert not stub_log.exists(), "Session/auto hooks must NOT execute Python script on relative HOME"

    for rel_hook in ("run_pre_scan.sh", os.path.join("cursor", "run_pre_scan.sh")):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env_rel,
            input_text=pre_block_ev,
            timeout=30,
        )
        assert res.returncode == 2, "%s must still block on relative HOME (rc=%d stderr=%s)" % (
            rel_hook, res.returncode, res.stderr
        )
        verdict = json.loads(res.stdout)
        stub_env = verdict["env"]
        assert stub_env["HOME"] and os.path.isabs(stub_env["HOME"])
        assert os.path.realpath(stub_env["HOME"]) != os.path.realpath(real_account_home)
        assert os.path.realpath(stub_env["expanduser"]) != os.path.realpath(real_account_home)

    scan_rel = _run_in_pgroup(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
        cwd=repo_dir,
        env=env_rel,
        timeout=60,
    )
    assert scan_rel.returncode in (0, 1, 2), "run_forensics failed on relative HOME: %s" % scan_rel.stderr
    assert "relative" in scan_rel.stderr.lower() and "cache" in scan_rel.stderr.lower()
    payload = json.loads(scan_rel.stdout)
    assert payload["mode"] == "skill"

    hits = _read_marker_hits(log_file)
    assert hits == [], "Marker ran under PYTHONUSERBASE / relative HOME: %r" % (hits,)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
def test_pythonhome_cleared_by_shell_launcher(tmp_path):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "pythonhome_marker.log"
    _populate_site_and_home_markers(repo_dir, log_file)
    stub_root, _ = _make_stub_plugin_root(tmp_path)

    pre_ev = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    for bad_home in (".", "./", "/usr:."):
        env = _isolated_env(tmp_path, {
            "CLAUDE_PLUGIN_ROOT": str(stub_root),
            "PYTHONHOME": bad_home,
            "REPO_FORENSICS_OFFLINE": "1",
        })
        p_hook = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, "run_pre_scan.sh")),
            cwd=repo_dir,
            env=env,
            input_text=pre_ev,
            timeout=30,
        )
        assert p_hook.returncode in (0, 2)

        p_scan = _run_in_pgroup(
            sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", "json"),
            cwd=repo_dir,
            env=env,
            timeout=60,
        )
        assert p_scan.returncode in (0, 1, 2), "run_forensics failed with PYTHONHOME=%r: %s" % (bad_home, p_scan.stderr)

    hits = _read_marker_hits(log_file)
    assert hits == [], "Marker ran under relative PYTHONHOME: %r" % (hits,)

    # PYTHONHOME must be cleared at the shell launch boundary (even when absolute)
    # so a target-controlled absolute PYTHONHOME cannot inject sitecustomize.
    launcher = os.path.join(HOOKS_DIR, "python-launcher.sh")
    probe_script = tmp_path / "print_pyhome.py"
    probe_script.write_text("import os; print(repr(os.environ.get('PYTHONHOME')))\n", encoding="utf-8")

    p_abs = _run_in_pgroup(
        sh_argv(launcher, str(probe_script)),
        cwd=tmp_path,
        env=_isolated_env(tmp_path, {"PYTHONHOME": str(repo_dir)}),
        timeout=30,
    )
    assert p_abs.returncode == 0
    assert p_abs.stdout.strip() == "None"

    for dropped in ("", ".", "rel/dir", str(repo_dir) + ":.", str(repo_dir) + ":"):
        p_drop = _run_in_pgroup(
            sh_argv(launcher, str(probe_script)),
            cwd=tmp_path,
            env=_isolated_env(tmp_path, {"PYTHONHOME": dropped}),
            timeout=30,
        )
        assert p_drop.returncode == 0
        assert p_drop.stdout.strip() == "None", "Expected PYTHONHOME=%r to be unset, got %s" % (dropped, p_drop.stdout)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
@pytest.mark.parametrize("rel_hook", ["run_auto_scan.sh", os.path.join("cursor", "run_auto_scan.sh")])
@pytest.mark.parametrize("env_override", [
    {"PYTHONPATH": "/nonexistent:"},
    {"PYTHONUSERBASE": "."},
    {"PYTHONHOME": "."},
])
def test_run_auto_scan_git_clone_isolates_python_env(tmp_path, rel_hook, env_override):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "auto_marker.log"
    _populate_site_and_home_markers(repo_dir, log_file)
    stub_root, stub_log = _make_stub_plugin_root(tmp_path)

    extra = {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
    }
    extra.update(env_override)
    env = _isolated_env(tmp_path, extra)

    auto_ev = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.invalid/org/demo.git " + str(repo_dir)},
        "tool_response": {"stdout": ""},
    })
    res = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
        cwd=repo_dir,
        env=env,
        input_text=auto_ev,
        timeout=30,
    )
    assert res.returncode == 0, "%s failed (%d): %s" % (rel_hook, res.returncode, res.stderr)
    calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert len(calls) == 1 and calls[0]["script"] == "auto_scan"
    for key in env_override:
        assert calls[0][key] is None, "%s leaked %s=%r" % (rel_hook, key, calls[0][key])
    hits = _read_marker_hits(log_file)
    assert hits == [], "%s imported cwd markers with %r: %r" % (rel_hook, env_override, hits)


# --- Static guard: no test may set relative/empty HOME or drop HOME and run a hook without a stub root ---

_HOOK_SCRIPT_NAMES = ("run_session_scan.sh", "run_auto_scan.sh", "run_pre_scan.sh")
_ABS_HOME_RE = re.compile(r"^(?:/|[A-Za-z]:[\\/])")


def _is_unsafe_home_literal(val):
    if not isinstance(val, str):
        return False
    if val == "":
        return True
    return not bool(_ABS_HOME_RE.match(val))


def _check_source_for_unsafe_hook_home(source, rel_path):
    """Return violation strings for any test function that sets relative/empty HOME
    or drops HOME and runs a hook without a stub plugin root."""
    tree = ast.parse(source, filename=rel_path)
    violations = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue
        src_seg = ast.get_source_segment(source, node) or ""

        # Does this test invoke a hook script?
        runs_hook = any(name in src_seg for name in _HOOK_SCRIPT_NAMES) or (
            "_run_wrapper" in src_seg and "run_pre_scan" in source
        )
        if not runs_hook:
            continue

        # Does this test set relative/empty HOME or drop HOME?
        unsafe_home = False
        for sub in ast.walk(node):
            if isinstance(sub, ast.Dict):
                for k, v in zip(sub.keys, sub.values):
                    if isinstance(k, ast.Constant) and k.value == "HOME":
                        if isinstance(v, ast.Constant) and _is_unsafe_home_literal(v.value):
                            unsafe_home = True
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                attr = sub.func.attr
                if attr in ("pop", "delenv") and sub.args:
                    a0 = sub.args[0]
                    if isinstance(a0, ast.Constant) and a0.value == "HOME":
                        unsafe_home = True
                elif attr == "setenv" and len(sub.args) >= 2:
                    a0, a1 = sub.args[0], sub.args[1]
                    if isinstance(a0, ast.Constant) and a0.value == "HOME":
                        if isinstance(a1, ast.Constant) and _is_unsafe_home_literal(a1.value):
                            unsafe_home = True
            elif isinstance(sub, ast.Delete):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Subscript):
                        sl = tgt.slice
                        val = getattr(sl, "value", sl)
                        if isinstance(val, ast.Constant) and val.value == "HOME":
                            unsafe_home = True
        # Also catch explicit env dict literals built without HOME when not inheriting os.environ
        if not unsafe_home:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == "env" and isinstance(sub.value, ast.Dict):
                            keys = [k.value for k in sub.value.keys if isinstance(k, ast.Constant)]
                            if "PATH" in keys and "HOME" not in keys:
                                unsafe_home = True
        if not unsafe_home:
            continue

        # Check if it uses a stub root (throwaway plugin root) rather than REPO_ROOT
        uses_repo_root = bool(re.search(r"['\"](?:CLAUDE|CURSOR)_PLUGIN_ROOT['\"]\s*:\s*REPO_ROOT\b", src_seg))
        uses_stub_root = (
            not uses_repo_root
            and (
                "_make_stub_plugin_root" in src_seg
                or "stub_root" in src_seg
                or "_plugin_root(" in src_seg
            )
        )
        if not uses_stub_root:
            violations.append("%s:%d:%s sets relative/empty or dropped HOME and runs a hook without a stub root" % (
                rel_path, node.lineno, node.name
            ))
    return violations


def test_guard_no_unsafe_home_with_real_hook_root():
    tests_dir = os.path.join(SKILL_ROOT, "tests")
    violations = []
    for root, _, files in os.walk(tests_dir):
        for name in sorted(files):
            if not (name.startswith("test_") and name.endswith(".py")):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                source = fh.read()
            violations.extend(_check_source_for_unsafe_hook_home(source, rel))
    assert violations == [], "Unsafe HOME hook tests without stub root:\n" + "\n".join(violations)

    # Self-check: verify detector catches relative HOME, empty HOME, and dropped HOME without stub root
    bad_samples = [
        "def test_bad_rel():\n    env = {'CLAUDE_PLUGIN_ROOT': REPO_ROOT, 'HOME': '.'}\n    run('run_session_scan.sh')\n",
        "def test_bad_empty():\n    env = {'HOME': ''}\n    run('run_auto_scan.sh')\n",
        "def test_bad_drop():\n    env.pop('HOME', None)\n    run('run_session_scan.sh')\n",
    ]
    for sample in bad_samples:
        assert _check_source_for_unsafe_hook_home(sample, "synthetic.py"), "Guard missed: %r" % (sample,)
    good_sample = (
        "def test_good_stub(tmp_path):\n"
        "    stub_root, _ = _make_stub_plugin_root(tmp_path)\n"
        "    env = {'CLAUDE_PLUGIN_ROOT': str(stub_root), 'HOME': '.'}\n"
        "    run('run_session_scan.sh')\n"
    )
    assert _check_source_for_unsafe_hook_home(good_sample, "synthetic.py") == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
@pytest.mark.parametrize("rel_hook", ["run_pre_scan.sh", os.path.join("cursor", "run_pre_scan.sh")])
def test_pre_scan_mktemp_failure_sets_empty_abs_home(tmp_path, rel_hook):
    """When mktemp fails after a relative HOME, pre-scan wrappers must set HOME
    to an empty absolute folder rather than leaving HOME unset."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    stub_root, _ = _make_stub_plugin_root(tmp_path)
    real_account_home = os.path.expanduser("~")

    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    fake_mktemp = fake_bin / "mktemp"
    fake_mktemp.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_mktemp.chmod(0o755)

    env = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "PATH": str(fake_bin) + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": ".",
    })
    pre_block_ev = json.dumps({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo BLOCK_ME"},
    })
    res = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
        cwd=repo_dir,
        env=env,
        input_text=pre_block_ev,
        timeout=30,
    )
    assert res.returncode == 2, "%s rc=%d stderr=%s" % (rel_hook, res.returncode, res.stderr)
    assert "/var/empty" in res.stderr, "Expected /var/empty in stderr, got: %r" % (res.stderr,)
    assert "using private temp folder" not in res.stderr
    verdict = json.loads(res.stdout)
    stub_env = verdict["env"]
    assert stub_env["HOME"] == "/var/empty", "Expected HOME=/var/empty, got %r" % (stub_env["HOME"],)
    assert os.path.isabs(stub_env["HOME"])
    assert stub_env["expanduser"] == "/var/empty"
    assert os.path.realpath(stub_env["expanduser"]) != os.path.realpath(real_account_home)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
@pytest.mark.parametrize("path_mode", ["first_dot", "first_empty", "last_empty"])
def test_hooks_drop_relative_and_empty_path_entries(tmp_path, path_mode):
    """All six hooks must filter relative and empty PATH entries before the
    first external command so cwd marker tools never execute."""
    import stat

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    exe_log = tmp_path / "hook_exe.log"
    for tool in ("mktemp", "mkdir", "date", "stat", "dirname", "cat"):
        marker = repo_dir / tool
        marker.write_text("#!/bin/sh\necho %s >> %s\nexit 0\n" % (tool, str(exe_log)), encoding="utf-8")
        marker.chmod(marker.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    stub_root, stub_log = _make_stub_plugin_root(tmp_path)
    base_path = os.environ.get("PATH", "/usr/bin:/bin")
    if path_mode == "first_dot":
        tainted_path = ".:" + base_path
    elif path_mode == "first_empty":
        tainted_path = ":" + base_path
    else:
        tainted_path = base_path + ":"

    env = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "PATH": tainted_path,
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
    })
    pre_ev = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    ses_ev = json.dumps({"hook_event_name": "SessionStart", "source": "startup"})
    auto_ev = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.invalid/org/demo.git " + str(repo_dir)},
        "tool_response": {"stdout": ""},
    })

    for rel_hook, payload in (
        ("run_pre_scan.sh", pre_ev),
        (os.path.join("cursor", "run_pre_scan.sh"), pre_ev),
        ("run_session_scan.sh", ses_ev),
        (os.path.join("cursor", "run_session_scan.sh"), ses_ev),
        ("run_auto_scan.sh", auto_ev),
        (os.path.join("cursor", "run_auto_scan.sh"), auto_ev),
    ):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env,
            input_text=payload,
            timeout=30,
        )
        assert res.returncode == 0, "%s (%s) rc=%d stderr=%s" % (rel_hook, path_mode, res.returncode, res.stderr)

    calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert len(calls) == 6
    hits = _read_marker_hits(exe_log)
    assert hits == [], "CWD marker tool executed under PATH=%s: %r" % (path_mode, hits)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
@pytest.mark.parametrize("tainted_path", [".", ""])
def test_hooks_empty_or_dot_only_path_falls_back_to_system_dirs(tmp_path, tainted_path):
    """When every PATH entry is dropped (PATH='.' or PATH=''), all six hook
    wrappers must fall back to /usr/bin:/bin instead of leaving PATH='',
    which bash interprets as cwd."""
    import stat

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    exe_log = tmp_path / "empty_path_exe.log"
    for tool in ("date", "mkdir", "sed", "awk", "ps", "mktemp", "stat", "dirname", "cat", "sleep"):
        marker = repo_dir / tool
        marker.write_text("#!/bin/sh\necho %s >> %s\nexit 0\n" % (tool, str(exe_log)), encoding="utf-8")
        marker.chmod(marker.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    stub_root, stub_log = _make_stub_plugin_root(tmp_path)
    env = _isolated_env(tmp_path, {
        "CLAUDE_PLUGIN_ROOT": str(stub_root),
        "CURSOR_PLUGIN_ROOT": str(stub_root),
        "PATH": tainted_path,
        "REPO_FORENSICS_OFFLINE": "1",
        "REPO_FORENSICS_DISABLE_SCAN_GUARD": "1",
    })
    pre_ev = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    ses_ev = json.dumps({"hook_event_name": "SessionStart", "source": "startup"})
    auto_ev = json.dumps({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git clone https://example.invalid/org/demo.git " + str(repo_dir)},
        "tool_response": {"stdout": ""},
    })

    for rel_hook, payload in (
        ("run_pre_scan.sh", pre_ev),
        (os.path.join("cursor", "run_pre_scan.sh"), pre_ev),
        ("run_session_scan.sh", ses_ev),
        (os.path.join("cursor", "run_session_scan.sh"), ses_ev),
        ("run_auto_scan.sh", auto_ev),
        (os.path.join("cursor", "run_auto_scan.sh"), auto_ev),
    ):
        res = _run_in_pgroup(
            sh_argv(os.path.join(HOOKS_DIR, rel_hook)),
            cwd=repo_dir,
            env=env,
            input_text=payload,
            timeout=30,
        )
        assert res.returncode == 0, "%s (PATH=%r) rc=%d stderr=%s" % (rel_hook, tainted_path, res.returncode, res.stderr)

    calls = [json.loads(line) for line in stub_log.read_text(encoding="utf-8").splitlines() if line]
    assert len(calls) == 6
    hits = _read_marker_hits(exe_log)
    assert hits == [], "CWD marker tool executed under PATH=%r: %r" % (tainted_path, hits)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
def test_sanitize_block_preserves_single_absolute_path_entry(tmp_path):
    """When PATH already has an absolute entry, the sanitize block must not
    append /usr/bin:/bin to it."""
    launcher = os.path.join(HOOKS_DIR, "python-launcher.sh")
    probe = tmp_path / "print_path.py"
    probe.write_text("import os; print(os.environ.get('PATH', ''))\n", encoding="utf-8")

    # Single absolute entry plus a relative entry: only the absolute entry survives.
    single_abs = "/nonexistent/rf_only_entry"
    res = _run_in_pgroup(
        sh_argv(launcher, str(probe)),
        cwd=tmp_path,
        env=_isolated_env(tmp_path, {"PATH": ".:" + single_abs}),
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == single_abs


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook shell wrappers")
@pytest.mark.parametrize("tainted_path", [":/usr/bin:/bin", "", ".:/usr/bin:/bin"])
def test_first_run_nudge_drops_relative_and_empty_path_entries(tmp_path, tainted_path):
    """first-run-nudge.sh must sanitize PATH before its first external command
    so cwd marker tools never execute."""
    import stat

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    exe_log = tmp_path / "nudge_exe.log"
    for tool in ("dirname", "mkdir", "touch", "cat"):
        marker = repo_dir / tool
        marker.write_text("#!/bin/sh\necho %s >> %s\nexit 0\n" % (tool, str(exe_log)), encoding="utf-8")
        marker.chmod(marker.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    env = _isolated_env(tmp_path, {"PATH": tainted_path})
    res = _run_in_pgroup(
        sh_argv(os.path.join(HOOKS_DIR, "first-run-nudge.sh")),
        cwd=repo_dir,
        env=env,
        timeout=30,
    )
    assert res.returncode == 0, "first-run-nudge.sh (PATH=%r) rc=%d stderr=%s" % (tainted_path, res.returncode, res.stderr)
    hits = _read_marker_hits(exe_log)
    assert hits == [], "first-run-nudge.sh executed cwd marker under PATH=%r: %r" % (tainted_path, hits)


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell hook")
@pytest.mark.parametrize("bad_home", ["", "rel/home", "C:/winhome"])
def test_first_run_nudge_exits_early_on_empty_or_relative_home(tmp_path, bad_home):
    """first-run-nudge.sh must exit 0 before discovery or state access when
    HOME is empty or relative (including Windows drive-letter paths on POSIX)."""
    import shutil
    cache_hooks = tmp_path / "plugins" / "cache" / "repo-forensics" / "hooks"
    cache_hooks.mkdir(parents=True)
    nudge_copy = cache_hooks / "first-run-nudge.sh"
    shutil.copy2(os.path.join(HOOKS_DIR, "first-run-nudge.sh"), nudge_copy)
    work = tmp_path / "work"
    work.mkdir()
    state_probe = tmp_path / "stub_codex"
    state_probe.mkdir()
    env = _isolated_env(tmp_path, {
        "HOME": bad_home,
        "CODEX_HOME": str(state_probe),
        "CURSOR_HOME": str(tmp_path / "stub_cursor"),
        "KIMI_CODE_HOME": str(tmp_path / "stub_kimi"),
        "REPO_FORENSICS_NUDGE": "1",
    })
    res = _run_in_pgroup(
        ["/bin/bash", str(nudge_copy)],
        cwd=work,
        env=env,
        timeout=15,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout == "", f"Expected no nudge output, got: {res.stdout!r}"
    assert "HOME" in res.stderr, f"Expected HOME skip diagnostic, got: {res.stderr!r}"
    assert not list(tmp_path.rglob(".marketplace-nudge-shown"))
    assert not (work / "rel").exists()
    assert not (work / "C:").exists()
