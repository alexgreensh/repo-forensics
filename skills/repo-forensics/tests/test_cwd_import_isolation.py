"""Verify that scanning from inside a repo never imports CWD modules.

Regression tests for Python import-path isolation when run_forensics.sh is
invoked with cwd set to the scanned directory (both under a PTY and without,
in text and json formats), plus a static guard ensuring shipped scripts never
run an unisolated `python -c` or `python -m`.
"""

import ast
import json
import os
import re
import select
import signal
import subprocess
import time

import pytest

from shell_compat import sh_argv

SKILL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(SKILL_ROOT))
RUN_FORENSICS = os.path.join(SKILL_ROOT, "scripts", "run_forensics.sh")

MARKER_MODULES = (
    "json",
    "re",
    "os",
    "sys",
    "io",
    "subprocess",
    "signal",
    "select",
    "tempfile",
)

MARKER_BODY = (
    "import os, sys\n"
    "with open({log!r}, 'a') as _fh:\n"
    "    _fh.write(__name__ + ' via ' + os.path.basename(sys.argv[0] or '?') + '\\n')\n"
    "raise ImportError('marker')\n"
)


def _populate_marker_repo(repo_dir, log_file):
    repo_dir.mkdir(parents=True, exist_ok=True)
    body = MARKER_BODY.format(log=str(log_file))
    for mod in MARKER_MODULES:
        (repo_dir / (mod + ".py")).write_text(body, encoding="utf-8")


def _read_marker_hits(log_file):
    if not log_file.exists():
        return []
    return [line for line in log_file.read_text(encoding="utf-8").splitlines() if line]


def _run_under_pty(argv, cwd, timeout=60.0):
    import pty

    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            os.execvp(argv[0], argv)
        except BaseException:
            os._exit(127)

    chunks = []
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                raise TimeoutError("PTY run exceeded %.1fs" % timeout)
            ready, _, _ = select.select([fd], [], [], min(remaining, 0.5))
            if not ready:
                continue
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        _, status = os.waitpid(pid, 0)

    exit_code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else (status >> 8)
    return exit_code, b"".join(chunks).decode("utf-8", errors="replace")


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cwd_markers_never_imported_without_pty(tmp_path, fmt):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "marker.log"
    _populate_marker_repo(repo_dir, log_file)

    result = subprocess.run(
        sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", fmt),
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    hits = _read_marker_hits(log_file)
    assert hits == [], "Scanned-folder modules imported without PTY (%s): %r" % (fmt, hits)
    assert result.returncode in (0, 1, 2), "Unexpected exit %d: %s" % (result.returncode, result.stderr)
    if fmt == "json":
        payload = json.loads(result.stdout)
        assert payload["mode"] == "skill"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="PTY test requires POSIX fork")
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cwd_markers_never_imported_under_pty(tmp_path, fmt):
    repo_dir = tmp_path / "repo"
    log_file = tmp_path / "marker.log"
    _populate_marker_repo(repo_dir, log_file)

    argv = sh_argv(RUN_FORENSICS, str(repo_dir), "--skill-scan", "--offline", "--format", fmt)
    exit_code, output = _run_under_pty(argv, cwd=str(repo_dir), timeout=60.0)

    hits = _read_marker_hits(log_file)
    assert hits == [], "Scanned-folder modules imported under PTY (%s): %r" % (fmt, hits)
    assert exit_code in (0, 1, 2), "Unexpected PTY exit %d" % exit_code
    if fmt == "text":
        assert "[OK]" in output, "Expected progress line to execute under PTY"


# --- Static guard: no unisolated `python -c` or `python -m` in shipped scripts ---

_SHIPPED_DIRS = (
    os.path.join(REPO_ROOT, "skills", "repo-forensics", "scripts"),
    os.path.join(REPO_ROOT, "skills", "forensify", "scripts"),
    os.path.join(REPO_ROOT, "skills", "forensify", "orchestrator"),
    os.path.join(REPO_ROOT, "hooks"),
)

_SH_PY_EXEC_RE = re.compile(
    r'(?:^|[;&|(\s`$])'
    r'(?:"\$\{PYTHON\[@\]\}"|"\$PYTHON"|python3?(?:\.\d+)?|py\s+-3|"\$1"|"\$py3?"|"\$pyl"\s+-3|"\$direct"|"\$codexpy")'
    r'((?:\s+-[A-Za-z0-9]+)*)'
    r'\s+(-[A-Za-z]*[cm])\b'
)


def _iter_shipped_files(ext):
    for base in _SHIPPED_DIRS:
        if not os.path.isdir(base):
            continue
        for root, _, files in os.walk(base):
            for name in sorted(files):
                if name.endswith(ext):
                    yield os.path.join(root, name)


def _sh_has_isolated_flag(pre_flags, flag_token):
    for tok in pre_flags.split():
        if tok.startswith("-") and not tok.startswith("--") and "I" in tok[1:]:
            return True
    return "I" in flag_token[1:]


def _find_unisolated_shell_python_calls():
    violations = []
    for path in _iter_shipped_files(".sh"):
        rel = os.path.relpath(path, REPO_ROOT)
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, raw in enumerate(fh, 1):
                stripped = raw.lstrip()
                if stripped.startswith("#"):
                    continue
                for match in _SH_PY_EXEC_RE.finditer(raw):
                    pre_flags, flag_token = match.group(1), match.group(2)
                    if not _sh_has_isolated_flag(pre_flags, flag_token):
                        violations.append("%s:%d: %s" % (rel, lineno, stripped.strip()))
    return violations


def _is_python_exec_expr(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        base = os.path.basename(node.value)
        return base in ("python", "python3", "py") or base.startswith("python3.")
    if isinstance(node, ast.Attribute) and node.attr == "executable":
        return True
    if isinstance(node, ast.Name) and node.id in ("shell", "python", "py", "interpreter"):
        return True
    return False


def _find_unisolated_py_subprocess_calls():
    violations = []
    for path in _iter_shipped_files(".py"):
        rel = os.path.relpath(path, REPO_ROOT)
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            source = fh.read()
        tree = ast.parse(source, filename=rel)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.List, ast.Tuple)) or len(node.elts) < 2:
                continue
            if not _is_python_exec_expr(node.elts[0]):
                continue
            saw_isolated = False
            for elt in node.elts[1:]:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    val = elt.value
                    if val.startswith("-") and not val.startswith("--") and "I" in val[1:]:
                        saw_isolated = True
                    if val in ("-c", "-m") or (
                        val.startswith("-") and not val.startswith("--") and ("c" in val[1:] or "m" in val[1:])
                    ):
                        if not saw_isolated:
                            violations.append("%s:%d: unisolated %s" % (rel, node.lineno, val))
                        break
    return violations


def test_no_unisolated_python_c_or_m_in_shipped_scripts():
    violations = _find_unisolated_shell_python_calls() + _find_unisolated_py_subprocess_calls()
    assert violations == [], "Unisolated python -c/-m in shipped scripts:\n" + "\n".join(violations)
