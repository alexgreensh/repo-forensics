"""Shared helpers for cwd, PATH, Python env, and hook isolation tests."""

import os
import select
import shutil
import signal
import subprocess
import sys
import time

SKILL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(SKILL_ROOT))
SCRIPTS_DIR = os.path.join(SKILL_ROOT, "scripts")
RUN_FORENSICS = os.path.join(SCRIPTS_DIR, "run_forensics.sh")
HOOKS_DIR = os.path.join(REPO_ROOT, "hooks")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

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
    "sitecustomize",
    "usercustomize",
)

MARKER_BODY = (
    "import os, sys\n"
    "with open({log!r}, 'a') as _fh:\n"
    "    _fh.write(__name__ + ' via ' + os.path.basename(sys.argv[0] or '?') + '\\n')\n"
    "{raise_stmt}"
)


def _populate_marker_repo(repo_dir, log_file):
    repo_dir.mkdir(parents=True, exist_ok=True)
    for mod in MARKER_MODULES:
        raise_stmt = "" if mod in ("sitecustomize", "usercustomize") else "raise ImportError('marker')\n"
        body = MARKER_BODY.format(log=str(log_file), raise_stmt=raise_stmt)
        (repo_dir / (mod + ".py")).write_text(body, encoding="utf-8")


def _populate_site_and_home_markers(repo_dir, log_file):
    _populate_marker_repo(repo_dir, log_file)
    body = MARKER_BODY.format(log=str(log_file), raise_stmt="")
    for minor in range(8, 16):
        v = "python3.%d" % minor
        for rel_dir, fname in (
            (os.path.join("lib", v, "site-packages"), "usercustomize.py"),
            (os.path.join("lib", v, "site-packages"), "sitecustomize.py"),
            (os.path.join("lib", v, "encodings"), "__init__.py"),
            (os.path.join(".local", "lib", v, "site-packages"), "usercustomize.py"),
            (os.path.join("Library", "Python", "3.%d" % minor, "lib", "python", "site-packages"), "usercustomize.py"),
        ):
            d = repo_dir / rel_dir
            d.mkdir(parents=True, exist_ok=True)
            (d / fname).write_text(body, encoding="utf-8")
    d_py = repo_dir / "lib" / "python" / "site-packages"
    d_py.mkdir(parents=True, exist_ok=True)
    (d_py / "usercustomize.py").write_text(body, encoding="utf-8")


def _read_marker_hits(log_file):
    if not log_file.exists():
        return []
    return [line for line in log_file.read_text(encoding="utf-8").splitlines() if line]


def _isolated_env(tmp_path, extra=None):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONSTARTUP", None)
    lane_home = tmp_path / "home"
    lane_cache = tmp_path / "cache"
    lane_cfg = tmp_path / "config"
    lane_tmp = tmp_path / "tmp"
    for d in (lane_home, lane_cache, lane_cfg, lane_tmp):
        d.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(lane_home)
    env["XDG_CACHE_HOME"] = str(lane_cache)
    env["XDG_CONFIG_HOME"] = str(lane_cfg)
    env["TMPDIR"] = str(lane_tmp)
    if extra:
        env.update(extra)
    return env


def _kill_pgroup(pgid, proc):
    killpg = getattr(os, "killpg", None)
    if pgid and killpg is not None:
        for sig_name in ("SIGTERM", "SIGKILL"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                killpg(pgid, sig)
            except OSError:
                pass
            if proc is not None and sig_name == "SIGTERM":
                try:
                    proc.wait(timeout=1.0)
                    return
                except (subprocess.TimeoutExpired, OSError):
                    pass
    if proc is not None:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _run_in_pgroup(argv, cwd, env, input_text=None, timeout=30.0):
    """Run a subprocess in its own process group and kill the group on timeout and teardown."""
    kwargs = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    pgid = None
    if os.name != "nt":
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = None
    try:
        stdout, stderr = proc.communicate(input=input_text, timeout=timeout)
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        _kill_pgroup(pgid, proc)
        raise
    finally:
        _kill_pgroup(pgid, proc)


def _make_stub_plugin_root(tmp_path):
    """Create a throwaway plugin root with stub session/auto/pre scripts and real launcher."""
    stub_root = tmp_path / "stub_plugin"
    stub_hooks = stub_root / "hooks"
    stub_scripts = stub_root / "skills" / "repo-forensics" / "scripts"
    stub_hooks.mkdir(parents=True, exist_ok=True)
    stub_scripts.mkdir(parents=True, exist_ok=True)

    launcher_dst = stub_hooks / "python-launcher.sh"
    shutil.copy2(os.path.join(HOOKS_DIR, "python-launcher.sh"), str(launcher_dst))
    launcher_dst.chmod(0o755)

    stub_log = tmp_path / "stub_calls.log"
    common_stub = (
        "import json, os, sys\n"
        "data = {{\n"
        "    'script': {name!r},\n"
        "    'HOME': os.environ.get('HOME'),\n"
        "    'XDG_CACHE_HOME': os.environ.get('XDG_CACHE_HOME'),\n"
        "    'PYTHONPATH': os.environ.get('PYTHONPATH'),\n"
        "    'PYTHONUSERBASE': os.environ.get('PYTHONUSERBASE'),\n"
        "    'PYTHONHOME': os.environ.get('PYTHONHOME'),\n"
        "    'expanduser': os.path.expanduser('~'),\n"
        "}}\n"
        "with open({log!r}, 'a', encoding='utf-8') as _fh:\n"
        "    _fh.write(json.dumps(data) + '\\n')\n"
        "{tail}\n"
    )
    (stub_scripts / "session_scan.py").write_text(
        common_stub.format(name="session_scan", log=str(stub_log), tail="print(json.dumps(data))"),
        encoding="utf-8",
    )
    (stub_scripts / "auto_scan.py").write_text(
        common_stub.format(name="auto_scan", log=str(stub_log), tail="print(json.dumps(data))"),
        encoding="utf-8",
    )
    pre_tail = (
        "raw = sys.stdin.read()\n"
        "if 'BLOCK_ME' in raw:\n"
        "    print(json.dumps({'decision': 'block', 'permission': 'deny', 'reason': 'stub-block', 'env': data}))\n"
        "    sys.exit(2)\n"
        "print(json.dumps({'decision': 'approve', 'permission': 'allow', 'env': data}))\n"
        "sys.exit(0)\n"
    )
    (stub_scripts / "pre_scan.py").write_text(
        common_stub.format(name="pre_scan", log=str(stub_log), tail=pre_tail),
        encoding="utf-8",
    )
    return stub_root, stub_log


def _run_under_pty(argv, cwd, env=None, timeout=60.0):
    import pty

    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            if env is not None:
                os.execvpe(argv[0], argv, env)
            else:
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
