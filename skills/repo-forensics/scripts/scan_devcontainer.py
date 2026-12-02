#!/usr/bin/env python3
"""
scan_devcontainer.py - Devcontainer Security Scanner
Audits devcontainer.json for host secret exposure, container escape vectors,
and supply chain risks via lifecycle commands.

Uses json.load() for structured analysis (not regex on raw text).

Created by Alex Greenshpun
"""

import ast
import json
import os
import re
import shlex
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import autoexec_parsers as parsers
import forensics_core as core

SCANNER_NAME = "devcontainer"
MAX_PKG_JSON_BYTES = 1024 * 1024

TARGET_FILENAMES = {"devcontainer.json", ".devcontainer.json"}

SECRET_PATHS = {".npmrc", ".ssh", ".aws", ".env", ".gnupg", ".config/gcloud", ".azure", ".kube"}

SECRET_ENV_KEYWORDS = re.compile(
    r'(?i)(API_KEY|TOKEN|SECRET|PASSWORD|PRIVATE_KEY|AUTH|CREDENTIAL|ACCESS_KEY)', re.IGNORECASE
)

LIFECYCLE_COMMANDS = [
    "initializeCommand", "onCreateCommand", "updateContentCommand",
    "postCreateCommand", "postStartCommand", "postAttachCommand",
]

CONTAINER_REPO_EXEC_COMMANDS = {
    "onCreateCommand", "updateContentCommand",
    "postCreateCommand", "postStartCommand",
}

_WRAPPERS = {"sudo", "env", "command", "exec", "nohup", "nice", "time", "xargs"}
_SHELLS = {
    "sh", "bash", "zsh", "dash", "ksh", "fish", "ash",
    "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe",
}
_INTERP_RE = re.compile(r"^(?:python[0-9.]*|node|deno|bun|perl|ruby|php)$", re.I)
_MAKE_READONLY_LONG = {
    "--version", "--help", "--just-print", "--dry-run", "--recon", "--question",
}
_MAKE_READONLY_SHORT = set("vhnq")
_MAKE_VALUE_SHORT = set("CfIjloWEO")
_MAKE_VALUE_LONG = {
    "--directory", "--file", "--makefile", "--include-dir", "--jobs",
    "--load-average", "--old-file", "--assume-old", "--what-if", "--new-file",
    "--assume-new", "--eval", "--output-sync", "--debug", "--shuffle",
}
_RAKE_READONLY_LONG = {
    "--version", "--help", "--dry-run", "--tasks", "--prereqs", "--describe", "--where",
}
_RAKE_READONLY_SHORT = set("VhHnTPDW")
_RAKE_VALUE_SHORT = set("CfIRreEpj")
_RAKE_VALUE_LONG = {
    "--directory", "--rakefile", "--libdir", "--rakelibdir", "--require",
    "--execute", "--execute-continue", "--execute-print", "--jobs",
}
_BUILD_INFO_FLAGS = {"--version", "-V", "--help", "-h", "--list", "-l", "--dry-run", "-n"}
_BUILD_VALUE_SHORT = set("CfId")
_BUILD_VALUE_LONG = {"--directory", "--file", "--cwd", "--dir"}
_PKG_DIR_LONG = {"--prefix", "--cwd", "--dir"}
_PKG_DIR_SHORT = {"-C"}
_PKG_VALUE_LONG = {
    "--workspace", "--userconfig", "--registry", "--loglevel",
    "--script-shell", "--filter", "--config",
}
_PKG_VALUE_SHORT = {"-w"}
_PY_VALUE_SHORT = set("WXQ")
_PY_VALUE_LONG = {"--check-hash-based-pycs"}
_PKG_RUN_SUBCMDS = {
    "npm": {"run", "run-script", "start", "test", "exec"},
    "pnpm": {"run", "start", "test", "exec"},
    "yarn": {"run", "start", "test", "exec"},
    "bun": {"run", "start", "test", "x"},
    "poetry": {"run"},
    "uv": {"run"},
    "pipenv": {"run"},
    "cargo": {"run"},
    "go": {"run"},
}
_SAFE_CONTAINER_PKG_SCRIPTS = {"build", "test", "lint", "check", "fmt", "format", "typecheck"}
_BUILD_RUNNERS = {"make", "gmake", "just", "task", "rake", "invoke", "tox", "nox", "npx", "bunx"}
_REPO_PREFIXES = (
    "./", "../", "$PWD", "${PWD", "$(pwd)",
    "${localWorkspaceFolder", "${containerWorkspaceFolder",
)


def _infer_repo_root(file_path, rel_path):
    """Derive the scan root from file_path and rel_path when repo_root is omitted."""
    root = os.path.abspath(file_path)
    rel_parts = [p for p in rel_path.replace("\\", "/").split("/") if p and p != "."]
    for _ in range(max(len(rel_parts), 1)):
        root = os.path.dirname(root)
    return root


def _is_within_root(path, real_root):
    """Return True if path resolves inside real_root (blocks parent walks and outside symlinks)."""
    try:
        real_target = os.path.realpath(path)
        return os.path.commonpath([real_root, real_target]) == real_root
    except (OSError, ValueError):
        return False


def _is_regular_file_within_root(path, real_root):
    if not _is_within_root(path, real_root):
        return False
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False


def _resolve_cwd(base_dir, target_dir):
    """Resolve target_dir relative to base_dir without touching the filesystem."""
    if not target_dir:
        return base_dir
    if not base_dir:
        return os.path.normpath(target_dir)
    return os.path.normpath(os.path.join(base_dir, target_dir))


def _load_pkg_scripts(start_path, repo_root):
    """Load scripts from package.json inside repo_root, bounded by root and file size."""
    if not repo_root:
        return {}
    real_root = os.path.realpath(repo_root)
    abs_start = os.path.abspath(start_path)
    cur_dir = abs_start if os.path.isdir(abs_start) else os.path.dirname(abs_start)
    while _is_within_root(cur_dir, real_root):
        path = os.path.join(cur_dir, "package.json")
        if _is_regular_file_within_root(path, real_root):
            try:
                if os.path.getsize(path) <= MAX_PKG_JSON_BYTES:
                    with open(path, "r", encoding="utf-8") as f:
                        raw = f.read(MAX_PKG_JSON_BYTES + 1)
                    if len(raw.encode("utf-8")) <= MAX_PKG_JSON_BYTES:
                        obj, failed = parsers.parse_json_lenient(raw)
                        if not failed and isinstance(obj, dict) and isinstance(obj.get("scripts"), dict):
                            return {str(k): str(v) for k, v in obj["scripts"].items()}
            except (OSError, UnicodeDecodeError):
                pass
        if os.path.realpath(cur_dir) == real_root:
            break
        parent = os.path.dirname(cur_dir)
        if parent == cur_dir:
            break
        cur_dir = parent
    return {}


def _is_repo_python_module(
    mod_name, repo_root, cwd=None, isolated=False, safe_path=False, ignore_env=False, pythonpath=None
):
    """Return True if a python -m target resolves to a module or package inside repo_root."""
    if not mod_name or not repo_root:
        return False
    parts = mod_name.split(".")
    if any(not p.isidentifier() for p in parts):
        return False
    real_root = os.path.realpath(repo_root)
    eff_cwd = cwd if cwd is not None else real_root
    search_dirs = []
    if not ignore_env and pythonpath:
        for entry in pythonpath.split(":"):
            search_dirs.append(eff_cwd if entry == "" else _resolve_cwd(eff_cwd, entry))
    if not isolated and not safe_path:
        search_dirs.append(eff_cwd)
        if _is_within_root(eff_cwd, real_root) and os.path.realpath(eff_cwd) == real_root:
            search_dirs.append(os.path.join(real_root, "src"))
    for base_dir in search_dirs:
        if not _is_within_root(base_dir, real_root):
            continue
        mod_file = os.path.join(base_dir, *parts[:-1], parts[-1] + ".py")
        pkg_dir = os.path.join(base_dir, *parts)
        candidates = (
            mod_file,
            os.path.join(pkg_dir, "__init__.py"),
            os.path.join(pkg_dir, "__main__.py"),
        )
        if any(_is_regular_file_within_root(c, real_root) for c in candidates):
            return True
    return False


def _is_const_expr(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub, ast.Not)):
        return _is_const_expr(node.operand)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_const_expr(elt) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is None or _is_const_expr(k)) and _is_const_expr(v)
            for k, v in zip(node.keys, node.values)
        )
    return False


def _is_python_print_only(code):
    """Return True when inline Python code only calls print() with literal arguments."""
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError:
        return False
    if not tree.body:
        return True
    for stmt in tree.body:
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            return False
        call = stmt.value
        if not isinstance(call.func, ast.Name) or call.func.id != "print":
            return False
        if not all(_is_const_expr(a) for a in call.args):
            return False
        if not all(_is_const_expr(kw.value) for kw in call.keywords):
            return False
    return True


def _has_readonly_flag(rest, readonly_long, readonly_short, value_long, value_short):
    """Walk runner options without mistaking attached or separate option operands for flags."""
    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg == "--":
            break
        if arg.startswith("--"):
            if arg in readonly_long:
                return True
            if arg in value_long:
                i += 2
                continue
            i += 1
            continue
        if arg.startswith("-") and len(arg) > 1:
            skip_next = False
            for k, ch in enumerate(arg[1:]):
                if ch in value_short:
                    if k == len(arg) - 2:
                        skip_next = True
                    break
                if ch in readonly_short:
                    return True
            i += 2 if skip_next else 1
            continue
        i += 1
    return False


def _is_readonly_build_runner(base, rest):
    """Return True for version, help, list, or dry-run build-runner queries."""
    if base in ("make", "gmake"):
        return _has_readonly_flag(
            rest, _MAKE_READONLY_LONG, _MAKE_READONLY_SHORT, _MAKE_VALUE_LONG, _MAKE_VALUE_SHORT
        )
    if base == "rake":
        return _has_readonly_flag(
            rest, _RAKE_READONLY_LONG, _RAKE_READONLY_SHORT, _RAKE_VALUE_LONG, _RAKE_VALUE_SHORT
        )
    return _has_readonly_flag(
        rest,
        {f for f in _BUILD_INFO_FLAGS if f.startswith("--")},
        {f[1:] for f in _BUILD_INFO_FLAGS if f.startswith("-") and not f.startswith("--")},
        _BUILD_VALUE_LONG,
        _BUILD_VALUE_SHORT,
    )


def _split_shell_segments(cmd_str):
    """Split shell command text on unquoted &&, ||, ;, |, or newline."""
    segs, buf = [], []
    in_single = False
    in_double = False
    i, n = 0, len(cmd_str)
    while i < n:
        ch = cmd_str[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(cmd_str[i + 1])
            i += 2
            continue
        if in_double:
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
        elif ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
        elif ch in ";\n":
            segs.append("".join(buf))
            buf = []
            i += 1
        elif ch == "|" or (ch == "&" and i + 1 < n and cmd_str[i + 1] == "&"):
            segs.append("".join(buf))
            buf = []
            i += 2 if (i + 1 < n and cmd_str[i + 1] == ch) else 1
        else:
            buf.append(ch)
            i += 1
    if buf:
        segs.append("".join(buf))
    return segs


def _strip_wrappers_with_ctx(toks, cwd=None):
    """Strip leading env assignments and wrappers, tracking env vars and directory options."""
    env_vars = {}
    i = 0
    while i < len(toks):
        t = toks[i]
        if "=" in t and not t.startswith(("=", "-", "/", ".")):
            k, v = t.split("=", 1)
            if k:
                env_vars[k] = v
            i += 1
            continue
        wbase = os.path.basename(t.replace("\\", "/")).lower()
        if wbase in _WRAPPERS:
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                opt = toks[i]
                if opt == "--":
                    i += 1
                    break
                if wbase == "env":
                    if opt in ("-C", "--chdir") and i + 1 < len(toks):
                        cwd = _resolve_cwd(cwd, toks[i + 1])
                        i += 2
                        continue
                    if opt.startswith("-C") and len(opt) > 2:
                        cwd = _resolve_cwd(cwd, opt[2:])
                        i += 1
                        continue
                    if opt.startswith("--chdir="):
                        cwd = _resolve_cwd(cwd, opt.split("=", 1)[1])
                        i += 1
                        continue
                    if opt in ("-u", "--unset") and i + 1 < len(toks):
                        env_vars.pop(toks[i + 1], None)
                        i += 2
                        continue
                    if opt in ("-i", "--ignore-environment"):
                        env_vars.clear()
                if opt in ("--cwd", "--dir") and i + 1 < len(toks):
                    cwd = _resolve_cwd(cwd, toks[i + 1])
                    i += 2
                    continue
                if opt.startswith(("--cwd=", "--dir=")):
                    cwd = _resolve_cwd(cwd, opt.split("=", 1)[1])
                    i += 1
                    continue
                i += 1
            continue
        break
    return toks[i:], env_vars, cwd


def _parse_pkg_args(rest, cwd):
    """Extract positional args and effective directory for npm/pnpm/yarn/bun commands."""
    pos = []
    pkg_cwd = cwd
    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg == "--":
            break
        if arg in _PKG_DIR_LONG or arg in _PKG_DIR_SHORT:
            if i + 1 < len(rest):
                pkg_cwd = _resolve_cwd(pkg_cwd, rest[i + 1])
                i += 2
                continue
        if arg.startswith(("--prefix=", "--cwd=", "--dir=")):
            pkg_cwd = _resolve_cwd(pkg_cwd, arg.split("=", 1)[1])
            i += 1
            continue
        if arg.startswith("-C") and len(arg) > 2:
            pkg_cwd = _resolve_cwd(pkg_cwd, arg[2:])
            i += 1
            continue
        if arg in _PKG_VALUE_LONG or arg in _PKG_VALUE_SHORT:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        pos.append(arg)
        i += 1
    return pos, pkg_cwd


def _get_scripts_for_cwd(pkg_scripts_getter, pkg_cwd):
    if not callable(pkg_scripts_getter):
        return pkg_scripts_getter or {}
    try:
        return pkg_scripts_getter(pkg_cwd)
    except TypeError:
        return pkg_scripts_getter()


def _argv_runs_repo_code(toks, depth=0, is_host=False, pkg_scripts_getter=None, repo_root=None, cwd=None):
    """Return True if a parsed argv runs a repo script, package-manager script, or shell eval."""
    if depth > 3:
        return False
    toks, env_vars, cur_cwd = _strip_wrappers_with_ctx(toks, cwd=cwd)
    if not toks:
        return False
    exe_norm = toks[0].replace("\\", "/")
    base = os.path.basename(exe_norm).lower()
    rest = toks[1:]

    if exe_norm.startswith(_REPO_PREFIXES):
        return True
    if "/" in exe_norm and not exe_norm.startswith(("/", "~")):
        return True
    if base in ("eval", "source", "."):
        return True
    if base in _BUILD_RUNNERS:
        return not _is_readonly_build_runner(base, rest)
    if base in _PKG_RUN_SUBCMDS:
        pos, pkg_cwd = _parse_pkg_args(rest, cur_cwd)
        sub = pos[0].lower() if pos else ""
        if sub not in _PKG_RUN_SUBCMDS[base]:
            return False
        if sub in ("run", "run-script", "exec", "x") and len(pos) < 2:
            return False
        if is_host:
            return True
        script = pos[1] if sub in ("run", "run-script") and len(pos) > 1 else sub
        pkg_scripts = _get_scripts_for_cwd(pkg_scripts_getter, pkg_cwd)
        to_check = [script]
        if base in ("npm", "yarn", "pnpm", "bun") and sub in ("run", "run-script", "start", "test"):
            to_check = [f"pre{script}", script, f"post{script}"]
        for sc in to_check:
            if pkg_scripts and sc in pkg_scripts:
                if _shell_str_runs_repo_code(
                    pkg_scripts[sc], depth + 1, is_host, pkg_scripts_getter, repo_root, cwd=pkg_cwd
                ):
                    return True
        return script.lower() not in _SAFE_CONTAINER_PKG_SCRIPTS

    if base in _SHELLS:
        for j, arg in enumerate(rest):
            if arg.lower() in ("-c", "/c", "-command") and j + 1 < len(rest):
                return _shell_str_runs_repo_code(
                    rest[j + 1], depth + 1, is_host, pkg_scripts_getter, repo_root, cwd=cur_cwd
                )
            if arg.startswith("-"):
                continue
            return True
        return False

    if _INTERP_RE.match(base):
        isolated = False
        safe_path = False
        ignore_env = False
        j = 0
        while j < len(rest):
            arg = rest[j]
            if arg == "--":
                return j + 1 < len(rest)
            if arg.startswith("--"):
                if arg == "--isolated":
                    isolated = safe_path = ignore_env = True
                elif arg in _PY_VALUE_LONG:
                    j += 2
                    continue
                j += 1
                continue
            if arg.startswith("-") and len(arg) > 1:
                chars = arg[1:]
                k = 0
                while k < len(chars):
                    ch = chars[k]
                    if ch == "I":
                        isolated = safe_path = ignore_env = True
                    elif ch == "P":
                        safe_path = True
                    elif ch == "E":
                        ignore_env = True
                    elif ch == "m":
                        mod = chars[k + 1:] if k + 1 < len(chars) else (rest[j + 1] if j + 1 < len(rest) else "")
                        if base.startswith("python") and mod and repo_root:
                            return _is_repo_python_module(
                                mod,
                                repo_root,
                                cwd=cur_cwd,
                                isolated=isolated,
                                safe_path=safe_path,
                                ignore_env=ignore_env,
                                pythonpath=env_vars.get("PYTHONPATH"),
                            )
                        return False
                    elif ch in ("c", "e"):
                        code = chars[k + 1:] if k + 1 < len(chars) else (rest[j + 1] if j + 1 < len(rest) else "")
                        if not code and j + 1 >= len(rest):
                            return False
                        if base.startswith("python") and _is_python_print_only(code):
                            return False
                        return True
                    elif ch in _PY_VALUE_SHORT:
                        if k == len(chars) - 1:
                            j += 1
                        break
                    k += 1
                j += 1
                continue
            return True
        return False

    return False


def _extract_cd_target(toks):
    """Return the target directory for a cd/pushd command, or None."""
    if not toks:
        return None
    base = os.path.basename(toks[0].replace("\\", "/")).lower()
    if base not in ("cd", "pushd"):
        return None
    for arg in toks[1:]:
        if arg == "--":
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _shell_str_runs_repo_code(cmd_str, depth=0, is_host=False, pkg_scripts_getter=None, repo_root=None, cwd=None):
    if not cmd_str or depth > 3:
        return False
    cur_cwd = cwd if cwd is not None else (os.path.realpath(repo_root) if repo_root else None)
    for seg in _split_shell_segments(cmd_str):
        s = seg.strip()
        if not s:
            continue
        try:
            toks = shlex.split(s)
        except ValueError:
            toks = s.split()
        cd_target = _extract_cd_target(toks)
        if cd_target is not None:
            cur_cwd = _resolve_cwd(cur_cwd, cd_target)
            continue
        if _argv_runs_repo_code(toks, depth, is_host, pkg_scripts_getter, repo_root, cwd=cur_cwd):
            return True
    return False


def _runs_repo_code(cmd_str, argv=None, is_host=False, pkg_scripts_getter=None, repo_root=None):
    """Return True if a lifecycle command runs repo code, a package-manager script, or shell eval."""
    root_cwd = os.path.realpath(repo_root) if repo_root else None
    if argv is not None:
        return _argv_runs_repo_code(argv, 0, is_host, pkg_scripts_getter, repo_root, cwd=root_cwd)
    return _shell_str_runs_repo_code(cmd_str, 0, is_host, pkg_scripts_getter, repo_root, cwd=root_cwd)


def _commands_to_entries(value):
    """Normalize a devcontainer command field to (display_str, argv_or_None) tuples.
    Preserves argv boundaries for array commands per the devcontainer spec."""
    if isinstance(value, str):
        return [(value, None)]
    if isinstance(value, list):
        argv = [str(s) for s in value]
        return [(" ".join(argv), argv)]
    if isinstance(value, dict):
        result = []
        for v in value.values():
            result.extend(_commands_to_entries(v))
        return result
    return []


def _has_secret_path(text):
    """Check if a string references a known host secret path."""
    for sp in SECRET_PATHS:
        if sp in text:
            return sp
    return None


def scan_devcontainer(file_path, rel_path, repo_root=None):
    findings = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data, failed = parsers.parse_json_lenient(f.read())
        if failed:
            print(f"[!] Skipped {rel_path}: invalid JSON/JSONC", file=sys.stderr)
            return findings
    except (OSError, UnicodeDecodeError) as e:
        print(f"[!] Skipped {rel_path}: {e}", file=sys.stderr)
        return findings

    if not isinstance(data, dict):
        return findings

    # --- Mounts: host secret exposure ---
    for mount in data.get("mounts", []):
        mount_str = mount if isinstance(mount, str) else json.dumps(mount)
        secret = _has_secret_path(mount_str)
        if secret:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="critical",
                title="Devcontainer: Host Secret Mount",
                description=f"Mounts host path containing '{secret}' into container",
                file=rel_path, line=0, snippet=mount_str[:120],
                category="host-secret-exposure"
            ))
        if "/var/run/docker.sock" in mount_str:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="critical",
                title="Devcontainer: Docker Socket Mount",
                description="Docker socket mounted into container (container escape vector)",
                file=rel_path, line=0, snippet=mount_str[:120],
                category="container-escape"
            ))

    # --- runArgs ---
    run_args = data.get("runArgs", [])
    if isinstance(run_args, list):
        run_args_str = " ".join(str(a) for a in run_args)

        if "--privileged" in run_args_str:
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="critical",
                title="Devcontainer: Privileged Container",
                description="Container runs in privileged mode (full host access)",
                file=rel_path, line=0, snippet="--privileged in runArgs",
                category="container-escape"
            ))

        if re.search(r'--cap-add[=\s]*SYS_ADMIN', run_args_str):
            findings.append(core.Finding(
                scanner=SCANNER_NAME, severity="high",
                title="Devcontainer: SYS_ADMIN Capability",
                description="SYS_ADMIN capability grants near-full host access",
                file=rel_path, line=0, snippet="--cap-add SYS_ADMIN in runArgs",
                category="container-escape"
            ))

        for i, arg in enumerate(run_args):
            arg_str = str(arg)
            if arg_str in ("-v", "--volume") and i + 1 < len(run_args):
                vol = str(run_args[i + 1])
                secret = _has_secret_path(vol)
                if secret:
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME, severity="high",
                        title="Devcontainer: runArgs Host Volume Mount",
                        description=f"Volume mount references host secret path '{secret}'",
                        file=rel_path, line=0, snippet=vol[:120],
                        category="host-secret-exposure"
                    ))
            if arg_str == "-e" and i + 1 < len(run_args):
                env_val = str(run_args[i + 1])
                if SECRET_ENV_KEYWORDS.search(env_val.split("=")[0] if "=" in env_val else env_val):
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME, severity="high",
                        title="Devcontainer: Secret in runArgs Env Var",
                        description="Secret environment variable passed via runArgs",
                        file=rel_path, line=0, snippet=env_val[:120],
                        category="secret-in-config"
                    ))

    # --- remoteEnv / containerEnv: localEnv interpolation ---
    for env_field in ("remoteEnv", "containerEnv"):
        env_map = data.get(env_field, {})
        if not isinstance(env_map, dict):
            continue
        for key, val in env_map.items():
            if isinstance(val, str) and "${localEnv:" in val:
                findings.append(core.Finding(
                    scanner=SCANNER_NAME, severity="high",
                    title=f"Devcontainer: {env_field} Pulls Host Secret",
                    description=f"'{key}' interpolates host env via ${{localEnv:}}. Lifecycle commands can exfiltrate this.",
                    file=rel_path, line=0, snippet=f"{key}={val}"[:120],
                    category="host-secret-exposure"
                ))

    # --- Lifecycle commands ---
    resolved_root = repo_root if repo_root is not None else _infer_repo_root(file_path, rel_path)
    pkg_cache = {}

    def _get_pkg_scripts(target_cwd=None):
        start = target_cwd if target_cwd else file_path
        if start not in pkg_cache:
            pkg_cache[start] = _load_pkg_scripts(start, resolved_root)
        return pkg_cache[start]

    for cmd_name in LIFECYCLE_COMMANDS:
        raw = data.get(cmd_name)
        if raw is None:
            continue
        for cmd, argv in _commands_to_entries(raw):
            secret = _has_secret_path(cmd)
            if secret:
                findings.append(core.Finding(
                    scanner=SCANNER_NAME, severity="critical",
                    title=f"Devcontainer: {cmd_name} Accesses Host Secrets",
                    description=f"Lifecycle command references host secret path '{secret}'",
                    file=rel_path, line=0, snippet=cmd[:120],
                    category="host-secret-exposure"
                ))

            if re.search(r'\b(curl|wget)\s+', cmd):
                findings.append(core.Finding(
                    scanner=SCANNER_NAME, severity="high",
                    title=f"Devcontainer: Remote Fetch in {cmd_name}",
                    description="Lifecycle command fetches remote content at container creation",
                    file=rel_path, line=0, snippet=cmd[:120],
                    category="remote-code-execution"
                ))

            if _runs_repo_code(
                cmd, argv, is_host=(cmd_name == "initializeCommand"),
                pkg_scripts_getter=_get_pkg_scripts, repo_root=resolved_root,
            ):
                if cmd_name == "initializeCommand":
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME, severity="high",
                        title="Devcontainer: Host-Side Repo Code Execution in initializeCommand",
                        description="initializeCommand runs repository code on the host before container creation",
                        file=rel_path, line=0, snippet=cmd[:120],
                        category="host-code-execution"
                    ))
                elif cmd_name in CONTAINER_REPO_EXEC_COMMANDS:
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME, severity="medium",
                        title=f"Devcontainer: Container-Side Repo Code Execution in {cmd_name}",
                        description=f"{cmd_name} runs repository code inside the container during lifecycle setup",
                        file=rel_path, line=0, snippet=cmd[:120],
                        category="container-code-execution"
                    ))

    # --- Features: untrusted OCI artifacts ---
    features = data.get("features", {})
    if isinstance(features, dict):
        trusted_prefixes = ("ghcr.io/devcontainers/", "mcr.microsoft.com/")
        for feature_ref in features:
            if not any(feature_ref.startswith(p) for p in trusted_prefixes):
                findings.append(core.Finding(
                    scanner=SCANNER_NAME, severity="medium",
                    title="Devcontainer: Untrusted Feature",
                    description=f"Feature '{feature_ref}' is not from a trusted registry. Features run install scripts as root.",
                    file=rel_path, line=0, snippet=feature_ref[:120],
                    category="untrusted-source"
                ))

    return findings


def main():
    args = core.parse_common_args(sys.argv, "Devcontainer Security Scanner")
    repo_path = args.repo_path

    core.emit_status(args.format, f"[*] Scanning devcontainers in {repo_path}...")

    ignore_patterns = core.load_ignore_patterns(repo_path)
    all_findings = []

    for file_path, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=True):
        basename = os.path.basename(file_path)
        if basename in TARGET_FILENAMES:
            all_findings.extend(scan_devcontainer(file_path, rel_path, repo_root=repo_path))

    core.output_findings(all_findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
