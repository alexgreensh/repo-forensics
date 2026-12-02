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
_MAKE_READONLY_FLAGS = {
    "--version", "-v", "--help", "-h", "-n",
    "--just-print", "--dry-run", "--recon", "-q", "--question",
}
_BUILD_INFO_FLAGS = {"--version", "-v", "-V", "--help", "-h", "--list", "-l"}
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


def _load_pkg_scripts(devcontainer_path, repo_root):
    """Load scripts from package.json inside repo_root, bounded by root and file size."""
    if not repo_root:
        return {}
    real_root = os.path.realpath(repo_root)
    cur_dir = os.path.dirname(os.path.abspath(devcontainer_path))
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


def _is_repo_python_module(mod_name, repo_root):
    """Return True if a python -m target resolves to a module or package inside repo_root."""
    if not mod_name or not repo_root:
        return False
    parts = mod_name.split(".")
    if any(not p.isidentifier() for p in parts):
        return False
    real_root = os.path.realpath(repo_root)
    for base_dir in (real_root, os.path.join(real_root, "src")):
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


def _is_readonly_build_runner(base, rest):
    """Return True for version, help, list, or dry-run build-runner queries."""
    for arg in rest:
        if arg == "--":
            break
        if base in ("make", "gmake"):
            if arg in _MAKE_READONLY_FLAGS:
                return True
            if arg.startswith("-") and not arg.startswith("--") and re.search(r"[nvhq]", arg[1:]):
                return True
        elif arg in _BUILD_INFO_FLAGS:
            return True
    return False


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


def _strip_wrappers(toks):
    i = 0
    while i < len(toks):
        t = toks[i]
        if "=" in t and not t.startswith(("=", "-", "/", ".")):
            i += 1
            continue
        if os.path.basename(t.replace("\\", "/")).lower() in _WRAPPERS:
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 1
            continue
        break
    return toks[i:]


def _argv_runs_repo_code(toks, depth=0, is_host=False, pkg_scripts_getter=None, repo_root=None):
    """Return True if a parsed argv runs a repo script, package-manager script, or shell eval."""
    if depth > 3:
        return False
    toks = _strip_wrappers(toks)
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
        pos = [a for a in rest if not a.startswith("-")]
        sub = pos[0].lower() if pos else ""
        if sub not in _PKG_RUN_SUBCMDS[base]:
            return False
        if sub in ("run", "run-script", "exec", "x") and len(pos) < 2:
            return False
        if is_host:
            return True
        script = pos[1] if sub in ("run", "run-script") and len(pos) > 1 else sub
        pkg_scripts = pkg_scripts_getter() if callable(pkg_scripts_getter) else (pkg_scripts_getter or {})
        if pkg_scripts and script in pkg_scripts:
            if _shell_str_runs_repo_code(pkg_scripts[script], depth + 1, is_host, pkg_scripts_getter, repo_root):
                return True
        return script.lower() not in _SAFE_CONTAINER_PKG_SCRIPTS

    if base in _SHELLS:
        for j, arg in enumerate(rest):
            if arg.lower() in ("-c", "/c", "-command") and j + 1 < len(rest):
                return _shell_str_runs_repo_code(rest[j + 1], depth + 1, is_host, pkg_scripts_getter, repo_root)
            if arg.startswith("-"):
                continue
            return True
        return False

    if _INTERP_RE.match(base):
        for j, arg in enumerate(rest):
            if arg == "-m" or (arg.startswith("-m") and len(arg) > 2):
                mod = rest[j + 1] if arg == "-m" and j + 1 < len(rest) else (arg[2:] if len(arg) > 2 else "")
                if base.startswith("python") and mod and repo_root:
                    return _is_repo_python_module(mod, repo_root)
                return False
            if re.match(r"^-[a-zA-Z]*[ce]$", arg) and j + 1 < len(rest):
                code = rest[j + 1]
                if base.startswith("python") and _is_python_print_only(code):
                    return False
                return True
            if arg.startswith("-"):
                continue
            return True
        return False

    return False


def _shell_str_runs_repo_code(cmd_str, depth=0, is_host=False, pkg_scripts_getter=None, repo_root=None):
    if not cmd_str or depth > 3:
        return False
    for seg in _split_shell_segments(cmd_str):
        s = seg.strip()
        if not s:
            continue
        try:
            toks = shlex.split(s)
        except ValueError:
            toks = s.split()
        if _argv_runs_repo_code(toks, depth, is_host, pkg_scripts_getter, repo_root):
            return True
    return False


def _runs_repo_code(cmd_str, argv=None, is_host=False, pkg_scripts_getter=None, repo_root=None):
    """Return True if a lifecycle command runs repo code, a package-manager script, or shell eval."""
    if argv is not None:
        return _argv_runs_repo_code(argv, 0, is_host, pkg_scripts_getter, repo_root)
    return _shell_str_runs_repo_code(cmd_str, 0, is_host, pkg_scripts_getter, repo_root)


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

    def _get_pkg_scripts():
        if "scripts" not in pkg_cache:
            pkg_cache["scripts"] = _load_pkg_scripts(file_path, resolved_root)
        return pkg_cache["scripts"]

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
