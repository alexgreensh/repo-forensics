#!/usr/bin/env python3
"""
scan_devcontainer.py - Devcontainer Security Scanner
Audits devcontainer.json for host secret exposure, container escape vectors,
and supply chain risks via lifecycle commands.

Uses json.load() for structured analysis (not regex on raw text).

Created by Alex Greenshpun
"""

import json
import os
import re
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import autoexec_parsers as parsers
import forensics_core as core

SCANNER_NAME = "devcontainer"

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
_PY_LITERAL_PRINT_RE = re.compile(
    r"^\s*print\s*\(\s*(?:'[^'\\]*'|\"[^\"\\]*\")\s*\)\s*$"
)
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


def _load_pkg_scripts(devcontainer_path):
    """Load scripts from a sibling or parent package.json when present."""
    parent = os.path.dirname(os.path.abspath(devcontainer_path))
    candidates = [os.path.join(parent, "package.json"), os.path.join(os.path.dirname(parent), "package.json")]
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                obj, failed = parsers.parse_json_lenient(f.read())
            if not failed and isinstance(obj, dict) and isinstance(obj.get("scripts"), dict):
                return {str(k): str(v) for k, v in obj["scripts"].items()}
        except (OSError, UnicodeDecodeError):
            continue
    return {}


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


def _argv_runs_repo_code(toks, depth=0, is_host=False, pkg_scripts=None):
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
        return True
    if base in _PKG_RUN_SUBCMDS:
        pos = [a for a in rest if not a.startswith("-")]
        sub = pos[0].lower() if pos else ""
        if sub not in _PKG_RUN_SUBCMDS[base]:
            return False
        if is_host:
            return True
        script = pos[1] if sub in ("run", "run-script") and len(pos) > 1 else sub
        if pkg_scripts and script in pkg_scripts:
            if _shell_str_runs_repo_code(pkg_scripts[script], depth + 1, is_host, pkg_scripts):
                return True
        return script.lower() not in _SAFE_CONTAINER_PKG_SCRIPTS

    if base in _SHELLS:
        for j, arg in enumerate(rest):
            if arg.lower() in ("-c", "/c", "-command") and j + 1 < len(rest):
                return _shell_str_runs_repo_code(rest[j + 1], depth + 1, is_host, pkg_scripts)
            if arg.startswith("-"):
                continue
            return True
        return False

    if _INTERP_RE.match(base):
        for j, arg in enumerate(rest):
            if arg == "-m":
                return False
            if re.match(r"^-[a-zA-Z]*[ce]$", arg) and j + 1 < len(rest):
                code = rest[j + 1]
                if base.startswith("python") and _PY_LITERAL_PRINT_RE.match(code):
                    return False
                return True
            if arg.startswith("-"):
                continue
            return True
        return False

    return False


def _shell_str_runs_repo_code(cmd_str, depth=0, is_host=False, pkg_scripts=None):
    if not cmd_str or depth > 3:
        return False
    for seg in re.split(r"(?:&&|\|\||[;|\n])", cmd_str):
        s = seg.strip()
        if not s:
            continue
        try:
            toks = shlex.split(s)
        except ValueError:
            toks = s.split()
        if _argv_runs_repo_code(toks, depth, is_host, pkg_scripts):
            return True
    return False


def _runs_repo_code(cmd_str, argv=None, is_host=False, pkg_scripts=None):
    """Return True if a lifecycle command runs repo code, a package-manager script, or shell eval."""
    if argv is not None:
        return _argv_runs_repo_code(argv, 0, is_host, pkg_scripts)
    return _shell_str_runs_repo_code(cmd_str, 0, is_host, pkg_scripts)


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


def scan_devcontainer(file_path, rel_path):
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
    pkg_scripts = _load_pkg_scripts(file_path)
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

            if _runs_repo_code(cmd, argv, is_host=(cmd_name == "initializeCommand"), pkg_scripts=pkg_scripts):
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
            all_findings.extend(scan_devcontainer(file_path, rel_path))

    core.output_findings(all_findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
