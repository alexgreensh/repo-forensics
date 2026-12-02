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

# Single stage-to-location mapping drives both iteration and severity.
LIFECYCLE_STAGE_LOCATIONS = {
    "initializeCommand": "host",
    "onCreateCommand": "container",
    "updateContentCommand": "container",
    "postCreateCommand": "container",
    "postStartCommand": "container",
    "postAttachCommand": "container",
}
LIFECYCLE_COMMANDS = list(LIFECYCLE_STAGE_LOCATIONS)

_WRAPPERS = {"sudo", "env", "command", "exec", "nohup", "nice", "time", "xargs"}
_SHELLS = {
    "sh", "bash", "zsh", "dash", "ksh", "fish", "ash",
    "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe",
}
_INTERP_RE = re.compile(r"^(?:python[0-9.]*|node|deno|bun|perl|ruby|php)$", re.I)
# Per-tool exact single-flag read-only queries (installed tools: bare name or system bin dir).
_SYS_BIN_DIRS = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/", "/opt/homebrew/bin/")
_TOOL_READONLY_FLAGS = {
    "rake": {"-V", "--version"},
    "make": {"--version", "-v", "--help", "-n", "--dry-run"},
    "gmake": {"--version", "-v", "--help", "-n", "--dry-run"},
    "npm": {"--version", "-v", "help", "--help"},
    "yarn": {"--version", "-v", "--help"},
    "pnpm": {"--version", "-v", "--help"},
    "node": {"--version", "-v", "--help"},
    "python": {"--version", "-V", "--help"},
    "python3": {"--version", "-V", "--help"},
}
_WRAPPER_VALUE_OPTS = {"-C", "--chdir", "-u", "--unset", "--cwd", "--dir"}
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
_BUILD_RUNNERS = {"make", "gmake", "just", "task", "rake", "invoke", "tox", "nox", "npx", "bunx"}
_REPO_PREFIXES = (
    "./", "../", "$PWD", "${PWD", "$(pwd)",
    "${localWorkspaceFolder", "${containerWorkspaceFolder",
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


def _strip_wrappers(toks):
    """Strip leading env assignments and wrapper commands."""
    i = 0
    while i < len(toks):
        t = toks[i]
        if "=" in t and not t.startswith(("=", "-", "/", ".")):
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
                if opt in _WRAPPER_VALUE_OPTS and i + 1 < len(toks):
                    i += 2
                    continue
                i += 1
            continue
        break
    return toks[i:]


def _infer_repo_root(file_path, rel_path, repo_root):
    """Resolve repo root from explicit argument or by stripping rel_path dirs from file_path."""
    if repo_root:
        return os.path.realpath(repo_root)
    fp = os.path.realpath(file_path)
    rel_norm = (rel_path or "").replace("\\", "/").lstrip("./")
    root = os.path.dirname(fp)
    for _ in range(rel_norm.count("/")):
        root = os.path.dirname(root)
    return root


def _is_system_bin(exe_norm):
    return any(exe_norm.startswith(d) and "/" not in exe_norm[len(d):] for d in _SYS_BIN_DIRS)


def _has_exec_bit(path):
    try:
        return bool(os.stat(path).st_mode & 0o111)
    except OSError:
        return False


def _resolves_in_repo(exe_norm, repo_root):
    """Return True if a bare executable name resolves to an executable file inside repo_root."""
    if not repo_root or not exe_norm or "/" in exe_norm or "\\" in exe_norm:
        return False
    cand = os.path.realpath(os.path.join(repo_root, exe_norm))
    root = os.path.realpath(repo_root)
    if cand != root and not cand.startswith(root + os.sep):
        return False
    return os.path.isfile(cand) and _has_exec_bit(cand)


def _is_readonly_query(exe_norm, base, rest):
    """Rule B: quiet installed tools (bare name or system bin dir) with an exact per-tool query flag."""
    if len(rest) != 1:
        return False
    if ("/" in exe_norm or "\\" in exe_norm) and not _is_system_bin(exe_norm):
        return False
    return rest[0] in _TOOL_READONLY_FLAGS.get(base, ())


def _argv_runs_repo_code(toks, depth=0, repo_root=None):
    """Return True if a parsed argv can run checked-in code under conservative rules A/B."""
    if depth > 3:
        return False
    toks = _strip_wrappers(toks)
    if not toks:
        return False
    exe_norm = toks[0].replace("\\", "/")
    base = os.path.basename(exe_norm).lower()
    rest = toks[1:]

    # Classify repository-owned executables before any installed-tool query exception.
    if exe_norm.startswith(_REPO_PREFIXES):
        return True
    if "/" in exe_norm and not exe_norm.startswith(("/", "~")):
        return True
    if _resolves_in_repo(exe_norm, repo_root):
        return True
    if _is_readonly_query(exe_norm, base, rest):
        return False
    if base in ("eval", "source", "."):
        return True
    if base in _BUILD_RUNNERS:
        return True
    if base in _PKG_RUN_SUBCMDS:
        subcmds = _PKG_RUN_SUBCMDS[base]
        for idx, arg in enumerate(rest):
            if arg == "--":
                break
            low = arg.lower()
            if low in subcmds:
                # Documented npm run / npm run-script with no script name only lists scripts.
                if base == "npm" and low in ("run", "run-script"):
                    after = rest[idx + 1:]
                    if not any(a and not a.startswith("-") for a in after):
                        return False
                return True
        return False
    if base in _SHELLS:
        for j, arg in enumerate(rest):
            if arg.lower() in ("-c", "/c", "-command") and j + 1 < len(rest):
                return _shell_str_runs_repo_code(rest[j + 1], depth + 1, repo_root=repo_root)
            if arg.startswith("-"):
                continue
            return True
        return False
    if _INTERP_RE.match(base):
        return bool(rest)
    return False


def _shell_str_runs_repo_code(cmd_str, depth=0, repo_root=None):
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
        if _argv_runs_repo_code(toks, depth, repo_root=repo_root):
            return True
    return False


def _runs_repo_code(cmd_str, argv=None, repo_root=None):
    """Return True if a lifecycle command can run checked-in code under rules A/B."""
    if argv is not None:
        return _argv_runs_repo_code(argv, 0, repo_root=repo_root)
    return _shell_str_runs_repo_code(cmd_str, 0, repo_root=repo_root)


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


_HOST_ENV_FILE_RE = re.compile(
    r"(?:~|\$\{?HOME\}?|\$\{localEnv:[^}]+\}|/[^\s'\"`]*)/\.env(?=$|[\s'\"`/;&|])"
)


def _has_secret_path(text, lifecycle_cmd=False):
    """Check if a string references a known host secret path."""
    for sp in SECRET_PATHS:
        if sp == ".env" and lifecycle_cmd:
            if _HOST_ENV_FILE_RE.search(text):
                return sp
            continue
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
    mounts = data.get("mounts")
    for mount in (mounts if isinstance(mounts, list) else []):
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
    resolved_root = _infer_repo_root(file_path, rel_path, repo_root)
    for cmd_name, location in LIFECYCLE_STAGE_LOCATIONS.items():
        raw = data.get(cmd_name)
        if raw is None:
            continue
        for cmd, argv in _commands_to_entries(raw):
            secret = _has_secret_path(cmd, lifecycle_cmd=True)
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

            if _runs_repo_code(cmd, argv, repo_root=resolved_root):
                if location == "host":
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME, severity="high",
                        title=f"Devcontainer: Host-Side Repo Code Execution in {cmd_name}",
                        description=f"{cmd_name} can run repository code on the host before container creation",
                        file=rel_path, line=0, snippet=cmd[:120],
                        category="host-code-execution"
                    ))
                else:
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME, severity="medium",
                        title=f"Devcontainer: Container-Side Repo Code Execution in {cmd_name}",
                        description=f"{cmd_name} can run repository code inside the container during setup",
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
