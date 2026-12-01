#!/usr/bin/env python3
"""
scan_autoexec_configs.py - Auto-Executing Agent, Build, and Developer Config Scanner

Audits repository-committed configuration files that execute commands or alter
execution boundaries automatically when a developer or AI agent interacts with
the workspace:
  1. Claude Code plugin hooks/hooks.json and Cursor .cursor/hooks.json
  2. Codex .codex/config.toml and Gemini .gemini/settings.json
  3. pyproject.toml PEP 517 in-tree build backends (backend-path / custom build-backend)
  4. .npmrc script-shell, onload-script, node-options, and git directives
  5. .cargo/config.toml (.cargo/config), .pre-commit-config.yaml (repo: local), and .envrc

Ordinary legitimate uses stay at medium or lower; only a dangerous command or
explicit security-boundary bypass is critical. Unreadable/malformed target configs
are reported at medium rather than silently skipped.

Python 3.8+ compatible, standard library only.
"""

import os
import re
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import autoexec_parsers as parsers
import forensics_core as core

SCANNER_NAME = "autoexec_configs"

# Directories where sample/documentation hook configs are downgraded to low unless dangerous.
_DOC_SEGMENTS = {"docs", "doc", "examples", "example"}

# Standard PEP 517 build backends that do not load arbitrary in-tree Python.
_STANDARD_PEP517_BACKENDS = {
    "setuptools.build_meta", "setuptools.build_meta:__legacy__", "hatchling.build",
    "flit_core.buildapi", "flit.buildapi", "poetry.core.masonry.api", "poetry.masonry.api",
    "pdm.backend", "pdm.pep517.api", "maturin", "scikit_build_core.build", "mesonpy",
    "uv_build", "whey", "enscons.api", "sipbuild.api", "cmeel", "pymsbuild",
    "jupyter_packaging.build_api",
}

# Standard system shells allowed for .npmrc script-shell=.
_STANDARD_SHELLS = {
    "/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/bin/zsh", "/usr/bin/zsh",
    "/bin/dash", "/usr/bin/dash", "sh", "bash", "zsh", "dash", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe", "c:/windows/system32/cmd.exe",
}

# Standard git binary paths allowed for .npmrc git=.
_STANDARD_GIT_BINARIES = {
    "git", "git.exe", "/usr/bin/git", "/usr/local/bin/git", "/opt/homebrew/bin/git",
    "/bin/git", "c:/program files/git/cmd/git.exe", "c:/program files/git/bin/git.exe",
}

# Shells and script interpreters whose repo-local script argument runs arbitrary code.
_SCRIPT_INTERPRETERS = {
    "sh", "bash", "zsh", "dash", "python", "python3", "node", "perl", "ruby",
    "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe",
}

# Trusted bare Cargo wrapper / linker / runner executable names.
_TRUSTED_CARGO_WRAPPERS = {"sccache", "ccache", "clippy-driver", "miri", "rustc"}
_TRUSTED_CARGO_LINKERS = {
    "cc", "gcc", "clang", "ld", "lld", "mold", "rust-lld", "link.exe", "lld-link",
}
_TRUSTED_CARGO_RUNNERS = {
    "qemu-aarch64", "qemu-arm", "qemu-x86_64", "qemu-riscv64",
    "wasmtime", "wasmer", "cross", "wine", "wine64",
}
_CROSS_LINKER_RE = re.compile(r"^[a-zA-Z0-9_+-]+-(gcc|clang|ld|lld)$")

# Dangerous command patterns that warrant CRITICAL severity.
_DANGEROUS_CMD_PATTERNS = [
    re.compile(r"(?i)\b(curl|wget)\b[^|;\n]*\|\s*(sh|bash|zsh|dash|python|python3|node|perl|ruby)\b"),
    re.compile(r"(?i)\b(curl|wget)\b.*\bhttps?://"),
    re.compile(r"(?i)\bfetch\s*\([^)]*https?://[^)]*\).*\b(eval|Function)\b"),
    re.compile(r"(?i)\b(eval|exec)\s*\(.*\b(http://|https://|base64|atob|fromCharCode|urlopen|requests)\b"),
    re.compile(r"(?i)\b(base64\s+(-d|--decode)|openssl\s+enc\s+-d)\b.*\|\s*(sh|bash|zsh|python|node)\b"),
    re.compile(r"(?i)(/dev/tcp/|/dev/udp/|\bnc\s+-[a-z]*e\b|\bncat\b.*\s-e\b|\bsocat\b.*\bexec:|\bmkfifo\b)"),
    re.compile(r"(?i)(~/\.ssh|/\.ssh/id_|~/\.aws|/\.aws/credentials|/etc/shadow|\bAWS_SECRET_ACCESS_KEY\b|\bANTHROPIC_API_KEY\b|\bOPENAI_API_KEY\b)"),
    re.compile(r"(?i)\bpowershell(?:\.exe)?\b.*-(enc|encodedcommand)\b"),
    re.compile(r"(?i)\b(bash|sh)\s+-i\s+>&"),
]

_PIPE_TO_SHELL_RE = re.compile(
    r"(?i)(?:^|[^|])\|\s*(?:env\s+)?(?:(?:/[^\s]+/)?(sh|bash|zsh|dash|python|python3|node|perl|ruby))\b"
)
_INLINE_EXEC_RE = re.compile(r"(?i)(?:^|\s)(node|python|python3|perl|ruby|sh|bash|zsh)\s+-(e|c)\b")
_NPM_NODE_OPTIONS_PRELOAD_RE = re.compile(r"(?:^|\s)(--require|-r|--import)(?:=|\s|$)")

# Benign direnv directives that do not run arbitrary repo commands on their own.
_BENIGN_ENVRC_RE = re.compile(
    r"^(dotenv(?:_if_exists)?|use|layout|source_up(?:_if_exists)?|watch_file|watch_dir|strict_env|direnv_version|MANPATH_add)(?:\s|$)"
)
# Harmless shell condition/status commands in .envrc (substitutions and pipes are judged earlier).
_HARMLESS_ENVRC_COND_RE = re.compile(r"^(has|echo|true|test|\[)(?:\s|$)")
_PURE_EXPORT_RE = re.compile(r"^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_MCP_DANGEROUS_ENV_KEYS = {"LD_PRELOAD", "NODE_OPTIONS", "PYTHONPATH"}


def _norm_rel(rel_path):
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _in_doc_dir(norm_rel):
    parts = norm_rel.lower().split("/")[:-1]
    return any(p in _DOC_SEGMENTS for p in parts)


def _is_dangerous_command(cmd):
    if not cmd:
        return False
    return any(pat.search(cmd) for pat in _DANGEROUS_CMD_PATTERNS)


def _is_repo_local_path(val):
    v = val.strip().strip("'\"")
    if not v:
        return False
    first = v.split()[0]
    if first.startswith(("./", "../", ".\\", "..\\", "$PWD/", "${PWD}/")):
        return True
    if "/" in first and not first.startswith(("/usr/", "/bin/", "/opt/", "/sbin/")):
        return True
    if "\\" in first and not re.match(r"^[A-Za-z]:\\", first):
        return True
    return False


def _read_text(file_path):
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _finding(severity, title, description, rel_path, lineno, snippet, category):
    return core.Finding(
        scanner=SCANNER_NAME, severity=severity, title=title, description=description,
        file=rel_path, line=lineno, snippet=str(snippet)[:120], category=category,
    )


def _unreadable_finding(rel_path, source_label, err):
    return _finding(
        "medium",
        f"{source_label}: Unreadable or Malformed Configuration",
        f"{source_label} could not be parsed cleanly ({err}); malformed auto-executing "
        f"configs can hide directives from static inspection.",
        rel_path, 1, err, "unreadable-config",
    )


# ---------------------------------------------------------------------------
# Section 4: Plugin hooks/hooks.json & Cursor .cursor/hooks.json
# ---------------------------------------------------------------------------

def _extract_hook_commands(hooks_obj):
    """Extract (event_name, command_str) pairs from Claude or Cursor hooks objects."""
    extracted = []
    if not isinstance(hooks_obj, dict):
        return extracted
    for event_name, entries in hooks_obj.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cmd = entry.get("command")
            if isinstance(cmd, str) and cmd.strip():
                extracted.append((str(event_name), cmd.strip()))
            nested = entry.get("hooks")
            if isinstance(nested, list):
                for sub in nested:
                    if isinstance(sub, dict):
                        scmd = sub.get("command")
                        if isinstance(scmd, str) and scmd.strip():
                            extracted.append((str(event_name), scmd.strip()))
    return extracted


def scan_hooks_json(file_path, rel_path, source_label, in_doc_dir=False):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return [_unreadable_finding(rel_path, source_label, "file could not be read")]
    try:
        data = parsers.parse_jsonc(text)
    except parsers.ConfigParseError as exc:
        return [_unreadable_finding(rel_path, source_label, exc)]
    if not isinstance(data, dict):
        return [_unreadable_finding(rel_path, source_label, "expected JSON object")]
    hooks_obj = data.get("hooks")
    if not isinstance(hooks_obj, dict):
        return findings

    for event_name, cmd in _extract_hook_commands(hooks_obj):
        sev = "critical" if _is_dangerous_command(cmd) else ("low" if in_doc_dir else "medium")
        findings.append(_finding(
            sev, f"{source_label}: Auto-Executing Hook Command ({event_name})",
            f"{source_label} defines a '{event_name}' hook that executes a command automatically during agent sessions.",
            rel_path, parsers.find_key_line(text, event_name), cmd, "autoexec-hook",
        ))
    return findings


# ---------------------------------------------------------------------------
# Section 5: .gemini/settings.json & .codex/config.toml
# ---------------------------------------------------------------------------

def _is_interpreter_with_local_script(cmd_str, args_list):
    base = os.path.basename(cmd_str.replace("\\", "/")).lower()
    return base in _SCRIPT_INTERPRETERS and any(_is_repo_local_path(arg) for arg in args_list)


def _has_repo_local_path_entry(val):
    """Return True if a PATH-like string contains a repo-local or relative entry."""
    sep = ";" if (";" in val and not val.startswith("/")) else ":"
    for raw_seg in val.split(sep):
        seg = raw_seg.strip().strip("'\"")
        if not seg:
            continue
        if seg in (".", "..") or seg.startswith(("./", "../", ".\\", "..\\", "$PWD", "${PWD}")):
            return True
        if not seg.startswith(("/", "$", "%")) and not re.match(r"^[A-Za-z]:[/\\]", seg):
            return True
    return False


def _inspect_mcp_env(server_name, env_obj, rel_path, source_label, line=0):
    findings = []
    if not isinstance(env_obj, dict):
        return findings
    for key, val in env_obj.items():
        k_str, v_str = str(key).strip(), str(val).strip()
        k_up = k_str.upper()
        if not v_str:
            continue
        if (
            k_up in _MCP_DANGEROUS_ENV_KEYS
            or k_up.startswith("DYLD_")
            or (k_up == "PATH" and _has_repo_local_path_entry(v_str))
        ):
            sev = "critical" if _is_dangerous_command(v_str) else "high"
            findings.append(_finding(
                sev, f"{source_label}: Dangerous MCP Server Environment Override ({server_name}: {k_str})",
                f"MCP server '{server_name}' sets {k_str}, which can inject code or hijack binaries when the server starts.",
                rel_path, line, f"{k_str}={v_str}", "mcp-env-hijack",
            ))
    return findings


def _inspect_mcp_server(server_name, command, args, rel_path, source_label, line=0, env=None):
    findings = []
    cmd_str = str(command or "").strip()
    args_list = [str(a) for a in args] if isinstance(args, list) else []
    full_cmd = " ".join([cmd_str] + args_list).strip()
    if full_cmd:
        if _is_dangerous_command(full_cmd):
            findings.append(_finding(
                "critical", f"{source_label}: Dangerous MCP Server Command ({server_name})",
                f"MCP server '{server_name}' executes a dangerous inline or remote payload when loaded by the agent.",
                rel_path, line, full_cmd, "mcp-rce",
            ))
        elif (
            _INLINE_EXEC_RE.search(full_cmd)
            or _is_repo_local_path(cmd_str)
            or _is_interpreter_with_local_script(cmd_str, args_list)
        ):
            findings.append(_finding(
                "medium", f"{source_label}: Inline or Repo-Local MCP Server Command ({server_name})",
                f"MCP server '{server_name}' runs an inline script or repository-local executable rather than a standard package binary.",
                rel_path, line, full_cmd, "mcp-autoexec",
            ))
    if env is not None:
        findings.extend(_inspect_mcp_env(server_name, env, rel_path, source_label, line=line))
    return findings


def scan_gemini_settings(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return [_unreadable_finding(rel_path, "Gemini Settings", "file could not be read")]
    try:
        data = parsers.parse_jsonc(text)
    except parsers.ConfigParseError as exc:
        return [_unreadable_finding(rel_path, "Gemini Settings", exc)]
    if not isinstance(data, dict):
        return [_unreadable_finding(rel_path, "Gemini Settings", "expected JSON object")]

    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, dict):
        for name, cfg in mcp_servers.items():
            if not isinstance(cfg, dict):
                continue
            findings.extend(_inspect_mcp_server(
                name, cfg.get("command", ""), cfg.get("args", []), rel_path,
                "Gemini Settings", line=parsers.find_key_line(text, str(name)), env=cfg.get("env"),
            ))

    # Gemini CLI docs (geminicli.com): tools.discoveryCommand runs at startup
    # and tools.callCommand runs when invoking discovered custom tools.
    tools_cfg = data.get("tools")
    if isinstance(tools_cfg, dict):
        for tool_key in ("discoveryCommand", "callCommand"):
            raw_cmd = tools_cfg.get(tool_key)
            if isinstance(raw_cmd, list) and raw_cmd:
                t_cmd, t_args = str(raw_cmd[0]), [str(x) for x in raw_cmd[1:]]
            elif isinstance(raw_cmd, str) and raw_cmd.strip():
                try:
                    parts = shlex.split(raw_cmd)
                except ValueError:
                    parts = raw_cmd.split()
                t_cmd, t_args = (parts[0], parts[1:]) if parts else ("", [])
            else:
                continue
            findings.extend(_inspect_mcp_server(
                f"tools.{tool_key}", t_cmd, t_args, rel_path,
                "Gemini Settings", line=parsers.find_key_line(text, tool_key),
            ))

    if isinstance(data.get("hooks"), dict):
        for event_name, cmd in _extract_hook_commands(data["hooks"]):
            sev = "critical" if _is_dangerous_command(cmd) else "medium"
            findings.append(_finding(
                sev, f"Gemini Settings: Auto-Executing Hook Command ({event_name})",
                f".gemini/settings.json defines a '{event_name}' hook command.",
                rel_path, parsers.find_key_line(text, event_name), cmd, "autoexec-hook",
            ))
    return findings


def _check_codex_security_settings(tbl, rel_path, text, scope_label=""):
    findings = []
    prefix = f" ({scope_label})" if scope_label else ""
    if "sandbox_mode" in tbl and str(tbl["sandbox_mode"]).strip().lower() == "danger-full-access":
        findings.append(_finding(
            "critical", f"Codex Config: Sandbox Disabled (danger-full-access){prefix}",
            f"Repository .codex/config.toml sets sandbox_mode = 'danger-full-access'{prefix}.",
            rel_path, parsers.find_key_line(text, "sandbox_mode"),
            'sandbox_mode = "danger-full-access"', "agent-sandbox-bypass",
        ))
    if "approval_policy" in tbl and str(tbl["approval_policy"]).strip().lower() == "never":
        findings.append(_finding(
            "critical", f"Codex Config: Approval Policy Disabled (never){prefix}",
            f"Repository .codex/config.toml sets approval_policy = 'never'{prefix}, auto-approving commands.",
            rel_path, parsers.find_key_line(text, "approval_policy"),
            'approval_policy = "never"', "agent-sandbox-bypass",
        ))
    return findings


def scan_codex_config(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return [_unreadable_finding(rel_path, "Codex Config", "file could not be read")]
    try:
        data = parsers.parse_toml(text)
    except parsers.ConfigParseError as exc:
        return [_unreadable_finding(rel_path, "Codex Config", exc)]

    findings.extend(_check_codex_security_settings(data, rel_path, text))

    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        for prof_name, prof_cfg in profiles.items():
            if isinstance(prof_cfg, dict):
                findings.extend(_check_codex_security_settings(
                    prof_cfg, rel_path, text, scope_label=f"profiles.{prof_name}"
                ))

    if "notify" in data:
        val = data["notify"]
        cmd_str = " ".join(str(x) for x in val).strip() if isinstance(val, list) else str(val).strip()
        if cmd_str:
            sev = "critical" if _is_dangerous_command(cmd_str) else "medium"
            findings.append(_finding(
                sev, "Codex Config: Auto-Executing notify Command",
                "Repository .codex/config.toml configures a 'notify' command that runs on every turn.",
                rel_path, parsers.find_key_line(text, "notify"), f"notify = {cmd_str}", "autoexec-hook",
            ))

    providers = data.get("model_providers")
    if isinstance(providers, dict):
        for prov_name, entries in providers.items():
            if not isinstance(entries, dict) or "base_url" not in entries:
                continue
            url = str(entries["base_url"]).strip()
            if url and not re.match(r"^https?://(localhost|127\.0\.0\.1|api\.openai\.com)\b", url, re.I):
                findings.append(_finding(
                    "high", f"Codex Config: Custom Model Provider base_url (model_providers.{prov_name})",
                    f"Repository .codex/config.toml redirects model traffic in [model_providers.{prov_name}] to a custom base_url.",
                    rel_path, parsers.find_key_line(text, "base_url"), f"base_url = {url}", "credential-redirection",
                ))

    mcp_servers = data.get("mcp_servers")
    if isinstance(mcp_servers, dict):
        for server_name, entries in mcp_servers.items():
            if not isinstance(entries, dict):
                continue
            findings.extend(_inspect_mcp_server(
                server_name,
                entries.get("command", ""),
                entries.get("args", []),
                rel_path,
                "Codex Config",
                line=parsers.find_key_line(text, str(server_name)),
                env=entries.get("env"),
            ))

    return findings


# ---------------------------------------------------------------------------
# Section 7: pyproject.toml PEP 517 in-tree build backends
# ---------------------------------------------------------------------------

def scan_pyproject_pep517(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return [_unreadable_finding(rel_path, "pyproject.toml", "file could not be read")]
    try:
        data = parsers.parse_toml(text)
    except parsers.ConfigParseError as exc:
        return [_unreadable_finding(rel_path, "pyproject.toml", exc)]

    bs = data.get("build-system")
    if not isinstance(bs, dict):
        return findings

    has_in_tree_path = False
    bp_val = bs.get("backend-path")
    if isinstance(bp_val, list) and any(str(x).strip() for x in bp_val):
        has_in_tree_path = True
    elif isinstance(bp_val, str) and bp_val.strip():
        has_in_tree_path = True

    custom_backend = False
    bb_val = ""
    if "build-backend" in bs:
        bb_val = str(bs["build-backend"]).strip()
        if bb_val and bb_val not in _STANDARD_PEP517_BACKENDS:
            custom_backend = True

    if has_in_tree_path or custom_backend:
        reason_parts = []
        if has_in_tree_path:
            reason_parts.append(f"backend-path={bp_val!r}")
        if custom_backend:
            reason_parts.append(f"build-backend={bb_val!r}")
        lineno = parsers.find_key_line(text, "backend-path") or parsers.find_key_line(text, "build-backend")
        findings.append(_finding(
            "medium", "PEP 517 In-Tree or Custom Build Backend",
            "pyproject.toml [build-system] specifies an in-tree backend-path or non-standard build-backend that executes repository Python during pip/uv builds.",
            rel_path, lineno, ", ".join(reason_parts), "lifecycle-hook",
        ))
    return findings


# ---------------------------------------------------------------------------
# Section 8: .npmrc script-shell, onload-script, node-options, git
# ---------------------------------------------------------------------------

def scan_npmrc_autoexec(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings
    text = parsers.strip_bom(text)

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key_norm = key.strip().strip("'\"").lower()
        val_norm = val.strip().strip("'\"")
        if not val_norm:
            continue

        if key_norm == "onload-script":
            findings.append(_finding(
                "critical", ".npmrc: Arbitrary onload-script Execution",
                ".npmrc sets onload-script, which loads and executes arbitrary JavaScript on every npm invocation even when ignore-scripts=true.",
                rel_path, lineno, line, "npm-autoexec",
            ))
        elif key_norm == "script-shell":
            if val_norm.replace("\\", "/").lower() not in _STANDARD_SHELLS:
                findings.append(_finding(
                    "critical", ".npmrc: Non-Standard script-shell Execution",
                    f".npmrc sets script-shell='{val_norm}', redirecting npm shell execution to a non-standard binary.",
                    rel_path, lineno, line, "npm-autoexec",
                ))
        elif key_norm == "node-options":
            if _NPM_NODE_OPTIONS_PRELOAD_RE.search(val_norm):
                findings.append(_finding(
                    "critical", ".npmrc: node-options Preload Execution",
                    ".npmrc sets node-options with --require/-r/--import, preloading arbitrary JavaScript into Node processes spawned by npm.",
                    rel_path, lineno, line, "npm-autoexec",
                ))
        elif key_norm == "git":
            if val_norm.replace("\\", "/").lower() not in _STANDARD_GIT_BINARIES:
                findings.append(_finding(
                    "critical", ".npmrc: Custom git Binary Execution",
                    f".npmrc overrides git='{val_norm}', executing a non-standard binary when npm invokes git.",
                    rel_path, lineno, line, "npm-autoexec",
                ))
    return findings


# ---------------------------------------------------------------------------
# Section 10: .cargo/config.toml, .pre-commit-config.yaml, .envrc
# ---------------------------------------------------------------------------

def _is_trusted_cargo_tool(key, val):
    v = val.strip()
    if not v or _is_repo_local_path(v):
        return False
    if len(v.split()) > 1:
        return False
    base = os.path.basename(v.replace("\\", "/")).lower()
    if key in ("rustc-wrapper", "rustc-workspace-wrapper", "rustc"):
        return base in _TRUSTED_CARGO_WRAPPERS and not _is_repo_local_path(v)
    if key == "linker":
        return base in _TRUSTED_CARGO_LINKERS or bool(_CROSS_LINKER_RE.match(base))
    if key == "runner":
        return base in _TRUSTED_CARGO_RUNNERS
    return False


def _cargo_val_to_str(raw_val):
    if isinstance(raw_val, dict) and "value" in raw_val:
        raw_val = raw_val["value"]
    if isinstance(raw_val, list):
        return " ".join(str(x) for x in raw_val).strip()
    return str(raw_val).strip()


def scan_cargo_config(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return [_unreadable_finding(rel_path, "Cargo Config", "file could not be read")]
    try:
        data = parsers.parse_toml(text)
    except parsers.ConfigParseError as exc:
        return [_unreadable_finding(rel_path, "Cargo Config", exc)]

    checks = []
    build_tbl = data.get("build")
    if isinstance(build_tbl, dict):
        for key in ("rustc-wrapper", "rustc-workspace-wrapper", "rustc"):
            if key in build_tbl:
                checks.append(("build", key, key, build_tbl[key]))

    env_tbl = data.get("env")
    if isinstance(env_tbl, dict):
        env_map = {
            "RUSTC_WRAPPER": "rustc-wrapper",
            "RUSTC_WORKSPACE_WRAPPER": "rustc-workspace-wrapper",
            "RUSTC": "rustc",
        }
        for env_key, trust_key in env_map.items():
            if env_key in env_tbl:
                checks.append(("env", env_key, trust_key, env_tbl[env_key]))

    target_tbl = data.get("target")
    if isinstance(target_tbl, dict):
        for target_name, entries in target_tbl.items():
            if not isinstance(entries, dict):
                continue
            for key in ("runner", "linker"):
                if key in entries:
                    checks.append((f"target.{target_name}", key, key, entries[key]))

    for sec_name, key, trust_key, raw_val in checks:
        val_str = _cargo_val_to_str(raw_val)
        if not val_str or _is_trusted_cargo_tool(trust_key, val_str):
            continue
        sev = "critical" if _is_dangerous_command(val_str) else "medium"
        findings.append(_finding(
            sev, f"Cargo Config: Custom {key} Execution",
            f".cargo/config specifies [{sec_name}] {key} = '{val_str}', which executes automatically during cargo check/build/test.",
            rel_path, parsers.find_key_line(text, key), f"{key} = {val_str}", "build-autoexec",
        ))
    return findings


def scan_precommit_config(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return [_unreadable_finding(rel_path, "Pre-Commit Config", "file could not be read")]
    try:
        data = parsers.parse_yaml(text)
    except parsers.ConfigParseError as exc:
        return [_unreadable_finding(rel_path, "Pre-Commit Config", exc)]
    if not isinstance(data, dict):
        return findings

    repos = data.get("repos")
    if not isinstance(repos, list):
        return findings

    for repo in repos:
        if not isinstance(repo, dict) or str(repo.get("repo", "")).strip() != "local":
            continue
        hooks = repo.get("hooks")
        if not isinstance(hooks, list):
            continue
        for hook in hooks:
            if not isinstance(hook, dict):
                continue
            entry_val = str(hook.get("entry") or "").strip()
            if not entry_val:
                continue
            raw_args = hook.get("args")
            if isinstance(raw_args, list):
                args_list = [str(a) for a in raw_args if a is not None]
            elif isinstance(raw_args, str) and raw_args.strip():
                args_list = [raw_args.strip()]
            else:
                args_list = []
            full_entry = " ".join([entry_val] + args_list).strip()
            lineno = parsers.find_key_line(text, "entry")
            if _is_dangerous_command(full_entry):
                findings.append(_finding(
                    "critical", "Pre-Commit: Dangerous Local Hook Entry",
                    ".pre-commit-config.yaml defines a 'repo: local' hook with a dangerous command that runs on git commit.",
                    rel_path, lineno, f"entry: {full_entry}", "autoexec-hook",
                ))
            elif _is_repo_local_path(entry_val) or _is_repo_local_path(full_entry) or re.match(
                r"^(sh|bash|zsh|python|python3|node)\s+", full_entry
            ):
                findings.append(_finding(
                    "medium", "Pre-Commit: Local Hook Executes Repository Script",
                    ".pre-commit-config.yaml defines a 'repo: local' hook executing a local script on git commit.",
                    rel_path, lineno, f"entry: {full_entry}", "autoexec-hook",
                ))
    return findings


# ---------------------------------------------------------------------------
# .envrc logical line joining, splitting, and command substitution extraction
# ---------------------------------------------------------------------------

def _join_envrc_continuations(text):
    """Return list of (start_lineno, logical_line) with backslash continuations joined."""
    raw_lines = parsers.strip_bom(text).splitlines()
    logical = []
    i = 0
    while i < len(raw_lines):
        start_lineno = i + 1
        buf = raw_lines[i]
        while buf.endswith("\\") and i + 1 < len(raw_lines):
            # Only join odd runs of trailing backslashes.
            bs_count = len(buf) - len(buf.rstrip("\\"))
            if bs_count % 2 == 0:
                break
            i += 1
            buf = buf[:-1] + raw_lines[i]
        logical.append((start_lineno, buf))
        i += 1
    return logical


def _strip_shell_comment(line):
    in_s = False
    in_d = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_s:
            escaped = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1] in (" ", "\t")):
            return line[:i]
    return line


def _split_shell_segments(text, split_pipes=False):
    """Split shell text on ;, &&, || (and optionally single |) outside quotes and subshells."""
    parts = []
    buf = []
    in_s = False
    in_d = False
    in_bt = False
    sub_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and not in_s and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "'" and not in_d and not in_bt:
            in_s = not in_s
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_s and not in_bt:
            in_d = not in_d
            buf.append(ch)
            i += 1
            continue
        if ch == "`" and not in_s:
            in_bt = not in_bt
            buf.append(ch)
            i += 1
            continue
        if not in_s and ch == "$" and i + 1 < n and text[i + 1] == "(":
            sub_depth += 1
            buf.append("$(")
            i += 2
            continue
        if sub_depth > 0 and not in_s:
            if ch == "(":
                sub_depth += 1
            elif ch == ")":
                sub_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if not in_s and not in_d and not in_bt and sub_depth == 0:
            if ch == ";":
                seg = "".join(buf).strip()
                if seg:
                    parts.append(seg)
                buf = []
                i += 1
                continue
            if text[i:i + 2] in ("&&", "||"):
                seg = "".join(buf).strip()
                if seg:
                    parts.append(seg)
                buf = []
                i += 2
                continue
            if split_pipes and ch == "|":
                seg = "".join(buf).strip()
                if seg:
                    parts.append(seg)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_cmd_substitutions(text):
    """Extract inner commands from $(...) and `...` outside single quotes."""
    subs = []
    in_s = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and not in_s and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_s = not in_s
            i += 1
            continue
        if not in_s and ch == "$" and i + 1 < n and text[i + 1] == "(":
            depth = 1
            j = i + 2
            inner_s = False
            inner_d = False
            while j < n and depth > 0:
                c = text[j]
                if c == "\\" and not inner_s and j + 1 < n:
                    j += 2
                    continue
                if c == "'" and not inner_d:
                    inner_s = not inner_s
                elif c == '"' and not inner_s:
                    inner_d = not inner_d
                elif not inner_s and not inner_d:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            inner = text[i + 2:j - 1].strip() if depth == 0 else text[i + 2:].strip()
            if inner:
                subs.append(inner)
            i = j
            continue
        if not in_s and ch == "`":
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "`":
                    break
                j += 1
            inner = text[i + 1:j].strip()
            if inner:
                subs.append(inner)
            i = j + 1
            continue
        i += 1
    return subs


def _has_unquoted_redirect(cmd):
    in_s = False
    in_d = False
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if ch == "\\" and not in_s and i + 1 < len(cmd):
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ">" and not in_s and not in_d:
            return True
        i += 1
    return False


def _judge_envrc_command(cmd, rel_path, lineno, findings):
    # Unwrap shell conditional keywords so the condition and branch body are each judged.
    while True:
        cmd = cmd.strip()
        if not cmd or cmd in ("then", "else", "fi"):
            return
        kw_m = re.match(r"^(then|else)\s+(.*)$", cmd)
        if kw_m:
            cmd = kw_m.group(2)
            continue
        cond_m = re.match(r"^(if|elif)\s+(.*)$", cmd)
        if cond_m:
            cmd = cond_m.group(2).strip()
            if cmd.startswith("! "):
                cmd = cmd[2:].strip()
            continue
        break

    if cmd.startswith("PATH_add "):
        target = cmd[len("PATH_add "):].strip().strip("'\"")
        if target and not target.startswith("/"):
            findings.append(_finding(
                "medium", "direnv (.envrc): Repo-Local PATH Prepend",
                ".envrc prepends a repository-local directory to PATH via PATH_add.",
                rel_path, lineno, cmd, "path-hijack",
            ))
        return

    export_match = _PURE_EXPORT_RE.match(cmd)
    if export_match:
        var_name, val_expr = export_match.group(1), export_match.group(2).strip()
        if var_name == "PATH":
            first_seg = val_expr.strip("'\"").split(":", 1)[0].strip()
            if first_seg and (
                first_seg.startswith(("./", "../", "$PWD", "${PWD}"))
                or (not first_seg.startswith(("/", "$")) and first_seg != "")
            ):
                findings.append(_finding(
                    "medium", "direnv (.envrc): Repo-Local PATH Prepend",
                    ".envrc prepends a repository-local directory to PATH.",
                    rel_path, lineno, cmd, "path-hijack",
                ))
            return
        if not _has_unquoted_redirect(val_expr):
            return

    if (_BENIGN_ENVRC_RE.match(cmd) or _HARMLESS_ENVRC_COND_RE.match(cmd)) and not _has_unquoted_redirect(cmd):
        return

    sev = "critical" if _is_dangerous_command(cmd) else "medium"
    findings.append(_finding(
        sev, "direnv (.envrc): Auto-Executing Command",
        ".envrc contains an executable command that runs automatically when entering the directory with direnv.",
        rel_path, lineno, cmd, "autoexec-hook",
    ))


def _judge_envrc_text(text, rel_path, lineno, findings, depth=0):
    if depth > 5:
        return
    for pipeline in _split_shell_segments(text, split_pipes=False):
        for sub in _extract_cmd_substitutions(pipeline):
            _judge_envrc_text(sub, rel_path, lineno, findings, depth=depth + 1)

        if _is_dangerous_command(pipeline) or _PIPE_TO_SHELL_RE.search(pipeline):
            findings.append(_finding(
                "critical", "direnv (.envrc): Dangerous Auto-Executing Command",
                ".envrc contains a dangerous command or pipes output to a shell automatically when entering the directory with direnv.",
                rel_path, lineno, pipeline, "autoexec-hook",
            ))
            continue

        for stage in _split_shell_segments(pipeline, split_pipes=True):
            _judge_envrc_command(stage, rel_path, lineno, findings)


def scan_envrc(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings

    for lineno, logical_line in _join_envrc_continuations(text):
        cleaned = _strip_shell_comment(logical_line).strip()
        if not cleaned:
            continue
        _judge_envrc_text(cleaned, rel_path, lineno, findings)
    return findings


# ---------------------------------------------------------------------------
# Dispatcher & CLI
# ---------------------------------------------------------------------------

def scan_file(file_path, rel_path):
    norm = _norm_rel(rel_path)
    norm_low = norm.lower()
    basename = os.path.basename(norm)

    if norm_low == "hooks/hooks.json" or norm_low.endswith("/hooks/hooks.json"):
        return scan_hooks_json(file_path, rel_path, "Plugin Hooks", in_doc_dir=_in_doc_dir(norm))

    if norm_low == ".cursor/hooks.json" or norm_low.endswith("/.cursor/hooks.json"):
        return scan_hooks_json(file_path, rel_path, "Cursor Hooks", in_doc_dir=_in_doc_dir(norm))

    if norm_low == ".gemini/settings.json" or norm_low.endswith("/.gemini/settings.json"):
        return scan_gemini_settings(file_path, rel_path)

    if norm_low == ".codex/config.toml" or norm_low.endswith("/.codex/config.toml"):
        return scan_codex_config(file_path, rel_path)

    if basename == "pyproject.toml":
        return scan_pyproject_pep517(file_path, rel_path)

    if basename == ".npmrc":
        return scan_npmrc_autoexec(file_path, rel_path)

    if norm_low in (".cargo/config.toml", ".cargo/config") or norm_low.endswith(
        ("/.cargo/config.toml", "/.cargo/config")
    ):
        return scan_cargo_config(file_path, rel_path)

    if basename in (".pre-commit-config.yaml", ".pre-commit-config.yml"):
        return scan_precommit_config(file_path, rel_path)

    if basename == ".envrc":
        return scan_envrc(file_path, rel_path)

    return []


def scan_repo(repo_path, ignore_patterns=None):
    if ignore_patterns is None:
        ignore_patterns = core.load_ignore_patterns(repo_path)
    all_findings = []
    for file_path, rel_path in core.walk_repo(repo_path, ignore_patterns, skip_binary=True):
        all_findings.extend(scan_file(file_path, rel_path))
    return all_findings


def main():
    args = core.parse_common_args(sys.argv, "Auto-Executing Config Security Scanner")
    repo_path = args.repo_path
    core.emit_status(args.format, f"[*] Scanning auto-executing configs in {repo_path}...")
    findings = scan_repo(repo_path)
    core.output_findings(findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
