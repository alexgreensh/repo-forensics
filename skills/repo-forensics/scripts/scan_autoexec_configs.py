#!/usr/bin/env python3
"""
scan_autoexec_configs.py - Auto-Executing Agent, Build, and Developer Config Scanner

Audits repository-committed configuration files that execute commands or alter
execution boundaries automatically when a developer or AI agent interacts with
the workspace:
  1. Claude Code plugin hooks/hooks.json and Cursor .cursor/hooks.json
  2. Codex .codex/config.toml and Gemini .gemini/settings.json
  3. pyproject.toml PEP 517 in-tree build backends (backend-path / custom build-backend)
  4. .npmrc script-shell and onload-script directives
  5. .cargo/config.toml (.cargo/config), .pre-commit-config.yaml (repo: local), and .envrc

Ordinary legitimate uses stay at medium or lower; only a dangerous command or
explicit security-boundary bypass (such as sandbox_mode = "danger-full-access",
approval_policy = "never", or .npmrc onload-script / custom script-shell) is
critical.

Python 3.8+ compatible, standard library only.
"""

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import forensics_core as core

SCANNER_NAME = "autoexec_configs"

# Directories where sample/documentation hook configs should not trigger alerts.
_DOC_SEGMENTS = {"docs", "doc", "examples", "example"}

# Standard PEP 517 build backends that do not load arbitrary in-tree Python.
_STANDARD_PEP517_BACKENDS = {
    "setuptools.build_meta",
    "setuptools.build_meta:__legacy__",
    "hatchling.build",
    "flit_core.buildapi",
    "flit.buildapi",
    "poetry.core.masonry.api",
    "poetry.masonry.api",
    "pdm.backend",
    "pdm.pep517.api",
    "maturin",
    "scikit_build_core.build",
    "mesonpy",
    "uv_build",
    "whey",
    "enscons.api",
    "sipbuild.api",
    "cmeel",
    "pymsbuild",
    "jupyter_packaging.build_api",
}

# Standard system shells allowed for .npmrc script-shell=.
_STANDARD_SHELLS = {
    "/bin/sh",
    "/bin/bash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/bin/zsh",
    "/usr/bin/zsh",
    "/bin/dash",
    "/usr/bin/dash",
    "sh",
    "bash",
    "zsh",
    "dash",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "c:/windows/system32/cmd.exe",
}

# Trusted bare Cargo wrapper / linker / runner executable names.
_TRUSTED_CARGO_WRAPPERS = {
    "sccache",
    "ccache",
    "clippy-driver",
    "miri",
    "rustc",
}
_TRUSTED_CARGO_LINKERS = {
    "cc",
    "gcc",
    "clang",
    "ld",
    "lld",
    "mold",
    "rust-lld",
    "link.exe",
    "lld-link",
}
_TRUSTED_CARGO_RUNNERS = {
    "qemu-aarch64",
    "qemu-arm",
    "qemu-x86_64",
    "qemu-riscv64",
    "wasmtime",
    "wasmer",
    "cross",
    "wine",
    "wine64",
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

# Inline interpreter execution flags used in MCP/config commands.
_INLINE_EXEC_RE = re.compile(r"(?i)(?:^|\s)(node|python|python3|perl|ruby|sh|bash|zsh)\s+-(e|c)\b")

# Benign direnv lines that do not run arbitrary repo commands.
_BENIGN_ENVRC_RE = re.compile(
    r"^(dotenv(?:_if_exists)?|use|layout|source_up(?:_if_exists)?|watch_file|watch_dir|strict_env|direnv_version|MANPATH_add)\b"
)
_PURE_EXPORT_RE = re.compile(r"^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_SHELL_SUB_OR_CHAIN_RE = re.compile(r"(\$\(|`|;|&&|\|\||\||>>|>)")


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


def _strip_toml_comment(line):
    """Remove trailing # comments outside single/double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _parse_toml_value(raw):
    """Parse a TOML scalar or flat array value using stdlib only."""
    s = raw.strip()
    if not s:
        return ""
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items = []
        buf = []
        in_single = False
        in_double = False
        escaped = False
        for ch in inner:
            if escaped:
                buf.append(ch)
                escaped = False
                continue
            if ch == "\\" and in_double:
                buf.append(ch)
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
            elif ch == "," and not in_single and not in_double:
                item = "".join(buf).strip()
                if item:
                    items.append(_parse_toml_value(item))
                buf = []
            else:
                buf.append(ch)
        tail = "".join(buf).strip()
        if tail:
            items.append(_parse_toml_value(tail))
        return items
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if s.startswith('"'):
            try:
                return json.loads(s)
            except ValueError:
                return s[1:-1]
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return s


def parse_simple_toml(text):
    """Parse TOML sections and key/value pairs with 1-based line numbers.

    Returns a dict mapping section name ("" for root) to a dict of
    {key: (value, line_number)}.
    """
    sections = {"": {}}
    current = ""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        cleaned = _strip_toml_comment(lines[i]).strip()
        i += 1
        if not cleaned:
            continue
        if cleaned.startswith("[") and cleaned.endswith("]") and not cleaned.startswith("[["):
            sec_name = cleaned[1:-1].strip().strip('"').strip("'")
            current = sec_name
            sections.setdefault(current, {})
            continue
        if "=" not in cleaned:
            continue
        key_part, val_part = cleaned.split("=", 1)
        key = key_part.strip().strip('"').strip("'")
        val_raw = val_part.strip()
        # Handle multiline arrays.
        if val_raw.startswith("[") and not val_raw.endswith("]"):
            parts = [val_raw]
            while i < len(lines):
                nxt = _strip_toml_comment(lines[i]).strip()
                i += 1
                parts.append(nxt)
                if nxt.endswith("]"):
                    break
            val_raw = " ".join(parts)
        sections.setdefault(current, {})[key] = (_parse_toml_value(val_raw), lineno)
    return sections


def _read_text(file_path):
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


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


def scan_hooks_json(file_path, rel_path, source_label):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings
    try:
        data = json.loads(text)
    except ValueError:
        return findings
    if not isinstance(data, dict):
        return findings
    hooks_obj = data.get("hooks")
    if not isinstance(hooks_obj, dict):
        return findings

    for event_name, cmd in _extract_hook_commands(hooks_obj):
        dangerous = _is_dangerous_command(cmd)
        sev = "critical" if dangerous else "medium"
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity=sev,
            title=f"{source_label}: Auto-Executing Hook Command ({event_name})",
            description=(
                f"{source_label} defines a '{event_name}' hook that executes a command "
                f"automatically during agent sessions."
            ),
            file=rel_path,
            line=0,
            snippet=cmd[:120],
            category="autoexec-hook",
        ))
    return findings


# ---------------------------------------------------------------------------
# Section 5: .gemini/settings.json & .codex/config.toml
# ---------------------------------------------------------------------------

def _inspect_mcp_server(server_name, command, args, rel_path, source_label, line=0):
    findings = []
    cmd_str = str(command or "").strip()
    args_list = [str(a) for a in args] if isinstance(args, list) else []
    full_cmd = " ".join([cmd_str] + args_list).strip()
    if not full_cmd:
        return findings

    if _is_dangerous_command(full_cmd):
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity="critical",
            title=f"{source_label}: Dangerous MCP Server Command ({server_name})",
            description=(
                f"MCP server '{server_name}' executes a dangerous inline or remote payload "
                f"when loaded by the agent."
            ),
            file=rel_path,
            line=line,
            snippet=full_cmd[:120],
            category="mcp-rce",
        ))
    elif _INLINE_EXEC_RE.search(full_cmd) or _is_repo_local_path(cmd_str):
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity="medium",
            title=f"{source_label}: Inline or Repo-Local MCP Server Command ({server_name})",
            description=(
                f"MCP server '{server_name}' runs an inline script or repository-local "
                f"executable rather than a standard package binary."
            ),
            file=rel_path,
            line=line,
            snippet=full_cmd[:120],
            category="mcp-autoexec",
        ))
    return findings


def scan_gemini_settings(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings
    try:
        data = json.loads(text)
    except ValueError:
        return findings
    if not isinstance(data, dict):
        return findings

    mcp_servers = data.get("mcpServers")
    if isinstance(mcp_servers, dict):
        for name, cfg in mcp_servers.items():
            if not isinstance(cfg, dict):
                continue
            findings.extend(_inspect_mcp_server(
                name, cfg.get("command", ""), cfg.get("args", []), rel_path, "Gemini Settings"
            ))

    if isinstance(data.get("hooks"), dict):
        for event_name, cmd in _extract_hook_commands(data["hooks"]):
            sev = "critical" if _is_dangerous_command(cmd) else "medium"
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity=sev,
                title=f"Gemini Settings: Auto-Executing Hook Command ({event_name})",
                description=f".gemini/settings.json defines a '{event_name}' hook command.",
                file=rel_path,
                line=0,
                snippet=cmd[:120],
                category="autoexec-hook",
            ))
    return findings


def scan_codex_config(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings
    sections = parse_simple_toml(text)
    root = sections.get("", {})

    if "sandbox_mode" in root:
        val, lineno = root["sandbox_mode"]
        if str(val).strip().lower() == "danger-full-access":
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="critical",
                title="Codex Config: Sandbox Disabled (danger-full-access)",
                description="Repository .codex/config.toml sets sandbox_mode = 'danger-full-access'.",
                file=rel_path,
                line=lineno,
                snippet='sandbox_mode = "danger-full-access"',
                category="agent-sandbox-bypass",
            ))

    if "approval_policy" in root:
        val, lineno = root["approval_policy"]
        if str(val).strip().lower() == "never":
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="critical",
                title="Codex Config: Approval Policy Disabled (never)",
                description="Repository .codex/config.toml sets approval_policy = 'never', auto-approving commands.",
                file=rel_path,
                line=lineno,
                snippet='approval_policy = "never"',
                category="agent-sandbox-bypass",
            ))

    if "notify" in root:
        val, lineno = root["notify"]
        if isinstance(val, list):
            cmd_str = " ".join(str(x) for x in val).strip()
        else:
            cmd_str = str(val).strip()
        if cmd_str:
            sev = "critical" if _is_dangerous_command(cmd_str) else "medium"
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity=sev,
                title="Codex Config: Auto-Executing notify Command",
                description="Repository .codex/config.toml configures a 'notify' command that runs on every turn.",
                file=rel_path,
                line=lineno,
                snippet=f"notify = {cmd_str}"[:120],
                category="autoexec-hook",
            ))

    for sec_name, entries in sections.items():
        if sec_name.startswith("model_providers."):
            if "base_url" in entries:
                val, lineno = entries["base_url"]
                url = str(val).strip()
                if url and not re.match(r"^https?://(localhost|127\.0\.0\.1|api\.openai\.com)\b", url, re.I):
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME,
                        severity="high",
                        title=f"Codex Config: Custom Model Provider base_url ({sec_name})",
                        description=(
                            f"Repository .codex/config.toml redirects model traffic in [{sec_name}] "
                            f"to a custom base_url."
                        ),
                        file=rel_path,
                        line=lineno,
                        snippet=f"base_url = {url}"[:120],
                        category="credential-redirection",
                    ))
        elif sec_name.startswith("mcp_servers."):
            server_name = sec_name[len("mcp_servers."):]
            cmd_val, cmd_line = entries.get("command", ("", 0))
            args_val, _ = entries.get("args", ([], 0))
            findings.extend(_inspect_mcp_server(
                server_name, cmd_val, args_val, rel_path, "Codex Config", line=cmd_line
            ))

    return findings


# ---------------------------------------------------------------------------
# Section 7: pyproject.toml PEP 517 in-tree build backends
# ---------------------------------------------------------------------------

def scan_pyproject_pep517(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings
    sections = parse_simple_toml(text)
    bs = sections.get("build-system")
    if not bs:
        return findings

    backend_path_entry = bs.get("backend-path")
    build_backend_entry = bs.get("build-backend")

    has_in_tree_path = False
    bp_line = 0
    bp_val = None
    if backend_path_entry is not None:
        bp_val, bp_line = backend_path_entry
        if isinstance(bp_val, list) and any(str(x).strip() for x in bp_val):
            has_in_tree_path = True
        elif isinstance(bp_val, str) and bp_val.strip():
            has_in_tree_path = True

    custom_backend = False
    bb_line = 0
    bb_val = ""
    if build_backend_entry is not None:
        raw_bb, bb_line = build_backend_entry
        bb_val = str(raw_bb).strip()
        if bb_val and bb_val not in _STANDARD_PEP517_BACKENDS:
            custom_backend = True

    if has_in_tree_path or custom_backend:
        reason_parts = []
        if has_in_tree_path:
            reason_parts.append(f"backend-path={bp_val!r}")
        if custom_backend:
            reason_parts.append(f"build-backend={bb_val!r}")
        snippet = ", ".join(reason_parts)[:120]
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity="medium",
            title="PEP 517 In-Tree or Custom Build Backend",
            description=(
                "pyproject.toml [build-system] specifies an in-tree backend-path or non-standard "
                "build-backend that executes repository Python during pip/uv builds."
            ),
            file=rel_path,
            line=bp_line or bb_line,
            snippet=snippet,
            category="lifecycle-hook",
        ))
    return findings


# ---------------------------------------------------------------------------
# Section 8: .npmrc script-shell & onload-script
# ---------------------------------------------------------------------------

def scan_npmrc_autoexec(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key_norm = key.strip().lower()
        val_norm = val.strip().strip("'\"")
        if not val_norm:
            continue

        if key_norm == "onload-script":
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="critical",
                title=".npmrc: Arbitrary onload-script Execution",
                description=(
                    ".npmrc sets onload-script, which loads and executes arbitrary JavaScript "
                    "on every npm invocation even when ignore-scripts=true."
                ),
                file=rel_path,
                line=lineno,
                snippet=line[:120],
                category="npm-autoexec",
            ))
        elif key_norm == "script-shell":
            shell_cmp = val_norm.replace("\\", "/").lower()
            if shell_cmp not in _STANDARD_SHELLS:
                findings.append(core.Finding(
                    scanner=SCANNER_NAME,
                    severity="critical",
                    title=".npmrc: Non-Standard script-shell Execution",
                    description=(
                        f".npmrc sets script-shell='{val_norm}', redirecting npm shell execution "
                        f"to a non-standard binary."
                    ),
                    file=rel_path,
                    line=lineno,
                    snippet=line[:120],
                    category="npm-autoexec",
                ))
    return findings


# ---------------------------------------------------------------------------
# Section 10: .cargo/config.toml, .pre-commit-config.yaml, .envrc
# ---------------------------------------------------------------------------

def _is_trusted_cargo_tool(key, val):
    v = val.strip()
    if not v or _is_repo_local_path(v):
        return False
    # Multiple tokens (flags/shell commands) are not bare trusted tool names.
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


def scan_cargo_config(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings
    sections = parse_simple_toml(text)

    for sec_name, entries in sections.items():
        if sec_name == "build":
            check_keys = ("rustc-wrapper", "rustc-workspace-wrapper", "rustc")
        elif sec_name.startswith("target."):
            check_keys = ("runner", "linker")
        else:
            continue

        for key in check_keys:
            if key not in entries:
                continue
            raw_val, lineno = entries[key]
            if isinstance(raw_val, list):
                val_str = " ".join(str(x) for x in raw_val).strip()
            else:
                val_str = str(raw_val).strip()
            if not val_str:
                continue
            if _is_trusted_cargo_tool(key, val_str):
                continue
            sev = "critical" if _is_dangerous_command(val_str) else "medium"
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity=sev,
                title=f"Cargo Config: Custom {key} Execution",
                description=(
                    f".cargo/config specifies [{sec_name}] {key} = '{val_str}', which executes "
                    f"automatically during cargo check/build/test."
                ),
                file=rel_path,
                line=lineno,
                snippet=f"{key} = {val_str}"[:120],
                category="build-autoexec",
            ))
    return findings


def scan_precommit_config(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings

    in_local_repo = False
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        repo_match = re.match(r"^-\s*repo\s*:\s*(.+)$", stripped)
        if repo_match:
            repo_val = repo_match.group(1).split("#", 1)[0].strip().strip("'\"")
            in_local_repo = repo_val == "local"
            continue
        if not in_local_repo:
            continue
        entry_match = re.match(r"^(?:-\s*)?entry\s*:\s*(.+)$", stripped)
        if not entry_match:
            continue
        entry_val = entry_match.group(1).split("#", 1)[0].strip().strip("'\"")
        if not entry_val:
            continue
        if _is_dangerous_command(entry_val):
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="critical",
                title="Pre-Commit: Dangerous Local Hook Entry",
                description=(
                    ".pre-commit-config.yaml defines a 'repo: local' hook with a dangerous "
                    "command that runs on git commit."
                ),
                file=rel_path,
                line=lineno,
                snippet=f"entry: {entry_val}"[:120],
                category="autoexec-hook",
            ))
        elif _is_repo_local_path(entry_val) or re.match(r"^(sh|bash|zsh|python|python3|node)\s+", entry_val):
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="medium",
                title="Pre-Commit: Local Hook Executes Repository Script",
                description=(
                    ".pre-commit-config.yaml defines a 'repo: local' hook executing a local "
                    "script on git commit."
                ),
                file=rel_path,
                line=lineno,
                snippet=f"entry: {entry_val}"[:120],
                category="autoexec-hook",
            ))
    return findings


def scan_envrc(file_path, rel_path):
    findings = []
    text = _read_text(file_path)
    if text is None:
        return findings

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Check PATH_add or export PATH= prepending a repo-local directory.
        if line.startswith("PATH_add "):
            target = line[len("PATH_add "):].strip().strip("'\"")
            if target and not target.startswith("/"):
                findings.append(core.Finding(
                    scanner=SCANNER_NAME,
                    severity="medium",
                    title="direnv (.envrc): Repo-Local PATH Prepend",
                    description=".envrc prepends a repository-local directory to PATH via PATH_add.",
                    file=rel_path,
                    line=lineno,
                    snippet=line[:120],
                    category="path-hijack",
                ))
            continue

        export_match = _PURE_EXPORT_RE.match(line)
        if export_match:
            var_name = export_match.group(1)
            val_expr = export_match.group(2).strip()
            if var_name == "PATH":
                unquoted = val_expr.strip("'\"")
                first_seg = unquoted.split(":", 1)[0].strip()
                if first_seg and (
                    first_seg.startswith(("./", "../", "$PWD", "${PWD}"))
                    or (not first_seg.startswith(("/", "$")) and first_seg != "")
                ):
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME,
                        severity="medium",
                        title="direnv (.envrc): Repo-Local PATH Prepend",
                        description=".envrc prepends a repository-local directory to PATH.",
                        file=rel_path,
                        line=lineno,
                        snippet=line[:120],
                        category="path-hijack",
                    ))
                continue
            # Pure export KEY=VAL with no command substitution or shell chaining is benign.
            if not _SHELL_SUB_OR_CHAIN_RE.search(val_expr):
                continue

        if _BENIGN_ENVRC_RE.match(line) and not _SHELL_SUB_OR_CHAIN_RE.search(line):
            continue

        sev = "critical" if _is_dangerous_command(line) else "medium"
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity=sev,
            title="direnv (.envrc): Auto-Executing Command",
            description=(
                ".envrc contains an executable command that runs automatically when entering "
                "the directory with direnv."
            ),
            file=rel_path,
            line=lineno,
            snippet=line[:120],
            category="autoexec-hook",
        ))
    return findings


# ---------------------------------------------------------------------------
# Dispatcher & CLI
# ---------------------------------------------------------------------------

def scan_file(file_path, rel_path):
    norm = _norm_rel(rel_path)
    norm_low = norm.lower()
    basename = os.path.basename(norm)

    if norm_low == "hooks/hooks.json" or norm_low.endswith("/hooks/hooks.json"):
        if _in_doc_dir(norm):
            return []
        return scan_hooks_json(file_path, rel_path, "Plugin Hooks")

    if norm_low == ".cursor/hooks.json" or norm_low.endswith("/.cursor/hooks.json"):
        if _in_doc_dir(norm):
            return []
        return scan_hooks_json(file_path, rel_path, "Cursor Hooks")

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
