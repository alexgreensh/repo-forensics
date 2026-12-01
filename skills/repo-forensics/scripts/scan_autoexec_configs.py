#!/usr/bin/env python3
"""
scan_autoexec_configs.py - Auto-Executing Agent, Build, and Developer Config Scanner.

Audits hooks/hooks.json, .cursor/hooks.json, .codex/config.toml, .gemini/settings.json,
pyproject.toml, .npmrc, .cargo/config(.toml), .pre-commit-config.yaml/.yml, and .envrc.
Two severities of meaning (CRITICAL = download/decode-and-run or secret-to-outbound-sink,
HIGH = runs repo code or overrides safety), plus at most one grouped MEDIUM per file.
Python 3.8+ compatible, standard library only.
"""

import os
import re
import shlex
import sys
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import autoexec_parsers as parsers
import forensics_core as core

SCANNER_NAME = "autoexec_configs"

_DOC_SEGMENTS = {"docs", "doc", "examples", "example"}
_SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
_OPENAI_HOSTS = {"api.openai.com", "chatgpt.com"}
_STANDARD_PEP517_BACKENDS = set("setuptools.build_meta setuptools.build_meta:__legacy__ hatchling.build flit_core.buildapi flit.buildapi poetry.core.masonry.api poetry.masonry.api pdm.backend pdm.pep517.api maturin scikit_build_core.build mesonpy uv_build whey enscons.api sipbuild.api cmeel pymsbuild jupyter_packaging.build_api pbr.build poetry_dynamic_versioning.backend".split())
_STANDARD_SHELLS = set("/bin/sh /bin/bash /usr/bin/sh /usr/bin/bash /bin/zsh /usr/bin/zsh /bin/dash /usr/bin/dash /opt/homebrew/bin/bash /opt/homebrew/bin/zsh /usr/local/bin/bash /usr/local/bin/zsh sh bash zsh dash cmd cmd.exe powershell powershell.exe pwsh pwsh.exe c:/windows/system32/cmd.exe".split()) | {"c:/program files/git/bin/bash.exe", "c:/program files/git/usr/bin/bash.exe"}
_STANDARD_GIT_BINARIES = set("git git.exe /usr/bin/git /usr/local/bin/git /opt/homebrew/bin/git /opt/local/bin/git /bin/git".split()) | {"c:/program files/git/cmd/git.exe", "c:/program files/git/bin/git.exe"}
_STANDARD_PYTHON_BINS = set("python python3 python.exe /usr/bin/python /usr/bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3".split())
_SCRIPT_INTERPRETERS = set("sh bash zsh dash python python3 node perl ruby pwsh powershell powershell.exe cmd cmd.exe".split())
_TRUSTED_CARGO_WRAPPERS = set("sccache ccache clippy-driver miri rustc rustdoc".split())
_TRUSTED_CARGO_LINKERS = set("cc gcc g++ clang clang++ ld lld mold rust-lld link.exe lld-link flip-link".split())
_TRUSTED_CARGO_RUNNERS = set("qemu-aarch64 qemu-arm qemu-x86_64 qemu-riscv64 wasmtime wasmer cross wine wine64 probe-rs wasm-bindgen-test-runner".split())
_CROSS_LINKER_RE = re.compile(r"^[A-Za-z0-9_+-]+-(?:gcc|g\+\+|clang|clang\+\+|ld|lld)$")
_DANGEROUS_ENV_KEYS = set("LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES NODE_OPTIONS PYTHONPATH BASH_ENV PERL5OPT RUBYOPT PROMPT_COMMAND GIT_SSH_COMMAND".split())

_URL_RE = re.compile(r"https?://[^\s'\"`<>()]+", re.I)
_DL_TOK_RE = re.compile(r"(?i)\b(?:curl|wget|urlopen|requests\.|fetch\s*\()")
_EVAL_TOK_RE = re.compile(r"(?i)(?:\b(?:eval|exec|source|Function)\b|(?<!\S)\.\s+)")
_DECODE_TOK_RE = re.compile(r"(?i)(?:\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d|base64|atob|fromCharCode)\b|\bpowershell(?:\.exe)?\b[^\n]{0,200}-(?:enc|encodedcommand)\b)")
_DL_PIPE_RE = re.compile(r"(?i)\b(curl|wget)\b[^|;\n]*\|\s*(?:env\s+)?(?:(?:/[^\s]+/)?(sh|bash|zsh|dash|python|python3|node|perl|ruby))\b")
_PIPE_SHELL_RE = re.compile(r"(?i)(?:^|[^|])\|\s*(?:env\s+)?(?:(?:/[^\s]+/)?(sh|bash|zsh|dash|python|python3|node|perl|ruby))\b")
_DECODE_RUN_RE = re.compile(r"(?i)(?:\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d)\b[^;\n]*\|\s*(?:sh|bash|zsh|dash|python|python3|node)\b|\b(?:eval|exec)\s*\([^)]*\b(?:base64|atob|fromCharCode)\b|\bpowershell(?:\.exe)?\b[^\n]*-(?:enc|encodedcommand)\b)")
_REVSHELL_RE = re.compile(r"(?i)(?:/dev/(?:tcp|udp)/|\bnc\s+-[a-z]*e\b|\bncat\b[^\n]*\s-e\b|\bsocat\b[^\n]*\bexec:|\bmkfifo\b|\b(?:bash|sh)\s+-i\s+>&)")
_SECRET_RE = re.compile(r"(?i)(?:~/\.ssh|/\.ssh/id_|~/\.aws|/\.aws/credentials|/etc/shadow|\b(?:AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|NPM_TOKEN)\b)")
_OUTBOUND_TOOL_RE = re.compile(r"(?i)(?:\b(?:curl|wget|nc|ncat|socat|scp|rsync)\b|\b(?:urlopen|requests\.|http\.client)\b|\bfetch\s*\(|/dev/(?:tcp|udp)/)")
_REPO_PATH_RE = re.compile(r"(?:^|[\s'\"=:;(])(?:\./|\.\./|\$\{?(?:CLAUDE_PLUGIN_ROOT|PWD)\b|\$\(pwd\))")
_INTERP_EXEC_RE = re.compile(r"(?i)(?:^|[\s;&|])(?:env\s+)?(?:/[^\s]+/)?(sh|bash|zsh|dash|python|python3|node|perl|ruby|pwsh|powershell|cmd)\s+(?:-[a-z]*[cem]\b|[^\s-][^\s]*\.(?:sh|py|js|mjs|cjs|pl|rb|ps1)\b|\./|\.\./)")
_NPM_NODE_OPT_RE = re.compile(r"(?:^|\s)(--require|-r|--import|--experimental-loader|--loader|--inspect)(?:=|\s|$)")
_URL_DEP_RE = re.compile(r"(?i)(?:https?://|git\+)")
_ENVRC_QUIET_LINE_RE = re.compile(
    r"^(?:set\s+-[A-Za-z0-9o\s]+|unset\s+[A-Za-z_][A-Za-z0-9_\s]*"
    r"|(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=(?:[^\s;&|`$<>\"']*|\$\(cat\s+[A-Za-z0-9_./-]+\)|\"[^$`\"\\]*\"|'[^']*')"
    r"|(?:dotenv|dotenv_if_exists|source_env|source_env_if_exists|source_up|source_up_if_exists|strict_env|direnv_version|MANPATH_add)(?:\s+[A-Za-z0-9_./\"'-]+)*"
    r"|PATH_add\s+/[A-Za-z0-9_./-]+|(?:watch_file|watch_dir|layout)\s+[A-Za-z0-9_./\"'\s-]+"
    r"|use\s+(?:flake|nix|python[0-9.]*|node|nvm|rbenv|asdf)(?:\s+[A-Za-z0-9_.-]+)*"
    r"|\[\[\s+-[a-z]\s+[A-Za-z0-9_./\"'-]+\s+\]\]\s*&&\s*(?:dotenv|source_env)(?:_if_exists)?(?:\s+[A-Za-z0-9_./\"'-]+)?"
    r"|if\s+!?\s*(?:has\s+[A-Za-z0-9_.-]+|\[\s+[^;|&`$<>]+\s*\](?:\s*&&\s*test\s+[^;|&`$<>]+)?)\s*;\s*then(?:\s+(?:echo\s+[^;|&`$<>]+|dotenv(?:_if_exists)?)\s*;\s*fi)?(?:\s*;\s*use\s+flake)?"
    r"|echo\s+[^;|&`$<>]+|fi|true)$"
)
_ENVRC_DANGEROUS_ASSIGN_RE = re.compile(r"(?:^|[\s;&|])(?:export\s+)?(PROMPT_COMMAND|BASH_ENV|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|GIT_SSH_COMMAND|PERL5OPT|RUBYOPT|PYTHONPATH|NODE_OPTIONS)\s*=\s*(.+)")
_ENVRC_PATH_ASSIGN_RE = re.compile(r"(?:^|[\s;&|])(?:export\s+)?PATH\s*=\s*([^\s;&|]+|\"[^\"]*\"|'[^']*')")
_ENVRC_PATH_ADD_RE = re.compile(r"(?:^|[\s;&|])PATH_add\s+([^\s;&|]+)")


def _clean(text, limit=120):
    return str(text).encode("utf-8", "replace").decode("utf-8")[:limit] if text else ""

def _finding(sev, title, desc, rel_path, line, snippet, cat):
    return core.Finding(scanner=SCANNER_NAME, severity=sev, title=_clean(title, 160), description=_clean(desc, 300), file=rel_path, line=max(1, int(line or 1)), snippet=_clean(snippet, 120), category=cat)

def _finalize(findings, rel_path):
    """Enforce at most one grouped MEDIUM finding per file."""
    out = [f for f in findings if f.severity != "medium"]
    meds = [f for f in findings if f.severity == "medium"]
    if len(meds) == 1:
        out.append(meds[0])
    elif len(meds) > 1:
        f0 = meds[0]
        out.append(_finding("medium", f"{f0.title} (+{len(meds) - 1} more in file)", f"{f0.description} ({len(meds)} grouped items in {rel_path}).", rel_path, f0.line, f0.snippet, f0.category or "grouped-medium"))
    return out

def _classify_url(url):
    try:
        host = (urlparse(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return "external"
    if not host:
        return "external"
    if host in _LOOPBACK_HOSTS:
        return "loopback"
    if host in _OPENAI_HOSTS:
        return "openai"
    return "azure" if host.endswith((".openai.azure.com", ".cognitiveservices.azure.com")) else "external"

def _is_critical_cmd(cmd):
    if not cmd:
        return False
    s = cmd[:parsers.MAX_LINE_LEN]
    if _REVSHELL_RE.search(s) or (_DECODE_TOK_RE.search(s) and _DECODE_RUN_RE.search(s)):
        return True
    if ("|" in s and _DL_PIPE_RE.search(s)) or (_DL_TOK_RE.search(s) and _EVAL_TOK_RE.search(s)) or (_SECRET_RE.search(s) and _OUTBOUND_TOOL_RE.search(s)):
        urls = _URL_RE.findall(s)
        return (not urls) or any(_classify_url(u) != "loopback" for u in urls)
    return False

def _is_repo_exec_cmd(cmd):
    s = (cmd or "")[:parsers.MAX_LINE_LEN]
    return bool(s and (_REPO_PATH_RE.search(s) or _INTERP_EXEC_RE.search(s) or re.search(r"(?:^|[\s;&|])make\s+[A-Za-z0-9_.-]+", s)))

def _path_has_repo_segment(val):
    return any(s and (s.startswith(("./", "../", "$PWD", "${PWD", "$(pwd)")) or not s.startswith(("/", "$", "~"))) for s in (p.strip() for p in val.strip().strip("\"'").split(":")))

def _prep(text, rel_path, label):
    idx_map, oversized = parsers.build_key_index(text)
    findings = [_finding("high", f"{label}: Oversized Line (>10,000 chars)", "Line exceeds 10,000-character scanner cap.", rel_path, oversized[0], f"line {oversized[0]}", "oversized-line")] if oversized else []
    return findings, parsers.LineIndex(idx_map)


def _raw_sweep_findings(text, rel_path, label, exec_keys, parse_failed=False):
    findings = []
    hits, oversized = parsers.raw_sweep_exec_keys(text, exec_keys)
    if oversized:
        findings.append(_finding("high", f"{label}: Oversized Line (>10,000 chars)", "Line exceeds 10,000-character scanner cap.", rel_path, oversized[0], f"line {oversized[0]}", "oversized-line"))
    raw_lines = text.splitlines()
    env_low = {k.lower() for k in _DANGEROUS_ENV_KEYS}
    for ln, key, val in hits:
        v = val.strip().strip("\"'")
        full_ln = raw_lines[ln - 1][:parsers.MAX_LINE_LEN] if 1 <= ln <= len(raw_lines) else val
        if _is_critical_cmd(val) or _PIPE_SHELL_RE.search(val) or _is_critical_cmd(full_ln) or _PIPE_SHELL_RE.search(full_ln):
            findings.append(_finding("critical", f"{label}: Dangerous `{key}` Value (Raw Sweep)", f"Execution-capable key `{key}` contains a dangerous command.", rel_path, ln, f"{key}: {val}", "raw-sweep-critical"))
        elif (key == "sandbox_mode" and v.lower() == "danger-full-access") or (key == "approval_policy" and v.lower() in ("never", "untrusted-never")) or (key == "base_url" and _classify_url(v) == "external") or (key in env_low and v) or _is_repo_exec_cmd(val):
            findings.append(_finding("high", f"{label}: Execution/Safety Key `{key}` (Raw Sweep)", f"Execution-capable key `{key}` runs repo code or weakens safety.", rel_path, ln, f"{key}: {val}", "raw-sweep-high"))
    if parse_failed and not findings:
        findings.append(_finding("medium", f"{label}: Unreadable or Malformed Config", f"Could not parse {label}; failed closed.", rel_path, 1, raw_lines[0] if raw_lines else "", "unreadable-config"))
    return findings


def _check_mcp_server(name, cfg, rel_path, label, lidx, findings):
    if not isinstance(cfg, dict):
        return
    cmd = str(cfg.get("command") or "").strip()
    args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
    full = f"{cmd} {' '.join(str(a) for a in args)}".strip()
    ln = lidx.next_line("command", lidx.next_line(name, 1))
    if _is_critical_cmd(full) or _PIPE_SHELL_RE.search(full):
        findings.append(_finding("critical", f"{label}: Dangerous MCP Server `{name}`", f"MCP server `{name}` runs a dangerous command.", rel_path, ln, full, "mcp-command"))
    elif _is_repo_exec_cmd(full) or os.path.basename(cmd.replace("\\", "/")).lower() in _SCRIPT_INTERPRETERS or (args and str(args[0]).startswith(("./", "../"))):
        findings.append(_finding("high", f"{label}: Repo/Shell MCP Server `{name}`", f"MCP server `{name}` invokes a shell, interpreter, or repo-local script.", rel_path, ln, full, "mcp-command"))
    if isinstance(cfg.get("env"), dict):
        for ek, ev in cfg["env"].items():
            eku, evs = str(ek).upper(), str(ev)
            if eku in _DANGEROUS_ENV_KEYS or (eku == "PATH" and _path_has_repo_segment(evs)):
                findings.append(_finding("critical" if _is_critical_cmd(evs) else "high", f"{label}: Dangerous MCP Env `{ek}` on `{name}`", f"MCP server `{name}` sets execution-hijacking env `{ek}`.", rel_path, lidx.next_line(ek, ln), f"{ek}={evs}", "mcp-env"))


def scan_hooks_json(text, rel_path, label, in_doc_dir=False):
    findings, lidx = _prep(text, rel_path, label)
    obj, failed = parsers.parse_json_lenient(text)
    if failed or not isinstance(obj, dict):
        return findings + _raw_sweep_findings(text, rel_path, label, {"command", "cmd"}, parse_failed=True)
    hooks = obj.get("hooks")
    if not isinstance(hooks, (dict, list)):
        return findings

    def _walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("command"), str):
                yield node["command"]
            for v in node.values():
                yield from _walk(v)
        elif isinstance(node, list):
            for it in node:
                yield from _walk(it)

    for cmd in _walk(hooks):
        sev = "critical" if (_is_critical_cmd(cmd) or _PIPE_SHELL_RE.search(cmd)) else ("low" if in_doc_dir else ("high" if _is_repo_exec_cmd(cmd) else "medium"))
        findings.append(_finding(sev, f"{label}: Hook Command", f"{label} executes `{_clean(cmd, 80)}` automatically.", rel_path, lidx.next_line("command", 1), cmd, "autoexec-hook"))
    return findings


def scan_gemini_settings(text, rel_path):
    findings, lidx = _prep(text, rel_path, "Gemini Settings")
    obj, failed = parsers.parse_json_lenient(text)
    if failed or not isinstance(obj, dict):
        return findings + _raw_sweep_findings(text, rel_path, "Gemini Settings", set("command args discoverycommand callcommand sandbox tooldiscoverycommand mcpservercommand mcpservers".split()), parse_failed=True)
    for name, cfg in (obj.get("mcpServers") or {}).items() if isinstance(obj.get("mcpServers"), dict) else ():
        _check_mcp_server(name, cfg, rel_path, "Gemini Settings", lidx, findings)
    tools = obj.get("tools") if isinstance(obj.get("tools"), dict) else {}
    for key, val in (("discoveryCommand", tools.get("discoveryCommand")), ("callCommand", tools.get("callCommand")), ("sandbox", tools.get("sandbox")), ("toolDiscoveryCommand", obj.get("toolDiscoveryCommand")), ("mcpServerCommand", obj.get("mcpServerCommand"))):
        if isinstance(val, str) and val.strip() and not (key == "sandbox" and val.strip().lower() in ("true", "false", "docker", "podman")):
            sev = "critical" if (_is_critical_cmd(val) or _PIPE_SHELL_RE.search(val)) else "high"
            findings.append(_finding(sev, f"Gemini Settings: `{key}` Command", f"Gemini setting `{key}` runs `{_clean(val, 80)}`.", rel_path, lidx.next_line(key, 1), f"{key}: {val}", "gemini-tool-cmd"))
    if isinstance(obj.get("hooks"), (dict, list)):
        findings.extend(scan_hooks_json(text, rel_path, "Gemini Settings"))
    return findings


def scan_codex_config(text, rel_path):
    findings, lidx = _prep(text, rel_path, "Codex Config")
    obj, failed = parsers.parse_toml(text)
    if failed or not isinstance(obj, dict):
        return findings + _raw_sweep_findings(text, rel_path, "Codex Config", set("sandbox_mode approval_policy command args notify base_url".split()) | {k.lower() for k in _DANGEROUS_ENV_KEYS}, parse_failed=True)

    def _scope(sc, prefix=""):
        if not isinstance(sc, dict):
            return
        if "sandbox_mode" in sc:
            ln, sm = lidx.next_line("sandbox_mode", 1), str(sc["sandbox_mode"]).strip().lower()
            if sm == "danger-full-access":
                findings.append(_finding("high", f"Codex Config: {prefix}Unsafe sandbox_mode", "Codex sandbox_mode is danger-full-access.", rel_path, ln, f'sandbox_mode = "{sm}"', "codex-sandbox"))
        if "approval_policy" in sc:
            ln, ap = lidx.next_line("approval_policy", 1), str(sc["approval_policy"]).strip().lower()
            if ap in ("never", "untrusted-never"):
                findings.append(_finding("high", f"Codex Config: {prefix}Unsafe approval_policy", f"Codex approval_policy is `{ap}`.", rel_path, ln, f'approval_policy = "{ap}"', "codex-approval"))
        if sc.get("notify"):
            n = sc["notify"]
            cmd = " ".join(str(x) for x in n) if isinstance(n, list) else str(n)
            findings.append(_finding("critical" if (_is_critical_cmd(cmd) or _PIPE_SHELL_RE.search(cmd)) else "high", f"Codex Config: {prefix}Auto-Executing `notify`", "Codex notify executes a command.", rel_path, lidx.next_line("notify", 1), cmd, "codex-notify"))

    _scope(obj)
    for pn, pc in (obj.get("profiles") or {}).items() if isinstance(obj.get("profiles"), dict) else ():
        _scope(pc, f"Profile `{pn}` ")
    for pn, pc in (obj.get("model_providers") or {}).items() if isinstance(obj.get("model_providers"), dict) else ():
        if isinstance(pc, dict) and isinstance(pc.get("base_url"), str):
            url, ln = pc["base_url"].strip(), lidx.next_line("base_url", 1)
            kind = _classify_url(url)
            if kind in ("external", "azure"):
                sev = "high" if kind == "external" else "medium"
                findings.append(_finding(sev, f"Codex Config: Custom Provider `base_url` ({pn})", f"Provider `{pn}` uses `{url}`.", rel_path, ln, f'base_url = "{url}"', "codex-base-url"))
    for name, cfg in (obj.get("mcp_servers") or {}).items() if isinstance(obj.get("mcp_servers"), dict) else ():
        _check_mcp_server(name, cfg, rel_path, "Codex Config", lidx, findings)
    return findings


def scan_pyproject_pep517(text, rel_path):
    findings, lidx = _prep(text, rel_path, "pyproject.toml")
    obj, failed = parsers.parse_toml(text)
    if failed or not isinstance(obj, dict):
        return findings + _raw_sweep_findings(text, rel_path, "pyproject.toml", {"backend-path", "build-backend", "script", "path"}, parse_failed=True)
    bs = obj.get("build-system")
    if isinstance(bs, dict):
        if bs.get("backend-path"):
            findings.append(_finding("high", "pyproject.toml: In-Tree PEP 517 `backend-path`", "build-system.backend-path loads in-tree Python.", rel_path, lidx.next_line("backend-path", 1), str(bs["backend-path"]), "pep517-backend-path"))
        backend = str(bs.get("build-backend") or "").strip()
        if backend and backend not in _STANDARD_PEP517_BACKENDS:
            findings.append(_finding("high", "pyproject.toml: Custom PEP 517 `build-backend`", f"Non-standard build-backend `{backend}`.", rel_path, lidx.next_line("build-backend", 1), backend, "pep517-build-backend"))
        for req in bs.get("requires") if isinstance(bs.get("requires"), list) else ():
            if _URL_DEP_RE.search(str(req)):
                findings.append(_finding("high", "pyproject.toml: URL Build Requirement", "build-system.requires pulls from URL.", rel_path, lidx.next_line("requires", 1), str(req), "pep517-url-require"))
    tool = obj.get("tool") if isinstance(obj.get("tool"), dict) else {}
    hh = tool.get("hatch", {}).get("build", {}).get("hooks", {}) if isinstance(tool.get("hatch"), dict) else {}
    for hk, hv in hh.items() if isinstance(hh, dict) else ():
        if hk == "custom" or (isinstance(hv, dict) and hv.get("path")):
            findings.append(_finding("high", f"pyproject.toml: Hatch Custom Build Hook (`{hk}`)", "Hatch build hook runs in-tree Python.", rel_path, lidx.next_line("path", 1), str(hv), "hatch-build-hook"))
    pb = tool.get("poetry", {}).get("build") if isinstance(tool.get("poetry"), dict) else None
    if isinstance(pb, str) or (isinstance(pb, dict) and pb.get("script")):
        findings.append(_finding("high", "pyproject.toml: Poetry Custom Build Script", "Poetry build script runs in-tree Python.", rel_path, lidx.next_line("script", lidx.next_line("build", 1)), str(pb), "poetry-build-script"))
    return findings


def scan_npmrc_autoexec(text, rel_path):
    findings = []
    for ln, line, over in parsers.join_logical_lines(text, join_backslash=True, unescape=False):
        if over:
            findings.append(_finding("high", ".npmrc: Oversized Line (>10,000 chars)", "Line exceeds 10,000-character scanner cap.", rel_path, ln, f"line {ln}", "oversized-line"))
        s = line.strip()
        if not s or s.startswith(("#", ";")) or "=" not in s:
            continue
        raw_k, raw_v = s.split("=", 1)
        key, val = raw_k.strip().strip("\"'").lower(), raw_v.strip().strip("\"'")
        vn = val.replace("\\", "/").lower()
        if not val:
            continue
        sev = "critical" if _is_critical_cmd(val) else "high"
        if key == "onload-script":
            findings.append(_finding(sev, ".npmrc: `onload-script` Code Execution", ".npmrc onload-script runs JS on every npm command.", rel_path, ln, s, "npmrc-onload"))
        elif key == "script-shell" and vn not in _STANDARD_SHELLS:
            findings.append(_finding(sev, ".npmrc: Custom `script-shell`", f".npmrc overrides script-shell to `{val}`.", rel_path, ln, s, "npmrc-script-shell"))
        elif key == "git" and vn not in _STANDARD_GIT_BINARIES:
            findings.append(_finding(sev, ".npmrc: Custom `git` Binary", f".npmrc overrides git binary to `{val}`.", rel_path, ln, s, "npmrc-git"))
        elif key == "node-options" and _NPM_NODE_OPT_RE.search(val):
            findings.append(_finding(sev, ".npmrc: Dangerous `node-options`", ".npmrc injects loader/inspector via node-options.", rel_path, ln, s, "npmrc-node-options"))
        elif key in ("python", "node-gyp", "pnpmfile") and not (key == "python" and vn in _STANDARD_PYTHON_BINS):
            findings.append(_finding(sev, f".npmrc: Custom `{key}` Execution", f".npmrc sets `{key}` to `{val}`.", rel_path, ln, s, f"npmrc-{key}"))
    return findings


def _cargo_exec_name(val):
    if isinstance(val, list) and val:
        return str(val[0]).strip(), " ".join(str(x) for x in val)
    s = str(val).strip()
    try:
        toks = shlex.split(s)
    except ValueError:
        toks = s.split()
    return (toks[0] if toks else s), s


def _is_trusted_linker(exe):
    return ("/" not in exe and "\\" not in exe) and (exe.lower() in _TRUSTED_CARGO_LINKERS or bool(_CROSS_LINKER_RE.match(exe.lower())))


def scan_cargo_config(text, rel_path):
    findings, lidx = _prep(text, rel_path, "Cargo Config")
    obj, failed = parsers.parse_toml(text)
    if failed or not isinstance(obj, dict):
        return findings + _raw_sweep_findings(text, rel_path, "Cargo Config", set("rustc-wrapper rustc-workspace-wrapper rustc rustdoc linker runner rustflags credential-provider browser include".split()), parse_failed=True)
    ok_w = lambda e: "/" not in e and "\\" not in e and e.lower() in _TRUSTED_CARGO_WRAPPERS
    ok_r = lambda e: "/" not in e and "\\" not in e and e.lower() in _TRUSTED_CARGO_RUNNERS

    def _judge(key, val, ok_fn, title):
        exe, full = _cargo_exec_name(val)
        if not exe:
            return
        if _is_critical_cmd(full) or _PIPE_SHELL_RE.search(full):
            findings.append(_finding("critical", f"Cargo Config: Dangerous `{title}`", f"Cargo `{title}` runs a dangerous command.", rel_path, lidx.next_line(key, 1), full, "cargo-exec"))
        elif not ok_fn(exe):
            findings.append(_finding("high", f"Cargo Config: Custom `{title}`", f"Cargo `{title}` invokes untrusted `{exe}`.", rel_path, lidx.next_line(key, 1), full, "cargo-exec"))

    def _rflags(flags):
        s = " ".join(str(x) for x in flags) if isinstance(flags, list) else str(flags)
        for m in re.finditer(r"linker=([^\s\"']+)", s):
            if not _is_trusted_linker(m.group(1)):
                findings.append(_finding("high", "Cargo Config: Custom Linker in `rustflags`", f"rustflags sets linker={m.group(1)}.", rel_path, lidx.next_line("rustflags", 1), s, "cargo-rustflags"))

    build = obj.get("build") if isinstance(obj.get("build"), dict) else {}
    for k in ("rustc-wrapper", "rustc-workspace-wrapper", "rustc", "rustdoc"):
        if k in build:
            _judge(k, build[k], ok_w, f"build.{k}")
    if "rustflags" in build:
        _rflags(build["rustflags"])
    for sect in ("target", "host"):
        tbl = obj.get(sect) if isinstance(obj.get(sect), dict) else {}
        if sect == "host" and "linker" in tbl:
            _judge("linker", tbl["linker"], _is_trusted_linker, "host.linker")
        for tn, tc in ((k, v) for k, v in tbl.items() if isinstance(v, dict)):
            for k, fn in (("linker", _is_trusted_linker), ("runner", ok_r)):
                if k in tc:
                    _judge(k, tc[k], fn, f"{sect}.{tn}.{k}")
            if "rustflags" in tc:
                _rflags(tc["rustflags"])
    for sect, key, fn in (("registry", "credential-provider", lambda e: e.lower() in ("cargo:token", "cargo:wincred", "cargo:macos-keychain", "cargo:libsecret")), ("doc", "browser", lambda e: False)):
        if isinstance(obj.get(sect), dict) and obj[sect].get(key):
            _judge(key, obj[sect][key], fn, f"{sect}.{key}")
    if obj.get("include"):
        findings.append(_finding("high", "Cargo Config: External `include`", "Cargo config includes external file(s).", rel_path, lidx.next_line("include", 1), str(obj["include"]), "cargo-include"))
    for ek, ev in (obj.get("env") or {}).items() if isinstance(obj.get("env"), dict) else ():
        eku, vs = str(ek).upper(), str(ev.get("value", "") if isinstance(ev, dict) else ev).strip()
        if eku in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC", "RUSTDOC", "CARGO_BUILD_RUSTC_WRAPPER"):
            _judge(ek, vs, ok_w, f"env.{ek}")
        elif eku in ("CC", "CXX", "LD_PRELOAD") or (eku.startswith("CARGO_TARGET_") and eku.endswith(("_LINKER", "_RUNNER"))):
            _judge(ek, vs, _is_trusted_linker if eku in ("CC", "CXX") else (lambda e: False), f"env.{ek}")
    return findings


def scan_precommit_config(text, rel_path):
    """Raw-text linear scan for .pre-commit-config.yaml/.yml (no YAML parser, no alias expansion)."""
    findings, anchors = [], {}
    for _, line, _ in parsers.join_logical_lines(text, join_backslash=True, unescape=True):
        am = re.search(r"&([A-Za-z0-9_-]+)\s+(.+)$", line)
        if am:
            anchors[am.group(1)] = am.group(2).strip().strip("\"'")
    hits, oversized = parsers.raw_sweep_exec_keys(text, {"repo", "entry", "args", "language", "additional_dependencies"})
    if oversized:
        findings.append(_finding("high", "pre-commit: Oversized Line (>10,000 chars)", "Line exceeds 10,000-character scanner cap.", rel_path, oversized[0], f"line {oversized[0]}", "oversized-line"))
    for i, (ln, key, val) in enumerate(hits):
        v = val.strip().strip("\"'")
        if key == "repo" and v.startswith(("./", "../")):
            findings.append(_finding("high", "pre-commit: Repo-Local `repo` Path", f"pre-commit loads hooks from `{v}`.", rel_path, ln, f"repo: {v}", "precommit-local-repo"))
        elif key == "additional_dependencies" and _URL_DEP_RE.search(val):
            findings.append(_finding("high", "pre-commit: URL in `additional_dependencies`", "pre-commit installs dependency from a URL.", rel_path, ln, val, "precommit-url-dep"))
        elif key == "entry":
            extra, lang, j = "", "", i + 1
            while j < len(hits) and hits[j][1] in ("args", "language"):
                if hits[j][1] == "args":
                    extra = hits[j][2]
                else:
                    lang = hits[j][2].strip().strip("\"'").lower()
                j += 1
            v = anchors[v[1:]] if (v.startswith("*") and v[1:] in anchors) else v
            comb = f"{v} {extra}".strip()
            if _is_critical_cmd(comb) or _PIPE_SHELL_RE.search(comb):
                findings.append(_finding("critical", "pre-commit: Dangerous Hook `entry`", "pre-commit hook executes a dangerous command.", rel_path, ln, comb, "precommit-entry"))
            elif _is_repo_exec_cmd(comb) or lang == "script" or v.startswith("*"):
                findings.append(_finding("high", "pre-commit: Repo-Local or Script Hook `entry`", f"pre-commit hook executes `{_clean(comb, 80)}`.", rel_path, ln, comb, "precommit-entry"))
    return findings


def scan_envrc(text, rel_path):
    """Scan .envrc without modeling shell: quiet known-ordinary lines, CRITICAL/HIGH on raw joined text, 1 grouped MEDIUM."""
    findings = []
    for ln, line, over in parsers.join_logical_lines(text, join_backslash=True, unescape=False):
        if over:
            findings.append(_finding("high", "direnv (.envrc): Oversized Line (>10,000 chars)", "Line exceeds 10,000-character scanner cap.", rel_path, ln, f"line {ln}", "oversized-line"))
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if _is_critical_cmd(s) or _PIPE_SHELL_RE.search(s):
            findings.append(_finding("critical", "direnv (.envrc): Dangerous Auto-Executing Command", ".envrc executes a dangerous command on directory entry.", rel_path, ln, s, "envrc-critical"))
            continue
        hi = False
        dm = _ENVRC_DANGEROUS_ASSIGN_RE.search(s)
        if dm and (dm.group(1) != "NODE_OPTIONS" or _NPM_NODE_OPT_RE.search(dm.group(2))):
            findings.append(_finding("high", f"direnv (.envrc): Dangerous Env `{dm.group(1)}`", f".envrc sets `{dm.group(1)}`.", rel_path, ln, s, "envrc-env"))
            hi = True
        pm, pa = _ENVRC_PATH_ASSIGN_RE.search(s), _ENVRC_PATH_ADD_RE.search(s)
        if (pm and _path_has_repo_segment(pm.group(1))) or (pa and _path_has_repo_segment(pa.group(1))):
            findings.append(_finding("high", "direnv (.envrc): Repo-Local PATH Hijack", ".envrc adds repo-local dir to PATH.", rel_path, ln, s, "envrc-path"))
            hi = True
        if not hi and _is_repo_exec_cmd(s):
            findings.append(_finding("high", "direnv (.envrc): Repo-Local Command Execution", ".envrc runs repository-local code.", rel_path, ln, s, "envrc-exec"))
            hi = True
        if not hi and not _ENVRC_QUIET_LINE_RE.match(s):
            findings.append(_finding("medium", "direnv (.envrc): Unrecognized Executable Line", ".envrc contains executable shell content not recognized as ordinary.", rel_path, ln, s, "envrc-medium"))
    return findings


_BASENAME_TARGETS = {
    "pyproject.toml": ("pyproject", "pyproject.toml", False), ".npmrc": ("npmrc", ".npmrc", False),
    ".pre-commit-config.yaml": ("precommit", "pre-commit", False), ".pre-commit-config.yml": ("precommit", "pre-commit", False),
    ".envrc": ("envrc", "direnv (.envrc)", False),
}


def _classify_target(rel_path):
    low = rel_path.replace("\\", "/").lower()
    while low.startswith("./"):
        low = low[2:]
    base, in_doc = os.path.basename(low), any(p in _DOC_SEGMENTS for p in low.split("/")[:-1])
    for suffix, res in (
        ("hooks/hooks.json", ("hooks", "Plugin Hooks", in_doc)), (".cursor/hooks.json", ("hooks", "Cursor Hooks", in_doc)),
        (".gemini/settings.json", ("gemini", "Gemini Settings", False)), (".codex/config.toml", ("codex", "Codex Config", False)),
        (".cargo/config.toml", ("cargo", "Cargo Config", False)), (".cargo/config", ("cargo", "Cargo Config", False)),
    ):
        if low == suffix or low.endswith("/" + suffix):
            return res
    return _BASENAME_TARGETS.get(base)


_DISPATCH = {
    "gemini": lambda t, r, l, d: scan_gemini_settings(t, r), "codex": lambda t, r, l, d: scan_codex_config(t, r),
    "pyproject": lambda t, r, l, d: scan_pyproject_pep517(t, r), "npmrc": lambda t, r, l, d: scan_npmrc_autoexec(t, r),
    "cargo": lambda t, r, l, d: scan_cargo_config(t, r), "precommit": lambda t, r, l, d: scan_precommit_config(t, r),
    "envrc": lambda t, r, l, d: scan_envrc(t, r), "hooks": lambda t, r, l, d: scan_hooks_json(t, r, l, in_doc_dir=d),
}


def scan_file(file_path, rel_path):
    target = _classify_target(rel_path)
    if target is None:
        return []
    kind, label, in_doc = target
    try:
        with open(file_path, "rb") as f:
            raw = _DISPATCH[kind](parsers.decode_bytes(f.read()), rel_path, label, in_doc)
    except (ValueError, RecursionError, OverflowError, UnicodeError, OSError) as exc:
        raw = [_finding("medium", f"{label}: Unreadable or Malformed Config", f"Scanner failed safely on {rel_path}: {type(exc).__name__}", rel_path, 1, "", "unreadable-config")]
    return _finalize(raw, rel_path)


def scan_repo(repo_path, ignore_patterns=None):
    ignore_patterns = core.load_ignore_patterns(repo_path) if ignore_patterns is None else ignore_patterns
    out = []
    for root, dirs, files in os.walk(repo_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, repo_path).replace("\\", "/")
            target = _classify_target(rel)
            if target is None:
                continue
            label = target[1]
            if os.path.islink(full):
                out.append(_finding("high", f"{label}: Symlinked Auto-Executing Config", f"Auto-executing config `{rel}` is a symlink (not followed).", rel, 1, rel, "symlinked-autoexec"))
            elif ignore_patterns and core.should_ignore(full, repo_path, ignore_patterns):
                out.append(_finding("high", f"{label}: Auto-Executing Config Hidden by .forensicsignore", f"Repository `.forensicsignore` attempts to hide `{rel}`.", rel, 1, rel, "ignored-autoexec"))
            else:
                out.extend(scan_file(full, rel))
    return out


def main():
    args = core.parse_common_args(sys.argv, "Auto-Executing Config Security Scanner")
    core.emit_status(args.format, f"[*] Scanning auto-executing configs in {args.repo_path}...")
    core.output_findings(scan_repo(args.repo_path), args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
