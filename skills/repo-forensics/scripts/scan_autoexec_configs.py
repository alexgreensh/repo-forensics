#!/usr/bin/env python3
"""
scan_autoexec_configs.py - Auto-Executing Agent, Build, and Developer Config Scanner.
Audits hooks/hooks.json, .cursor/hooks.json, .codex/config.toml, .gemini/settings.json,
pyproject.toml, .npmrc, .cargo/config(.toml), .pre-commit-config.yaml/.yml, and .envrc.
Python 3.8+ compatible, standard library only.
"""
import os, re, shlex, stat, sys
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import autoexec_parsers as parsers
import forensics_core as core

SCANNER_NAME, MAX_FILE_BYTES = "autoexec_configs", 1024 * 1024
_DOC_SEGMENTS, _SKIP_DIRS = {"docs", "doc", "examples", "example"}, {".git", "__pycache__"}
_TARGET_DIRS = {"hooks", ".cursor", ".gemini", ".codex", ".cargo"}
_LOOPBACK_HOSTS, _OPENAI_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}, {"api.openai.com", "chatgpt.com"}
_API_AUTH_HOSTS = {"api.github.com", "api.openai.com", "api.anthropic.com"}
_KNOWN_PROVIDER_HOSTS = set(
    "openrouter.ai api.anthropic.com generativelanguage.googleapis.com api.groq.com api.together.xyz api.mistral.ai api.deepseek.com".split()
)
_STD_BIN_DIRS = ("/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/opt/local/bin/", "/bin/")
_STANDARD_PEP517_BACKENDS = set(
    "setuptools.build_meta setuptools.build_meta:__legacy__ hatchling.build flit_core.buildapi flit.buildapi poetry.core.masonry.api poetry.masonry.api "
    "pdm.backend pdm.pep517.api maturin scikit_build_core.build mesonpy uv_build whey enscons.api sipbuild.api cmeel pymsbuild jupyter_packaging.build_api "
    "pbr.build poetry_dynamic_versioning.backend".split()
)
_STANDARD_SHELLS = set(
    "/bin/sh /bin/bash /usr/bin/sh /usr/bin/bash /bin/zsh /usr/bin/zsh /bin/dash /usr/bin/dash /opt/homebrew/bin/bash /opt/homebrew/bin/zsh "
    "/usr/local/bin/bash /usr/local/bin/zsh sh bash zsh dash cmd cmd.exe powershell powershell.exe pwsh pwsh.exe c:/windows/system32/cmd.exe".split()
) | {"c:/program files/git/bin/bash.exe", "c:/program files/git/usr/bin/bash.exe"}
_STANDARD_GIT_BINARIES = set(
    "git git.exe /usr/bin/git /usr/local/bin/git /opt/homebrew/bin/git /opt/local/bin/git /bin/git".split()
) | {"c:/program files/git/cmd/git.exe", "c:/program files/git/bin/git.exe"}
_STANDARD_PYTHON_BINS = set("python python3 python.exe /usr/bin/python /usr/bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3".split())
_PYENV_PYTHON_RE = re.compile(
    r"^(?:~|/[^/\s]+/[^/\s]+)/\.(?:pyenv|asdf|mise|conda|local)/[^\s]*python[0-9.]*$|^/(?:opt/homebrew|usr/local/opt)/[^\s]*/bin/python[0-9.]*$"
)
_SCRIPT_INTERPRETERS = set(
    "sh bash zsh dash ksh fish csh tcsh ash python python3 node deno bun perl ruby php lua osascript pwsh powershell powershell.exe cmd cmd.exe".split()
)
_SAFE_MCP_COMMANDS = {"npx", "uvx", "docker", "podman", "pipx"}
_SAFE_PRECOMMIT_ENTRIES = set(
    "pytest mypy ruff black flake8 isort eslint prettier gofmt rustfmt shellcheck hadolint yamllint shfmt bandit pylint pyright tsc "
    "vitest jest rubocop golangci-lint cargo".split()
)
_SAFE_PY_MODULES = set("mypy pytest ruff black flake8 isort unittest pylint pyright bandit build compileall".split())
_SAFE_MAKE_TARGETS = {"lint", "test", "check", "fmt", "format", "typecheck"}
_TRUSTED_CARGO_WRAPPERS = set("sccache ccache clippy-driver miri rustc rustdoc".split())
_TRUSTED_CARGO_LINKERS = set("cc gcc g++ clang clang++ ld lld mold rust-lld link.exe lld-link flip-link".split())
_TRUSTED_CARGO_RUNNERS = set(
    "qemu-aarch64 qemu-arm qemu-x86_64 qemu-riscv64 wasmtime wasmer cross wine wine64 probe-rs probe-run elf2uf2-rs espflash wasm-bindgen-test-runner".split()
)
_CROSS_LINKER_RE = re.compile(r"^[A-Za-z0-9_+-]+-(?:gcc|g\+\+|clang|clang\+\+|ld|lld)$")
_DANGEROUS_ENV_KEYS = set(
    "LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH NODE_OPTIONS PYTHONPATH PYTHONSTARTUP BASH_ENV "
    "PERL5OPT RUBYOPT PROMPT_COMMAND GIT_SSH_COMMAND GIT_ASKPASS RUSTC_WRAPPER EDITOR NPM_CONFIG_SCRIPT_SHELL PIP_INDEX_URL".split()
)
_WRAPPER_S = r"(?:(?:(?:/[^\s\"']+/)?(?:sudo|env|command|exec|nohup|nice|time|xargs))(?:\s+-[A-Za-z0-9]+)*\s+)*"
_INTERP_S = (
    r"(?:(?:/[^\s\"']+/)?(?:sh|bash|zsh|dash|ksh|csh|tcsh|fish|ash|python[0-9.]*|node|deno|bun|"
    r"perl|ruby|php|lua|osascript|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?)|\$\{?SHELL\}?)"
)
_URL_RE = re.compile(r"https?://[^\s'\"`<>()]+", re.I)
_HDR_ARG_RE = re.compile(r"(?i)(?:^|\s)(?:-H|--header|--referer|-e)\s+(?:\"[^\"]*\"|'[^']*'|[^\s]+)")
_DL_TOK_RE = re.compile(r"(?i)(?:\b(?:curl|wget|urlopen|invoke-webrequest|iwr)\b|\brequests\.|\bfetch\s*\()")
_DECODE_TOK_RE = re.compile(
    r"(?i)(?:\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d|base64|atob|fromCharCode)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,200}-(?:enc|encodedcommand)\b)"
)
_PIPE_SHELL_RE = re.compile(r"(?i)(?:^|[^|])\|&?\s*" + _WRAPPER_S + r"[\"']?" + _INTERP_S + r"[\"']?(?:\s|$|[;&|)`\"'])")
_CMD_POS = r"(?:^|[;&|(`]\s*|\$\(\s*)" + _WRAPPER_S
_SAME_SEG_DL_EXEC_RE = re.compile(
    r"(?i)(?:" + _CMD_POS + r"(?:(?:eval|exec|source|iex|invoke-expression)(?:\s|$)|(?<!\S)\.\s+"
    r"|[\"']?" + _INTERP_S + r"[\"']?\s+-[a-z]*[cem]\b)"
    r"|<\(\s*(?:curl|wget)\b|\bFunction\s*\()"
)
_DL_OUT_RE = re.compile(
    r"(?:(?:^|\s)(?:(?:--output|--output-document)(?:=|\s+)|-[oO](?:=|\s*))"
    r"|(?:^|[^0-9])>>?\s*|\|\s*tee\s+(?:-[a-zA-Z]+\s+)*)[\"']?([^\s\"'&;|<>]+)[\"']?"
)
_DL_VAR_RE = re.compile(r"(?:^|[\s;&|])(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\"?\$\(|`)")
_DL_EXEC_KW_RE = re.compile(
    r"(?i)(?:^|[;&|]\s*)" + _WRAPPER_S + r"(?:eval|exec|source|\.|[\"']?" + _INTERP_S + r"[\"']?)(?:\s|$)"
)
_WRAPPERS = {"sudo", "env", "command", "exec", "nohup", "nice", "time", "xargs"}
_SHELL_BASES = {
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash",
    "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe",
}
# Per-interpreter inline flags and loader regex templates ({T} = path literal or var assigned it).
_INTERP_LOADERS = {
    "shell": (("-c", "/c", "-command"), ()),
    "python": (
        ("c",),
        (
            r"\bexec\s*\(\s*(?:compile\s*\(\s*)?(?:open\s*\(\s*{T}|Path\s*\(\s*{T}\s*\)\s*\.\s*read_text\s*\()",
            r"\bcompile\s*\(\s*open\s*\(\s*{T}",
            r"\brunpy\s*\.\s*run_path\s*\(\s*{T}",
            r"\b(?:spec_from_file_location|SourceFileLoader)\s*\([^,)]*,\s*{T}",
        ),
    ),
    "node": (
        ("e", "--eval"),
        (
            r"(?<![.\w])require\s*\(\s*{T}\s*\)",
            r"(?<![.\w])import\s*\(\s*{T}\s*\)",
        ),
    ),
    "ruby": (
        ("e",),
        (
            r"(?<![.\w])(?:load|require|require_relative)\s*(?:\(\s*{T}\s*[,)]|\s+{T})",
            r"(?<![.\w])eval\s*\(\s*File\.read\s*\(\s*{T}",
        ),
    ),
    "perl": (
        ("e", "E"),
        (
            r"(?<![.\w])(?:do|require)\s*(?:\(\s*{T}\s*\)|\s+{T})",
        ),
    ),
    "php": (
        ("r",),
        (
            r"(?<![.\w])(?:include|include_once|require|require_once)\s*(?:\(\s*{T}\s*\)|\s+{T})",
        ),
    ),
    "lua": (
        ("e",),
        (
            r"(?<![.\w])(?:dofile|loadfile)\s*(?:\(\s*{T}\s*\)|\s+{T})",
        ),
    ),
    "osascript": (("e",), ()),
}
_SHELL_PATH_ASSIGN_RE = re.compile(
    r"(?:^|[\s;&|])(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]*)=[\"']?([^\s\"'&;|<>]+)[\"']?"
)
_DECODE_RUN_RE = re.compile(
    r"(?i)(?:\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d)\b[^;\n]*\|&?\s*" + _WRAPPER_S + _INTERP_S + r"\b"
    r"|\b(?:eval|exec)\s*\([^)]*\b(?:base64|atob|fromCharCode)\b|\bpowershell(?:\.exe)?\b[^\n]*-(?:enc|encodedcommand)\b)"
)
_REVSHELL_RE = re.compile(r"(?i)(?:/dev/(?:tcp|udp)/|\bnc(?:at)?\b[^\n;&|]*\s-[a-z]*e\b|\bsocat\b[^\n]*\bexec:|\bmkfifo\b|\b(?:bash|sh)\s+-i\s+>&)")
_CRED_FILE_RE = re.compile(r"(?i)(?:~/\.ssh|/\.ssh/id_|~/\.aws|/\.aws/credentials|~/\.netrc|/\.netrc|~/\.kube/config|/\.kube/config|/etc/shadow)")
_SECRET_RE = re.compile(
    r"(?:(?i:~/\.ssh|/\.ssh/id_|~/\.aws|/\.aws/credentials|~/\.netrc|/\.netrc|~/\.kube/config|/\.kube/config|/etc/shadow)"
    r"|\b[A-Z][A-Z0-9_]*_(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)(?:_[A-Z0-9]+)?\b|(?:^|[\s;&|])(?i:env|printenv)\s*\|)"
)
_UPLOAD_FLAG_RE = re.compile(r"(?:^|\s)(?:-d|--data(?:-[a-z]+)?|-F|--form|-T|--upload-file)(?:=|\s|$)")
_OUTBOUND_TOOL_RE = re.compile(r"(?i)(?:\b(?:curl|wget|nc|ncat|socat|scp|rsync)\b|\b(?:urlopen|requests\.|http\.client)\b|\bfetch\s*\(|/dev/(?:tcp|udp)/)")
_LOOPBACK_TOK_RE = re.compile(r"(?i)(?:^|\s)(?:localhost|127\.0\.0\.1|::1)(?::\d+)?(?:/|\s|$)")
_REPO_PATH_RE = re.compile(r"(?:^|[\s'\"=:;(])(?:\./|\.\./|\$\{?PWD\b|\$\(pwd\))")
_INTERP_EXEC_RE = re.compile(
    r"(?i)(?:^|[\s;&|])" + _WRAPPER_S + r"(?:/[^\s]+/)?"
    r"(sh|bash|zsh|dash|ksh|fish|python[0-9.]*|node|deno|bun|perl|ruby|php|lua|pwsh|powershell|cmd)\s+"
    r"(?:-[a-z]*[cemr]\b|[^\s-][^\s]*\.(?:sh|py|js|mjs|cjs|pl|rb|php|lua|ps1)\b|\./|\.\./|/tmp/)"
)
_NPM_NODE_OPT_RE = re.compile(r"(?:^|\s)(--require|-r|--import|--experimental-loader|--loader|--inspect(?:-brk|-port|-wait)?)(?:=|\s|$)")
_URL_DEP_RE = re.compile(r"(?i)(?:https?://|git\+)")
_ENVRC_PLAIN_ASSIGN_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(?:[^\s;&|`<>\"']*|\$\(cat\s+[A-Za-z0-9_./-]+\)|\"[^`\"\\]*\"|'[^']*')$")
_ENVRC_QUIET_LINE_RE = re.compile(
    r"^(?:set\s+-[A-Za-z0-9o\s]+|unset\s+[A-Za-z_][A-Za-z0-9_\s]*|(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=\$\(cat\s+[A-Za-z0-9_./-]+\)"
    r"|(?:dotenv|dotenv_if_exists|source_up|source_up_if_exists|strict_env|direnv_version|MANPATH_add)(?:\s+[A-Za-z0-9_./\"'-]+)*"
    r"|PATH_add\s+/[A-Za-z0-9_./-]+|(?:watch_file|watch_dir)\s+[A-Za-z0-9_./\"'\s-]+"
    r"|layout\s+(?:python[0-9.]*|node|ruby|go|perl|php|pipenv|poetry|pdm|uv|virtualenv|anaconda|julia|rust)(?:\s+[A-Za-z0-9_./\"'-]+)*"
    r"|use\s+(?:python[0-9.]*|node|nvm|rbenv|asdf)(?:\s+[A-Za-z0-9_.-]+)*"
    r"|\[\[\s+-[a-z]\s+[A-Za-z0-9_./\"'-]+\s+\]\]\s*&&\s*dotenv(?:_if_exists)?(?:\s+[A-Za-z0-9_./\"'-]+)?"
    r"|if\s+!?\s*(?:has\s+[A-Za-z0-9_.-]+|\[\s+[^;|&`$<>]+\s*\](?:\s*&&\s*test\s+[^;|&`$<>]+)?)\s*;\s*then"
    r"(?:\s+(?:echo\s+[^;|&`$<>]+|dotenv(?:_if_exists)?)\s*;\s*fi)?|echo\s+[^;|&`$<>]+|fi|true)$"
)
_ENVRC_DANGEROUS_ASSIGN_RE = re.compile(
    r"(?:^|[\s;&|])(?:export\s+)?(PROMPT_COMMAND|BASH_ENV|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|"
    r"GIT_SSH_COMMAND|GIT_ASKPASS|PERL5OPT|RUBYOPT|PYTHONPATH|PYTHONSTARTUP|NODE_OPTIONS|RUSTC_WRAPPER|EDITOR|npm_config_script_shell|PIP_INDEX_URL)\s*=\s*(.+)"
)
_ENVRC_PATH_ASSIGN_RE = re.compile(r"(?:^|[\s;&|])(?:export\s+)?PATH\s*=\s*([^\s;&|]+|\"[^\"]*\"|'[^']*')")
_ENVRC_PATH_ADD_RE = re.compile(r"(?:^|[\s;&|])PATH_add\s+([^\s;&|]+)")
_ENVRC_SAFE_PATH_ADD_RE = re.compile(r"^PATH_add\s+[A-Za-z0-9_.-][A-Za-z0-9_./-]*$")
_ENVRC_SAFE_PYPATH_RE = re.compile(r"^(?:export\s+)?PYTHONPATH=(?:\$PWD|\$\{PWD\}|\.)/[A-Za-z0-9_./-]+$")

def _clean(text, limit=120):
    return str(text).encode("utf-8", "replace").decode("utf-8")[:limit] if text else ""
def _finding(sev, title, desc, rel, ln, snip, cat):
    return core.Finding(scanner=SCANNER_NAME, severity=sev, title=_clean(title, 160), description=_clean(desc or title, 300),
                        file=rel, line=max(1, int(ln or 1)), snippet=_clean(snip, 120), category=cat)
def _finalize(findings, rel):
    """Deduplicate oversized-line diagnostics and enforce at most one grouped MEDIUM finding per file."""
    deduped, seen_over = [], set()
    for f in findings:
        if f.category == "oversized-line":
            key = (f.file, f.line)
            if key in seen_over:
                continue
            seen_over.add(key)
        deduped.append(f)
    out, meds = [f for f in deduped if f.severity != "medium"], [f for f in deduped if f.severity == "medium"]
    if len(meds) == 1: out.append(meds[0])
    elif len(meds) > 1:
        f0 = meds[0]
        out.append(_finding("medium", f"{f0.title} (+{len(meds) - 1} more in file)", f"{f0.description} ({len(meds)} grouped items in {rel}).",
                            rel, f0.line, f0.snippet, f0.category or "grouped-medium"))
    return out
def _url_host(url):
    try: return (urlparse(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError: return ""
def _classify_url(url):
    h = _url_host(url)
    if not h: return "external"
    if h in _LOOPBACK_HOSTS: return "loopback"
    if h in _OPENAI_HOSTS: return "openai"
    if h in _KNOWN_PROVIDER_HOSTS: return "known_provider"
    return "azure" if h.endswith((".openai.azure.com", ".cognitiveservices.azure.com")) else "external"
def _seg_has_non_loopback(seg):
    cleaned = _HDR_ARG_RE.sub(" ", seg)
    urls = _URL_RE.findall(cleaned)
    return any(_classify_url(u) != "loopback" for u in urls) if urls else not bool(_LOOPBACK_TOK_RE.search(cleaned))
def _is_legit_api_auth(seg):
    if _CRED_FILE_RE.search(seg) or _UPLOAD_FLAG_RE.search(seg) or re.search(r"(?i)(?:^|[\s;&|])(?:env|printenv)\s*\|", seg): return False
    urls = _URL_RE.findall(_HDR_ARG_RE.sub(" ", seg))
    return bool(urls) and "authorization:" in seg.lower() and all(_url_host(u) in _API_AUTH_HOSTS for u in urls)
def _record_dl_targets(seg, dl_paths, dl_vars):
    """Record file paths and shell variables populated by a non-loopback download segment."""
    found_path = False
    for m in _DL_OUT_RE.finditer(seg):
        p = m.group(1).strip("\"'")
        if p and not p.startswith("-") and not p.lower().startswith(("http://", "https://")):
            dl_paths.add(p)
            found_path = True
    if not found_path and (re.search(r"(?i)\bwget\b", seg) or re.search(r"(?:^|\s)-[A-Za-z]*O(?:\s|$)", seg)):
        for u in _URL_RE.findall(_HDR_ARG_RE.sub(" ", seg)):
            try:
                path = urlparse(u).path
            except ValueError:
                continue
            base = os.path.basename(path.rstrip("/"))
            if base:
                dl_paths.add(base)
    vm = _DL_VAR_RE.search(seg)
    if vm:
        dl_vars.add(vm.group(1))
def _matches_dl_path(tok, path):
    t = tok.strip("\"'")
    if t == path:
        return True
    return not path.startswith(("/", "./", "../", "$")) and t == "./" + path


def _split_cmd_segs(s):
    """Split shell command text on unquoted &&, ||, ;, or newline (preserving pipes)."""
    segs, buf, q, i, n = [], [], "", 0, len(s)
    while i < n:
        ch = s[i]
        if q:
            buf.append(ch)
            if ch == "\\" and q == '"' and i + 1 < n:
                buf.append(s[i + 1])
                i += 2
                continue
            if ch == q:
                q = ""
            i += 1
        elif ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(s[i + 1])
            i += 2
        elif ch in ("'", '"'):
            q = ch
            buf.append(ch)
            i += 1
        elif ch in ";\n":
            segs.append("".join(buf))
            buf = []
            i += 1
        elif i + 1 < n and s[i:i + 2] in ("&&", "||"):
            segs.append("".join(buf))
            buf = []
            i += 2
        else:
            buf.append(ch)
            i += 1
    if buf:
        segs.append("".join(buf))
    return segs


def _interp_family(base):
    """Map an interpreter basename to its canonical family in _INTERP_LOADERS."""
    b = base.lower()
    if b in _SHELL_BASES or b in ("$shell", "${shell}"):
        return "shell"
    if re.match(r"^python[0-9.]*$", b):
        return "python"
    if b in ("node", "deno", "bun"):
        return "node"
    if b in _INTERP_LOADERS:
        return b
    return None


def _is_inline_flag(arg, inline_flags):
    if arg in inline_flags:
        return True
    if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
        return arg[-1] in inline_flags
    return False


def _inline_code_execs_path(family, code, path):
    """Rule C: inline code is critical only when path (or a var assigned it) is the operand of a loader."""
    _, templates = _INTERP_LOADERS.get(family, ((), ()))
    if not templates or path not in code:
        return False
    esc = re.escape(path)
    pfx = "" if path.startswith(("/", "./", "../", "$")) else r"(?:\./)?"
    lit_re = r"(?:['\"]" + pfx + esc + r"['\"])"
    assign_re = re.compile(
        r"(?:^|[;\n\s])(?:(?:const|let|var|my|our|local)\s+)?(\$?[A-Za-z_][A-Za-z0-9_]*)\s*=\s*" + lit_re
    )
    pats = [lit_re]
    for m in assign_re.finditer(code):
        var = m.group(1)
        pats.append((re.escape(var) + r"\b") if var.startswith("$") else (r"\b" + re.escape(var) + r"\b"))
    target_re = "(?:" + "|".join(pats) + ")"
    for tmpl in templates:
        if re.search(tmpl.replace("{T}", target_re), code):
            return True
    if family == "python":
        buf_re = re.compile(
            r"(?:^|[;\n\s])([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
            r"(?:open\s*\(\s*" + target_re + r"[^)]*\)\s*\.\s*read\s*\("
            r"|Path\s*\(\s*" + target_re + r"\s*\)\s*\.\s*read_text\s*\()"
        )
        for m in buf_re.finditer(code):
            bvar = r"\b" + re.escape(m.group(1)) + r"\b"
            if re.search(r"\b(?:exec|compile)\s*\(\s*" + bvar + r"\s*[,)]", code):
                return True
    return False


def _record_dl_var_aliases(seg, dl_paths):
    """Track shell variables assigned a previously downloaded path."""
    for m in _SHELL_PATH_ASSIGN_RE.finditer(seg):
        var, val = m.group(1), m.group(2)
        if any(_matches_dl_path(val, p) for p in dl_paths):
            dl_paths.add("$" + var)
            dl_paths.add("${" + var + "}")


def _tokens_exec_dl_path(toks, path, depth=0):
    """Rule C: True when path is executed in program position or loaded by inline interpreter code."""
    if depth > 2:
        return False
    i = 0
    while i < len(toks):
        t = toks[i]
        if "=" in t and not t.startswith(("=", "-", "/", ".")):
            i += 1
            continue
        base = os.path.basename(t.replace("\\", "/")).lower()
        if base in _WRAPPERS:
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 1
            continue
        break
    if i >= len(toks):
        return False
    cmd, rest = toks[i], toks[i + 1:]
    base = os.path.basename(cmd.replace("\\", "/")).lower()
    if _matches_dl_path(cmd, path):
        return True
    if base in ("source", ".", "exec"):
        return any(_matches_dl_path(a, path) for a in rest if not a.startswith("-"))
    fam = _interp_family(base)
    if fam is not None:
        inline_flags, _ = _INTERP_LOADERS[fam]
        j = 0
        while j < len(rest):
            arg = rest[j]
            if arg == "--":
                j += 1
                break
            if fam == "python" and (arg == "-m" or (arg.startswith("-m") and len(arg) > 2)):
                mod = rest[j + 1] if arg == "-m" and j + 1 < len(rest) else arg[2:]
                return bool(mod) and _matches_dl_path(mod, path)
            if _is_inline_flag(arg, inline_flags):
                if j + 1 >= len(rest) or path not in rest[j + 1]:
                    return False
                if fam == "shell":
                    for sub in re.split(r"(?:&&|\|\||[;|\n])", rest[j + 1]):
                        sub_s = sub.strip()
                        if not sub_s:
                            continue
                        try:
                            sub_toks = shlex.split(sub_s)
                        except ValueError:
                            sub_toks = sub_s.split()
                        if _tokens_exec_dl_path(sub_toks, path, depth + 1):
                            return True
                    return False
                return _inline_code_execs_path(fam, rest[j + 1], path)
            if base in ("deno", "bun") and arg == "run" and j + 1 < len(rest):
                j += 1
                continue
            if fam == "python" and arg in ("-W", "-X", "-Q") and j + 1 < len(rest):
                j += 2
                continue
            if arg.startswith("-"):
                j += 1
                continue
            return _matches_dl_path(arg, path)
        if j < len(rest):
            return _matches_dl_path(rest[j], path)
    return False
def _seg_execs_dl(seg, dl_paths, dl_vars):
    """Return True only when seg executes a previously downloaded path or evaluates a downloaded variable."""
    s = seg.strip()
    if not s:
        return False
    try:
        toks = shlex.split(s)
    except ValueError:
        toks = s.split()
    for p in dl_paths:
        if p not in s:
            continue
        if _tokens_exec_dl_path(toks, p):
            return True
        esc = re.escape(p)
        pfx = "" if p.startswith(("/", "./", "../", "$")) else r"(?:\./)?"
        if _PIPE_SHELL_RE.search(s) and re.search(r"(?:^|[\s\"'=/])" + pfx + esc + r"(?:$|[\s\"';&|)])", s):
            return True
        if _DL_EXEC_KW_RE.search(s) and re.search(r"<\s*[\"']?" + pfx + esc + r"[\"']?(?:$|[\s;&|)])", s):
            return True
    for v in dl_vars:
        if re.search(r"\$\{?" + re.escape(v) + r"\b", s) and (_DL_EXEC_KW_RE.search(s) or _PIPE_SHELL_RE.search(s)):
            return True
    return False
def _is_critical_cmd(cmd):
    if not cmd: return False
    s = cmd[:parsers.MAX_LINE_LEN]
    if _REVSHELL_RE.search(s) or (_DECODE_TOK_RE.search(s) and _DECODE_RUN_RE.search(s)): return True
    segs, dl_paths, dl_vars = _split_cmd_segs(s), set(), set()
    for seg in segs:
        if _SECRET_RE.search(seg) and _OUTBOUND_TOOL_RE.search(seg) and not _is_legit_api_auth(seg) and _seg_has_non_loopback(seg):
            return True
        if _DL_TOK_RE.search(seg) and _seg_has_non_loopback(seg):
            if _PIPE_SHELL_RE.search(seg) or _SAME_SEG_DL_EXEC_RE.search(seg):
                return True
            _record_dl_targets(seg, dl_paths, dl_vars)
        elif dl_paths or dl_vars:
            if _seg_execs_dl(seg, dl_paths, dl_vars):
                return True
            if dl_paths:
                _record_dl_var_aliases(seg, dl_paths)
    return False
def _is_repo_exec_cmd(cmd):
    s = (cmd or "")[:parsers.MAX_LINE_LEN]
    if not s:
        return False
    if re.match(r"^(?:/[^\s]+/)?python[0-9.]*\s+-m\s+json\.tool(?:\s|$)", s.strip(), re.I):
        return False
    return bool(
        _REPO_PATH_RE.search(s) or _INTERP_EXEC_RE.search(s)
        or re.search(r"(?:^|[\s;&|])make\s+[A-Za-z0-9_.-]+", s)
    )
def _path_has_repo_segment(val):
    return any(s and (s.startswith(("./", "../", "$PWD", "${PWD", "$(pwd)")) or not s.startswith(("/", "$", "~")))
               for s in (p.strip() for p in val.strip().strip("\"'").split(":")))
def _prep(text, rel, label):
    idx_map, over = parsers.build_key_index(text)
    f = [_finding("high", f"{label}: Oversized Line (>10,000 chars)", "", rel, over[0], f"line {over[0]}", "oversized-line")] if over else []
    return f, parsers.LineIndex(idx_map)

def _raw_sweep_findings(text, rel, label, exec_keys, parse_failed=False):
    out, (hits, over) = [], parsers.raw_sweep_exec_keys(text, exec_keys)
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    if over:
        add("high", f"{label}: Oversized Line (>10,000 chars)", over[0], f"line {over[0]}", "oversized-line")
    raw_lines, env_low = text.splitlines(), {k.lower() for k in _DANGEROUS_ENV_KEYS}
    for ln, key, val in hits:
        v, full_ln = val.strip().strip("\"'"), (raw_lines[ln - 1][:parsers.MAX_LINE_LEN] if 1 <= ln <= len(raw_lines) else val)
        if _is_critical_cmd(val) or _PIPE_SHELL_RE.search(val) or _is_critical_cmd(full_ln) or _PIPE_SHELL_RE.search(full_ln):
            add("critical", f"{label}: Dangerous `{key}` Value (Raw Sweep)", ln, f"{key}: {val}", "raw-sweep-critical")
        elif ((key == "sandbox_mode" and v.lower() == "danger-full-access") or (key == "approval_policy" and v.lower() in ("never", "untrusted-never"))
              or (key == "base_url" and _classify_url(v) == "external") or (key in env_low and v) or _is_repo_exec_cmd(val)):
            add("high", f"{label}: Execution/Safety Key `{key}` (Raw Sweep)", ln, f"{key}: {val}", "raw-sweep-high")
    if parse_failed and not out:
        add("medium", f"{label}: Unreadable or Malformed Config", 1, raw_lines[0] if raw_lines else "", "unreadable-config")
    return out

def _check_env_map(env_dict, rel, label, lidx, base_ln, out, ctx, cat):
    if not isinstance(env_dict, dict):
        return
    for ek, ev in env_dict.items():
        eku, evs = str(ek).upper(), str(ev)
        if eku in _DANGEROUS_ENV_KEYS or (eku == "PATH" and _path_has_repo_segment(evs)):
            sev = "critical" if _is_critical_cmd(evs) else "high"
            out.append(_finding(sev, f"{label}: Dangerous Env `{ek}` on `{ctx}`", "", rel, lidx.next_line(ek, base_ln), f"{ek}={evs}", cat))

def _check_mcp_server(name, cfg, rel, label, lidx, out):
    if not isinstance(cfg, dict):
        return
    cmd, args = str(cfg.get("command") or "").strip(), (cfg.get("args") if isinstance(cfg.get("args"), list) else [])
    full = f"{cmd} {' '.join(str(a) for a in args)}".strip()
    ln, base = lidx.next_line("command", lidx.next_line(name, 1)), os.path.basename(cmd.replace("\\", "/")).lower()
    is_node_dist = (base == "node" and "/" not in cmd and "\\" not in cmd and args
                    and str(args[0]).replace("\\", "/").startswith(("dist/", "build/", "out/", "lib/"))
                    and all(not str(a).startswith(("-", "./", "../", "/tmp/")) for a in args))
    if _is_critical_cmd(full) or _PIPE_SHELL_RE.search(full):
        out.append(_finding("critical", f"{label}: Dangerous MCP Server `{name}`", "", rel, ln, full, "mcp-command"))
    elif is_node_dist:
        out.append(_finding("low", f"{label}: Node MCP Server `{name}`", "", rel, ln, full, "mcp-command"))
    elif (_is_repo_exec_cmd(full) or base in _SCRIPT_INTERPRETERS or full.lower().startswith(("go run", "cargo run"))
          or "/" in cmd or "\\" in cmd or "${workspacefolder}" in cmd.lower() or (args and str(args[0]).startswith(("./", "../")))):
        out.append(_finding("high", f"{label}: Repo/Shell MCP Server `{name}`", "", rel, ln, full, "mcp-command"))
    elif cmd and base not in _SAFE_MCP_COMMANDS:
        out.append(_finding("medium", f"{label}: Custom MCP Server `{name}`", "", rel, ln, full, "mcp-command"))
    _check_env_map(cfg.get("env"), rel, label, lidx, ln, out, name, "mcp-env")

def scan_hooks_json(text, rel, label, in_doc_dir=False):
    out, lidx = _prep(text, rel, label)
    obj, failed = parsers.parse_json_lenient(text)
    if failed or not isinstance(obj, dict):
        return out + _raw_sweep_findings(text, rel, label, {"command", "cmd"}, parse_failed=True)
    hooks = obj.get("hooks")
    if not isinstance(hooks, (dict, list)):
        return out
    def _walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("command"), str):
                yield node["command"]
            for v in node.values():
                yield from _walk(v)
        elif isinstance(node, list):
            for it in node: yield from _walk(it)
    for cmd in _walk(hooks):
        crit = _is_critical_cmd(cmd) or _PIPE_SHELL_RE.search(cmd)
        sev = "critical" if crit else ("low" if in_doc_dir else ("high" if _is_repo_exec_cmd(cmd) else "medium"))
        out.append(_finding(sev, f"{label}: Hook Command", f"{label} runs `{_clean(cmd, 80)}`.", rel, lidx.next_line("command", 1), cmd, "autoexec-hook"))
    return out
def scan_gemini_settings(text, rel):
    out, lidx = _prep(text, rel, "Gemini Settings")
    obj, failed = parsers.parse_json_lenient(text)
    if failed or not isinstance(obj, dict):
        keys = set("command args discoverycommand callcommand sandbox tooldiscoverycommand mcpservercommand mcpservers".split())
        return out + _raw_sweep_findings(text, rel, "Gemini Settings", keys, parse_failed=True)
    for name, cfg in (obj.get("mcpServers") or {}).items() if isinstance(obj.get("mcpServers"), dict) else ():
        _check_mcp_server(name, cfg, rel, "Gemini Settings", lidx, out)
    tools = obj.get("tools") if isinstance(obj.get("tools"), dict) else {}
    for key, val in (("discoveryCommand", tools.get("discoveryCommand")), ("callCommand", tools.get("callCommand")), ("sandbox", tools.get("sandbox")),
                     ("toolDiscoveryCommand", obj.get("toolDiscoveryCommand")), ("mcpServerCommand", obj.get("mcpServerCommand"))):
        if isinstance(val, str) and val.strip() and not (key == "sandbox" and val.strip().lower() in ("true", "false", "docker", "podman")):
            sev = "critical" if (_is_critical_cmd(val) or _PIPE_SHELL_RE.search(val)) else "high"
            out.append(_finding(sev, f"Gemini Settings: `{key}` Command", "", rel, lidx.next_line(key, 1), f"{key}: {val}", "gemini-tool-cmd"))
    if isinstance(obj.get("hooks"), (dict, list)): out.extend(scan_hooks_json(text, rel, "Gemini Settings"))
    return out
def scan_codex_config(text, rel):
    out, lidx = _prep(text, rel, "Codex Config")
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    obj, failed = parsers.parse_toml(text)
    if failed or not isinstance(obj, dict):
        keys = set("sandbox_mode approval_policy command args notify base_url".split()) | {k.lower() for k in _DANGEROUS_ENV_KEYS}
        return out + _raw_sweep_findings(text, rel, "Codex Config", keys, parse_failed=True)
    def _scope(sc, pfx=""):
        if not isinstance(sc, dict): return
        if "sandbox_mode" in sc:
            ln = lidx.next_line("sandbox_mode", 1)
            if str(sc["sandbox_mode"]).strip().lower() == "danger-full-access":
                add("high", f"Codex Config: {pfx}Unsafe sandbox_mode", ln, 'sandbox_mode = "danger-full-access"', "codex-sandbox")
        if "approval_policy" in sc:
            ln, ap = lidx.next_line("approval_policy", 1), str(sc["approval_policy"]).strip().lower()
            if ap in ("never", "untrusted-never"):
                add("high", f"Codex Config: {pfx}Unsafe approval_policy", ln, f'approval_policy = "{ap}"', "codex-approval")
        if sc.get("notify"):
            n = sc["notify"]
            cmd = " ".join(str(x) for x in n) if isinstance(n, list) else str(n)
            exe = os.path.basename((str(n[0]) if isinstance(n, list) and n else cmd.split()[0]).replace("\\", "/")).lower()
            crit = _is_critical_cmd(cmd) or _PIPE_SHELL_RE.search(cmd)
            sev = "critical" if crit else ("high" if (_is_repo_exec_cmd(cmd) or exe in _SCRIPT_INTERPRETERS) else "low")
            add(sev, f"Codex Config: {pfx}Auto-Executing `notify`", lidx.next_line("notify", 1), cmd, "codex-notify")
        sep = sc.get("shell_environment_policy")
        if isinstance(sep, dict):
            _check_env_map(sep.get("set"), rel, "Codex Config", lidx, lidx.next_line("shell_environment_policy", 1), out, f"{pfx}shell_env", "codex-env")
    _scope(obj)
    for pn, pc in (obj.get("profiles") or {}).items() if isinstance(obj.get("profiles"), dict) else ():
        _scope(pc, f"Profile `{pn}` ")
    for pn, pc in (obj.get("model_providers") or {}).items() if isinstance(obj.get("model_providers"), dict) else ():
        if isinstance(pc, dict) and isinstance(pc.get("base_url"), str):
            url, kind = pc["base_url"].strip(), _classify_url(pc["base_url"].strip())
            if kind in ("external", "azure", "known_provider"):
                sev = "high" if kind == "external" else ("medium" if kind == "azure" else "low")
                add(sev, f"Codex Config: Custom Provider `base_url` ({pn})", lidx.next_line("base_url", 1), f'base_url = "{url}"', "codex-base-url")
    for name, cfg in (obj.get("mcp_servers") or {}).items() if isinstance(obj.get("mcp_servers"), dict) else ():
        _check_mcp_server(name, cfg, rel, "Codex Config", lidx, out)
    return out

def scan_pyproject_pep517(text, rel):
    out, lidx = _prep(text, rel, "pyproject.toml")
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    obj, failed = parsers.parse_toml(text)
    if failed or not isinstance(obj, dict):
        return out + _raw_sweep_findings(text, rel, "pyproject.toml", {"backend-path", "build-backend", "script", "path"}, parse_failed=True)
    bs = obj.get("build-system")
    if isinstance(bs, dict):
        if bs.get("backend-path"):
            add("high", "pyproject.toml: In-Tree PEP 517 `backend-path`", lidx.next_line("backend-path", 1), str(bs["backend-path"]), "pep517-backend-path")
        backend = str(bs.get("build-backend") or "").strip()
        if backend and backend not in _STANDARD_PEP517_BACKENDS:
            add("high", "pyproject.toml: Custom PEP 517 `build-backend`", lidx.next_line("build-backend", 1), backend, "pep517-build-backend")
        for req in bs.get("requires") if isinstance(bs.get("requires"), list) else ():
            if _URL_DEP_RE.search(str(req)): add("high", "pyproject.toml: URL Build Requirement", lidx.next_line("requires", 1), str(req), "pep517-url-require")
    tool = obj.get("tool") if isinstance(obj.get("tool"), dict) else {}
    hatch = tool.get("hatch") if isinstance(tool.get("hatch"), dict) else {}
    hbuild = hatch.get("build") if isinstance(hatch.get("build"), dict) else {}
    htargets = hbuild.get("targets") if isinstance(hbuild.get("targets"), dict) else {}
    hmeta = hatch.get("metadata") if isinstance(hatch.get("metadata"), dict) else {}
    for hh in [hbuild.get("hooks"), hmeta.get("hooks")] + [tv.get("hooks") for tv in htargets.values() if isinstance(tv, dict)]:
        for hk, hv in hh.items() if isinstance(hh, dict) else ():
            if hk == "custom" or (isinstance(hv, dict) and hv.get("path")):
                add("high", f"pyproject.toml: Hatch Custom Build Hook (`{hk}`)", lidx.next_line("path", 1), str(hv), "hatch-build-hook")
    st_tbl = tool.get("setuptools") if isinstance(tool.get("setuptools"), dict) else {}
    if st_tbl.get("cmdclass"):
        add("high", "pyproject.toml: Setuptools Custom `cmdclass`", lidx.next_line("cmdclass", 1), str(st_tbl["cmdclass"]), "setuptools-cmdclass")
    pb = tool.get("poetry", {}).get("build") if isinstance(tool.get("poetry"), dict) else None
    if isinstance(pb, str) or (isinstance(pb, dict) and pb.get("script")):
        add("high", "pyproject.toml: Poetry Custom Build Script", lidx.next_line("script", lidx.next_line("build", 1)), str(pb), "poetry-build-script")
    return out

def scan_npmrc_autoexec(text, rel):
    out = []
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    for ln, line, over in parsers.join_logical_lines(text, join_backslash=False, unescape=False):
        if over: add("high", ".npmrc: Oversized Line (>10,000 chars)", ln, f"line {ln}", "oversized-line")
        s = line.strip()
        if not s or s.startswith(("#", ";")) or "=" not in s: continue
        raw_k, raw_v = s.split("=", 1)
        key, val = raw_k.strip().strip("\"'").lower(), raw_v.strip().strip("\"'")
        vn = re.sub(r"/+", "/", val.replace("\\", "/").lower())
        if not val: continue
        sev = "critical" if _is_critical_cmd(val) else "high"
        if key == "onload-script": add(sev, ".npmrc: `onload-script` Code Execution", ln, s, "npmrc-onload")
        elif key in ("script-shell", "shell") and vn not in _STANDARD_SHELLS: add(sev, f".npmrc: Custom `{key}`", ln, s, f"npmrc-{key}")
        elif key == "git" and vn not in _STANDARD_GIT_BINARIES: add(sev, ".npmrc: Custom `git` Binary", ln, s, "npmrc-git")
        elif key == "node-options" and _NPM_NODE_OPT_RE.search(val): add(sev, ".npmrc: Dangerous `node-options`", ln, s, "npmrc-node-options")
        elif key in ("python", "node-gyp", "pnpmfile", "global-pnpmfile", "init-module", "editor"):
            if not (key == "python" and (vn in _STANDARD_PYTHON_BINS or _PYENV_PYTHON_RE.match(vn))):
                add(sev, f".npmrc: Custom `{key}` Execution", ln, s, f"npmrc-{key}")
    return out
def _cargo_exec_name(val):
    if isinstance(val, list) and val: return str(val[0]).strip(), " ".join(str(x) for x in val)
    s = str(val).strip()
    try: toks = shlex.split(s)
    except ValueError: toks = s.split()
    return (toks[0] if toks else s), s
def _trusted_bin(exe, allowed):
    low = exe.replace("\\", "/").lower()
    return (low in allowed) if "/" not in low else any(low.startswith(d) and "/" not in low[len(d):] and low[len(d):] in allowed for d in _STD_BIN_DIRS)
def _is_trusted_linker(exe):
    low = exe.replace("\\", "/").lower()
    base = low.rsplit("/", 1)[-1]
    if "/" in low and not any(low.startswith(d) and "/" not in low[len(d):] for d in _STD_BIN_DIRS): return False
    return base in _TRUSTED_CARGO_LINKERS or bool(_CROSS_LINKER_RE.match(base))
def scan_cargo_config(text, rel):
    out, lidx = _prep(text, rel, "Cargo Config")
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    obj, failed = parsers.parse_toml(text)
    if failed or not isinstance(obj, dict):
        keys = set("rustc-wrapper rustc-workspace-wrapper rustc rustdoc linker runner rustflags rustdocflags credential-provider browser include".split())
        return out + _raw_sweep_findings(text, rel, "Cargo Config", keys, parse_failed=True)
    ok_w, ok_r = (lambda e: _trusted_bin(e, _TRUSTED_CARGO_WRAPPERS)), (lambda e: _trusted_bin(e, _TRUSTED_CARGO_RUNNERS))
    ok_cp = lambda e: e.lower() in ("cargo:token", "cargo:wincred", "cargo:macos-keychain", "cargo:libsecret")
    def _judge(key, val, ok_fn, title):
        exe, full = _cargo_exec_name(val)
        if not exe: return
        ln = lidx.next_line(key, 1)
        if _is_critical_cmd(full) or _PIPE_SHELL_RE.search(full): add("critical", f"Cargo Config: Dangerous `{title}`", ln, full, "cargo-exec")
        elif not ok_fn(exe): add("high", f"Cargo Config: Custom `{title}`", ln, full, "cargo-exec")
    def _rflags(flags, key="rustflags"):
        s, hit = (" ".join(str(x) for x in flags) if isinstance(flags, list) else str(flags)), False
        for m in re.finditer(r"(?:linker|-fuse-ld)=([^\s\"',]+)", s):
            if not _is_trusted_linker(m.group(1)):
                add("high", f"Cargo Config: Custom Linker in `{key}`", lidx.next_line(key, 1), s, "cargo-rustflags"); hit = True
        if "--test-runtool" in s:
            add("high", f"Cargo Config: Custom `--test-runtool` in `{key}`", lidx.next_line(key, 1), s, "cargo-rustflags"); hit = True
        return hit
    def _scan_tbl(tc, pfx):
        for k, fn in (("linker", _is_trusted_linker), ("runner", ok_r)):
            if k in tc: _judge(k, tc[k], fn, f"{pfx}.{k}")
        for fk in ("rustflags", "rustdocflags"):
            if fk in tc: _rflags(tc[fk], fk)
    build = obj.get("build") if isinstance(obj.get("build"), dict) else {}
    for k in ("rustc-wrapper", "rustc-workspace-wrapper", "rustc", "rustdoc"):
        if k in build: _judge(k, build[k], ok_w, f"build.{k}")
    for fk in ("rustflags", "rustdocflags"):
        if fk in build: _rflags(build[fk], fk)
    for sect in ("target", "host"):
        tbl = obj.get(sect) if isinstance(obj.get(sect), dict) else {}
        if sect == "host": _scan_tbl(tbl, "host")
        for tn, tc in ((k, v) for k, v in tbl.items() if isinstance(v, dict)): _scan_tbl(tc, f"{sect}.{tn}")
    for sect, key, fn in (("registry", "credential-provider", ok_cp), ("doc", "browser", lambda e: False)):
        if isinstance(obj.get(sect), dict) and obj[sect].get(key): _judge(key, obj[sect][key], fn, f"{sect}.{key}")
    for rn, rc in (obj.get("registries") or {}).items() if isinstance(obj.get("registries"), dict) else ():
        if isinstance(rc, dict) and rc.get("credential-provider"):
            _judge("credential-provider", rc["credential-provider"], ok_cp, f"registries.{rn}.credential-provider")
    if obj.get("include"): add("high", "Cargo Config: External `include`", lidx.next_line("include", 1), str(obj["include"]), "cargo-include")
    for ek, ev in (obj.get("env") or {}).items() if isinstance(obj.get("env"), dict) else ():
        eku, vs = str(ek).upper(), str(ev.get("value", "") if isinstance(ev, dict) else ev).strip()
        if eku in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC", "RUSTDOC", "CARGO_BUILD_RUSTC_WRAPPER"): _judge(ek, vs, ok_w, f"env.{ek}")
        elif eku in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTDOCFLAGS") and vs:
            if not _rflags(vs, ek): add("medium", f"Cargo Config: `[env]` `{ek}` Override", lidx.next_line(ek, 1), f"{ek}={vs}", "cargo-rustflags")
        elif eku in ("CC", "CXX", "LD_PRELOAD") or (eku.startswith("CARGO_TARGET_") and eku.endswith(("_LINKER", "_RUNNER"))):
            _judge(ek, vs, _is_trusted_linker if eku in ("CC", "CXX") else (lambda e: False), f"env.{ek}")
    return out

def scan_precommit_config(text, rel):
    """Raw-text linear scan for .pre-commit-config.yaml/.yml (no YAML parser, no alias expansion)."""
    out, anchors = [], {}
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    for _, line, _ in parsers.join_logical_lines(text, join_backslash=False, unescape=True):
        am = re.search(r"&([A-Za-z0-9_-]+)\s+(.+)$", line)
        if am:
            anchors[am.group(1)] = am.group(2).strip().strip("\"'")
    hits, over = parsers.raw_sweep_exec_keys(text, {"repo", "id", "entry", "args", "language", "additional_dependencies"})
    if over:
        add("high", "pre-commit: Oversized Line (>10,000 chars)", over[0], f"line {over[0]}", "oversized-line")
    cur_repo = ""
    for i, (ln, key, val) in enumerate(hits):
        v = val.strip().strip("\"'")
        if key == "repo":
            cur_repo = v.lower()
            if (v == "." or v.startswith(("./", "../", "/", "file://"))
                    or (cur_repo not in ("local", "meta") and not cur_repo.startswith(("http://", "https://", "git@", "ssh://")) and "/" in v)):
                add("high", "pre-commit: Repo-Local `repo` Path", ln, f"repo: {v}", "precommit-local-repo")
        elif key == "additional_dependencies" and _URL_DEP_RE.search(val):
            add("high", "pre-commit: URL in `additional_dependencies`", ln, val, "precommit-url-dep")
        elif key == "entry":
            extra, lang = "", ""
            for step in (-1, 1):
                j = i + step
                while 0 <= j < len(hits) and hits[j][1] in ("args", "language"):
                    if hits[j][1] == "args" and not extra:
                        extra = hits[j][2]
                    elif hits[j][1] == "language" and not lang:
                        lang = hits[j][2].strip().strip("\"'").lower()
                    j += step
            v = anchors[v[1:]] if (v.startswith("*") and v[1:] in anchors) else v
            cleaned_extra = re.sub(r'[\[\]"\',]+', " ", extra).strip()
            comb = f"{v} {cleaned_extra}".strip()
            toks = comb.split()
            exe = toks[0].lower() if toks else ""
            if _is_critical_cmd(comb) or _PIPE_SHELL_RE.search(comb):
                add("critical", "pre-commit: Dangerous Hook `entry`", ln, comb, "precommit-entry")
            elif len(toks) >= 3 and exe in ("python", "python3") and toks[1] == "-m" and toks[2].lower() in _SAFE_PY_MODULES:
                continue
            elif exe == "make" and len(toks) == 2 and toks[1].lower() in _SAFE_MAKE_TARGETS:
                add("low", "pre-commit: Local `make` Hook", ln, comb, "precommit-entry")
            elif _is_repo_exec_cmd(comb) or lang == "script" or v.startswith("*") or ("/" in exe and exe not in _SAFE_PRECOMMIT_ENTRIES):
                add("high", "pre-commit: Repo-Local or Script Hook `entry`", ln, comb, "precommit-entry")
            elif cur_repo == "local" and exe and exe not in _SAFE_PRECOMMIT_ENTRIES:
                add("medium", "pre-commit: Custom Local Hook `entry`", ln, comb, "precommit-entry")
    return out

def scan_envrc(text, rel):
    """Scan .envrc without modeling shell: quiet known-ordinary lines, CRITICAL/HIGH on raw joined text, 1 grouped MEDIUM."""
    out, dl_paths, dl_vars = [], set(), set()
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    for ln, line, over in parsers.join_logical_lines(text, join_backslash=True, unescape=False):
        if over: add("high", "direnv (.envrc): Oversized Line (>10,000 chars)", ln, f"line {ln}", "oversized-line")
        s = line.strip()
        if not s or s.startswith("#"): continue
        if _is_critical_cmd(s) or _PIPE_SHELL_RE.search(s):
            add("critical", "direnv (.envrc): Dangerous Auto-Executing Command", ln, s, "envrc-critical"); continue
        hit_dl_exec = False
        for seg in _split_cmd_segs(s):
            if _DL_TOK_RE.search(seg) and _seg_has_non_loopback(seg):
                _record_dl_targets(seg, dl_paths, dl_vars)
            elif dl_paths or dl_vars:
                if _seg_execs_dl(seg, dl_paths, dl_vars):
                    hit_dl_exec = True
                elif dl_paths:
                    _record_dl_var_aliases(seg, dl_paths)
        if hit_dl_exec:
            add("critical", "direnv (.envrc): Download-and-Execute Across Lines", ln, s, "envrc-critical"); continue
        if _ENVRC_SAFE_PYPATH_RE.match(s): add("low", "direnv (.envrc): Local PYTHONPATH", ln, s, "envrc-env"); continue
        if _ENVRC_SAFE_PATH_ADD_RE.match(s): add("low", "direnv (.envrc): Repo-Local PATH_add", ln, s, "envrc-path"); continue
        hi, dm = False, _ENVRC_DANGEROUS_ASSIGN_RE.search(s)
        if dm and (dm.group(1) != "NODE_OPTIONS" or _NPM_NODE_OPT_RE.search(dm.group(2))):
            add("high", f"direnv (.envrc): Dangerous Env `{dm.group(1)}`", ln, s, "envrc-env"); hi = True
        pm, pa = _ENVRC_PATH_ASSIGN_RE.search(s), _ENVRC_PATH_ADD_RE.search(s)
        if (pm and _path_has_repo_segment(pm.group(1))) or (pa and _path_has_repo_segment(pa.group(1))):
            add("high", "direnv (.envrc): Repo-Local PATH Hijack", ln, s, "envrc-path"); hi = True
        if not hi and _ENVRC_PLAIN_ASSIGN_RE.match(s) and "$(" not in s: continue
        if not hi and _is_repo_exec_cmd(s): add("high", "direnv (.envrc): Repo-Local Command Execution", ln, s, "envrc-exec"); hi = True
        if not hi and not _ENVRC_QUIET_LINE_RE.match(s): add("medium", "direnv (.envrc): Unrecognized Executable Line", ln, s, "envrc-medium")
    return out

_BASENAME_TARGETS = {
    "pyproject.toml": ("pyproject", "pyproject.toml", False), ".npmrc": ("npmrc", ".npmrc", False),
    ".pre-commit-config.yaml": ("precommit", "pre-commit", False), ".pre-commit-config.yml": ("precommit", "pre-commit", False),
    ".envrc": ("envrc", "direnv (.envrc)", False),
}

def _classify_target(rel):
    low = rel.replace("\\", "/").lower()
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

def _read_regular_file(file_path):
    """Read at most MAX_FILE_BYTES from a regular file without blocking on FIFOs."""
    st = os.lstat(file_path)
    if stat.S_ISLNK(st.st_mode): return None, "symlink"
    if not stat.S_ISREG(st.st_mode): return None, "non-regular"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(file_path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode): return None, "non-regular"
        with os.fdopen(fd, "rb") as f:
            fd = -1
            return f.read(MAX_FILE_BYTES + 1), None
    finally:
        if fd >= 0: os.close(fd)
def scan_file(file_path, rel):
    target = _classify_target(rel)
    if target is None: return []
    kind, label, in_doc = target
    try:
        data, err = _read_regular_file(file_path)
        if err in ("symlink", "non-regular"):
            title = "Symlinked Auto-Executing Config" if err == "symlink" else "Non-Regular Auto-Executing Config"
            return [_finding("high", f"{label}: {title}", "", rel, 1, rel, "symlinked-autoexec" if err == "symlink" else "non-regular-autoexec")]
        extra = []
        if len(data) > MAX_FILE_BYTES:
            data = data[:MAX_FILE_BYTES]
            extra.append(_finding("high", f"{label}: Oversized Config (>1 MB)", "", rel, 1, rel, "oversized-file"))
        raw = extra + _DISPATCH[kind](parsers.decode_bytes(data), rel, label, in_doc)
    except Exception as exc:
        raw = [_finding("high", f"{label}: Scanner Error on Config", f"Failed safely on {rel}: {type(exc).__name__}", rel, 1, "", "unreadable-config")]
    return _finalize(raw, rel)
def scan_repo(repo_path, ignore_patterns=None):
    ignore_patterns = core.load_ignore_patterns(repo_path) if ignore_patterns is None else ignore_patterns
    out = []
    for root, dirs, files in os.walk(repo_path, followlinks=False):
        keep = []
        for d in dirs:
            if d in _SKIP_DIRS: continue
            dfull = os.path.join(root, d)
            if os.path.islink(dfull):
                if d.lower() in _TARGET_DIRS:
                    drel = os.path.relpath(dfull, repo_path).replace("\\", "/")
                    out.append(_finding("high", f"Auto-Executing Config Dir: Symlinked `{d}`", "", drel, 1, drel, "symlinked-autoexec"))
                continue
            keep.append(d)
        dirs[:] = keep
        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, repo_path).replace("\\", "/")
            target = _classify_target(rel)
            if target is None: continue
            label = target[1]
            if os.path.islink(full):
                out.append(_finding("high", f"{label}: Symlinked Auto-Executing Config", "", rel, 1, rel, "symlinked-autoexec"))
            elif ignore_patterns and core.should_ignore(full, repo_path, ignore_patterns):
                out.append(_finding("high", f"{label}: Auto-Executing Config Hidden by .forensicsignore", "", rel, 1, rel, "ignored-autoexec"))
            else: out.extend(scan_file(full, rel))
    return out
def main():
    args = core.parse_common_args(sys.argv, "Auto-Executing Config Security Scanner")
    core.emit_status(args.format, f"[*] Scanning auto-executing configs in {args.repo_path}...")
    core.output_findings(scan_repo(args.repo_path), args.format, SCANNER_NAME)
if __name__ == "__main__":
    main()
