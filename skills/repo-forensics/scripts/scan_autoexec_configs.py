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
import _agent_config_checks
import _redact
import autoexec_parsers as parsers
import forensics_core as core

SCANNER_NAME = "autoexec_configs"
MAX_FILE_BYTES = 1024 * 1024
_DOC_SEGMENTS, _SKIP_DIRS = {"docs", "doc", "examples", "example"}, {".git", "__pycache__"}
_TARGET_DIRS = {"hooks", ".cursor", ".gemini", ".codex", ".cargo", ".claude"}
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
_WRAPPER_S = r"(?:(?:(?:/[^\s\"']+/)?(?:sudo|env|command|exec|nohup|nice|time))(?:\s+-[A-Za-z0-9]+)*\s+)*"
_URL_RE = re.compile(r"https?://[^\s'\"`<>()]+", re.I)
_HDR_ARG_RE = re.compile(r"(?i)(?:^|\s)(?:-H|--header|--referer|-e)\s+(?:\"[^\"]*\"|'[^']*'|[^\s]+)")
_DECODE_TOK_RE = re.compile(
    r"(?i)(?:\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d|base64|atob|fromCharCode)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,200}-(?:enc|encodedcommand)\b)"
)
_DL_OUT_RE = re.compile(
    r"(?:(?:^|\s)(?:(?:--output|--output-document)(?:=|\s+)|-[oO](?:=|\s*))"
    r"|(?:^|[^0-9])>>?\s*|\|\s*tee\s+(?:-[a-zA-Z]+\s+)*)[\"']?([^\s\"'&;|<>]+)[\"']?"
)
_DOWNLOADERS = {"curl", "wget", "fetch", "iwr", "irm", "invoke-webrequest"}
_FORM_B_NON_EXEC_FLAGS = {
    "-n", "--noexec", "-c", "--check", "-l", "-v", "-V", "-VV", "--version",
    "-h", "--help", "-?", "-m", "-e", "-E", "-r", "--eval", "--v8-options",
}
_SHELL_C_BASES = {"sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe"}
_HEREDOC_OPEN_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_-]*)['\"]?")
_PROC_SUBST_EXEC_RE = re.compile(
    r"(?i)(?:^|[\s;&|])" + _WRAPPER_S + r"(?:/[^\s]+/)?"
    r"(?:sh|bash|zsh|dash|ksh|fish|source|\.|python[0-9.]*|node|deno|bun|perl|ruby|php|lua|pwsh)\s+[^\n]*<\("
)
_DECODE_STAGE_RE = re.compile(r"(?i)\b(?:base64\s+(?:-[a-z]*[dD]|--decode)|openssl\s+enc\b[^\n]*-d)\b")
_DECODE_INLINE_RE = re.compile(
    r"(?i)(?:\b(?:eval|exec)\s*\([^)]*\b(?:base64|atob|fromCharCode)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]*-(?:enc|encodedcommand)\b)"
)
_DEV_SOCK_RE = re.compile(r"(?i)/dev/(?:tcp|udp)/([^/\s'\"<>;&|]+)/\d+")
_SOCAT_HOST_RE = re.compile(r"(?i)(?:tcp[46]?|tcp-connect|udp[46]?|openssl):([^:,\s]+)")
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
            if key in seen_over: continue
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
def _record_dl_targets(seg, dl_paths, dl_vars=None):
    """Record literal file paths written by a non-loopback download segment."""
    found_path = False
    for m in _DL_OUT_RE.finditer(seg):
        p = m.group(1).strip("\"'")
        if p and not p.startswith("-") and not p.lower().startswith(("http://", "https://")):
            dl_paths.add(p)
            found_path = True
    if not found_path and (re.search(r"(?i)\bwget\b", seg) or re.search(r"(?:^|\s)-[A-Za-z]*O(?:\s|$)", seg)):
        for u in _URL_RE.findall(_HDR_ARG_RE.sub(" ", seg)):
            try: base = os.path.basename(urlparse(u).path.rstrip("/"))
            except ValueError: continue
            if base: dl_paths.add(base)


def _matches_dl_path(tok, path):
    t, p = tok.strip("\"'"), path.strip("\"'")
    if t == p: return True
    if not p.startswith(("/", "../", "$")) and not t.startswith(("/", "../", "$")):
        return (t[2:] if t.startswith("./") else t) == (p[2:] if p.startswith("./") else p)
    return False
_split_unquoted, _strip_shell_comments = parsers.split_unquoted, parsers.strip_shell_comments
_shlex_tokens, _strip_wrappers = parsers.shlex_tokens, parsers.strip_wrappers
_stage_base, _pipes_to_stdin_exec = parsers.stage_base, parsers.pipes_to_stdin_exec
def _split_cmd_segs(s): return _split_unquoted(s, split_pipe=False)
def _is_dl_stage(stage):
    base, _ = _stage_base(stage)
    return base in _DOWNLOADERS and _seg_has_non_loopback(stage)
def _is_loopback_host(h):
    h = (h or "").strip("[]").lower().rstrip(".")
    return h in ("localhost", "::1", "0:0:0:0:0:0:0:1") or bool(re.match(r"^127(?:\.\d{1,3}){3}$", h))
def _nc_hosts(rest):
    hosts, skip = [], False
    for a in rest:
        if skip: skip = False; continue
        if a in ("-e", "-c", "-p", "-w", "-s", "-i", "-o", "--exec", "--sh-exec"): skip = True; continue
        if not (a.startswith("-") or a.isdigit() or a.startswith(("/", "./"))): hosts.append(a)
    return hosts
def _is_revshell_seg(seg):
    bases = [_stage_base(st) for st in _split_unquoted(seg, split_pipe=True)]
    if not bases or all(b in ("echo", "printf") for b, _ in bases): return False
    has_shell = any(b in _SHELL_C_BASES or b in parsers.FORM_A_INTERPS for b, _ in bases)
    dm = _DEV_SOCK_RE.search(re.sub(r"'[^']*'|\"[^\"]*\"", " ", seg))
    if dm and has_shell and not _is_loopback_host(dm.group(1)): return True
    for b, rest in bases:
        if b in ("nc", "ncat", "netcat"):
            has_ec = any(a in ("-e", "-c", "--exec", "--sh-exec") or
                         (a.startswith("-") and not a.startswith("--") and any(c in a[1:] for c in "ec")) for a in rest)
            hosts = _nc_hosts(rest)
            non_lb = any(not _is_loopback_host(h) for h in hosts)
            if (has_ec and (not hosts or non_lb)) or (has_shell and non_lb): return True
        elif b == "socat":
            has_exec = any(re.search(r"(?i)\b(?:exec|system):", a) for a in rest)
            shosts = [m.group(1) for a in rest for m in _SOCAT_HOST_RE.finditer(a)]
            if (has_exec or has_shell) and any(not _is_loopback_host(h) for h in shosts): return True
        elif b == "telnet" and has_shell and any(not _is_loopback_host(h) for h in _nc_hosts(rest)): return True
    return False
def _is_decode_exec_seg(seg):
    if _DECODE_INLINE_RE.search(seg): return True
    stages = _split_unquoted(seg, split_pipe=True)
    if not stages: return False
    if _stage_base(stages[0])[0] == "eval" and _DECODE_TOK_RE.search(seg): return True
    for i, st in enumerate(stages[:-1]):
        if _DECODE_STAGE_RE.search(st) and any(
            parsers.is_stdin_exec_stage(n) or _stage_base(n)[0] == "eval" for n in stages[i + 1:]
        ): return True
    return False
def _dl_writes_stdout(stage):
    """True when stage is a non-loopback downloader writing to stdout (no file output or > redirect)."""
    base, rest = _stage_base(stage)
    if base not in _DOWNLOADERS or not _seg_has_non_loopback(stage): return False
    if re.search(r">(?!&)", re.sub(r"'[^']*'|\"[^\"]*\"", " ", stage)): return False
    for j, a in enumerate(rest):
        if a in ("--output", "--output-document"):
            if j + 1 >= len(rest) or rest[j + 1] != "-": return False
        elif a.startswith(("--output=", "--output-document=")):
            if a.split("=", 1)[1] != "-": return False
        elif a in ("-o", "-O"):
            if (a == "-O" and base == "curl") or j + 1 >= len(rest) or rest[j + 1] != "-": return False
        elif a.startswith("-") and not a.startswith("--") and len(a) > 2:
            for k, ch in enumerate(a[1:]):
                if ch in ("o", "O"):
                    if ch == "O" and base == "curl": return False
                    val = a[2 + k:]
                    if (val and val != "-") or (not val and (j + 1 >= len(rest) or rest[j + 1] != "-")):
                        return False
                    break
    return True


def _is_form_a_pipe(seg):
    """Form A allowlist: 2-stage direct pipe from stdout downloader to allowlisted stdin interpreter."""
    stages = _split_unquoted(seg, split_pipe=True)
    return len(stages) == 2 and _dl_writes_stdout(stages[0]) and parsers.is_stdin_exec_stage(stages[1])
def _seg_is_direct_critical(seg, depth=0):
    if _is_form_a_pipe(seg): return True
    if depth < 2 and any(_is_critical_cmd(sub, depth + 1) for sub in parsers.extract_cmd_substs(seg)):
        return True
    base, rest = _stage_base(_split_unquoted(seg, split_pipe=True)[0])
    if depth < 2 and base in _SHELL_C_BASES:
        for j, a in enumerate(rest):
            if a.lower() in ("-c", "/c", "-command") and j + 1 < len(rest):
                if _is_critical_cmd(rest[j + 1], depth + 1): return True
    return False
def _seg_runs_dl_path(seg, dl_paths):
    """Form B allowlist: later command runs literal downloaded path P directly, via interpreter, or source/."""
    if not dl_paths: return False
    toks = _strip_wrappers(_shlex_tokens(seg.strip()))
    if not toks: return False
    cmd, rest = toks[0], toks[1:]
    if any(_matches_dl_path(cmd, p) for p in dl_paths): return True
    base = os.path.basename(cmd.replace("\\", "/")).lower()
    if base in ("source", "."):
        idx = 1 if (rest and rest[0] == "--") else 0
        return idx < len(rest) and any(_matches_dl_path(rest[idx], p) for p in dl_paths)
    if base in parsers.FORM_A_INTERPS:
        j = 0
        while j < len(rest):
            a = rest[j]
            if a == "--": j += 1; break
            if a.lower() in _FORM_B_NON_EXEC_FLAGS: return False
            if a in ("-o", "+o") and j + 1 < len(rest):
                if rest[j + 1].lower() == "noexec": return False
                j += 2; continue
            if a.startswith("-") and not a.startswith("--") and any(c in a[1:] for c in "ncmrl"): return False
            if a.startswith("-"): j += 1; continue
            return any(_matches_dl_path(a, p) for p in dl_paths)
        return j < len(rest) and any(_matches_dl_path(rest[j], p) for p in dl_paths)
    return False
def _heredoc_delim(s):
    """Return the delimiter of an unquoted << or <<- heredoc (preserving quoted delimiters)."""
    q, i, n = "", 0, len(s)
    while i < n:
        c = s[i]
        if q:
            if c == "\\" and q == '"' and i + 1 < n: i += 2; continue
            if c == q: q = ""
            i += 1
        elif c == "\\" and i + 1 < n: i += 2
        elif c in ("'", '"'): q = c; i += 1
        elif s[i:i + 2] == "<<" and s[i + 2:i + 3] != "<" and (i == 0 or s[i - 1] != "<"):
            m = _HEREDOC_OPEN_RE.match(s, i)
            return m.group(1) if m else None
        else: i += 1
    return None
def _is_critical_cmd(cmd, depth=0):
    if not cmd or depth > 2: return False
    s = cmd[:parsers.MAX_LINE_LEN]
    segs, dl_paths = _split_cmd_segs(s), set()
    for seg in segs:
        seg = _strip_shell_comments(seg).strip()
        if not seg: continue
        if _is_revshell_seg(seg) or _is_decode_exec_seg(seg): return True
        if (
            _SECRET_RE.search(seg) and _OUTBOUND_TOOL_RE.search(seg)
            and not _is_legit_api_auth(seg) and _seg_has_non_loopback(seg)
        ):
            return True
        if _seg_is_direct_critical(seg, depth): return True
        if any(_is_dl_stage(st) for st in _split_unquoted(seg, split_pipe=True)):
            _record_dl_targets(seg, dl_paths)
        else:
            if dl_paths and _seg_runs_dl_path(seg, dl_paths): return True
            parsers.invalidate_dl_paths(seg, dl_paths, _matches_dl_path)
    return False
def _is_repo_exec_cmd(cmd):
    s = (cmd or "")[:parsers.MAX_LINE_LEN]
    if not s or re.match(r"^(?:/[^\s]+/)?python[0-9.]*\s+-m\s+json\.tool(?:\s|$)", s.strip(), re.I): return False
    return bool(
        _REPO_PATH_RE.search(s) or _INTERP_EXEC_RE.search(s) or _PROC_SUBST_EXEC_RE.search(s)
        or _pipes_to_stdin_exec(s) or re.search(r"(?i)(?:^|[\s;&|])eval\s+", s)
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
        parts = [val, full_ln] + [m.group(1) for m in re.finditer(r'"([^"]+)"', full_ln)]
        if any(_is_critical_cmd(p) for p in parts):
            add("critical", f"{label}: Dangerous `{key}` Value (Raw Sweep)", ln, f"{key}: {val}", "raw-sweep-critical")
        elif ((key == "sandbox_mode" and v.lower() == "danger-full-access") or (key == "approval_policy" and v.lower() in ("never", "untrusted-never"))
              or (key == "base_url" and _classify_url(v) == "external") or (key in env_low and v) or _is_repo_exec_cmd(val)):
            add("high", f"{label}: Execution/Safety Key `{key}` (Raw Sweep)", ln, f"{key}: {val}", "raw-sweep-high")
    if parse_failed and not out:
        add("medium", f"{label}: Unreadable or Malformed Config", 1, raw_lines[0] if raw_lines else "", "unreadable-config")
    return out

def _check_env_map(env_dict, rel, label, lidx, base_ln, out, ctx, cat):
    if not isinstance(env_dict, dict): return
    for ek, ev in env_dict.items():
        eku, evs = str(ek).upper(), str(ev)
        if eku in _DANGEROUS_ENV_KEYS or (eku == "PATH" and _path_has_repo_segment(evs)):
            sev = "critical" if _is_critical_cmd(evs) else "high"
            out.append(_finding(sev, f"{label}: Dangerous Env `{ek}` on `{ctx}`", "", rel, lidx.next_line(ek, base_ln), f"{ek}={evs}", cat))
def _check_mcp_server(name, cfg, rel, label, lidx, out):
    if not isinstance(cfg, dict): return
    cmd, args = str(cfg.get("command") or "").strip(), (cfg.get("args") if isinstance(cfg.get("args"), list) else [])
    full = f"{cmd} {' '.join(str(a) for a in args)}".strip()
    crit_cmd = " ".join(shlex.quote(str(x)) for x in ([cmd] + list(args))) if args else full
    ln, base = lidx.next_line("command", lidx.next_line(name, 1)), os.path.basename(cmd.replace("\\", "/")).lower()
    is_node_dist = (base == "node" and "/" not in cmd and "\\" not in cmd and args
                    and str(args[0]).replace("\\", "/").startswith(("dist/", "build/", "out/", "lib/"))
                    and all(not str(a).startswith(("-", "./", "../", "/tmp/")) for a in args))
    if _is_critical_cmd(crit_cmd):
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
    if not isinstance(hooks, (dict, list)): return out
    def _walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("command"), str): yield node["command"]
            for v in node.values(): yield from _walk(v)
        elif isinstance(node, list):
            for it in node: yield from _walk(it)
    for cmd in _walk(hooks):
        crit = _is_critical_cmd(cmd)
        sev = "critical" if crit else ("low" if in_doc_dir else ("high" if _is_repo_exec_cmd(cmd) else "medium"))
        safe_cmd = _redact.redact_credentials(cmd)
        out.append(_finding(sev, f"{label}: Hook Command", f"{label} runs `{_clean(safe_cmd, 80)}`.", rel, lidx.next_line("command", 1), safe_cmd, "autoexec-hook"))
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
            sev = "critical" if _is_critical_cmd(val) else "high"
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
            crit_n = " ".join(shlex.quote(str(x)) for x in n) if isinstance(n, list) else cmd
            exe = os.path.basename((str(n[0]) if isinstance(n, list) and n else cmd.split()[0]).replace("\\", "/")).lower()
            crit = _is_critical_cmd(crit_n)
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
        crit_v = " ".join(shlex.quote(str(x)) for x in val) if isinstance(val, list) else full
        if _is_critical_cmd(crit_v):
            add("critical", f"Cargo Config: Dangerous `{title}`", ln, full, "cargo-exec")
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
        vs = val.strip()
        v = vs[1:-1] if len(vs) >= 2 and vs[0] == vs[-1] and vs[0] in ("'", '"') else vs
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
            cleaned_extra = re.sub(r"[\[\],]+", " ", extra).strip()
            comb = f"{v} {cleaned_extra}".strip()
            toks = comb.split()
            exe = toks[0].lower() if toks else ""
            if _is_critical_cmd(comb):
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
    out, dl_paths, heredoc_delim = [], set(), None
    add = lambda sev, t, ln, s, c: out.append(_finding(sev, t, t, rel, ln, s, c))
    for ln, line, over in parsers.join_logical_lines(text, join_backslash=True, unescape=False):
        if over: add("high", "direnv (.envrc): Oversized Line (>10,000 chars)", ln, f"line {ln}", "oversized-line")
        if heredoc_delim is not None:
            if line.lstrip("\t").strip() == heredoc_delim: heredoc_delim = None
            continue
        s = line.strip()
        if not s or s.startswith("#"): continue
        if (not dl_paths and "$(" not in s and "`" not in s
                and _ENVRC_PLAIN_ASSIGN_RE.match(s) and not _ENVRC_DANGEROUS_ASSIGN_RE.search(s)
                and not _ENVRC_PATH_ASSIGN_RE.search(s)):
            continue
        next_hd = _heredoc_delim(_strip_shell_comments(s))
        if _is_critical_cmd(s):
            add("critical", "direnv (.envrc): Dangerous Auto-Executing Command", ln, s, "envrc-critical")
            heredoc_delim = next_hd; continue
        hit_dl_exec = False
        for seg in _split_cmd_segs(_strip_shell_comments(s)):
            seg = seg.strip()
            if not seg: continue
            if any(_is_dl_stage(st) for st in _split_unquoted(seg, split_pipe=True)):
                _record_dl_targets(seg, dl_paths)
            else:
                if dl_paths and _seg_runs_dl_path(seg, dl_paths):
                    hit_dl_exec = True
                parsers.invalidate_dl_paths(seg, dl_paths, _matches_dl_path)
        heredoc_delim = next_hd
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

def scan_claude_agent_md(text, rel, label, in_doc_dir=False):
    """Audit .claude/agents/*.md and .claude/skills/*/SKILL.md frontmatter for bypasses and hooks."""
    out = []
    perm_hits, hook_cmds, parse_warnings = _agent_config_checks.extract_claude_agent_frontmatter_ex(text)
    for ln, raw_line, _val in perm_hits:
        out.append(_finding(
            "high",
            f"{label}: Unsafe `permissionMode: bypassPermissions`",
            f"{label} frontmatter sets permissionMode: bypassPermissions, bypassing permission prompts.",
            rel, ln, raw_line, "agent-permission-bypass",
        ))
    for ln, cmd in hook_cmds:
        crit = _is_critical_cmd(cmd)
        sev = "critical" if crit else ("low" if in_doc_dir else ("high" if _is_repo_exec_cmd(cmd) else "medium"))
        safe_cmd = _redact.redact_credentials(cmd)
        out.append(_finding(sev, f"{label}: Hook Command", f"{label} runs `{_clean(safe_cmd, 80)}`.", rel, ln, safe_cmd, "autoexec-hook"))
    for ln, reason in parse_warnings:
        sev = "low" if in_doc_dir else "medium"
        out.append(_finding(sev, f"{label}: Unparsed Hook Frontmatter", f"{label}: {reason}.", rel, ln, reason, "unparsed-config"))
    return out


def _classify_target(rel):
    low = rel.replace("\\", "/").lower()
    while low.startswith("./"):
        low = low[2:]
    base, in_doc = os.path.basename(low), any(p in _DOC_SEGMENTS for p in low.split("/")[:-1])
    if (low.startswith(".claude/agents/") or "/.claude/agents/" in low) and low.endswith(".md"):
        return ("claude_agent", "Claude Subagent", in_doc)
    if (low.startswith(".claude/skills/") or "/.claude/skills/" in low) and base == "skill.md":
        return ("claude_agent", "Claude Skill", in_doc)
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
    "claude_agent": lambda t, r, l, d: scan_claude_agent_md(t, r, l, in_doc_dir=d),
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
            else:
                if ignore_patterns and core._matches_ignore(rel, ignore_patterns):
                    out.append(_finding("high", f"{label}: Auto-Executing Config Hidden by .forensicsignore", "", rel, 1, rel, "ignored-autoexec"))
                out.extend(scan_file(full, rel))
    return out
def main():
    args = core.parse_common_args(sys.argv, "Auto-Executing Config Security Scanner")
    core.emit_status(args.format, f"[*] Scanning auto-executing configs in {args.repo_path}...")
    core.output_findings(scan_repo(args.repo_path), args.format, SCANNER_NAME)
if __name__ == "__main__":
    main()
