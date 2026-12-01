"""Helpers for pre_scan.py (git -c exec overrides, package runners) and
scan_git_config.py (additional exec-capable git config keys).

Stdlib-only and Python 3.8 compatible so pre_scan.py stays fast and standalone.
"""
import os
import re


# --- Package runners (npx, uvx, bunx, pnpm/yarn dlx, pipx, uv tool run) ------

_NPM_RUNNER_VAL_FLAGS = frozenset({
    '-c', '--call', '--node-arg', '--shell', '--userconfig',
    '--registry', '--prefix', '--cache',
})
_PYPI_RUNNER_PKG_FLAGS = frozenset({'--from', '--with', '--with-editable', '--spec'})
_PYPI_RUNNER_VAL_FLAGS = frozenset({
    '-p', '--python', '--index-url', '--extra-index-url', '--default-index',
    '--index', '--cache-dir', '--config-file', '--env-file',
    '--python-preference', '--resolution', '--exclude-newer',
})
_SHELL_SEP_TOKENS = frozenset({';', '&&', '||', '|'})
_SHELL_SEP_RE = re.compile(r'\s*(?:&&|\|\||[;|\n])')


def extra_install_patterns(pm_pattern_cls):
    """Return additional (pattern, pattern_type) entries for package runners."""
    return [
        (pm_pattern_cls('pnpm', r'dlx'), 'npm_runner'),
        (pm_pattern_cls('yarn', r'dlx'), 'npm_runner'),
        (pm_pattern_cls('uv', r'tool\s+run'), 'pypi_runner'),
        (pm_pattern_cls('pipx', r'install'), 'pip_install'),
        (pm_pattern_cls('pipx', r'run'), 'pypi_runner'),
        (re.compile(r'(?<![\w.-])(?:npx|bunx)\s+(.+)'), 'npm_runner'),
        (re.compile(r'(?<![\w.-])uvx\s+(.+)'), 'pypi_runner'),
    ]


def _split_runner_tokens(raw):
    """Tokenize runner arguments up to the first shell command separator."""
    import shlex
    head = _SHELL_SEP_RE.split(raw, 1)[0]
    try:
        tokens = shlex.split(head)
    except ValueError:
        tokens = [t.strip('\'"') for t in head.split()]
    out = []
    for tok in tokens:
        if tok in _SHELL_SEP_TOKENS:
            break
        out.append(tok)
    return out


def _extract_runner_raw(pattern_type, match):
    """Extract only the package token(s) a runner installs, ignoring tool args."""
    if not match:
        return []
    tokens = _split_runner_tokens(match.group(1))
    pkg_flags = []
    first_pos = None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == '--':
            break
        if pattern_type == 'npm_runner':
            if tok in ('-p', '--package') and i + 1 < len(tokens):
                pkg_flags.append(tokens[i + 1])
                i += 2
                continue
            if tok.startswith('--package='):
                val = tok.split('=', 1)[1]
                if val:
                    pkg_flags.append(val)
                i += 1
                continue
            if tok in _NPM_RUNNER_VAL_FLAGS and i + 1 < len(tokens):
                i += 2
                continue
        else:
            if tok in _PYPI_RUNNER_PKG_FLAGS and i + 1 < len(tokens):
                pkg_flags.append(tokens[i + 1])
                i += 2
                continue
            if tok.startswith(('--from=', '--with=', '--with-editable=', '--spec=')):
                val = tok.split('=', 1)[1]
                if val:
                    pkg_flags.append(val)
                i += 1
                continue
            if tok in _PYPI_RUNNER_VAL_FLAGS and i + 1 < len(tokens):
                i += 2
                continue
        if tok.startswith('-'):
            i += 1
            continue
        first_pos = tok
        break

    if pattern_type == 'npm_runner':
        return pkg_flags if pkg_flags else ([first_pos] if first_pos else [])
    if first_pos:
        pkg_flags.append(first_pos)
    return pkg_flags


def extract_runner_packages(pattern_type, match):
    """Return normalized package names for npm_runner / pypi_runner matches."""
    raw = _extract_runner_raw(pattern_type, match)
    if pattern_type == 'pypi_runner':
        return [re.split(r'[>=<!\[\];@]', n)[0] for n in raw if n]
    return [n for n in raw if n]


def pypi_pin_tail(pattern_type, match, default_tail_fn):
    """Return the argument string for check_pypi_pinned_versions().

    For pypi_runner (uvx / uv tool run / pipx run), restrict to the runner's
    own package specifiers so positional arguments passed to the executed tool
    (e.g. `uvx ruff check telnyx==4.87.1`) are never mistaken for installs.
    """
    if pattern_type == 'pypi_runner':
        return ' '.join(_extract_runner_raw(pattern_type, match))
    return default_tail_fn(match)


# --- git -c / git clone -c / --config-env exec-config detection --------------

_GIT_FSMONITOR_INERT = frozenset({'', 'false', 'no', 'off', '0'})
_GIT_HOOKSPATH_INERT = frozenset({'', '/dev/null', 'nul', 'null'})
_GIT_PAGER_EDITOR_INERT = frozenset({
    '', 'cat', 'less', 'more', 'false', 'no', 'off', '0', 'true',
    'vi', 'vim', 'nano', 'emacs',
})
_GIT_GPG_INERT = frozenset({'', 'gpg', 'gpg2'})
_GIT_SAFE_CRED_HELPERS = frozenset({
    '', 'cache', 'store', 'osxkeychain', 'manager', 'manager-core',
    'wincred', 'libsecret', 'netrc',
})
_GIT_ALWAYS_EXEC_KEYS = frozenset({
    'core.sshcommand', 'core.askpass', 'core.gitproxy',
    'core.alternaterefscommand', 'diff.external',
    'uploadpack.packobjectshook', 'init.templatedir',
    'sendemail.sendmailcmd', 'gpg.defaultkeycommand',
    'gpg.ssh.defaultkeycommand', 'interactive.difffilter',
})
_GIT_FILTER_LFS_RE = re.compile(r'^git-lfs(?:\.exe)?\s+(?:clean|smudge|filter-process)\b', re.I)
_GIT_WRAPPERS = frozenset({'sudo', 'env', 'command', 'time', 'nice', 'nohup'})
_ENV_ASSIGN_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')


def _is_git_exec_key_armed(raw_key, value, from_env=False):
    """Return True if git -c <raw_key>=<value> (or --config-env) can execute code."""
    key = raw_key.strip().lower()
    if not key or '.' not in key:
        return False
    parts = key.split('.')
    section, leaf = parts[0], parts[-1]
    has_sub = len(parts) >= 3
    v = (value or '').strip()
    v_low = v.lower()

    if key == 'core.fsmonitor':
        return from_env or v_low not in _GIT_FSMONITOR_INERT
    if key == 'core.hookspath':
        return from_env or v_low not in _GIT_HOOKSPATH_INERT
    if key in _GIT_ALWAYS_EXEC_KEYS:
        return from_env or bool(v)
    if key in ('core.pager', 'core.editor', 'sequence.editor') or (section == 'pager' and len(parts) == 2):
        return from_env or v_low not in _GIT_PAGER_EDITOR_INERT
    if key == 'gpg.program':
        return from_env or v_low not in _GIT_GPG_INERT
    if section == 'credential' and leaf == 'helper':
        if from_env:
            return True
        if not v:
            return False
        if v.startswith('!'):
            return True
        return v.split()[0].lower() not in _GIT_SAFE_CRED_HELPERS
    if section == 'filter' and leaf in ('clean', 'smudge', 'process'):
        return from_env or (bool(v) and not _GIT_FILTER_LFS_RE.match(v))
    if section == 'alias':
        return from_env or v.startswith('!')
    if section == 'submodule' and leaf == 'update':
        return from_env or v.startswith('!')
    if has_sub and (
        (section == 'diff' and leaf in ('textconv', 'command'))
        or (section == 'merge' and leaf == 'driver')
        or (section in ('difftool', 'mergetool', 'browser', 'man') and leaf in ('cmd', 'path'))
        or (section == 'remote' and leaf in ('uploadpack', 'receivepack', 'vcs'))
    ):
        return from_env or bool(v)
    return False


def _split_shell_segments(command):
    """Split a shell command string into simple command token lists."""
    import shlex
    try:
        lex = shlex.shlex(command, posix=True)
        lex.whitespace_split = True
        lex.commenters = ''
        tokens = list(lex)
    except ValueError:
        tokens = command.split()
    segments = []
    cur = []
    for tok in tokens:
        if tok in _SHELL_SEP_TOKENS or tok == '\n':
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def _find_git_index(tokens):
    """Return index of the git binary in a simple command token list, or -1."""
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = os.path.basename(tok.replace('\\', '/')).lower()
        if base in ('git', 'git.exe'):
            return i
        if base in _GIT_WRAPPERS:
            i += 1
            # Skip short wrapper flags (e.g. nice -n 19, sudo -u root)
            while i < len(tokens) and tokens[i].startswith('-'):
                if tokens[i] in ('-n', '-u', '-g', '-C') and i + 1 < len(tokens):
                    i += 2
                else:
                    i += 1
            continue
        return -1
    return -1


def detect_git_exec_config(command):
    """Return a block reason string if command runs git with an exec-capable
    -c / --config-env override, else None."""
    if not command or 'git' not in command:
        return None
    if '-c' not in command and '--config-env' not in command:
        return None
    for seg in _split_shell_segments(command):
        git_idx = _find_git_index(seg)
        if git_idx < 0:
            continue
        i = git_idx + 1
        while i < len(seg):
            tok = seg[i]
            if tok == '--':
                break
            if tok == '-c' and i + 1 < len(seg):
                arg = seg[i + 1]
                i += 2
                if '=' in arg:
                    k, v = arg.split('=', 1)
                    if _is_git_exec_key_armed(k, v, from_env=False):
                        return (
                            f"[repo-forensics] BLOCKED: git -c {k}=... overrides "
                            f"an executable git config key and can run arbitrary code."
                        )
                continue
            if tok.startswith('-c') and len(tok) > 2 and '=' in tok:
                k, v = tok[2:].split('=', 1)
                if _is_git_exec_key_armed(k, v, from_env=False):
                    return (
                        f"[repo-forensics] BLOCKED: git -c {k}=... overrides "
                        f"an executable git config key and can run arbitrary code."
                    )
            elif tok == '--config-env' and i + 1 < len(seg):
                k = seg[i + 1].split('=', 1)[0]
                i += 2
                if _is_git_exec_key_armed(k, '', from_env=True):
                    return (
                        f"[repo-forensics] BLOCKED: git --config-env={k}=... "
                        f"overrides an executable git config key from the environment."
                    )
                continue
            elif tok.startswith('--config-env='):
                k = tok[len('--config-env='):].split('=', 1)[0]
                if _is_git_exec_key_armed(k, '', from_env=True):
                    return (
                        f"[repo-forensics] BLOCKED: git --config-env={k}=... "
                        f"overrides an executable git config key from the environment."
                    )
            i += 1
    return None


# --- scan_git_config.py extra exec-capable keys ------------------------------

def classify_extra_git_config_entry(section, sub, key, value, root=False):
    """Classify exec-capable git config keys not in the legacy switch."""
    v = (value or '').strip()
    if not v:
        return None
    if section == 'uploadpack' and key == 'packobjectshook':
        return {'reason': 'git executes uploadpack.packObjectsHook during upload-pack'}
    if section == 'init' and key == 'templatedir':
        return {'reason': 'git copies hooks and config from init.templateDir on init/clone'}
    if section == 'sendemail' and key == 'sendmailcmd':
        return {'reason': 'git executes sendemail.sendmailCmd to send mail'}
    return None
