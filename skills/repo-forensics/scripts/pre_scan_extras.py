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


# --- git -c / git clone -c / --config-env / GIT_* env exec-config detection --

_SHELL_META_RE = re.compile(r'[;|&$`<>(){}\n\r\x00\\\'"]')
_PLAIN_FLAG_RE = re.compile(r'^--?[A-Za-z0-9][A-Za-z0-9_-]*(?:=[A-Za-z0-9._,:+-]*)?$')
_SSH_OPT_VAL_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_SSH_SAFE_CONFIG_RE = re.compile(r'^(?:/dev/null|none|~/.ssh/[A-Za-z0-9._-]+)$', re.I)
_ENV_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')

_GIT_FSMONITOR_INERT = frozenset({'', 'false', 'no', 'off', '0'})
_GIT_HOOKSPATH_INERT = frozenset({'', '/dev/null', 'nul', 'null'})
_GIT_INERT_BOOL = frozenset({'', 'false', 'no', 'off', '0', 'true', ':'})
_GIT_SAFE_PAGERS = frozenset({'less', 'more', 'cat', 'delta', 'diff-so-fancy', 'bat'})
_GIT_PAGER_UNSAFE_FLAGS = frozenset({'--pager', '--config-file', '--lesskey-file'})
_GIT_SAFE_EDITORS = frozenset({'vi', 'vim', 'nano', 'emacs'})
_GIT_EDITOR_SAFE_FLAGS = frozenset({'-f', '-nw', '-R', '-n', '-q', '-Q', '--wait', '-w'})
_GIT_CODE_SAFE_FLAGS = frozenset({'-w', '--wait', '-n', '--new-window', '-r', '--reuse-window'})
_SSH_SAFE_OPTS = frozenset({
    'identitiesonly', 'stricthostkeychecking', 'batchmode',
    'connecttimeout', 'serveraliveinterval', 'serveralivecountmax',
    'addkeystoagent',
})
_SSH_BOOL_FLAGS = frozenset({'-4', '-6', '-a', '-A', '-C', '-k', '-N', '-n', '-q', '-T', '-v', '-x'})
_GIT_GPG_INERT = frozenset({'', 'gpg', 'gpg2'})
_GIT_SAFE_CRED_EXACT = frozenset({'!gh auth git-credential', '!glab auth git-credential'})
_GIT_SAFE_CRED_HELPERS = frozenset({
    '', 'cache', 'store', 'osxkeychain', 'manager', 'manager-core',
    'wincred', 'libsecret', 'netrc',
})
_GIT_ALWAYS_EXEC_KEYS = frozenset({
    'core.askpass', 'core.gitproxy', 'core.alternaterefscommand',
    'diff.external', 'uploadpack.packobjectshook', 'init.templatedir',
    'sendemail.sendmailcmd', 'gpg.defaultkeycommand',
    'gpg.ssh.defaultkeycommand', 'interactive.difffilter',
    'include.path',
})
_GIT_FILTER_LFS_RE = re.compile(r'^git-lfs(?:\.exe)?\s+(?:clean|smudge|filter-process)\b', re.I)
_GIT_SUBCMDS_TAKING_CONFIG = frozenset({'clone', 'init'})
_GIT_GLOBAL_VAL_FLAGS = frozenset({'-C', '--git-dir', '--work-tree', '--namespace', '--super-prefix'})
_GIT_EXTRA_PREFIX_WORDS = frozenset({'elif', 'while', 'until'})
_GIT_HINT_RE = re.compile(r'g[\'"\\]*i[\'"\\]*t', re.I)
_LINE_CONT_RE = re.compile(r'\\\r?\n')
_GIT_SAFE_CONFIG_FILES = frozenset({
    '', '/dev/null', 'nul', '~/.gitconfig', '$home/.gitconfig', '${home}/.gitconfig',
})
_FIND_EXEC_FLAGS = frozenset({'-exec', '-execdir', '-ok', '-okdir'})
_GIT_ENV_TO_KEY = {
    'git_ssh_command': 'core.sshcommand',
    'git_editor': 'core.editor',
    'git_pager': 'core.pager',
    'pager': 'core.pager',
    'git_external_diff': 'diff.external',
    'git_askpass': 'core.askpass',
}
_STMT_SEPS = frozenset({';', '|', '&', '(', ')', '{', '}'})


def _is_safe_pager(v):
    if not v or v.lower() in _GIT_INERT_BOOL:
        return True
    if _SHELL_META_RE.search(v):
        return False
    parts = v.split()
    if parts[0].lower() not in _GIT_SAFE_PAGERS:
        return False
    for arg in parts[1:]:
        if not _PLAIN_FLAG_RE.match(arg):
            return False
        if arg.split('=', 1)[0].lower() in _GIT_PAGER_UNSAFE_FLAGS:
            return False
    return True


def _is_safe_editor(v):
    if not v or v.lower() in _GIT_INERT_BOOL:
        return True
    if _SHELL_META_RE.search(v):
        return False
    parts = v.split()
    prog = parts[0].lower()
    if prog == 'code':
        return all(a in _GIT_CODE_SAFE_FLAGS for a in parts[1:])
    if prog in _GIT_SAFE_EDITORS:
        return all(a in _GIT_EDITOR_SAFE_FLAGS for a in parts[1:])
    return False


def _is_safe_ssh_command(v):
    """Allow bare ssh with key/host/port/safe-config flags; block program-bearing options."""
    if not v:
        return True
    if _SHELL_META_RE.search(v):
        return False
    parts = v.split()
    if parts[0].lower() not in ('ssh', 'ssh.exe'):
        return False
    args = parts[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _SSH_BOOL_FLAGS:
            i += 1
            continue
        if tok in ('-i', '-p', '-F', '-o'):
            if i + 1 >= len(args):
                return False
            flag, val = tok, args[i + 1]
            i += 2
        elif len(tok) > 2 and tok[:2] in ('-i', '-p', '-F', '-o'):
            flag, val = tok[:2], tok[2:]
            i += 1
        else:
            return False
        if flag == '-i':
            if not val or val.startswith('-'):
                return False
        elif flag == '-p':
            if not val.isdigit():
                return False
        elif flag == '-F':
            if '..' in val or not _SSH_SAFE_CONFIG_RE.match(val):
                return False
        elif flag == '-o':
            if '=' not in val:
                return False
            opt_k, opt_v = val.split('=', 1)
            if opt_k.lower() not in _SSH_SAFE_OPTS or not _SSH_OPT_VAL_RE.match(opt_v):
                return False
    return True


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
    if key == 'core.sshcommand':
        return from_env or not _is_safe_ssh_command(v)
    if key in _GIT_ALWAYS_EXEC_KEYS or (section == 'includeif' and leaf == 'path' and has_sub):
        return from_env or bool(v)
    if key == 'core.pager' or (section == 'pager' and len(parts) == 2):
        return from_env or not _is_safe_pager(v)
    if key in ('core.editor', 'sequence.editor'):
        return from_env or not _is_safe_editor(v)
    if key == 'gpg.program':
        return from_env or bool(_SHELL_META_RE.search(v)) or v_low not in _GIT_GPG_INERT
    if key == 'protocol.ext.allow':
        return from_env or v_low in ('always', 'user')
    if section == 'credential' and leaf == 'helper':
        if from_env:
            return True
        if not v or v in _GIT_SAFE_CRED_EXACT:
            return False
        if _SHELL_META_RE.search(v) or v.startswith('!'):
            return True
        return v.split()[0].lower() not in _GIT_SAFE_CRED_HELPERS
    if section == 'filter' and leaf in ('clean', 'smudge', 'process'):
        return from_env or (bool(v) and (bool(_SHELL_META_RE.search(v)) or not _GIT_FILTER_LFS_RE.match(v)))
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


def _git_block_msg(key, source='-c'):
    return (
        f"[repo-forensics] BLOCKED: git {source} {key}=... overrides "
        f"an executable git config key and can run arbitrary code."
    )


def _check_git_env(env_map):
    """Check collected git environment variables for armed exec overrides."""
    if not env_map:
        return None
    for env_name, git_key in _GIT_ENV_TO_KEY.items():
        if env_name in env_map and _is_git_exec_key_armed(git_key, env_map[env_name], from_env=False):
            return _git_block_msg(env_name.upper(), source='env')
    for cfg_env in ('git_config_global', 'git_config_system'):
        if cfg_env in env_map and env_map[cfg_env].strip().lower() not in _GIT_SAFE_CONFIG_FILES:
            return _git_block_msg(cfg_env.upper(), source='env')
    params = env_map.get('git_config_parameters', '').strip()
    if params:
        import shlex
        try:
            entries = shlex.split(params)
        except ValueError:
            return _git_block_msg('GIT_CONFIG_PARAMETERS', source='env')
        for entry in entries:
            if '=' in entry:
                k, v = entry.split('=', 1)
                if _is_git_exec_key_armed(k, v, from_env=False):
                    return _git_block_msg(k, source='GIT_CONFIG_PARAMETERS')
    for env_name, raw_key in env_map.items():
        if env_name.startswith('git_config_key_'):
            suffix = env_name[len('git_config_key_'):]
            val_name = 'git_config_value_' + suffix
            if val_name in env_map:
                armed = _is_git_exec_key_armed(raw_key, env_map[val_name], from_env=False)
            else:
                armed = _is_git_exec_key_armed(raw_key, '', from_env=True)
            if armed:
                return _git_block_msg(raw_key, source='GIT_CONFIG_COUNT')
    return None


def _read_glued_word(tokens, idx, stop, eq_glued):
    """Reassemble a shell word split around unquoted `=` by _ps_tokens."""
    val = tokens[idx][1]
    if idx + 1 < stop and tokens[idx + 1] == ('symbol', '=') and eq_glued.get(idx + 1, (False, False))[0]:
        lhs = val
        if not eq_glued.get(idx + 1, (False, False))[1] or idx + 2 >= stop:
            return lhs + '=', True, lhs, '', idx + 2
        rhs_parts = [tokens[idx + 2][1]]
        cur = idx + 3
        while cur < stop and tokens[cur] == ('symbol', '=') and eq_glued.get(cur, (False, False))[0]:
            rhs_parts.append('=')
            if eq_glued.get(cur, (False, False))[1] and cur + 1 < stop:
                rhs_parts.append(tokens[cur + 1][1])
                cur += 2
            else:
                cur += 1
                break
        rhs = ''.join(rhs_parts)
        return lhs + '=' + rhs, True, lhs, rhs, cur
    if '=' in val:
        lhs, rhs = val.split('=', 1)
        return val, True, lhs, rhs, idx + 1
    return val, False, val, '', idx + 1


def _extract_double_backticks(value):
    """Yield unescaped backtick command substitutions inside a double-quoted string."""
    i, n = 0, len(value)
    while i < n:
        if value[i] == '\\':
            i += 2
            continue
        if value[i] == '`':
            j = i + 1
            while j < n:
                if value[j] == '\\':
                    j += 2
                    continue
                if value[j] == '`':
                    if j > i + 1:
                        yield value[i + 1:j]
                    i = j + 1
                    break
                j += 1
            else:
                break
            continue
        i += 1


def _check_git_argv(tokens, start, stop, eq_glued):
    """Walk git argv: check -c/--config-env before subcommand, and only on clone/init after."""
    subcmd = None
    i = start
    while i < stop:
        tok = tokens[i][1]
        if tok == '--':
            break
        if subcmd is None:
            if tok == '-c' and i + 1 < stop:
                _, has_eq, k, v, i = _read_glued_word(tokens, i + 1, stop, eq_glued)
                if has_eq and _is_git_exec_key_armed(k, v, from_env=False):
                    return _git_block_msg(k)
                continue
            if tok.startswith('-c') and len(tok) > 2:
                _, has_eq, k, v, i = _read_glued_word(tokens, i, stop, eq_glued)
                if has_eq and _is_git_exec_key_armed(k[2:], v, from_env=False):
                    return _git_block_msg(k[2:])
                continue
            if tok == '--config-env':
                if i + 1 < stop and tokens[i + 1] == ('symbol', '=') and eq_glued.get(i + 1, (False, False))[0]:
                    _, _, _, rhs, i = _read_glued_word(tokens, i, stop, eq_glued)
                    k = rhs.split('=', 1)[0]
                    if _is_git_exec_key_armed(k, '', from_env=True):
                        return _git_block_msg(k, source='--config-env')
                    continue
                if i + 1 < stop:
                    _, _, k, _, i = _read_glued_word(tokens, i + 1, stop, eq_glued)
                    if _is_git_exec_key_armed(k, '', from_env=True):
                        return _git_block_msg(k, source='--config-env')
                    continue
            if tok == '--exec-path' or tok.startswith('--exec-path='):
                _, has_eq, _, rhs, i = _read_glued_word(tokens, i, stop, eq_glued)
                if has_eq and rhs.strip():
                    return _git_block_msg('--exec-path', source='flag')
                continue
            if tok in _GIT_GLOBAL_VAL_FLAGS:
                if i + 1 < stop and tokens[i + 1] == ('symbol', '=') and eq_glued.get(i + 1, (False, False))[0]:
                    _, _, _, _, i = _read_glued_word(tokens, i, stop, eq_glued)
                else:
                    i += 2
                continue
            if tok.startswith('-'):
                _, _, _, _, i = _read_glued_word(tokens, i, stop, eq_glued)
                continue
            subcmd = tok.lower()
            if subcmd not in _GIT_SUBCMDS_TAKING_CONFIG:
                return None
            i += 1
            continue
        if tok in ('-c', '--config'):
            if tok == '--config' and i + 1 < stop and tokens[i + 1] == ('symbol', '=') and eq_glued.get(i + 1, (False, False))[0]:
                _, _, _, rhs, i = _read_glued_word(tokens, i, stop, eq_glued)
                if '=' in rhs:
                    k, v = rhs.split('=', 1)
                    if _is_git_exec_key_armed(k, v, from_env=False):
                        return _git_block_msg(k)
                continue
            if i + 1 < stop:
                _, has_eq, k, v, i = _read_glued_word(tokens, i + 1, stop, eq_glued)
                if has_eq and _is_git_exec_key_armed(k, v, from_env=False):
                    return _git_block_msg(k)
                continue
        if tok.startswith('-c') and len(tok) > 2:
            _, has_eq, k, v, i = _read_glued_word(tokens, i, stop, eq_glued)
            if has_eq and _is_git_exec_key_armed(k[2:], v, from_env=False):
                return _git_block_msg(k[2:])
            continue
        _, _, _, _, i = _read_glued_word(tokens, i, stop, eq_glued)
    return None


def _shell_cmd_name(tokens, index):
    """Return normalized command basename, allowing quoted shell program names."""
    kind, value = tokens[index]
    if kind not in ('word', 'string', 'double'):
        return ''
    return value.lower().replace('`', '').replace('\\', '/').rsplit('/', 1)[-1]


def _scan_git_stmt(tokens, stmt_start, stmt_end, eq_glued, stmt_env, exported_env, shell_vars, ps, depth):
    if depth > 8:
        raise ps._PsInspectionLimit('executable nesting limit exceeded')
    local_assigns = {}
    cur = stmt_start
    while cur < stmt_end:
        kind, val = tokens[cur]
        if kind == 'symbol':
            cur += 1
            continue
        if (kind == 'word' and cur + 1 < stmt_end
                and tokens[cur + 1] == ('symbol', '=')
                and eq_glued.get(cur + 1, (False, False))[0]
                and _ENV_NAME_RE.match(val)):
            _, _, lhs, rhs, cur = _read_glued_word(tokens, cur, stmt_end, eq_glued)
            stmt_env[lhs.lower()] = rhs
            local_assigns[lhs.lower()] = rhs
            continue
        name = _shell_cmd_name(tokens, cur)
        if not name:
            break
        if name == 'export':
            k = cur + 1
            while k < stmt_end:
                if tokens[k][1].startswith('-'):
                    k += 1
                    continue
                _, has_eq, lhs, rhs, k = _read_glued_word(tokens, k, stmt_end, eq_glued)
                key_l = lhs.lower()
                if has_eq:
                    exported_env[key_l] = rhs
                    stmt_env[key_l] = rhs
                elif key_l in shell_vars:
                    exported_env[key_l] = shell_vars[key_l]
                    stmt_env[key_l] = shell_vars[key_l]
            reason = _check_git_env(exported_env)
            if reason:
                return reason
            break
        if name == 'env':
            k = cur + 1
            while k < stmt_end:
                tok_k = tokens[k][1]
                if tok_k == '--':
                    k += 1
                    break
                if tok_k in ('-S', '--split-string'):
                    if k + 1 < stmt_end and tokens[k + 1] == ('symbol', '=') and eq_glued.get(k + 1, (False, False))[0]:
                        _, _, _, rhs, k = _read_glued_word(tokens, k, stmt_end, eq_glued)
                        reason = _scan_git_tokens(rhs, ps, depth + 1)
                        if reason:
                            return reason
                        continue
                    if k + 1 < stmt_end:
                        reason = _scan_git_tokens(tokens[k + 1][1], ps, depth + 1)
                        if reason:
                            return reason
                        k += 2
                        continue
                if tok_k.startswith('-S') and len(tok_k) > 2:
                    reason = _scan_git_tokens(tok_k[2:], ps, depth + 1)
                    if reason:
                        return reason
                    k += 1
                    continue
                if tok_k.startswith('-'):
                    k += 1
                    if k < stmt_end and tokens[k] == ('symbol', '='):
                        k += 2
                    elif tok_k in ps._PS_LAUNCH_OPTIONS.get('env', ()) and k < stmt_end:
                        k += 1
                    continue
                _, has_eq, lhs, rhs, next_k = _read_glued_word(tokens, k, stmt_end, eq_glued)
                if has_eq and _ENV_NAME_RE.match(lhs):
                    stmt_env[lhs.lower()] = rhs
                    k = next_k
                    continue
                break
            cur = k
            continue
        if name == 'find':
            k = cur + 1
            while k < stmt_end:
                if tokens[k][1].lower() in _FIND_EXEC_FLAGS and k + 1 < stmt_end:
                    exec_start = k + 1
                    exec_end = exec_start
                    while exec_end < stmt_end and tokens[exec_end] not in (('word', '+'), ('word', '\\')):
                        exec_end += 1
                    reason = _scan_git_stmt(
                        tokens, exec_start, exec_end, eq_glued,
                        dict(stmt_env), exported_env, shell_vars, ps, depth + 1,
                    )
                    if reason:
                        return reason
                    k = exec_end + 1
                    continue
                k += 1
            break
        if name in ps._PS_LAUNCHERS or name in _GIT_EXTRA_PREFIX_WORDS:
            if name in ('watch', 'flock'):
                for sub, _ in ps._ps_embedded_programs(tokens, cur, stmt_end):
                    reason = _scan_git_tokens(sub, ps, depth + 1)
                    if reason:
                        return reason
            cur += 1
            consumed_cpu = False
            while cur < stmt_end and (tokens[cur][1].startswith('-') or (name in ('cmd', 'cmd.exe') and tokens[cur][1] in ('/c', '/k'))):
                flag = tokens[cur][1]
                cur += 1
                if flag == '--':
                    break
                if cur < stmt_end and tokens[cur] == ('symbol', '='):
                    cur += 2
                elif flag in ps._PS_LAUNCH_OPTIONS.get(name, ()) and cur < stmt_end:
                    cur += 1
                    consumed_cpu = consumed_cpu or name == 'taskset'
            if name in ('timeout', 'chroot', 'flock', 'chrt') or (name == 'taskset' and not consumed_cpu):
                cur += 1
            continue
        if name in ps._PS_SHELL:
            k = cur + 1
            while k < stmt_end:
                tok_k = tokens[k][1]
                if tok_k == '--':
                    break
                if ps._ps_code_flag(tok_k, name) and k + 1 < stmt_end:
                    reason = _scan_git_tokens(tokens[k + 1][1], ps, depth + 1)
                    if reason:
                        return reason
                    break
                if tok_k.startswith('-'):
                    k += 1
                    continue
                break
            break
        if name == 'eval':
            if cur + 1 < stmt_end:
                reason = _scan_git_tokens(' '.join(v for _, v in tokens[cur + 1:stmt_end]), ps, depth + 1)
                if reason:
                    return reason
            break
        if name in ('git', 'git.exe'):
            reason = _check_git_env(stmt_env)
            if reason:
                return reason
            reason = _check_git_argv(tokens, cur + 1, stmt_end, eq_glued)
            if reason:
                return reason
            break
        for sub, _ in ps._ps_embedded_programs(tokens, cur, stmt_end):
            reason = _scan_git_tokens(sub, ps, depth + 1)
            if reason:
                return reason
        break
    if cur >= stmt_end and local_assigns:
        shell_vars.update(local_assigns)
    return None


def _scan_git_tokens(command, ps, depth=0):
    if depth > 8:
        raise ps._PsInspectionLimit('executable nesting limit exceeded')
    if not command:
        return None
    if '\\' in command:
        command = _LINE_CONT_RE.sub('', command)
    if not _GIT_HINT_RE.search(command):
        return None
    tokens = ps._ps_tokens(command, 'shell')
    eq_glued = getattr(tokens, 'eq_glued', {})
    exported_env = {}
    shell_vars = {}
    n = len(tokens)
    stmt_start = 0
    steps = 0
    while stmt_start < n:
        stmt_end = stmt_start
        while stmt_end < n:
            if tokens[stmt_end][0] == 'symbol' and tokens[stmt_end][1] in _STMT_SEPS:
                # Keep find's `{}` placeholder inside the current statement.
                if (tokens[stmt_end][1] == '{' and stmt_end + 1 < n
                        and tokens[stmt_end + 1] == ('symbol', '}')):
                    stmt_end += 2
                    continue
                break
            stmt_end += 1
            steps += 1
            if not steps % 64:
                ps._ps_check_work()
        # Inspect command substitutions inside double-quoted strings in this statement.
        for j in range(stmt_start, stmt_end):
            if tokens[j][0] == 'double':
                val = tokens[j][1]
                if '$(' in val:
                    for sub in ps._ps_subexpressions(val):
                        reason = _scan_git_tokens(sub, ps, depth + 1)
                        if reason:
                            return reason
                if '`' in val:
                    for sub in _extract_double_backticks(val):
                        reason = _scan_git_tokens(sub, ps, depth + 1)
                        if reason:
                            return reason
        reason = _scan_git_stmt(
            tokens, stmt_start, stmt_end, eq_glued,
            dict(exported_env), exported_env, shell_vars, ps, depth,
        )
        if reason:
            return reason
        stmt_start = stmt_end + 1
    return None


def detect_git_exec_config(command, ps=None):
    """Return a block reason string if command runs git with an exec-capable
    -c / --config-env / GIT_* env override, else None."""
    if not command:
        return None
    if '\\' in command:
        command = _LINE_CONT_RE.sub('', command)
    if not _GIT_HINT_RE.search(command):
        return None
    if ps is None:
        import pre_scan as ps
    return _scan_git_tokens(command, ps, depth=0)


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
