"""Shared git exec-config key table, git CLI/env gate, and package runner helpers.
Imported at module top by pre_scan.py, scan_git_config.py, and auto_scan.py.
"""
import re
import shlex

_NPM_VAL = frozenset({'-c', '--call', '--node-arg', '--shell', '--userconfig', '--registry', '--prefix', '--cache'})
_PYPI_PKG = frozenset({'--from', '--with', '--with-editable', '--spec'})
_PYPI_VAL = frozenset({'-p', '--python', '--index-url', '--extra-index-url', '--default-index', '--index', '--cache-dir', '--config-file', '--env-file', '--python-preference', '--resolution', '--exclude-newer'})
_NPM_SUBS = {'pnpm': ('dlx', 'create'), 'yarn': ('dlx', 'create'), 'npm': ('exec', 'x', 'create', 'init'), 'bun': ('x',)}
_STD_INSTALL_TYPES = frozenset({'pip_install', 'npm_install', 'yarn_add', 'gem_install', 'cargo_install', 'go_install', 'brew_install', 'openclaw_install', 'uv_install', 'bun_install', 'pnpm_install', 'composer_install'})

def extra_install_patterns(pm_pattern_cls):
    return [
        (pm_pattern_cls('pnpm', r'dlx|create'), 'npm_runner'), (pm_pattern_cls('yarn', r'dlx|create'), 'npm_runner'),
        (pm_pattern_cls('npm', r'exec|x|create|init'), 'npm_runner'), (pm_pattern_cls('bun', r'x'), 'npm_runner'),
        (pm_pattern_cls('uv', r'tool\s+run|run'), 'pypi_runner'), (pm_pattern_cls('pipx', r'install'), 'pip_install'),
        (pm_pattern_cls('pipx', r'run'), 'pypi_runner'), (re.compile(r'(?<![\w.-])(?:npx|bunx)\s+(.+)'), 'npm_runner'),
        (re.compile(r'(?<![\w.-])uvx\s+(.+)'), 'pypi_runner'),
    ]

def _split_shell_stmts(text):
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=';&|')
        lex.whitespace_split, lex.commenters = True, ''
        tokens = list(lex)
    except ValueError:
        tokens = [t.strip('\'"') for t in text.split()]
    stmts, cur = [], []
    for tok in tokens:
        if tok == '\n' or (tok and set(tok) <= {';', '&', '|'}):
            stmts, cur = (stmts + [cur], []) if cur else (stmts, [])
        else:
            cur.append(tok)
    return stmts + ([cur] if cur else [])

def _runner_stmt_pkgs(ptype, tokens, only_flags):
    is_npm = ptype == 'npm_runner'
    pkg_f, val_f = (('-p', '--package'), _NPM_VAL) if is_npm else (_PYPI_PKG, _PYPI_VAL)
    eq_f = ('--package=',) if is_npm else ('--from=', '--with=', '--with-editable=', '--spec=')
    pkgs, first_pos, has_src, i = [], None, False, 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == '--':
            first_pos = tokens[i + 1] if (i + 1 < len(tokens) and first_pos is None and not only_flags) else first_pos
            break
        if tok in pkg_f and i + 1 < len(tokens):
            pkgs.append(tokens[i + 1])
            has_src, i = has_src or tok in ('--from', '--spec'), i + 2
        elif tok.startswith(eq_f):
            flag, val = tok.split('=', 1)
            pkgs.extend([val] if val else [])
            has_src, i = has_src or flag in ('--from', '--spec'), i + 1
        elif tok in val_f and i + 1 < len(tokens):
            i += 2
        elif tok.startswith('-'):
            i += 1
        else:
            first_pos = tok
            break
    return (pkgs or ([first_pos] if first_pos else [])) if is_npm else (pkgs + ([first_pos] if not only_flags and first_pos and not has_src else []))

def _extract_runner_raw(ptype, match):
    if not match:
        return []
    out, is_npm = [], ptype == 'npm_runner'
    for s in _split_shell_stmts(match.string):
        h = s[0].lower().replace('\\', '/').rsplit('/', 1)[-1]
        k = next((i for i in range(1, len(s)) if not s[i].startswith('-')), None)
        args = (
            (s[1:], False) if (is_npm and h in ('npx', 'bunx')) or (not is_npm and h == 'uvx') else
            (s[k + 1:], False) if (is_npm and k and s[k] in _NPM_SUBS.get(h, ())) or (not is_npm and k and h == 'pipx' and s[k] == 'run') else
            (s[k + 2:], False) if (not is_npm and k and h == 'uv' and s[k] == 'tool' and k + 1 < len(s) and s[k + 1] == 'run') else
            (s[k + 1:], True) if (not is_npm and k and h == 'uv' and s[k] == 'run') else None
        )
        if args:
            out.extend(_runner_stmt_pkgs(ptype, args[0], args[1]))
    if not out:
        stmts = _split_shell_stmts(match.group(1))
        out.extend(_runner_stmt_pkgs(ptype, stmts[0], False)) if stmts else None
    return out

def extract_runner_packages(pattern_type, match):
    raw = _extract_runner_raw(pattern_type, match)
    return [re.split(r'[>=<!\[\];@]', n)[0] for n in raw if n] if pattern_type == 'pypi_runner' else [n for n in raw if n]

def extract_package_names(pattern_type, match, install_flags_re, normalize_composer_fn, composer_create_re):
    if not match:
        return []
    if pattern_type in ('npm_runner', 'pypi_runner'):
        return extract_runner_packages(pattern_type, match)
    if pattern_type not in _STD_INSTALL_TYPES:
        return []
    names = [n for n in (t.strip().strip('\'"') for t in install_flags_re.sub('', match.group(1)).split()) if n and not n.startswith('-')]
    if pattern_type in ('pip_install', 'uv_install'):
        return [re.split(r'[>=<!\[\];@]', n)[0] for n in names]
    return normalize_composer_fn(names, create_project=match.re is composer_create_re) if pattern_type == 'composer_install' else names

def pypi_pin_tail(pattern_type, match, default_tail_fn):
    return ' '.join(_extract_runner_raw(pattern_type, match)) if pattern_type == 'pypi_runner' else default_tail_fn(match)

# --- Shared git exec-capable config key table --------------------------------
# Confirmed in git 2.54.0 docs (git-config, git-send-email, git-interpret-trailers, git-archive).
GIT_ALWAYS_DENY_EXACT = frozenset({('core', 'gitproxy'), ('core', 'alternaterefscommand'), ('uploadpack', 'packobjectshook'), ('init', 'templatedir'), ('sendemail', 'sendmailcmd'), ('sendemail', 'tocmd'), ('imap', 'tunnel'), ('instaweb', 'httpd'), ('interactive', 'difffilter'), ('gpg', 'defaultkeycommand'), ('include', 'path')})
GIT_ALWAYS_DENY_SUB = frozenset({('gpg', 'defaultkeycommand'), ('includeif', 'path'), ('diff', 'textconv'), ('diff', 'command'), ('merge', 'driver'), ('difftool', 'cmd'), ('difftool', 'path'), ('mergetool', 'cmd'), ('mergetool', 'path'), ('browser', 'cmd'), ('browser', 'path'), ('man', 'cmd'), ('man', 'path'), ('remote', 'uploadpack'), ('remote', 'receivepack'), ('remote', 'vcs'), ('trailer', 'cmd'), ('trailer', 'command'), ('tar', 'command'), ('guitool', 'cmd')})
_VJ_KEYS = {('core', 'hookspath'): 'hookspath', ('core', 'sshcommand'): 'ssh', ('core', 'pager'): 'pager', ('core', 'editor'): 'editor', ('sequence', 'editor'): 'seq_editor', ('core', 'askpass'): 'askpass', ('diff', 'external'): 'external_diff', ('gpg', 'program'): 'gpg'}
_HARD_META_RE = re.compile(r'[;&`\n\r\x00<>()]|\$\(')
_PLAIN_FLAG_RE = re.compile(r'^--?[+-]?[A-Za-z0-9][A-Za-z0-9_-]*(?:=[A-Za-z0-9._,:+-]*)?$')
_SAFE_SEQ_SED_RE = re.compile(r"^sed\s+-i(?:\s+''|\s+\"\"|\.\w+)?\s+(?:-e\s+)?\d*s/[A-Za-z0-9._ -]+/[A-Za-z0-9._ -]*/[gp0-9]*$")
_BARE_PROG_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]*$')
_DENY_INTERP_RE = re.compile(r'^(?:python|ruby|perl|php|lua|node|bash|zsh|ksh|pwsh)[0-9.]*$')
_SCRIPT_EXTS = ('.sh', '.bash', '.zsh', '.ksh', '.dash', '.csh', '.fish', '.py', '.pyw', '.rb', '.pl', '.pm', '.php', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.hta', '.awk', '.lua', '.tcl')
_DENY_PROGS = frozenset({'sh', 'bash', 'zsh', 'dash', 'ksh', 'csh', 'tcsh', 'fish', 'ash', 'busybox', 'pwsh', 'powershell', 'cmd', 'wsl', 'python', 'python2', 'python3', 'py', 'perl', 'ruby', 'node', 'nodejs', 'deno', 'bun', 'php', 'lua', 'awk', 'gawk', 'mawk', 'nawk', 'tclsh', 'wish', 'rscript', 'julia', 'osascript', 'cscript', 'wscript', 'mshta', 'rundll32', 'regsvr32', 'java', 'javaw', 'groovy', 'elixir', 'erl', 'guile', 'expect', 'sed', 'env', 'sudo', 'doas', 'su', 'exec', 'eval', 'command', 'builtin', 'nohup', 'timeout', 'gtimeout', 'xargs', 'stdbuf', 'nice', 'ionice', 'chrt', 'taskset', 'setsid', 'strace', 'ltrace', 'time', 'watch', 'script', 'xcrun', 'arch', 'caffeinate', 'coproc', 'curl', 'wget', 'aria2c', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ftp', 'sftp', 'scp', 'rsync', 'base64', 'openssl', 'xxd'})
_TRUSTED_DIRS = frozenset({'/usr/bin', '/bin', '/usr/local/bin', '/opt/homebrew/bin', 'c:/windows/system32/openssh', '/c/windows/system32/openssh'})
_FSMONITOR_INERT = frozenset({'', 'false', 'no', 'off', '0', 'true', 'yes', 'on', '1'})
_HOOKSPATH_INERT = frozenset({'', '/dev/null', 'nul', 'null'})
_INERT_BOOL = frozenset({'', 'false', 'no', 'off', '0', 'true', ':'})
_QUIET_PROGS = {'editor': frozenset({'vi', 'vim', 'nvim', 'nano', 'emacs', 'code'}), 'pager': frozenset({'less', 'more', 'cat', 'delta', 'diff-so-fancy', 'bat'}), 'askpass': frozenset({'true', 'false', 'echo'}), 'external_diff': frozenset({'difft', 'difft.exe'}), 'gpg': frozenset({'gpg', 'gpg2', 'gpg.exe', 'gpgsm', 'ssh-keygen', 'ssh-keygen.exe'}), 'ssh': frozenset({'ssh', 'ssh.exe'})}
_SAFE_ED_FLAGS = frozenset({'-f', '-nw', '-R', '-n', '-q', '-Q', '-w', '--wait', '--new-window', '-r', '--reuse-window'})
_BAD_PAGER_FLAGS = frozenset({'--pager', '--config', '--config-file', '--lesskey-file', '--lesskey-src', '--lesskey-content'})
_SSH_BAD_OPTS = ('proxycommand', 'localcommand', 'permitlocalcommand', 'knownhostscommand', 'remotecommand', 'pkcs11provider', 'securitykeyprovider')
_SSH_VAL_FLAGS = frozenset({'-F', '-i', '-p', '-o', '-l', '-c', '-b'})
_SSH_SAFE_CFG_RE = re.compile(r'^(?:/dev/null|none|~/.ssh/[A-Za-z0-9._-]+)$', re.I)
_SAFE_CRED_EXACT = frozenset({'!gh auth git-credential', '!glab auth git-credential'})
_SAFE_CRED_HELPERS = frozenset({'', 'cache', 'store', 'osxkeychain', 'manager', 'manager-core', 'wincred', 'libsecret', 'netrc'})
_FILTER_LFS_RE = re.compile(r'^git-lfs(?:\.exe)?(?:\s+(?:clean|smudge|filter-process)\b|\s*$)', re.I)

def _trusted_prog(tok, allowed):
    norm = tok.strip('\'"').replace('\\', '/')
    return (norm.lower() in allowed) if '/' not in norm else (norm.rsplit('/', 1)[1].lower() in allowed and norm.rsplit('/', 1)[0].lower() in _TRUSTED_DIRS)

def _is_quiet_value(kind, v):
    v_low = v.lower()
    if kind == 'hookspath':
        return v_low in _HOOKSPATH_INERT
    if kind == 'seq_editor' and _SAFE_SEQ_SED_RE.match(v):
        return True
    kind = 'editor' if kind == 'seq_editor' else kind
    if _HARD_META_RE.search(v):
        return False
    if not v or (kind in ('editor', 'pager', 'askpass') and v_low in _INERT_BOOL):
        return True
    segs = v.split('|') if kind == 'pager' else ([v] if '|' not in v else [])
    for seg in segs:
        parts = seg.split()
        if not parts or not _trusted_prog(parts[0], _QUIET_PROGS[kind]):
            return False
        args = parts[1:]
        if kind == 'editor' and not all(a in _SAFE_ED_FLAGS for a in args):
            return False
        if kind == 'gpg' and args:
            return False
        if kind in ('pager', 'external_diff') and any(not _PLAIN_FLAG_RE.match(a) or a.split('=', 1)[0].lower() in _BAD_PAGER_FLAGS for a in args):
            return False
        if kind == 'ssh':
            if any(opt in v_low for opt in _SSH_BAD_OPTS):
                return False
            for idx, tok in enumerate(args):
                if not tok.startswith('-') and (idx == 0 or args[idx - 1] not in _SSH_VAL_FLAGS):
                    return False
                if tok == '-F' or (tok.startswith('-F') and len(tok) > 2):
                    val = args[idx + 1] if tok == '-F' and idx + 1 < len(args) else tok[2:]
                    if not val or '..' in val or not _SSH_SAFE_CFG_RE.match(val):
                        return False
    return bool(segs)

def _is_ask_value(kind, v):
    if kind == 'hookspath':
        return v.rstrip('/\\') == '.husky'
    low = v.lower()
    stem = low[:-4] if low.endswith('.exe') else low
    return bool(_BARE_PROG_RE.match(v)) and not low.endswith(_SCRIPT_EXTS) and stem not in _DENY_PROGS and not _DENY_INTERP_RE.match(stem)

def classify_git_config_key(section, sub, key, value, from_env=False):
    """Single source of truth for exec-capable git config keys -> (None|'ask'|'deny', reason)."""
    sec, sub_l, key_l = section.lower(), (sub or '').lower(), key.lower()
    v, v_low = (value or '').strip(), (value or '').strip().lower()
    full = f'{sec}.{sub_l + "." if sub_l else ""}{key_l}'
    if sec == 'core' and key_l == 'fsmonitor':
        return ('deny', 'git executes core.fsmonitor') if (from_env or v_low not in _FSMONITOR_INERT) else (None, '')
    if sec == 'sendemail' and key_l == 'smtpserver':
        return ('deny', 'git executes sendemail.smtpServer pathname') if (from_env or '/' in v or '\\' in v) else (None, '')
    if sec == 'protocol' and sub_l == 'ext' and key_l == 'allow':
        return ('deny', 'protocol.ext.allow enables ext:: helpers') if (from_env or v_low in ('always', 'user')) else (None, '')
    if sec == 'credential' and key_l == 'helper':
        safe = not v or v in _SAFE_CRED_EXACT or (not _HARD_META_RE.search(v) and not v.startswith('!') and v.split()[0].lower() in _SAFE_CRED_HELPERS)
        return (None, '') if (not from_env and safe) else ('deny', 'git executes credential.helper')
    if sec == 'filter' and key_l in ('clean', 'smudge', 'process'):
        safe = not v or (not _HARD_META_RE.search(v) and bool(_FILTER_LFS_RE.match(v)))
        return (None, '') if (not from_env and safe) else ('deny', f'git executes filter.{key_l}')
    if sec == 'alias' or (sec == 'submodule' and key_l == 'update'):
        return ('deny', f'git executes {full}') if (from_env or v.startswith('!')) else (None, '')
    if (not sub_l and (sec, key_l) in GIT_ALWAYS_DENY_EXACT) or (sub_l and (sec, key_l) in GIT_ALWAYS_DENY_SUB):
        return ('deny', f'git executes {full}') if (from_env or v) else (None, '')
    vj = _VJ_KEYS.get((sec, key_l)) or ('pager' if sec == 'pager' and not sub_l else None)
    if vj is None or (not from_env and _is_quiet_value(vj, v)):
        return None, ''
    return ('ask' if (not from_env and _is_ask_value(vj, v)) else 'deny'), f'git executes {full}'

def _classify_raw(raw_key, value, from_env=False):
    parts = raw_key.strip().split('.')
    return classify_git_config_key(parts[0], '.'.join(parts[1:-1]), parts[-1], value, from_env=from_env) if len(parts) >= 2 else (None, '')

# --- Token-anywhere git CLI and environment detector -------------------------
_ENV_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_GIT_HINT_RE = re.compile(r'g[\'"\\]*i[\'"\\]*t', re.I)
_LINE_CONT_RE = re.compile(r'\\\r?\n')
_BACKTICK_RE = re.compile(r'(?<!\\)`([^`]+)`')
_STMT_SEPS = frozenset({';', '|', '&', '(', ')', '{', '}'})
_SAFE_CFG_FILES = frozenset({'', '/dev/null', 'nul', '~/.gitconfig', '$home/.gitconfig', '${home}/.gitconfig'})
_GIT_ENV_TO_KEY = {'git_ssh_command': 'core.sshcommand', 'git_ssh': 'core.sshcommand', 'git_editor': 'core.editor', 'git_sequence_editor': 'sequence.editor', 'editor': 'core.editor', 'visual': 'core.editor', 'git_pager': 'core.pager', 'pager': 'core.pager', 'git_external_diff': 'diff.external', 'git_askpass': 'core.askpass', 'ssh_askpass': 'core.askpass', 'git_proxy_command': 'core.gitproxy', 'git_template_dir': 'init.templatedir'}
_GIT_GLOBAL_VAL = frozenset({'-C', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--attr-source'})
_GIT_NON_CFG_SUBS = frozenset({'log', 'show', 'diff-tree', 'whatchanged', 'commit', 'grep'})
_GIT_CFG_READ = frozenset({'--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list', '-l', '--unset', '--unset-all', '--edit', '-e', '--show-origin', '--show-scope'})
_GIT_CFG_VAL = frozenset({'-f', '--file', '--blob', '--type', '--default', '--get-color', '--get-colorbool'})
_SUB_EXEC_FLAGS = {('clone', '--template'): 'init.templatedir', ('init', '--template'): 'init.templatedir', ('clone', '-u'): 'remote.x.uploadpack', ('clone', '--upload-pack'): 'remote.x.uploadpack', ('fetch', '--upload-pack'): 'remote.x.uploadpack', ('ls-remote', '--upload-pack'): 'remote.x.uploadpack', ('push', '--receive-pack'): 'remote.x.receivepack', ('push', '--exec'): 'remote.x.receivepack', ('difftool', '-x'): 'difftool.x.cmd', ('difftool', '--extcmd'): 'difftool.x.cmd'}

def _hit(verdict, key, source='-c'):
    return (verdict, f"[repo-forensics] {'BLOCKED' if verdict == 'deny' else 'REVIEW'}: git {source} {key}=... overrides an executable git config key.") if verdict else None

def _merge(best, cand):
    return cand if (cand and cand[0] and (cand[0] == 'deny' or not best or not best[0])) else best

def _check_env_keys(keys, env_map):
    best = None
    for name in keys:
        val = env_map.get(name, '')
        if name in _GIT_ENV_TO_KEY:
            best = _merge(best, _hit(_classify_raw(_GIT_ENV_TO_KEY[name], val)[0], name.upper(), 'env'))
        elif (name in ('git_config_global', 'git_config_system') and val.strip().lower() not in _SAFE_CFG_FILES) or (name == 'git_exec_path' and val.strip()):
            return _hit('deny', name.upper(), 'env')
        elif name == 'git_dir' and val.strip() and val.strip() not in ('.git', './.git'):
            best = _merge(best, _hit('ask', 'GIT_DIR', 'env'))
        elif name == 'git_config_parameters' and val.strip():
            try:
                for e in shlex.split(val.strip()):
                    best = _merge(best, _hit(_classify_raw(*e.split('=', 1))[0], e.split('=', 1)[0], 'GIT_CONFIG_PARAMETERS')) if '=' in e else best
            except ValueError:
                return _hit('deny', 'GIT_CONFIG_PARAMETERS', 'env')
        elif name.startswith('git_config_key_'):
            vn = 'git_config_value_' + name[15:]
            best = _merge(best, _hit(_classify_raw(val, env_map.get(vn, ''), from_env=(vn not in env_map))[0], val, 'GIT_CONFIG_COUNT'))
    return best

def _read_glued(tokens, idx, stop, eq_glued):
    parts, cur = [tokens[idx][1]], idx + 1
    while cur < stop and tokens[cur] == ('symbol', '=') and eq_glued.get(cur, (False, False))[0]:
        parts.append('=')
        if eq_glued.get(cur, (False, False))[1] and cur + 1 < stop:
            parts.append(tokens[cur + 1][1])
            cur += 2
        else:
            return ''.join(parts), cur + 1
    return ''.join(parts), cur

def _check_git_argv(tokens, start, stop, eq_glued):
    best, subcmd, i = None, None, start
    while i < stop and tokens[i][1] != '--':
        word, nxt = _read_glued(tokens, i, stop, eq_glued)
        tok = word.split('=', 1)[0]
        if subcmd not in _GIT_NON_CFG_SUBS:
            if tok == '-c' or (tok == '--config' and subcmd in ('clone', 'init')) or (tok.startswith('-c') and len(tok) > 2):
                rhs = word[2:] if (tok.startswith('-c') and len(tok) > 2) else (word.split('=', 1)[1] if '=' in word else '')
                rhs, nxt = _read_glued(tokens, nxt, stop, eq_glued) if (not rhs and nxt < stop) else (rhs, nxt)
                best = _merge(best, _hit(_classify_raw(*rhs.split('=', 1))[0], rhs.split('=', 1)[0])) if '=' in rhs else best
            elif tok == '--config-env':
                rhs, nxt = (word.split('=', 1)[1], nxt) if '=' in word else (_read_glued(tokens, nxt, stop, eq_glued) if nxt < stop else ('', nxt))
                best = _merge(best, _hit(_classify_raw(rhs.split('=', 1)[0], '', from_env=True)[0], rhs.split('=', 1)[0], '--config-env')) if rhs else best
            elif tok == '--exec-path' and '=' in word and word.split('=', 1)[1].strip():
                return _hit('deny', '--exec-path', 'flag')
            else:
                tok = None
            if tok is not None:
                i = nxt
                continue
            tok = word.split('=', 1)[0]
        if subcmd is None:
            if tok in _GIT_GLOBAL_VAL:
                i = nxt if '=' in word else min(stop, nxt + 1)
                continue
            low = word.lower()
            if not word.startswith('-') and low in (_GIT_NON_CFG_SUBS | {'clone', 'init', 'fetch', 'ls-remote', 'push', 'difftool', 'config'}):
                subcmd = low
                if subcmd == 'config':
                    pos, j = [], nxt
                    while j < stop:
                        w, j = _read_glued(tokens, j, stop, eq_glued)
                        t = w.split('=', 1)[0]
                        if t in _GIT_CFG_READ:
                            return best
                        j = j + 1 if (t in _GIT_CFG_VAL and '=' not in w) else j
                        pos.append(w) if not w.startswith('-') else None
                    return _merge(best, _hit(_classify_raw(pos[0], pos[1])[0], pos[0], 'config')) if len(pos) >= 2 else best
        elif (subcmd, tok) in _SUB_EXEC_FLAGS:
            rhs, nxt = (word.split('=', 1)[1], nxt) if '=' in word else (_read_glued(tokens, nxt, stop, eq_glued) if nxt < stop else ('', nxt))
            best = _merge(best, _hit(_classify_raw(_SUB_EXEC_FLAGS[(subcmd, tok)], rhs)[0], tok, subcmd)) if rhs.strip() else best
        i = nxt
    return best

def _scan_git_tokens(command, ps, depth=0):
    if depth > 8:
        raise ps._PsInspectionLimit('executable nesting limit exceeded')
    command = _LINE_CONT_RE.sub('', command) if (command and '\\' in command) else (command or '')
    if not command or not _GIT_HINT_RE.search(command):
        return None
    tokens = ps._ps_tokens(command, 'shell')
    eq_glued = getattr(tokens, 'eq_glued', {})
    exported_env, shell_vars, allexport, best, n, stmt_start, steps = {}, {}, False, None, len(tokens), 0, 0
    while stmt_start < n:
        stmt_end = stmt_start
        while stmt_end < n:
            if tokens[stmt_end][0] == 'symbol' and tokens[stmt_end][1] in _STMT_SEPS:
                if tokens[stmt_end][1] == '{' and stmt_end + 1 < n and tokens[stmt_end + 1] == ('symbol', '}'):
                    stmt_end += 2
                    continue
                break
            stmt_end, steps = stmt_end + 1, steps + 1
            ps._ps_check_work() if not steps % 64 else None
        for j in range(stmt_start, stmt_end):
            if tokens[j][0] == 'double':
                val = tokens[j][1]
                for sub in (list(ps._ps_subexpressions(val)) if '$(' in val else []) + (_BACKTICK_RE.findall(val) if '`' in val else []):
                    best = _merge(best, _scan_git_tokens(sub, ps, depth + 1))
        stmt_env, local_assigns, checked_emb, cur = {}, {}, False, stmt_start
        while cur < stmt_end:
            kind, val = tokens[cur]
            if kind == 'symbol':
                cur += 1
                continue
            if kind == 'word' and val == '<<<' and cur + 1 < stmt_end:
                best, cur = _merge(best, _scan_git_tokens(tokens[cur + 1][1], ps, depth + 1)), cur + 2
                continue
            if kind == 'word' and cur + 1 < stmt_end and tokens[cur + 1] == ('symbol', '=') and eq_glued.get(cur + 1, (False, False))[0] and _ENV_NAME_RE.match(val):
                word, cur = _read_glued(tokens, cur, stmt_end, eq_glued)
                kl, rhs = word.split('=', 1)[0].lower(), word.split('=', 1)[1]
                stmt_env[kl] = local_assigns[kl] = rhs
                if allexport:
                    exported_env[kl] = rhs
                    best = _merge(best, _check_env_keys((kl,), exported_env))
                continue
            name = val.lower().replace('`', '').replace('\\', '/').rsplit('/', 1)[-1] if kind in ('word', 'string', 'double') else ''
            if kind in ('word', 'double') and val.startswith('$'):
                var = val[2:-1] if val.startswith('${') and val.endswith('}') else val[1:]
                name = shell_vars[var.lower()].lower().replace('`', '').replace('\\', '/').rsplit('/', 1)[-1] if var.lower() in shell_vars else name
            if kind == 'word' and name == 'set':
                for k in range(cur + 1, stmt_end):
                    allexport = True if tokens[k][1] in ('-a', 'allexport') else (False if tokens[k][1] == '+a' else allexport)
                break
            if kind == 'word' and name in ('export', 'declare', 'typeset'):
                is_exp, k, new_keys = (name == 'export'), cur + 1, []
                while k < stmt_end:
                    if tokens[k][1].startswith('-'):
                        is_exp, k = is_exp or ('x' in tokens[k][1]), k + 1
                        continue
                    word, k = _read_glued(tokens, k, stmt_end, eq_glued)
                    lhs, rhs = word.split('=', 1) if '=' in word else (word, None)
                    if is_exp and (rhs is not None or lhs.lower() in shell_vars):
                        exported_env[lhs.lower()] = rhs if rhs is not None else shell_vars[lhs.lower()]
                        new_keys.append(lhs.lower())
                best = _merge(best, _check_env_keys(new_keys, exported_env)) if new_keys else best
                break
            if kind == 'word' and name in ('trap', 'eval'):
                sub = ' '.join(v for _, v in tokens[cur + 1:stmt_end]) if name == 'eval' else next((tokens[k][1] for k in range(cur + 1, stmt_end) if not tokens[k][1].startswith('-')), '')
                best = _merge(best, _scan_git_tokens(sub, ps, depth + 1)) if sub else best
                break
            if kind == 'word' and name == 'env':
                k = cur + 1
                while k < stmt_end:
                    w, k = _read_glued(tokens, k, stmt_end, eq_glued)
                    t = w.split('=', 1)[0]
                    if t.startswith('-S') and len(t) > 2:
                        best = _merge(best, _scan_git_tokens(w[2:], ps, depth + 1))
                    elif t in ('-S', '--split-string'):
                        rhs = w.split('=', 1)[1] if '=' in w else (tokens[k][1] if k < stmt_end else '')
                        k += 0 if '=' in w else (1 if k < stmt_end else 0)
                        best = _merge(best, _scan_git_tokens(rhs, ps, depth + 1)) if rhs else best
            if kind == 'word' and name in ps._PS_SHELL:
                sub = next((tokens[k + 1][1] for k in range(cur + 1, stmt_end - 1) if ps._ps_code_flag(tokens[k][1], name)), '')
                best = _merge(best, _scan_git_tokens(sub, ps, depth + 1)) if sub else best
            if name in ('git', 'git.exe'):
                best = _merge(best, _check_env_keys(stmt_env.keys(), stmt_env)) if stmt_env else best
                best = _merge(best, _check_git_argv(tokens, cur + 1, stmt_end, eq_glued))
                break
            if not checked_emb and kind == 'word':
                checked_emb = True
                for sub, _ in ps._ps_embedded_programs(tokens, cur, stmt_end):
                    best = _merge(best, _scan_git_tokens(sub, ps, depth + 1))
            cur += 1
        if best and best[0] == 'deny':
            return best
        shell_vars.update(local_assigns) if (cur >= stmt_end and local_assigns) else None
        stmt_start = stmt_end + 1
    return best

def detect_git_exec_config(command, ps=None):
    if ps is None:
        import pre_scan as ps
    return _scan_git_tokens(command, ps, depth=0)
