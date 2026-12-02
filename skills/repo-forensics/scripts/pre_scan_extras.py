"""Shared git exec-config key table, git CLI/env gate, and package runner helpers."""
import re, shlex
_fs = lambda s: frozenset(s.split())
_pairs = lambda s: frozenset(tuple(p.split('.')) for p in s.split())
_NPM_VAL = _fs('-c --call --node-arg --shell --userconfig --registry --prefix --cache')
_PYPI_PKG = _fs('--from --with --with-editable --spec')
_PYPI_VAL = _fs('-p --python --index-url --extra-index-url --default-index --index --cache-dir --config-file '
                '--env-file --python-preference --resolution --exclude-newer')
_NPM_SUB = {'pnpm': ('dlx', 'create'), 'yarn': ('dlx', 'create'), 'npm': ('exec', 'x', 'create', 'init'), 'bun': ('x',)}
_STD_INSTALL_TYPES = _fs('pip_install npm_install yarn_add gem_install cargo_install go_install brew_install '
                         'openclaw_install uv_install bun_install pnpm_install composer_install')
def extra_install_patterns(pm):
    specs = (('pnpm', r'dlx|create', 'npm_runner'), ('yarn', r'dlx|create', 'npm_runner'), ('bun', r'x', 'npm_runner'),
             ('npm', r'exec|x|create|init', 'npm_runner'), ('uv', r'tool\s+run|run', 'pypi_runner'),
             ('pipx', r'install', 'pip_install'), ('pipx', r'run', 'pypi_runner'))
    rx = ((r'(?<![\w.-])(?:npx|bunx)\s+(.+)', 'npm_runner'), (r'(?<![\w.-])uvx\s+(.+)', 'pypi_runner'))
    return [(pm(t, p), k) for t, p, k in specs] + [(re.compile(p), k) for p, k in rx]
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
            stmts.append(cur) if cur else None
            cur = []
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
        if tok == '--' or not tok.startswith('-'):
            pos = tokens[i + 1] if (tok == '--' and i + 1 < len(tokens)) else (None if tok == '--' else tok)
            first_pos = pos if (first_pos is None and (tok != '--' or not only_flags)) else first_pos
            break
        if tok in pkg_f and i + 1 < len(tokens):
            pkgs.append(tokens[i + 1])
            has_src, i = has_src or tok in ('--from', '--spec'), i + 2
        elif tok.startswith(eq_f):
            flag, val = tok.split('=', 1)
            pkgs.extend([val] if val else [])
            has_src, i = has_src or flag in ('--from', '--spec'), i + 1
        else:
            i += 2 if (tok in val_f and i + 1 < len(tokens)) else 1
    return (pkgs or ([first_pos] if first_pos else [])) if is_npm else (
        pkgs + ([first_pos] if not only_flags and first_pos and not has_src else []))
def _extract_runner_raw(ptype, match):
    out, is_npm = [], ptype == 'npm_runner'
    for s in (_split_shell_stmts(match.string) if match else ()):
        h = s[0].lower().replace('\\', '/').rsplit('/', 1)[-1]
        k = next((i for i in range(1, len(s)) if not s[i].startswith('-')), None)
        if (is_npm and h in ('npx', 'bunx')) or (not is_npm and h == 'uvx'):
            out.extend(_runner_stmt_pkgs(ptype, s[1:], False))
        elif k and ((is_npm and s[k] in _NPM_SUB.get(h, ())) or (not is_npm and h == 'pipx' and s[k] == 'run')):
            out.extend(_runner_stmt_pkgs(ptype, s[k + 1:], False))
        elif not is_npm and k and h == 'uv' and s[k] in ('tool', 'run'):
            is_tool = s[k] == 'tool' and k + 1 < len(s) and s[k + 1] == 'run'
            if is_tool or s[k] == 'run':
                out.extend(_runner_stmt_pkgs(ptype, s[k + (2 if is_tool else 1):], not is_tool))
    if not out and match:
        stmts = _split_shell_stmts(match.group(1))
        if stmts:
            out.extend(_runner_stmt_pkgs(ptype, stmts[0], False))
    return out
def extract_runner_packages(pattern_type, match):
    return [re.split(r'[>=<!\[\];@]', n)[0] if pattern_type == 'pypi_runner' else n
            for n in _extract_runner_raw(pattern_type, match) if n]
def extract_package_names(pattern_type, match, install_flags_re, normalize_composer_fn, composer_create_re):
    if not match or pattern_type not in (_STD_INSTALL_TYPES | {'npm_runner', 'pypi_runner'}):
        return []
    if pattern_type in ('npm_runner', 'pypi_runner'):
        return extract_runner_packages(pattern_type, match)
    cleaned = install_flags_re.sub('', match.group(1)).strip()
    # Shell quotes do not reach the package manager: `npm i "pkg@1.0.0"` and
    # `composer require 'vendor/pkg:1.0'` install the unquoted token.
    names = [n for n in (t.strip().strip('\'"') for t in cleaned.split()) if n and not n.startswith('-')]
    if pattern_type in ('pip_install', 'uv_install'):
        return [re.split(r'[>=<!\[\];@]', n)[0] for n in names]
    if pattern_type == 'composer_install':
        return normalize_composer_fn(names, create_project=match.re is composer_create_re)
    return names
def pypi_pin_tail(ptype, match, default_tail_fn):
    return ' '.join(_extract_runner_raw(ptype, match)) if ptype == 'pypi_runner' else default_tail_fn(match)
# --- Shared git exec-capable config key table --------------------------------
# Confirmed in git 2.54.0 docs (git-config, git-send-email, git-interpret-trailers, git-archive).
GIT_ALWAYS_DENY_EXACT = _pairs('core.gitproxy core.alternaterefscommand uploadpack.packobjectshook init.templatedir '
    'sendemail.sendmailcmd sendemail.tocmd sendemail.cccmd sendemail.headercmd imap.tunnel instaweb.httpd '
    'gpg.defaultkeycommand include.path')
GIT_ALWAYS_DENY_SUB = _pairs('gpg.defaultkeycommand includeif.path diff.command difftool.path mergetool.path '
    'browser.cmd browser.path man.cmd man.path remote.vcs trailer.cmd trailer.command tar.command guitool.cmd '
    'hook.command sendemail.sendmailcmd sendemail.tocmd sendemail.cccmd sendemail.headercmd')
_VJ_KEYS = {('core', 'hookspath'): 'hookspath', ('core', 'sshcommand'): 'ssh', ('core', 'pager'): 'pager',
            ('core', 'editor'): 'editor', ('sequence', 'editor'): 'seq_editor', ('core', 'askpass'): 'askpass',
            ('diff', 'external'): 'external_diff', ('gpg', 'program'): 'gpg', ('interactive', 'difffilter'): 'pager'}
_WIN_PATH_RE = re.compile(r'^(?:[A-Za-z]:\\|\\\\[^\\]+\\|\.\.?\\)|\\[^\\]+\.(?:exe|cmd|bat)$', re.I)
_BS_UNESC_RE = re.compile(r'\\(.)')
_HARD_META_RE = re.compile(r'[;&`\n\r\x00<>()]|\$\(')
_PLAIN_FLAG_RE = re.compile(r'^--?[+-]?[A-Za-z0-9][A-Za-z0-9_-]*(?:=[A-Za-z0-9._,:+-]*)?$')
_SHELL_VAR_RE = re.compile(r'^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$')
_SAFE_SED_SCRIPT_RE = re.compile(r'^(?:\d*s/[^/\\]+/[^/\\]*/[gp0-9]*|(?:\d+(?:,\d+)?|/[^/\\]+/)?d)$')
_BARE_PROG_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]*$')
_DENY_INTERP_RE = re.compile(r'^(?:python|ruby|perl|php|lua|node|bash|zsh|ksh|pwsh)[0-9.]*$')
_SCRIPT_EXTS = tuple('.sh .bash .zsh .ksh .dash .csh .fish .py .pyw .rb .pl .pm .php .js .mjs .cjs '
                     '.ts .ps1 .psm1 .bat .cmd .vbs .hta .awk .lua .tcl'.split())
_DENY_PROGS = _fs('sh bash zsh dash ksh csh tcsh fish ash busybox pwsh powershell cmd wsl python python2 python3 py '
    'perl ruby node nodejs deno bun php lua awk gawk mawk nawk tclsh wish rscript julia osascript cscript wscript '
    'mshta rundll32 regsvr32 java javaw groovy elixir erl guile expect sed env sudo doas su exec eval command builtin '
    'nohup timeout gtimeout xargs stdbuf nice ionice chrt taskset setsid strace ltrace time watch script xcrun arch '
    'caffeinate coproc curl wget aria2c nc ncat netcat socat telnet ftp sftp scp rsync base64 openssl xxd')
_TRUSTED_DIRS = _fs('/usr/bin /bin /usr/local/bin /opt/homebrew/bin '
                    'c:/windows/system32/openssh /c/windows/system32/openssh')
_INERT_BOOL = frozenset(('', 'false', 'no', 'off', '0', 'true', ':'))
_FSMONITOR_INERT = _INERT_BOOL | frozenset(('yes', 'on', '1')) - frozenset((':',))
_QUIET_PROGS = {'editor': _fs('vi vim nvim nano emacs code subl zed cursor'), 'askpass': _fs('true false echo'),
    'pager': _fs('less more cat delta diff-so-fancy bat'), 'external_diff': _fs('difft difft.exe'),
    'ssh': _fs('ssh ssh.exe'),
    'gpg': _fs('gpg gpg2 gpg.exe gpgsm ssh-keygen ssh-keygen.exe op-ssh-sign op-ssh-sign.exe')}
_SAFE_ED_FLAGS = _fs('-f -nw -R -n -q -Q -w --wait --new-window -r --reuse-window')
_SAFE_TOOL_OK = _SAFE_ED_FLAGS | _fs('--diff -d $LOCAL $REMOTE $BASE $MERGED')
_BAD_PAGER_FLAGS = _fs('--pager --config --config-file --lesskey-file --lesskey-src --lesskey-content')
_SSH_BAD_OPTS = tuple('proxycommand localcommand permitlocalcommand knownhostscommand '
                      'remotecommand pkcs11provider securitykeyprovider'.split())
_SSH_VAL_FLAGS = _fs('-F -i -p -o -l -c -b')
_SSH_SAFE_CFG_RE = re.compile(r'^(?:/dev/null|none|~/.ssh/[A-Za-z0-9._-]+)$', re.I)
_SAFE_CRED_EXACT = frozenset(('!gh auth git-credential', '!glab auth git-credential',
    '!aws codecommit credential-helper $@', 'aws codecommit credential-helper $@',
    '/usr/local/share/gcm-core/git-credential-manager', '/usr/local/bin/git-credential-manager',
    'c:/program files/git/mingw64/bin/git-credential-manager.exe'))
_SAFE_CRED_HELPERS = _fs('cache store osxkeychain manager manager-core wincred libsecret netrc '
                         'git-credential-manager git-credential-manager-core') | {''}
_SAFE_EXACT = {('merge', 'driver'): ('true',),
    ('include', 'path'): ('~/.gitconfig.local', '~/.gitconfig.user', '~/.config/git/config.local'),
    ('init', 'templatedir'): ('~/.git-templates', '~/.git_template', '~/.config/git/templates'),
    ('remote', 'uploadpack'): ('git-upload-pack', '/usr/bin/git-upload-pack', 'git upload-pack'),
    ('remote', 'receivepack'): ('git-receive-pack', '/usr/bin/git-receive-pack', 'git receive-pack')}
_SAFE_ALIAS_SUBS = _fs('add branch checkout cherry-pick commit diff fetch log merge pull push rebase remote '
                       'reset rev-parse show stash status switch tag')
_ALIAS_BAD_FLAGS = _fs('-c --config --config-env --exec-path --upload-pack --receive-pack '
                       '--template --extcmd -u -x -O --open-files-in-pager')
_FILTER_LFS_RE = re.compile(r'^git-lfs(?:\.exe)?(?:\s+(?:clean|smudge|filter-process)\b|\s*$)', re.I)
def _shlex_parts(s):
    try:
        return shlex.split(s)
    except ValueError:
        return None
def _trusted_prog(tok, allowed):
    n = tok.strip('\'"')
    n = n.replace('\\', '/') if _WIN_PATH_RE.search(n) else n
    return (n.lower() in allowed) if '/' not in n else (
        n.rsplit('/', 1)[1].lower() in allowed and n.rsplit('/', 1)[0].lower() in _TRUSTED_DIRS)
def _is_safe_seq_sed(v):
    parts = None if (_HARD_META_RE.search(v) or '|' in v) else _shlex_parts(v)
    if not parts or len(parts) < 3 or not (_trusted_prog(parts[0], {'sed'}) and re.match(r'^-i(?:\.\w+)?$', parts[1])):
        return False
    i = 3 if (parts[1] == '-i' and (parts[2] == '' or re.match(r'^\.\w+$', parts[2]))) else 2
    i += 1 if (i < len(parts) and parts[i] == '-e') else 0
    return i == len(parts) - 1 and bool(_SAFE_SED_SCRIPT_RE.match(parts[i]))
def _is_safe_git_alias(v):
    p = None if (_HARD_META_RE.search(v) or '|' in v or '$' in v) else _shlex_parts(v[1:].strip())
    return (bool(p) and len(p) >= 2 and p[0].lower() == 'git' and p[1].lower() in _SAFE_ALIAS_SUBS
            and not any(t.split('=', 1)[0] in _ALIAS_BAD_FLAGS or (t.startswith('-c') and len(t) > 2) for t in p[2:]))
def _unquote_var(tok):
    return tok[1:-1] if (len(tok) >= 3 and tok[0] == '"' == tok[-1] and _SHELL_VAR_RE.match(tok[1:-1])) else tok
def _is_quiet_value(kind, v):
    v_low = v.lower()
    if kind == 'hookspath':
        return v_low in ('', '/dev/null', 'nul', 'null')
    if kind == 'textconv':
        return v in ('', 'exiftool', 'plutil -convert xml1 -o -')
    if kind == 'seq_editor' and _is_safe_seq_sed(v):
        return True
    kind = 'editor' if kind == 'seq_editor' else kind
    if _HARD_META_RE.search(v):
        return False
    if kind == 'tool_cmd':
        p = v.split()
        return not v or ('|' not in v and _trusted_prog(p[0], _QUIET_PROGS['editor'])
                         and all(_unquote_var(a) in _SAFE_TOOL_OK for a in p[1:]))
    if not v or (kind in ('editor', 'pager', 'askpass') and v_low in _INERT_BOOL) or (
            kind == 'gpg' and v_low in ('/applications/1password.app/contents/macos/op-ssh-sign',
                                        '/opt/1password/op-ssh-sign')):
        return True
    segs = v.split('|') if kind == 'pager' else ([v] if '|' not in v else [])
    for seg in segs:
        parts = seg.split()
        if not parts or not _trusted_prog(parts[0], _QUIET_PROGS[kind]):
            return False
        args = parts[1:]
        if (kind == 'editor' and not all(a in _SAFE_ED_FLAGS for a in args)) or (kind == 'gpg' and args):
            return False
        if kind in ('pager', 'external_diff') and any(
            not _PLAIN_FLAG_RE.match(a) or a.split('=', 1)[0].lower() in _BAD_PAGER_FLAGS for a in args):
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
        h = v[2:] if v.startswith(('./', '.\\')) else v
        return h.rstrip('/\\') in ('.husky', '.githooks', 'hooks', '.git-hooks')
    if not v or _HARD_META_RE.search(v) or '|' in v:
        return False
    parts = v.split()
    prog, low = parts[0], parts[0].lower()
    stem = low[:-4] if low.endswith('.exe') else low
    qset = _QUIET_PROGS.get('editor' if kind == 'seq_editor' else kind, ())
    if (not _BARE_PROG_RE.match(prog) or low.endswith(_SCRIPT_EXTS) or stem in _DENY_PROGS
            or _DENY_INTERP_RE.match(stem) or low in qset):
        return False
    return all(_PLAIN_FLAG_RE.match(a) or _SHELL_VAR_RE.match(_unquote_var(a)) for a in parts[1:])
def classify_git_config_key(section, sub, key, value, from_env=False):
    """Single source of truth for exec-capable git config keys -> (None|'ask'|'deny', reason)."""
    sec, sub_l, key_l = section.lower(), (sub or '').lower(), key.lower()
    v, v_low = (value or '').strip(), (value or '').strip().lower()
    full = f'{sec}.{sub_l + "." if sub_l else ""}{key_l}'
    deny = ('deny', f'git executes {full}')
    if (sec, key_l) == ('core', 'fsmonitor'):
        return deny if (from_env or v_low not in _FSMONITOR_INERT) else (None, '')
    if (sec, key_l) == ('sendemail', 'smtpserver'):
        return ('deny', 'git executes sendemail.smtpServer') if (from_env or '/' in v or '\\' in v) else (None, '')
    if (sec, sub_l, key_l) == ('protocol', 'ext', 'allow'):
        return ('deny', 'protocol.ext.allow enables ext::') if (from_env or v_low in ('always', 'user')) else (None, '')
    if (sec, key_l) == ('credential', 'helper'):
        vn = v_low.replace('\\', '/') if _WIN_PATH_RE.search(v) else v_low
        ok = not v or vn in _SAFE_CRED_EXACT or (
            not _HARD_META_RE.search(v) and not v.startswith('!') and v.split()[0].lower() in _SAFE_CRED_HELPERS)
        return (None, '') if (not from_env and ok) else deny
    if sec == 'filter' and key_l in ('clean', 'smudge', 'process'):
        ok = not from_env and (not v or (not _HARD_META_RE.search(v) and bool(_FILTER_LFS_RE.match(v))))
        return (None, '') if ok else deny
    if sec == 'alias' or (sec, key_l) == ('submodule', 'update'):
        return deny if from_env or (v.startswith('!') and (sec != 'alias' or not _is_safe_git_alias(v))) else (None, '')
    if (sec, key_l) in _SAFE_EXACT and (bool(sub_l) == (sec in ('merge', 'remote'))):
        ok = not from_env and (not v or v in _SAFE_EXACT[(sec, key_l)] or v_low in _SAFE_EXACT[(sec, key_l)])
        return (None, '') if ok else deny
    if ((not sub_l and (sec, key_l) in GIT_ALWAYS_DENY_EXACT) or (sub_l and (sec, key_l) in GIT_ALWAYS_DENY_SUB)
            or (sec == 'lfs' and sub_l.startswith('customtransfer.') and key_l == 'path')):
        return deny if (from_env or v) else (None, '')
    vj = _VJ_KEYS.get((sec, key_l)) or ('pager' if sec == 'pager' and not sub_l else
        'tool_cmd' if sec in ('mergetool', 'difftool') and sub_l and key_l == 'cmd' else
        'textconv' if sec == 'diff' and sub_l and key_l == 'textconv' else None)
    if vj is None or (not from_env and _is_quiet_value(vj, v)):
        return None, ''
    return ('ask', f'git executes {full}') if (not from_env and _is_ask_value(vj, v)) else deny
def _classify_raw(raw_key, value, from_env=False):
    p = raw_key.strip().split('.')
    return classify_git_config_key(p[0], '.'.join(p[1:-1]), p[-1], value, from_env) if len(p) >= 2 else (None, '')
# --- Token-anywhere git CLI and environment detector -------------------------
_ENV_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_LINE_CONT_RE = re.compile(r'\\\r?\n')
_BACKTICK_RE = re.compile(r'(?<!\\)`([^`]+)`')
_STMT_SEPS = frozenset({';', '|', '&', '(', ')', '{', '}'})
_SAFE_CFG_FILES = frozenset(('', '/dev/null', 'nul', '~/.gitconfig', '$home/.gitconfig', '${home}/.gitconfig'))
# Prefix-assignment scope: every var in _GIT_ENV_TO_KEY (including EDITOR, VISUAL, PAGER, SSH_ASKPASS) is
# checked on any command because build tools can call git. HOME and XDG_CONFIG_HOME apply only to git.
_GIT_ENV_TO_KEY = dict(p.split(':') for p in (
    'GIT_SSH_COMMAND:core.sshcommand GIT_SSH:core.sshcommand GIT_EDITOR:core.editor '
    'GIT_SEQUENCE_EDITOR:sequence.editor EDITOR:core.editor VISUAL:core.editor GIT_PAGER:core.pager '
    'PAGER:core.pager GIT_EXTERNAL_DIFF:diff.external GIT_ASKPASS:core.askpass SSH_ASKPASS:core.askpass '
    'GIT_PROXY_COMMAND:core.gitproxy GIT_TEMPLATE_DIR:init.templatedir').split())
_HINT_VARS = '|'.join(sorted(k for k in _GIT_ENV_TO_KEY if 'GIT' not in k))
_PREFIX_KW = _fs('if then elif else do while until ! time coproc')
_WRAP_KEEP = _fs('command builtin exec nohup nice doas timeout gtimeout stdbuf caffeinate xcrun arch')
_WRAP_VAL_F = _fs('-u --unset -C --chdir -g -D -h -p -r -t -U')
_GIT_HINT_RE = re.compile(rf'g[\'"\\]*i[\'"\\]*t|\bgh(?:\.exe)?\b|\b(?:{_HINT_VARS})\b', re.I)
_GIT_GLOBAL_VAL = _fs('-C --git-dir --work-tree --namespace --super-prefix --attr-source')
_GIT_NON_CFG_SUBS = _fs('log show diff-tree whatchanged commit grep')
_GIT_CFG_READ = _fs('--get --get-all --get-regexp --get-urlmatch --list -l --unset --unset-all '
                    '--edit -e --show-origin --show-scope')
_GIT_CFG_READ_SUBS = _fs('get list unset edit')
_GIT_CFG_VAL = _fs('-f --file --blob --type --default --get-color --get-colorbool --value --comment')
_SUB_KEY = {'t': 'init.templatedir', 'u': 'remote.x.uploadpack', 'r': 'remote.x.receivepack',
            'd': 'difftool.x.cmd', 'p': 'core.pager', 'h': 'hook.access.command'}
_SUB_EXEC_FLAGS = {(s, f): _SUB_KEY[k] for s, f, k in (p.split(':') for p in (
    'clone:--template:t init:--template:t clone:-u:u clone:--upload-pack:u fetch:--upload-pack:u '
    'pull:--upload-pack:u ls-remote:--upload-pack:u fetch-pack:--exec:u fetch-pack:--upload-pack:u '
    'send-pack:--exec:r send-pack:--receive-pack:r archive:--exec:u push:--receive-pack:r push:--exec:r '
    'difftool:-x:d difftool:--extcmd:d grep:-O:p grep:--open-files-in-pager:p daemon:--access-hook:h').split())}
_ATTACHED_EXEC_FLAGS = frozenset((('grep', '-O'), ('grep', '--open-files-in-pager')))
_TRACKED_SUBS = _GIT_NON_CFG_SUBS | {sub for sub, _ in _SUB_EXEC_FLAGS} | {'config'}
def _norm_word(val, glued_eq=False):
    if _WIN_PATH_RE.search(val):
        return val.replace('\\', '/')
    if glued_eq and val.endswith('\\'):
        return _BS_UNESC_RE.sub(r'\1', val + '=')[:-1]
    return _BS_UNESC_RE.sub(r'\1', val) if '\\' in val else val
def _norm_tokens(tokens, eq_glued):
    n = len(tokens)
    return [(k, _norm_word(v, i + 1 < n and tokens[i + 1] == ('symbol', '=') and eq_glued.get(i + 1, (0,))[0]))
            if k == 'word' else (k, v.replace('\\', '/') if k != 'symbol' and _WIN_PATH_RE.search(v) else v)
            for i, (k, v) in enumerate(tokens)]
def _hit(verdict, key, source='-c'):
    return (verdict, f"[repo-forensics] {'BLOCKED' if verdict == 'deny' else 'REVIEW'}: "
            f"git {source} {key}=... overrides an executable git config key.") if verdict else None
def _merge(best, cand):
    return cand if (cand and cand[0] and (cand[0] == 'deny' or not best or not best[0])) else best
def _check_env_keys(keys, env_map, is_git=False):
    best = None
    for name in keys:
        val, sval = env_map.get(name, ''), env_map.get(name, '').strip()
        if name in _GIT_ENV_TO_KEY:
            best = _merge(best, _hit(_classify_raw(_GIT_ENV_TO_KEY[name], val)[0], name, 'env'))
        elif (name in ('GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM') and sval.lower() not in _SAFE_CFG_FILES
              or (name == 'GIT_EXEC_PATH' or (is_git and name in ('HOME', 'XDG_CONFIG_HOME'))) and sval):
            return _hit('deny', name, 'env')
        elif name == 'GIT_DIR' and sval and sval not in ('.git', './.git'):
            best = _merge(best, _hit('ask', 'GIT_DIR', 'env'))
        elif name == 'GIT_CONFIG_PARAMETERS' and sval:
            entries = _shlex_parts(sval)
            if entries is None:
                return _hit('deny', 'GIT_CONFIG_PARAMETERS', 'env')
            for e in (x for x in entries if '=' in x):
                k, v = e.split('=', 1)
                best = _merge(best, _hit(_classify_raw(k, v)[0], k, 'GIT_CONFIG_PARAMETERS'))
        elif name.startswith('GIT_CONFIG_KEY_'):
            vn = 'GIT_CONFIG_VALUE_' + name[15:]
            verdict = _classify_raw(val, env_map.get(vn, ''), vn not in env_map)[0]
            best = _merge(best, _hit(verdict, val, 'GIT_CONFIG_COUNT'))
    return best
def _read_glued(tokens, idx, stop, eq_glued):
    parts, cur = [tokens[idx][1]], idx + 1
    while cur < stop and tokens[cur] == ('symbol', '=') and eq_glued.get(cur, (False, False))[0]:
        parts.append('=')
        if not (eq_glued.get(cur, (False, False))[1] and cur + 1 < stop):
            return ''.join(parts), cur + 1
        parts.append(tokens[cur + 1][1])
        cur += 2
    return ''.join(parts), cur
def _flag_rhs(word, tokens, nxt, stop, eq_glued):
    return (word.split('=', 1)[1], nxt) if '=' in word else (
        _read_glued(tokens, nxt, stop, eq_glued) if nxt < stop else ('', nxt))
def _check_git_config_args(tokens, start, stop, eq_glued, best):
    pos, j, saw_sub, end_opts = [], start, False, False
    while j < stop:
        w, j = _read_glued(tokens, j, stop, eq_glued)
        t = w.split('=', 1)[0]
        if not end_opts and w == '--':
            end_opts = True
        elif not end_opts and (t in _GIT_CFG_READ or (not pos and not saw_sub and w.lower() in _GIT_CFG_READ_SUBS)):
            return best
        elif not end_opts and not pos and not saw_sub and w.lower() == 'set':
            saw_sub = True
        elif not end_opts and t in _GIT_CFG_VAL and '=' not in w:
            j += 1
        elif end_opts or not w.startswith('-'):
            pos.append(w)
    return _merge(best, _hit(_classify_raw(pos[0], pos[1])[0], pos[0], 'config')) if len(pos) >= 2 else best
def _check_git_argv(tokens, start, stop, eq_glued, initial_subcmd=None):
    best, subcmd, i = None, initial_subcmd, start
    while i < stop and tokens[i][1] != '--':
        word, nxt = _read_glued(tokens, i, stop, eq_glued)
        tok, cfg_ok = word.split('=', 1)[0], subcmd not in _GIT_NON_CFG_SUBS
        short_c = cfg_ok and tok.startswith('-c') and len(tok) > 2
        if cfg_ok and (tok == '-c' or (tok == '--config' and subcmd in ('clone', 'init')) or short_c):
            rhs = word[2:] if short_c else (word.split('=', 1)[1] if '=' in word else '')
            rhs, nxt = _read_glued(tokens, nxt, stop, eq_glued) if (not rhs and nxt < stop) else (rhs, nxt)
            if '=' in rhs:
                best = _merge(best, _hit(_classify_raw(*rhs.split('=', 1))[0], rhs.split('=', 1)[0]))
        elif cfg_ok and tok == '--config-env':
            rhs, nxt = _flag_rhs(word, tokens, nxt, stop, eq_glued)
            k = rhs.split('=', 1)[0]
            best = _merge(best, _hit(_classify_raw(k, '', True)[0], k, '--config-env')) if rhs else best
        elif cfg_ok and tok == '--exec-path' and '=' in word and word.split('=', 1)[1].strip():
            return _hit('deny', '--exec-path', 'flag')
        elif subcmd is None and tok in _GIT_GLOBAL_VAL:
            nxt = nxt if '=' in word else min(stop, nxt + 1)
        elif subcmd is None and not word.startswith('-') and word.lower() in _TRACKED_SUBS:
            subcmd = word.lower()
            if subcmd == 'config':
                return _check_git_config_args(tokens, nxt, stop, eq_glued, best)
        elif (subcmd, tok) in _SUB_EXEC_FLAGS or (
            len(tok) > 2 and tok[0] == '-' and tok[1] != '-' and (subcmd, tok[:2]) in _SUB_EXEC_FLAGS):
            fk = tok if (subcmd, tok) in _SUB_EXEC_FLAGS else tok[:2]
            if fk != tok or (subcmd, fk) in _ATTACHED_EXEC_FLAGS:
                rhs = word[2:] if fk != tok else (word.split('=', 1)[1] if '=' in word else '')
            else:
                rhs, nxt = _flag_rhs(word, tokens, nxt, stop, eq_glued)
            if rhs.strip():
                best = _merge(best, _hit(_classify_raw(_SUB_EXEC_FLAGS[(subcmd, fk)], rhs)[0], fk, subcmd))
        i = nxt
    return best
def _scan_git_tokens(command, ps, depth=0):
    if depth > 8:
        raise ps._PsInspectionLimit('executable nesting limit exceeded')
    command = _LINE_CONT_RE.sub('', command) if (command and '\\' in command) else (command or '')
    if not command or not _GIT_HINT_RE.search(command):
        return None
    raw_tokens = ps._ps_tokens(command, 'shell')
    eq_glued, raw_words = getattr(raw_tokens, 'eq_glued', {}), getattr(raw_tokens, 'raw_words', {})
    tokens = _norm_tokens(raw_tokens, eq_glued)
    exported_env, marked_export, shell_vars = {}, set(), {}
    allexport, best, n, stmt_start, steps = False, None, len(tokens), 0, 0
    def add(cand):
        nonlocal best
        best = _merge(best, cand)
    sub_scan = lambda text: _scan_git_tokens(text, ps, depth + 1) if text else None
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
        for kind, v in tokens[stmt_start:stmt_end]:
            if kind == 'double':
                subs = list(ps._ps_subexpressions(v)) if '$(' in v else []
                for sub in subs + (_BACKTICK_RE.findall(v) if '`' in v else []):
                    add(sub_scan(sub))
        stmt_env, local_assigns, checked_emb, in_prefix, cur = {}, {}, False, True, stmt_start
        while cur < stmt_end:
            kind, val = tokens[cur]
            if kind == 'symbol' or (in_prefix and kind == 'word' and val in _PREFIX_KW):
                cur += 1
                continue
            if kind == 'word' and val == '<<<' and cur + 1 < stmt_end:
                add(sub_scan(tokens[cur + 1][1]))
                cur += 2
                continue
            if (in_prefix and kind == 'word' and cur + 1 < stmt_end and tokens[cur + 1] == ('symbol', '=')
                    and eq_glued.get(cur + 1, (False, False))[0] and _ENV_NAME_RE.match(val)):
                kl, (word, cur) = raw_words.get(cur, val), _read_glued(tokens, cur, stmt_end, eq_glued)
                stmt_env[kl] = local_assigns[kl] = rhs = word.split('=', 1)[1]
                if allexport or kl in marked_export:
                    exported_env[kl] = rhs
                    add(_check_env_keys((kl,), exported_env))
                continue
            name = val.lower().replace('`', '').rsplit('/', 1)[-1] if kind in ('word', 'string', 'double') else ''
            if kind in ('word', 'double') and val.startswith('$'):
                rv = raw_words.get(cur, val)
                var = rv[2:-1] if rv.startswith('${') and rv.endswith('}') else rv[1:]
                if var in shell_vars:
                    name = _norm_word(shell_vars[var]).lower().replace('`', '').rsplit('/', 1)[-1]
            if kind == 'word' and name == 'set':
                for _, t in tokens[cur + 1:stmt_end]:
                    allexport = True if t in ('-a', 'allexport') else (False if t == '+a' else allexport)
                break
            if kind == 'word' and name in ('export', 'declare', 'typeset'):
                is_exp, k, new_keys = (name == 'export'), cur + 1, []
                while k < stmt_end:
                    if tokens[k][1].startswith('-'):
                        is_exp, k = is_exp or ('x' in tokens[k][1]), k + 1
                        continue
                    kl, (word, k) = raw_words.get(k, tokens[k][1]), _read_glued(tokens, k, stmt_end, eq_glued)
                    rhs = word.split('=', 1)[1] if '=' in word else None
                    if is_exp:
                        marked_export.add(kl)
                        if rhs is not None or kl in shell_vars:
                            exported_env[kl] = rhs if rhs is not None else shell_vars[kl]
                            new_keys.append(kl)
                add(_check_env_keys(new_keys, exported_env)) if new_keys else None
                break
            if stmt_env:
                add(_check_env_keys(stmt_env.keys(), stmt_env, name in ('git', 'git.exe')))
                if not (in_prefix and kind == 'word' and (name in ('env', 'sudo') or name in _WRAP_KEEP)):
                    stmt_env.clear()
            if in_prefix and kind == 'word' and name in ('env', 'sudo'):
                k = cur + 1
                while k < stmt_end and tokens[k][1].startswith('-'):
                    w, k = _read_glued(tokens, k, stmt_end, eq_glued)
                    t = w.split('=', 1)[0]
                    if name == 'env' and (t in ('-S', '--split-string') or (t.startswith('-S') and len(t) > 2)):
                        rhs, k = ((w[2:], k) if len(t) > 2 and t[1] == 'S'
                                  else _flag_rhs(w, tokens, k, stmt_end, eq_glued))
                        add(sub_scan(rhs))
                    elif '=' not in w and t in _WRAP_VAL_F and k < stmt_end:
                        k += 1
                cur = k
                continue
            in_prefix = False
            if kind == 'word' and name in ('trap', 'eval'):
                add(sub_scan(' '.join(v for _, v in tokens[cur + 1:stmt_end]) if name == 'eval' else
                             next((v for _, v in tokens[cur + 1:stmt_end] if not v.startswith('-')), '')))
                break
            if kind == 'word' and name in ps._PS_SHELL:
                add(sub_scan(next((tokens[k + 1][1] for k in range(cur + 1, stmt_end - 1)
                                   if ps._ps_code_flag(tokens[k][1], name)), '')))
            if name in ('git', 'git.exe'):
                add(_check_env_keys([k for k in ('HOME', 'XDG_CONFIG_HOME') if k in exported_env], exported_env, True))
                add(_check_git_argv(tokens, cur + 1, stmt_end, eq_glued))
                break
            if name in ('gh', 'gh.exe') and [v.lower() for _, v in tokens[cur + 1:cur + 3]] == ['repo', 'clone']:
                dash = next((k for k in range(cur + 3, stmt_end) if tokens[k][1] == '--'), None)
                if dash and dash + 1 < stmt_end:
                    add(_check_git_argv(tokens, dash + 1, stmt_end, eq_glued, 'clone'))
                break
            if not checked_emb and kind == 'word':
                checked_emb = True
                for sub, _ in ps._ps_embedded_programs(tokens, cur, stmt_end):
                    add(sub_scan(sub))
            cur += 1
        if best and best[0] == 'deny':
            return best
        shell_vars.update(local_assigns) if (cur >= stmt_end and local_assigns) else None
        stmt_start = stmt_end + 1
    return best
def detect_git_exec_config(command, ps=None):
    import pre_scan as _ps
    return _scan_git_tokens(command, ps or _ps, depth=0)
