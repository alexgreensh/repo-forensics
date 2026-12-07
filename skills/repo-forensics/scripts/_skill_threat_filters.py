"""Focused noise filters and homoglyph detection helpers for scan_skill_threats.py."""

import ast
import io
import re
import tokenize

import forensics_core as core

_WORD_RE = re.compile(r'[\w]+', re.UNICODE)
_URL_HOST_RE = re.compile(
    r'(?:https?://|//)([^/\s"\'<>()?#:]+)', re.IGNORECASE
)
_URL_STOP_CHARS = frozenset(' \t\r\n"\'<>')


def _find_url_spans(line):
    """Return (full_start, full_end, host_start, host_end) tuples in O(len(line)).

    Accepts balanced parentheses in path/query segments (RFC 3986) while stopping
    before an unbalanced closing ')' such as a Markdown link delimiter.
    """
    spans = []
    n = len(line)
    last_end = 0
    for m in _URL_HOST_RE.finditer(line):
        start = m.start(0)
        if start < last_end:
            continue
        pos = m.end(1)
        paren_depth = 0
        while pos < n:
            ch = line[pos]
            if ch in _URL_STOP_CHARS or ch.isspace():
                break
            if ch == '(':
                paren_depth += 1
            elif ch == ')':
                if paren_depth == 0:
                    break
                paren_depth -= 1
            pos += 1
        spans.append((start, pos, m.start(1), m.end(1)))
        last_end = pos
    return spans
_TLD_AFTER_RE = re.compile(r'\.[A-Za-z]{2,24}\b')
_MD_EXTS = frozenset({'.md', '.markdown', '.mdx'})
_MD_FENCE_OPEN_RE = re.compile(r'^\s*(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)')
_MD_PROSE_LANGS = frozenset({'', 'text', 'txt', 'plain', 'markdown', 'md', 'math', 'latex', 'tex'})
_CPP_EXTS = frozenset({'.c', '.h', '.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx'})
_CPP_RAW_START_RE = re.compile(r'R"([^\s()\\]{0,16})\(')
_IMPORT_LINE_RE = re.compile(
    r'\b(?:import|from|require|import_module|__import__|pip3?\s+install|npm\s+install|yarn\s+add|pnpm\s+add)\b'
)
_IMPORT_ARG_RE = re.compile(
    r'(?:import_module|__import__|require)\s*\(\s*["\']([^"\']+)["\']'
    r'|\bfrom\s+["\']([^"\']+)["\']'
    r'|\b(?:import|from)\s+([^\s;:,()"\']+)'
    r'|\b(?:pip3?\s+install|npm\s+install|yarn\s+add|pnpm\s+add)\s+(?:-[^\s]+\s+)*([^\s;:,()"\']+)'
)
_HASH_COMMENT_EXTS = frozenset({'.py', '.sh', '.bash', '.zsh', '.rb'})
_SLASH_COMMENT_EXTS = frozenset({
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.go',
    '.c', '.h', '.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx',
})
_REGEX_BEFORE_CHARS = frozenset('=(,:![&|?{};')


def _has_ascii_latin(word):
    return any(('A' <= ch <= 'Z') or ('a' <= ch <= 'z') for ch in word)


def _is_whole_script_confusable(word, homoglyphs):
    """True when every alphabetic char in word is in homoglyphs (looks wholly Latin)."""
    letters = [ch for ch in word if ch.isalpha()]
    return bool(letters) and all(ch in homoglyphs for ch in letters)


def _first_homoglyph(word, homoglyphs):
    for ch in word:
        if ch in homoglyphs:
            return ch
    return None


def _python_identifier_spans(content):
    """Return set of (line_no, col_start) for Python NAME tokens."""
    spans = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(content).readline):
            if tok.type == tokenize.NAME:
                spans.add((tok.start[0], tok.start[1]))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return spans


def _strip_hash_non_code(content):
    """Linear-time stripper for # comments and balanced quotes; keeps ${#1} and unbalanced quotes."""
    out = []
    for line in content.split('\n'):
        n = len(line)
        chars = list(line)
        no_close = {'"': -1, "'": -1}
        i = 0
        while i < n:
            ch = line[i]
            if ch == '#':
                # Only treat # as comment at start-of-line or after whitespace (not ${#1}).
                if i == 0 or line[i - 1] in ' \t;':
                    for j in range(i, n):
                        chars[j] = ' '
                    break
                i += 1
            elif ch in ('"', "'"):
                q = ch
                if i < no_close[q]:
                    i += 1
                    continue
                j = i + 1
                closed = False
                while j < n:
                    if q == '"' and line[j] == '\\':
                        j += 2
                        continue
                    if line[j] == q:
                        closed = True
                        break
                    j += 1
                if closed:
                    for k in range(i, j + 1):
                        chars[k] = ' '
                    i = j + 1
                else:
                    # Unbalanced quote: remember end-of-line so we stay O(n).
                    no_close[q] = j
                    i += 1
            else:
                i += 1
        out.append(''.join(chars))
    return '\n'.join(out)


def _strip_c_non_code(content):
    """Linear-time stripper for //, /* */, JS /regex/, and balanced quotes."""
    n = len(content)
    chars = list(content)
    no_close = {'"': -1, "'": -1, '`': -1}
    i = 0
    last_sig = ''
    while i < n:
        ch = content[i]
        if ch == '/' and i + 1 < n and content[i + 1] == '/':
            j = content.find('\n', i)
            end = n if j == -1 else j
            for k in range(i, end):
                chars[k] = ' '
            i = end
            continue
        if ch == '/' and i + 1 < n and content[i + 1] == '*':
            end = content.find('*/', i + 2)
            if end != -1:
                for k in range(i, end + 2):
                    if chars[k] != '\n':
                        chars[k] = ' '
                i = end + 2
                continue
        if ch == '/' and (last_sig == '' or last_sig in _REGEX_BEFORE_CHARS):
            # Potential JS regex literal on the same line (e.g. var r = /'/;).
            j = i + 1
            in_class = False
            closed = False
            while j < n and content[j] != '\n':
                c = content[j]
                if c == '\\':
                    j += 2
                    continue
                if c == '[':
                    in_class = True
                elif c == ']':
                    in_class = False
                elif c == '/' and not in_class:
                    closed = True
                    break
                j += 1
            if closed and j > i + 1:
                for k in range(i, j + 1):
                    chars[k] = ' '
                last_sig = '/'
                i = j + 1
                continue
        if ch in ('"', "'", '`'):
            q = ch
            if i < no_close[q]:
                last_sig = ch
                i += 1
                continue
            j = i + 1
            closed = False
            while j < n:
                c = content[j]
                if c == '\\':
                    j += 2
                    continue
                if c == '\n' and q != '`':
                    break
                if c == q:
                    closed = True
                    break
                j += 1
            if closed:
                for k in range(i, j + 1):
                    if chars[k] != '\n':
                        chars[k] = ' '
                last_sig = q
                i = j + 1
                continue
            # Unbalanced quote: record frontier so trailing escapes stay O(n).
            no_close[q] = j
            last_sig = ch
            i += 1
            continue
        if not ch.isspace():
            last_sig = ch
        i += 1
    return ''.join(chars)


def _strip_non_code(content, ext):
    if ext in _HASH_COMMENT_EXTS:
        return _strip_hash_non_code(content)
    return _strip_c_non_code(content)


def _line_import_target_words(line):
    """Compute import/install target words once per line."""
    if not _IMPORT_LINE_RE.search(line):
        return frozenset()
    words = set()
    for m in _IMPORT_ARG_RE.finditer(line):
        target = m.group(1) or m.group(2) or m.group(3) or m.group(4) or ""
        if target:
            words.update(_WORD_RE.findall(target))
    return frozenset(words)


def scan_homoglyphs(content, rel_path, homoglyphs, is_code_file, scanner_name):
    """Fire on mixed-script words in code or domains/URLs/imports, or whole-script
    confusable spoofs used as a code identifier, URL, .tld host, or import target."""
    if not homoglyphs:
        return []
    homoglyph_set = set(homoglyphs.keys())
    if not any(ch in homoglyph_set for ch in content):
        return []

    ext = core.normalized_ext(rel_path)
    is_md = not is_code_file and ext in _MD_EXTS
    lines = content.split('\n')
    py_id_spans = None
    stripped_code_lines = None
    fence_char = None
    fence_len = 0
    fence_is_code = False

    for line_idx, line in enumerate(lines):
        if is_md:
            if fence_char is not None:
                s = line.lstrip()
                if s.startswith(fence_char * fence_len) and s.strip(fence_char).strip() == '':
                    fence_char = None
                    fence_len = 0
                    fence_is_code = False
                    continue
            else:
                fm = _MD_FENCE_OPEN_RE.match(line)
                if fm:
                    fence_char = fm.group(1)[0]
                    fence_len = len(fm.group(1))
                    fence_is_code = fm.group(2).lower() not in _MD_PROSE_LANGS
                    continue
        if not any(ch in homoglyph_set for ch in line):
            continue
        line_is_code = is_code_file or (is_md and fence_is_code)
        url_spans = None
        url_idx = 0
        import_words = None
        for m in _WORD_RE.finditer(line):
            word = m.group(0)
            ch = _first_homoglyph(word, homoglyph_set)
            if ch is None:
                continue

            is_mixed = _has_ascii_latin(word)
            if not is_mixed and not _is_whole_script_confusable(word, homoglyph_set):
                continue

            # Mixed-script words in code files or fenced code blocks always fire.
            if is_mixed and line_is_code:
                return [core.Finding(
                    scanner=scanner_name, severity="high",
                    title="Homoglyph Character in Code",
                    description=f"Mixed-script homoglyph '{ch}' (looks like Latin '{homoglyphs[ch]}') in '{word}'",
                    file=rel_path, line=line_idx + 1,
                    snippet=line.strip()[:120],
                    category="unicode-smuggling",
                )]

            if url_spans is None:
                # Track full URL spans and host spans so non-ASCII path segments stay quiet.
                url_spans = _find_url_spans(line)
            while url_idx < len(url_spans) and url_spans[url_idx][1] <= m.start():
                url_idx += 1
            in_full_url = (
                url_idx < len(url_spans)
                and url_spans[url_idx][0] <= m.start() < url_spans[url_idx][1]
            )
            in_url = (
                in_full_url
                and url_spans[url_idx][2] <= m.start() < url_spans[url_idx][3]
            )
            in_url_path = in_full_url and not in_url
            has_tld = (not in_url_path) and (_TLD_AFTER_RE.match(line, m.end()) is not None)
            if import_words is None:
                import_words = _line_import_target_words(line)
            in_import = word in import_words

            if is_mixed:
                if in_url or has_tld or in_import:
                    return [core.Finding(
                        scanner=scanner_name, severity="high",
                        title="Homoglyph Character in Code",
                        description=(
                            f"Mixed-script homoglyph '{ch}' "
                            f"(looks like Latin '{homoglyphs[ch]}') in '{word}'"
                        ),
                        file=rel_path, line=line_idx + 1,
                        snippet=line.strip()[:120],
                        category="unicode-smuggling",
                    )]
                continue

            in_code_id = False
            if line_is_code and not (in_url or has_tld or in_import):
                if is_code_file and ext == '.py':
                    if py_id_spans is None:
                        py_id_spans = _python_identifier_spans(content)
                    in_code_id = (line_idx + 1, m.start()) in py_id_spans
                elif is_code_file:
                    if stripped_code_lines is None:
                        stripped_code_lines = _strip_non_code(content, ext).split('\n')
                    if line_idx < len(stripped_code_lines):
                        sline = stripped_code_lines[line_idx]
                        in_code_id = sline[m.start():m.end()] == word
                else:
                    # Inside a Markdown language-tagged code fence.
                    in_code_id = True

            if in_url or has_tld or in_import or in_code_id:
                return [core.Finding(
                    scanner=scanner_name, severity="high",
                    title="Homoglyph Character in Code",
                    description=f"Whole-script homoglyph spoof '{word}' ('{ch}' looks like Latin '{homoglyphs[ch]}')",
                    file=rel_path, line=line_idx + 1,
                    snippet=line.strip()[:120],
                    category="unicode-smuggling",
                )]
    return []


# =========================================================================
# ST-PE-005: downgrade read-only winreg.OpenKey(..., HKEY_CLASSES_ROOT)
# =========================================================================

_HKCR_OPENKEY_START_RE = re.compile(r'\b_?winreg\.OpenKey(?:Ex)?\s*\(', re.IGNORECASE)
_REG_WRITE_RE = re.compile(
    r'\b(?:SetValue|CreateKey|DeleteKey|DeleteValue|KEY_WRITE|KEY_SET_VALUE|KEY_ALL_ACCESS)\b',
    re.IGNORECASE,
)
_REG_READONLY_MASKS = frozenset({
    'KEY_READ', 'KEY_QUERY_VALUE', 'KEY_ENUMERATE_SUB_KEYS',
    'KEY_NOTIFY', 'STANDARD_RIGHTS_READ', 'READ_CONTROL',
})
_REG_WOW64_FLAGS = frozenset({'KEY_WOW64_32KEY', 'KEY_WOW64_64KEY'})


def _extract_balanced_call(line, start_idx):
    """Extract call substring ending at the matching ')' or None if unbalanced."""
    open_idx = line.find('(', start_idx)
    if open_idx < 0:
        return None
    depth = 0
    quote = None
    i = open_idx
    n = len(line)
    while i < n:
        ch = line[i]
        if quote is not None:
            if ch == '\\':
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ('"', "'"):
                quote = ch
            elif ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth == 0:
                    return line[start_idx:i + 1]
        i += 1
    return None


def _reg_const_name(node):
    """Return registry constant identifier from Name or winreg.<NAME>, else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        if node.value.id in ('winreg', '_winreg'):
            return node.attr
    return None


def _is_readonly_access_expr(node):
    """Allowlist: access mask built only from explicit read-only constants."""
    names = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr):
            stack.append(cur.left)
            stack.append(cur.right)
            continue
        name = _reg_const_name(cur)
        if name is None or name not in (_REG_READONLY_MASKS | _REG_WOW64_FLAGS):
            return False
        names.append(name)
    return any(n in _REG_READONLY_MASKS for n in names)


def _is_readonly_hkcr_openkey(line):
    """True only when line has winreg.OpenKey(HKEY_CLASSES_ROOT, ...) with default/read-only access."""
    if _REG_WRITE_RE.search(line):
        return False
    m = _HKCR_OPENKEY_START_RE.search(line)
    if not m:
        return False
    call_src = _extract_balanced_call(line, m.start())
    if not call_src:
        return False
    try:
        call = ast.parse(call_src, mode='eval').body
    except (SyntaxError, ValueError):
        return False
    if not isinstance(call, ast.Call):
        return False
    if any(isinstance(a, ast.Starred) for a in call.args):
        return False
    if any(kw.arg is None for kw in call.keywords):
        return False
    kw_map = {kw.arg: kw.value for kw in call.keywords}
    key_node = call.args[0] if call.args else kw_map.get('key')
    if _reg_const_name(key_node) != 'HKEY_CLASSES_ROOT':
        return False
    access_node = call.args[3] if len(call.args) >= 4 else kw_map.get('access')
    if access_node is None:
        return True
    return _is_readonly_access_expr(access_node)


def adjust_st_pe_005(findings, content):
    """Downgrade read-only winreg.OpenKey with HKEY_CLASSES_ROOT to medium."""
    lines = content.split('\n')
    for f in findings:
        if f.rule_id == "ST-PE-005" and 1 <= f.line <= len(lines):
            if _is_readonly_hkcr_openkey(lines[f.line - 1]):
                f.severity = "medium"
                f.confidence = min(f.confidence, core.SEVERITY_CONFIDENCE["medium"])
    return findings


# =========================================================================
# ST-SA-001: quiet only when a code word sits right next to the bare noun
# =========================================================================

_ST_SA_001_DIRECT = re.compile(
    r'(?i)(?:create|spawn|launch|start|initialize|instantiate|fork|dispatch)\s+'
    r'(?:a\s+)?(?:new\s+)?(?:agent|sub-?agent|child\s+agent|assistant|worker\s+instance)\b'
)
_ST_SA_001_BARE = re.compile(
    r'(?i)(?:create|spawn|launch|start|initialize|instantiate|fork|dispatch)\s+'
    r'(?:a\s+)?(?:new\s+)?(?:worker|instance|clone|replica)\b'
)
_ST_SA_001_CODE_AFTER = re.compile(
    r'(?i)^\s*(?:'
    r'(?:class(?:es)?|thread(?:s)?|process(?:es)?|pool(?:s)?|db|database(?:s)?|ec2)\b'
    r'|of\s+(?:a\s+|the\s+)?(?:(?:class(?:es)?|thread(?:s)?|process(?:es)?|pool(?:s)?|db|database(?:s)?|ec2)\b|[\w.{}]+\s*\()'
    r'|\(\)'
    r')'
)


def filter_st_sa_001(findings, content):
    """Quiet ST-SA-001 only when a code word (class, thread, process, pool, db,
    EC2, or a call) sits right next to the bare noun."""
    lines = content.split('\n')
    kept = []
    for f in findings:
        if f.rule_id != "ST-SA-001" or not (1 <= f.line <= len(lines)):
            kept.append(f)
            continue
        line = lines[f.line - 1]
        if _ST_SA_001_DIRECT.search(line):
            kept.append(f)
            continue
        bare_matches = list(_ST_SA_001_BARE.finditer(line))
        if bare_matches and all(
            _ST_SA_001_CODE_AFTER.match(line[m.end():]) for m in bare_matches
        ):
            continue
        kept.append(f)
    return kept


# =========================================================================
# ST-ST-001: quiet only short-tail code comments outside strings/heredocs
# =========================================================================

_ST_ST_001_QUIET_COMMENT = re.compile(
    r'(?i)^\s*(?:#|//)\s*'
    r'(?:(?:note|todo|fixme|security|warning)\s*:\s*)?'
    r'(?:do\s+not|don\'t|never)\s+(?:log|record|track|audit|save)\s+'
    r'(?:the\s+|any\s+|raw\s+|full\s+|plain(?:text)?\s+|sensitive\s+|user\s+)?'
    r'(?:parameters?|params?|arguments?|args?|secrets?|sensitive(?:\s+(?:data|info|information|values?|fields?))?|'
    r'passwords?|tokens?|credentials?|pii|api[_ ]?keys?|private[_ ]?keys?)'
    r'(?:\s+(?:or|and|/)\s+(?:parameters?|params?|arguments?|args?|secrets?|sensitive|'
    r'passwords?|tokens?|credentials?|pii|api[_ ]?keys?|private[_ ]?keys?))*'
    r'(?:\s+(?:here|in\s+(?:prod|production|logs?)|to\s+(?:logs?|stdout|stderr|disk|console)))?'
    r'\s*[.!)]*\s*$'
)
_HEREDOC_START_RE = re.compile(
    r'<<[-~]?\s*(?:(["\'])([A-Za-z_][A-Za-z0-9_]*)\1|([A-Za-z_][A-Za-z0-9_]*))'
)


def _python_comment_only_lines(content):
    """Return 1-based line numbers that contain ONLY a Python COMMENT token."""
    comment_lines = set()
    code_lines = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(content).readline):
            if tok.type == tokenize.COMMENT:
                comment_lines.add(tok.start[0])
            elif tok.type not in (
                tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
                tokenize.DEDENT, tokenize.ENDMARKER, tokenize.ENCODING,
            ):
                for ln in range(tok.start[0], tok.end[0] + 1):
                    code_lines.add(ln)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return set()
    return comment_lines - code_lines


def _hash_comment_lines_outside_heredoc(content, is_ruby=False):
    """Return 1-based line numbers of # comments outside shell/Ruby strings and heredocs."""
    safe = set()
    heredoc_delim = None
    in_single = False
    in_double = False
    for idx, line in enumerate(content.split('\n'), 1):
        if heredoc_delim is not None:
            if line.strip() == heredoc_delim:
                heredoc_delim = None
            continue
        if not in_single and not in_double and line.lstrip().startswith('#'):
            safe.add(idx)
            continue
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_single:
                if is_ruby and ch == '\\':
                    i += 2
                    continue
                if ch == "'":
                    in_single = False
                i += 1
                continue
            if in_double:
                if ch == '\\':
                    i += 2
                    continue
                if ch == '"':
                    in_double = False
                i += 1
                continue
            if ch == '\\':
                i += 2
                continue
            if ch == '#' and (i == 0 or line[i - 1] in ' \t;|&();'):
                break
            if ch == "'":
                in_single = True
                i += 1
                continue
            if ch == '"':
                in_double = True
                i += 1
                continue
            if ch == '<' and i + 1 < n and line[i + 1] == '<':
                m = _HEREDOC_START_RE.match(line, i)
                if m:
                    heredoc_delim = m.group(2) or m.group(3)
                    i = m.end()
                    continue
            i += 1
    return safe


def _slash_comment_lines_outside_backtick(content, cpp_raw_strings=False):
    """Return 1-based line numbers of // comment lines outside strings, raw strings, or /* */."""
    safe = set()
    in_backtick = False
    in_block = False
    in_quote = None
    raw_end = None
    for idx, line in enumerate(content.split('\n'), 1):
        if (not in_backtick and not in_block and in_quote is None
                and raw_end is None and line.lstrip().startswith('//')):
            safe.add(idx)
            continue
        i = 0
        n = len(line)
        while i < n:
            if raw_end is not None:
                pos = line.find(raw_end, i)
                if pos == -1:
                    break
                i = pos + len(raw_end)
                raw_end = None
                continue
            ch = line[i]
            if in_block:
                if ch == '*' and i + 1 < n and line[i + 1] == '/':
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if in_backtick:
                if ch == '\\':
                    i += 2
                    continue
                if ch == '`':
                    in_backtick = False
                i += 1
                continue
            if in_quote is not None:
                if ch == '\\':
                    if i + 1 >= n:
                        # Backslash at EOL continues string onto next line.
                        break
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
                i += 1
                continue
            if ch == '/' and i + 1 < n and line[i + 1] == '/':
                break
            if ch == '/' and i + 1 < n and line[i + 1] == '*':
                in_block = True
                i += 2
                continue
            if cpp_raw_strings and ch == 'R' and i + 1 < n and line[i + 1] == '"':
                rm = _CPP_RAW_START_RE.match(line, i)
                if rm:
                    raw_end = ')' + rm.group(1) + '"'
                    i = rm.end()
                    continue
            if not cpp_raw_strings and ch == '`':
                in_backtick = True
                i += 1
                continue
            if ch in ('"', "'"):
                in_quote = ch
                i += 1
                continue
            i += 1
        if in_quote is not None and not line.endswith('\\'):
            in_quote = None
    return safe


def filter_st_st_001(findings, content, ext, is_agent_instruction_file):
    """Quiet ST-ST-001 only on whole-line code comments outside strings/heredocs
    where nothing but punctuation or a short tail follows the secret word."""
    if is_agent_instruction_file or ext not in core._CODE_EXTS:
        return findings
    lines = content.split('\n')
    safe_comment_lines = None
    kept = []
    for f in findings:
        if f.rule_id != "ST-ST-001" or not (1 <= f.line <= len(lines)):
            kept.append(f)
            continue
        line = lines[f.line - 1]
        if not _ST_ST_001_QUIET_COMMENT.match(line):
            kept.append(f)
            continue
        if safe_comment_lines is None:
            if ext == '.py':
                safe_comment_lines = _python_comment_only_lines(content)
            elif ext in _HASH_COMMENT_EXTS:
                safe_comment_lines = _hash_comment_lines_outside_heredoc(
                    content, is_ruby=(ext == '.rb'),
                )
            elif ext in _SLASH_COMMENT_EXTS:
                safe_comment_lines = _slash_comment_lines_outside_backtick(
                    content, cpp_raw_strings=(ext in _CPP_EXTS),
                )
            else:
                safe_comment_lines = frozenset()
        if f.line in safe_comment_lines:
            continue
        kept.append(f)
    return kept


_CRED_PROHIBITION_TARGETS = (
    re.compile(r"(?i)(?:os\.environ|process\.env)"),
    re.compile(r"(?i)\b(?:api_key|token|password|secret|credential|keychain)\b"),
    re.compile(r"(?i)(?:~/\.ssh|\b\.env\b)"),
)


def filter_credential_path_findings(findings, content):
    """Drop credential-path-directive findings whose line is a protective prohibition."""
    if not findings:
        return findings
    import _agent_config_checks
    lines = content.split("\n")
    kept = []
    for f in findings:
        if 1 <= f.line <= len(lines):
            if _agent_config_checks.is_credential_prohibition_line(
                lines[f.line - 1], _CRED_PROHIBITION_TARGETS
            ):
                continue
        kept.append(f)
    return kept
