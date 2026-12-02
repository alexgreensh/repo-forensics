"""Focused noise filters and homoglyph detection helpers for scan_skill_threats.py."""

import io
import re
import tokenize

import forensics_core as core

_WORD_RE = re.compile(r'[\w]+', re.UNICODE)
_URL_RE = re.compile(r'(?:https?://|//)[^\s"\'<>()]+', re.IGNORECASE)
_TLD_AFTER_RE = re.compile(r'^\.[A-Za-z]{2,24}\b')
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
    """Fire on any mixed-script word anywhere, or whole-script confusable spoofs
    used as a code identifier, URL, .tld host, or import/install target."""
    if not homoglyphs:
        return []
    homoglyph_set = set(homoglyphs.keys())
    if not any(ch in homoglyph_set for ch in content):
        return []

    ext = core.normalized_ext(rel_path)
    lines = content.split('\n')
    py_id_spans = None
    stripped_code_lines = None

    for line_idx, line in enumerate(lines):
        if not any(ch in homoglyph_set for ch in line):
            continue
        url_spans = None
        import_words = None
        for m in _WORD_RE.finditer(line):
            word = m.group(0)
            ch = _first_homoglyph(word, homoglyph_set)
            if ch is None:
                continue

            # Mixed-script word (Latin + confusable Cyrillic/Greek): fire anywhere.
            if _has_ascii_latin(word):
                return [core.Finding(
                    scanner=scanner_name, severity="high",
                    title="Homoglyph Character in Code",
                    description=f"Mixed-script homoglyph '{ch}' (looks like Latin '{homoglyphs[ch]}') in '{word}'",
                    file=rel_path, line=line_idx + 1,
                    snippet=line.strip()[:120],
                    category="unicode-smuggling",
                )]

            # Whole-script spoof of a Latin-looking word: fire in URL, .tld host,
            # import/install target, or code identifier.
            if not _is_whole_script_confusable(word, homoglyph_set):
                continue

            if url_spans is None:
                url_spans = [(u.start(), u.end()) for u in _URL_RE.finditer(line)]
            in_url = any(s <= m.start() < e for s, e in url_spans)
            has_tld = _TLD_AFTER_RE.match(line[m.end():]) is not None
            if import_words is None:
                import_words = _line_import_target_words(line)
            in_import = word in import_words
            in_code_id = False
            if is_code_file and not (in_url or has_tld or in_import):
                if ext == '.py':
                    if py_id_spans is None:
                        py_id_spans = _python_identifier_spans(content)
                    in_code_id = (line_idx + 1, m.start()) in py_id_spans
                else:
                    if stripped_code_lines is None:
                        stripped_code_lines = _strip_non_code(content, ext).split('\n')
                    if line_idx < len(stripped_code_lines):
                        sline = stripped_code_lines[line_idx]
                        in_code_id = sline[m.start():m.end()] == word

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

_HKCR_OPENKEY_RE = re.compile(
    r'\b_?winreg\.OpenKey\s*\([^)]*\bHKEY_CLASSES_ROOT\b', re.IGNORECASE
)
_REG_WRITE_RE = re.compile(
    r'\b(?:SetValue|CreateKey|DeleteKey|DeleteValue|KEY_WRITE|KEY_SET_VALUE|KEY_ALL_ACCESS)\b',
    re.IGNORECASE,
)


def adjust_st_pe_005(findings, content):
    """Downgrade read-only winreg.OpenKey with HKEY_CLASSES_ROOT to medium."""
    lines = content.split('\n')
    for f in findings:
        if f.rule_id == "ST-PE-005" and 1 <= f.line <= len(lines):
            line = lines[f.line - 1]
            if _HKCR_OPENKEY_RE.search(line) and not _REG_WRITE_RE.search(line):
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
        bare_m = _ST_SA_001_BARE.search(line)
        if bare_m and _ST_SA_001_CODE_AFTER.match(line[bare_m.end():]):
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


def _hash_comment_lines_outside_heredoc(content):
    """Return 1-based line numbers of # comment lines not inside a shell/Ruby heredoc."""
    safe = set()
    heredoc_delim = None
    for idx, line in enumerate(content.split('\n'), 1):
        if heredoc_delim is not None:
            if line.strip() == heredoc_delim:
                heredoc_delim = None
            continue
        stripped = line.lstrip()
        if stripped.startswith('#'):
            safe.add(idx)
            continue
        m = _HEREDOC_START_RE.search(line)
        if m:
            heredoc_delim = m.group(2) or m.group(3)
    return safe


def _slash_comment_lines_outside_backtick(content):
    """Return 1-based line numbers of // comment lines not inside a JS backtick string or /* */."""
    safe = set()
    in_backtick = False
    in_block = False
    for idx, line in enumerate(content.split('\n'), 1):
        if not in_backtick and not in_block and line.lstrip().startswith('//'):
            safe.add(idx)
            continue
        i = 0
        n = len(line)
        while i < n:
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
            if ch == '/' and i + 1 < n and line[i + 1] == '/':
                break
            if ch == '/' and i + 1 < n and line[i + 1] == '*':
                in_block = True
                i += 2
                continue
            if ch == '`':
                in_backtick = True
                i += 1
                continue
            if ch in ('"', "'"):
                q = ch
                i += 1
                while i < n:
                    if line[i] == '\\':
                        i += 2
                        continue
                    if line[i] == q:
                        i += 1
                        break
                    i += 1
                continue
            i += 1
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
                safe_comment_lines = _hash_comment_lines_outside_heredoc(content)
            else:
                safe_comment_lines = _slash_comment_lines_outside_backtick(content)
        if f.line in safe_comment_lines:
            continue
        kept.append(f)
    return kept
