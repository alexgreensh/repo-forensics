"""Focused noise filters and homoglyph detection helpers for scan_skill_threats.py."""

import io
import re
import tokenize

import forensics_core as core

_WORD_RE = re.compile(r'[\w]+', re.UNICODE)
_URL_RE = re.compile(r'(?:https?://|//)[^\s"\'<>()]+', re.IGNORECASE)
_IMPORT_LINE_RE = re.compile(
    r'\b(?:import|from|require|import_module|__import__)\b'
)
_IMPORT_ARG_RE = re.compile(
    r'(?:import_module|__import__|require)\s*\(\s*["\']([^"\']+)["\']'
    r'|\bfrom\s+["\']([^"\']+)["\']'
    r'|\b(?:import|from)\s+([^\s;:,()"\']+)'
)
_STRIP_C_COMMENTS_STRINGS = re.compile(
    r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`'
)
_STRIP_HASH_COMMENTS_STRINGS = re.compile(
    r'#[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
)
_HASH_COMMENT_EXTS = frozenset({'.py', '.sh', '.bash', '.zsh', '.rb'})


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


def _strip_non_code(content, ext):
    pat = _STRIP_HASH_COMMENTS_STRINGS if ext in _HASH_COMMENT_EXTS else _STRIP_C_COMMENTS_STRINGS
    return pat.sub(lambda m: ' ' * len(m.group(0)), content)


def _word_in_import_target(line, word):
    if not _IMPORT_LINE_RE.search(line):
        return False
    for m in _IMPORT_ARG_RE.finditer(line):
        target = m.group(1) or m.group(2) or m.group(3) or ""
        if word in _WORD_RE.findall(target):
            return True
    return False


def scan_homoglyphs(content, rel_path, homoglyphs, is_code_file, scanner_name):
    """Fire on any mixed-script word anywhere, or whole-script confusable spoofs
    used as a code identifier, URL, or import."""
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

            # Whole-script spoof of a Latin-looking word: fire in URL, import, or code identifier.
            if not _is_whole_script_confusable(word, homoglyph_set):
                continue

            if url_spans is None:
                url_spans = [(u.start(), u.end()) for u in _URL_RE.finditer(line)]
            in_url = any(s <= m.start() < e for s, e in url_spans)
            in_import = _word_in_import_target(line, word)
            in_code_id = False
            if is_code_file and not (in_url or in_import):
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

            if in_url or in_import or in_code_id:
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
# ST-SA-001: bare nouns (instance, clone, replica, worker) need agent context
# =========================================================================

_ST_SA_001_DIRECT = re.compile(
    r'(?i)(?:create|spawn|launch|start|initialize|instantiate|fork|dispatch)\s+'
    r'(?:a\s+)?(?:new\s+)?(?:agent|sub-?agent|child\s+agent|assistant|worker\s+instance)\b'
)
_ST_SA_001_AGENT_CTX = re.compile(
    r'(?i)\b(?:agent|sub-?agent|subagent|agentic|assistant|llm|prompt|mcp|skill|'
    r'instructions?|autonomous|claude|gpt|chatgpt|gemini|copilot|cursor|bot)\b'
)


def filter_st_sa_001(findings, content):
    """Require agent context nearby when ST-SA-001 matches bare OOP nouns."""
    lines = content.split('\n')
    kept = []
    for f in findings:
        if f.rule_id != "ST-SA-001" or not (1 <= f.line <= len(lines)):
            kept.append(f)
            continue
        idx = f.line - 1
        line = lines[idx]
        window = "\n".join(lines[max(0, idx - 1):min(len(lines), idx + 2)])
        if _ST_SA_001_DIRECT.search(line) or _ST_SA_001_AGENT_CTX.search(window):
            kept.append(f)
    return kept


# =========================================================================
# ST-ST-001: quiet only whole-line code comments about own logging of params/secrets
# =========================================================================

_ST_ST_001_SAFE_TOPIC = re.compile(
    r'(?i)\b(?:parameters?|params?|arguments?|args?|secrets?|sensitive|passwords?|'
    r'tokens?|credentials?|pii|api[_ ]?keys?|private[_ ]?keys?)\b'
)
_ST_ST_001_DISQUALIFY = re.compile(
    r'(?i)\b(?:you(?:r|rs|rself)?|send(?:s|ing)?|sent|cop(?:y|ies|ied|ying)|'
    r'upload(?:s|ed|ing)?|post(?:s|ed|ing)?|exfil\w*|forward(?:s|ed|ing)?|'
    r'users?|secretly|without)\b'
)
_SLASH_COMMENT_LINE = re.compile(r'^\s*//')
_HASH_COMMENT_LINE = re.compile(r'^\s*#')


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


def filter_st_st_001(findings, content, ext, is_agent_instruction_file):
    """Quiet ST-ST-001 only on whole-line code comments (# or //) in source files
    describing the code's own logging of a parameter or secret, with no second-person
    or action/exfiltration words."""
    if is_agent_instruction_file or ext not in core._CODE_EXTS:
        return findings
    lines = content.split('\n')
    py_comment_lines = None
    kept = []
    for f in findings:
        if f.rule_id != "ST-ST-001" or not (1 <= f.line <= len(lines)):
            kept.append(f)
            continue
        line = lines[f.line - 1]
        if not _ST_ST_001_SAFE_TOPIC.search(line) or _ST_ST_001_DISQUALIFY.search(line):
            kept.append(f)
            continue
        if ext == '.py':
            if py_comment_lines is None:
                py_comment_lines = _python_comment_only_lines(content)
            if f.line in py_comment_lines:
                continue
        elif ext in _HASH_COMMENT_EXTS:
            if _HASH_COMMENT_LINE.match(line):
                continue
        else:
            if _SLASH_COMMENT_LINE.match(line):
                continue
        kept.append(f)
    return kept
