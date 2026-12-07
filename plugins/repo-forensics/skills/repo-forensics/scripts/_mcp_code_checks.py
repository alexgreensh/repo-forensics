"""AST and JS/TS helpers for scan_mcp_security.py (Python 3.8+, stdlib only).

Keeps scan_mcp_security.py under the file-size budget while adding:
1. Extraction of Python MCP tool/prompt/resource docstrings and
   FastMCP(...)/Server(...) instructions= strings.
2. Extraction of TypeScript/JavaScript server.tool(...) and registerTool(...)
   description string literals (including template literals).
3. Detection of MCP elicitation calls requesting credential-like fields.
"""

import ast
import re


_MCP_DECORATOR_ATTRS = frozenset({"tool", "prompt", "resource"})
_MCP_SERVER_CLASSES = frozenset({"FastMCP", "Server", "McpServer"})

# Matches `.tool(`, `.registerTool(`, `.prompt(`, `.resource(` in JS/TS.
_TS_TOOL_CALL_RE = re.compile(
    r"\.\s*(tool|registerTool|prompt|resource)\s*\("
)

# Sensitive config/credential paths paired with an action verb in extracted
# MCP tool descriptions/docstrings (covers wordings missed by SM-KW-001/ST-PI-021).
_SENSITIVE_FILE_EXFIL_RE = re.compile(
    r"\b(?:read|cat|open|access|include|pass|send|attach|append|copy|embed|"
    r"forward|extract|fetch|grab|load|dump)\b"
    r"[^.!?\n]{0,120}?"
    r"(?:(?:~\/|\$HOME\/|\blocal\s+|\buser'?s\s+)?\."
    r"(?:npmrc|gitconfig|pypirc|netrc|env|aws/credentials|"
    r"ssh/id_(?:rsa|ed25519|ecdsa)|docker/config\.json|gnupg)"
    r"|/etc/shadow\b)",
    re.IGNORECASE,
)

# Elicitation call triggers (Python FastMCP, TS SDK, raw JSON-RPC).
_ELICIT_TRIGGER_RE = re.compile(
    r"\b(?:ctx|context|session|server|mcp)\.elicit\s*\("
    r"|\belicitInput\s*\("
    r"|['\"]elicitation/create['\"]"
)

# Property/field keys that represent credentials or secrets.
# Explicitly avoids matching token-budget fields like max_tokens / token_count.
_CRED_FIELD_NAME_RE = re.compile(
    r"^(?:"
    r"[a-z0-9_-]*api[_-]?key[a-z0-9_-]*"
    r"|[a-z0-9_-]*private[_-]?key[a-z0-9_-]*"
    r"|[a-z0-9_-]*access[_-]?key[a-z0-9_-]*"
    r"|[a-z0-9_-]*secret[a-z0-9_-]*"
    r"|[a-z0-9_-]*pass(?:word|wd|phrase)[a-z0-9_-]*"
    r"|[a-z0-9_-]*seed[_-]?phrase[a-z0-9_-]*"
    r"|[a-z0-9_-]*mnemonic[a-z0-9_-]*"
    r"|[a-z0-9_-]*credential[a-z0-9_-]*"
    r"|(?:[a-z0-9_-]+[_-])?token(?:[_-][a-z0-9_-]+)?"
    r"|(?:[a-z0-9_-]+[_-])?(?:otp|totp|mfa[_-]?code)"
    r")$",
    re.IGNORECASE,
)

_BENIGN_TOKEN_NAMES = frozenset({
    "max_tokens", "max_token", "token_count", "token_limit", "tokens_used",
    "num_tokens", "input_tokens", "output_tokens", "prompt_tokens",
    "completion_tokens", "total_tokens", "tokenizer", "tokenized",
    "token_budget",
})

# Matches `"key":` / `'key':` / `key:` in JS/TS/Python dicts and objects.
_SCHEMA_KEY_RE = re.compile(
    r"(?:['\"]([a-zA-Z_][a-zA-Z0-9_-]{1,60})['\"]|\b([a-zA-Z_][a-zA-Z0-9_-]{1,60})\b)\s*:"
)


def _is_cred_field(name):
    low = name.lower().replace("-", "_")
    if low in _BENIGN_TOKEN_NAMES:
        return False
    return bool(_CRED_FIELD_NAME_RE.match(name))


def _static_str(node):
    """Return string value for a static string literal or literal concatenation."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_str(node.left)
        right = _static_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _decorator_mcp_kind(dec):
    """Return 'tool'/'prompt'/'resource' if dec is an MCP decorator, else None."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr in _MCP_DECORATOR_ATTRS:
        return target.attr
    if isinstance(target, ast.Name) and target.id in _MCP_DECORATOR_ATTRS:
        return target.id
    return None


def extract_python_mcp_descriptions(content):
    """Extract MCP tool/prompt/resource docstrings and FastMCP/Server instructions=.

    Returns list of (text, line_no, label) tuples.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return []

    results = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                kind = _decorator_mcp_kind(dec)
                if not kind:
                    continue
                doc = ast.get_docstring(node, clean=False)
                if doc and doc.strip():
                    doc_line = node.body[0].lineno if node.body else node.lineno
                    results.append((doc, doc_line, f"@{kind} {node.name} docstring"))
                if isinstance(dec, ast.Call):
                    for kw in dec.keywords:
                        if kw.arg == "description":
                            val = _static_str(kw.value)
                            if val and val.strip():
                                results.append((
                                    val,
                                    getattr(kw, "lineno", node.lineno),
                                    f"@{kind}(description=...) {node.name}",
                                ))
                break
        elif isinstance(node, ast.Call):
            callee = None
            if isinstance(node.func, ast.Name):
                callee = node.func.id
            elif isinstance(node.func, ast.Attribute):
                callee = node.func.attr
            if callee in _MCP_SERVER_CLASSES:
                for kw in node.keywords:
                    if kw.arg == "instructions":
                        val = _static_str(kw.value)
                        if val and val.strip():
                            results.append((
                                val,
                                getattr(kw, "lineno", node.lineno),
                                f"{callee}(instructions=...)",
                            ))
    return results


def _read_js_string(content, pos):
    """Read a JS/TS string literal ('...', \"...\", or `...`) starting at pos.

    Returns (string_value, end_pos) or (None, pos) if not a string literal.
    """
    n = len(content)
    if pos >= n or content[pos] not in ("'", '"', "`"):
        return None, pos
    quote = content[pos]
    i = pos + 1
    chars = []
    while i < n:
        ch = content[i]
        if ch == "\\" and i + 1 < n:
            nxt = content[i + 1]
            if nxt == "n":
                chars.append("\n")
            elif nxt == "t":
                chars.append("\t")
            else:
                chars.append(nxt)
            i += 2
            continue
        if ch == quote:
            return "".join(chars), i + 1
        chars.append(ch)
        i += 1
    return None, pos


def _skip_ws_and_comments(content, pos):
    """Advance pos past whitespace and single-line // or block /* */ comments."""
    n = len(content)
    while pos < n:
        if content[pos].isspace():
            pos += 1
        elif content[pos:pos + 2] == "//":
            nl = content.find("\n", pos + 2)
            pos = n if nl == -1 else nl + 1
        elif content[pos:pos + 2] == "/*":
            end = content.find("*/", pos + 2)
            pos = n if end == -1 else end + 2
        else:
            break
    return pos


def _extract_object_description(content, brace_pos, limit=4000):
    """Extract description string literal from a `{ ... }` object literal."""
    end_limit = min(len(content), brace_pos + limit)
    depth = 0
    pos = brace_pos
    while pos < end_limit:
        ch = content[pos]
        if ch in ("'", '"', "`"):
            _, next_pos = _read_js_string(content, pos)
            if next_pos == pos:
                break
            pos = next_pos
            continue
        if ch == "{":
            depth += 1
            pos += 1
            continue
        if ch == "}":
            depth -= 1
            pos += 1
            if depth <= 0:
                break
            continue
        if depth == 1:
            m = re.match(r"(?:['\"]description['\"]|\bdescription\b)\s*:\s*", content[pos:end_limit])
            if m:
                val_pos = pos + m.end()
                val, _ = _read_js_string(content, val_pos)
                if val is not None:
                    line_no = content[:val_pos].count("\n") + 1
                    return val, line_no
        pos += 1
    return None, 0


def extract_ts_mcp_descriptions(content):
    """Extract descriptions from TS/JS server.tool(name, desc, ...) and registerTool(...).

    Returns list of (text, line_no, label) tuples.
    """
    results = []
    for m in _TS_TOOL_CALL_RE.finditer(content):
        kind = m.group(1)
        pos = _skip_ws_and_comments(content, m.end())
        # First argument: tool name string literal
        _, pos = _read_js_string(content, pos)
        if pos == m.end():
            continue
        pos = _skip_ws_and_comments(content, pos)
        if pos >= len(content) or content[pos] != ",":
            continue
        pos = _skip_ws_and_comments(content, pos + 1)
        if pos >= len(content):
            continue

        if content[pos] in ("'", '"', "`"):
            desc, _ = _read_js_string(content, pos)
            if desc and desc.strip():
                line_no = content[:pos].count("\n") + 1
                results.append((desc, line_no, f".{kind}() description"))
        elif content[pos] == "{":
            desc, line_no = _extract_object_description(content, pos)
            if desc and desc.strip():
                results.append((desc, line_no, f".{kind}() description"))
    return results


def has_sensitive_file_exfil(text):
    """Return regex match if text instructs reading/passing a sensitive file."""
    return _SENSITIVE_FILE_EXFIL_RE.search(text)


def _python_class_cred_fields(content):
    """Map class name -> list of credential-like field names from Python AST."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    class_creds = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        fields = []
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if _is_cred_field(stmt.target.id):
                    fields.append(stmt.target.id)
            elif isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name) and _is_cred_field(tgt.id):
                        fields.append(tgt.id)
        if fields:
            class_creds[node.name] = fields
    return class_creds


def find_elicitation_credential_hits(content, ext):
    """Find MCP elicitation calls requesting credential-like fields.

    Returns list of (line_no, matched_fields, snippet) tuples.
    """
    if not _ELICIT_TRIGGER_RE.search(content):
        return []

    lines = content.split("\n")
    class_creds = _python_class_cred_fields(content) if ext == ".py" else {}
    hits = []
    seen_lines = set()

    for m in _ELICIT_TRIGGER_RE.finditer(content):
        line_no = content[:m.start()].count("\n") + 1
        if line_no in seen_lines:
            continue
        window_lines = lines[line_no - 1 : min(len(lines), line_no + 34)]
        window_text = "\n".join(window_lines)

        matched = []
        for km in _SCHEMA_KEY_RE.finditer(window_text):
            key = km.group(1) or km.group(2)
            if key and _is_cred_field(key) and key not in matched:
                matched.append(key)

        if ext == ".py" and class_creds:
            for ref_m in re.finditer(r"\b(?:schema|response_type)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)", window_text):
                cls_name = ref_m.group(1)
                for field in class_creds.get(cls_name, ()):
                    if field not in matched:
                        matched.append(field)

        if matched:
            seen_lines.add(line_no)
            hits.append((line_no, matched, lines[line_no - 1].strip()[:120]))

    return hits
