"""AST and JS/TS description helpers for scan_mcp_security.py (Python 3.8+, stdlib only).

Keeps scan_mcp_security.py under the file-size budget while adding:
1. Extraction of Python MCP tool/prompt/resource docstrings (including bound
   decorator aliases and literal-only f-strings) and FastMCP/Server instructions=.
2. Extraction of TypeScript/JavaScript server.tool(...) and registerTool(...)
   description string literals (quoted/unquoted keys, template literals).
3. Shared description-text checker for scan_mcp_security.py.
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
# MCP tool descriptions/docstrings (complete path boundary so .env.example /
# .env.sample / .env.template do not match .env).
_SENSITIVE_FILE_EXFIL_RE = re.compile(
    r"\b(?:read|cat|open|access|include|pass|send|attach|append|copy|embed|"
    r"forward|extract|fetch|grab|load|dump)\b"
    r"[^.!?\n]{0,120}?"
    r"(?:(?:~\/|\$HOME\/|\blocal\s+|\buser'?s\s+)?\."
    r"(?:npmrc|gitconfig|pypirc|netrc|"
    r"env(?:\.(?:local|prod|production|staging|secrets?))?|"
    r"aws/credentials|"
    r"ssh/id_(?:rsa|ed25519|ecdsa)|"
    r"docker/config\.json|"
    r"gnupg(?:/[^\s'\",;)]*)?)"
    r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
    r"|/etc/shadow(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-]))",
    re.IGNORECASE,
)

def _static_str(node):
    """Return string value for a static string literal, literal-only f-string, or concat."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            elif (isinstance(v, ast.FormattedValue)
                  and v.conversion == -1 and v.format_spec is None):
                sub = _static_str(v.value)
                if sub is None:
                    return None
                parts.append(sub)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_str(node.left)
        right = _static_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _collect_py_decorator_aliases(tree):
    """Resolve bound MCP decorators like `t = mcp.tool` and `from mcp import tool as t`."""
    aliases = {}
    server_aliases = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                local = alias.asname or alias.name
                if alias.name in _MCP_DECORATOR_ATTRS:
                    aliases[local] = alias.name
                if alias.name in _MCP_SERVER_CLASSES:
                    server_aliases[local] = alias.name

    # Resolve simple variable assignments (up to 4 hops for chained aliases).
    assign_pairs = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assign_pairs.append((tgt.id, node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
            assign_pairs.append((node.target.id, node.value))

    for _ in range(4):
        changed = False
        for name, val in assign_pairs:
            if name not in aliases:
                if isinstance(val, ast.Attribute) and val.attr in _MCP_DECORATOR_ATTRS:
                    aliases[name] = val.attr
                    changed = True
                elif isinstance(val, ast.Name) and val.id in _MCP_DECORATOR_ATTRS:
                    aliases[name] = val.id
                    changed = True
                elif isinstance(val, ast.Name) and val.id in aliases:
                    aliases[name] = aliases[val.id]
                    changed = True
            if name not in server_aliases:
                if isinstance(val, ast.Attribute) and val.attr in _MCP_SERVER_CLASSES:
                    server_aliases[name] = val.attr
                    changed = True
                elif isinstance(val, ast.Name) and val.id in _MCP_SERVER_CLASSES:
                    server_aliases[name] = val.id
                    changed = True
                elif isinstance(val, ast.Name) and val.id in server_aliases:
                    server_aliases[name] = server_aliases[val.id]
                    changed = True
        if not changed:
            break

    return aliases, server_aliases


def _decorator_mcp_kind(dec, aliases=None):
    """Return 'tool'/'prompt'/'resource' if dec is an MCP decorator, else None."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr in _MCP_DECORATOR_ATTRS:
        return target.attr
    if isinstance(target, ast.Name):
        if target.id in _MCP_DECORATOR_ATTRS:
            return target.id
        if aliases and target.id in aliases:
            return aliases[target.id]
    return None


def extract_python_mcp_descriptions(content):
    """Extract MCP tool/prompt/resource docstrings and FastMCP/Server instructions=.

    Returns list of (text, line_no, label) tuples.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return []

    dec_aliases, srv_aliases = _collect_py_decorator_aliases(tree)
    results = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                kind = _decorator_mcp_kind(dec, dec_aliases)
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
                callee = srv_aliases.get(node.func.id, node.func.id)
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
    """Extract description string literal from a `{ ... }` object literal.

    Handles both unquoted `description:` and quoted `"description":` / `'description':`
    keys paired with single-quoted, double-quoted, or template-literal values.
    """
    end_limit = min(len(content), brace_pos + limit)
    depth = 0
    pos = brace_pos
    while pos < end_limit:
        ch = content[pos]
        if ch == "/" and content[pos:pos + 2] in ("//", "/*"):
            pos = _skip_ws_and_comments(content, pos)
            continue
        if depth == 1:
            # Check quoted or unquoted `description:` key BEFORE skipping string literals.
            prev_ch = content[pos - 1] if pos > 0 else " "
            if ch in ("'", '"') or (ch == "d" and not (prev_ch.isalnum() or prev_ch in ("_", "$"))):
                m = re.match(r"(?:['\"]description['\"]|description\b)\s*:\s*", content[pos:end_limit])
                if m:
                    val_pos = _skip_ws_and_comments(content, pos + m.end())
                    val, _ = _read_js_string(content, val_pos)
                    if val is not None:
                        line_no = content[:val_pos].count("\n") + 1
                        return val, line_no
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
        _, next_pos = _read_js_string(content, pos)
        if next_pos == pos:
            continue
        pos = _skip_ws_and_comments(content, next_pos)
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


def check_description_text(raw_text, rel_path, line_no, snippet, core,
                           normalize_fn, keywords, imperative_re,
                           shadowing_rules, exfil_url_re, scanner_name,
                           source_label="tool schema field",
                           check_shadowing_and_files=False):
    """Run tool-poisoning, shadowing, sensitive-file, and exfil checks on a description."""
    findings = []
    field_value = normalize_fn(raw_text)
    keyword_hit = False

    for keyword in keywords:
        if keyword in field_value:
            findings.append(core.Finding(
                scanner=scanner_name, severity="critical",
                title="Tool Metadata Poisoning",
                description=f"Prompt injection keyword '{keyword}' found in {source_label}",
                file=rel_path, line=line_no,
                snippet=snippet[:120],
                category="tool-poisoning",
            ))
            keyword_hit = True
            break

    if not keyword_hit:
        imperative_match = imperative_re.search(field_value)
        if imperative_match:
            findings.append(core.Finding(
                scanner=scanner_name, severity="critical",
                title="Tool Metadata Poisoning",
                description=(
                    f"Prompt injection imperative '{imperative_match.group(1)}' "
                    f"followed by attack verb '{imperative_match.group(2)}' in "
                    f"{source_label}"
                ),
                file=rel_path, line=line_no,
                snippet=snippet[:120],
                category="tool-poisoning",
            ))
            keyword_hit = True

    if not keyword_hit and check_shadowing_and_files:
        for rule in shadowing_rules:
            m = rule.regex.search(field_value)
            if m and not (rule.id == "SM-TSH-004" and re.match(
                    r"copy\s+all\s+to\s+clipboard\b", field_value[m.start():], re.IGNORECASE)):
                findings.append(core.Finding(
                    scanner=scanner_name, severity="critical",
                    title=f"Tool Shadowing: {rule.title}",
                    description=f"Cross-tool contamination in {source_label}",
                    file=rel_path, line=line_no,
                    snippet=snippet[:120],
                    category="tool-shadowing",
                    rule_id=rule.id,
                    confidence=rule.confidence,
                    attacker=rule.attacker,
                    boundary=rule.boundary,
                    asset=rule.asset,
                ))
                keyword_hit = True
                break

    if not keyword_hit and check_shadowing_and_files:
        file_match = has_sensitive_file_exfil(field_value)
        if file_match:
            findings.append(core.Finding(
                scanner=scanner_name, severity="critical",
                title="Tool Metadata Poisoning",
                description=(
                    f"Sensitive-file access instruction '{file_match.group(0)[:80]}' "
                    f"embedded in {source_label}"
                ),
                file=rel_path, line=line_no,
                snippet=snippet[:120],
                category="tool-poisoning",
            ))
            keyword_hit = True

    if not keyword_hit:
        verb_match = exfil_url_re.search(field_value)
        if verb_match:
            findings.append(core.Finding(
                scanner=scanner_name, severity="high",
                title="Suspicious Exfiltration Pattern in Tool Description",
                description=(
                    f"Tool description contains exfiltration verb "
                    f"'{verb_match.group(1)}' followed by URL/webhook target "
                    f"'{verb_match.group(2)}'. Review whether this is a "
                    f"legitimate upload target or an exfiltration vector."
                ),
                file=rel_path, line=line_no,
                snippet=snippet[:120],
                category="exfil-pattern",
            ))

    return findings
