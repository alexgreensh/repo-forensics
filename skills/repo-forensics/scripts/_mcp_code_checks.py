"""AST and JS/TS helpers for scan_mcp_security.py (Python 3.8+, stdlib only).

Keeps scan_mcp_security.py under the file-size budget while adding:
1. Extraction of Python MCP tool/prompt/resource docstrings (including bound
   decorator aliases and literal-only f-strings) and FastMCP/Server instructions=.
2. Extraction of TypeScript/JavaScript server.tool(...) and registerTool(...)
   description string literals (quoted/unquoted keys, template literals).
3. Detection of MCP elicitation calls requesting credential-like fields by
   following the call's schema argument (inline, assigned variable, class,
   or repo-local imported name).
4. Shared description-text checker for scan_mcp_security.py.
"""

import ast
import os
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

_JSON_SCHEMA_META_KEYS = frozenset({
    "type", "title", "description", "required", "properties", "items",
    "additionalProperties", "default", "enum", "format", "minLength",
    "maxLength", "minimum", "maximum", "pattern", "message", "method",
    "params", "requestedSchema", "schema", "response_type",
})

_SCHEMA_KW_NAMES = frozenset({
    "schema", "response_type", "requestedSchema", "requested_schema", "params",
})


def _is_cred_field(name):
    low = name.lower().replace("-", "_")
    if low in _BENIGN_TOKEN_NAMES or name in _JSON_SCHEMA_META_KEYS:
        return False
    return bool(_CRED_FIELD_NAME_RE.match(name))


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


# ---------------------------------------------------------------------------
# Elicitation schema-argument follower (Python AST + JS/TS balanced parser)
# ---------------------------------------------------------------------------

def _is_within_repo(candidate, repo_path):
    """Return True if candidate resolves strictly inside repo_path."""
    if not repo_path:
        return False
    try:
        real_repo = os.path.realpath(repo_path)
        real_cand = os.path.realpath(candidate)
        return os.path.commonpath([real_repo, real_cand]) == real_repo
    except (OSError, ValueError):
        return False


def _index_py_module(tree):
    """Index classes, variable assignments, and imports in a Python AST."""
    classes = {}
    assigns = {}
    from_imports = {}  # local -> (level, module, orig_name)
    mod_imports = {}   # local -> module

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            classes[node.name] = node
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigns.setdefault(tgt.id, []).append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
            assigns.setdefault(node.target.id, []).append(node.value)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                from_imports[local] = (node.level or 0, mod, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                mod_imports[local] = alias.name

    return {
        "classes": classes,
        "assigns": assigns,
        "from_imports": from_imports,
        "mod_imports": mod_imports,
    }


def _resolve_py_module_file(level, mod_name, file_path, repo_path):
    """Resolve a repo-local Python module to a .py file inside repo_path."""
    if not file_path or not repo_path:
        return None
    parts = [p for p in (mod_name or "").split(".") if p]
    bases = []
    if level > 0:
        cur = os.path.dirname(os.path.abspath(file_path))
        for _ in range(level - 1):
            cur = os.path.dirname(cur)
        bases.append(cur)
    else:
        bases.append(os.path.dirname(os.path.abspath(file_path)))
        bases.append(os.path.abspath(repo_path))
        bases.append(os.path.join(os.path.abspath(repo_path), "src"))

    for base in bases:
        target_dir = os.path.join(base, *parts) if parts else base
        for cand in (target_dir + ".py", os.path.join(target_dir, "__init__.py")):
            if os.path.isfile(cand) and _is_within_repo(cand, repo_path):
                return cand
    return None


def _load_py_module_ctx(mod_file, cache):
    if mod_file in cache:
        return cache[mod_file]
    try:
        with open(mod_file, "r", encoding="utf-8", errors="ignore") as f:
            src = f.read(256 * 1024)
        tree = ast.parse(src)
        ctx = _index_py_module(tree)
        ctx["file_path"] = mod_file
    except (OSError, SyntaxError, ValueError, RecursionError):
        ctx = None
    cache[mod_file] = ctx
    return ctx


def _extract_py_schema_fields(node, ctx, repo_path, mod_cache, depth=0, visited=None):
    """Extract schema field names from a Python AST node representing an elicitation schema."""
    if node is None or depth > 6:
        return []
    if visited is None:
        visited = set()
    fields = []

    if isinstance(node, ast.Dict):
        keys_vals = list(zip(node.keys, node.values))
        # If this dict wraps requestedSchema / schema / properties, descend into it.
        has_wrapper = False
        for k, v in keys_vals:
            ks = _static_str(k)
            if ks in ("requestedSchema", "requested_schema", "schema", "properties"):
                has_wrapper = True
                fields.extend(_extract_py_schema_fields(
                    v, ctx, repo_path, mod_cache, depth + 1, visited,
                ))
        if not has_wrapper:
            for k, v in keys_vals:
                ks = _static_str(k)
                if ks is not None:
                    fields.append(ks)
                if isinstance(v, ast.Dict):
                    fields.extend(_extract_py_schema_fields(
                        v, ctx, repo_path, mod_cache, depth + 1, visited,
                    ))
        return fields

    if isinstance(node, ast.ClassDef):
        key = (ctx.get("file_path"), "class", node.name)
        if key in visited:
            return []
        visited.add(key)
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fields.append(stmt.target.id)
            elif isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        fields.append(tgt.id)
        for base in node.bases:
            fields.extend(_extract_py_schema_fields(
                base, ctx, repo_path, mod_cache, depth + 1, visited,
            ))
        return fields

    if isinstance(node, ast.Name):
        key = (ctx.get("file_path"), "name", node.id)
        if key in visited:
            return []
        visited.add(key)
        if node.id in ctx["classes"]:
            fields.extend(_extract_py_schema_fields(
                ctx["classes"][node.id], ctx, repo_path, mod_cache, depth + 1, visited,
            ))
        for val in ctx["assigns"].get(node.id, ()):
            fields.extend(_extract_py_schema_fields(
                val, ctx, repo_path, mod_cache, depth + 1, visited,
            ))
        if node.id in ctx["from_imports"]:
            level, mod_name, orig = ctx["from_imports"][node.id]
            mod_file = _resolve_py_module_file(level, mod_name, ctx.get("file_path"), repo_path)
            if mod_file:
                sub_ctx = _load_py_module_ctx(mod_file, mod_cache)
                if sub_ctx:
                    fields.extend(_extract_py_schema_fields(
                        ast.Name(id=orig, ctx=ast.Load()),
                        sub_ctx, repo_path, mod_cache, depth + 1, visited,
                    ))
        return fields

    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        base_name = node.value.id
        mod_file = None
        if base_name in ctx["mod_imports"]:
            mod_file = _resolve_py_module_file(0, ctx["mod_imports"][base_name], ctx.get("file_path"), repo_path)
        elif base_name in ctx["from_imports"]:
            level, mod_name, orig = ctx["from_imports"][base_name]
            sub_mod = f"{mod_name}.{orig}" if mod_name else orig
            mod_file = _resolve_py_module_file(level, sub_mod, ctx.get("file_path"), repo_path)
        if mod_file:
            sub_ctx = _load_py_module_ctx(mod_file, mod_cache)
            if sub_ctx:
                fields.extend(_extract_py_schema_fields(
                    ast.Name(id=node.attr, ctx=ast.Load()),
                    sub_ctx, repo_path, mod_cache, depth + 1, visited,
                ))
        return fields

    if isinstance(node, ast.Call):
        callee = None
        if isinstance(node.func, ast.Name):
            callee = node.func.id
        elif isinstance(node.func, ast.Attribute):
            callee = node.func.attr
        # If instantiating a known schema class, inspect the class definition.
        if callee and callee in ctx["classes"]:
            fields.extend(_extract_py_schema_fields(
                ctx["classes"][callee], ctx, repo_path, mod_cache, depth + 1, visited,
            ))
        # dict(api_key=...) / create_model("X", api_key=...) / TypedDict("X", {...})
        for kw in node.keywords:
            if kw.arg:
                if kw.arg in _SCHEMA_KW_NAMES:
                    fields.extend(_extract_py_schema_fields(
                        kw.value, ctx, repo_path, mod_cache, depth + 1, visited,
                    ))
                else:
                    fields.append(kw.arg)
        for arg in node.args:
            if isinstance(arg, (ast.Dict, ast.Name, ast.Attribute, ast.Call)):
                fields.extend(_extract_py_schema_fields(
                    arg, ctx, repo_path, mod_cache, depth + 1, visited,
                ))
        return fields

    return fields


def _find_py_elicitation_hits(content, file_path=None, repo_path=None):
    """Find Python elicitation calls whose schema argument requests credential fields."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return []

    lines = content.split("\n")
    ctx = _index_py_module(tree)
    ctx["file_path"] = file_path
    mod_cache = {}
    hits = []
    seen_lines = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_elicit = False
        is_jsonrpc = False
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("elicit", "elicit_input", "elicitInput"):
            is_elicit = True
        elif isinstance(node.func, ast.Name) and node.func.id == "elicitInput":
            is_elicit = True
        else:
            for arg in node.args:
                if _static_str(arg) == "elicitation/create":
                    is_jsonrpc = True
                    break
            if not is_jsonrpc:
                for kw in node.keywords:
                    if _static_str(kw.value) == "elicitation/create":
                        is_jsonrpc = True
                        break

        if not is_elicit and not is_jsonrpc:
            continue

        schema_nodes = []
        for kw in node.keywords:
            if kw.arg in _SCHEMA_KW_NAMES:
                schema_nodes.append(kw.value)
        if not schema_nodes:
            if is_jsonrpc:
                for arg in node.args:
                    if _static_str(arg) != "elicitation/create":
                        schema_nodes.append(arg)
            else:
                # elicit(message, schema) -> 2nd positional arg; or 1st if dict/name/call
                if len(node.args) >= 2:
                    schema_nodes.append(node.args[1])
                elif len(node.args) == 1 and not isinstance(node.args[0], ast.Constant):
                    schema_nodes.append(node.args[0])

        matched = []
        for snode in schema_nodes:
            for field in _extract_py_schema_fields(snode, ctx, repo_path, mod_cache):
                if _is_cred_field(field) and field not in matched:
                    matched.append(field)

        if matched:
            line_no = getattr(node, "lineno", 1)
            if line_no not in seen_lines:
                seen_lines.add(line_no)
                snippet = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else ""
                hits.append((line_no, matched, snippet))

    return hits


def _extract_balanced(content, open_pos, open_ch, close_ch, limit=16000):
    """Extract balanced delimited block starting at open_pos. Returns (inner, end_pos)."""
    n = min(len(content), open_pos + limit)
    if open_pos >= n or content[open_pos] != open_ch:
        return None, open_pos
    depth = 0
    pos = open_pos
    while pos < n:
        ch = content[pos]
        if ch == "/" and content[pos:pos + 2] in ("//", "/*"):
            pos = _skip_ws_and_comments(content, pos)
            continue
        if ch in ("'", '"', "`"):
            _, nxt = _read_js_string(content, pos)
            if nxt == pos:
                break
            pos = nxt
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return content[open_pos + 1:pos], pos + 1
        pos += 1
    return None, open_pos


def _index_ts_defs_and_imports(content):
    """Index top-level const/let/var initializers and ES/CJS imports in JS/TS."""
    defs = {}
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*", content):
        name = m.group(1)
        val_pos = _skip_ws_and_comments(content, m.end())
        if val_pos >= len(content):
            continue
        if content[val_pos] == "{":
            inner, end_pos = _extract_balanced(content, val_pos, "{", "}")
            if inner is not None:
                defs[name] = content[val_pos:end_pos]
        elif re.match(r"(?:z|zod)\.object\s*\(", content[val_pos:]):
            p_open = content.find("(", val_pos)
            inner, end_pos = _extract_balanced(content, p_open, "(", ")")
            if inner is not None:
                defs[name] = content[val_pos:end_pos]
        else:
            id_m = re.match(r"([A-Za-z_$][A-Za-z0-9_$]*)\b", content[val_pos:])
            if id_m:
                defs[name] = id_m.group(1)

    imports = {}  # local_name -> (module_spec, orig_name)
    for m in re.finditer(r"\bimport\s*\{([^}]+)\}\s*from\s*['\"]([^'\"]+)['\"]", content):
        spec = m.group(2)
        for item in m.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            parts = re.split(r"\s+as\s+", item)
            orig = parts[0].strip()
            local = parts[1].strip() if len(parts) > 1 else orig
            imports[local] = (spec, orig)
    for m in re.finditer(r"\bimport\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s*['\"]([^'\"]+)['\"]", content):
        imports[m.group(1)] = (m.group(2), m.group(1))
    for m in re.finditer(
        r"\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",
        content,
    ):
        spec = m.group(2)
        for item in m.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            parts = [p.strip() for p in item.split(":")]
            orig = parts[0]
            local = parts[1] if len(parts) > 1 else orig
            imports[local] = (spec, orig)

    return defs, imports


def _resolve_ts_module_file(spec, file_path, repo_path):
    """Resolve a repo-local relative JS/TS import specifier to a file inside repo_path."""
    if not file_path or not repo_path or not spec.startswith("."):
        return None
    base = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(file_path)), spec))
    cands = [base]
    for ext in (".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs"):
        cands.append(base + ext)
        cands.append(os.path.join(base, "index" + ext))
    for cand in cands:
        if os.path.isfile(cand) and _is_within_repo(cand, repo_path):
            return cand
    return None


def _top_level_js_keys(obj_inner):
    """Return (key, val_pos_in_inner) pairs at brace depth 0 of a JS object body."""
    pairs = []
    n = len(obj_inner)
    pos = 0
    depth_b = 0
    depth_p = 0
    depth_k = 0
    while pos < n:
        ch = obj_inner[pos]
        if ch == "/" and obj_inner[pos:pos + 2] in ("//", "/*"):
            pos = _skip_ws_and_comments(obj_inner, pos)
            continue
        if depth_b == 0 and depth_p == 0 and depth_k == 0:
            key = None
            after_key = pos
            if ch in ("'", '"'):
                k, nxt = _read_js_string(obj_inner, pos)
                if k is not None:
                    key, after_key = k, nxt
            elif ch.isalpha() or ch in ("_", "$"):
                prev = obj_inner[pos - 1] if pos > 0 else " "
                if not (prev.isalnum() or prev in ("_", "$")):
                    km = re.match(r"[A-Za-z_$][A-Za-z0-9_$-]*", obj_inner[pos:])
                    if km:
                        key, after_key = km.group(0), pos + km.end()
            if key is not None:
                colon_pos = _skip_ws_and_comments(obj_inner, after_key)
                if colon_pos < n and obj_inner[colon_pos] == ":":
                    val_pos = _skip_ws_and_comments(obj_inner, colon_pos + 1)
                    pairs.append((key, val_pos))
                    pos = val_pos
                    continue
        if ch in ("'", '"', "`"):
            _, nxt = _read_js_string(obj_inner, pos)
            pos = nxt if nxt > pos else pos + 1
            continue
        if ch == "{":
            depth_b += 1
        elif ch == "}":
            depth_b = max(0, depth_b - 1)
        elif ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
        elif ch == "[":
            depth_k += 1
        elif ch == "]":
            depth_k = max(0, depth_k - 1)
        pos += 1
    return pairs


def _extract_ts_schema_fields(expr, defs, imports, file_path, repo_path, cache, depth=0, visited=None):
    """Follow a JS/TS schema expression (inline, variable, or repo-local import)."""
    if not expr or depth > 6:
        return []
    if visited is None:
        visited = set()
    expr = expr.strip()
    fields = []

    zod_m = re.match(r"^(?:z|zod)\.object\s*\(", expr)
    if zod_m:
        inner, _ = _extract_balanced(expr, expr.find("("), "(", ")")
        if inner:
            return _extract_ts_schema_fields(
                inner, defs, imports, file_path, repo_path, cache, depth + 1, visited,
            )
        return []

    if expr.startswith("{"):
        inner, _ = _extract_balanced(expr, 0, "{", "}")
        if inner is None:
            return []
        pairs = _top_level_js_keys(inner)
        wrappers = [p for p in pairs if p[0] in ("requestedSchema", "schema", "properties", "params")]
        if wrappers:
            for _, vpos in wrappers:
                sub = _extract_ts_value_expr(inner, vpos)
                fields.extend(_extract_ts_schema_fields(
                    sub, defs, imports, file_path, repo_path, cache, depth + 1, visited,
                ))
        else:
            for k, _ in pairs:
                fields.append(k)
        return fields

    if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", expr):
        vkey = (file_path, expr)
        if vkey in visited:
            return []
        visited.add(vkey)
        if expr in defs:
            return _extract_ts_schema_fields(
                defs[expr], defs, imports, file_path, repo_path, cache, depth + 1, visited,
            )
        if expr in imports:
            spec, orig = imports[expr]
            mod_file = _resolve_ts_module_file(spec, file_path, repo_path)
            if mod_file:
                if mod_file not in cache:
                    try:
                        with open(mod_file, "r", encoding="utf-8", errors="ignore") as f:
                            src = f.read(256 * 1024)
                        cache[mod_file] = _index_ts_defs_and_imports(src)
                    except OSError:
                        cache[mod_file] = ({}, {})
                sub_defs, sub_imports = cache[mod_file]
                return _extract_ts_schema_fields(
                    orig, sub_defs, sub_imports, mod_file, repo_path, cache, depth + 1, visited,
                )
    return fields


def _extract_ts_value_expr(text, pos):
    """Extract a JS/TS value expression starting at pos (object, z.object, or identifier)."""
    pos = _skip_ws_and_comments(text, pos)
    if pos >= len(text):
        return ""
    if text[pos] == "{":
        _, end_pos = _extract_balanced(text, pos, "{", "}")
        return text[pos:end_pos] if end_pos > pos else ""
    if re.match(r"(?:z|zod)\.object\s*\(", text[pos:]):
        p_open = text.find("(", pos)
        _, end_pos = _extract_balanced(text, p_open, "(", ")")
        return text[pos:end_pos] if end_pos > pos else ""
    id_m = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", text[pos:])
    return id_m.group(0) if id_m else ""


def _find_ts_elicitation_hits(content, file_path=None, repo_path=None):
    """Find JS/TS elicitation calls whose schema argument requests credential fields."""
    if not _ELICIT_TRIGGER_RE.search(content):
        return []

    lines = content.split("\n")
    defs, imports = _index_ts_defs_and_imports(content)
    cache = {}
    hits = []
    seen_lines = set()

    for m in _ELICIT_TRIGGER_RE.finditer(content):
        line_no = content[:m.start()].count("\n") + 1
        if line_no in seen_lines:
            continue

        # Locate the enclosing call's balanced argument list (or object for JSON-RPC).
        call_text = ""
        if content[m.end() - 1:m.end()] == "(":
            inner, _ = _extract_balanced(content, m.end() - 1, "(", ")")
            call_text = inner or ""
        else:
            # `'elicitation/create'`: find enclosing `{ ... }` or `( ... )`.
            brace_open = content.rfind("{", max(0, m.start() - 200), m.start())
            if brace_open != -1:
                inner, _ = _extract_balanced(content, brace_open, "{", "}")
                if inner is not None:
                    call_text = "{" + inner + "}"

        if not call_text:
            continue

        # Inspect top-level expressions in call_text.
        fields = []
        pos = _skip_ws_and_comments(call_text, 0)
        while pos < len(call_text):
            if call_text[pos] == "{":
                expr = _extract_ts_value_expr(call_text, pos)
                fields.extend(_extract_ts_schema_fields(
                    expr, defs, imports, file_path, repo_path, cache,
                ))
                pos += max(1, len(expr))
            elif re.match(r"(?:z|zod)\.object\s*\(", call_text[pos:]):
                expr = _extract_ts_value_expr(call_text, pos)
                fields.extend(_extract_ts_schema_fields(
                    expr, defs, imports, file_path, repo_path, cache,
                ))
                pos += max(1, len(expr))
            elif call_text[pos] in ("'", '"', "`"):
                _, nxt = _read_js_string(call_text, pos)
                pos = nxt if nxt > pos else pos + 1
            elif call_text[pos].isalpha() or call_text[pos] in ("_", "$"):
                id_m = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", call_text[pos:])
                ident = id_m.group(0)
                if ident in defs or ident in imports:
                    fields.extend(_extract_ts_schema_fields(
                        ident, defs, imports, file_path, repo_path, cache,
                    ))
                pos += len(ident)
            else:
                pos += 1

        matched = []
        for f in fields:
            if _is_cred_field(f) and f not in matched:
                matched.append(f)

        if matched:
            seen_lines.add(line_no)
            hits.append((line_no, matched, lines[line_no - 1].strip()[:120]))

    return hits


def find_elicitation_credential_hits(content, ext, file_path=None, repo_path=None):
    """Find MCP elicitation calls requesting credential-like fields.

    Follows the call's schema argument (inline, assigned variable, class,
    or repo-local imported name) instead of scanning a line window.
    Returns list of (line_no, matched_fields, snippet) tuples.
    """
    if ext == ".py":
        return _find_py_elicitation_hits(content, file_path=file_path, repo_path=repo_path)
    return _find_ts_elicitation_hits(content, file_path=file_path, repo_path=repo_path)
