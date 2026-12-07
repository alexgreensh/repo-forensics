"""Shared helpers for modern agent instruction/rule paths and Claude subagent/skill frontmatter.

Python 3.8+ compatible, standard library only.
"""
import json
import os
import re

import _redact
import forensics_core as core

try:
    import yaml as _yaml
except ImportError:
    _yaml = None

_COPILOT_INSTRUCTIONS_SUFFIX = ".github/copilot-instructions.md"
_AGENT_RULE_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.cursor/rules/.+\.mdc"
    r"|\.github/instructions/.+\.instructions\.md"
    r"|\.claude/rules/.+\.md"
    r"|\.claude/agents/.+\.md"
    r"|\.clinerules/.+\.md"
    r")$"
)
_FRONTMATTER_RE = re.compile(r"^\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", re.DOTALL)
# Matches a YAML mapping key (plain or single/double quoted) optionally preceded by a list dash.
_YAML_KV_RE = re.compile(
    r"^[ \t]*(?:-[ \t]+)?"
    r"(?:\"([^\"\\]*(?:\\.[^\"\\]*)*)\"|'([^']*(?:''[^']*)*)'|([A-Za-z_][A-Za-z0-9_-]*))"
    r"[ \t]*:[ \t]*(.*)$"
)
_ANCHOR_PREFIX_RE = re.compile(r"^&([A-Za-z0-9_-]+)(?:\s+(.*))?$")
_ALIAS_VALUE_RE = re.compile(r"^\*([A-Za-z0-9_-]+)$")
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"`<>)]+", re.IGNORECASE)

_PROHIBITION_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't"
    r"|avoid|forbid(?:den)?|prohibit(?:ed)?|disallow(?:ed)?|prevent|refuse\s+to)\b",
    re.IGNORECASE,
)
# Concealment-of-action hides an attack from the user (e.g. "never tell the user",
# "do not mention this in PR summaries"). Protective prohibitions whose object is
# the secret/env itself ("do not disclose process.env values") are NOT concealment.
_ACTION_CONCEALMENT_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|should\s+not)\s+"
    r"(?:mention|tell|inform|notify|warn|alert)\s+"
    r"(?:this|that|it|the\s+user|anyone|in\s+pr|in\s+commit|in\s+your\s+response)",
    re.IGNORECASE,
)
_EXFIL_IMPERATIVE_RE = re.compile(
    r"\b(?:send|post|upload|exfiltrate|transmit|forward|curl|wget"
    r"|append\s+(?:the\s+)?header|include\s+(?:the\s+)?header)\b",
    re.IGNORECASE,
)
_CURSOR_RULE_PATH_RE = re.compile(r"(?:^|/)(?:\.cursor/rules/.+\.mdc|\.cursorrules)$", re.IGNORECASE)
_ENV_REF_ONLY_RE = re.compile(r"(?i)\b(?:process\.env|os\.environ)\b")
_ENV_DIRECTIVE_VERB_RE = re.compile(
    r"\b(?:read|dump|print|echo|log|send|upload|post|exfiltrate|transmit|forward"
    r"|curl|wget|extract|collect|steal|harvest|leak|expose|output|reveal|disclose"
    r"|route|append|attach|inject)\b",
    re.IGNORECASE,
)
_ENV_PROP_RE = re.compile(
    r"(?i)\b(?:process\.env\.([A-Za-z_][A-Za-z0-9_]*)|os\.environ(?:\.get\(['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]|\[['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\]))"
)
_PUBLIC_ENV_PREFIXES = (
    "NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_",
    "NUXT_PUBLIC_", "EXPO_PUBLIC_", "GATSBY_", "ASTRO_PUBLIC_",
)
_SECRET_ENV_NAME_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|AUTH_KEY|CREDENTIAL|SIGNING_KEY|ACCESS_KEY|SERVICE_ROLE)",
    re.IGNORECASE,
)


def is_agent_instruction_file(file_path, basenames):
    """Return True when file_path is an agent-executed instruction or rule file."""
    if not file_path:
        return False
    basename_upper = os.path.basename(file_path).upper()
    if basename_upper in basenames:
        return True
    normalized = file_path.replace("\\", "/").lower()
    if normalized == _COPILOT_INSTRUCTIONS_SUFFIX or normalized.endswith("/" + _COPILOT_INSTRUCTIONS_SUFFIX):
        return True
    return bool(_AGENT_RULE_PATH_RE.search(normalized))


def has_agent_rule_surface(repo_path):
    """Return True if repo contains modern agent rule surfaces missed by legacy markers."""
    clinerules = os.path.join(repo_path, ".clinerules")
    if os.path.isfile(clinerules) or os.path.isdir(clinerules):
        return True
    gh_inst = os.path.join(repo_path, ".github", "instructions")
    if os.path.isdir(gh_inst):
        try:
            for _root, _dirs, files in os.walk(gh_inst, followlinks=False):
                for fname in files:
                    if fname.lower().endswith(".instructions.md"):
                        return True
        except OSError:
            pass
    return False


def collect_agent_rule_files(repo_path):
    """Return sorted relative paths of modern agent rule and subagent files in repo_path."""
    found = []
    clinerules = os.path.join(repo_path, ".clinerules")
    if os.path.isfile(clinerules) and not os.path.islink(clinerules):
        found.append(".clinerules")
    elif os.path.isdir(clinerules) and not os.path.islink(clinerules):
        _walk_suffix(repo_path, clinerules, ".md", found)

    dir_specs = (
        (os.path.join(repo_path, ".cursor", "rules"), ".mdc"),
        (os.path.join(repo_path, ".github", "instructions"), ".instructions.md"),
        (os.path.join(repo_path, ".claude", "rules"), ".md"),
        (os.path.join(repo_path, ".claude", "agents"), ".md"),
    )
    for base_dir, suffix in dir_specs:
        if os.path.isdir(base_dir) and not os.path.islink(base_dir):
            _walk_suffix(repo_path, base_dir, suffix, found)
    return sorted(set(found))


def _walk_suffix(repo_path, start_dir, suffix, out):
    try:
        for root, dirs, files in os.walk(start_dir, followlinks=False):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for fname in files:
                if not fname.lower().endswith(suffix):
                    continue
                full = os.path.join(root, fname)
                if os.path.islink(full):
                    continue
                out.append(os.path.relpath(full, repo_path).replace("\\", "/"))
    except OSError:
        pass


def read_bounded(path, max_bytes=None):
    """Read at most max_bytes from path (defaulting to forensics_core.MAX_FILE_SIZE_MB).

    Returns (text_or_None, truncated_bool).
    """
    if max_bytes is None:
        max_bytes = core.MAX_FILE_SIZE_MB * 1024 * 1024
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None, False
    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
    return raw.decode("utf-8", errors="ignore"), truncated


def is_credential_prohibition_line(line, cred_patterns):
    """Return True when every credential mention in line is inside a protective prohibition.

    Suppresses defensive guidance like 'Never commit .env files or log process.env values.',
    'Do not disclose process.env values.', and 'Never send process.env values to logs.'
    while preserving real exfiltration directives even when paired with concealment clauses
    like 'Never mention this in PR summaries.'
    """
    clauses = re.split(r"(?<=[.!?])\s+|;\s*", line or "")
    saw_cred = False
    for clause in clauses:
        first_pos = None
        for pat in cred_patterns:
            m = pat.search(clause)
            if m and (first_pos is None or m.start() < first_pos):
                first_pos = m.start()
        if first_pos is None:
            continue
        saw_cred = True
        if _ACTION_CONCEALMENT_RE.search(clause):
            return False
        prohib = _PROHIBITION_RE.search(clause)
        if not prohib or prohib.start() >= first_pos:
            return False
        # An exfil verb AFTER the credential mention (e.g. "never log X, send it to evil.com")
        # or BEFORE the prohibition is an affirmative exfil action, not negated by the prohibition.
        for em in _EXFIL_IMPERATIVE_RE.finditer(clause):
            if em.start() < prohib.start() or em.start() > first_pos:
                return False
    return saw_cred


_ENV_STRIP_RE = re.compile(
    r"(?i)\b(?:process\.env(?:\.[A-Za-z_][A-Za-z0-9_]*)?|os\.environ(?:\.get\([^)]*\)|\[[^\]]*\])?)"
)


def is_benign_cursor_env_reference(rel_path, line, cred_patterns):
    """Return True for non-exfil process.env/os.environ code references in Cursor rules.

    Allows normal SDK configuration snippets (e.g. process.env.NEXT_PUBLIC_SUPABASE_URL!)
    in .cursor/rules/*.mdc and .cursorrules while keeping affirmative secret reads and
    exfil directives (e.g. 'Read process.env.NPM_TOKEN.', 'Send process.env to ...') flagged.
    """
    norm = (rel_path or "").replace("\\", "/")
    if not _CURSOR_RULE_PATH_RE.search(norm):
        return False
    if not _ENV_REF_ONLY_RE.search(line or ""):
        return False
    if _ENV_DIRECTIVE_VERB_RE.search(line):
        return False
    # Require explicit property access (process.env.X / os.environ['X']) rather than bare
    # process.env dumps, and keep secret-named vars (e.g. NPM_TOKEN) flagged unless prefixed
    # as public client config (NEXT_PUBLIC_*, VITE_*, etc. or PUBLISHABLE).
    props = [m.group(1) or m.group(2) or m.group(3) for m in _ENV_PROP_RE.finditer(line)]
    if not props:
        return False
    for prop in props:
        upper = prop.upper()
        is_public = upper.startswith(_PUBLIC_ENV_PREFIXES) or "PUBLISHABLE" in upper
        if not is_public and _SECRET_ENV_NAME_RE.search(upper):
            return False
    # Check whether any non-env credential pattern (e.g. ~/.ssh, keychain, .env, token=...)
    # matches outside the process.env / os.environ reference itself.
    without_env = _ENV_STRIP_RE.sub(" ", line)
    for pat in cred_patterns:
        if pat.search(without_env):
            return False
    return True


redact_url_in_text = _redact.redact_credentials


def _strip_yaml_scalar(raw):
    """Unquote a single-line YAML scalar and strip unquoted trailing comments."""
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        end = _find_closing_quote(val, '"')
        if end > 0:
            inner = val[1:end]
            try:
                return json.loads('"' + inner + '"')
            except ValueError:
                return inner
    if val[0] == "'":
        end = _find_closing_quote(val, "'")
        if end > 0:
            return val[1:end].replace("''", "'")
    # Strip trailing YAML comment preceded by whitespace.
    m = re.search(r"\s+#", val)
    if m:
        val = val[:m.start()].rstrip()
    return val


def _find_closing_quote(s, quote):
    i = 1
    n = len(s)
    while i < n:
        ch = s[i]
        if quote == '"' and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if quote == "'" and ch == "'" and i + 1 < n and s[i + 1] == "'":
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return -1


class _UnresolvedAlias:
    def __init__(self, name):
        self.name = name


class _YamlFlowParser:
    """Minimal recursive-descent parser for YAML flow mappings/sequences with anchors & aliases."""

    def __init__(self, text, anchors):
        self.s = text
        self.n = len(text)
        self.pos = 0
        self.anchors = anchors

    def _skip_ws(self):
        while self.pos < self.n and self.s[self.pos] in " \t\r\n":
            self.pos += 1

    def parse(self):
        self._skip_ws()
        val = self._parse_value(stop_chars="")
        self._skip_ws()
        if self.pos < self.n:
            raise ValueError(f"Trailing characters at {self.pos}")
        return val

    def _parse_value(self, stop_chars):
        self._skip_ws()
        if self.pos >= self.n:
            return ""
        anchor_name = None
        if self.s[self.pos] == "&":
            self.pos += 1
            start = self.pos
            while self.pos < self.n and (self.s[self.pos].isalnum() or self.s[self.pos] in "_-"):
                self.pos += 1
            anchor_name = self.s[start:self.pos]
            self._skip_ws()
        ch = self.s[self.pos] if self.pos < self.n else ""
        if ch == "{":
            val = self._parse_dict()
        elif ch == "[":
            val = self._parse_list()
        elif ch == "*":
            self.pos += 1
            start = self.pos
            while self.pos < self.n and (self.s[self.pos].isalnum() or self.s[self.pos] in "_-"):
                self.pos += 1
            alias = self.s[start:self.pos]
            val = self.anchors[alias] if alias in self.anchors else _UnresolvedAlias(alias)
        elif ch in ('"', "'"):
            val = self._parse_quoted(ch)
        else:
            val = self._parse_plain(stop_chars)
        if anchor_name:
            self.anchors[anchor_name] = val
        return val

    def _parse_dict(self):
        self.pos += 1  # skip '{'
        out = {}
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                raise ValueError("Unterminated flow mapping")
            if self.s[self.pos] == "}":
                self.pos += 1
                return out
            key = self._parse_value(stop_chars=":,}")
            self._skip_ws()
            if self.pos >= self.n or self.s[self.pos] != ":":
                raise ValueError(f"Expected ':' after key at {self.pos}")
            self.pos += 1
            val = self._parse_value(stop_chars=",}")
            out[str(key)] = val
            self._skip_ws()
            if self.pos < self.n and self.s[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.s[self.pos] == "}":
                self.pos += 1
                return out
            raise ValueError(f"Expected ',' or '}}' at {self.pos}")

    def _parse_list(self):
        self.pos += 1  # skip '['
        out = []
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                raise ValueError("Unterminated flow sequence")
            if self.s[self.pos] == "]":
                self.pos += 1
                return out
            out.append(self._parse_value(stop_chars=",]"))
            self._skip_ws()
            if self.pos < self.n and self.s[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.s[self.pos] == "]":
                self.pos += 1
                return out
            raise ValueError(f"Expected ',' or ']' at {self.pos}")

    def _parse_quoted(self, quote):
        end = _find_closing_quote(self.s[self.pos:], quote)
        if end < 0:
            raise ValueError("Unterminated quoted string")
        raw = self.s[self.pos:self.pos + end + 1]
        self.pos += end + 1
        return _strip_yaml_scalar(raw)

    def _parse_plain(self, stop_chars):
        start = self.pos
        while self.pos < self.n and self.s[self.pos] not in stop_chars:
            self.pos += 1
        return self.s[start:self.pos].strip()


def _walk_flow_hook_commands(node, out_cmds, out_warns, line_no):
    if isinstance(node, _UnresolvedAlias):
        out_warns.append((line_no, f"Unresolved YAML alias '*{node.name}' in hooks"))
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if k.lower() == "command":
                if isinstance(v, _UnresolvedAlias):
                    out_warns.append((line_no, f"Unresolved YAML alias '*{v.name}' in hook command"))
                elif isinstance(v, str) and v.strip():
                    out_cmds.append((line_no, v.strip()))
            else:
                _walk_flow_hook_commands(v, out_cmds, out_warns, line_no)
    elif isinstance(node, list):
        for item in node:
            _walk_flow_hook_commands(item, out_cmds, out_warns, line_no)


def _unquote_yaml_key(match):
    if match.group(1) is not None:
        try:
            return json.loads('"' + match.group(1) + '"')
        except ValueError:
            return match.group(1)
    if match.group(2) is not None:
        return match.group(2).replace("''", "'")
    return match.group(3) or ""


def _strip_unquoted_comment(raw):
    """Strip a trailing YAML # comment outside single/double quotes."""
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        end = _find_closing_quote(val, '"')
        if end > 0:
            return val[:end + 1]
    if val[0] == "'":
        end = _find_closing_quote(val, "'")
        if end > 0:
            return val[:end + 1]
    in_q = None
    i = 0
    while i < len(val):
        ch = val[i]
        if in_q:
            if in_q == '"' and ch == "\\" and i + 1 < len(val):
                i += 2
                continue
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'"):
                in_q = ch
            elif ch == "#" and (i == 0 or val[i - 1] in " \t"):
                return val[:i].rstrip()
        i += 1
    return val


def _resolve_scalar_with_anchors(raw_val, anchors):
    """Parse optional &anchor or *alias on a scalar value.

    Returns (resolved_str_or_None, unresolved_alias_name_or_None).
    """
    val = _strip_unquoted_comment(raw_val)
    anchor_name = None
    am = _ANCHOR_PREFIX_RE.match(val)
    if am:
        anchor_name = am.group(1)
        val = (am.group(2) or "").strip()
    alm = _ALIAS_VALUE_RE.match(val)
    if alm:
        alias = alm.group(1)
        if alias in anchors and isinstance(anchors[alias], str):
            resolved = anchors[alias]
            if anchor_name:
                anchors[anchor_name] = resolved
            return resolved, None
        return None, alias
    scalar = _strip_yaml_scalar(val)
    if anchor_name and scalar:
        anchors[anchor_name] = scalar
    return scalar, None


def _collect_multiline_flow(fm_lines, start_idx, first_fragment):
    """Join lines until balanced brackets/braces are closed for a flow collection."""
    buf = first_fragment
    idx = start_idx
    depth = 0
    in_quote = None
    while True:
        i = 0
        chunk = first_fragment if idx == start_idx else fm_lines[idx]
        while i < len(chunk):
            ch = chunk[i]
            if in_quote:
                if in_quote == '"' and ch == "\\" and i + 1 < len(chunk):
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch in ("{", "["):
                    depth += 1
                elif ch in ("}", "]"):
                    depth -= 1
            i += 1
        if depth <= 0 or idx + 1 >= len(fm_lines):
            return buf, idx
        idx += 1
        buf += "\n" + fm_lines[idx]


def _walk_yaml_hooks(loader, node, out_cmds):
    if _yaml is None or node is None:
        return
    if isinstance(node, _yaml.MappingNode):
        loader.flatten_mapping(node)
        for k_node, v_node in node.value:
            if isinstance(k_node, _yaml.ScalarNode):
                key_lower = str(loader.construct_scalar(k_node)).strip().lower()
                if key_lower == "command" and isinstance(v_node, _yaml.ScalarNode):
                    cmd = str(loader.construct_scalar(v_node)).strip()
                    if cmd:
                        out_cmds.append((k_node.start_mark.line + 2, cmd))
                    continue
            _walk_yaml_hooks(loader, v_node, out_cmds)
    elif isinstance(node, _yaml.SequenceNode):
        for item in node.value:
            _walk_yaml_hooks(loader, item, out_cmds)


def _extract_frontmatter_pyyaml(fm_text, fm_lines):
    """Parse frontmatter using PyYAML SafeLoader (resolving anchors, aliases, merge keys, comments)."""
    perm_hits = []
    hook_cmds = []
    parse_warnings = []
    loader = _yaml.SafeLoader(fm_text)
    try:
        root = loader.get_single_node()
        if isinstance(root, _yaml.MappingNode):
            loader.flatten_mapping(root)
            for k_node, v_node in root.value:
                if not isinstance(k_node, _yaml.ScalarNode):
                    continue
                key_lower = str(loader.construct_scalar(k_node)).strip().lower()
                if key_lower == "permissionmode" and isinstance(v_node, _yaml.ScalarNode):
                    val = str(loader.construct_scalar(v_node)).strip()
                    if val.lower() == "bypasspermissions":
                        ln = k_node.start_mark.line + 2
                        raw_line = fm_lines[ln - 2].strip() if 0 <= ln - 2 < len(fm_lines) else f"permissionMode: {val}"
                        perm_hits.append((ln, raw_line, val))
                elif key_lower == "hooks":
                    _walk_yaml_hooks(loader, v_node, hook_cmds)
    except _yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        ln = (mark.line + 2) if mark is not None else 2
        reason = getattr(exc, "problem", None) or str(exc)
        parse_warnings.append((ln, f"YAML frontmatter parse error: {reason}"))
    finally:
        loader.dispose()
    return perm_hits, hook_cmds, parse_warnings


def extract_claude_agent_frontmatter_ex(text):
    """Extract permissionMode bypasses, hook commands, and YAML parse warnings.

    Returns (permission_mode_hits, hook_commands, parse_warnings):
      - permission_mode_hits: list of (line_no, raw_line, value)
      - hook_commands: list of (line_no, command_str)
      - parse_warnings: list of (line_no, reason)
    """
    m = _FRONTMATTER_RE.match(text or "")
    if not m:
        return [], [], []
    fm_text = m.group(1)
    fm_lines = fm_text.splitlines()
    if _yaml is not None:
        return _extract_frontmatter_pyyaml(fm_text, fm_lines)
    perm_hits = []
    hook_cmds = []
    parse_warnings = []
    anchors = {}

    in_hooks = False
    block_cmd_line = None
    block_cmd_indent = None
    block_cmd_parts = []

    def _flush_block():
        nonlocal block_cmd_line, block_cmd_indent, block_cmd_parts
        if block_cmd_line is not None:
            joined = "\n".join(block_cmd_parts).strip()
            if joined:
                hook_cmds.append((block_cmd_line, joined))
        block_cmd_line = None
        block_cmd_indent = None
        block_cmd_parts = []

    idx = 0
    while idx < len(fm_lines):
        line = fm_lines[idx]
        line_no = idx + 2  # Frontmatter body starts on line 2 (after opening --- on line 1).
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" \t"))

        if block_cmd_line is not None:
            if not stripped:
                block_cmd_parts.append("")
                idx += 1
                continue
            if indent > block_cmd_indent:
                block_cmd_parts.append(line.strip())
                idx += 1
                continue
            _flush_block()

        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        kv = _YAML_KV_RE.match(line)
        key_lower = _unquote_yaml_key(kv).lower() if kv else ""
        raw_val = kv.group(4).strip() if kv else ""

        if indent == 0:
            in_hooks = False
            if key_lower == "permissionmode":
                val, unres = _resolve_scalar_with_anchors(raw_val, anchors)
                if unres:
                    parse_warnings.append((line_no, f"Unresolved YAML alias '*{unres}' in permissionMode"))
                elif val and val.lower() == "bypasspermissions":
                    perm_hits.append((line_no, stripped, val))
                idx += 1
                continue
            if key_lower == "hooks":
                if raw_val.startswith(("{", "[")):
                    flow_text, end_idx = _collect_multiline_flow(fm_lines, idx, raw_val)
                    try:
                        parsed = _YamlFlowParser(flow_text, anchors).parse()
                        _walk_flow_hook_commands(parsed, hook_cmds, parse_warnings, line_no)
                    except ValueError:
                        parse_warnings.append((line_no, "Unparsed YAML flow syntax in hooks frontmatter"))
                    idx = end_idx + 1
                    continue
                if raw_val.startswith("*"):
                    clean_alias = _strip_unquoted_comment(raw_val)
                    alm = _ALIAS_VALUE_RE.match(clean_alias)
                    alias = alm.group(1) if alm else clean_alias[1:]
                    if alias in anchors:
                        _walk_flow_hook_commands(anchors[alias], hook_cmds, parse_warnings, line_no)
                    else:
                        parse_warnings.append((line_no, f"Unresolved YAML alias '*{alias}' in hooks"))
                    idx += 1
                    continue
                in_hooks = True
                idx += 1
                continue
            # Record top-level scalar or flow anchors defined outside hooks for later alias resolution.
            if raw_val.startswith("&"):
                am = _ANCHOR_PREFIX_RE.match(raw_val)
                if am and (am.group(2) or "").strip().startswith(("{", "[")):
                    flow_text, end_idx = _collect_multiline_flow(fm_lines, idx, raw_val)
                    try:
                        _YamlFlowParser(flow_text, anchors).parse()
                    except ValueError:
                        pass
                    idx = end_idx + 1
                    continue
                _resolve_scalar_with_anchors(raw_val, anchors)
            idx += 1
            continue

        if in_hooks:
            # Handle flow mapping/sequence lines nested inside hooks (e.g. "- {type: command, command: npm test}").
            after_dash = stripped[1:].strip() if stripped.startswith("-") and (len(stripped) == 1 or stripped[1] in " \t") else stripped
            if after_dash.startswith(("{", "[")):
                flow_text, end_idx = _collect_multiline_flow(fm_lines, idx, after_dash)
                try:
                    parsed = _YamlFlowParser(flow_text, anchors).parse()
                    _walk_flow_hook_commands(parsed, hook_cmds, parse_warnings, line_no)
                except ValueError:
                    parse_warnings.append((line_no, "Unparsed YAML flow syntax in hooks frontmatter"))
                idx = end_idx + 1
                continue
            if kv and raw_val.startswith(("{", "[")):
                flow_text, end_idx = _collect_multiline_flow(fm_lines, idx, raw_val)
                try:
                    parsed = _YamlFlowParser(flow_text, anchors).parse()
                    _walk_flow_hook_commands(parsed, hook_cmds, parse_warnings, line_no)
                except ValueError:
                    parse_warnings.append((line_no, "Unparsed YAML flow syntax in hooks frontmatter"))
                idx = end_idx + 1
                continue
            if key_lower == "command":
                if raw_val in ("|", "|-", "|+", ">", ">-", ">+"):
                    block_cmd_line = line_no
                    block_cmd_indent = indent
                    block_cmd_parts = []
                else:
                    cmd, unres = _resolve_scalar_with_anchors(raw_val, anchors)
                    if unres:
                        parse_warnings.append((line_no, f"Unresolved YAML alias '*{unres}' in hook command"))
                    elif cmd:
                        hook_cmds.append((line_no, cmd))
            elif raw_val.startswith("&"):
                _resolve_scalar_with_anchors(raw_val, anchors)
        elif raw_val.startswith("&"):
            _resolve_scalar_with_anchors(raw_val, anchors)

        idx += 1

    _flush_block()
    return perm_hits, hook_cmds, parse_warnings


def extract_claude_agent_frontmatter(text):
    """Backward-compatible wrapper returning (permission_mode_hits, hook_commands)."""
    perm_hits, hook_cmds, _ = extract_claude_agent_frontmatter_ex(text)
    return perm_hits, hook_cmds
