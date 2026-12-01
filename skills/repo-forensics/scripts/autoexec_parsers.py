#!/usr/bin/env python3
"""
autoexec_parsers.py - Stdlib-only TOML, JSONC, and YAML parsers for autoexec config scanning.

Python 3.8+ compatible, standard library only.
"""

import json
import re

try:
    import tomllib as _tomllib
except ImportError:
    _tomllib = None


class ConfigParseError(ValueError):
    """Raised when a configuration file cannot be parsed."""


def strip_bom(text):
    if text.startswith("\ufeff"):
        return text[1:]
    return text


def find_key_line(text, key):
    """Best-effort 1-based line number lookup for a key name in a config file."""
    if not text or not key:
        return 0
    pat = re.compile(r"(?:^|[\s.,\[{\"'`])" + re.escape(key) + r"(?:[\s\"'`=:.\]]|$)")
    for lineno, line in enumerate(text.splitlines(), 1):
        if pat.search(line):
            return lineno
    return 0


# ---------------------------------------------------------------------------
# JSONC parser (BOM, // and /* */ comments, trailing commas)
# ---------------------------------------------------------------------------

def _strip_jsonc_comments(text):
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise ConfigParseError("Unterminated block comment in JSON")
            # Preserve newlines for accurate error diagnostics.
            out.append("\n" * text[i:end + 2].count("\n"))
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_json_trailing_commas(text):
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in ("]", "}"):
                i += 1
                continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_jsonc(text):
    """Parse JSON with optional UTF-8 BOM, // or /* */ comments, and trailing commas."""
    cleaned = strip_bom(text)
    cleaned = _strip_jsonc_comments(cleaned)
    cleaned = _strip_json_trailing_commas(cleaned)
    try:
        return json.loads(cleaned)
    except ValueError as exc:
        raise ConfigParseError(f"Invalid JSON: {exc}") from exc


# ---------------------------------------------------------------------------
# TOML parser (tomllib on 3.11+ with matching 3.8-3.10 fallback)
# ---------------------------------------------------------------------------

_BARE_KEY_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)
_TOML_ESCAPES = {
    "b": "\b",
    "t": "\t",
    "n": "\n",
    "f": "\f",
    "r": "\r",
    '"': '"',
    "\\": "\\",
}


class _TomlParser:
    def __init__(self, text):
        self.text = strip_bom(text)
        self.n = len(self.text)
        self.pos = 0

    def _peek(self, offset=0):
        idx = self.pos + offset
        return self.text[idx] if idx < self.n else ""

    def _skip_ws(self):
        while self.pos < self.n and self.text[self.pos] in (" ", "\t"):
            self.pos += 1

    def _skip_ws_and_comments(self, allow_newlines=True):
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (" ", "\t"):
                self.pos += 1
            elif allow_newlines and ch in ("\n", "\r"):
                self.pos += 1
            elif ch == "#":
                while self.pos < self.n and self.text[self.pos] not in ("\n", "\r"):
                    self.pos += 1
            else:
                break

    def _expect_line_end(self):
        self._skip_ws()
        if self.pos >= self.n:
            return
        ch = self.text[self.pos]
        if ch == "#":
            while self.pos < self.n and self.text[self.pos] not in ("\n", "\r"):
                self.pos += 1
            if self.pos < self.n:
                self._consume_newline()
        elif ch in ("\n", "\r"):
            self._consume_newline()
        else:
            raise ConfigParseError(f"Unexpected trailing character {ch!r} at pos {self.pos}")

    def _consume_newline(self):
        if self.pos < self.n and self.text[self.pos] == "\r":
            self.pos += 1
        if self.pos < self.n and self.text[self.pos] == "\n":
            self.pos += 1

    def parse(self):
        root = {}
        current = root
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self.pos >= self.n:
                break
            ch = self.text[self.pos]
            if ch == "[":
                if self._peek(1) == "[":
                    self.pos += 2
                    key_path = self._parse_key_path()
                    self._skip_ws()
                    if self.text[self.pos:self.pos + 2] != "]]":
                        raise ConfigParseError(f"Expected ']]' at pos {self.pos}")
                    self.pos += 2
                    self._expect_line_end()
                    current = self._ensure_array_table(root, key_path)
                else:
                    self.pos += 1
                    key_path = self._parse_key_path()
                    self._skip_ws()
                    if self._peek() != "]":
                        raise ConfigParseError(f"Expected ']' at pos {self.pos}")
                    self.pos += 1
                    self._expect_line_end()
                    current = self._ensure_table(root, key_path)
            else:
                key_path = self._parse_key_path()
                self._skip_ws()
                if self._peek() != "=":
                    raise ConfigParseError(f"Expected '=' at pos {self.pos}")
                self.pos += 1
                self._skip_ws()
                val = self._parse_value()
                self._expect_line_end()
                self._set_dotted(current, key_path, val)
        return root

    def _ensure_table(self, root, key_path):
        target = root
        for part in key_path:
            if part not in target:
                target[part] = {}
            node = target[part]
            if isinstance(node, list):
                if not node or not isinstance(node[-1], dict):
                    raise ConfigParseError(f"Cannot traverse into non-table array at {part!r}")
                target = node[-1]
            elif isinstance(node, dict):
                target = node
            else:
                raise ConfigParseError(f"Key {part!r} already defined as non-table")
        return target

    def _ensure_array_table(self, root, key_path):
        parent = self._ensure_table(root, key_path[:-1])
        leaf = key_path[-1]
        if leaf not in parent:
            parent[leaf] = []
        if not isinstance(parent[leaf], list):
            raise ConfigParseError(f"Key {leaf!r} is not an array of tables")
        new_tbl = {}
        parent[leaf].append(new_tbl)
        return new_tbl

    def _set_dotted(self, table, key_path, value):
        target = table
        for part in key_path[:-1]:
            if part not in target:
                target[part] = {}
            node = target[part]
            if not isinstance(node, dict):
                raise ConfigParseError(f"Key {part!r} is not a table")
            target = node
        leaf = key_path[-1]
        if leaf in target:
            raise ConfigParseError(f"Duplicate key {leaf!r}")
        target[leaf] = value

    def _parse_key_path(self):
        parts = []
        while True:
            self._skip_ws()
            parts.append(self._parse_single_key())
            self._skip_ws()
            if self._peek() == ".":
                self.pos += 1
            else:
                break
        return parts

    def _parse_single_key(self):
        ch = self._peek()
        if ch == '"':
            return self._parse_basic_string(multiline=False)
        if ch == "'":
            return self._parse_literal_string(multiline=False)
        start = self.pos
        while self.pos < self.n and self.text[self.pos] in _BARE_KEY_CHARS:
            self.pos += 1
        if self.pos == start:
            raise ConfigParseError(f"Expected key at pos {self.pos}")
        return self.text[start:self.pos]

    def _parse_value(self):
        ch = self._peek()
        if not ch:
            raise ConfigParseError("Unexpected end of TOML while parsing value")
        if ch == '"':
            if self.text[self.pos:self.pos + 3] == '"""':
                return self._parse_basic_string(multiline=True)
            return self._parse_basic_string(multiline=False)
        if ch == "'":
            if self.text[self.pos:self.pos + 3] == "'''":
                return self._parse_literal_string(multiline=True)
            return self._parse_literal_string(multiline=False)
        if ch == "[":
            return self._parse_array()
        if ch == "{":
            return self._parse_inline_table()
        return self._parse_primitive()

    def _parse_basic_string(self, multiline):
        if multiline:
            self.pos += 3
            if self._peek() == "\r" and self._peek(1) == "\n":
                self.pos += 2
            elif self._peek() == "\n":
                self.pos += 1
        else:
            self.pos += 1
        buf = []
        while self.pos < self.n:
            ch = self.text[self.pos]
            if multiline and self.text[self.pos:self.pos + 3] == '"""':
                # Allow up to two extra quotes immediately before closing delimiter.
                run = 0
                while self.pos + run < self.n and self.text[self.pos + run] == '"':
                    run += 1
                if run <= 5:
                    buf.append('"' * (run - 3))
                    self.pos += run
                    return "".join(buf)
                raise ConfigParseError(f"Too many quotes in multiline string at pos {self.pos}")
            if not multiline and ch == '"':
                self.pos += 1
                return "".join(buf)
            if not multiline and ch in ("\n", "\r"):
                raise ConfigParseError(f"Unterminated string at pos {self.pos}")
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.n:
                    raise ConfigParseError("Unterminated escape in TOML string")
                esc = self.text[self.pos]
                if multiline and esc in (" ", "\t", "\r", "\n"):
                    while self.pos < self.n and self.text[self.pos] in (" ", "\t", "\r", "\n"):
                        self.pos += 1
                    continue
                if esc in _TOML_ESCAPES:
                    buf.append(_TOML_ESCAPES[esc])
                    self.pos += 1
                elif esc == "u":
                    hx = self.text[self.pos + 1:self.pos + 5]
                    if len(hx) != 4:
                        raise ConfigParseError("Invalid \\u escape")
                    buf.append(chr(int(hx, 16)))
                    self.pos += 5
                elif esc == "U":
                    hx = self.text[self.pos + 1:self.pos + 9]
                    if len(hx) != 8:
                        raise ConfigParseError("Invalid \\U escape")
                    buf.append(chr(int(hx, 16)))
                    self.pos += 9
                else:
                    raise ConfigParseError(f"Invalid escape \\{esc}")
            else:
                buf.append(ch)
                self.pos += 1
        raise ConfigParseError("Unterminated basic string in TOML")

    def _parse_literal_string(self, multiline):
        if multiline:
            self.pos += 3
            if self._peek() == "\r" and self._peek(1) == "\n":
                self.pos += 2
            elif self._peek() == "\n":
                self.pos += 1
            end = self.text.find("'''", self.pos)
            if end == -1:
                raise ConfigParseError("Unterminated multiline literal string")
            # Include up to two leading quotes if run is 4 or 5.
            run = 0
            while end + run < self.n and self.text[end + run] == "'":
                run += 1
            if run > 5:
                raise ConfigParseError("Too many quotes in multiline literal string")
            val = self.text[self.pos:end + (run - 3)]
            self.pos = end + run
            return val
        self.pos += 1
        start = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "'":
                val = self.text[start:self.pos]
                self.pos += 1
                return val
            if ch in ("\n", "\r"):
                raise ConfigParseError("Unterminated literal string")
            self.pos += 1
        raise ConfigParseError("Unterminated literal string")

    def _parse_array(self):
        self.pos += 1
        items = []
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self.pos >= self.n:
                raise ConfigParseError("Unterminated array in TOML")
            if self._peek() == "]":
                self.pos += 1
                return items
            items.append(self._parse_value())
            self._skip_ws_and_comments(allow_newlines=True)
            ch = self._peek()
            if ch == ",":
                self.pos += 1
            elif ch == "]":
                self.pos += 1
                return items
            else:
                raise ConfigParseError(f"Expected ',' or ']' in array at pos {self.pos}")

    def _parse_inline_table(self):
        self.pos += 1
        tbl = {}
        self._skip_ws()
        if self._peek() == "}":
            self.pos += 1
            return tbl
        while True:
            self._skip_ws()
            if self._peek() == "}":
                self.pos += 1
                return tbl
            key_path = self._parse_key_path()
            self._skip_ws()
            if self._peek() != "=":
                raise ConfigParseError(f"Expected '=' in inline table at pos {self.pos}")
            self.pos += 1
            self._skip_ws()
            val = self._parse_value()
            self._set_dotted(tbl, key_path, val)
            self._skip_ws()
            ch = self._peek()
            if ch == ",":
                self.pos += 1
            elif ch == "}":
                self.pos += 1
                return tbl
            else:
                raise ConfigParseError(f"Expected ',' or '}}' in inline table at pos {self.pos}")

    def _parse_primitive(self):
        start = self.pos
        while self.pos < self.n and self.text[self.pos] not in " \t\r\n,#]}":
            self.pos += 1
        token = self.text[start:self.pos]
        if not token:
            raise ConfigParseError(f"Empty TOML value at pos {self.pos}")
        if token == "true":
            return True
        if token == "false":
            return False
        clean = token.replace("_", "")
        if re.match(r"^[+-]?(0x[0-9a-fA-F]+|0o[0-7]+|0b[01]+|[0-9]+)$", clean):
            return int(clean, 0)
        if re.match(r"^[+-]?(?:[0-9]+\.[0-9]+(?:[eE][+-]?[0-9]+)?|[0-9]+[eE][+-]?[0-9]+|inf|nan)$", clean):
            return float(clean)
        # Preserve ISO dates/times as strings if present, reject bare garbage words.
        if re.match(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$", token):
            return token
        raise ConfigParseError(f"Invalid TOML bare value {token!r}")


def parse_toml_fallback(text):
    """Pure-stdlib TOML parser for Python 3.8-3.10 (and parity testing)."""
    return _TomlParser(text).parse()


def parse_toml(text):
    """Parse TOML using tomllib on Python 3.11+ or parse_toml_fallback on 3.8-3.10."""
    cleaned = strip_bom(text)
    if _tomllib is not None:
        try:
            return _tomllib.loads(cleaned)
        except Exception as exc:
            raise ConfigParseError(f"Invalid TOML: {exc}") from exc
    return parse_toml_fallback(cleaned)


# ---------------------------------------------------------------------------
# YAML parser (quoted keys, block scalars, flow style, block mappings/lists)
# ---------------------------------------------------------------------------

def _strip_yaml_comment(line):
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'" and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return line[:i]
        i += 1
    return line


def _unquote_yaml_scalar(raw):
    s = raw.strip()
    if not s:
        return ""
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        try:
            return json.loads(s)
        except ValueError:
            return s[1:-1]
    if s.startswith("'") and s.endswith("'") and len(s) >= 2:
        return s[1:-1].replace("''", "'")
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    return s


def _split_yaml_mapping_line(text):
    """Split 'key: value' respecting quoted keys. Returns (key, val_str) or None."""
    i = 0
    n = len(text)
    in_single = False
    in_double = False
    while i < n:
        ch = text[i]
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == ":" and (i + 1 == n or text[i + 1] in (" ", "\t")):
                key = str(_unquote_yaml_scalar(text[:i]))
                val = text[i + 1:].strip()
                return key, val
        i += 1
    return None


class _YamlFlowParser:
    def __init__(self, text, anchors=None):
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.anchors = {} if anchors is None else anchors

    def _skip_ws(self):
        while self.pos < self.n and self.text[self.pos] in " \t\r\n":
            self.pos += 1

    def parse(self):
        self._skip_ws()
        val = self._parse_node(0)
        self._skip_ws()
        return val

    def _read_anchor_name(self):
        start = self.pos
        while self.pos < self.n and self.text[self.pos] not in " \t\r\n,[]{}":
            self.pos += 1
        return self.text[start:self.pos]

    def _parse_node(self, depth=0):
        self._skip_ws()
        if self.pos >= self.n or depth > 32:
            return None
        ch = self.text[self.pos]
        if ch == "*":
            self.pos += 1
            name = self._read_anchor_name()
            return self.anchors.get(name, "*" + name)
        if ch == "&":
            self.pos += 1
            name = self._read_anchor_name()
            val = self._parse_node(depth + 1)
            if name:
                self.anchors[name] = val
            return val
        if ch == "{":
            return self._parse_map(depth + 1)
        if ch == "[":
            return self._parse_seq(depth + 1)
        if ch in ('"', "'"):
            return self._parse_quoted()
        return self._parse_plain()

    def _parse_quoted(self):
        quote = self.text[self.pos]
        start = self.pos
        self.pos += 1
        while self.pos < self.n:
            ch = self.text[self.pos]
            if quote == '"' and ch == "\\" and self.pos + 1 < self.n:
                self.pos += 2
                continue
            if quote == "'" and ch == "'" and self.pos + 1 < self.n and self.text[self.pos + 1] == "'":
                self.pos += 2
                continue
            if ch == quote:
                self.pos += 1
                return _unquote_yaml_scalar(self.text[start:self.pos])
            self.pos += 1
        raise ConfigParseError("Unterminated quoted scalar in YAML flow style")

    def _parse_plain(self, stop_chars=",}]"):
        start = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in stop_chars:
                break
            if ch == ":" and ":" in stop_chars and (
                self.pos + 1 >= self.n or self.text[self.pos + 1] in " \t\r\n,}]"
            ):
                break
            self.pos += 1
        return _unquote_yaml_scalar(self.text[start:self.pos])

    def _parse_seq(self, depth=0):
        self.pos += 1
        items = []
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                raise ConfigParseError("Unterminated YAML flow sequence")
            if self.text[self.pos] == "]":
                self.pos += 1
                return items
            items.append(self._parse_node(depth + 1))
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
            elif self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1
                return items
            else:
                raise ConfigParseError("Expected ',' or ']' in YAML flow sequence")

    def _parse_map(self, depth=0):
        self.pos += 1
        mapping = {}
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                raise ConfigParseError("Unterminated YAML flow mapping")
            if self.text[self.pos] == "}":
                self.pos += 1
                return mapping
            if self.text[self.pos] in ('"', "'"):
                key = str(self._parse_quoted())
            else:
                key = str(self._parse_plain(stop_chars=":,}]"))
            self._skip_ws()
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise ConfigParseError("Expected ':' in YAML flow mapping")
            self.pos += 1
            val = self._parse_node(depth + 1)
            if key == "<<" and isinstance(val, dict):
                for mk, mv in val.items():
                    mapping.setdefault(mk, mv)
            else:
                mapping[key] = val
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
            elif self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1
                return mapping
            else:
                raise ConfigParseError("Expected ',' or '}' in YAML flow mapping")


_BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-]?)(\d*)([+-]?)$")
_YAML_ANCHOR_RE = re.compile(r"^&([^\s,\[\]{}]+)(?:\s+(.*))?$")
_YAML_ALIAS_RE = re.compile(r"^\*([^\s,\[\]{}]+)$")


def _parse_yaml_block_scalar(lines, start_idx, parent_indent, header):
    m = _BLOCK_SCALAR_RE.match(header)
    style = m.group(1)
    chomp = m.group(2) or m.group(4) or ""
    explicit_indent = int(m.group(3)) if m.group(3) else None

    raw_lines = []
    block_indent = None
    idx = start_idx
    while idx < len(lines):
        line = lines[idx]
        if not line.strip():
            raw_lines.append("")
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if block_indent is None:
            if indent <= parent_indent:
                break
            block_indent = (parent_indent + explicit_indent) if explicit_indent else indent
        if indent < block_indent:
            break
        raw_lines.append(line[block_indent:])
        idx += 1

    # Handle trailing empty lines per chomping indicator.
    trailing_blanks = 0
    while raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
        trailing_blanks += 1

    if style == "|":
        body = "\n".join(raw_lines)
    else:
        # Folded style (>): join consecutive non-empty lines with spaces.
        parts = []
        for i, rl in enumerate(raw_lines):
            if i == 0:
                parts.append(rl)
            elif rl == "" or raw_lines[i - 1] == "":
                parts.append("\n" + rl)
            else:
                parts.append(" " + rl)
        body = "".join(parts)

    if chomp == "-":
        return body, idx
    if chomp == "+":
        return body + "\n" * (trailing_blanks + (1 if raw_lines else 0)), idx
    return (body + "\n") if raw_lines else "", idx


def _collect_flow_block(lines, start_idx, first_fragment):
    """Collect a flow-style {...} or [...] value that may span multiple lines."""
    chunks = [first_fragment]
    idx = start_idx
    depth = 0
    in_s = False
    in_d = False

    def _scan(s):
        nonlocal depth, in_s, in_d
        j = 0
        while j < len(s):
            ch = s[j]
            if in_d:
                if ch == "\\" and j + 1 < len(s):
                    j += 2
                    continue
                if ch == '"':
                    in_d = False
            elif in_s:
                if ch == "'" and j + 1 < len(s) and s[j + 1] == "'":
                    j += 2
                    continue
                if ch == "'":
                    in_s = False
            else:
                if ch == '"':
                    in_d = True
                elif ch == "'":
                    in_s = True
                elif ch in "{[":
                    depth += 1
                elif ch in "}]":
                    depth -= 1
            j += 1

    _scan(first_fragment)
    while depth > 0 and idx < len(lines):
        frag = _strip_yaml_comment(lines[idx]).strip()
        chunks.append(frag)
        _scan(frag)
        idx += 1
    return " ".join(chunks), idx


def _next_content_line(lines, idx):
    while idx < len(lines):
        cleaned = _strip_yaml_comment(lines[idx])
        stripped = cleaned.strip()
        if stripped and stripped not in ("---", "..."):
            return idx, len(cleaned) - len(cleaned.lstrip(" ")), stripped
        idx += 1
    return idx, -1, ""


def _parse_yaml_block(lines, idx, min_indent, anchors):
    idx, indent, stripped = _next_content_line(lines, idx)
    if indent < 0 or indent < min_indent:
        return None, idx
    if stripped.startswith(("{", "[")):
        flow_text, idx = _collect_flow_block(lines, idx + 1, stripped)
        return _YamlFlowParser(flow_text, anchors).parse(), idx
    if stripped == "-" or stripped.startswith("- "):
        return _parse_yaml_seq(lines, idx, indent, anchors)
    if _split_yaml_mapping_line(stripped) is not None:
        return _parse_yaml_map(lines, idx, indent, anchors)
    return _parse_yaml_value(lines, idx + 1, indent, stripped, anchors)


def _parse_yaml_seq(lines, idx, seq_indent, anchors):
    items = []
    while True:
        nxt_idx, indent, stripped = _next_content_line(lines, idx)
        if indent != seq_indent or not (stripped == "-" or stripped.startswith("- ")):
            break
        idx = nxt_idx + 1
        rest = stripped[1:].lstrip(" ")
        if not rest:
            val, idx = _parse_yaml_block(lines, idx, seq_indent + 1, anchors)
            items.append(val)
            continue
        if rest.startswith(("{", "[")):
            flow_text, idx = _collect_flow_block(lines, idx, rest)
            items.append(_YamlFlowParser(flow_text, anchors).parse())
            continue
        kv = _split_yaml_mapping_line(rest)
        if kv is not None:
            # Inline mapping item starting on the '- ' line.
            item_indent = seq_indent + (len(stripped) - len(rest))
            key, val_str = kv
            entry = {}
            val, idx = _parse_yaml_value(lines, idx, item_indent, val_str, anchors)
            if key == "<<" and isinstance(val, dict):
                for mk, mv in val.items():
                    entry.setdefault(mk, mv)
            else:
                entry[key] = val
            # Merge any subsequent sibling keys at item_indent.
            more, idx = _parse_yaml_map(lines, idx, item_indent, anchors, initial=entry)
            items.append(more)
        else:
            val, idx = _parse_yaml_value(lines, idx, seq_indent, rest, anchors)
            items.append(val)
    return items, idx


def _parse_yaml_value(lines, idx, key_indent, val_str, anchors, depth=0):
    if depth > 32:
        return val_str, idx
    if not val_str:
        nxt_idx, nxt_indent, nxt_stripped = _next_content_line(lines, idx)
        if nxt_indent > key_indent or (
            nxt_indent == key_indent and (nxt_stripped == "-" or nxt_stripped.startswith("- "))
        ):
            return _parse_yaml_block(lines, nxt_idx, nxt_indent, anchors)
        return None, idx
    alias_m = _YAML_ALIAS_RE.match(val_str)
    if alias_m:
        return anchors.get(alias_m.group(1), val_str), idx
    anchor_m = _YAML_ANCHOR_RE.match(val_str)
    if anchor_m:
        anchor_name = anchor_m.group(1)
        rest = (anchor_m.group(2) or "").strip()
        val, idx = _parse_yaml_value(lines, idx, key_indent, rest, anchors, depth=depth + 1)
        anchors[anchor_name] = val
        return val, idx
    if _BLOCK_SCALAR_RE.match(val_str):
        return _parse_yaml_block_scalar(lines, idx, key_indent, val_str)
    if val_str.startswith(("{", "[")):
        flow_text, idx = _collect_flow_block(lines, idx, val_str)
        return _YamlFlowParser(flow_text, anchors).parse(), idx
    return _unquote_yaml_scalar(val_str), idx


def _parse_yaml_map(lines, idx, map_indent, anchors, initial=None):
    mapping = {} if initial is None else initial
    while True:
        nxt_idx, indent, stripped = _next_content_line(lines, idx)
        if indent != map_indent:
            break
        if stripped == "-" or stripped.startswith("- "):
            break
        kv = _split_yaml_mapping_line(stripped)
        if kv is None:
            break
        key, val_str = kv
        idx = nxt_idx + 1
        val, idx = _parse_yaml_value(lines, idx, map_indent, val_str, anchors)
        if key == "<<" and isinstance(val, dict):
            for mk, mv in val.items():
                mapping.setdefault(mk, mv)
        else:
            mapping[key] = val
    return mapping, idx


def parse_yaml(text):
    """Parse a YAML document supporting quoted keys, block scalars, flow style, and anchors."""
    cleaned = strip_bom(text)
    lines = cleaned.splitlines()
    anchors = {}
    val, _ = _parse_yaml_block(lines, 0, 0, anchors)
    return val
