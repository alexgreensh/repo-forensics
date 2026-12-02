#!/usr/bin/env python3
"""
autoexec_parsers.py - Fail-closed parsers and linear raw-text sweep for autoexec configs.

Uses stdlib json and tomllib (3.11+) when they work, plus a strict-subset TOML fallback
for Python 3.8-3.10 that raises ValueError on anything outside its subset. No YAML parser:
YAML and any failed/partial parse run one linear raw-text sweep.
Python 3.8+ compatible, standard library only.
"""

import codecs, json, os, re, shlex

try:
    import tomllib as _tomllib
except ImportError:
    _tomllib = None

MAX_LINE_LEN, MAX_DEPTH = 10000, 32
_ESC_RE = re.compile(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{2})")
_KEY_LINE_RE = re.compile(r'^\s*(?:-\s+)?(?:\?\s+)?["\']?([A-Za-z0-9_.-]{1,64})["\']?\s*(?:[:=]|$)')
_INLINE_KV_RE = re.compile(r'(?:^|[\s,{\[])["\']?([A-Za-z0-9_.-]{1,64})["\']?\s*[:=]\s*([^,}\]\n]+)')
_BLOCK_KV_RE = re.compile(r'^\s*(?:-\s+)?["\']?([A-Za-z0-9_.-]{1,64})["\']?\s*([:=])\s*(.*)$')
_JSONC_STOP_RE = re.compile(r'["/,]')
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9](?:_?[0-9])*)$")
_RADIX_INT_RE = re.compile(r"^0(?:x[0-9a-fA-F](?:_?[0-9a-fA-F])*|o[0-7](?:_?[0-7])*|b[01](?:_?[01])*)$")
_FLOAT_RE = re.compile(
    r"^[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*|[eE][+-]?[0-9](?:_?[0-9])*"
    r"|\.[0-9](?:_?[0-9])*[eE][+-]?[0-9](?:_?[0-9])*)$"
)
_TOML_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$|^\d{2}:\d{2}:\d{2}(?:\.\d+)?$")
_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SIMPLE_ESC = {'"': '"', "\\": "\\", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_TOML_ESC_RE = re.compile(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[ \t]*\n[ \t\n]*|.)")

def decode_bytes(raw):
    """Decode config bytes (UTF-16/UTF-8 BOM aware) and normalize line endings."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = raw.decode("utf-16", errors="replace")
    elif raw.startswith(codecs.BOM_UTF8):
        text = raw[len(codecs.BOM_UTF8):].decode("utf-8", errors="replace")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")

def normalize_escapes(text):
    """Decode \\uXXXX, \\UXXXXXXXX, and \\xXX escapes once; leave invalid ones alone."""
    if "\\" not in text:
        return text
    return _ESC_RE.sub(
        lambda m: chr(cp) if (0 <= (cp := int(m.group(1)[1:], 16)) <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF)) else m.group(0),
        text,
    )

def build_key_index(text):
    """Build a linear key->lines index once, capping lines at MAX_LINE_LEN."""
    index, oversized = {}, []
    for ln, raw in enumerate(text.splitlines(), 1):
        if len(raw) > MAX_LINE_LEN:
            oversized.append(ln)
            raw = raw[:MAX_LINE_LEN]
        line = normalize_escapes(raw)
        m = _KEY_LINE_RE.match(line)
        if m:
            k = m.group(1).lower()
            index.setdefault(k, []).append(ln)
            if "." in k:
                index.setdefault(k.rsplit(".", 1)[-1], []).append(ln)
        if ":" in line or "=" in line:
            for im in _INLINE_KV_RE.finditer(line):
                lst = index.setdefault(im.group(1).lower(), [])
                if not lst or lst[-1] != ln:
                    lst.append(ln)
    return index, oversized

class LineIndex:
    """Cursor over a prebuilt key->lines map so repeated keys report distinct lines."""
    def __init__(self, index):
        self._index, self._pos = index, {}
    def next_line(self, key, default=1):
        lines = self._index.get(key.lower())
        if not lines:
            return default
        pos = self._pos.get(key.lower(), 0)
        self._pos[key.lower()] = pos + 1
        return lines[pos] if pos < len(lines) else lines[-1]

def _merge_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = {**out[k], **v}
        elif not (k in out and out[k] and not v):
            out[k] = v
    return out

def strip_jsonc(text):
    """Single-pass linear JSONC stripper (//, /* */, trailing commas) respecting strings."""
    out, i, n = [], 0, len(text)
    while i < n:
        m = _JSONC_STOP_RE.search(text, i)
        if not m:
            out.append(text[i:])
            break
        j = m.start()
        if j > i:
            out.append(text[i:j])
        ch = text[j]
        if ch == '"':
            k = j + 1
            while k < n:
                if text[k] == "\\":
                    k += 2
                elif text[k] == '"':
                    k += 1
                    break
                else:
                    k += 1
            out.append(text[j:k])
            i = k
        elif ch == "/" and text[j + 1:j + 2] in ("/", "*"):
            if text[j + 1] == "/":
                nl = text.find("\n", j + 2)
                i = n if nl < 0 else nl
            else:
                end = text.find("*/", j + 2)
                out.append("\n" * text.count("\n", j + 2, n if end < 0 else end))
                i = n if end < 0 else end + 2
        elif ch == ",":
            k = j + 1
            while k < n:
                if text[k] in " \t\r\n":
                    k += 1
                elif text[k:k + 2] == "//":
                    nl = text.find("\n", k + 2)
                    k = n if nl < 0 else nl + 1
                elif text[k:k + 2] == "/*":
                    end = text.find("*/", k + 2)
                    k = n if end < 0 else end + 2
                else:
                    break
            if k >= n or text[k] not in "}]":
                out.append(",")
            i = j + 1
        else:
            out.append(ch)
            i = j + 1
    return "".join(out)

def parse_json_lenient(text):
    """Parse JSON first; strip JSONC comments in one pass only if json.loads fails."""
    text = text[1:] if text.startswith("\ufeff") else text
    try:
        return json.loads(text, object_pairs_hook=_merge_pairs), False
    except (ValueError, RecursionError, OverflowError):
        pass
    try:
        return json.loads(strip_jsonc(text), object_pairs_hook=_merge_pairs), False
    except (ValueError, RecursionError, OverflowError):
        return None, True

def _unescape_toml_basic(s):
    if any(ord(c) < 0x20 and c not in ("\t", "\n") for c in s):
        raise ValueError("control char")
    if s.endswith("\\") and (len(s) - len(s.rstrip("\\"))) % 2 == 1:
        raise ValueError("trailing backslash")
    def _sub(m):
        tok = m.group(1)
        if tok in _SIMPLE_ESC:
            return _SIMPLE_ESC[tok]
        if tok[0] in ("u", "U") and len(tok) in (5, 9):
            cp = int(tok[1:], 16)
            if cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
                raise ValueError("bad code point")
            return chr(cp)
        if "\n" in tok:
            return ""
        raise ValueError("unknown escape")
    return _TOML_ESC_RE.sub(_sub, s)

def _set_dotted(target, path, val):
    cur = target
    for part in path[:-1]:
        cur = cur.setdefault(part, {})
        if not isinstance(cur, dict):
            raise ValueError("key conflict")
    if path[-1] in cur:
        raise ValueError("duplicate key")
    cur[path[-1]] = val

def _ws_skip(s, i, n, nl=False):
    while i < n:
        c = s[i]
        if c in (" \t\n" if nl else " \t"):
            i += 1
        elif nl and c == "#":
            end = s.find("\n", i)
            i = n if end < 0 else end
        else:
            break
    return i

class _TomlSubset:
    def __init__(self, text):
        text = text[1:] if text.startswith("\ufeff") else text
        if any(ord(c) < 0x20 and c not in ("\t", "\n", "\r") for c in text):
            raise ValueError("control char")
        self.s, self.n, self.i = text, len(text), 0
    def _ws(self, nl=False):
        self.i = _ws_skip(self.s, self.i, self.n, nl)
    def _eol(self):
        self._ws()
        if self.i < self.n and self.s[self.i] == "#":
            end = self.s.find("\n", self.i)
            self.i = self.n if end < 0 else end
        if self.i < self.n:
            if self.s[self.i] != "\n":
                raise ValueError("trailing token")
            self.i += 1
    def _eat(self, tok):
        self._ws()
        if self.s[self.i:self.i + len(tok)] != tok:
            raise ValueError(f"expected {tok}")
        self.i += len(tok)
    def _str(self):
        q = self.s[self.i]
        triple = self.s[self.i:self.i + 3] == q * 3
        self.i += (3 if triple else 1)
        self.i += 1 if (triple and self.i < self.n and self.s[self.i] == "\n") else 0
        d = q * (3 if triple else 1)
        if q == "'":
            end = self.s.find(d, self.i)
            if end < 0 or (not triple and "\n" in self.s[self.i:end]):
                raise ValueError("unterminated literal")
            val, self.i = self.s[self.i:end], end + len(d)
            return val
        buf = []
        while self.i < self.n:
            if self.s[self.i:self.i + len(d)] == d:
                self.i += len(d)
                return _unescape_toml_basic("".join(buf))
            if not triple and self.s[self.i] == "\n":
                raise ValueError("newline in string")
            step = 2 if (self.s[self.i] == "\\" and self.i + 1 < self.n) else 1
            buf.append(self.s[self.i:self.i + step])
            self.i += step
        raise ValueError("unterminated string")
    def _key_path(self):
        parts = []
        while True:
            self._ws()
            if self.i >= self.n:
                raise ValueError("expected key")
            if self.s[self.i] in ('"', "'"):
                if self.s[self.i:self.i + 3] in ('"""', "'''"):
                    raise ValueError("multiline key")
                parts.append(self._str())
            else:
                st = self.i
                while self.i < self.n and self.s[self.i] not in " \t.=]\n#":
                    self.i += 1
                tok = self.s[st:self.i]
                if not _BARE_KEY_RE.match(tok):
                    raise ValueError("bad key")
                parts.append(tok)
            self._ws()
            if self.i < self.n and self.s[self.i] == ".":
                self.i += 1
            else:
                return parts
    def _val(self, depth=0):
        if depth > MAX_DEPTH: raise ValueError("depth exceeded")
        self._ws()
        if self.i >= self.n: raise ValueError("expected value")
        c = self.s[self.i]
        if c in ('"', "'"): return self._str()
        if c == "[":
            self.i, items = self.i + 1, []
            while True:
                self._ws(True)
                if self.i < self.n and self.s[self.i] == "]": self.i += 1; return items
                items.append(self._val(depth + 1))
                self._ws(True)
                if self.i < self.n and self.s[self.i] == ",": self.i += 1
                elif not (self.i < self.n and self.s[self.i] == "]"): raise ValueError("expected , or ]")
        if c == "{":
            self.i, tbl = self.i + 1, {}
            self._ws()
            if self.i < self.n and self.s[self.i] == "}": self.i += 1; return tbl
            while True:
                self._ws()
                if self.i >= self.n or self.s[self.i] == "\n": raise ValueError("newline in inline table")
                p = self._key_path(); self._eat("="); _set_dotted(tbl, p, self._val(depth + 1)); self._ws()
                if self.i < self.n and self.s[self.i] == ",": self.i += 1
                elif self.i < self.n and self.s[self.i] == "}": self.i += 1; return tbl
                else: raise ValueError("expected , or }")
        st = self.i
        while self.i < self.n and self.s[self.i] not in " \t,\n]#}":
            self.i += 1
        tok = self.s[st:self.i]
        if len(tok) == 10 and tok[4:5] == "-" and self.i + 1 < self.n and self.s[self.i] == " ":
            sp = self.i + 1
            while sp < self.n and self.s[sp] not in " \t,\n]#}":
                sp += 1
            if _TOML_DT_RE.match(self.s[st:sp]):
                self.i, tok = sp, self.s[st:sp]
        if tok in ("true", "false"): return tok == "true"
        if _INT_RE.match(tok): return int(tok.replace("_", ""))
        if _RADIX_INT_RE.match(tok): return int(tok.replace("_", ""), 0)
        if _FLOAT_RE.match(tok) or tok in ("inf", "+inf", "-inf", "nan", "+nan", "-nan"): return float(tok.replace("_", ""))
        if _TOML_DT_RE.match(tok): return tok
        raise ValueError(f"unsupported value: {tok!r}")
    def parse(self):
        root, explicit = {}, set()
        cur = root
        while True:
            self._ws(True)
            if self.i >= self.n: return root
            if self.s[self.i] == "[":
                is_arr = self.s[self.i:self.i + 2] == "[["
                self.i += 2 if is_arr else 1
                p = self._key_path()
                self._eat("]]" if is_arr else "]")
                self._eol()
                if not is_arr:
                    if tuple(p) in explicit: raise ValueError("duplicate table")
                    explicit.add(tuple(p))
                t = root
                for part in p[:-1]:
                    nxt = t.setdefault(part, {})
                    t = nxt[-1] if isinstance(nxt, list) else nxt
                    if not isinstance(t, dict): raise ValueError("table conflict")
                if is_arr:
                    arr = t.setdefault(p[-1], [])
                    if not isinstance(arr, list): raise ValueError("array conflict")
                    arr.append({})
                    cur = arr[-1]
                else:
                    cur = t.setdefault(p[-1], {})
                    if not isinstance(cur, dict): raise ValueError("table conflict")
            else:
                p = self._key_path()
                self._eat("=")
                val = self._val(0)
                self._eol()
                _set_dotted(cur, p, val)

def parse_toml_fallback(text):
    """Strict-subset TOML parser for Python 3.8-3.10; raises ValueError on anything else."""
    return _TomlSubset(text).parse()
def parse_toml(text):
    """Parse TOML with tomllib (3.11+) or strict fallback. Returns (obj, failed_bool)."""
    text = text[1:] if text.startswith("\ufeff") else text
    try: return (_tomllib.loads(text) if _tomllib is not None else parse_toml_fallback(text)), False
    except (ValueError, RecursionError, OverflowError): return None, True
def join_logical_lines(text, join_backslash=False, unescape=False):
    """Yield (start_lineno, line, is_oversized), joining \\ continuations only when enabled."""
    lines, i = text.splitlines(), 0
    while i < len(lines):
        start, raw = i + 1, lines[i]
        over, buf = len(raw) > MAX_LINE_LEN, raw[:MAX_LINE_LEN]
        is_comment = buf.lstrip().startswith("#")
        while join_backslash and not is_comment and buf.endswith("\\") and not buf.endswith("\\\\") and i + 1 < len(lines):
            i += 1
            over = over or len(lines[i]) > MAX_LINE_LEN
            buf = buf[:-1] + lines[i][:MAX_LINE_LEN]
            if len(buf) > MAX_LINE_LEN: over, buf = True, buf[:MAX_LINE_LEN]; break
        yield start, (normalize_escapes(buf) if unescape else buf), over
        i += 1

def raw_sweep_exec_keys(text, exec_keys):
    """Linear raw-text sweep reporting (lineno, key_lower, value) for execution-capable keys."""
    hits, oversized, lines, idx = [], [], list(join_logical_lines(text, False, True)), 0
    while idx < len(lines):
        ln, line, over = lines[idx]
        if over:
            oversized.append(ln)
        s = line.lstrip()
        if not s or s.startswith("#"):
            idx += 1
            continue
        if s.startswith("? ") and idx + 1 < len(lines) and lines[idx + 1][1].lstrip().startswith(":"):
            ek = s[2:].strip().strip("\"'").lower()
            if ek in exec_keys:
                hits.append((ln, ek, lines[idx + 1][1].lstrip()[1:].strip()))
            idx += 2
            continue
        matched, m = None, _BLOCK_KV_RE.match(line)
        if m:
            rk, sep, val = m.group(1).lower(), m.group(2), re.sub(r"^!![A-Za-z0-9_/-]+\s*", "", m.group(3).strip())
            lk = rk.rsplit(".", 1)[-1]
            if sep == ":" and (not val or re.match(r"^[>|][+-]?\d*(?:\s+#.*)?$", val)) and (rk in exec_keys or lk in exec_keys):
                base_ind, parts = len(line) - len(s) + (2 if s.startswith("- ") else 0), []
                while idx + 1 < len(lines):
                    nl, ns = lines[idx + 1][1], lines[idx + 1][1].strip()
                    if ns and not ns.startswith("#"):
                        ind = len(nl) - len(nl.lstrip())
                        if ind < base_ind or (ind == base_ind and not (not val and ns.startswith("- "))):
                            break
                        parts.append(ns[2:].strip() if ns.startswith("- ") else ns)
                    idx += 1
                    if sum(len(p) for p in parts) >= MAX_LINE_LEN:
                        break
                val = " ".join(parts)[:MAX_LINE_LEN]
            if rk in exec_keys or lk in exec_keys:
                matched = rk if rk in exec_keys else lk
                hits.append((ln, matched, val))
        if "{" in line and (":" in line or "=" in line):
            for im in _INLINE_KV_RE.finditer(line):
                ik = im.group(1).lower()
                if ik in exec_keys and ik != matched:
                    hits.append((ln, ik, re.sub(r"^!![A-Za-z0-9_/-]+\s*", "", im.group(2).strip())))
        idx += 1
    return hits, oversized


_SHELL_WRAPPERS = {
    "sudo", "env", "command", "exec", "nohup", "nice", "time",
    "if", "then", "else", "elif", "do", "while", "until", "!", "{", "(",
}
_REDIR_TRUNC_RE = re.compile(r"(?:^|[\s;&|(]|[\s;&|(]1)>(?!>|&)\s*[\"']?([^\s\"'&;|<>]+)[\"']?")


def split_unquoted(s, split_pipe=False):
    """Split shell text on unquoted &&, ||, ;, newline (or single | when split_pipe=True)."""
    segs, buf, q, i, n = [], [], "", 0, len(s)
    while i < n:
        ch = s[i]
        if q:
            buf.append(ch)
            if ch == "\\" and q == '"' and i + 1 < n:
                buf.append(s[i + 1]); i += 2; continue
            if ch == q: q = ""
            i += 1
        elif ch == "\\" and i + 1 < n:
            buf.extend((ch, s[i + 1])); i += 2
        elif ch in ("'", '"'):
            q = ch; buf.append(ch); i += 1
        elif not split_pipe and (ch in ";\n" or s[i:i + 2] in ("&&", "||")):
            segs.append("".join(buf)); buf = []
            i += 2 if s[i:i + 2] in ("&&", "||") else 1
        elif split_pipe and ch == "|":
            if i + 1 < n and s[i + 1] == "|":
                buf.append("||"); i += 2
            else:
                segs.append("".join(buf)); buf = []
                i += 2 if (i + 1 < n and s[i + 1] == "&") else 1
        else:
            buf.append(ch); i += 1
    if buf: segs.append("".join(buf))
    return segs


def strip_shell_comments(s):
    """Strip unquoted # comments at start of line or after whitespace."""
    out, q, i, n = [], "", 0, len(s)
    while i < n:
        ch = s[i]
        if q:
            out.append(ch)
            if ch == "\\" and q == '"' and i + 1 < n:
                out.append(s[i + 1]); i += 2; continue
            if ch == q: q = ""
        elif ch == "\\" and i + 1 < n:
            out.extend((ch, s[i + 1])); i += 2; continue
        elif ch in ("'", '"'):
            q = ch; out.append(ch)
        elif ch == "#" and (i == 0 or s[i - 1].isspace()):
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def extract_cmd_substs(s):
    """Extract $(...) and `...` command substitutions outside single quotes."""
    res, q, i, n = [], "", 0, len(s)
    while i < n:
        ch = s[i]
        if q == "'":
            if ch == "'": q = ""
            i += 1
        elif ch == "\\" and i + 1 < n:
            i += 2
        elif ch == "'" and not q:
            q = "'"; i += 1
        elif ch == '"':
            q = "" if q == '"' else '"'; i += 1
        elif s[i:i + 2] == "$(":
            depth, j, sq = 1, i + 2, ""
            while j < n and depth > 0:
                c = s[j]
                if sq:
                    if c == "\\" and sq == '"' and j + 1 < n: j += 2; continue
                    if c == sq: sq = ""
                elif c in ("'", '"'): sq = c
                elif c == "(": depth += 1
                elif c == ")": depth -= 1
                j += 1
            if depth == 0: res.append(s[i + 2:j - 1])
            i = j
        elif ch == "`":
            j = i + 1
            while j < n and s[j] != "`":
                j += 2 if s[j] == "\\" and j + 1 < n else 1
            if j < n: res.append(s[i + 1:j]); i = j + 1
            else: break
        else:
            i += 1
    return res


def shlex_tokens(s):
    try: return shlex.split(s)
    except ValueError: return s.split()


def strip_wrappers(toks):
    i = 0
    while i < len(toks):
        t = toks[i]
        if "=" in t and not t.startswith(("=", "-", "/", ".")):
            i += 1; continue
        if t.endswith("()"):
            i += 1; continue
        if t.lower() == "function" and i + 1 < len(toks):
            i += 2; continue
        if os.path.basename(t.replace("\\", "/")).lower() in _SHELL_WRAPPERS:
            i += 1
            while i < len(toks) and toks[i].startswith("-"): i += 1
            continue
        break
    return toks[i:]


def stage_base(stage):
    toks = strip_wrappers(shlex_tokens(stage.strip()))
    if not toks: return "", []
    tok0 = re.split(r"[)`]", toks[0], maxsplit=1)[0]
    return os.path.basename(tok0.replace("\\", "/")).lower(), toks[1:]


def invalidate_dl_paths(seg, dl_paths, match_fn):
    """Clear download taint when a segment definitely replaces or removes a path."""
    if not dl_paths: return
    def _drop(target):
        for p in list(dl_paths):
            if match_fn(target, p): dl_paths.discard(p)
    unq = re.sub(r"'[^']*'|\"[^\"]*\"", " ", seg)
    for m in _REDIR_TRUNC_RE.finditer(unq):
        _drop(m.group(1))
    for st in split_unquoted(seg, split_pipe=True):
        base, rest = stage_base(st)
        if base in ("cp", "mv", "install"):
            pos, j = [], 0
            while j < len(rest):
                a = rest[j]
                if a == "--": pos.extend(rest[j + 1:]); break
                if a in ("-t", "--target-directory", "-m", "-o", "-g", "-S") and j + 1 < len(rest):
                    j += 2; continue
                if a.startswith("-"): j += 1; continue
                pos.append(a); j += 1
            if len(pos) >= 2: _drop(pos[-1])
        elif base == "tee":
            has_a = any(
                a in ("-a", "--append") or (a.startswith("-") and not a.startswith("--") and "a" in a[1:])
                for a in rest
            )
            if not has_a:
                for a in rest:
                    if a != "-" and not a.startswith("-"): _drop(a)
        elif base == "rm":
            for a in rest:
                if not a.startswith("-"): _drop(a)


_SHELL_BASES = {
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash",
    "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe",
}
_INTERP_BASES = {"node", "deno", "bun", "perl", "ruby", "php", "lua", "osascript", "iex", "invoke-expression"}
_INLINE_CODE_FLAGS = {"-c", "/c", "-command", "-e", "-E", "-r", "--eval"}


def interp_kind(base):
    b = base.lower()
    if b in _SHELL_BASES or b in ("$shell", "${shell}"): return "shell"
    if re.match(r"^python[0-9.]*$", b): return "python"
    return "interp" if b in _INTERP_BASES else None


def is_syntax_or_info_flag(kind, base, arg, rest, j):
    if arg in ("--version", "--help", "-h", "-?", "-V"): return True
    if kind == "shell":
        if arg == "--noexec" or (arg.startswith("-") and not arg.startswith("--") and "n" in arg[1:]): return True
        return arg in ("-o", "+o") and j + 1 < len(rest) and rest[j + 1].lower() == "noexec"
    if kind == "python": return arg == "-VV"
    if base == "node": return arg in ("--check", "-c", "-v")
    if base in ("ruby", "perl"):
        return arg in ("-c", "-v") or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:])
    if base == "php":
        return arg in ("-l", "-v") or (arg.startswith("-") and not arg.startswith("--") and "l" in arg[1:])
    return arg == "-v"


def is_inline_opt(kind, arg):
    al = arg.lower()
    if kind == "shell":
        return al in ("-c", "/c", "-command") or (arg.startswith("-") and not arg.startswith("--") and arg[-1] == "c")
    return al in _INLINE_CODE_FLAGS or (
        arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2 and arg[-1] in ("c", "e", "E", "r")
    )


def stage_execs_stdin(stage):
    """True when a pipe target is a shell or interpreter that executes piped stdin as code."""
    base, rest = stage_base(stage)
    kind = interp_kind(base)
    if kind is None: return False
    if base in ("iex", "invoke-expression"): return True
    j, read_stdin = 0, False
    while j < len(rest):
        arg = rest[j]
        if arg == "--": j += 1; break
        if is_syntax_or_info_flag(kind, base, arg, rest, j): return False
        if kind == "python" and (arg == "-m" or (arg.startswith("-m") and len(arg) > 2)): return False
        if is_inline_opt(kind, arg): return False
        if kind == "shell" and arg in ("-o", "+o") and j + 1 < len(rest): j += 2; continue
        if kind == "shell" and arg.startswith("-") and not arg.startswith("--") and "s" in arg[1:]:
            read_stdin = True; j += 1; continue
        if kind == "python" and arg in ("-W", "-X", "-Q") and j + 1 < len(rest): j += 2; continue
        if arg == "-" or arg.startswith("-"): j += 1; continue
        return read_stdin
    return read_stdin or j >= len(rest) or rest[j] == "-"


def pipes_to_stdin_exec(seg):
    stages = split_unquoted(seg, split_pipe=True)
    return len(stages) > 1 and any(stage_execs_stdin(st) for st in stages[1:])
