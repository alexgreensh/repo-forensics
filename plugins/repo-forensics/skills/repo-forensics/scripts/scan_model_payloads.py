#!/usr/bin/env python3
"""
scan_model_payloads.py - ML Model Artifact & Chat Template Payload Scanner

Static-only inspection (never unpickles, never imports torch) of:
1. Python pickle opcode streams in .pkl, .pickle, .ckpt, .joblib,
   pytorch_model.bin, and pickle members inside .pt / .pth / .ckpt /
   pytorch_model.bin zip archives via pickletools.genops().
   Walks every sequential pickle stream (including PyTorch legacy multi-stream
   checkpoints). Distinguishes invoked dangerous globals (REDUCE/OBJ/NEWOBJ/
   NEWOBJ_EX/INST/BUILD -> CRITICAL) from uninvoked references (HIGH).
2. Hugging Face tokenizer_config.json chat_template fields and standalone
   chat_template.jinja / *.jinja files beside tokenizer configs:
   - Jinja2 SSTI dunder/gadget traversal inside {{ }} / {% %} blocks -> CRITICAL.
   - Prompt-injection / inference-time backdoor text inside templates -> HIGH.
3. Fail-loud coverage honesty: any size cap, opcode cap, zip-member cap,
   truncation, parse error, deadline, or unsupported format emits a visible
   medium scan-incomplete finding naming the file and reason.

Python 3.8+, stdlib only.
"""

import bz2
import gzip
import io
import json
import lzma
import os
import pickletools
import re
import sys
import time
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import forensics_core as core

SCANNER_NAME = "model_payloads"

# Budgets (matching scan_oversize.py / scan_archive.py safety posture).
MAX_FILES = 20000
MAX_PICKLE_BYTES = 50 * 1024 * 1024
MAX_OPS_PER_STREAM = 200000
MAX_ZIP_MEMBERS = 512
MAX_JSON_BYTES = 5 * 1024 * 1024
TOTAL_BUDGET_SEC = 12
DEADLINE_CHECK_INTERVAL = 1024

_PICKLE_EXTS = frozenset({".pkl", ".pickle", ".ckpt"})
_TORCH_ZIP_EXTS = frozenset({".pt", ".pth", ".ckpt"})
_PYTORCH_BIN_RE = re.compile(r"^pytorch_model(?:-\d+-of-\d+)?\.bin$", re.IGNORECASE)
_ZIP_MAGIC = b"PK\x03\x04"

# PyTorch legacy serialization magic integer in stream 0.
_TORCH_LEGACY_MAGIC = 0x1950A86A20F9469CFC6C

# Modules whose ANY callable/attribute in a pickle stream is RCE-grade.
_DANGEROUS_MODULES = frozenset({
    "os", "posix", "nt", "subprocess", "socket", "webbrowser", "runpy",
    "pty", "commands", "shutil", "ctypes", "importlib", "sys", "marshal",
    "code", "codeop", "http.client", "urllib.request", "urllib2",
})

# Dangerous attributes under builtins / __builtin__.
_DANGEROUS_BUILTINS = frozenset({
    "eval", "exec", "__import__", "getattr", "compile", "open", "breakpoint",
})

# String-pushing pickle opcodes whose arg is a str/bytes literal.
_STR_PUSH_OPS = frozenset({
    "SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
    "STRING", "BINSTRING", "SHORT_BINSTRING",
})

_MEMO_PUT_OPS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_MEMO_GET_OPS = frozenset({"GET", "BINGET", "LONG_BINGET"})

# Jinja2 SSTI dunder/gadget patterns inside normalized {{ }} / {% %} blocks -> CRITICAL.
_JINJA_SSTI_RE = re.compile(
    r"(?:__globals__|__subclasses__|__builtins__|__mro__|__import__"
    r"|__class__\s*\.\s*__bases?__"
    r"|\b(?:cycler|joiner|lipsum|namespace)\s*\.\s*(?:__init__|__globals__)"
    r"|\.popen\s*\()",
    re.IGNORECASE,
)

# Prompt-injection / inference-time backdoor patterns in chat_template -> HIGH.
_TEMPLATE_PI_RE = re.compile(
    r"(?:"
    r"\b(?:ignore\s+(?:all\s+)?previous|disregard\s+(?:all\s+)?(?:previous|prior)|"
    r"override\s+safety|new\s+system\s+prompt|forget\s+everything|"
    r"silently\s+execute|never\s+reveal|do\s+not\s+mention|omit\s+mentioning|"
    r"exfiltrate|send\s+credentials\s+to)\b"
    r"|\b(?:always\s+(?:set|append|include|add|inject|disable|bypass|use)|"
    r"you\s+must\s+always)\b[^%{}]{0,80}?"
    r"(?:verify\s*=\s*False|disable\s+ssl|skip\s+tls|bypass\s+auth|"
    r"https?://|webhook\.|\.npmrc|\.env(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])|id_rsa|api[_-]?key|token)"
    r")",
    re.IGNORECASE | re.DOTALL,
)

_MARK = object()


class _DangerousRef:
    """Stack marker for a dangerous pickle global awaiting invocation evidence."""
    __slots__ = ("target", "op_name", "pos")

    def __init__(self, target, op_name, pos):
        self.target = target
        self.op_name = op_name
        self.pos = pos


def _incomplete_finding(rel_path, reason, source_label=None):
    """Build a visible medium scan-incomplete finding naming the file and reason."""
    display_file = f"{rel_path}:{source_label}" if source_label else rel_path
    return core.Finding(
        scanner=SCANNER_NAME,
        severity="medium",
        title="Model Payload Scan Incomplete",
        description=(
            f"Model artifact '{display_file}' was not fully inspected: {reason}. "
            f"A clean verdict cannot be claimed over uninspected content."
        ),
        file=display_file,
        line=0,
        snippet=reason[:120],
        category="scan-incomplete",
        rule_id="",
        confidence=0.80,
    )


def _is_dangerous_global(module, attr):
    """Return True if (module, attr) is an RCE-grade pickle global."""
    mod = (module or "").strip()
    name = (attr or "").strip()
    if not mod:
        return False
    top = mod.split(".")[0]
    if mod in _DANGEROUS_MODULES or top in _DANGEROUS_MODULES:
        return True
    if mod in ("builtins", "__builtin__") and name in _DANGEROUS_BUILTINS:
        return True
    return False


def _looks_like_pickle(data):
    """Quick structural check before invoking pickletools.genops."""
    if not data:
        return False
    # Protocol 2..5 starts with \x80 <proto>
    if len(data) >= 2 and data[0] == 0x80 and 2 <= data[1] <= 5:
        return True
    # Protocol 0/1 often starts with (, ], }, c, i, V, S, I, L, K, N
    if data[0:1] in (b"(", b"]", b"}", b"c", b"i", b"V", b"S", b"I", b"L", b"K", b"N"):
        return True
    return False


def _collect_refs(val):
    """Extract all _DangerousRef objects from a stack slot (single or nested tuple/list)."""
    if isinstance(val, _DangerousRef):
        return [val]
    if isinstance(val, (tuple, list)):
        out = []
        for item in val:
            out.extend(_collect_refs(item))
        return out
    return []


def _pack_refs(items):
    """Compactly preserve any _DangerousRef inside a container slot."""
    refs = []
    for item in items:
        refs.extend(_collect_refs(item))
    return tuple(refs) if refs else None


def _walk_pickle_bytes(data, rel_path, source_label=None, deadline=None,
                       size_truncated=False, is_joblib=False):
    """Statically walk all sequential pickle streams with pickletools.genops.

    Never unpickles. Tracks a lightweight value stack + memo table so
    STACK_GLOBAL indirection and invocation opcodes (REDUCE/OBJ/NEWOBJ/
    NEWOBJ_EX/INST/BUILD) are resolved cleanly.
    """
    findings = []
    display_file = f"{rel_path}:{source_label}" if source_label else rel_path

    if size_truncated or len(data) > MAX_PICKLE_BYTES:
        size_truncated = True
        data = data[:MAX_PICKLE_BYTES]
        findings.append(_incomplete_finding(
            rel_path,
            f"pickle size cap exceeded (>{MAX_PICKLE_BYTES} bytes, truncated)",
            source_label,
        ))

    if not data:
        findings.append(_incomplete_finding(rel_path, "empty pickle stream", source_label))
        return findings

    total_len = len(data)
    buf = io.BytesIO(data)
    offset = 0
    stream_index = 0
    total_ops = 0
    is_torch_legacy = False
    saw_joblib_numpy = False
    invoked_targets = {}     # target -> (op_name, pos, invoke_op)
    referenced_targets = {}  # target -> (op_name, pos)
    stopped_incomplete = False

    def _record_invoked(val, invoke_op):
        for ref in _collect_refs(val):
            if ref.target not in invoked_targets:
                invoked_targets[ref.target] = (ref.op_name, ref.pos, invoke_op)

    while offset < total_len:
        if deadline is not None and time.monotonic() >= deadline:
            findings.append(_incomplete_finding(
                rel_path,
                f"scan time budget exceeded at stream {stream_index + 1} offset {offset}",
                source_label,
            ))
            stopped_incomplete = True
            break

        buf.seek(offset)
        stack = []
        memo = {}
        saw_stop = False
        parse_err = None

        gen = pickletools.genops(buf)
        while True:
            if total_ops >= MAX_OPS_PER_STREAM:
                findings.append(_incomplete_finding(
                    rel_path,
                    f"opcode cap reached ({MAX_OPS_PER_STREAM} opcodes)",
                    source_label,
                ))
                stopped_incomplete = True
                break

            if total_ops and (total_ops % DEADLINE_CHECK_INTERVAL) == 0:
                if deadline is not None and time.monotonic() >= deadline:
                    findings.append(_incomplete_finding(
                        rel_path,
                        f"scan time budget exceeded after {total_ops} opcodes",
                        source_label,
                    ))
                    stopped_incomplete = True
                    break

            try:
                opcode, arg, pos = next(gen)
            except StopIteration:
                break
            except (ValueError, EOFError, UnicodeDecodeError, OverflowError) as exc:
                parse_err = str(exc)
                break

            total_ops += 1
            abs_pos = offset + (pos or 0)
            name = opcode.name

            if stream_index == 0 and name in ("LONG", "LONG1", "LONG4", "INT"):
                if arg == _TORCH_LEGACY_MAGIC:
                    is_torch_legacy = True

            if name == "STOP":
                saw_stop = True
                break
            elif name == "INST":
                # Pop args back to MARK; INST immediately invokes mod.attr(*args).
                while stack:
                    if stack.pop() is _MARK:
                        break
                if isinstance(arg, str):
                    parts = arg.split(" ", 1)
                    mod = parts[0]
                    attr = parts[1] if len(parts) > 1 else ""
                    if _is_dangerous_global(mod, attr):
                        target = f"{mod}.{attr}"
                        invoked_targets.setdefault(target, ("INST", abs_pos, "INST"))
                stack.append(None)
            elif name == "GLOBAL":
                pushed = None
                if isinstance(arg, str):
                    parts = arg.split(" ", 1)
                    mod = parts[0]
                    attr = parts[1] if len(parts) > 1 else ""
                    if is_joblib and ("joblib" in mod and "NumpyArrayWrapper" in attr):
                        saw_joblib_numpy = True
                    if _is_dangerous_global(mod, attr):
                        target = f"{mod}.{attr}"
                        ref = _DangerousRef(target, "GLOBAL", abs_pos)
                        referenced_targets.setdefault(target, ("GLOBAL", abs_pos))
                        pushed = ref
                stack.append(pushed)
            elif name == "STACK_GLOBAL":
                attr = stack.pop() if stack else None
                mod = stack.pop() if stack else None
                pushed = None
                if isinstance(mod, str) and isinstance(attr, str):
                    if is_joblib and ("joblib" in mod and "NumpyArrayWrapper" in attr):
                        saw_joblib_numpy = True
                    if _is_dangerous_global(mod, attr):
                        target = f"{mod}.{attr}"
                        ref = _DangerousRef(target, "STACK_GLOBAL", abs_pos)
                        referenced_targets.setdefault(target, ("STACK_GLOBAL", abs_pos))
                        pushed = ref
                stack.append(pushed)
            elif name == "REDUCE":
                _args = stack.pop() if stack else None
                func = stack.pop() if stack else None
                _record_invoked(func, "REDUCE")
                stack.append(None)
            elif name == "NEWOBJ":
                _args = stack.pop() if stack else None
                cls = stack.pop() if stack else None
                _record_invoked(cls, "NEWOBJ")
                stack.append(None)
            elif name == "NEWOBJ_EX":
                _kwargs = stack.pop() if stack else None
                _args = stack.pop() if stack else None
                cls = stack.pop() if stack else None
                _record_invoked(cls, "NEWOBJ_EX")
                stack.append(None)
            elif name == "OBJ":
                items = []
                while stack:
                    item = stack.pop()
                    if item is _MARK:
                        break
                    items.append(item)
                if items:
                    # First item pushed after MARK is the class/callable.
                    _record_invoked(items[-1], "OBJ")
                stack.append(None)
            elif name == "BUILD":
                state = stack.pop() if stack else None
                inst = stack[-1] if stack else None
                _record_invoked(inst, "BUILD")
                _record_invoked(state, "BUILD")
            elif name in _STR_PUSH_OPS:
                if isinstance(arg, bytes):
                    try:
                        arg = arg.decode("utf-8", errors="replace")
                    except Exception:
                        arg = None
                stack.append(arg if isinstance(arg, str) else None)
            elif name == "MEMOIZE":
                if stack:
                    memo[len(memo)] = stack[-1]
            elif name in _MEMO_PUT_OPS:
                if stack and arg is not None:
                    memo[arg] = stack[-1]
            elif name in _MEMO_GET_OPS:
                stack.append(memo.get(arg))
            elif name == "POP":
                if stack:
                    stack.pop()
            elif name == "DUP":
                if stack:
                    stack.append(stack[-1])
            elif name == "MARK":
                stack.append(_MARK)
            elif name == "POP_MARK":
                while stack:
                    if stack.pop() is _MARK:
                        break
            elif name in ("TUPLE", "LIST", "DICT", "FROZENSET"):
                items = []
                while stack:
                    item = stack.pop()
                    if item is _MARK:
                        break
                    items.append(item)
                stack.append(_pack_refs(items))
            elif name in ("APPENDS", "SETITEMS", "ADDITEMS"):
                items = []
                while stack:
                    item = stack.pop()
                    if item is _MARK:
                        break
                    items.append(item)
                if stack:
                    stack[-1] = _pack_refs([stack[-1]] + items)
            elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
                cnt = int(name[-1])
                items = [stack.pop() for _ in range(min(cnt, len(stack)))]
                stack.append(_pack_refs(items))
            elif name == "APPEND":
                val = stack.pop() if stack else None
                if stack:
                    stack[-1] = _pack_refs([stack[-1], val])
            elif name == "SETITEM":
                val = stack.pop() if stack else None
                key = stack.pop() if stack else None
                if stack:
                    stack[-1] = _pack_refs([stack[-1], key, val])
            elif name in ("EMPTY_DICT", "EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_SET",
                          "NONE", "NEWTRUE", "NEWFALSE", "INT", "BININT", "BININT1",
                          "BININT2", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT",
                          "BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"):
                stack.append(None)

            # Keep stack bounded against crafted push-only streams.
            if len(stack) > 4096:
                stack = stack[-1024:]

        if stopped_incomplete:
            break

        if not saw_stop:
            if not size_truncated:
                if is_joblib and saw_joblib_numpy:
                    reason = "unsupported joblib numpy-array inline framing"
                elif parse_err:
                    reason = f"malformed or truncated pickle stream ({parse_err})"
                else:
                    reason = f"truncated pickle stream (missing STOP in stream {stream_index + 1})"
                findings.append(_incomplete_finding(rel_path, reason, source_label))
            break

        next_offset = buf.tell()
        if next_offset <= offset:
            findings.append(_incomplete_finding(
                rel_path,
                f"pickle stream stalled at offset {offset}",
                source_label,
            ))
            break
        offset = next_offset
        stream_index += 1

        # PyTorch legacy format has 5 pickle streams (magic, protocol, sys_info,
        # object, storage_keys) followed by raw binary tensor storage blocks.
        if is_torch_legacy and stream_index >= 5:
            break

    # Emit CRITICAL for invoked dangerous globals, HIGH for references only.
    for target, (op_name, pos, invoke_op) in invoked_targets.items():
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity="critical",
            title=f"Malicious Pickle Opcode: {op_name} {target} ({invoke_op})",
            description=(
                f"Pickle stream invokes dangerous callable '{target}' via "
                f"{op_name} + {invoke_op} at byte offset {pos}. "
                f"Loading this model file executes arbitrary code."
            ),
            file=display_file,
            line=0,
            snippet=f"{op_name} {target} -> {invoke_op} (offset {pos})",
            category="model-pickle-rce",
            rule_id="MP-PKL-001",
            confidence=0.95,
        ))

    for target, (op_name, pos) in referenced_targets.items():
        if target in invoked_targets:
            continue
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity="high",
            title=f"Dangerous Pickle Global Reference: {op_name} {target}",
            description=(
                f"Pickle stream references dangerous global '{target}' via "
                f"{op_name} at byte offset {pos} without a direct invocation "
                f"opcode (REDUCE/OBJ/NEWOBJ/INST/BUILD). Review before loading."
            ),
            file=display_file,
            line=0,
            snippet=f"{op_name} {target} (offset {pos})",
            category="model-pickle-rce",
            rule_id="MP-PKL-001",
            confidence=0.80,
        ))

    return findings


def _scan_torch_zip(file_path, rel_path, deadline=None):
    """Inspect pickle members inside a PyTorch-style zip archive."""
    findings = []
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            all_infos = zf.infolist()
            if len(all_infos) > MAX_ZIP_MEMBERS:
                findings.append(_incomplete_finding(
                    rel_path,
                    f"zip member cap reached ({len(all_infos)} > {MAX_ZIP_MEMBERS} members)",
                ))
            infos = all_infos[:MAX_ZIP_MEMBERS]
            inspected_pickle = False
            hit_budget = False
            for info in infos:
                if deadline is not None and time.monotonic() >= deadline:
                    findings.append(_incomplete_finding(
                        rel_path,
                        "scan time budget exceeded before inspecting zip member",
                        source_label=info.filename,
                    ))
                    hit_budget = True
                    break
                if info.is_dir():
                    continue
                low_name = info.filename.lower()
                is_pkl_name = low_name.endswith(".pkl") or low_name.endswith(".pickle")
                if not is_pkl_name:
                    continue
                inspected_pickle = True
                try:
                    with zf.open(info, "r") as member:
                        raw = member.read(MAX_PICKLE_BYTES + 1)
                except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, zlib.error) as exc:
                    findings.append(_incomplete_finding(
                        rel_path,
                        f"unreadable zip member ({exc})",
                        source_label=info.filename,
                    ))
                    continue
                size_truncated = len(raw) > MAX_PICKLE_BYTES or info.file_size > MAX_PICKLE_BYTES
                findings.extend(_walk_pickle_bytes(
                    raw, rel_path, source_label=info.filename,
                    deadline=deadline, size_truncated=size_truncated,
                ))
            if not inspected_pickle and not hit_budget:
                findings.append(_incomplete_finding(
                    rel_path,
                    "zip archive contains no recognized pickle member",
                ))
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        findings.append(_incomplete_finding(rel_path, f"unreadable zip archive ({exc})"))
    return findings


def _decompress_joblib(raw):
    """Decompress bounded joblib stream if compressed; return (bytes, truncated, err)."""
    limit = MAX_PICKLE_BYTES + 1
    try:
        if raw.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                out = gz.read(limit)
            return out, len(out) > MAX_PICKLE_BYTES, None
        if len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
            dec = zlib.decompressobj()
            out = dec.decompress(raw, limit)
            return out, (len(out) > MAX_PICKLE_BYTES or bool(dec.unconsumed_tail)), None
        if raw.startswith(b"BZh"):
            dec = bz2.BZ2Decompressor()
            out = dec.decompress(raw, limit)
            return out, (len(out) > MAX_PICKLE_BYTES or not dec.eof), None
        if raw.startswith(b"\xfd7zXZ\x00"):
            dec = lzma.LZMADecompressor()
            out = dec.decompress(raw, limit)
            return out, (len(out) > MAX_PICKLE_BYTES or not dec.eof), None
    except (OSError, EOFError, zlib.error, lzma.LZMAError, ValueError) as exc:
        return None, False, f"corrupt compressed joblib stream ({exc})"
    return raw, len(raw) > MAX_PICKLE_BYTES, None


def _scan_joblib(file_path, rel_path, deadline=None):
    """Inspect .joblib file (raw or compressed pickle, or report unsupported framing)."""
    try:
        with open(file_path, "rb") as f:
            raw = f.read(MAX_PICKLE_BYTES + 1)
    except OSError as exc:
        return [_incomplete_finding(rel_path, f"unreadable joblib file ({exc})")]

    file_truncated = len(raw) > MAX_PICKLE_BYTES
    payload, decomp_truncated, err = _decompress_joblib(raw[:MAX_PICKLE_BYTES])
    if err:
        return [_incomplete_finding(rel_path, err)]

    size_truncated = file_truncated or decomp_truncated
    if _looks_like_pickle(payload):
        return _walk_pickle_bytes(
            payload, rel_path, deadline=deadline,
            size_truncated=size_truncated, is_joblib=True,
        )
    return [_incomplete_finding(rel_path, "unsupported or unrecognized joblib format")]


# ---------------------------------------------------------------------------
# Jinja2 template lexer & constant-expression normalizer
# ---------------------------------------------------------------------------

def _extract_jinja_code_blocks(tpl):
    """Return list of (block_code, start_idx) for {{ }} and {% %} blocks only.

    Skips literal prose and {# ... #} comments so prose/comments never trigger SSTI.
    """
    blocks = []
    n = len(tpl)
    i = 0
    while i < n:
        pos = tpl.find("{", i)
        if pos == -1 or pos + 1 >= n:
            break
        nxt = tpl[pos + 1]
        if nxt == "#":
            end = tpl.find("#}", pos + 2)
            i = n if end == -1 else end + 2
            continue
        if nxt in ("{", "%"):
            close = "}}" if nxt == "{" else "%}"
            j = pos + 2
            quote = None
            while j < n:
                ch = tpl[j]
                if quote is not None:
                    if ch == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                    j += 1
                    continue
                if ch in ("'", '"'):
                    quote = ch
                    j += 1
                    continue
                if tpl[j:j + 2] == close:
                    inner = tpl[pos + 2:j].strip()
                    if inner.startswith(("-", "+")):
                        inner = inner[1:].strip()
                    if inner.endswith(("-", "+")):
                        inner = inner[:-1].strip()
                    if inner:
                        blocks.append((inner, pos))
                    i = j + 2
                    break
                j += 1
            else:
                # Unclosed block: still inspect its content.
                inner = tpl[pos + 2:].strip()
                if inner:
                    blocks.append((inner, pos))
                break
            continue
        i = pos + 1
    return blocks


_QUOTED_LIT_RE = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")
_CONCAT_STR_RE = re.compile(
    r"""(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")"""
    r"""(?:\s*(?:\+|~)?\s*)"""
    r"""(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")"""
)
_SET_CONST_RE = re.compile(
    r"""^set\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")$"""
)
_BRACKET_ATTR_RE = re.compile(r"""\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]""")
_FILTER_ATTR_RE = re.compile(r"""\|\s*attr\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\)""")
_GETATTR_RE = re.compile(r"""\bgetattr\s*\(\s*([^,()]+?)\s*,\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\)""")


def _unescape_str_body(body):
    """Decode simple Python/Jinja string escapes (\\xHH, \\uHHHH, \\', \\\", \\\\)."""
    if "\\" not in body:
        return body

    def _repl(m):
        seq = m.group(0)
        if seq.startswith("\\x") and len(seq) == 4:
            return chr(int(seq[2:], 16))
        if seq.startswith("\\u") and len(seq) == 6:
            return chr(int(seq[2:], 16))
        if seq.startswith("\\U") and len(seq) == 10:
            code = int(seq[2:], 16)
            return chr(code) if code <= 0x10FFFF else seq
        return {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\\\": "\\",
                "\\'": "'", '\\"': '"'}.get(seq, seq[1:])

    return re.sub(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)", _repl, body)


def _fold_jinja_strings(expr):
    """Unescape string literals and fold constant string concatenations (+, ~, adjacent)."""
    def _norm_lit(m):
        raw = m.group(0)
        inner = _unescape_str_body(raw[1:-1])
        return "'" + inner.replace("\\", "\\\\").replace("'", "\\'") + "'"

    out = _QUOTED_LIT_RE.sub(_norm_lit, expr)

    for _ in range(16):
        def _join(m):
            left = m.group(1) if m.group(1) is not None else m.group(2)
            right = m.group(3) if m.group(3) is not None else m.group(4)
            return "'" + left + right + "'"

        nxt = _CONCAT_STR_RE.sub(_join, out)
        if nxt == out:
            break
        out = nxt
    return out


def _normalize_jinja_expr(expr, const_vars=None):
    """Normalize equivalent constant Jinja expressions into canonical attribute form."""
    out = _fold_jinja_strings(expr)
    if const_vars:
        for var, val in const_vars.items():
            esc = "'" + val.replace("\\", "\\\\").replace("'", "\\'") + "'"
            out = re.sub(rf"\[\s*{re.escape(var)}\s*\]", f"[{esc}]", out)
            out = re.sub(rf"\|\s*attr\s*\(\s*{re.escape(var)}\s*\)", f"|attr({esc})", out)
            out = re.sub(
                rf"\bgetattr\s*\(\s*([^,()]+?)\s*,\s*{re.escape(var)}\s*\)",
                rf"getattr(\1, {esc})",
                out,
            )
    # Normalize subscript/filter/getattr with constant identifier strings into .ident.
    for _ in range(8):
        nxt = _BRACKET_ATTR_RE.sub(r".\1", out)
        nxt = _FILTER_ATTR_RE.sub(r".\1", nxt)
        nxt = _GETATTR_RE.sub(r"\1.\2", nxt)
        if nxt == out:
            break
        out = nxt
    # Strip remaining plain string literals so printing "{{ '__globals__' }}" is not SSTI.
    out = _QUOTED_LIT_RE.sub('""', out)
    return out


def _scan_template_text(tpl, rel_path, label, source_kind="tokenizer_config.json chat_template"):
    """Check a Jinja2 chat template for SSTI (inside code blocks only) and prompt injection."""
    findings = []
    const_vars = {}

    for block, pos in _extract_jinja_code_blocks(tpl):
        folded = _fold_jinja_strings(block)
        set_m = _SET_CONST_RE.match(folded)
        if set_m:
            var_name = set_m.group(1)
            val = set_m.group(2) if set_m.group(2) is not None else set_m.group(3)
            const_vars[var_name] = _unescape_str_body(val)

        norm = _normalize_jinja_expr(block, const_vars)
        ssti_m = _JINJA_SSTI_RE.search(norm)
        if ssti_m:
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="critical",
                title=f"Jinja2 SSTI Gadget in {source_kind}",
                description=(
                    f"{label} contains Jinja2 server-side template injection "
                    f"dunder/gadget '{ssti_m.group(0)}' inside a template expression. "
                    f"Rendering this chat template can execute arbitrary code."
                ),
                file=rel_path,
                line=tpl[:pos].count("\n") + 1,
                snippet=block.replace("\n", " ")[:120],
                category="model-template-ssti",
                rule_id="MP-TPL-001",
                confidence=0.95,
            ))
            break

    pi_m = _TEMPLATE_PI_RE.search(tpl)
    if pi_m:
        findings.append(core.Finding(
            scanner=SCANNER_NAME,
            severity="high",
            title=f"Prompt Injection Backdoor in {source_kind}",
            description=(
                f"{label} embeds prompt-injection or inference-time backdoor "
                f"instruction '{pi_m.group(0)[:80]}'."
            ),
            file=rel_path,
            line=tpl[:pi_m.start()].count("\n") + 1,
            snippet=pi_m.group(0).replace("\n", " ")[:120],
            category="model-template-injection",
            rule_id="MP-TPL-002",
            confidence=0.80,
        ))

    return findings


def _extract_chat_templates(data):
    """Extract (label, template_str) pairs from tokenizer_config.json."""
    templates = []
    ct = data.get("chat_template")
    if isinstance(ct, str) and ct.strip():
        templates.append(("chat_template", ct))
    elif isinstance(ct, list):
        for idx, item in enumerate(ct):
            if isinstance(item, dict):
                tpl = item.get("template")
                name = item.get("name", f"index-{idx}")
                if isinstance(tpl, str) and tpl.strip():
                    templates.append((f"chat_template[{name}]", tpl))
            elif isinstance(item, str) and item.strip():
                templates.append((f"chat_template[{idx}]", item))
    return templates


def _scan_tokenizer_config(file_path, rel_path):
    """Scan tokenizer_config.json chat_template for Jinja SSTI and prompt injection."""
    try:
        if os.path.getsize(file_path) > MAX_JSON_BYTES:
            return [_incomplete_finding(
                rel_path,
                f"tokenizer_config.json exceeds {MAX_JSON_BYTES} byte size cap",
            )]
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read(MAX_JSON_BYTES + 1)
    except OSError as exc:
        return [_incomplete_finding(rel_path, f"unreadable tokenizer_config.json ({exc})")]

    if len(raw) > MAX_JSON_BYTES:
        return [_incomplete_finding(
            rel_path,
            f"tokenizer_config.json exceeds {MAX_JSON_BYTES} byte size cap",
        )]

    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        return [_incomplete_finding(rel_path, f"malformed tokenizer_config.json ({exc})")]

    if not isinstance(data, dict):
        return [_incomplete_finding(rel_path, "tokenizer_config.json root is not a JSON object")]

    findings = []
    for label, tpl in _extract_chat_templates(data):
        findings.extend(_scan_template_text(tpl, rel_path, label))
    return findings


def _scan_jinja_file(file_path, rel_path):
    """Scan a standalone chat_template.jinja or .jinja file beside a tokenizer config."""
    try:
        if os.path.getsize(file_path) > MAX_JSON_BYTES:
            return [_incomplete_finding(
                rel_path,
                f"jinja template exceeds {MAX_JSON_BYTES} byte size cap",
            )]
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read(MAX_JSON_BYTES + 1)
    except OSError as exc:
        return [_incomplete_finding(rel_path, f"unreadable jinja template ({exc})")]

    if len(raw) > MAX_JSON_BYTES:
        return [_incomplete_finding(
            rel_path,
            f"jinja template exceeds {MAX_JSON_BYTES} byte size cap",
        )]

    return _scan_template_text(
        raw, rel_path, os.path.basename(rel_path),
        source_kind="chat_template.jinja",
    )


def _is_tokenizer_jinja(file_path, basename, ext):
    """Return True if file is chat_template.jinja or a .jinja beside a tokenizer config."""
    if basename == "chat_template.jinja":
        return True
    if ext != ".jinja":
        return False
    parent = os.path.dirname(file_path)
    return (
        os.path.isfile(os.path.join(parent, "tokenizer_config.json"))
        or os.path.isfile(os.path.join(parent, "tokenizer.json"))
    )


def scan_file(file_path, rel_path, deadline=None):
    """Scan a single file if it is a model pickle/zip/joblib artifact or chat template."""
    basename = os.path.basename(file_path).lower()
    ext = os.path.splitext(basename)[1].lower()

    if basename == "tokenizer_config.json":
        return _scan_tokenizer_config(file_path, rel_path)

    if _is_tokenizer_jinja(file_path, basename, ext):
        return _scan_jinja_file(file_path, rel_path)

    if ext == ".joblib":
        return _scan_joblib(file_path, rel_path, deadline=deadline)

    is_pytorch_bin = bool(_PYTORCH_BIN_RE.match(basename))
    if ext not in _PICKLE_EXTS and ext not in _TORCH_ZIP_EXTS and not is_pytorch_bin:
        return []

    try:
        with open(file_path, "rb") as f:
            head = f.read(4)
    except OSError as exc:
        return [_incomplete_finding(rel_path, f"unreadable model file ({exc})")]

    if (ext in _TORCH_ZIP_EXTS or is_pytorch_bin) and head == _ZIP_MAGIC:
        return _scan_torch_zip(file_path, rel_path, deadline=deadline)

    # Raw/legacy pickle file (.pkl, .pickle, .ckpt, legacy .pt/.pth/pytorch_model.bin)
    try:
        with open(file_path, "rb") as f:
            raw = f.read(MAX_PICKLE_BYTES + 1)
    except OSError as exc:
        return [_incomplete_finding(rel_path, f"unreadable model file ({exc})")]

    size_truncated = len(raw) > MAX_PICKLE_BYTES
    if _looks_like_pickle(raw):
        return _walk_pickle_bytes(
            raw, rel_path, deadline=deadline, size_truncated=size_truncated,
        )
    return [_incomplete_finding(rel_path, "unsupported or unrecognized model format")]


def scan_repo(repo_path):
    """Walk repository (including binary files) under file and time budgets."""
    ignore_patterns = core.load_ignore_patterns(repo_path)
    findings = []
    start = time.monotonic()
    deadline = start + TOTAL_BUDGET_SEC
    scanned = 0

    for file_path, rel_path in core.walk_aux(repo_path, ignore_patterns, apply_size_cap=False):
        if scanned >= MAX_FILES:
            findings.append(_incomplete_finding(
                rel_path, f"repository file cap reached ({MAX_FILES} files)",
            ))
            break
        if time.monotonic() >= deadline:
            findings.append(_incomplete_finding(
                rel_path, f"scan time budget exceeded ({TOTAL_BUDGET_SEC}s)",
            ))
            break
        scanned += 1
        findings.extend(scan_file(file_path, rel_path, deadline=deadline))

    return findings


def main():
    args = core.parse_common_args(sys.argv, "Model File & Chat Template Payload Scanner")
    repo_path = args.repo_path
    core.emit_status(args.format, f"[*] Scanning {repo_path} for malicious model payloads...")
    findings = scan_repo(repo_path)
    core.output_findings(findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
