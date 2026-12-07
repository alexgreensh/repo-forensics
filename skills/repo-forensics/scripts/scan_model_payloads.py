#!/usr/bin/env python3
"""
scan_model_payloads.py - ML Model Artifact & Chat Template Payload Scanner

Static-only inspection (never unpickles, never imports torch) of:
1. Python pickle opcode streams in .pkl, .pickle, .ckpt and pickle members
   inside .pt / .pth / .ckpt zip archives via pickletools.genops().
   Flags GLOBAL / STACK_GLOBAL / INST resolving to dangerous execution
   modules or builtins (os, posix, nt, subprocess, builtins eval/exec/
   __import__/getattr, socket, webbrowser, runpy, etc.) as CRITICAL.
2. Hugging Face tokenizer_config.json chat_template fields:
   - Jinja2 SSTI dunder/gadget traversal (__globals__, __subclasses__,
     __builtins__, __mro__, cycler/joiner/lipsum globals, popen) -> CRITICAL.
   - Prompt-injection / inference-time backdoor text inside templates -> HIGH.

Python 3.8+, stdlib only. Enforces file-size, opcode-count, zip-member, and
wall-clock time budgets.
"""

import io
import json
import os
import pickletools
import re
import sys
import time
import zipfile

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

_PICKLE_EXTS = frozenset({".pkl", ".pickle", ".ckpt"})
_TORCH_ZIP_EXTS = frozenset({".pt", ".pth", ".ckpt"})
_ZIP_MAGIC = b"PK\x03\x04"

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

# Jinja2 SSTI dunder/gadget patterns inside chat_template -> CRITICAL.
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
    r"https?://|webhook\.|\.npmrc|\.env\b|id_rsa|api[_-]?key|token)"
    r")",
    re.IGNORECASE | re.DOTALL,
)

_MARK = object()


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
    # Protocol 0/1 often starts with (, ], }, c, i, V, S, I, K, N
    if data[0:1] in (b"(", b"]", b"}", b"c", b"i", b"V", b"S", b"K", b"N"):
        return True
    return False


def _walk_pickle_bytes(data, rel_path, source_label=None):
    """Statically walk pickle opcodes with pickletools.genops (never unpickles).

    Tracks a lightweight value stack + memo table so STACK_GLOBAL with direct
    strings or BINGET/MEMOIZE indirection resolves cleanly.
    """
    findings = []
    if not data:
        return findings

    capped = data[:MAX_PICKLE_BYTES]
    stack = []
    memo = {}
    seen_targets = set()
    ops_seen = 0
    display_file = f"{rel_path}:{source_label}" if source_label else rel_path

    gen = pickletools.genops(io.BytesIO(capped))
    while ops_seen < MAX_OPS_PER_STREAM:
        try:
            opcode, arg, pos = next(gen)
        except StopIteration:
            break
        except (ValueError, EOFError, UnicodeDecodeError, OverflowError):
            # Malformed or truncated tail after a payload: keep any hits found so far.
            break

        ops_seen += 1
        name = opcode.name

        if name in ("GLOBAL", "INST"):
            if isinstance(arg, str):
                parts = arg.split(" ", 1)
                mod = parts[0]
                attr = parts[1] if len(parts) > 1 else ""
                if _is_dangerous_global(mod, attr):
                    target = f"{mod}.{attr}"
                    if target not in seen_targets:
                        seen_targets.add(target)
                        findings.append(core.Finding(
                            scanner=SCANNER_NAME,
                            severity="critical",
                            title=f"Malicious Pickle Opcode: {name} {target}",
                            description=(
                                f"Pickle stream contains {name} resolving to "
                                f"dangerous callable '{target}' at byte offset {pos}. "
                                f"Loading this model file executes arbitrary code."
                            ),
                            file=display_file,
                            line=0,
                            snippet=f"{name} {target} (offset {pos})",
                            category="model-pickle-rce",
                            rule_id="MP-PKL-001",
                            confidence=0.95,
                        ))
            stack.append(None)
        elif name == "STACK_GLOBAL":
            attr = stack.pop() if stack else None
            mod = stack.pop() if stack else None
            if isinstance(mod, str) and isinstance(attr, str) and _is_dangerous_global(mod, attr):
                target = f"{mod}.{attr}"
                if target not in seen_targets:
                    seen_targets.add(target)
                    findings.append(core.Finding(
                        scanner=SCANNER_NAME,
                        severity="critical",
                        title=f"Malicious Pickle Opcode: STACK_GLOBAL {target}",
                        description=(
                            f"Pickle stream contains STACK_GLOBAL resolving to "
                            f"dangerous callable '{target}' at byte offset {pos}. "
                            f"Loading this model file executes arbitrary code."
                        ),
                        file=display_file,
                        line=0,
                        snippet=f"STACK_GLOBAL {target} (offset {pos})",
                        category="model-pickle-rce",
                        rule_id="MP-PKL-001",
                        confidence=0.95,
                    ))
            stack.append(None)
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
        elif name in ("TUPLE", "LIST", "DICT", "FROZENSET", "APPENDS", "SETITEMS", "ADDITEMS"):
            while stack:
                if stack.pop() is _MARK:
                    break
            if name in ("TUPLE", "LIST", "DICT", "FROZENSET"):
                stack.append(None)
        elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            cnt = int(name[-1])
            for _ in range(min(cnt, len(stack))):
                stack.pop()
            stack.append(None)
        elif name in ("REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX", "APPEND", "SETITEM"):
            if len(stack) >= 2:
                stack.pop()
                stack.pop()
                stack.append(None)
        elif name in ("EMPTY_DICT", "EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_SET",
                      "NONE", "NEWTRUE", "NEWFALSE", "INT", "BININT", "BININT1",
                      "BININT2", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT",
                      "BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"):
            stack.append(None)

        # Keep stack bounded against crafted push-only streams.
        if len(stack) > 4096:
            stack = stack[-1024:]

    return findings


def _scan_torch_zip(file_path, rel_path):
    """Inspect pickle members inside a PyTorch-style .pt/.pth/.ckpt zip archive."""
    findings = []
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()[:MAX_ZIP_MEMBERS]
            for info in infos:
                if info.is_dir():
                    continue
                low_name = info.filename.lower()
                is_pkl_name = low_name.endswith(".pkl") or low_name.endswith(".pickle")
                if not is_pkl_name:
                    continue
                if info.file_size > MAX_PICKLE_BYTES:
                    # Read bounded prefix so oversized members cannot OOM.
                    with zf.open(info, "r") as member:
                        raw = member.read(MAX_PICKLE_BYTES)
                else:
                    with zf.open(info, "r") as member:
                        raw = member.read(MAX_PICKLE_BYTES)
                findings.extend(_walk_pickle_bytes(raw, rel_path, source_label=info.filename))
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return findings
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
    findings = []
    try:
        if os.path.getsize(file_path) > MAX_JSON_BYTES:
            return findings
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read(MAX_JSON_BYTES)
    except OSError:
        return findings

    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return findings

    if not isinstance(data, dict):
        return findings

    for label, tpl in _extract_chat_templates(data):
        ssti_m = _JINJA_SSTI_RE.search(tpl)
        if ssti_m:
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="critical",
                title="Jinja2 SSTI Gadget in tokenizer_config.json chat_template",
                description=(
                    f"{label} contains Jinja2 server-side template injection "
                    f"dunder/gadget '{ssti_m.group(0)}'. Rendering this chat "
                    f"template can execute arbitrary code."
                ),
                file=rel_path,
                line=0,
                snippet=tpl[max(0, ssti_m.start() - 20):ssti_m.end() + 40].replace("\n", " ")[:120],
                category="model-template-ssti",
                rule_id="MP-TPL-001",
                confidence=0.95,
            ))

        pi_m = _TEMPLATE_PI_RE.search(tpl)
        if pi_m:
            findings.append(core.Finding(
                scanner=SCANNER_NAME,
                severity="high",
                title="Prompt Injection Backdoor in tokenizer_config.json chat_template",
                description=(
                    f"{label} embeds prompt-injection or inference-time backdoor "
                    f"instruction '{pi_m.group(0)[:80]}'."
                ),
                file=rel_path,
                line=0,
                snippet=pi_m.group(0).replace("\n", " ")[:120],
                category="model-template-injection",
                rule_id="MP-TPL-002",
                confidence=0.80,
            ))

    return findings


def scan_file(file_path, rel_path):
    """Scan a single file if it is a model pickle/zip artifact or tokenizer_config.json."""
    basename = os.path.basename(file_path).lower()
    ext = os.path.splitext(basename)[1].lower()

    if basename == "tokenizer_config.json":
        return _scan_tokenizer_config(file_path, rel_path)

    if ext not in _PICKLE_EXTS and ext not in _TORCH_ZIP_EXTS:
        return []

    try:
        with open(file_path, "rb") as f:
            head = f.read(4)
    except OSError:
        return []

    if ext in _TORCH_ZIP_EXTS and head == _ZIP_MAGIC:
        return _scan_torch_zip(file_path, rel_path)

    # Raw pickle file (.pkl, .pickle, .ckpt, or legacy non-zip .pt/.pth)
    try:
        with open(file_path, "rb") as f:
            raw = f.read(MAX_PICKLE_BYTES)
    except OSError:
        return []

    if _looks_like_pickle(raw):
        return _walk_pickle_bytes(raw, rel_path)
    return []


def scan_repo(repo_path):
    """Walk repository (including binary files) under file and time budgets."""
    ignore_patterns = core.load_ignore_patterns(repo_path)
    findings = []
    start = time.monotonic()
    scanned = 0

    for file_path, rel_path in core.walk_aux(repo_path, ignore_patterns, apply_size_cap=False):
        if scanned >= MAX_FILES or (time.monotonic() - start) >= TOTAL_BUDGET_SEC:
            break
        scanned += 1
        findings.extend(scan_file(file_path, rel_path))

    return findings


def main():
    args = core.parse_common_args(sys.argv, "Model File & Chat Template Payload Scanner")
    repo_path = args.repo_path
    core.emit_status(args.format, f"[*] Scanning {repo_path} for malicious model payloads...")
    findings = scan_repo(repo_path)
    core.output_findings(findings, args.format, SCANNER_NAME)


if __name__ == "__main__":
    main()
