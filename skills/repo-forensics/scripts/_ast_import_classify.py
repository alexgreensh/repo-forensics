"""Helper for classifying importlib.import_module() arguments in scan_ast.py."""

import ast

_CONSTRUCT_CALLS = frozenset({
    "join", "chr", "decode", "b64decode", "b32decode", "b85decode", "a85decode",
    "urlsafe_b64decode", "fromhex", "unhexlify", "a2b_hex", "format",
    "replace", "translate", "eval", "exec", "getattr",
})
_ENV_FUNCS = frozenset({"getenv"})
_FILE_FUNCS = frozenset({"open", "input"})
_FILE_METHODS = frozenset({"read", "readline", "readlines", "read_text", "read_bytes"})
_NET_MODS = frozenset({"requests", "urllib", "httpx", "aiohttp", "socket", "http"})
_NET_FUNCS = frozenset({"urlopen", "fetch"})


def _is_dots_literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(node.value) and set(node.value) == {"."}
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return bool(node.s) and set(node.s) == {"."}
    return False


def _is_external_source(node):
    """True if AST node reads from env, network, file, or argv."""
    if isinstance(node, ast.Attribute):
        if node.attr == "environ" and isinstance(node.value, ast.Name) and node.value.id == "os":
            return True
        if node.attr == "argv" and isinstance(node.value, ast.Name) and node.value.id == "sys":
            return True
        if node.attr == "stdin" and isinstance(node.value, ast.Name) and node.value.id == "sys":
            return True
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in _FILE_FUNCS or func.id in _NET_FUNCS or func.id in _ENV_FUNCS:
                return True
        elif isinstance(func, ast.Attribute):
            if func.attr in _ENV_FUNCS or func.attr in _FILE_METHODS or func.attr in _NET_FUNCS:
                return True
            if isinstance(func.value, ast.Name) and func.value.id in _NET_MODS:
                return True
    return False


def _is_constructed_node(node):
    """True if AST node builds or decodes a string dynamically."""
    if isinstance(node, ast.BinOp):
        return True
    if isinstance(node, ast.Subscript):
        return True
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id in _CONSTRUCT_CALLS:
            return True
        if isinstance(func, ast.Attribute) and func.attr in _CONSTRUCT_CALLS:
            return True
    return False


def is_constructed_or_tainted(node, suspicious_names):
    """True when expr is constructed, decoded, external-input, or uses a suspicious name."""
    for sub in ast.walk(node):
        if _is_constructed_node(sub) or _is_external_source(sub):
            return True
        if isinstance(sub, ast.Name) and sub.id in suspicious_names:
            return True
    return False


def _target_names(target):
    names = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_target_names(elt))
    return names


def collect_suspicious_names(tree):
    """Collect variable names assigned from constructed, decoded, or external sources."""
    assignments = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and node.value is not None:
            for tgt in node.targets:
                assignments.append((_target_names(tgt), node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            assignments.append((_target_names(node.target), node.value))
        elif isinstance(node, ast.AugAssign):
            assignments.append((_target_names(node.target), node.value))
        elif hasattr(ast, "NamedExpr") and isinstance(node, ast.NamedExpr):
            assignments.append((_target_names(node.target), node.value))

    suspicious = set()
    changed = True
    while changed:
        changed = False
        for names, value in assignments:
            if not names:
                continue
            if is_constructed_or_tainted(value, suspicious):
                for name in names:
                    if name not in suspicious:
                        suspicious.add(name)
                        changed = True
    return suspicious


def is_relative_package_import(call_node, suspicious_names):
    """True for importlib.import_module('.' + plain_name, package=__package__)."""
    if not call_node.args:
        return False
    arg = call_node.args[0]
    if not (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add)):
        return False
    if not (_is_dots_literal(arg.left) and isinstance(arg.right, ast.Name)):
        return False
    if arg.right.id in suspicious_names:
        return False
    for kw in call_node.keywords:
        if (kw.arg == "package" and isinstance(kw.value, ast.Name)
                and kw.value.id == "__package__"):
            return True
    return False


def import_module_severity(call_node, suspicious_names):
    """Return 'critical' for constructed/decoded/tainted args, else 'high'."""
    if is_relative_package_import(call_node, suspicious_names):
        return "high"
    if call_node.args and is_constructed_or_tainted(call_node.args[0], suspicious_names):
        return "critical"
    return "high"
