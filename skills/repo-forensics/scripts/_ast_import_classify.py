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


class SuspiciousContext(set):
    """Set of suspicious variable/attribute names plus one-hop helper metadata."""

    def __init__(self, iterable=()):
        super().__init__(iterable)
        self.tainted_return_funcs = set()
        self.tainted_params = {}   # func_name -> set of tainted param names
        self.call_enclosing = {}   # (lineno, col_offset) -> enclosing func_name


def _is_dots_literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(node.value) and set(node.value) == {"."}
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return bool(node.s) and set(node.s) == {"."}
    return False


def _dotted_name(node):
    """Return dotted name like 'A.m' for chained ast.Attribute on ast.Name."""
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name) and parts:
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _callee_name(call_node):
    func = call_node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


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


def is_constructed_or_tainted(node, suspicious_names, extra_names=None, allow_return_funcs=True):
    """True when expr is constructed, decoded, external-input, or uses a suspicious name."""
    ret_funcs = (
        suspicious_names.tainted_return_funcs
        if allow_return_funcs and isinstance(suspicious_names, SuspiciousContext)
        else ()
    )
    for sub in ast.walk(node):
        if _is_constructed_node(sub) or _is_external_source(sub):
            return True
        if isinstance(sub, ast.Name):
            if sub.id in suspicious_names or (extra_names and sub.id in extra_names):
                return True
        elif isinstance(sub, ast.Attribute):
            dotted = _dotted_name(sub)
            if dotted and dotted in suspicious_names:
                return True
        elif isinstance(sub, ast.Call) and ret_funcs:
            cname = _callee_name(sub)
            if cname in ret_funcs:
                return True
    return False


def _target_names(target):
    names = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, ast.Attribute):
        dotted = _dotted_name(target)
        if dotted:
            names.append(dotted)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_target_names(elt))
    elif isinstance(target, ast.Starred):
        names.extend(_target_names(target.value))
    return names


def _iter_func_returns(func_node):
    """Yield ast.Return nodes directly inside func_node (not nested functions/classes)."""
    stack = list(func_node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Return) and cur.value is not None:
            yield cur
        else:
            stack.extend(ast.iter_child_nodes(cur))


def _record_enclosing_calls(node, enclosing, call_enclosing):
    """Map each Call's (lineno, col_offset) to its innermost enclosing function name."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for child in node.body:
            _record_enclosing_calls(child, node.name, call_enclosing)
        return
    if isinstance(node, ast.Call) and enclosing is not None:
        call_enclosing[(node.lineno, node.col_offset)] = enclosing
    for child in ast.iter_child_nodes(node):
        _record_enclosing_calls(child, enclosing, call_enclosing)


def _func_param_names(func_node, is_method_call=False):
    args = func_node.args
    pos = [a.arg for a in getattr(args, "posonlyargs", [])] + [a.arg for a in args.args]
    if is_method_call and pos and pos[0] in ("self", "cls"):
        pos = pos[1:]
    kwonly = {a.arg for a in args.kwonlyargs}
    return pos, set(pos) | kwonly, (args.vararg.arg if args.vararg else None), (args.kwarg.arg if args.kwarg else None)


def collect_suspicious_names(tree):
    """Collect variable/attribute names and one-hop helper metadata from constructed or external sources."""
    assignments = []
    func_defs = {}  # name -> list of FunctionDef/AsyncFunctionDef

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
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            assignments.append((_target_names(node.target), node.iter))
        elif isinstance(node, ast.comprehension):
            assignments.append((_target_names(node.target), node.iter))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    assignments.append((_target_names(item.optional_vars), item.context_expr))
        elif isinstance(node, ast.ClassDef):
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and stmt.value is not None:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            assignments.append(([f"{node.name}.{tgt.id}"], stmt.value))
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    if isinstance(stmt.target, ast.Name):
                        assignments.append(([f"{node.name}.{stmt.target.id}"], stmt.value))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_defs.setdefault(node.name, []).append(node)

    ctx = SuspiciousContext()
    changed = True
    while changed:
        changed = False
        for names, value in assignments:
            if not names:
                continue
            if is_constructed_or_tainted(value, ctx, allow_return_funcs=False):
                for name in names:
                    if name not in ctx:
                        ctx.add(name)
                        changed = True

    _record_enclosing_calls(tree, None, ctx.call_enclosing)

    # One-hop helper return tracking (computed from base ctx only).
    base_snapshot = frozenset(ctx)
    for fname, nodes in func_defs.items():
        for fnode in nodes:
            for ret in _iter_func_returns(fnode):
                if is_constructed_or_tainted(ret.value, base_snapshot, allow_return_funcs=False):
                    ctx.tainted_return_funcs.add(fname)
                    break

    # One-hop helper call-site argument tracking (computed from base ctx only).
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _callee_name(node)
        if cname not in func_defs:
            continue
        is_method = isinstance(node.func, ast.Attribute)
        for fnode in func_defs[cname]:
            pos_params, all_params, vararg, kwarg = _func_param_names(fnode, is_method_call=is_method)
            tainted_set = ctx.tainted_params.setdefault(cname, set())
            for idx, arg_expr in enumerate(node.args):
                if is_constructed_or_tainted(arg_expr, base_snapshot, allow_return_funcs=False):
                    if idx < len(pos_params):
                        tainted_set.add(pos_params[idx])
                    elif vararg:
                        tainted_set.add(vararg)
            for kw in node.keywords:
                if is_constructed_or_tainted(kw.value, base_snapshot, allow_return_funcs=False):
                    if kw.arg in all_params:
                        tainted_set.add(kw.arg)
                    elif kwarg:
                        tainted_set.add(kwarg)

    # Propagate assignments from one-hop tainted helper return calls (e.g. m = g()).
    if ctx.tainted_return_funcs:
        changed = True
        while changed:
            changed = False
            for names, value in assignments:
                if not names:
                    continue
                if is_constructed_or_tainted(value, ctx, allow_return_funcs=True):
                    for name in names:
                        if name not in ctx:
                            ctx.add(name)
                            changed = True

    return ctx


def _extra_param_names(call_node, suspicious_names):
    if not isinstance(suspicious_names, SuspiciousContext):
        return None
    enclosing = suspicious_names.call_enclosing.get((call_node.lineno, call_node.col_offset))
    if enclosing is None:
        return None
    return suspicious_names.tainted_params.get(enclosing)


def is_relative_package_import(call_node, suspicious_names, extra_names=None):
    """True for importlib.import_module('.' + plain_name, package=__package__)."""
    if not call_node.args:
        return False
    arg = call_node.args[0]
    if not (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add)):
        return False
    if not (_is_dots_literal(arg.left) and isinstance(arg.right, ast.Name)):
        return False
    if arg.right.id in suspicious_names or (extra_names and arg.right.id in extra_names):
        return False
    for kw in call_node.keywords:
        if (kw.arg == "package" and isinstance(kw.value, ast.Name)
                and kw.value.id == "__package__"):
            return True
    return False


def import_module_severity(call_node, suspicious_names):
    """Return 'critical' for constructed/decoded/tainted args, else 'high'."""
    extra = _extra_param_names(call_node, suspicious_names)
    if is_relative_package_import(call_node, suspicious_names, extra_names=extra):
        return "high"
    if call_node.args and is_constructed_or_tainted(call_node.args[0], suspicious_names, extra_names=extra):
        return "critical"
    return "high"
