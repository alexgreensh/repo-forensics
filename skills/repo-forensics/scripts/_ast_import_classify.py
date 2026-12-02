"""Helper for classifying importlib.import_module() arguments in scan_ast.py."""

import ast
from collections import defaultdict, deque

_MAX_DEFS_PER_NAME = 8


class SuspiciousContext(set):
    """Set of suspicious variable/attribute names plus one-hop helper metadata."""

    def __init__(self, iterable=()):
        super().__init__(iterable)
        self.tainted_params = {}   # func_key -> set of tainted param names
        self.call_enclosing = {}   # (lineno, col_offset) -> enclosing func_key
        self.safe_bound_names = set()  # names bound to plain string literals/collections


def is_plain_str_literal(node):
    """True when node is a plain string literal (Python 3.8+ compatible)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return True
    return False


def _is_none_literal(node):
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    if hasattr(ast, "NameConstant") and isinstance(node, ast.NameConstant) and node.value is None:
        return True
    return False


def _is_dots_literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(node.value) and set(node.value) == {"."}
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return bool(node.s) and set(node.s) == {"."}
    return False


def _is_plain_str_collection(node):
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(is_plain_str_literal(elt) for elt in node.elts)
    return False


def import_module_arg(call_node):
    """Return the module name expression from positional arg 0 or keyword 'name'."""
    if call_node.args:
        return call_node.args[0]
    for kw in call_node.keywords:
        if kw.arg == "name":
            return kw.value
    return None


def _dotted_name(node, memo=None):
    """Return dotted name like 'A.m' for chained ast.Attribute on ast.Name, memoized."""
    if memo is not None and id(node) in memo:
        return memo[id(node)]
    chain = []
    cur = node
    base = None
    while isinstance(cur, ast.Attribute):
        cid = id(cur)
        if memo is not None and cid in memo:
            base = memo[cid]
            break
        chain.append(cur)
        cur = cur.value
    else:
        if isinstance(cur, ast.Name):
            base = cur.id
    if base is None:
        if memo is not None:
            for item in chain:
                memo[id(item)] = None
        return None
    acc = base
    for item in reversed(chain):
        acc = f"{acc}.{item.attr}"
        if memo is not None:
            memo[id(item)] = acc
    return acc if chain else None


def _callee_name(call_node):
    func = call_node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _is_safe_expr(node, suspicious_names, extra_names=None):
    """Allowlist: only a plain string literal or a clean bare Name is non-critical."""
    if is_plain_str_literal(node):
        return True
    if isinstance(node, ast.Name):
        if node.id in suspicious_names:
            return False
        if extra_names and node.id in extra_names:
            return False
        return True
    return False


def _target_names(target, dotted_memo):
    names = []
    stack = [target]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name):
            names.append(cur.id)
        elif isinstance(cur, ast.Attribute):
            dotted = _dotted_name(cur, dotted_memo)
            if dotted:
                names.append(dotted)
        elif isinstance(cur, (ast.Tuple, ast.List)):
            stack.extend(cur.elts)
        elif isinstance(cur, ast.Starred):
            stack.append(cur.value)
    return names


def _func_param_names(func_node, is_method_call=False):
    args = func_node.args
    pos = [a.arg for a in getattr(args, "posonlyargs", [])] + [a.arg for a in args.args]
    if is_method_call and pos and pos[0] in ("self", "cls"):
        pos = pos[1:]
    kwonly = {a.arg for a in args.kwonlyargs}
    return (
        pos,
        set(pos) | kwonly,
        args.vararg.arg if args.vararg else None,
        args.kwarg.arg if args.kwarg else None,
    )


def _tainted_default_params(func_node, suspicious_names):
    """Return param names whose default value is not a plain string literal or None."""
    tainted = set()
    args = func_node.args
    pos = [a.arg for a in getattr(args, "posonlyargs", [])] + [a.arg for a in args.args]
    defaults = list(args.defaults)
    offset = len(pos) - len(defaults)
    for idx, default_expr in enumerate(defaults):
        if default_expr is not None and not is_plain_str_literal(default_expr) and not _is_none_literal(default_expr):
            if not (isinstance(default_expr, ast.Name) and default_expr.id not in suspicious_names):
                tainted.add(pos[offset + idx])
    for kw_arg, default_expr in zip(args.kwonlyargs, args.kw_defaults):
        if default_expr is not None and not is_plain_str_literal(default_expr) and not _is_none_literal(default_expr):
            if not (isinstance(default_expr, ast.Name) and default_expr.id not in suspicious_names):
                tainted.add(kw_arg.arg)
    return tainted


def _collect_func_deps(fnode, dotted_memo):
    """Collect intra-function name-to-name assignment edges (dst depends on src)."""
    fdeps = defaultdict(list)
    if isinstance(fnode, ast.Lambda):
        return fdeps
    stack = list(fnode.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name):
            for tgt in node.targets:
                for dst in _target_names(tgt, dotted_memo):
                    fdeps[node.value.id].append(dst)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Name):
            for dst in _target_names(node.target, dotted_memo):
                fdeps[node.value.id].append(dst)
        elif (hasattr(ast, "NamedExpr") and isinstance(node, ast.NamedExpr)
              and isinstance(node.value, ast.Name)):
            for dst in _target_names(node.target, dotted_memo):
                fdeps[node.value.id].append(dst)
        elif isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.iter, ast.Name):
            for dst in _target_names(node.target, dotted_memo):
                fdeps[node.iter.id].append(dst)
        elif isinstance(node, ast.comprehension) and isinstance(node.iter, ast.Name):
            for dst in _target_names(node.target, dotted_memo):
                fdeps[node.iter.id].append(dst)
        stack.extend(ast.iter_child_nodes(node))
    return fdeps


def _finalize_module_safe_names(literal_safe, mod_bound, mod_deps, suspicious_names):
    """Compute module-scope names proven safe (flow-insensitive, conservative)."""
    unsound = set(suspicious_names)
    for src in mod_deps:
        if src not in mod_bound:
            unsound.add(src)
    uq = deque(unsound)
    while uq:
        src = uq.popleft()
        for dst in mod_deps.get(src, ()):
            if dst not in unsound:
                unsound.add(dst)
                uq.append(dst)

    safe_names = literal_safe - unsound
    sq = deque(safe_names)
    while sq:
        src = sq.popleft()
        for dst in mod_deps.get(src, ()):
            if dst not in unsound and dst not in safe_names:
                safe_names.add(dst)
                sq.append(dst)
    return safe_names


def _is_pure_dotted_target(target, dotted_memo):
    """True when target is a bare Name or pure Name.attr chain (no embedded calls)."""
    if isinstance(target, ast.Name):
        return True
    if isinstance(target, ast.Attribute):
        return _dotted_name(target, dotted_memo) is not None
    return False


def collect_suspicious_names(tree):
    """Linear-time single-traversal worklist collecting suspicious names,
    enclosing call metadata, one-hop helper taint, and module-scope safe names."""
    ctx = SuspiciousContext()
    deps = defaultdict(list)
    worklist = deque()
    func_defs = {}      # func_key -> list of FunctionDef/AsyncFunctionDef/Lambda (capped)
    lambda_names = {}   # id(Lambda) -> assigned name
    all_calls = []
    dotted_memo = {}
    mod_literal_safe = set()
    mod_bound = set()
    mod_deps = defaultdict(list)

    def _mark_suspicious(names):
        for name in names:
            if name not in ctx:
                ctx.add(name)
                worklist.append(name)

    def _record_assign(names, value, allow_str_collection=False, in_mod=False):
        if not names or value is None:
            return
        if in_mod:
            mod_bound.update(names)
        if is_plain_str_literal(value):
            if in_mod:
                mod_literal_safe.update(names)
            return
        if allow_str_collection and _is_plain_str_collection(value):
            if in_mod:
                mod_literal_safe.update(names)
            return
        if isinstance(value, ast.Name):
            for name in names:
                deps[value.id].append(name)
                if in_mod:
                    mod_deps[value.id].append(name)
            return
        _mark_suspicious(names)

    def _add_func_def(key, fnode):
        lst = func_defs.setdefault(key, [])
        if len(lst) < _MAX_DEFS_PER_NAME:
            lst.append(fnode)

    def _push_func_defaults(fnode, enclosing):
        args = fnode.args
        for d in args.defaults:
            stack.append((d, enclosing, False))
        for d in args.kw_defaults:
            if d is not None:
                stack.append((d, enclosing, False))

    non_mod_scopes = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    stack = [(tree, None, isinstance(tree, ast.Module))]
    while stack:
        node, enclosing, in_mod = stack.pop()
        if isinstance(node, (ast.Name, ast.Constant)):
            continue
        if isinstance(node, ast.Call):
            all_calls.append(node)
            if enclosing is not None:
                ctx.call_enclosing[(node.lineno, node.col_offset)] = enclosing
            for child in ast.iter_child_nodes(node):
                stack.append((child, enclosing, in_mod))
            continue
        if isinstance(node, ast.Assign):
            if node.value is not None:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and isinstance(node.value, ast.Lambda):
                        lambda_names[id(node.value)] = tgt.id
                        _add_func_def(tgt.id, node.value)
                    else:
                        _record_assign(
                            _target_names(tgt, dotted_memo), node.value, in_mod=in_mod
                        )
                if not isinstance(node.value, (ast.Name, ast.Constant)):
                    stack.append((node.value, enclosing, in_mod))
            for tgt in node.targets:
                if not _is_pure_dotted_target(tgt, dotted_memo):
                    stack.append((tgt, enclosing, in_mod))
            continue
        if isinstance(node, ast.AnnAssign):
            if node.value is not None:
                if isinstance(node.target, ast.Name) and isinstance(node.value, ast.Lambda):
                    lambda_names[id(node.value)] = node.target.id
                    _add_func_def(node.target.id, node.value)
                else:
                    _record_assign(
                        _target_names(node.target, dotted_memo), node.value, in_mod=in_mod
                    )
                if not isinstance(node.value, (ast.Name, ast.Constant)):
                    stack.append((node.value, enclosing, in_mod))
            if not _is_pure_dotted_target(node.target, dotted_memo):
                stack.append((node.target, enclosing, in_mod))
            continue
        if isinstance(node, ast.AugAssign):
            _mark_suspicious(_target_names(node.target, dotted_memo))
            if not isinstance(node.value, (ast.Name, ast.Constant)):
                stack.append((node.value, enclosing, in_mod))
            if not _is_pure_dotted_target(node.target, dotted_memo):
                stack.append((node.target, enclosing, in_mod))
            continue
        if hasattr(ast, "NamedExpr") and isinstance(node, ast.NamedExpr):
            _record_assign(_target_names(node.target, dotted_memo), node.value, in_mod=in_mod)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            _record_assign(
                _target_names(node.target, dotted_memo),
                node.iter,
                allow_str_collection=True,
                in_mod=in_mod,
            )
        elif isinstance(node, ast.comprehension):
            _record_assign(
                _target_names(node.target, dotted_memo),
                node.iter,
                allow_str_collection=True,
            )
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    _mark_suspicious(_target_names(item.optional_vars, dotted_memo))
        elif isinstance(node, ast.Import):
            _mark_suspicious([
                alias.asname or alias.name.split(".")[0] for alias in node.names
            ])
            continue
        elif isinstance(node, ast.ImportFrom):
            _mark_suspicious([
                alias.asname or alias.name
                for alias in node.names if alias.name != "*"
            ])
            continue
        elif isinstance(node, ast.ExceptHandler) and isinstance(node.name, str):
            _mark_suspicious([node.name])
        elif isinstance(node, ast.ClassDef):
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and stmt.value is not None:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            _record_assign([f"{node.name}.{tgt.id}"], stmt.value)
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    if isinstance(stmt.target, ast.Name):
                        _record_assign([f"{node.name}.{stmt.target.id}"], stmt.value)
            for child in ast.iter_child_nodes(node):
                stack.append((child, enclosing, False))
            continue
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _add_func_def(node.name, node)
            for dec in node.decorator_list:
                stack.append((dec, enclosing, False))
            _push_func_defaults(node, enclosing)
            for child in node.body:
                stack.append((child, node.name, False))
            continue
        elif isinstance(node, ast.Lambda):
            if id(node) not in lambda_names:
                lkey = ("__lambda__", node.lineno, node.col_offset)
                _add_func_def(lkey, node)
            else:
                lkey = lambda_names[id(node)]
            _push_func_defaults(node, enclosing)
            stack.append((node.body, lkey, False))
            continue
        elif isinstance(node, non_mod_scopes):
            for child in ast.iter_child_nodes(node):
                stack.append((child, enclosing, False))
            continue

        for child in ast.iter_child_nodes(node):
            stack.append((child, enclosing, in_mod))

    while worklist:
        src = worklist.popleft()
        for dst in deps.get(src, ()):
            if dst not in ctx:
                ctx.add(dst)
                worklist.append(dst)

    base_snapshot = frozenset(ctx)
    param_cache = {}

    def _get_params(fnode, is_method):
        key = (id(fnode), is_method)
        cached = param_cache.get(key)
        if cached is None:
            cached = _func_param_names(fnode, is_method_call=is_method)
            param_cache[key] = cached
        return cached

    # Default arguments that are constructed/tainted taint their parameters.
    for fkey, fnodes in func_defs.items():
        for fnode in fnodes:
            bad_defaults = _tainted_default_params(fnode, base_snapshot)
            if bad_defaults:
                ctx.tainted_params.setdefault(fkey, set()).update(bad_defaults)

    # One-hop helper call-site argument tracking (capped defs per name, O(1) arg check).
    for node in all_calls:
        cname = _callee_name(node)
        if cname == "map" and len(node.args) >= 2 and isinstance(node.args[0], ast.Name):
            target_fn = node.args[0].id
            if target_fn in func_defs:
                seq = node.args[1]
                seq_safe = _is_plain_str_collection(seq) or (
                    isinstance(seq, ast.Name) and seq.id not in base_snapshot
                )
                if not seq_safe:
                    tainted_set = ctx.tainted_params.setdefault(target_fn, set())
                    for fnode in func_defs[target_fn]:
                        pos_params, _, vararg, _ = _get_params(fnode, False)
                        if pos_params:
                            tainted_set.add(pos_params[0])
                        elif vararg:
                            tainted_set.add(vararg)
        if cname not in func_defs:
            continue
        is_method = isinstance(node.func, ast.Attribute)
        tainted_set = ctx.tainted_params.setdefault(cname, set())
        for fnode in func_defs[cname]:
            pos_params, all_params, vararg, kwarg = _get_params(fnode, is_method)
            for idx, arg_expr in enumerate(node.args):
                if not _is_safe_expr(arg_expr, base_snapshot):
                    if idx < len(pos_params):
                        tainted_set.add(pos_params[idx])
                    elif vararg:
                        tainted_set.add(vararg)
            for kw in node.keywords:
                if not _is_safe_expr(kw.value, base_snapshot):
                    if kw.arg in all_params:
                        tainted_set.add(kw.arg)
                    elif kwarg:
                        tainted_set.add(kwarg)

    # Propagate call-site parameter taint through intra-function local assignments.
    for fkey, tainted_set in ctx.tainted_params.items():
        if not tainted_set or fkey not in func_defs:
            continue
        for fnode in func_defs[fkey]:
            fdeps = _collect_func_deps(fnode, dotted_memo)
            if not fdeps:
                continue
            q = deque(tainted_set)
            while q:
                src = q.popleft()
                for dst in fdeps.get(src, ()):
                    if dst not in tainted_set:
                        tainted_set.add(dst)
                        q.append(dst)

    # Only module-scope bindings can explain a module-level dynamic import name.
    ctx.safe_bound_names = _finalize_module_safe_names(
        mod_literal_safe, mod_bound, mod_deps, ctx
    )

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
    arg = import_module_arg(call_node)
    if arg is None:
        return False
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
    """Return 'high' only for an explained clean Name or relative package import; else 'critical'."""
    extra = _extra_param_names(call_node, suspicious_names)
    if is_relative_package_import(call_node, suspicious_names, extra_names=extra):
        return "high"
    arg = import_module_arg(call_node)
    if arg is None or not _is_safe_expr(arg, suspicious_names, extra_names=extra):
        return "critical"
    if isinstance(arg, ast.Name) and isinstance(suspicious_names, SuspiciousContext):
        enclosing = suspicious_names.call_enclosing.get(
            (call_node.lineno, call_node.col_offset)
        )
        if enclosing is None and arg.id not in suspicious_names.safe_bound_names:
            return "critical"
    return "high"
