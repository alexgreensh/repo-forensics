"""Scope-resolved allowlist classifier for importlib.import_module() in scan_ast.py."""

import ast
from collections import defaultdict, deque

_MAX_DEFS_PER_NAME = 8
_PATTERN_TYPE = getattr(ast, "pattern", None)
_COMP_TYPES = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


class _Scope:
    """Lexical scope (module, function, class, or comprehension)."""

    __slots__ = (
        "kind", "parent", "func_key", "globals_", "nonlocals_", "params",
        "raw_literal", "raw_unsafe", "raw_copies", "bound", "literal_safe",
        "unsafe", "safe_names", "all_unsafe",
    )

    def __init__(self, kind, parent, func_key=None):
        self.kind = kind
        self.parent = parent
        self.func_key = func_key
        self.globals_ = set()
        self.nonlocals_ = set()
        self.params = set()
        self.raw_literal = set()
        self.raw_unsafe = set()
        self.raw_copies = []
        self.bound = set()
        self.literal_safe = set()
        self.unsafe = set()
        self.safe_names = set()
        self.all_unsafe = False


class SuspiciousContext(set):
    """Set of suspicious names plus scope-resolved allowlist metadata."""

    def __init__(self, iterable=()):
        super().__init__(iterable)
        self.tainted_params = {}   # func_key -> set of tainted param names
        self.call_enclosing = {}   # (lineno, col_offset) -> enclosing func_key
        self.call_scope = {}       # (lineno, col_offset) -> _Scope
        self.mod_scope = None      # root module _Scope
        self.safe_bound_names = set()


def is_plain_str_literal(node):
    """True when node is a plain string literal (Python 3.8+ compatible)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return True
    return False


def _str_literal_value(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return node.s
    return None


def _is_none_literal(node):
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    if hasattr(ast, "NameConstant") and isinstance(node, ast.NameConstant) and node.value is None:
        return True
    return False


def _is_dots_literal(node):
    val = _str_literal_value(node)
    return bool(val) and set(val) == {"."}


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


def _callee_name(call_node):
    func = call_node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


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


def _all_param_names(func_node):
    args = func_node.args
    names = [a.arg for a in getattr(args, "posonlyargs", [])]
    names.extend(a.arg for a in args.args)
    names.extend(a.arg for a in args.kwonlyargs)
    if args.vararg:
        names.append(args.vararg.arg)
    if args.kwarg:
        names.append(args.kwarg.arg)
    return set(names)


def _is_scope_dict_call(node, name):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == name
        and not node.args
        and not node.keywords
    )


def _is_sys_modules_expr(node):
    if isinstance(node, ast.Subscript):
        val = node.value
        return (
            isinstance(val, ast.Attribute)
            and val.attr == "modules"
            and isinstance(val.value, ast.Name)
            and val.value.id == "sys"
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "get":
            val = node.func.value
            return (
                isinstance(val, ast.Attribute)
                and val.attr == "modules"
                and isinstance(val.value, ast.Name)
                and val.value.id == "sys"
            )
    return False


def _subscript_slice(node):
    sl = node.slice
    if hasattr(ast, "Index") and isinstance(sl, ast.Index):
        return sl.value
    return sl


def _is_pure_dotted_attr(node):
    """True when node is a pure Name.a.b chain (no embedded calls or subscripts)."""
    cur = node
    while isinstance(cur, ast.Attribute):
        cur = cur.value
    return isinstance(cur, ast.Name)


def _enclosing_non_comp(scope):
    cur = scope
    while cur is not None and cur.kind == "comp":
        cur = cur.parent
    return cur or scope


def _resolve_bind_scope(scope, name, mod_scope):
    if name in scope.globals_:
        return mod_scope
    if name in scope.nonlocals_:
        cur = scope.parent
        while cur is not None:
            if cur.kind == "func" and (
                name in cur.params
                or name in cur.raw_literal
                or name in cur.raw_unsafe
                or any(dst == name for dst, _ in cur.raw_copies)
            ):
                return cur
            cur = cur.parent
        return None
    return scope


def _resolve_read_scope(scope, name, mod_scope):
    if name in scope.globals_:
        return mod_scope
    if name in scope.nonlocals_:
        return _resolve_bind_scope(scope, name, mod_scope)
    if name in scope.bound or name in scope.params:
        return scope
    cur = scope.parent
    while cur is not None:
        if cur.kind == "class":
            cur = cur.parent
            continue
        if cur.kind == "module" or name in cur.bound or name in cur.params:
            return cur
        cur = cur.parent
    return mod_scope


def _is_safe_expr_in_scope(node, scope, mod_scope):
    """Allowlist: only a plain string literal or a proven-safe bare Name."""
    if is_plain_str_literal(node):
        return True
    if isinstance(node, ast.Name):
        owner = _resolve_read_scope(scope, node.id, mod_scope)
        if owner is None or owner.all_unsafe:
            return False
        return node.id in owner.safe_names
    return False


def _tainted_default_params(func_node, def_scope, mod_scope):
    """Return param names whose default value is not a plain string literal, None, or safe Name."""
    tainted = set()
    args = func_node.args
    pos = [a.arg for a in getattr(args, "posonlyargs", [])] + [a.arg for a in args.args]
    defaults = list(args.defaults)
    offset = len(pos) - len(defaults)
    for idx, default_expr in enumerate(defaults):
        if default_expr is not None and not _is_none_literal(default_expr):
            if not _is_safe_expr_in_scope(default_expr, def_scope, mod_scope):
                tainted.add(pos[offset + idx])
    for kw_arg, default_expr in zip(args.kwonlyargs, args.kw_defaults):
        if default_expr is not None and not _is_none_literal(default_expr):
            if not _is_safe_expr_in_scope(default_expr, def_scope, mod_scope):
                tainted.add(kw_arg.arg)
    return tainted


def collect_suspicious_names(tree):
    """Linear-time single-traversal scope-resolved allowlist collector."""
    ctx = SuspiciousContext()
    mod_scope = _Scope("module", None)
    ctx.mod_scope = mod_scope
    all_scopes = [mod_scope]
    func_defs = {}          # func_key -> list of (fnode, def_scope, fn_scope) (capped)
    lambda_names = {}       # id(Lambda) -> assigned name
    all_calls = []          # list of (Call, scope)
    mod_aliases = set()     # names assigned globals() or sys.modules[...]

    def _add_func_def(key, fnode, def_scope, fn_scope):
        lst = func_defs.setdefault(key, [])
        if len(lst) < _MAX_DEFS_PER_NAME:
            lst.append((fnode, def_scope, fn_scope))

    def _push_func_defaults(fnode, def_scope):
        for d in fnode.args.defaults:
            stack.append((d, def_scope))
        for d in fnode.args.kw_defaults:
            if d is not None:
                stack.append((d, def_scope))

    def _taint_scope_dict_key(target_scope, key_node):
        key_val = _str_literal_value(key_node)
        if key_val is not None:
            target_scope.raw_unsafe.add(key_val)
        else:
            target_scope.all_unsafe = True

    stack = [(tree, mod_scope)]
    while stack:
        node, scope = stack.pop()
        if isinstance(node, ast.Constant):
            continue
        if isinstance(node, ast.Name):
            # Allowlist fallback: any Store/Del Name not consumed by a plain Assign/AnnAssign.
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                scope.raw_unsafe.add(node.id)
            continue
        if isinstance(node, ast.Global):
            scope.globals_.update(node.names)
            continue
        if isinstance(node, ast.Nonlocal):
            scope.nonlocals_.update(node.names)
            continue
        if isinstance(node, ast.Call):
            all_calls.append((node, scope))
            pos_key = (node.lineno, node.col_offset)
            ctx.call_scope[pos_key] = scope
            if scope.func_key is not None:
                ctx.call_enclosing[pos_key] = scope.func_key
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in (
                "update", "__setitem__", "setdefault", "pop",
            ):
                if _is_scope_dict_call(func.value, "globals"):
                    if func.attr != "update" and node.args:
                        _taint_scope_dict_key(mod_scope, node.args[0])
                    else:
                        mod_scope.all_unsafe = True
                elif _is_scope_dict_call(func.value, "locals"):
                    if func.attr != "update" and node.args:
                        _taint_scope_dict_key(scope, node.args[0])
                    else:
                        scope.all_unsafe = True
            elif isinstance(func, ast.Name) and func.id == "setattr" and len(node.args) >= 2:
                tgt_arg = node.args[0]
                is_mod_obj = (
                    _is_sys_modules_expr(tgt_arg)
                    or _is_scope_dict_call(tgt_arg, "globals")
                    or (isinstance(tgt_arg, ast.Name) and tgt_arg.id in mod_aliases)
                )
                if is_mod_obj:
                    _taint_scope_dict_key(mod_scope, node.args[1])
            for child in ast.iter_child_nodes(node):
                stack.append((child, scope))
            continue
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if _is_scope_dict_call(node.value, "globals") or (
                isinstance(node.value, ast.Name) and node.value.id in mod_aliases
            ):
                _taint_scope_dict_key(mod_scope, _subscript_slice(node))
            elif _is_scope_dict_call(node.value, "locals"):
                _taint_scope_dict_key(scope, _subscript_slice(node))
            for child in ast.iter_child_nodes(node):
                stack.append((child, scope))
            continue
        if isinstance(node, ast.Assign):
            val = node.value
            if val is not None:
                is_mod_alias_val = _is_sys_modules_expr(val) or _is_scope_dict_call(val, "globals")
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        if is_mod_alias_val:
                            mod_aliases.add(tgt.id)
                        if isinstance(val, ast.Lambda):
                            lambda_names[id(val)] = tgt.id
                            scope.raw_unsafe.add(tgt.id)
                        elif is_plain_str_literal(val):
                            scope.raw_literal.add(tgt.id)
                        elif isinstance(val, ast.Name):
                            scope.raw_copies.append((tgt.id, val.id))
                        else:
                            scope.raw_unsafe.add(tgt.id)
                    elif isinstance(tgt, ast.Attribute):
                        if not _is_pure_dotted_attr(tgt):
                            stack.append((tgt, scope))
                    else:
                        # Non-bare targets (tuple/list unpack, starred, subscript) fail safe.
                        stack.append((tgt, scope))
                if not isinstance(val, (ast.Name, ast.Constant)):
                    stack.append((val, scope))
            continue
        if isinstance(node, ast.AnnAssign):
            val = node.value
            tgt = node.target
            if val is not None:
                if isinstance(tgt, ast.Name):
                    if _is_sys_modules_expr(val) or _is_scope_dict_call(val, "globals"):
                        mod_aliases.add(tgt.id)
                    if isinstance(val, ast.Lambda):
                        lambda_names[id(val)] = tgt.id
                        scope.raw_unsafe.add(tgt.id)
                    elif is_plain_str_literal(val):
                        scope.raw_literal.add(tgt.id)
                    elif isinstance(val, ast.Name):
                        scope.raw_copies.append((tgt.id, val.id))
                    else:
                        scope.raw_unsafe.add(tgt.id)
                elif isinstance(tgt, ast.Attribute):
                    if not _is_pure_dotted_attr(tgt):
                        stack.append((tgt, scope))
                else:
                    stack.append((tgt, scope))
                if not isinstance(val, (ast.Name, ast.Constant)):
                    stack.append((val, scope))
            continue
        if hasattr(ast, "NamedExpr") and isinstance(node, ast.NamedExpr):
            target_scope = _enclosing_non_comp(scope)
            if isinstance(node.target, ast.Name):
                target_scope.raw_unsafe.add(node.target.id)
            else:
                stack.append((node.target, target_scope))
            if not isinstance(node.value, (ast.Name, ast.Constant)):
                stack.append((node.value, scope))
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                scope.raw_unsafe.add(alias.asname or alias.name.split(".")[0])
            continue
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    scope.all_unsafe = True
                else:
                    scope.raw_unsafe.add(alias.asname or alias.name)
            continue
        if isinstance(node, ast.ExceptHandler):
            if isinstance(node.name, str):
                scope.raw_unsafe.add(node.name)
            for child in ast.iter_child_nodes(node):
                stack.append((child, scope))
            continue
        if _PATTERN_TYPE is not None and isinstance(node, _PATTERN_TYPE):
            for attr in ("name", "rest"):
                pname = getattr(node, attr, None)
                if isinstance(pname, str):
                    scope.raw_unsafe.add(pname)
            for child in ast.iter_child_nodes(node):
                stack.append((child, scope))
            continue
        if isinstance(node, ast.ClassDef):
            scope.raw_unsafe.add(node.name)
            cls_scope = _Scope("class", scope)
            all_scopes.append(cls_scope)
            for dec in node.decorator_list:
                stack.append((dec, scope))
            for base in node.bases:
                stack.append((base, scope))
            for kw in node.keywords:
                stack.append((kw.value, scope))
            for stmt in node.body:
                stack.append((stmt, cls_scope))
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope.raw_unsafe.add(node.name)
            fn_scope = _Scope("func", scope, func_key=node.name)
            fn_scope.params = _all_param_names(node)
            all_scopes.append(fn_scope)
            _add_func_def(node.name, node, scope, fn_scope)
            for dec in node.decorator_list:
                stack.append((dec, scope))
            _push_func_defaults(node, scope)
            for stmt in node.body:
                stack.append((stmt, fn_scope))
            continue
        if isinstance(node, ast.Lambda):
            lkey = lambda_names.get(id(node))
            if lkey is None:
                lkey = ("__lambda__", node.lineno, node.col_offset)
            fn_scope = _Scope("func", scope, func_key=lkey)
            fn_scope.params = _all_param_names(node)
            all_scopes.append(fn_scope)
            _add_func_def(lkey, node, scope, fn_scope)
            _push_func_defaults(node, scope)
            stack.append((node.body, fn_scope))
            continue
        if isinstance(node, _COMP_TYPES):
            comp_scope = _Scope("comp", scope)
            all_scopes.append(comp_scope)
            if node.generators:
                stack.append((node.generators[0].iter, scope))
                for idx, gen in enumerate(node.generators):
                    if idx > 0:
                        stack.append((gen.iter, comp_scope))
                    stack.append((gen.target, comp_scope))
                    for if_expr in gen.ifs:
                        stack.append((if_expr, comp_scope))
            if isinstance(node, ast.DictComp):
                stack.append((node.key, comp_scope))
                stack.append((node.value, comp_scope))
            else:
                stack.append((node.elt, comp_scope))
            continue

        for child in ast.iter_child_nodes(node):
            stack.append((child, scope))

    # Materialize bindings into their lexical owning scopes (resolving global/nonlocal).
    for sc in all_scopes:
        for name in sc.raw_literal:
            bs = _resolve_bind_scope(sc, name, mod_scope)
            if bs is not None:
                bs.bound.add(name)
                bs.literal_safe.add(name)
        for name in sc.raw_unsafe:
            bs = _resolve_bind_scope(sc, name, mod_scope)
            if bs is not None:
                bs.bound.add(name)
                bs.unsafe.add(name)
        for dst, _src in sc.raw_copies:
            bs = _resolve_bind_scope(sc, dst, mod_scope)
            if bs is not None:
                bs.bound.add(dst)

    # Build copy dependency graph across resolved (scope, name) pairs.
    copy_edges = defaultdict(list)
    for sc in all_scopes:
        for dst, src in sc.raw_copies:
            dst_sc = _resolve_bind_scope(sc, dst, mod_scope)
            src_sc = _resolve_read_scope(sc, src, mod_scope)
            if dst_sc is None:
                continue
            if src_sc is None or src_sc.all_unsafe:
                dst_sc.unsafe.add(dst)
            else:
                copy_edges[(src_sc, src)].append((dst_sc, dst))

    def _propagate_safety():
        unsound = set()
        for sc in all_scopes:
            for name in sc.unsafe:
                unsound.add((sc, name))
            if sc.all_unsafe:
                for name in sc.bound | sc.params:
                    unsound.add((sc, name))
        for src_key in copy_edges:
            src_sc, src_name = src_key
            if src_sc.all_unsafe or (src_name not in src_sc.bound and src_name not in src_sc.params):
                unsound.add(src_key)
        uq = deque(unsound)
        while uq:
            cur_key = uq.popleft()
            for dst_key in copy_edges.get(cur_key, ()):
                if dst_key not in unsound:
                    unsound.add(dst_key)
                    dst_sc, dst_name = dst_key
                    dst_sc.unsafe.add(dst_name)
                    uq.append(dst_key)

        sq = deque()
        for sc in all_scopes:
            sc.safe_names = set()
            if sc.all_unsafe:
                continue
            for name in (sc.literal_safe | sc.params):
                if (sc, name) not in unsound:
                    sc.safe_names.add(name)
                    sq.append((sc, name))
        while sq:
            cur_key = sq.popleft()
            for dst_key in copy_edges.get(cur_key, ()):
                dst_sc, dst_name = dst_key
                if (
                    dst_key not in unsound
                    and not dst_sc.all_unsafe
                    and dst_name not in dst_sc.safe_names
                ):
                    dst_sc.safe_names.add(dst_name)
                    sq.append(dst_key)

    _propagate_safety()

    param_cache = {}

    def _get_params(fnode, is_method):
        key = (id(fnode), is_method)
        cached = param_cache.get(key)
        if cached is None:
            cached = _func_param_names(fnode, is_method_call=is_method)
            param_cache[key] = cached
        return cached

    # Default arguments that are not plain string literals/None/safe names taint their parameters.
    new_taint = False
    for fkey, entries in func_defs.items():
        for fnode, def_scope, fn_scope in entries:
            bad_defaults = _tainted_default_params(fnode, def_scope, mod_scope)
            if bad_defaults:
                fn_scope.unsafe.update(bad_defaults)
                ctx.tainted_params.setdefault(fkey, set()).update(bad_defaults)
                new_taint = True

    # One-hop helper call-site argument tracking.
    for call_node, call_scope in all_calls:
        cname = _callee_name(call_node)
        if cname == "map" and len(call_node.args) >= 2 and isinstance(call_node.args[0], ast.Name):
            target_fn = call_node.args[0].id
            if target_fn in func_defs:
                seq = call_node.args[1]
                seq_safe = _is_plain_str_collection(seq) or _is_safe_expr_in_scope(
                    seq, call_scope, mod_scope
                )
                if not seq_safe:
                    tainted_set = ctx.tainted_params.setdefault(target_fn, set())
                    for fnode, _def_sc, fn_scope in func_defs[target_fn]:
                        pos_params, _, vararg, _ = _get_params(fnode, False)
                        tparam = pos_params[0] if pos_params else vararg
                        if tparam:
                            fn_scope.unsafe.add(tparam)
                            tainted_set.add(tparam)
                            new_taint = True
        if cname not in func_defs:
            continue
        is_method = isinstance(call_node.func, ast.Attribute)
        tainted_set = ctx.tainted_params.setdefault(cname, set())
        for fnode, _def_sc, fn_scope in func_defs[cname]:
            pos_params, all_params, vararg, kwarg = _get_params(fnode, is_method)
            for idx, arg_expr in enumerate(call_node.args):
                if not _is_safe_expr_in_scope(arg_expr, call_scope, mod_scope):
                    tparam = pos_params[idx] if idx < len(pos_params) else vararg
                    if tparam:
                        fn_scope.unsafe.add(tparam)
                        tainted_set.add(tparam)
                        new_taint = True
            for kw in call_node.keywords:
                if not _is_safe_expr_in_scope(kw.value, call_scope, mod_scope):
                    tparam = kw.arg if kw.arg in all_params else kwarg
                    if tparam:
                        fn_scope.unsafe.add(tparam)
                        tainted_set.add(tparam)
                        new_taint = True

    if new_taint:
        _propagate_safety()

    ctx.update(mod_scope.unsafe)
    ctx.safe_bound_names = set(mod_scope.safe_names)
    return ctx


def _is_name_unsafe_in_scope(name, scope, mod_scope):
    owner = _resolve_read_scope(scope, name, mod_scope)
    if owner is None or owner.all_unsafe:
        return True
    return name in owner.unsafe


def is_relative_package_import(call_node, suspicious_names, extra_names=None):
    """True for importlib.import_module('.' + plain_name, package=__package__)."""
    arg = import_module_arg(call_node)
    if arg is None:
        return False
    if not (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add)):
        return False
    if not (_is_dots_literal(arg.left) and isinstance(arg.right, ast.Name)):
        return False
    if isinstance(suspicious_names, SuspiciousContext) and suspicious_names.mod_scope is not None:
        scope = suspicious_names.call_scope.get(
            (call_node.lineno, call_node.col_offset), suspicious_names.mod_scope
        )
        if _is_name_unsafe_in_scope(arg.right.id, scope, suspicious_names.mod_scope):
            return False
    elif arg.right.id in suspicious_names or (extra_names and arg.right.id in extra_names):
        return False
    for kw in call_node.keywords:
        if (
            kw.arg == "package"
            and isinstance(kw.value, ast.Name)
            and kw.value.id == "__package__"
        ):
            return True
    return False


def import_module_severity(call_node, suspicious_names):
    """Return 'high' only for a scope-proven safe Name or relative package import; else 'critical'."""
    if is_relative_package_import(call_node, suspicious_names):
        return "high"
    arg = import_module_arg(call_node)
    if arg is None:
        return "critical"
    if is_plain_str_literal(arg):
        return "high"
    if isinstance(arg, ast.Name) and isinstance(suspicious_names, SuspiciousContext):
        mod_scope = suspicious_names.mod_scope
        if mod_scope is None:
            return "critical"
        scope = suspicious_names.call_scope.get(
            (call_node.lineno, call_node.col_offset), mod_scope
        )
        if _is_safe_expr_in_scope(arg, scope, mod_scope):
            return "high"
    return "critical"
